import random
import re
import threading
import time

from localops.config_schema import ConfigSchemaError, find_app
from localops.platform.contracts import PlatformScanError
from localops.runtime_context import runtime_context
from localops.services.commands import CommandResult, CommandScope, cas_failure, failure
from localops.services.keepalive_policy import (
    keep_alive_config_digest, keep_alive_grant_request, keep_alive_requires_elevation,
    keep_alive_grant_matches_app, keep_alive_grant_required, keep_alive_resource_key,
    keep_alive_supported,
)
from localops.services.lifecycle import _verified_windows_terminal, stop_pid_tree
from localops.services.state_service import docker_app_row
from localops.settings import LOG
from localops.state_observations import ListenerIndex
from localops.telemetry.identity import (
    _windows_runtime_state, docker_resource, elevated_favorite, scheduled_task_path,
)
from localops.telemetry.process_index import port_conflict_pids, process_owned_by_current
from localops.telemetry.snapshot_caches import clear_platform_snapshot_cache


def set_keep_alive_desired(cfg, app_id, desired, expected_generation=None):
    """Persist user run intent before lifecycle control crosses the OS boundary."""
    current = cfg.app_snapshot(app_id)
    if current is None or current.get("keepAlive") is not True:
        return "applied", False

    def op(_data, target):
        target["desiredRunning"] = bool(desired)
        return True

    if runtime_context().PLATFORM.name == "windows":
        status, changed, _ = cfg.mutate_app_if_generation(
            app_id, expected_generation, op
        )
        if status == "applied" and changed and not desired:
            # Rotate the already-paused main config into .bak as well; a later
            # recovery must not resurrect an armed desired state.
            cfg.update(lambda _data: False)
        return status, bool(changed)
    changed = cfg.update(lambda data: op(data, find_app(data, app_id)))
    if changed and not desired:
        cfg.update(lambda _data: False)
    return "applied", bool(changed)


class KeepAliveSupervisor:
    """Single low-overhead desired-state loop for explicitly armed cards."""

    BACKOFF_SECONDS = (0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0)
    STABLE_SECONDS = 30.0

    def __init__(self, console, *, clock=time.monotonic, jitter=None):
        self.console = console
        self.clock = clock
        self.jitter = jitter or (lambda delay: random.uniform(0.0, delay * 0.1))
        self._guard = threading.RLock()
        self._entries = {}
        self._attached_miss_identity = {}
        # 修订标记只比较身份，不在新旧 supervisor 间复用，也不保留旧实例。
        self._status_revision = object()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None

    def status_revision(self):
        with self._guard:
            return self._status_revision

    def status(self, app_id):
        with self._guard:
            return dict(self._entries.get(app_id) or {
                "state": "disabled", "attempts": 0,
                "nextRetryAt": None, "nextObserveAt": None, "error": None,
            })

    def wake(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def join(self, timeout=None):
        if self._thread is not None:
            self._thread.join(timeout)

    def is_alive(self):
        return bool(self._thread is not None and self._thread.is_alive())

    def start(self):
        if self._thread is not None:
            return self
        self._thread = threading.Thread(
            target=self._run, name="keep-alive-supervisor", daemon=True,
        )
        self._thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            active = self.run_once()
            timeout = 0.5 if active else 30.0
            self._wake.wait(timeout)
            self._wake.clear()

    def _set_status(self, app_id, **values):
        with self._guard:
            current = dict(self._entries.get(app_id) or {})
            current.update(values)
            current.setdefault("attempts", 0)
            current.setdefault("nextRetryAt", None)
            current.setdefault("nextObserveAt", None)
            current.setdefault("error", None)
            if self._entries.get(app_id) != current:
                self._entries[app_id] = current
                self._status_revision = object()
            return current

    @staticmethod
    def _observe_granted(app):
        """Keep the broker's one-use lease local to this recovery attempt."""
        grant = app.get("keepAliveGrant")
        if not keep_alive_grant_required(app) or not keep_alive_grant_matches_app(app):
            return "unknown", "特权保活尚未取得持久精确授权", None
        program = elevated_favorite(app)
        response = runtime_context().PLATFORM.keep_alive_grant_use(
            grant["grantId"], app["id"], grant["bindingDigest"],
            "observe" if program else "query",
        )
        if response.get("ok") is not True:
            return "unknown", response.get("error") or response.get("code"), None
        lease = response.get("leaseId")
        if program:
            if not isinstance(response.get("processes"), list):
                return "unknown", "管理员程序观察未返回进程列表", None
            if response["processes"]:
                return "running", None, None
            if isinstance(lease, str) and lease:
                return "stopped", None, lease
            return "unknown", "管理员程序零实例观察未签发启动租约", None
        task = (response.get("tasks") or {}).get(scheduled_task_path(app).casefold())
        if not isinstance(task, dict):
            return "unknown", "无法确认计划任务状态", None
        state = task.get("state") or "unknown"
        if state in ("running", "queued"):
            return "running", None, None
        if (state == "ready" and task.get("enabled") is True
                and isinstance(lease, str) and lease):
            return "stopped", None, lease
        return "unknown", "计划任务未处于可安全运行状态", None

    def _attached_misses(self, app, *, missing):
        """Two absent samples must refer to the same claimed listener."""
        key = app["id"]
        with self._guard:
            previous = self._attached_miss_identity.pop(key, None)
            misses = 0
            if missing:
                identity = (app.get("port"), app.get("cwd"), app.get("lastPid"))
                self._attached_miss_identity[key] = identity
                misses = 1 + int(previous == identity)
            self._set_status(key, attachedMisses=misses)
            return misses

    def _observe(self, app):
        ctx = runtime_context()
        if docker_resource(app):
            inspect_resource = getattr(ctx.DOCKER, "inspect", None)
            snapshot = (
                inspect_resource(docker_resource(app))
                if inspect_resource is not None else ctx.DOCKER.discover()
            )
            row = docker_app_row(app, snapshot)
            status = row.get("lifecycleStatus")
            if status == "running":
                return "running", None
            if status == "stopped" and not row.get("health", {}).get("blocking"):
                return "stopped", None
            issue = row.get("runtimeIssue") or {}
            return "unknown", issue.get("message") or "无法确认 Docker 资源状态"
        if app.get("attached") is True:
            listeners = ctx.scan_listeners(require_complete=True)
            pid = ctx.legacy_managed_pid(app, listeners=listeners, require_complete=True)
            if pid:
                self._attached_misses(app, missing=False)
                return "running", None
            port = app.get("port")
            if port and port_conflict_pids(listeners, port, app):
                self._attached_misses(app, missing=False)
                return "unknown", "端口由无法匹配当前卡片身份的进程占用"
            if self._attached_misses(app, missing=True) < 2:
                return "unknown", "正在复验外部认领服务是否已经退出"
            return "stopped", None
        if ctx.PLATFORM.name == "windows":
            if app.get("runtimeIdentity") is not None:
                try:
                    identity = ctx.native_runtime_identity(app)
                except (ConfigSchemaError, TypeError, ValueError) as exc:
                    return "unknown", str(exc)
                try:
                    inspection = ctx.PLATFORM.inspect_managed(identity)
                except Exception:
                    LOG.exception("Windows runtime observation failed: %s", app["id"])
                    return "unknown", "无法确认 Windows 受管运行身份"
                terminal = _verified_windows_terminal(identity, inspection)
                if terminal is not None:
                    cleared, clear_status = ctx._clear_windows_generation(
                        self.console.cfg, app, terminal
                    )
                    if cleared:
                        return "stopped", None
                    return "unknown", (
                        "Windows 运行终态清理尚未完成: %s" % clear_status
                    )
                state = _windows_runtime_state(identity, inspection)
                if state.get("running"):
                    return "running", None
                return "unknown", state.get("issue")
            return "stopped", None
        if ctx.managed_pids(app, require_complete=True):
            return "running", None
        return "stopped", None

    def _start_managed(self, app):
        ctx = runtime_context()
        health = ctx.inspect_app_health(app)
        if health.get("blocking"):
            issue = (health.get("issues") or [{}])[0]
            return {"ok": False, "error": (
                issue.get("detail") or issue.get("title") or "配置不可用"
            )}
        port = app.get("port")
        occupied = port_conflict_pids(
            ctx.scan_listeners(require_complete=True), port, app) if port else []
        if occupied:
            return {
                "ok": False,
                "error": f"端口 {port} 已被 PID {occupied[0]} 占用",
            }
        if ctx.PLATFORM.name == "windows":
            return ctx.start_windows_app(self.console.cfg, app)
        ok, error, proc, pgid, token = ctx.start_app(app)
        if not ok:
            return {"ok": False, "error": error or "启动失败"}
        if not ctx.persist_started_app(
                self.console.cfg, app["id"], proc, pgid, token):
            stop_pid_tree(pgid)
            return {"ok": False, "error": "应用已被删除，已取消保活启动"}
        return {"ok": True, "pid": proc.pid}

    def _start_app(self, app, *, lease=None):
        ctx = runtime_context()
        if elevated_favorite(app) or scheduled_task_path(app):
            if not lease or not keep_alive_grant_matches_app(app):
                return {"ok": False, "error": "特权保活缺少有效的启动租约"}
            grant = app["keepAliveGrant"]
            program = elevated_favorite(app)
            result = ctx.PLATFORM.keep_alive_grant_use(
                grant["grantId"], app["id"], grant["bindingDigest"],
                "launch" if program else "run", lease,
            )
            component = "programs" if program else "scheduled"
        elif docker_resource(app):
            result = ctx.control_docker_app(ctx.DOCKER, app, True)
            component = "docker"
        else:
            result = self._start_managed(app)
            component = None
        if component is not None and result.get("ok"):
            clear_platform_snapshot_cache(component)
            ctx.invalidate_state_cache()
        return result

    def _record_failure(self, app_id, entry, error, now):
        attempts = int(entry.get("attempts") or 0) + 1
        base = self.BACKOFF_SECONDS[min(
            attempts - 1, len(self.BACKOFF_SECONDS) - 1
        )]
        delay = base + max(0.0, float(self.jitter(base)))
        self._set_status(
            app_id,
            state="backoff",
            attempts=attempts,
            nextRetryAt=now + delay,
            nextObserveAt=now + delay,
            runningSince=None,
            launchPending=False,
            error=str(error or "启动失败"),
        )

    @staticmethod
    def _observe_interval(app):
        if docker_resource(app):
            return 5.0
        if scheduled_task_path(app) or elevated_favorite(app):
            return 2.0
        return 1.0

    def _due_checks(self, active, now):
        """Apply intent, conflicts and retry deadlines before doing any I/O."""
        config_writable = bool(
            self.console.cfg.health_info().get("writable")
        )
        active_ids = {app["id"] for app in active}
        resource_owners = {}
        for app in active:
            resource_owners.setdefault(keep_alive_resource_key(app), []).append(
                app["id"]
            )
        conflicts = {
            app_id
            for owners in resource_owners.values() if len(owners) > 1
            for app_id in owners
        }
        with self._guard:
            for app_id in list(self._entries):
                if app_id not in active_ids:
                    self._entries.pop(app_id, None)
                    self._attached_miss_identity.pop(app_id, None)
                    self._status_revision = object()
        for app in active:
            if self._stop.is_set():
                break
            app_id = app["id"]
            if not config_writable:
                self._set_status(
                    app_id, state="blocked", nextRetryAt=None,
                    error="配置处于只读保护，保活已暂停",
                )
                continue
            if app_id in conflicts:
                self._set_status(
                    app_id,
                    state="conflict",
                    nextRetryAt=None,
                    error="另一张保活卡片使用了相同的精确资源身份",
                )
                continue
            entry = self.status(app_id)
            next_retry = entry.get("nextRetryAt")
            if isinstance(next_retry, (int, float)) and now < next_retry:
                continue
            next_observe = entry.get("nextObserveAt")
            if (next_retry is None and isinstance(next_observe, (int, float))
                    and now < next_observe):
                continue
            yield app, entry

    @staticmethod
    def _running_batch(due):
        """Confirm live macOS cards once per tick. Never infer a stop here."""
        ctx = runtime_context()
        if ctx.PLATFORM.name != "macos" or len(due) < 2:
            return set()
        managed, attached = [], []
        for app, _ in due:
            if docker_resource(app) or elevated_favorite(app) or scheduled_task_path(app):
                continue
            if app.get("attached") is True:
                attached.append(app)
            elif app.get("runToken"):
                managed.append(app)
        if len(managed) + len(attached) < 2:
            return set()
        listeners = ListenerIndex(ctx.scan_listeners()) if attached else None
        pids = {pid for app in attached for pid in listeners.pids_for(app.get("port"))}
        verified, processes, _ = ctx.managed_process_index(managed, include_pids=pids)
        running = {key for key, members in verified.items() if members}
        owned = {pid for pid in pids
                 if pid != ctx.SELF_PID and process_owned_by_current(processes.get(pid))}
        cwds = ctx.lsof_cwds(owned) if owned else {}
        running.update(app["id"] for app in attached
                       if ctx.legacy_managed_pid(app, listeners, processes, cwds))
        return running

    @staticmethod
    def _same_recovery_target(observed, current):
        if current == observed:
            return True
        # The only expected edit during an observation is the authenticated
        # Windows terminal-generation CAS, including its optional exit record.
        if (runtime_context().PLATFORM.name != "windows" or observed.get("runtimeIdentity") is None
                or current.get("runtimeIdentity") is not None
                or observed.get("attached") or docker_resource(observed)
                or elevated_favorite(observed) or scheduled_task_path(observed)):
            return False
        cleared = dict(observed, runtimeIdentity=None, lastPid=None, lastPgid=None,
                       runToken=None, attached=False, lastExit=current.get("lastExit"))
        return current == cleared

    def run_once(self):
        now = self.clock()
        active = self.console.cfg.app_snapshots(
            lambda app: app.get("keepAlive") is True
            and app.get("desiredRunning") is True
            and keep_alive_supported(app))
        due = list(self._due_checks(active, now))
        try:
            running = self._running_batch(due)
        except Exception:
            # A failed bulk query must not prevent individual checks under lock.
            LOG.debug("保活批量观察失败，逐项复验", exc_info=True)
            running = set()
        for app, entry in due:
            if self._stop.is_set():
                break
            app_id = app["id"]
            operation_lock = self.console.try_app_operation(app_id)
            if operation_lock is None:
                self._set_status(app_id, state="waiting", error=None)
                continue
            try:
                current = self.console.cfg.app_snapshot(app_id)
                if (current is None or current.get("keepAlive") is not True
                        or current.get("desiredRunning") is not True
                        or not keep_alive_supported(current)):
                    continue
                if current.get("attached") is not True:
                    self._attached_miss_identity.pop(app_id, None)
                lease = None
                if elevated_favorite(current) or scheduled_task_path(current):
                    observed, issue, lease = self._observe_granted(current)
                elif app_id in running and current == app:
                    if current.get("attached") is True:
                        self._attached_misses(current, missing=False)
                    observed, issue = "running", None
                else:
                    # Missing, replaced or uncertain identities always get a
                    # fresh per-card observation before any recovery action.
                    observed, issue = self._observe(current)
                next_observe = now + self._observe_interval(current)
                if observed == "running":
                    running_since = entry.get("runningSince")
                    if not isinstance(running_since, (int, float)):
                        running_since = now
                    attempts = int(entry.get("attempts") or 0)
                    launch_pending = entry.get("launchPending") is True
                    if now - running_since >= self.STABLE_SECONDS:
                        attempts = 0
                        launch_pending = False
                    self._set_status(
                        app_id, state="watching", attempts=attempts,
                        nextRetryAt=None, nextObserveAt=next_observe,
                        runningSince=running_since,
                        launchPending=launch_pending, error=None,
                    )
                    continue
                if observed != "stopped":
                    self._set_status(
                        app_id, state="blocked", nextRetryAt=None,
                        nextObserveAt=next_observe,
                        error=str(issue or "运行状态无法确认"),
                    )
                    continue
                running_since = entry.get("runningSince")
                if (entry.get("launchPending") is True
                        and isinstance(running_since, (int, float))
                        and now - running_since < self.STABLE_SECONDS):
                    self._record_failure(
                        app_id, entry,
                        "保活启动后在稳定窗口内退出", now,
                    )
                    continue
                observed_app = current
                current = self.console.cfg.app_snapshot(app_id)
                if (current is None or current.get("keepAlive") is not True
                        or current.get("desiredRunning") is not True
                        or not keep_alive_supported(current)):
                    continue
                if not self._same_recovery_target(observed_app, current):
                    continue
                result = self._start_app(current, lease=lease)
                if result.get("ok"):
                    self._set_status(
                        app_id, state="starting", nextRetryAt=None,
                        nextObserveAt=next_observe,
                        runningSince=now, launchPending=True, error=None,
                    )
                else:
                    self._record_failure(
                        app_id, entry, result.get("error"), now
                    )
            except PlatformScanError as exc:
                if current.get("attached") is True:
                    self._attached_misses(current, missing=False)
                self._set_status(
                    app_id, state="blocked", nextRetryAt=None,
                    nextObserveAt=now + self._observe_interval(current), error=str(exc),
                )
            except Exception as exc:
                LOG.exception("保活检查失败: %s", app_id)
                self._record_failure(app_id, entry, exc, now)
            finally:
                operation_lock.release()
        return bool(active)


def start_keep_alive_supervisor(console):
    return KeepAliveSupervisor(console).start()


def set_keep_alive(scope: CommandScope, app_id, app, expected_generation, enabled):
    ctx = runtime_context()
    if not keep_alive_supported(app):
        return failure(
            409,
            "保活只适用于长期运行的服务或程序",
            "KEEP_ALIVE_UNSUPPORTED",
        )
    if (enabled and keep_alive_requires_elevation(app)
            and not scope.require_session(elevated=True)):
        return

    def apply_fields(fields):
        def op(_data, target):
            target.update(fields)
            return {
                "ok": True,
                "keepAlive": target.get("keepAlive") is True,
                "desiredRunning": target.get("desiredRunning") is True,
            }

        if ctx.PLATFORM.name == "windows":
            status, result, _ = scope.cfg.mutate_app_if_generation(
                app_id, expected_generation, op
            )
            if status != "applied":
                return status, None
            return status, result
        result = scope.cfg.update(
            lambda current: op(current, find_app(current, app_id))
        )
        return "applied", result

    def rotate_safe_backup():
        # Config.update stores the pre-write state in .bak. Once a stop or
        # revoke path has made the current state safe, rotate that same
        # state into .bak so recovery cannot resurrect an armed intent.
        scope.cfg.update(lambda _data: False)

    current_grant = app.get("keepAliveGrant")
    if not enabled and isinstance(current_grant, dict):
        pause_status, _ = apply_fields({"desiredRunning": False})
        if pause_status != "applied":
            return cas_failure(pause_status)
        rotate_safe_backup()
        revoke = ctx.PLATFORM.keep_alive_grant_revoke(
            current_grant["grantId"], app_id,
            current_grant["bindingDigest"],
        )
        if not revoke.get("ok"):
            scope.wake_keep_alive()
            return CommandResult({
                "ok": False,
                "error": revoke.get("error") or "保活授权撤销失败，已暂停重试",
                "code": revoke.get("code") or "KEEP_ALIVE_REVOKE_FAILED",
            }, 409)
        status, result = apply_fields({
            "keepAlive": False,
            "desiredRunning": False,
            "keepAliveGrant": None,
        })
        if status != "applied":
            return cas_failure(status)
        rotate_safe_backup()
    elif enabled and keep_alive_grant_required(app):
        if isinstance(current_grant, dict):
            stale_revoke = ctx.PLATFORM.keep_alive_grant_revoke(
                current_grant["grantId"], app_id,
                current_grant["bindingDigest"],
            )
            if not stale_revoke.get("ok"):
                return CommandResult({
                    "ok": False,
                    "error": stale_revoke.get("error")
                             or "旧保活授权仍待撤销",
                    "code": stale_revoke.get("code")
                            or "KEEP_ALIVE_REVOKE_FAILED",
                }, 409)
        request = keep_alive_grant_request(app)
        issued = ctx.PLATFORM.keep_alive_grant_issue(request)
        if not issued.get("ok"):
            return CommandResult({
                "ok": False,
                "error": issued.get("error") or "无法签发精确保活授权",
                "code": issued.get("code") or "KEEP_ALIVE_GRANT_FAILED",
            }, 409)
        grant_id = issued.get("grantId")
        digest = issued.get("resourceDigest")
        grant_kind = request.get("kind") if isinstance(request, dict) else None
        if (not isinstance(grant_id, str) or not 16 <= len(grant_id) <= 128
                or not isinstance(digest, str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                or grant_kind not in {"elevatedProgram", "scheduledService"}):
            return failure(500, "Broker 返回了无效的保活授权")
        metadata = {
            "version": 1,
            "grantId": grant_id,
            "kind": grant_kind,
            "bindingDigest": digest,
            "configDigest": keep_alive_config_digest(app),
        }
        try:
            status, result = apply_fields({
                "keepAlive": True,
                "desiredRunning": True,
                "keepAliveGrant": metadata,
            })
        except Exception:
            ctx.PLATFORM.keep_alive_grant_revoke(
                grant_id, app_id, digest
            )
            raise
        if status != "applied":
            ctx.PLATFORM.keep_alive_grant_revoke(
                grant_id, app_id, digest
            )
            return cas_failure(status)
        # Persist the grant handle in both main and backup before the
        # Broker can activate it; recovery must retain a revoke handle.
        rotate_safe_backup()
        activated = ctx.PLATFORM.keep_alive_grant_activate(
            grant_id, app_id, digest
        )
        if not activated.get("ok"):
            apply_fields({
                "keepAlive": False,
                "desiredRunning": False,
                "keepAliveGrant": metadata,
            })
            # Ensure .bak is paused too before a possibly ambiguous revoke.
            scope.cfg.update(lambda _data: False)
            revoke_after_failure = ctx.PLATFORM.keep_alive_grant_revoke(
                grant_id, app_id, digest
            )
            if revoke_after_failure.get("ok"):
                cleared_status, _ = apply_fields({"keepAliveGrant": None})
                if cleared_status == "applied":
                    rotate_safe_backup()
            return CommandResult({
                "ok": False,
                "error": activated.get("error") or "保活授权激活失败",
                "code": activated.get("code") or "KEEP_ALIVE_ACTIVATE_FAILED",
            }, 409)
    else:
        status, result = apply_fields({
            "keepAlive": enabled,
            "desiredRunning": enabled,
            "keepAliveGrant": None if not enabled else app.get("keepAliveGrant"),
        })
        if status != "applied":
            return cas_failure(status)
        if not enabled:
            rotate_safe_backup()
    scope.wake_keep_alive()
    return CommandResult(result)
