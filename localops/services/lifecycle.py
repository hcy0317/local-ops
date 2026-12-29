import ntpath
import os
import re
import signal
import threading
import uuid

from localops.command_spec import (
    CommandSpecError, normalize_command_spec, prepared_invocation,
)
from localops.config_schema import ConfigSchemaError, find_app
from localops.platform.contracts import LaunchRequest, PlatformScanError, RuntimeIdentity
from localops.runtime_context import runtime_context
from localops.runtime_paths import _ensure_private_dir
from localops.services.log_service import record_app_action, rotate_log_file
from localops.services.state_service import elevated_task_last_exit
from localops.settings import APP_STOP_TIMEOUT_SEC, LOG
from localops.state_observations import match_program, valid_creation_time
from localops.telemetry.identity import (
    _LIFECYCLE_ERROR_MESSAGES, _program_spec, _windows_inspection_matches,
    classify_task_exit, docker_resource, elevated_task, lifecycle_error,
    public_runtime_identity, runtime_generation, scheduled_task_path,
)
from localops.telemetry.process_index import (
    HOME_DIR, process_owned_by_current, process_uid,
)
from localops.telemetry.snapshot_caches import _observe_program_processes


MANUAL_STOP_LOCK = threading.RLock()
MANUAL_STOP_TOKENS = set()


# One terminal generation clear is a single transaction: config CAS, runtime
# record release, and any identity restore must not race state reconciliation.
# A global lock keeps this uncommon path simple and also serializes recovery
# scans with release I/O; normal process inspection and lifecycle control do
# not take it.
_WINDOWS_RELEASE_LOCK = threading.RLock()
_WINDOWS_PENDING_RELEASES = {}


def normalize_expected_processes(value):
    if not isinstance(value, list) or not value:
        return None
    normalized = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"pid", "createTime"}:
            return None
        pid = item.get("pid")
        created = item.get("createTime")
        if (not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0
                or not valid_creation_time(created)):
            return None
        normalized.append({"pid": pid, "createTime": float(created)})
    normalized.sort(key=lambda item: item["pid"])
    return normalized


def stop_elevated_program_app(platform, app, expected_processes, *, force=False):
    if force:
        return {
            "ok": False,
            "error": "管理员程序停止不支持强制模式",
            "code": "PROGRAM_FORCE_UNSUPPORTED",
        }
    # Control never consumes the display cache or its executable-name shortcut.
    try:
        command_spec = _program_spec(app)
        if command_spec is None:
            raise CommandSpecError("invalid executable")
        executable = command_spec["executable"]
        observation = _observe_program_processes(
            platform, platform.processes_matching_keywords, [app],
            [ntpath.basename(executable)], platform.elevation_broker_status())
    except (CommandSpecError, OSError, PlatformScanError):
        observation = None
    if observation is None or observation.failed_for(app["id"]):
        return {
            "ok": False, "error": "程序进程身份无法验证，不能安全停止",
            "code": "PROGRAM_STOP_UNVERIFIED",
        }
    process_snapshot = observation.processes
    matches = match_program(command_spec, process_snapshot, process_owned_by_current)
    observed = matches.identities
    if observed != expected_processes:
        return {
            "ok": False,
            "error": "程序进程已变化，请刷新状态后重试",
            "code": "PROGRAM_OBSERVATION_MISMATCH",
        }
    if not matches.verified:
        return {
            "ok": False,
            "error": "程序进程身份无法验证，不能安全停止",
            "code": "PROGRAM_STOP_UNVERIFIED",
        }
    identities = []
    for process in observed:
        actual_executable = (process_snapshot.get(process["pid"]) or {}).get(
            "comm"
        )
        identities.append({
            "pid": process["pid"],
            "createTime": process["createTime"],
            "executable": actual_executable or executable,
        })
    result = platform.stop_elevated(executable, identities)
    if not result.ok:
        payload = {
            "ok": False,
            "error": result.error or "程序停止失败",
            "code": result.code or "BROKER_STOP_FAILED",
        }
        record_app_action(app, "管理员程序停止", payload)
        return payload
    payload = {"ok": True, "status": "stopped"}
    record_app_action(
        app, "管理员程序强制停止" if force else "管理员程序停止", payload
    )
    return payload


def kill_process(pid, force):
    """End one external current-user process through the platform boundary."""
    result = runtime_context().PLATFORM.stop_external_process(int(pid), bool(force))
    return result.ok, result.error


def stop_pid_tree(pid, sig=signal.SIGTERM):
    """向受控进程组发信号；返回 (ok, error)。

    ProcessLookupError means the target completed between validation and the
    signal and is therefore an idempotent success. Permission and other OS
    failures must never be swallowed: callers use them to retain management
    identity instead of creating an orphan process.
    """
    ctx = runtime_context()
    identity = RuntimeIdentity(
        ctx.PLATFORM.name,
        "group",
        int(pid),
        ctx.SELF_PRINCIPAL.identifier,
    )
    result = ctx.PLATFORM.stop_managed(
        identity, force=sig == getattr(signal, "SIGKILL", None)
    )
    return result.ok, result.error


def start_app(app):
    """返回 (ok, error, proc|None, pgid|None, token|None)。"""
    ctx = runtime_context()
    _ensure_private_dir(ctx.LOGS_DIR)
    log_path = os.path.join(ctx.LOGS_DIR, "%s.log" % app["id"])
    rotate_log_file(log_path)
    cwd = app.get("cwd") or os.path.expanduser("~")
    result = ctx.PLATFORM.launch(LaunchRequest(
        app_id=app["id"],
        command=app["command"],
        cwd=cwd,
        log_path=log_path,
    ))
    return (result.ok, result.error, result.process, result.group_id,
            result.token)


def _windows_lifecycle_result(ok, *, code=None, pid=None,
                              generation_id=None, status=None):
    result = {"ok": bool(ok)}
    if code:
        error = lifecycle_error(code)
        result.update({"code": error["code"], "error": error["message"]})
    if pid is not None:
        result["pid"] = pid
    if generation_id is not None:
        result["generationId"] = generation_id
    if status is not None:
        result["lifecycleStatus"] = status
    return result


def _windows_terminal_last_exit(app, inspection, *, manually_stopped=False):
    """Map authenticated terminal receipt metadata to bounded product state."""
    ctx = runtime_context()
    if manually_stopped:
        if (app.get("kind") or "service") != "task":
            return None
        return {"status": "stopped", "code": None, "at": int(ctx.time.time())}
    if not hasattr(inspection, "exit_code"):
        return None
    exit_code = getattr(inspection, "exit_code", None)
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        exit_code = None
    updated_at = getattr(inspection, "updated_at", None)
    if isinstance(updated_at, bool) or not isinstance(updated_at, (int, float)):
        ended_at = int(ctx.time.time())
    else:
        ended_at = int(updated_at / 1000 if updated_at > 10_000_000_000
                       else updated_at)
    value = {"code": exit_code, "at": ended_at}
    if (app.get("kind") or "service") == "task":
        value["status"] = (
            classify_task_exit(exit_code)
            if exit_code is not None else "failed"
        )
    return value


def _defer_windows_release(identity):
    release_key = (str(identity.app_id), str(identity.generation_id))
    with _WINDOWS_RELEASE_LOCK:
        previous = _WINDOWS_PENDING_RELEASES.get(release_key) or {"attempts": 0}
        attempts = int(previous["attempts"]) + 1
        _WINDOWS_PENDING_RELEASES[release_key] = {
            "attempts": attempts,
            "nextAttempt": runtime_context().time.monotonic() + min(60.0, 2.0 ** min(attempts, 6)),
            "identity": identity,
        }


def _release_windows_runtime_records(identity):
    ctx = runtime_context()
    release_key = (str(identity.app_id), str(identity.generation_id))
    with _WINDOWS_RELEASE_LOCK:
        try:
            release_managed = getattr(ctx.PLATFORM, "release_managed", None)
            released = (
                release_managed(identity) if release_managed is not None else None
            )
        except Exception:
            LOG.exception(
                "Windows runtime record cleanup failed: %s generation %s",
                release_key[0], release_key[1],
            )
            released = None
        if released is not None and bool(getattr(released, "ok", False)):
            _WINDOWS_PENDING_RELEASES.pop(release_key, None)
            return True
        ctx._defer_windows_release(identity)
        LOG.warning(
            "Windows runtime record cleanup deferred for app %s generation %s",
            release_key[0], release_key[1],
        )
        return False


def _abort_unpersisted_windows_runtime(identity):
    """Abort and release only a generation proven absent from config."""
    ctx = runtime_context()
    try:
        aborted = ctx.PLATFORM.abort_managed(identity)
    except Exception:
        LOG.exception("Windows prepared Job abort failed: %s", identity.app_id)
        ctx._defer_windows_release(identity)
        return False
    if not bool(getattr(aborted, "ok", False)):
        ctx._defer_windows_release(identity)
        return False
    return _release_windows_runtime_records(identity)


def _persist_windows_cleanup_identity(cfg, app_id, identity):
    """Retain an ambiguous generation so restart reconciliation can finish it."""
    try:
        public = public_runtime_identity(identity, app_id)
    except (ConfigSchemaError, TypeError, ValueError):
        return False

    def persist(_data, target):
        target["runtimeIdentity"] = public
        target["lastPid"] = None
        target["lastPgid"] = None
        target["runToken"] = None
        target["attached"] = False
        return True

    try:
        status, saved, _ = cfg.mutate_app_if_generation(
            app_id, None, persist
        )
    except OSError:
        return False
    return status == "applied" and bool(saved)


def _abort_or_retain_windows_runtime(cfg, app_id, identity):
    """Clean an unpublished generation or durably retain its exact identity."""
    with _WINDOWS_RELEASE_LOCK:
        if _abort_unpersisted_windows_runtime(identity):
            return True
        return _persist_windows_cleanup_identity(cfg, app_id, identity)


def _clear_windows_generation(cfg, app, inspection, *, manually_stopped=False):
    ctx = runtime_context()
    generation_id = runtime_generation(app)
    try:
        identity = ctx.native_runtime_identity(app)
    except (ConfigSchemaError, TypeError, ValueError):
        return False, "invalid"
    if identity is None:
        return False, "invalid"
    release_key = (str(identity.app_id), str(identity.generation_id))
    with _WINDOWS_RELEASE_LOCK:
        pending = _WINDOWS_PENDING_RELEASES.get(release_key)
        if pending is not None and ctx.time.monotonic() < pending["nextAttempt"]:
            return False, "cleanup_pending"
        last_exit = _windows_terminal_last_exit(
            app, inspection, manually_stopped=manually_stopped
        )

        def op(_data, target):
            target["runtimeIdentity"] = None
            target["lastPid"] = None
            target["lastPgid"] = None
            target["runToken"] = None
            target["attached"] = False
            if last_exit is not None:
                target["lastExit"] = last_exit
            return True

        try:
            status, cleared, _ = cfg.mutate_app_if_generation(
                app["id"], generation_id, op
            )
        except OSError:
            return False, "failed"
        if status != "applied" or not cleared:
            return False, status

        if _release_windows_runtime_records(identity):
            return True, status

        # Keep the terminal identity when possible so a later state reconciliation
        # can authenticate the same receipt and retry exact-generation cleanup.
        public = public_runtime_identity(identity, app["id"])

        def restore(_data, target):
            target["runtimeIdentity"] = public
            return True

        try:
            restore_status, restored, _ = cfg.mutate_app_if_generation(
                app["id"], None, restore
            )
        except OSError:
            restore_status, restored = "failed", False
        return False, (
            "cleanup_pending"
            if restore_status == "applied" and restored else "cleanup_failed"
        )


def _retry_windows_pending_releases(cfg):
    """Retry exact terminal cleanup, including records recovered after restart."""
    ctx = runtime_context()
    if ctx.PLATFORM.name != "windows":
        return
    with _WINDOWS_RELEASE_LOCK:
        try:
            recover = getattr(ctx.PLATFORM, "recover_managed_cleanups", None)
            recovered = recover() if recover is not None else ()
        except Exception:
            LOG.exception("Windows terminal cleanup recovery failed")
            recovered = ()
        if not recovered and not _WINDOWS_PENDING_RELEASES:
            return
        persisted = {
            (str(app.get("id")), str(runtime_generation(app)))
            for app in cfg.app_snapshots(lambda app: runtime_generation(app) is not None)
        }
        for identity in recovered:
            key = (str(identity.app_id), str(identity.generation_id))
            if key in persisted:
                continue
            _WINDOWS_PENDING_RELEASES.setdefault(key, {
                "attempts": 0,
                "nextAttempt": 0.0,
                "identity": identity,
            })
        now = ctx.time.monotonic()
        due = [
            (key, value["identity"])
            for key, value in _WINDOWS_PENDING_RELEASES.items()
            if key not in persisted and now >= value["nextAttempt"]
        ]
        for key, identity in due:
            current = _WINDOWS_PENDING_RELEASES.get(key)
            if current is None:
                continue
            current_app = cfg.app_snapshot(key[0])
            if current_app is not None and runtime_generation(current_app) == key[1]:
                # The identity was restored after an earlier release failure.
                # Its authenticated terminal reconciliation owns the next CAS.
                continue
            _release_windows_runtime_records(identity)


def _inspect_windows_terminal(identity):
    """Return a verified terminal inspection, or None without guessing."""
    try:
        inspection = runtime_context().PLATFORM.inspect_managed(identity)
    except Exception:
        LOG.exception("Windows runtime reconciliation failed: %s", identity.app_id)
        return None
    return _verified_windows_terminal(identity, inspection)


def _verified_windows_terminal(identity, inspection):
    members = tuple(getattr(inspection, "members", ()) or ())
    status = getattr(inspection, "status", None)
    if (not bool(getattr(inspection, "running", False))
            and not members and status in ("exited", "failed")
            and _windows_inspection_matches(identity, inspection)):
        return inspection
    return None


def start_windows_app(cfg, app):
    """Prepare, persist, activate, and verify one new Windows Job generation."""
    ctx = runtime_context()
    def launch_result(ok, **values):
        payload = _windows_lifecycle_result(ok, **values)
        record_app_action(app, "Windows 受管应用启动", payload)
        return payload

    if not bool(cfg.health_info().get("writable")):
        return launch_result(False, code="LAUNCH_COMMIT_FAILED")
    generation_id = str(uuid.uuid4())
    _ensure_private_dir(ctx.LOGS_DIR)
    log_path = os.path.join(ctx.LOGS_DIR, "%s.log" % app["id"])
    rotate_log_file(log_path)
    cwd = app.get("cwd") or os.path.expanduser("~")
    try:
        command_spec = normalize_command_spec(app.get("commandSpec"))
        # Revalidate the native boundary before the runner creates any process.
        prepared_invocation(command_spec)
        prepared = ctx.PLATFORM.launch(LaunchRequest(
            app_id=app["id"],
            command=app["command"],
            cwd=cwd,
            log_path=log_path,
            command_spec=command_spec,
            generation_id=generation_id,
        ))
    except Exception:
        LOG.exception("Windows managed launch preparation failed: %s", app["id"])
        return launch_result(
            False, code="LAUNCH_PREPARE_FAILED"
        )
    identity = getattr(prepared, "runtime_identity", None)
    if not getattr(prepared, "ok", False) or identity is None:
        if identity is not None:
            _abort_or_retain_windows_runtime(cfg, app["id"], identity)
        return launch_result(False, code=(
            prepared.code
            if getattr(prepared, "code", None) in _LIFECYCLE_ERROR_MESSAGES
            else "LAUNCH_PREPARE_FAILED"
        ))
    try:
        public = public_runtime_identity(identity, app["id"])
        if (public["generationId"] != generation_id
                or getattr(prepared, "status", None) != "prepared"):
            raise ConfigSchemaError("runner did not prepare the requested generation")
    except (ConfigSchemaError, TypeError, ValueError):
        _abort_or_retain_windows_runtime(cfg, app["id"], identity)
        return launch_result(False, code="LAUNCH_PREPARE_FAILED")

    def persist(_data, target):
        target["runtimeIdentity"] = public
        target["lastPid"] = None
        target["lastPgid"] = None
        target["runToken"] = None
        target["attached"] = False
        if (target.get("kind") or "service") != "task":
            target["lastExit"] = None
        return True

    try:
        commit_status, saved, _ = cfg.mutate_app_if_generation(
            app["id"], None, persist
        )
    except Exception:
        commit_status, saved = "failed", False
    config_writable = bool(cfg.health_info().get("writable"))
    if commit_status != "applied" or not saved or not config_writable:
        current = cfg.app_snapshot(app["id"])
        identity_was_persisted = (
            current is not None
            and runtime_generation(current) == generation_id
        )
        if identity_was_persisted:
            try:
                ctx.PLATFORM.abort_managed(identity)
            except Exception:
                LOG.exception("Windows launch rollback failed: %s", app["id"])
        else:
            _abort_or_retain_windows_runtime(cfg, app["id"], identity)
        return launch_result(False, code="LAUNCH_COMMIT_FAILED")

    try:
        activation = ctx.PLATFORM.activate_managed(identity)
    except Exception:
        LOG.exception("Windows managed activation response failed: %s", app["id"])
        activation = None
    try:
        inspection = ctx.PLATFORM.inspect_managed(identity)
    except Exception:
        inspection = None
    if inspection is not None and _windows_inspection_matches(identity, inspection):
        members = tuple(getattr(inspection, "members", ()) or ())
        inspection_status = getattr(inspection, "status", None)
        if (bool(getattr(inspection, "running", False))
                and members and inspection_status == "running"):
            return launch_result(
                True,
                pid=(getattr(activation, "process_id", None)
                     or identity.root_pid),
                generation_id=generation_id,
                status="running",
            )
        if (not bool(getattr(inspection, "running", False))
                and not members and inspection_status in ("exited", "failed")):
            current = cfg.app_snapshot(app["id"])
            cleared = False
            clear_status = "not_found"
            if current is not None:
                cleared, clear_status = ctx._clear_windows_generation(
                    cfg, current, inspection
                )
            if ((app.get("kind") or "service") == "task"
                    and inspection_status == "exited" and cleared):
                return launch_result(
                    True,
                    pid=identity.root_pid,
                    generation_id=generation_id,
                    status="stopped",
                )
            if clear_status == "mismatch":
                return launch_result(
                    False, code="GENERATION_MISMATCH"
                )
    # Resume may have reached the runner even when its response was lost. Keep
    # the persisted identity so a later authenticated inspect can reconcile it.
    return launch_result(False, code="LAUNCH_ACTIVATE_FAILED")


def start_scheduled_task_app(platform, app):
    path = scheduled_task_path(app)
    if not path:
        return {
            "ok": False,
            "error": "应用没有关联 Windows 计划任务",
            "code": "SCHEDULED_TASK_NOT_CONFIGURED",
        }
    result = platform.run_scheduled_task(path)
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "taskPath": getattr(result, "task_path", path) or path,
        "runtimeSource": "windowsTaskScheduler",
    }
    if not payload["ok"]:
        payload["error"] = (
            getattr(result, "error", None) or "Windows 计划任务启动失败"
        )
        payload["code"] = (
            getattr(result, "code", None) or "SCHEDULED_TASK_RUN_FAILED"
        )
    record_app_action(app, "Windows 计划任务启动", payload)
    return payload


def stop_scheduled_task_app(platform, app):
    path = scheduled_task_path(app)
    if not path:
        return {
            "ok": False,
            "error": "应用没有关联 Windows 计划任务",
            "code": "SCHEDULED_TASK_NOT_CONFIGURED",
        }
    result = platform.stop_scheduled_task(path)
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "taskPath": getattr(result, "task_path", path) or path,
        "runtimeSource": "windowsTaskScheduler",
    }
    if not payload["ok"]:
        payload["error"] = (
            getattr(result, "error", None) or "Windows 计划任务停止失败"
        )
        payload["code"] = (
            getattr(result, "code", None) or "SCHEDULED_TASK_STOP_FAILED"
        )
    record_app_action(app, "Windows 计划任务停止", payload)
    return payload


def set_scheduled_task_enabled_app(platform, app, enabled):
    path = scheduled_task_path(app)
    if not path:
        return {
            "ok": False,
            "error": "应用没有关联 Windows 计划任务",
            "code": "SCHEDULED_TASK_NOT_CONFIGURED",
        }
    result = platform.set_scheduled_task_enabled(path, enabled)
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "taskPath": getattr(result, "task_path", path) or path,
        "enabled": enabled,
        "runtimeSource": "windowsTaskScheduler",
    }
    if not payload["ok"]:
        payload["error"] = (
            getattr(result, "error", None) or "Windows 计划任务状态修改失败"
        )
        payload["code"] = (
            getattr(result, "code", None) or "SCHEDULED_TASK_TOGGLE_FAILED"
        )
    record_app_action(
        app, "Windows 计划任务%s" % ("启用" if enabled else "禁用"), payload
    )
    return payload


def set_scheduled_task_history_app(platform, app, enabled):
    result = platform.set_scheduled_task_history_enabled(enabled)
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "enabled": bool(getattr(result, "enabled", False)),
        "runtimeSource": "windowsTaskScheduler",
    }
    if not payload["ok"]:
        payload["error"] = (
            getattr(result, "error", None) or "计划任务历史记录修改失败"
        )
        payload["code"] = (
            getattr(result, "code", None)
            or "SCHEDULED_TASK_HISTORY_UPDATE_FAILED"
        )
    record_app_action(
        app, "计划任务历史记录%s" % ("启用" if enabled else "禁用"), payload
    )
    return payload


def control_docker_app(controller, app, start):
    resource = docker_resource(app)
    if not resource:
        return {
            "ok": False, "error": "应用没有关联 Docker 资源",
            "code": "DOCKER_RESOURCE_NOT_CONFIGURED",
        }
    result = controller.start(resource) if start else controller.stop(resource)
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "runtimeSource": (
            "dockerContainer" if resource.get("kind") == "container"
            else "dockerCompose"
        ),
    }
    if not payload["ok"]:
        payload["error"] = getattr(result, "error", None) or "Docker 操作失败"
        payload["code"] = getattr(result, "code", None) or "DOCKER_CONTROL_FAILED"
    record_app_action(app, "Docker %s" % ("启动" if start else "停止"), payload)
    return payload


def launch_elevated_program_app(platform, app):
    result = platform.launch_elevated(
        app.get("commandSpec"), app.get("cwd")
    )
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "pid": getattr(result, "process_id", None),
        "runtimeSource": "windowsElevationBroker",
    }
    if not payload["ok"]:
        payload["error"] = getattr(result, "error", None) or "管理员程序启动失败"
        payload["code"] = getattr(result, "code", None) or "ELEVATED_LAUNCH_FAILED"
    record_app_action(app, "管理员程序启动", payload)
    return payload


def launch_elevated_task_app(platform, app):
    result = platform.launch_elevated_task(
        app["id"], app.get("commandSpec"), app.get("cwd") or HOME_DIR
    )
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "pid": getattr(result, "process_id", None),
        "runtimeSource": "windowsElevationBrokerTask",
    }
    if not payload["ok"]:
        payload["error"] = (
            getattr(result, "error", None) or "管理员批处理启动失败"
        )
        payload["code"] = (
            getattr(result, "code", None)
            or "BROKER_ELEVATED_TASK_LAUNCH_FAILED"
        )
    record_app_action(app, "管理员批处理启动", payload)
    return payload


def stop_elevated_task_app(platform, app):
    result = platform.stop_elevated_task(app["id"])
    payload = {
        "ok": bool(getattr(result, "ok", False)),
        "runtimeSource": "windowsElevationBrokerTask",
    }
    if not payload["ok"]:
        payload["error"] = (
            getattr(result, "error", None) or "管理员批处理中止失败"
        )
        payload["code"] = (
            getattr(result, "code", None)
            or "BROKER_ELEVATED_TASK_STOP_FAILED"
        )
    record_app_action(app, "管理员批处理中止", payload)
    return payload


def stop_windows_app(
        cfg, app, *, force=False, timeout=APP_STOP_TIMEOUT_SEC,
        initial_inspection=None):
    """Stop only the authenticated Job and clear only the same generation."""
    ctx = runtime_context()
    try:
        identity = ctx.native_runtime_identity(app)
    except (ConfigSchemaError, TypeError, ValueError):
        return _windows_lifecycle_result(False, code="RUNTIME_IDENTITY_INVALID")
    if identity is None:
        return _windows_lifecycle_result(False, code="GENERATION_MISMATCH")
    before = initial_inspection
    if before is None:
        try:
            before = ctx.PLATFORM.inspect_managed(identity)
        except Exception:
            before = None
    if before is not None and _windows_inspection_matches(identity, before):
        before_members = tuple(getattr(before, "members", ()) or ())
        before_status = getattr(before, "status", None)
        if (not bool(getattr(before, "running", False))
                and not before_members and before_status in ("exited", "failed")):
            cleared, cas_status = ctx._clear_windows_generation(
                cfg, app, before, manually_stopped=True
            )
            if cleared:
                return _windows_lifecycle_result(
                    True,
                    generation_id=identity.generation_id,
                    status="stopped",
                )
            return _windows_lifecycle_result(
                False,
                code=("GENERATION_MISMATCH" if cas_status == "mismatch"
                      else "RUNTIME_CONTROL_FAILED"),
            )
        controllable_statuses = (
            ("running", "stopping") if force else ("running",)
        )
        if not (bool(getattr(before, "running", False))
                and before_members and before_status in controllable_statuses):
            return _windows_lifecycle_result(
                False, code="RUNTIME_IDENTITY_UNVERIFIED"
            )
    else:
        return _windows_lifecycle_result(
            False, code="RUNTIME_IDENTITY_UNVERIFIED"
        )
    try:
        result = ctx.PLATFORM.stop_managed(
            identity, force=bool(force), timeout=float(timeout)
        )
    except Exception:
        LOG.exception("Windows managed stop failed: %s", app["id"])
        result = None
    terminal = _inspect_windows_terminal(identity)
    if terminal is not None:
        cleared, cas_status = ctx._clear_windows_generation(
            cfg, app, terminal, manually_stopped=True
        )
        if cleared:
            return _windows_lifecycle_result(
                True,
                generation_id=identity.generation_id,
                status="stopped",
            )
        return _windows_lifecycle_result(
            False,
            code=("GENERATION_MISMATCH" if cas_status == "mismatch"
                  else "RUNTIME_CONTROL_FAILED"),
        )
    code = getattr(result, "code", None)
    if (code == "STOP_TIMEOUT"
            or bool(getattr(result, "still_running", False))
            or getattr(result, "status", None) in ("running", "stopping")):
        return _windows_lifecycle_result(False, code="STOP_TIMEOUT")
    if code in _LIFECYCLE_ERROR_MESSAGES:
        return _windows_lifecycle_result(False, code=code)
    return _windows_lifecycle_result(False, code="RUNTIME_CONTROL_FAILED")


def reconcile_windows_terminal_runtimes(cfg):
    """Clear only authenticated terminal receipts for the exact persisted generation."""
    ctx = runtime_context()
    if ctx.PLATFORM.name != "windows":
        return
    _retry_windows_pending_releases(cfg)
    for app in cfg.app_snapshots(lambda row: row.get("runtimeIdentity") is not None):
        try:
            identity = ctx.native_runtime_identity(app)
        except (ConfigSchemaError, TypeError, ValueError):
            continue
        terminal = _inspect_windows_terminal(identity)
        if terminal is not None:
            ctx._clear_windows_generation(cfg, app, terminal)


def start_windows_runtime_reconciler(cfg, interval=30.0):
    """Run authenticated terminal cleanup without delaying HTTP state reads."""
    ctx = runtime_context()
    stop = threading.Event()
    if ctx.PLATFORM.name != "windows":
        return stop

    def _reconcile_loop():
        while not stop.is_set():
            try:
                ctx.reconcile_windows_terminal_runtimes(cfg)
            except Exception:
                LOG.exception("Windows runtime background reconciliation failed")
            stop.wait(max(1.0, float(interval)))

    threading.Thread(
        target=_reconcile_loop,
        name="windows-runtime-reconciler",
        daemon=True,
    ).start()
    return stop


def reconcile_elevated_task_results(cfg):
    ctx = runtime_context()
    if ctx.PLATFORM.name != "windows":
        return
    for app in cfg.app_snapshots(elevated_task):
        result = ctx.PLATFORM.query_elevated_task(app["id"])
        last_exit = elevated_task_last_exit(app, result)
        if (not isinstance(last_exit, dict)
                or last_exit == app.get("lastExit")):
            continue

        def op(data, app_id=app["id"], expected=last_exit):
            target = find_app(data, app_id)
            if target is None or not elevated_task(target):
                return False
            target["lastExit"] = expected
            return True

        if cfg.update(op):
            record_app_action(app, "管理员批处理完成", {
                "ok": last_exit.get("status") == "succeeded",
                "status": last_exit.get("status"),
                "code": last_exit.get("code"),
                "durationSec": last_exit.get("durationSec"),
            })
            ctx.invalidate_state_cache()


def start_elevated_task_reconciler(cfg, interval=2.0):
    stop = threading.Event()
    if runtime_context().PLATFORM.name != "windows":
        return stop

    def _reconcile_loop():
        while not stop.is_set():
            try:
                reconcile_elevated_task_results(cfg)
            except Exception:
                LOG.exception("Elevated task background reconciliation failed")
            stop.wait(max(1.0, float(interval)))

    threading.Thread(
        target=_reconcile_loop,
        name="elevated-task-reconciler",
        daemon=True,
    ).start()
    return stop


def startup_failure_message(app_id, code):
    """从日志末尾提取一行可直接显示给用户的启动错误。"""
    text = runtime_context().read_log_tail(app_id, 30)
    for line in reversed(text.splitlines()):
        line = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line).strip()
        if line and not line.startswith("====="):
            if len(line) > 180:
                line = line[:179] + "…"
            return "启动命令立即退出（exit %s）：%s" % (code, line)
    return "启动命令立即退出（exit %s），请查看日志" % code


def watch_app_exit(cfg, app_id, proc, token, started_at=None):
    """后台线程等子进程退出：若期间未被手动 stop/重启（lastPid 仍指向它），
    记录 lastExit（退出码、结束时间和运行耗时）。保留 lastPid 作为进程组锚点——
    脚本可能把服务放后台后退出，后续的运行判定/停止都靠 pgid 找到存活成员。"""
    ctx = runtime_context()
    started_at = ctx.time.time() if started_at is None else started_at

    def _wait():
        code = proc.wait()
        ended_at = ctx.time.time()
        duration = round(max(0.0, ended_at - started_at), 3)

        with MANUAL_STOP_LOCK:
            manually_stopped = (app_id, token) in MANUAL_STOP_TOKENS

        def op(c):
            target = find_app(c, app_id)
            if (not manually_stopped and target
                    and target.get("lastPid") == proc.pid
                    and target.get("runToken") == token):
                last_exit = {
                    "code": code,
                    "at": int(ended_at),
                    "startedAt": int(started_at * 1000),
                    "durationSec": duration,
                }
                if (target.get("kind") or "service") == "task":
                    last_exit["status"] = classify_task_exit(code)
                target["lastExit"] = last_exit
        cfg.update(op)
        rotate_log_file(os.path.join(ctx.LOGS_DIR, "%s.log" % app_id))
    thread = threading.Thread(target=_wait, daemon=True)
    thread.start()
    return thread


def persist_started_app(cfg, app_id, proc, pgid, token):
    """保存新的受控身份并启动退出监视线程。"""
    ctx = runtime_context()
    started_at = ctx.time.time()

    def op(c):
        target = find_app(c, app_id)
        if target:
            target["lastPid"] = proc.pid
            target["lastPgid"] = pgid
            target["runToken"] = token
            target["attached"] = False
            # 批处理任务运行时先保留上一次结果；自然退出或手动停止后再原子覆盖。
            if (target.get("kind") or "service") != "task":
                target["lastExit"] = None
            return True
        return False
    saved = cfg.update(op)
    if saved:
        ctx.watch_app_exit(cfg, app_id, proc, token, started_at)
    return saved


def clear_app_runtime(cfg, app_id, expected_token=None, last_exit=None):
    """清除受控身份；可用 token 防竞态，并可原子写入本次退出结果。"""
    def op(c):
        target = find_app(c, app_id)
        if not target:
            return False
        if expected_token is not None and target.get("runToken") != expected_token:
            return False
        target["lastPid"] = None
        target["lastPgid"] = None
        target["runToken"] = None
        target["attached"] = False
        if last_exit is not None:
            target["lastExit"] = last_exit
        return True
    return cfg.update(op)


def stop_app_for_update(cfg, app, timeout=5.0):
    """为修改运行参数安全停止应用；返回 (ok, error, stopped)。"""
    ctx = runtime_context()
    if not ctx.app_alive_sign(app):
        return True, None, False
    ok, error = ctx.stop_app_and_clear(cfg, app, timeout)
    return ok, error, bool(ok)


def _current_user_group_members(pgid):
    """Return live current-user members of a previously verified group.

    Once SIGTERM is sent the token-bearing controller may exit before a child
    that ignores SIGTERM.  Requiring the marker again would incorrectly report
    success, so the wait phase follows the already-verified PGID until empty.
    """
    ctx = runtime_context()
    members = ctx.pgid_members_map().get(pgid, [])
    if not members:
        return []
    snap = ctx.ps_snapshot(members, with_uid=True)
    return sorted(pid for pid in members
                  if process_owned_by_current(snap.get(pid)))


def resolve_app_stop_target(app, listeners=None):
    """Resolve and validate a stop target before any signal is sent."""
    ctx = runtime_context()
    current = ctx.managed_pids(app)
    if current:
        pgid = app.get("lastPgid") or app.get("lastPid")
        if isinstance(pgid, int) and pgid > 0:
            return {"kind": "group", "id": pgid, "members": list(current)}, None
        return None, "受控进程组信息无效"
    legacy_pid = ctx.legacy_managed_pid(app, listeners)
    if legacy_pid:
        if app.get("attached"):
            pgid = ctx.PLATFORM.process_group_id(legacy_pid)
            own_group = ctx.PLATFORM.current_process_group_id()
            if isinstance(pgid, int) and pgid > 0 and pgid != own_group:
                members = _current_user_group_members(pgid)
                member_cwds = ctx.lsof_cwds(members)
                expected_cwd = app.get("cwd")
                try:
                    safe_group = bool(members and expected_cwd) and all(
                        member_cwds.get(pid)
                        and os.path.realpath(member_cwds[pid])
                        == os.path.realpath(expected_cwd)
                        for pid in members
                    )
                except OSError:
                    safe_group = False
                if safe_group:
                    return {
                        "kind": "group",
                        "id": pgid,
                        "members": list(members),
                    }, None
        return {"kind": "pid", "id": legacy_pid, "members": [legacy_pid]}, None
    return None, "无法确认受控进程，未执行停止"


def signal_app_stop(target, sig=signal.SIGTERM):
    """Signal a target returned by resolve_app_stop_target."""
    ctx = runtime_context()
    identity = RuntimeIdentity(
        ctx.PLATFORM.name,
        target["kind"],
        target["id"],
        ctx.SELF_PRINCIPAL.identifier,
        tuple(target.get("members") or ()),
    )
    result = ctx.PLATFORM.stop_managed(
        identity, force=sig == getattr(signal, "SIGKILL", None)
    )
    return result.ok, result.error


def stop_target_alive(target, expected_uid=None):
    ctx = runtime_context()
    if target["kind"] == "group":
        return bool(_current_user_group_members(target["id"]))
    if not ctx.PLATFORM.pid_alive(target["id"]):
        return False
    if expected_uid is None:
        expected_uid = process_uid(target["id"])
    return expected_uid in (ctx.SELF_UID, ctx.SELF_PRINCIPAL.identifier)


def stop_app_and_wait(app, timeout=APP_STOP_TIMEOUT_SEC, listeners=None):
    """Signal a verified app and wait until the exact target is gone.

    Returns (ok, error).  A timeout is deliberately not escalated to SIGKILL;
    the caller keeps the runtime token so the user can retry or choose a force
    action without losing control of a still-live process.
    """
    ctx = runtime_context()
    target, error = resolve_app_stop_target(app, listeners)
    if target is None:
        return False, error
    ok, error = signal_app_stop(target)
    if not ok:
        return False, error
    deadline = ctx.time.monotonic() + max(0.0, timeout)
    # uid 只查一次：信号已在循环外发出，循环仅做存活探测，
    # 避免 50ms 一次的 ps 子进程（PID 复用时最坏多等一个超时周期，无副作用）。
    expected_uid = (process_uid(target["id"]) if target["kind"] == "pid"
                    else None)
    while stop_target_alive(target, expected_uid):
        if ctx.time.monotonic() >= deadline:
            remaining = (target["members"] if target["kind"] == "pid"
                         else _current_user_group_members(target["id"]))
            suffix = "（PID %s）" % "、".join(str(p) for p in remaining) if remaining else ""
            return False, "应用未在 %.1f 秒内退出%s，仍保留管理状态" % (timeout, suffix)
        ctx.time.sleep(0.05)
    return True, None


def stop_app_and_clear(cfg, app, timeout=APP_STOP_TIMEOUT_SEC, listeners=None):
    """Manual stop transaction: wait first, clear persisted identity last."""
    marker = (app.get("id"), app.get("runToken"))
    with MANUAL_STOP_LOCK:
        MANUAL_STOP_TOKENS.add(marker)
    try:
        ok, error = stop_app_and_wait(app, timeout, listeners)
        if not ok:
            return False, error
        last_exit = None
        if (app.get("kind") or "service") == "task":
            # 覆盖可能保留的旧成功记录，避免“刚刚手动停止”仍显示上次成功。
            last_exit = {
                "status": "stopped",
                "code": None,
                "at": int(runtime_context().time.time()),
            }
        if not clear_app_runtime(
                cfg, app["id"], app.get("runToken"), last_exit=last_exit):
            return False, "进程已停止，但应用状态已变化，请刷新后重试"
        return True, None
    finally:
        with MANUAL_STOP_LOCK:
            MANUAL_STOP_TOKENS.discard(marker)


def inspect_attach_process(cfg, app, pid):
    """只读校验待认领进程，返回其可信工作目录。

    创建卡片时先调用本函数，再把卡片与运行身份一次写入配置，避免前端
    “先创建、再认领”只完成一半。已有卡片的手动认领也复用同一套校验。"""
    ctx = runtime_context()
    if (app.get("kind") or "service") != "service":
        return False, "批处理任务没有端口，无法认领进程", {"status": 422}
    port = app.get("port")
    if not isinstance(port, int) or port <= 0:
        return False, "卡片未配置端口，无法认领进程", {"status": 422}
    if ctx.app_alive_sign(app):
        return False, "应用已在运行", {"status": 409}
    if pid == os.getpid():
        return False, "不能认领总控台自身", {"status": 409}
    listeners = ctx.scan_listeners()
    if (pid, port) not in listeners:
        return False, "PID %d 并未监听端口 %d，进程可能已退出" % (pid, port), {"status": 409}
    snap = ctx.ps_snapshot({pid}, with_uid=True)
    if not process_owned_by_current(snap.get(pid)):
        return False, "该进程不属于当前用户，不能认领", {"status": 403}
    cfg_now = cfg.snapshot()
    owners = ctx.listener_app_owners(cfg_now.get("apps") or [], listeners, snap, None)
    if pid in owners:
        return False, "该进程已由卡片「%s」管理" % owners[pid].get("name", ""), {"status": 409}
    actual_cwd = ctx.lsof_cwds({pid}).get(pid)
    if not actual_cwd:
        return False, "无法读取进程工作目录，已取消认领", {"status": 409}
    return True, None, {"status": 200, "cwd": actual_cwd}


def attach_app_process(cfg, app_id, app, pid):
    """把已在监听配置端口的当前用户进程认领为本卡片受管进程。

    认领走旧版身份通道（lastPid + 监听端口 + 当前 UID + 真实 cwd 四重校验），
    与卡片 cwd 不一致时原子同步卡片 cwd。认领后卡片显示运行中，可正常
    停止/重启（重启后转为 token 受管）。返回 (ok, error, info)。"""
    ok, error, identity = inspect_attach_process(cfg, app, pid)
    if not ok:
        return False, error, identity
    actual_cwd = identity["cwd"]
    cwd_updated = False
    pid_conflict = False

    def op(c):
        nonlocal cwd_updated, pid_conflict
        target = find_app(c, app_id)
        if not target:
            return False
        # 认领检查与写入必须同锁：inspect 用的是旧快照，并发请求可能同时
        # 通过校验。在写锁内重验 pid 是否已被其他卡片认领。
        if any(other.get("lastPid") == pid
               for other in c.get("apps") or [] if other.get("id") != app_id):
            pid_conflict = True
            return False
        target["lastPid"] = pid
        target["lastPgid"] = None
        target["runToken"] = None
        target["attached"] = True
        target["lastExit"] = None
        try:
            same = (isinstance(target.get("cwd"), str) and target["cwd"]
                    and os.path.realpath(target["cwd"]) == os.path.realpath(actual_cwd))
        except OSError:
            same = False
        if not same:
            target["cwd"] = actual_cwd
            cwd_updated = True
        return True

    if not cfg.update(op):
        if pid_conflict:
            return False, "该进程已由其他卡片管理", {"status": 409}
        return False, "应用已被删除", {"status": 404}
    info = {}
    if cwd_updated:
        info["cwdUpdated"] = True
        info["cwd"] = actual_cwd
    return True, None, info
