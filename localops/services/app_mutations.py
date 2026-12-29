import os
import secrets

from localops.config_schema import ConfigSchemaError, find_app, validate_app_fields
from localops.services.commands import (
    CommandResult, CommandScope, cas_failure, failure, lifecycle_result,
)
from localops.runtime_context import runtime_context
from localops.services.diagnostics import extract_program_icon
from localops.services.keepalive import set_keep_alive_desired
from localops.services.keepalive_policy import keep_alive_supported
from localops.services.lifecycle import (
    inspect_attach_process, stop_elevated_task_app, stop_windows_app,
)
from localops.settings import APP_STOP_TIMEOUT_SEC, ICON_EXTS, LOG_BACKUPS
from localops.telemetry.identity import (
    _windows_inspection_matches, elevated_task,
)


def create(scope: CommandScope, data):
    ctx = runtime_context()
    attach_pid = data.get("attachPid")
    if attach_pid is not None and (
            not isinstance(attach_pid, int)
            or isinstance(attach_pid, bool)
            or attach_pid <= 0):
        return failure(400, "attachPid 必须是正整数")
    if attach_pid is not None and not scope.require_capability(
            "attach_external", "当前平台或阶段禁止认领外部进程"):
        return
    fields, err = validate_app_fields(data, partial=False)
    if err:
        return failure(
            400, err,
            "COMMAND_SPEC_INVALID"
            if err.startswith("commandSpec 无效:") else None)

    snapshot = scope.cfg.snapshot()
    new_id = secrets.token_hex(4)
    while find_app(snapshot, new_id):
        new_id = secrets.token_hex(4)
    app = {"id": new_id, "name": fields["name"],
           "command": fields["command"], "cwd": fields["cwd"],
           "commandSpec": fields["commandSpec"],
           "runtimeIdentity": None,
           "scheduledTaskPath": fields["scheduledTaskPath"],
           "dockerResource": fields["dockerResource"],
           "elevated": fields["elevated"],
           "importStatus": (
               "ready" if (
                   fields["scheduledTaskPath"] or fields["dockerResource"]
               ) else "needs_review" if fields["elevated"] else
               ctx.command_import_status(fields["commandSpec"], fields["cwd"])
           ),
           "port": fields["port"], "openUrl": fields["openUrl"],
           "emoji": fields["emoji"],
           "glyph": fields["glyph"], "kind": fields["kind"],
           "icon": None, "favicon": None, "lastPid": None,
           "lastPgid": None, "runToken": None,
           "attached": False, "lastExit": None,
           "keepAlive": False, "desiredRunning": False,
           "keepAliveGrant": None,
           "createdAt": int(ctx.time.time())}
    automatic_icon = extract_program_icon(new_id, app)
    cwd_updated = False
    if attach_pid is not None:
        ok, error, identity = inspect_attach_process(
            scope.cfg, app, attach_pid)
        if not ok:
            return CommandResult(
                {"ok": False, "error": error},
                identity.get("status", 409),
            )
        actual_cwd = identity["cwd"]
        try:
            cwd_updated = (
                not app.get("cwd")
                or os.path.realpath(app["cwd"]) != os.path.realpath(actual_cwd)
            )
        except OSError:
            cwd_updated = True
        app["cwd"] = actual_cwd
        app["lastPid"] = attach_pid
        app["attached"] = True

    attach_conflict = [False]

    def op(c):
        if find_app(c, new_id):
            return None
        # 与 attach_app_process 同规则：写锁内重验 pid 未被其他卡片认领。
        if attach_pid is not None and any(
                other.get("lastPid") == attach_pid
                for other in c.get("apps") or []):
            attach_conflict[0] = True
            return None
        c["apps"].append(app)
        return dict(app)

    created = scope.cfg.update(op)
    if created is None:
        if automatic_icon:
            try:
                os.remove(automatic_icon)
            except OSError:
                pass
        if attach_conflict[0]:
            return CommandResult(
                {"ok": False, "error": "该进程已由其他卡片管理"}, 409)
        else:
            return failure(409, "应用标识发生冲突，请重试")
        return
    if attach_pid is not None:
        created.update({
            "attached": True,
            "running": True,
            "pid": attach_pid,
            "cwdUpdated": cwd_updated,
        })
    return CommandResult(created)


def update(scope: CommandScope, app_id, app, expected_generation, data, stop_before_update):
    ctx = runtime_context()
    fields, err = validate_app_fields(data, partial=True)
    if err:
        return failure(
            400, err,
            "COMMAND_SPEC_INVALID"
            if err.startswith("commandSpec 无效:") else None)
    if not fields:
        return failure(400, "没有可更新的字段")
    lifecycle_fields = {
        "command", "commandSpec", "cwd", "port", "kind",
        "scheduledTaskPath", "dockerResource", "elevated",
    }
    lifecycle_changed = any(
        key in fields and fields[key] != app.get(key)
        for key in lifecycle_fields)
    grant = app.get("keepAliveGrant")
    if lifecycle_changed and isinstance(grant, dict):
        desired_status, _ = set_keep_alive_desired(
            scope.cfg, app_id, False, expected_generation
        )
        if desired_status != "applied":
            return cas_failure(desired_status)
        revoked = ctx.PLATFORM.keep_alive_grant_revoke(
            grant["grantId"], app["id"], grant["bindingDigest"]
        )
        if not revoked.get("ok"):
            return CommandResult({
                "ok": False,
                "error": revoked.get("error") or "旧保活授权撤销失败",
                "code": revoked.get("code") or "KEEP_ALIVE_REVOKE_FAILED",
            }, 409)

        def clear_grant(_data, target):
            target["keepAlive"] = False
            target["desiredRunning"] = False
            target["keepAliveGrant"] = None
            return True

        if ctx.PLATFORM.name == "windows":
            clear_status, _, _ = scope.cfg.mutate_app_if_generation(
                app_id, expected_generation, clear_grant
            )
            if clear_status != "applied":
                return cas_failure(clear_status)
        else:
            scope.cfg.update(lambda current: clear_grant(
                current, find_app(current, app_id)
            ))
        app = scope.cfg.app_snapshot(app_id)
    stopped_for_update = False
    if (ctx.PLATFORM.name == "windows" and lifecycle_changed
            and elevated_task(app)):
        task_state = ctx.PLATFORM.query_elevated_task(app["id"])
        if not task_state.ok:
            return failure(
                409,
                task_state.error or "管理员批处理状态无法确认",
                task_state.code or "BROKER_ELEVATED_TASK_QUERY_FAILED",
            )
        if task_state.found and task_state.running:
            if not stop_before_update:
                return CommandResult({
                    "ok": False,
                    "error": "管理员批处理正在运行，请先中止；填写内容会保留",
                    "requiresStop": True,
                }, 409)
            if not scope.require_session(elevated=True):
                return
            stopped = stop_elevated_task_app(ctx.PLATFORM, app)
            if not stopped.get("ok"):
                return CommandResult(stopped, 409)
            stopped_for_update = True
    elif (ctx.PLATFORM.name == "windows" and lifecycle_changed
            and app.get("runtimeIdentity") is not None):
        if not scope.require_capability(
                "stop_managed",
                "当前平台或阶段禁止修改运行中应用的生命周期配置"):
            return
        if not stop_before_update:
            stop_label = ("中止任务"
                          if (app.get("kind") or "service") == "task"
                          else "停止服务")
            return CommandResult({
                "ok": False,
                "error": "应用正在运行，请先在当前编辑面板%s；填写内容会保留" %
                         stop_label,
                "requiresStop": True,
            }, 409)
        desired_status, _ = set_keep_alive_desired(
            scope.cfg, app_id, False, expected_generation
        )
        if desired_status != "applied":
            return cas_failure(desired_status)
        scope.wake_keep_alive()
        app = scope.cfg.app_snapshot(app_id)
        stopped = stop_windows_app(
            scope.cfg,
            app,
            force=False,
            timeout=APP_STOP_TIMEOUT_SEC,
        )
        if not stopped.get("ok"):
            return lifecycle_result(stopped)
        stopped_for_update = True
    elif (ctx.PLATFORM.name != "windows" and lifecycle_changed
          and ctx.app_alive_sign(app)):
        if not scope.require_capability(
                "stop_managed",
                "当前平台或阶段禁止修改运行中应用的生命周期配置"):
            return
        if not stop_before_update:
            stop_label = ("中止任务"
                          if (app.get("kind") or "service") == "task"
                          else "停止服务")
            return CommandResult({
                "ok": False,
                "error": "应用正在运行，请先在当前编辑面板%s；填写内容会保留" %
                         stop_label,
                "requiresStop": True,
            }, 409)
        desired_status, _ = set_keep_alive_desired(
            scope.cfg, app_id, False, expected_generation
        )
        if desired_status != "applied":
            return cas_failure(desired_status)
        scope.wake_keep_alive()
        app = scope.cfg.app_snapshot(app_id)
        ok, stop_error, stopped_for_update = ctx.stop_app_for_update(
            scope.cfg, app)
        if not ok:
            return failure(409, stop_error)

    def op(c, target):
        target.update(fields)
        if not keep_alive_supported(target):
            target["keepAlive"] = False
            target["desiredRunning"] = False
        if ("commandSpec" in fields or "cwd" in fields
                or "scheduledTaskPath" in fields
                or "dockerResource" in fields
                or "elevated" in fields):
            target["importStatus"] = (
                "ready" if (
                    target.get("scheduledTaskPath")
                    or target.get("dockerResource")
                ) else "needs_review" if target.get("elevated") else
                ctx.command_import_status(
                    target["commandSpec"], target.get("cwd")
                )
            )
        return dict(target)

    mutation_generation = (
        None
        if ctx.PLATFORM.name == "windows" and stopped_for_update
        else expected_generation
    )
    if ctx.PLATFORM.name == "windows":
        cas_status, updated, _ = (
            scope.cfg.mutate_app_if_generation(
                app_id, mutation_generation, op
            )
        )
        if cas_status != "applied":
            return cas_failure(cas_status)
    else:
        updated = scope.cfg.update(
            lambda c: op(c, find_app(c, app_id))
        )
    if stopped_for_update:
        updated = dict(updated)
        updated["stoppedForUpdate"] = True
    return CommandResult(updated)


def delete(scope: CommandScope, app_id, app, expected_generation):
    ctx = runtime_context()
    desired_status, _ = set_keep_alive_desired(
        scope.cfg, app_id, False, expected_generation
    )
    if desired_status != "applied":
        return cas_failure(desired_status)
    app = scope.cfg.app_snapshot(app_id)
    stopped_for_delete = False
    terminal_identity = None
    if ctx.PLATFORM.name == "windows" and elevated_task(app):
        task_state = ctx.PLATFORM.query_elevated_task(app_id)
        if not task_state.ok:
            return failure(
                409,
                task_state.error or "管理员批处理状态无法确认，删除已取消",
                task_state.code or "BROKER_ELEVATED_TASK_QUERY_FAILED",
            )
        if task_state.found and task_state.running:
            if not scope.require_session(elevated=True):
                return
            stopped = stop_elevated_task_app(ctx.PLATFORM, app)
            if not stopped.get("ok"):
                return CommandResult(stopped, 409)
            stopped_for_delete = True
    elif (ctx.PLATFORM.name == "windows"
            and app.get("runtimeIdentity") is not None):
        try:
            identity = ctx.native_runtime_identity(app)
        except (ConfigSchemaError, TypeError, ValueError):
            identity = None
        inspection = None
        if identity is not None:
            try:
                inspection = ctx.PLATFORM.inspect_managed(identity)
            except Exception:
                inspection = None
        terminal = None
        if (inspection is not None
                and _windows_inspection_matches(identity, inspection)
                and not bool(getattr(inspection, "running", False))
                and not tuple(getattr(inspection, "members", ()) or ())
                and getattr(inspection, "status", None) in ("exited", "failed")):
            terminal = inspection
        if terminal is not None:
            # The signed receipt proves that no workload remains. Card
            # deletion does not wait for or terminate a stale runner; the
            # background exact-generation release owns record cleanup.
            terminal_identity = identity
        else:
            if not scope.require_capability(
                    "stop_managed", "当前平台或阶段禁止删除运行中的应用"):
                return
            stopped = stop_windows_app(
                scope.cfg,
                app,
                force=False,
                timeout=APP_STOP_TIMEOUT_SEC,
                initial_inspection=inspection,
            )
            if not stopped.get("ok"):
                return lifecycle_result(stopped)
            stopped_for_delete = True
    elif ctx.PLATFORM.name != "windows" and ctx.app_running(app):
        if not scope.require_capability(
                "stop_managed", "当前平台或阶段禁止删除运行中的应用"):
            return
        stopped, error = ctx.stop_app_and_clear(scope.cfg, app)
        if not stopped:
            return failure(409, "删除已取消：%s" %
                          (error or "应用未能正常退出"))
        stopped_for_delete = True

    grant = app.get("keepAliveGrant")
    if isinstance(grant, dict):
        revoked = ctx.PLATFORM.keep_alive_grant_revoke(
            grant["grantId"], app_id, grant["bindingDigest"]
        )
        if not revoked.get("ok"):
            return CommandResult({
                "ok": False,
                "error": revoked.get("error") or "保活授权撤销失败，删除已取消",
                "code": revoked.get("code") or "KEEP_ALIVE_REVOKE_FAILED",
            }, 409)

    def op(c, target):
        before = len(c["apps"])
        c["apps"] = [a for a in c["apps"] if a.get("id") != app_id]
        return len(c["apps"]) != before

    if ctx.PLATFORM.name == "windows":
        cas_status, deleted, _ = scope.cfg.mutate_app_if_generation(
            app_id,
            None if stopped_for_delete else expected_generation,
            op,
        )
        if cas_status != "applied":
            return cas_failure(cas_status)
    else:
        deleted = scope.cfg.update(
            lambda c: op(c, find_app(c, app_id))
        )
        if not deleted:
            return failure(404, "应用不存在")
    scope.forget_app_lock(app_id)
    if terminal_identity is not None:
        ctx._defer_windows_release(terminal_identity)

    for ext in ICON_EXTS:
        for fname in (app_id + ext, "fav-" + app_id + ext):
            try:
                os.remove(os.path.join(ctx.ICONS_DIR, fname))
            except OSError:
                pass
    log_path = os.path.join(ctx.LOGS_DIR, "%s.log" % app_id)
    for candidate in [log_path] + ["%s.%d" % (log_path, i)
                                   for i in range(1, LOG_BACKUPS + 1)]:
        try:
            os.remove(candidate)
        except OSError:
            pass

    return CommandResult({
        "ok": True,
        "cleanupPending": terminal_identity is not None,
    })
