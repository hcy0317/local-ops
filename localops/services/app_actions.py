from localops.config_schema import find_app
from localops.services.commands import (
    CommandResult, CommandScope, cas_failure, failure, generation_matches, lifecycle_result,
)
from localops.runtime_context import runtime_context
from localops.services.keepalive import set_keep_alive_desired
from localops.services.keepalive_policy import (
    keep_alive_persistent_authorized, keep_alive_requires_elevation,
)
from localops.services.lifecycle import (
    launch_elevated_task_app, normalize_expected_processes, startup_failure_message,
    stop_elevated_program_app, stop_elevated_task_app, stop_pid_tree,
    stop_scheduled_task_app, stop_windows_app,
)
from localops.services.state_service import elevated_task_last_exit
from localops.settings import APP_STOP_TIMEOUT_SEC, STARTUP_PROBE_SEC
from localops.telemetry.identity import (
    docker_resource, elevated_favorite, elevated_task, scheduled_task_path,
)
from localops.telemetry.process_index import port_conflict_pids
from localops.telemetry.snapshot_caches import clear_platform_snapshot_cache


def start(scope: CommandScope, app_id, app, expected_generation):
    ctx = runtime_context()
    if app.get("keepAlive") is True:
        persistent_authorized = keep_alive_persistent_authorized(app)
        if (keep_alive_requires_elevation(app) and not persistent_authorized
                and not scope.require_session(elevated=True)):
            return
        desired_status, _ = set_keep_alive_desired(
            scope.cfg, app_id, True, expected_generation
        )
        if desired_status != "applied":
            return cas_failure(desired_status)
        scope.wake_keep_alive()
        app = scope.cfg.app_snapshot(app_id)
        if keep_alive_requires_elevation(app) and persistent_authorized:
            return CommandResult({
                "ok": True,
                "keepAliveResumed": True,
                "lifecycleStatus": "starting",
            })
    if elevated_task(app):
        if not scope.require_session(elevated=True):
            return
        if not scope.require_capability(
                "launch_elevated", "当前平台未启用管理员批处理启动"):
            return
        if expected_generation is not None:
            return failure(
                409, "管理员批处理没有受管 generation",
                "GENERATION_MISMATCH",
            )
        current = ctx.PLATFORM.query_elevated_task(app_id)
        if current.ok and current.found and current.running:
            return failure(
                409, "管理员批处理正在运行",
                "BROKER_ELEVATED_TASK_ALREADY_RUNNING",
            )
        health = ctx.inspect_app_health(app)
        if health["blocking"]:
            issue = health["issues"][0]
            return CommandResult({
                "ok": False,
                "error": "%s：%s" % (issue["title"], issue["detail"]),
                "health": health,
            }, 422)
        result = launch_elevated_task_app(ctx.PLATFORM, app)
        if result.get("ok"):
            clear_platform_snapshot_cache("programs")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if elevated_favorite(app):
        if not scope.require_session(elevated=True):
            return
        if not scope.require_capability(
                "launch_elevated", "当前平台未启用管理员程序启动"):
            return
        result = ctx.launch_elevated_program_app(ctx.PLATFORM, app)
        if result.get("ok"):
            clear_platform_snapshot_cache("programs")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if docker_resource(app):
        if not scope.require_capability(
                "control_docker", "当前平台未启用 Docker 资源控制"):
            return
        result = ctx.control_docker_app(ctx.DOCKER, app, True)
        if result.get("ok"):
            clear_platform_snapshot_cache("docker")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if scheduled_task_path(app):
        if (ctx.PLATFORM.name == "windows"
                and not scope.require_session(elevated=True)):
            return
        if not scope.require_capability(
                "run_scheduled_tasks", "当前平台未启用 Windows 计划任务运行"):
            return
        if expected_generation is not None:
            return failure(
                409, "计划任务监控不使用受管运行代次",
                "GENERATION_MISMATCH",
            )
        result = ctx.start_scheduled_task_app(ctx.PLATFORM, app)
        if result.get("ok"):
            clear_platform_snapshot_cache("scheduled")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if not scope.require_capability(
            "launch_managed", "当前平台或阶段未启用应用启动"):
        return
    if ctx.PLATFORM.name == "windows" and expected_generation is not None:
        return failure(
            409,
            "应用已有受管运行代次，请刷新状态后重试",
            "GENERATION_MISMATCH",
        )
    if (ctx.PLATFORM.name == "windows"
            and app.get("runtimeIdentity") is not None):
        return failure(
            409,
            "应用已有受管运行代次，请刷新状态后重试",
            "GENERATION_MISMATCH",
        )
    if ctx.PLATFORM.name != "windows" and ctx.app_alive_sign(app):
        return CommandResult({"ok": False, "error": "应用已在运行"})
    health = ctx.inspect_app_health(app)
    if health["blocking"]:
        issue = health["issues"][0]
        return CommandResult({
            "ok": False,
            "error": "%s：%s" % (issue["title"], issue["detail"]),
            "health": health,
        }, 422)
    port = app.get("port")
    occupied = port_conflict_pids(ctx.scan_listeners(), port, app) if port else []
    if occupied:
        return failure(409, f"端口 {port} 已被 PID {occupied[0]} 占用")
    if ctx.PLATFORM.name == "windows":
        return lifecycle_result(
            ctx.start_windows_app(scope.cfg, app)
        )
    ok, err, proc, pgid, token = ctx.start_app(app)
    if not ok:
        return CommandResult({"ok": False, "error": err})
    if not ctx.persist_started_app(scope.cfg, app_id, proc, pgid, token):
        stop_pid_tree(pgid)
        return CommandResult({"ok": False, "error": "应用已被删除，已取消启动"}, 409)
    # 一次性任务的正常形态就是快速退出，不能沿用服务的启动探测逻辑把
    # `echo`、清缓存等成功任务误判成“启动失败”。退出线程会独立记录结果。
    if (app.get("kind") or "service") == "task":
        return CommandResult({"ok": True, "pid": proc.pid})
    deadline = ctx.time.monotonic() + STARTUP_PROBE_SEC
    code = proc.poll()
    while code is None and ctx.time.monotonic() < deadline:
        ctx.time.sleep(0.025)
        code = proc.poll()
    if code is not None:
        return CommandResult({"ok": False,
                        "error": startup_failure_message(app_id, code)}, 422)
    return CommandResult({"ok": True, "pid": proc.pid})


def stop(scope: CommandScope, app_id, app, expected_generation, data, force):
    ctx = runtime_context()
    desired_status, _ = set_keep_alive_desired(
        scope.cfg, app_id, False, expected_generation
    )
    if desired_status != "applied":
        return cas_failure(desired_status)
    scope.wake_keep_alive()
    app = scope.cfg.app_snapshot(app_id)
    if elevated_task(app):
        if not scope.require_session(elevated=True):
            return
        if expected_generation is not None:
            return failure(
                409, "管理员批处理不使用受管运行代次",
                "GENERATION_MISMATCH",
            )
        if force:
            return failure(
                409, "管理员批处理中止不支持强制模式",
                "ELEVATED_TASK_FORCE_UNSUPPORTED",
            )
        result = stop_elevated_task_app(ctx.PLATFORM, app)
        if result.get("ok"):
            task_state = ctx.PLATFORM.query_elevated_task(app_id)
            last_exit = elevated_task_last_exit(app, task_state)

            def op(config):
                target = find_app(config, app_id)
                if (target is not None and elevated_task(target)
                        and isinstance(last_exit, dict)):
                    target["lastExit"] = last_exit

            scope.cfg.update(op)
            clear_platform_snapshot_cache("programs")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if elevated_favorite(app):
        if not scope.require_session(elevated=True):
            return
        if expected_generation is not None:
            return failure(
                409, "管理员程序不使用受管运行代次",
                "GENERATION_MISMATCH",
            )
        expected_processes = normalize_expected_processes(
            data.get("expectedProcesses")
        )
        if expected_processes is None:
            return failure(
                400, "expectedProcesses 必须包含程序 PID 与创建时间",
                "PROGRAM_OBSERVATION_REQUIRED",
            )
        result = stop_elevated_program_app(
            ctx.PLATFORM, app, expected_processes, force=force
        )
        if result.get("ok") or result.get("code") in (
                "PROGRAM_OBSERVATION_MISMATCH", "PROGRAM_STOP_UNVERIFIED"):
            clear_platform_snapshot_cache("programs")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if docker_resource(app):
        if expected_generation is not None:
            return failure(
                409, "Docker 资源不使用受管运行代次", "GENERATION_MISMATCH"
            )
        if force:
            return failure(
                409, "Docker 资源停止不支持强制模式",
                "DOCKER_FORCE_UNSUPPORTED",
            )
        if not scope.require_capability(
                "control_docker", "当前平台未启用 Docker 资源控制"):
            return
        result = ctx.control_docker_app(ctx.DOCKER, app, False)
        if result.get("ok"):
            clear_platform_snapshot_cache("docker")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if scheduled_task_path(app):
        if (ctx.PLATFORM.name == "windows"
                and not scope.require_session(elevated=True)):
            return
        if not scope.require_capability(
                "stop_scheduled_tasks", "当前平台未启用 Windows 计划任务停止"):
            return
        if expected_generation is not None:
            return failure(
                409, "计划任务监控不使用受管运行代次",
                "GENERATION_MISMATCH",
            )
        if force:
            return failure(
                409, "Windows 计划任务停止不支持强制模式",
                "SCHEDULED_TASK_FORCE_UNSUPPORTED",
            )
        result = stop_scheduled_task_app(ctx.PLATFORM, app)
        if result.get("ok"):
            clear_platform_snapshot_cache("scheduled")
            ctx.invalidate_state_cache()
        return CommandResult(result, 200 if result.get("ok") else 409)
    if not scope.require_capability(
            "stop_managed", "当前平台或阶段未启用应用停止"):
        return
    if force and not scope.require_capability(
            "force_stop_managed", "当前平台或阶段未启用强制停止"):
        return
    if not generation_matches(app, expected_generation):
        return cas_failure("conflict")
    if ctx.PLATFORM.name == "windows":
        if app.get("runtimeIdentity") is None:
            return failure(409, "应用未在运行")
        return lifecycle_result(
            stop_windows_app(
                scope.cfg,
                app,
                force=force,
                timeout=APP_STOP_TIMEOUT_SEC,
            )
        )
    if not ctx.app_alive_sign(app):
        return CommandResult({"ok": False, "error": "应用未在运行"})
    ok, error = ctx.stop_app_and_clear(scope.cfg, app)
    if not ok:
        return CommandResult({"ok": False, "error": error}, 409)
    return CommandResult({"ok": True})


def restart(scope: CommandScope, app_id, app, expected_generation):
    ctx = runtime_context()
    if elevated_favorite(app):
        return failure(
            409,
            "管理员程序不提供重启；请分别执行停止和启动",
            "ELEVATED_RESTART_UNSUPPORTED",
        )
    if docker_resource(app):
        return failure(
            409,
            "Docker 资源不提供重启；请分别执行停止和启动",
            "DOCKER_RESTART_UNSUPPORTED",
        )
    if scheduled_task_path(app):
        return failure(
            409,
            "Windows 计划任务监控不提供重启；请等待任务结束后重新运行",
            "SCHEDULED_TASK_MONITOR_ONLY",
        )
    if not generation_matches(app, expected_generation):
        return cas_failure("conflict")
    if (ctx.PLATFORM.name == "windows"
            and app.get("runtimeIdentity") is None):
        return failure(409, "应用未在运行")
    if ctx.PLATFORM.name != "windows" and not ctx.app_alive_sign(app):
        return failure(409, "应用未在运行")
    # 必须在停止旧服务前预检；配置已失效时保留仍在工作的旧进程。
    health = ctx.inspect_app_health(app)
    if health["blocking"]:
        issue = health["issues"][0]
        return CommandResult({
            "ok": False,
            "error": "%s：%s。旧服务仍在运行" %
                     (issue["title"], issue["detail"]),
            "health": health,
        }, 422)

    if app.get("keepAlive") is True:
        desired_status, _ = set_keep_alive_desired(
            scope.cfg, app_id, True, expected_generation
        )
        if desired_status != "applied":
            return cas_failure(desired_status)
        scope.wake_keep_alive()
        app = scope.cfg.app_snapshot(app_id)

    if ctx.PLATFORM.name == "windows":
        stopped = stop_windows_app(
            scope.cfg,
            app,
            force=False,
            timeout=APP_STOP_TIMEOUT_SEC,
        )
        if not stopped.get("ok"):
            return lifecycle_result(stopped)
        port = app.get("port")
        occupied = port_conflict_pids(ctx.scan_listeners(), port, app) if port else []
        if occupied:
            return failure(
                409,
                f"端口 {port} 已被 PID {occupied[0]} 占用，旧应用已停止",
            )
        current = scope.cfg.app_snapshot(app_id)
        if current is None:
            return failure(404, "应用已被删除")
        return lifecycle_result(
            ctx.start_windows_app(scope.cfg, current)
        )

    stopped, error = ctx.stop_app_and_clear(scope.cfg, app)
    if not stopped:
        return failure(409, error or "旧进程停止失败，已取消重启")

    port = app.get("port")
    occupied = port_conflict_pids(ctx.scan_listeners(), port, app) if port else []
    if occupied:
        return failure(409, f"端口 {port} 已被 PID {occupied[0]} 占用，旧应用已停止")

    current = scope.cfg.app_snapshot(app_id)
    if not current:
        return failure(404, "应用已被删除")
    ok, err, proc, pgid, new_token = ctx.start_app(current)
    if not ok:
        return failure(500, err)
    if not ctx.persist_started_app(
            scope.cfg, app_id, proc, pgid, new_token):
        stop_pid_tree(pgid)
        return failure(409, "应用已被删除，已取消重启")
    return CommandResult({"ok": True, "pid": proc.pid})
