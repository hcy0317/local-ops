import functools
import json
import os
import stat
import threading
from contextlib import nullcontext

from localops.command_spec import (
    CommandInspection, CommandSpecError, PreflightProbes, legacy_command_spec,
)
from localops.config_schema import CURRENT_SCHEMA_VERSION, DEFAULT_UI_THEME
from localops.docker_resources import DockerSnapshot
from localops.platform.contracts import ElevatedTaskResult, ScanStatus
from localops.runtime_context import runtime_context
from localops.services.keepalive_policy import keep_alive_row_fields
from localops.settings import LOG
from localops.state_events import StateBroadcaster
from localops.state_observations import (
    ProgramMatches, ProgramObservations, listener_open_host, match_program,
)
from localops.telemetry.identity import (
    _program_spec, classify_task_exit, docker_resource, elevated_favorite,
    elevated_task, public_last_exit, scheduled_task_path,
)
from localops.telemetry.process_index import (
    _begin_platform_scan_cycle, _consume_platform_scan_issues, _record_platform_issues,
    port_conflict_pids, process_owned_by_current, project_name,
)
from localops.telemetry.snapshot_caches import (
    _cached_scheduled_task_snapshot, _watched_snapshot_cache, build_docker_snapshot,
)
from localops.telemetry.views import _build_keyword_views, _observe_processes


def build_scheduled_task_index(cfg):
    paths = {
        value for value in (
            scheduled_task_path(app) for app in (cfg.get("apps") or [])
        ) if value
    }
    if not paths:
        return {}
    snapshot = _cached_scheduled_task_snapshot(paths)
    _record_platform_issues(snapshot.status, snapshot.issues)
    return snapshot.tasks


def scheduled_task_health(task):
    if not isinstance(task, dict) or task.get("state") == "missing":
        return {
            "status": "error",
            "blocking": True,
            "issues": [{
                "kind": "scheduled-task-missing",
                "title": "Windows 计划任务不存在",
                "detail": "请重新选择一个已注册的 Windows 计划任务。",
                "action": "select-scheduled-task",
            }],
        }
    if task.get("state") == "unknown":
        return {
            "status": "unknown",
            "blocking": True,
            "issues": [{
                "kind": "scheduled-task-unavailable",
                "title": "Windows 计划任务暂不可读取",
                "detail": "当前权限无法确认该任务的状态，其他计划任务仍可正常显示。",
            }],
        }
    if not task.get("enabled") or task.get("state") == "disabled":
        return {
            "status": "error",
            "blocking": True,
            "issues": [{
                "kind": "scheduled-task-disabled",
                "title": "Windows 计划任务已禁用",
                "detail": "请先在任务计划程序中启用该任务。",
                "action": "select-scheduled-task",
            }],
        }
    return {"status": "ok", "blocking": False, "issues": []}


def scheduled_task_last_exit(app, task):
    if ((app.get("kind") or "service") != "task"
            or not isinstance(task, dict)
            or task.get("state") in ("running", "queued", "missing")):
        return public_last_exit(app)
    result = task.get("lastResult")
    ended_at = task.get("lastRunAt")
    if not isinstance(result, int) or not isinstance(ended_at, int):
        return public_last_exit(app)
    return {
        "code": result,
        "at": ended_at,
        "status": "succeeded" if result == 0 else "failed",
    }


def scheduled_task_app_row(app, task):
    ctx = runtime_context()
    task = task if isinstance(task, dict) else {
        "path": scheduled_task_path(app),
        "name": scheduled_task_path(app),
        "state": "missing",
        "enabled": False,
        "enginePids": [],
    }
    state = task.get("state") or "unknown"
    running = state == "running"
    lifecycle_status = (
        "running" if running else "starting" if state == "queued"
        else "unknown" if state in ("missing", "unknown") else "stopped"
    )
    engine_pids = [
        int(pid) for pid in (task.get("enginePids") or [])
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
    ]
    started_at = task.get("lastRunAt")
    uptime = (
        max(0, int(ctx.time.time()) - started_at)
        if running and isinstance(started_at, int) else None
    )
    health = scheduled_task_health(task)
    can_run = (
        state == "ready" and bool(task.get("enabled"))
        and bool(getattr(ctx.PLATFORM.capabilities, "run_scheduled_tasks", False))
    )
    can_stop = (
        state == "running"
        and bool(getattr(ctx.PLATFORM.capabilities, "stop_scheduled_tasks", False))
    )
    issue = None
    if health["blocking"]:
        first = health["issues"][0]
        issue = {"code": first["kind"], "message": first["detail"]}
    command_spec = app.get("commandSpec")
    if command_spec is None:
        command_spec = legacy_command_spec(app.get("command") or "")
    return {
        **keep_alive_row_fields(app),
        "id": app["id"],
        "name": app["name"],
        "command": app["command"],
        "commandSpec": command_spec,
        "runtimeIdentity": None,
        "runtimeSource": "windowsTaskScheduler",
        "scheduledTask": task,
        "scheduledTaskPath": scheduled_task_path(app),
        "scheduledTaskControlAvailable": (
            state not in ("missing", "unknown")
            and bool(getattr(
                ctx.PLATFORM.capabilities, "toggle_scheduled_tasks", False
            ))
        ),
        "dockerResource": None,
        "docker": None,
        "lifecycleStatus": lifecycle_status,
        "controlAvailable": can_run or can_stop,
        "deleteAvailable": True,
        "runtimeIssue": issue,
        "importStatus": "ready",
        "platformCompatibility": {"status": "ready", "reasons": []},
        "cwd": None,
        "port": None,
        "emoji": app.get("emoji"),
        "glyph": app.get("glyph"),
        "icon": app.get("icon"),
        "favicon": app.get("favicon"), "openUrl": app.get("openUrl"),
        "running": running,
        "pid": engine_pids[0] if engine_pids else None,
        "uptimeSec": uptime,
        "kind": app.get("kind") or "service",
        "attached": False,
        "lastExit": scheduled_task_last_exit(app, task),
        "health": health,
        "ports": [],
        "openHosts": {},
        "listening": False,
        "portOccupied": False,
        "portOccupiedPid": None,
        "portOwner": None,
        "portConflict": False,
        "portConflictApps": [],
        "legacyManaged": False,
    }


def elevation_broker_public(status):
    if status is None:
        return {
            "installed": False, "verified": False,
            "running": False, "unlocked": False, "stopSupported": False,
            "scheduledTaskSupported": False,
            "issue": None,
        }
    issue = getattr(status, "issue", None)
    return {
        "installed": bool(getattr(status, "installed", False)),
        "verified": bool(getattr(status, "verified", False)),
        "running": bool(getattr(status, "running", False)),
        "unlocked": bool(getattr(status, "unlocked", False)),
        "stopSupported": bool(getattr(status, "stop_supported", False)),
        "scheduledTaskSupported": bool(
            getattr(status, "scheduled_supported", False)
        ),
        "issue": ({
            "code": issue.code, "message": issue.message,
        } if issue is not None else None),
    }


def elevated_task_last_exit(app, result):
    if (not isinstance(result, ElevatedTaskResult) or not result.ok
            or not result.found or result.running
            or result.completed_at is None):
        return app.get("lastExit")
    started_at = result.started_at
    duration = (
        round(max(0.0, (result.completed_at - started_at) / 1000.0), 3)
        if isinstance(started_at, int) else None
    )
    manually_stopped = result.manually_stopped
    code = None if manually_stopped else result.exit_code
    return {
        "status": "stopped" if manually_stopped else classify_task_exit(code),
        "code": code,
        "at": int(result.completed_at / 1000),
        "startedAt": started_at,
        "durationSec": duration,
    }


def elevated_task_app_row(app, broker_status, result=None):
    broker = elevation_broker_public(broker_status)
    query_ok = isinstance(result, ElevatedTaskResult) and result.ok
    running = bool(query_ok and result.found and result.running)
    unlocked = bool(
        broker["installed"] and broker["verified"] and broker["unlocked"]
    )
    query_failed = bool(result is not None and not query_ok)
    if query_failed:
        detail = result.error or "管理员批处理状态查询失败。"
        issue_code = result.code or "BROKER_ELEVATED_TASK_QUERY_FAILED"
    elif not broker["installed"]:
        detail = "管理员启动代理尚未安装。"
        issue_code = "BROKER_NOT_INSTALLED"
    elif not broker["verified"]:
        detail = "管理员启动代理定义无法验证，需要重新安装。"
        issue_code = "BROKER_TASK_MISMATCH"
    else:
        detail = "本次 Local Ops 会话尚未输入解锁密码。"
        issue_code = "BROKER_SESSION_LOCKED"
    blocking = query_failed or (not running and not unlocked)
    issues = [] if not blocking else [{
        "kind": "elevation-broker-locked",
        "severity": "error",
        "title": "管理员批处理不可用",
        "detail": detail,
        "fix": "请完成代理安装或输入本次会话的解锁密码。",
        "action": (
            "install-elevation-broker"
            if not broker["installed"] or not broker["verified"]
            else "unlock-elevation-broker"
        ),
    }]
    uptime = None
    if running and isinstance(result.started_at, int):
        uptime = max(0, int(runtime_context().time.time() - result.started_at / 1000.0))
    return {
        **keep_alive_row_fields(app),
        "id": app["id"], "name": app["name"], "command": app["command"],
        "commandSpec": app.get("commandSpec"),
        "runtimeIdentity": None,
        "runtimeSource": "windowsElevationBrokerTask",
        "scheduledTask": None,
        "scheduledTaskPath": None,
        "scheduledTaskControlAvailable": False,
        "dockerResource": None,
        "docker": None,
        "elevated": True,
        "elevationBroker": broker,
        "lifecycleStatus": (
            "unknown" if query_failed else "running" if running else "stopped"
        ),
        "controlAvailable": bool(unlocked and not query_failed),
        "deleteAvailable": not query_failed,
        "runtimeIssue": (
            {"code": issue_code, "message": detail} if blocking else None
        ),
        "importStatus": "ready",
        "platformCompatibility": {"status": "ready", "reasons": []},
        "cwd": app.get("cwd"), "port": None,
        "emoji": app.get("emoji"), "glyph": app.get("glyph"),
        "icon": app.get("icon"), "favicon": app.get("favicon"), "openUrl": app.get("openUrl"),
        "running": running,
        "pid": result.process_id if running else None,
        "uptimeSec": uptime,
        "kind": "task", "attached": False,
        "lastExit": elevated_task_last_exit(app, result),
        "health": {
            "status": "error" if blocking else "ok",
            "blocking": blocking,
            "issues": issues,
        },
        "ports": [], "openHosts": {}, "listening": False,
        "portOccupied": False, "portOccupiedPid": None, "portOwner": None,
        "portConflict": False, "portConflictApps": [], "legacyManaged": False,
    }


def elevated_program_app_row(
        app, broker_status, program_processes=None, *, observation_failed=False):
    broker = elevation_broker_public(broker_status)
    command_spec = _program_spec(app)
    spec_valid = command_spec is not None
    matches = (
        match_program(command_spec, program_processes or {}, process_owned_by_current)
        if spec_valid and not observation_failed else ProgramMatches([], [], False)
    )
    observed = matches.observed
    representative = max(
        observed,
        key=lambda item: (int(item[1].get("etime") or 0), -item[0]),
        default=None,
    )
    running = bool(observed)
    observed_processes = matches.identities
    program_identity_verified = matches.verified
    program_stop_available = (
        program_identity_verified and broker["stopSupported"]
    )
    unlocked = (
        spec_valid and broker["installed"]
        and broker["verified"] and broker["unlocked"]
    )
    if not spec_valid:
        detail = "收藏的程序不是有效的 absolute EXE。"
        action = "edit-command"
    elif not broker["installed"]:
        detail = "管理员启动代理尚未安装。"
        action = "install-elevation-broker"
    elif not broker["verified"]:
        detail = "管理员启动代理定义无法验证，需要重新安装。"
        action = "install-elevation-broker"
    else:
        detail = "本次 Local Ops 会话尚未输入解锁密码。"
        action = "unlock-elevation-broker"
    issues = [] if unlocked else [{
        "kind": "elevation-broker-locked",
        "severity": "error",
        "title": "管理员启动未解锁",
        "detail": detail,
        "fix": "请完成代理安装或输入本次会话的解锁密码。",
        "action": action,
    }]
    row = {
        **keep_alive_row_fields(app),
        "id": app["id"], "name": app["name"], "command": app["command"],
        "commandSpec": app.get("commandSpec"),
        "runtimeIdentity": None,
        "runtimeSource": "windowsElevationBroker",
        "scheduledTask": None,
        "scheduledTaskPath": None,
        "scheduledTaskControlAvailable": False,
        "dockerResource": None, "docker": None,
        "elevated": True,
        "elevationBroker": broker,
        "lifecycleStatus": "running" if running else "stopped",
        "controlAvailable": bool(
            program_stop_available if running else
            unlocked and getattr(runtime_context().PLATFORM.capabilities, "launch_elevated", False)
        ),
        "deleteAvailable": True,
        "runtimeIssue": (
            None if program_stop_available or (not running and unlocked)
            else {
                "code": "PROGRAM_STOP_UNVERIFIED",
                "message": "程序正在运行，但进程身份受保护，无法安全停止。",
            } if running else {
                "code": "ELEVATION_BROKER_LOCKED", "message": detail,
            }
        ),
        "importStatus": "ready",
        "platformCompatibility": {"status": "ready", "reasons": []},
        "cwd": app.get("cwd"), "port": None,
        "emoji": app.get("emoji"), "glyph": app.get("glyph"),
        "icon": app.get("icon"), "favicon": app.get("favicon"), "openUrl": app.get("openUrl"),
        "running": running,
        "pid": representative[0] if representative else None,
        "uptimeSec": (
            int(representative[1]["etime"])
            if representative and isinstance(
                representative[1].get("etime"), (int, float)
            ) else None
        ),
        "observedPids": [pid for pid, _ in observed],
        "observedProcesses": observed_processes,
        "observedOnly": bool(running and not program_stop_available),
        "programIdentityVerified": program_identity_verified,
        "programStopAvailable": program_stop_available,
        "observedRestricted": any(
            info.get("restricted") is True for _, info in observed
        ),
        "kind": "program", "attached": False,
        "lastExit": app.get("lastExit"),
        "health": {
            "status": "ok" if unlocked else "error",
            "blocking": not unlocked, "issues": issues,
        },
        "ports": [], "openHosts": {}, "listening": False,
        "portOccupied": False, "portOccupiedPid": None, "portOwner": None,
        "portConflict": False, "portConflictApps": [], "legacyManaged": False,
    }
    if observation_failed and spec_valid:
        row.update(
            lifecycleStatus="unknown", controlAvailable=False,
            runtimeIssue={
                "code": "PROGRAM_STOP_UNVERIFIED",
                "message": "无法确认程序运行状态，请刷新后重试。",
            },
        )
    return row


def docker_app_row(app, snapshot):
    resource = docker_resource(app)
    kind = resource.get("kind") if resource else None
    observed = snapshot.display_row(resource) if snapshot and resource else None
    snapshot_ok = snapshot is not None and snapshot.status is not ScanStatus.FAILED
    issues = []
    if not snapshot_ok:
        detail = (
            snapshot.issues[0].message
            if snapshot is not None and snapshot.issues else "Docker 状态不可用"
        )
        issues.append({
            "kind": "docker-unavailable", "severity": "error",
            "title": "Docker 不可用", "detail": detail,
            "fix": "请启动 Docker Desktop 并确认 docker CLI 可以连接本机 daemon。",
            "action": None,
        })
    elif kind == "container" and observed is None:
        issues.append({
            "kind": "docker-container-missing", "severity": "error",
            "title": "容器不存在", "detail": "收藏的 exact container ID 已不存在。",
            "fix": "请删除该收藏并重新选择当前容器。", "action": None,
        })
    elif kind == "compose":
        missing = [
            path for path in (resource.get("configFiles") or [])
            if not os.path.isfile(path)
        ]
        if not os.path.isdir(resource.get("workingDir") or "") or missing:
            issues.append({
                "kind": "docker-compose-config-missing", "severity": "error",
                "title": "Compose 配置不存在",
                "detail": "工作目录或 Compose 配置文件已移动。",
                "fix": "请重新收藏当前 Compose 项目。", "action": None,
            })
    running = bool(observed and observed.get("running"))
    blocking = bool(issues)
    control = (
        not blocking
        and bool(getattr(runtime_context().PLATFORM.capabilities, "control_docker", False))
    )
    runtime_source = (
        "dockerContainer" if kind == "container" else "dockerCompose"
    )
    issue = None
    if issues:
        issue = {"code": issues[0]["kind"], "message": issues[0]["detail"]}
    return {
        **keep_alive_row_fields(app),
        "id": app["id"], "name": app["name"], "command": app["command"],
        "commandSpec": app.get("commandSpec"),
        "runtimeIdentity": None,
        "runtimeSource": runtime_source,
        "scheduledTask": None,
        "scheduledTaskPath": None,
        "scheduledTaskControlAvailable": False,
        "dockerResource": resource,
        "docker": observed,
        "lifecycleStatus": "unknown" if not snapshot_ok else (
            "running" if running else "stopped"
        ),
        "controlAvailable": control,
        "deleteAvailable": True,
        "runtimeIssue": issue,
        "importStatus": "ready",
        "platformCompatibility": {"status": "ready", "reasons": []},
        "cwd": resource.get("workingDir") if kind == "compose" else None,
        "port": None,
        "emoji": app.get("emoji"), "glyph": app.get("glyph"),
        "icon": app.get("icon"), "favicon": app.get("favicon"), "openUrl": app.get("openUrl"),
        "running": running, "pid": None, "uptimeSec": None,
        "kind": "service", "attached": False,
        "lastExit": app.get("lastExit"),
        "health": {
            "status": "error" if blocking else "ok",
            "blocking": blocking, "issues": issues,
        },
        "ports": [], "openHosts": {}, "listening": False,
        "portOccupied": False, "portOccupiedPid": None, "portOwner": None,
        "portConflict": False, "portConflictApps": [], "legacyManaged": False,
    }


def build_apps(
        cfg, listeners, groups=None, scheduled_tasks=None, docker_snapshot=None,
        broker_status=None, program_processes=None,
        elevated_task_statuses=None, *, observations=None):
    """token 校验通过或严格命中旧版身份的进程才算 running。

    多张卡片可共享配置端口；只有当前真实监听者不属于本卡片时才返回
    “端口被其他进程占用”，不再把任意监听者误当成应用本身。
    """
    ctx = runtime_context()
    apps_cfg = cfg.get("apps") or []
    scheduled_tasks = scheduled_tasks or {}
    elevated_task_statuses = elevated_task_statuses or {}
    if observations is None:
        observations = _observe_processes(apps_cfg, listeners, groups, monitor=False)
    index = observations.index
    verified_owner = observations.owners
    programs = (program_processes if isinstance(program_processes, ProgramObservations)
                else ProgramObservations(ScanStatus.OK, program_processes or {}))

    apps = []
    probes = None
    for app in apps_cfg:
        if elevated_favorite(app):
            apps.append(ctx.elevated_program_app_row(
                app, broker_status, programs.candidates,
                observation_failed=programs.failed_for(app["id"]),
            ))
            continue
        if elevated_task(app):
            apps.append(elevated_task_app_row(
                app, broker_status, elevated_task_statuses.get(app["id"])
            ))
            continue
        if docker_resource(app):
            apps.append(docker_app_row(app, docker_snapshot))
            continue
        task_path = scheduled_task_path(app)
        if task_path:
            apps.append(scheduled_task_app_row(
                app, scheduled_tasks.get(task_path.casefold())
            ))
            continue
        runtime_state = observations.runtime_states.get(app["id"])
        managed_live = observations.managed.get(app["id"], [])
        legacy_pid = observations.legacy.get(app["id"])
        if (legacy_pid and
                (verified_owner.get(legacy_pid) or {}).get("id") != app.get("id")):
            legacy_pid = None
        live = managed_live or ([legacy_pid] if legacy_pid else [])
        lp = (
            (app.get("runtimeIdentity") or {}).get("rootPid")
            if ctx.PLATFORM.name == "windows" else app.get("lastPid")
        )
        pid = lp if lp in live else (live[0] if live else None)
        port = app.get("port")
        configured_listeners = index.pids_for(port)
        listening = bool(port and any(p in live for p in configured_listeners))
        conflicts = (port_conflict_pids(index, port, app, exclude_pids=live)
                     if configured_listeners and not listening else [])
        occupied = bool(conflicts)
        owner_pid = conflicts[0] if occupied else None
        port_owner = None
        if owner_pid:
            owner_info = observations.processes.get(owner_pid)
            mine = owner_pid != ctx.SELF_PID and process_owned_by_current(owner_info)
            if not mine:
                owner_info = {}
            owner_app = verified_owner.get(owner_pid) if mine else None
            owner_cwd = observations.cwds.get(owner_pid) if mine else None
            comm = owner_info.get("comm") or ""
            port_owner = {
                "pid": owner_pid,
                "openHost": listener_open_host(
                    index.listeners, port, {owner_pid}),
                "name": os.path.basename(comm) or "?",
                "cmd": owner_info.get("args") or comm,
                "cwd": owner_cwd,
                "project": project_name(owner_cwd),
                "uid": owner_info.get("uid"),
                "currentUser": mine,
                "uptimeSec": owner_info.get("etime"),
                "appId": owner_app.get("id") if owner_app else None,
                "appName": owner_app.get("name") if owner_app else None,
            }
        actual_ports = index.ports_for(live)
        open_hosts = {
            str(actual_port): listener_open_host(
                index.listeners, actual_port, live)
            for actual_port in actual_ports
        }
        if probes is None:
            # 只在这一帧内复用只读文件探测；启动、诊断和下帧都会重新检查。
            probes = PreflightProbes(
                snapshot=True,
                launch_path=lambda: ctx.build_launch_env("health-check").get("PATH"),
            )
        command_spec = app.get("commandSpec")
        if command_spec is None:
            command_spec = legacy_command_spec(app.get("command") or "")
        try:
            inspection = CommandInspection(
                command_spec, app.get("cwd"), ctx.PLATFORM.name, probes=probes,
            )
        except CommandSpecError as exc:
            inspection = None
            command_spec = legacy_command_spec(app.get("command") or "")
            compatibility = {
                "status": "blocked",
                "reasons": [{
                    "code": "COMMAND_SPEC_INVALID",
                    "message": str(exc),
                }],
            }
        try:
            # macOS 健康检查使用原始命令和实际启动 PATH，不能用兼容性判定代替。
            health = (
                inspection.health if inspection is not None and ctx.PLATFORM.name == "windows"
                else ctx.inspect_app_health(app, probes=probes)
            )
        except Exception as exc:
            LOG.warning("检查应用配置失败（%s）：%s", app.get("id"), exc)
            health = {"status": "unknown", "blocking": False, "issues": []}
        if inspection is not None:
            command_spec = inspection.spec
            compatibility = inspection.compatibility()
            if (app.get("importStatus") == "blocked"
                    and compatibility.get("status") != "blocked"):
                compatibility = {
                    "status": "blocked",
                    "reasons": [{
                        "code": "COMMAND_SPEC_INVALID",
                        "message": "The stored command requires correction.",
                    }],
                }
        apps.append({
            **keep_alive_row_fields(app),
            "id": app["id"], "name": app["name"], "command": app["command"],
            "commandSpec": command_spec,
            "runtimeIdentity": app.get("runtimeIdentity"),
            "runtimeSource": "managed",
            "scheduledTask": None,
            "scheduledTaskPath": None,
            "scheduledTaskControlAvailable": False,
            "dockerResource": None,
            "docker": None,
            "lifecycleStatus": (
                runtime_state["status"]
                if runtime_state is not None
                else ("running" if live else "stopped")
            ),
            "controlAvailable": (
                runtime_state["controlAvailable"]
                if runtime_state is not None else True
            ),
            "deleteAvailable": (
                runtime_state["deleteAvailable"]
                if runtime_state is not None else True
            ),
            "runtimeIssue": (
                runtime_state["issue"] if runtime_state is not None else None
            ),
            "importStatus": compatibility.get("status", "blocked"),
            "platformCompatibility": compatibility,
            "cwd": app.get("cwd"), "port": port,
            "emoji": app.get("emoji"), "glyph": app.get("glyph"), "icon": app.get("icon"),
            "favicon": app.get("favicon"), "openUrl": app.get("openUrl"),
            "running": (
                runtime_state["running"]
                if runtime_state is not None else bool(live)
            ), "pid": pid,
            "uptimeSec": observations.processes.get(pid, {}).get("etime") if pid else None,
            "kind": app.get("kind") or "service",
            "attached": bool(app.get("attached")),
            "lastExit": public_last_exit(app),
            "health": health,
            "ports": actual_ports,
            "openHosts": open_hosts,
            "listening": listening,
            "portOccupied": occupied,
            "portOccupiedPid": owner_pid,
            "portOwner": port_owner,
            # 多张停止卡片可以共享常见开发端口；只有真正启动时的监听占用
            # 才是冲突。字段保留给旧前端兼容，但不再表示配置重复。
            "portConflict": False,
            "portConflictApps": [],
            "legacyManaged": bool(legacy_pid),
        })
    return apps


def build_state(cfg, console_port, config_health=None):
    ctx = runtime_context()
    frame = getattr(type(ctx.PLATFORM), "display_metrics_frame", None)
    with frame(ctx.PLATFORM) if frame is not None else nullcontext():
        return _build_state(cfg, console_port, config_health)


def _build_state(cfg, console_port, config_health):
    ctx = runtime_context()
    _begin_platform_scan_cycle()
    degraded_reasons = []
    visibility_notices = []
    apps_cfg = cfg.get("apps") or []
    needs_groups = ctx.PLATFORM.name != "windows" and any(
        app.get("runToken")
        and isinstance(app.get("lastPgid") or app.get("lastPid"), int)
        for app in apps_cfg)
    try:
        groups = ctx.pgid_members_map() if needs_groups else {}
    except Exception:
        LOG.exception("构建受控进程组状态失败")
        groups = {}
        degraded_reasons.append({"component": "process_groups"})
    observations = None
    try:
        observations = _observe_processes(
            apps_cfg, ctx.scan_listeners(), groups, monitor=True)
        services, listeners = ctx.build_services(cfg, groups, observations)
    except Exception:
        LOG.exception("构建服务监控状态失败")
        services = []
        listeners = observations.index.listeners if observations else set()
        degraded_reasons.append({"component": "services"})
    try:
        scheduled_tasks = build_scheduled_task_index(cfg)
    except Exception:
        LOG.exception("构建 Windows 计划任务状态失败")
        scheduled_tasks = {}
        if any(scheduled_task_path(app) for app in (cfg.get("apps") or [])):
            degraded_reasons.append({"component": "scheduled_tasks"})
    try:
        docker_snapshot = build_docker_snapshot(cfg)
        if (docker_snapshot is not None
                and docker_snapshot.status is ScanStatus.FAILED):
            degraded_reasons.append({
                "component": "docker",
                "error": (
                    docker_snapshot.issues[0].message
                    if docker_snapshot.issues else "Docker 状态不可用"
                ),
            })
    except Exception as exc:
        LOG.exception("构建 Docker 状态失败")
        docker_snapshot = DockerSnapshot(ScanStatus.FAILED)
        if any(docker_resource(app) for app in (cfg.get("apps") or [])):
            degraded_reasons.append({"component": "docker", "error": str(exc)})
    try:
        broker_status = (
            ctx.PLATFORM.elevation_broker_status()
            if getattr(ctx.PLATFORM.capabilities, "manage_elevation_broker", False)
            else None
        )
    except Exception as exc:
        LOG.exception("构建管理员启动代理状态失败")
        broker_status = None
        if any(
                elevated_favorite(app) or elevated_task(app)
                for app in (cfg.get("apps") or [])):
            degraded_reasons.append({
                "component": "elevation_broker", "error": str(exc),
            })
    elevated_task_statuses = {}
    if broker_status is not None and getattr(broker_status, "running", False):
        for app in cfg.get("apps") or []:
            if not elevated_task(app):
                continue
            try:
                result = ctx.PLATFORM.query_elevated_task(app["id"])
            except Exception as exc:
                result = ElevatedTaskResult(
                    False, error=str(exc),
                    code="BROKER_ELEVATED_TASK_QUERY_FAILED",
                )
            elevated_task_statuses[app["id"]] = result
            if not result.ok:
                degraded_reasons.append({
                    "component": "elevated_tasks",
                    "error": result.error or result.code,
                })
    program_processes, watched = _build_keyword_views(cfg, broker_status, degraded_reasons)
    try:
        apps = ctx.build_apps(
            cfg, listeners, groups, scheduled_tasks, docker_snapshot,
            broker_status, program_processes, elevated_task_statuses,
            observations=observations,
        )
    except Exception:
        LOG.exception("构建启动台状态失败")
        apps = []
        degraded_reasons.append({"component": "apps"})
    if ctx.VERSION_LOAD_ERROR:
        degraded_reasons.append(
            {"component": "version", "error": ctx.VERSION_LOAD_ERROR})
    for issue in (config_health or {}).get("issues", []):
        degraded_reasons.append({"component": "config", "error": issue})
    for issue in _consume_platform_scan_issues():
        if getattr(issue, "degrades", True):
            reason = {
                "component": issue.component,
                "code": issue.code,
                "error": issue.message,
            }
            if reason not in degraded_reasons:
                degraded_reasons.append(reason)
        else:
            notice = {
                "component": issue.component,
                "code": issue.code,
                "message": issue.message,
            }
            if notice not in visibility_notices:
                visibility_notices.append(notice)
    platform_metadata = ctx.PLATFORM.platform_metadata()
    platform_name = platform_metadata.get("platform", ctx.PLATFORM.name)
    controller_elevated = bool(platform_metadata.get("controllerElevated", False))
    if controller_elevated:
        degraded_reasons.append({
            "component": "security",
            "code": "CONTROLLER_ELEVATED_UNSAFE",
            "error": "Local Ops controller is running with administrator elevation",
        })
    if platform_name == "windows":
        launch_instruction = "运行 python server.py 启动总控台。"
        lifecycle_notice = (
            "仅可控制由 Local Ops 创建且身份验证完整的 Windows Job；"
            "当前项目不可控时请查看诊断。"
        )
        shortcut_modifier = "Ctrl"
    else:
        launch_instruction = "运行 start.command 或打开总控台应用。"
        lifecycle_notice = "仅对总控台验证启动的进程提供生命周期控制。"
        shortcut_modifier = "⌘"
    return {
        "services": services,
        "watched": watched,
        "apps": apps,
        "watchedKeywords": cfg.get("watchedKeywords") or [],
        "consolePort": console_port,
        "consolePid": ctx.SELF_PID,
        "consoleCwd": ctx.BASE_DIR,
        "logicalCpuCount": max(1, os.cpu_count() or 1),
        "version": ctx.APP_VERSION,
        "schemaVersion": cfg.get("schemaVersion", CURRENT_SCHEMA_VERSION),
        "platform": platform_name,
        "capabilities": dict(platform_metadata.get("capabilities") or {}),
        "elevationBroker": elevation_broker_public(broker_status),
        "platformInfo": {
            "shortcutModifier": shortcut_modifier,
            "dataDir": ctx.DATA_DIR,
            "logsDir": ctx.LOGS_DIR,
            "consoleLogPath": os.path.join(ctx.LOGS_DIR, "console.log"),
            "launchInstruction": launch_instruction,
            "lifecycleNotice": lifecycle_notice,
            "controllerElevated": controller_elevated,
        },
        "degraded": bool(degraded_reasons),
        "degradedReasons": degraded_reasons,
        "visibilityNotices": visibility_notices,
        "configHealth": dict(config_health or {}),
        "uiTheme": cfg.get("uiTheme") or DEFAULT_UI_THEME,
        "themes": ctx.list_themes(),
    }


# ---------------------------------------------------------------- 状态快照缓存
# 每次快照要跑多类平台观察；缓存用于合并长连接校准与并发请求，
# 慢查询另有短缓存。配置/进程变更时 invalidate 立即失效。
# cache lock 只保护元数据；完整构建由独立 build lock 串行合并。
STATE_CACHE_TTL = 2.2  # 秒
_state_cache_lock = threading.Lock()
_state_build_lock = threading.Lock()
_state_cache = {"mono": 0.0, "state": None, "epoch": 0}
# 前端长连接订阅同一个广播器：只在快照真的变化时推送，页面不按固定频率轮询。
STATE_BROADCASTER = StateBroadcaster(logger=LOG)


def invalidate_state_cache():
    ctx = runtime_context()
    _watched_snapshot_cache.clear()
    with ctx._state_cache_lock:
        ctx._state_cache["state"] = None
        ctx._state_cache["config"] = None
        ctx._state_cache["epoch"] = int(ctx._state_cache.get("epoch", 0)) + 1
    ctx.STATE_BROADCASTER.notify()


def _cached_state(cfg, console_port):
    """A newly bound console must never inherit another instance's state."""
    ctx = runtime_context()
    with ctx._state_cache_lock:
        if (ctx._state_cache.get("config") is cfg
                and ctx._state_cache.get("port") == console_port
                and ctx.time.monotonic() - ctx._state_cache["mono"] < ctx.STATE_CACHE_TTL):
            return ctx._state_cache["state"]
    return None


def get_state_snapshot(cfg, console_port):
    ctx = runtime_context()
    cached = _cached_state(cfg, console_port)
    if cached is not None:
        return cached
    with ctx._state_build_lock:
        cached = _cached_state(cfg, console_port)
        if cached is not None:
            return cached

        while True:
            with ctx._state_cache_lock:
                epoch = int(ctx._state_cache.get("epoch", 0))
            config_snapshot = cfg.snapshot()
            config_health = cfg.health_info()
            state = ctx.build_state(config_snapshot, console_port, config_health)
            with ctx._state_cache_lock:
                if epoch != int(ctx._state_cache.get("epoch", 0)):
                    continue
                ctx._state_cache["config"] = cfg
                ctx._state_cache["port"] = console_port
                ctx._state_cache["mono"] = ctx.time.monotonic()
                ctx._state_cache["state"] = state
                return state


def build_health(cfg):
    """不执行 ps/lsof 的轻量健康检查。"""
    ctx = runtime_context()
    health = cfg.health_info()
    issues = list(health.get("issues") or [])
    if ctx.VERSION_LOAD_ERROR:
        issues.append("VERSION 读取失败: %s" % ctx.VERSION_LOAD_ERROR)
    for label, path in (("data", ctx.DATA_DIR), ("icons", ctx.ICONS_DIR),
                        ("logs", ctx.LOGS_DIR)):
        if not os.path.isdir(path):
            issues.append("%s 目录不存在" % label)
        elif not os.access(path, os.R_OK | os.W_OK | os.X_OK):
            issues.append("%s 目录不可读写" % label)
        elif ctx.PLATFORM.name == "windows":
            try:
                ctx.PLATFORM.verify_private_directory(path)
            except (OSError, PermissionError) as e:
                issues.append("%s 目录 ACL 不符合私有权限要求: %s" % (label, e))
        else:
            try:
                mode = os.lstat(path).st_mode
                if stat.S_ISLNK(mode) or mode & 0o077:
                    issues.append("%s 目录权限不是 0700" % label)
            except OSError as e:
                issues.append("无法检查 %s 目录: %s" % (label, e))
    for label, path in (("config", ctx.CONFIG_PATH),
                        ("configBackup", ctx.CONFIG_PATH + ".bak")):
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            if label == "config":
                issues.append("主配置文件不存在")
            continue
        except OSError as e:
            issues.append("无法检查 %s: %s" % (label, e))
            continue
        if ctx.PLATFORM.name == "windows":
            try:
                ctx.PLATFORM.verify_private_file(path)
            except (OSError, PermissionError) as e:
                issues.append("%s 文件 ACL 不符合私有权限要求: %s" % (label, e))
        elif not stat.S_ISREG(mode) or mode & 0o077:
            issues.append("%s 文件权限不是 0600" % label)
    degraded = bool(issues)
    return {
        "ok": not degraded,
        "status": "degraded" if degraded else "ok",
        "version": ctx.APP_VERSION,
        "schemaVersion": cfg.schema_version,
        "degraded": degraded,
        "issues": issues,
        "config": health,
    }


def list_themes():
    """扫描 static/themes/*.json 主题清单（css 文件必须存在），供注册切换。
    默认主题固定排在首位，其余按文件名排序。"""
    try:
        directory = runtime_context().THEMES_DIR
        stamp = os.stat(directory).st_mtime_ns
        with os.scandir(directory) as entries:
            manifests = tuple(sorted(
                (entry.name, entry.stat().st_mtime_ns) for entry in entries
                if entry.name.endswith(".json")))
    except OSError:
        return []
    return [dict(theme, colors=list(theme["colors"]))
            for theme in _theme_manifests(directory, stamp, manifests)]


@functools.lru_cache(maxsize=1)
def _theme_manifests(directory, stamp, manifests):
    themes = []
    for name, _ in manifests:
        try:
            with open(os.path.join(directory, name), "r", encoding="utf-8") as f:
                meta = json.load(f)
            theme_id = str(meta.get("id") or os.path.splitext(name)[0])
            if not theme_id or not os.path.isfile(
                    os.path.join(directory, theme_id + ".css")):
                continue
            themes.append({
                "id": theme_id,
                "name": str(meta.get("name") or theme_id),
                "author": str(meta.get("author") or ""),
                "desc": str(meta.get("desc") or ""),
                "colors": [str(c) for c in (meta.get("colors") or [])][:6],
            })
        except Exception:
            LOG.exception("读取主题清单失败: %s", name)
    themes.sort(key=lambda t: t["id"] != DEFAULT_UI_THEME)
    return themes
