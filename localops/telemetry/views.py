import ntpath
import os

from localops.platform.contracts import ScanStatus
from localops.runtime_context import runtime_context
from localops.settings import LOG
from localops.state_observations import (
    ListenerIndex, ProcessObservations, ProgramObservations, listener_open_host,
)
from localops.telemetry.identity import (
    _program_spec, docker_resource, elevated_favorite, elevated_task,
    scheduled_task_path,
)
from localops.telemetry.origin import (
    _display_process_details, attribute_origin, origin_snapshot,
)
from localops.telemetry.process_index import (
    _record_platform_issues, classify_group, process_owned_by_current, project_name,
)
from localops.telemetry.snapshot_caches import (
    _cached_program_process_snapshot, _watched_snapshot_cache,
)


def _observe_processes(apps, listeners, groups, *, monitor):
    """Collect one consistent set of display facts for both views in this build."""
    ctx = runtime_context()
    index = ListenerIndex(listeners)
    requested = set(index.by_pid) if monitor else {
        pid for app in apps for pid in index.pids_for(app.get("port"))
    }
    runtime_states = {}
    legacy = {}
    if ctx.PLATFORM.name == "windows":
        read_listeners = getattr(ctx.PLATFORM, "display_processes", None)
        if requested and callable(read_listeners):
            snapshot = read_listeners(requested)
            _record_platform_issues(snapshot.status, snapshot.issues)
            processes = snapshot.processes
        else:
            processes = ctx.ps_snapshot(requested) if requested else {}
        runtime_states = {
            app["id"]: ctx.inspect_windows_runtime(app) for app in apps
            if not scheduled_task_path(app) and not docker_resource(app)
            and not elevated_favorite(app) and not elevated_task(app)
        }
        managed = {
            app_id: list(state["members"])
            for app_id, state in runtime_states.items()
            if state["verified"] and state["status"] in ("running", "stopping")
        }
    else:
        managed, processes, _ = ctx.managed_process_index(
            apps, groups, include_pids=requested)
    # An occupied port alone does not authorize reading a process directory.
    cwd_pids = {
        pid for pid in requested
        if pid != ctx.SELF_PID and process_owned_by_current(processes.get(pid))
    }
    cwds = _display_process_details("process_cwds", ctx.lsof_cwds, cwd_pids)
    if ctx.PLATFORM.name != "windows":
        for app in apps:
            if managed.get(app["id"]) or not (app.get("lastPid") or app.get("attached")):
                continue
            pid = ctx.legacy_managed_pid(app, index, processes, cwds)
            if pid:
                legacy[app["id"]] = pid
    claims = {**managed, **{key: [pid] for key, pid in legacy.items()}}
    owners = ctx.listener_app_owners(
        apps, listeners, processes, cwds, managed_override=claims)
    return ProcessObservations(
        index, processes, cwds, managed, legacy, owners, runtime_states)


def build_services(cfg, groups=None, observations=None):
    """返回 (services, listeners)。只含当前用户进程，排除控制台自身。"""
    ctx = runtime_context()
    if observations is None:
        observations = _observe_processes(
            cfg.get("apps") or [], ctx.scan_listeners(), groups, monitor=True)
    listeners = observations.index.listeners
    snap = observations.processes
    cwds = observations.cwds
    mine_pids = {pid for pid in observations.index.by_pid
                 if pid != ctx.SELF_PID and process_owned_by_current(snap.get(pid))}
    origin_table = _display_process_details("process_parents", origin_snapshot, mine_pids)

    hidden = set(cfg.get("hidden") or [])
    pinned = set(cfg.get("pinned") or [])
    promoted = set(cfg.get("promoted") or [])
    services = []
    for pid, port in sorted(listeners, key=lambda x: (x[1], x[0])):
        if pid not in mine_pids:
            continue
        info = snap[pid]
        comm = info.get("comm") or ""
        args = info.get("args") or comm
        name = os.path.basename(comm) if comm else "?"
        key = "%s:%d" % (name, port)
        cwd = cwds.get(pid)
        app = observations.owners.get(pid)
        services.append({
            "key": key,
            # key 保持 name:port 以兼容既有隐藏/置顶配置；instanceKey 用于
            # 区分同名同端口在不同时间出现的新进程，以及极少数共享监听。
            "instanceKey": "%d:%d" % (pid, port),
            "pid": pid, "name": name, "port": port,
            "openHost": listener_open_host(listeners, port, {pid}),
            "cwd": cwd, "project": project_name(cwd), "cmd": args,
            "cpu": info["cpu"], "mem": info["mem"], "uptimeSec": info["etime"],
            "group": classify_group(key, name, comm, args, cwd, promoted),
            "pinned": key in pinned, "hidden": key in hidden,
            "promoted": key in promoted,
            "appId": app["id"] if app else None,
            "appName": app["name"] if app else None,
            # 来源溯源（尽力判断）：哪个应用/AI 助手启动了这个进程
            "origin": attribute_origin(pid, origin_table),
        })
    return services, listeners


def _watch_terms(keywords):
    normalized = []
    seen_keywords = set()
    for keyword in (keywords or []):
        if not isinstance(keyword, str) or not keyword.strip():
            continue
        keyword = keyword.strip()
        lowered = keyword.casefold()
        if lowered in seen_keywords:
            continue
        seen_keywords.add(lowered)
        normalized.append((keyword, lowered))
    return normalized


def build_watched(keywords, *, snapshot=None):
    """关注进程：每个 PID 只返回一次，并合并它命中的全部关键字。"""
    ctx = runtime_context()
    normalized = _watch_terms(keywords)
    if not normalized:
        return []
    if snapshot is None:
        snapshot = ctx.PLATFORM.processes_matching_keywords(
            [keyword for keyword, _ in normalized]
        )
    _record_platform_issues(snapshot.status, snapshot.issues)
    snap = snapshot.processes
    result = []
    for pid, info in sorted(snap.items()):
        if pid == ctx.SELF_PID or not process_owned_by_current(info):
            continue
        name = os.path.basename(info.get("comm") or "") or "?"
        if name in ("ps", "lsof"):
            continue
        args = info.get("args") or ""
        args_lower = args.casefold()
        matched = [keyword for keyword, lowered in normalized
                   if lowered in args_lower]
        if not matched:
            continue
        result.append({"pid": pid, "name": name, "cmd": args,
                       "cpu": info["cpu"], "mem": info["mem"],
                       "uptimeSec": info["etime"],
                       # keyword 保留给旧前端，keywords 提供无损结构化数据。
                       "keyword": "、".join(matched), "keywords": matched})
    return result


def build_program_process_snapshot(cfg, broker_status=None, *, group_query=None):
    executables = []
    for app in cfg.get("apps") or []:
        if not elevated_favorite(app):
            continue
        spec = _program_spec(app)
        if spec is not None:
            executables.append(ntpath.basename(spec["executable"]))
    names = sorted(set(executables), key=str.casefold)
    if runtime_context().PLATFORM.name != "windows" or not names:
        return ProgramObservations(ScanStatus.OK)
    return _cached_program_process_snapshot(cfg, names, broker_status, group_query)


def _build_keyword_views(cfg, broker_status, degraded_reasons):
    """Share native discovery on a cold frame, never cache watch or broker rows together."""
    ctx = runtime_context()
    keywords = cfg.get("watchedKeywords")
    grouped = getattr(ctx.PLATFORM, "processes_matching_groups", None)
    watched_snapshot = None
    query = None
    if (ctx.PLATFORM.name == "windows" and callable(grouped)
            and isinstance(keywords, (list, tuple)) and keywords):
        terms = [keyword for keyword, _ in _watch_terms(keywords)]
        if terms:
            def query(names):
                nonlocal watched_snapshot
                watched_snapshot, candidates = grouped(terms, names)
                return candidates

    try:
        programs = ctx.build_program_process_snapshot(cfg, broker_status, group_query=query)
    except Exception as exc:
        LOG.exception("构建程序运行观察状态失败")
        programs = ProgramObservations(ScanStatus.FAILED)
        if any(elevated_favorite(app) for app in (cfg.get("apps") or [])):
            degraded_reasons.append({"component": "program_processes", "error": str(exc)})
    try:
        # Grouped rows belong exclusively to this frame. Cache only dedicated
        # display queries, never a source of program identity or authority.
        if ctx.PLATFORM.name == "windows":
            terms = tuple(keyword for keyword, _ in _watch_terms(keywords))
            if not terms or watched_snapshot is not None:
                _watched_snapshot_cache.clear()
            else:
                owner = ctx.PLATFORM
                watched_snapshot = _watched_snapshot_cache.read(
                    owner, owner.processes_matching_keywords, terms,
                    lambda _: owner.processes_matching_keywords(list(terms)))
        watched = ctx.build_watched(keywords, snapshot=watched_snapshot)
    except Exception:
        LOG.exception("构建关注进程状态失败")
        watched = []
        degraded_reasons.append({"component": "watched"})
    return programs, watched
