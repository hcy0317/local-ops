import json
import ntpath

from localops.observation_cache import ObservationCache
from localops.platform.contracts import PlatformIssue, PlatformScanError, ScanStatus
from localops.runtime_context import runtime_context
from localops.state_observations import ProgramObservations
from localops.telemetry.identity import _program_spec, docker_resource, elevated_favorite
from localops.telemetry.process_index import _record_platform_issues


_PLATFORM_SNAPSHOT_CACHE_TTL = 15.0
_watched_snapshot_cache = ObservationCache(
    ttl=6.0, cache_if=lambda snapshot: snapshot.status is not ScanStatus.FAILED)
_scheduled_task_snapshot_cache = ObservationCache(_PLATFORM_SNAPSHOT_CACHE_TTL)
_docker_snapshot_cache = ObservationCache(_PLATFORM_SNAPSHOT_CACHE_TTL)
# A visible subscription samples six times in 15 seconds. Allow brief PID churn
# without retaining every parent table seen over the life of the controller.
_origin_process_snapshot_cache = ObservationCache(
    _PLATFORM_SNAPSHOT_CACHE_TTL, capacity=8,
    cache_if=lambda snapshot: snapshot.status is not ScanStatus.FAILED)
_program_process_snapshot_cache = ObservationCache(
    _PLATFORM_SNAPSHOT_CACHE_TTL,
    cache_if=lambda snapshot: snapshot.status is not ScanStatus.FAILED and not snapshot.unavailable)


_SNAPSHOTS = {
    "watched": (_watched_snapshot_cache,),
    "programs": (_origin_process_snapshot_cache, _program_process_snapshot_cache),
    "scheduled": (_scheduled_task_snapshot_cache,),
    "docker": (_docker_snapshot_cache,),
}


def clear_platform_snapshot_cache(component):
    """Program mutations invalidate watched keyword results as well."""
    groups = _SNAPSHOTS if component == "all" else (
        ("programs", "watched") if component == "programs" else (component,))
    for name in groups:
        for cache in _SNAPSHOTS.get(name, ()):
            cache.clear()


def clear_platform_snapshot_caches():
    clear_platform_snapshot_cache("all")


def _cached_scheduled_task_snapshot(paths):
    owner = runtime_context().PLATFORM
    key = tuple(sorted(path.casefold() for path in paths))
    return _scheduled_task_snapshot_cache.read(
        owner, owner.scheduled_tasks, key, lambda _: owner.scheduled_tasks(paths))


def _cached_docker_snapshot():
    owner = runtime_context().DOCKER
    return _docker_snapshot_cache.read(
        owner, owner.discover, None, lambda _: owner.discover())


def _cached_origin_process_snapshot(pids):
    owner = runtime_context().PLATFORM
    key = frozenset(pids)
    return _origin_process_snapshot_cache.read(
        owner, owner.process_parents, key, lambda _: owner.process_parents(set(key)))


def _cached_program_process_snapshot(cfg, names, broker_status, group_query=None):
    owner = runtime_context().PLATFORM
    elevated_apps = [
        app for app in (cfg.get("apps") or [])
        if elevated_favorite(app)
    ]
    key = (
        tuple(names),
        tuple(
            (
                app.get("id"),
                json.dumps(
                    app.get("commandSpec"), sort_keys=True,
                    ensure_ascii=False, default=str,
                ),
                app.get("cwd"),
            )
            for app in elevated_apps
        ),
        bool(getattr(broker_status, "unlocked", False)),
        bool(getattr(broker_status, "stop_supported", False)),
    )

    def load(previous):
        query = group_query or owner.processes_matching_keywords
        # Missing or argument-sensitive favorites require the full command-line
        # query. The last sample is only a cost hint, never current evidence.
        fast = getattr(owner, "processes_matching_executables", None)
        if (group_query is None and callable(fast) and previous is not None
                and previous.status is ScanStatus.OK and elevated_apps
                and all(isinstance(app.get("commandSpec"), dict)
                        and app["commandSpec"].get("args") == []
                        for app in elevated_apps)):
            seen = {ntpath.basename(info["comm"]).casefold()
                    for info in previous.processes.values()
                    if isinstance(info.get("comm"), str)}
            if all(name.casefold() in seen for name in names):
                query = fast
        return _observe_program_processes(
            owner, query, elevated_apps, names, broker_status)

    snapshot = _program_process_snapshot_cache.read(
        owner, owner.processes_matching_keywords, key, load)
    _record_platform_issues(snapshot.status, snapshot.issues)
    return snapshot


def _observe_program_processes(owner, query, elevated_apps, names, broker_status):
    snapshot = query(names)
    if snapshot.status is ScanStatus.FAILED:
        return ProgramObservations(ScanStatus.FAILED, issues=snapshot.issues)
    processes = dict(snapshot.processes)
    issues = list(snapshot.issues)
    unavailable = set()
    if (bool(getattr(broker_status, "unlocked", False))
            and bool(getattr(broker_status, "stop_supported", False))):
        for app in elevated_apps:
            spec = _program_spec(app)
            if spec is None:
                continue
            try:
                observed = owner.observe_elevated(spec, app.get("cwd"))
            except (OSError, PlatformScanError):
                observed = None
            if observed is not None:
                issues.extend(observed.issues)
                if observed.status is not ScanStatus.FAILED:
                    processes.update(observed.processes)
                    continue
            unavailable.add(app["id"])
            if observed is None or not observed.issues:
                issues.append(PlatformIssue(
                    "program_processes", "PROGRAM_OBSERVATION_FAILED",
                    "无法确认管理员程序的进程身份"))
    return ProgramObservations(
        ScanStatus.PARTIAL if issues else snapshot.status,
        processes, tuple(issues), frozenset(unavailable))


def build_docker_snapshot(cfg):
    if not any(docker_resource(app) for app in (cfg.get("apps") or [])):
        return None
    return _cached_docker_snapshot()
