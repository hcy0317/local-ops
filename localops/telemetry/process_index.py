import ipaddress
import os
import re
import shlex
import subprocess
import threading

from localops.command_spec import CommandSpecError, split_windows_command_line
from localops.platform.contracts import PlatformScanError, ScanStatus
from localops.runtime_context import runtime_context
from localops.settings import LOG, RUN_TOKEN_ARG_PREFIX, SUBPROCESS_TIMEOUT
from localops.state_observations import conflicts_with_loopback, pids_at_port


_PLATFORM_SCAN_STATE = threading.local()


def process_owned_by_current(info):
    """Match native process ownership without assuming a POSIX numeric UID."""
    ctx = runtime_context()
    if not info:
        return False
    owner = info.get("owner")
    if owner is not None:
        return owner == ctx.SELF_PRINCIPAL.identifier
    return ctx.SELF_UID is not None and info.get("uid") == ctx.SELF_UID


def process_owner_value(info):
    if not info:
        return None
    owner = info.get("owner")
    return owner if owner is not None else info.get("uid")


def _begin_platform_scan_cycle():
    _PLATFORM_SCAN_STATE.issues = []


def _record_platform_issues(status, issues, *, require_complete=False):
    current = getattr(_PLATFORM_SCAN_STATE, "issues", None)
    if current is not None:
        current.extend(issue for issue in issues if issue not in current)
    if status is ScanStatus.FAILED or (require_complete and status is not ScanStatus.OK):
        raise PlatformScanError(issues)


def _consume_platform_scan_issues():
    issues = list(getattr(_PLATFORM_SCAN_STATE, "issues", []))
    _PLATFORM_SCAN_STATE.issues = []
    return issues


# ---------------------------------------------------------------- 子进程与解析

def run_cmd(args, timeout=SUBPROCESS_TIMEOUT):
    """Legacy test helper; production platform scans do not use it."""
    try:
        r = subprocess.run(args, capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        return r.stdout or ""
    except Exception:
        LOG.exception("命令执行失败: %r", args)
        return ""


def parse_etime(s):
    """ps 的 etime：[[dd-]hh:]mm:ss → 秒。异常返回 0。"""
    try:
        s = s.strip()
        days = 0
        if "-" in s:
            d, s = s.split("-", 1)
            days = int(d)
        parts = [int(p) for p in s.split(":")]
        if len(parts) == 2:
            hours, minutes, secs = 0, parts[0], parts[1]
        elif len(parts) == 3:
            hours, minutes, secs = parts
        else:
            return 0
        return days * 86400 + hours * 3600 + minutes * 60 + secs
    except Exception:
        return 0


def _to_float(tok, default=0.0):
    try:
        return float(tok)
    except (TypeError, ValueError):
        return default


def scan_listeners(*, require_complete=False):
    """Return native listener data while preserving scan failures."""
    snapshot = runtime_context().PLATFORM.scan_listeners()
    _record_platform_issues(snapshot.status, snapshot.issues, require_complete=require_complete)
    return snapshot.listeners


BIND_HOST_FLAGS = {
    "--host", "-H", "--bind", "-b", "--listen", "--address", "--server.address",
}


def app_bind_is_loopback_only(app) -> bool:
    """Only narrow conflict checks for an explicit, unambiguous loopback bind."""
    spec = app.get("commandSpec") or {}
    args = spec.get("args")
    if spec.get("mode") == "legacy-posix" or args is None:
        command = app.get("command") or spec.get("text")
        if not isinstance(command, str) or any(c in command for c in "\x00\r\n"):
            return False
        if runtime_context().PLATFORM.name == "windows":
            try:
                argv, has_shell_meta = split_windows_command_line(command)
            except CommandSpecError:
                return False
            if has_shell_meta:
                return False
        else:
            argv = _single_posix_command_tokens(command)
            if not argv or any("`" in arg or "$(" in arg for arg in argv):
                return False
        args = argv[1:]
    found = False
    tokens = iter(enumerate(args))
    for index, arg in tokens:
        flag, equals, value = arg.partition("=")
        is_bind = flag in BIND_HOST_FLAGS
        if is_bind:
            if not equals:
                _, value = next(tokens, (None, ""))
        else:
            # An endpoint following --upstream, --redis, etc. is not a bind.
            previous = args[index - 1] if index else ""
            if previous.startswith("-") and "=" not in previous:
                continue
            value = arg
        endpoint = re.fullmatch(r"(\[[^\]]+\]|[\w.*-]*):([0-9]+)", value)
        if endpoint:
            if (not is_bind and app.get("port") is not None
                    and endpoint.group(2) != str(app["port"])):
                continue
            value = endpoint.group(1)
        elif not is_bind:
            continue
        host = value.strip("[]").casefold()
        if host != "localhost":
            try:
                if not ipaddress.ip_address(host).is_loopback:
                    return False
            except ValueError:
                return False
        found = True
    return found


def port_conflict_pids(listeners, port, app=None, exclude_pids=()) -> list[int]:
    """Unknown, wildcard and address-less listeners must still block startup."""
    pids = [pid for pid in pids_at_port(listeners, port) if pid not in exclude_pids]
    if not pids or app is None or not app_bind_is_loopback_only(app):
        return pids
    return [pid for pid in pids if conflicts_with_loopback(listeners, pid, port)]


def ps_snapshot(pids=None, with_uid=True, *, require_complete=False):
    snapshot = runtime_context().PLATFORM.process_snapshot(
        None if pids is None else set(pids), with_owner=with_uid,
    )
    _record_platform_issues(snapshot.status, snapshot.issues, require_complete=require_complete)
    return snapshot.processes


def lsof_cwds(pids, *, require_complete=False):
    snapshot = runtime_context().PLATFORM.process_cwds(set(pids))
    _record_platform_issues(snapshot.status, snapshot.issues, require_complete=require_complete)
    return snapshot.cwds


def pid_alive(pid):
    return runtime_context().PLATFORM.pid_alive(int(pid))


# ---------------------------------------------------------------- 状态构建

SYSTEM_PATH_PREFIXES = ("/usr/libexec/", "/usr/sbin/", "/sbin/", "/System/", "/usr/lib/")

# 开发服务关键词：命中 name/args 时优先归为 "mine"（覆盖 .app 规则，
# 例如 ollama 守护进程在 Ollama.app 内、Docker 在 Docker.app 内）
DEV_KEYWORDS = (
    "python", "node", "ruby", "php", "nginx", "caddy", "postgres",
    "mysql", "redis", "mongo", "ollama", "docker", "deno", "bun",
    "uvicorn", "gunicorn", "hugo", "vite", "streamlit", "jupyter",
    "ngrok", "frp", "code-server", "java",
)


def classify_group(key, name, comm, args, cwd, promoted):
    if key in promoted:
        return "mine"
    text = name.lower()
    if any(k in text for k in DEV_KEYWORDS):
        return "mine"
    if ".app/Contents/" in comm or ".app/Contents/" in args:
        return "background"
    if comm.startswith(SYSTEM_PATH_PREFIXES):
        return "background"
    if "/Library/Containers/" in comm or "/Library/Containers/" in (cwd or ""):
        return "background"
    return "mine"


HOME_DIR = os.path.expanduser("~")


def project_name(cwd):
    """从工作目录推断项目名（最后一段目录名），无有效 cwd 时返回 None。"""
    if not cwd:
        return None
    cwd = cwd.rstrip("/")
    if not cwd or cwd == "/" or cwd == HOME_DIR:
        return None
    return os.path.basename(cwd) or None


def pgid_members_map(*, require_complete=False):
    """Return {group_id: [pid, ...]} from the native adapter."""
    snapshot = runtime_context().PLATFORM.process_groups()
    _record_platform_issues(snapshot.status, snapshot.issues, require_complete=require_complete)
    result = {}
    for group_id, info in snapshot.processes.items():
        members = info.get("members")
        if isinstance(members, list):
            result[group_id] = [int(pid) for pid in members]
    return result


def _managed_candidates(app, groups):
    token = app.get("runToken")
    pgid = app.get("lastPgid") or app.get("lastPid")
    if not isinstance(token, str) or not token or not isinstance(pgid, int) or pgid <= 0:
        return set()
    return set(groups.get(pgid, []))


def managed_process_index(apps, groups=None, *, include_pids=(), require_complete=False):
    """批量校验应用的受控进程，返回 (appId -> [pid], ps, groups)。

    必须同时满足：属于记录的进程组、属于当前用户、argv 中带本次启动的
    随机 token。即使 PID/PGID 被系统复用，也不会把无关进程当成应用或停止它。
    """
    ctx = runtime_context()
    if groups is None:
        needs_groups = any(
            app.get("runToken")
            and isinstance(app.get("lastPgid") or app.get("lastPid"), int)
            for app in apps)
        groups = ctx.pgid_members_map(require_complete=require_complete) if needs_groups else {}
    candidates = {}
    # Optional listener PIDs share the ps read, never the ownership proof.
    all_pids = set(include_pids)
    for app in apps:
        pids = _managed_candidates(app, groups)
        candidates[app.get("id")] = pids
        all_pids.update(pids)
    snap = ctx.ps_snapshot(all_pids, require_complete=require_complete) if all_pids else {}
    result = {}
    for app in apps:
        token = app.get("runToken")
        marker = RUN_TOKEN_ARG_PREFIX + token if token else None
        current_user = sorted(
            pid for pid in candidates.get(app.get("id"), set())
            if process_owned_by_current(snap.get(pid)))
        controller_found = bool(marker and any(
            marker in snap.get(pid, {}).get("args", "") for pid in current_user))
        # 随机标记在进程组的常驻外层 shell 上；校验后整组均为受控后代。
        result[app.get("id")] = current_user if controller_found else []
    return result, snap, groups


def managed_pids(app, groups=None, *, require_complete=False):
    index, _, _ = runtime_context().managed_process_index([app], groups, require_complete=require_complete)
    return index.get(app.get("id"), [])


def legacy_managed_pid(app, listeners=None, snap=None, cwds=None, *, require_complete=False):
    """识别升级前身份或用户明确认领的外部监听进程。

    普通旧数据仍只接受原 lastPid。明确 ``attached`` 的卡片允许监听子进程
    换 PID，但仍必须在配置端口上按当前 UID + 真实 cwd 唯一命中；因此
    Next/Vite 等重建子进程后不会丢失关联，也不会只凭端口误认其他项目。
    """
    ctx = runtime_context()
    if app.get("runToken"):
        return None
    recorded_pid = app.get("lastPid")
    port = app.get("port")
    expected_cwd = app.get("cwd")
    if (not isinstance(port, int) or port <= 0
            or not isinstance(expected_cwd, str) or not expected_cwd):
        return None
    if listeners is None:
        listeners = ctx.scan_listeners(require_complete=require_complete)
    port_pids = set(pids_at_port(listeners, port))
    if not app.get("attached"):
        if not isinstance(recorded_pid, int) or recorded_pid <= 0:
            return None
        port_pids.intersection_update({recorded_pid})
    if not port_pids:
        return None
    if snap is None:
        snap = ctx.ps_snapshot(port_pids, require_complete=require_complete)
    if cwds is None:
        owned = {pid for pid in port_pids if process_owned_by_current(snap.get(pid))}
        cwds = ctx.lsof_cwds(owned, require_complete=require_complete) if owned else {}
    matches = []
    for pid in sorted(port_pids):
        if not process_owned_by_current(snap.get(pid)):
            continue
        actual_cwd = cwds.get(pid)
        if not actual_cwd:
            continue
        try:
            same_cwd = (
                os.path.realpath(actual_cwd) == os.path.realpath(expected_cwd))
        except OSError:
            same_cwd = False
        if same_cwd:
            matches.append(pid)
    if recorded_pid in matches:
        return recorded_pid
    return matches[0] if app.get("attached") and len(matches) == 1 else None


def listener_app_owners(
        apps, listeners, snap, cwds, groups=None, managed_override=None):
    """返回真实受管监听进程的 ``pid -> app`` 映射。

    端口只是配置与网络资源，不能作为进程所有权证明。映射沿用应用状态的
    run token / PGID / UID 校验，并为升级前的进程保留严格 legacy 识别。
    如果异常配置让同一 PID 同时命中多张卡片，则不做关联，避免误导 UI。
    """
    ctx = runtime_context()
    managed = managed_override
    if managed is None:
        managed, _, _ = ctx.managed_process_index(apps, groups)
    candidates = {}
    for app in apps:
        live = managed.get(app.get("id"), [])
        if not live and managed_override is None:
            legacy_pid = ctx.legacy_managed_pid(app, listeners, snap, cwds)
            live = [legacy_pid] if legacy_pid else []
        for pid in live:
            candidates.setdefault(pid, []).append(app)
    return {
        pid: owners[0]
        for pid, owners in candidates.items()
        if len(owners) == 1
    }


def process_uid(pid):
    """Return the native owner id for one process, or None."""
    try:
        snapshot = runtime_context().PLATFORM.process_snapshot({int(pid)}, with_owner=True)
        _record_platform_issues(snapshot.status, snapshot.issues)
    except PlatformScanError:
        return None
    return process_owner_value(snapshot.processes.get(int(pid)))


def app_running(app, listeners=None):
    ctx = runtime_context()
    return bool(ctx.managed_pids(app) or ctx.legacy_managed_pid(app, listeners))


def app_alive_sign(app, listeners=None):
    """start/stop 的存活判断：新版 token 或严格校验通过的旧版身份。"""
    return runtime_context().app_running(app, listeners)


def build_launch_env(token, environ=None):
    """Compatibility wrapper for the native launch environment."""
    builder = getattr(runtime_context().PLATFORM, "launch_environment", None)
    if builder is None:
        raise RuntimeError("当前平台尚未实现启动环境")
    return builder(token, environ)


def _single_posix_command_tokens(command):
    """Tokenize one POSIX command without pipelines or redirections."""
    if not isinstance(command, str) or not command.strip():
        return []
    try:
        lexer = shlex.shlex(
            command, posix=True, punctuation_chars="|&;<>()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return None
    if not tokens:
        return []
    if any(token and all(char in "|&;<>()" for char in token)
           for token in tokens):
        return None
    return tokens
