#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LocalOps CLI, runtime composition and backwards-compatible API.

本地服务监控 + 快速启动台：
    python3 server.py  →  绑定 127.0.0.1，端口 9600 起（被占 +1，最多 10 个）
API 契约与实现要点见 AGENTS.md。
"""

import functools
from contextlib import nullcontext
import hashlib
import errno
import ipaddress
import json
import logging
import ntpath
import os
import random
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from localops.runtime_context import bind_legacy_provider
from localops.config_schema import (
    CURRENT_SCHEMA_VERSION as CURRENT_SCHEMA_VERSION,
    DEFAULT_UI_THEME as DEFAULT_UI_THEME,
    RUNTIME_FIELDS as RUNTIME_FIELDS,
    DEFAULT as DEFAULT,
    APP_DEFAULT as APP_DEFAULT,
    ConfigSchemaError as ConfigSchemaError,
    FutureConfigSchemaError as FutureConfigSchemaError,
    _WINDOWS_RUNTIME_IDENTITY_FIELDS as _WINDOWS_RUNTIME_IDENTITY_FIELDS,
    _WINDOWS_SID_RE as _WINDOWS_SID_RE,
    _TOKEN_DIGEST_RE as _TOKEN_DIGEST_RE,
    normalize_runtime_identity as normalize_runtime_identity,
    migrate_config_v0_to_v1 as migrate_config_v0_to_v1,
    migrate_config_v1_to_v2 as migrate_config_v1_to_v2,
    migrate_config_v2_to_v3 as migrate_config_v2_to_v3,
    migrate_config_v3_to_v4 as migrate_config_v3_to_v4,
    migrate_config_v4_to_v5 as migrate_config_v4_to_v5,
    CONFIG_MIGRATIONS as CONFIG_MIGRATIONS,
    migrate_config as migrate_config,
    validate_open_url as validate_open_url,
    command_import_status as command_import_status,
    find_app as find_app,
    validate_port as validate_port,
    normalize_scheduled_task_path as normalize_scheduled_task_path,
    scheduled_task_command as scheduled_task_command,
    scheduled_task_command_spec as scheduled_task_command_spec,
    docker_resource_command_spec as docker_resource_command_spec,
    docker_resource_command as docker_resource_command,
    validate_app_fields as validate_app_fields,
    normalize_config as normalize_config,
    normalize_import_config as normalize_import_config,
)
from localops.platform.contracts import (
    ElevatedTaskResult,
    LaunchRequest,
    PlatformIssue,
    PlatformScanError,
    RuntimeIdentity,
    ScanStatus,
)
from localops.observation_cache import ObservationCache
from localops.platform.loader import load_platform
from localops.command_spec import (
    CommandInspection,
    CommandSpecError,
    PreflightProbes,
    command_spec_for_executable,
    command_spec_for_script,
    direct_command_spec,
    display_command,
    is_local_windows_path,
    legacy_command_spec,
    normalize_command_spec,
    parse_command_line,
    platform_compatibility,
    prepared_invocation,
    python_command_spec,
    select_python_executable,
    split_windows_command_line,
    static_preflight,
)
from localops.config_import import (
    ConfigImportError,
    commit_import,
    config_hash,
    preview_import,
    rollback_import,
)
from localops.docker_resources import (
    DockerController,
    DockerSnapshot,
    normalize_docker_resource,
)
from localops.elevation_broker import (
    new_password_record,
    normalize_elevated_task_command_spec,
)
from localops.state_observations import (
    ListenerIndex,
    ProcessObservations,
    ProgramMatches,
    ProgramObservations,
    conflicts_with_loopback,
    listener_open_host,
    match_program,
    pids_at_port,
    valid_creation_time,
)
from localops.state_events import (
    HEARTBEAT_SEC as STATE_HEARTBEAT_SEC,
    STREAM_MAX_SEC as STATE_STREAM_MAX_SEC,
    StateBroadcaster,
    StateEventFrames,
    encode_state_event,
)

from localops.runtime_paths import (
    resolve_runtime_dir, _ensure_private_dir, _copy_private_regular_file,
    write_control_credential, read_control_credential, remove_control_credential,
    read_tailscale_proxy_credential, ensure_tailscale_proxy_credential,
    _install_migrated_directory, migrate_legacy_runtime_data, prepare_runtime_storage,
    write_private_bytes,
)
from localops.config_store import (
    Config as _Config, acquire_instance_lock, release_instance_lock,
)
from localops.telemetry.identity import (
    classify_task_exit, public_last_exit, _LIFECYCLE_ERROR_MESSAGES, runtime_generation,
    normalize_expected_generation, public_runtime_identity, native_runtime_identity,
    lifecycle_error, inspect_windows_runtime, _windows_runtime_state,
    scheduled_task_path, elevated_favorite, elevated_task, _program_spec,
    docker_resource, _windows_inspection_matches,
)
from localops.telemetry.process_index import (
    _PLATFORM_SCAN_STATE, process_owned_by_current, process_owner_value,
    _begin_platform_scan_cycle, _record_platform_issues, _consume_platform_scan_issues,
    run_cmd, parse_etime, _to_float, scan_listeners, BIND_HOST_FLAGS,
    app_bind_is_loopback_only, port_conflict_pids, ps_snapshot, lsof_cwds, pid_alive,
    SYSTEM_PATH_PREFIXES, DEV_KEYWORDS, classify_group, HOME_DIR, project_name,
    pgid_members_map, _managed_candidates, managed_process_index, managed_pids,
    legacy_managed_pid, listener_app_owners, process_uid, app_running, app_alive_sign,
    build_launch_env, _single_posix_command_tokens,
)
from localops.telemetry.origin import (
    _ORIGIN_SKIP_NAMES, _ORIGIN_AGENT_PATTERNS, _ORIGIN_APP_ALIASES, _ORIGIN_BUNDLE_RE,
    _ORIGIN_MULTIPLEXERS, origin_snapshot, attribute_origin, _display_process_details,
)
from localops.telemetry.views import (
    _observe_processes, build_services, _watch_terms, build_watched,
    build_program_process_snapshot, _build_keyword_views,
)
from localops.telemetry.snapshot_caches import (
    _PLATFORM_SNAPSHOT_CACHE_TTL, _watched_snapshot_cache,
    _scheduled_task_snapshot_cache, _docker_snapshot_cache,
    _origin_process_snapshot_cache, _program_process_snapshot_cache,
    clear_platform_snapshot_cache, clear_platform_snapshot_caches,
    _cached_scheduled_task_snapshot, _cached_docker_snapshot,
    _cached_origin_process_snapshot, _cached_program_process_snapshot,
    _observe_program_processes, build_docker_snapshot,
)
from localops.services.console_control import (
    browser_control_url, open_browser_later, schedule_console_restart, schedule_console_stop,
)
from localops.services.keepalive_policy import (
    keep_alive_supported, keep_alive_requires_elevation, keep_alive_grant_required,
    keep_alive_grant_request, keep_alive_config_digest, keep_alive_grant_matches_app,
    keep_alive_persistent_authorized, keep_alive_row_fields, keep_alive_resource_key,
)
from localops.services.keepalive import (
    set_keep_alive_desired, KeepAliveSupervisor, start_keep_alive_supervisor,
)
from localops.services.state_service import (
    build_scheduled_task_index, scheduled_task_health, scheduled_task_last_exit,
    scheduled_task_app_row, elevation_broker_public, elevated_task_last_exit,
    elevated_task_app_row, elevated_program_app_row, docker_app_row, build_apps,
    build_state, _build_state, STATE_CACHE_TTL, _state_cache_lock, _state_build_lock,
    _state_cache, STATE_BROADCASTER, invalidate_state_cache, _cached_state,
    get_state_snapshot, build_health, list_themes, _theme_manifests,
)
from localops.services.lifecycle import (
    MANUAL_STOP_LOCK, MANUAL_STOP_TOKENS, _WINDOWS_RELEASE_LOCK,
    _WINDOWS_PENDING_RELEASES, normalize_expected_processes, stop_elevated_program_app,
    kill_process, stop_pid_tree, start_app, _windows_lifecycle_result,
    _windows_terminal_last_exit, _defer_windows_release,
    _release_windows_runtime_records, _abort_unpersisted_windows_runtime,
    _persist_windows_cleanup_identity, _abort_or_retain_windows_runtime,
    _clear_windows_generation, _retry_windows_pending_releases,
    _inspect_windows_terminal, _verified_windows_terminal, start_windows_app,
    start_scheduled_task_app, stop_scheduled_task_app, set_scheduled_task_enabled_app,
    set_scheduled_task_history_app, control_docker_app, launch_elevated_program_app,
    launch_elevated_task_app, stop_elevated_task_app, stop_windows_app,
    reconcile_windows_terminal_runtimes, start_windows_runtime_reconciler,
    reconcile_elevated_task_results, start_elevated_task_reconciler,
    startup_failure_message, watch_app_exit, persist_started_app, clear_app_runtime,
    stop_app_for_update, _current_user_group_members, resolve_app_stop_target,
    signal_app_stop, stop_target_alive, stop_app_and_wait, stop_app_and_clear,
    inspect_attach_process, attach_app_process,
)
from localops.services.diagnostics import (
    pick_path, picker_payload, command_for_script, SCRIPT_SUFFIXES, SHELL_BUILTINS,
    _simple_command_tokens, _resolve_command_path, _script_target, inspect_app_health,
    _read_project_text, _port_from_command, _package_default_port, detect_project,
    sniff_image, extract_program_icon, ICON_LINK_RE, HREF_RE, is_loopback_service_url,
    _redirect_handler_type, __getattr__, http_get, sniff_icon_bytes, fetch_favicon,
    diagnose_app,
)
from localops.services.log_service import (
    LOG_LOCK, append_app_log, record_app_action, rotate_log_file, _decode_log_bytes,
    _tail_file_lines, read_log_tail, SCHEDULED_TASK_EVENT_LABELS,
    _scheduled_task_event_line, scheduled_task_log_data, scheduled_task_log_lines,
    read_app_log_payload, read_app_log, start_log_maintenance,
)
from localops.http.static_assets import (
    STATIC_TYPES, PLACEHOLDER_HTML, _read_static, _cached_static,
)
from localops.http.server import ConsoleServer, Handler
from localops.settings import (
    HOST, PORT_START, PORT_TRIES, SUBPROCESS_TIMEOUT, MAX_ICON_BYTES, MAX_JSON_BYTES,
    MAX_DETECT_FILE_BYTES, MAX_LOG_BYTES, LOG_BACKUPS, LOG_MAINTENANCE_SEC,
    BROWSER_BOOTSTRAP_TTL_SEC, CONTROL_SESSION_IDLE_SEC, TAILSCALE_PROXY_AUTH_HEADER,
    TAILSCALE_USER_LOGIN_HEADER, TAILSCALE_LOGIN_RE, TAILSCALE_PROXY_TOKEN_RE,
    STARTUP_PROBE_SEC, APP_STOP_TIMEOUT_SEC, RUN_TOKEN_ENV, RUN_TOKEN_ARG_PREFIX,
    TASK_CANCELED_EXIT_CODE, ICON_EXTS, LOG,
)
from localops.http.operations import APP_ROUTE_RE, serialized_app_operation

bind_legacy_provider(lambda: globals())
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VERSION_PATH = os.path.join(BASE_DIR, "VERSION")
LEGACY_DATA_DIR = os.path.join(BASE_DIR, "data")
PLATFORM = load_platform(BASE_DIR, __file__)
DOCKER = DockerController()
PLATFORM_PATHS = PLATFORM.runtime_paths()
DEFAULT_DATA_DIR = PLATFORM_PATHS.data_dir
DEFAULT_LOGS_DIR = PLATFORM_PATHS.logs_dir
DATA_DIR, DATA_DIR_OVERRIDDEN = resolve_runtime_dir(
    "CONSOLE_DATA_DIR", DEFAULT_DATA_DIR)
ICONS_DIR = os.path.join(DATA_DIR, "icons")
LOGS_DIR, LOGS_DIR_OVERRIDDEN = resolve_runtime_dir(
    "CONSOLE_LOG_DIR", DEFAULT_LOGS_DIR)
STATIC_DIR = os.path.join(BASE_DIR, "static")
THEMES_DIR = os.path.join(STATIC_DIR, "themes")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
INSTANCE_LOCK_PATH = os.path.join(DATA_DIR, "console.lock")
IMPORT_RECORDS_DIR = os.path.join(DATA_DIR, "imports")
CONTROL_CREDENTIAL_PATH = os.path.join(DATA_DIR, "control-credential.json")
TAILSCALE_PROXY_CREDENTIAL_PATH = os.path.join(
    DATA_DIR, "tailscale-proxy-secret"
)


def read_project_version(path=VERSION_PATH):
    """读取根目录 VERSION。失败时保持服务可诊断，但标记为降级。"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            value = f.read(128).strip()
        if not re.fullmatch(
                r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
                r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", value):
            raise ValueError("VERSION 不是合法的 SemVer")
        return value, None
    except (OSError, UnicodeError, ValueError) as e:
        return "0.0.0+unknown", str(e)


APP_VERSION, VERSION_LOAD_ERROR = read_project_version()
SELF_PID = os.getpid()
SELF_PRINCIPAL = PLATFORM.current_principal()
# Compatibility name used throughout the macOS domain model and existing tests.
SELF_UID = SELF_PRINCIPAL.numeric_id
Handler.server_version = "Console/%s" % APP_VERSION


class Config(_Config):
    def __init__(self, path, force_read_only_reason=None, *, on_commit=None):
        if on_commit is None:
            on_commit = lambda: invalidate_state_cache()
        super().__init__(path, force_read_only_reason, on_commit=on_commit)


# ---------------------------------------------------------------- 启动

def request_console_browser_open(port, credential_path=CONTROL_CREDENTIAL_PATH):
    import urllib.error
    import urllib.request

    credential = read_control_credential(credential_path, port)
    if credential is None:
        return False
    request = urllib.request.Request(
        "http://%s:%d/api/console/open" % (HOST, port),
        data=b"{}",
        headers={
            "Authorization": "Bearer " + credential["token"],
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=3) as response:
            return response.status == 200
    except (OSError, urllib.error.URLError):
        return False


def find_console_instances():
    """查找从同一项目目录启动的总控台，用于双击启动器去重。"""
    snap = ps_snapshot(None, with_uid=True)
    candidates = []
    for pid, info in snap.items():
        args = info.get("args") or ""
        if (pid == SELF_PID or not process_owned_by_current(info)
                or "server.py" not in args
                or "--restart-helper" in args):
            continue
        candidates.append(pid)
    cwds = lsof_cwds(candidates)
    listener_map = {}
    for pid, port in scan_listeners():
        listener_map.setdefault(pid, []).append(port)
    result = []
    for pid in candidates:
        cwd = cwds.get(pid)
        try:
            same_dir = cwd and os.path.realpath(cwd) == os.path.realpath(BASE_DIR)
        except OSError:
            same_dir = False
        if not same_dir:
            continue
        info = snap.get(pid, {})
        result.append({
            "pid": pid,
            "ports": sorted(listener_map.get(pid, [])),
            "cmd": info.get("args") or "",
            "cwd": cwd,
            "uptimeSec": info.get("etime"),
        })
    return sorted(result, key=lambda item: (item["ports"] or [65536], item["pid"]))


def _launcher_dialog(message):
    return PLATFORM.launcher_dialog(message)


def _launcher_alert(message):
    PLATFORM.launcher_alert(message)


def launcher_main():
    """start.command 的无命令启动入口。"""
    instances = find_console_instances()
    if not instances:
        try:
            main(log_to_file=True)
        except Exception:
            _launcher_alert("总控台启动失败。请检查数据目录权限和 console.log。")
            raise
        return
    labels = []
    for item in instances:
        ports = " / ".join(":%d" % p for p in item["ports"]) or "未监听"
        labels.append("%s  ·  PID %d" % (ports, item["pid"]))
    extra = ("\n\n检测到 %d 个同项目实例，重启时会合并为一个。" % len(instances)
             if len(instances) > 1 else "")
    choice = _launcher_dialog(
        "总控台已在运行：\n" + "\n".join(labels) + extra)
    if choice == "打开控制台":
        ports = [p for item in instances for p in item["ports"]]
        port = min(ports) if ports else PORT_START
        if not request_console_browser_open(port):
            _launcher_alert("无法验证现有总控台会话，请从任务管理器确认实例状态。")
        return
    if choice != "重新启动":
        return

    preferred_ports = [p for item in instances for p in item["ports"]]
    preferred = min(preferred_ports) if preferred_ports else PORT_START
    targets = [item["pid"] for item in instances]
    for pid in targets:
        if process_uid(pid) in (SELF_UID, SELF_PRINCIPAL.identifier):
            PLATFORM.stop_external_process(pid, force=False)
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline and any(pid_alive(pid) for pid in targets):
        time.sleep(0.1)
    survivors = [pid for pid in targets if pid_alive(pid)]
    if survivors:
        _launcher_alert("旧总控台未能正常退出（PID %s），未强制结束。" %
                        "、".join(str(pid) for pid in survivors))
        return
    try:
        main(preferred_port=preferred, log_to_file=True)
    except Exception:
        _launcher_alert("总控台重启失败。请检查数据目录权限和 console.log。")
        raise


def restart_helper(old_pid, preferred_port):
    """Complete a native console restart from the detached helper."""
    return PLATFORM.complete_console_restart(old_pid, preferred_port)


def _run_console(preferred_port=None, open_browser=True, storage_issues=None):
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    storage_issues = list(storage_issues or [])
    if not storage_issues:
        start_log_maintenance()
    cfg = Config(
        CONFIG_PATH,
        force_read_only_reason=(
            "Windows 存储安全验证失败，已进入只读保护: "
            + "; ".join(storage_issues)
            if storage_issues else None
        ),
    )

    try:
        tailscale_proxy_token = ensure_tailscale_proxy_credential(
            TAILSCALE_PROXY_CREDENTIAL_PATH
        )
    except OSError as exc:
        tailscale_proxy_token = None
        LOG.warning("Tailscale 代理会话已禁用: %s", exc)

    server, port = None, None
    candidates = list(range(PORT_START, PORT_START + PORT_TRIES))
    if isinstance(preferred_port, int) and preferred_port in candidates:
        candidates.remove(preferred_port)
        candidates.insert(0, preferred_port)
    for p in candidates:
        try:
            server = ConsoleServer(
                (HOST, p), Handler, cfg, p,
                tailscale_proxy_token=tailscale_proxy_token,
            )
            port = p
            break
        except OSError:
            continue
    if server is None:
        print("错误：端口 %d-%d 均被占用，无法启动。" %
              (PORT_START, PORT_START + PORT_TRIES - 1))
        sys.exit(1)

    write_control_credential(CONTROL_CREDENTIAL_PATH, server)
    print("总控台已启动: http://%s:%d/  (Ctrl+C 停止)" % (HOST, port), flush=True)
    reconcile_stop = start_windows_runtime_reconciler(cfg)
    elevated_task_reconcile_stop = start_elevated_task_reconciler(cfg)
    keep_alive_supervisor = start_keep_alive_supervisor(server)
    server.keep_alive_supervisor = keep_alive_supervisor
    if open_browser:
        open_browser_later(server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        reconcile_stop.set()
        elevated_task_reconcile_stop.set()
        keep_alive_supervisor.stop()
        keep_alive_supervisor.join(2.0)
        if getattr(PLATFORM.capabilities, "manage_elevation_broker", False):
            try:
                PLATFORM.lock_elevation_broker()
            except Exception:
                LOG.exception("锁定管理员启动代理失败")
        server.server_close()
        remove_control_credential(CONTROL_CREDENTIAL_PATH, server)
        print("已停止", flush=True)


def redirect_console_output():
    """在运行目录迁移完成后，将 .app 输出安全追加到 Library Logs。"""
    path = os.path.join(LOGS_DIR, "console.log")
    flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND
             | getattr(os, "O_BINARY", 0))
    fd = os.open(path, flags, 0o600)
    try:
        PLATFORM.ensure_private_file(path)
        if os.name == "nt":
            stream = os.fdopen(
                fd, "a", encoding="utf-8", errors="backslashreplace",
                buffering=1,
            )
            fd = -1
            sys.stdout = stream
            sys.stderr = stream
            return
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(path, 0o600)
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except (AttributeError, OSError):
                pass
        os.dup2(fd, 1)
        os.dup2(fd, 2)
    finally:
        if fd >= 0:
            os.close(fd)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True)
        except (AttributeError, OSError):
            pass


def parse_source_console_options(argv, platform_name=None):
    preferred = None
    if "--preferred-port" in argv:
        index = argv.index("--preferred-port")
        preferred = int(argv[index + 1])
    no_browser = "--no-browser" in argv
    return (
        preferred,
        not no_browser,
        ("--log-to-file" in argv
         or ((platform_name or PLATFORM.name) == "windows" and no_browser)),
    )


def configure_console_output():
    """Keep localized CLI output safe when Windows redirects legacy stdio."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(
                encoding="utf-8", errors="backslashreplace", line_buffering=True)
        except (AttributeError, OSError, ValueError):
            pass


def main(preferred_port=None, open_browser=True, log_to_file=False):
    """Run exactly one console for this project/data directory."""
    migration = prepare_runtime_storage()
    if log_to_file and not migration.get("securityIssues"):
        redirect_console_output()
    if migration["dataMigrated"]:
        print("已将项目内旧配置和图标复制到: %s" % DATA_DIR,
              flush=True)
    if migration["logsMigrated"]:
        print("已将项目内旧日志复制到: %s" % LOGS_DIR,
              flush=True)
    instance_lock = acquire_instance_lock()
    if instance_lock is None:
        print("总控台已在运行（同一数据目录只允许一个实例）。", flush=True)
        if open_browser:
            instances = find_console_instances()
            ports = [port for item in instances for port in item.get("ports", [])]
            if ports:
                request_console_browser_open(min(ports))
        return False
    try:
        _run_console(preferred_port, open_browser, migration.get("securityIssues"))
        return True
    finally:
        release_instance_lock(instance_lock)


if __name__ == "__main__":
    configure_console_output()
    if "--prepare-storage" in sys.argv:
        # 供安装/诊断流程预先验证迁移和目录权限，不启动 HTTP。
        storage = prepare_runtime_storage()
        if storage.get("securityIssues"):
            for issue in storage["securityIssues"]:
                print(issue, file=sys.stderr)
            sys.exit(1)
    elif "--launcher" in sys.argv:
        launcher_main()
    elif "--restart-helper" in sys.argv:
        index = sys.argv.index("--restart-helper")
        try:
            old = int(sys.argv[index + 1])
            preferred = int(sys.argv[index + 2])
        except (ValueError, IndexError):
            sys.exit(2)
        sys.exit(restart_helper(old, preferred))
    else:
        try:
            preferred, open_browser, log_to_file = parse_source_console_options(
                sys.argv
            )
        except (ValueError, IndexError):
            sys.exit(2)
        main(
            preferred_port=preferred,
            open_browser=open_browser,
            log_to_file=log_to_file,
        )
