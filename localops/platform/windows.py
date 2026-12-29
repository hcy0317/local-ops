"""Windows adapter for secure storage, monitoring, and owned-Job lifecycle."""

from __future__ import annotations

import base64
import gc
import hashlib
import json
import math
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal, Mapping, Sequence
from xml.etree import ElementTree

import ntsecuritycon
import pythoncom
import psutil
import pywintypes
import win32api
import win32con
import win32event
import win32evtlog
import win32file
import win32gui
import win32pipe
import win32process
import win32security
import win32ts
import win32ui
import winerror
import win32com.client
from win32com.shell import shell, shellcon

from localops.command_spec import (
    CommandSpecError,
    normalize_command_spec,
    prepared_invocation,
    resolve_windows_executable,
)
from localops.elevation_broker import (
    BROKER_INSTALL_SCHEMA,
    BROKER_MODULE,
    BROKER_PUBLIC_SCHEMA,
    BROKER_TASK_PATH,
    broker_pipe_name,
    broker_install_request_digest,
    broker_task_sddl,
    broker_task_spec,
    normalize_elevated_launch,
    normalize_elevated_stop,
    normalize_scheduled_request,
    verify_broker_task,
)
from localops.windows.elevation_broker import (
    _bundle_entries,
    _metadata_identity,
    install_incomplete_path,
    public_config_path,
)
from localops.windows.runner_protocol import (
    PIPE_BUFFER_BYTES,
    ProtocolError,
    decode_message,
    encode_message,
    make_launch_request,
    make_request,
    new_token,
    pipe_name,
    read_json,
    reconnect_observations_valid,
    runner_command,
    runtime_directory,
    terminal_observations_valid,
    token_digest,
    validate_app_id,
    validate_generation_id,
    validate_public_identity,
    validate_receipt,
    verify_response,
    write_json_atomic,
)

from .contracts import (
    CwdSnapshot,
    ElevationBrokerResult,
    ElevationBrokerStatus,
    ElevatedTaskResult,
    LaunchRequest,
    ListenerSnapshot,
    ManagedActivation,
    ManagedInspection,
    ManagedRuntime,
    PickResult,
    PlatformCapabilities,
    PlatformIssue,
    Principal,
    ProcessSnapshot,
    RestartResult,
    RuntimeIdentity,
    RuntimePaths,
    ScanStatus,
    ScheduledTaskEventSnapshot,
    ScheduledTaskHistoryResult,
    ScheduledTaskRunResult,
    ScheduledTaskSnapshot,
    StopResult,
    windows_runtime_identity_public,
)


def _write_broker_install_archive(source_root: str, archive_path: str) -> None:
    root = Path(os.path.abspath(source_root))
    destination = Path(os.path.abspath(archive_path))
    with zipfile.ZipFile(
            destination, "x", compression=zipfile.ZIP_DEFLATED,
            compresslevel=6) as archive:
        for kind, candidate, metadata in _bundle_entries(root):
            relative = candidate.relative_to(root).as_posix()
            info = zipfile.ZipInfo(
                relative + ("/" if kind == "D" else ""),
                date_time=(1980, 1, 1, 0, 0, 0),
            )
            if kind == "D":
                info.compress_type = zipfile.ZIP_STORED
                info.external_attr = (stat.S_IFDIR | 0o755) << 16 | 0x10
                archive.writestr(info, b"")
                continue
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            with open(candidate, "rb") as source:
                opened = os.fstat(source.fileno())
                if _metadata_identity(opened) != _metadata_identity(metadata):
                    raise OSError("broker bundle file changed before archiving")
                written = 0
                with archive.open(info, "w") as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        output.write(chunk)
            after = candidate.stat(follow_symlinks=False)
            if (written != metadata.st_size
                    or _metadata_identity(after) != _metadata_identity(metadata)):
                raise OSError("broker bundle file changed while archiving")


def _broker_install_marker_present() -> bool:
    try:
        os.lstat(os.fspath(install_incomplete_path()))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
_TRUSTED_INSTALLER_SID = (
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)
_JUNCTION_REPARSE_TAG = 0xA0000003
_RUNNER_PREPARE_TIMEOUT = 10.0
_CPU_SAMPLE_MIN_INTERVAL = 0.1
_CPU_SAMPLE_MAX_AGE = 300.0
_MAX_CLEANUP_RECOVERY_ENTRIES = 256
_KEEP_ALIVE_BROKER_VERIFY_TTL = 30.0
_INSTANCE_MUTEX_PREFIX = "Local\\LocalOps-Console-v2-"
_RUNTIME_RECORD_NAMES = frozenset({"request.json", "token.bin", "receipt.json"})
_CLEANUP_TOMBSTONE_PREFIX = ".cleanup-"
_TASK_SCHEDULER_EVENT_CHANNEL = (
    "Microsoft-Windows-TaskScheduler/Operational"
)
_EXE_ICON_SCRIPT = r'''$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing
$icon = [System.Drawing.Icon]::ExtractAssociatedIcon($env:LOCALOPS_ICON_SOURCE)
if ($null -eq $icon) { exit 3 }
$bitmap = $null
$stream = $null
try {
  $bitmap = $icon.ToBitmap()
  $stream = [System.IO.MemoryStream]::new()
  $bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
  [Console]::Out.Write([Convert]::ToBase64String($stream.ToArray()))
} finally {
  if ($null -ne $stream) { $stream.Dispose() }
  if ($null -ne $bitmap) { $bitmap.Dispose() }
  $icon.Dispose()
}'''


@dataclass(frozen=True)
class _WindowsRuntimeContext:
    identity: RuntimeIdentity
    token: bytes
    receipt: dict[str, object]
    members: tuple[int, ...]
    state: str


class _SnapshotParents:
    """Read one parent table per scan, without trusting it for process identity."""

    def __init__(self) -> None:
        # On Windows psutil 7.2.2's Process.ppid() takes a system-wide
        # snapshot on every call. Use the same bulk reader as its children()
        # implementation when available, keeping the public API as fallback.
        self._read = getattr(psutil, "_ppid_map", None)
        self._table: Mapping[int, int] | None = None

    def ppid(self, process: psutil.Process) -> int:
        if callable(self._read):
            read, self._read = self._read, None
            try:
                table = read()
            except (AttributeError, NotImplementedError, OSError, TypeError, psutil.Error):
                table = None
            if isinstance(table, Mapping):
                self._table = table
        if self._table is None:
            return int(process.ppid())
        parent = self._table.get(process.pid)
        # Process.ppid() normally checks for PID reuse. Keep that safeguard
        # when reading the table directly, including for process_iter objects.
        if parent is None or not process.is_running():
            raise psutil.NoSuchProcess(process.pid)
        return int(parent)


def _issue(
    component: str, code: str, message: str, *, degrades: bool = True,
) -> PlatformIssue:
    return PlatformIssue(component, code, message, degrades=degrades)


class _KeywordGroup:
    """One independent result and visibility status from a WMI candidate set."""

    def __init__(self, keywords: Sequence[str]):
        self.keywords = tuple(dict.fromkeys(
            value.strip() for value in keywords
            if isinstance(value, str) and value.strip()
        ))
        self._lowered = tuple(value.casefold() for value in self.keywords)
        self.processes: dict[int, dict[str, object]] = {}
        self.access_denied = False
        self.failure: PlatformIssue | None = None

    def matches(self, text: str) -> bool:
        return self.failure is None and any(value in text for value in self._lowered)

    def snapshot(self) -> ProcessSnapshot:
        if self.failure is not None:
            return ProcessSnapshot(ScanStatus.FAILED, issues=(self.failure,))
        if self.access_denied:
            return ProcessSnapshot(ScanStatus.PARTIAL, self.processes, (
                _issue("processes", "access_denied",
                       "one or more matching Windows processes were not readable",
                       degrades=False),
            ))
        return ProcessSnapshot(ScanStatus.OK, self.processes)


def _runner_process_settings() -> tuple[str, dict[str, str] | None]:
    """Return a runner executable whose PID is the long-lived interpreter."""
    executable = sys.executable
    environment: dict[str, str] | None = None
    if bool(getattr(sys, "frozen", False)):
        environment = dict(os.environ)
        environment["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        return executable, environment

    base_executable = getattr(sys, "_base_executable", executable)
    if (
        isinstance(base_executable, str)
        and base_executable
        and os.path.normcase(os.path.abspath(base_executable))
        != os.path.normcase(os.path.abspath(executable))
    ):
        resolved = resolve_windows_executable(
            base_executable, env=os.environ, cwd=os.getcwd()
        )
        if resolved is None:
            raise CommandSpecError("Python base executable is unavailable")
        executable = resolved
        environment = dict(os.environ)
        environment["__PYVENV_LAUNCHER__"] = sys.executable
    return executable, environment


class WindowsInstanceLock:
    def __init__(self, handle: object):
        self._handle = handle

    def release(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            win32api.CloseHandle(handle)


class WindowsPlatform:
    """Windows backend that controls only authenticated Local Ops Jobs."""

    name = "windows"
    requires_verified_permissions = True
    capabilities = PlatformCapabilities(
        monitor_processes=True,
        launch_managed=True,
        stop_managed=True,
        force_stop_managed=True,
        kill_external=False,
        attach_external=False,
        pick_path=True,
        restart_console=False,
        monitor_scheduled_tasks=True,
        run_scheduled_tasks=True,
        stop_scheduled_tasks=True,
        toggle_scheduled_tasks=True,
        manage_scheduled_task_history=True,
        monitor_docker=True,
        control_docker=True,
        manage_elevation_broker=True,
        launch_elevated=True,
    )

    def __init__(self, base_dir: str, entrypoint: str):
        self.base_dir = os.path.abspath(base_dir)
        self.entrypoint = os.path.abspath(entrypoint)
        self.self_pid = os.getpid()
        self._sid, self._default_owner_sid = self._current_token_sids()
        if self._default_owner_sid not in {self._sid, _ADMINISTRATORS_SID}:
            raise PermissionError("current Windows token has an unsupported default owner")
        self._principal = Principal(self._sid)
        self.controller_elevated = bool(shell.IsUserAnAdmin())
        self._elevation_token: str | None = None
        self._keep_alive_broker_verified_until = 0.0
        self._keep_alive_broker_verify_lock = threading.Lock()
        self._cpu_samples: dict[int, tuple[float, float, float, float]] = {}
        self._cpu_samples_lock = threading.Lock()
        self._cpu_samples_pruned_at = 0.0

    @staticmethod
    def _current_token_sids() -> tuple[str, str]:
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
        )
        try:
            user_sid = win32security.GetTokenInformation(
                token, win32security.TokenUser
            )[0]
            owner_sid = win32security.GetTokenInformation(
                token, win32security.TokenOwner
            )
            return (
                win32security.ConvertSidToStringSid(user_sid),
                win32security.ConvertSidToStringSid(owner_sid),
            )
        finally:
            token.Close()

    def runtime_paths(self) -> RuntimePaths:
        local_app_data = shell.SHGetKnownFolderPath(
            shell.FOLDERID_LocalAppData, 0, None
        )
        default_root = os.path.join(local_app_data, "LocalOps")
        root_value = os.environ.get("CONSOLE_DATA_DIR")
        logs_value = os.environ.get("CONSOLE_LOG_DIR")
        if root_value is not None and not os.path.isabs(os.path.expanduser(root_value)):
            raise ValueError("CONSOLE_DATA_DIR must be absolute")
        if logs_value is not None and not os.path.isabs(os.path.expanduser(logs_value)):
            raise ValueError("CONSOLE_LOG_DIR must be absolute")
        root = os.path.abspath(os.path.expanduser(root_value or default_root))
        logs = os.path.abspath(os.path.expanduser(
            logs_value or os.path.join(root, "logs")
        ))
        return RuntimePaths(
            root,
            logs,
            os.path.join(root, "runtime"),
        )

    @staticmethod
    def _elevation_install_root() -> str:
        local_app_data = shell.SHGetKnownFolderPath(
            shell.FOLDERID_LocalAppData, 0, None
        )
        return os.path.join(
            local_app_data, "LocalOps", "runtime", "elevation-install"
        )

    def current_principal(self) -> Principal:
        return self._principal

    @staticmethod
    def _canonical_path(path: str) -> str:
        normalized = os.path.realpath(os.path.abspath(path))
        if os.path.exists(normalized):
            try:
                import win32file

                normalized = win32file.GetLongPathName(normalized)
            except pywintypes.error:
                pass
        return os.path.normcase(os.path.normpath(normalized))

    @staticmethod
    def _has_junction_component(path: str) -> bool:
        drive, tail = os.path.splitdrive(os.path.abspath(path))
        current = drive + os.sep
        for part in (item for item in tail.replace("/", "\\").split("\\") if item):
            current = os.path.join(current, part)
            if not os.path.lexists(current):
                continue
            info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode):
                return True
            attributes = getattr(info, "st_file_attributes", 0)
            reparse_tag = getattr(info, "st_reparse_tag", 0)
            if (attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    and reparse_tag == _JUNCTION_REPARSE_TAG):
                return True
        return False

    def validate_runtime_path(self, path: str, forbidden: set[str]) -> str:
        normalized = os.path.abspath(path)
        drive, tail = os.path.splitdrive(normalized)
        if drive and not tail.strip("\\/"):
            raise ValueError("runtime path cannot be a drive or UNC share root")
        if self._has_junction_component(normalized):
            raise ValueError("runtime path cannot contain a symlink or junction")
        canonical = self._canonical_path(normalized)
        if canonical in {self._canonical_path(item) for item in forbidden}:
            raise ValueError("runtime path must be a dedicated subdirectory")
        return normalized

    def _private_acl(self, inherit: bool) -> object:
        flags = (
            win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
            if inherit else 0
        )
        acl = win32security.ACL()
        for sid_text in (self._sid, _SYSTEM_SID, _ADMINISTRATORS_SID):
            sid = win32security.ConvertStringSidToSid(sid_text)
            acl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION_DS,
                flags,
                ntsecuritycon.FILE_ALL_ACCESS,
                sid,
            )
        return acl

    def _apply_and_verify_acl(self, path: str, *, directory: bool) -> None:
        try:
            before = win32security.GetNamedSecurityInfo(
                path,
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION,
            )
            existing_owner = win32security.ConvertSidToStringSid(
                before.GetSecurityDescriptorOwner()
            )
            owner = None
            security_information = (
                win32security.DACL_SECURITY_INFORMATION
                | win32security.PROTECTED_DACL_SECURITY_INFORMATION
            )
            if existing_owner != self._sid:
                # Administrator tokens default new objects to the group owner.
                # Normalize only that creation case; verification stays user-owned.
                if (existing_owner != self._default_owner_sid
                        or existing_owner != _ADMINISTRATORS_SID):
                    raise PermissionError("private Windows path has an unexpected owner")
                owner = win32security.ConvertStringSidToSid(self._sid)
                security_information |= win32security.OWNER_SECURITY_INFORMATION
            acl = self._private_acl(directory)
            win32security.SetNamedSecurityInfo(
                path,
                win32security.SE_FILE_OBJECT,
                security_information,
                owner,
                None,
                acl,
                None,
            )
        except pywintypes.error as exc:
            raise PermissionError("cannot apply or inspect private Windows ACL") from exc
        self._verify_private_acl(path)

    def _verify_private_acl(self, path: str) -> None:
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                path,
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION,
            )
        except pywintypes.error as exc:
            raise PermissionError("cannot inspect private Windows ACL") from exc
        actual_owner = win32security.ConvertSidToStringSid(
            descriptor.GetSecurityDescriptorOwner()
        )
        dacl = descriptor.GetSecurityDescriptorDacl()
        allowed = {self._sid, _SYSTEM_SID, _ADMINISTRATORS_SID}
        aces = (
            [dacl.GetAce(index) for index in range(dacl.GetAceCount())]
            if dacl is not None else []
        )
        principals = {
            win32security.ConvertSidToStringSid(ace[2]) for ace in aces
        }
        allowed_only = all(
            ace[0][0] == win32security.ACCESS_ALLOWED_ACE_TYPE
            and ace[1] & ntsecuritycon.FILE_ALL_ACCESS
            == ntsecuritycon.FILE_ALL_ACCESS
            for ace in aces
        )
        control = descriptor.GetSecurityDescriptorControl()[0]
        if (actual_owner != self._sid or principals != allowed
                or not allowed_only
                or not control & win32security.SE_DACL_PROTECTED):
            raise PermissionError("private Windows ACL verification failed")

    def ensure_private_directory(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isdir(path):
            raise OSError("private runtime path is not a safe directory")
        self._apply_and_verify_acl(path, directory=True)

    def ensure_private_file(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isfile(path):
            raise OSError("private runtime path is not a regular file")
        self._apply_and_verify_acl(path, directory=False)

    def verify_private_directory(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isdir(path):
            raise OSError("private runtime path is not a safe directory")
        self._verify_private_acl(path)

    def verify_private_file(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isfile(path):
            raise OSError("private runtime path is not a regular file")
        self._verify_private_acl(path)

    @staticmethod
    def should_migrate_legacy_data() -> bool:
        return False

    def _security_attributes(self) -> object:
        descriptor = win32security.SECURITY_DESCRIPTOR()
        descriptor.SetSecurityDescriptorDacl(True, self._private_acl(False), False)
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        attributes.bInheritHandle = False
        return attributes

    def acquire_instance_lock(self, identity: str) -> WindowsInstanceLock | None:
        data_dir = self._canonical_path(os.path.dirname(identity))
        digest = hashlib.sha256(
            (self._sid + "\0" + data_dir).encode("utf-8")
        ).hexdigest()[:32]
        handle = win32event.CreateMutex(
            self._security_attributes(), False, _INSTANCE_MUTEX_PREFIX + digest
        )
        if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
            win32api.CloseHandle(handle)
            return None
        return WindowsInstanceLock(handle)

    @staticmethod
    def _process_owner_sid(pid: int) -> str:
        handle = win32api.OpenProcess(
            win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        try:
            token = win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)
            try:
                sid = win32security.GetTokenInformation(
                    token, win32security.TokenUser
                )[0]
                return win32security.ConvertSidToStringSid(sid)
            finally:
                token.Close()
        finally:
            handle.Close()

    def scan_listeners(self) -> ListenerSnapshot:
        try:
            connections = psutil.net_connections(kind="tcp")
        except (psutil.AccessDenied, OSError) as exc:
            return ListenerSnapshot(ScanStatus.FAILED, issues=(
                _issue("listeners", "access_denied", str(exc)),
            ))
        listeners: dict[tuple[int, int], set[str]] = {}
        missing_owner = False
        for connection in connections:
            if connection.status != psutil.CONN_LISTEN or not connection.laddr:
                continue
            if connection.pid is None:
                missing_owner = True
                continue
            address = connection.laddr
            host = address.ip if hasattr(address, "ip") else address[0]
            port = address.port if hasattr(address, "port") else address[1]
            listeners.setdefault((int(connection.pid), int(port)), set()).add(str(host))
        issues = (() if not missing_owner else (
            _issue(
                "listeners",
                "owner_unavailable",
                "one or more Windows listeners did not expose an owning PID",
            ),
        ))
        return ListenerSnapshot(
            ScanStatus.PARTIAL if issues else ScanStatus.OK,
            listeners,
            issues,
        )

    def _sample_cpu_percent(
        self, pid: int, create_time: object, cpu_times: object, sampled_at: float,
    ) -> float:
        try:
            created = float(create_time)
            total = float(cpu_times.user) + float(cpu_times.system)
        except (AttributeError, TypeError, ValueError):
            return 0.0

        with self._cpu_samples_lock:
            if sampled_at - self._cpu_samples_pruned_at >= 60.0:
                cutoff = sampled_at - _CPU_SAMPLE_MAX_AGE
                self._cpu_samples = {
                    cached_pid: sample
                    for cached_pid, sample in self._cpu_samples.items()
                    if sample[1] >= cutoff
                }
                self._cpu_samples_pruned_at = sampled_at

            previous = self._cpu_samples.get(pid)
            if previous is None or previous[0] != created:
                self._cpu_samples[pid] = (created, sampled_at, total, 0.0)
                return 0.0

            elapsed = sampled_at - previous[1]
            if elapsed < _CPU_SAMPLE_MIN_INTERVAL:
                return previous[3]
            delta = total - previous[2]
            percent = 0.0 if delta < 0 else round((delta / elapsed) * 100.0, 1)
            self._cpu_samples[pid] = (created, sampled_at, total, percent)
            return percent

    def _process_metrics(
        self, pid: int, info: Mapping[str, object], now: float, sampled_at: float,
    ) -> dict[str, object]:
        raw_created = info.get("create_time")
        created = float(raw_created or 0.0)
        return {
            "createTime": created,
            "etime": max(0, int(now - (created or now))),
            "cpu": self._sample_cpu_percent(pid, raw_created, info.get("cpu_times"), sampled_at),
            "mem": float(info.get("memory_percent") or 0.0),
        }

    def process_snapshot(
        self, pids: set[int] | None = None, *, with_owner: bool = True,
    ) -> ProcessSnapshot:
        return self._process_snapshot(pids, with_owner=with_owner, parents=_SnapshotParents())

    def display_processes(self, pids: set[int]) -> ProcessSnapshot:
        """Read current-user display details. Origin has its own parent scan."""
        return self._process_snapshot(pids, with_owner=True, parents=None)

    def _process_snapshot(
        self, pids: set[int] | None, *, with_owner: bool, parents: _SnapshotParents | None,
    ) -> ProcessSnapshot:
        issues: list[PlatformIssue] = []
        processes: dict[int, dict[str, object]] = {}
        access_denied = False
        try:
            if pids is None:
                candidates = list(psutil.process_iter())
            else:
                candidates = []
                for pid in sorted(pids):
                    try:
                        candidates.append(psutil.Process(int(pid)))
                    except psutil.NoSuchProcess:
                        continue
                    except psutil.AccessDenied:
                        access_denied = True
        except (psutil.Error, OSError) as exc:
            return ProcessSnapshot(ScanStatus.FAILED, issues=(
                _issue("processes", "scan_failed", str(exc)),
            ))
        now = time.time()
        sampled_at = time.perf_counter()
        for process in candidates:
            try:
                pid = int(process.pid)
                owner = None
                if with_owner:
                    try:
                        owner = self._process_owner_sid(pid)
                    except (psutil.AccessDenied, pywintypes.error, OSError):
                        access_denied = True
                        continue
                    if owner != self._sid:
                        continue
                info = process.as_dict(
                    attrs=("name", "exe", "cmdline", "cpu_times",
                           "memory_percent", "create_time"),
                    ad_value=None,
                )
                parent = parents.ppid(process) if parents is not None else None
                if parents is None and not process.is_running():
                    continue
                command = info.get("cmdline") or []
                processes[pid] = {
                    "owner": owner,
                    "uid": None,
                    **self._process_metrics(pid, info, now, sampled_at),
                    "comm": info.get("exe") or info.get("name") or "",
                    "args": subprocess.list2cmdline(command) if command else "",
                }
                if parent is not None:
                    processes[pid]["ppid"] = parent
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                access_denied = True
                continue
            except (OSError, ValueError, TypeError) as exc:
                issues.append(_issue("processes", "snapshot_error", str(exc)))
        if access_denied:
            issues.append(_issue(
                "processes",
                "access_denied",
                "one or more protected Windows processes were not readable",
                degrades=False,
            ))
        deduplicated = tuple(dict.fromkeys(issues))
        return ProcessSnapshot(
            ScanStatus.PARTIAL if deduplicated else ScanStatus.OK,
            processes,
            deduplicated,
        )

    @staticmethod
    def _wql_like_literal(value: str) -> str:
        """Escape one substring for a WQL LIKE expression.

        WMI performs the indexed/native filtering; Python still rechecks the
        exact substring before returning a row.
        """
        return (value.replace("[", "[[]")
                .replace("%", "[%]")
                .replace("_", "[_]")
                .replace("'", "''"))

    def _query_process_keyword_rows(
        self, keywords: tuple[str, ...],
    ) -> list[dict[str, object]]:
        clauses = []
        for keyword in keywords:
            escaped = self._wql_like_literal(keyword)
            clauses.append("CommandLine LIKE '%%%s%%'" % escaped)
            clauses.append("Name LIKE '%%%s%%'" % escaped)
        if not clauses:
            return []
        query = (
            "SELECT ProcessId, ParentProcessId, Name, CommandLine, SessionId "
            "FROM Win32_Process WHERE "
            + " OR ".join(clauses)
        )
        pythoncom.CoInitialize()
        locator = services = rows = item = None
        try:
            locator = win32com.client.Dispatch("WbemScripting.SWbemLocator")
            services = locator.ConnectServer(".", r"root\cimv2")
            rows = services.ExecQuery(query)
            result = []
            for item in rows:
                # Parent information is advisory. Keep a readable match even if
                # the provider withheld this optional field.
                try:
                    parent = int(item.ParentProcessId or 0)
                except (AttributeError, TypeError, ValueError, pywintypes.error,
                        pythoncom.com_error):
                    parent = 0
                try:
                    result.append({
                        "pid": int(item.ProcessId),
                        "ppid": parent,
                        "name": str(item.Name or ""),
                        "command_line": str(item.CommandLine or ""),
                        "session_id": int(item.SessionId),
                    })
                except (AttributeError, TypeError, ValueError, pywintypes.error):
                    continue
            return result
        finally:
            item = rows = services = locator = None
            gc.collect()
            pythoncom.CoUninitialize()

    def processes_matching_keywords(self, keywords: list[str]) -> ProcessSnapshot:
        group = _KeywordGroup(keywords)
        if not group.keywords:
            return group.snapshot()
        try:
            candidates = self._query_process_keyword_rows(group.keywords)
        except (OSError, pywintypes.error, pythoncom.com_error) as exc:
            return ProcessSnapshot(ScanStatus.FAILED, issues=(
                _issue("processes", "wmi_query_failed", str(exc)),
            ))
        self._sample_keyword_rows(candidates, (group,))
        return group.snapshot()

    def processes_matching_groups(
        self, watched_keywords: list[str], program_names: list[str],
    ) -> tuple[ProcessSnapshot, ProcessSnapshot]:
        """Share one native lookup when watches and favorites both need WMI."""
        watched = _KeywordGroup(watched_keywords)
        programs = _KeywordGroup(program_names)
        if watched.keywords and programs.keywords:
            combined = tuple(dict.fromkeys(watched.keywords + programs.keywords))
            try:
                candidates = self._query_process_keyword_rows(combined)
            except (OSError, pywintypes.error, pythoncom.com_error):
                # A combined WQL expression may exceed the provider's limits.
                # Retry each scope so one failed query cannot erase the other.
                pass
            else:
                self._sample_keyword_rows(candidates, (watched, programs))
                return watched.snapshot(), programs.snapshot()
        return (self.processes_matching_keywords(watched_keywords),
                self.processes_matching_keywords(program_names))

    def _sample_keyword_rows(
        self, candidates: list[dict[str, object]], groups: tuple[_KeywordGroup, ...],
    ) -> None:
        now = time.time()
        sampled_at = time.perf_counter()
        current_session_id = win32ts.ProcessIdToSessionId(self.self_pid)
        for row in candidates:
            # WMI Name may differ from the resolved executable reported by
            # psutil. Decide membership before reading the owner or details.
            command_line = str(row.get("command_line") or "")
            name = str(row.get("name") or "")
            haystack = (name + "\0" + command_line).casefold()
            matched = [group for group in groups if group.matches(haystack)]
            if not matched:
                continue
            pid = 0
            session_id = -1
            owner = None
            try:
                pid = int(row.get("pid") or 0)
                session_id = int(row.get("session_id") or 0)
                if pid <= 0:
                    continue
                owner = self._process_owner_sid(pid)
                if owner != self._sid and session_id != current_session_id:
                    continue
                process = psutil.Process(pid)
                info = process.as_dict(
                    attrs=("name", "exe", "cpu_times", "memory_percent",
                           "create_time"),
                    ad_value=None,
                )
                # WMI already supplied the parent. Preserve Process.ppid()'s
                # independent check for an exit or PID reuse during sampling.
                if not process.is_running():
                    continue
                record = {
                    "owner": owner,
                    "uid": None,
                    **self._process_metrics(pid, info, now, sampled_at),
                    "comm": info.get("exe") or info.get("name") or name,
                    "args": command_line,
                    "ppid": int(row.get("ppid") or 0),
                    "sessionId": session_id,
                    "restricted": owner != self._sid,
                }
            except psutil.NoSuchProcess:
                continue
            except (psutil.AccessDenied, pywintypes.error, OSError):
                for group in matched:
                    group.access_denied = True
                if pid <= 0 or session_id != current_session_id or not name:
                    continue
                record = {
                    "owner": owner,
                    "uid": None,
                    "createTime": None,
                    "etime": None,
                    "cpu": 0.0,
                    "mem": 0.0,
                    "comm": name,
                    "args": command_line,
                    "ppid": 0,
                    "sessionId": session_id,
                    "restricted": True,
                }
            except (TypeError, ValueError) as exc:
                for group in matched:
                    group.failure = _issue("processes", "snapshot_error", str(exc))
                continue
            for index, group in enumerate(matched):
                group.processes[pid] = record if not index else dict(record)

    def processes_matching_executables(self, names: Sequence[str]) -> ProcessSnapshot:
        """Display-only lookup for favorites with no command-line arguments.

        WTS supplies candidate names, never proof of ownership or absence.
        Preserve WMI's restricted-process and alias handling on any ambiguity.
        """
        if not names:
            return ProcessSnapshot(ScanStatus.OK)
        try:
            snapshot = self._verified_executable_candidates(names)
        except (AttributeError, OSError, TypeError, ValueError, pywintypes.error, psutil.Error):
            snapshot = None
        if snapshot is None:
            return self.processes_matching_keywords(list(names))
        return snapshot

    def _verified_executable_candidates(
        self, names: Sequence[str],
    ) -> ProcessSnapshot | None:
        requested = {os.path.normcase(name) for name in names}
        session = win32ts.ProcessIdToSessionId(self.self_pid)
        before = set(psutil.pids())
        if self.self_pid not in before:
            return None
        listed: set[int] = set()
        matches: dict[int, str] = {}
        for session_id, pid, name, _ in win32ts.WTSEnumerateProcesses():
            if pid in listed:
                return None
            listed.add(pid)
            if pid == 0:
                continue
            if not name or "~" in name or os.path.basename(name) != name:
                return None
            key = os.path.normcase(name)
            if key in requested:
                if session_id != session:
                    return None
                matches[pid] = key

        # A Limited token may see only a subset of sessions. Ignore unrelated
        # PIDs that exited during enumeration, but never trust an incomplete list.
        missing = before - listed
        if (self.self_pid not in listed or set(matches.values()) != requested
                or (missing and not missing.isdisjoint(psutil.pids()))):
            return None
        details = self.display_processes(set(matches))
        if (details.status is not ScanStatus.OK or details.issues
                or details.processes.keys() != matches.keys()):
            return None
        processes = {}
        for pid, info in details.processes.items():
            executable = info.get("comm")
            created = info.get("createTime")
            if (info.get("owner") != self._sid or info.get("restricted")
                    or not isinstance(executable, str) or not os.path.isabs(executable)
                    or os.path.normcase(os.path.basename(executable)) != matches[pid]
                    or not isinstance(created, float) or not math.isfinite(created) or created <= 0
                    or win32ts.ProcessIdToSessionId(pid) != session):
                return None
            processes[pid] = {**info, "sessionId": session, "restricted": False}
        return ProcessSnapshot(ScanStatus.OK, processes)

    def process_cwds(self, pids: set[int]) -> CwdSnapshot:
        cwds: dict[int, str | None] = {}
        access_denied = False
        for pid in sorted(int(value) for value in pids):
            try:
                cwds[pid] = psutil.Process(pid).cwd()
            except psutil.NoSuchProcess:
                continue
            except (psutil.AccessDenied, OSError):
                cwds[pid] = None
                access_denied = True
        issues = (() if not access_denied else (
            _issue(
                "process_cwds",
                "access_denied",
                "one or more Windows process directories were not readable",
                degrades=False,
            ),
        ))
        return CwdSnapshot(
            ScanStatus.PARTIAL if issues else ScanStatus.OK,
            cwds,
            issues,
        )

    def process_parents(self, pids: set[int] | None = None) -> ProcessSnapshot:
        parents: dict[int, dict[str, object]] = {}
        lookup = _SnapshotParents()
        access_denied = False
        try:
            if pids is None:
                for process in psutil.process_iter():
                    try:
                        parents[int(process.pid)] = {
                            "ppid": lookup.ppid(process),
                            "args": "",
                        }
                    except psutil.NoSuchProcess:
                        continue
                    except psutil.AccessDenied:
                        access_denied = True
            else:
                pending = [int(pid) for pid in pids]
                seen: set[int] = set()
                while pending:
                    pid = pending.pop()
                    if pid <= 0 or pid in seen:
                        continue
                    seen.add(pid)
                    try:
                        parent = lookup.ppid(psutil.Process(pid))
                    except psutil.NoSuchProcess:
                        continue
                    except (psutil.AccessDenied, OSError):
                        access_denied = True
                        continue
                    parents[pid] = {"ppid": parent, "args": ""}
                    if parent > 1:
                        pending.append(parent)
        except (psutil.Error, OSError) as exc:
            return ProcessSnapshot(ScanStatus.FAILED, issues=(
                _issue("process_parents", "scan_failed", str(exc)),
            ))
        issues = (() if not access_denied else (
            _issue(
                "process_parents",
                "access_denied",
                "one or more Windows process parent records were not readable",
            ),
        ))
        return ProcessSnapshot(
            ScanStatus.PARTIAL if issues else ScanStatus.OK,
            parents,
            issues,
        )

    @staticmethod
    def _scheduled_task_parts(path: str) -> tuple[str, str, str]:
        normalized = "\\" + str(path).strip().replace("/", "\\").lstrip("\\")
        folder, _, name = normalized.rpartition("\\")
        return normalized, folder or "\\", name

    @staticmethod
    def _scheduled_task_query_winerror(exc: BaseException) -> int | None:
        values = [
            getattr(exc, "winerror", None),
            getattr(exc, "hresult", None),
        ]
        args = getattr(exc, "args", ())
        if (len(args) > 2 and isinstance(args[2], tuple)
                and len(args[2]) > 5):
            values.append(args[2][5])
        for value in values:
            try:
                code = int(value)
            except (TypeError, ValueError):
                continue
            if 0 < code <= 0xFFFF:
                return code
            unsigned = code & 0xFFFFFFFF
            if unsigned & 0xFFFF0000 == 0x80070000:
                return unsigned & 0xFFFF
        return None

    @staticmethod
    def _task_timestamp(value: object) -> int | None:
        if value is None:
            return None
        try:
            timestamp = int(value.timestamp())
            return timestamp if timestamp > 0 else None
        except (AttributeError, OSError, OverflowError, TypeError, ValueError):
            return None

    @staticmethod
    def _com_collection(collection: object) -> list[object]:
        try:
            return [collection.Item(index)
                    for index in range(1, int(collection.Count) + 1)]
        except (AttributeError, TypeError, ValueError, pywintypes.error):
            try:
                return list(collection)
            except (TypeError, pywintypes.error):
                return []

    def _broker_task_security_locked(self, task: object) -> bool:
        try:
            actual_sddl = str(task.GetSecurityDescriptor(4) or "")
            registered_sddl = str(
                task.Definition.RegistrationInfo.SecurityDescriptor or ""
            )
            actual = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                actual_sddl, win32security.SDDL_REVISION_1
            )
            registered = (
                win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                    registered_sddl, win32security.SDDL_REVISION_1
                )
            )
            expected = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                broker_task_sddl(self._sid), win32security.SDDL_REVISION_1
            )

            def aces(descriptor: object) -> list[tuple[int, int, int, str]]:
                dacl = descriptor.GetSecurityDescriptorDacl()
                if dacl is None:
                    return []
                return sorted(
                    (
                        int(ace[0][0]), int(ace[0][1]), int(ace[1]),
                        win32security.ConvertSidToStringSid(ace[2]),
                    )
                    for ace in (
                        dacl.GetAce(index) for index in range(dacl.GetAceCount())
                    )
                )

            expected_aces = aces(expected)
            registered_control = registered.GetSecurityDescriptorControl()[0]
            actual_aces = aces(actual)
            allowed_masks = {
                sid: mask for ace_type, flags, mask, sid in expected_aces
                if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE and flags == 0
            }
            return (
                aces(registered) == expected_aces
                and bool(registered_control & win32security.SE_DACL_PROTECTED)
                and set(expected_aces).issubset(set(actual_aces))
                and all(
                    ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE
                    and flags == 0
                    and sid in allowed_masks
                    and mask & ~allowed_masks[sid] == 0
                    for ace_type, flags, mask, sid in actual_aces
                )
            )
        except (AttributeError, TypeError, ValueError, pywintypes.error):
            return False

    @staticmethod
    def _scheduled_sddl_write_locked(sddl: str) -> bool:
        """Accept only task ACLs whose owner and writers are privileged."""
        try:
            descriptor = (
                win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                    sddl, win32security.SDDL_REVISION_1
                )
            )
            owner = win32security.ConvertSidToStringSid(
                descriptor.GetSecurityDescriptorOwner()
            ).casefold()
            trusted = {
                _SYSTEM_SID.casefold(),
                _ADMINISTRATORS_SID.casefold(),
                _TRUSTED_INSTALLER_SID.casefold(),
            }
            if owner not in trusted:
                return False
            dacl = descriptor.GetSecurityDescriptorDacl()
            if dacl is None:
                return False
            read_execute = (
                ntsecuritycon.FILE_GENERIC_READ
                | ntsecuritycon.FILE_GENERIC_EXECUTE
                | win32con.GENERIC_READ
                | win32con.GENERIC_EXECUTE
            )
            for index in range(dacl.GetAceCount()):
                ace = dacl.GetAce(index)
                ace_type = int(ace[0][0])
                if ace_type == win32security.ACCESS_DENIED_ACE_TYPE:
                    continue
                if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
                    return False
                sid = win32security.ConvertSidToStringSid(ace[2]).casefold()
                if sid not in trusted and int(ace[1]) & ~read_execute:
                    return False
            return True
        except (AttributeError, TypeError, ValueError, pywintypes.error):
            return False

    def _scheduled_task_security_locked(self, task: object) -> bool:
        try:
            return self._scheduled_sddl_write_locked(
                str(task.GetSecurityDescriptor(5) or "")
            )
        except (AttributeError, TypeError, ValueError, pywintypes.error):
            return False

    def _scheduled_task_row(self, task: object) -> dict[str, object]:
        state_value = int(getattr(task, "State", 0) or 0)
        state = {
            0: "unknown",
            1: "disabled",
            2: "queued",
            3: "ready",
            4: "running",
        }.get(state_value, "unknown")
        actions: list[str] = []
        action_details: list[dict[str, object]] = []
        action_types: list[int] = []
        action_count = 0
        run_level = "limited"
        principal_user_id = ""
        principal_sid = ""
        principal_logon_type = None
        multiple_instances = "parallel"
        trigger_count = 0
        definition_fingerprint = None
        security_descriptor_fingerprint = None
        try:
            definition = task.Definition
            xml = str(getattr(task, "Xml", "") or "")
            if xml:
                definition_fingerprint = (
                    "sha256:" + hashlib.sha256(xml.encode("utf-8")).hexdigest()
                )
            security_descriptor = str(task.GetSecurityDescriptor(5) or "")
            if security_descriptor:
                security_descriptor_fingerprint = (
                    "sha256:" + hashlib.sha256(
                        security_descriptor.encode("utf-8")
                    ).hexdigest()
                )
            run_level = (
                "highest" if int(definition.Principal.RunLevel or 0) == 1
                else "limited"
            )
            principal_user_id = str(definition.Principal.UserId or "")
            principal_logon_type = int(definition.Principal.LogonType or 0)
            if principal_user_id:
                try:
                    sid = (
                        win32security.ConvertStringSidToSid(principal_user_id)
                        if principal_user_id.upper().startswith("S-") else
                        win32security.LookupAccountName(None, principal_user_id)[0]
                    )
                    principal_sid = win32security.ConvertSidToStringSid(sid)
                except pywintypes.error:
                    principal_sid = ""
            multiple_instances = {
                0: "parallel",
                1: "queue",
                2: "ignoreNew",
                3: "stopExisting",
            }.get(int(definition.Settings.MultipleInstances or 0), "unknown")
            trigger_count = int(getattr(definition.Triggers, "Count", 0) or 0)
            action_count = int(getattr(definition.Actions, "Count", 0) or 0)
            for action in self._com_collection(definition.Actions):
                action_type = int(getattr(action, "Type", -1))
                action_types.append(action_type)
                if action_type != 0:
                    continue
                executable = str(getattr(action, "Path", "") or "")
                arguments = str(getattr(action, "Arguments", "") or "")
                display = (executable + (" " + arguments if arguments else "")).strip()
                if display:
                    actions.append(display)
                action_details.append({
                    "type": "exec",
                    "path": executable,
                    "arguments": arguments,
                    "workingDirectory": str(
                        getattr(action, "WorkingDirectory", "") or ""
                    ),
                })
        except (AttributeError, TypeError, ValueError, pywintypes.error):
            pass
        engine_pids = []
        try:
            for instance in self._com_collection(task.GetInstances(0)):
                pid = int(getattr(instance, "EnginePID", 0) or 0)
                if pid > 0:
                    engine_pids.append(pid)
        except (AttributeError, TypeError, ValueError, pywintypes.error):
            pass
        path = str(getattr(task, "Path", "") or "")
        security_locked = (
            self._broker_task_security_locked(task)
            if path.casefold() == BROKER_TASK_PATH.casefold()
            else self._scheduled_task_security_locked(task)
        )
        return {
            "path": path,
            "name": str(getattr(task, "Name", "") or ""),
            "state": state,
            "enabled": bool(getattr(task, "Enabled", False)),
            "lastRunAt": self._task_timestamp(getattr(task, "LastRunTime", None)),
            "nextRunAt": self._task_timestamp(getattr(task, "NextRunTime", None)),
            "lastResult": int(getattr(task, "LastTaskResult", 0) or 0),
            "runLevel": run_level,
            "principalUserId": principal_user_id,
            "principalSid": principal_sid,
            "principalLogonType": principal_logon_type,
            "multipleInstances": multiple_instances,
            "triggerCount": trigger_count,
            "actions": actions,
            "actionDetails": action_details,
            "actionCount": action_count,
            "actionTypes": action_types,
            "definitionFingerprint": definition_fingerprint,
            "securityDescriptorFingerprint": security_descriptor_fingerprint,
            "securityLocked": security_locked,
            "enginePids": sorted(set(engine_pids)),
        }

    def _broker_task_snapshot_cli(self) -> ScheduledTaskSnapshot:
        executable = os.path.join(
            os.environ.get("SystemRoot") or r"C:\Windows",
            "System32", "schtasks.exe",
        )
        try:
            completed = subprocess.run(
                [executable, "/Query", "/TN", BROKER_TASK_PATH, "/XML"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if completed.returncode != 0:
                raise OSError("fixed broker task query failed")
            xml_text = completed.stdout.decode(
                "utf-16" if completed.stdout.startswith((b"\xff\xfe", b"\xfe\xff"))
                else "mbcs",
                errors="strict",
            )
            root = ElementTree.fromstring(xml_text)
            namespace = {"task": "http://schemas.microsoft.com/windows/2004/02/mit/task"}

            def text(path: str) -> str:
                node = root.find(path, namespace)
                return str(node.text or "") if node is not None else ""

            action = root.find("task:Actions/task:Exec", namespace)
            actions_node = root.find("task:Actions", namespace)
            triggers = root.find("task:Triggers", namespace)
            security = text("task:RegistrationInfo/task:SecurityDescriptor")
            row = {
                "path": text("task:RegistrationInfo/task:URI") or BROKER_TASK_PATH,
                "name": BROKER_TASK_PATH.lstrip("\\"),
                "state": "ready",
                "enabled": text("task:Settings/task:Enabled").casefold() != "false",
                "lastRunAt": None,
                "nextRunAt": None,
                "lastResult": None,
                "runLevel": (
                    "highest"
                    if text("task:Principals/task:Principal/task:RunLevel")
                    == "HighestAvailable" else "limited"
                ),
                "principalUserId": text(
                    "task:Principals/task:Principal/task:UserId"
                ),
                "principalSid": text(
                    "task:Principals/task:Principal/task:UserId"
                ),
                "principalLogonType": text(
                    "task:Principals/task:Principal/task:LogonType"
                ),
                "multipleInstances": {
                    "IgnoreNew": "ignoreNew",
                    "Queue": "queue",
                    "StopExisting": "stopExisting",
                    "Parallel": "parallel",
                }.get(text("task:Settings/task:MultipleInstancesPolicy"), "unknown"),
                "triggerCount": len(list(triggers)) if triggers is not None else 0,
                "actions": [],
                "actionDetails": [],
                "actionCount": (
                    len(list(actions_node)) if actions_node is not None else 0
                ),
                "actionTypes": [
                    child.tag.rsplit("}", 1)[-1]
                    for child in (list(actions_node) if actions_node is not None else [])
                ],
                "definitionFingerprint": (
                    "sha256:" + hashlib.sha256(
                        xml_text.encode("utf-8")
                    ).hexdigest()
                ),
                "securityDescriptorFingerprint": (
                    "sha256:" + hashlib.sha256(
                        security.encode("utf-8")
                    ).hexdigest() if security else None
                ),
                "securityLocked": security == broker_task_sddl(self._sid),
                "enginePids": [],
            }
            try:
                win32pipe.WaitNamedPipe(broker_pipe_name(self._sid), 0)
                row["state"] = "running"
            except pywintypes.error as exc:
                if exc.winerror in {
                        winerror.ERROR_PIPE_BUSY, winerror.ERROR_SEM_TIMEOUT}:
                    row["state"] = "running"
                elif exc.winerror != winerror.ERROR_FILE_NOT_FOUND:
                    raise
            if action is not None:
                command_node = action.find("task:Command", namespace)
                arguments_node = action.find("task:Arguments", namespace)
                working_node = action.find("task:WorkingDirectory", namespace)
                command = str(command_node.text or "") if command_node is not None else ""
                arguments = (
                    str(arguments_node.text or "")
                    if arguments_node is not None else ""
                )
                working = str(working_node.text or "") if working_node is not None else ""
                row["actions"] = [
                    (command + (" " + arguments if arguments else "")).strip()
                ]
                row["actionDetails"] = [{
                    "type": "exec", "path": command,
                    "arguments": arguments, "workingDirectory": working,
                }]
            return ScheduledTaskSnapshot(
                ScanStatus.OK, {BROKER_TASK_PATH.casefold(): row}
            )
        except (OSError, subprocess.TimeoutExpired, UnicodeError,
                ElementTree.ParseError, TypeError, ValueError) as exc:
            return ScheduledTaskSnapshot(ScanStatus.FAILED, issues=(
                _issue("scheduled_tasks", "broker_query_failed", str(exc)),
            ))

    @staticmethod
    def _run_broker_task_cli() -> ScheduledTaskRunResult:
        executable = os.path.join(
            os.environ.get("SystemRoot") or r"C:\Windows",
            "System32", "schtasks.exe",
        )
        try:
            completed = subprocess.run(
                [executable, "/Run", "/TN", BROKER_TASK_PATH],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if completed.returncode == 0:
                return ScheduledTaskRunResult(True, BROKER_TASK_PATH)
            return ScheduledTaskRunResult(
                False, BROKER_TASK_PATH,
                "fixed broker task could not be started",
                "BROKER_START_FAILED",
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ScheduledTaskRunResult(
                False, BROKER_TASK_PATH, str(exc), "BROKER_START_FAILED"
            )

    def _scheduled_tasks_direct(
            self, paths: set[str] | None = None) -> ScheduledTaskSnapshot:
        pythoncom.CoInitialize()
        service = task = folder = registered = children = None
        pending: list[object] = []
        try:
            service = win32com.client.Dispatch("Schedule.Service")
            service.Connect()
            tasks: dict[str, dict[str, object]] = {}
            issues: list[PlatformIssue] = []
            if paths is not None:
                for requested in sorted(paths, key=str.casefold):
                    normalized, folder_path, name = self._scheduled_task_parts(requested)
                    try:
                        task = service.GetFolder(folder_path).GetTask(name)
                        row = self._scheduled_task_row(task)
                    except (AttributeError, TypeError, ValueError,
                            pywintypes.error, pythoncom.com_error) as exc:
                        error_code = self._scheduled_task_query_winerror(exc)
                        missing = error_code in {
                            winerror.ERROR_FILE_NOT_FOUND,
                            winerror.ERROR_PATH_NOT_FOUND,
                        }
                        row = {
                            "path": normalized,
                            "name": name,
                            "state": "missing" if missing else "unknown",
                            "enabled": False,
                            "lastRunAt": None,
                            "nextRunAt": None,
                            "lastResult": None,
                            "runLevel": "unknown",
                            "multipleInstances": "unknown",
                            "actions": [],
                            "enginePids": [],
                            "error": str(exc),
                        }
                        if not missing:
                            issues.append(_issue(
                                "scheduled_tasks",
                                "task_access_denied" if error_code
                                == winerror.ERROR_ACCESS_DENIED
                                else "task_query_failed",
                                f"{normalized}: {exc}",
                            ))
                    tasks[normalized.casefold()] = row
            else:
                pending = [service.GetFolder("\\")]
                while pending:
                    folder = pending.pop()
                    try:
                        registered = folder.GetTasks(1)
                        children = folder.GetFolders(0)
                    except (AttributeError, pywintypes.error) as exc:
                        issues.append(_issue(
                            "scheduled_tasks", "folder_access_denied", str(exc),
                            degrades=False,
                        ))
                        continue
                    for task in self._com_collection(registered):
                        row = self._scheduled_task_row(task)
                        if row["path"]:
                            tasks[str(row["path"]).casefold()] = row
                    pending.extend(self._com_collection(children))
            deduplicated = tuple(dict.fromkeys(issues))
            return ScheduledTaskSnapshot(
                ScanStatus.PARTIAL if deduplicated else ScanStatus.OK,
                tasks,
                deduplicated,
            )
        except (OSError, AttributeError, pywintypes.error, pythoncom.com_error) as exc:
            return ScheduledTaskSnapshot(ScanStatus.FAILED, issues=(
                _issue("scheduled_tasks", "query_failed", str(exc)),
            ))
        finally:
            pending.clear()
            task = folder = registered = children = service = None
            gc.collect()
            pythoncom.CoUninitialize()

    def scheduled_task_runtime(self, path: str) -> dict[str, object]:
        """Read only volatile task state without XML or SDDL expansion."""
        normalized, folder_path, name = self._scheduled_task_parts(path)
        pythoncom.CoInitialize()
        service = task = folder = None
        try:
            service = win32com.client.Dispatch("Schedule.Service")
            service.Connect()
            folder = service.GetFolder(folder_path)
            task = folder.GetTask(name)
            state = {
                0: "unknown",
                1: "disabled",
                2: "queued",
                3: "ready",
                4: "running",
            }.get(int(getattr(task, "State", 0) or 0), "unknown")
            return {
                "path": str(getattr(task, "Path", "") or normalized),
                "state": state,
                "enabled": bool(getattr(task, "Enabled", False)),
            }
        except (OSError, AttributeError, TypeError, ValueError,
                pywintypes.error, pythoncom.com_error) as exc:
            raise OSError("scheduled task runtime query failed") from exc
        finally:
            task = folder = service = None
            gc.collect()
            pythoncom.CoUninitialize()

    def scheduled_tasks(self, paths: set[str] | None = None) -> ScheduledTaskSnapshot:
        direct = self._scheduled_tasks_direct(paths)
        if (direct.status is ScanStatus.OK
                or direct.status is ScanStatus.PARTIAL and paths is None):
            return direct
        if (direct.status is ScanStatus.FAILED
                and paths is not None and len(paths) == 1
                and next(iter(paths)).casefold() == BROKER_TASK_PATH.casefold()):
            return self._broker_task_snapshot_cli()
        if self._elevation_token is not None:
            broker = self._broker_scheduled_tasks(paths)
            if broker.status is not ScanStatus.FAILED:
                return broker
            if direct.status is ScanStatus.PARTIAL:
                return ScheduledTaskSnapshot(
                    ScanStatus.PARTIAL,
                    direct.tasks,
                    tuple(dict.fromkeys((*direct.issues, *broker.issues))),
                )
            return broker
        return direct

    @staticmethod
    def _scheduled_task_event_row(xml_text: str) -> dict[str, object]:
        namespace = {"event": "http://schemas.microsoft.com/win/2004/08/events/event"}
        root = ElementTree.fromstring(xml_text)
        system = root.find("event:System", namespace)
        if system is None:
            raise ValueError("event has no System element")

        def system_text(name: str) -> str:
            node = system.find("event:%s" % name, namespace)
            return str(node.text or "") if node is not None else ""

        values = {}
        event_data = root.find("event:EventData", namespace)
        if event_data is not None:
            for node in event_data.findall("event:Data", namespace):
                name = str(node.attrib.get("Name") or "")
                if name:
                    values[name] = str(node.text or "")

        time_node = system.find("event:TimeCreated", namespace)
        system_time = str(
            time_node.attrib.get("SystemTime") or ""
        ) if time_node is not None else ""
        timestamp = None
        if system_time:
            system_time = re.sub(
                r"(\.\d{6})\d+(?=Z|[+-]\d{2}:\d{2}$)", r"\1", system_time
            )
            timestamp = int(datetime.fromisoformat(
                system_time.replace("Z", "+00:00")
            ).timestamp())

        def integer_value(*names: str) -> int | None:
            for name in names:
                value = values.get(name)
                if value:
                    try:
                        return int(value, 0)
                    except ValueError:
                        continue
            return None

        instance_id = (
            values.get("InstanceId") or values.get("TaskInstanceId") or ""
        )
        return {
            "eventId": int(system_text("EventID") or 0),
            "recordId": int(system_text("EventRecordID") or 0),
            "timestamp": timestamp,
            "level": int(system_text("Level") or 0),
            "taskName": values.get("TaskName") or "",
            "instanceId": instance_id,
            "actionName": values.get("ActionName") or "",
            "resultCode": integer_value("ResultCode", "ErrorValue", "Result"),
            "processId": integer_value("EnginePID", "ProcessID"),
        }

    @staticmethod
    def _event_xpath_literal(value: str) -> str | None:
        if "'" not in value:
            return "'%s'" % value
        if '"' not in value:
            return '"%s"' % value
        return None

    def scheduled_task_events(
            self, path: str, limit: int = 300) -> ScheduledTaskEventSnapshot:
        normalized, _, _ = self._scheduled_task_parts(path)
        limit = max(1, min(int(limit), 5000))
        issues: list[PlatformIssue] = []
        history_enabled = None
        channel_config = query_handle = None
        event_handles: tuple[object, ...] = ()
        events: list[dict[str, object]] = []
        try:
            try:
                channel_config = win32evtlog.EvtOpenChannelConfig(
                    _TASK_SCHEDULER_EVENT_CHANNEL
                )
                enabled_value = win32evtlog.EvtGetChannelConfigProperty(
                    channel_config, win32evtlog.EvtChannelConfigEnabled
                )
                history_enabled = bool(enabled_value[0])
                if not history_enabled:
                    issues.append(_issue(
                        "scheduled_task_events", "history_disabled",
                        "Windows 计划任务历史记录未启用",
                        degrades=False,
                    ))
            except (OSError, pywintypes.error) as exc:
                issues.append(_issue(
                    "scheduled_task_events", "history_status_unavailable", str(exc),
                    degrades=False,
                ))

            literal = self._event_xpath_literal(normalized)
            xpath = (
                "*[EventData[Data[@Name='TaskName']=%s]]" % literal
                if literal is not None else "*"
            )
            query_handle = win32evtlog.EvtQuery(
                _TASK_SCHEDULER_EVENT_CHANNEL,
                win32evtlog.EvtQueryChannelPath
                | win32evtlog.EvtQueryReverseDirection,
                xpath,
            )
            scanned = 0
            scan_limit = (
                limit if literal is not None
                else min(10000, max(1000, limit * 50))
            )
            while len(events) < limit and scanned < scan_limit:
                try:
                    event_handles = win32evtlog.EvtNext(
                        query_handle, min(64, scan_limit - scanned)
                    )
                except pywintypes.error as exc:
                    if getattr(exc, "winerror", None) == winerror.ERROR_NO_MORE_ITEMS:
                        break
                    raise
                if not event_handles:
                    break
                scanned += len(event_handles)
                for handle in event_handles:
                    try:
                        row = self._scheduled_task_event_row(
                            win32evtlog.EvtRender(
                                handle, win32evtlog.EvtRenderEventXml
                            )
                        )
                    except (ElementTree.ParseError, TypeError, ValueError):
                        continue
                    finally:
                        handle.Close()
                    if str(row.get("taskName") or "").casefold() == normalized.casefold():
                        events.append(row)
                        if len(events) >= limit:
                            break
                event_handles = ()
        except (OSError, pywintypes.error, ValueError) as exc:
            issues.append(_issue(
                "scheduled_task_events", "query_failed", str(exc),
                degrades=False,
            ))
        finally:
            for handle in event_handles:
                handle.Close()
            if query_handle is not None:
                query_handle.Close()
            if channel_config is not None:
                channel_config.Close()
        status = (
            ScanStatus.FAILED if not events and any(
                issue.code == "query_failed" for issue in issues
            ) else ScanStatus.PARTIAL if issues else ScanStatus.OK
        )
        return ScheduledTaskEventSnapshot(
            status, tuple(events), history_enabled, tuple(issues)
        )

    def _set_scheduled_task_history_enabled_direct(
            self, enabled: bool) -> ScheduledTaskHistoryResult:
        executable = os.path.join(
            os.environ.get("SystemRoot") or r"C:\Windows",
            "System32", "wevtutil.exe",
        )
        try:
            completed = subprocess.run(
                [
                    executable, "sl", _TASK_SCHEDULER_EVENT_CHANNEL,
                    "/e:%s" % ("true" if enabled else "false"),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ScheduledTaskHistoryResult(
                False, not enabled, str(exc), "SCHEDULED_TASK_HISTORY_UPDATE_FAILED"
            )
        if completed.returncode == 0:
            return ScheduledTaskHistoryResult(True, enabled)
        output = completed.stderr or completed.stdout
        error = output.decode("mbcs", errors="replace").strip()
        return ScheduledTaskHistoryResult(
            False, not enabled, error or "wevtutil failed with exit %d" % completed.returncode,
            "SCHEDULED_TASK_HISTORY_UPDATE_FAILED",
        )

    def _run_scheduled_task_direct(self, path: str) -> ScheduledTaskRunResult:
        normalized, folder_path, name = self._scheduled_task_parts(path)
        pythoncom.CoInitialize()
        service = task = None
        try:
            service = win32com.client.Dispatch("Schedule.Service")
            service.Connect()
            task = service.GetFolder(folder_path).GetTask(name)
            if not bool(task.Enabled):
                return ScheduledTaskRunResult(
                    False, normalized, "Windows scheduled task is disabled",
                    "SCHEDULED_TASK_DISABLED",
                )
            task.Run("")
            return ScheduledTaskRunResult(True, normalized)
        except (OSError, AttributeError, pywintypes.error, pythoncom.com_error) as exc:
            if normalized.casefold() == BROKER_TASK_PATH.casefold():
                return self._run_broker_task_cli()
            return ScheduledTaskRunResult(
                False, normalized, str(exc), "SCHEDULED_TASK_RUN_FAILED"
            )
        finally:
            task = service = None
            gc.collect()
            pythoncom.CoUninitialize()

    def _stop_scheduled_task_direct(self, path: str) -> ScheduledTaskRunResult:
        """Stop all running instances of one exact registered task.

        This leaves the registration, enabled state, triggers, principal, and
        multiple-instance policy unchanged.
        """
        normalized, folder_path, name = self._scheduled_task_parts(path)
        pythoncom.CoInitialize()
        service = task = instances = None
        try:
            service = win32com.client.Dispatch("Schedule.Service")
            service.Connect()
            task = service.GetFolder(folder_path).GetTask(name)
            instances = self._com_collection(task.GetInstances(0))
            if not instances:
                return ScheduledTaskRunResult(True, normalized)
            task.Stop(0)
            return ScheduledTaskRunResult(True, normalized)
        except (OSError, AttributeError, pywintypes.error, pythoncom.com_error) as exc:
            return ScheduledTaskRunResult(
                False, normalized, str(exc), "SCHEDULED_TASK_STOP_FAILED"
            )
        finally:
            instances = task = service = None
            gc.collect()
            pythoncom.CoUninitialize()

    def _set_scheduled_task_enabled_direct(
            self, path: str, enabled: bool) -> ScheduledTaskRunResult:
        """Set only the enabled bit on one exact registered task."""
        normalized, folder_path, name = self._scheduled_task_parts(path)
        pythoncom.CoInitialize()
        service = task = None
        try:
            service = win32com.client.Dispatch("Schedule.Service")
            service.Connect()
            task = service.GetFolder(folder_path).GetTask(name)
            task.Enabled = enabled
            return ScheduledTaskRunResult(True, normalized)
        except (OSError, AttributeError, pywintypes.error, pythoncom.com_error) as exc:
            return ScheduledTaskRunResult(
                False, normalized, str(exc), "SCHEDULED_TASK_TOGGLE_FAILED"
            )
        finally:
            task = service = None
            gc.collect()
            pythoncom.CoUninitialize()

    def _broker_scheduled_control(
            self, request: Mapping[str, object], path: str,
    ) -> ScheduledTaskRunResult:
        try:
            response = self._broker_scheduled_exchange(request)
            return ScheduledTaskRunResult(
                bool(response.get("ok")), path,
                None if response.get("ok") else str(
                    response.get("error") or "broker task control failed"
                ),
                None if response.get("ok") else str(
                    response.get("code") or "BROKER_SCHEDULED_FAILED"
                ),
            )
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return ScheduledTaskRunResult(
                False, path, str(exc), "BROKER_SCHEDULED_FAILED"
            )

    def run_scheduled_task(self, path: str) -> ScheduledTaskRunResult:
        direct = self._run_scheduled_task_direct(path)
        if (direct.ok or path.casefold() == BROKER_TASK_PATH.casefold()
                or self._elevation_token is None):
            return direct
        return self._broker_scheduled_control({
            "operation": "run", "path": path,
        }, path)

    def stop_scheduled_task(self, path: str) -> ScheduledTaskRunResult:
        direct = self._stop_scheduled_task_direct(path)
        if direct.ok or self._elevation_token is None:
            return direct
        return self._broker_scheduled_control({
            "operation": "stop", "path": path,
        }, path)

    def set_scheduled_task_enabled(
            self, path: str, enabled: bool) -> ScheduledTaskRunResult:
        direct = self._set_scheduled_task_enabled_direct(path, enabled)
        if direct.ok or self._elevation_token is None:
            return direct
        return self._broker_scheduled_control({
            "operation": "toggle", "path": path, "enabled": enabled,
        }, path)

    def set_scheduled_task_history_enabled(
            self, enabled: bool) -> ScheduledTaskHistoryResult:
        direct = self._set_scheduled_task_history_enabled_direct(enabled)
        if direct.ok or self._elevation_token is None:
            return direct
        try:
            response = self._broker_scheduled_exchange({
                "operation": "history", "enabled": enabled,
            })
            return ScheduledTaskHistoryResult(
                bool(response.get("ok")),
                bool(response.get("enabled", enabled))
                if response.get("ok") else not enabled,
                None if response.get("ok") else str(
                    response.get("error") or "broker history update failed"
                ),
                None if response.get("ok") else str(
                    response.get("code") or "BROKER_SCHEDULED_FAILED"
                ),
            )
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return ScheduledTaskHistoryResult(
                False, not enabled, str(exc), "BROKER_SCHEDULED_FAILED"
            )

    @staticmethod
    def _file_sha256(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _broker_public_config(self) -> dict[str, object] | None:
        if _broker_install_marker_present():
            raise ValueError("broker installation is incomplete")
        path = os.fspath(public_config_path())
        try:
            with open(path, "r", encoding="utf-8") as stream:
                value = json.load(stream)
        except FileNotFoundError:
            return None
        if (not isinstance(value, dict)
                or value.get("schema") != BROKER_PUBLIC_SCHEMA
                or set(value) != {
                    "schema", "ownerSid", "executable", "workingDirectory",
                    "taskPath", "pipeName", "executableSha256",
                }
                or value.get("ownerSid") != self._sid
                or value.get("taskPath") != BROKER_TASK_PATH
                or value.get("pipeName") != broker_pipe_name(self._sid)):
            raise ValueError("broker public configuration is invalid")
        executable = str(value.get("executable") or "")
        program_files = os.path.normcase(os.path.abspath(
            os.environ.get("ProgramFiles") or r"C:\Program Files"
        ))
        canonical = os.path.normcase(os.path.abspath(executable))
        if (not canonical.startswith(program_files + os.sep)
                or not os.path.isfile(executable)
                or self._file_sha256(executable) != value.get("executableSha256")):
            raise ValueError("broker installed executable is invalid")
        return value

    def _broker_exchange(
            self, message: Mapping[str, object], timeout_ms: int = 5000,
    ) -> dict[str, object]:
        if _broker_install_marker_present():
            self._elevation_token = None
            raise ValueError("broker installation is incomplete")
        pipe_name = broker_pipe_name(self._sid)
        deadline = time.monotonic() + max(0.001, timeout_ms / 1000.0)
        transient_errors = {
            winerror.ERROR_FILE_NOT_FOUND,
            winerror.ERROR_PIPE_BUSY,
            winerror.ERROR_PIPE_NOT_CONNECTED,
            winerror.ERROR_SEM_TIMEOUT,
        }
        pipe = None
        while pipe is None:
            remaining_ms = max(
                1, int((deadline - time.monotonic()) * 1000)
            )
            try:
                win32pipe.WaitNamedPipe(pipe_name, remaining_ms)
                pipe = win32file.CreateFile(
                    pipe_name,
                    win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                    0,
                    None,
                    win32con.OPEN_EXISTING,
                    0,
                    None,
                )
            except pywintypes.error as exc:
                if (exc.winerror not in transient_errors
                        or time.monotonic() >= deadline):
                    raise
                time.sleep(min(0.05, max(0.001, deadline - time.monotonic())))
        try:
            win32pipe.SetNamedPipeHandleState(
                pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None
            )
            win32file.WriteFile(pipe, encode_message(message))
            _, data = win32file.ReadFile(pipe, 1024 * 1024)
            return decode_message(bytes(data))
        finally:
            win32file.CloseHandle(pipe)

    def _broker_scheduled_exchange(
            self, request: Mapping[str, object]) -> dict[str, object]:
        if self._elevation_token is None:
            raise ValueError("elevation broker session is locked")
        normalized = normalize_scheduled_request(request)
        response = self._broker_exchange({
            "action": "scheduled",
            "token": self._elevation_token,
            "request": normalized,
        }, timeout_ms=15000)
        if response.get("code") == "BROKER_SESSION_INVALID":
            self._elevation_token = None
        return response

    def _broker_scheduled_tasks(
            self, paths: set[str] | None) -> ScheduledTaskSnapshot:
        try:
            request = (
                {"operation": "list"}
                if paths is None else
                {"operation": "query", "paths": sorted(paths, key=str.casefold)}
            )
            response = self._broker_scheduled_exchange(request)
            tasks_value = response.get("tasks")
            issues_value = response.get("issues") or []
            if (not isinstance(tasks_value, dict)
                    or not isinstance(issues_value, list)):
                raise ValueError(
                    str(response.get("error") or "broker task query failed")
                )
            tasks = {
                str(key): dict(value)
                for key, value in tasks_value.items()
                if isinstance(key, str) and isinstance(value, Mapping)
            }
            if len(tasks) != len(tasks_value):
                raise ValueError("broker task rows are invalid")
            issues = tuple(
                _issue(
                    str(item.get("component") or "scheduled_tasks"),
                    str(item.get("code") or "broker_issue"),
                    str(item.get("message") or "broker task issue"),
                    degrades=bool(item.get("degrades", True)),
                )
                for item in issues_value if isinstance(item, Mapping)
            )
            status = ScanStatus(str(response.get("status") or "failed"))
            if not response.get("ok") and status is not ScanStatus.FAILED:
                raise ValueError(
                    str(response.get("error") or "broker task query failed")
                )
            if status is ScanStatus.FAILED and not issues:
                issues = (_issue(
                    "scheduled_tasks",
                    str(response.get("code") or "broker_query_failed"),
                    str(response.get("error") or "broker task query failed"),
                ),)
            return ScheduledTaskSnapshot(status, tasks, issues)
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return ScheduledTaskSnapshot(ScanStatus.FAILED, issues=(
                _issue("scheduled_tasks", "broker_query_failed", str(exc)),
            ))

    def elevation_broker_status(self) -> ElevationBrokerStatus:
        try:
            public = self._broker_public_config()
            if public is None:
                self._elevation_token = None
                return ElevationBrokerStatus()
            spec = broker_task_spec(str(public["executable"]), self._sid)
            snapshot = self.scheduled_tasks({BROKER_TASK_PATH})
            if snapshot.status is ScanStatus.FAILED:
                raise OSError(
                    snapshot.issues[0].message if snapshot.issues
                    else "broker task query failed"
                )
            row = snapshot.tasks.get(BROKER_TASK_PATH.casefold())
            verified, code = verify_broker_task(row, spec)
            running = bool(verified and row and row.get("state") == "running")
            unlocked = False
            stop_supported = False
            scheduled_supported = False
            if verified and running and self._elevation_token:
                try:
                    response = self._broker_exchange({
                        "action": "status", "token": self._elevation_token,
                    }, timeout_ms=1000)
                    unlocked = bool(response.get("ok") and response.get("unlocked"))
                    protocol_version = int(response.get("protocolVersion") or 0)
                    capabilities = response.get("capabilities") or []
                    stop_supported = bool(
                        unlocked
                        and protocol_version >= 2
                        and "observe" in capabilities
                        and "stop" in capabilities
                    )
                    scheduled_supported = bool(
                        unlocked and protocol_version >= 3
                        and "scheduled" in capabilities
                    )
                except (OSError, pywintypes.error):
                    unlocked = False
            if not unlocked:
                self._elevation_token = None
            return ElevationBrokerStatus(
                installed=True,
                verified=verified,
                running=running,
                unlocked=unlocked,
                stop_supported=stop_supported,
                scheduled_supported=scheduled_supported,
                issue=(None if verified else _issue(
                    "elevation_broker", code or "BROKER_TASK_MISMATCH",
                    "installed broker task failed verification", degrades=False,
                )),
            )
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            self._elevation_token = None
            return ElevationBrokerStatus(
                installed=True,
                issue=_issue(
                    "elevation_broker", "BROKER_VERIFY_FAILED", str(exc),
                    degrades=False,
                ),
            )

    def install_elevation_broker(
            self, password_record: Mapping[str, object],
            package_executable: str | None = None) -> ElevationBrokerResult:
        frozen = bool(getattr(sys, "frozen", False))
        if not frozen:
            return ElevationBrokerResult(
                False,
                "管理员代理只能从冻结 Windows 包安装",
                "BROKER_PACKAGED_REQUIRED",
            )
        source_executable = os.path.abspath(sys.executable)
        transaction = None
        process_handle = None
        reset_previous = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
        try:
            root = self._elevation_install_root()
            runtime_dir = os.path.dirname(root)
            data_dir = os.path.dirname(runtime_dir)
            for parent in (data_dir, runtime_dir, root):
                try:
                    os.mkdir(parent)
                except FileExistsError:
                    pass
                self.ensure_private_directory(parent)
            transaction = os.path.join(root, uuid.uuid4().hex)
            os.mkdir(transaction)
            self.ensure_private_directory(transaction)
            bundle_archive = os.path.join(transaction, "bundle.zip")
            _write_broker_install_archive(
                os.path.dirname(source_executable), bundle_archive
            )
            self.ensure_private_file(bundle_archive)
            request_path = os.path.join(transaction, "request.json")
            response_path = os.path.join(transaction, "response.json")
            request = {
                "schema": BROKER_INSTALL_SCHEMA,
                "ownerSid": self._sid,
                "passwordRecord": dict(password_record),
                "bundleArchive": bundle_archive,
                "bundleSha256": self._file_sha256(bundle_archive),
                "executableName": os.path.basename(source_executable),
            }
            write_json_atomic(request_path, request, self.ensure_private_file)
            request_digest = broker_install_request_digest(request)
            os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            launched = shell.ShellExecuteEx(
                fMask=shellcon.SEE_MASK_NOCLOSEPROCESS,
                lpVerb="runas",
                lpFile=source_executable,
                lpParameters=subprocess.list2cmdline([
                    "-m", BROKER_MODULE, "install", request_path, response_path,
                    request_digest,
                ]),
                lpDirectory=self.base_dir,
                nShow=win32con.SW_HIDE,
            )
            process_handle = launched.get("hProcess")
            deadline = time.monotonic() + 180.0
            while time.monotonic() < deadline and not os.path.isfile(response_path):
                if process_handle is not None:
                    win32event.WaitForSingleObject(process_handle, 100)
                else:
                    time.sleep(0.1)
            if not os.path.isfile(response_path):
                return ElevationBrokerResult(
                    False, "管理员启动代理安装超时", "BROKER_INSTALL_TIMEOUT"
                )
            self.verify_private_file(response_path)
            response = read_json(response_path)
            if not response.get("ok"):
                return ElevationBrokerResult(
                    False,
                    str(response.get("error") or "管理员启动代理安装失败"),
                    str(response.get("code") or "BROKER_INSTALL_FAILED"),
                )
            self._invalidate_keep_alive_broker_verification()
            return ElevationBrokerResult(True)
        except pywintypes.error as exc:
            code = "BROKER_UAC_CANCELED" if exc.winerror == winerror.ERROR_CANCELLED \
                else "BROKER_INSTALL_FAILED"
            return ElevationBrokerResult(False, str(exc), code)
        except (OSError, TypeError, ValueError) as exc:
            return ElevationBrokerResult(False, str(exc), "BROKER_INSTALL_FAILED")
        finally:
            if reset_previous is None:
                os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
            else:
                os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = reset_previous
            if process_handle is not None:
                win32api.CloseHandle(process_handle)
            if transaction is not None:
                for name in ("response.json", "request.json", "bundle.zip"):
                    try:
                        os.remove(os.path.join(transaction, name))
                    except FileNotFoundError:
                        pass
                try:
                    os.rmdir(transaction)
                except OSError:
                    pass

    def unlock_elevation_broker(self, password: str) -> ElevationBrokerResult:
        status = self.elevation_broker_status()
        if not status.installed or not status.verified:
            return ElevationBrokerResult(
                False, "管理员启动代理尚未正确安装", "BROKER_NOT_READY"
            )
        if not status.running:
            started = self.run_scheduled_task(BROKER_TASK_PATH)
            if not started.ok:
                return ElevationBrokerResult(
                    False, started.error, started.code or "BROKER_START_FAILED"
                )
        try:
            response = self._broker_exchange({
                "action": "unlock",
                "password": password,
                "consolePid": self.self_pid,
                "consoleCreateTime": psutil.Process(self.self_pid).create_time(),
            }, timeout_ms=15000)
        except (OSError, psutil.Error, pywintypes.error) as exc:
            return ElevationBrokerResult(False, str(exc), "BROKER_UNLOCK_FAILED")
        if not response.get("ok") or not isinstance(response.get("token"), str):
            return ElevationBrokerResult(
                False,
                str(response.get("error") or "解锁密码不正确"),
                str(response.get("code") or "BROKER_UNLOCK_FAILED"),
            )
        self._elevation_token = response["token"]
        return ElevationBrokerResult(True)

    def lock_elevation_broker(self) -> ElevationBrokerResult:
        token, self._elevation_token = self._elevation_token, None
        if token is None:
            return ElevationBrokerResult(True)
        try:
            response = self._broker_exchange({"action": "lock", "token": token})
        except (OSError, pywintypes.error) as exc:
            return ElevationBrokerResult(False, str(exc), "BROKER_LOCK_FAILED")
        return ElevationBrokerResult(
            bool(response.get("ok")),
            None if response.get("ok") else str(response.get("error") or "锁定失败"),
            None if response.get("ok") else str(response.get("code") or "BROKER_LOCK_FAILED"),
        )

    def _invalidate_keep_alive_broker_verification(self) -> None:
        with self._keep_alive_broker_verify_lock:
            self._keep_alive_broker_verified_until = 0.0

    def _ensure_keep_alive_broker_running(self) -> None:
        now = time.monotonic()
        with self._keep_alive_broker_verify_lock:
            if now < self._keep_alive_broker_verified_until:
                return
        public = self._broker_public_config()
        if public is None:
            raise OSError("elevation broker is not installed")
        spec = broker_task_spec(str(public["executable"]), self._sid)
        snapshot = self.scheduled_tasks({BROKER_TASK_PATH})
        row = snapshot.tasks.get(BROKER_TASK_PATH.casefold())
        verified, _ = verify_broker_task(row, spec)
        if not verified:
            raise OSError("elevation broker task failed verification")
        if not row or row.get("state") != "running":
            self._invalidate_keep_alive_broker_verification()
            result = self._run_scheduled_task_direct(BROKER_TASK_PATH)
            if not result.ok:
                raise OSError(result.error or "elevation broker could not start")
            return
        with self._keep_alive_broker_verify_lock:
            self._keep_alive_broker_verified_until = (
                time.monotonic() + _KEEP_ALIVE_BROKER_VERIFY_TTL
            )

    def keep_alive_grant_issue(self, request: Mapping[str, object]) -> dict[str, object]:
        if self._elevation_token is None:
            return {"ok": False, "code": "BROKER_SESSION_LOCKED"}
        try:
            response = self._broker_exchange({
                "action": "keepalive-grant-issue",
                "token": self._elevation_token,
                "request": dict(request),
            }, timeout_ms=15000)
            return dict(response)
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return {
                "ok": False, "code": "BROKER_KEEPALIVE_GRANT_FAILED",
                "error": str(exc),
            }

    def keep_alive_grant_activate(
            self, grant_id: str, app_id: str, binding_digest: str
            ) -> dict[str, object]:
        if self._elevation_token is None:
            return {"ok": False, "code": "BROKER_SESSION_LOCKED"}
        try:
            return dict(self._broker_exchange({
                "action": "keepalive-grant-activate",
                "token": self._elevation_token,
                "grantId": grant_id,
                "appId": app_id,
                "bindingDigest": binding_digest,
            }))
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return {
                "ok": False, "code": "BROKER_KEEPALIVE_ACTIVATE_FAILED",
                "error": str(exc),
            }

    def keep_alive_grant_use(
            self, grant_id: str, app_id: str, binding_digest: str,
            operation: str, lease_id: str | None = None
            ) -> dict[str, object]:
        try:
            self._ensure_keep_alive_broker_running()
            message: dict[str, object] = {
                "action": "keepalive-grant-use",
                "grantId": grant_id,
                "appId": app_id,
                "bindingDigest": binding_digest,
                "operation": operation,
                "clientCreateTime": psutil.Process(self.self_pid).create_time(),
            }
            if lease_id is not None:
                message["leaseId"] = lease_id
            return dict(self._broker_exchange(message, timeout_ms=2000))
        except (OSError, psutil.Error, TypeError, ValueError,
                pywintypes.error) as exc:
            self._invalidate_keep_alive_broker_verification()
            return {
                "ok": False, "code": "BROKER_KEEPALIVE_ACTION_FAILED",
                "error": str(exc),
            }

    def keep_alive_grant_revoke(
            self, grant_id: str, app_id: str, binding_digest: str
            ) -> dict[str, object]:
        try:
            self._ensure_keep_alive_broker_running()
            return dict(self._broker_exchange({
                "action": "keepalive-grant-revoke",
                "grantId": grant_id,
                "appId": app_id,
                "bindingDigest": binding_digest,
                "clientCreateTime": psutil.Process(self.self_pid).create_time(),
            }, timeout_ms=15000))
        except (OSError, psutil.Error, TypeError, ValueError,
                pywintypes.error) as exc:
            self._invalidate_keep_alive_broker_verification()
            return {
                "ok": False, "code": "BROKER_KEEPALIVE_REVOKE_FAILED",
                "error": str(exc),
            }

    def launch_elevated(
            self, command_spec: Mapping[str, object],
            cwd: str | None) -> ElevationBrokerResult:
        if self._elevation_token is None:
            return ElevationBrokerResult(
                False, "本次 Local Ops 会话尚未解锁管理员启动",
                "BROKER_SESSION_LOCKED",
            )
        try:
            normalized = normalize_command_spec(command_spec)
            request = normalize_elevated_launch({
                "executable": normalized.get("executable"),
                "args": normalized.get("args"),
                "cwd": cwd or os.path.dirname(str(normalized.get("executable") or "")),
            })
            response = self._broker_exchange({
                "action": "launch", "token": self._elevation_token,
                "request": request,
            })
        except (CommandSpecError, OSError, TypeError, ValueError, pywintypes.error) as exc:
            return ElevationBrokerResult(False, str(exc), "BROKER_LAUNCH_FAILED")
        if not response.get("ok"):
            if response.get("code") == "BROKER_SESSION_INVALID":
                self._elevation_token = None
            return ElevationBrokerResult(
                False,
                str(response.get("error") or "管理员程序启动失败"),
                str(response.get("code") or "BROKER_LAUNCH_FAILED"),
            )
        return ElevationBrokerResult(True, process_id=int(response["pid"]))

    @staticmethod
    def _elevated_task_result(
            response: Mapping[str, object]) -> ElevatedTaskResult:
        return ElevatedTaskResult(
            bool(response.get("ok")),
            found=response.get("found") is True,
            running=response.get("running") is True,
            process_id=(
                int(response["pid"])
                if isinstance(response.get("pid"), int)
                and not isinstance(response.get("pid"), bool) else None
            ),
            create_time=(
                float(response["createTime"])
                if isinstance(response.get("createTime"), (int, float))
                and not isinstance(response.get("createTime"), bool) else None
            ),
            started_at=(
                int(response["startedAt"])
                if isinstance(response.get("startedAt"), int)
                and not isinstance(response.get("startedAt"), bool) else None
            ),
            completed_at=(
                int(response["completedAt"])
                if isinstance(response.get("completedAt"), int)
                and not isinstance(response.get("completedAt"), bool) else None
            ),
            exit_code=(
                int(response["exitCode"])
                if isinstance(response.get("exitCode"), int)
                and not isinstance(response.get("exitCode"), bool) else None
            ),
            manually_stopped=response.get("manuallyStopped") is True,
            error=(None if response.get("ok") else str(
                response.get("error") or "elevated task operation failed"
            )),
            code=(None if response.get("ok") else str(
                response.get("code") or "BROKER_ELEVATED_TASK_FAILED"
            )),
        )

    def launch_elevated_task(
            self, app_id: str, command_spec: Mapping[str, object],
            cwd: str) -> ElevatedTaskResult:
        if self._elevation_token is None:
            return ElevatedTaskResult(
                False, error="elevation broker is locked",
                code="BROKER_SESSION_LOCKED",
            )
        try:
            response = self._broker_exchange({
                "action": "elevated-task-launch",
                "token": self._elevation_token,
                "request": {
                    "appId": app_id,
                    "commandSpec": dict(command_spec),
                    "cwd": cwd,
                },
            }, timeout_ms=15000)
            return self._elevated_task_result(response)
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return ElevatedTaskResult(
                False, error=str(exc), code="BROKER_ELEVATED_TASK_LAUNCH_FAILED"
            )

    def query_elevated_task(self, app_id: str) -> ElevatedTaskResult:
        try:
            self._ensure_keep_alive_broker_running()
            response = self._broker_exchange({
                "action": "elevated-task-query",
                "appId": app_id,
                "clientCreateTime": psutil.Process(self.self_pid).create_time(),
            }, timeout_ms=2000)
            return self._elevated_task_result(response)
        except (OSError, psutil.Error, TypeError, ValueError,
                pywintypes.error) as exc:
            self._invalidate_keep_alive_broker_verification()
            return ElevatedTaskResult(
                False, error=str(exc), code="BROKER_ELEVATED_TASK_QUERY_FAILED"
            )

    def stop_elevated_task(self, app_id: str) -> ElevatedTaskResult:
        if self._elevation_token is None:
            return ElevatedTaskResult(
                False, error="elevation broker is locked",
                code="BROKER_SESSION_LOCKED",
            )
        try:
            response = self._broker_exchange({
                "action": "elevated-task-stop",
                "token": self._elevation_token,
                "appId": app_id,
            }, timeout_ms=15000)
            return self._elevated_task_result(response)
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return ElevatedTaskResult(
                False, error=str(exc), code="BROKER_ELEVATED_TASK_STOP_FAILED"
            )

    def observe_elevated(
            self, command_spec: Mapping[str, object],
            cwd: str | None) -> ProcessSnapshot:
        if self._elevation_token is None:
            return ProcessSnapshot(ScanStatus.FAILED, issues=(_issue(
                "elevation_broker", "BROKER_SESSION_LOCKED",
                "elevation broker session is locked", degrades=False,
            ),))
        try:
            normalized = normalize_command_spec(command_spec)
            request = normalize_elevated_launch({
                "executable": normalized.get("executable"),
                "args": normalized.get("args"),
                "cwd": cwd or os.path.dirname(
                    str(normalized.get("executable") or "")
                ),
            })
            response = self._broker_exchange({
                "action": "observe", "token": self._elevation_token,
                "request": request,
            })
            if not response.get("ok"):
                if response.get("code") == "BROKER_SESSION_INVALID":
                    self._elevation_token = None
                raise ValueError(
                    str(response.get("error") or "broker observation failed")
                )
            processes = {}
            for row in response.get("processes") or []:
                if not isinstance(row, dict):
                    raise ValueError("broker process observation is invalid")
                pid = int(row["pid"])
                created = float(row["createTime"])
                executable = str(row["executable"])
                if (pid <= 0 or created <= 0 or not os.path.isabs(executable)
                        or not executable.casefold().endswith(".exe")):
                    raise ValueError("broker process identity is invalid")
                processes[pid] = {
                    "owner": self._sid,
                    "uid": None,
                    "createTime": created,
                    "etime": max(0, int(row.get("etime") or 0)),
                    "cpu": 0.0,
                    "mem": 0.0,
                    "comm": executable,
                    "args": str(row.get("commandLine") or ""),
                    "ppid": 0,
                    "sessionId": win32ts.ProcessIdToSessionId(pid),
                    "restricted": False,
                }
            return ProcessSnapshot(ScanStatus.OK, processes)
        except (CommandSpecError, OSError, TypeError, ValueError,
                pywintypes.error) as exc:
            return ProcessSnapshot(ScanStatus.FAILED, issues=(_issue(
                "elevation_broker", "BROKER_OBSERVE_FAILED", str(exc),
                degrades=False,
            ),))

    def stop_elevated(
            self, favorite_executable: str,
            processes: Sequence[Mapping[str, object]]) -> StopResult:
        if self._elevation_token is None:
            return StopResult(
                False, "本次 Local Ops 会话尚未解锁管理员程序控制",
                still_running=True, code="BROKER_SESSION_LOCKED",
            )
        try:
            request = normalize_elevated_stop({
                "favoriteExecutable": favorite_executable,
                "processes": list(processes),
            })
            response = self._broker_exchange({
                "action": "stop", "token": self._elevation_token,
                "request": request,
            })
        except (OSError, TypeError, ValueError, pywintypes.error) as exc:
            return StopResult(
                False, str(exc), still_running=True,
                code="BROKER_STOP_FAILED",
            )
        if not response.get("ok"):
            if response.get("code") == "BROKER_SESSION_INVALID":
                self._elevation_token = None
            return StopResult(
                False,
                str(response.get("error") or "管理员程序停止失败"),
                still_running=bool(response.get("running", True)),
                code=str(response.get("code") or "BROKER_STOP_FAILED"),
            )
        return StopResult(True, still_running=False, status="stopped")

    @staticmethod
    def _windows_powershell() -> str | None:
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        executable = os.path.join(
            system_root, "System32", "WindowsPowerShell", "v1.0",
            "powershell.exe",
        )
        return executable if os.path.isfile(executable) else None

    def extract_executable_icon(self, executable: str) -> bytes | None:
        if (not isinstance(executable, str) or not os.path.isabs(executable)
                or not executable.casefold().endswith(".exe")
                or not os.path.isfile(executable)):
            return None
        powershell = self._windows_powershell()
        if not powershell:
            return None
        encoded = base64.b64encode(
            _EXE_ICON_SCRIPT.encode("utf-16le")
        ).decode("ascii")
        environment = dict(os.environ)
        environment["LOCALOPS_ICON_SOURCE"] = os.path.abspath(executable)
        try:
            result = subprocess.run(
                [
                    powershell, "-NoLogo", "-NoProfile", "-NonInteractive",
                    "-EncodedCommand", encoded,
                ],
                capture_output=True,
                timeout=15,
                creationflags=win32process.CREATE_NO_WINDOW,
                env=environment,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or len(result.stdout) > 2 * 1024 * 1024:
            return None
        try:
            payload = base64.b64decode(result.stdout.strip(), validate=True)
        except (ValueError, TypeError):
            return None
        if (not payload.startswith(b"\x89PNG\r\n\x1a\n")
                or len(payload) > 1024 * 1024):
            return None
        return payload

    @staticmethod
    def process_groups() -> ProcessSnapshot:
        problem = _issue(
            "process_groups",
            "not_supported",
            "POSIX process groups are unavailable on Windows",
        )
        return ProcessSnapshot(ScanStatus.FAILED, issues=(problem,))

    @staticmethod
    def _create_private_file(path: str, data: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb", closefd=True) as stream:
                descriptor = -1
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    def _ensure_runtime_parent(self, path: str) -> None:
        created = False
        try:
            os.mkdir(path)
            created = True
        except FileExistsError:
            pass
        if created:
            self.ensure_private_directory(path)
        else:
            self.verify_private_directory(path)

    def _runtime_files(self, app_id: str, generation_id: str) -> tuple[str, ...]:
        paths = self.runtime_paths()
        directory = runtime_directory(paths.runtime_dir, app_id, generation_id)
        return (
            directory,
            os.path.join(directory, "request.json"),
            os.path.join(directory, "token.bin"),
            os.path.join(directory, "receipt.json"),
            os.path.join(paths.logs_dir, app_id + ".log"),
        )

    def _cleanup_tombstone_path(self, app_id: str, generation_id: str) -> str:
        validated_app_id = validate_app_id(app_id)
        validated_generation = validate_generation_id(generation_id)
        return os.path.join(
            self.runtime_paths().runtime_dir,
            f"{_CLEANUP_TOMBSTONE_PREFIX}{validated_app_id}-{validated_generation}",
        )

    @staticmethod
    def _parse_cleanup_tombstone(name: str) -> tuple[str, str] | None:
        if not name.startswith(_CLEANUP_TOMBSTONE_PREFIX):
            return None
        payload = name[len(_CLEANUP_TOMBSTONE_PREFIX):]
        if len(payload) != 45 or payload[8:9] != "-":
            return None
        app_id, generation_id = payload[:8], payload[9:]
        try:
            if (validate_app_id(app_id) != app_id
                    or validate_generation_id(generation_id) != generation_id):
                return None
        except (TypeError, ValueError, ProtocolError):
            return None
        return app_id, generation_id

    def _verify_runtime_record_directory(
        self, directory: str, *, exact: bool,
    ) -> tuple[str, ...]:
        self.verify_private_directory(directory)
        names: list[str] = []
        with os.scandir(directory) as entries:
            for entry in entries:
                if len(names) >= 4 or not entry.is_file(follow_symlinks=False):
                    raise ProtocolError(
                        "RUNTIME_RECORD_INSECURE",
                        "runtime directory has unexpected records",
                    )
                names.append(entry.name)
        present = set(names)
        if (exact and present != _RUNTIME_RECORD_NAMES) or (
                not exact and not present.issubset(_RUNTIME_RECORD_NAMES)):
            raise ProtocolError(
                "RUNTIME_RECORD_INSECURE", "runtime directory has unexpected records"
            )
        for name in names:
            self.verify_private_file(os.path.join(directory, name))
        return tuple(sorted(names))

    def _stage_exact_runtime_records(self, app_id: str, generation_id: str) -> str:
        directory, request_path, token_path, receipt_path, _ = self._runtime_files(
            app_id, generation_id
        )
        runtime_root = self.runtime_paths().runtime_dir
        app_directory = os.path.dirname(directory)
        self.verify_private_directory(runtime_root)
        self.verify_private_directory(app_directory)
        self._verify_runtime_record_directory(directory, exact=True)
        # Keep these bindings explicit: the rename is the cleanup commit point,
        # and every credential must still be the verified exact source record.
        for path in (request_path, token_path, receipt_path):
            self.verify_private_file(path)
        tombstone = self._cleanup_tombstone_path(app_id, generation_id)
        if os.path.lexists(tombstone):
            raise ProtocolError(
                "RUNTIME_RECORD_INSECURE", "runtime cleanup tombstone already exists"
            )
        # Same-volume directory rename is atomic. Before it returns, failure
        # leaves the authenticated generation intact; after it returns, the
        # active runtime path is gone and config identity may stay cleared.
        os.rename(directory, tombstone)
        return tombstone

    def _discard_unpublished_runtime_records(
        self, app_id: str, generation_id: str,
    ) -> None:
        """Remove only records created by this failed, never-persisted launch."""
        directory, _, _, _, _ = self._runtime_files(app_id, generation_id)
        runtime_root = self.runtime_paths().runtime_dir
        self.verify_private_directory(runtime_root)
        self.verify_private_directory(os.path.dirname(directory))
        # Preparation can fail before receipt publication, so a strict subset
        # is valid here. Unexpected entries or ACL/link failures remain untouched.
        self._verify_runtime_record_directory(directory, exact=False)
        tombstone = self._cleanup_tombstone_path(app_id, generation_id)
        if os.path.lexists(tombstone):
            raise ProtocolError(
                "RUNTIME_RECORD_INSECURE", "runtime cleanup tombstone already exists"
            )
        os.rename(directory, tombstone)
        try:
            self._delete_cleanup_tombstone(tombstone)
        except (OSError, ProtocolError, pywintypes.error):
            pass

    def _delete_cleanup_tombstone(self, tombstone: str) -> None:
        runtime_root = self.runtime_paths().runtime_dir
        expected_parent = os.path.normcase(os.path.abspath(runtime_root))
        if os.path.normcase(os.path.dirname(os.path.abspath(tombstone))) != expected_parent:
            raise ProtocolError(
                "RUNTIME_RECORD_INSECURE", "cleanup tombstone escaped runtime root"
            )
        parsed = self._parse_cleanup_tombstone(os.path.basename(tombstone))
        if parsed is None:
            raise ProtocolError(
                "RUNTIME_RECORD_INSECURE", "cleanup tombstone name is invalid"
            )
        self.verify_private_directory(runtime_root)
        names = self._verify_runtime_record_directory(tombstone, exact=False)
        for name in names:
            os.unlink(os.path.join(tombstone, name))
        os.rmdir(tombstone)
        app_directory = os.path.join(runtime_root, parsed[0])
        try:
            self.verify_private_directory(app_directory)
            os.rmdir(app_directory)
        except OSError:
            pass

    def release_managed(self, identity: RuntimeIdentity) -> StopResult:
        """Delete one cleared generation after terminal ownership is proven."""
        try:
            self._runtime_context(identity, require_runner=False)
            inspection = self.inspect_managed(identity)
            if (not inspection.verified or inspection.status not in {"exited", "failed"}
                    or inspection.members):
                raise ProtocolError(
                    "RUNTIME_IDENTITY_UNVERIFIED", "runtime is not safely terminal"
                )
            self._wake_terminal_runner(identity)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                observation = self._observe_process(int(identity.runner_pid or 0))
                if (observation is None or observation[0] != identity.owner
                        or abs(observation[1] - float(identity.runner_create_time or 0)) > 0.1):
                    break
                time.sleep(0.05)
            else:
                raise ProtocolError(
                    "RUNTIME_CONTROL_FAILED", "runner did not release runtime records"
                )
            tombstone = self._stage_exact_runtime_records(
                str(identity.app_id), str(identity.generation_id)
            )
            # The atomic rename above commits release. Record deletion is
            # intentionally best effort and recoverable after controller restart.
            try:
                self._delete_cleanup_tombstone(tombstone)
            except (OSError, ProtocolError, pywintypes.error):
                pass
            return StopResult(True, still_running=False, status=inspection.status)
        except (OSError, ProtocolError, pywintypes.error) as exc:
            return StopResult(
                False, str(exc), still_running=False, status="unknown",
                code=getattr(exc, "code", "RUNTIME_CONTROL_FAILED"),
            )

    def _wake_terminal_runner(self, identity: RuntimeIdentity) -> None:
        """Release a runner whose pipe thread is still waiting after Job exit."""
        try:
            pipe = self._connect_pipe(identity, timeout=0.5)
        except ProtocolError:
            return
        try:
            # A terminal runner accepts no more work. Connecting and closing an
            # authenticated-identity-bound pipe only releases ConnectNamedPipe;
            # the server observes EOF and completes its existing shutdown path.
            pass
        finally:
            pipe.Close()

    @staticmethod
    def _bounded_directory_names(path: str, limit: int) -> tuple[str, ...]:
        names: list[str] = []
        with os.scandir(path) as entries:
            for index, entry in enumerate(entries):
                if index >= limit:
                    break
                try:
                    if entry.is_dir(follow_symlinks=False):
                        names.append(entry.name)
                except OSError:
                    continue
        return tuple(sorted(names))

    def recover_managed_cleanups(self) -> tuple[RuntimeIdentity, ...]:
        """Finalize committed tombstones, then discover signed terminal generations."""
        runtime_root = self.runtime_paths().runtime_dir
        try:
            self.verify_private_directory(runtime_root)
            runtime_names = self._bounded_directory_names(
                runtime_root, _MAX_CLEANUP_RECOVERY_ENTRIES
            )
        except (OSError, ProtocolError, pywintypes.error):
            return ()

        # Tombstones are created only by the authenticated release transaction.
        # Recovery deletes only strict private directories with a derived name
        # and the bounded allowlisted record subset; it never opens a Job or PID.
        for name in runtime_names:
            if self._parse_cleanup_tombstone(name) is None:
                continue
            try:
                self._delete_cleanup_tombstone(os.path.join(runtime_root, name))
            except (OSError, ProtocolError, pywintypes.error):
                continue

        app_names = tuple(
            name for name in runtime_names
            if self._parse_cleanup_tombstone(name) is None
        )

        recovered: list[RuntimeIdentity] = []
        scanned_generations = 0
        for app_id in app_names:
            if scanned_generations >= _MAX_CLEANUP_RECOVERY_ENTRIES:
                break
            try:
                if validate_app_id(app_id) != app_id:
                    continue
                app_directory = os.path.join(runtime_root, app_id)
                self.verify_private_directory(app_directory)
                generation_names = self._bounded_directory_names(
                    app_directory,
                    _MAX_CLEANUP_RECOVERY_ENTRIES - scanned_generations,
                )
            except (OSError, ProtocolError, pywintypes.error):
                continue
            for generation_id in generation_names:
                scanned_generations += 1
                try:
                    if validate_generation_id(generation_id) != generation_id:
                        continue
                    directory, request_path, token_path, receipt_path, _ = (
                        self._runtime_files(app_id, generation_id)
                    )
                    self.verify_private_directory(directory)
                    record_names: list[str] = []
                    with os.scandir(directory) as records:
                        for record in records:
                            if len(record_names) >= 4:
                                break
                            record_names.append(record.name)
                    if set(record_names) != {
                        "request.json", "token.bin", "receipt.json"
                    }:
                        continue
                    self.verify_private_file(request_path)
                    self.verify_private_file(token_path)
                    self.verify_private_file(receipt_path)
                    with open(token_path, "rb") as stream:
                        token = stream.read(33)
                    if len(token) != 32:
                        continue
                    receipt = validate_receipt(
                        read_json(receipt_path),
                        token,
                        app_id=app_id,
                        generation_id=generation_id,
                        owner_sid=self._sid,
                    )
                    if receipt["state"] not in {"exited", "failed"}:
                        continue
                    members = tuple(sorted(int(pid) for pid in receipt["members"]))
                    if members:
                        continue
                    public = receipt["identity"]
                    identity = self._identity_from_public(public, app_id, members)
                    if windows_runtime_identity_public(identity) != public:
                        continue
                    if not terminal_observations_valid(
                        public,
                        runner_observation=self._observe_process(
                            int(public["runnerPid"])
                        ),
                        root_observation=self._observe_process(int(public["rootPid"])),
                        members=members,
                    ):
                        continue
                    recovered.append(identity)
                except (OSError, ValueError, ProtocolError, pywintypes.error):
                    continue
        return tuple(recovered)

    @staticmethod
    def _process_create_time(pid: int) -> float:
        handle = win32api.OpenProcess(
            win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        try:
            return float(
                win32process.GetProcessTimes(handle)["CreationTime"].timestamp()
            )
        finally:
            handle.Close()

    def _observe_process(self, pid: int) -> tuple[str, float] | None:
        try:
            process = psutil.Process(int(pid))
            create_time = float(process.create_time())
        except psutil.NoSuchProcess:
            return None
        except (psutil.AccessDenied, OSError) as exc:
            raise ProtocolError(
                "RUNTIME_IDENTITY_UNVERIFIED", "runtime process is not observable"
            ) from exc
        try:
            owner = self._process_owner_sid(pid)
            handle = win32api.OpenProcess(
                win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
            )
            try:
                if int(win32process.GetExitCodeProcess(handle)) != win32con.STILL_ACTIVE:
                    return None
            finally:
                handle.Close()
            return owner, create_time
        except pywintypes.error as exc:
            if exc.winerror in {winerror.ERROR_INVALID_PARAMETER,
                                winerror.ERROR_FILE_NOT_FOUND}:
                return None
            raise ProtocolError(
                "RUNTIME_IDENTITY_UNVERIFIED", "runtime process owner is not observable"
            ) from exc

    @staticmethod
    def _identity_from_public(
        public: Mapping[str, object], app_id: str, members: tuple[int, ...] = (),
    ) -> RuntimeIdentity:
        return RuntimeIdentity(
            platform="windows",
            kind="job",
            identifier=str(public["jobName"]),
            owner=str(public["ownerSid"]),
            members=members,
            app_id=app_id,
            generation_id=str(public["generationId"]),
            runner_pid=int(public["runnerPid"]),
            runner_create_time=float(public["runnerCreateTime"]),
            root_pid=int(public["rootPid"]),
            root_create_time=float(public["rootCreateTime"]),
            job_name=str(public["jobName"]),
            token_digest=str(public["tokenDigest"]),
            started_at=int(public["startedAt"]),
        )

    def _validate_identity(self, identity: RuntimeIdentity, token: bytes) -> dict[str, object]:
        if identity.app_id is None or identity.generation_id is None:
            raise ProtocolError("RUNTIME_IDENTITY_INVALID", "runtime identity is incomplete")
        public = windows_runtime_identity_public(identity)
        return validate_public_identity(
            public,
            app_id=identity.app_id,
            generation_id=identity.generation_id,
            owner_sid=self._sid,
            digest=token_digest(token),
        )

    @staticmethod
    def _receipt_previous_state(state: object) -> str | None:
        return {
            "prepared": None,
            "running": "prepared",
            "stopping": "running",
            "exited": "running",
            "failed": "prepared",
        }.get(state)  # type: ignore[arg-type]

    def _runtime_context(
        self, identity: RuntimeIdentity, *, require_runner: bool,
        allow_stale_root: bool = False,
    ) -> _WindowsRuntimeContext:
        if identity.app_id is None or identity.generation_id is None:
            raise ProtocolError("RUNTIME_IDENTITY_INVALID", "runtime identity is incomplete")
        directory, request_path, token_path, receipt_path, _ = self._runtime_files(
            identity.app_id, identity.generation_id
        )
        self.verify_private_directory(directory)
        self.verify_private_file(request_path)
        self.verify_private_file(token_path)
        self.verify_private_file(receipt_path)
        with open(token_path, "rb") as stream:
            token = stream.read(33)
        if len(token) != 32:
            raise ProtocolError("RUNTIME_RECORD_INSECURE", "invalid runtime token")
        expected = self._validate_identity(identity, token)
        raw_receipt = read_json(receipt_path)
        unsigned = dict(raw_receipt)
        unsigned.pop("hmac", None)
        previous = self._receipt_previous_state(unsigned.get("state"))
        if previous is None and unsigned.get("state") not in {"prepared", "failed"}:
            raise ProtocolError("RUNTIME_IDENTITY_INVALID", "invalid current runner state")
        receipt = validate_receipt(
            raw_receipt,
            token,
            app_id=identity.app_id,
            generation_id=identity.generation_id,
            owner_sid=self._sid,
            previous_state=previous,
        )
        if receipt["identity"] != expected:
            raise ProtocolError("RUNTIME_IDENTITY_UNVERIFIED", "receipt identity mismatch")
        members = tuple(sorted(int(pid) for pid in receipt["members"]))
        state = str(receipt["state"])
        if state in {"exited", "failed"}:
            if members:
                raise ProtocolError("RUNTIME_IDENTITY_UNVERIFIED", "terminal Job is not empty")
            if not terminal_observations_valid(
                expected,
                runner_observation=self._observe_process(int(expected["runnerPid"])),
                root_observation=self._observe_process(int(expected["rootPid"])),
                members=members,
            ):
                raise ProtocolError(
                    "RUNTIME_IDENTITY_UNVERIFIED", "terminal process evidence mismatch"
                )
        elif require_runner:
            runner_observation = self._observe_process(int(expected["runnerPid"]))
            root_observation = (
                self._observe_process(int(expected["rootPid"]))
                if int(expected["rootPid"]) in members else None
            )
            valid = reconnect_observations_valid(
                expected,
                runner_observation=runner_observation,
                root_observation=root_observation,
                members=members,
            )
            if (not valid and allow_stale_root and runner_observation is not None
                    and runner_observation[0] == expected["ownerSid"]
                    and abs(
                        runner_observation[1] - float(expected["runnerCreateTime"])
                    ) <= 0.1
                    and root_observation is None):
                valid = True
            if not valid:
                raise ProtocolError(
                    "RUNTIME_IDENTITY_UNVERIFIED", "runtime process evidence mismatch"
                )
        return _WindowsRuntimeContext(identity, token, receipt, members, state)

    def _connect_pipe(self, identity: RuntimeIdentity, timeout: float) -> object:
        if identity.app_id is None or identity.generation_id is None:
            raise ProtocolError("RUNTIME_IDENTITY_INVALID", "runtime identity is incomplete")
        name = pipe_name(identity.app_id, identity.generation_id)
        deadline = time.monotonic() + max(0.1, float(timeout))
        while True:
            try:
                handle = win32file.CreateFile(
                    name,
                    win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                    0,
                    None,
                    win32con.OPEN_EXISTING,
                    0,
                    None,
                )
                win32pipe.SetNamedPipeHandleState(
                    handle, win32pipe.PIPE_READMODE_MESSAGE, None, None
                )
                if int(win32pipe.GetNamedPipeServerProcessId(handle)) != identity.runner_pid:
                    handle.Close()
                    raise ProtocolError(
                        "RUNTIME_IDENTITY_UNVERIFIED", "named pipe runner mismatch"
                    )
                observation = self._observe_process(int(identity.runner_pid))
                if (observation is None or observation[0] != identity.owner
                        or abs(
                            observation[1] - float(identity.runner_create_time or 0)
                        ) > 0.1):
                    handle.Close()
                    raise ProtocolError(
                        "RUNTIME_IDENTITY_UNVERIFIED",
                        "named pipe runner identity changed",
                    )
                return handle
            except pywintypes.error as exc:
                if (exc.winerror not in {winerror.ERROR_FILE_NOT_FOUND,
                                         winerror.ERROR_PIPE_BUSY}
                        or time.monotonic() >= deadline):
                    raise ProtocolError(
                        "RUNTIME_CONTROL_FAILED", "runner control channel unavailable"
                    ) from exc
                try:
                    win32pipe.WaitNamedPipe(name, 100)
                except pywintypes.error:
                    pass

    def _control(
        self,
        identity: RuntimeIdentity,
        action: str,
        *,
        payload: Mapping[str, object] | None = None,
        timeout: float = 5.0,
    ) -> tuple[dict[str, object], _WindowsRuntimeContext]:
        context = self._runtime_context(
            identity,
            require_runner=True,
            allow_stale_root=action == "inspect",
        )
        request = make_request(
            action, str(identity.generation_id), context.token, payload
        )
        pipe = self._connect_pipe(identity, timeout)
        try:
            win32file.WriteFile(pipe, encode_message(request))
            _, data = win32file.ReadFile(pipe, PIPE_BUFFER_BYTES)
        except pywintypes.error as exc:
            raise ProtocolError(
                "RUNTIME_CONTROL_FAILED", "runner control exchange failed"
            ) from exc
        finally:
            pipe.Close()
        response = verify_response(decode_message(bytes(data)), context.token, request)
        response_payload = response["payload"]
        if set(response_payload) != {"identity", "members", "exitCode"}:
            raise ProtocolError("RUNTIME_CONTROL_FAILED", "invalid runner response payload")
        expected = self._validate_identity(identity, context.token)
        actual = validate_public_identity(
            response_payload["identity"],
            app_id=str(identity.app_id),
            generation_id=str(identity.generation_id),
            owner_sid=self._sid,
            digest=token_digest(context.token),
        )
        if actual != expected:
            raise ProtocolError("RUNTIME_IDENTITY_UNVERIFIED", "runner identity mismatch")
        members = response_payload["members"]
        if (not isinstance(members, list)
                or any(not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0
                       for pid in members)
                or len(members) != len(set(members))):
            raise ProtocolError("RUNTIME_IDENTITY_UNVERIFIED", "invalid Job members")
        refreshed = self._runtime_context(
            identity,
            require_runner=str(response["status"]) not in {"exited", "failed"},
        )
        if refreshed.state != response["status"]:
            raise ProtocolError(
                "RUNTIME_IDENTITY_UNVERIFIED",
                "runner receipt state mismatch",
            )
        return response, refreshed

    def launch(self, app: LaunchRequest) -> ManagedRuntime:
        if self.controller_elevated:
            return ManagedRuntime(
                False,
                "Local Ops controller must run without administrator elevation",
                code="CONTROLLER_ELEVATED_UNSAFE",
            )
        if app.command_spec is None or app.generation_id is None:
            return ManagedRuntime(
                False,
                "Windows launch requires a reviewed command and generation",
                code="LAUNCH_PREPARE_FAILED",
            )
        process: subprocess.Popen[bytes] | None = None
        identity: RuntimeIdentity | None = None
        directory_created = False
        try:
            invocation = prepared_invocation(app.command_spec)
            if isinstance(invocation, list):
                executable = invocation[0]
                resolved = resolve_windows_executable(
                    executable, env=os.environ, cwd=app.cwd
                )
                if resolved is None:
                    raise CommandSpecError("Windows executable is unavailable")
                invocation = [resolved, *invocation[1:]]
            else:
                executable = str(invocation["executable"])
                resolved = resolve_windows_executable(
                    executable, env=os.environ, cwd=app.cwd
                )
                if resolved is None:
                    raise CommandSpecError("Windows executable is unavailable")
                invocation = {**invocation, "executable": resolved}
            runner_executable, runner_environment = _runner_process_settings()
            if (
                isinstance(invocation, list)
                and runner_environment is not None
                and runner_environment.get("__PYVENV_LAUNCHER__") == sys.executable
                and os.path.normcase(os.path.abspath(invocation[0]))
                == os.path.normcase(os.path.abspath(sys.executable))
            ):
                # The Windows venv redirector exits after spawning base Python,
                # which would make rootPid and its console group stale. The
                # runner already carries the venv launcher marker, so invoking
                # base Python directly preserves the venv with one stable root.
                invocation = [runner_executable, *invocation[1:]]
            directory, request_path, token_path, receipt_path, expected_log = (
                self._runtime_files(app.app_id, app.generation_id)
            )
            if os.path.normcase(os.path.abspath(app.log_path)) != os.path.normcase(
                os.path.abspath(expected_log)
            ):
                raise ProtocolError("RUNTIME_RECORD_INSECURE", "unexpected log path")
            paths = self.runtime_paths()
            for parent in (paths.data_dir, paths.logs_dir, paths.runtime_dir):
                try:
                    os.mkdir(parent)
                except FileExistsError:
                    pass
                # These are controller-owned storage parents, not token-bearing
                # generation records. Reapply the exact private DACL because
                # Windows inheritance can mutate their inherited ACE flags.
                self.ensure_private_directory(parent)
            app_directory = os.path.dirname(directory)
            if os.path.isdir(app_directory):
                if os.listdir(app_directory):
                    self.verify_private_directory(app_directory)
                else:
                    os.rmdir(app_directory)
                    os.mkdir(app_directory)
                    self.ensure_private_directory(app_directory)
            else:
                os.mkdir(app_directory)
                self.ensure_private_directory(app_directory)
            os.mkdir(directory)
            directory_created = True
            self.ensure_private_directory(directory)
            if not os.path.isfile(expected_log):
                self._create_private_file(expected_log, b"")
            self.ensure_private_file(expected_log)
            token = new_token()
            self._create_private_file(token_path, token)
            self.ensure_private_file(token_path)
            request = make_launch_request(
                app_id=app.app_id,
                generation_id=app.generation_id,
                owner_sid=self._sid,
                invocation=invocation,
                cwd=os.path.abspath(app.cwd),
                log_path=expected_log,
                token=token,
            )
            write_json_atomic(request_path, request, self.ensure_private_file)
            self.ensure_private_file(request_path)
            flags = (
                win32process.DETACHED_PROCESS
                | win32process.CREATE_NEW_PROCESS_GROUP
                | win32process.CREATE_UNICODE_ENVIRONMENT
            )
            # AllocConsole uses the runner's startup settings for its private window.
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            with open(expected_log, "ab", buffering=0) as runner_log:
                self.verify_private_file(expected_log)
                process = subprocess.Popen(
                    runner_command(
                        runner_executable, app.app_id, app.generation_id
                    ),
                    cwd=self.base_dir,
                    env=runner_environment,
                    stdin=subprocess.DEVNULL,
                    stdout=runner_log,
                    stderr=runner_log,
                    close_fds=True,
                    creationflags=flags,
                    startupinfo=startup,
                )
            deadline = time.monotonic() + _RUNNER_PREPARE_TIMEOUT
            while time.monotonic() < deadline:
                if os.path.isfile(receipt_path):
                    self.verify_private_file(receipt_path)
                    receipt = validate_receipt(
                        read_json(receipt_path),
                        token,
                        app_id=app.app_id,
                        generation_id=app.generation_id,
                        owner_sid=self._sid,
                    )
                    public = receipt["identity"]
                    if int(public["runnerPid"]) != process.pid:
                        raise ProtocolError(
                            "RUNTIME_IDENTITY_UNVERIFIED", "unexpected runner process"
                        )
                    identity = self._identity_from_public(
                        public, app.app_id,
                        tuple(sorted(int(pid) for pid in receipt["members"])),
                    )
                    self._runtime_context(identity, require_runner=True)
                    break
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            if identity is None:
                raise ProtocolError("LAUNCH_PREPARE_FAILED", "runner did not prepare")
            response, _ = self._control(identity, "inspect", timeout=2.0)
            if not response["ok"] or response["status"] != "prepared":
                raise ProtocolError("LAUNCH_PREPARE_FAILED", "runner is not prepared")
            return ManagedRuntime(
                True,
                process=process,
                process_id=identity.root_pid,
                runtime_identity=identity,
                status="prepared",
            )
        except (CommandSpecError, OSError, ProtocolError, pywintypes.error) as exc:
            code = getattr(exc, "code", "LAUNCH_PREPARE_FAILED")
            if identity is not None:
                aborted = self.abort_managed(identity)
                if aborted.ok:
                    released = self.release_managed(identity)
                    if released.ok:
                        identity = None
            elif process is not None:
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    # This is the exact runner just created by this call. It owns
                    # only this still-uncommitted generation.
                    process.terminate()
                    try:
                        process.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        pass
                if process.poll() is not None and directory_created:
                    try:
                        self._discard_unpublished_runtime_records(
                            app.app_id, app.generation_id
                        )
                    except (OSError, ProtocolError, pywintypes.error):
                        pass
            elif directory_created:
                try:
                    self._discard_unpublished_runtime_records(
                        app.app_id, app.generation_id
                    )
                except (OSError, ProtocolError, pywintypes.error):
                    pass
            return ManagedRuntime(
                False,
                str(exc),
                runtime_identity=identity,
                status="failed",
                code=code,
            )

    def activate_managed(self, identity: RuntimeIdentity) -> ManagedActivation:
        try:
            response, _ = self._control(identity, "resume", timeout=5.0)
            if not response["ok"] or response["status"] != "running":
                return ManagedActivation(
                    False,
                    str(response.get("error") or "runner activation failed"),
                    status=str(response["status"]),
                    code=str(response.get("code") or "LAUNCH_ACTIVATE_FAILED"),
                )
            return ManagedActivation(True, status="running", process_id=identity.root_pid)
        except (OSError, ProtocolError, pywintypes.error) as exc:
            return ManagedActivation(
                False, str(exc), status="prepared",
                code=getattr(exc, "code", "LAUNCH_ACTIVATE_FAILED"),
            )

    def abort_managed(self, identity: RuntimeIdentity) -> StopResult:
        try:
            response, context = self._control(identity, "abort", timeout=5.0)
            return StopResult(
                bool(response["ok"] and not context.members),
                None if response["ok"] else str(response.get("error") or "abort failed"),
                still_running=bool(context.members),
                status=context.state,
                code=None if response["ok"] else str(
                    response.get("code") or "RUNTIME_CONTROL_FAILED"
                ),
            )
        except (OSError, ProtocolError, pywintypes.error) as exc:
            return StopResult(
                False, str(exc), still_running=True, status="unknown",
                code=getattr(exc, "code", "RUNTIME_CONTROL_FAILED"),
            )

    def inspect_managed(self, identity: RuntimeIdentity) -> ManagedInspection:
        try:
            context = self._runtime_context(identity, require_runner=False)
            if context.state in {"exited", "failed"}:
                return ManagedInspection(
                    False,
                    True,
                    members=(),
                    status=context.state,
                    identity=identity,
                    code=context.receipt.get("code"),
                    exit_code=context.receipt.get("exitCode"),
                    updated_at=int(context.receipt["updatedAt"]),
                )
            runner_observation = self._observe_process(int(identity.runner_pid or 0))
            if runner_observation is None or (
                runner_observation[0] != identity.owner
                or abs(runner_observation[1] - float(identity.runner_create_time or 0))
                > 0.1
            ):
                root_observation = self._observe_process(int(identity.root_pid or 0))
                original_root_alive = bool(
                    root_observation is not None
                    and root_observation[0] == identity.owner
                    and abs(
                        root_observation[1] - float(identity.root_create_time or 0)
                    ) <= 0.1
                )
                if original_root_alive:
                    raise ProtocolError(
                        "RUNTIME_IDENTITY_UNVERIFIED",
                        "runner exited before Job cleanup completed",
                    )
                # The signed receipt binds this generation to a kill-on-close Job
                # whose runner is its sole handle owner. Proven runner absence/PID
                # reuse therefore proves kernel cleanup without reopening the Job.
                return ManagedInspection(
                    False,
                    True,
                    members=(),
                    status="failed",
                    identity=identity,
                    code="RUNTIME_CONTROL_FAILED",
                    exit_code=None,
                    updated_at=int(time.time() * 1000),
                )
            response, refreshed = self._control(identity, "inspect", timeout=2.0)
            return ManagedInspection(
                running=bool(refreshed.members),
                verified=bool(response["ok"]),
                members=refreshed.members,
                status=refreshed.state,
                identity=self._identity_from_public(
                    refreshed.receipt["identity"], str(identity.app_id), refreshed.members
                ),
                code=response.get("code"),
                exit_code=refreshed.receipt.get("exitCode"),
                updated_at=int(refreshed.receipt["updatedAt"]),
            )
        except (OSError, ProtocolError, pywintypes.error) as exc:
            code = getattr(exc, "code", "RUNTIME_IDENTITY_UNVERIFIED")
            return ManagedInspection(
                False,
                False,
                issue=_issue("managed", code, str(exc)),
                status="unknown",
                code=code,
            )

    def stop_managed(
        self, identity: RuntimeIdentity, force: bool = False, timeout: float = 5.0,
    ) -> StopResult:
        action = "force" if force else "stop"
        try:
            inspection = self.inspect_managed(identity)
            if not inspection.verified:
                return StopResult(
                    False,
                    inspection.issue.message if inspection.issue else
                    "runtime identity could not be verified",
                    still_running=True,
                    status=inspection.status,
                    code=inspection.code or "RUNTIME_IDENTITY_UNVERIFIED",
                )
            if inspection.status in {"exited", "failed"} and not inspection.members:
                return StopResult(True, still_running=False, status=inspection.status)
            response, context = self._control(
                identity, action, payload={"timeout": float(timeout)},
                timeout=max(2.0, float(timeout) + 2.0),
            )
            return StopResult(
                bool(response["ok"] and not context.members),
                None if response["ok"] else str(response.get("error") or "stop failed"),
                still_running=bool(context.members),
                status=context.state,
                code=None if response["ok"] else str(
                    response.get("code") or "RUNTIME_CONTROL_FAILED"
                ),
            )
        except (OSError, ProtocolError, pywintypes.error) as exc:
            return StopResult(
                False, str(exc), still_running=True, status="unknown",
                code=getattr(exc, "code", "RUNTIME_CONTROL_FAILED"),
            )

    def stop_external_process(
        self,
        pid: int,
        force: bool = False,
        *,
        expected_executable: str | None = None,
        expected_create_time: float | None = None,
    ) -> StopResult:
        """Stop one current-user process after revalidating its immutable identity."""
        pid = int(pid)
        if pid == self.self_pid:
            return StopResult(
                False, "cannot stop the Local Ops console process",
                code="EXTERNAL_PROCESS_SELF",
            )
        try:
            process = psutil.Process(pid)
            if self._process_owner_sid(pid) != self._sid:
                return StopResult(
                    False, "external process is not owned by the current user",
                    still_running=True,
                    code="EXTERNAL_PROCESS_IDENTITY_MISMATCH",
                )
            if expected_executable is not None:
                actual_executable = self._canonical_path(process.exe())
                if actual_executable != self._canonical_path(expected_executable):
                    return StopResult(
                        False, "external process executable changed",
                        still_running=True,
                        code="EXTERNAL_PROCESS_IDENTITY_MISMATCH",
                    )
            if expected_create_time is not None:
                actual_create_time = float(process.create_time())
                if abs(actual_create_time - float(expected_create_time)) > 0.001:
                    return StopResult(
                        False, "external process creation time changed",
                        still_running=True,
                        code="EXTERNAL_PROCESS_IDENTITY_MISMATCH",
                    )
            if force:
                process.kill()
            else:
                process.terminate()
            process.wait(timeout=5.0)
            return StopResult(True, status="stopped")
        except psutil.NoSuchProcess:
            return StopResult(True, status="stopped")
        except psutil.TimeoutExpired:
            return StopResult(
                False, "external process did not exit before timeout",
                still_running=True,
                status="running",
                code="STOP_TIMEOUT",
            )
        except (psutil.AccessDenied, OSError, ValueError, pywintypes.error) as exc:
            return StopResult(
                False, str(exc), still_running=True, status="unknown",
                code="EXTERNAL_PROCESS_CONTROL_FAILED",
            )

    @staticmethod
    def process_group_id(pid: int) -> None:
        return None

    @staticmethod
    def current_process_group_id() -> None:
        return None

    @staticmethod
    def pid_alive(pid: int) -> bool:
        try:
            return psutil.pid_exists(int(pid))
        except (TypeError, ValueError):
            return False

    @staticmethod
    def pick_path(kind: Literal["dir", "script", "exe"]) -> PickResult:
        initialized = False
        try:
            pythoncom.CoInitialize()
            initialized = True
            owner_hwnd = win32gui.GetForegroundWindow()
            if kind == "dir":
                selection = shell.SHBrowseForFolder(
                    owner_hwnd,
                    None,
                    "选择工作目录",
                    shellcon.BIF_RETURNONLYFSDIRS | 0x0040,
                )
                pidl = selection[0] if selection else None
                path = shell.SHGetPathFromIDList(pidl) if pidl else None
            else:
                executable = kind == "exe"
                title = "选择 EXE 程序" if executable else "选择批处理脚本"
                file_filter = (
                    "可执行程序 (*.exe)|*.exe|所有文件 (*.*)|*.*||"
                    if executable else
                    "脚本文件 (*.cmd;*.bat;*.ps1;*.py;*.sh;*.command)|"
                    "*.cmd;*.bat;*.ps1;*.py;*.sh;*.command|"
                    "所有文件 (*.*)|*.*||"
                )
                flags = (
                    win32con.OFN_FILEMUSTEXIST
                    | win32con.OFN_PATHMUSTEXIST
                    | win32con.OFN_HIDEREADONLY
                    | win32con.OFN_NOCHANGEDIR
                )
                owner_window = (
                    win32ui.CreateWindowFromHandle(owner_hwnd)
                    if owner_hwnd else None
                )
                dialog = win32ui.CreateFileDialog(
                    True, "exe" if executable else None,
                    None, flags, file_filter, owner_window,
                )
                dialog.SetOFNTitle(title)
                if dialog.DoModal() != win32con.IDOK:
                    return PickResult(canceled=True)
                path = dialog.GetPathName()
        except Exception as exc:
            return PickResult(issue=_issue("picker", "os_error", str(exc)))
        finally:
            if initialized:
                pythoncom.CoUninitialize()
        return PickResult(
            path=os.path.abspath(path) if path else None,
            canceled=not bool(path),
        )

    @staticmethod
    def open_browser(url: str) -> None:
        webbrowser.open(url)

    @staticmethod
    def restart_console(preferred_port: int) -> RestartResult:
        return RestartResult(False, error="Windows console restart is disabled")

    @staticmethod
    def complete_console_restart(old_pid: int, preferred_port: int) -> int:
        return 1

    @staticmethod
    def launcher_dialog(message: str) -> None:
        return None

    @staticmethod
    def launcher_alert(message: str) -> None:
        return None

    @staticmethod
    def configure_server_socket(sock: object) -> None:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)

    def platform_metadata(self) -> Mapping[str, object]:
        return {
            "platform": self.name,
            "capabilities": asdict(self.capabilities),
            "controllerElevated": self.controller_elevated,
        }
