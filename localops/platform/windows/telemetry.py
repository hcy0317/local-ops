from __future__ import annotations

import math
import os
import subprocess
import sys
import time
from typing import (
    Mapping,
    Sequence,
)
import psutil
import pywintypes
import win32api
import win32con
import win32ts
import winerror
from ..contracts import (
    CwdSnapshot,
    ListenerSnapshot,
    PlatformIssue,
    ProcessSnapshot,
    ScanStatus,
)

import ctypes
from ctypes import wintypes
from contextlib import contextmanager
from contextvars import ContextVar
from .acl import _issue

_CPU_SAMPLE_MIN_INTERVAL = 0.1
_CPU_SAMPLE_MAX_AGE = 300.0
_metrics_cache = ContextVar("display_metrics", default=None)
_default_parent_reader = getattr(psutil, "_ppid_map", None)


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("usage", wintypes.DWORD),
        ("pid", wintypes.DWORD), ("heap", ctypes.c_size_t),
        ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
        ("ppid", wintypes.DWORD), ("priority", wintypes.LONG),
        ("flags", wintypes.DWORD), ("name", wintypes.WCHAR * 260),
    ]


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", wintypes.USHORT), ("capacity", wintypes.USHORT),
                ("buffer", ctypes.c_void_p)]


_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_snapshot = _kernel.CreateToolhelp32Snapshot
_snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_snapshot.restype = wintypes.HANDLE
_first = _kernel.Process32FirstW
_next = _kernel.Process32NextW
_first.argtypes = _next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
_query = ctypes.WinDLL("ntdll").NtQueryInformationProcess
_query.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p,
                   wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
_query.restype = wintypes.LONG


def _process_table(*, names=False):
    """One advisory Toolhelp snapshot; never used to authorize an operation."""
    handle = _snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        table = {}
        row = _ProcessEntry()
        row.dwSize = ctypes.sizeof(row)
        pointer = ctypes.byref(row)
        more = _first(handle, pointer)
        while more:
            table[row.pid] = (row.ppid, row.name) if names else row.ppid
            more = _next(handle, pointer)
        error = ctypes.get_last_error()
        if error != winerror.ERROR_NO_MORE_FILES:
            raise ctypes.WinError(error)
        return table
    finally:
        win32api.CloseHandle(handle)


def _raw_command_line(handle, buffer):
    # ProcessCommandLineInformation (Windows 8.1+). Keep quoting/spacing intact;
    # round-tripping through argv would change substring matching and display.
    used = wintypes.ULONG()
    if _query(int(handle), 60, buffer, len(buffer), ctypes.byref(used)) < 0:
        return ""
    value = _UnicodeString.from_buffer(buffer)
    start = ctypes.addressof(buffer)
    if (not value.buffer or value.length % 2 or used.value > len(buffer)
            or not start <= value.buffer <= start + used.value - value.length):
        return ""
    return ctypes.wstring_at(value.buffer, value.length // 2)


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


class Telemetry:
    @contextmanager
    def display_metrics_frame(self):
        token = _metrics_cache.set({})
        try:
            yield
        finally:
            _metrics_cache.reset(token)

    def _frame_metrics(self, pid, info, now, sampled_at):
        cache = _metrics_cache.get()
        created = info.get("create_time")
        if cache is None or not created:
            return self._process_metrics(pid, info, now, sampled_at)
        key = (pid, created)
        if key not in cache:
            cache[key] = self._process_metrics(pid, info, now, sampled_at)
        return cache[key]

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
                    **self._frame_metrics(pid, info, now, sampled_at),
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
        # Preserve an injected WMI provider; the normal path never imports COM.
        client = sys.modules.get("win32com.client")
        dispatch = getattr(client, "Dispatch", None)
        if dispatch is not None and getattr(dispatch, "__module__", None) != client.__name__:
            return self._wmi_keyword_rows(keywords)
        try:
            table = _process_table(names=True)
        except OSError:
            return self._wmi_keyword_rows(keywords)
        terms = tuple(value.casefold() for value in keywords)
        result = []
        buffer = ctypes.create_string_buffer(65536 + ctypes.sizeof(_UnicodeString))
        wts_sessions = None
        for pid, (parent, name) in table.items():
            if not pid:
                continue
            try:
                handle = win32api.OpenProcess(
                    win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            except (pywintypes.error, OSError):
                command = ""
            else:
                try:
                    command = _raw_command_line(handle, buffer)
                finally:
                    handle.Close()
            text = (name + "\0" + command).casefold()
            if not any(term in text for term in terms):
                continue
            try:
                session = win32ts.ProcessIdToSessionId(pid)
            except (pywintypes.error, OSError):
                # Protected processes can still be visible in the WTS snapshot.
                if wts_sessions is None:
                    try:
                        wts_sessions = {
                            wts_pid: sid for sid, wts_pid, *_ in win32ts.WTSEnumerateProcesses()
                        }
                    except (pywintypes.error, OSError):
                        return self._wmi_keyword_rows(keywords)
                if pid not in wts_sessions:
                    continue
                session = wts_sessions[pid]
            result.append({"pid": pid, "ppid": parent, "name": name,
                           "command_line": command, "session_id": session})
        return result

    def _wmi_keyword_rows(self, keywords):
        import pythoncom
        import win32com.client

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
            pythoncom.CoUninitialize()

    def processes_matching_keywords(self, keywords: list[str]) -> ProcessSnapshot:
        group = _KeywordGroup(keywords)
        if not group.keywords:
            return group.snapshot()
        try:
            candidates = self._query_process_keyword_rows(group.keywords)
        except (OSError, pywintypes.error, pywintypes.com_error) as exc:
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
            except (OSError, pywintypes.error, pywintypes.com_error):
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
                    **self._frame_metrics(pid, info, now, sampled_at),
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
        if pids is not None and not pids:
            return ProcessSnapshot(ScanStatus.OK, {})
        if getattr(psutil, "_ppid_map", None) is not _default_parent_reader:
            return self._provider_parents(pids)
        try:
            table = _process_table()
        except OSError:
            return self._provider_parents(pids)
        pending = list(table if pids is None else pids)
        parents = {}
        while pending:
            pid = pending.pop()
            if pid in parents or pid not in table or (not pid and pids is not None):
                continue
            parent = table[pid]
            parents[pid] = {"ppid": parent, "args": ""}
            if pids is not None and parent > 1:
                pending.append(parent)
        return ProcessSnapshot(ScanStatus.OK, parents)

    def _provider_parents(self, pids):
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
    def process_groups() -> ProcessSnapshot:
        problem = _issue(
            "process_groups",
            "not_supported",
            "POSIX process groups are unavailable on Windows",
        )
        return ProcessSnapshot(ScanStatus.FAILED, issues=(problem,))
