"""Read-only indexes for one console snapshot. No process control or I/O."""

from __future__ import annotations

import ipaddress
import math
import ntpath
import subprocess
from bisect import bisect_left
from dataclasses import dataclass
from functools import cached_property

from localops.platform.contracts import (
    ListenerMap,
    ProcessMap,
    ProcessSnapshot,
    ScanStatus,
)


class ListenerIndex:
    """Preserve discovery order for conflicts and group actual ports by PID."""

    def __init__(self, listeners: ListenerMap | set[tuple[int, int]]):
        self.listeners = listeners
        self.by_port: dict[int, list[int]] = {}
        self.by_pid: dict[int, list[int]] = {}
        for pid, port in listeners:
            self.by_port.setdefault(port, []).append(pid)
            self.by_pid.setdefault(pid, []).append(port)

    def ports_for(self, pids):
        return sorted({port for pid in pids for port in self.by_pid.get(pid, ())})

    def pids_for(self, port):
        # A malformed card should not break a machine-wide monitoring frame.
        if type(port) is not int or not 1 <= port <= 65535:
            return ()
        return self.by_port.get(port, ())


def pids_at_port(listeners, port):
    if isinstance(listeners, ListenerIndex):
        return listeners.pids_for(port)
    return [pid for pid, bound_port in listeners if bound_port == port]


def _non_loopback_listener(host):
    if not isinstance(host, str):
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    if getattr(address, "ipv4_mapped", None) is not None:
        address = address.ipv4_mapped
    return not address.is_loopback and not address.is_unspecified


def conflicts_with_loopback(listeners, pid, port):
    """Unspecified, unknown and address-less listeners must still conflict."""
    if isinstance(listeners, ListenerIndex):
        listeners = listeners.listeners
    if not isinstance(listeners, dict):
        return True
    hosts = listeners[pid, port]
    if isinstance(hosts, str):
        hosts = (hosts,)
    return not hosts or not all(_non_loopback_listener(host) for host in hosts)


def listener_open_host(listeners, port, pids=None):
    """Use localhost for IPv6-only loopback, IPv4 for legacy address-less sets."""
    if not isinstance(listeners, dict):
        return "127.0.0.1"
    if pids is None:
        pids = pids_at_port(listeners, port)
    # The common case is a specific PID. Look up the exact (PID, port) pair.
    ipv6 = False
    for pid in pids:
        values = listeners.get((pid, port))
        if isinstance(values, str):
            values = (values,)
        elif not isinstance(values, (set, list, tuple)):
            continue
        for host in values:
            if not isinstance(host, str) or not host:
                continue
            if host.strip("[]").casefold() not in ("::", "::1", "localhost"):
                return "127.0.0.1"
            ipv6 = True
    return "localhost" if ipv6 else "127.0.0.1"


@dataclass(frozen=True)
class ProcessObservations:
    """Shared display evidence. Never reuse it to authorize lifecycle actions."""

    index: ListenerIndex
    processes: ProcessMap
    cwds: dict[int, str | None]
    managed: dict[str, list[int]]
    legacy: dict[str, int]
    owners: dict[int, dict]
    runtime_states: dict[str, dict]


class ProgramCandidates:
    """Narrow display work by EXE and argument tail, never establish ownership."""

    def __init__(self, processes: ProcessMap):
        self._paths: dict[str, ProcessMap] = {}
        self._restricted: dict[str, ProcessMap] = {}
        self._commands: dict[tuple[str, str], list[tuple[str, int]]] = {}
        for pid, info in processes.items():
            path = info.get("comm")
            if not isinstance(path, str):
                continue
            if ntpath.isabs(path):
                key = ntpath.basename(ntpath.normcase(ntpath.normpath(path)))
                self._paths.setdefault(key, {})[pid] = info
            elif info.get("restricted") is True:
                key = ntpath.basename(path).casefold()
                self._restricted.setdefault(key, {})[pid] = info

    def for_executable(self, path: str, tail: str) -> ProcessMap:
        key = ntpath.basename(ntpath.normcase(ntpath.normpath(path)))
        short_name = ntpath.basename(path).casefold()
        candidates = self._paths.get(key, {})
        restricted = self._restricted.get(short_name)
        if restricted:
            candidates = {**candidates, **restricted}
        if not tail or len(candidates) < 2:
            return candidates

        # Several profiles can share the same EXE. Reverse exact suffixes into
        # sortable prefixes without reparsing or changing Windows quoting.
        group = key, short_name
        if group not in self._commands:
            self._commands[group] = sorted(
                (line.strip().casefold()[::-1], pid) for pid, info in candidates.items()
                if isinstance(line := info.get("args"), str))
        commands = self._commands[group]
        prefix = tail[::-1]
        result = {}
        for i in range(bisect_left(commands, (prefix,)), len(commands)):
            line, pid = commands[i]
            if not line.startswith(prefix):
                break
            result[pid] = candidates[pid]
        return result


@dataclass(frozen=True)
class ProgramObservations(ProcessSnapshot):
    """A failing broker query for one favorite must not erase the others."""

    unavailable: frozenset[str] = frozenset()

    @cached_property
    def candidates(self):
        return ProgramCandidates(self.processes)

    def failed_for(self, app_id):
        return self.status is ScanStatus.FAILED or app_id in self.unavailable


def _program_executable_matches(configured, candidate):
    if not isinstance(candidate, str) or "\x00" in candidate:
        return False
    configured = ntpath.normcase(ntpath.normpath(configured))
    candidate = ntpath.normcase(ntpath.normpath(candidate))
    if not ntpath.isabs(configured) or not ntpath.isabs(candidate):
        return False
    if ntpath.basename(candidate) != ntpath.basename(configured):
        return False
    parent = ntpath.dirname(configured).rstrip("\\")
    return candidate == configured or candidate.startswith(parent + "\\")


def valid_creation_time(value):
    if type(value) not in (int, float) or value <= 0:
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


@dataclass(frozen=True)
class ProgramMatches:
    observed: list[tuple[int, dict]]
    identities: list[dict]
    verified: bool


def match_program(spec, processes, owns) -> ProgramMatches:
    """Use identical checks for indexed display and a fresh, unindexed stop read."""
    path = spec["executable"]
    args = spec["args"]
    tail = " " + subprocess.list2cmdline(args).casefold() if args else ""
    if isinstance(processes, ProgramCandidates):
        processes = processes.for_executable(path, tail)
    observed, restricted = [], []
    for pid, info in processes.items():
        candidate = info.get("comm")
        line = info.get("args")
        if not isinstance(candidate, str):
            continue
        if tail and (not isinstance(line, str) or not line.strip().casefold().endswith(tail)):
            continue
        if owns(info) and _program_executable_matches(path, candidate):
            observed.append((int(pid), info))
        elif info.get("restricted") is True:
            matches = (
                _program_executable_matches(path, candidate) if ntpath.isabs(candidate)
                else ntpath.basename(path).casefold() == ntpath.basename(candidate).casefold())
            if matches:
                restricted.append((int(pid), info))
    if not observed and len(restricted) == 1:
        observed = restricted
    observed.sort(key=lambda item: item[0])
    identities = [
        {"pid": pid, "createTime": float(created)}
        for pid, info in observed
        if info.get("restricted") is not True and owns(info)
        and valid_creation_time(created := info.get("createTime"))
    ]
    verified = bool(observed) and not restricted and len(identities) == len(observed)
    return ProgramMatches(observed, identities, verified)
