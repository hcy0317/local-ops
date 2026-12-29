"""Short-lived display observations, independent of lifecycle decisions."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass


@dataclass(frozen=True)
class _Observation:
    owner: object
    source: object
    expires: float
    snapshot: object


class ObservationCache:
    """Bound a component's working set and fence in-flight reads on mutation.

    Reads that miss run outside the lock. A loader may consult its own expired
    snapshot to choose a query, but must always return a fresh observation.
    """

    def __init__(self, ttl: float, *, capacity: int = 1, cache_if=None):
        self._ttl = ttl
        self._capacity = capacity
        self._cache_if = cache_if
        self._lock = threading.Lock()
        self._generation = 0
        self._entries = OrderedDict()

    def clear(self):
        with self._lock:
            self._generation += 1
            self._entries.clear()

    def read(self, owner, method, key, load):
        source = getattr(method, "__func__", method)
        previous = None
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.owner is owner and entry.source is source:
                if time.monotonic() < entry.expires:
                    return entry.snapshot
                previous = entry.snapshot
            generation = self._generation
        snapshot = load(previous)
        if self._cache_if is not None and not self._cache_if(snapshot):
            return snapshot
        with self._lock:
            if generation == self._generation:
                self._entries[key] = _Observation(
                    owner, source, time.monotonic() + self._ttl, snapshot)
                self._entries.move_to_end(key)
                if len(self._entries) > self._capacity:
                    self._entries.popitem(last=False)
        return snapshot
