"""Explicit dependencies for shared services, with a live legacy namespace."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field


@dataclass
class RuntimeContext:
    PLATFORM: object
    DOCKER: object = None
    LOGS_DIR: str = ""
    DATA_DIR: str = ""
    CONFIG_PATH: str = ""
    ICONS_DIR: str = ""
    STATIC_DIR: str = ""
    SELF_PRINCIPAL: object = None
    SELF_UID: int | None = None
    _state_cache: dict = field(default_factory=dict)
    hooks: Mapping[str, Callable] = field(default_factory=dict)
    IMPORT_RECORDS_DIR: str = ""
    INSTANCE_LOCK_PATH: str = ""
    THEMES_DIR: str = ""
    STATE_BROADCASTER: object = None

    def __getattr__(self, name):
        # Use the same attribute API as the live facade for injected hooks.
        try:
            return self.__dict__["hooks"][name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def hook(self, name, default):
        return self.hooks.get(name, default)


class _LegacyContext:
    def __init__(self, provider):
        self._provider = provider

    def __getattr__(self, name):
        try:
            return self._provider()[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def hook(self, name, default):
        return self._provider().get(name, default)


_legacy: _LegacyContext | None = None


def bind_legacy_provider(provider: Callable[[], Mapping[str, object]]) -> None:
    """Bind a namespace supplier, never a snapshot of its current attributes."""
    global _legacy
    _legacy = _LegacyContext(provider)


def runtime_context(ctx: RuntimeContext | None = None):
    if ctx is not None:
        return ctx
    if _legacy is None:
        raise RuntimeError("Supply a RuntimeContext or bind a legacy provider")
    return _legacy
