from __future__ import annotations

import socket
import threading
from dataclasses import asdict
from typing import Mapping
from ..contracts import PlatformCapabilities
import ctypes
from .acl import WindowsACL
from .broker_client import BrokerClient
from .desktop import Desktop
from .lifecycle import Lifecycle
from .scheduled_tasks import ScheduledTasks
from .telemetry import Telemetry


class WindowsPlatform(WindowsACL, Telemetry, ScheduledTasks, Lifecycle, BrokerClient, Desktop):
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
        super().__init__(base_dir, entrypoint)
        self.controller_elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
        self._elevation_token: str | None = None
        self._keep_alive_broker_verified_until = 0.0
        self._keep_alive_broker_verify_lock = threading.Lock()
        self._cpu_samples: dict[int, tuple[float, float, float, float]] = {}
        self._cpu_samples_lock = threading.Lock()
        self._cpu_samples_pruned_at = 0.0

    @staticmethod
    def configure_server_socket(sock: object) -> None:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)

    def platform_metadata(self) -> Mapping[str, object]:
        return {
            "platform": self.name,
            "capabilities": asdict(self.capabilities),
            "controllerElevated": self.controller_elevated,
        }
