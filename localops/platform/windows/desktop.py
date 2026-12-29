from __future__ import annotations

import base64
import os
import subprocess
import webbrowser
from typing import Literal
import win32con
import win32gui
import win32process
from ..contracts import (
    PickResult,
    RestartResult,
)
from .acl import _issue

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


class Desktop:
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
    def pick_path(kind: Literal["dir", "script", "exe"]) -> PickResult:
        import pythoncom
        from win32com.shell import shell, shellcon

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
                import win32ui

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
