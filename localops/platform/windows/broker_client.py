from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path
from typing import (
    Mapping,
    Sequence,
)
import psutil
import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32ts
import winerror
from localops.command_spec import (
    CommandSpecError,
    normalize_command_spec,
)
from localops.elevation_broker import (
    BROKER_INSTALL_SCHEMA,
    BROKER_MODULE,
    BROKER_PUBLIC_SCHEMA,
    BROKER_TASK_PATH,
    broker_pipe_name,
    broker_install_request_digest,
    broker_task_spec,
    normalize_elevated_launch,
    normalize_elevated_stop,
    normalize_scheduled_request,
    verify_broker_task,
)
from localops.windows.broker_layout import (
    _bundle_entries,
    _metadata_identity,
    install_incomplete_path,
    public_config_path,
)
from localops.windows.runner_protocol import (
    decode_message,
    encode_message,
    pipe_name,
    read_json,
    write_json_atomic,
)
from ..contracts import (
    ElevationBrokerResult,
    ElevationBrokerStatus,
    ElevatedTaskResult,
    ProcessSnapshot,
    ScanStatus,
    ScheduledTaskSnapshot,
    StopResult,
)
from .acl import _issue
from ._compat import override

_KEEP_ALIVE_BROKER_VERIFY_TTL = 30.0


def _write_broker_install_archive(source_root: str, archive_path: str) -> None:
    root = Path(os.path.abspath(source_root))
    destination = Path(os.path.abspath(archive_path))
    with zipfile.ZipFile(
            destination, "x", compression=zipfile.ZIP_DEFLATED,
            compresslevel=6) as archive:
        for kind, candidate, metadata in override("_bundle_entries", _bundle_entries)(root):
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
        os.lstat(os.fspath(override("install_incomplete_path", install_incomplete_path)()))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


class BrokerClient:
    @staticmethod
    def _file_sha256(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _broker_public_config(self) -> dict[str, object] | None:
        if override("_broker_install_marker_present", _broker_install_marker_present)():
            raise ValueError("broker installation is incomplete")
        path = os.fspath(override("public_config_path", public_config_path)())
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
        if override("_broker_install_marker_present", _broker_install_marker_present)():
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
            verified, code = override("verify_broker_task", verify_broker_task)(row, spec)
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
            from win32com.shell import shell, shellcon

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
        verified, _ = override("verify_broker_task", verify_broker_task)(row, spec)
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
