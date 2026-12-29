from __future__ import annotations

import gc
import hashlib
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Mapping
from xml.etree import ElementTree
import ntsecuritycon
import pywintypes
import win32con
import win32evtlog
import win32pipe
import win32security
import winerror
from localops.elevation_broker import (
    BROKER_TASK_PATH,
    broker_pipe_name,
    broker_task_sddl,
)
from ..contracts import (
    PlatformIssue,
    Principal,
    ScanStatus,
    ScheduledTaskEventSnapshot,
    ScheduledTaskHistoryResult,
    ScheduledTaskRunResult,
    ScheduledTaskSnapshot,
)
from .acl import WindowsACL, _issue, _SYSTEM_SID, _ADMINISTRATORS_SID, _TRUSTED_INSTALLER_SID
from ._compat import override

_TASK_SCHEDULER_EVENT_CHANNEL = (
    "Microsoft-Windows-TaskScheduler/Operational"
)


class ScheduledTasks:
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
        import pythoncom
        import win32com.client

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
        import pythoncom
        import win32com.client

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
        import pythoncom
        import win32com.client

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
        import pythoncom
        import win32com.client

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
        import pythoncom
        import win32com.client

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


class DirectScheduledTasks(WindowsACL, ScheduledTasks):
    """The broker uses its own token and never delegates back to a broker."""

    _elevation_token = None


def direct_scheduler(base_dir, entrypoint):
    factory = override("WindowsPlatform", DirectScheduledTasks)
    return factory(base_dir, entrypoint)
