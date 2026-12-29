import re
import urllib.parse

from localops.elevation_broker import new_password_record
from localops.http.operations import serialized_app_operation
from localops.platform.contracts import ScanStatus
from localops.runtime_context import runtime_context
from localops.services.keepalive import set_keep_alive
from localops.services.lifecycle import (
    set_scheduled_task_enabled_app, set_scheduled_task_history_app,
)
from localops.telemetry.identity import scheduled_task_path
from localops.telemetry.snapshot_caches import clear_platform_snapshot_cache


class ResourceRoutes:
    def handle_scheduled_tasks_list(self, query):
        if not self._require_capability(
                "monitor_scheduled_tasks",
                "当前平台未启用 Windows 计划任务监控"):
            return
        snapshot = runtime_context().PLATFORM.scheduled_tasks(None)
        if snapshot.status is ScanStatus.FAILED:
            message = (
                snapshot.issues[0].message if snapshot.issues
                else "Windows 计划任务读取失败"
            )
            self.send_err(503, message, "SCHEDULED_TASK_QUERY_FAILED")
            return
        params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
        include_system = (params.get("includeSystem") or [""])[0] == "1"
        tasks = [
            dict(task) for task in snapshot.tasks.values()
            if include_system or not str(task.get("path") or "").casefold().startswith(
                "\\microsoft\\"
            )
        ]
        tasks.sort(key=lambda item: str(item.get("path") or "").casefold())
        self.send_json({
            "ok": True,
            "tasks": tasks,
            "partial": snapshot.status is ScanStatus.PARTIAL,
            "issues": [issue.message for issue in snapshot.issues],
        })

    def handle_docker_resources_list(self):
        if not self._require_capability(
                "monitor_docker", "当前平台未启用 Docker 资源监控"):
            return
        snapshot = runtime_context().DOCKER.discover()
        if snapshot.status is ScanStatus.FAILED:
            message = (
                snapshot.issues[0].message if snapshot.issues
                else "Docker 资源读取失败"
            )
            self.send_err(503, message, "DOCKER_QUERY_FAILED")
            return
        self.send_json({
            "ok": True,
            "containers": list(snapshot.containers),
            "projects": list(snapshot.projects),
            "partial": snapshot.status is ScanStatus.PARTIAL,
            "issues": [issue.message for issue in snapshot.issues],
        })

    def handle_logs(self, app_id, query):
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        tail = self._parse_log_tail(query)
        self.send_json(runtime_context().read_app_log_payload(app, tail))

    def handle_console_log(self, query):
        """总控台自身日志（data/logs/console.log），与维护线程共用轮转。"""
        tail = self._parse_log_tail(query)
        self.send_json({"text": runtime_context().read_log_tail("console", tail)})

    @staticmethod
    def _parse_log_tail(query, default=300):
        try:
            tail = int(urllib.parse.parse_qs(query).get("tail", [default])[0])
        except (ValueError, IndexError):
            tail = default
        return max(1, min(tail, 5000))

    # ---------- POST ----------

    @serialized_app_operation
    def handle_scheduled_task_enabled(self, app_id):
        ctx = runtime_context()
        data = self._read_json_request()
        if data is None:
            return
        enabled = data.get("enabled")
        if not isinstance(enabled, bool):
            self.send_err(400, "enabled 必须是布尔值", "INVALID_REQUEST")
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        if (ctx.PLATFORM.name == "windows"
                and not self._require_browser_session(elevated=True)):
            return
        if not scheduled_task_path(app):
            self.send_err(
                409, "应用没有关联 Windows 计划任务",
                "SCHEDULED_TASK_NOT_CONFIGURED",
            )
            return
        if not self._require_capability(
                "toggle_scheduled_tasks", "当前平台未启用 Windows 计划任务启禁用"):
            return
        result = set_scheduled_task_enabled_app(ctx.PLATFORM, app, enabled)
        if result.get("ok"):
            clear_platform_snapshot_cache("scheduled")
            ctx.invalidate_state_cache()
        self.send_json(result, 200 if result.get("ok") else 409)

    @serialized_app_operation
    def handle_app_keep_alive(self, app_id):
        data = self._read_json_request()
        if data is None:
            return
        if set(data) != {"enabled", "expectedGeneration"}:
            self.send_err(
                400,
                "保活请求只接受 enabled 与 expectedGeneration",
                "INVALID_REQUEST",
            )
            return
        enabled = data.get("enabled")
        if not isinstance(enabled, bool):
            self.send_err(400, "enabled 必须是布尔值", "INVALID_REQUEST")
            return
        valid, expected_generation = self._expected_generation(data)
        if not valid:
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        if not self._generation_matches(app, expected_generation):
            return
        self._run_command(set_keep_alive, app_id, app, expected_generation, enabled)

    @serialized_app_operation
    def handle_scheduled_task_history(self, app_id):
        ctx = runtime_context()
        data = self._read_json_request()
        if data is None:
            return
        enabled = data.get("enabled")
        if not isinstance(enabled, bool):
            self.send_err(400, "enabled 必须是布尔值", "INVALID_REQUEST")
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        if (ctx.PLATFORM.name == "windows"
                and not self._require_browser_session(elevated=True)):
            return
        if not scheduled_task_path(app):
            self.send_err(
                409, "应用没有关联 Windows 计划任务",
                "SCHEDULED_TASK_NOT_CONFIGURED",
            )
            return
        if not self._require_capability(
                "manage_scheduled_task_history",
                "当前平台未启用 Windows 计划任务历史记录管理"):
            return
        result = set_scheduled_task_history_app(ctx.PLATFORM, app, enabled)
        self.send_json(result, 200 if result.get("ok") else 409)

    def handle_elevation_broker_install(self):
        ctx = runtime_context()
        data = self._read_json_request()
        if data is None:
            return
        if not self._require_browser_session():
            return
        if set(data) != {"password"}:
            self.send_err(
                400, "安装请求只接受 password", "INVALID_REQUEST"
            )
            return
        password = data.get("password")
        if not isinstance(password, str):
            self.send_err(400, "password 必须是字符串", "INVALID_REQUEST")
            return
        if not self._require_capability(
                "manage_elevation_broker", "当前平台未启用管理员启动代理"):
            return
        try:
            password_record = new_password_record(password)
        except ValueError as exc:
            self.send_err(400, str(exc), "BROKER_PASSWORD_INVALID")
            return
        result = ctx.PLATFORM.install_elevation_broker(password_record)
        payload = {
            "ok": bool(getattr(result, "ok", False)),
            "code": getattr(result, "code", None),
        }
        if not payload["ok"]:
            payload["error"] = getattr(result, "error", None) or "管理员启动代理安装失败"
        else:
            ctx.invalidate_state_cache()
        self.send_json(payload, 200 if payload["ok"] else 409)

    def handle_elevation_broker_unlock(self):
        ctx = runtime_context()
        data = self._read_json_request()
        if data is None:
            return
        if not self._require_browser_session():
            return
        password = data.get("password")
        if not isinstance(password, str):
            self.send_err(400, "password 必须是字符串", "INVALID_REQUEST")
            return
        if not self._require_capability(
                "manage_elevation_broker", "当前平台未启用管理员启动代理"):
            return
        result = ctx.PLATFORM.unlock_elevation_broker(password)
        payload = {
            "ok": bool(getattr(result, "ok", False)),
            "code": getattr(result, "code", None),
        }
        if not payload["ok"]:
            payload["error"] = getattr(result, "error", None) or "管理员启动解锁失败"
        else:
            self.server.set_browser_session_elevated(
                self.control_session_id, True)
            ctx.invalidate_state_cache()
        self.send_json(payload, 200 if payload["ok"] else 409)

    def handle_elevation_broker_lock(self):
        ctx = runtime_context()
        data = self._read_json_request()
        if data is None:
            return
        if not self._require_browser_session():
            return
        if data:
            self.send_err(400, "锁定请求不接受额外字段", "INVALID_REQUEST")
            return
        if not self._require_capability(
                "manage_elevation_broker", "当前平台未启用管理员启动代理"):
            return
        result = ctx.PLATFORM.lock_elevation_broker()
        payload = {
            "ok": bool(getattr(result, "ok", False)),
            "code": getattr(result, "code", None),
        }
        if not payload["ok"]:
            payload["error"] = getattr(result, "error", None) or "管理员启动锁定失败"
        else:
            self.server.clear_elevated_browser_sessions()
            ctx.invalidate_state_cache()
        self.send_json(payload, 200 if payload["ok"] else 409)
