from localops.command_spec import (
    CommandSpecError, display_command, legacy_command_spec, normalize_command_spec,
    parse_command_line, platform_compatibility,
)
from localops.config_schema import find_app
from localops.elevation_broker import normalize_elevated_task_command_spec
from localops.http.operations import serialized_app_operation
from localops.runtime_context import runtime_context
from localops.services import app_icons
from localops.services.diagnostics import (
    detect_project, diagnose_app, pick_path, picker_payload, sniff_image,
)
from localops.settings import LOG, MAX_ICON_BYTES
from localops.telemetry.identity import elevated_task


class DiagnosticRoutes:
    def handle_pick(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err, "INVALID_REQUEST")
            return
        if not self._require_capability(
                "pick_path", "当前平台未启用系统路径选择器"):
            return
        what = data.get("what")
        if what not in ("dir", "script", "exe"):
            self.send_err(400, "what 必须是 dir/script/exe", "INVALID_REQUEST")
            return
        result = pick_path(what)
        if result.issue:
            LOG.warning("系统选择框失败（%s）", result.issue.code)
            self.send_err(500, "无法打开系统选择框", "PICKER_UNAVAILABLE")
        elif result.canceled:  # 用户取消不是错误，前端静默
            self.send_json({"ok": True, "canceled": True})
        elif not result.path:
            self.send_err(500, "无法打开系统选择框", "PICKER_UNAVAILABLE")
        else:
            self.send_json(picker_payload(result.path, what))

    def handle_project_detect(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err, "INVALID_REQUEST")
            return
        result, err = detect_project(data.get("cwd"))
        if err:
            self.send_err(400, err, "INVALID_PATH")
            return
        self.send_json(result)

    def handle_command_parse(self):
        ctx = runtime_context()
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err, "INVALID_REQUEST")
            return
        cwd = data.get("cwd")
        if cwd is not None and not isinstance(cwd, str):
            self.send_err(400, "cwd 必须是字符串或 null", "INVALID_REQUEST")
            return
        if isinstance(cwd, str):
            cwd = cwd.strip() or None
        elevated_task = (ctx.PLATFORM.name == "windows" and data.get("elevated") is True
                         and data.get("kind") == "task")
        has_spec = data.get("commandSpec") is not None
        if has_spec:
            # Context-only edits must not reinterpret the display string.
            try:
                spec = normalize_command_spec(data["commandSpec"])
            except CommandSpecError as exc:
                self.send_err(400, str(exc), "COMMAND_SPEC_INVALID")
                return
        else:
            command = data.get("command")
            if not isinstance(command, str) or not command.strip() or "\x00" in command:
                self.send_err(400, "command 必须是非空且不含 NUL 的字符串", "INVALID_REQUEST")
                return
            if elevated_task:
                spec = legacy_command_spec(command)
            else:
                spec = parse_command_line(command, cwd=cwd, platform_name=ctx.PLATFORM.name)
        try:
            if elevated_task:
                if not has_spec:
                    raise CommandSpecError("管理员批处理必须使用“选择脚本”生成的结构化命令")
                spec = normalize_elevated_task_command_spec(spec)
            compat = platform_compatibility(spec, cwd, ctx.PLATFORM.name)
            if elevated_task and compat["status"] == "needs_review":
                raise CommandSpecError(
                    "管理员批处理不能运行待复核命令；请移除 .bat/.cmd 路径或参数中的 %、!、双引号或换行。"
                )
        except CommandSpecError as exc:
            compat = {
                "status": "blocked",
                "reasons": [{
                    "code": "ELEVATED_TASK_COMMAND_INVALID",
                    "message": str(exc),
                }],
            }
        self.send_json({
            "ok": True, "command": display_command(spec),
            "commandSpec": spec, "platformCompatibility": compat,
        })

    def handle_app_diagnose(self, app_id):
        cfg = self.server.cfg.snapshot()
        app = find_app(cfg, app_id)
        if not app:
            self.send_err(404, "应用不存在")
            return
        self.send_json(diagnose_app(cfg, app))

    @serialized_app_operation
    def handle_fetch_favicon(self, app_id):
        """抓取应用有效端口对应站点的 favicon，存为 data/icons/fav-{id}.{ext}。
        优先级低于用户自定义 icon/glyph，仅作兜底。"""
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        self._run_command(app_icons.refresh_favicon, app_id, app)

    @serialized_app_operation
    def handle_icon_upload(self, app_id):
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            length = -1
        if length < 0:
            self.send_err(400, "缺少 Content-Length")
            return
        if length > MAX_ICON_BYTES:
            self.send_err(400, "图标大小不能超过 5MB")
            return
        raw = self.rfile.read(length)
        kind = sniff_image(raw)
        if kind is None:
            self.send_err(400, "仅支持 PNG / JPEG / WebP 图片")
            return
        self._run_command(app_icons.upload_icon, app_id, kind, raw)

    @serialized_app_operation
    def handle_icon_delete(self, app_id):
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        self._run_command(app_icons.delete_icon, app_id)
