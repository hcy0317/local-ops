from localops.config_import import (
    ConfigImportError, commit_import, preview_import, rollback_import,
)
from localops.config_schema import normalize_import_config
from localops.runtime_context import runtime_context
from localops.runtime_paths import _ensure_private_dir


class SystemRoutes:
    def handle_console_open(self):
        data = self._read_json_request()
        if data is None:
            return
        if data:
            self.send_err(400, "打开控制台请求不接受额外字段",
                          "INVALID_REQUEST")
            return
        if self.control_auth_kind != "cli":
            self.send_err(403, "只有当前用户的本地启动器可以打开新控制页面",
                          "CLI_AUTH_REQUIRED")
            return
        runtime_context().open_browser_later(self.server, delay=0)
        self.send_json({"ok": True})

    def _import_available(self):
        if runtime_context().PLATFORM.name == "windows":
            return True
        self.send_err(
            409,
            "当前平台不提供 macOS 到 Windows 的配置导入",
            "CAPABILITY_DISABLED",
        )
        return False

    def _read_import_request(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err, "INVALID_REQUEST")
            return None
        return data

    def _send_import_error(self, exc):
        self.send_err(exc.http_status, exc.message, exc.code)

    def handle_config_import_preview(self):
        data = self._read_import_request()
        if data is None or not self._import_available():
            return
        try:
            result = preview_import(
                data.get("sourcePath"),
                data.get("pathMappings", []),
                self.server.cfg.snapshot(),
                normalize_config=normalize_import_config,
            )
        except ConfigImportError as exc:
            self._send_import_error(exc)
            return
        self.send_json(result)

    def handle_config_import_commit(self):
        ctx = runtime_context()
        data = self._read_import_request()
        if data is None or not self._import_available():
            return
        if not self.server.cfg.health_info().get("writable"):
            self.send_err(
                409,
                "配置处于只读保护状态，请先恢复配置或权限",
                "CONFIG_READ_ONLY",
            )
            return
        if any(
                isinstance(app.get("keepAliveGrant"), dict)
                for app in self.server.cfg.snapshot().get("apps") or []):
            self.send_err(
                409,
                "导入前请先逐卡关闭并撤销特权保活",
                "KEEP_ALIVE_GRANT_REVOKE_REQUIRED",
            )
            return
        try:
            _ensure_private_dir(ctx.IMPORT_RECORDS_DIR)
            result = commit_import(
                data.get("sourcePath"),
                data.get("pathMappings", []),
                data.get("previewId"),
                data.get("selectedAppIds"),
                records_dir=ctx.IMPORT_RECORDS_DIR,
                get_target=self.server.cfg.snapshot,
                replace_target=self.server.cfg.replace_normalized_if_hash,
                normalize_config=normalize_import_config,
                ensure_private_file=ctx.PLATFORM.ensure_private_file,
            )
        except ConfigImportError as exc:
            self._send_import_error(exc)
            return
        except OSError:
            self.send_err(500, "无法写入私有导入记录", "IMPORT_COMMIT_FAILED")
            return
        self.send_json(result)

    def handle_config_import_rollback(self):
        ctx = runtime_context()
        data = self._read_import_request()
        if data is None or not self._import_available():
            return
        if not self.server.cfg.health_info().get("writable"):
            self.send_err(
                409,
                "配置处于只读保护状态，请先恢复配置或权限",
                "CONFIG_READ_ONLY",
            )
            return
        try:
            result = rollback_import(
                data.get("importId"),
                records_dir=ctx.IMPORT_RECORDS_DIR,
                get_target=self.server.cfg.snapshot,
                replace_target=self.server.cfg.replace_normalized_if_hash,
                normalize_config=normalize_import_config,
                ensure_private_file=ctx.PLATFORM.ensure_private_file,
            )
        except ConfigImportError as exc:
            self._send_import_error(exc)
            return
        self.send_json(result)

    def handle_ui_theme(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        theme_id = str(data.get("theme") or "")
        known = {t["id"] for t in runtime_context().list_themes()}
        if theme_id not in known:
            self.send_err(400, "未知主题: %s" % theme_id)
            return
        self.server.cfg.update(lambda d: d.__setitem__("uiTheme", theme_id))
        self.send_json({"ok": True, "theme": theme_id})

    def handle_console_restart(self):
        ctx = runtime_context()
        if not self._require_capability(
                "restart_console", "当前平台或阶段未启用总控台重启"):
            return
        reserved, current, helper_pid = self.server.reserve_console_action("restart")
        if not reserved:
            if current == "restart":
                self.send_json({"ok": True, "pid": ctx.SELF_PID,
                                "helperPid": helper_pid,
                                "port": self.server.console_port,
                                "alreadyScheduled": True})
            else:
                self.send_err(409, "总控台正在停止，无法重复重启")
            return
        try:
            helper_pid = ctx.schedule_console_restart(
                self.server, self.server.console_port)
        except OSError as e:
            self.server.release_console_action("restart")
            self.send_err(500, "无法启动重启程序: %s" % e)
            return
        self.server.set_console_helper_pid(helper_pid)
        ctx.invalidate_state_cache()
        self.send_json({"ok": True, "pid": ctx.SELF_PID,
                        "helperPid": helper_pid,
                        "port": self.server.console_port})

    def handle_console_stop(self):
        ctx = runtime_context()
        if not self._require_capability(
                "restart_console", "当前平台或阶段未启用总控台停止"):
            return
        reserved, current, _ = self.server.reserve_console_action("stop")
        if not reserved:
            if current == "stop":
                self.send_json({"ok": True, "pid": ctx.SELF_PID,
                                "port": self.server.console_port,
                                "alreadyScheduled": True})
            else:
                self.send_err(409, "总控台正在重启，无法同时停止")
            return
        ctx.schedule_console_stop(self.server)
        ctx.invalidate_state_cache()
        self.send_json({"ok": True, "pid": ctx.SELF_PID,
                        "port": self.server.console_port})

    def handle_kill(self):
        ctx = runtime_context()
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        if not self._require_capability(
                "kill_external", "当前平台或阶段禁止结束外部进程"):
            return
        pid = data.get("pid")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            self.send_err(400, "缺少字段 pid（正整数）")
            return
        ok, err = ctx.kill_process(pid, bool(data.get("force")))
        if ok:
            ctx.invalidate_state_cache()
        self.send_json({"ok": True} if ok else {"ok": False, "error": err})

    def handle_flag(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        key, flag, value = data.get("key"), data.get("flag"), data.get("value")
        if not isinstance(key, str) or not key:
            self.send_err(400, "缺少字段 key")
            return
        if flag not in ("hidden", "pinned", "promoted"):
            self.send_err(400, "flag 必须是 hidden/pinned/promoted")
            return
        if not isinstance(value, bool):
            self.send_err(400, "value 必须是布尔值")
            return

        def op(c):
            lst = c.setdefault(flag, [])
            if value and key not in lst:
                lst.append(key)
            elif not value and key in lst:
                lst.remove(key)

        self.server.cfg.update(op)
        self.send_json({"ok": True})

    def handle_watch(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        keyword, action = data.get("keyword"), data.get("action")
        if not isinstance(keyword, str) or not keyword.strip():
            self.send_err(400, "缺少字段 keyword")
            return
        if action not in ("add", "remove"):
            self.send_err(400, "action 必须是 add/remove")
            return
        keyword = keyword.strip()

        def op(c):
            kws = c.setdefault("watchedKeywords", [])
            if action == "add" and keyword not in kws:
                kws.append(keyword)
            elif action == "remove":
                c["watchedKeywords"] = [k for k in kws if k != keyword]
            return list(c["watchedKeywords"])

        keywords = self.server.cfg.update(op)
        self.send_json({"ok": True, "keywords": keywords})
