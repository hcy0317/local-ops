from localops.http.operations import serialized_app_operation
from localops.runtime_context import runtime_context
from localops.services import app_actions


class AppActions:
    @serialized_app_operation
    def handle_app_start(self, app_id):
        if (runtime_context().PLATFORM.name != "windows"
                and int(self.headers.get("Content-Length") or 0) == 0):
            data = {}
        else:
            data = self._read_json_request()
            if data is None:
                return
        valid, expected_generation = self._expected_generation(data)
        if not valid:
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        if not self._generation_matches(app, expected_generation):
            return
        self._run_command(app_actions.start, app_id, app, expected_generation)

    @serialized_app_operation
    def handle_app_stop(self, app_id):
        if (runtime_context().PLATFORM.name != "windows"
                and int(self.headers.get("Content-Length") or 0) == 0):
            data = {}
        else:
            data = self._read_json_request()
            if data is None:
                return
        force = data.get("force", False)
        if not isinstance(force, bool):
            self.send_err(400, "force 必须是布尔值", "INVALID_REQUEST")
            return
        valid, expected_generation = self._expected_generation(data)
        if not valid:
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        self._run_command(app_actions.stop, app_id, app, expected_generation, data, force)

    @serialized_app_operation
    def handle_app_attach(self, app_id):
        ctx = runtime_context()
        if not getattr(ctx.PLATFORM.capabilities, "attach_external", False):
            self.discard_body()
            self._require_capability(
                "attach_external", "当前平台或阶段禁止认领外部进程"
            )
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        pid = data.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            self.send_err(400, "pid 必须是正整数")
            return
        ok, error, info = ctx.attach_app_process(self.server.cfg, app_id, app, pid)
        if not ok:
            self.send_json({"ok": False, "error": error}, info.get("status", 409))
            return
        resp = {"ok": True, "pid": pid}
        resp.update(info)
        self.send_json(resp)

    @serialized_app_operation
    def handle_app_restart(self, app_id):
        if (runtime_context().PLATFORM.name != "windows"
                and int(self.headers.get("Content-Length") or 0) == 0):
            data = {}
        else:
            data = self._read_json_request()
            if data is None:
                return
        if not (self._require_capability(
                "stop_managed", "当前平台或阶段未启用应用重启")
                and self._require_capability(
                    "launch_managed", "当前平台或阶段未启用应用重启")):
            return
        valid, expected_generation = self._expected_generation(data)
        if not valid:
            return
        app = self._get_app_or_404(app_id)
        if app is None:
            return
        self._run_command(app_actions.restart, app_id, app, expected_generation)
