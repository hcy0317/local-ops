import urllib.parse

from localops.http.operations import APP_ROUTE_RE, serialized_app_operation
from localops.runtime_context import runtime_context
from localops.services import app_mutations
from localops.services.commands import (
    CommandScope, cas_failure, generation_matches, lifecycle_result,
)
from localops.telemetry.identity import normalize_expected_generation


class AppRoutes:
    def _get_app_or_404(self, app_id):
        app = self.server.cfg.app_snapshot(app_id)
        if app is None:
            self.send_err(404, "应用不存在")
        return app

    def _run_command(self, command, *args):
        scope = CommandScope(
            self.server.cfg, self.server.wake_keep_alive, self.server.forget_app_lock,
            self._require_browser_session, self._require_capability,
        )
        result = command(scope, *args)
        if result is not None:
            self.send_json(result.payload, result.status)

    def _expected_generation(self, data):
        expected, error = normalize_expected_generation(
            data, required=runtime_context().PLATFORM.name == "windows")
        if error:
            self.send_err(400, error, "GENERATION_REQUIRED")
            return False, None
        return True, expected

    def _generation_matches(self, app, expected_generation):
        if generation_matches(app, expected_generation):
            return True
        self._send_app_cas_failure("conflict")
        return False

    def _send_app_cas_failure(self, status):
        result = cas_failure(status)
        self.send_json(result.payload, result.status)

    def _send_windows_lifecycle_result(self, result):
        response = lifecycle_result(result)
        self.send_json(response.payload, response.status)

    def handle_app_create(self):
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        self._run_command(app_mutations.create, data)

    def handle_apps_reorder(self):
        """按收到的 id 顺序重排 apps（Python sort 稳定：未涉及的 id 相对顺序不变，
        服务/任务两区可独立排序互不干扰）。"""
        data, err = self.read_json_body()
        if err:
            self.send_err(400, err)
            return
        ids = data.get("ids")
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            self.send_err(400, "ids 必须是字符串数组")
            return
        order = {i: n for n, i in enumerate(ids)}

        class InvalidAppOrder(ValueError):
            pass

        def op(c):
            app_ids = {
                app.get("id") for app in c["apps"] if isinstance(app, dict)
            }
            if len(order) != len(ids) or any(i not in app_ids for i in ids):
                raise InvalidAppOrder
            c["apps"].sort(key=lambda a: order.get(a.get("id"), len(order)))

        try:
            self.server.cfg.update(op)
        except InvalidAppOrder:
            self.send_err(400, "ids 必须是当前应用的唯一 ID")
            return
        self.send_json({"ok": True})

    def do_PUT(self):
        operation_lock = None
        try:
            if not self.authorize_request(mutating=True,
                                          content_kind="json"):
                return
            path = urllib.parse.urlparse(self.path).path
            m = APP_ROUTE_RE.match(path)
            if not (m and m.group(2) is None):
                self.send_err(404, "接口不存在")
                return
            operation_lock = self.server.try_app_operation(m.group(1))
            if operation_lock is None:
                self.discard_body()
                self.send_err(
                    409,
                    "该应用正在执行其他操作，请稍后重试",
                    "APP_OPERATION_IN_PROGRESS",
                )
                return
            data = self._read_json_request()
            if data is None:
                return
            valid, expected_generation = self._expected_generation(data)
            if not valid:
                return
            stop_before_update = data.get("stopBeforeUpdate", False)
            if not isinstance(stop_before_update, bool):
                self.send_err(400, "stopBeforeUpdate 必须是布尔值")
                return
            app = self._get_app_or_404(m.group(1))
            if app is None:
                return
            if not self._generation_matches(app, expected_generation):
                return
            self._run_command(app_mutations.update, m.group(1), app, expected_generation, data, stop_before_update)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            self._handle_request_error("PUT", e)
        finally:
            if operation_lock is not None:
                operation_lock.release()

    @serialized_app_operation
    def handle_app_delete(self, app_id):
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
        self._run_command(app_mutations.delete, app_id, app, expected_generation)
