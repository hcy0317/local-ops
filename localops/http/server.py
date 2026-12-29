import json
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from localops.http.app_actions import AppActions
from localops.http.apps import AppRoutes
from localops.http.auth import RequestAuth, SessionStore
from localops.http.diagnostics import DiagnosticRoutes
from localops.http.operations import APP_ROUTE_RE
from localops.http.resources import ResourceRoutes
from localops.http.sse import StateStream
from localops.http.static_assets import StaticAssets
from localops.http.system import SystemRoutes
from localops.runtime_context import runtime_context
from localops.services.state_service import build_health
from localops.settings import MAX_JSON_BYTES
from localops.state_events import StateEventFrames


class ConsoleServer(SessionStore, ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        runtime_context().PLATFORM.configure_server_socket(self.socket)
        super().server_bind()

    def __init__(
            self, addr, handler_cls, cfg, port,
            tailscale_proxy_token=None):
        super().__init__(addr, handler_cls)
        self.cfg = cfg
        self.console_port = self.server_address[1]
        self.cli_token = secrets.token_urlsafe(32)
        self.tailscale_proxy_token = tailscale_proxy_token
        self._control_sessions = {}
        self._browser_bootstraps = {}
        self._control_sessions_guard = threading.Lock()
        self._app_locks = {}
        self._app_locks_guard = threading.Lock()
        self._console_action_guard = threading.Lock()
        self._console_action = None
        self._console_helper_pid = None
        self.keep_alive_supervisor = None
        self.state_event_frames = StateEventFrames()
        # 长连接广播复用同一份快照缓存；没有订阅者时不构建任何快照。
        self._state_binding = runtime_context().STATE_BROADCASTER.bind(
            self.state_snapshot, self.keep_alive_fingerprint
        )

    def state_snapshot(self):
        return runtime_context().get_state_snapshot(self.cfg, self.console_port)

    def keep_alive_fingerprint(self):
        """保活状态自带修订标记，巡检时无需复制配置。"""
        supervisor = self.keep_alive_supervisor
        if supervisor is None:
            return None
        return supervisor.status_revision()

    def wake_keep_alive(self):
        if self.keep_alive_supervisor is not None:
            self.keep_alive_supervisor.wake()

    def handle_error(self, request, client_address):
        """空闲连接超时 / 客户端中途断开属正常现象，不刷 traceback。"""
        exc_type, exc, _ = sys.exc_info()
        if exc_type and isinstance(exc, (TimeoutError, BrokenPipeError,
                                         ConnectionResetError,
                                         ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)

    def try_app_operation(self, app_id):
        with self._app_locks_guard:
            lock = self._app_locks.setdefault(app_id, threading.Lock())
        return lock if lock.acquire(blocking=False) else None

    def forget_app_lock(self, app_id):
        """应用删除后回收其操作锁（调用方应已持有该锁）。"""
        with self._app_locks_guard:
            self._app_locks.pop(app_id, None)

    def reserve_console_action(self, action):
        with self._console_action_guard:
            if self._console_action is not None:
                return False, self._console_action, self._console_helper_pid
            self._console_action = action
            return True, action, None

    def set_console_helper_pid(self, pid):
        with self._console_action_guard:
            self._console_helper_pid = pid

    def release_console_action(self, action):
        with self._console_action_guard:
            if self._console_action == action:
                self._console_action = None
                self._console_helper_pid = None


class Handler(
        RequestAuth, StateStream, StaticAssets, AppRoutes, AppActions,
        ResourceRoutes, SystemRoutes, DiagnosticRoutes, BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Console"
    # 每连接 socket 超时：慢速/谎报 Content-Length 的客户端无法无限占住
    # 线程（默认 None 会永久阻塞 rfile.read）；空闲 keep-alive 连接也会回收。
    SOCKET_TIMEOUT_SEC = 30.0

    def setup(self):
        super().setup()
        try:
            self.connection.settimeout(self.SOCKET_TIMEOUT_SEC)
        except OSError:
            pass

    # ---------- 基础工具 ----------

    def log_message(self, fmt, *args):
        try:
            if self.path.startswith("/api/state"):
                return  # 2s 轮询不刷日志
        except Exception:
            pass
        sys.stderr.write("%s - %s\n" % (self.client_address[0], fmt % args))

    def _send(self, body, status=200, ctype="text/plain; charset=utf-8",
              set_cookie=False, session_cookie=None, *, etag=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        if etag is not None:
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-cache")
        else:
            self.send_header("Cache-Control", "no-store")
        self.send_security_headers()
        session_cookie = session_cookie or getattr(
            self, "_pending_session_cookie", None
        )
        if session_cookie and self._request_host_allowed():
            parsed_host = self._parsed_request_host()
            secure = "; Secure" if parsed_host and parsed_host[2] == "https" else ""
            self.send_header(
                "Set-Cookie",
                "console_session=%s; Path=/; HttpOnly; SameSite=Strict%s" %
                (session_cookie, secure))
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'; connect-src 'self'; img-src 'self' data: blob:; "
            "font-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'")

    def send_json(self, obj, status=200, session_cookie=None):
        self._send(json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   status, "application/json; charset=utf-8",
                   session_cookie=session_cookie)

    def send_err(self, status, msg, code=None):
        payload = {"ok": False, "error": msg}
        if code:
            payload["code"] = code
        self.send_json(payload, status)

    def discard_body(self):
        """读掉并丢弃请求体。keep-alive 连接复用前必须清空，
        否则残留字节会污染同一连接上的下一个请求（method 解析错乱 → 501）。"""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def read_json_body(self):
        """→ (data|None, error|None)。非法 JSON / 非对象 / 超限都返回 error。"""
        media_type = (self.headers.get("Content-Type") or "").split(";", 1)[0]
        if media_type.strip().lower() != "application/json":
            return None, "Content-Type 必须是 application/json"
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None, "非法的 Content-Length"
        if length < 0 or length > MAX_JSON_BYTES:
            return None, "请求体过大"
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, "请求体不是合法 JSON"
        if not isinstance(data, dict):
            return None, "请求体必须是 JSON 对象"
        return data, None

    def _read_json_request(self):
        data, error = self.read_json_body()
        if error:
            self.send_err(400, error, "INVALID_REQUEST")
            return None
        return data

    def do_GET(self):
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self.authorize_request(
                    require_auth=path.startswith("/api/")
                    and path != "/api/health",
                    # Background EventSource reconnects are not user activity.
                    refresh_session=path != "/api/events" or self._stream_visible(parsed.query)):
                return
            if path == "/favicon.ico":
                self.serve_static("/assets/favicon.ico")
                return
            if path == "/api/health":
                self.send_json(build_health(self.server.cfg))
                return
            if path == "/api/state":
                state = runtime_context().get_state_snapshot(
                    self.server.cfg, self.server.console_port
                )
                self.send_json(self._project_state_authorization(state))
                return
            if path == "/api/events":
                self.handle_state_events(parsed.query)
                return
            if path == "/api/windows/scheduled-tasks":
                self.handle_scheduled_tasks_list(parsed.query)
                return
            if path == "/api/docker/resources":
                self.handle_docker_resources_list()
                return
            if path == "/api/console/log":
                self.handle_console_log(parsed.query)
                return
            m = APP_ROUTE_RE.match(path)
            if m and m.group(2) == "logs":
                self.handle_logs(m.group(1), parsed.query)
                return
            if path.startswith("/api/"):
                self.send_err(404, "接口不存在")
                return
            if path.startswith("/icons/"):
                self.serve_icon(path)
                return
            self.serve_static(path)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            self._handle_request_error("GET", e)

    def do_POST(self):
        try:
            path = urllib.parse.urlparse(self.path).path
            route_match = APP_ROUTE_RE.match(path)
            content_kind = ("image" if route_match and
                            route_match.group(2) == "icon" else "json")
            if path == "/api/session/bootstrap":
                if not self.authorize_request(
                        mutating=True, content_kind="json",
                        allow_unauthenticated=True):
                    return
                self.handle_session_bootstrap()
                return
            if not self.authorize_request(mutating=True,
                                          content_kind=content_kind):
                return
            if path == "/api/kill":
                self.handle_kill()
                return
            if path == "/api/services/flag":
                self.handle_flag()
                return
            if path == "/api/watch":
                self.handle_watch()
                return
            if path == "/api/ui/theme":
                self.handle_ui_theme()
                return
            if path == "/api/pick":
                self.handle_pick()
                return
            if path == "/api/project/detect":
                self.handle_project_detect()
                return
            if path == "/api/command/parse":
                self.handle_command_parse()
                return
            if path == "/api/config/import/preview":
                self.handle_config_import_preview()
                return
            if path == "/api/config/import/commit":
                self.handle_config_import_commit()
                return
            if path == "/api/config/import/rollback":
                self.handle_config_import_rollback()
                return
            if path == "/api/windows/elevation-broker/install":
                self.handle_elevation_broker_install()
                return
            if path == "/api/windows/elevation-broker/unlock":
                self.handle_elevation_broker_unlock()
                return
            if path == "/api/windows/elevation-broker/lock":
                self.handle_elevation_broker_lock()
                return
            if path == "/api/console/open":
                self.handle_console_open()
                return
            if path == "/api/console/restart":
                self.discard_body()
                self.handle_console_restart()
                return
            if path == "/api/console/stop":
                self.discard_body()
                self.handle_console_stop()
                return
            if path == "/api/apps":
                self.handle_app_create()
                return
            if path == "/api/apps/reorder":
                self.handle_apps_reorder()
                return
            m = APP_ROUTE_RE.match(path)
            if m:
                app_id, action = m.group(1), m.group(2)
                if action == "start":
                    self.handle_app_start(app_id)
                    return
                if action == "stop":
                    self.handle_app_stop(app_id)
                    return
                if action == "restart":
                    self.handle_app_restart(app_id)
                    return
                if action == "diagnose":
                    self.discard_body()
                    self.handle_app_diagnose(app_id)
                    return
                if action == "attach":
                    self.handle_app_attach(app_id)
                    return
                if action == "keep-alive":
                    self.handle_app_keep_alive(app_id)
                    return
                if action == "scheduled-enabled":
                    self.handle_scheduled_task_enabled(app_id)
                    return
                if action == "scheduled-history":
                    self.handle_scheduled_task_history(app_id)
                    return
                if action == "icon":
                    self.handle_icon_upload(app_id)
                    return
                if action == "favicon":
                    self.discard_body()
                    self.handle_fetch_favicon(app_id)
                    return
            self.send_err(404, "接口不存在")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            self._handle_request_error("POST", e)

    def do_DELETE(self):
        try:
            path = urllib.parse.urlparse(self.path).path
            m = APP_ROUTE_RE.match(path)
            if not m:
                if not self.authorize_request(mutating=True):
                    return
                self.send_err(404, "接口不存在")
                return
            app_id, action = m.group(1), m.group(2)
            content_kind = (
                "json"
                if action is None and runtime_context().PLATFORM.name == "windows" else None
            )
            if not self.authorize_request(
                    mutating=True, content_kind=content_kind):
                return
            if action is None:
                self.handle_app_delete(app_id)
                return
            if action == "icon":
                self.handle_icon_delete(app_id)
                return
            self.send_err(404, "接口不存在")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            self._handle_request_error("DELETE", e)

    def do_OPTIONS(self):
        # No CORS endpoint exists. An explicit denial is clearer than the
        # BaseHTTPRequestHandler HTML 501 response and never grants ACAO.
        self._deny_request(403, "控制台不接受跨域预检请求")
