import secrets
import urllib.parse
from http.cookies import SimpleCookie

from localops.runtime_context import runtime_context
from localops.settings import (
    BROWSER_BOOTSTRAP_TTL_SEC, CONTROL_SESSION_IDLE_SEC, LOG, MAX_ICON_BYTES,
    MAX_JSON_BYTES, TAILSCALE_LOGIN_RE, TAILSCALE_PROXY_AUTH_HEADER,
    TAILSCALE_USER_LOGIN_HEADER,
)


class SessionStore:
    def _prune_control_sessions(self, now):
        self._browser_bootstraps = {
            token: expires for token, expires in self._browser_bootstraps.items()
            if expires > now
        }
        self._control_sessions = {
            token: session for token, session in self._control_sessions.items()
            if now - float(session.get("lastSeen") or 0) <= CONTROL_SESSION_IDLE_SEC
        }

    def issue_browser_bootstrap(self):
        now = runtime_context().time.monotonic()
        with self._control_sessions_guard:
            self._prune_control_sessions(now)
            while len(self._browser_bootstraps) >= 8:
                oldest = min(
                    self._browser_bootstraps,
                    key=self._browser_bootstraps.__getitem__,
                )
                self._browser_bootstraps.pop(oldest, None)
            token = secrets.token_urlsafe(32)
            self._browser_bootstraps[token] = now + BROWSER_BOOTSTRAP_TTL_SEC
            return token

    def consume_browser_bootstrap(self, token):
        if not isinstance(token, str):
            return None
        now = runtime_context().time.monotonic()
        with self._control_sessions_guard:
            self._prune_control_sessions(now)
            expires = self._browser_bootstraps.pop(token, None)
            if expires is None or expires <= now:
                return None
            session_id = secrets.token_urlsafe(32)
            self._control_sessions[session_id] = {
                "lastSeen": now,
                "elevated": False,
            }
            return session_id

    def authenticate_browser_session(self, session_id, *, refresh=True):
        access = self.browser_session_access(session_id, refresh=refresh)
        return session_id if access is not None else None

    def browser_session_access(self, session_id, *, refresh):
        """Check validity and elevation under one lock. None means expired or absent."""
        if not isinstance(session_id, str):
            return None
        with self._control_sessions_guard:
            now = runtime_context().time.monotonic()
            self._prune_control_sessions(now)
            session = self._control_sessions.get(session_id)
            if session is None:
                return None
            if refresh:
                session["lastSeen"] = now
            return bool(session.get("elevated"))

    def issue_tailscale_browser_session(self, login):
        if (not isinstance(login, str) or len(login) > 320
                or not TAILSCALE_LOGIN_RE.fullmatch(login)):
            return None
        now = runtime_context().time.monotonic()
        with self._control_sessions_guard:
            self._prune_control_sessions(now)
            session_id = secrets.token_urlsafe(32)
            self._control_sessions[session_id] = {
                "lastSeen": now,
                "elevated": False,
                "source": "tailscale-serve",
                "login": login,
            }
            return session_id

    def browser_session_elevated(self, session_id):
        with self._control_sessions_guard:
            session = self._control_sessions.get(session_id)
            return bool(session and session.get("elevated"))

    def set_browser_session_elevated(self, session_id, value):
        with self._control_sessions_guard:
            session = self._control_sessions.get(session_id)
            if session is None:
                return False
            session["elevated"] = bool(value)
            session["lastSeen"] = runtime_context().time.monotonic()
            return True

    def clear_elevated_browser_sessions(self):
        with self._control_sessions_guard:
            for session in self._control_sessions.values():
                session["elevated"] = False


class RequestAuth:
    def _require_capability(self, name, message):
        if getattr(runtime_context().PLATFORM.capabilities, name, False):
            return True
        self.send_err(409, message, "CAPABILITY_DISABLED")
        return False

    def _require_browser_session(self, elevated=False):
        if self.control_auth_kind != "browser" or not self.control_session_id:
            self.send_err(
                403, "此操作必须从已验证的总控台页面执行",
                "BROWSER_SESSION_REQUIRED",
            )
            return False
        if (elevated and not self.server.browser_session_elevated(
                self.control_session_id)):
            self.send_err(
                403, "当前页面尚未解锁管理员程序控制",
                "ELEVATION_SESSION_REQUIRED",
            )
            return False
        return True

    def _parsed_request_host(self):
        """Return (hostname, port) only for the exact local console origin."""
        raw = (self.headers.get("Host") or "").strip()
        if not raw or any(ch in raw for ch in "\r\n,@/"):
            return None
        try:
            parsed = urllib.parse.urlsplit("http://" + raw)
            hostname = (parsed.hostname or "").lower()
            port = parsed.port
        except (ValueError, UnicodeError):
            return None
        if hostname in ("127.0.0.1", "localhost", "::1"):
            if port != self.server.console_port:
                return None
            return hostname, port, "http", "loopback"
        if (hostname.endswith(".ts.net") and port in (None, 443)
                and self._tailscale_proxy_identity() is not None):
            return hostname, 443, "https", "tailscale"
        return None

    def _tailscale_proxy_identity(self):
        try:
            authorizations = self.headers.get_all(
                TAILSCALE_PROXY_AUTH_HEADER
            ) or []
            logins = self.headers.get_all(TAILSCALE_USER_LOGIN_HEADER) or []
            expected = self.server.tailscale_proxy_token
            if (len(authorizations) != 1 or len(logins) != 1
                    or not isinstance(expected, str)):
                return None
            value = authorizations[0].strip()
            prefix = "Bearer "
            if (not value.startswith(prefix) or not secrets.compare_digest(
                    value[len(prefix):], expected)):
                return None
            login = logins[0].strip()
            if len(login) > 320 or not TAILSCALE_LOGIN_RE.fullmatch(login):
                return None
            return login
        except (AttributeError, TypeError, ValueError):
            return None

    def _request_host_allowed(self):
        if self._parsed_request_host() is None:
            return False
        try:
            return self.client_address[0] in ("127.0.0.1", "::1")
        except (AttributeError, IndexError):
            return False

    def _same_origin(self, origin, host):
        try:
            parsed = urllib.parse.urlsplit(origin)
            port = parsed.port or (80 if parsed.scheme == "http" else 443)
            return (parsed.scheme == host[2]
                    and (parsed.hostname or "").lower() == host[0]
                    and port == host[1]
                    and not parsed.username and not parsed.password
                    and not parsed.path and not parsed.query and not parsed.fragment)
        except (ValueError, UnicodeError):
            return False

    def _has_control_cookie(self, *, refresh=True):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie") or "")
            morsel = cookie.get("console_session")
            return self.server.authenticate_browser_session(
                morsel.value if morsel else None, refresh=refresh)
        except (KeyError, TypeError, ValueError):
            return None

    def _has_cli_bearer(self):
        value = (self.headers.get("Authorization") or "").strip()
        prefix = "Bearer "
        return bool(
            value.startswith(prefix)
            and secrets.compare_digest(value[len(prefix):], self.server.cli_token)
        )

    def _deny_request(self, status, message):
        # Do not consume attacker-controlled bodies. Closing after the bounded
        # JSON error prevents keep-alive request smuggling via leftover bytes.
        self.close_connection = True
        self.send_err(status, message)
        return False

    def _handle_request_error(self, method, exc):
        """请求处理异常统一入口：细节只进日志，响应不回内部信息。"""
        LOG.exception("%s %s 处理失败", method, self.path)
        try:
            self.send_err(500, "服务器错误")
        except Exception:
            pass

    def authorize_request(self, mutating=False, content_kind=None,
                          require_auth=False, allow_unauthenticated=False,
                          refresh_session=True):
        """Enforce the loopback browser trust boundary.

        Browser writes require exact same-origin metadata plus the HttpOnly
        session cookie issued by this process. Local CLI control requires the
        private per-process bearer credential; loopback location and JSON/image
        Content-Type alone never authorize a control request.
        """
        host = self._parsed_request_host()
        if host is None or not self._request_host_allowed():
            return self._deny_request(421, "请求 Host 不是当前本地控制台")
        if not mutating and not require_auth:
            return True

        site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        origin = (self.headers.get("Origin") or "").strip()
        if site and site not in ("same-origin", "none"):
            return self._deny_request(403, "拒绝跨站控制请求")
        if origin and not self._same_origin(origin, host):
            return self._deny_request(403, "请求 Origin 不是当前控制台")
        self.control_session_id = self._has_control_cookie(refresh=refresh_session)
        self.control_auth_kind = (
            "browser" if self.control_session_id else
            "cli" if self._has_cli_bearer() else None
        )
        if (self.control_auth_kind is None and not mutating
                and urllib.parse.urlparse(self.path).path == "/api/state"
                and host[3] == "tailscale"):
            self.control_session_id = self.server.issue_tailscale_browser_session(
                self._tailscale_proxy_identity()
            )
            if self.control_session_id:
                self.control_auth_kind = "browser"
                self._pending_session_cookie = self.control_session_id
        if not allow_unauthenticated and self.control_auth_kind is None:
            return self._deny_request(403, "控制会话已失效，请重新打开总控台")

        if self.headers.get("Transfer-Encoding"):
            return self._deny_request(400, "不支持 Transfer-Encoding 请求体")

        media_type = (self.headers.get("Content-Type") or "").split(";", 1)[0]
        media_type = media_type.strip().lower()
        if content_kind == "json" and media_type != "application/json":
            return self._deny_request(415, "接口仅接受 application/json")
        if content_kind == "image" and media_type not in (
                "image/png", "image/jpeg", "image/webp",
                "application/octet-stream"):
            return self._deny_request(415, "图标接口仅接受 PNG/JPEG/WebP 原始数据")
        if content_kind:
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1:
                return self._deny_request(400, "请求必须包含唯一的 Content-Length")
            try:
                length = int(lengths[0])
            except ValueError:
                return self._deny_request(400, "非法的 Content-Length")
            limit = MAX_ICON_BYTES if content_kind == "image" else MAX_JSON_BYTES
            if length < 0 or length > limit:
                return self._deny_request(413, "请求体过大")
        return True

    def handle_session_bootstrap(self):
        data = self._read_json_request()
        if data is None:
            return
        if set(data) != {"token"} or not isinstance(data.get("token"), str):
            self.send_err(400, "会话引导请求无效", "SESSION_BOOTSTRAP_INVALID")
            return
        session_id = self.server.consume_browser_bootstrap(data["token"])
        if session_id is None:
            self.send_err(403, "会话引导已失效，请重新打开总控台",
                          "SESSION_BOOTSTRAP_INVALID")
            return
        self.control_session_id = session_id
        self.control_auth_kind = "browser"
        self.send_json({"ok": True}, session_cookie=session_id)
