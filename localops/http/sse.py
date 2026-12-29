import functools
import urllib.parse

from localops.runtime_context import runtime_context
from localops.state_events import encode_state_event


class StateStream:
    def _state_session_authorized(self, state):
        return bool(
            self.control_auth_kind == "browser"
            and self.control_session_id
            and self.server.browser_session_elevated(self.control_session_id)
            and (state.get("elevationBroker") or {}).get("unlocked")
        )

    def _project_state_authorization(self, state):
        return self._project_state(
            state, self._state_session_authorized(state),
            self.server.keep_alive_supervisor,
        )

    @staticmethod
    def _project_state(state, session_authorized, supervisor):
        projected = dict(state)
        broker = dict(projected.get("elevationBroker") or {})
        broker["sessionAuthorized"] = session_authorized
        projected["elevationBroker"] = broker
        apps = []
        for app in projected.get("apps") or []:
            row = dict(app)
            row["keepAliveAuthorized"] = bool(
                not row.get("keepAliveRequiresElevation")
                or row.get("keepAlivePersistentAuthorization")
                or session_authorized
            )
            row["keepAliveStatus"] = (
                supervisor.status(row.get("id")) if supervisor is not None else {
                    "state": "disabled", "attempts": 0,
                    "nextRetryAt": None, "error": None,
                }
            )
            if not row.get("elevated"):
                apps.append(row)
                continue
            row_broker = dict(row.get("elevationBroker") or {})
            row_broker["sessionAuthorized"] = session_authorized
            row["elevationBroker"] = row_broker
            row["controlAvailable"] = bool(
                row.get("controlAvailable") and session_authorized
            )
            apps.append(row)
        projected["apps"] = apps
        return projected

    def _stream_session_access(self, visible):
        if self.control_auth_kind == "cli":
            return False
        if self.control_auth_kind != "browser":
            return None
        return self.server.browser_session_access(self.control_session_id, refresh=visible)

    def _state_event_frame(self, version, state, *, visible=False):
        """Return the frame, or None if the browser session is no longer valid."""
        authorized = self._state_session_authorized(state)
        for _ in range(2):
            supervisor = self.server.keep_alive_supervisor
            fingerprint = supervisor.status_revision() if supervisor is not None else None
            frame = self.server.state_event_frames.encode(
                version, state, fingerprint=fingerprint, authorized=authorized,
                project=functools.partial(self._project_state, state, authorized, supervisor),
            )
            stable = fingerprint is self.server.keep_alive_fingerprint()
            # A lock can complete while even a cached frame is waiting. Check
            # expiry and elevation together after encoding, before socket I/O.
            elevated = self._stream_session_access(visible)
            if elevated is None:
                return None
            current = bool(elevated and (state.get("elevationBroker") or {}).get("unlocked"))
            if stable and authorized == current:
                return frame
            authorized = current
        # Even the retry raced a lock or a revision. Do not spin or send a
        # possibly revoked control flag. The next frame will recheck normally.
        frame = encode_state_event(version, self._project_state(
            state, False, self.server.keep_alive_supervisor))
        return frame if self._stream_session_access(visible) is not None else None

    @staticmethod
    def _stream_visible(query):
        params = urllib.parse.parse_qs(query or "")
        return (params.get("visible") or ["1"])[0] != "0"

    def handle_state_events(self, query):
        """状态变更长连接（SSE）：页面按事件刷新，不再按固定频率轮询。

        连接有明确生命期：到点主动结束，浏览器 EventSource 会自动重连并
        重新校验会话，一次授权不会换到永不过期的推送。
        """
        ctx = runtime_context()
        subscription = ctx.STATE_BROADCASTER.subscribe(
            visible=self._stream_visible(query), binding=self.server._state_binding,
        )
        try:
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_security_headers()
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            deadline = ctx.time.monotonic() + ctx.STATE_STREAM_MAX_SEC
            while ctx.time.monotonic() < deadline:
                item = ctx.STATE_BROADCASTER.wait(
                    subscription, timeout=ctx.STATE_HEARTBEAT_SEC
                )
                if subscription.closed:
                    break
                if item is None:
                    if self._stream_session_access(subscription.visible) is None:
                        break
                    frame = b"event: heartbeat\ndata: {}\n\n"
                else:
                    frame = self._state_event_frame(*item, visible=subscription.visible)
                if frame is None or subscription.closed:
                    break
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            subscription.close()
