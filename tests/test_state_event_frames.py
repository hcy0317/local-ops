import io
import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPMessage
from unittest import mock

import server
from localops import state_events


class StateEventFrameTests(unittest.TestCase):
    def decode(self, frame):
        event_id, event, data, end, trailing = frame.decode("utf-8").split("\n")
        self.assertEqual((end, trailing), ("", ""))
        self.assertTrue(data.startswith("data: "))
        payload = json.loads(data.removeprefix("data: "))
        self.assertEqual(event_id, f'id: {payload["version"]}')
        self.assertEqual(event, "event: state")
        return payload

    def setUp(self):
        broadcaster = state_events.StateBroadcaster()
        binding = mock.patch.object(server, "STATE_BROADCASTER", broadcaster)
        binding.start()
        self.addCleanup(binding.stop)
        self.addCleanup(broadcaster.close)
        cfg = mock.Mock()
        cfg.snapshot.return_value = {"apps": []}
        cfg.app_snapshots.return_value = []
        cfg.health_info.return_value = {"writable": True}
        self.console = server.ConsoleServer((server.HOST, 0), server.Handler, cfg, 0)
        self.addCleanup(self.console.server_close)
        self.supervisor = server.KeepAliveSupervisor(self.console)
        self.console.keep_alive_supervisor = self.supervisor
        self.state = {
            "elevationBroker": {"unlocked": True},
            "apps": [{
                "id": "deadbeef", "name": "测试程序\r\n\"\\数据", "elevated": True,
                "controlAvailable": True, "keepAliveRequiresElevation": True,
            }],
        }

    def handler(self, elevated=None):
        handler = server.Handler.__new__(server.Handler)
        handler.server = self.console
        handler.control_auth_kind = "cli" if elevated is None else "browser"
        handler.control_session_id = None
        if elevated is not None:
            session = self.console.consume_browser_bootstrap(
                self.console.issue_browser_bootstrap())
            self.console.set_browser_session_elevated(session, elevated)
            handler.control_session_id = session
        return handler

    def test_fingerprint_tracks_status_changes_and_removal_without_configuration_copy(self):
        initial = self.console.keep_alive_fingerprint()
        self.supervisor._set_status("deadbeef", state="watching")
        watching = self.console.keep_alive_fingerprint()
        self.assertNotEqual(initial, watching)
        self.supervisor._set_status("deadbeef", state="watching")
        self.assertEqual(watching, self.console.keep_alive_fingerprint())
        self.console.cfg.snapshot.assert_not_called()
        self.supervisor.run_once()
        self.assertNotEqual(watching, self.console.keep_alive_fingerprint())

    def test_concurrent_streams_encode_once_per_authorization_and_keep_get_parity(self):
        handlers = [self.handler(elevated) for elevated in (True, False, None) * 4]
        barrier = threading.Barrier(len(handlers))

        def render(handler):
            barrier.wait(5)
            return handler._state_event_frame(7, self.state)

        with mock.patch.object(
                state_events, "encode_state_event",
                wraps=state_events.encode_state_event) as encode:
            with ThreadPoolExecutor(max_workers=len(handlers)) as pool:
                frames = list(pool.map(render, handlers))
            self.assertEqual(encode.call_count, 2)
        for index, (handler, frame) in enumerate(zip(handlers, frames)):
            payload = self.decode(frame)
            self.assertEqual(payload["version"], 7)
            state = payload["state"]
            self.assertEqual(state, handler._project_state_authorization(self.state))
            self.assertEqual(state["elevationBroker"]["sessionAuthorized"], index % 3 == 0)
            self.assertEqual(state["apps"][0]["controlAvailable"], index % 3 == 0)
            self.assertEqual(state["apps"][0]["keepAliveAuthorized"], index % 3 == 0)
        self.assertNotIn("sessionAuthorized", self.state["elevationBroker"])
        self.assertNotIn("keepAliveStatus", self.state["apps"][0])

    def test_same_version_refreshes_supervisor_and_authorization(self):
        handler = self.handler(True)

        def row():
            return self.decode(handler._state_event_frame(1, self.state))["state"]["apps"][0]

        self.supervisor._set_status("deadbeef", state="watching")
        self.assertTrue(row()["controlAvailable"])
        self.assertEqual(row()["keepAliveStatus"]["state"], "watching")
        self.console.set_browser_session_elevated(handler.control_session_id, False)
        self.assertFalse(row()["controlAvailable"])
        replacement = server.KeepAliveSupervisor(self.console)
        replacement._set_status("deadbeef", state="starting")
        self.console.keep_alive_supervisor = replacement
        self.assertEqual(row()["keepAliveStatus"]["state"], "starting")
        replacement._set_status("deadbeef", state="blocked")
        self.assertEqual(row()["keepAliveStatus"]["state"], "blocked")
        self.console.keep_alive_supervisor = None
        self.assertEqual(row()["keepAliveStatus"]["state"], "disabled")

    def test_late_frame_cannot_replace_a_newer_cached_version(self):
        handler = self.handler()
        earlier = {"apps": [], "message": "old"}
        current = handler._state_event_frame(8, self.state)
        old = self.decode(handler._state_event_frame(7, earlier))
        self.assertEqual(old["version"], 7)
        self.assertEqual(old["state"]["message"], "old")
        self.assertIs(current, handler._state_event_frame(8, self.state))
        rebound = self.decode(handler._state_event_frame(8, earlier))
        self.assertEqual(rebound["state"]["message"], "old")

    def test_revocation_during_encoding_cannot_send_cached_authorization(self):
        handler = self.handler(True)
        encode = state_events.encode_state_event

        def revoke(version, projected):
            self.console.clear_elevated_browser_sessions()
            self.supervisor._set_status("deadbeef", state="backoff")
            return encode(version, projected)

        with mock.patch.object(state_events, "encode_state_event", revoke):
            frame = handler._state_event_frame(3, self.state)
        row = self.decode(frame)["state"]["apps"][0]
        self.assertFalse(row["controlAvailable"])
        self.assertEqual(row["keepAliveStatus"]["state"], "backoff")

    def test_revocation_during_reprojection_cannot_restore_control(self):
        handler = self.handler(True)
        status = self.supervisor.status
        reads = 0

        def changing_status(app_id):
            nonlocal reads
            reads += 1
            if reads == 1:
                # Invalidate the first projection without revoking this session yet.
                self.supervisor._set_status(app_id, state="watching")
            elif reads == 2:
                # Lock after the retry has already sampled its authorization.
                self.console.clear_elevated_browser_sessions()
            return status(app_id)

        with mock.patch.object(self.supervisor, "status", changing_status):
            frame = handler._state_event_frame(4, self.state)

        self.assertGreaterEqual(reads, 2)
        state = self.decode(frame)["state"]
        self.assertFalse(state["elevationBroker"]["sessionAuthorized"])
        row = state["apps"][0]
        self.assertFalse(row["elevationBroker"]["sessionAuthorized"])
        self.assertFalse(row["controlAvailable"])
        self.assertFalse(row["keepAliveAuthorized"])

    def _send_one_event(self, handler, item):
        handler.wfile = io.BytesIO()
        handler.send_response = handler.send_header = handler.end_headers = mock.Mock()
        stream = mock.Mock()
        stream.subscribe.return_value = mock.Mock(visible=False, closed=False)
        stream.wait.side_effect = [item, BrokenPipeError()]
        with mock.patch.object(server, "STATE_BROADCASTER", stream):
            handler.handle_state_events("visible=0")
        stream.subscribe.return_value.close.assert_called_once()
        return handler.wfile.getvalue().removeprefix(b"retry: 3000\n\n")

    def test_last_session_check_also_revalidates_elevation_on_a_cache_hit(self):
        handler = self.handler(True)
        handler._state_event_frame(1, self.state)
        session = self.console._control_sessions[handler.control_session_id]
        prune = self.console._prune_control_sessions

        def lock_before_final_lookup(now):
            # The lock action completed before the stream got the session mutex.
            session["elevated"] = False
            prune(now)

        with mock.patch.object(self.console, "_prune_control_sessions", lock_before_final_lookup):
            frame = self._send_one_event(handler, (1, self.state))
        state = self.decode(frame)["state"]
        self.assertFalse(state["elevationBroker"]["sessionAuthorized"])
        self.assertFalse(state["apps"][0]["controlAvailable"])
        self.assertFalse(state["apps"][0]["keepAliveAuthorized"])

    def test_session_expiry_during_conservative_fallback_discards_the_frame(self):
        handler = self.handler(True)
        status = self.supervisor.status
        reads = 0

        def changing_status(app_id):
            nonlocal reads
            reads += 1
            if reads <= 2:
                self.supervisor._set_status(app_id, attempts=reads)
            else:
                with self.console._control_sessions_guard:
                    del self.console._control_sessions[handler.control_session_id]
            return status(app_id)

        with mock.patch.object(self.supervisor, "status", changing_status):
            self.assertEqual(self._send_one_event(handler, (1, self.state)), b"")
        self.assertEqual(reads, 3)

    def test_hidden_heartbeats_check_expiry_but_never_extend_a_session(self):
        handler = self.handler(False)
        session = self.console._control_sessions[handler.control_session_id]
        session["lastSeen"] = last_seen = time.monotonic() - 100
        self.assertEqual(self._send_one_event(handler, None), b"event: heartbeat\ndata: {}\n\n")
        self.assertEqual(session["lastSeen"], last_seen)
        session["lastSeen"] -= server.CONTROL_SESSION_IDLE_SEC
        self.assertEqual(self._send_one_event(handler, None), b"")

    def test_background_eventsource_reconnects_do_not_renew_idle_session(self):
        handler = self.handler(True)
        session_id = handler.control_session_id
        session = self.console._control_sessions[session_id]
        last_seen = session["lastSeen"]
        handler.path = "/api/events?visible=0"
        handler.client_address = (server.HOST, 12345)
        handler.headers = HTTPMessage()
        handler.headers["Host"] = f"{server.HOST}:{self.console.console_port}"
        handler.headers["Cookie"] = f"console_session={session_id}"
        handler.handle_state_events = mock.Mock()
        handler.send_err = mock.Mock()
        expires = last_seen + server.CONTROL_SESSION_IDLE_SEC
        reconnect = server.STATE_STREAM_MAX_SEC + 3

        with mock.patch.object(server, "time") as clock:
            for now in (expires - reconnect - 1, expires - 1):
                clock.monotonic.return_value = now
                handler.do_GET()
                self.assertEqual(session["lastSeen"], last_seen)
            self.assertEqual(handler.handle_state_events.call_count, 2)
            handler.send_err.assert_not_called()
            clock.monotonic.return_value = expires + reconnect - 1
            handler.do_GET()

        self.assertEqual(handler.handle_state_events.call_count, 2)
        handler.send_err.assert_called_once()
        self.assertEqual(handler.send_err.call_args.args[0], 403)
        self.assertNotIn(session_id, self.console._control_sessions)

    def test_background_stream_checks_expiry_after_wait_without_extending_session(self):
        handler = self.handler(True)
        handler.wfile = io.BytesIO()
        handler.send_response = handler.send_header = handler.end_headers = mock.Mock()
        session = self.console._control_sessions[handler.control_session_id]
        session["lastSeen"] = last_seen = time.monotonic() - 100
        subscription = mock.Mock(visible=False, closed=False)
        stream = mock.Mock()
        stream.subscribe.return_value = subscription

        def wait(*args, **kwargs):
            self.assertEqual(session["lastSeen"], last_seen)
            session["lastSeen"] = time.monotonic() - server.CONTROL_SESSION_IDLE_SEC - 1
            return 1, self.state

        stream.wait.side_effect = wait
        with mock.patch.object(server, "STATE_BROADCASTER", stream):
            handler.handle_state_events("visible=0")
        self.assertEqual(handler.wfile.getvalue(), b"retry: 3000\n\n")
        subscription.close.assert_called_once()

    def test_valid_stream_only_renews_visible_sessions(self):
        for visible in (False, True):
            with self.subTest(visible=visible):
                handler = self.handler(False)
                handler.wfile = io.BytesIO()
                handler.send_response = handler.send_header = handler.end_headers = mock.Mock()
                session = self.console._control_sessions[handler.control_session_id]
                session["lastSeen"] = last_seen = time.monotonic() - 100
                stream = mock.Mock()
                stream.subscribe.return_value = mock.Mock(visible=visible, closed=False)
                stream.wait.side_effect = [(1, self.state), BrokenPipeError()]
                with mock.patch.object(server, "STATE_BROADCASTER", stream):
                    handler.handle_state_events(f"visible={int(visible)}")
                self.assertEqual(session["lastSeen"] > last_seen, visible)
                body = handler.wfile.getvalue().removeprefix(b"retry: 3000\n\n")
                self.assertEqual(self.decode(body)["version"], 1)
