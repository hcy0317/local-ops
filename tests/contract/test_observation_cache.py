"""Expiry, ownership and invalidation tests for display-only observations."""

import threading
import unittest
from unittest import mock

import server
from localops.observation_cache import ObservationCache
from localops.platform.contracts import ProcessSnapshot, ScanStatus
from localops.platform.fake import FakePlatform


class ObservationCacheTests(unittest.TestCase):
    def test_ttl_is_measured_from_completion_and_never_extends_on_a_hit(self):
        cache = ObservationCache(15)
        owner = object()
        first = ProcessSnapshot(ScanStatus.OK)
        second = ProcessSnapshot(ScanStatus.OK)
        now = 0

        def load(previous):
            nonlocal now
            if previous is None:
                now += 5
                return first
            self.assertIs(previous, first)
            return second

        with mock.patch("localops.observation_cache.time.monotonic", lambda: now):
            self.assertIs(cache.read(owner, load, 1, load), first)
            now = 19
            self.assertIs(cache.read(owner, load, 1, load), first)
            now = 20
            self.assertIs(cache.read(owner, load, 1, load), second)

    def test_changing_key_source_or_owner_does_not_reuse_a_snapshot(self):
        cache = ObservationCache(15, capacity=2)
        read = mock.Mock(side_effect=lambda previous: object())
        owner = FakePlatform()
        replacement = FakePlatform()
        first = cache.read(owner, owner.process_parents, 0, read)
        self.assertIs(cache.read(owner, owner.process_parents, 0, read), first)
        cache.read(owner, owner.process_parents, 1, read)
        cache.read(owner, owner.process_parents, 2, read)
        self.assertIsNot(cache.read(owner, owner.process_parents, 0, read), first)
        cache.read(replacement, replacement.process_parents, 0, read)
        cache.read(replacement, replacement.process_snapshot, 0, read)
        self.assertEqual(read.call_args_list, [mock.call(None)] * 6)

    def test_invalidation_during_io_does_not_block_or_repopulate_cache(self):
        cache = ObservationCache(15)
        other = ObservationCache(15)
        started, resume = threading.Event(), threading.Event()
        owner = object()

        def load(_previous):
            started.set()
            resume.wait(3)
            return "stale"

        other.read(owner, load, 1, lambda _: "other")
        worker = threading.Thread(target=cache.read, args=(owner, load, 1, load))
        worker.start()
        try:
            self.assertTrue(started.wait(2))
            cache.clear()
            self.assertEqual(cache.read(owner, load, 1, lambda _: "fresh"), "fresh")
        finally:
            resume.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(cache.read(owner, load, 1, self.fail), "fresh")
        self.assertEqual(other.read(owner, load, 1, self.fail), "other")

    def test_failed_process_reads_retry_instead_of_becoming_an_empty_success(self):
        cache = ObservationCache(15, cache_if=lambda item: item.status is not ScanStatus.FAILED)
        read = mock.Mock(side_effect=[
            ProcessSnapshot(ScanStatus.FAILED), ProcessSnapshot(ScanStatus.OK)])
        for status in (ScanStatus.FAILED, ScanStatus.OK, ScanStatus.OK):
            self.assertIs(cache.read(self, read, 1, read).status, status)
        self.assertEqual(read.call_count, 2)

    def test_state_cache_is_scoped_to_config_identity_and_console_port(self):
        configs = [mock.Mock(), mock.Mock()]
        cache = {"mono": 0.0, "state": None, "epoch": 0}
        with mock.patch.object(server, "_state_cache", cache), \
                mock.patch.object(server, "build_state", side_effect=lambda *_: {}) as build:
            first = server.get_state_snapshot(configs[0], 9600)
            second = server.get_state_snapshot(configs[1], 9600)
            self.assertIsNot(second, first)
            self.assertIs(server.get_state_snapshot(configs[1], 9600), second)
            self.assertIsNot(server.get_state_snapshot(configs[1], 9601), second)
            self.assertEqual(build.call_count, 3)

    def test_log_lookups_only_read_the_requested_card_and_detect_deletion(self):
        handler = server.Handler.__new__(server.Handler)
        handler.server = mock.Mock()
        handler.send_json = mock.Mock()
        handler.send_err = mock.Mock()
        cfg = handler.server.cfg
        cfg.snapshot.side_effect = AssertionError("full config copied")
        app = dict(server.Config.APP_DEFAULT, id="deadbeef")
        cfg.app_snapshot.side_effect = [app, None]
        with mock.patch.object(server, "read_app_log_payload", return_value={"text": "ok"}) as read:
            handler.handle_logs(app["id"], "tail=32")
            handler.handle_logs(app["id"], "tail=32")
        read.assert_called_once_with(app, 32)
        handler.send_json.assert_called_once_with({"text": "ok"})
        handler.send_err.assert_called_once_with(404, "应用不存在")
        self.assertEqual(cfg.app_snapshot.call_args_list, [mock.call(app["id"])] * 2)
