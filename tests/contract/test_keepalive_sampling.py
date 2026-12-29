"""Batch only positive, per-tick macOS liveness observations."""

import copy
import os
import threading
import unittest
from collections import Counter
from types import SimpleNamespace
from unittest import mock

import server
from localops.platform.contracts import (
    ListenerSnapshot,
    PlatformIssue,
    ProcessSnapshot,
    ScanStatus,
)
from localops.platform.fake import FakePlatform


class KeepAliveSamplingTests(unittest.TestCase):
    def setUp(self):
        self.platform = FakePlatform(name="macos")
        self.enterContext(mock.patch.object(server, "PLATFORM", self.platform))
        self.apps = {}
        self.now = 0
        self.writable = True
        self.lock = threading.Lock()
        self.cfg = SimpleNamespace(
            app_snapshots=lambda select: [copy.deepcopy(app) for app in self.apps.values()
                                          if select(app)],
            app_snapshot=lambda key: copy.deepcopy(self.apps.get(key)),
            health_info=lambda: {"writable": self.writable},
        )
        self.console = SimpleNamespace(
            cfg=self.cfg,
            try_app_operation=lambda key: self.lock if self.lock.acquire(False) else None,
        )
        self.supervisor = server.KeepAliveSupervisor(self.console, clock=lambda: self.now)
        self.supervisor._start_app = mock.Mock(return_value={"ok": True})
        self.platform.process_groups = mock.Mock(wraps=self.platform.process_groups)

    def add(self, i, *, attached=False):
        pid, port = 2_000_000 + i, 14000 + i
        app = dict(server.Config.APP_DEFAULT, id=f"{i:08x}", cwd=os.getcwd(),
                   keepAlive=True, desiredRunning=True, port=port,
                   attached=attached, lastPid=pid, lastPgid=None if attached else pid,
                   runToken=None if attached else f"token-{i:06d}")
        self.apps[app["id"]] = app
        self.platform.processes.processes[pid] = {
            "owner": server.SELF_PRINCIPAL.identifier,
            "args": "node demo" if attached else "shell console-run:" + app["runToken"],
        }
        if attached:
            self.platform.listeners.listeners[pid, port] = {"127.0.0.1"}
            self.platform.cwds.cwds[pid] = app["cwd"]
        else:
            self.platform.groups.processes[pid] = {"members": [pid]}
        return app

    def test_one_batch_when_due_and_no_native_calls_between_ticks(self):
        for i in range(30):
            self.add(i, attached=bool(i % 2))
        for tick in (0, 1):
            self.now = tick
            self.platform.calls.clear()
            self.platform.process_groups.reset_mock()
            self.assertTrue(self.supervisor.run_once())
            self.assertTrue(self.supervisor.run_once())
            self.platform.process_groups.assert_called_once_with()
            self.assertEqual(Counter(name for name, _ in self.platform.calls), {
                "scan_listeners": 1, "process_snapshot": 1, "process_cwds": 1})
            self.assertIn(("process_snapshot", (set(self.platform.processes.processes), True)),
                          self.platform.calls)
            self.assertIn(("process_cwds", set(self.platform.cwds.cwds)), self.platform.calls)
            for key in self.apps:
                self.assertEqual(self.supervisor.status(key)["state"], "watching")
        self.supervisor._start_app.assert_not_called()

    def test_miss_or_error_only_rechecks_under_lock_and_never_authorizes_launch(self):
        first, second = self.add(1), self.add(2)
        saved = self.platform.processes
        for tick, speculative in enumerate((
                ProcessSnapshot(ScanStatus.OK, {first["lastPid"]: saved.processes[first["lastPid"]]}),
                ProcessSnapshot(ScanStatus.FAILED, issues=(PlatformIssue("ps", "busy", "busy"),)))):
            self.now = tick
            reads = []

            def read(pids, *, with_owner, reads=reads, speculative=speculative):
                reads.append((pids, self.lock.locked()))
                return saved if self.lock.locked() else speculative

            with mock.patch.object(self.platform, "process_snapshot", side_effect=read):
                self.supervisor.run_once()
            self.assertEqual(reads[0], ({first["lastPid"], second["lastPid"]}, False))
            self.assertIn(({second["lastPid"]}, True), reads[1:])
            self.assertTrue(all(locked for _, locked in reads[1:]))
            self.supervisor._start_app.assert_not_called()

    def test_paused_and_replaced_cards_cannot_consume_earlier_running_evidence(self):
        first, other = self.add(1), self.add(2)
        original = self.console.try_app_operation

        def change(key):
            if key == first["id"]:
                first["desiredRunning"] = False
                other["runToken"] = "changed"
            return original(key)

        self.console.try_app_operation = change
        with mock.patch.object(self.supervisor, "_observe", return_value=("unknown", "changed")) as read:
            self.supervisor.run_once()
        read.assert_called_once_with(other)
        self.assertEqual(self.supervisor.status(other["id"])["state"], "blocked")
        self.supervisor._start_app.assert_not_called()

    def test_attached_double_miss_and_reset_still_require_fresh_listener_evidence(self):
        self.add(1, attached=True)
        app = self.add(2, attached=True)
        for tick, present in enumerate((False, True, False, False)):
            self.now = tick
            key = app["lastPid"], app["port"]
            if present:
                self.platform.listeners.listeners[key] = {"::1"}
            else:
                self.platform.listeners.listeners.pop(key, None)
            self.supervisor.run_once()
            if tick < 3:
                self.supervisor._start_app.assert_not_called()
        self.supervisor._start_app.assert_called_once_with(app, lease=None)

    def test_read_only_and_conflicting_resources_do_not_trigger_batch_reads(self):
        self.add(1, attached=True)
        self.add(2, attached=True)["port"] = 14001
        self.supervisor.run_once()
        self.assertEqual(self.supervisor.status("00000002")["state"], "conflict")
        self.writable = False
        self.add(3)
        self.add(4)
        self.supervisor.run_once()
        self.assertFalse(self.platform.calls)
        self.platform.process_groups.assert_not_called()
        self.supervisor._start_app.assert_not_called()

    def test_partial_group_or_command_read_is_not_evidence_of_exit(self):
        for i in (1, 2):
            self.add(i)["port"] = None
        issue = PlatformIssue("process_args", "denied", "unavailable")
        for tick, component in enumerate(("processes", "groups")):
            self.now = tick
            with mock.patch.object(self.platform, component,
                                   ProcessSnapshot(ScanStatus.PARTIAL, {}, (issue,))):
                self.supervisor.run_once()
            self.supervisor._start_app.assert_not_called()
            for key in self.apps:
                self.assertEqual(self.supervisor.status(key)["state"], "blocked")

    def test_missing_listener_owner_is_never_a_trusted_attached_miss(self):
        self.platform.name = "windows"
        app = self.add(1, attached=True)
        self.platform.listeners = ListenerSnapshot(ScanStatus.PARTIAL, issues=(
            PlatformIssue("listeners", "owner_unavailable", "missing owner"),))
        for tick in (0, 1, 2):
            self.now = tick
            self.supervisor.run_once()
        self.supervisor._start_app.assert_not_called()
        self.assertEqual(self.supervisor.status(app["id"])["state"], "blocked")

    def test_stopped_observation_cannot_recover_a_replaced_app(self):
        app = self.add(1)

        def replace(_):
            app.update(command="new command", runToken="new-token")
            return "stopped", None

        with mock.patch.object(self.supervisor, "_observe", side_effect=replace):
            self.supervisor.run_once()
        self.supervisor._start_app.assert_not_called()

    def test_attached_misses_are_bound_to_the_observed_identity(self):
        app = self.add(1, attached=True)
        self.platform.listeners.listeners.clear()
        self.supervisor.run_once()
        app.update(port=15555, lastPid=3000001, cwd=os.path.dirname(os.getcwd()))
        self.now = 1
        self.supervisor.run_once()
        self.supervisor._start_app.assert_not_called()
        self.now = 2
        self.supervisor.run_once()
        self.supervisor._start_app.assert_called_once_with(app, lease=None)

    def test_grant_recovery_requires_an_explicit_empty_list_and_same_binding(self):
        self.platform.name = "windows"
        app = self.add(1)
        app.update(kind="program", elevated=True, commandSpec=server.direct_command_spec(
            r"C:\Tools\Program.exe"), cwd=r"C:\Tools")
        app["keepAliveGrant"] = {
            "kind": "elevatedProgram", "grantId": "first", "bindingDigest": "a" * 64,
            "configDigest": server.keep_alive_config_digest(app),
        }
        for tick, extra in enumerate(({}, {"processes": None}, {"processes": {}},
                                      {"ok": 1, "processes": []}, {"processes": []})):
            self.now = 2 * tick

            def observe(*args, tick=tick, extra=extra):
                if tick == 4:
                    app["keepAliveGrant"]["grantId"] = "replaced"
                return {"ok": True, "leaseId": "one-use", **extra}

            self.platform.keep_alive_grant_use = observe
            self.supervisor.run_once()
            self.supervisor._start_app.assert_not_called()
            self.assertNotIn("leaseId", self.supervisor.status(app["id"]))
