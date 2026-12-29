"""Display metadata must neither grant ownership nor hide known listeners."""

import os
import unittest
from unittest import mock

import server
from localops.platform.contracts import (
    CwdSnapshot,
    ListenerSnapshot,
    PlatformIssue,
    Principal,
    ProcessSnapshot,
    ScanStatus,
)
from localops.platform.fake import FakePlatform


class ProcessIsolationTests(unittest.TestCase):
    def setUp(self):
        server.clear_platform_snapshot_caches()
        self.addCleanup(server.clear_platform_snapshot_caches)
        self.mine = server.SELF_PID + 123
        self.other = self.mine + 1
        self.process = {
            "uid": 501, "comm": "node", "args": "node demo.js",
            "cpu": 0.1, "mem": 1, "etime": 23,
        }
        self.fake = FakePlatform(
            name="macos",
            listeners=ListenerSnapshot(ScanStatus.OK, {
                (self.mine, 8100): {"::1"}, (self.other, 8400): {"127.0.0.1"},
            }),
            processes=ProcessSnapshot(ScanStatus.OK, {self.mine: self.process}),
            cwds=CwdSnapshot(ScanStatus.OK, {
                self.mine: os.getcwd(), self.other: "hidden", server.SELF_PID: "console",
            }),
        )
        self.enterContext(mock.patch.object(server, "PLATFORM", self.fake))
        self.enterContext(mock.patch.object(server, "SELF_PRINCIPAL", Principal("user", 501)))
        self.enterContext(mock.patch.object(server, "SELF_UID", 501))
        self.app = dict(server.Config.APP_DEFAULT, id="aabbccdd", command="echo ok",
                        cwd=os.getcwd(), port=8400)

    def test_only_owned_non_console_processes_have_public_details(self):
        self.fake.listeners.listeners[server.SELF_PID, 9600] = {"127.0.0.1"}
        self.fake.processes.processes[server.SELF_PID] = self.process
        apps = [self.app, dict(self.app, id="11111111", port=9600)]
        for platform in ("macos", "windows"):
            with self.subTest(platform=platform):
                self.fake.name = platform
                self.fake.calls.clear()
                if platform == "macos":
                    self.fake.processes.processes[self.other] = dict(
                        self.process, uid=502, args="private arguments")
                else:
                    # The Windows display reader omits foreign or inaccessible PIDs.
                    self.process.update(owner="user", uid=None)
                    self.fake.processes.processes.pop(self.other, None)
                state = server.build_state({"apps": apps}, 9600)
                self.assertEqual([row["pid"] for row in state["services"]], [self.mine])
                self.assertEqual([pids for name, pids in self.fake.calls if name == "process_cwds"],
                                 [{self.mine}])
                for app, pid in zip(state["apps"], [self.other, server.SELF_PID], strict=True):
                    self.assertTrue(app["portOccupied"])
                    self.assertEqual(app["portOccupiedPid"], pid)
                    self.assertEqual(app["portOwner"], {
                        "pid": pid, "openHost": "127.0.0.1", "name": "?", "cmd": "",
                        "cwd": None, "project": None, "uid": None, "currentUser": False,
                        "uptimeSec": None, "appId": None, "appName": None,
                    })

    def test_app_only_observation_skips_unverified_directories(self):
        self.fake.processes.processes[self.other] = dict(
            self.process, owner="other", uid=501)
        app, = server.build_apps({"apps": [self.app]}, self.fake.listeners.listeners)
        self.assertEqual(app["portOccupiedPid"], self.other)
        self.assertFalse(app["portOwner"]["currentUser"])
        self.assertIsNone(app["portOwner"]["cwd"])
        self.assertEqual(self.fake.calls, [("process_snapshot", ({self.other}, True))])

    def test_cwd_failure_preserves_token_ownership_but_prevents_legacy_claims(self):
        marker = self.mine + 2
        self.fake.groups = ProcessSnapshot(ScanStatus.OK, {
            marker: {"members": [marker, self.mine]},
        })
        self.fake.processes.processes.update({
            marker: dict(self.process, args="shell console-run:valid-marker"),
            self.other: dict(self.process),
        })
        self.fake.cwds = CwdSnapshot(
            ScanStatus.FAILED, {self.mine: os.getcwd(), self.other: os.getcwd()},
            (PlatformIssue("process_cwds", "read_error", "unavailable"),))
        managed = dict(self.app, id="aaaaaaaa", port=8100, runToken="valid-marker",
                       lastPgid=marker, lastPid=marker)
        attached = dict(self.app, attached=True, lastPid=self.other)
        state = server.build_state({"apps": [managed, attached]}, 9600)
        self.assertEqual([r.get("code") for r in state["degradedReasons"]], ["read_error"])
        self.assertEqual([s["appId"] for s in state["services"]], [managed["id"], None])
        self.assertEqual([s["cwd"] for s in state["services"]], [None, None])
        live, unverified = state["apps"]
        self.assertTrue(live["running"] and live["listening"])
        self.assertFalse(unverified["running"] or unverified["legacyManaged"])
        self.assertEqual(unverified["portOccupiedPid"], self.other)
        self.assertTrue(unverified["portOwner"]["currentUser"])
        self.assertIsNone(unverified["portOwner"]["cwd"])
        self.assertIsNone(unverified["portOwner"]["appId"])

    def test_origin_failure_leaves_service_and_port_diagnostics_intact(self):
        self.fake.parents = ProcessSnapshot(
            ScanStatus.FAILED,
            issues=(PlatformIssue("process_parents", "no_parents", "unavailable"),))
        state = server.build_state({"apps": [dict(self.app, port=8100)]}, 9600)
        self.assertTrue(state["degraded"])
        self.assertEqual([r.get("code") for r in state["degradedReasons"]], ["no_parents"])
        service, = state["services"]
        self.assertIsNone(service["origin"])
        self.assertEqual(service["cwd"], os.getcwd())
        self.assertEqual(state["apps"][0]["portOwner"]["pid"], self.mine)

    def test_metadata_failures_without_issue_details_still_degrade(self):
        self.fake.cwds = CwdSnapshot(ScanStatus.FAILED)
        self.fake.process_parents = mock.Mock(side_effect=OSError("unavailable"))
        state = server.build_state({"apps": [self.app]}, 9600)
        self.assertTrue(state["degraded"])
        self.assertEqual({r["component"] for r in state["degradedReasons"]},
                         {"process_cwds", "process_parents"})
        self.assertEqual([row["pid"] for row in state["services"]], [self.mine])
        self.assertTrue(state["apps"][0]["portOccupied"])
