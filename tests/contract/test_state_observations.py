"""Snapshot work should scale with the number of observations, not card pairs."""

import os
import subprocess
import unittest
from unittest import mock

import server
from localops import state_observations
from localops.platform.contracts import (
    CwdSnapshot,
    ElevationBrokerStatus,
    ListenerSnapshot,
    PlatformCapabilities,
    PlatformIssue,
    ProcessSnapshot,
    ScanStatus,
)
from localops.platform.fake import FakePlatform


class StateObservationTests(unittest.TestCase):
    def setUp(self):
        server.clear_platform_snapshot_caches()
        self.addCleanup(server.clear_platform_snapshot_caches)
        self.pid = server.SELF_PID + 123
        self.proc = {
            "owner": server.SELF_PRINCIPAL.identifier, "comm": "node",
            "args": "node demo.js", "cpu": 1, "mem": 2, "etime": 42,
        }
        self.fake = FakePlatform(
            name="windows",
            listeners=ListenerSnapshot(ScanStatus.OK, {
                (self.pid, 9000): {"::1"}, (self.pid, 9001): {"127.0.0.1"},
            }),
            processes=ProcessSnapshot(ScanStatus.OK, {self.pid: self.proc}),
            cwds=CwdSnapshot(ScanStatus.OK, {self.pid: os.getcwd()}),
        )
        self.app = dict(server.Config.APP_DEFAULT, id="aabbccdd",
                        command="echo ok", port=9000, cwd=os.getcwd())
        patcher = mock.patch.object(server, "PLATFORM", self.fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def build(self):
        self.fake.calls.clear()
        state = server.build_state({"apps": [self.app]}, 9600)
        self.assertFalse(state["degraded"], state["degradedReasons"])
        return state["services"], state["apps"][0]

    def test_one_listener_read_shared_across_views_but_never_across_builds(self):
        for seconds in (42, 137):
            self.proc["etime"] = seconds
            services, app = self.build()
            self.assertEqual([s["uptimeSec"] for s in services], [seconds, seconds])
            self.assertEqual(app["portOwner"]["uptimeSec"], seconds)
            self.assertEqual(app["portOwner"]["openHost"], "localhost")
            self.assertEqual([s["openHost"] for s in services], ["localhost", "127.0.0.1"])
            self.assertFalse(app["running"])
            self.assertEqual([args for name, args in self.fake.calls if name == "process_snapshot"],
                             [({self.pid}, True)])
            self.assertEqual([args for name, args in self.fake.calls if name == "process_cwds"],
                             [{self.pid}])

    def test_group_marker_and_listener_are_checked_in_one_owner_filtered_batch(self):
        self.fake.name = "macos"
        marker_pid = self.pid + 1
        marker = dict(self.proc, args="shell console-run:verified-token")
        self.fake.processes.processes[marker_pid] = marker
        self.fake.groups = ProcessSnapshot(ScanStatus.OK, {
            marker_pid: {"members": [marker_pid, self.pid]}
        })
        self.app.update(lastPgid=marker_pid, lastPid=marker_pid, runToken="verified-token")
        for valid in (True, False):
            marker["owner"] = server.SELF_PRINCIPAL.identifier if valid else "someone-else"
            services, app = self.build()
            self.assertEqual(app["running"], valid)
            self.assertEqual(app["ports"], [9000, 9001] if valid else [])
            self.assertEqual([s["appId"] for s in services],
                             [self.app["id"] if valid else None] * 2)
            self.assertEqual([args for name, args in self.fake.calls if name == "process_snapshot"],
                             [({self.pid, marker_pid}, True)])

    def test_duplicate_attached_claims_are_unowned_in_both_views(self):
        self.fake.name = "macos"
        self.app.update(attached=True, lastPid=self.pid + 50)
        other = dict(self.app, id="eeeeffff")
        state = server.build_state({"apps": [self.app, other]}, 9600)
        self.assertTrue(all(s["appId"] is None for s in state["services"]))
        self.assertEqual(len(state["apps"]), 2)
        for app in state["apps"]:
            self.assertFalse(app["running"])
            self.assertIsNone(app["portOwner"]["appId"])
        services, app = self.build()
        self.assertTrue(app["legacyManaged"])
        self.assertTrue(all(s["appId"] == app["id"] for s in services))

    def test_owner_lookup_failure_does_not_reuse_old_details(self):
        self.build()
        self.fake.processes = ProcessSnapshot(
            ScanStatus.FAILED, issues=(PlatformIssue("processes", "denied", "denied"),))
        with self.assertLogs(server.LOG, "ERROR"):
            state = server.build_state({"apps": [self.app]}, 9600)
        self.assertTrue(state["degraded"])
        self.assertFalse(state["services"])
        self.assertFalse(state["apps"][0]["running"])
        self.assertIsNone(state["apps"][0]["portOwner"])
        self.assertIn("denied", {r.get("code") for r in state["degradedReasons"]})

    def test_verified_job_members_supply_ownership_without_port_inference(self):
        status = {
            "status": "running", "verified": True, "members": (self.pid,), "running": True,
            "controlAvailable": True, "deleteAvailable": True, "issue": None,
        }
        with mock.patch.object(server, "inspect_windows_runtime", return_value=status) as inspect:
            services, app = self.build()
            inspect.assert_called_once()
            self.assertEqual([s["appId"] for s in services], [self.app["id"]] * 2)
            self.assertEqual(app["ports"], [9000, 9001])
        services, app = self.build()
        self.assertTrue(all(s["appId"] is None for s in services))
        self.assertFalse(app["running"])
        self.assertTrue(app["portOccupied"])

    def test_empty_snapshots_do_not_query_processes_or_cwds(self):
        self.fake.listeners = ListenerSnapshot(ScanStatus.OK)
        self.build()
        self.assertFalse({name for name, _ in self.fake.calls} & {
            "process_snapshot", "process_cwds", "process_parents",
        })

    def test_malformed_card_port_cannot_hide_unrelated_services(self):
        for bad in ([1234], {"bad": 1}):
            with self.subTest(port=bad):
                invalid = dict(self.app, id="0000bad0", port=bad)
                state = server.build_state({"apps": [invalid, self.app]}, 9600)
                self.assertEqual([s["port"] for s in state["services"]], [9000, 9001])
                self.assertEqual(state["apps"][1]["portOccupiedPid"], self.pid)

    def test_windows_display_lookup_is_separate_from_control_evidence(self):
        self.fake.display_processes = mock.Mock(return_value=self.fake.processes)
        services, app = self.build()
        self.fake.display_processes.assert_called_once_with({self.pid})
        self.assertEqual(services[0]["pid"], app["portOccupiedPid"])
        self.assertFalse(any(name == "process_snapshot" for name, _ in self.fake.calls))
        server.ps_snapshot({self.pid})
        self.assertIn(("process_snapshot", ({self.pid}, True)), self.fake.calls)
        self.fake.display_processes.assert_called_once()


class ProgramObservationTests(unittest.TestCase):
    def setUp(self):
        server.clear_platform_snapshot_caches()
        self.addCleanup(server.clear_platform_snapshot_caches)
        self.platform = FakePlatform(
            name="windows",
            capabilities=PlatformCapabilities(
                manage_elevation_broker=True, launch_elevated=True),
            elevation_status=ElevationBrokerStatus(
                installed=True, verified=True, running=True, unlocked=True, stop_supported=True),
        )
        self.enterContext(mock.patch.object(server, "PLATFORM", self.platform))
        self.path = r"C:\Demo\Tool.exe"
        self.app = dict(server.Config.APP_DEFAULT, id="deadbeef", kind="program",
                        elevated=True, commandSpec=server.direct_command_spec(self.path))
        self.info = {"owner": server.SELF_PRINCIPAL.identifier, "comm": self.path, "createTime": 31.0}
        self.platform.processes = ProcessSnapshot(ScanStatus.OK, {301: self.info})
        self.fast = self.platform.processes_matching_executables = mock.Mock(
            return_value=ProcessSnapshot(ScanStatus.OK, {302: self.info}))

    def test_only_fully_seen_argument_free_favorites_use_the_fast_refresh(self):
        def read():
            return server.build_state({"apps": [self.app]}, 9600)["apps"][0]["observedPids"]

        with mock.patch("localops.observation_cache.time.monotonic", return_value=10) as now:
            self.assertEqual(read(), [301])
            self.assertEqual(read(), [301])
            self.fast.assert_not_called()
            now.return_value = 26
            self.assertEqual(read(), [302])
            self.fast.assert_called_once_with(["Tool.exe"])
            self.fast.return_value = ProcessSnapshot(ScanStatus.OK)
            now.return_value = 42
            self.assertEqual(read(), [])
            now.return_value = 58
            self.assertEqual(read(), [301])
            self.assertEqual(self.fast.call_count, 2)
            self.app["commandSpec"] = server.direct_command_spec(self.path, ["--dev"])
            self.platform.processes = ProcessSnapshot(ScanStatus.OK, {
                500: dict(self.info, args=self.path + " --dev")})
            self.assertEqual(read(), [500])
            now.return_value = 74
            self.assertEqual(read(), [500])
            self.assertEqual(self.fast.call_count, 2)

    def test_cold_programs_share_watch_query_but_not_watch_results_or_broker_rows(self):
        def watch(pid):
            return ProcessSnapshot(ScanStatus.OK, {
                pid: dict(self.info, args="worker --dev", cpu=1, mem=2, etime=3),
            })

        grouped = self.platform.processes_matching_groups = mock.Mock(
            return_value=(watch(700), self.platform.processes))
        self.platform.elevated_processes = watch(303)
        self.platform.processes = watch(701)
        cfg = {"apps": [self.app], "watchedKeywords": ["  worker ", "WORKER", "--dev"]}
        with mock.patch("localops.observation_cache.time.monotonic", return_value=2) as now:
            for tick, pid in ((2, 700), (3, 701), (18, 700)):
                now.return_value = tick
                state = server.build_state(cfg, 9600)
                self.assertFalse(state["degraded"])
                self.assertEqual(state["apps"][0]["observedPids"], [301, 303])
                self.assertEqual([p["pid"] for p in state["watched"]], [pid])
                self.assertEqual(state["watched"][0]["keywords"], ["worker", "--dev"])
        self.fast.assert_not_called()
        self.assertEqual(grouped.call_args_list, [mock.call(["worker", "--dev"], ["Tool.exe"])] * 2)
        self.assertEqual([args for name, args in self.platform.calls
                          if name == "processes_matching_keywords"], [("worker", "--dev")])

    def test_grouped_scan_preserves_each_domains_failure(self):
        watch = ProcessSnapshot(ScanStatus.OK, {
            401: dict(self.info, args="worker --dev", cpu=1, mem=2, etime=3)})
        failed = ProcessSnapshot(ScanStatus.FAILED, issues=(
            PlatformIssue("processes", "busy", "unavailable"),))
        cfg = {"apps": [self.app], "watchedKeywords": ["worker"]}
        self.platform.processes_matching_groups = mock.Mock(
            side_effect=[(watch, failed), (failed, self.platform.processes)])
        with self.assertLogs(server.LOG, "ERROR"):
            first = server.build_state(cfg, 9600)
            second = server.build_state(cfg, 9600)
        self.assertEqual([p["pid"] for p in first["watched"]], [401])
        self.assertEqual(first["apps"][0]["lifecycleStatus"], "unknown")
        self.assertEqual(second["watched"], [])
        self.assertEqual(second["apps"][0]["observedPids"], [301])
        self.assertTrue(first["degraded"] and second["degraded"])

    def test_failed_broker_lookup_does_not_overwrite_other_favorites(self):
        other = dict(self.app, id="5555aaaa",
                     commandSpec=server.direct_command_spec(r"C:\Other\Other.exe"))
        for failure in (OSError("busy"), ProcessSnapshot(ScanStatus.FAILED)):
            with self.subTest(failure=failure):
                server.clear_platform_snapshot_caches()
                self.platform.observe_elevated = mock.Mock(side_effect=[
                    failure, ProcessSnapshot(ScanStatus.OK, {
                        555: dict(self.info, comm=r"C:\Other\Other.exe"),
                    })])
                state = server.build_state({"apps": [self.app, other]}, 9600)
                bad, good = state["apps"]
                self.assertTrue(state["degraded"])
                self.assertEqual(bad["lifecycleStatus"], "unknown")
                self.assertFalse(bad["controlAvailable"])
                self.assertEqual(bad["observedProcesses"], [])
                self.assertEqual(good["observedPids"], [555])
                self.assertTrue(good["programStopAvailable"])
                self.platform.observe_elevated.side_effect = None
                self.platform.observe_elevated.return_value = ProcessSnapshot(ScanStatus.OK)
                recovered = server.build_state({"apps": [self.app, other]}, 9600)
                self.assertEqual(recovered["apps"][0]["observedPids"], [301])
                self.assertFalse(recovered["degraded"])

    def test_display_cache_cannot_authorize_a_stop_after_pid_reuse_or_query_failure(self):
        row = server.build_state({"apps": [self.app]}, 9600)["apps"][0]
        self.assertEqual(row["observedProcesses"], [{"pid": 301, "createTime": 31.0}])
        for snapshot, code in (
            (ProcessSnapshot(ScanStatus.OK, {301: dict(self.info, createTime=51.0)}),
             "PROGRAM_OBSERVATION_MISMATCH"),
            (ProcessSnapshot(ScanStatus.FAILED), "PROGRAM_STOP_UNVERIFIED"),
        ):
            self.platform.processes = snapshot
            result = server.stop_elevated_program_app(
                self.platform, self.app, row["observedProcesses"])
            self.assertEqual(result["code"], code)
            self.assertFalse(result["ok"])
        self.fast.assert_not_called()
        self.assertNotIn("stop_elevated", [name for name, _ in self.platform.calls])

    def test_display_index_keeps_all_same_name_candidates_and_skips_unrelated_exes(self):
        processes = {pid: dict(self.info, comm=rf"C:\Other\{pid}.exe") for pid in range(100)}
        processes.update({
            200: dict(self.info, comm=r"C:\DEMO\bin\tOOl.EXE"),
            201: dict(self.info, comm=r"C:\Other\tool.exe"),
            202: dict(self.info, comm=r"C:\Demo\Tool.exe", owner="someone-else"),
            203: dict(self.info, comm=r"C:\Demo\Tool.exe", createTime=None),
        })
        with mock.patch.object(state_observations, "_program_executable_matches",
                               wraps=state_observations._program_executable_matches) as matches:
            row, = server.build_apps({"apps": [self.app]}, {}, program_processes=processes)
        self.assertEqual(matches.call_count, 3)
        self.assertEqual(row["observedPids"], [200, 203])
        self.assertFalse(row["programIdentityVerified"])
        self.assertFalse(row["programStopAvailable"])

    def test_shared_executable_index_preserves_exact_quoted_tail_and_identity(self):
        profiles = [
            ["--profile", "项目 " + str(i), "--headless"] for i in range(60)
        ] + [["--headless"], [""], ['a"b', "a b\\"], ["--Dev"], [], ["--unknown"]]
        processes = {}
        for i, args in enumerate(profiles[:-1]):
            line = self.path + " " + subprocess.list2cmdline(args)
            processes[200 + i] = dict(self.info, args=line)
            processes[500 + i] = dict(self.info, args=line.upper() + "  ",
                                      comm=r"C:\DEMO\bin\Tool.exe")
        processes.update({
            800: dict(self.info, args=None),
            801: dict(self.info, args=self.path + " --Dev", owner="someone-else"),
            802: dict(self.info, args=self.path + " --Dev", comm=r"C:\Demo2\Tool.exe"),
            803: dict(self.info, args=self.path + " --dev-incorrect"),
            804: dict(self.info, args=self.path + " --dev", comm="relative.exe"),
        })
        index = state_observations.ProgramCandidates(processes)
        for i, args in enumerate(profiles):
            with self.subTest(args=args):
                spec = server.direct_command_spec(self.path, args)
                actual = state_observations.match_program(spec, index, server.process_owned_by_current)
                expected = state_observations.match_program(spec, processes, server.process_owned_by_current)
                self.assertEqual(actual, expected)
                if args and args != ["--headless"]:
                    pids = [pid for pid, _ in actual.observed]
                    self.assertEqual(pids, [] if args == ["--unknown"] else [200 + i, 500 + i])
        with mock.patch.object(state_observations, "_program_executable_matches",
                               wraps=state_observations._program_executable_matches) as matches:
            for args in profiles[:60]:
                spec = server.direct_command_spec(self.path, args)
                state_observations.match_program(spec, index, server.process_owned_by_current)
            self.assertEqual(matches.call_count, 120)

    def test_restricted_candidates_never_confer_control_on_a_partial_match(self):
        restricted = {"comm": "tool.EXE", "restricted": True, "owner": None}
        for processes, pids in (
                ({101: restricted}, [101]),
                ({101: restricted, 102: restricted}, []),
                ({101: restricted, 301: self.info}, [301])):
            with self.subTest(pids=pids):
                spec = self.app["commandSpec"]
                index = state_observations.ProgramCandidates(processes)
                actual = state_observations.match_program(spec, index, server.process_owned_by_current)
                self.assertEqual(actual, state_observations.match_program(
                    spec, processes, server.process_owned_by_current))
                self.assertEqual([pid for pid, _ in actual.observed], pids)
                self.assertFalse(actual.verified)
                row = server.elevated_program_app_row(self.app, self.platform.elevation_status, index)
                self.assertFalse(row["programStopAvailable"])
        self.platform.processes = ProcessSnapshot(ScanStatus.OK, {101: restricted, 301: self.info})
        with mock.patch.object(server, "elevated_program_app_row", side_effect=AssertionError):
            result = server.stop_elevated_program_app(
                self.platform, self.app, [{"pid": 301, "createTime": 31.0}])
        self.assertEqual(result["code"], "PROGRAM_STOP_UNVERIFIED")
        self.assertNotIn("stop_elevated", [name for name, _ in self.platform.calls])

    def test_malformed_or_nonfinite_identity_cannot_grant_stop(self):
        for value in (None, False, 0, -1, float("inf"), float("nan"), 10**400):
            with self.subTest(created=value):
                row = server.elevated_program_app_row(
                    self.app, self.platform.elevation_status, {301: dict(self.info, createTime=value)})
                self.assertFalse(row["programIdentityVerified"])
                self.assertEqual(row["observedProcesses"], [])
                self.assertIsNone(server.normalize_expected_processes([{"pid": 301, "createTime": value}]))
        for path in ("Tool.exe", r"\\share\install\Tool.exe", r"C:\Demo\bad.cmd"):
            with self.subTest(path=path):
                invalid = dict(self.app, commandSpec=server.direct_command_spec(path))
                result = server.stop_elevated_program_app(
                    self.platform, invalid, [{"pid": 301, "createTime": 31.0}])
                self.assertEqual(result["code"], "PROGRAM_STOP_UNVERIFIED")
        self.assertNotIn("processes_matching_keywords", [name for name, _ in self.platform.calls])
