"""Windows snapshot costs and identity checks, using only fake process rows."""

import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from localops.platform.contracts import ProcessSnapshot, ScanStatus

if sys.platform == "win32":
    import psutil

    from localops.platform import windows


def _process(pid, *, parent=1, current=True):
    process = mock.Mock(pid=pid)
    process.is_running.return_value = current
    process.ppid.return_value = parent
    row = {
        "pid": pid, "name": "example.exe", "exe": r"C:\Tools\example.exe",
        "cmdline": ["example.exe", "two words"], "cpu_times": None,
        "memory_percent": 1.5, "create_time": 1000.0, "ppid": parent,
    }
    process.as_dict.side_effect = lambda attrs, ad_value: {
        key: row[key] for key in attrs
    }
    return process


@unittest.skipUnless(sys.platform == "win32", "Windows-only adapter tests")
class WindowsProcessSamplingTests(unittest.TestCase):
    def setUp(self):
        self.platform = windows.WindowsPlatform(".", "server.py")
        self.sid = self.platform.current_principal().identifier

    def test_denied_session_uses_one_wts_snapshot_for_restricted_matches(self):
        table = {pid: (0, "example.exe") for pid in (10, 20, 30)}

        def session(pid):
            if pid == self.platform.self_pid:
                return 1
            raise PermissionError(5, "denied")

        with (
            mock.patch.object(windows.telemetry, "_process_table", return_value=table),
            mock.patch.object(windows.win32api, "OpenProcess", side_effect=PermissionError),
            mock.patch.object(windows.win32ts, "ProcessIdToSessionId", side_effect=session),
            mock.patch.object(windows.win32ts, "WTSEnumerateProcesses", return_value=[
                (1, 10, "example.exe", None), (2, 20, "example.exe", None),
            ]) as enumerate_processes,
            mock.patch.object(self.platform, "_process_owner_sid", side_effect=PermissionError),
            mock.patch.object(self.platform, "_wmi_keyword_rows") as wmi,
        ):
            snapshot = self.platform.processes_matching_keywords(["example.exe"])
        enumerate_processes.assert_called_once_with()
        wmi.assert_not_called()
        self.assertEqual(set(snapshot.processes), {10})
        self.assertTrue(snapshot.processes[10]["restricted"])
        self.assertEqual(snapshot.processes[10]["sessionId"], 1)

    def test_partial_com_import_does_not_bypass_native_scan(self):
        with (
            mock.patch.dict(sys.modules, {"win32com.client": SimpleNamespace()}),
            mock.patch.object(windows.telemetry, "_process_table", return_value={}) as table,
            mock.patch.object(windows.win32ts, "WTSEnumerateProcesses") as enumerate_processes,
        ):
            self.assertEqual(self.platform._query_process_keyword_rows(("example",)), [])
        table.assert_called_once_with(names=True)
        enumerate_processes.assert_not_called()

    def test_failed_session_snapshot_retries_via_wmi(self):
        with (
            mock.patch.object(windows.telemetry, "_process_table", return_value={10: (0, "example")}),
            mock.patch.object(windows.win32api, "OpenProcess", side_effect=PermissionError),
            mock.patch.object(windows.win32ts, "ProcessIdToSessionId", side_effect=PermissionError),
            mock.patch.object(windows.win32ts, "WTSEnumerateProcesses", side_effect=OSError),
            mock.patch.object(self.platform, "_wmi_keyword_rows", return_value=[]) as wmi,
        ):
            self.assertEqual(self.platform._query_process_keyword_rows(("example",)), [])
        wmi.assert_called_once_with(("example",))

    def test_process_details_use_one_fresh_parent_table_per_snapshot(self):
        processes = {pid: _process(pid) for pid in (10, 20, 30)}
        with mock.patch.object(psutil, "Process", side_effect=processes.__getitem__), \
                mock.patch.object(self.platform, "_process_owner_sid", return_value=self.sid), \
                mock.patch.object(psutil, "_ppid_map", create=True, side_effect=[
                    {10: 100, 20: 101, 30: 102}, {10: 103, 20: 104, 30: 105},
                ]) as read:
            first = self.platform.process_snapshot(set(processes))
            second = self.platform.process_snapshot(set(processes))
        self.assertEqual(read.call_count, 2)
        self.assertEqual(first.status, ScanStatus.OK)
        self.assertEqual([row["ppid"] for row in first.processes.values()], [100, 101, 102])
        self.assertEqual([row["ppid"] for row in second.processes.values()], [103, 104, 105])
        self.assertEqual(first.processes[10]["args"], 'example.exe "two words"')
        for process in processes.values():
            self.assertNotIn("ppid", process.as_dict.call_args.kwargs["attrs"])
            process.ppid.assert_not_called()

    def test_empty_and_foreign_process_scopes_do_not_enumerate_parents(self):
        process = _process(10)
        with mock.patch.object(psutil, "Process", return_value=process), \
                mock.patch.object(self.platform, "_process_owner_sid", return_value="other"), \
                mock.patch.object(psutil, "_ppid_map", create=True) as read:
            self.assertEqual(self.platform.process_snapshot({10}).processes, {})
            self.assertEqual(self.platform.process_snapshot(set()).processes, {})
            self.assertEqual(self.platform.process_parents(set()).processes, {})
        read.assert_not_called()
        process.as_dict.assert_not_called()

    def test_display_details_skip_parent_tables_and_keep_public_fields(self):
        process = _process(10)
        with mock.patch.object(psutil, "Process", return_value=process), \
                mock.patch.object(self.platform, "_process_owner_sid", return_value=self.sid), \
                mock.patch.object(psutil, "_ppid_map", create=True, return_value={10: 1}) as read, \
                mock.patch.object(windows.time, "time", return_value=1020.0):
            display = self.platform.display_processes({10})
            read.assert_not_called()
            process.ppid.assert_not_called()
            process.is_running.assert_called_once_with()
            complete = self.platform.process_snapshot({10})
        self.assertEqual(display.status, ScanStatus.OK)
        self.assertEqual(display.processes[10]["owner"], self.sid)
        self.assertEqual(display.processes[10]["etime"], 20)
        self.assertNotIn("ppid", display.processes[10])
        self.assertEqual({**display.processes[10], "ppid": 1}, complete.processes[10])
        read.assert_called_once_with()

    def test_display_details_recheck_ownership_and_lifetime_without_ppid(self):
        processes = {pid: _process(pid, current=pid != 20) for pid in (10, 20, 30, 40, 50)}
        processes[50].is_running.side_effect = psutil.NoSuchProcess(50)

        def owner(pid):
            if pid == 30:
                raise psutil.AccessDenied(pid)
            return "other" if pid == 40 else self.sid

        with mock.patch.object(psutil, "Process", side_effect=processes.__getitem__), \
                mock.patch.object(self.platform, "_process_owner_sid", side_effect=owner), \
                mock.patch.object(psutil, "_ppid_map", create=True) as read:
            snapshot = self.platform.display_processes(set(processes))
        read.assert_not_called()
        self.assertEqual(set(snapshot.processes), {10})
        self.assertEqual(snapshot.status, ScanStatus.PARTIAL)
        self.assertEqual(snapshot.issues[0].code, "access_denied")
        self.assertFalse(snapshot.issues[0].degrades)
        for pid in (30, 40):
            processes[pid].as_dict.assert_not_called()
        for process in processes.values():
            process.ppid.assert_not_called()

    def test_scoped_details_skip_vanished_reused_and_protected_pids(self):
        processes = {pid: _process(pid, current=pid != 20) for pid in (10, 20, 30, 40)}

        def owner(pid):
            if pid == 40:
                raise psutil.AccessDenied(pid)
            return self.sid

        with mock.patch.object(psutil, "Process", side_effect=processes.__getitem__), \
                mock.patch.object(self.platform, "_process_owner_sid", side_effect=owner), \
                mock.patch.object(psutil, "_ppid_map", create=True,
                                  return_value={10: 1, 20: 1, 40: 1}):
            snapshot = self.platform.process_snapshot(set(processes))
        self.assertEqual(set(snapshot.processes), {10})
        self.assertEqual(snapshot.status, ScanStatus.PARTIAL)
        self.assertEqual(snapshot.issues[0].code, "access_denied")
        self.assertFalse(snapshot.issues[0].degrades)
        processes[40].as_dict.assert_not_called()

    def test_scoped_parents_follow_shared_ancestors_and_stop_at_cycles_and_races(self):
        table = {10: 30, 20: 30, 30: 40, 40: 30, 50: 1, 60: 1, 70: 90, 90: 1}

        def process(pid):
            if pid == 50:
                raise psutil.NoSuchProcess(pid)
            if pid == 60:
                raise psutil.AccessDenied(pid)
            return _process(pid, current=pid != 70)

        with mock.patch.object(psutil, "Process", side_effect=process), \
                mock.patch.object(psutil, "_ppid_map", create=True, return_value=table) as read:
            snapshot = self.platform.process_parents({10, 20, 50, 60, 70})
        read.assert_called_once_with()
        self.assertEqual(snapshot.status, ScanStatus.PARTIAL)
        self.assertEqual(snapshot.issues[0].code, "access_denied")
        self.assertEqual(snapshot.processes, {
            pid: {"ppid": table[pid], "args": ""} for pid in (10, 20, 30, 40)
        })

    def test_full_parent_scan_keeps_only_live_candidates_from_this_scan(self):
        candidates = [_process(10), _process(20, current=False), _process(30)]
        with mock.patch.object(psutil, "process_iter", return_value=candidates), \
                mock.patch.object(psutil, "_ppid_map", create=True,
                                  return_value={10: 17, 20: 17, 40: 17}) as read:
            snapshot = self.platform.process_parents()
        read.assert_called_once_with()
        self.assertEqual(snapshot.status, ScanStatus.OK)
        self.assertEqual(snapshot.processes, {10: {"ppid": 17, "args": ""}})

    def test_unavailable_batch_api_falls_back_to_public_ppid(self):
        for provider in (
                None, mock.Mock(side_effect=OSError("unavailable")),
                mock.Mock(side_effect=TypeError("incompatible signature")),
        ):
            with self.subTest(provider=provider):
                process = _process(10, parent=1)
                with mock.patch.object(psutil, "Process", return_value=process), \
                        mock.patch.object(psutil, "_ppid_map", create=True, new=provider):
                    snapshot = self.platform.process_snapshot({10}, with_owner=False)
                    parents = self.platform.process_parents({10})
                self.assertEqual(snapshot.processes[10]["ppid"], 1)
                self.assertEqual(parents.processes[10]["ppid"], 1)
                self.assertEqual(process.ppid.call_count, 2)

    def test_keyword_rows_reuse_wmi_parent_and_still_check_pid_reuse(self):
        locator = mock.Mock()
        query = locator.ConnectServer.return_value.ExecQuery
        query.return_value = [
            SimpleNamespace(ProcessId=pid, Name="example.exe", SessionId=1,
                            CommandLine="example.exe -flag", ParentProcessId=123)
            for pid in (10, 20)
        ]
        query.return_value.append(SimpleNamespace(
            ProcessId=30, Name="example.exe", SessionId=1, CommandLine="example.exe -flag",
        ))
        restricted_parent = mock.Mock(
            ProcessId=40, Name="example.exe", SessionId=1, CommandLine="example.exe -flag",
        )
        type(restricted_parent).ParentProcessId = mock.PropertyMock(
            side_effect=windows.pythoncom.com_error(-1, "access denied", None, None),
        )
        query.return_value.append(restricted_parent)
        processes = {pid: _process(pid, current=pid != 20) for pid in (10, 20, 30, 40)}
        with mock.patch.object(windows.win32com.client, "Dispatch", return_value=locator), \
                mock.patch.object(windows.win32ts, "ProcessIdToSessionId", return_value=1), \
                mock.patch.object(self.platform, "_process_owner_sid", return_value=self.sid), \
                mock.patch.object(psutil, "Process", side_effect=processes.__getitem__), \
                mock.patch.object(psutil, "_ppid_map", create=True) as read:
            snapshot = self.platform.processes_matching_keywords(["-flag"])
        self.assertIn("ParentProcessId", query.call_args.args[0])
        read.assert_not_called()
        self.assertEqual(snapshot.status, ScanStatus.OK)
        self.assertEqual(set(snapshot.processes), {10, 30, 40})
        self.assertEqual(snapshot.processes[10]["ppid"], 123)
        self.assertEqual(snapshot.processes[30]["ppid"], 0)
        self.assertEqual(snapshot.processes[40]["ppid"], 0)
        self.assertEqual(snapshot.processes[10]["args"], "example.exe -flag")
        self.assertFalse(snapshot.processes[10]["restricted"])
        for process in processes.values():
            self.assertNotIn("ppid", process.as_dict.call_args.kwargs["attrs"])
            process.ppid.assert_not_called()


@unittest.skipUnless(sys.platform == "win32", "Windows-only adapter tests")
class WindowsGroupedSamplingTests(unittest.TestCase):
    def setUp(self):
        self.platform = windows.WindowsPlatform(".", "server.py")
        self.sid = self.platform.current_principal().identifier
        self.query = self.enterContext(mock.patch.object(
            self.platform, "_query_process_keyword_rows", return_value=[]))
        self.owner = self.enterContext(mock.patch.object(
            self.platform, "_process_owner_sid", return_value=self.sid))
        self.process = self.enterContext(mock.patch.object(
            psutil, "Process", side_effect=_process))
        self.enterContext(mock.patch.object(
            windows.win32ts, "ProcessIdToSessionId", return_value=1))
        self.enterContext(mock.patch.object(windows.time, "time", return_value=1020.0))

    @staticmethod
    def row(pid, name="other.exe", command="", session=1):
        return {"pid": pid, "name": name, "command_line": command, "session_id": session, "ppid": 123}

    def test_union_filters_raw_wmi_names_and_commands_before_reading_each_pid_once(self):
        self.query.return_value = [
            self.row(10, command="other.exe --WATCH"),  # psutil reports example.exe
            self.row(20, "EXAMPLE.EXE"),
            self.row(30, command="other.exe --watch --ref example.exe"),
            self.row(40, command="irrelevant"),
        ]
        watched, programs = self.platform.processes_matching_groups(
            [" --watch ", "--watch", ""], ["example.exe", "example.exe"])
        self.query.assert_called_once_with(("--watch", "example.exe"))
        self.assertEqual(self.owner.call_args_list, [mock.call(pid) for pid in (10, 20, 30)])
        self.assertEqual(self.process.call_count, 3)
        self.assertEqual(set(watched.processes), {10, 30})
        self.assertEqual(set(programs.processes), {20, 30})
        self.assertEqual(watched, self.platform.processes_matching_keywords(["--watch"]))
        self.assertEqual(programs, self.platform.processes_matching_keywords(["example.exe"]))
        self.assertIsNot(watched.processes[30], programs.processes[30])

    def test_unreadable_and_foreign_rows_keep_each_groups_visibility_independent(self):
        self.query.return_value = [
            self.row(10, command="--watch"),
            self.row(20, "example.exe"), self.row(30, "example.exe", session=2),
            self.row(40, "example.exe"), self.row(50, "example.exe", session=2),
            self.row(60, "example.exe"), self.row(70, "example.exe"),
        ]

        def owner(pid):
            if pid in (20, 30):
                raise psutil.AccessDenied(pid)
            if pid == 60:
                raise psutil.NoSuchProcess(pid)
            return "other" if pid in (40, 50) else self.sid

        self.owner.side_effect = owner
        self.process.side_effect = lambda pid: _process(pid, current=pid != 70)
        watched, programs = self.platform.processes_matching_groups(["--watch"], ["example.exe"])
        self.assertEqual(watched.status, ScanStatus.OK)
        self.assertEqual(set(watched.processes), {10})
        self.assertEqual(programs.status, ScanStatus.PARTIAL)
        self.assertEqual(programs.issues[0].code, "access_denied")
        self.assertFalse(programs.issues[0].degrades)
        self.assertEqual(set(programs.processes), {20, 40})
        self.assertTrue(all(row["restricted"] for row in programs.processes.values()))
        self.assertIsNone(programs.processes[20]["createTime"])
        self.assertEqual(programs.processes[20]["comm"], "example.exe")

    def test_invalid_process_detail_fails_only_the_matching_group(self):
        self.query.return_value = [self.row(10, command="--watch"), self.row(20, "example.exe")]
        self.process.side_effect = [ValueError("invalid detail"), _process(20)]
        watched, programs = self.platform.processes_matching_groups(["--watch"], ["example.exe"])
        self.assertEqual(watched.status, ScanStatus.FAILED)
        self.assertEqual(watched.issues[0].code, "snapshot_error")
        self.assertEqual(programs.status, ScanStatus.OK)
        self.assertEqual(set(programs.processes), {20})

    def test_failed_combined_wql_retries_separately_without_masking_failures(self):
        self.query.side_effect = [
            windows.pythoncom.com_error(-1, "query too complex", None, None),
            [self.row(10, command="--watch")], OSError("provider failed"),
        ]
        watched, programs = self.platform.processes_matching_groups(["--watch"], ["example.exe"])
        self.assertEqual(self.query.call_args_list, [
            mock.call(("--watch", "example.exe")), mock.call(("--watch",)),
            mock.call(("example.exe",)),
        ])
        self.assertEqual(watched.status, ScanStatus.OK)
        self.assertEqual(set(watched.processes), {10})
        self.assertEqual(programs.status, ScanStatus.FAILED)
        self.assertEqual(programs.issues[0].code, "wmi_query_failed")

    def test_empty_groups_skip_wmi_and_duplicate_terms_share_one_query(self):
        empty = ProcessSnapshot(ScanStatus.OK)
        self.assertEqual(self.platform.processes_matching_groups([], [" "]), (empty, empty))
        self.query.assert_not_called()
        self.query.return_value = [self.row(10, "example.exe")]
        watched, programs = self.platform.processes_matching_groups([], ["example.exe"])
        self.assertEqual(watched, empty)
        self.assertEqual(set(programs.processes), {10})
        self.query.assert_called_once_with(("example.exe",))
        self.query.reset_mock()
        watched, programs = self.platform.processes_matching_groups(
            ["example.exe"], ["example.exe"])
        self.assertEqual(watched, programs)
        self.query.assert_called_once_with(("example.exe",))


@unittest.skipUnless(sys.platform == "win32", "Windows-only adapter tests")
class WindowsExecutableSamplingTests(unittest.TestCase):
    def setUp(self):
        self.platform = windows.WindowsPlatform(".", "server.py")
        self.platform.self_pid = 99
        self.names = ["Example.exe"]
        self.rows = [
            (0, 0, "", None), (1, 99, "observer.exe", None),
            (1, 10, "EXAMPLE.exe", None), (1, 20, "example.exe", None),
            (1, 30, "other.exe", None),
        ]
        self.processes = {
            pid: {
                "comm": r"C:\Tools\Example.exe",
                "owner": self.platform.current_principal().identifier,
                "createTime": 100.0 * pid,
            }
            for pid in (10, 20)
        }
        self.enumerate = self.enterContext(mock.patch.object(
            windows.win32ts, "WTSEnumerateProcesses", return_value=self.rows,
        ))
        self.pids = self.enterContext(mock.patch.object(
            psutil, "pids", return_value=[row[1] for row in self.rows],
        ))
        self.session = self.enterContext(mock.patch.object(
            windows.win32ts, "ProcessIdToSessionId", return_value=1,
        ))
        self.details = self.enterContext(mock.patch.object(
            self.platform, "display_processes",
            return_value=ProcessSnapshot(ScanStatus.OK, self.processes),
        ))
        self.enterContext(mock.patch.object(
            self.platform, "process_snapshot", side_effect=AssertionError("unexpected parent scan"),
        ))
        self.fallback = self.enterContext(mock.patch.object(
            self.platform, "processes_matching_keywords",
            return_value=ProcessSnapshot(ScanStatus.FAILED),
        ))

    def assert_fallback(self):
        self.fallback.reset_mock()
        result = self.platform.processes_matching_executables(self.names)
        self.fallback.assert_called_once_with(self.names)
        self.assertIs(result, self.fallback.return_value)

    def test_all_same_name_instances_are_verified_together(self):
        result = self.platform.processes_matching_executables(self.names)
        self.enumerate.assert_called_once_with()
        self.details.assert_called_once_with({10, 20})
        self.fallback.assert_not_called()
        self.assertEqual(result.status, ScanStatus.OK)
        self.assertEqual(set(result.processes), {10, 20})
        for pid, info in result.processes.items():
            self.assertEqual(info, {
                **self.processes[pid], "sessionId": 1, "restricted": False,
            })
            self.assertNotIn("restricted", self.processes[pid])

    def test_multiple_favorites_share_the_display_read(self):
        self.names.append("other.exe")
        self.processes[30] = {**self.processes[10], "comm": r"C:\Tools\Other.exe"}
        result = self.platform.processes_matching_executables(self.names)
        self.details.assert_called_once_with({10, 20, 30})
        self.fallback.assert_not_called()
        self.assertEqual(set(result.processes), {10, 20, 30})

    def test_ambiguous_or_incomplete_process_names_fall_back_to_wmi(self):
        for rows in (
                [], self.rows[:-1], self.rows + [self.rows[2]],
                self.rows[:2] + self.rows[4:],
                [*self.rows[:-1], (1, 30, "EXAMPL~1.EXE", None)],
                [*self.rows[:-1], (1, 30, None, None)],
                [*self.rows[:-1], (2, 30, "example.exe", None)],
        ):
            with self.subTest(rows=rows):
                self.enumerate.return_value = rows
                self.assert_fallback()
        self.enumerate.return_value = self.rows
        self.names.append("missing.exe")
        self.assert_fallback()
        self.names.pop()
        self.pids.return_value = []
        self.assert_fallback()
        self.details.assert_not_called()

    def test_exited_unrelated_pid_does_not_force_wmi(self):
        self.pids.side_effect = [[0, 10, 20, 30, 99, 100], [0, 10, 20, 30, 99]]
        result = self.platform.processes_matching_executables(self.names)
        self.assertEqual(set(result.processes), {10, 20})
        self.fallback.assert_not_called()

    def test_foreign_hidden_changed_or_partial_evidence_always_uses_wmi(self):
        for changes in (
                {"owner": "other"}, {"comm": "example.exe"},
                {"comm": r"C:\Tools\different.exe"}, {"createTime": 0.0},
                {"restricted": True}, {"createTime": float("inf")},
                {"createTime": float("nan")}, {"createTime": True},
        ):
            with self.subTest(changes=changes):
                self.details.return_value = ProcessSnapshot(ScanStatus.OK, {
                    **self.processes, 20: {**self.processes[20], **changes},
                })
                self.assert_fallback()
        self.details.return_value = ProcessSnapshot(ScanStatus.PARTIAL, self.processes)
        self.assert_fallback()
        self.details.return_value = ProcessSnapshot(ScanStatus.OK, {10: self.processes[10]})
        self.assert_fallback()
        self.details.return_value = ProcessSnapshot(ScanStatus.OK, self.processes)
        self.session.side_effect = lambda pid: 2 if pid == 20 else 1
        self.assert_fallback()

    def test_denied_or_unavailable_wts_uses_wmi_and_keeps_restricted_evidence(self):
        self.fallback.return_value = ProcessSnapshot(ScanStatus.PARTIAL, {
            10: {"comm": "Example.exe", "restricted": True, "createTime": None},
        })
        for failure in (psutil.AccessDenied(), OSError("unavailable"), AttributeError()):
            with self.subTest(failure=failure):
                self.enumerate.side_effect = failure
                self.assert_fallback()
        self.details.assert_not_called()
