"""Display checks can share reads within a frame, never launch decisions."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import server
from localops import command_spec
from localops.platform.fake import FakePlatform


class SnapshotPreflightTests(unittest.TestCase):
    def setUp(self):
        self.platform = FakePlatform(name="windows")
        self.enterContext(mock.patch.object(server, "PLATFORM", self.platform))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.enterContext(mock.patch.dict(os.environ, {
            "PATH": str(self.bin), "PATHEXT": ".EXE;.CMD",
            "COMSPEC": str(self.bin / "cmd.exe"),
        }))

    def app(self, i, spec, *, cwd=None, command="echo ok"):
        return dict(server.Config.APP_DEFAULT, id=f"{i:08x}", name=f"App {i}",
                    command=command, commandSpec=spec, cwd=str(cwd or self.root))

    def rows(self, *apps):
        return server.build_apps({"apps": list(apps)}, {})

    def test_path_probes_are_shared_across_arguments_and_repeat_next_frame(self):
        apps = [self.app(i, command_spec.direct_command_spec(
            "fixture.exe", ["--port", str(8000 + i)])) for i in range(20)]
        with mock.patch.object(os.path, "isfile", wraps=os.path.isfile) as isfile, \
                mock.patch.object(os.path, "isdir", wraps=os.path.isdir) as isdir:
            first = self.rows(*apps)
            self.assertEqual(isfile.call_count, 2)
            isdir.assert_called_once_with(str(self.root))
            self.assertTrue(all(row["health"]["blocking"] for row in first))
            self.assertTrue(all(row["importStatus"] == "blocked" for row in first))
            (self.bin / "fixture.exe").touch()
            second = self.rows(*apps)
            self.assertEqual(isfile.call_count, 4)
            self.assertEqual(isdir.call_count, 2)
            self.assertTrue(all(row["importStatus"] == "ready" for row in second))
            self.assertFalse(any(row["health"]["blocking"] for row in second))
        self.assertEqual(second[-1]["commandSpec"]["args"], ["--port", "8019"])
        self.assertIsNot(first[0]["health"]["issues"], first[1]["health"]["issues"])

    def test_different_working_directories_keep_independent_results(self):
        first, second = self.root / "one", self.root / "two"
        first.mkdir()
        second.mkdir()
        (first / "run.EXE").touch()
        spec = command_spec.direct_command_spec("run")
        present, missing = self.rows(
            self.app(1, spec, cwd=first), self.app(2, spec, cwd=second))
        self.assertEqual(present["importStatus"], "ready")
        self.assertEqual(missing["importStatus"], "blocked")
        self.assertTrue(missing["health"]["blocking"])

    def test_next_snapshot_reloads_the_search_path_and_extensions(self):
        (self.bin / "run.EXE").touch()
        app = self.app(1, command_spec.direct_command_spec("run"))
        self.assertEqual(self.rows(app)[0]["importStatus"], "ready")
        with mock.patch.dict(os.environ, {"PATHEXT": ".CMD"}):
            self.assertEqual(self.rows(app)[0]["importStatus"], "blocked")
        with mock.patch.dict(os.environ, {"PATH": ""}):
            self.assertEqual(self.rows(app)[0]["importStatus"], "blocked")
        self.assertEqual(self.rows(app)[0]["importStatus"], "ready")

    def test_cached_cmd_script_does_not_share_argument_review_or_import_policy(self):
        (self.bin / "cmd.exe").touch()
        script = self.root / "fixture.cmd"
        script.touch()
        spec = command_spec.command_spec_for_script(script, "windows")
        reviewed, unsafe, blocked = self.rows(
            self.app(1, spec),
            self.app(2, dict(spec, args=["%PATH%"])),
            dict(self.app(3, spec), importStatus="blocked"),
        )
        self.assertEqual(reviewed["importStatus"], "ready")
        self.assertEqual(unsafe["health"]["status"], "unknown")
        self.assertEqual(unsafe["health"]["issues"][0]["kind"], "cmd-argument-needs-review")
        self.assertEqual(unsafe["importStatus"], "needs_review")
        self.assertEqual(blocked["health"]["status"], "ok")
        self.assertEqual(blocked["importStatus"], "blocked")
        self.assertEqual(blocked["platformCompatibility"]["reasons"][0]["code"],
                         "COMMAND_SPEC_INVALID")

    def test_invalid_or_unreviewed_specs_retain_independent_health_and_compatibility(self):
        script = command_spec.direct_command_spec("missing.exe", needs_review=True)
        for spec in (script, {"version": 99}, {}, None, command_spec.legacy_command_spec(""),
                     command_spec.shell_command_spec("powershell", "echo $env:PATH")):
            with self.subTest(spec=spec):
                app = self.app(1, spec)
                row, = self.rows(app)
                expected = spec if spec is not None else command_spec.legacy_command_spec("echo ok")
                self.assertEqual(row["health"], server.inspect_app_health(app))
                self.assertEqual(row["platformCompatibility"],
                                 command_spec.platform_compatibility(expected, str(self.root)))

    def test_invalid_shell_folder_is_reported_before_cache_lookup(self):
        for folder in ([], {}):
            for mode in ("cmd", "powershell"):
                with self.subTest(folder=folder, mode=mode):
                    spec = command_spec.shell_command_spec(mode, "echo ok")
                    app = dict(self.app(1, spec), cwd=folder)
                    row, = self.rows(app)
                    self.assertTrue(row["health"]["blocking"])
                    self.assertEqual(row["health"]["issues"][0]["kind"], "cwd-missing")
                    self.assertEqual(row["health"], server.inspect_app_health(app))

    def test_macos_launch_path_and_command_spec_path_stay_distinct(self):
        self.platform.name = "macos"
        spec = command_spec.direct_command_spec("my-runtime", ["job.py"])
        apps = [self.app(i, spec, command=f"my-runtime --port {i}") for i in range(10)]
        with mock.patch.object(server, "build_launch_env", return_value={
                "PATH": "/synthetic/launch"}) as env, \
                mock.patch.object(server.shutil, "which", side_effect=lambda name, path:
                                  name if path == "/synthetic/launch" else None) as which:
            rows = self.rows(*apps)
            env.assert_called_once_with("health-check")
            self.assertEqual(which.call_count, 2)
            self.assertTrue(all(row["health"]["status"] == "ok" for row in rows))
            self.assertTrue(all(row["importStatus"] == "blocked" for row in rows))
            self.rows(*apps)
            self.assertEqual(env.call_count, 2)
            self.assertEqual(which.call_count, 4)

    def test_macos_read_and_execute_permissions_are_checked_separately(self):
        self.platform.name = "macos"
        (self.root / "job.py").touch()
        apps = [self.app(i, None, command="job.py" if i % 2 else "python3 job.py")
                for i in range(8)]

        def read_only(path, mode):
            return mode == os.R_OK

        with mock.patch.object(server, "build_launch_env", return_value={"PATH": "bin"}), \
                mock.patch.object(server.shutil, "which", return_value="/bin/python3"), \
                mock.patch.object(os, "access", side_effect=read_only) as access:
            rows = self.rows(*apps)
        self.assertEqual(access.call_count, 2)
        for i, row in enumerate(rows):
            if i % 2:
                self.assertEqual(row["health"]["issues"][0]["kind"], "script-not-executable")
            else:
                self.assertEqual(row["health"]["status"], "ok")

    def test_macos_dynamic_input_never_triggers_expansion_or_path_discovery(self):
        self.platform.name = "macos"
        apps = [self.app(i, None, command=command) for i, command in enumerate(
            ("python3 '$SCRIPT'", "echo run && python3 foo", "tool *.txt", "bad 'quote"))]
        with mock.patch.object(server, "build_launch_env") as env, \
                mock.patch.object(server.shutil, "which") as which:
            rows = self.rows(*apps)
        env.assert_not_called()
        which.assert_not_called()
        self.assertTrue(all(row["health"]["status"] == "unknown" for row in rows))
        self.assertTrue(all(row["importStatus"] == "ready" for row in rows))

    def test_standalone_checks_never_consume_a_display_result(self):
        executable = self.bin / "fixture.exe"
        executable.touch()
        spec = command_spec.direct_command_spec("fixture.exe")
        app = self.app(1, spec)
        row, = self.rows(app)
        self.assertEqual(row["importStatus"], "ready")
        executable.unlink()
        self.assertTrue(server.inspect_app_health(app)["blocking"])
        self.assertTrue(command_spec.static_preflight(spec, str(self.root))["blocking"])
        self.assertEqual(command_spec.platform_compatibility(
            spec, str(self.root))["status"], "blocked")
        with mock.patch.object(server, "read_app_log_payload", return_value={"text": ""}), \
                mock.patch.object(server, "start_windows_app") as launch:
            diagnosis = server.diagnose_app({"apps": [app]}, app)
            result = server.KeepAliveSupervisor(mock.Mock())._start_managed(app)
        self.assertEqual(diagnosis["issues"][0]["kind"], "runtime-missing")
        self.assertFalse(result["ok"])
        launch.assert_not_called()

    def test_no_unc_probe_in_a_display_frame(self):
        app = self.app(1, command_spec.direct_command_spec(r"\\host.invalid\share\run.exe"),
                       cwd=r"\\host.invalid\share")
        with mock.patch.object(os.path, "isfile") as isfile, \
                mock.patch.object(os.path, "isdir") as isdir:
            row, = self.rows(app)
        self.assertTrue(row["health"]["blocking"])
        isfile.assert_not_called()
        isdir.assert_not_called()
