import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import check_project

ROOT = Path(__file__).resolve().parents[1]


class JavaScriptBindingCheckTests(unittest.TestCase):
    def test_missing_shared_callable_import_is_reported(self):
        source = """
            import { post } from './core.js';
            function removeApp() {
              post('/prepare');
              return del('/api/apps/one');
            }
        """
        self.assertEqual(
            check_project.find_unbound_shared_calls(
                source, {"post", "del"}),
            ["del"],
        )

    def test_import_alias_local_declaration_comments_and_strings_are_allowed(self):
        source = """
            import { del as remove, post } from './core.js';
            function del() { return remove('/local'); }
            // missing('/comment-only')
            const example = "missing('/string-only')";
            post('/prepare');
            del();
        """
        self.assertEqual(
            check_project.find_unbound_shared_calls(
                source, {"post", "del", "missing"}),
            [],
        )

    def test_core_callable_exports_include_functions_and_arrow_functions(self):
        source = """
            export function regular() {}
            export async function later() {}
            export const arrow = value => value;
            export const grouped = (value, other) => value + other;
            export const data = {};
        """
        self.assertEqual(
            check_project.javascript_exported_callables(source),
            {"regular", "later", "arrow", "grouped"},
        )

    def test_project_modules_have_no_unbound_core_calls(self):
        detail = check_project.check_javascript_bindings()
        self.assertIn("公共可调用导出", detail)

    def test_dom_imports_are_checked_in_core_and_other_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            static = root / "static"
            js = static / "js"
            js.mkdir(parents=True)
            (js / "dom.js").write_text(
                "export function setText() {}\nexport function el() {}", encoding="utf-8")
            (js / "core.js").write_text(
                "export function icon() { return el('span'); }", encoding="utf-8")
            (static / "app.js").write_text("setText(node, 'ready');", encoding="utf-8")
            with (
                mock.patch.multiple(check_project, ROOT=root, STATIC=static),
                self.assertRaises(check_project.CheckError) as caught,
            ):
                check_project.check_javascript_bindings()
            self.assertIn("core.js 缺少绑定: el", str(caught.exception))
            self.assertIn("app.js 缺少绑定: setText", str(caught.exception))


class ProjectCheckScopeTests(unittest.TestCase):
    def test_auto_scope_selects_common_and_only_the_native_platform(self):
        self.assertEqual(
            check_project.scopes_for_request("auto", "darwin"),
            ("common", "macos"),
        )
        self.assertEqual(
            check_project.scopes_for_request("auto", "win32"),
            ("common", "windows"),
        )
        self.assertEqual(
            check_project.scopes_for_request("auto", "linux"),
            ("common",),
        )

    def test_platform_required_files_do_not_pull_foreign_runtime_artifacts(self):
        common = check_project.required_files_for_scope("common")
        macos = check_project.required_files_for_scope("macos")
        windows = check_project.required_files_for_scope("windows")
        self.assertNotIn("总控台.app/Contents/Info.plist", common)
        self.assertNotIn("tools/build_windows.py", common)
        self.assertIn("总控台.app/Contents/Info.plist", macos)
        self.assertNotIn("requirements-windows.txt", macos)
        self.assertIn("tools/build_windows.py", windows)
        self.assertIn("requirements-build-windows.txt", windows)
        self.assertIn("tests/windows/test_windows_package_smoke.py", windows)
        self.assertIn("tests/windows/test_windows_packaging.py", windows)
        self.assertNotIn("start.command", windows)

    def test_windows_console_task_installer_uses_protected_limited_package(self):
        script = (
            ROOT / "tools" / "install_windows_console_task.ps1"
        ).read_text(encoding="ascii")
        self.assertIn("LocalOps-Console", script)
        self.assertIn("-RunLevel Limited", script)
        self.assertIn("-AtLogOn", script)
        self.assertIn("MultipleInstances", script)
        self.assertIn("IgnoreNew", script)
        self.assertIn("ProgramFiles", script)
        self.assertNotIn("-RunLevel Highest", script)
        self.assertNotIn("server.py", script)
        self.assertNotIn(".venv", script)

    def test_windows_console_task_installer_waits_before_reactivation(self):
        script = (
            ROOT / "tools" / "install_windows_console_task.ps1"
        ).read_text(encoding="ascii")
        stop_at = script.index("Stop-ScheduledTask -TaskName $taskName")
        wait_at = script.index("Wait-ConsoleTaskStopped -TaskName $taskName")
        start_at = script.index("Start-ScheduledTask -TaskName $taskName")

        self.assertLess(stop_at, wait_at)
        self.assertLess(wait_at, start_at)
        self.assertIn("function Wait-ConsoleTaskStopped", script)
        self.assertIn("throw 'Previous console task instance did not stop.'", script)


if __name__ == "__main__":
    unittest.main()
