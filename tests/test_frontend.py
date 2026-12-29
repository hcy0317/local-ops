from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


def relative_luminance(color):
    channels = [int(color[index:index + 2], 16) / 255
                for index in (1, 3, 5)]
    channels = [
        value / 12.92 if value <= 0.04045
        else ((value + 0.055) / 1.055) ** 2.4
        for value in channels
    ]
    return (
        0.2126 * channels[0]
        + 0.7152 * channels[1]
        + 0.0722 * channels[2]
    )


def contrast_ratio(foreground, background):
    lighter, darker = sorted(
        (relative_luminance(foreground), relative_luminance(background)),
        reverse=True,
    )
    return (lighter + 0.05) / (darker + 0.05)


def theme_block(source, selector):
    match = re.search(
        re.escape(selector) + r"\s*\{(?P<body>[^}]+)\}",
        source,
    )
    if not match:
        raise AssertionError(f"Missing theme block: {selector}")
    return match.group("body")


def theme_token_block(source, color_scheme):
    for match in re.finditer(
        r"(?P<selector>[^{}]+)\{(?P<body>[^{}]+)\}",
        source,
    ):
        body = match.group("body")
        if (
            re.search(rf"color-scheme:\s*{re.escape(color_scheme)}\s*;", body)
            and "--ink-4:" in body
        ):
            return body
    raise AssertionError(f"Missing {color_scheme} theme token block")


def css_variable(block, name):
    match = re.search(
        rf"--{re.escape(name)}:\s*(#[0-9a-fA-F]{{6}})",
        block,
    )
    if not match:
        raise AssertionError(f"Missing CSS color variable: --{name}")
    return match.group(1)


class FrontendStructureParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.tables = []
        self.buttons_inside_labels = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        active_table = next(
            (item["table"] for item in reversed(self.stack)
             if item["table"] is not None),
            None,
        )
        if attributes.get("role") == "table":
            active_table = {
                "label": attributes.get("aria-label"),
                "rows": 0,
                "headers": 0,
            }
            self.tables.append(active_table)
        if active_table is not None:
            if attributes.get("role") == "row":
                active_table["rows"] += 1
            if attributes.get("role") == "columnheader":
                active_table["headers"] += 1
        if tag == "button" and any(item["tag"] == "label" for item in self.stack):
            self.buttons_inside_labels.append(attributes.get("id", "anonymous"))
        self.stack.append({
            "tag": tag,
            "table": active_table if attributes.get("role") == "table" else None,
        })

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index]["tag"] == tag:
                del self.stack[index:]
                return


class FrontendAccessibilityContractTests(unittest.TestCase):
    def test_theme_is_resolved_before_first_stylesheet_paint(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        theme_init = (ROOT / "static/js/theme-init.js").read_text(
            encoding="utf-8"
        )

        self.assertLess(
            html.index('<script src="/js/theme-init.js"></script>'),
            html.index('<link rel="stylesheet" href="/themes/ops.css"'),
        )
        self.assertIn("localStorage.getItem('console-theme')", theme_init)
        self.assertIn("prefers-color-scheme: dark", theme_init)
        self.assertIn("document.documentElement.dataset.theme", theme_init)
        self.assertNotIn("document.documentElement.style", theme_init)

    def test_monitoring_tables_have_named_aria_structure(self):
        parser = FrontendStructureParser()
        parser.feed((ROOT / "static/index.html").read_text(encoding="utf-8"))

        self.assertEqual(
            [table["label"] for table in parser.tables],
            ["我的服务", "应用后台", "已隐藏服务", "关注的进程"],
        )
        self.assertEqual(
            [table["headers"] for table in parser.tables],
            [9, 9, 9, 5],
        )
        self.assertTrue(all(table["rows"] >= 1 for table in parser.tables))

    def test_form_labels_do_not_contain_buttons(self):
        parser = FrontendStructureParser()
        parser.feed((ROOT / "static/index.html").read_text(encoding="utf-8"))
        self.assertEqual(parser.buttons_inside_labels, [])

    def test_accessibility_and_narrow_screen_css_guards_exist(self):
        css = (ROOT / "static/base.css").read_text(encoding="utf-8")
        self.assertIn("@media (forced-colors: active)", css)
        self.assertIn(".app-grid { grid-template-columns: minmax(0, 1fr); }", css)
        self.assertIn(".tbl .tr.th > * { display: block !important; }", css)
        self.assertNotIn(".tbl .tr.th { display: none; }", css)

    def test_tactical_editorial_console_uses_rigid_operational_grid(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        self.assertIn('data-ui="tactical-editorial"', html)
        self.assertIn("--panel-radius: 2px;", ops)

        headline = theme_block(ops, ".view-head h2")
        self.assertIn("font-size: 64px", headline)

        overview = theme_block(ops, ".ov-row")
        self.assertIn("gap: 1px", overview)
        self.assertIn("border: 1px solid var(--line-2)", overview)

        grid = theme_block(ops, ".app-grid")
        self.assertIn("gap: 12px", grid)
        self.assertIn("border: 1px solid var(--line-mid)", theme_block(ops, ".app-card"))

        empty_grid_action = theme_block(
            ops,
            ".app-grid > .add-card:only-child",
        )
        self.assertIn("grid-column: 1 / -1", empty_grid_action)
        self.assertIn("min-height: 112px", empty_grid_action)

        card = theme_block(ops, ".app-card")
        self.assertIn("border-radius: var(--panel-radius)", card)
        self.assertNotIn("border-top", card)
        self.assertNotIn("box-shadow", theme_block(ops, ".app-card:hover"))
        self.assertNotIn(".app-card.running { border-top-color", ops)
        self.assertNotIn(".app-card.has-error { border-top-color", ops)
        self.assertNotIn(".view-head::before", ops)

        texture = theme_block(ops, "body::before")
        self.assertIn("position: fixed", texture)
        self.assertIn("pointer-events: none", texture)

        telemetry = theme_block(base, ".side-stack")
        self.assertIn("gap: 12px", telemetry)
        self.assertIn("border: 1px solid var(--line)", theme_block(base, ".widget"))

    def test_tactical_editorial_motion_omits_sweeping_light_effects(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        dom = (ROOT / "static/js/dom.js").read_text(encoding="utf-8")

        self.assertNotIn("@keyframes telemetry-sweep", ops)
        self.assertIn("@keyframes status-pulse", ops)
        self.assertIn("@keyframes signal-enter", ops)
        self.assertIn("@keyframes signal-exit", ops)
        self.assertIn("@keyframes view-out", ops)
        self.assertNotIn("animation: telemetry-sweep", ops)
        self.assertNotIn(".topbar::after", ops)
        self.assertNotIn(".ov-row::after", ops)
        self.assertIn("animation: status-pulse 2.4s", ops)
        self.assertIn(
            "node.classList.remove('flash');\n"
            "  void node.offsetWidth;\n"
            "  node.classList.add('flash');",
            dom,
        )
        self.assertIn("node.classList.add('anim-out')", dom)
        self.assertIn("node.remove()", dom)

        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertIn("classList.add('is-leaving')", app)

        card_marker = theme_block(ops, ".app-card::before")
        self.assertIn("transform: scaleY(0)", card_marker)
        self.assertIn(
            "transform: scaleY(1)",
            theme_block(ops, ".app-card:hover::before"),
        )

        self.assertRegex(
            ops,
            r"(?s)@media \(prefers-reduced-motion: reduce\)\s*\{.*?"
            r"\.status-dot\.running::after\s*"
            r"\{[^}]*display:\s*none;",
        )

    def test_bento_kpi_spans_are_scoped_to_wide_desktop_breakpoint(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        match = re.search(
            r"@media \(min-width: 1081px\)\s*\{(?P<body>.*?)\n\}",
            ops,
            flags=re.S,
        )
        self.assertIsNotNone(match, "Missing @media (min-width: 1081px) Bento block")
        bento = match.group("body")
        self.assertIn("grid-template-columns: repeat(12, minmax(0, 1fr))", bento)
        self.assertIn("#lpOvRow > .ov:nth-child(1)", bento)
        self.assertIn("#view-services .ov-row > .ov:nth-child(3)", bento)
        outside = ops[:match.start()] + ops[match.end():]
        self.assertNotIn("grid-column: span", outside)

    def test_tactical_motion_avoids_clip_path_and_kpi_flash_color_repaints(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        kpi_flash = re.search(r"@keyframes kpi-flash\s*\{(?P<body>.*?)\n\}", ops, flags=re.S)
        self.assertIsNotNone(kpi_flash)
        self.assertNotIn("color:", kpi_flash.group("body"))

        for name in ("view-in", "view-out", "signal-enter", "signal-exit"):
            kf = re.search(rf"@keyframes {name}\s*\{{(?P<body>.*?)\n\}}", ops, flags=re.S)
            self.assertIsNotNone(kf, f"Missing @keyframes {name}")
            self.assertNotIn("clip-path", kf.group("body"))

        self.assertNotIn(".view.active .panel", ops)
        self.assertNotIn(".side-stack .widget", base)

    def test_dark_destructive_hover_controls_use_on_accent_contrast(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        ops_light = theme_token_block(ops, "light")
        ops_dark = theme_token_block(ops, "dark")

        self.assertIn("color: var(--on-accent)", theme_block(ops, ".st-port.diagnostic:hover"))
        self.assertIn("color: var(--on-accent)", theme_block(ops, ".chip button:hover"))
        self.assertGreaterEqual(
            contrast_ratio(css_variable(ops_dark, "on-accent"), css_variable(ops_dark, "red")),
            4.5,
        )
        self.assertGreaterEqual(
            contrast_ratio(css_variable(ops_light, "on-accent"), css_variable(ops_light, "red")),
            4.5,
        )

    def test_forced_colors_switch_and_mobile_vh_right_flex_guards_exist(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        switch_idx = base.index(".switch.on i")
        forced_idx = base.rindex("@media (forced-colors: active)")
        self.assertGreater(forced_idx, switch_idx)
        forced = base[forced_idx:]
        for selector in (".switch {", ".switch i {", ".switch.on {", ".switch.on i {"):
            self.assertIn(selector, forced)

        self.assertRegex(
            ops,
            r"(?s)@media \(max-width: 900px\)\s*\{.*?"
            r"\.vh-right\s*\{[^}]*flex:\s*0 0 auto;[^}]*padding-top:\s*0;",
        )

    def test_round1_tactical_refinements_preserve_invariants(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        spark = theme_block(base, ".spark")
        self.assertIn("width: calc(100% - 74px)", spark)
        self.assertIn("display: block", spark)
        self.assertIn("border-bottom: 1px dashed", spark)
        spark_line = theme_block(base, ".spark polyline")
        self.assertIn("stroke-width: 1.65", spark_line)
        self.assertIn("vector-effect: non-scaling-stroke", spark_line)

        body_act = theme_block(ops, ".tbl-body .c-act")
        self.assertIn("opacity: 1", body_act)
        self.assertIn("color: var(--ink-4)", theme_block(ops, ".tbl-body .c-act .ibtn"))
        for state in (":hover", ":focus-within", ".expanded"):
            self.assertIn(f".tbl-body .tr{state} .c-act .ibtn", ops)
        self.assertIn("color: var(--ink)", theme_block(ops, ".tbl-body .tr.expanded .c-act .ibtn"))
        self.assertIn("color: var(--red)", theme_block(ops, ".c-act .ibtn.danger:hover"))
        focus = theme_block(ops, "[tabindex]:focus-visible")
        self.assertIn("outline: 2px solid var(--accent)", focus)
        self.assertIn("outline-offset: 2px", focus)

        self.assertNotIn(".ov-row::after", ops)
        for idx in range(1, 7):
            self.assertIn(f"#lpOvRow > .ov:nth-child({idx})::after", ops)
            self.assertIn(f"#view-services .ov-row > .ov:nth-child({idx})::after", ops)
            self.assertIn(f"content: '{idx:02d}'", ops)
        self.assertIn("#lpOvRow > .ov:hover::after", ops)
        self.assertIn("#view-services .ov-row > .ov:hover::after", ops)

        self.assertIn("padding-top: 34px", theme_block(base, ".side-widgets"))
        self.assertIn("width: 2px; height: 10px", theme_block(base, ".widget-head h3::before"))
        self.assertIn("background: var(--amber)", theme_block(base, ".widget.tips .widget-head h3::before"))
        self.assertIn(
            "background: var(--red)",
            theme_block(base, '.widget[aria-labelledby="feedTitleS"] .widget-head h3::before'),
        )
        self.assertIn("background: var(--cyan, var(--accent))", theme_block(base, ".t5-bar > i"))
        self.assertIn("background: var(--purple, var(--accent))", base)
        self.assertIn("background: var(--cyan, var(--accent))", theme_block(base, ".ld-bar > i"))

        self.assertIn("content: '› '", theme_block(ops, ".app-cmd::before"))
        self.assertIn("linear-gradient(135deg", theme_block(ops, ".app-card.running"))
        self.assertIn("linear-gradient(135deg", theme_block(ops, ".app-card.has-error"))
        self.assertIn("border: 1px dashed var(--line-mid)", theme_block(ops, ".add-card"))

        rail_active = theme_block(base, ".rail-btn.active")
        self.assertIn("border-color: transparent", rail_active)
        self.assertIn("color-mix(in srgb, var(--accent) 8%, transparent)", rail_active)
        self.assertIn("box-shadow: inset 2px 0 0 var(--accent)", ops)

        for name, css in (("ops.css", ops), ("base.css", base)):
            for match in re.finditer(r"font-size:\s*([0-9.]+)px", css):
                with self.subTest(stylesheet=name, size=match.group(0)):
                    self.assertGreaterEqual(float(match.group(1)), 10.0)

    def test_round2_tactical_craftsmanship_guards(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        t5_bar = theme_block(base, ".t5-bar")
        self.assertIn("height: 4px", t5_bar)
        self.assertIn("background: var(--card-2)", t5_bar)
        self.assertIn("border: 1px solid var(--line)", t5_bar)
        ld_bar = theme_block(base, ".ld-bar")
        self.assertIn("height: 4px", ld_bar)
        self.assertIn("background: var(--card-2)", ld_bar)
        self.assertIn(
            '.t5-bar > i[style*="width"]:not([style*="width: 0%"]):not([style*="width:0%"])',
            base,
        )
        self.assertIn(
            '.ld-bar > i[style*="width"]:not([style*="width: 0%"]):not([style*="width:0%"])',
            base,
        )
        self.assertIn("min-width: 3px", base)

        side_stats = theme_block(ops, ".side-stats")
        for decl in (
            "height: 28px",
            "display: inline-flex",
            "background: var(--surface-panel)",
            "border: 1px solid var(--line)",
            "border-radius: var(--control-radius)",
        ):
            self.assertIn(decl, side_stats)

        cpu_slot = re.search(
            r"#view-services \.ov-row > \.ov:nth-child\(3\)\s*\{(?P<body>[^}]*color-mix[^}]+)\}",
            ops,
        )
        mem_slot = re.search(
            r"#view-services \.ov-row > \.ov:nth-child\(4\)\s*\{(?P<body>[^}]*color-mix[^}]+)\}",
            ops,
        )
        self.assertIsNotNone(cpu_slot)
        self.assertIsNotNone(mem_slot)
        self.assertIn(
            "background: color-mix(in srgb, var(--cyan) 2.5%, var(--card))",
            cpu_slot.group("body"),
        )
        self.assertIn(
            "background: color-mix(in srgb, var(--purple) 2.5%, var(--card))",
            mem_slot.group("body"),
        )
        self.assertIn("opacity: 0.45", ops)
        self.assertIn("opacity: 0.95", ops)

        self.assertIn("align-items: center", theme_block(ops, ".app-head"))
        app_name = theme_block(ops, ".app-name")
        self.assertIn("font-size: 14.5px", app_name)
        self.assertIn("letter-spacing: -0.015em", app_name)
        self.assertIn("color: var(--on-accent)", theme_block(ops, ".st-port.diagnostic:hover"))

        self.assertIn("background: var(--surface-panel)", theme_block(ops, ".cmdk-trigger"))
        cmdk_kbd = theme_block(ops, ".cmdk-trigger kbd")
        self.assertIn("box-shadow: inset 0 -1px 0 var(--line-2)", cmdk_kbd)
        self.assertIn("background: var(--card)", cmdk_kbd)
        self.assertIn("border-bottom: 1px solid var(--line-2)", theme_block(ops, ".tr.th"))
        zebra_idx = ops.index(".tbl-body .tr:nth-child(even)")
        hover_idx = ops.index(".tbl-body .tr:hover,")
        self.assertLess(zebra_idx, hover_idx)

        self.assertIn("box-shadow: inset 2px 0 0 var(--accent)", theme_block(ops, ".pi.sel"))
        self.assertIn("border-bottom-color: var(--accent)", theme_block(ops, ".palette-input-row:focus-within"))
        log_pre = theme_block(ops, "#logPre")
        self.assertIn("font-size: 12px", log_pre)
        self.assertIn("line-height: 1.68", log_pre)
        self.assertIn("color: var(--ink)", log_pre)

    def test_lock_icon_svg_has_lucide_isc_license_and_is_bundled(self):
        lock_bytes = (ROOT / "static/icons/lock.svg").read_bytes()
        icons_bytes = (ROOT / "static/icons.js").read_bytes()
        self.assertNotIn(b"\r\n", lock_bytes)
        self.assertNotIn(b"\r\n", icons_bytes)
        lock_svg = lock_bytes.decode("utf-8")
        self.assertIn("<!-- @license lucide-static v0.544.0 - ISC -->", lock_svg)
        self.assertIn('"lock": "<svg ', icons_bytes.decode("utf-8"))

    def test_focus_indicators_avoid_hard_double_rings(self):
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        self.assertIn(
            ".appearance-details summary:focus-visible .appearance-disclosure",
            base,
        )
        self.assertIn("text-decoration-thickness: 2px", base)
        self.assertNotIn(
            "box-shadow: var(--focus-ring) !important;\n}"
            "\n\n.appearance-details[open]",
            base,
        )

    def test_ops_hero_english_companion_uses_single_light_layer(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        english = theme_block(ops, ".view-head h2::after")

        self.assertIn("content: 'LAUNCHPAD'", english)
        self.assertIn("display: inline-block", english)
        self.assertIn("font-family: var(--font-mono)", english)
        self.assertNotIn("color: transparent", english)
        self.assertNotIn("-webkit-text-stroke: 1", english)
        self.assertRegex(
            ops,
            r"(?s)@media \(max-width: 900px\)\s*\{.*?"
            r"\.view-head h2::after\s*\{[^}]*display:\s*block;",
        )

    def test_small_text_color_pairs_meet_wcag_aa(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        ops_light = theme_token_block(ops, "light")
        ops_dark = theme_token_block(ops, "dark")

        pairs = [
            (css_variable(ops_light, "ink-4"),
             css_variable(ops_light, "room")),
            (css_variable(ops_dark, "ink-4"),
             css_variable(ops_dark, "card")),
            (css_variable(ops_light, "accent"),
             css_variable(ops_light, "card")),
            (css_variable(ops_dark, "accent"),
             css_variable(ops_dark, "card")),
            (css_variable(ops_light, "green"),
             css_variable(ops_light, "card")),
            (css_variable(ops_light, "red"),
             css_variable(ops_light, "card")),
            (css_variable(ops_dark, "red"),
             css_variable(ops_dark, "card")),
        ]
        for foreground, background in pairs:
            with self.subTest(foreground=foreground, background=background):
                self.assertGreaterEqual(
                    contrast_ratio(foreground, background),
                    4.5,
                )

    def test_light_theme_uses_high_contrast_cool_neutrals(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        light = theme_token_block(ops, "light")
        room = css_variable(light, "room")
        card = css_variable(light, "card")

        self.assertGreaterEqual(int(room[5:7], 16), int(room[1:3], 16))
        self.assertGreaterEqual(int(card[5:7], 16), int(card[1:3], 16))
        for name, minimum in (
            ("ink", 12.0),
            ("ink-2", 8.0),
            ("ink-3", 5.5),
            ("ink-4", 4.5),
            ("accent", 5.0),
            ("green", 4.5),
            ("red", 4.5),
            ("amber", 4.5),
        ):
            with self.subTest(token=name):
                self.assertGreaterEqual(
                    contrast_ratio(css_variable(light, name), card),
                    minimum,
                )

    def test_linked_service_action_edits_instead_of_duplicating(self):
        source = (ROOT / "static/js/services.js").read_text(encoding="utf-8")
        self.assertIn("if (s.appId)", source)
        self.assertIn("if (linked) openAppModal(linked);", source)
        self.assertIn("linked ? 'pencil' : 'plus'", source)
        self.assertIn("svc.appId ? '编辑启动台应用' : hasCapability('attach_external')", source)
        self.assertNotIn("configuredPortClaims", source)

    def test_adding_a_running_service_creates_and_attaches_in_one_flow(self):
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")

        self.assertIn("if (hasCapability('attach_external'))", services)
        self.assertIn("draft.attachPid = s.pid", services)
        self.assertIn("let pendingAttach = null", overlays)
        self.assertIn("保存并认领", overlays)
        self.assertIn("body.attachPid = attachRequest.pid", overlays)
        self.assertIn("app.attached", overlays)
        self.assertIn("willAttach && detectingProject", overlays)
        self.assertIn("已加入启动台并认领正在运行的进程", overlays)

    def test_task_outcomes_and_health_have_distinct_ui_contracts(self):
        core = (ROOT / "static/js/core.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")

        self.assertIn("export function taskExitStatus", core)
        self.assertIn("lastExit.code === 130", core)
        for status in ("succeeded", "canceled", "failed", "stopped"):
            self.assertIn(f"'{status}'", core)
        self.assertIn("taskStatus === 'canceled' ? '已取消' : '已中止'", launchpad)
        self.assertIn("app.health && app.health.blocking", launchpad)
        self.assertIn("setDisabled(r.primary, blocked)", launchpad)
        self.assertIn("配置与运行诊断", launchpad)
        self.assertIn("const isTask = modalKind === 'task'", overlays)
        self.assertIn("const stopVerb = isTask ? '中止任务' : '停止服务'", overlays)

    def test_windows_scheduled_tasks_are_selectable_and_render_native_state(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")

        self.assertIn('id="scheduledTaskField"', html)
        self.assertIn('id="fScheduledTaskPath"', html)
        self.assertIn("'/api/windows/scheduled-tasks'", overlays)
        self.assertIn("scheduledTaskPath", overlays)
        self.assertIn("app.runtimeSource === 'windowsTaskScheduler'", launchpad)
        self.assertIn("app.scheduledTask", launchpad)
        self.assertIn("'stop_scheduled_tasks'", launchpad)
        self.assertIn("scheduledTaskControlAvailable", launchpad)
        self.assertIn("'toggle_scheduled_tasks'", launchpad)
        self.assertIn("'/scheduled-enabled'", launchpad)
        self.assertIn("'stop_scheduled_tasks'", app)

    def test_scheduled_task_ready_state_is_distinct_from_running(self):
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")

        self.assertIn("const scheduledReady = isScheduled", launchpad)
        self.assertIn("classList.toggle('ready', scheduledReady && !dotFailure)", launchpad)
        self.assertIn(
            "classList.toggle('success', taskSucceeded && !isScheduled && !dotFailure)",
            launchpad,
        )

        ready = theme_block(ops, ".status-dot.ready")
        self.assertIn("background: var(--amber)", ready)
        self.assertNotIn(".status-dot.ready::after", ops)
        self.assertIn("animation: status-pulse", theme_block(ops, ".status-dot.running::after"))

    def test_docker_compose_and_container_resources_are_selectable_and_controllable(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")

        self.assertIn('id="dockerResourceField"', html)
        self.assertIn('id="fDockerResource"', html)
        self.assertIn("'/api/docker/resources'", overlays)
        self.assertIn("dockerResource", overlays)
        self.assertIn("app.runtimeSource === 'dockerCompose'", launchpad)
        self.assertIn("app.runtimeSource === 'dockerContainer'", launchpad)
        self.assertIn("'control_docker'", launchpad)

    def test_program_favorites_use_session_unlocked_elevation_broker(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        lifecycle = (ROOT / "static/js/lifecycle.js").read_text(encoding="utf-8")
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")

        self.assertIn('id="programGrid"', html)
        self.assertIn('id="addProgramCard"', html)
        self.assertIn('data-kind="program"', html)
        self.assertIn('id="elevatedField"', html)
        self.assertIn('id="fProgramArgs"', html)
        self.assertIn('id="brokerPasswordMask"', html)
        self.assertIn("'/api/windows/elevation-broker/install'", overlays)
        self.assertIn("'/api/windows/elevation-broker/unlock'", overlays)
        self.assertNotIn("'BROKER_PACKAGE_REQUIRED'", overlays)
        self.assertNotIn("packageExecutable", overlays)
        self.assertIn("只能由冻结 Windows 包安装或升级", overlays)
        self.assertRegex(
            overlays,
            r"post\('/api/pick', \{\s*what: modalKind === 'program'"
            r" \? 'exe' : 'script',\s*\}\)",
        )
        self.assertIn("act, toast, state, openLayer", overlays)
        self.assertIn("elevated", overlays)
        self.assertIn("app.runtimeSource === 'windowsElevationBroker'", launchpad)
        self.assertIn("'launch_elevated'", launchpad)
        self.assertIn("app.programStopAvailable", launchpad)
        self.assertIn("expectedProcesses", lifecycle)
        self.assertIn("title: '停止程序'", launchpad)
        self.assertIn("toggleApp(id, button, intent, true)", launchpad)
        self.assertNotIn("launchOnlyObserved", launchpad)
        self.assertIn("app.observedRestricted", launchpad)
        self.assertIn("promptForElevationSession", app)
        self.assertIn("brokerPromptedConsolePid", app)
        self.assertIn("closeBrokerPassword", app)
        self.assertIn("$('#brokerPasswordMask').classList.contains('open')", app)

    def test_batch_tasks_can_request_structured_administrator_launch(self):
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        lifecycle = (ROOT / "static/js/lifecycle.js").read_text(encoding="utf-8")
        self.assertIn("program || task", overlays)
        self.assertIn("modalKind === 'task' && fElevated.checked", overlays)
        self.assertIn("&& fElevated.checked && !externalResourceMode()", overlays)
        self.assertIn("windowsElevationBrokerTask", launchpad)
        self.assertIn("windowsElevationBrokerTask", lifecycle)

    def test_program_ui_uses_direct_program_wording(self):
        sources = [
            (ROOT / "static/index.html").read_text(encoding="utf-8"),
            (ROOT / "static/app.js").read_text(encoding="utf-8"),
            (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8"),
            (ROOT / "static/js/overlays.js").read_text(encoding="utf-8"),
        ]

        for source in sources:
            self.assertNotIn("程序收藏", source)
            self.assertNotIn("收藏程序", source)
        self.assertIn("Programs · 程序", sources[0])
        self.assertIn("添加程序", sources[0])

    def test_scheduled_task_log_drawer_can_enable_history(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")

        self.assertIn('id="logSourceStatus"', html)
        self.assertIn('id="logTaskHistoryEnable"', html)
        self.assertIn("j.taskHistory", overlays)
        self.assertIn("'/scheduled-history'", overlays)
        self.assertIn("已启用 Windows 任务历史", overlays)

    def test_watched_process_row_can_remove_its_keywords_without_killing_process(self):
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")

        self.assertIn("const bUnwatch = iconBtn('eye-off', '取消关注')", services)
        self.assertIn("Array.isArray(w.keywords)", services)
        self.assertIn("action: 'remove'", services)
        self.assertIn("不会结束进程", services)

    def test_health_notice_does_not_report_connection_loss(self):
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")

        self.assertIn("setAttr(banner, 'data-connection', ok ? 'up' : 'down')", app)
        self.assertIn("banner.dataset.connection === 'down'", widgets)
        self.assertIn("attributeFilter: ['data-connection']", widgets)
        self.assertNotIn("banner.classList.contains('show')", widgets)
        self.assertNotIn(
            "messages.push('配置已从旧版本升级')",
            app,
        )
        self.assertIn("function notifyConfigMigration(data)", app)
        self.assertIn("migrationNotifiedConsolePid", app)
        self.assertIn("notifyConfigMigration(data);", app)
        self.assertEqual(app.count("banner.dataset.connection = 'down'"), 2)
        self.assertIn(".banner.show ~ .shell > .rail", ops)
        self.assertIn(".banner.show ~ .shell > .shell-col { padding-top: 38px; }", ops)

    def test_cwd_changes_discard_only_stale_command_compatibility(self):
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")

        helper = re.search(
            r"function invalidateCommandCompatibility\(\) \{(?P<body>.*?)\n\}",
            overlays,
            re.DOTALL,
        )
        self.assertIsNotNone(helper)
        self.assertIn("selectedCompatibility = null;", helper.group("body"))
        self.assertNotIn("selectedCommandSpec =", helper.group("body"))
        self.assertIn(
            "fCwd.value = r.path;\n        invalidateCommandCompatibility();",
            overlays,
        )
        self.assertIn(
            "fCwd.addEventListener('input', () => {\n"
            "    invalidateCommandCompatibility();",
            overlays,
        )

    def test_log_drawer_layers_above_banner_and_below_toast(self):
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")

        self.assertIn("const text = j.text || '暂无日志';", overlays)

        def z_index(selector):
            match = re.search(r"z-index:\s*(\d+)", theme_block(ops, selector))
            self.assertIsNotNone(match, f"Missing z-index for {selector}")
            return int(match.group(1))

        banner = z_index(".banner")
        drawer_mask = z_index(".drawer-mask")
        drawer = z_index(".drawer")
        toast = z_index(".toast")
        self.assertLess(banner, drawer_mask)
        self.assertLess(drawer_mask, drawer)
        self.assertLess(drawer, toast)

    def test_console_controls_follow_platform_capability(self):
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")

        self.assertIn("function consoleLifecycleSupported()", app)
        self.assertIn("return hasCapability('restart_console');", app)
        self.assertIn("const disabled = !lifecycleSupported", app)
        self.assertIn("setDisabled(restartConsoleBtn, disabled)", app)
        self.assertIn("setDisabled(stopConsoleBtn, disabled)", app)
        self.assertEqual(app.count("if (!consoleLifecycleSupported()) return;"), 2)
        self.assertGreaterEqual(app.count("if (!consoleLifecycleSupported()) {"), 2)

    def test_platform_presentation_comes_from_state(self):
        core = (ROOT / "static/js/core.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")

        for field in (
            "shortcutModifier",
            "dataDir",
            "logsDir",
            "consoleLogPath",
            "launchInstruction",
            "lifecycleNotice",
        ):
            self.assertIn(field, core)
        self.assertIn("shortcutLabel('K', data)", widgets)
        self.assertIn("shortcutLabel('J', data)", widgets)
        self.assertIn("shortcutLabel('V', data)", widgets)
        self.assertIn("platformPresentation().launchInstruction", app)
        self.assertNotIn("总控台.app", app)
        self.assertNotIn("~/Library", html)
        self.assertNotIn("kill -9", html)

    def test_picker_uses_structured_path_and_command_fields(self):
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")

        self.assertIn("r.commandSpec", overlays)
        self.assertIn("r.platformCompatibility", overlays)
        self.assertIn("r.dir", overlays)
        self.assertIn("r.stem", overlays)
        self.assertNotIn("shellQuotePath", overlays)
        self.assertNotIn("fallbackScriptCommand", overlays)
        self.assertNotIn("split('/')", overlays)
        self.assertNotIn("lastIndexOf('/')", overlays)
        self.assertIn("if (selectedCommandSpec) body.commandSpec", overlays)

        core = (ROOT / "static/js/core.js").read_text(encoding="utf-8")
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")
        self.assertNotIn("shortHome", core + services)
        self.assertNotIn("/Users/", core + services)

    def test_lifecycle_and_external_process_actions_are_capability_gated(self):
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")

        self.assertIn("intent.canManage", app)
        self.assertIn("hasCapability('stop_managed')", app)
        self.assertIn("const capability = starting ? 'launch_managed' : 'stop_managed'", launchpad)
        self.assertIn("diagAttach.hidden = !hasCapability('attach_external')", launchpad)
        self.assertIn("ownerLifecycle.canManage", launchpad)
        self.assertIn(": hasCapability('kill_external')", launchpad)
        self.assertGreaterEqual(overlays.count("hasCapability('kill_external')"), 2)
        self.assertIn("pendingAttach = hasCapability('attach_external')", overlays)
        self.assertIn("setHidden(r.kill, !hasCapability('kill_external'))", services)
        self.assertIn("if (!hasCapability('kill_external')) return;", services)
        self.assertIn("setHidden(batchStop, !canStop)", widgets)
        self.assertGreaterEqual(widgets.count("if (!hasCapability('stop_managed'))"), 2)

    def test_phase4_lifecycle_mutations_freeze_generation_and_fail_closed(self):
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        core = (ROOT / "static/js/core.js").read_text(encoding="utf-8")
        lifecycle = (ROOT / "static/js/lifecycle.js").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")

        self.assertIn("return Object.freeze({", lifecycle)
        self.assertIn("expectedGeneration: status === 'stopped' ? null : generation", lifecycle)
        self.assertIn("const hasExplicitStatus", lifecycle)
        self.assertIn("const hasExplicitControl", lifecycle)
        self.assertIn("status === 'orphaned' || status === 'unknown'", lifecycle)
        self.assertIn("const pending = pollPromise", app)
        self.assertIn("if (pending) await pending", app)
        self.assertIn("return poll(true)", app)
        self.assertIn("return Promise.resolve(false)", app)

        self.assertIn("toggleApp(a.id, null, intent)", app)
        self.assertIn("restartAppFromPalette(a.id, intent, name)", app)
        self.assertIn("lifecyclePayload(intent)", app)
        self.assertIn("capturedIntent || lifecycleSnapshot", launchpad)
        self.assertIn("lifecycle.status === 'orphaned'", launchpad)
        self.assertIn("lifecycle.status === 'unknown'", launchpad)
        self.assertIn("lifecycleState === 'unavailable' ? '不可用'", launchpad)
        self.assertIn("lifecyclePayload(intent, starting ? {} : { force: false })", launchpad)
        self.assertIn("'/api/apps/' + app.id, lifecyclePayload(intent)", launchpad)
        self.assertIn("'/api/apps/' + owner.appId + '/stop'", launchpad)
        self.assertIn("lifecyclePayload(intent, { force: false })", launchpad)
        self.assertIn("body.expectedGeneration = editingAppOriginal.lifecycle.expectedGeneration", overlays)
        self.assertIn("await refreshLifecycleState(app)", overlays)
        self.assertIn("sameLifecycleGeneration(intent, latest, currentPlatform())", overlays)
        self.assertIn("if (!stateIsFresh || !hasCapability('force_stop_managed')", overlays)
        self.assertIn("return stateIsFresh", overlays)
        self.assertIn("lifecyclePayload(forceIntent, { force: true })", overlays)
        self.assertIn("isGenerationMismatch(result)", overlays)
        self.assertIn("item.intent.canManage", widgets)
        self.assertIn("lifecyclePayload(item.intent, { force: false })", widgets)
        self.assertIn("const del = (p, b) => req('DELETE', p, b)", core)

    def test_launchpad_exposes_persisted_keep_alive_with_elevation_gate(self):
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")

        self.assertIn("const bKeepAlive = iconBtn('zap', '保活')", launchpad)
        self.assertIn("'/keep-alive'", launchpad)
        self.assertIn("keepAliveAuthorized", launchpad)
        self.assertIn("keepAliveStatus", launchpad)
        self.assertIn("openBrokerPassword()", launchpad)
        self.assertIn("r.keepAlive.classList.toggle('active'", launchpad)

    def test_windows_import_wizard_follows_preview_commit_rollback_contract(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")

        for element_id in (
            "importMask",
            "importSourcePath",
            "importMappingList",
            "importPreview",
            "importCommit",
            "importRollback",
        ):
            self.assertIn(f'id="{element_id}"', html)
        self.assertIn("post('/api/config/import/preview', request)", widgets)
        self.assertIn("post('/api/config/import/commit', request)", widgets)
        self.assertIn("post('/api/config/import/rollback', { importId: importReceiptId })", widgets)
        self.assertIn("new Set(['ready', 'needs_review'])", widgets)
        self.assertIn("checkbox.disabled = !selectable", widgets)
        self.assertIn("selectedAppIds", widgets)
        self.assertIn("platform !== 'windows'", widgets)
        self.assertIn("closeSettingsCenter(false)", widgets)
        self.assertIn("openLayer(importMask, importSourcePath, returnFocus)", widgets)

    def test_windows_font_stack_precedes_macos_fallbacks(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        font_line = next(line for line in ops.splitlines() if "--font-sans:" in line)
        self.assertLess(font_line.index("'Segoe UI'"), font_line.index("-apple-system"))

    def test_new_port_discovery_is_session_scoped_and_actionable(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")

        self.assertIn('id="portDiscovery"', html)
        self.assertIn('id="portDiscoveryList" role="list"', html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn("const discoverySeenKeys = new Set()", services)
        self.assertIn("let discoveryNeedsBaseline = true", services)
        self.assertIn("export function suspendPortDiscovery", services)
        self.assertIn("export function observePortDiscovery", services)
        self.assertIn("svc.instanceKey", services)
        self.assertIn("svc.group === 'mine'", services)
        self.assertIn("!svc.hidden", services)
        self.assertIn("!knownPorts.has(port)", services)
        self.assertIn("if (!app || !app.running) continue", services)
        self.assertIn("app.listening !== false", services)
        self.assertIn("discoveryItems.delete(key)", services)
        self.assertNotIn("present: false", services)
        for label in ("加入启动台", "忽略并隐藏", "暂时关闭"):
            self.assertIn(label, services)
        self.assertIn("observePortDiscovery(data)", app)
        self.assertIn("suspendPortDiscovery()", app)

    def test_port_conflict_dialog_offers_non_destructive_resolution(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")

        self.assertIn('id="diagOpen"', html)
        self.assertIn('id="diagEdit"', html)
        self.assertIn("打开占用服务", html)
        self.assertIn("修改当前卡片", html)
        self.assertIn("并不是由这张卡片启动的", launchpad)
        self.assertIn("两张卡片也可以保存相同端口", launchpad)
        self.assertIn("openAppModal(app)", launchpad)

    def test_create_actions_stay_in_launchpad_and_global_palette(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        launchpad_start = html.index('id="view-launchpad"')
        services_start = html.index('id="view-services"')
        self.assertIn('id="addSvcCard"', html[launchpad_start:services_start])
        self.assertIn('id="addTaskCard"', html[launchpad_start:services_start])
        self.assertNotIn('id="addSvcCard"', html[services_start:])
        self.assertNotIn('id="addTaskCard"', html[services_start:])
        self.assertIn("title: '添加服务'", app)
        self.assertIn("title: '添加批处理任务'", app)
        self.assertIn("row.tabIndex = -1", app)

    def test_topbar_does_not_duplicate_primary_view_navigation(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")

        self.assertIn('id="rail-launchpad"', html)
        self.assertIn('id="rail-services"', html)
        for obsolete_id in (
            'id="sideNav"',
            'id="tab-launchpad"',
            'id="tab-services"',
        ):
            self.assertNotIn(obsolete_id, html)
        self.assertIn('id="view-launchpad" role="tabpanel" aria-label="启动台"', html)
        self.assertIn('id="view-services" role="tabpanel" aria-label="服务监控"', html)
        for obsolete_binding in (
            "const sideNav",
            "navBtns",
            "navCountLaunch",
            "navCountSvc",
            "navIconLaunch",
            "navIconSvc",
        ):
            self.assertNotIn(obsolete_binding, app)
        self.assertIn("const tab = $('#rail-services')", widgets)
        self.assertNotIn("const tab = $('#tab-services')", widgets)

    def test_mobile_rail_keeps_primary_view_switcher_reachable(self):
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")
        mobile = base[base.rindex("@media (max-width: 900px)"):]

        self.assertNotIn(".rail { display: none; }", mobile)
        self.assertRegex(
            mobile,
            r"\.rail\s*\{[^}]*position:\s*fixed;[^}]*bottom:\s*0;",
        )
        self.assertRegex(
            mobile,
            r"\.rail-nav\s*\{[^}]*flex-direction:\s*row;",
        )
        self.assertRegex(
            mobile,
            r"\.rail-foot\s*\{\s*display:\s*none;",
        )
        self.assertIn(
            "padding-bottom: calc(76px + env(safe-area-inset-bottom))",
            mobile,
        )

    def test_command_search_and_quick_actions_share_one_width_track(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        command_column = theme_block(ops, ".vh-right")
        self.assertIn("width: min(100%, 400px)", command_column)
        self.assertIn("flex: 0 1 400px", command_column)
        self.assertIn("padding-top: 28px", command_column)
        self.assertIn("width: 100%", theme_block(ops, ".cmdk-trigger"))

        actions = theme_block(base, ".quick-actions")
        self.assertIn("display: grid", actions)
        self.assertIn("grid-template-columns: repeat(4, minmax(0, 1fr))", actions)
        self.assertIn("width: 100%", actions)
        self.assertIn("justify-content: center", theme_block(base, ".qa-chip"))
        self.assertRegex(
            ops,
            r"(?s)@media \(max-width: 900px\)\s*\{.*?"
            r"\.vh-right\s*\{[^}]*padding-top:\s*0;",
        )

    def test_service_kpi_sparklines_do_not_change_row_height(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        kpi = theme_block(ops, ".ov")
        self.assertIn("height: 92px", kpi)
        self.assertNotIn("min-height", kpi)

        spark = theme_block(base, ".spark")
        for declaration in (
            "position: absolute",
            "left: 58px",
            "right: 16px",
            "bottom: 9px",
            "height: 14px",
            "margin: 0",
        ):
            self.assertIn(declaration, spark)

        spark_line = theme_block(base, ".spark polyline")
        self.assertIn("stroke-linecap: round", spark_line)
        self.assertNotIn("stroke-dasharray", spark_line)
        self.assertNotIn("animation:", spark_line)
        self.assertNotIn("@keyframes telemetry-dash", ops)

    def test_service_table_actions_wrap_within_desktop_tracks_and_fallback_tones(self):
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")
        base = (ROOT / "static/base.css").read_text(encoding="utf-8")

        for stylesheet in (ops, base):
            actions_match = re.search(
                r"(?m)^\.c-act\s*\{(?P<body>[^}]+)\}",
                stylesheet,
            )
            self.assertIsNotNone(actions_match)
            actions = actions_match.group("body")
            self.assertIn("flex-wrap: wrap", actions)
            self.assertIn("row-gap: 4px", actions)
            self.assertIn("min-width: 0", actions)
            body_row_match = re.search(
                r"(?m)^\.tbl-body \.tr\s*\{(?P<body>[^}]+)\}",
                stylesheet,
            )
            self.assertIsNotNone(body_row_match)
            self.assertIn("padding-block: 6px", body_row_match.group("body"))

        ops_row = theme_block(ops, ".tr")
        self.assertIn("min-height: 50px", ops_row)
        self.assertNotRegex(ops_row, r"(?<!min-)height:")

        track_matches = re.findall(
            r"\.tbl:not\(\.tbl-watch\) \.tr\s*\{\s*grid-template-columns:\s*([^;]+);",
            base,
        )
        self.assertEqual(len(track_matches), 3)

        def parse_min_px(track_list):
            tokens = re.findall(r"minmax\((\d+)px,[^)]+\)|(\d+)px", track_list)
            return [int(a or b) for a, b in tokens]

        tier_mins = [parse_min_px(tracks) for tracks in track_matches]
        for mins in tier_mins:
            self.assertGreaterEqual(mins[-1], 152)

        def min_table_width(mins):
            return sum(mins) + 10 * (len(mins) - 1) + 32 + 2

        viewport_checks = [
            (1440, tier_mins[0], 76, 56, 352),
            (1401, tier_mins[0], 76, 56, 352),
            (1366, tier_mins[1], 76, 56, 0),
            (1281, tier_mins[1], 76, 56, 0),
            (1080, tier_mins[2], 76, 56, 0),
            (901, tier_mins[2], 76, 56, 0),
            (861, tier_mins[2], 0, 36, 0),
        ]
        for vw, mins, rail, pad_x, side in viewport_checks:
            available = vw - rail - pad_x - side - 10
            self.assertLessEqual(
                min_table_width(mins),
                available,
                f"Service table overflows at {vw}px: min={min_table_width(mins)} > avail={available}",
            )

        self.assertIn("var(--cyan, var(--accent))", base)
        self.assertIn("var(--purple, var(--accent))", base)
        self.assertNotIn("var(--cyan)", base)
        self.assertNotIn("var(--purple)", base)

    def test_launchpad_cards_have_keyboard_sorting_contract(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        source = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        self.assertIn('id="reorderInstructions"', html)
        self.assertIn('id="reorderStatus"', html)
        self.assertIn("card.addEventListener('keydown', cardSortKeyDown)", source)
        self.assertIn("finishKeyboardSort(false)", source)
        self.assertIn("pointercancel', onCancel", source)
        self.assertNotIn("pointercancel', onUp", source)

    def test_mobile_pointer_sorting_binds_one_owner_and_lost_capture(self):
        source = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        self.assertIn("const pointerSortSession = new PointerSortSession()", source)
        self.assertIn("pointerSortSession.reserve(pointerId)", source)
        self.assertIn("drag.pointerId !== pointerId", source)
        self.assertIn("lostpointercapture', onLostCapture", source)
        self.assertIn("beginDrag(card, ev, pointerId)", source)

    def test_add_cards_remain_mounted_during_refresh(self):
        source = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        body = source.split("export function renderLaunchpad(", 1)[1].split("\n}", 1)[0]
        for grid in ("svcGrid", "taskGrid", "programGrid"):
            self.assertIn(f"reconcile({grid},", body)
        for method in ("remove", "prepend", "append"):
            self.assertNotIn(f".{method}(", body)

    def test_launchpad_cards_expose_runtime_and_privilege_sources(self):
        source = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        ops = (ROOT / "static/themes/ops.css").read_text(encoding="utf-8")

        self.assertIn("runtimeBadge = el('span', 'runtime-badge')", source)
        for runtime_class in (
            "runtime-managed",
            "runtime-task",
            "runtime-scheduled",
            "runtime-docker",
            "runtime-program",
            "runtime-elevated",
        ):
            self.assertIn("classList.toggle('" + runtime_class + "'", source)
            self.assertIn(".app-card." + runtime_class, ops)
        for label in (
            "本地受管",
            "本地任务",
            "计划任务",
            "Docker",
            "常规启动",
            "管理员启动",
        ):
            self.assertIn(label, source)

    def test_service_load_kpis_name_their_scope_and_deduplicate_pids(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")

        self.assertEqual(html.count('<div class="ov-label">服务 CPU</div>'), 2)
        self.assertEqual(html.count('<div class="ov-label">服务内存</div>'), 2)
        self.assertNotIn('<div class="ov-label">总 CPU</div>', html)
        self.assertNotIn('<div class="ov-label">总内存</div>', html)
        self.assertIn("const seenPids = new Set()", launchpad)
        self.assertIn("const seenPids = new Set()", services)

    def test_service_cpu_kpis_normalize_for_logical_core_capacity(self):
        launchpad = (ROOT / "static/js/launchpad.js").read_text(encoding="utf-8")
        services = (ROOT / "static/js/services.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")

        for source in (launchpad, services, widgets):
            self.assertIn("normalizeHostCpuPercent", source)
            self.assertIn("logicalCpuCount", source)
            self.assertIn("navigator.hardwareConcurrency", source)
        self.assertIn("serviceCpuPercent(svc.cpu)", services)
        self.assertIn("serviceCpuPercent(w.cpu)", services)
        self.assertIn("const seenPids = new Set()", widgets)

    def test_optional_appearance_section_and_unified_brand_assets_exist(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        css = (ROOT / "static/base.css").read_text(encoding="utf-8")
        self.assertIn('id="appearanceDetails"', html)
        self.assertIn('class="appearance-disclosure-closed">展开设置</span>', html)
        self.assertIn('class="appearance-disclosure-open">收起设置</span>', html)
        self.assertIn('id="appearanceChevron"', html)
        self.assertIn("icon('chevron-down', 16)", overlays)
        self.assertIn(".appearance-details[open] .appearance-chevron", css)
        self.assertIn("transform: rotate(180deg)", css)
        self.assertIn('/assets/brand-mark.png', html)
        self.assertIn('/assets/favicon-32.png', html)
        for name in (
            "brand-mark.png",
            "console-app-icon.png",
            "favicon-32.png",
            "favicon.ico",
            "apple-touch-icon.png",
        ):
            with self.subTest(name=name):
                self.assertTrue((ROOT / "static/assets" / name).is_file())

    def test_browser_control_session_bootstraps_from_one_time_fragment(self):
        app = (ROOT / "static/app.js").read_text(encoding="utf-8")
        core = (ROOT / "static/js/core.js").read_text(encoding="utf-8")

        self.assertIn("bootstrapControlSession", app)
        self.assertIn("await bootstrapControlSession()", app)
        self.assertIn("window.location.hash", core)
        self.assertIn("'/api/session/bootstrap'", core)
        self.assertIn("history.replaceState", core)
        self.assertNotIn("localStorage.setItem('console-control", core)

    def test_settings_can_upgrade_the_protected_elevation_broker(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")
        widgets = (ROOT / "static/js/widgets.js").read_text(encoding="utf-8")

        self.assertIn('id="setBrokerUpgrade"', html)
        self.assertIn("openBrokerPassword('install')", widgets)
        self.assertIn("openBrokerPassword(mode", overlays)
        self.assertIn("mode === 'install'", overlays)

    def test_command_editing_parses_structured_spec_live_and_before_save(self):
        core = (ROOT / "static/js/core.js").read_text(encoding="utf-8")
        overlays = (ROOT / "static/js/overlays.js").read_text(encoding="utf-8")

        for snippet in (
            "async function req(method, path, body, timeoutMs = REQUEST_TIMEOUT_MS, { readonly = false } = {})",
            "if (!readonly) mutationEpoch += 1;",
            "export const postReadonly = (p, b = {}, timeoutMs) =>",
        ):
            self.assertIn(snippet, core)

        for snippet in (
            "postReadonly",
            "let commandSpecSource = null;",
            "let commandParseSeq = 0;",
            "let commandParseTimer = null;",
            "let commandSpecDirty = false;",
            "let contextValidationDirty = false;",
            "function cancelPendingCommandParse()",
            "function resetCommandParse()",
            "function isElevatedTaskMode()",
            "function hasTrustedElevatedTaskSource()",
            "function shouldParseTextCommand()",
            "function canPreflightCommandSpec()",
            "async function parseCurrentCommand({ silent = true, mode = 'text' } = {})",
            "function scheduleCommandParse(delayMs = 220, mode = 'text')",
            "postReadonly('/api/command/parse', payload)",
            "commandSpec: requestSpec, cwd, kind, elevated",
            "if (seq !== commandParseSeq || !appModalMask.classList.contains('open')",
            "setStructuredCommand(result.commandSpec, result.platformCompatibility, 'parsed');",
            "if (selectedCommandSpec) body.commandSpec = selectedCommandSpec;",
            "function handleModalKindChange(nextKind)",
            "function captureSaveDraftSnapshot()",
            "function sameSaveDraftSnapshot(a, b)",
        ):
            self.assertIn(snippet, overlays)

        parse_fn = re.search(
            r"async function parseCurrentCommand\([^)]*\) \{(?P<body>.*?)\n\}",
            overlays,
            re.DOTALL,
        )
        self.assertIsNotNone(parse_fn)
        parse_body = parse_fn.group("body")
        self.assertNotIn("fCmd.value =", parse_body)
        self.assertIn("(fCwd.value.trim() || null) !== cwd", parse_body)
        self.assertIn("modalKind !== kind", parse_body)
        self.assertIn("(modalKind === 'task' && fElevated.checked && !externalResourceMode()) !== elevated", parse_body)

        # modalLifecycleChanged 对所有类型同步对比 commandSpec
        lifecycle_fn = re.search(
            r"function modalLifecycleChanged\(\) \{(?P<body>.*?)\n\}",
            overlays,
            re.DOTALL,
        )
        self.assertIsNotNone(lifecycle_fn)
        lifecycle_body = lifecycle_fn.group("body")
        self.assertIn("JSON.stringify(selectedCommandSpec) !==", lifecycle_body)
        self.assertNotIn(
            "((modalKind === 'program' || (modalKind === 'task' && fElevated.checked))\n      && JSON.stringify(selectedCommandSpec)",
            lifecycle_body,
        )

        # fCmd 输入清空来源并触发文本解析；fCwd 与 fElevated 走上下文重预检而非覆盖 commandSpec
        self.assertIn(
            "fCmd.addEventListener('input', () => {\n"
            "    clearFieldError(fCmd);\n"
            "    commandSpecSource = null;\n"
            "    commandSpecDirty = true;\n"
            "    setStructuredCommand(null, null);\n"
            "    refreshEditSaveMode();\n"
            "    if (shouldParseTextCommand()) {\n"
            "      scheduleCommandParse(220, 'text');",
            overlays,
        )
        self.assertIn(
            "fCwd.addEventListener('input', () => {\n"
            "    invalidateCommandCompatibility();\n"
            "    scheduleCommandRevalidateForContextChange(220);",
            overlays,
        )
        self.assertIn(
            "fCwd.value = r.path;\n"
            "        invalidateCommandCompatibility();\n"
            "        scheduleCommandRevalidateForContextChange(220);",
            overlays,
        )
        self.assertIn(
            "fElevated.addEventListener('change', () => {\n"
            "    cancelPendingCommandParse();\n"
            "    invalidateCommandCompatibility();\n"
            "    setModalKind(modalKind);\n"
            "    refreshEditSaveMode();",
            overlays,
        )

        # Windows 下仅停服 legacy-posix 卡片自动复检，不触碰运行中服务
        open_fn = re.search(
            r"export function openAppModal\([^)]*\) \{(?P<body>.*?)\n\}",
            overlays,
            re.DOTALL,
        )
        self.assertIsNotNone(open_fn)
        open_body = open_fn.group("body")
        self.assertIn("app.commandSpec.mode === 'legacy-posix'", open_body)
        self.assertIn("!(app && app.running)", open_body)
        self.assertIn("currentPlatform() === 'windows'", open_body)
        self.assertIn("scheduleCommandParse(0, 'text');", open_body)

        # saveApp 快照保护、管理员来源校验及停服 legacy-posix 兜底解析
        save_fn = re.search(
            r"async function saveApp\(\) \{(?P<body>.*?)\n\}",
            overlays,
            re.DOTALL,
        )
        self.assertIsNotNone(save_fn)
        save_body = save_fn.group("body")
        parse_idx = save_body.index("await parseCurrentCommand(")
        blocked_idx = save_body.index("if (compatibilityStatus(selectedCompatibility) === 'blocked')")
        elevated_idx = save_body.index("if (isElevatedTaskMode() && !validateElevatedTaskCommandSpec())")
        self.assertLess(parse_idx, blocked_idx)
        self.assertLess(blocked_idx, elevated_idx)
        self.assertIn("!(editingAppOriginal && editingAppOriginal.running)", save_body)
        self.assertIn("captureSaveDraftSnapshot()", save_body)
        self.assertIn("sameSaveDraftSnapshot(draftBeforeParse, captureSaveDraftSnapshot())", save_body)
        self.assertIn("setKindButtonsDisabled(true);", save_body)
        self.assertIn("const needsContextValidation = !needsTextParse", save_body)
        self.assertIn("contextValidationDirty", save_body)
        self.assertIn(
            "fieldError(fCmd, commandCompatibility.textContent || '当前命令或路径不可用，请先修正')",
            save_body,
        )

    def test_command_editing_runtime_behavior_in_node(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node runtime is required for frontend behavioral tests")
        core_url = (ROOT / "static/js/core.js").as_uri()
        overlays_url = (ROOT / "static/js/overlays.js").as_uri()

        script = r"""
import assert from "node:assert/strict";

class StubClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  add(...cls) { cls.filter(Boolean).forEach(c => this.set.add(c)); }
  remove(...cls) { cls.forEach(c => this.set.delete(c)); }
  toggle(c, force) {
    const next = force === undefined ? !this.set.has(c) : !!force;
    if (next) this.set.add(c); else this.set.delete(c);
    return next;
  }
  contains(c) { return this.set.has(c); }
}

class StubElement {
  constructor(tag = "div", id = "", className = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = className;
    this.classList = new StubClassList(this);
    if (className) className.split(/\s+/).forEach(c => this.classList.add(c));
    this.children = [];
    this.listeners = new Map();
    this.attributes = new Map();
    this.dataset = {};
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.readOnly = false;
    this.hidden = false;
    this.open = false;
    this.inert = false;
    this.textContent = "";
    this.innerHTML = "";
    this.title = "";
    this.placeholder = "";
    this.files = [];
    this.isConnected = true;
    this.scrollHeight = 0;
    this.scrollTop = 0;
    this.clientHeight = 0;
  }
  get firstChild() { return this.children[0] || null; }
  appendChild(child) { this.children.push(child); return child; }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) this.children.splice(idx, 1);
    return child;
  }
  replaceChildren(...nodes) { this.children = [...nodes]; }
  append(...nodes) { this.children.push(...nodes); }
  setAttribute(k, v) { this.attributes.set(k, String(v)); }
  getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
  removeAttribute(k) { this.attributes.delete(k); }
  focus() { globalThis.document.activeElement = this; }
  click() { if (!this.disabled) this.dispatch("click"); }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this.listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx >= 0) arr.splice(idx, 1);
  }
  dispatch(type, extra = {}) {
    const event = { type, target: this, preventDefault() {}, ...extra };
    for (const fn of [...(this.listeners.get(type) || [])]) fn(event);
  }
  querySelectorAll(sel) {
    const results = [];
    const match = node => {
      if (!(node instanceof StubElement)) return false;
      if (sel.startsWith(".")) return node.classList.contains(sel.slice(1));
      if (sel.startsWith("#")) return node.id === sel.slice(1);
      return node.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = node => {
      for (const child of node.children) {
        if (match(child)) results.push(child);
        if (child instanceof StubElement) walk(child);
      }
    };
    walk(this);
    return results;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

const elementsById = new Map();
function makeEl(id, tag = "div", cls = "") {
  const node = new StubElement(tag, id, cls);
  elementsById.set(id, node);
  return node;
}

const ids = [
  "toast", "appModalMask", "appModal", "appModalTitle",
  "fName", "fCmd", "fCwd", "fPort", "kindRow", "portField", "fCmdLabel",
  "fOpenUrl", "scheduledTaskField", "fScheduledTaskPath", "btnRefreshScheduledTasks",
  "dockerResourceField", "fDockerResource", "btnRefreshDockerResources",
  "cwdField", "programArgsField", "fProgramArgs", "elevatedField", "fElevated",
  "btnPickScript", "btnPickCwd", "btnDetectProject", "detectPanel", "detectSummary",
  "detectFiles", "detectList", "iconFile", "btnPickIcon", "btnRemoveIcon",
  "glyphGrid", "iconPreview", "iconPreviewImg", "iconPreviewGlyph", "iconPreviewTxt",
  "appearanceDetails", "appearanceChevron", "appCancel", "appSave",
  "appStopEdit", "editRunningNotice", "commandCompatibility",
  "confirmMask", "confirmTitle", "confirmBody", "forceRow", "forceCheck",
  "confirmCancel", "confirmOk", "drawerMask", "logDrawer", "drawerTitle",
  "drawerClose", "logBody", "logPre", "logSourceStatus", "logSourceText",
  "logTaskHistoryEnable", "brokerPasswordMask", "brokerPasswordTitle",
  "brokerPasswordNote", "brokerPassword", "brokerPasswordConfirmField",
  "brokerPasswordConfirm", "brokerPasswordCancel", "brokerPasswordSubmit",
];
for (const id of ids) makeEl(id);

const kindRow = elementsById.get("kindRow");
const kindButtons = {};
for (const k of ["service", "task", "program"]) {
  const btn = new StubElement("button", "", "kind-btn");
  btn.dataset.kind = k;
  kindRow.appendChild(btn);
  kindButtons[k] = btn;
}

const shellEl = new StubElement("div", "", "shell");
const docListeners = new Map();
const store = new Map();
globalThis.localStorage = {
  getItem: k => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: k => store.delete(k),
};
globalThis.window = {
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  location: { hash: "", pathname: "/", search: "", href: "http://127.0.0.1/" },
  LUCIDE: {},
  __poll: async () => true,
  __streamLive: () => false,
};
globalThis.location = globalThis.window.location;
globalThis.document = {
  documentElement: { dataset: {} },
  activeElement: null,
  hidden: false,
  querySelector(sel) {
    if (sel === ".shell") return shellEl;
    if (sel.startsWith("#")) return elementsById.get(sel.slice(1)) || null;
    return null;
  },
  createElement(tag) { return new StubElement(tag); },
  createTextNode(txt) { return { textContent: String(txt) }; },
  addEventListener(type, fn) {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  },
};
globalThis.requestAnimationFrame = cb => setTimeout(cb, 0);

let fetchHandler = async () => ({ status: 200, ok: true, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ok: true }) });
globalThis.fetch = async (url, opt = {}) => {
  const parsedBody = opt.body instanceof Blob ? opt.body : opt.body ? JSON.parse(opt.body) : null;
  return fetchHandler(url, opt.method || "GET", parsedBody);
};
function jsonResp(obj, status = 200) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => obj,
    text: async () => JSON.stringify(obj),
  };
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

const core = await import(__CORE_URL__);
const overlays = await import(__OVERLAYS_URL__);

core.state.data = {
  platform: "windows",
  capabilities: {
    launch_managed: true,
    stop_managed: true,
    force_stop_managed: true,
    attach_external: false,
    monitor_scheduled_tasks: false,
    monitor_docker: false,
  },
  apps: [],
  elevationBroker: { sessionAuthorized: true },
};

const btnAddService = new StubElement("button");
const btnAddTask = new StubElement("button");
const btnAddProgram = new StubElement("button");
overlays.initAppModal({ onAddService: btnAddService, onAddTask: btnAddTask, onAddProgram: btnAddProgram });

const fName = elementsById.get("fName");
const fCmd = elementsById.get("fCmd");
const fCwd = elementsById.get("fCwd");
const fElevated = elementsById.get("fElevated");
const appSave = elementsById.get("appSave");
const btnPickScript = elementsById.get("btnPickScript");
const commandCompatibility = elementsById.get("commandCompatibility");
const toastEl = elementsById.get("toast");

// Scenario 1: 编辑 fCmd 触发文本模式 /api/command/parse，不递增 mutationEpoch，保存携带结构化 commandSpec
{
  const calls = [];
  const expectedSpec = { mode: "direct", executable: "python", args: ["app.py"], needsReview: false };
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/command/parse") {
      return jsonResp({ ok: true, command: "python app.py", commandSpec: expectedSpec, platformCompatibility: { status: "ready", reasons: [] } });
    }
    if (url === "/api/apps" && method === "POST") {
      return jsonResp({ ok: true, id: "app1", ...body, running: false });
    }
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  const epochBefore = core.currentMutationEpoch();
  overlays.openAppModal(null, "service");
  fName.value = "API";
  fCmd.value = "python app.py";
  fCmd.dispatch("input");
  await sleep(270);
  const parseCalls = calls.filter(c => c.url === "/api/command/parse");
  assert.equal(parseCalls.length, 1);
  assert.equal(parseCalls[0].body.command, "python app.py");
  assert.equal("commandSpec" in parseCalls[0].body, false);
  assert.equal(core.currentMutationEpoch(), epochBefore, "readonly parse must not bump mutationEpoch");
  appSave.click();
  await sleep(30);
  const saveCalls = calls.filter(c => c.url === "/api/apps");
  assert.equal(saveCalls.length, 1);
  assert.deepEqual(saveCalls[0].body.commandSpec, expectedSpec);
  assert.equal(core.currentMutationEpoch(), epochBefore + 1, "save POST must bump mutationEpoch");
}

// Scenario 2: 仅改 fCwd 发送 { commandSpec } 上下文重预检且不覆盖原 selectedCommandSpec（无反斜杠倍增）
{
  const calls = [];
  const originalSpec = {
    mode: "direct",
    executable: "C:\\Tools\\node.exe",
    args: ["C:\\Work\\app\\index.js", "--flag=a\\b"],
    needsReview: false,
  };
  const mutatedServerSpec = {
    mode: "direct",
    executable: "C:\\\\Tools\\\\node.exe",
    args: ["CORRUPTED"],
    needsReview: false,
  };
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/command/parse") {
      return jsonResp({ ok: true, commandSpec: mutatedServerSpec, platformCompatibility: { status: "ready", reasons: [] } });
    }
    if (url === "/api/apps/app2" && method === "PUT") {
      return jsonResp({ ok: true, id: "app2", ...body, running: false });
    }
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  overlays.openAppModal({
    id: "app2",
    name: "Node App",
    kind: "service",
    command: "\"C:\\Tools\\node.exe\" \"C:\\Work\\app\\index.js\" \"--flag=a\\b\"",
    cwd: "C:\\Work\\app",
    commandSpec: originalSpec,
    platformCompatibility: { status: "ready", reasons: [] },
    running: false,
    elevated: false,
    lifecycleStatus: "stopped",
    controlAvailable: true,
  });
  fCwd.value = "C:\\Work\\app2";
  fCwd.dispatch("input");
  await sleep(270);
  const parseCalls = calls.filter(c => c.url === "/api/command/parse");
  assert.equal(parseCalls.length, 1);
  assert.equal("command" in parseCalls[0].body, false, "context preflight must not send command text");
  assert.deepEqual(parseCalls[0].body.commandSpec, originalSpec);
  assert.equal(parseCalls[0].body.cwd, "C:\\Work\\app2");
  appSave.click();
  await sleep(30);
  const putCalls = calls.filter(c => c.url === "/api/apps/app2");
  assert.equal(putCalls.length, 1);
  assert.deepEqual(putCalls[0].body.commandSpec, originalSpec, "original commandSpec must stay untouched without backslash doubling");
}

// Scenario 3: 手填任务后勾选管理员不自动生成 reviewed spec，保存被拦截提示重新选择脚本
{
  const calls = [];
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/command/parse") {
      return jsonResp({
        ok: true,
        commandSpec: { mode: "powershell", script: "C:\\scripts\\a.ps1", args: [], needsReview: false },
        platformCompatibility: { status: "ready", reasons: [] },
      });
    }
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  // Subcase 3a: 手填文本并完成文本解析(source=parsed)后勾选管理员
  overlays.openAppModal(null, "task");
  fName.value = "Admin Job";
  fCmd.value = "powershell -File C:\\scripts\\a.ps1";
  fCmd.dispatch("input");
  await sleep(270);
  assert.equal(calls.length, 1);
  fElevated.checked = true;
  fElevated.dispatch("change");
  await sleep(60);
  assert.equal(calls.length, 1, "checking elevated on parsed task must not call /api/command/parse");
  assert.match(toastEl.textContent, /选择脚本/);
  appSave.click();
  await sleep(30);
  assert.equal(calls.length, 1, "saveApp must intercept elevated task from parsed source");
  assert.match(toastEl.textContent, /选择脚本/);
  assert.equal(fCmd.classList.contains("invalid"), true);
  overlays.closeAppModal();

  // Subcase 3b: 手填文本尚未防抖完成即勾选管理员，不发任何解析请求且保存被拦截
  calls.length = 0;
  overlays.openAppModal(null, "task");
  fName.value = "Admin Job 2";
  fCmd.value = "cmd /c backup.bat";
  fCmd.dispatch("input");
  fElevated.checked = true;
  fElevated.dispatch("change");
  await sleep(270);
  assert.equal(calls.length, 0, "checking elevated before debounce must cancel text parse");
  appSave.click();
  await sleep(30);
  assert.equal(calls.length, 0, "saveApp must not auto-parse manual text for elevated task");
  assert.match(toastEl.textContent, /选择脚本/);
  overlays.closeAppModal();
}

// Scenario 4: 管理员 task 触发 blocked 后切回 service 立即解除 blocked 且丢弃延迟到达的旧响应
{
  const calls = [];
  const pickedSpec = { mode: "cmd", script: "C:\\scripts\\run.bat", args: [], needsReview: false };
  let delayedTaskPreflight = null;
  let servicePreflightSeen = deferred();
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/pick") {
      return jsonResp({
        ok: true,
        path: "C:\\scripts\\run.bat",
        command: "cmd /c C:\\scripts\\run.bat",
        dir: "C:\\scripts",
        stem: "run",
        commandSpec: pickedSpec,
        platformCompatibility: { status: "ready", reasons: [] },
      });
    }
    if (url === "/api/command/parse") {
      if (body.kind === "task" && body.elevated === true) {
        if (!delayedTaskPreflight) {
          return jsonResp({
            ok: true,
            commandSpec: pickedSpec,
            platformCompatibility: { status: "blocked", reasons: [{ code: "ELEVATED_TASK_COMMAND_INVALID", message: "管理员脚本不可用" }] },
          });
        }
        return delayedTaskPreflight.promise;
      }
      if (body.kind === "service" && body.elevated === false) {
        servicePreflightSeen.resolve(body);
        return jsonResp({
          ok: true,
          commandSpec: pickedSpec,
          platformCompatibility: { status: "ready", reasons: [] },
        });
      }
    }
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  overlays.openAppModal(null, "task");
  btnPickScript.click();
  await sleep(30);
  fElevated.checked = true;
  fElevated.dispatch("change");
  await sleep(40);
  assert.equal(appSave.disabled, true, "blocked elevated task must disable save");
  assert.equal(commandCompatibility.classList.contains("blocked"), true);

  // 发起一个延迟返回 blocked 的在途 task+elevated 请求，然后立即切回 service
  delayedTaskPreflight = deferred();
  fCwd.value = "C:\\scripts\\sub";
  fCwd.dispatch("input");
  await sleep(260);
  kindButtons.service.click();
  assert.equal(appSave.disabled, false, "switching back to service must immediately clear blocked");
  assert.equal(commandCompatibility.classList.contains("blocked"), false);
  assert.equal(commandCompatibility.hidden, true);

  const serviceBody = await servicePreflightSeen.promise;
  assert.deepEqual(serviceBody.commandSpec, pickedSpec);
  assert.equal(serviceBody.kind, "service");
  assert.equal(serviceBody.elevated, false);
  await sleep(30);

  // 旧的 task+elevated blocked 响应延迟到达，必须被丢弃
  delayedTaskPreflight.resolve(jsonResp({
    ok: true,
    commandSpec: pickedSpec,
    platformCompatibility: { status: "blocked", reasons: [{ code: "STALE", message: "旧响应" }] },
  }));
  await sleep(30);
  assert.equal(appSave.disabled, false, "stale blocked response must be discarded");
  assert.equal(commandCompatibility.classList.contains("blocked"), false);
  overlays.closeAppModal();
}

// Scenario 5: Windows 运行中 legacy-posix 卡仅改名不自动解析也不覆盖 commandSpec
{
  const calls = [];
  const legacySpec = { mode: "legacy-posix", text: "npm run dev", needsReview: true };
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/apps/run1" && method === "PUT") {
      return jsonResp({ ok: true, id: "run1", ...body, running: true });
    }
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  overlays.openAppModal({
    id: "run1",
    name: "Old Name",
    kind: "service",
    command: "npm run dev",
    cwd: "C:\\Work\\web",
    commandSpec: legacySpec,
    platformCompatibility: { status: "needs_review", reasons: [] },
    running: true,
    elevated: false,
    lifecycleStatus: "running",
    controlAvailable: true,
    runtimeIdentity: { generationId: "12345678-1234-4123-8123-123456789abc" },
  });
  await sleep(50);
  assert.equal(calls.length, 0, "opening running legacy-posix card must not auto-parse");
  fName.value = "Renamed Running";
  fName.dispatch("input");
  assert.equal(appSave.disabled, false, "renaming running card must remain saveable without stop");
  appSave.click();
  await sleep(30);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/api/apps/run1");
  assert.deepEqual(calls[0].body.commandSpec, legacySpec);
}

// Scenario 6: saveApp 等待解析期间禁用 kind 按钮，若草稿被改则中止保存并恢复状态
{
  const calls = [];
  const pendingParse = deferred();
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/command/parse") return pendingParse.promise;
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  overlays.openAppModal(null, "service");
  fName.value = "Draft A";
  fCmd.value = "python worker.py";
  fCmd.dispatch("input");
  appSave.click();
  await sleep(10);
  assert.equal(kindButtons.task.disabled, true, "kind buttons must be disabled while awaiting save parse");
  fName.value = "Draft B";
  pendingParse.resolve(jsonResp({
    ok: true,
    commandSpec: { mode: "direct", executable: "python", args: ["worker.py"], needsReview: false },
    platformCompatibility: { status: "ready", reasons: [] },
  }));
  await sleep(30);
  assert.equal(calls.filter(c => c.url === "/api/apps").length, 0, "draft change during await must abort save");
  assert.equal(kindButtons.task.disabled, false, "kind buttons must re-enable after aborted save");
  assert.equal(appSave.disabled, false);
  overlays.closeAppModal();
}

// Scenario 7: 慢响应上下文预检（防抖已触发且未返回时点保存）不得提前 PUT；ready 放行，blocked 阻止
{
  const spec = { mode: "direct", executable: "C:\\Tools\\node.exe", args: ["server.js"], needsReview: false };

  // Subcase 7a: 慢响应最终 resolve 为 ready -> 未 resolve 前绝不 PUT，resolve 后才 PUT
  {
    const calls = [];
    const parseDeferreds = [];
    fetchHandler = async (url, method, body) => {
      calls.push({ url, method, body });
      if (url === "/api/command/parse") {
        const d = deferred();
        parseDeferreds.push(d);
        return d.promise;
      }
      if (url === "/api/apps/app7a" && method === "PUT") {
        return jsonResp({ ok: true, id: "app7a", ...body, running: false });
      }
      throw new Error("Unexpected fetch: " + method + " " + url);
    };
    overlays.openAppModal({
      id: "app7a",
      name: "Slow Ready App",
      kind: "service",
      command: "\"C:\\Tools\\node.exe\" server.js",
      cwd: "C:\\Work\\old",
      commandSpec: spec,
      platformCompatibility: { status: "ready", reasons: [] },
      running: false,
      elevated: false,
      lifecycleStatus: "stopped",
      controlAvailable: true,
    });
    fCwd.value = "C:\\Work\\slow-ready";
    fCwd.dispatch("input");
    await sleep(260);
    assert.equal(parseDeferreds.length, 1, "debounced context preflight should already be in flight");
    assert.equal(calls.filter(c => c.method === "PUT").length, 0);

    appSave.click();
    await sleep(20);
    assert.equal(calls.filter(c => c.method === "PUT").length, 0, "must not PUT while context preflight is unresolved");
    assert.equal(appSave.disabled, true, "save button must stay disabled while awaiting context preflight");
    assert.equal(kindButtons.task.disabled, true, "kind buttons must stay disabled while awaiting context preflight");
    assert.equal(parseDeferreds.length, 2, "saveApp must await active context validation");

    // 先让被取代的旧请求返回，仍不得触发 PUT
    parseDeferreds[0].resolve(jsonResp({
      ok: true,
      commandSpec: spec,
      platformCompatibility: { status: "blocked", reasons: [{ code: "STALE", message: "旧响应" }] },
    }));
    await sleep(20);
    assert.equal(calls.filter(c => c.method === "PUT").length, 0, "stale response must not release PUT");

    // 当前请求 resolve 为 ready 后才发出 PUT
    parseDeferreds[1].resolve(jsonResp({
      ok: true,
      commandSpec: spec,
      platformCompatibility: { status: "ready", reasons: [] },
    }));
    await sleep(30);
    const putCalls = calls.filter(c => c.url === "/api/apps/app7a" && c.method === "PUT");
    assert.equal(putCalls.length, 1, "PUT should be sent only after context preflight resolves ready");
    assert.equal(putCalls[0].body.cwd, "C:\\Work\\slow-ready");
    assert.deepEqual(putCalls[0].body.commandSpec, spec);
    assert.equal(appSave.disabled, false);
    assert.equal(kindButtons.task.disabled, false);
  }

  // Subcase 7b: 慢响应最终 resolve 为 blocked -> 阻止 PUT 且恢复 kind 按钮
  {
    const calls = [];
    const parseDeferreds = [];
    fetchHandler = async (url, method, body) => {
      calls.push({ url, method, body });
      if (url === "/api/command/parse") {
        const d = deferred();
        parseDeferreds.push(d);
        return d.promise;
      }
      throw new Error("Unexpected fetch: " + method + " " + url);
    };
    overlays.openAppModal({
      id: "app7b",
      name: "Slow Blocked App",
      kind: "service",
      command: "\"C:\\Tools\\node.exe\" server.js",
      cwd: "C:\\Work\\old",
      commandSpec: spec,
      platformCompatibility: { status: "ready", reasons: [] },
      running: false,
      elevated: false,
      lifecycleStatus: "stopped",
      controlAvailable: true,
    });
    fCwd.value = "C:\\Work\\slow-blocked";
    fCwd.dispatch("input");
    await sleep(260);
    assert.equal(parseDeferreds.length, 1);

    appSave.click();
    await sleep(20);
    assert.equal(calls.filter(c => c.method === "PUT").length, 0);
    assert.equal(parseDeferreds.length, 2);

    parseDeferreds[0].resolve(jsonResp({
      ok: true,
      commandSpec: spec,
      platformCompatibility: { status: "ready", reasons: [] },
    }));
    parseDeferreds[1].resolve(jsonResp({
      ok: true,
      commandSpec: spec,
      platformCompatibility: { status: "blocked", reasons: [{ code: "CWD_INVALID", message: "目录不可用" }] },
    }));
    await sleep(30);
    assert.equal(calls.filter(c => c.method === "PUT").length, 0, "blocked context preflight must block PUT");
    assert.equal(commandCompatibility.classList.contains("blocked"), true);
    assert.equal(fCmd.classList.contains("invalid"), true);
    assert.equal(appSave.disabled, true, "blocked status keeps save disabled");
    assert.equal(kindButtons.task.disabled, false, "kind buttons must re-enable after blocked save");
    overlays.closeAppModal();
  }
}

// Scenario 8: 上下文预检失败（网络异常 / ok:false）后点保存会重试，仍失败则不 PUT 并正常恢复状态
{
  const calls = [];
  const spec = { mode: "direct", executable: "C:\\Tools\\node.exe", args: ["server.js"], needsReview: false };
  let parseAttempt = 0;
  fetchHandler = async (url, method, body) => {
    calls.push({ url, method, body });
    if (url === "/api/command/parse") {
      parseAttempt += 1;
      if (parseAttempt === 1) {
        throw new Error("network down");
      }
      if (parseAttempt === 2) {
        return jsonResp({ ok: false, error: "预检服务暂不可用" }, 503);
      }
      return jsonResp({
        ok: true,
        commandSpec: spec,
        platformCompatibility: { status: "ready", reasons: [] },
      });
    }
    if (url === "/api/apps/app8" && method === "PUT") {
      return jsonResp({ ok: true, id: "app8", ...body, running: false });
    }
    throw new Error("Unexpected fetch: " + method + " " + url);
  };
  overlays.openAppModal({
    id: "app8",
    name: "Failed Preflight App",
    kind: "service",
    command: "\"C:\\Tools\\node.exe\" server.js",
    cwd: "C:\\Work\\old",
    commandSpec: spec,
    platformCompatibility: { status: "ready", reasons: [] },
    running: false,
    elevated: false,
    lifecycleStatus: "stopped",
    controlAvailable: true,
  });
  fCwd.value = "C:\\Work\\fail-cwd";
  fCwd.dispatch("input");
  await sleep(260);
  assert.equal(parseAttempt, 1, "debounced preflight should have attempted once and failed");
  assert.equal(calls.filter(c => c.method === "PUT").length, 0);

  // 第一次点击保存：重触发上下文预检，服务端返回 ok:false -> 不发 PUT 且按钮恢复
  appSave.click();
  await sleep(30);
  assert.equal(parseAttempt, 2, "saveApp must retry context preflight after earlier failure");
  assert.equal(calls.filter(c => c.method === "PUT").length, 0, "failed preflight must prevent PUT");
  assert.match(toastEl.textContent, /预检服务暂不可用/);
  assert.equal(appSave.disabled, false, "save button must recover after failed preflight");
  assert.equal(kindButtons.task.disabled, false, "kind buttons must recover after failed preflight");

  // 再次点击保存：证明 appSaving 已释放且 contextValidationDirty 仍为 true -> 重检成功后才发 PUT
  appSave.click();
  await sleep(30);
  assert.equal(parseAttempt, 3, "subsequent save must still re-validate until a valid response arrives");
  const putCalls = calls.filter(c => c.url === "/api/apps/app8" && c.method === "PUT");
  assert.equal(putCalls.length, 1, "PUT should succeed once context preflight recovers");
  assert.equal(putCalls[0].body.cwd, "C:\\Work\\fail-cwd");
  assert.deepEqual(putCalls[0].body.commandSpec, spec);
  assert.equal(appSave.disabled, false);
  assert.equal(kindButtons.task.disabled, false);
}

// A late save must upload A’s file without touching the new editor.
{
  const pending = deferred(), uploads = [];
  const card = id => ({ id, name: id, kind: "service", command: "demo", running: true });
  const file = elementsById.get("iconFile");
  const choose = id => {
    overlays.openAppModal(card(id));
    file.files = [new Blob([id], { type: "image/png" })];
    file.dispatch("change");
    return file.files[0];
  };
  fetchHandler = async (url, method, body) => {
    if (method === "PUT") return url === "/api/apps/A" ? pending.promise : jsonResp(card("B"));
    uploads.push([url, body]);
    return jsonResp({ ok: true });
  };
  const a = choose("A");
  appSave.click();
  overlays.closeAppModal();
  const b = choose("B");
  pending.resolve(jsonResp(card("A")));
  await sleep(10);
  assert.ok(elementsById.get("appModalMask").classList.contains("open"));
  assert.equal(fName.value, "B");
  assert.equal(appSave.disabled, false);
  appSave.click();
  await sleep(10);
  assert.deepEqual(uploads.map(([url]) => url), ["/api/apps/A/icon", "/api/apps/B/icon"]);
  assert.equal(uploads[0][1], a);
  assert.equal(uploads[1][1], b);
}

console.log("NODE_OVERLAYS_BEHAVIOR_OK");
process.exit(0);
"""
        script = script.replace("__CORE_URL__", json.dumps(core_url)).replace(
            "__OVERLAYS_URL__", json.dumps(overlays_url)
        )
        completed = subprocess.run(
            [node, "--input-type=module", "-e", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            f"Node behavioral test failed:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}",
        )
        self.assertIn("NODE_OVERLAYS_BEHAVIOR_OK", completed.stdout)


if __name__ == "__main__":
    unittest.main()
