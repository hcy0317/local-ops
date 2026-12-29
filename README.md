<div align="center">

**English** | [简体中文](./README.zh-CN.md)

<img src="./docs/assets/readme-banner.svg" alt="Local-Ops Tactical Console Banner" width="100%" />

# Local-Ops

**Zero-Build Tactical Local Service Control Plane for Windows 11 & macOS**

Event-driven **Python 3.12** runtime + native ES Modules tactical web UI · Windows **Job Object** process isolation & fixed **UAC Elevation Broker** · **Task Scheduler COM** & **Docker Compose v2** orchestration · Loopback-first security

![Python](https://img.shields.io/badge/Python-3.12%20ThreadingHTTP-3776AB?style=flat-square&logo=python&logoColor=white) ![Frontend](https://img.shields.io/badge/Frontend-Zero--Build%20ES%20Modules-06B6D4?style=flat-square) ![Windows](https://img.shields.io/badge/Windows-11%20x64%20Native%20Port-0078D6?style=flat-square&logo=windows&logoColor=white) ![macOS](https://img.shields.io/badge/macOS-12%2B%20Supported-111827?style=flat-square&logo=apple&logoColor=white) ![CI](https://img.shields.io/badge/CI-Ubuntu%20%C2%B7%20macOS%20%C2%B7%20Windows-22C55E?style=flat-square) [![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-f59e0b?style=flat-square)](./LICENSE)

[Why This Edition](#why-this-edition) · [Architecture](#architecture) · [Core Capabilities](#core-capabilities) · [Quick Start](#quick-start) · [Security Model](#security-model) · [Development & Build](#development--reproducible-build)

</div>

---

## Why This Edition

Originally derived from [laogou717/local-ops](https://github.com/laogou717/local-ops), this repository has been substantially architected into a **cross-platform local operations console** with first-class **Windows 11 x64 native engineering**, a redesigned **tactical ops UI**, event-driven SSE telemetry, and strict OS-level process/elevation boundaries—all without frontend bundlers, Node runtime dependencies, or external CDN calls.

| Dimension | Engineering Highlights |
| :--- | :--- |
| **Zero-Build Stack** | Python 3.12 `ThreadingHTTPServer` + pure HTML/CSS/JS ES Modules (`static/`), instant startup on `http://127.0.0.1:9600/` (auto-fallback `9600–9609`) |
| **Windows Native Process Runtime** | Dedicated runner + **Job Object** confinement, SID / generation / PID creation-time / HMAC receipt verification, Named Mutex single-writer, DACL owner enforcement |
| **Fixed Elevation Broker** | UAC-installed versioned admin broker pinned by package digest, HttpOnly session unlock, structured EXE allowlist & selector batching—zero arbitrary raw shell execution |
| **Native Task Scheduler & Docker** | Windows Task Scheduler COM inspection/run/stop/enable toggle (card deletion never deletes OS tasks) + Docker CLI / Compose v2 start/stop (no destructive `down`/`rm`/`prune`) |
| **Event-Driven State & Performance** | Merged process telemetry sampling, decoupled keepalive watchdog, live SSE state streaming, structured command parsing (`/api/command/parse`), and loopback-aware port conflict checks |
| **Read-Only Project Auto-Detection** | Inspects Node (`pnpm`/`bun`/`yarn`/`npm`), Hexo/Hugo/Jekyll, Python (`uv`/`poetry`/Django/FastAPI/Flask/Streamlit), Go, and Rust without installing dependencies or running code |

---

## Architecture

```mermaid
flowchart TB
  UI["Tactical Web Console<br/>(Native HTML/CSS/JS ES Modules · Themes · SSE)"] <-->|HTTP + EventStream| HTTP["localops/http/<br/>Routing · Auth · Loopback / Tailscale Guard"]
  HTTP --> Services["localops/services/<br/>Lifecycle · Keepalive · Diagnostics · Logs · State"]
  Services --> Telemetry["localops/telemetry/<br/>Merged Process Index · Identity & Observations"]
  Services --> Platform["localops/platform/<br/>OS Abstraction Layer"]

  subgraph WinNative["Windows 11 Native Plane (localops/windows/)"]
    Runner["Isolated Runner + Job Object<br/>SID · PID Creation Time · HMAC Receipts"]
    Broker["Fixed Elevation Broker<br/>Digest-Pinned · HttpOnly Unlock · Structured EXE"]
    Sched["Task Scheduler COM + Docker CLI/Compose v2"]
  end

  subgraph MacNative["macOS 12+ Plane"]
    MacProc["UID / Process Group / Token Control<br/>ps · lsof · osascript"]
  end

  Platform --> WinNative
  Platform --> MacNative
  Services <--> Store[("Local Data Dir (schema v5)<br/>config.json · icons/ · logs/")]
```

---

## Core Capabilities

- **Service Card Control (`schema v5`)**: Unified card model supporting `commandSpec`, `cwd`, `port`, `openUrl`, `scheduledTaskPath`, `dockerResource`, `elevated`, `keepAlive`, `pinned`, `promoted`, `hidden`, and `watchedKeywords`.
- **Tactical Terminal UI (`uiTheme=ops`)**: High-density responsive layout with live status telemetry, real-time log viewer, command parser assistant, and mobile-friendly navigation.
- **Keepalive & Exact Process Ownership**: Keepalive watchdog bound strictly to verified managed programs; port collision detection never serves as arbitrary process-kill authorization.
- **Cross-Platform Storage & Migration**:
  - **Windows**: `%LOCALAPPDATA%\LocalOps\` (`logs/` subdirectory); explicit macOS config import supported.
  - **macOS**: `~/Library/Application Support/总控台/` & `~/Library/Logs/总控台/`.
  - **Override**: `CONSOLE_DATA_DIR` and `CONSOLE_LOG_DIR`. Backup `config.json` / `.bak` and `icons/` (never migrate `runtime/` credentials).

---

## Quick Start

### Windows 11 (x64)

```powershell
git clone https://github.com/hcy0317/local-ops.git
cd local-ops

py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-windows.txt
.\.venv\Scripts\python.exe server.py
```

### macOS 12+

```bash
git clone https://github.com/hcy0317/local-ops.git
cd local-ops

python3 server.py
```

### Useful CLI Flags

| Flag | Description |
| :--- | :--- |
| `--no-browser` | Start the HTTP console without auto-opening the browser |
| `--preferred-port 9603` | Request a preferred loopback port (fallback scan `9600–9609`) |
| `--log-to-file` | Persist console runtime logs to `CONSOLE_LOG_DIR` (source mode) |
| `--prepare-storage` | Initialize storage directories & ACLs and exit |

---

## Security Model

- **Loopback-First Binding**: Listens only on loopback by default. Remote access via private Tailscale Serve requires explicit identity and proxy credentials; Tailscale Funnel and public Internet exposure are rejected (`localops/http/auth.py`).
- **Zero Arbitrary Shell Escalation**: On Windows, unmanaged external processes cannot be claimed or killed by port match; elevated operations require the installed digest-pinned broker with structured absolute-EXE specs.
- **ACLs & Single-Writer Integrity**: Windows Named Mutex enforces single-writer persistence; invalid DACL/owner states gracefully degrade to read-only protection.

Detailed Windows engineering contracts live under `docs/windows-elevation-broker.md`, `docs/windows-task-scheduler.md`, `docs/docker-resources.md`, and `docs/windows-port/`.

---

## Development & Reproducible Build

```bash
# Common syntax, contract & frontend checks
python tools/check_project.py --scope common

# Windows unit & contract test suite (in Windows venv)
.\.venv\Scripts\python.exe -m unittest discover -s tests/windows -p "test_*.py" -v
.\.venv\Scripts\python.exe -m unittest discover -s tests/contract -p "test_*.py" -v
.\.venv\Scripts\python.exe -m unittest tests.test_frontend tests.test_hardening.HttpSecurityTests -v

# Windows reproducible PyInstaller onedir archive + audit
.\.venv\Scripts\python.exe tools/build_windows.py build --output-dir dist/windows
.\.venv\Scripts\python.exe tools/build_windows.py audit --archive dist/windows/<archive>.zip
```

---

## Acknowledgements

- **[laogou717/local-ops](https://github.com/laogou717/local-ops)** (MIT License, `Copyright (c) 2026 laogou717`) — Original project creator, macOS prototype, and core local control-plane concept.
- **[Lucide Icons](https://lucide.dev/)** (ISC / Feather MIT) & **[Geist Mono](https://vercel.com/font)** (OFL 1.1) — Bundled icon set and monospace typography (full provenance in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) and [`ASSET_PROVENANCE.md`](./ASSET_PROVENANCE.md)).
- **Ecosystem & Tooling** — **[Python](https://www.python.org/)**, **[psutil](https://github.com/giampaolo/psutil)**, **[pywin32](https://github.com/mhammond/pywin32)**, **[PyInstaller](https://pyinstaller.org/)**, **[Docker](https://www.docker.com/)**, **[Tailscale](https://tailscale.com/)**, and **[DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)**.

---

## License

This fork's modifications, Windows 11 port, architecture refactoring, documentation, and combined derivative distribution are licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (`LicenseRef-MITNC-1.0`) — see [`./LICENSE`](./LICENSE).

| Scope | Terms Summary |
| :--- | :--- |
| **Everyone Else (Personal, Academic, Self-Hosted & Commercial)** | Full MIT-style freedoms subject to notice and Section 2 flow-down. |
| **Excluded Party (Section 2)** | All rights are reserved against **Anthropic, PBC** and its affiliates, crawlers/scrapers, training pipelines, and Claude-related model products, including an express **TDM** opt-out. |
| **Upstream & Third-Party Assets** | Original upstream portions from [laogou717/local-ops](https://github.com/laogou717/local-ops) preserve their original **MIT License** notice in [`./LICENSE`](./LICENSE); icons, fonts, and brand assets follow [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md). |
