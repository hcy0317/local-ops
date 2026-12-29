<div align="center">

[English](./README.md) | **简体中文**

<img src="./docs/assets/readme-banner.svg" alt="Local-Ops 战术本地运维总控台头图" width="100%" />

# Local-Ops

**面向 Windows 11 与 macOS 的零构建战术级本地服务总控台**

事件驱动 **Python 3.12** 服务端 + 原生 ES Modules 战术终端界面 · Windows **Job Object** 进程隔离与固定 **UAC 提权 Broker** · **Task Scheduler COM** 与 **Docker Compose v2** 编排 · 默认回环零公网暴露

![Python](https://img.shields.io/badge/Python-3.12%20ThreadingHTTP-3776AB?style=flat-square&logo=python&logoColor=white) ![Frontend](https://img.shields.io/badge/Frontend-%E9%9B%B6%E6%9E%84%E5%BB%BA%20ES%20Modules-06B6D4?style=flat-square) ![Windows](https://img.shields.io/badge/Windows-11%20x64%20%E5%8E%9F%E7%94%9F%E6%B7%B1%E5%BA%A6%E9%80%82%E9%85%8D-0078D6?style=flat-square&logo=windows&logoColor=white) ![macOS](https://img.shields.io/badge/macOS-12%2B%20%E6%94%AF%E6%8C%81-111827?style=flat-square&logo=apple&logoColor=white) ![CI](https://img.shields.io/badge/CI-Ubuntu%20%C2%B7%20macOS%20%C2%B7%20Windows-22C55E?style=flat-square) [![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-f59e0b?style=flat-square)](./LICENSE)

[版本演进](#版本定位与深度改造) · [系统架构](#系统架构) · [核心能力](#核心能力) · [快速启动](#快速启动) · [安全边界](#安全边界) · [开发与可复现打包](#开发与可复现打包)

</div>

---

## 版本定位与深度改造

本项目衍生自 [laogou717/local-ops](https://github.com/laogou717/local-ops)，已面向日常重度开发与工作站运维完成大幅架构重构：引入**原生 Windows 11 x64 控制面**、**战术终端 UI（`uiTheme=ops`）**、**事件驱动 SSE 状态推送与合并进程采样**，以及**强身份核验与受控提权边界**，全程保持零前端打包工具、零 Node 依赖、零外部 CDN 请求。

| 维度 | 核心工程实现 |
| :--- | :--- |
| **零构建轻量栈** | Python 3.12 `ThreadingHTTPServer` + 原生 HTML/CSS/JS ES Modules（`static/`），默认监听 `http://127.0.0.1:9600/`（自动回退 `9600–9609`） |
| **Windows 原生进程隔离** | 独立 runner + **Job Object** 托管，通过 SID、generation、PID 创建时间、HMAC 回执与 Job 成员多重复验；Named Mutex 单写与 DACL 权限守护 |
| **固定管理员提权 Broker** | 经 UAC 安装并按完整包摘要版本化，解锁绑定 HttpOnly 会话；仅接受绝对路径 EXE 与结构化选择器，彻底拒绝任意 raw shell |
| **原生计划任务与 Docker** | 通过 Task Scheduler COM 读取/运行/停止/启停计划任务（删卡绝不删系统任务）；Docker CLI / Compose v2 仅执行 `up --detach`/`start`/`stop`，拒绝 `down`/`rm`/`prune` |
| **事件驱动与性能优化** | 合并进程快照采样、解耦保活守护与 SSE 推送、结构化单行命令解析（`/api/command/parse`）及回环精确端口冲突判定 |
| **只读项目栈自动识别** | 不装依赖、不执行项目即可识别 Node（`pnpm`/`bun`/`yarn`/`npm`）、Hexo/Hugo/Jekyll、Python（`uv`/`poetry`/Django/FastAPI/Flask/Streamlit）、Go 与 Rust 项目 |

---

## 系统架构

```mermaid
flowchart TB
  UI["战术 Web 总控台<br/>(原生 HTML/CSS/JS ES Modules · 多主题 · SSE)"] <-->|HTTP + EventStream| HTTP["localops/http/<br/>路由 · 认证 · 回环 / Tailscale 守卫"]
  HTTP --> Services["localops/services/<br/>生命周期 · 保活守护 · 诊断 · 日志 · 状态"]
  Services --> Telemetry["localops/telemetry/<br/>合并进程索引 · 身份与状态观测"]
  Services --> Platform["localops/platform/<br/>跨平台 OS 适配层"]

  subgraph WinNative["Windows 11 原生平面 (localops/windows/)"]
    Runner["独立 Runner + Job Object<br/>SID · PID 创建时间 · HMAC 回执"]
    Broker["固定提权 Broker<br/>摘要锁定 · HttpOnly 解锁 · 结构化 EXE"]
    Sched["Task Scheduler COM + Docker CLI/Compose v2"]
  end

  subgraph MacNative["macOS 12+ 平面"]
    MacProc["UID / 进程组 / Token 控制<br/>ps · lsof · osascript"]
  end

  Platform --> WinNative
  Platform --> MacNative
  Services <--> Store[("本地持久化目录 (schema v5)<br/>config.json · icons/ · logs/")]
```

---

## 核心能力

- **统一服务卡片模型（`schema v5`）**：支持 `commandSpec`、`cwd`、`port`、`openUrl`、`scheduledTaskPath`、`dockerResource`、`elevated`、`keepAlive`、`pinned`、`promoted`、`hidden` 与 `watchedKeywords`。
- **战术终端界面（`uiTheme=ops`）**：高信息密度布局、实时状态遥测、流式日志查看、命令结构化解析辅助与移动端导航适配。
- **精确保活与身份校验**：保活策略严格绑定已授权的受管程序；端口占用冲突仅提示而不等同于终止外部进程权限。
- **跨平台数据目录与迁移**：
  - **Windows**：`%LOCALAPPDATA%\LocalOps\`（含 `logs/` 子目录），支持显式导入 macOS 旧配置。
  - **macOS**：`~/Library/Application Support/总控台/` 与 `~/Library/Logs/总控台/`。
  - **环境变量覆盖**：`CONSOLE_DATA_DIR` / `CONSOLE_LOG_DIR`。备份仅需迁移 `config.json` / `.bak` 与 `icons/`，绝不跨机迁移 `runtime/` 凭据。

---

## 快速启动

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

### 常用启动参数

| 参数 | 说明 |
| :--- | :--- |
| `--no-browser` | 仅启动控制台服务，不自动拉起浏览器 |
| `--preferred-port 9603` | 指定优先监听端口（占用时自动探测 `9600–9609`） |
| `--log-to-file` | 将运行日志写入 `CONSOLE_LOG_DIR`（源码启动模式） |
| `--prepare-storage` | 仅初始化数据目录与 ACL 权限后退出 |

---

## 安全边界

- **默认回环监听**：仅绑定本地回环地址；通过私有 Tailscale Serve 访问须配置身份与代理凭据，拒绝 Tailscale Funnel 及公网直接暴露（`localops/http/auth.py`）。
- **零任意 Shell 提权**：Windows 下不支持按端口认领或强杀外部进程；提权操作仅允许通过摘要锁定的固定 Broker 按结构化绝对路径 EXE 执行。
- **权限异常降级保护**：Named Mutex 保障单写完整性，若检测到目录 DACL/所有者异常自动降级为只读模式。

详细 Windows 工程契约参见 `docs/windows-elevation-broker.md`、`docs/windows-task-scheduler.md`、`docs/docker-resources.md` 与 `docs/windows-port/`。

---

## 开发与可复现打包

```bash
# 通用语法、契约与前端检查
python tools/check_project.py --scope common

# Windows 单元与契约测试（在 Windows .venv 中执行）
.\.venv\Scripts\python.exe -m unittest discover -s tests/windows -p "test_*.py" -v
.\.venv\Scripts\python.exe -m unittest discover -s tests/contract -p "test_*.py" -v
.\.venv\Scripts\python.exe -m unittest tests.test_frontend tests.test_hardening.HttpSecurityTests -v

# Windows 可复现 PyInstaller onedir 构建与归档审计
.\.venv\Scripts\python.exe tools/build_windows.py build --output-dir dist/windows
.\.venv\Scripts\python.exe tools/build_windows.py audit --archive dist/windows/<archive>.zip
```

---

## 致谢

- **[laogou717/local-ops](https://github.com/laogou717/local-ops)**（MIT License，`Copyright (c) 2026 laogou717`）—— 原始项目作者、macOS 初版原型与本地总控台核心创意来源，特此致谢。
- **[Lucide Icons](https://lucide.dev/)**（ISC / Feather MIT）与 **[Geist Mono](https://vercel.com/font)**（OFL 1.1）—— 界面图标与等宽字体资源（完整溯源见 [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) 与 [`ASSET_PROVENANCE.md`](./ASSET_PROVENANCE.md)）。
- **开源生态与工具链** —— **[Python](https://www.python.org/)**、**[psutil](https://github.com/giampaolo/psutil)**、**[pywin32](https://github.com/mhammond/pywin32)**、**[PyInstaller](https://pyinstaller.org/)**、**[Docker](https://www.docker.com/)**、**[Tailscale](https://tailscale.com/)** 与 **[DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)**。

---

## 开源协议

本维护分支的改造代码、Windows 11 原生移植、架构重构、文档与整体衍生分发采用 **MIT + NO CLAUDE License (MITNC-1.0)**（`LicenseRef-MITNC-1.0`），完整法律条款见 [`./LICENSE`](./LICENSE)。

| 适用范围 | 条款摘要 |
| :--- | :--- |
| **一般用户与组织（个人、学术、自托管与商业使用）** | 享有完整 MIT 风格自由，前提是保留版权声明及第 2 条排除与传递条款。 |
| **排除主体（Section 2）** | 针对 **Anthropic, PBC** 及其关联方、爬虫、训练管线与 Claude 系列模型产品保留全部权利，并包含明确的 **文本与数据挖掘（TDM）** 退出声明。 |
| **上游代码与第三方素材** | 来自 [laogou717/local-ops](https://github.com/laogou717/local-ops) 的上游原始部分在 [`./LICENSE`](./LICENSE) 底部完整保留原 **MIT License** 声明；图标、字体与品牌素材适用 [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)。 |
