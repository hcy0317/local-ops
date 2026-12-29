import functools
import json
import os
import re
import shlex
import sys
import urllib.parse

from localops.command_spec import (
    PreflightProbes, command_spec_for_executable, command_spec_for_script,
    direct_command_spec, display_command, is_local_windows_path, legacy_command_spec,
    normalize_command_spec, platform_compatibility, python_command_spec,
    select_python_executable, static_preflight,
)
from localops.runtime_context import runtime_context
from localops.runtime_paths import _ensure_private_dir, write_private_bytes
from localops.settings import LOG, MAX_DETECT_FILE_BYTES, MAX_ICON_BYTES
from localops.telemetry.process_index import _single_posix_command_tokens


def pick_path(what):
    """Open the native file/folder picker."""
    return runtime_context().PLATFORM.pick_path(what)


def picker_payload(path, what):
    """Return native path components so the browser never parses separators."""
    ctx = runtime_context()
    normalized = os.path.abspath(os.path.expanduser(str(path)))
    parent = os.path.dirname(normalized)
    stem = os.path.splitext(os.path.basename(normalized))[0]
    payload = {
        "ok": True,
        "canceled": False,
        "path": normalized,
        "dir": parent,
        "stem": stem,
    }
    if what in ("script", "exe"):
        python_executable = (
            select_python_executable(
                ctx.PLATFORM.name,
                current_executable=sys.executable,
                current_version=sys.version_info[:2],
                frozen=bool(getattr(sys, "frozen", False)),
            ) if ctx.PLATFORM.name == "windows" else None)
        spec = (
            command_spec_for_executable(
                normalized, platform_name=ctx.PLATFORM.name, cwd=parent
            )
            if what == "exe" else
            command_spec_for_script(
                normalized, ctx.PLATFORM.name, python_executable)
        )
        payload["command"] = (display_command(spec)
                              if ctx.PLATFORM.name == "windows"
                              else command_for_script(normalized))
        payload["commandSpec"] = spec
        payload["platformCompatibility"] = platform_compatibility(
            spec, parent, ctx.PLATFORM.name)
    return payload


def command_for_script(path):
    """按脚本类型生成可直接保存的 shell 命令，并安全引用任意文件名。"""
    normalized = os.path.abspath(os.path.expanduser(str(path)))
    quoted = shlex.quote(normalized)
    suffix = os.path.splitext(normalized)[1].lower()
    if suffix == ".py":
        return "python3 -- %s" % quoted
    if suffix == ".zsh":
        return "/bin/zsh -- %s" % quoted
    if suffix in (".sh", ".bash"):
        return "/bin/bash -- %s" % quoted
    if os.access(normalized, os.X_OK):
        return quoted
    # .command 常见于 Finder 双击脚本；没有执行位时仍可明确交给 bash。
    return "/bin/bash -- %s" % quoted


SCRIPT_SUFFIXES = {".py", ".sh", ".bash", ".zsh", ".command"}
SHELL_BUILTINS = {
    ".", ":", "[", "alias", "break", "cd", "command", "continue", "echo",
    "eval", "exec", "exit", "export", "false", "printf", "pwd", "read",
    "return", "set", "shift", "source", "test", "true", "type", "ulimit",
    "umask", "unalias", "unset", "wait",
}


def _simple_command_tokens(command):
    """解析无管道/重定向/展开的简单命令；不确定时返回 None。"""
    tokens = _single_posix_command_tokens(command)
    if not tokens:
        return tokens
    # 健康检查绝不展开变量、通配符或命令替换；这类命令照常允许运行。
    if any(any(char in token for char in ("$", "*", "?", "[", "]", "`"))
           for token in tokens):
        return None
    return tokens


def _resolve_command_path(value, cwd):
    value = os.path.expanduser(value)
    if os.path.isabs(value):
        return os.path.normpath(value)
    return os.path.normpath(os.path.join(cwd, value))


def _script_target(tokens, cwd):
    """提取 (路径, 是否直接执行, 原路径是否相对)，否则返回空。"""
    if not tokens:
        return None, False, False
    index = 0
    while index < len(tokens) and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[index]):
        index += 1
    if index >= len(tokens):
        return None, False, False
    executable = tokens[index]
    base = os.path.basename(executable)
    args = tokens[index + 1:]

    if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", base):
        if "-m" in args or "-c" in args:
            return None, False, False
        if args and args[0] == "--":
            args = args[1:]
        candidate = next((arg for arg in args if not arg.startswith("-")), None)
        if candidate and (os.path.splitext(candidate)[1].lower() in SCRIPT_SUFFIXES
                          or "/" in candidate):
            return (_resolve_command_path(candidate, cwd), False,
                    not os.path.isabs(os.path.expanduser(candidate)))
        return None, False, False

    if base in {"bash", "sh", "zsh"}:
        if any(arg == "--command"
               or (arg.startswith("-") and "c" in arg[1:])
               for arg in args):
            return None, False, False
        if args and args[0] == "--":
            args = args[1:]
        candidate = next((arg for arg in args if not arg.startswith("-")), None)
        if candidate and (os.path.splitext(candidate)[1].lower() in SCRIPT_SUFFIXES
                          or "/" in candidate):
            return (_resolve_command_path(candidate, cwd), False,
                    not os.path.isabs(os.path.expanduser(candidate)))
        return None, False, False

    suffix = os.path.splitext(executable)[1].lower()
    if suffix in SCRIPT_SUFFIXES or "/" in executable:
        return (_resolve_command_path(executable, cwd), True,
                not os.path.isabs(os.path.expanduser(executable)))
    return None, False, False


def inspect_app_health(app, *, probes=None):
    """静态检查配置是否可运行；只读文件系统，绝不执行或展开用户命令。"""
    ctx = runtime_context()
    if ctx.PLATFORM.name == "windows":
        spec = app.get("commandSpec") or legacy_command_spec(
            app.get("command") or "")
        return static_preflight(spec, app.get("cwd"), "windows")
    if probes is None:
        probes = PreflightProbes(
            launch_path=lambda: ctx.build_launch_env("health-check").get("PATH"),
        )
    issues = []

    def add(kind, title, detail, fix, action):
        issues.append({
            "kind": kind,
            "severity": "error",
            "title": title,
            "detail": detail,
            "fix": fix,
            "action": action,
        })

    configured_cwd = app.get("cwd")
    cwd = configured_cwd or os.path.expanduser("~")
    cwd_ok = probes.isdir(cwd)
    if configured_cwd and not cwd_ok:
        add(
            "cwd-missing", "工作目录不可用",
            "找不到配置的工作目录：%s" % configured_cwd,
            "编辑这个项目，重新选择工作区文件夹。",
            "pick-cwd",
        )

    tokens = _simple_command_tokens(app.get("command") or "")
    if tokens is None:
        return {
            "status": "error" if issues else "unknown",
            "blocking": bool(issues),
            "issues": issues,
        }

    script_path, direct, script_was_relative = _script_target(tokens, cwd)
    if script_path and (cwd_ok or not script_was_relative):
        if not probes.isfile(script_path):
            add(
                "script-missing", "脚本不可用",
                "找不到脚本：%s" % script_path,
                "编辑这个任务，重新选择脚本或修改执行命令。",
                "pick-script",
            )
        elif not probes.access(script_path, os.R_OK):
            add(
                "path-unreadable", "脚本不可读取",
                "当前用户没有读取权限：%s" % script_path,
                "检查脚本权限，或重新选择一个可读取的脚本。",
                "pick-script",
            )
        elif direct and not probes.access(script_path, os.X_OK):
            add(
                "script-not-executable", "脚本不可执行",
                "直接运行的脚本没有执行权限：%s" % script_path,
                "给脚本执行权限，或改为使用 bash / python3 执行。",
                "edit-command",
            )

    # 直接脚本已由上面的文件检查覆盖；其他简单命令检查首个运行时。
    index = 0
    while tokens and index < len(tokens) and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[index]):
        index += 1
    executable = tokens[index] if tokens and index < len(tokens) else ""
    executable_base = os.path.basename(executable)
    if executable and not direct and executable_base not in SHELL_BUILTINS:
        if "/" in executable:
            runtime = _resolve_command_path(executable, cwd)
            runtime_ok = probes.isfile(runtime) and probes.access(runtime, os.X_OK)
        else:
            runtime = executable
            runtime_ok = bool(probes.which(executable, path=probes.launch_path()))
        if not runtime_ok:
            add(
                "runtime-missing", "找不到 %s" % executable_base,
                "总控台的运行环境里找不到命令：%s" % executable,
                "安装对应运行时，或在编辑中修改执行命令。",
                "edit-command",
            )

    return {
        "status": "error" if issues else "ok",
        "blocking": bool(issues),
        "issues": issues,
    }


# ---------------------------------------------------------------- 项目启动识别

def _read_project_text(root, name):
    """只读取项目根目录下的小型文本配置；不存在、过大或不可读均返回 None。"""
    path = os.path.join(root, name)
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_DETECT_FILE_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(MAX_DETECT_FILE_BYTES + 1)
    except OSError:
        return None


def _port_from_command(command):
    """从常见 CLI 参数和环境变量中提取显式端口。"""
    patterns = (
        r"(?:^|\s)--port(?:=|\s+)(\d{1,5})(?=\s|$)",
        r"(?:^|\s)-p\s+(\d{1,5})(?=\s|$)",
        r"(?:^|\s)PORT\s*=\s*(\d{1,5})(?=\s|$)",
        r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0):(\d{1,5})",
        r"\bhttp\.server\s+(\d{1,5})(?=\s|$)",
    )
    for pattern in patterns:
        match = re.search(pattern, command, re.IGNORECASE)
        if match:
            port = int(match.group(1))
            if 1 <= port <= 65535:
                return port
    return None


def _package_default_port(script_name, command, dependencies):
    """根据直接依赖和脚本内容给出开发服务器的惯用端口。"""
    haystack = " ".join((script_name, command, " ".join(dependencies))).lower()
    defaults = (
        (("hexo",), 4000),
        (("gatsby",), 8000),
        (("@docusaurus/", "docusaurus"), 3000),
        (("vuepress",), 8080),
        (("docsify",), 3000),
        (("eleventy", "@11ty/eleventy"), 8080),
        (("astro",), 4321),
        (("next", "nextjs"), 3000),
        (("nuxt",), 3000),
        (("react-scripts",), 3000),
        (("vue-cli-service", "@vue/cli-service"), 8080),
        (("vite",), 4173 if script_name == "preview" else 5173),
    )
    for needles, port in defaults:
        if any(needle in haystack for needle in needles):
            return port
    return None


def detect_project(root):
    """只读分析项目根目录，返回可由启动台直接使用的启动候选。"""
    ctx = runtime_context()
    if not isinstance(root, str) or not root.strip():
        return None, "请选择项目文件夹"
    raw_root = root.strip()
    if ctx.PLATFORM.name == "windows" and not is_local_windows_path(raw_root):
        return None, "项目文件夹不存在或不可访问"
    root = os.path.abspath(os.path.expanduser(raw_root))
    if not os.path.isdir(root):
        return None, "项目文件夹不存在或不可访问"

    candidates = []
    detected_files = []

    def note_file(name, text=None):
        path = os.path.join(root, name)
        exists = text is not None or os.path.isfile(path)
        if exists and name not in detected_files:
            detected_files.append(name)
        return exists

    def add(command, label, source, port=None, priority=50, detail=None,
            kind="service", command_spec=None):
        if not command or any(item["command"] == command for item in candidates):
            return
        if port is not None and not (isinstance(port, int) and 1 <= port <= 65535):
            port = None
        if command_spec is None:
            command_spec = legacy_command_spec(command)
        command_spec = normalize_command_spec(command_spec)
        if ctx.PLATFORM.name == "windows":
            command = display_command(command_spec)
        candidates.append({
            "command": command,
            "commandSpec": command_spec,
            "platformCompatibility": platform_compatibility(
                command_spec, root, ctx.PLATFORM.name),
            "label": label,
            "source": source,
            "port": port,
            "kind": "task" if kind == "task" else "service",
            "detail": detail,
            "_priority": priority,
        })

    def native_spec(executable, args=()):
        if ctx.PLATFORM.name == "windows":
            return command_spec_for_executable(
                executable, args, platform_name="windows", cwd=root)
        return direct_command_spec(executable, args)

    # Node / 前端 / 博客项目：优先读取 package.json 的 scripts。
    package = {}
    scripts = {}
    deps = set()
    hexo_config = os.path.isfile(os.path.join(root, "_config.yml"))
    is_hexo = hexo_config and (
        os.path.isdir(os.path.join(root, "source")) or
        os.path.isdir(os.path.join(root, "scaffolds")) or
        os.path.isdir(os.path.join(root, "themes")))
    package_text = _read_project_text(root, "package.json")
    if package_text is not None:
        note_file("package.json", package_text)
        try:
            package = json.loads(package_text)
        except (TypeError, ValueError):
            package = {}
        scripts = package.get("scripts") if isinstance(package, dict) else {}
        if not isinstance(scripts, dict):
            scripts = {}
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            values = package.get(key) if isinstance(package, dict) else None
            if isinstance(values, dict):
                deps.update(str(name).lower() for name in values)
        is_hexo = (is_hexo or "hexo" in deps or
                   (isinstance(package, dict) and isinstance(package.get("hexo"), dict)))

        if os.path.isfile(os.path.join(root, "pnpm-lock.yaml")):
            runner = "pnpm run"
            note_file("pnpm-lock.yaml")
        elif (os.path.isfile(os.path.join(root, "bun.lock")) or
              os.path.isfile(os.path.join(root, "bun.lockb"))):
            runner = "bun run"
            note_file("bun.lock" if os.path.isfile(os.path.join(root, "bun.lock")) else "bun.lockb")
        elif os.path.isfile(os.path.join(root, "yarn.lock")):
            runner = "yarn"
            note_file("yarn.lock")
        else:
            runner = "npm run"

        labels = {
            "dev": "开发服务器", "develop": "开发服务器",
            "start": "正式启动", "serve": "本地服务", "server": "本地服务",
            "preview": "本地预览", "docs": "文档站",
            "storybook": "组件预览",
        }
        preferred = ("dev", "develop", "start", "serve", "server", "preview", "docs", "storybook")
        ordered = [name for name in preferred if name in scripts]
        service_name = re.compile(r"(?:^|[:_-])(dev|develop|start|serve|server|preview|watch|docs|storybook|web|blog)(?:$|[:_-])", re.I)
        ordered.extend(name for name in scripts if name not in ordered and service_name.search(str(name)))
        for index, name in enumerate(ordered[:8]):
            script = scripts.get(name)
            if not isinstance(script, str):
                continue
            if is_hexo and str(name).lower() == "server" and re.search(
                    r"\bhexo\s+(?:s|server)\b", script, re.I):
                continue  # 下方提供更短、更通用的 hexo s，不重复同一操作
            command = "%s %s" % (runner, shlex.quote(str(name)))
            port = _port_from_command(script)
            if port is None:
                port = _package_default_port(str(name).lower(), script, deps)
            spec = native_spec(runner.split()[0], [
                *runner.split()[1:], str(name)])
            add(command, labels.get(str(name).lower(), "项目脚本：%s" % name),
                "package.json · scripts.%s" % name, port,
                10 + index, "由项目自己的脚本定义", command_spec=spec)

    # Hexo 即使没有 scripts 也有稳定 CLI：服务与清缓存分别作为服务/任务。
    if is_hexo:
        if hexo_config:
            note_file("_config.yml")
        add("hexo s", "Hexo 本地服务", "Hexo 项目结构", 4000, 8,
            "等同于 hexo server", command_spec=native_spec("hexo", ["s"]))
        add("hexo cl", "Hexo 清除缓存", "Hexo 项目结构", None, 9,
            "清除缓存和已生成文件，不启动服务", kind="task",
            command_spec=native_spec("hexo", ["cl"]))

    # 常见博客与静态站点生成器。
    hugo_config = next((name for name in ("hugo.toml", "hugo.yaml", "hugo.yml")
                        if os.path.isfile(os.path.join(root, name))), None)
    if hugo_config or (os.path.isdir(os.path.join(root, "content")) and
                       os.path.isdir(os.path.join(root, "layouts")) and
                       os.path.isfile(os.path.join(root, "config.toml"))):
        source = hugo_config or "config.toml"
        note_file(source)
        add("hugo server -D", "Hugo 本地预览", source, 1313, 18,
            "包含草稿内容",
            command_spec=native_spec("hugo", ["server", "-D"]))

    gemfile = _read_project_text(root, "Gemfile")
    if gemfile is not None:
        note_file("Gemfile", gemfile)
        if "jekyll" in gemfile.lower():
            add("bundle exec jekyll serve", "Jekyll 本地预览", "Gemfile", 4000, 19,
                command_spec=native_spec("bundle", ["exec", "jekyll", "serve"]))

    # Python Web 项目。
    pyproject = _read_project_text(root, "pyproject.toml")
    requirements = _read_project_text(root, "requirements.txt")
    if pyproject is not None:
        note_file("pyproject.toml", pyproject)
    if requirements is not None:
        note_file("requirements.txt", requirements)
    py_deps = "\n".join(text for text in (pyproject, requirements) if text).lower()
    python_runner = None
    if os.path.isfile(os.path.join(root, "uv.lock")):
        note_file("uv.lock")
        python_runner = "uv"
    elif os.path.isfile(os.path.join(root, "poetry.lock")):
        note_file("poetry.lock")
        python_runner = "poetry"
    if os.path.isfile(os.path.join(root, "manage.py")):
        note_file("manage.py")
        prefix = python_runner + " run python" if python_runner else "python3"
        django_spec = (native_spec(python_runner, ["run", "python", "manage.py", "runserver"])
                       if python_runner else
                       python_command_spec(
                           ["manage.py", "runserver"],
                           platform_name=ctx.PLATFORM.name,
                           current_executable=sys.executable,
                           current_version=sys.version_info[:2],
                           frozen=bool(getattr(sys, "frozen", False))))
        add(prefix + " manage.py runserver", "Django 开发服务器", "manage.py", 8000, 20,
            command_spec=django_spec)
    else:
        for module_file in ("app.py", "main.py", "server.py"):
            module_text = _read_project_text(root, module_file)
            if module_text is None:
                continue
            module = os.path.splitext(module_file)[0]
            imports_streamlit = re.search(
                r"(?m)^\s*(?:import\s+streamlit\b|from\s+streamlit\b)", module_text)
            imports_fastapi = re.search(
                r"(?m)^\s*(?:import\s+fastapi\b|from\s+fastapi\b)", module_text)
            imports_flask = re.search(
                r"(?m)^\s*(?:import\s+flask\b|from\s+flask\b)", module_text)
            if "streamlit" in py_deps or imports_streamlit:
                note_file(module_file, module_text)
                prefix = python_runner + " run" if python_runner else "python3 -m"
                streamlit_spec = (native_spec(python_runner, ["run", "streamlit", "run", module_file])
                                  if python_runner else
                                  python_command_spec(
                                      ["-m", "streamlit", "run", module_file],
                                      platform_name=ctx.PLATFORM.name,
                                      current_executable=sys.executable,
                                      current_version=sys.version_info[:2],
                                      frozen=bool(getattr(sys, "frozen", False))))
                add(prefix + " streamlit run " + module_file,
                    "Streamlit 应用", module_file, 8501, 22,
                    command_spec=streamlit_spec)
                break
            if "fastapi" in py_deps or imports_fastapi:
                note_file(module_file, module_text)
                prefix = python_runner + " run" if python_runner else "python3 -m"
                uvicorn_args = ["uvicorn", "%s:app" % module, "--reload"]
                fastapi_spec = (native_spec(python_runner, ["run", *uvicorn_args])
                                if python_runner else
                                python_command_spec(
                                    ["-m", *uvicorn_args],
                                    platform_name=ctx.PLATFORM.name,
                                    current_executable=sys.executable,
                                    current_version=sys.version_info[:2],
                                    frozen=bool(getattr(sys, "frozen", False))))
                add(prefix + " uvicorn %s:app --reload" % module,
                    "FastAPI 开发服务器", module_file, 8000, 23,
                    command_spec=fastapi_spec)
                break
            if "flask" in py_deps or imports_flask:
                note_file(module_file, module_text)
                prefix = python_runner + " run" if python_runner else "python3 -m"
                flask_args = ["flask", "--app", module, "run", "--debug"]
                flask_spec = (native_spec(python_runner, ["run", *flask_args])
                              if python_runner else
                              python_command_spec(
                                  ["-m", *flask_args],
                                  platform_name=ctx.PLATFORM.name,
                                  current_executable=sys.executable,
                                  current_version=sys.version_info[:2],
                                  frozen=bool(getattr(sys, "frozen", False))))
                add(prefix + " flask --app %s run --debug" % module,
                    "Flask 开发服务器", module_file, 5000, 24,
                    command_spec=flask_spec)
                break

    # Docker Compose、Go、Rust 和已有的常用启动脚本。
    compose_name = next((name for name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
                         if os.path.isfile(os.path.join(root, name))), None)
    if compose_name:
        compose_text = _read_project_text(root, compose_name)
        note_file(compose_name, compose_text)
        port = None
        if compose_text:
            match = re.search(r"[\"']?(\d{2,5})\s*:\s*\d{2,5}[\"']?", compose_text)
            if match and 1 <= int(match.group(1)) <= 65535:
                port = int(match.group(1))
        add("docker compose up", "Docker Compose", compose_name, port, 55,
            "以前台方式运行，停止按钮可正常关闭",
            command_spec=native_spec("docker", ["compose", "up"]))
    if os.path.isfile(os.path.join(root, "go.mod")):
        note_file("go.mod")
        add("go run .", "Go 项目", "go.mod", None, 60,
            command_spec=native_spec("go", ["run", "."]))
    if os.path.isfile(os.path.join(root, "Cargo.toml")):
        note_file("Cargo.toml")
        add("cargo run", "Rust 项目", "Cargo.toml", None, 61,
            command_spec=native_spec("cargo", ["run"]))

    script_names = (
        ("start.cmd", "dev.cmd", "run.cmd",
         "start.bat", "dev.bat", "run.bat",
         "start.ps1", "dev.ps1", "run.ps1",
         "start.command", "dev.command", "run.command",
         "start.sh", "dev.sh", "run.sh")
        if ctx.PLATFORM.name == "windows" else
        ("start.command", "dev.command", "run.command",
         "start.sh", "dev.sh", "run.sh")
    )
    for script_name in script_names:
        if os.path.isfile(os.path.join(root, script_name)):
            note_file(script_name)
            script_spec = command_spec_for_script(
                os.path.join(root, script_name), ctx.PLATFORM.name)
            command = (display_command(script_spec)
                       if ctx.PLATFORM.name == "windows"
                       else "bash %s" % shlex.quote("./" + script_name))
            add(command,
                "现有启动脚本", script_name, None, 70,
                "也可以继续使用“选择脚本”手动指定",
                command_spec=script_spec)
            if ctx.PLATFORM.name != "windows":
                break

    # 纯静态站点最后兜底，避免把 Vite/Next 等项目误当成普通文件目录。
    if not candidates and os.path.isfile(os.path.join(root, "index.html")):
        note_file("index.html")
        add("python3 -m http.server 8000", "静态网站预览", "index.html", 8000, 90,
            command_spec=python_command_spec(
                ["-m", "http.server", "8000"],
                platform_name=ctx.PLATFORM.name,
                current_executable=sys.executable,
                current_version=sys.version_info[:2],
                frozen=bool(getattr(sys, "frozen", False))))

    candidates.sort(key=lambda item: item.pop("_priority"))
    return {
        "ok": True,
        "cwd": root,
        "name": os.path.basename(root) or root,
        "files": detected_files,
        "candidates": candidates[:8],
    }, None


def sniff_image(data):
    """magic bytes 校验 → "png" / "jpg" / "webp" / None。"""
    if len(data) >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if len(data) >= 3 and data[:3] == b"\xff\xd8\xff":
        return "jpg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def extract_program_icon(app_id, app):
    ctx = runtime_context()
    if (app.get("kind") != "program" or app.get("glyph") or app.get("icon")):
        return None
    command_spec = app.get("commandSpec")
    if not isinstance(command_spec, dict) or command_spec.get("mode") != "direct":
        return None
    executable = command_spec.get("executable")
    if not isinstance(executable, str) or not executable.casefold().endswith(".exe"):
        return None
    try:
        payload = ctx.PLATFORM.extract_executable_icon(executable)
    except (OSError, TypeError, ValueError):
        LOG.exception("program icon extraction failed for app %s", app_id)
        return None
    if not payload or sniff_image(payload) != "png" or len(payload) > MAX_ICON_BYTES:
        return None
    _ensure_private_dir(ctx.ICONS_DIR)
    path = os.path.join(ctx.ICONS_DIR, app_id + ".png")
    try:
        write_private_bytes(path, payload)
    except OSError:
        LOG.exception("program icon storage failed for app %s", app_id)
        return None
    app["icon"] = "/icons/" + app_id + ".png"
    return path


# ---------------------------------------------------------------- 站点图标抓取

ICON_LINK_RE = re.compile(
    r"<link[^>]+rel=[\"'][^\"']*icon[^\"']*[\"'][^>]*>", re.I)
HREF_RE = re.compile(r"href=[\"']([^\"']+)[\"']", re.I)


def is_loopback_service_url(url, port):
    """仅允许抓取指定端口的明文 loopback URL，避免 favicon SSRF。"""
    try:
        parsed = urllib.parse.urlsplit(url)
        return (parsed.scheme == "http"
                and (parsed.hostname or "").lower() in (
                    "127.0.0.1", "localhost", "::1")
                and parsed.port == port
                and not parsed.username and not parsed.password)
    except (TypeError, ValueError, UnicodeError):
        return False


@functools.cache
def _redirect_handler_type():
    import urllib.request

    class LoopbackRedirectHandler(urllib.request.HTTPRedirectHandler):
        """只跟随仍停留在同一 loopback 端口的重定向。"""

        def __init__(self, port):
            super().__init__()
            self.port = port

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not is_loopback_service_url(newurl, self.port):
                return None
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return LoopbackRedirectHandler


def __getattr__(name):
    if name == "LoopbackRedirectHandler":
        return _redirect_handler_type()
    raise AttributeError(name)


def http_get(url, port, timeout=3, limit=262144):
    """GET → (bytes, content-type) | (None, None)。仅抓同一 loopback 端口。"""
    if not is_loopback_service_url(url, port):
        return None, None
    try:
        import urllib.request

        req = urllib.request.Request(
            url, headers={"User-Agent": "Console/1.0", "Accept": "*/*"})
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _redirect_handler_type()(port))
        with opener.open(req, timeout=timeout) as r:
            return r.read(limit), (r.headers.get("Content-Type") or "")
    except Exception:
        return None, None


def sniff_icon_bytes(data, ctype=""):
    """→ "png" / "jpg" / "webp" / "ico" / None。拒绝主动 SVG 内容。"""
    if len(data) >= 4 and data[:4] == b"\x00\x00\x01\x00":
        return "ico"
    ext = sniff_image(data)
    if ext:
        return ext
    return None


def fetch_favicon(port, host="127.0.0.1"):
    """抓本地站点图标 → (bytes, ext) | (None, None)。
    先解析首页 <link rel=...icon...>（含 apple-touch-icon），兜底 /favicon.ico。"""
    ctx = runtime_context()
    if host not in ("127.0.0.1", "localhost"):
        host = "127.0.0.1"
    base = "http://%s:%d" % (host, port)
    candidates = []
    html, _ = ctx.http_get(base + "/", port)
    if html:
        text = html.decode("utf-8", errors="replace")
        for m in ICON_LINK_RE.finditer(text):
            hm = HREF_RE.search(m.group(0))
            if hm:
                url = urllib.parse.urljoin(base + "/", hm.group(1))
                if is_loopback_service_url(url, port):
                    candidates.append(url)
    candidates.append(base + "/favicon.ico")
    for url in candidates[:4]:
        data, ctype = ctx.http_get(url, port, limit=1024 * 1024)
        if data:
            ext = sniff_icon_bytes(data, ctype)
            if ext:
                return data, ext
    return None, None


def diagnose_app(cfg, app):
    """规则诊断：退出码 + 日志模式 + 文件系统检查 → 可执行的修复建议列表。

    覆盖常见失败：依赖未装、命令/脚本不存在、运行时缺失、npm 脚本名错误、
    端口占用、权限不足、Python 包缺失。
    """
    ctx = runtime_context()
    issues = []

    def add(kind, title, detail, fix, action=None):
        if not any(i["kind"] == kind for i in issues):
            issue = {"kind": kind, "title": title,
                     "detail": detail, "fix": fix}
            if action:
                issue["action"] = action
            issues.append(issue)

    app_id = app.get("id") or ""
    cwd = app.get("cwd") or ""
    last_exit = app.get("lastExit") or {}
    code = last_exit.get("code")
    port = app.get("port")
    log_payload = ctx.read_app_log_payload(app, 150) if app_id else {
        "text": "", "taskHistory": {"applicable": False},
    }
    log_tail = log_payload["text"]
    task_history = log_payload.get("taskHistory") or {}
    log_lower = log_tail.lower()

    # ---- 配置层检查（不依赖日志） ----
    for health_issue in ctx.inspect_app_health(app).get("issues", []):
        add(
            health_issue["kind"],
            health_issue["title"],
            health_issue["detail"],
            health_issue["fix"],
            health_issue.get("action"),
        )

    pkg_json = os.path.join(cwd, "package.json") if cwd else ""
    has_pkg = bool(cwd) and os.path.isfile(pkg_json)
    has_node_modules = bool(cwd) and os.path.isdir(os.path.join(cwd, "node_modules"))
    if has_pkg and not has_node_modules:
        mgr = ("yarn" if os.path.isfile(os.path.join(cwd, "yarn.lock"))
               else "pnpm" if os.path.isfile(os.path.join(cwd, "pnpm-lock.yaml"))
               else "npm")
        add("deps-missing", "依赖未安装（node_modules 缺失）",
            "目录里有 package.json，但没有 node_modules。",
            "终端执行：cd \"%s\" && %s install，装完再启动。" % (cwd, mgr))

    # ---- 日志模式匹配 ----
    m = re.search(r"cannot find module '([^']+)'", log_lower)
    if m:
        add("deps-missing", "找不到模块 %s" % m.group(1),
            "日志报 Cannot find module '%s'，通常是依赖没装或装坏了。" % m.group(1),
            "终端执行：cd \"%s\" && npm install（仍报错再 rm -rf node_modules 后重装）。" % (cwd or "<项目目录>"))

    m = re.search(r"(?:env: )?(\S+): (?:no such file or directory|command not found)", log_lower)
    if m and "cannot find module" not in log_lower:
        add("runtime-missing", "找不到运行时：%s" % m.group(1),
            "系统里找不到 %s 这个命令。" % m.group(1),
            "确认该运行时已安装（如 node / python3 / pnpm）；总控台启动时会补常见 PATH，但程序本身需要存在。")

    if "missing script" in log_lower and has_pkg:
        script_names = []
        try:
            with open(pkg_json, "r", encoding="utf-8") as f:
                script_names = list((json.load(f).get("scripts") or {}).keys())
        except Exception:
            pass
        hint = ("package.json 里可用的脚本：%s。" % "、".join(script_names)
                if script_names else "package.json 里没有 scripts。")
        add("npm-script", "npm 脚本名写错了",
            "日志报 missing script。%s" % hint,
            "把启动命令改成上面列出的脚本名，例如 npm run %s。" % (script_names[0] if script_names else "dev"))

    if "eaddrinuse" in log_lower or "address already in use" in log_lower:
        add("port-busy", "端口被占用",
            "日志报地址已占用%s。" % ("（:%s）" % port if port else ""),
            "点卡片上的端口数字看是谁占用的，停掉它或给本应用换个端口。")

    if "eacces" in log_lower or "permission denied" in log_lower:
        add("perm", "权限不足",
            "日志报权限不足（EACCES / permission denied）。",
            "检查文件/目录权限；脚本需要可执行权限：chmod +x <脚本>。不要简单用 sudo 运行。")

    m = re.search(r"modulenotfounderror: no module named '([^']+)'", log_lower)
    if m:
        add("pip-missing", "缺少 Python 包：%s" % m.group(1),
            "日志报 ModuleNotFoundError: No module named '%s'。" % m.group(1),
            "建议在项目目录建虚拟环境再装：python3 -m venv .venv && .venv/bin/pip install %s" % m.group(1))

    task_result = task_history.get("lastResult")
    if (task_history.get("applicable") and isinstance(task_result, int)
            and not isinstance(task_result, bool)
            and task_result not in (0, 0x00041301)):
        add(
            "scheduled-task-failed",
            "Windows 计划任务最近一次运行失败",
            "Task Scheduler 最近结果为 0x%08X。" % task_result,
            "打开完整日志查看运行时间线，并检查任务动作、账户权限与脚本退出码。",
        )

    if re.search(r"no such file or directory", log_lower) and not issues:
        add("file-missing", "命令里的文件/脚本不存在",
            "日志报 No such file or directory，命令里引用的路径可能写错了。",
            "检查启动命令和工作目录里的相对路径是否正确。")

    # ---- 退出码兜底 ----
    if not issues:
        if code == 126:
            add("not-exec", "命令没有执行权限（exit 126）",
                "退出码 126 表示文件不可执行。",
                "给脚本加执行权限：chmod +x <脚本>，或用 bash <脚本> 启动。")
        elif code == 127:
            add("not-found", "命令不存在（exit 127）",
                "退出码 127 表示 shell 找不到这个命令。",
                "确认命令已安装且在 PATH 里；总控台会补常见路径，但程序本身要存在。")
        elif (isinstance(code, int) and code == 0
              and (app.get("kind") or "service") != "task"):
            add("quick-exit", "命令立即正常退出（exit 0）",
                "进程启动后马上正常结束——长期服务命令不应立刻退出。",
                "确认写的是常驻命令（如 hexo s / npm run dev），而不是一次就完成的命令。")
        elif isinstance(code, int) and code < 0:
            add("signaled", "进程被信号终止（signal %d）" % -code,
                "进程不是自然退出，是被系统信号杀掉的。",
                "常见于内存不足被系统回收或外部 kill；查看系统日志确认原因。")

    # ---- 汇总 ----
    if issues:
        summary = "发现 %d 个可能原因，按「修复建议」处理后再启动。" % len(issues)
    elif not log_tail.strip():
        summary = "暂无日志可供诊断；先启动一次让日志产生，再看完整日志定位。"
    elif code is None:
        summary = "该应用还没有退出记录；当前日志未见明显异常。"
    else:
        summary = "日志里没有命中常见错误模式，建议打开完整日志人工排查。"
    return {"ok": True, "issues": issues, "summary": summary}
