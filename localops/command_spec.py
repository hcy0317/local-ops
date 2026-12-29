"""Pure CommandSpec validation, construction, and static Windows preflight.

This module deliberately prepares data only. Process creation belongs to the
Phase 4 runner and must not be added here.
"""

from __future__ import annotations

import ntpath
import os
import re
import shutil
from collections.abc import Mapping, Sequence
from functools import cache, cached_property, lru_cache, partial

COMMAND_SPEC_VERSION = 1
COMMAND_SPEC_KEYS = (
    "version",
    "mode",
    "executable",
    "args",
    "shell",
    "text",
    "needsReview",
)
COMMAND_MODES = frozenset(("direct", "cmd", "powershell", "legacy-posix"))
WINDOWS_PATHEXT_DEFAULT = (".COM", ".EXE", ".BAT", ".CMD")
# Bound transient PATH candidates when many different executables are missing.
# The final resolution for each (executable, cwd) lasts for the entire frame.
SNAPSHOT_FILE_PROBE_LIMIT = 256


class CommandSpecError(ValueError):
    """Raised when a CommandSpec cannot satisfy the tagged-union contract."""

    code = "COMMAND_SPEC_INVALID"


def _nonempty_string(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CommandSpecError(f"{field} must be a non-empty string")
    if "\x00" in value:
        raise CommandSpecError(f"{field} must not contain NUL")
    return value


def _string_args(value: object) -> list[str]:
    if not isinstance(value, list):
        raise CommandSpecError("args must be an array of strings")
    args = []
    for item in value:
        if not isinstance(item, str):
            raise CommandSpecError("args must be an array of strings")
        if "\x00" in item:
            raise CommandSpecError("args must not contain NUL")
        args.append(item)
    return args


def normalize_command_spec(value: object) -> dict[str, object]:
    """Validate and return the fixed-key canonical CommandSpec v1 shape."""
    if not isinstance(value, Mapping):
        raise CommandSpecError("commandSpec must be an object")
    missing = [key for key in COMMAND_SPEC_KEYS if key not in value]
    if missing:
        raise CommandSpecError("commandSpec is missing: " + ", ".join(missing))

    version = value["version"]
    if type(version) is not int or version != COMMAND_SPEC_VERSION:
        raise CommandSpecError("version must be 1")
    mode = value["mode"]
    if not isinstance(mode, str) or mode not in COMMAND_MODES:
        raise CommandSpecError("mode is not supported")
    needs_review = value["needsReview"]
    if type(needs_review) is not bool:
        raise CommandSpecError("needsReview must be a boolean")

    executable = value["executable"]
    shell = value["shell"]
    text = value["text"]
    args = _string_args(value["args"])

    if mode == "direct":
        executable = _nonempty_string(executable, "executable")
        if shell is not None or text is not None:
            raise CommandSpecError("direct forbids shell and text")
    elif mode in ("cmd", "powershell"):
        expected_shell = "cmd.exe" if mode == "cmd" else "powershell.exe"
        if not isinstance(shell, str) or shell.lower() != expected_shell:
            raise CommandSpecError(f"{mode} requires shell={expected_shell}")
        shell = expected_shell
        structured = executable is not None
        raw = text is not None
        if structured == raw:
            raise CommandSpecError(
                f"{mode} requires exactly one of executable or text"
            )
        if structured:
            executable = _nonempty_string(executable, "executable")
            suffix = ntpath.splitext(executable)[1].lower()
            allowed = (".bat", ".cmd") if mode == "cmd" else (".ps1",)
            if suffix not in allowed:
                raise CommandSpecError(
                    f"structured {mode} executable must end with "
                    + " or ".join(allowed)
                )
            if text is not None:
                raise CommandSpecError(f"structured {mode} forbids text")
        else:
            text = _nonempty_string(text, "text")
            if executable is not None or args:
                raise CommandSpecError(f"raw {mode} forbids executable and args")
    else:
        if not isinstance(text, str):
            raise CommandSpecError("legacy-posix text must be a string")
        if "\x00" in text:
            raise CommandSpecError("legacy-posix text must not contain NUL")
        if executable is not None or shell is not None or args:
            raise CommandSpecError(
                "legacy-posix forbids executable, shell, and args"
            )
        if not needs_review:
            raise CommandSpecError("legacy-posix requires needsReview=true")

    return {
        "version": COMMAND_SPEC_VERSION,
        "mode": mode,
        "executable": executable,
        "args": args,
        "shell": shell,
        "text": text,
        "needsReview": needs_review,
    }


def legacy_command_spec(command: str) -> dict[str, object]:
    """Preserve legacy POSIX text without attempting cross-platform rewriting."""
    return normalize_command_spec({
        "version": COMMAND_SPEC_VERSION,
        "mode": "legacy-posix",
        "executable": None,
        "args": [],
        "shell": None,
        "text": command,
        "needsReview": True,
    })


def direct_command_spec(
    executable: str,
    args: Sequence[str] = (),
    *,
    needs_review: bool = False,
) -> dict[str, object]:
    """Build a direct spec while preserving every argument as a separate value."""
    return normalize_command_spec({
        "version": COMMAND_SPEC_VERSION,
        "mode": "direct",
        "executable": executable,
        "args": list(args),
        "shell": None,
        "text": None,
        "needsReview": needs_review,
    })


def shell_command_spec(
    mode: str,
    text: str,
    *,
    needs_review: bool = True,
) -> dict[str, object]:
    """Build an explicit raw cmd or PowerShell program."""
    shell = "cmd.exe" if mode == "cmd" else "powershell.exe"
    return normalize_command_spec({
        "version": COMMAND_SPEC_VERSION,
        "mode": mode,
        "executable": None,
        "args": [],
        "shell": shell,
        "text": text,
        "needsReview": needs_review,
    })


def _structured_shell_spec(
    mode: str,
    executable: str,
    args: Sequence[str] = (),
) -> dict[str, object]:
    shell = "cmd.exe" if mode == "cmd" else "powershell.exe"
    return normalize_command_spec({
        "version": COMMAND_SPEC_VERSION,
        "mode": mode,
        "executable": executable,
        "args": list(args),
        "shell": shell,
        "text": None,
        "needsReview": False,
    })


def _environment(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def is_local_windows_path(path: object) -> bool:
    """Reject UNC and device namespaces before any filesystem probe."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    normalized = path.replace("/", "\\")
    return not normalized.startswith(("\\\\", "\\??\\"))


def _windows_pathext(env: Mapping[str, str]) -> tuple[str, ...]:
    raw = env.get("PATHEXT") or ";".join(WINDOWS_PATHEXT_DEFAULT)
    result = []
    for item in raw.split(";"):
        suffix = item.strip()
        if not suffix:
            continue
        if not suffix.startswith("."):
            suffix = "." + suffix
        suffix = suffix.upper()
        if suffix not in result:
            result.append(suffix)
    return tuple(result or WINDOWS_PATHEXT_DEFAULT)


def resolve_windows_executable(
    executable: str,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
) -> str | None:
    """Resolve a Windows executable from explicit PATH/PATHEXT without running it."""
    return _resolve_windows_executable(
        executable, env=env, cwd=cwd, isfile=os.path.isfile,
    )


def _windows_directory_key(directory):
    if not is_local_windows_path(directory):
        return None
    return os.path.normcase(os.path.abspath(directory))


def _resolve_windows_executable(
    executable, *, env, cwd, isfile, directory_key=_windows_directory_key,
):
    if (not isinstance(executable, str) or not executable.strip()
            or not is_local_windows_path(executable)
            or (cwd is not None and not is_local_windows_path(cwd))):
        return None
    environment = _environment(env)
    suffix = ntpath.splitext(executable)[1]
    names = [executable]
    if not suffix:
        names = [executable + ext for ext in _windows_pathext(environment)]
        names.append(executable)

    has_directory = bool(
        ntpath.dirname(executable)
        or ntpath.splitdrive(executable)[0]
        or "/" in executable
        or "\\" in executable
    )
    if has_directory:
        base = executable if ntpath.isabs(executable) else os.path.join(cwd or os.getcwd(), executable)
        base_names = [base]
        if not suffix:
            base_names = [base + ext for ext in _windows_pathext(environment)] + [base]
        for candidate in base_names:
            if isfile(candidate):
                return os.path.abspath(candidate)
        return None

    directories = []
    if cwd:
        directories.append(cwd)
    directories.extend((environment.get("PATH") or "").split(os.pathsep))
    checked: set[str] = set()
    for directory in directories:
        key = directory_key(directory)
        if key is None or key in checked:
            continue
        checked.add(key)
        for name in names:
            candidate = os.path.join(directory, name)
            if isfile(candidate):
                return os.path.abspath(candidate)
    return None


def command_spec_for_executable(
    executable: str,
    args: Sequence[str] = (),
    *,
    platform_name: str = "windows",
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
) -> dict[str, object]:
    """Classify an executable or Windows shim after static PATH resolution."""
    target = executable
    if platform_name == "windows":
        target = resolve_windows_executable(executable, env=env, cwd=cwd) or executable
    suffix = ntpath.splitext(target)[1].lower()
    if platform_name == "windows" and suffix in (".bat", ".cmd"):
        return _structured_shell_spec("cmd", target, args)
    if platform_name == "windows" and suffix == ".ps1":
        return _structured_shell_spec("powershell", target, args)
    return direct_command_spec(target, args)


def split_windows_command_line(command: str) -> tuple[list[str], bool]:
    """Split one CRT command; reject shell operators or ambiguous quoting."""
    if any(char in command for char in "\x00\r\n"):
        raise CommandSpecError("command must be one line without NUL")
    argv = []
    has_shell_meta = False
    i = 0
    while i < len(command):
        if command[i] in " \t":
            i += 1
            continue
        arg = []
        arg_start = i
        quoted = False
        while i < len(command) and (quoted or command[i] not in " \t"):
            if command[i] == "\\":
                start = i
                while i < len(command) and command[i] == "\\":
                    i += 1
                if not command.startswith('"', i):
                    arg.append(command[start:i])
                    continue
                # Before a quote, each pair yields one slash; an odd slash
                # consumes the quote as a literal instead of a delimiter.
                pairs, escaped = divmod(i - start, 2)
                arg.append("\\" * pairs)
                if escaped:
                    arg.append('"')
                    i += 1
                    continue
            if command[i] == '"':
                # Of adjacent quotes, only a standalone empty argument is
                # unambiguous across CRT and CommandLineToArgvW.
                if command.startswith('""', i) and (
                    i != arg_start or (i + 2 < len(command) and command[i + 2] not in " \t")
                ):
                    return [], True
                quoted = not quoted
            else:
                if not quoted and (command[i] in "|&<>;`" or command.startswith("$(", i)):
                    has_shell_meta = True
                arg.append(command[i])
            i += 1
        if quoted:
            raise CommandSpecError("unterminated double quote")
        argv.append("".join(arg))
    return argv, has_shell_meta


def parse_command_line(
    command: str,
    *,
    cwd: str | None = None,
    platform_name: str = "windows",
    env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Only promote a single Windows invocation, never a shell program."""
    if platform_name != "windows":
        return legacy_command_spec(command)
    if not command.strip():
        return legacy_command_spec("")
    try:
        argv, has_shell_meta = split_windows_command_line(command)
    except CommandSpecError:
        return legacy_command_spec(command)
    if has_shell_meta or not argv or not argv[0].strip():
        return legacy_command_spec(command)
    executable = argv[0]
    if not is_local_windows_path(executable):
        return direct_command_spec(executable, argv[1:])
    if (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", executable)
            or executable.startswith("/")
            or executable.lower().endswith((".sh", ".bash", ".zsh", ".command"))
            or executable.lower() in {
                "export", "source", "unset", "alias", "cd", "eval", "exec", ".",
            }):
        return legacy_command_spec(command)
    return command_spec_for_executable(
        executable, argv[1:], platform_name="windows", env=env, cwd=cwd,
    )


def command_spec_for_script(
    path: str | os.PathLike[str],
    platform_name: str,
    python_executable: str | None = None,
) -> dict[str, object]:
    """Build a candidate spec for a selected script without inspecting its contents."""
    raw_path = os.fspath(path)
    normalized_path = os.path.abspath(os.path.expanduser(
        _nonempty_string(raw_path, "path")
    ))
    suffix = ntpath.splitext(normalized_path)[1].lower()

    if platform_name == "windows":
        if suffix == ".py":
            launcher = python_executable or "py.exe"
            launcher_args = ["-3.12"] if ntpath.basename(launcher).lower() in (
                "py", "py.exe"
            ) else []
            return direct_command_spec(launcher, [*launcher_args, normalized_path])
        if suffix in (".bat", ".cmd"):
            return _structured_shell_spec("cmd", normalized_path)
        if suffix == ".ps1":
            return _structured_shell_spec("powershell", normalized_path)
        if suffix in (".com", ".exe"):
            return direct_command_spec(normalized_path)
        return legacy_command_spec(normalized_path)

    if suffix == ".py":
        return direct_command_spec(python_executable or "python3", ["--", normalized_path])
    if suffix == ".zsh":
        return direct_command_spec("/bin/zsh", ["--", normalized_path])
    if suffix in (".bash", ".command", ".sh"):
        return direct_command_spec("/bin/bash", ["--", normalized_path])
    return direct_command_spec(normalized_path)


def select_python_executable(
    platform_name: str,
    *,
    current_executable: str | None = None,
    current_version: tuple[int, int] | None = None,
    frozen: bool = False,
    env: Mapping[str, str] | None = None,
) -> str:
    """Select an explicit interpreter path without running a discovery command."""
    current = current_executable or ""
    base = ntpath.basename(current).lower()
    if (not frozen and current and is_local_windows_path(current)
            and os.path.isfile(current)
            and (platform_name != "windows" or current_version == (3, 12))
            and re.fullmatch(r"python(?:\d+(?:\.\d+)*)?\.exe", base)):
        return os.path.abspath(current)
    if platform_name == "windows":
        return (resolve_windows_executable("py.exe", env=env)
                or "py.exe")
    return current if current and os.path.isfile(current) else "python3"


def python_command_spec(
    args: Sequence[str],
    *,
    platform_name: str,
    current_executable: str | None = None,
    current_version: tuple[int, int] | None = None,
    frozen: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Build a direct Python command with an explicit Windows launcher choice."""
    executable = select_python_executable(
        platform_name,
        current_executable=current_executable,
        current_version=current_version,
        frozen=frozen,
        env=env,
    )
    prefix = (["-3.12"] if platform_name == "windows"
              and ntpath.basename(executable).lower() in ("py", "py.exe")
              else [])
    return direct_command_spec(executable, [*prefix, *args])


def _display_arg(value: str) -> str:
    if value and not any(
        not char.isprintable() or char.isspace() or char in "&|<>^()%!'\"`$;"
        for char in value
    ):
        return value
    # CRT doubles backslash runs only before literal or closing quotes.
    result = ['"']
    slashes = 0
    for char in value:
        if char == '"':
            result.append("\\" * (slashes + 1))
        if ((char < " " and char != "\t") or "\x7f" <= char <= "\x9f"
                or char in "\u2028\u2029"):
            char = ascii(char)[1:-1]
        result.append(char)
        slashes = slashes + 1 if char == "\\" else 0
    result.append("\\" * slashes + '"')
    return "".join(result)


def display_command(spec: object) -> str:
    """Return a presentation string that must never be parsed for execution."""
    normalized = normalize_command_spec(spec)
    if normalized["text"] is not None:
        return str(normalized["text"])
    values = [str(normalized["executable"]), *normalized["args"]]
    return " ".join(_display_arg(value) for value in values)


def _validate_structured_cmd_values(executable: str, args: Sequence[str]) -> None:
    values = [executable, *args]
    for value in values:
        if any(char in value for char in ("\x00", "\r", "\n", "%", "!", '"')):
            raise CommandSpecError(
                "structured cmd values containing %, !, quotes, or newlines "
                "require review"
            )


def prepared_invocation(
    spec: object,
    env: Mapping[str, str] | None = None,
) -> list[str] | dict[str, object]:
    """Return future-runner argv data without starting or probing a process."""
    normalized = normalize_command_spec(spec)
    if normalized["needsReview"]:
        raise CommandSpecError("command requires review before invocation")
    mode = normalized["mode"]
    executable = normalized["executable"]
    args = normalized["args"]
    text = normalized["text"]

    if mode == "direct":
        return [str(executable), *args]
    if mode == "legacy-posix":
        raise CommandSpecError("legacy-posix is not a Windows invocation")
    if mode == "cmd":
        environment = _environment(env)
        comspec = environment.get("COMSPEC") or "cmd.exe"
        if text is not None:
            return [comspec, "/d", "/s", "/c", str(text)]
        _validate_structured_cmd_values(str(executable), args)
        return {
            "mode": "cmd",
            "executable": comspec,
            "prefixArgs": ["/d", "/s", "/c"],
            "script": str(executable),
            "args": list(args),
        }

    prefix = [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
    ]
    if text is not None:
        return [*prefix, "-Command", str(text)]
    return {
        "mode": "powershell",
        "executable": prefix[0],
        "prefixArgs": [*prefix[1:], "-File"],
        "script": str(executable),
        "args": list(args),
    }


def _issue(
    kind: str,
    title: str,
    detail: str,
    fix: str,
    action: str,
    *,
    severity: str = "error",
) -> dict[str, str]:
    return {
        "kind": kind,
        "severity": severity,
        "title": title,
        "detail": detail,
        "fix": fix,
        "action": action,
    }


class PreflightProbes:
    """Read-only observations local to one display frame or one live check.

    Cache file and lookup facts, never validation decisions or argument lists.
    Wrappers belong to this instance so no global cache can retain old probes.
    """

    def __init__(self, *, env=None, launch_path=None, snapshot=False):
        self.environment = _environment(env)
        if snapshot:
            self.environment = {
                key: value for key in ("PATH", "PATHEXT", "COMSPEC", "SystemRoot", "SYSTEMROOT")
                if (value := self.environment.get(key)) is not None
            }

        def scoped(read):
            return cache(read) if snapshot else read

        self.isdir = scoped(os.path.isdir)
        self.isfile = (
            lru_cache(maxsize=SNAPSHOT_FILE_PROBE_LIMIT)(os.path.isfile)
            if snapshot else os.path.isfile
        )
        self.access = scoped(os.access)
        self.which = scoped(shutil.which)
        self.launch_path = scoped(launch_path) if launch_path is not None else None
        self._resolve_windows = scoped(partial(
            _resolve_windows_executable, env=self.environment, isfile=self.isfile,
            directory_key=scoped(_windows_directory_key),
        ))

    def resolve_windows(self, executable, *, cwd):
        # Malformed imported folders can be lists or dictionaries, not cache keys.
        if cwd is not None and not isinstance(cwd, str):
            return None
        return self._resolve_windows(executable, cwd=cwd)


def _shell_path(
    mode: str,
    probes: PreflightProbes,
    cwd: str | None,
) -> str | None:
    environment = probes.environment
    if mode == "cmd":
        comspec = environment.get("COMSPEC")
        if (comspec and is_local_windows_path(comspec)
                and probes.isfile(comspec)):
            return os.path.abspath(comspec)
        return probes.resolve_windows("cmd.exe", cwd=cwd)
    found = probes.resolve_windows("powershell.exe", cwd=cwd)
    if found:
        return found
    system_root = environment.get("SystemRoot") or environment.get("SYSTEMROOT")
    if system_root and is_local_windows_path(system_root):
        fallback = os.path.join(
            system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
        )
        if probes.isfile(fallback):
            return os.path.abspath(fallback)
    return None


def _resolve_non_windows_executable(
    executable: str,
    probes: PreflightProbes,
    cwd: str | None,
) -> str | None:
    if os.path.dirname(executable):
        path = executable if os.path.isabs(executable) else os.path.join(
            cwd or os.getcwd(), executable
        )
        return os.path.abspath(path) if probes.isfile(path) else None
    return probes.which(executable, path=probes.environment.get("PATH"))


def static_preflight(
    spec: object,
    cwd: str | None = None,
    platform_name: str = "windows",
    env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Perform stat/PATH checks only; never parse shell text or execute code."""
    try:
        normalized = normalize_command_spec(spec)
    except CommandSpecError as exc:
        return {
            "status": "error",
            "blocking": True,
            "issues": [_issue(
                "command-spec-invalid",
                "命令配置无效",
                str(exc),
                "重新选择脚本或修正命令配置。",
                "edit-command",
            )],
        }

    return _static_preflight(normalized, cwd, platform_name, PreflightProbes(env=env))


def _static_preflight(normalized, cwd, platform_name, probes):
    issues = []
    cwd_ok = cwd is None or (
        isinstance(cwd, str)
        and (platform_name != "windows" or is_local_windows_path(cwd))
        and probes.isdir(cwd)
    )
    if not cwd_ok:
        issues.append(_issue(
            "cwd-missing",
            "工作目录不可用",
            f"找不到配置的工作目录：{cwd}",
            "重新选择工作区文件夹。",
            "pick-cwd",
        ))

    mode = str(normalized["mode"])
    if mode == "legacy-posix" and platform_name == "windows":
        return {
            "status": "error" if issues else "unknown",
            "blocking": bool(issues),
            "issues": issues,
        }

    executable = normalized["executable"]
    if (platform_name == "windows" and mode in ("cmd", "powershell")
            and not _shell_path(mode, probes, cwd)):
        issues.append(_issue(
            "runtime-missing",
            "找不到命令运行时",
            f"PATH 中找不到 {normalized['shell']}。",
            "安装对应运行时，或修改命令配置。",
            "edit-command",
        ))

    if executable is not None and cwd_ok:
        if platform_name == "windows":
            resolved = None
            if cwd and not ntpath.dirname(str(executable)):
                local = os.path.join(cwd, str(executable))
                if probes.isfile(local):
                    resolved = os.path.abspath(local)
            resolved = resolved or probes.resolve_windows(str(executable), cwd=cwd)
        else:
            resolved = _resolve_non_windows_executable(
                str(executable), probes, cwd
            )
        if not resolved:
            issues.append(_issue(
                "runtime-missing" if mode == "direct" else "script-missing",
                "找不到命令或脚本",
                f"静态检查找不到：{executable}",
                "安装运行时，或重新选择脚本。",
                "edit-command" if mode == "direct" else "pick-script",
            ))

    if platform_name == "windows" and mode == "cmd" and executable is not None:
        try:
            _validate_structured_cmd_values(str(executable), normalized["args"])
        except CommandSpecError as exc:
            issues.append(_issue(
                "cmd-argument-needs-review",
                "cmd 参数需要复核",
                str(exc),
                "改用 direct/PowerShell，或人工确认 cmd 参数编码。",
                "edit-command",
                severity="warning",
            ))

    blocking = any(issue["severity"] == "error" for issue in issues)
    review = any(issue["severity"] == "warning" for issue in issues)
    return {
        "status": "error" if blocking else ("unknown" if review else "ok"),
        "blocking": blocking,
        "issues": issues,
    }


class CommandInspection:
    """A single card's normalized spec and its lazily evaluated path checks."""

    def __init__(self, spec, cwd, platform_name, *, probes=None):
        self.spec = normalize_command_spec(spec)
        self.cwd = cwd
        self.platform_name = platform_name
        self._probes = probes

    @cached_property
    def health(self):
        return _static_preflight(
            self.spec, self.cwd, self.platform_name, self._probes or PreflightProbes(),
        )

    def compatibility(self):
        policy = _compatibility_policy(self.spec, self.platform_name)
        if policy is not None:
            return policy
        return _compatibility_from_health(self.health)


def platform_compatibility(
    spec: object,
    cwd: str | None = None,
    platform_name: str = "windows",
) -> dict[str, object]:
    """Classify a spec using the stable compatibility response shape."""
    try:
        inspection = CommandInspection(spec, cwd, platform_name)
    except CommandSpecError as exc:
        return {
            "status": "blocked",
            "reasons": [{
                "code": "COMMAND_SPEC_INVALID",
                "message": str(exc),
            }],
        }

    return inspection.compatibility()


def _compatibility_policy(normalized, platform_name):
    mode = normalized["mode"]
    if mode == "legacy-posix" and not str(normalized["text"]).strip():
        return {
            "status": "blocked",
            "reasons": [{
                "code": "COMMAND_SPEC_INVALID",
                "message": "The legacy command is empty.",
            }],
        }
    if platform_name == "windows" and mode == "legacy-posix":
        return {
            "status": "needs_review",
            "reasons": [{
                "code": "LEGACY_POSIX_COMMAND",
                "message": "Review this command for Windows.",
            }],
        }
    if platform_name != "windows" and mode == "legacy-posix":
        return {"status": "ready", "reasons": []}
    if normalized["needsReview"]:
        return {
            "status": "needs_review",
            "reasons": [{
                "code": "COMMAND_SPEC_INVALID",
                "message": "The command requires review before execution.",
            }],
        }
    if platform_name != "windows" and mode in ("cmd", "powershell"):
        return {
            "status": "needs_review",
            "reasons": [{
                "code": "UNSUPPORTED_SCRIPT_TYPE",
                "message": "Review this Windows-specific command for the target platform.",
            }],
        }
    return None


def _compatibility_from_health(health):
    if health["status"] == "ok":
        return {"status": "ready", "reasons": []}
    if health["status"] == "unknown":
        return {
            "status": "needs_review",
            "reasons": [{
                "code": "COMMAND_SPEC_INVALID",
                "message": "The command needs review before Windows execution.",
            }],
        }
    reason_code = (
        "COMMAND_SPEC_INVALID"
        if any(issue["kind"] == "command-spec-invalid" for issue in health["issues"])
        else "PATH_NOT_FOUND"
    )
    return {
        "status": "blocked",
        "reasons": [{
            "code": reason_code,
            "message": "A required command or path was not found.",
        }],
    }
