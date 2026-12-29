"""Schema v5 migrations, validation and canonical configuration normalization."""

import json
import ntpath
import os
import re
import urllib.parse
import uuid

from localops.command_spec import (
    CommandSpecError, direct_command_spec, display_command, is_local_windows_path,
    legacy_command_spec, normalize_command_spec, platform_compatibility,
)
from localops.docker_resources import normalize_docker_resource
from localops.elevation_broker import normalize_elevated_task_command_spec
from localops.runtime_context import RuntimeContext, runtime_context


CURRENT_SCHEMA_VERSION = 5

# 默认 UI 主题：新安装与无偏好回退均使用它，主题清单中固定排首位。
DEFAULT_UI_THEME = "ops"
RUNTIME_FIELDS = (
    "lastPid",
    "lastPgid",
    "runToken",
    "runtimeIdentity",
    "lastExit",
)
DEFAULT = {"schemaVersion": CURRENT_SCHEMA_VERSION,
           "apps": [], "hidden": [], "pinned": [], "promoted": [],
           "watchedKeywords": [], "uiTheme": DEFAULT_UI_THEME}
APP_DEFAULT = {"id": None, "name": "", "command": "", "cwd": None,
               "commandSpec": None, "runtimeIdentity": None,
               "importStatus": "needs_review",
               "scheduledTaskPath": None,
               "dockerResource": None,
               "elevated": False,
               "port": None, "openUrl": None,
               "emoji": None, "glyph": None, "icon": None,
               "favicon": None, "kind": "service", "lastPid": None,
               "lastPgid": None, "runToken": None,
               "attached": False, "lastExit": None,
               "keepAlive": False, "desiredRunning": False,
               "keepAliveGrant": None,
               "createdAt": 0}


class ConfigSchemaError(ValueError):
    pass


class FutureConfigSchemaError(ConfigSchemaError):
    pass


_WINDOWS_RUNTIME_IDENTITY_FIELDS = {
    "platform",
    "kind",
    "ownerSid",
    "generationId",
    "runnerPid",
    "runnerCreateTime",
    "rootPid",
    "rootCreateTime",
    "jobName",
    "tokenDigest",
    "startedAt",
}
_WINDOWS_SID_RE = re.compile(r"^S-1-(?:\d+-){1,14}\d+$")
_TOKEN_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def normalize_runtime_identity(value, app_id, *, current_owner=None):
    """Validate the exact public Windows Job identity stored in schema v2."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != _WINDOWS_RUNTIME_IDENTITY_FIELDS:
        raise ConfigSchemaError("runtimeIdentity 必须是受支持的完整 Windows Job 身份")
    if value.get("platform") != "windows" or value.get("kind") != "job":
        raise ConfigSchemaError("runtimeIdentity 平台或类型无效")

    owner_sid = value.get("ownerSid")
    if not isinstance(owner_sid, str) or not _WINDOWS_SID_RE.fullmatch(owner_sid):
        raise ConfigSchemaError("runtimeIdentity ownerSid 无效")
    if current_owner is not None and owner_sid != current_owner:
        raise ConfigSchemaError("runtimeIdentity 不属于当前 Windows 用户")

    generation = value.get("generationId")
    try:
        parsed_generation = uuid.UUID(generation) if isinstance(generation, str) else None
    except (ValueError, AttributeError):
        parsed_generation = None
    if parsed_generation is None or str(parsed_generation) != generation:
        raise ConfigSchemaError("runtimeIdentity generationId 无效")

    for field in ("runnerPid", "rootPid", "startedAt"):
        field_value = value.get(field)
        if isinstance(field_value, bool) or not isinstance(field_value, int) or field_value <= 0:
            raise ConfigSchemaError("runtimeIdentity %s 无效" % field)
    for field in ("runnerCreateTime", "rootCreateTime"):
        field_value = value.get(field)
        if (isinstance(field_value, bool)
                or not isinstance(field_value, (int, float))
                or not (0 < field_value < float("inf"))):
            raise ConfigSchemaError("runtimeIdentity %s 无效" % field)

    prefix = "Local\\LocalOps-%s-%s-" % (app_id, generation)
    job_name = value.get("jobName")
    token_digest = value.get("tokenDigest")
    if (not isinstance(token_digest, str)
            or not _TOKEN_DIGEST_RE.fullmatch(token_digest)):
        raise ConfigSchemaError("runtimeIdentity tokenDigest 无效")
    expected_job_name = prefix + token_digest[7:23]
    if job_name != expected_job_name:
        raise ConfigSchemaError("runtimeIdentity jobName 无效")
    return json.loads(json.dumps(value, ensure_ascii=False))


def migrate_config_v0_to_v1(raw):
    """旧配置没有 schemaVersion；v1 只建立显式版本基线。"""
    migrated = dict(raw)
    migrated["schemaVersion"] = 1
    return migrated


def migrate_config_v1_to_v2(raw):
    """Add command metadata without changing legacy macOS runtime state."""
    migrated = json.loads(json.dumps(raw, ensure_ascii=False))
    apps = migrated.get("apps")
    if isinstance(apps, list):
        for app in apps:
            if not isinstance(app, dict):
                continue
            command = app.get("command")
            if not isinstance(app.get("commandSpec"), dict):
                safe_command = (command if isinstance(command, str)
                                and "\x00" not in command else "")
                app["commandSpec"] = legacy_command_spec(
                    safe_command)
                if safe_command != command:
                    app["importStatus"] = "blocked"
            app["runtimeIdentity"] = None
            app.setdefault("importStatus", "needs_review")
    migrated["schemaVersion"] = 2
    return migrated


def migrate_config_v2_to_v3(raw):
    """Add explicit external-resource identity without changing managed apps."""
    migrated = json.loads(json.dumps(raw, ensure_ascii=False))
    apps = migrated.get("apps")
    if isinstance(apps, list):
        for app in apps:
            if isinstance(app, dict):
                app.setdefault("dockerResource", None)
    migrated["schemaVersion"] = 3
    return migrated


def migrate_config_v3_to_v4(raw):
    """Add explicit per-app elevation intent; existing apps remain standard."""
    migrated = json.loads(json.dumps(raw, ensure_ascii=False))
    apps = migrated.get("apps")
    if isinstance(apps, list):
        for app in apps:
            if isinstance(app, dict):
                app.setdefault("elevated", False)
    migrated["schemaVersion"] = 4
    return migrated


def migrate_config_v4_to_v5(raw):
    """Add disabled per-app keep-alive intent without starting anything."""
    migrated = json.loads(json.dumps(raw, ensure_ascii=False))
    apps = migrated.get("apps")
    if isinstance(apps, list):
        for app in apps:
            if isinstance(app, dict):
                app.setdefault("keepAlive", False)
                app.setdefault("desiredRunning", False)
                app.setdefault("keepAliveGrant", None)
    migrated["schemaVersion"] = 5
    return migrated


CONFIG_MIGRATIONS = {
    0: migrate_config_v0_to_v1,
    1: migrate_config_v1_to_v2,
    2: migrate_config_v2_to_v3,
    3: migrate_config_v3_to_v4,
    4: migrate_config_v4_to_v5,
}


def migrate_config(raw):
    """将任意已支持的旧 schema 逐版幂等迁移到当前版本。"""
    if not isinstance(raw, dict):
        raise ConfigSchemaError("配置根节点必须是 JSON 对象")
    version = raw.get("schemaVersion", 0)
    if type(version) is not int or version < 0:
        raise ConfigSchemaError("schemaVersion 必须是非负整数")
    if version > CURRENT_SCHEMA_VERSION:
        raise FutureConfigSchemaError(
            "配置 schemaVersion=%d 新于当前程序支持的 %d" %
            (version, CURRENT_SCHEMA_VERSION))
    source_version = version
    migrated = json.loads(json.dumps(raw, ensure_ascii=False))
    while version < CURRENT_SCHEMA_VERSION:
        migration = CONFIG_MIGRATIONS.get(version)
        if migration is None:
            raise ConfigSchemaError("缺少 schemaVersion=%d 的迁移器" % version)
        migrated = migration(migrated)
        next_version = migrated.get("schemaVersion")
        if next_version != version + 1:
            raise ConfigSchemaError("配置迁移器未正确递增 schemaVersion")
        version = next_version
    return migrated, source_version


def validate_open_url(value):
    """Validate a browser-only link; never fetch it or infer process ownership."""
    if value is None:
        return None, None
    error = "打开网址必须是完整的 http:// 或 https:// 地址，且不能包含账号密码"
    if not isinstance(value, str):
        return None, error
    value = value.strip()
    if not value:
        return None, None
    if len(value) > 4096 or re.search(r"[\s\\]", value):
        return None, error
    try:
        parsed = urllib.parse.urlsplit(value)
        if (parsed.scheme.lower() not in ("http", "https")
                or not re.match(r"(?i)^https?://", value)
                or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.port == 0):
            return None, error
    except ValueError:
        return None, error
    return value, None


def command_import_status(command_spec, cwd, *, ctx=None):
    """Return the persisted Phase 3 status from the platform contract."""
    status = platform_compatibility(command_spec, cwd, runtime_context(ctx).PLATFORM.name).get(
        "status")
    return status if status in ("ready", "needs_review", "blocked") else "blocked"


def find_app(cfg, app_id):
    for app in cfg.get("apps") or []:
        if app.get("id") == app_id:
            return app
    return None


def validate_port(value):
    """→ (port|None, error|None)。接受 null / 整数 / 数字字符串，范围 1-65535。"""
    if value is None or value == "":
        return None, None
    if isinstance(value, bool):
        return None, "port 必须是 1-65535 的整数"
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
    else:
        return None, "port 必须是 1-65535 的整数"
    if not (1 <= port <= 65535):
        return None, "port 必须在 1-65535 之间"
    return port, None


def normalize_scheduled_task_path(value):
    if value is None or value == "":
        return None, None
    if not isinstance(value, str):
        return None, "scheduledTaskPath 必须是字符串或 null"
    if any(ord(char) < 32 for char in value) or '"' in value:
        return None, "scheduledTaskPath 包含非法字符"
    normalized = "\\" + value.strip().replace("/", "\\").lstrip("\\")
    parts = normalized.split("\\")[1:]
    if (len(normalized) > 512 or not parts or any(
            not part or part in (".", "..") for part in parts)):
        return None, "scheduledTaskPath 不是有效的 Windows 计划任务路径"
    return normalized, None


def scheduled_task_command(path):
    return 'schtasks.exe /Run /TN "%s"' % path


def scheduled_task_command_spec(path):
    executable = os.path.join(
        os.environ.get("SystemRoot") or r"C:\Windows", "System32", "schtasks.exe"
    )
    return direct_command_spec(executable, ["/Run", "/TN", path])


def docker_resource_command_spec(resource):
    if resource["kind"] == "container":
        args = ["container", "start", resource["containerId"]]
    else:
        args = [
            "compose", "--project-name", resource["projectName"],
            "--project-directory", resource["workingDir"],
        ]
        for path in resource["configFiles"]:
            args.extend(["--file", path])
        args.extend(["up", "--detach"])
    return direct_command_spec("docker", args)


def docker_resource_command(resource):
    return display_command(docker_resource_command_spec(resource))


def validate_app_fields(data, partial, *, ctx=None):
    """校验/规范化应用字段。partial=True 时仅校验出现的字段。
    返回 (fields, error)：fields 为规范化后的字段子集。"""
    fields = {}
    if "dockerResource" in data:
        value = data["dockerResource"]
        if value is None:
            fields["dockerResource"] = None
        else:
            try:
                fields["dockerResource"] = normalize_docker_resource(value)
            except ValueError as exc:
                return None, "dockerResource 无效: %s" % exc
    elif not partial:
        fields["dockerResource"] = None
    if "scheduledTaskPath" in data:
        task_path, err = normalize_scheduled_task_path(data["scheduledTaskPath"])
        if err:
            return None, err
        fields["scheduledTaskPath"] = task_path
    elif not partial:
        fields["scheduledTaskPath"] = None
    for key in ("name", "command"):
        if key in data:
            v = data[key]
            if not isinstance(v, str) or not v.strip():
                return None, "字段 %s 必须是非空字符串" % key
            fields[key] = v.strip()
        elif not partial and not (
                key == "command" and fields.get("dockerResource")):
            return None, "缺少字段 %s" % key
    if "commandSpec" in data:
        try:
            fields["commandSpec"] = normalize_command_spec(
                data["commandSpec"])
        except CommandSpecError as exc:
            return None, "commandSpec 无效: %s" % exc
    elif "command" in fields:
        # Legacy clients remain valid, but a changed display command must not
        # leave an older structured command attached to the app.
        fields["commandSpec"] = legacy_command_spec(fields["command"])
    if "cwd" in data:
        v = data["cwd"]
        if v is not None and not isinstance(v, str):
            return None, "cwd 必须是字符串或 null"
        fields["cwd"] = (v or "").strip() or None if isinstance(v, str) else None
    elif not partial:
        fields["cwd"] = None
    if "openUrl" in data or not partial:
        fields["openUrl"], err = validate_open_url(data.get("openUrl"))
        if err:
            return None, err
    if "port" in data:
        port, err = validate_port(data["port"])
        if err:
            return None, err
        fields["port"] = port
    elif not partial:
        fields["port"] = None
    if "emoji" in data:
        v = data["emoji"]
        if v is not None and not isinstance(v, str):
            return None, "emoji 必须是字符串或 null"
        fields["emoji"] = (v or None)
    elif not partial:
        fields["emoji"] = None
    if "glyph" in data:
        v = data["glyph"]
        if v is not None and (not isinstance(v, str) or len(v) > 40):
            return None, "glyph 必须是字符串或 null"
        fields["glyph"] = (v or None)
    elif not partial:
        fields["glyph"] = None
    if "elevated" in data:
        if not isinstance(data["elevated"], bool):
            return None, "elevated 必须是布尔值"
        fields["elevated"] = data["elevated"]
    elif not partial:
        fields["elevated"] = False
    if "kind" in data:
        if data["kind"] not in ("service", "task", "program"):
            return None, "kind 必须是 service/task/program"
        fields["kind"] = data["kind"]
    elif not partial:
        fields["kind"] = "service"
    if fields.get("kind") in ("task", "program"):
        fields["port"] = None  # Tasks and launch-only programs have no port.
    task_path = fields.get("scheduledTaskPath")
    resource = fields.get("dockerResource")
    if task_path and resource:
        return None, "scheduledTaskPath 与 dockerResource 不能同时设置"
    if fields.get("elevated") and (task_path or resource):
        return None, "管理员程序不能同时关联计划任务或 Docker 资源"
    if task_path:
        fields["command"] = scheduled_task_command(task_path)
        fields["commandSpec"] = scheduled_task_command_spec(task_path)
        fields["cwd"] = None
        fields["port"] = None
    elif resource:
        fields["commandSpec"] = docker_resource_command_spec(resource)
        fields["command"] = docker_resource_command(resource)
        fields["cwd"] = (
            resource["workingDir"] if resource["kind"] == "compose" else None
        )
        fields["port"] = None
        fields["kind"] = "service"
    elif fields.get("elevated") and fields.get("kind") == "task":
        if runtime_context(ctx).PLATFORM.name != "windows":
            return None, "管理员批处理仅支持 Windows"
        try:
            fields["commandSpec"] = normalize_elevated_task_command_spec(
                fields.get("commandSpec")
            )
        except CommandSpecError as exc:
            if ("interpreter" in str(exc)
                    or "direct mode requires" in str(exc)):
                return None, (
                    "管理员批处理的 direct 程序必须是无参数的绝对本机 "
                    "EXE/COM，带参数命令请使用结构化脚本"
                )
            return None, "管理员批处理必须选择经过复核的结构化脚本或程序"
        fields["port"] = None
    elif fields.get("elevated"):
        if fields.get("kind") != "program":
            return None, "管理员启动仅适用于批处理任务或程序"
        spec = fields.get("commandSpec")
        executable = spec.get("executable") if isinstance(spec, dict) else None
        if (not isinstance(spec, dict) or spec.get("mode") != "direct"
                or not isinstance(executable, str)
                or not is_local_windows_path(executable)
                or not ntpath.isabs(executable)
                or not executable.casefold().endswith(".exe")):
            return None, "管理员程序必须使用绝对路径的 direct EXE"
        fields["kind"] = "program"
        fields["port"] = None
    return fields, None


def normalize_config(raw, *, strict_runtime=False, ctx: RuntimeContext | None = None):
    context = runtime_context(ctx)
    status = context.hook("command_import_status", command_import_status)
    data = {"schemaVersion": CURRENT_SCHEMA_VERSION}
    for key, default in DEFAULT.items():
        if key == "schemaVersion":
            continue
        value = raw.get(key)
        if isinstance(value, type(default)):
            data[key] = (json.loads(json.dumps(value, ensure_ascii=False))
                         if isinstance(value, (list, dict)) else value)
        else:
            data[key] = list(default) if isinstance(default, list) else default
    apps = []
    for item in data["apps"]:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        app = dict(APP_DEFAULT)
        for key in app:
            if key in item:
                app[key] = item[key]
        app["openUrl"], _ = validate_open_url(app.get("openUrl"))
        invalid_external_resource = False
        try:
            app["runtimeIdentity"] = normalize_runtime_identity(
                app.get("runtimeIdentity"),
                app["id"],
                current_owner=(
                    context.SELF_PRINCIPAL.identifier
                    if context.PLATFORM.name == "windows" else None
                ),
            )
        except ConfigSchemaError:
            if strict_runtime:
                raise
            # Explicit imports normalize first and clear legacy identity
            # later; an untrusted PID-only source must never survive that
            # pipeline or become a Windows ownership claim.
            app["runtimeIdentity"] = None
        try:
            resource = app.get("dockerResource")
            app["dockerResource"] = (
                normalize_docker_resource(resource)
                if resource is not None else None
            )
        except ValueError as exc:
            if strict_runtime:
                raise ConfigSchemaError(
                    "dockerResource 无效: %s" % exc
                ) from exc
            app["dockerResource"] = None
            app["importStatus"] = "blocked"
            invalid_external_resource = True
        app["elevated"] = app.get("elevated") is True
        app["keepAlive"] = app.get("keepAlive") is True
        app["desiredRunning"] = (
            app["keepAlive"] and app.get("desiredRunning") is True
        )
        grant = app.get("keepAliveGrant")
        if (context.PLATFORM.name != "windows" or not isinstance(grant, dict)
                or set(grant) != {
                "version", "grantId", "kind", "bindingDigest",
                "configDigest",
            } or grant.get("version") != 1
                or not isinstance(grant.get("grantId"), str)
                or not 16 <= len(grant["grantId"]) <= 128
                or grant.get("kind") not in {
                    "elevatedProgram", "scheduledService"
                } or not isinstance(grant.get("bindingDigest"), str)
                or not re.fullmatch(
                    r"sha256:[0-9a-f]{64}", grant["bindingDigest"]
                ) or not isinstance(grant.get("configDigest"), str)
                or not re.fullmatch(
                    r"sha256:[0-9a-f]{64}", grant["configDigest"]
                )):
            app["keepAliveGrant"] = None
        invalid_command_spec = False
        try:
            command_spec = app.get("commandSpec")
            if command_spec is None:
                command = app.get("command")
                safe_command = (command if isinstance(command, str)
                                and "\x00" not in command else "")
                command_spec = legacy_command_spec(
                    safe_command)
                if safe_command != command:
                    app["importStatus"] = "blocked"
                    invalid_command_spec = True
            app["commandSpec"] = normalize_command_spec(command_spec)
        except CommandSpecError:
            command = app.get("command")
            safe_command = (command if isinstance(command, str)
                            and "\x00" not in command else "")
            app["commandSpec"] = legacy_command_spec(
                safe_command)
            app["importStatus"] = "blocked"
            invalid_command_spec = True
        if not invalid_command_spec and not invalid_external_resource:
            args = (app["commandSpec"], app.get("cwd"))
            app["importStatus"] = (status(*args, ctx=ctx) if status is command_import_status
                                   else status(*args))
        apps.append(app)
    data["apps"] = apps
    return data


def normalize_import_config(raw, *, ctx=None):
    """Migrate and normalize import data through the existing config contract."""
    migrated, _source_version = migrate_config(raw)
    return normalize_config(migrated, ctx=ctx)
