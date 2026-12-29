import ntpath
import uuid

from localops.command_spec import (
    CommandSpecError, is_local_windows_path, normalize_command_spec,
)
from localops.config_schema import ConfigSchemaError, normalize_runtime_identity
from localops.platform.contracts import RuntimeIdentity
from localops.runtime_context import runtime_context
from localops.settings import LOG, TASK_CANCELED_EXIT_CODE


def classify_task_exit(code):
    """把一次性任务的退出码归一为稳定的产品语义。"""
    if code == 0:
        return "succeeded"
    if code == TASK_CANCELED_EXIT_CODE:
        return "canceled"
    return "failed"


def public_last_exit(app):
    """兼容旧配置：只在 API 输出时补齐任务状态，不改写磁盘。"""
    value = app.get("lastExit")
    if not isinstance(value, dict):
        return value
    result = dict(value)
    if (app.get("kind") or "service") == "task":
        # 旧版把“总控台按钮停止”记作 canceled + null；新协议中它是 stopped。
        if result.get("status") == "canceled" and result.get("code") is None:
            result["status"] = "stopped"
        elif (result.get("status") not in
              {"succeeded", "canceled", "failed", "stopped"}
              and isinstance(result.get("code"), int)):
            result["status"] = classify_task_exit(result["code"])
    return result


_LIFECYCLE_ERROR_MESSAGES = {
    "GENERATION_REQUIRED": "请求缺少有效的运行代次",
    "GENERATION_MISMATCH": "应用运行代次已变化，请刷新状态后重试",
    "RUNTIME_IDENTITY_INVALID": "保存的运行身份无效，已禁止控制",
    "RUNTIME_IDENTITY_UNVERIFIED": "无法完整验证受管运行身份，已禁止控制",
    "RUNTIME_RECORD_INSECURE": "运行记录安全验证失败，已禁止控制",
    "LAUNCH_PREPARE_FAILED": "无法安全准备受管进程",
    "LAUNCH_COMMIT_FAILED": "无法在启动前保存运行身份",
    "LAUNCH_ACTIVATE_FAILED": "运行身份已保存，但进程未能安全恢复",
    "STOP_TIMEOUT": "应用未在限定时间内退出，仍保留管理身份",
    "RUNTIME_CONTROL_FAILED": "受管进程控制失败，仍保留管理身份",
}


def runtime_generation(app):
    """Return the persisted managed generation, never a legacy PID token."""
    identity = app.get("runtimeIdentity") if isinstance(app, dict) else None
    return identity.get("generationId") if isinstance(identity, dict) else None


def normalize_expected_generation(data, *, required):
    """Validate the observed generation carried by a lifecycle request."""
    if "expectedGeneration" not in data:
        if required:
            return None, "请求缺少 expectedGeneration"
        return None, None
    value = data.get("expectedGeneration")
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, "expectedGeneration 必须是 UUID 字符串或 null"
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return None, "expectedGeneration 必须是 UUID 字符串或 null"
    if str(parsed) != value:
        return None, "expectedGeneration 必须使用规范的小写 UUID"
    return value, None


def public_runtime_identity(identity, app_id):
    """Serialize only the non-secret v3 identity fields."""
    ctx = runtime_context()
    if identity is None or identity.app_id != app_id:
        raise ConfigSchemaError("runner 返回的 runtimeIdentity 未绑定当前应用")
    public = {
        "platform": identity.platform,
        "kind": identity.kind,
        "ownerSid": identity.owner,
        "generationId": identity.generation_id,
        "runnerPid": identity.runner_pid,
        "runnerCreateTime": identity.runner_create_time,
        "rootPid": identity.root_pid,
        "rootCreateTime": identity.root_create_time,
        "jobName": identity.job_name,
        "tokenDigest": identity.token_digest,
        "startedAt": identity.started_at,
    }
    return normalize_runtime_identity(
        public,
        app_id,
        current_owner=(
            ctx.SELF_PRINCIPAL.identifier if ctx.PLATFORM.name == "windows" else None
        ),
    )


def native_runtime_identity(app):
    """Rehydrate internal adapter context without exposing runtime paths/secrets."""
    ctx = runtime_context()
    app_id = app.get("id")
    public = normalize_runtime_identity(
        app.get("runtimeIdentity"),
        app_id,
        current_owner=(
            ctx.SELF_PRINCIPAL.identifier if ctx.PLATFORM.name == "windows" else None
        ),
    )
    if public is None:
        return None
    return RuntimeIdentity(
        platform=public["platform"],
        kind=public["kind"],
        identifier=public["jobName"],
        owner=public["ownerSid"],
        members=(public["rootPid"],),
        app_id=app_id,
        generation_id=public["generationId"],
        runner_pid=public["runnerPid"],
        runner_create_time=public["runnerCreateTime"],
        root_pid=public["rootPid"],
        root_create_time=public["rootCreateTime"],
        job_name=public["jobName"],
        token_digest=public["tokenDigest"],
        started_at=public["startedAt"],
    )


def lifecycle_error(code, fallback="RUNTIME_IDENTITY_UNVERIFIED"):
    stable = code if code in _LIFECYCLE_ERROR_MESSAGES else fallback
    return {"code": stable, "message": _LIFECYCLE_ERROR_MESSAGES[stable]}


def inspect_windows_runtime(app):
    """Return fail-closed lifecycle presentation for one Windows app."""
    ctx = runtime_context()
    identity = app.get("runtimeIdentity")
    if identity is None:
        return {
            "status": "stopped",
            "running": False,
            "controlAvailable": True,
            "deleteAvailable": True,
            "issue": None,
            "members": (),
            "verified": True,
        }
    try:
        native = ctx.native_runtime_identity(app)
        inspection = ctx.PLATFORM.inspect_managed(native)
    except (ConfigSchemaError, OSError, ValueError, TypeError):
        return {
            "status": "orphaned",
            "running": False,
            "controlAvailable": False,
            "deleteAvailable": False,
            "issue": lifecycle_error("RUNTIME_IDENTITY_INVALID"),
            "members": (),
            "verified": False,
        }
    except Exception:
        LOG.exception("检查 Windows 受管运行身份失败: %s", app.get("id"))
        return {
            "status": "unknown",
            "running": False,
            "controlAvailable": False,
            "deleteAvailable": False,
            "issue": lifecycle_error("RUNTIME_IDENTITY_UNVERIFIED"),
            "members": (),
            "verified": False,
        }
    return _windows_runtime_state(native, inspection)


def _windows_runtime_state(native, inspection):
    """Interpret one observation. Control operations always collect their own."""
    raw_status = getattr(inspection, "status", None) or "unknown"
    status_map = {
        "prepared": "starting",
        "starting": "starting",
        "running": "running",
        "stopping": "stopping",
    }
    status = status_map.get(raw_status)
    verified = bool(getattr(inspection, "verified", False))
    if not verified:
        raw_code = getattr(inspection, "code", None)
        issue_code = getattr(getattr(inspection, "issue", None), "code", None)
        code = raw_code if raw_code in _LIFECYCLE_ERROR_MESSAGES else issue_code
        insecure = code in {
            "RUNTIME_IDENTITY_INVALID",
            "RUNTIME_RECORD_INSECURE",
        }
        return {
            "status": "orphaned" if insecure else "unknown",
            "running": False,
            "controlAvailable": False,
            "deleteAvailable": False,
            "issue": lifecycle_error(code),
            "members": (),
            "verified": False,
        }
    if not _windows_inspection_matches(native, inspection):
        return {
            "status": "unknown",
            "running": False,
            "controlAvailable": False,
            "deleteAvailable": False,
            "issue": lifecycle_error("RUNTIME_IDENTITY_UNVERIFIED"),
            "members": (),
            "verified": False,
        }
    members = tuple(getattr(inspection, "members", ()) or ())
    inspection_running = bool(getattr(inspection, "running", False))
    if (status in ("running", "stopping")
            and (not inspection_running or not members)):
        return {
            "status": "unknown",
            "running": False,
            "controlAvailable": False,
            "deleteAvailable": False,
            "issue": lifecycle_error("RUNTIME_IDENTITY_UNVERIFIED"),
            "members": (),
            "verified": False,
        }
    if status is None:
        terminal = (
            raw_status in ("exited", "failed")
            and not inspection_running
            and not members
        )
        return {
            "status": "unknown",
            "running": False,
            "controlAvailable": False,
            "deleteAvailable": terminal,
            "issue": lifecycle_error(
                getattr(inspection, "code", None),
                "RUNTIME_CONTROL_FAILED",
            ),
            "members": members,
            "verified": True,
        }
    return {
        "status": status,
        "running": (
            status in ("running", "stopping")
            and inspection_running
            and bool(members)
        ),
        "controlAvailable": status == "running",
        "deleteAvailable": status == "running",
        "issue": None,
        "members": members,
        "verified": True,
    }


def scheduled_task_path(app):
    value = app.get("scheduledTaskPath") if isinstance(app, dict) else None
    return value if isinstance(value, str) and value else None


def elevated_favorite(app):
    return bool(
        isinstance(app, dict)
        and app.get("elevated") is True
        and (app.get("kind") or "service") == "program"
    )


def elevated_task(app):
    return bool(
        isinstance(app, dict)
        and app.get("elevated") is True
        and (app.get("kind") or "service") == "task"
    )


def _program_spec(app):
    """Only a normalized direct local EXE is eligible for observation."""
    try:
        spec = normalize_command_spec(app.get("commandSpec"))
    except CommandSpecError:
        return None
    executable = spec["executable"]
    if (spec["mode"] == "direct" and is_local_windows_path(executable)
            and ntpath.isabs(executable) and executable.casefold().endswith(".exe")):
        return spec
    return None


def docker_resource(app):
    value = app.get("dockerResource") if isinstance(app, dict) else None
    return value if isinstance(value, dict) else None


def _windows_inspection_matches(identity, inspection):
    """Accept inspection evidence only when it is bound to the exact identity."""
    if not bool(getattr(inspection, "verified", False)):
        return False
    observed = getattr(inspection, "identity", None)
    if observed is None:
        return False
    try:
        return public_runtime_identity(observed, identity.app_id) == (
            public_runtime_identity(identity, identity.app_id)
        )
    except (ConfigSchemaError, TypeError, ValueError):
        return False
