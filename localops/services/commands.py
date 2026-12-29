"""Application command outcomes and request-scoped policy checks."""

from collections.abc import Callable
from dataclasses import dataclass

from localops.runtime_context import runtime_context
from localops.telemetry.identity import runtime_generation


@dataclass(frozen=True)
class CommandScope:
    """Checks run at the point of use; denial already completes the request."""

    cfg: object
    wake_keep_alive: Callable
    forget_app_lock: Callable
    require_session: Callable
    require_capability: Callable


@dataclass(frozen=True)
class CommandResult:
    payload: dict
    status: int = 200


def failure(status, message, code=None):
    payload = {"ok": False, "error": message}
    if code:
        payload["code"] = code
    return CommandResult(payload, status)


def generation_matches(app, expected):
    return runtime_context().PLATFORM.name != "windows" or runtime_generation(app) == expected


def cas_failure(status):
    if status == "not_found":
        return failure(404, "应用不存在")
    else:
        return failure(
            409,
            "应用运行代次已变化，请刷新状态后重试",
            "GENERATION_MISMATCH",
        )


def lifecycle_result(result):
    if result.get("ok"):
        return CommandResult(result)
    code = result.get("code") or "RUNTIME_CONTROL_FAILED"
    status = {
        "GENERATION_REQUIRED": 400,
        "GENERATION_MISMATCH": 409,
        "RUNTIME_IDENTITY_INVALID": 409,
        "RUNTIME_IDENTITY_UNVERIFIED": 409,
        "RUNTIME_RECORD_INSECURE": 409,
        "LAUNCH_PREPARE_FAILED": 500,
        "LAUNCH_COMMIT_FAILED": 409,
        "LAUNCH_ACTIVATE_FAILED": 500,
        "STOP_TIMEOUT": 409,
        "RUNTIME_CONTROL_FAILED": 500,
    }.get(code, 500)
    return CommandResult(result, status)
