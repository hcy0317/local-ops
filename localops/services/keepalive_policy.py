import hashlib
import json
import ntpath
import os

from localops.command_spec import CommandSpecError, normalize_command_spec
from localops.runtime_context import runtime_context
from localops.telemetry.identity import (
    docker_resource, elevated_favorite, scheduled_task_path,
)


def keep_alive_supported(app):
    """保活只适用于长期运行的服务与程序；一次性任务不得循环执行。"""
    if not isinstance(app, dict):
        return False
    kind = app.get("kind") or "service"
    if kind not in ("service", "program"):
        return False
    if scheduled_task_path(app) and kind != "service":
        return False
    return True


def keep_alive_requires_elevation(app):
    return bool(
        runtime_context().PLATFORM.name == "windows"
        and (
            scheduled_task_path(app)
            or docker_resource(app)
            or elevated_favorite(app)
            or app.get("attached") is True
        )
    )


def keep_alive_grant_required(app):
    return bool(
        runtime_context().PLATFORM.name == "windows"
        and (scheduled_task_path(app) or elevated_favorite(app))
    )


def keep_alive_grant_request(app):
    if elevated_favorite(app):
        spec = normalize_command_spec(app.get("commandSpec"))
        return {
            "appId": app["id"],
            "kind": "elevatedProgram",
            "request": {
                "executable": spec.get("executable"),
                "args": list(spec.get("args") or []),
                "cwd": app.get("cwd") or ntpath.dirname(
                    str(spec.get("executable") or "")
                ),
            },
        }
    path = scheduled_task_path(app)
    if path:
        return {
            "appId": app["id"],
            "kind": "scheduledService",
            "path": path,
        }
    return None


def keep_alive_config_digest(app):
    request = keep_alive_grant_request(app)
    if request is None:
        return None
    payload = json.dumps(
        request, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def keep_alive_grant_matches_app(app):
    grant = app.get("keepAliveGrant")
    expected_kind = (
        "elevatedProgram" if elevated_favorite(app)
        else "scheduledService" if scheduled_task_path(app) else None
    )
    return bool(
        isinstance(grant, dict)
        and grant.get("kind") == expected_kind
        and grant.get("configDigest") == keep_alive_config_digest(app)
    )


def keep_alive_persistent_authorized(app):
    if app.get("keepAlive") is not True:
        return False
    if keep_alive_grant_required(app):
        return keep_alive_grant_matches_app(app)
    return keep_alive_requires_elevation(app)


def keep_alive_row_fields(app):
    requires_elevation = keep_alive_requires_elevation(app)
    enabled = app.get("keepAlive") is True
    persistent_authorization = keep_alive_persistent_authorized(app)
    return {
        "keepAlive": enabled,
        "desiredRunning": enabled and app.get("desiredRunning") is True,
        "keepAliveAvailable": keep_alive_supported(app),
        "keepAliveRequiresElevation": requires_elevation,
        "keepAlivePersistentAuthorization": persistent_authorization,
        # Sensitive rows are projected per authenticated browser session later.
        "keepAliveAuthorized": not requires_elevation,
    }


def keep_alive_resource_key(app):
    task_path = scheduled_task_path(app)
    if task_path:
        return ("scheduled", task_path.casefold())
    resource = docker_resource(app)
    if resource:
        return ("docker", json.dumps(
            resource, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ))
    if elevated_favorite(app):
        try:
            spec = normalize_command_spec(app.get("commandSpec"))
        except CommandSpecError:
            spec = app.get("commandSpec")
        return (
            "elevated",
            json.dumps(spec, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            ntpath.normcase(ntpath.normpath(app.get("cwd") or "")),
        )
    if app.get("attached") is True:
        try:
            cwd = os.path.normcase(os.path.realpath(app.get("cwd") or ""))
        except OSError:
            cwd = str(app.get("cwd") or "")
        return ("attached", app.get("port"), cwd)
    return ("app", app.get("id"))
