import os

from localops.config_schema import find_app
from localops.runtime_context import runtime_context
from localops.runtime_paths import _ensure_private_dir, write_private_bytes
from localops.services.commands import CommandResult, CommandScope, failure
from localops.services.diagnostics import fetch_favicon
from localops.settings import ICON_EXTS
from localops.state_observations import listener_open_host


def refresh_favicon(scope: CommandScope, app_id, app):
    ctx = runtime_context()
    live = set(ctx.managed_pids(app))
    port = None
    listeners = ctx.scan_listeners()
    configured_port = app.get("port")
    if configured_port and any(pid in live and p == configured_port
                               for pid, p in listeners):
        port = configured_port
    if not port:
        owned_ports = sorted({p for pid, p in listeners if pid in live})
        port = owned_ports[0] if owned_ports else None
    if not port:
        return CommandResult({"ok": False, "error": "应用未运行或无可用端口"})
    host = listener_open_host(listeners, port, live)
    data, ext = fetch_favicon(port, host)
    if not data:
        return CommandResult({"ok": False, "error": "未找到站点图标"})
    fname = "fav-%s.%s" % (app_id, ext)
    try:
        _ensure_private_dir(ctx.ICONS_DIR)
        write_private_bytes(os.path.join(ctx.ICONS_DIR, fname), data)
    except OSError as e:
        return CommandResult({"ok": False, "error": "图标保存失败: %s" % e})
    url = "/icons/" + fname

    def op(c):
        target = find_app(c, app_id)
        if target:
            target["favicon"] = url

    scope.cfg.update(op)
    return CommandResult({"ok": True, "favicon": url})


def upload_icon(scope: CommandScope, app_id, kind, raw):
    ctx = runtime_context()
    _ensure_private_dir(ctx.ICONS_DIR)
    for ext in ICON_EXTS:
        old = os.path.join(ctx.ICONS_DIR, app_id + ext)
        if ext != "." + kind and os.path.isfile(old):
            try:
                os.remove(old)
            except OSError:
                pass
    fname = "%s.%s" % (app_id, kind)
    try:
        write_private_bytes(os.path.join(ctx.ICONS_DIR, fname), raw)
    except OSError as e:
        return failure(500, "图标保存失败: %s" % e)
    icon_url = "/icons/" + fname

    def op(c):
        target = find_app(c, app_id)
        if target:
            target["icon"] = icon_url

    scope.cfg.update(op)
    return CommandResult({"ok": True, "icon": icon_url})


def delete_icon(scope: CommandScope, app_id):
    for ext in ICON_EXTS:
        try:
            os.remove(os.path.join(runtime_context().ICONS_DIR, app_id + ext))
        except OSError:
            pass

    def op(c):
        target = find_app(c, app_id)
        if target:
            target["icon"] = None

    scope.cfg.update(op)
    return CommandResult({"ok": True})
