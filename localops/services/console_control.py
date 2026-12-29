"""Deferred console actions. No dependency on the HTTP implementation."""

import threading
import urllib.parse

from localops.runtime_context import runtime_context
from localops.settings import HOST


def browser_control_url(server):
    fragment = urllib.parse.urlencode({
        "control": server.issue_browser_bootstrap(),
    })
    return "http://%s:%d/#%s" % (HOST, server.console_port, fragment)


def open_browser_later(server, delay=0.8):
    def _open():
        try:
            ctx = runtime_context()
            ctx.time.sleep(delay)
            ctx.PLATFORM.open_browser(ctx.browser_control_url(server))
        except Exception:
            pass
    threading.Thread(target=_open, daemon=True).start()


def schedule_console_restart(server, preferred_port):
    """启动独立 helper，响应发出后关闭当前 HTTP 服务。"""
    ctx = runtime_context()
    result = ctx.PLATFORM.restart_console(preferred_port)
    if not result.ok:
        raise OSError(result.error or "无法启动重启程序")

    def _shutdown():
        ctx.time.sleep(0.25)
        server.shutdown()
    threading.Thread(target=_shutdown, daemon=True).start()
    return result.helper_pid


def schedule_console_stop(server):
    """响应发送完成后关闭 HTTP 服务，不结束启动台里的独立进程组。"""
    def _shutdown():
        runtime_context().time.sleep(0.25)
        server.shutdown()
    threading.Thread(target=_shutdown, daemon=True).start()
