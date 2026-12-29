import functools
import hashlib
import os
import stat
import urllib.parse

from localops.runtime_context import runtime_context
from localops.settings import ICON_EXTS


STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".otf": "font/otf",
    ".woff2": "font/woff2",
}

PLACEHOLDER_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>总控台</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f5f5f7;color:#1d1d1f}
.card{background:#fff;border:1px solid rgba(0,0,0,.06);border-radius:14px;padding:36px 44px;box-shadow:0 8px 30px rgba(0,0,0,.08);max-width:540px;text-align:center}
h1{font-size:20px;margin:0 0 14px}p{color:#6e6e73;font-size:14px;line-height:1.8;margin:6px 0}
code{background:#f5f5f7;border:1px solid rgba(0,0,0,.05);border-radius:6px;padding:2px 7px;font-family:ui-monospace,Menlo,monospace;font-size:13px}
</style></head>
<body><div class="card">
<h1>🖥 总控台后端运行中</h1>
<p>前端文件 <code>static/index.html</code> 尚未提供，界面暂不可用。</p>
<p>API 已就绪：<code>GET /api/state</code></p>
</div></body></html>"""


def _read_static(path, stamp, size, inode):
    with open(path, "rb") as stream:
        data = stream.read()
    return data, '"' + hashlib.sha256(data).hexdigest() + '"'


# Cap retention at 32 entries of at most 1 MiB each.
_cached_static = functools.lru_cache(maxsize=32)(_read_static)


class StaticAssets:
    def serve_static(self, path):
        rel = urllib.parse.unquote(path).lstrip("/") or "index.html"
        self._serve_asset(runtime_context().STATIC_DIR, rel, placeholder=rel == "index.html")

    def serve_icon(self, path):
        name = urllib.parse.unquote(path[len("/icons/"):])
        if (name != os.path.basename(name) or "\\" in name or ":" in name
                or os.path.splitext(name)[1].lower() not in ICON_EXTS):
            self._send(b"404 Not Found", 404, set_cookie=False)
            return
        self._serve_asset(runtime_context().ICONS_DIR, name)

    def _serve_asset(self, directory, rel, *, placeholder=False):
        full = os.path.normpath(os.path.join(directory, rel))
        try:
            root = os.path.realpath(directory)
            resolved = os.path.realpath(full)
            inside = os.path.commonpath([root, resolved]) == root
            metadata = os.stat(resolved) if inside else None
        except (ValueError, OSError):
            metadata = None
        if metadata is None or not stat.S_ISREG(metadata.st_mode):
            if placeholder:
                self._send(PLACEHOLDER_HTML.encode("utf-8"), 200,
                           "text/html; charset=utf-8")
            else:
                self._send(b"404 Not Found", 404, set_cookie=False)
            return
        ctype = STATIC_TYPES.get(os.path.splitext(full)[1].lower(),
                                 "application/octet-stream")
        try:
            read = _cached_static if metadata.st_size <= 1024 * 1024 else _read_static
            data, tag = read(resolved, metadata.st_mtime_ns, metadata.st_size, metadata.st_ino)
        except OSError:
            self._send(b"404 Not Found", 404, set_cookie=False)
            return
        tags = getattr(self, "headers", {}).get("If-None-Match", "")
        if any(value.strip().removeprefix("W/") in (tag, "*") for value in tags.split(",")):
            self._send(b"", 304, ctype, etag=tag)
            return
        self._send(data, 200, ctype, etag=tag)
