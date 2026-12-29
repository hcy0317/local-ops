import errno
import json
import os
import secrets
import shutil
import stat
import tempfile

from localops.runtime_context import runtime_context
from localops.settings import LOG, TAILSCALE_PROXY_TOKEN_RE


def resolve_runtime_dir(name, default):
    """解析专用运行目录，拒绝空值、相对路径和过宽目标。"""
    ctx = runtime_context()
    overridden = name in os.environ
    raw = (os.environ.get(name) or "").strip() if overridden else default
    if not raw:
        raise RuntimeError("%s 不能为空" % name)
    expanded = os.path.expanduser(raw)
    if overridden and not os.path.isabs(expanded):
        raise RuntimeError("%s 必须是绝对路径" % name)
    path = os.path.abspath(expanded)
    forbidden = {os.path.abspath(os.sep), os.path.abspath(os.path.expanduser("~")),
                 os.path.abspath(ctx.BASE_DIR)}
    try:
        path = ctx.PLATFORM.validate_runtime_path(path, forbidden)
    except ValueError as exc:
        raise RuntimeError("%s 必须指向安全的专用子目录: %s" %
                           (name, exc)) from exc
    return path, overridden


# ---------------------------------------------------------------- 运行目录

def _ensure_private_dir(path):
    ctx = runtime_context()
    if os.path.islink(path):
        raise OSError("私有运行目录不能是符号链接: %s" % path)
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.path.islink(path) or not os.path.isdir(path):
        raise OSError("私有运行路径不是安全目录: %s" % path)
    try:
        ctx.PLATFORM.ensure_private_directory(path)
    except OSError:
        if ctx.PLATFORM.requires_verified_permissions:
            raise
        LOG.warning("无法收紧目录权限: %s", path)


def _copy_private_regular_file(source, target):
    """不跟随符号链接地复制普通文件，目标权限固定为 0600。"""
    ctx = runtime_context()
    try:
        source_stat = os.lstat(source)
    except OSError:
        return False
    if not stat.S_ISREG(source_stat.st_mode):
        return False
    source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    source_fd = os.open(source, source_flags)
    try:
        target_fd = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            ctx.PLATFORM.ensure_private_file(target)
            with os.fdopen(os.dup(source_fd), "rb") as src, \
                    os.fdopen(target_fd, "wb") as dst:
                target_fd = -1
                shutil.copyfileobj(src, dst, length=1024 * 1024)
                dst.flush()
                os.fsync(dst.fileno())
        finally:
            if target_fd >= 0:
                os.close(target_fd)
    finally:
        os.close(source_fd)
    ctx.PLATFORM.ensure_private_file(target)
    return True


def write_control_credential(path, console_server):
    """Publish the current-process CLI bearer in current-user-only storage."""
    ctx = runtime_context()
    _ensure_private_dir(os.path.dirname(path) or ".")
    payload = json.dumps({
        "schema": "localops-control.v1",
        "pid": ctx.SELF_PID,
        "port": int(console_server.console_port),
        "token": console_server.cli_token,
    }, ensure_ascii=True, sort_keys=True)
    tmp = "%s.%s.tmp" % (path, secrets.token_hex(8))
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
             | getattr(os, "O_NOFOLLOW", 0))
    fd = os.open(tmp, flags, 0o600)
    try:
        ctx.PLATFORM.ensure_private_file(tmp)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        ctx.PLATFORM.ensure_private_file(path)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def read_control_credential(path, expected_port=None):
    """Read a previously verified private CLI bearer without repairing ACLs."""
    ctx = runtime_context()
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        verifier = getattr(ctx.PLATFORM, "verify_private_file", None)
        if verifier is not None:
            verifier(path)
        else:
            ctx.PLATFORM.ensure_private_file(path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            raw = os.read(fd, 4097)
        finally:
            os.close(fd)
        if len(raw) > 4096:
            return None
        payload = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError):
        return None
    if (not isinstance(payload, dict)
            or set(payload) != {"schema", "pid", "port", "token"}
            or payload.get("schema") != "localops-control.v1"
            or not isinstance(payload.get("pid"), int)
            or isinstance(payload.get("pid"), bool)
            or not isinstance(payload.get("port"), int)
            or isinstance(payload.get("port"), bool)
            or not isinstance(payload.get("token"), str)
            or len(payload["token"]) < 32):
        return None
    if expected_port is not None and payload["port"] != int(expected_port):
        return None
    return payload


def remove_control_credential(path, console_server):
    payload = read_control_credential(path, console_server.console_port)
    if (payload is None or payload["pid"] != runtime_context().SELF_PID
            or not secrets.compare_digest(
                payload["token"], console_server.cli_token)):
        return False
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


def read_tailscale_proxy_credential(path):
    """Read the stable proxy-only bearer without repairing an existing ACL."""
    ctx = runtime_context()
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        verifier = getattr(ctx.PLATFORM, "verify_private_file", None)
        if verifier is not None:
            verifier(path)
        else:
            ctx.PLATFORM.ensure_private_file(path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            raw = os.read(fd, 257)
        finally:
            os.close(fd)
        if len(raw) > 256:
            return None
        token = raw.decode("ascii")
    except (OSError, UnicodeError, ValueError, TypeError):
        return None
    return token if TAILSCALE_PROXY_TOKEN_RE.fullmatch(token) else None


def ensure_tailscale_proxy_credential(path):
    ctx = runtime_context()
    token = read_tailscale_proxy_credential(path)
    if token is not None:
        return token
    if os.path.lexists(path):
        raise OSError("Tailscale proxy credential is invalid or insecure")
    _ensure_private_dir(os.path.dirname(path) or ".")
    token = secrets.token_urlsafe(48)
    tmp = "%s.%s.tmp" % (path, secrets.token_hex(8))
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
             | getattr(os, "O_NOFOLLOW", 0))
    fd = os.open(tmp, flags, 0o600)
    try:
        ctx.PLATFORM.ensure_private_file(tmp)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            fd = -1
            stream.write(token)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        ctx.PLATFORM.ensure_private_file(path)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return token


def _install_migrated_directory(target, populate):
    """在目标不存在时原子安装一份迁移副本。"""
    if os.path.lexists(target):
        return False
    parent = os.path.dirname(target) or "."
    # parent 可能是用户共用的 ~/Library/Application Support，
    # 只确保存在，不擅自改它的现有权限。
    os.makedirs(parent, mode=0o700, exist_ok=True)
    staging = tempfile.mkdtemp(prefix=".console-migration-", dir=parent)
    installed = False
    try:
        runtime_context().PLATFORM.ensure_private_directory(staging)
        populate(staging)
        try:
            os.rename(staging, target)
            installed = True
        except OSError as e:
            # 另一个同时启动的实例可能已经完成迁移。
            if not os.path.lexists(target) or e.errno not in (
                    errno.EEXIST, errno.ENOTEMPTY):
                raise
        return installed
    finally:
        if not installed and os.path.isdir(staging):
            shutil.rmtree(staging)


def migrate_legacy_runtime_data(
        data_dir=None, logs_dir=None,
        legacy_data_dir=None,
        data_overridden=None,
        logs_overridden=None):
    """首次运行时将项目内旧数据复制到 macOS 用户目录。

    只在对应目标完全不存在且没有显式环境变量覆盖时执行。
    旧文件不会被删除或改权限。
    """
    ctx = runtime_context()
    data_dir = ctx.DATA_DIR if data_dir is None else data_dir
    logs_dir = ctx.LOGS_DIR if logs_dir is None else logs_dir
    legacy_data_dir = ctx.LEGACY_DATA_DIR if legacy_data_dir is None else legacy_data_dir
    data_overridden = ctx.DATA_DIR_OVERRIDDEN if data_overridden is None else data_overridden
    logs_overridden = ctx.LOGS_DIR_OVERRIDDEN if logs_overridden is None else logs_overridden
    result = {"dataMigrated": False, "logsMigrated": False}
    if not runtime_context().PLATFORM.should_migrate_legacy_data():
        return result
    legacy_data_dir = os.path.abspath(legacy_data_dir)
    data_dir = os.path.abspath(data_dir)
    logs_dir = os.path.abspath(logs_dir)

    if (not data_overridden and data_dir != legacy_data_dir
            and os.path.isdir(legacy_data_dir)
            and not os.path.lexists(data_dir)):
        def populate_data(staging):
            for name in ("config.json", "config.json.bak"):
                _copy_private_regular_file(
                    os.path.join(legacy_data_dir, name),
                    os.path.join(staging, name))
            source_icons = os.path.join(legacy_data_dir, "icons")
            if os.path.isdir(source_icons) and not os.path.islink(source_icons):
                target_icons = os.path.join(staging, "icons")
                os.mkdir(target_icons, 0o700)
                for name in os.listdir(source_icons):
                    if os.path.basename(name) != name:
                        continue
                    _copy_private_regular_file(
                        os.path.join(source_icons, name),
                        os.path.join(target_icons, name))

        result["dataMigrated"] = _install_migrated_directory(
            data_dir, populate_data)

    legacy_logs = os.path.join(legacy_data_dir, "logs")
    if (not logs_overridden and logs_dir != legacy_logs
            and os.path.isdir(legacy_logs) and not os.path.islink(legacy_logs)
            and not os.path.lexists(logs_dir)):
        def populate_logs(staging):
            for name in os.listdir(legacy_logs):
                if os.path.basename(name) != name:
                    continue
                _copy_private_regular_file(
                    os.path.join(legacy_logs, name),
                    os.path.join(staging, name))

        result["logsMigrated"] = _install_migrated_directory(
            logs_dir, populate_logs)
    return result


def prepare_runtime_storage():
    ctx = runtime_context()
    migration = migrate_legacy_runtime_data()
    security_issues = []
    for private_dir in (ctx.DATA_DIR, ctx.ICONS_DIR, ctx.LOGS_DIR):
        try:
            _ensure_private_dir(private_dir)
        except PermissionError as exc:
            security_issues.append("运行目录 ACL 验证失败: %s" % exc)
    for path in (ctx.CONFIG_PATH, ctx.CONFIG_PATH + ".bak", ctx.INSTANCE_LOCK_PATH):
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                ctx.PLATFORM.ensure_private_file(path)
        except PermissionError as exc:
            security_issues.append("运行文件 ACL 验证失败: %s" % exc)
        except OSError:
            pass
    for directory in (ctx.ICONS_DIR, ctx.LOGS_DIR):
        try:
            entries = os.scandir(directory)
        except OSError:
            continue
        with entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        ctx.PLATFORM.ensure_private_file(entry.path)
                except PermissionError as exc:
                    security_issues.append("运行文件 ACL 验证失败: %s" % exc)
                except OSError:
                    LOG.warning("无法收紧文件权限: %s", entry.path)
    migration["securityIssues"] = list(dict.fromkeys(security_issues))
    return migration


def write_private_bytes(path, payload):
    """以 0600 权限写入用户数据文件。"""
    ctx = runtime_context()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        ctx.PLATFORM.ensure_private_file(path)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    ctx.PLATFORM.ensure_private_file(path)
