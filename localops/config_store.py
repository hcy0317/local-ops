import json
import os
import threading

from localops.config_import import config_hash
from localops.config_schema import (
    APP_DEFAULT, CURRENT_SCHEMA_VERSION, ConfigSchemaError, DEFAULT,
    FutureConfigSchemaError, find_app, migrate_config, normalize_config,
)
from localops.runtime_context import runtime_context
from localops.runtime_paths import _ensure_private_dir
from localops.settings import LOG
from localops.telemetry.identity import runtime_generation


class Config:
    """配置读写：显式 schema 迁移 + 原子写 + 上一份良好备份。"""

    DEFAULT = DEFAULT
    APP_DEFAULT = APP_DEFAULT

    def __init__(self, path, force_read_only_reason=None, *, on_commit=None):
        self._on_commit = on_commit
        self._lock = threading.RLock()
        self._path = path
        self._writable = not bool(force_read_only_reason)
        self._recovered_from_backup = False
        self._migration_from = None
        self._health_issues = (
            [str(force_read_only_reason)] if force_read_only_reason else []
        )
        self._data = self._load()
        self._apps_by_id = None

    @staticmethod
    def _payload(data):
        return json.dumps(data, ensure_ascii=False, indent=2) + "\n"

    _normalize = staticmethod(normalize_config)

    def _load(self):
        paths = (self._path, self._path + ".bak")
        found_candidate = False
        for index, path in enumerate(paths):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                migrated, source_version = migrate_config(raw)
                data = self._normalize(migrated, strict_runtime=True)
                if index:
                    self._recovered_from_backup = True
                    LOG.warning("主配置不可读，已从备份恢复: %s", path)
                if source_version < CURRENT_SCHEMA_VERSION:
                    self._migration_from = source_version
                if self._writable:
                    self._persist_loaded_state(
                        data, raw, source_index=index,
                        source_version=source_version)
                return data
            except FileNotFoundError:
                continue
            except FutureConfigSchemaError as e:
                # 回退到旧程序时绝不用旧 .bak 覆盖更新 schema 的主文件。
                found_candidate = True
                self._health_issues.append(str(e))
                LOG.error("拒绝降级读取配置: %s", path)
                break
            except (OSError, UnicodeError, json.JSONDecodeError,
                    ConfigSchemaError, TypeError, ValueError):
                found_candidate = True
                LOG.exception("读取配置失败: %s", path)
        data = self._normalize(self.DEFAULT)
        if found_candidate:
            # 配置和备份都不可用时，展示空状态但禁止写入，
            # 避免一次 UI 操作就把尚可人工恢复的文件覆盖。
            self._writable = False
            self._health_issues.append(
                "主配置与备份均不可读，已进入只读保护状态")
            return data
        if not self._writable:
            return data
        try:
            self._write_atomic(self._path, self._payload(data))
        except OSError as e:
            self._writable = False
            self._health_issues.append("无法创建配置文件: %s" % e)
        return data

    def _persist_loaded_state(self, data, raw, source_index, source_version):
        """将已恢复/迁移的配置落回主文件，不破坏良好备份。"""
        needs_migration = source_version < CURRENT_SCHEMA_VERSION
        if not source_index and not needs_migration:
            return
        try:
            if not source_index and needs_migration:
                # 迁移前的配置是上一份良好版本。
                if not self._write_atomic(
                        self._path + ".bak", self._payload(raw)):
                    raise OSError("配置备份权限验证失败")
            # 从 .bak 恢复时只修复主文件，保留已验证的备份。
            self._write_atomic(self._path, self._payload(data))
        except OSError as e:
            self._writable = False
            self._health_issues.append("配置恢复/迁移落盘失败: %s" % e)
            LOG.exception("配置恢复/迁移落盘失败")

    def snapshot(self):
        """返回配置的深拷贝（数据均为 JSON 可序列化）。"""
        with self._lock:
            return json.loads(json.dumps(self._data, ensure_ascii=False))

    @property
    def schema_version(self):
        with self._lock:
            return self._data["schemaVersion"]

    def app_snapshots(self, select):
        """Copy only matching cards. A selector must be pure and perform no I/O."""
        with self._lock:
            apps = [app for app in self._data["apps"] if select(app)]
            return json.loads(json.dumps(apps, ensure_ascii=False)) if apps else []

    def app_snapshot(self, app_id):
        """Read the current card under the config lock, copying only that card."""
        with self._lock:
            if self._apps_by_id is None:
                index = {}
                for app in self._data["apps"]:
                    # Preserve find_app's first match for duplicate imported ids.
                    key = app.get("id")
                    if isinstance(key, str):
                        index.setdefault(key, app)
                self._apps_by_id = index
            app = (self._apps_by_id.get(app_id) if isinstance(app_id, str)
                   else find_app(self._data, app_id))
            return json.loads(json.dumps(app, ensure_ascii=False)) if app else None

    def health_info(self):
        with self._lock:
            return {
                "writable": self._writable,
                "recoveredFromBackup": self._recovered_from_backup,
                "migratedFromSchema": self._migration_from,
                "issues": list(self._health_issues),
            }

    def update(self, fn):
        """在锁内执行 fn(self._data) 修改配置，随后原子落盘，返回 fn 的返回值。"""
        with self._lock:
            if not self._writable:
                raise OSError("配置处于只读保护状态，请先恢复配置或权限")
            return self._commit_locked(fn)

    def _commit_locked(self, fn):
        """Commit an in-place edit. Both rollback and success invalidate the index."""
        previous = json.loads(json.dumps(self._data, ensure_ascii=False))
        try:
            result = fn(self._data)
            payload = self._payload(self._data)
            if not self._write_atomic(self._path + ".bak", self._payload(previous)):
                raise OSError("配置备份权限验证失败")
            self._write_atomic(self._path, payload)
        except Exception:
            self._data = previous
            raise
        finally:
            self._apps_by_id = None
        # A notification failure cannot roll back an already published file.
        if self._on_commit is not None:
            self._on_commit()
        return result

    def mutate_app_if_generation(self, app_id, expected_generation, fn):
        """Apply one app mutation only when its runtime generation still matches.

        A mismatch performs no file write, backup rotation, or cache invalidation.
        Returns ``(status, result, actual_generation)`` where status is one of
        ``applied``, ``not_found``, or ``mismatch``.
        """
        with self._lock:
            if not self._writable:
                raise OSError("配置处于只读保护状态，请先恢复配置或权限")
            target = find_app(self._data, app_id)
            if target is None:
                return "not_found", None, None
            actual_generation = runtime_generation(target)
            if actual_generation != expected_generation:
                return "mismatch", None, actual_generation
            result = self._commit_locked(lambda data: fn(data, target))
            return "applied", result, runtime_generation(target)

    def replace_if_hash(self, expected_hash, replacement):
        """Atomically replace the full config only if its normalized hash matches."""
        return self._replace_if_hash(
            expected_hash, replacement, normalize_replacement=True
        )

    def replace_normalized_if_hash(self, expected_hash, replacement):
        """Commit an already-normalized import payload without re-running probes."""
        return self._replace_if_hash(
            expected_hash, replacement, normalize_replacement=False
        )

    def _replace_if_hash(
            self, expected_hash, replacement, *, normalize_replacement):
        with self._lock:
            if not self._writable:
                raise OSError("配置处于只读保护状态，请先恢复配置或权限")
            if config_hash(self._data) != expected_hash:
                return False
            if normalize_replacement:
                normalized = self._normalize(
                    replacement, strict_runtime=True
                )
            else:
                if (not isinstance(replacement, dict)
                        or replacement.get("schemaVersion")
                        != CURRENT_SCHEMA_VERSION
                        or not isinstance(replacement.get("apps"), list)):
                    raise ValueError(
                        "导入配置不是已规范化的当前 schema"
                    )
                normalized = json.loads(json.dumps(
                    replacement, ensure_ascii=False
                ))
            previous = json.loads(json.dumps(self._data, ensure_ascii=False))
            try:
                if not self._write_atomic(
                        self._path + ".bak", self._payload(previous)):
                    raise OSError("配置备份权限验证失败")
                self._write_atomic(self._path, self._payload(normalized))
                self._data = normalized
            except Exception:
                self._data = previous
                raise
            finally:
                self._apps_by_id = None
            # A notification failure cannot roll back an already published file.
            if self._on_commit is not None:
                self._on_commit()
            return True

    def _write_atomic(self, path, payload):
        ctx = runtime_context()
        _ensure_private_dir(os.path.dirname(path) or ".")
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            ctx.PLATFORM.ensure_private_file(tmp)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = -1
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        os.replace(tmp, path)
        try:
            ctx.PLATFORM.ensure_private_file(path)
        except OSError:
            # os.replace above is the commit point. The new bytes are already
            # authoritative, so callers must keep memory aligned with disk.
            # Fail closed for later writes instead of reporting a false
            # rollback that would strand an import without its receipt.
            self._writable = False
            issue = "配置文件提交后权限验证失败，已进入只读保护"
            if issue not in self._health_issues:
                self._health_issues.append(issue)
            LOG.exception("配置文件提交后权限验证失败: %s", path)
            return False
        return True


def acquire_instance_lock(path=None):
    """Acquire the native per-data-directory single-instance lock."""
    ctx = runtime_context()
    return ctx.PLATFORM.acquire_instance_lock(ctx.INSTANCE_LOCK_PATH if path is None else path)


def release_instance_lock(lock_file):
    if lock_file is None:
        return
    lock_file.release()
