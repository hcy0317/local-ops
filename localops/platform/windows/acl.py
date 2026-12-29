from __future__ import annotations

import hashlib
import os
import stat
import uuid
import ntsecuritycon
import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32security
import winerror
from ..contracts import (
    PlatformIssue,
    Principal,
    RuntimePaths,
)
import ctypes

_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
_TRUSTED_INSTALLER_SID = (
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)
_JUNCTION_REPARSE_TAG = 0xA0000003
_INSTANCE_MUTEX_PREFIX = "Local\\LocalOps-Console-v2-"


def _issue(
    component: str, code: str, message: str, *, degrades: bool = True,
) -> PlatformIssue:
    return PlatformIssue(component, code, message, degrades=degrades)


class WindowsInstanceLock:
    def __init__(self, handle: object):
        self._handle = handle

    def release(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            win32api.CloseHandle(handle)


def _local_app_data() -> str:
    # FOLDERID_LocalAppData; use the same known-folder API without loading COM.
    folder = uuid.UUID("f1b32785-6fba-4fcf-9d55-7b8e7f157091").bytes_le
    value = ctypes.c_wchar_p()
    result = ctypes.windll.shell32.SHGetKnownFolderPath(
        folder, 0, None, ctypes.byref(value))
    if result != 0:
        raise OSError(result, "SHGetKnownFolderPath failed")
    try:
        return value.value
    finally:
        ctypes.windll.ole32.CoTaskMemFree(value)


class WindowsACL:
    def __init__(self, base_dir: str, entrypoint: str):
        self.base_dir = os.path.abspath(base_dir)
        self.entrypoint = os.path.abspath(entrypoint)
        self.self_pid = os.getpid()
        self._sid, self._default_owner_sid = self._current_token_sids()
        if self._default_owner_sid not in {self._sid, _ADMINISTRATORS_SID}:
            raise PermissionError("current Windows token has an unsupported default owner")
        self._principal = Principal(self._sid)

    @staticmethod
    def _current_token_sids() -> tuple[str, str]:
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
        )
        try:
            user_sid = win32security.GetTokenInformation(
                token, win32security.TokenUser
            )[0]
            owner_sid = win32security.GetTokenInformation(
                token, win32security.TokenOwner
            )
            return (
                win32security.ConvertSidToStringSid(user_sid),
                win32security.ConvertSidToStringSid(owner_sid),
            )
        finally:
            token.Close()

    def runtime_paths(self) -> RuntimePaths:
        local_app_data = _local_app_data()
        default_root = os.path.join(local_app_data, "LocalOps")
        root_value = os.environ.get("CONSOLE_DATA_DIR")
        logs_value = os.environ.get("CONSOLE_LOG_DIR")
        if root_value is not None and not os.path.isabs(os.path.expanduser(root_value)):
            raise ValueError("CONSOLE_DATA_DIR must be absolute")
        if logs_value is not None and not os.path.isabs(os.path.expanduser(logs_value)):
            raise ValueError("CONSOLE_LOG_DIR must be absolute")
        root = os.path.abspath(os.path.expanduser(root_value or default_root))
        logs = os.path.abspath(os.path.expanduser(
            logs_value or os.path.join(root, "logs")
        ))
        return RuntimePaths(
            root,
            logs,
            os.path.join(root, "runtime"),
        )

    @staticmethod
    def _elevation_install_root() -> str:
        local_app_data = _local_app_data()
        return os.path.join(
            local_app_data, "LocalOps", "runtime", "elevation-install"
        )

    def current_principal(self) -> Principal:
        return self._principal

    @staticmethod
    def _canonical_path(path: str) -> str:
        normalized = os.path.realpath(os.path.abspath(path))
        if os.path.exists(normalized):
            try:
                import win32file

                normalized = win32file.GetLongPathName(normalized)
            except pywintypes.error:
                pass
        return os.path.normcase(os.path.normpath(normalized))

    @staticmethod
    def _has_junction_component(path: str) -> bool:
        drive, tail = os.path.splitdrive(os.path.abspath(path))
        current = drive + os.sep
        for part in (item for item in tail.replace("/", "\\").split("\\") if item):
            current = os.path.join(current, part)
            if not os.path.lexists(current):
                continue
            info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode):
                return True
            attributes = getattr(info, "st_file_attributes", 0)
            reparse_tag = getattr(info, "st_reparse_tag", 0)
            if (attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    and reparse_tag == _JUNCTION_REPARSE_TAG):
                return True
        return False

    def validate_runtime_path(self, path: str, forbidden: set[str]) -> str:
        normalized = os.path.abspath(path)
        drive, tail = os.path.splitdrive(normalized)
        if drive and not tail.strip("\\/"):
            raise ValueError("runtime path cannot be a drive or UNC share root")
        if self._has_junction_component(normalized):
            raise ValueError("runtime path cannot contain a symlink or junction")
        canonical = self._canonical_path(normalized)
        if canonical in {self._canonical_path(item) for item in forbidden}:
            raise ValueError("runtime path must be a dedicated subdirectory")
        return normalized

    def _private_acl(self, inherit: bool) -> object:
        flags = (
            win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
            if inherit else 0
        )
        acl = win32security.ACL()
        for sid_text in (self._sid, _SYSTEM_SID, _ADMINISTRATORS_SID):
            sid = win32security.ConvertStringSidToSid(sid_text)
            acl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION_DS,
                flags,
                ntsecuritycon.FILE_ALL_ACCESS,
                sid,
            )
        return acl

    def _apply_and_verify_acl(self, path: str, *, directory: bool) -> None:
        try:
            before = win32security.GetNamedSecurityInfo(
                path,
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION,
            )
            existing_owner = win32security.ConvertSidToStringSid(
                before.GetSecurityDescriptorOwner()
            )
            owner = None
            security_information = (
                win32security.DACL_SECURITY_INFORMATION
                | win32security.PROTECTED_DACL_SECURITY_INFORMATION
            )
            if existing_owner != self._sid:
                # Administrator tokens default new objects to the group owner.
                # Normalize only that creation case; verification stays user-owned.
                if (existing_owner != self._default_owner_sid
                        or existing_owner != _ADMINISTRATORS_SID):
                    raise PermissionError("private Windows path has an unexpected owner")
                owner = win32security.ConvertStringSidToSid(self._sid)
                security_information |= win32security.OWNER_SECURITY_INFORMATION
            acl = self._private_acl(directory)
            win32security.SetNamedSecurityInfo(
                path,
                win32security.SE_FILE_OBJECT,
                security_information,
                owner,
                None,
                acl,
                None,
            )
        except pywintypes.error as exc:
            raise PermissionError("cannot apply or inspect private Windows ACL") from exc
        self._verify_private_acl(path)

    def _verify_private_acl(self, path: str) -> None:
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                path,
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION,
            )
        except pywintypes.error as exc:
            raise PermissionError("cannot inspect private Windows ACL") from exc
        actual_owner = win32security.ConvertSidToStringSid(
            descriptor.GetSecurityDescriptorOwner()
        )
        dacl = descriptor.GetSecurityDescriptorDacl()
        allowed = {self._sid, _SYSTEM_SID, _ADMINISTRATORS_SID}
        aces = (
            [dacl.GetAce(index) for index in range(dacl.GetAceCount())]
            if dacl is not None else []
        )
        principals = {
            win32security.ConvertSidToStringSid(ace[2]) for ace in aces
        }
        allowed_only = all(
            ace[0][0] == win32security.ACCESS_ALLOWED_ACE_TYPE
            and ace[1] & ntsecuritycon.FILE_ALL_ACCESS
            == ntsecuritycon.FILE_ALL_ACCESS
            for ace in aces
        )
        control = descriptor.GetSecurityDescriptorControl()[0]
        if (actual_owner != self._sid or principals != allowed
                or not allowed_only
                or not control & win32security.SE_DACL_PROTECTED):
            raise PermissionError("private Windows ACL verification failed")

    def ensure_private_directory(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isdir(path):
            raise OSError("private runtime path is not a safe directory")
        self._apply_and_verify_acl(path, directory=True)

    def ensure_private_file(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isfile(path):
            raise OSError("private runtime path is not a regular file")
        self._apply_and_verify_acl(path, directory=False)

    def verify_private_directory(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isdir(path):
            raise OSError("private runtime path is not a safe directory")
        self._verify_private_acl(path)

    def verify_private_file(self, path: str) -> None:
        if self._has_junction_component(path) or not os.path.isfile(path):
            raise OSError("private runtime path is not a regular file")
        self._verify_private_acl(path)

    @staticmethod
    def should_migrate_legacy_data() -> bool:
        return False

    def _security_attributes(self) -> object:
        descriptor = win32security.SECURITY_DESCRIPTOR()
        descriptor.SetSecurityDescriptorDacl(True, self._private_acl(False), False)
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        attributes.bInheritHandle = False
        return attributes

    def acquire_instance_lock(self, identity: str) -> WindowsInstanceLock | None:
        data_dir = self._canonical_path(os.path.dirname(identity))
        digest = hashlib.sha256(
            (self._sid + "\0" + data_dir).encode("utf-8")
        ).hexdigest()[:32]
        handle = win32event.CreateMutex(
            self._security_attributes(), False, _INSTANCE_MUTEX_PREFIX + digest
        )
        if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
            win32api.CloseHandle(handle)
            return None
        return WindowsInstanceLock(handle)

    @staticmethod
    def _process_owner_sid(pid: int) -> str:
        handle = win32api.OpenProcess(
            win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        try:
            token = win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)
            try:
                sid = win32security.GetTokenInformation(
                    token, win32security.TokenUser
                )[0]
                return win32security.ConvertSidToStringSid(sid)
            finally:
                token.Close()
        finally:
            handle.Close()
