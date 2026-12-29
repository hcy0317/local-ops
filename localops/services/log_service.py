import os
import re
import shutil
import threading

from localops.platform.contracts import ScanStatus
from localops.runtime_context import runtime_context
from localops.runtime_paths import _ensure_private_dir
from localops.settings import LOG, LOG_BACKUPS, MAX_LOG_BYTES
from localops.telemetry.identity import docker_resource, scheduled_task_path


LOG_LOCK = threading.RLock()


# ---------------------------------------------------------------- 日志

def append_app_log(app_id, message):
    """Append one UTF-8 controller event to an ACL-protected app log."""
    ctx = runtime_context()
    if not isinstance(app_id, str) or not re.fullmatch(r"[0-9a-fA-F]{8}", app_id):
        return False
    _ensure_private_dir(ctx.LOGS_DIR)
    path = os.path.join(ctx.LOGS_DIR, "%s.log" % app_id)
    rotate_log_file(path)
    text = str(message).replace("\r", " ").replace("\n", " ").strip()
    line = ("[%s] [Local Ops] %s\n" %
            (ctx.time.strftime("%Y-%m-%d %H:%M:%S"), text[:2000])).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    with LOG_LOCK:
        if os.path.lexists(path) and (
                os.path.islink(path) or not os.path.isfile(path)):
            raise OSError("应用日志路径不是普通文件")
        fd = os.open(path, flags, 0o600)
        try:
            ctx.PLATFORM.ensure_private_file(path)
            os.write(fd, line)
        finally:
            os.close(fd)
        ctx.PLATFORM.ensure_private_file(path)
    return True


def record_app_action(app, action, result):
    """Persist the observable outcome of an external controller operation."""
    ok = bool(result.get("ok"))
    message = "%s%s" % (action, "成功" if ok else "失败")
    code = result.get("code")
    error = result.get("error")
    if code:
        message += " [%s]" % code
    if error:
        message += "：%s" % error
    try:
        append_app_log(app.get("id"), message)
    except OSError:
        LOG.exception("写入应用控制日志失败: %s", app.get("id"))

def rotate_log_file(path, max_bytes=MAX_LOG_BYTES, backups=LOG_BACKUPS):
    """超限后 copy-truncate，保持子进程已打开的文件描述符继续可写。"""
    with LOG_LOCK:
        try:
            if os.path.getsize(path) <= max_bytes:
                return False
        except OSError:
            return False
        try:
            for index in range(backups, 1, -1):
                older = "%s.%d" % (path, index - 1)
                newer = "%s.%d" % (path, index)
                if os.path.exists(older):
                    os.replace(older, newer)
            shutil.copyfile(path, path + ".1")
            os.chmod(path + ".1", 0o600)
            with open(path, "r+b") as f:
                f.truncate(0)
            os.chmod(path, 0o600)
            return True
        except OSError:
            LOG.exception("轮转日志失败: %s", path)
            return False


def _decode_log_bytes(data):
    """Decode UTF logs first, then legacy Simplified-Chinese Windows output."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    decoded = []
    for line in data.splitlines():
        try:
            decoded.append(line.decode("utf-8-sig"))
        except UnicodeDecodeError:
            try:
                decoded.append(line.decode("gb18030"))
            except UnicodeDecodeError:
                decoded.append(line.decode("utf-8", errors="replace"))
    return "\n".join(decoded)


def _tail_file_lines(path, count, block_size=65536):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            chunks = []
            newlines = 0
            # The decoder joins split lines without their last terminator.
            # Keep one extra line so a trailing blank cannot hide its predecessor.
            window = count + 1
            while pos > 0 and newlines <= window:
                size = min(block_size, pos)
                pos -= size
                f.seek(pos)
                chunk = f.read(size)
                if not chunk.strip(b"\x00"):
                    break  # 空洞/被外部截断后残留的 NUL 段：之前没有内容，停止回扫
                chunks.append(chunk)
                newlines += chunk.count(b"\n")
        data = b"".join(reversed(chunks))
        if newlines > window and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
            # Avoid decoding the unused prefix of the final 64 KiB block.
            data = b"\n".join(data.rsplit(b"\n", window + 1)[1:])
        return _decode_log_bytes(data).splitlines()[-count:]
    except OSError:
        return []


def read_log_tail(app_id, count):
    """从当前日志和轮转备份中高效读取最后 count 行。"""
    path = os.path.join(runtime_context().LOGS_DIR, "%s.log" % app_id)
    rotate_log_file(path)
    collected = []
    with LOG_LOCK:
        for candidate in [path] + ["%s.%d" % (path, i)
                                   for i in range(1, LOG_BACKUPS + 1)]:
            remaining = count - len(collected)
            if remaining <= 0:
                break
            lines = _tail_file_lines(candidate, remaining)
            collected = lines + collected
    return "\n".join(collected[-count:])


SCHEDULED_TASK_EVENT_LABELS = {
    100: "任务已启动",
    101: "任务启动失败",
    102: "任务已完成",
    107: "触发器已触发",
    108: "事件触发器已触发",
    110: "用户请求运行",
    111: "任务已终止",
    118: "系统启动触发器已触发",
    119: "登录触发器已触发",
    129: "已创建任务进程",
    140: "任务定义已更新",
    141: "任务已删除",
    142: "任务已禁用",
    200: "操作已启动",
    201: "操作已完成",
    202: "操作失败",
    203: "操作启动失败",
    204: "操作完成失败",
}


def _scheduled_task_event_line(event):
    ctx = runtime_context()
    event_id = int(event.get("eventId") or 0)
    label = SCHEDULED_TASK_EVENT_LABELS.get(event_id, "计划任务事件")
    timestamp = event.get("timestamp")
    when = (
        ctx.time.strftime("%Y-%m-%d %H:%M:%S", ctx.time.localtime(timestamp))
        if isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool)
        else "时间未知"
    )
    details = []
    action = event.get("actionName")
    if action:
        details.append("操作 %s" % action)
    process_id = event.get("processId")
    if isinstance(process_id, int) and not isinstance(process_id, bool):
        details.append("PID %d" % process_id)
    result = event.get("resultCode")
    if isinstance(result, int) and not isinstance(result, bool):
        unsigned = result & 0xFFFFFFFF
        details.append(
            "结果 0x%08X（%s）" % (
                unsigned, "成功" if unsigned == 0 else "失败",
            )
        )
    suffix = " · " + " · ".join(details) if details else ""
    return "[%s] %s (Event %d)%s" % (when, label, event_id, suffix)


def scheduled_task_log_data(app, count):
    ctx = runtime_context()
    path = scheduled_task_path(app)
    if not path:
        return [], {"applicable": False}
    try:
        snapshot = ctx.PLATFORM.scheduled_tasks({path})
        task = snapshot.tasks.get(path.casefold())
    except Exception as exc:
        task = None
        state_error = "[Local Ops] Windows 计划任务状态读取失败：%s" % exc
    else:
        state_error = None

    try:
        event_snapshot = ctx.PLATFORM.scheduled_task_events(path, count)
    except Exception as exc:
        event_snapshot = None
        event_error = {
            "code": "query_failed", "message": str(exc),
        }
    else:
        event_error = None

    events = list(getattr(event_snapshot, "events", ()) or ())
    events.sort(key=lambda event: (
        int(event.get("timestamp") or 0), int(event.get("recordId") or 0)
    ))
    event_issues = [
        {"code": issue.code, "message": issue.message}
        for issue in (getattr(event_snapshot, "issues", ()) or ())
    ]
    if event_error:
        event_issues.append(event_error)
    history_enabled = getattr(event_snapshot, "history_enabled", None)
    history_status = getattr(event_snapshot, "status", ScanStatus.FAILED)
    meta = {
        "applicable": True,
        "enabled": history_enabled,
        "available": history_status is not ScanStatus.FAILED,
        "partial": history_status is ScanStatus.PARTIAL,
        "eventCount": len(events),
        "issues": event_issues,
    }
    lines = ["=== Windows 计划任务运行时间线 ==="]
    if history_enabled is False:
        lines.append(
            "[Local Ops] Windows 计划任务历史记录未启用；"
            "启用后会记录后续每次触发、启动、操作和完成事件。"
        )
    if events:
        lines.extend(_scheduled_task_event_line(event) for event in events)
    elif event_error or history_status is ScanStatus.FAILED:
        detail = event_issues[0]["message"] if event_issues else "事件查询失败"
        lines.append("[Local Ops] 计划任务事件读取失败：%s" % detail)
    else:
        lines.append("[Local Ops] 尚无该计划任务的历史事件。")

    lines.append("=== Windows 计划任务当前状态 ===")
    if state_error:
        lines.append(state_error)
        return lines, meta
    if not isinstance(task, dict) or task.get("state") == "missing":
        lines.append("[Local Ops] Windows 计划任务不存在：%s" % path)
        return lines, meta
    meta["state"] = str(task.get("state") or "unknown")
    state_label = {
        "ready": "就绪", "running": "运行中", "queued": "排队中",
        "disabled": "已禁用", "missing": "不存在", "unknown": "未知",
    }.get(str(task.get("state") or "unknown"), "未知")
    lines.extend([
        "Windows 计划任务：%s" % path,
        "状态：%s" % state_label,
    ])
    last_run = task.get("lastRunAt")
    if isinstance(last_run, (int, float)) and not isinstance(last_run, bool):
        meta["lastRunAt"] = last_run
        lines.append("上次运行：%s" % ctx.time.strftime(
            "%Y-%m-%d %H:%M:%S", ctx.time.localtime(last_run)
        ))
    result = task.get("lastResult")
    if isinstance(result, int) and not isinstance(result, bool):
        unsigned = result & 0xFFFFFFFF
        meta["lastResult"] = unsigned
        if unsigned == 0:
            result_label = "成功"
        elif unsigned == 0x00041301:
            result_label = "运行中"
        else:
            result_label = "失败"
        lines.append("最近结果：%s (0x%08X)" % (result_label, unsigned))
    return lines, meta


def scheduled_task_log_lines(app, count=300):
    return scheduled_task_log_data(app, count)[0]


def read_app_log_payload(app, count):
    """Combine controller events with logs owned by an external runtime."""
    ctx = runtime_context()
    controller_lines = ctx.read_log_tail(app.get("id"), count).splitlines()
    lines = []
    if controller_lines:
        lines.append("=== Local Ops 控制记录 ===")
        lines.extend(controller_lines)
    task_history = {"applicable": False}
    resource = docker_resource(app)
    if resource:
        result = ctx.DOCKER.logs(resource, count)
        if getattr(result, "ok", False):
            lines.extend(str(getattr(result, "text", "") or "").splitlines())
        else:
            code = getattr(result, "code", None) or "DOCKER_LOG_FAILED"
            error = getattr(result, "error", None) or "Docker 日志读取失败"
            lines.append("[Local Ops] Docker 日志读取失败 [%s]：%s" % (code, error))
    elif scheduled_task_path(app):
        scheduled_lines, task_history = scheduled_task_log_data(app, count)
        lines.extend(scheduled_lines)
    return {
        "text": "\n".join(lines[-count:]),
        "taskHistory": task_history,
    }


def read_app_log(app, count):
    return runtime_context().read_app_log_payload(app, count)["text"]


def start_log_maintenance():
    def _maintain():
        while True:
            try:
                for name in os.listdir(runtime_context().LOGS_DIR):
                    if name.endswith(".log"):
                        rotate_log_file(os.path.join(runtime_context().LOGS_DIR, name))
            except OSError:
                LOG.exception("日志维护失败")
            runtime_context().time.sleep(runtime_context().LOG_MAINTENANCE_SEC)
    threading.Thread(target=_maintain, daemon=True).start()
