import functools
import re


APP_ROUTE_RE = re.compile(
    r"^/api/apps/([0-9a-fA-F]{8})(?:/(start|stop|restart|icon|logs|favicon|"
    r"diagnose|attach|keep-alive|scheduled-enabled|scheduled-history))?$")


# ---------------------------------------------------------------- HTTP 处理

def serialized_app_operation(fn):
    """Reject overlapping mutations for one app instead of racing/queueing."""
    @functools.wraps(fn)
    def wrapped(self, app_id, *args, **kwargs):
        lock = self.server.try_app_operation(app_id)
        if lock is None:
            self.discard_body()
            self.send_err(
                409,
                "该应用正在执行其他操作，请稍后重试",
                "APP_OPERATION_IN_PROGRESS",
            )
            return None
        try:
            return fn(self, app_id, *args, **kwargs)
        finally:
            lock.release()
    return wrapped
