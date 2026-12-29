"""Per-process worker liveness, independent of the web HTTP health endpoint."""

import json
import os
import tempfile
import time
from pathlib import Path


def heartbeat_path(worker):
    if worker not in {"authz", "auth-email"}:
        raise ValueError("Unsupported worker.")
    return Path(tempfile.gettempdir()) / f"iam-{worker}-worker.heartbeat"


def heartbeat(worker):
    target = heartbeat_path(worker)
    temporary = target.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_text(json.dumps({"pid": os.getpid(), "monotonic": time.monotonic()}))
    temporary.replace(target)


def worker_is_live(worker, max_age):
    try:
        payload = json.loads(heartbeat_path(worker).read_text())
        age = time.monotonic() - payload["monotonic"]
        if os.name == "posix":
            os.kill(payload["pid"], 0)
        return 0 <= age <= max_age
    except (OSError, ValueError, KeyError, TypeError):
        return False
