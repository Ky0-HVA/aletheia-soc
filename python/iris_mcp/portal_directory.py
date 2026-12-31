"""Short-lived membership facts from IRIS. The refresh command runs outside the listener."""
from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time

_FIELDS = ("user_id", "user_uuid", "user_login", "user_name", "user_active", "user_is_service_account")


def _path(uid: int) -> Path:
    folder = os.environ.get("PORTAL_MEMBERSHIP_DIR", "")
    if not os.path.isabs(folder) or type(uid) is not int or uid < 1:
        raise RuntimeError("membership directory unavailable")
    return Path(folder) / f"{uid}.json"


def read(uid: int) -> dict:
    try:
        snapshot = json.loads(_path(uid).read_bytes())
    except OSError as exc:
        raise RuntimeError("membership unavailable") from exc
    checked = snapshot["checked"]
    if type(checked) not in (int, float) or not 0 <= time.time() - checked < 60:
        raise RuntimeError("membership out of date")
    account = snapshot["account"]
    if type(account["user_id"]) is not int or account["user_id"] != uid:
        raise ValueError("membership id mismatch")
    return account


def publish(uid: int, checked: float, user: dict) -> None:
    """Publish one membership atomically to the listener's read-only directory."""
    target = _path(uid)
    if type(user["user_id"]) is not int or user["user_id"] != uid:
        raise ValueError("membership id mismatch")
    account = {name: user[name] for name in _FIELDS}
    account["user_groups"] = [{"group_name": g["group_name"]} for g in user["user_groups"]]
    account["user_customers"] = [
        {"customer_id": c["customer_id"], "customer_name": c["customer_name"]} for c in user["user_customers"]
    ]
    payload = json.dumps({"checked": checked, "account": account}, allow_nan=False)
    with TemporaryDirectory(dir=target.parent) as tmp:
        pending = Path(tmp) / "membership"
        with pending.open("x") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(pending, target)
