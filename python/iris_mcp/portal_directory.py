"""Short-lived membership facts from IRIS. The refresh command runs outside the listener."""
from __future__ import annotations

from collections.abc import Iterable
import json
import math
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory
import time
from uuid import UUID

MAX_AGE_S = 60.0
_MAX_BYTES = 65536
_ENTRY_RE = re.compile(r"^[1-9][0-9]*\.json$")


def _directory() -> Path:
    folder = os.environ.get("PORTAL_MEMBERSHIP_DIR", "")
    if not os.path.isabs(folder):
        raise RuntimeError("membership directory unavailable")
    path = Path(folder)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError("membership directory unavailable")
    return path


def _path(uid: int) -> Path:
    if type(uid) is not int or uid < 1:
        raise RuntimeError("membership directory unavailable")
    return _directory() / f"{uid}.json"


def _non_empty_str(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(field)
    return value


def _validate_groups(groups: object) -> list[dict[str, str]]:
    if not isinstance(groups, list):
        raise ValueError("user_groups")
    out: list[dict[str, str]] = []
    for item in groups:
        if not isinstance(item, dict):
            raise ValueError("group")
        out.append({"group_name": _non_empty_str(item.get("group_name"), "group_name")})
    return out


def _validate_customers(customers: object) -> list[dict[str, object]]:
    if not isinstance(customers, list):
        raise ValueError("user_customers")
    out: list[dict[str, object]] = []
    for item in customers:
        if not isinstance(item, dict):
            raise ValueError("customer")
        cid = item.get("customer_id")
        if type(cid) is not int or cid < 1:
            raise ValueError("customer_id")
        cname = _non_empty_str(item.get("customer_name"), "customer_name")
        out.append({"customer_id": cid, "customer_name": cname})
    return out


def _validate_account(uid: int, user: object) -> dict:
    if not isinstance(user, dict):
        raise ValueError("membership account")
    if type(user.get("user_id")) is not int or user["user_id"] != uid:
        raise ValueError("membership id mismatch")
    raw_uuid = user.get("user_uuid")
    if not isinstance(raw_uuid, str):
        raise ValueError("user_uuid")
    active = user.get("user_active")
    service = user.get("user_is_service_account")
    if type(active) is not bool or type(service) is not bool:
        raise ValueError("account_flags")
    return {
        "user_id": uid,
        "user_uuid": str(UUID(raw_uuid)),
        "user_login": _non_empty_str(user.get("user_login"), "user_login"),
        "user_name": _non_empty_str(user.get("user_name"), "user_name"),
        "user_active": active,
        "user_is_service_account": service,
        "user_groups": _validate_groups(user.get("user_groups")),
        "user_customers": _validate_customers(user.get("user_customers")),
    }


def _finite_number(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _check_freshness(checked: object, expires_at: object = None, *, now: float | None = None) -> None:
    current = time.time() if now is None else now
    if not _finite_number(checked) or not 0 <= current - checked < MAX_AGE_S:
        raise RuntimeError("membership out of date")
    if expires_at is None:
        return
    if not _finite_number(expires_at) or not checked < expires_at <= checked + MAX_AGE_S:
        raise ValueError("membership ttl invalid")
    if current >= expires_at:
        raise RuntimeError("membership out of date")


def _read_bytes(target: Path) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise RuntimeError("membership unavailable") from exc
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError("membership unavailable")
            if info.st_size > _MAX_BYTES:
                raise ValueError("membership too large")
            data = handle.read(_MAX_BYTES + 1)
    except OSError as exc:
        raise RuntimeError("membership unavailable") from exc
    if len(data) > _MAX_BYTES:
        raise ValueError("membership too large")
    return data


def read(uid: int) -> dict:
    snapshot = json.loads(_read_bytes(_path(uid)))
    if not isinstance(snapshot, dict):
        raise ValueError("membership snapshot")
    _check_freshness(snapshot["checked"], snapshot.get("expires_at"))
    return _validate_account(uid, snapshot["account"])


def publish(uid: int, checked: float, user: dict, *, ttl: float = MAX_AGE_S) -> None:
    """Publish one membership atomically to the listener's read-only directory."""
    target = _path(uid)
    if not _finite_number(ttl) or not 0 < ttl <= MAX_AGE_S:
        raise ValueError("membership ttl")
    if not _finite_number(checked):
        raise ValueError("membership checked")
    expires_at = checked + ttl
    _check_freshness(checked, expires_at)
    account = _validate_account(uid, user)
    payload = json.dumps({"checked": checked, "expires_at": expires_at, "account": account}, allow_nan=False)
    with TemporaryDirectory(dir=target.parent) as tmp:
        pending = Path(tmp) / "membership"
        with pending.open("x", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        _check_freshness(checked, expires_at)
        os.replace(pending, target)


def revoke(uid: int) -> bool:
    """Remove one user's membership snapshot immediately."""
    target = _path(uid)
    try:
        target.unlink()
    except FileNotFoundError:
        return False
    return True


def _unlink_entry(entry: Path) -> bool:
    try:
        entry.unlink()
    except FileNotFoundError:
        return False
    return True


def prune(allowed_uids: Iterable[int]) -> list[str]:
    """Remove only canonical UID snapshots outside the declaration and symlinked UID entries."""
    allowed: set[str] = set()
    for uid in allowed_uids:
        if type(uid) is not int or uid < 1:
            raise ValueError("user_id")
        allowed.add(f"{uid}.json")
    folder = _directory()
    removed: list[str] = []
    for entry in sorted(folder.iterdir(), key=lambda p: p.name):
        if not _ENTRY_RE.fullmatch(entry.name):
            continue
        if entry.name in allowed and not entry.is_symlink():
            continue
        if not entry.is_symlink() and entry.is_dir():
            continue
        if _unlink_entry(entry):
            removed.append(entry.name)
    return removed


def list_present() -> list[int]:
    """Return sorted integer UIDs with regular non-symlink snapshot files currently on disk."""
    folder = _directory()
    uids: list[int] = []
    for entry in folder.iterdir():
        if _ENTRY_RE.fullmatch(entry.name) and not entry.is_symlink() and entry.is_file():
            uids.append(int(entry.name[:-5]))
    return sorted(uids)
