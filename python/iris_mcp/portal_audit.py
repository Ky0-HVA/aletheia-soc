"""Append one access event per read. The only local marker is the start of an audit outage."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import re
import threading
import time

from _common import case_state

log = logging.getLogger(__name__)
AUDIT_WAIT_S = float(os.getenv("PORTAL_AUDIT_WAIT_S", "4.5"))
AUDIT_MAX_PENDING = max(1, int(os.getenv("PORTAL_AUDIT_MAX_PENDING", "16")))
AUDIT_MAX_BATCH = max(1, int(os.getenv("PORTAL_AUDIT_MAX_BATCH", "256")))
_UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$")


def utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(action, address, user, case_id, epoch, status):
    row = {"login": user.get("login", "UNKNOWN"), "user_uuid": user.get("user_uuid", "UNKNOWN"),
           "address": address, "action": action,
           "outcome": "allowed" if status == 200 else "unreadable" if status >= 500 else "denied"}
    if user.get("tenants") == ["lab"] and (case_id is None or epoch) and status != 404:
        return dict(row, kind="tenant", tenant_id="lab", case_id=case_id, iris_epoch=epoch)
    return dict(row, kind="no_tenant", asked_case_id=case_id)


class AccessLog:
    """One writer per listener replica. Place its marker on a persistent private volume."""

    def __init__(self, marker, io=case_state.portal_access, wait_s=AUDIT_WAIT_S,
                 max_pending=AUDIT_MAX_PENDING, max_batch=AUDIT_MAX_BATCH):
        wait = float(wait_s)
        if not math.isfinite(wait):
            raise ValueError("invalid audit wait")
        self.file = Path(marker)
        self.io = io
        self.wait_s = max(0.0, wait)
        self.max_pending = max(1, int(max_pending))
        self.max_batch = max(1, int(max_batch))
        self._cond = threading.Condition()
        self._flushing = False
        self._gen = 0
        self._pending = {}
        self._in_flight = set()
        self.since = self._load_marker()

    def _load_marker(self) -> str | None:
        if not self.file.exists():
            return None
        try:
            raw = self.file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            log.error("portal audit gap marker unreadable")
            return "UNKNOWN"
        return raw if _UTC.fullmatch(raw) else "UNKNOWN"

    def _drop_pending(self, ticket):
        dropped = self._pending.pop(ticket, None)
        if dropped is not None:
            self._missing(dropped[1])

    def _acquire_flush(self, ticket, deadline: float) -> bool:
        while ticket in self._pending or ticket in self._in_flight:
            if not self._flushing and ticket in self._pending:
                self._flushing = True
                return True
            rem = deadline - time.monotonic()
            if rem <= 0:
                self._drop_pending(ticket)
                return False
            self._cond.wait(timeout=rem)
        return False

    def append(self, row):
        queued_at = utc()
        ticket = object()
        deadline = time.monotonic() + self.wait_s
        with self._cond:
            if len(self._pending) >= self.max_pending:
                self._missing(queued_at)
                return
            self._pending[ticket] = (row, queued_at)
            should_flush = self._acquire_flush(ticket, deadline)
        if should_flush:
            self._flush(ticket)

    def _take_batch(self, leader):
        tickets = list(self._pending)[:self.max_batch]
        if leader not in tickets:
            tickets[-1] = leader
        items = [self._pending.pop(t) for t in tickets]
        self._in_flight = set(tickets)
        return items, self.since, self._gen

    def _flush(self, ticket):
        try:
            with self._cond:
                items, gap_since, gen = self._take_batch(ticket)
            if not items:
                return
            rows = [row for row, _at in items]
            earliest = min(at for _row, at in items)
            if gap_since is not None:
                rows.insert(0, {"kind": "gap", "since": gap_since, "until": utc()})
            self._write_batch(rows, earliest, gap_since, gen)
        finally:
            with self._cond:
                self._in_flight.clear()
                self._flushing = False
                self._cond.notify_all()

    def _write_batch(self, rows, earliest_at: str, gap_since: str | None, gen: int):
        try:
            self.io(entries=rows)
        except Exception:
            with self._cond:
                earliest = min((earliest_at, *(at for _row, at in self._pending.values())))
                self._missing(earliest)
                self._pending.clear()
            return
        with self._cond:
            if gap_since is not None and self._gen == gen:
                self._clear_marker()

    def _clear_marker(self):
        self.since = None
        try:
            self.file.unlink(missing_ok=True)
        except OSError:
            log.error("portal audit gap marker clear failed")

    def _missing(self, since: str | None = None):
        self._gen += 1
        if self.since is not None:
            return
        self.since = since if since and _UTC.fullmatch(since) else utc()
        log.warning("portal access log unavailable")
        temp = self.file.with_name(f".{self.file.name}.pending")
        try:
            with temp.open("w", encoding="utf-8") as handle:
                handle.write(self.since)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.file)
        except OSError:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                log.error("portal audit temp marker cleanup failed")
            log.error("portal audit gap marker unavailable")

    def page(self, role, limit, cursor=None):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit", "out_of_range")
        if cursor is not None and not re.fullmatch(r"[0-9]{1,16}:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", cursor):
            raise ValueError("cursor", "malformed")
        privileged = role in ("soc_engineer", "soc_lead")
        rows = self.io(limit=limit, cursor=cursor.split(":") if cursor else None, include_unscoped=privileged)
        items = []
        for row in rows[:limit]:
            item = json.loads(row["payload"])
            if item["kind"] == "no_tenant" and not privileged:
                raise RuntimeError("unscoped access event")
            if item["kind"] == "tenant" and item.get("tenant_id") != "lab":
                raise RuntimeError("unexpected tenant access event")
            if item["kind"] != "gap":
                item["at"] = row["received"]
            items.append(item)
        last = rows[limit - 1] if len(rows) > limit else None
        return {"items": items, "next": f"{last['tick']}:{last['uuid']}" if last else None}
