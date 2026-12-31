"""Append one access event per read. The only local marker is the start of an audit outage."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import threading

from _common import case_state

log = logging.getLogger(__name__)
AUDIT_WAIT_S = float(os.getenv("PORTAL_AUDIT_WAIT_S", "4.5"))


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

    def __init__(self, marker, io=case_state.portal_access, wait_s=AUDIT_WAIT_S):
        self.file = Path(marker)
        self.io = io
        self.wait_s = max(0.0, float(wait_s))
        self.lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._gen = 0
        self._pending = {}
        self.since = (self.file.read_text().strip() or "UNKNOWN") if self.file.exists() else None

    def append(self, row):
        ticket = object()
        with self._state_lock:
            self._pending[ticket] = row
        if not self.lock.acquire(timeout=self.wait_s):
            with self._state_lock:
                if self._pending.pop(ticket, None) is not None:
                    self._missing()
            return
        try:
            self._flush()
        finally:
            self.lock.release()

    def _flush(self):
        with self._state_lock:
            if not self._pending:
                return
            rows = list(self._pending.values())
            self._pending.clear()
            gap_since, gen = self.since, self._gen
        if gap_since is not None:
            rows.insert(0, {"kind": "gap", "since": gap_since, "until": utc()})
        try:
            self.io(entries=rows)
        except Exception:
            with self._state_lock:
                self._missing()
            return
        with self._state_lock:
            if gap_since is not None and self._gen == gen:
                self.file.unlink(missing_ok=True)
                self.since = None

    def _missing(self):
        self._gen += 1
        if self.since is not None:
            return
        self.since = utc()
        log.warning("portal access log unavailable")
        try:
            temp = self.file.with_suffix(".pending")
            temp.write_text(self.since)
            temp.replace(self.file)
        except OSError:
            log.error("portal audit gap marker unavailable")

    def page(self, role, limit, cursor=None):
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
