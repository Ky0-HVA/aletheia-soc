"""Every row a hunt returns, as a lead in `soc.hunt_leads`.

A lead opens no case: the scheduler still emits only the rows of severity 3 and up. The store keeps
them all, for the chain hunt and the agents to read across a year, and `soc.entity_risk` is computed
from it. One lead per entity the row names (a user as its person, a host, a source address) and per day
of its last event, so a rolling-window re-scan writes the same lead again instead of a new one."""
from __future__ import annotations

import datetime as dt
import json
import logging

from _common.attack_tactics import tactics_of
from hunt_engine import ch, iris_writer

log = logging.getLogger("aletheia.hunt.leads")

COLUMNS = ("tenant_id", "source", "detector", "entity_type", "entity_id", "lead_key", "first_seen",
           "last_seen", "severity_id", "hits", "tactics", "techniques", "event_ids", "detail", "mode")


def _when(v, default: dt.datetime) -> dt.datetime:
    """A finding's time column as a naive UTC datetime — `_plain` made it text."""
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return default
    return t.astimezone(dt.timezone.utc).replace(tzinfo=None) if t.tzinfo else t


def _entities(finding: dict) -> list:
    """The (type, id) pairs soc.entity_risk keys, from the hunt's own column names; a row naming none is
    one lead on the tenant itself."""
    def first(canonical):
        return next((v for n in iris_writer._ENTITY_ALIASES[canonical]
                     if isinstance(v := finding.get(n), str) and v), "")
    out = [("user", first("user_key") or first("user_name")), ("host", first("hostname")),
           ("ip", first("src_ip"))]
    return [e for e in out if e[1]] or [("tenant", "")]


def rows(hunt: dict, tenant: str, findings: list, mode: str) -> list:
    techniques = sorted({str(t).strip().upper() for t in hunt.get("mitre_techniques") or [] if t})
    tactics = sorted({ta for t in techniques for ta in tactics_of(t)} |
                     {str(t).strip().upper() for t in hunt.get("mitre_tactics") or [] if t})
    out = []
    for f in findings:
        found = _when(f.get("found_at"), dt.datetime.utcnow())
        ts = iris_writer._dedup_ts(f)
        last = _when(ts, found) if ts else found
        first = _when(f.get("first_seen"), last)
        key = f"{iris_writer._finding_entity(hunt, f)}|{last.date()}"
        detail = json.dumps(f, ensure_ascii=False, default=str)
        for etype, eid in _entities(f):
            out.append((tenant, "operations" if hunt.get("operations") else "hunt", hunt["name"], etype, eid, key, min(first, last), last,
                        int(f.get("severity_id") or 0), 1, tactics, techniques, [str(x) for x in f.get("event_ids") or []],
                        detail, mode))
    return out


def write(hunt: dict, tenant: str, findings: list, mode: str) -> int:
    """Insert the run's leads; how many. Raises, so the caller records the run's failure."""
    batch = rows(hunt, tenant, findings, mode)
    if batch:
        ch.client().insert("soc.hunt_leads", batch, column_names=COLUMNS)
    return len(batch)
