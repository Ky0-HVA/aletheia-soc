"""Hunt runner — execute one Hunt YAML against ClickHouse for one tenant.

S8.2 — read-only by construction:
  - SQL is regex-validated against a denylist of write keywords.
  - Tenant scope is auto-injected if the SQL lacks `tenant_id = `.
  - Results pass `severity_expr` evaluation in a sandboxed `ast`
    literal-eval — no Python execution.
"""
from __future__ import annotations

import ast
import datetime as dt
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from _common import tenants
from hunt_engine import ch
from hunt_engine.sqlguard import strip_sql_comments
import yaml

log = logging.getLogger("aletheia.hunt.runner")

_DENY = re.compile(r"\b(insert|update|delete|alter|drop|truncate|create|grant|revoke|attach|optimize|kill)\b",
                   re.IGNORECASE)

TENANT_TZ_DIR = os.getenv("TENANT_TZ_DIR", "/etc/aletheia-tenant-timezones")
_TZ_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+_/-]{1,63}$")


TZ_INFER_DAYS      = int(os.getenv("TENANT_TZ_INFER_DAYS", "30"))
TZ_INFER_MIN_LOGINS = int(os.getenv("TENANT_TZ_INFER_MIN_LOGINS", "200"))
TZ_INFER_TTL_S     = int(os.getenv("TENANT_TZ_INFER_TTL_S", "21600"))
_BUSINESS_START_LOCAL = 8
_BUSINESS_WINDOW_H    = 10
_TZ_CACHE: dict = {}
_TZ_LOCK = threading.Lock()


def _declared_tz(tenant_id: str) -> str:
    """The operator-declared zone, or "" if none. An operator override always wins over inference."""
    try:
        with open(os.path.join(TENANT_TZ_DIR, "zones.txt"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line or ":" not in line:
                    continue
                who, zone = (x.strip() for x in line.split(":", 1))
                if who.lower() == tenant_id.lower() and _TZ_RE.match(zone):
                    return zone
    except OSError:
        pass
    return ""


def _infer_offset(hist: dict) -> int | None:
    """Business-hours UTC offset from a {utc_hour: login_count} histogram, or None when it cannot be
    placed (too few logins, or 24x7-flat activity like a service account estate)."""
    total = sum(hist.values())
    if total < TZ_INFER_MIN_LOGINS:
        return None
    counts = [hist.get(h, 0) for h in range(24)]
    best_start, best_sum = 0, -1
    for start in range(24):
        s = sum(counts[(start + i) % 24] for i in range(_BUSINESS_WINDOW_H))
        if s > best_sum:
            best_sum, best_start = s, start
    if best_sum < 0.6 * total:
        return None
    return (_BUSINESS_START_LOCAL - best_start + 12) % 24 - 12


def _offset_to_zone(off: int) -> str:
    return "UTC" if off == 0 else f"Etc/GMT{-off:+d}"


def _inferred_tz(tenant_id: str) -> str:
    """The tenant's zone inferred from its login histogram, cached. UTC on any miss — never raises,
    so a ClickHouse hiccup degrades to the prior behaviour rather than failing the hunt."""
    now = time.monotonic()
    with _TZ_LOCK:
        hit = _TZ_CACHE.get(tenant_id)
        if hit and hit[1] > now:
            return hit[0]
    zone = "UTC"
    try:
        rows = ch.client().query(
            """
            SELECT toHour(time) AS h, count() AS n
            FROM soc.events_all
            WHERE tenant_id = {t:String}
              AND rule_id LIKE 'auth-success%'
              AND time > now() - INTERVAL {d:UInt32} DAY
            GROUP BY h
            """, parameters={"t": tenant_id, "d": TZ_INFER_DAYS}).result_rows
        off = _infer_offset({int(h): int(n) for h, n in rows})
        if off is not None:
            zone = _offset_to_zone(off)
            log.info("[tz-infer] %s → %s (UTC%+d) from login histogram", tenant_id, zone, off)
    except Exception as e:                                       # noqa: BLE001
        log.info("[tz-infer] %s: %r — defaulting to UTC", tenant_id, e)
    with _TZ_LOCK:
        _TZ_CACHE[tenant_id] = (zone, now + TZ_INFER_TTL_S)
    return zone


def _tenant_tz(tenant_id: str) -> str:
    """The tenant's timezone for business-hours hunts: declared first (operator override), then
    inferred from the login histogram (SOC-as-a-Service — no ConfigMap to fill), then UTC."""
    return _declared_tz(tenant_id) or _inferred_tz(tenant_id)


class HuntError(RuntimeError): ...


def load(hunt_path: Path) -> dict[str, Any]:
    doc = yaml.safe_load(hunt_path.read_text())
    if not isinstance(doc, dict):
        raise HuntError(f"hunt yaml not a mapping: {hunt_path}")
    for f in ("name", "title", "hypothesis", "schedule", "sql"):
        if f not in doc:
            raise HuntError(f"hunt {hunt_path}: missing required field `{f}`")
    return doc


HUNT_MAX_LOOKBACK_DAYS = int(os.getenv("HUNT_MAX_LOOKBACK_DAYS", "365"))

RETRO_INGEST_LOOKBACK_DAYS = int(os.getenv("RETRO_INGEST_LOOKBACK_DAYS", "1"))
RETRO_LIVE_HORIZON_DAYS    = int(os.getenv("RETRO_LIVE_HORIZON_DAYS", "1"))


def _window_clause(mode: str, lookback: int,
                   ingest_days: int | None, horizon_days: int | None) -> str:
    """The event-selection predicate the hunt SQL's `{{ window }}` token expands to.
    live  → the hunt's own event-time window (unchanged behaviour).
    retro → recently-INGESTED rows whose EVENT time is old (a backfill the live path missed). Either run does not report such a row again when it is the other run's reported row
            read again by its events — `iris_writer.is_duplicate` compares it with every report the other run
            made inside the lookback (`_other_run_reported`) — and what still reaches the bridge is decided
            there (its dedup bucket, D4)."""
    if mode == "retro":
        ing = RETRO_INGEST_LOOKBACK_DAYS if ingest_days is None else int(ingest_days)
        hor = RETRO_LIVE_HORIZON_DAYS   if horizon_days is None else int(horizon_days)
        return (f"ingest_ts > now() - INTERVAL {ing} DAY "
                f"AND time <= now() - INTERVAL {hor} DAY")
    return f"time > now() - INTERVAL {lookback} DAY"


HUNT_MAX_ROWS = 10000


def render_sql(hunt: dict, tenant_id: str, mode: str = "live",
               ingest_days: int | None = None, horizon_days: int | None = None) -> str:
    sql = hunt["sql"]
    lookback = int(hunt.get("lookback_days", 7))
    if lookback > HUNT_MAX_LOOKBACK_DAYS and not hunt.get("allow_deep_scan"):
        log.warning("[hunt] %s: lookback_days=%d exceeds the %d-day cap → clamped. "
                    "Set `allow_deep_scan: true` in the hunt to scan deeper.",
                    hunt["name"], lookback, HUNT_MAX_LOOKBACK_DAYS)
        lookback = HUNT_MAX_LOOKBACK_DAYS
    if not tenants.valid(tenant_id):
        raise ValueError(f"tenant id {tenant_id!r} is outside the tenant grammar; it is never pasted into SQL")
    sql = sql.replace("{{ tenant_id }}", tenant_id)
    sql = sql.replace("{{ lookback_days }}", str(lookback))
    tz = _tenant_tz(tenant_id)
    sql = sql.replace("{{ local_hour }}", f"toHour(toTimeZone(time, '{tz}'))")
    sql = sql.replace("{{ local_dow }}", f"toDayOfWeek(toTimeZone(time, '{tz}'))")
    sql = sql.replace("{{ window }}", _window_clause(mode, lookback, ingest_days, horizon_days))
    if "{{ provenance }}" in sql:
        from agents.entity_scope import EVENT_IDS_SQL
        from agents.iris_enrich import PROVENANCE_KEYS
        sql = sql.replace("{{ provenance }}", ",\n    ".join(
            [f"arrayFilter(x -> x != '', groupUniqArray(coalesce(JSONExtractString(raw, '{k}'), ''))) AS {k}"
             for k in PROVENANCE_KEYS] + [EVENT_IDS_SQL]))
    scan = strip_sql_comments(sql)
    scan = re.sub(r"'(?:[^'\\]|\\.)*'", "''", scan)
    if _DENY.search(scan):
        raise HuntError(f"hunt {hunt['name']}: SQL contains write keyword (denylist match)")
    if f"tenant_id = '{tenant_id}'" not in sql:
        raise HuntError(f"hunt {hunt['name']}: SQL missing tenant_id pin (multi-tenant guard)")
    return sql


def _eval_severity(expr: str, row: dict) -> int:
    """Evaluate severity_expr in a sandbox. Only int + bool literals,
    arithmetic comparisons, ternary if/else allowed."""
    tree = ast.parse(expr, mode="eval")
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Expression, ast.Constant, ast.Name,
                                  ast.Load, ast.BoolOp, ast.UnaryOp,
                                  ast.BinOp, ast.Compare, ast.IfExp,
                                  ast.Add, ast.Sub, ast.Mult, ast.Div,
                                  ast.Mod, ast.Pow, ast.Lt, ast.LtE,
                                  ast.Gt, ast.GtE, ast.Eq, ast.NotEq,
                                  ast.And, ast.Or, ast.Not, ast.USub,
                                  ast.UAdd)):
            raise HuntError(f"severity_expr rejected node {type(node).__name__}")
    return int(eval(compile(tree, "<sev>", "eval"), {"__builtins__": {}}, row))


def _plain(v):
    """A ClickHouse value as JSON data. A finding crosses a JSON encoder on every way out — the case
    body, the raw-alert block, the VERA hand-off — and a `min(time)` column is a datetime, which the
    stdlib encoder refuses. Each sink handled it on its own until one did not, and every hunt with a
    finding failed before its case was posted. `str` is the text those sinks already wrote, so dedup
    keys, titles and the case body read exactly as before."""
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return str(v)


def execute(hunt: dict, tenant_id: str, mode: str = "live",
            ingest_days: int | None = None, horizon_days: int | None = None) -> list[dict]:
    """Run the hunt SQL for one tenant; every row it returns, with `severity_id` computed — the rows
    under 3 are leads, not findings, and the scheduler emits only the rest. mode='retro' windows on
    ingest_ts (backfill)."""
    sql = render_sql(hunt, tenant_id, mode, ingest_days, horizon_days)
    log.info("[hunt %s] tenant=%s mode=%s running SQL", hunt["name"], tenant_id, mode)
    client = ch.client(query_limit=0)
    res = client.query(sql, settings={"max_result_rows": HUNT_MAX_ROWS,
                                      "result_overflow_mode": "break"})
    sev_expr = hunt.get("severity_expr", "3")
    findings: list[dict] = []
    for row in res.named_results():
        try:
            sev = _eval_severity(sev_expr, dict(row))
        except Exception as e:
            log.warning("[hunt %s] severity_expr failed: %r", hunt["name"], e)
            sev = 3
        finding = {k: _plain(v) for k, v in row.items()}
        finding["severity_id"] = sev
        finding["hunt_name"]   = hunt["name"]
        finding["tenant_id"]   = tenant_id
        finding["found_at"]    = dt.datetime.utcnow().isoformat() + "Z"
        finding["hunt_mode"]   = mode
        findings.append(finding)
    log.info("[hunt %s] tenant=%s rows=%d", hunt["name"], tenant_id, len(findings))
    return findings


def list_tenants(mode: str = "live", ingest_days: int | None = None) -> list[str]:
    """Distinct tenant_id in the relevant window. Used when hunt.tenants==['all'].
    live  → seen by EVENT time in the last 90 days.
    retro → INGESTED recently (a fresh backfill has old event-time, so an event-time
            window would not list its tenant at all — it must window on ingest_ts)."""
    client = ch.client()
    if mode == "retro":
        ing = RETRO_INGEST_LOOKBACK_DAYS if ingest_days is None else int(ingest_days)
        where = f"ingest_ts > now() - INTERVAL {ing} DAY"
    else:
        where = "time > now() - INTERVAL 90 DAY"
    res = client.query(
        f"SELECT DISTINCT tenant_id FROM soc.events_all WHERE {where} LIMIT 200")
    names = [r[0] for r in res.result_rows if r[0]]
    refused = [t for t in names if not tenants.valid(t)]
    if refused:
        log.error("[hunt] tenant ids outside the tenant grammar are not hunted (they would be pasted into SQL): %r",
                  refused)
    return [t for t in names if tenants.valid(t)]
