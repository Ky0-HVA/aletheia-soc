"""TORA Contrastive Scout & Scope Expander.

Reads bounded neighbourhood and 30-90 day historical lookback ClickHouse logs
around an alert to surface contrastive anomalies (C1-C3) and prior/cross-host
sightings (H1-H2), verifies every lead fail-closed against real retrieved rows
and `infrastructure.role_of()`, and expands incident scope safely for follow-up
Playbook checks and cross-host case linking.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import inspect
import logging
import os
import time
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

from _common import lake_schema, tenants, utc
from _common.whole import Prompt
from agents import (
    account_scope,
    case_literals,
    case_rows,
    entity_scope,
    entity_table,
    host_key,
    incident_keys,
    infrastructure,
    ledger,
    llm_json,
    source_systems,
)
from agents.tools import deobfuscate, row_profile

try:
    from agents.tools.query_clickhouse import query_clickhouse
except ImportError:
    query_clickhouse = None

log = logging.getLogger("aletheia.tora_scout")

PATTERN_C1 = "FAIL_BURST_ELSEWHERE_SUCCESS"
PATTERN_C2 = "INBOUND_THEN_OUTBOUND_LATERAL"
PATTERN_C3 = "RARE_CONTRASTIVE_BUCKET"
PATTERN_H1 = "PRIOR_INTERNAL_CONTACT_WITH_ATTACKER"
PATTERN_H2 = "CROSS_HOST_EARLY_SIGHTING"
SCOUT_PATTERNS = (PATTERN_C1, PATTERN_C2, PATTERN_C3, PATTERN_H1, PATTERN_H2)

LATERAL_ADMIN_PORTS = frozenset({22, 135, 139, 445, 3389, 5985, 5986, 6443})
SCOUT_WALL_S = 40.0
SCOUT_WAIT_S = SCOUT_WALL_S + 5.0
DEFAULT_LOOKBACK_DAYS = max(30, min(90, int(os.getenv("TORA_SCOUT_LOOKBACK_DAYS", "90"))))
DEFAULT_NEIGHBOURHOOD_LIMIT = int(os.getenv("TORA_SCOUT_NEIGHBOURHOOD_LIMIT", "200"))
DEFAULT_LOOKBACK_LIMIT = int(os.getenv("TORA_SCOUT_LOOKBACK_LIMIT", "100"))

route_chat: Optional[Callable[..., Any]] = None

_EMPTY_HASHES = frozenset({
    "md5:d41d8cd98f00b204e9800998ecf8427e",
    "sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
})

_AUTH_FAIL_TOKENS = ("fail", "4625", "brute", "invalid", "denied", "rejected")
_AUTH_SUCC_TOKENS = ("success", "4624", "accepted", "allowed")
_FAIL_OUTCOMES = frozenset({"failure", "failed", "denied", "blocked", "rejected"})
_SUCC_OUTCOMES = frozenset({"success", "allowed", "accepted", "succeeded"})
_CONTRASTIVE_FIELDS = (
    "http_status",
    "parent_process_name",
    "process_name",
    "outcome",
    "rule_id",
    "url_path",
    "user_name",
    "logon_type",
)

_SCOUT_SELECT_COLS = (
    "event_id", "time", "class_uid", "category_uid", "severity_id",
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "direction",
    "hostname", "fqdn", "src_hostname", "dst_hostname", "device_ip",
    "user_name", "user_key", "actor_user", "target_user",
    "rule_id", "rule_description", "outcome",
    "http_method", "http_status", "url_path", "url_query",
    "process_name", "parent_process_name", "cmd_line",
    "file_path", "file_hash", "process_hash",
    "obs_ip", "obs_hash", "obs_url", "device_vendor",
)

SYSTEM_SCOUT = """You are TORA Scout, a contrastive SOC triage & scope-expansion analyst.
Given bounded ClickHouse neighbourhood and historical lookback rows, `row_profile` summaries,
and candidate leads, return ONE JSON object matching:
{
  "ranked_leads": [
    {
      "lead_id": "...",
      "pattern": "FAIL_BURST_ELSEWHERE_SUCCESS|INBOUND_THEN_OUTBOUND_LATERAL|RARE_CONTRASTIVE_BUCKET|PRIOR_INTERNAL_CONTACT_WITH_ATTACKER|CROSS_HOST_EARLY_SIGHTING",
      "title": "...",
      "summary": "...",
      "confidence": 0.0..1.0,
      "priority": 1..5,
      "event_ids": ["exact event_id from retrieved rows"],
      "hosts": ["exact host from retrieved rows"],
      "users": ["exact user from retrieved rows"],
      "ips": ["exact ip from retrieved rows"],
      "contrastive_note": "..."
    }
  ],
  "scope_rationale": "...",
  "recommended_focus": ["..."]
}
STRICT RULES:
- Cite ONLY real `event_id` values present in `retrieved_rows` or `candidate_leads`.
- Name ONLY hosts, users, and IPs actually present in `retrieved_rows`.
- Never invent an `event_id`, host, user, or IP.
- Never promote collectors, scanners, DNS resolvers, or proxies as victim hosts.
- Output JSON only."""


class ExpandedEntity(BaseModel):
    """Verified scope-expansion target produced by TORA scout."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["host", "user", "ip", "domain", "file", "hash"]
    value: str = Field(min_length=1)
    role: str = "target"
    source: str = "tora_scout"
    reason: str = ""
    event_ids: List[str] = Field(default_factory=list)


class ScoutLead(BaseModel):
    """Single grounded contrastive or historical lookback lead."""

    model_config = ConfigDict(extra="forbid")

    lead_id: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    title: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    priority: int = Field(default=2, ge=1, le=5)
    event_ids: List[str] = Field(default_factory=list)
    hosts: List[str] = Field(default_factory=list)
    users: List[str] = Field(default_factory=list)
    ips: List[str] = Field(default_factory=list)
    evidence_rows: List[Dict[str, Any]] = Field(default_factory=list)
    contrastive_note: str = ""
    verified: bool = True
    source: str = "deterministic"


class ScoutDecision(BaseModel):
    """Structured LLM contrastive ranking output validated before grounding checks."""

    model_config = ConfigDict(extra="forbid")

    ranked_leads: List[ScoutLead] = Field(default_factory=list)
    scope_rationale: str = ""
    recommended_focus: List[str] = Field(default_factory=list)


class ScoutRejectedLead(BaseModel):
    """Audit record for a candidate lead rejected by fail-closed verification."""

    model_config = ConfigDict(extra="forbid")

    lead_id: str = ""
    pattern: str = ""
    reason: str
    missing_event_ids: List[str] = Field(default_factory=list)
    missing_entities: List[str] = Field(default_factory=list)
    suppressed_infra: List[str] = Field(default_factory=list)


class ScoutResult(BaseModel):
    """Complete output of `run_contrastive_scout`."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = ""
    queries_run: List[Dict[str, Any]] = Field(default_factory=list)
    leads: List[ScoutLead] = Field(default_factory=list)
    rejected_leads: List[ScoutRejectedLead] = Field(default_factory=list)
    expanded_entities: List[ExpandedEntity] = Field(default_factory=list)
    suppressed_infrastructure: List[Dict[str, str]] = Field(default_factory=list)
    row_profiles: Dict[str, Any] = Field(default_factory=dict)
    llm_used: bool = False
    llm_endpoint: str = "none"
    llm_error: str = ""
    latency_ms: int = 0


def _clean_text(val: Any) -> str:
    if val is None or isinstance(val, (bool, dict, list)):
        return ""
    s = str(val).strip()
    return "" if s.lower() in case_literals.NOT_A_VALUE else s


def _fmt_ts(dt_val: datetime) -> str:
    return dt_val.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _ensure_utc(dt_val: Optional[datetime]) -> Optional[datetime]:
    if dt_val is None:
        return None
    return dt_val if dt_val.tzinfo else dt_val.replace(tzinfo=timezone.utc)


def _parse_ts(val: Any) -> Optional[datetime]:
    if val in (None, ""):
        return None
    return _ensure_utc(utc.parse(val))


def _alert_onset(alert: Dict[str, Any]) -> Optional[datetime]:
    ev_lo = entity_scope.first_event(alert)
    if ev_lo is None:
        ev_lo, _ = entity_scope.evidence_span(alert)
    return _ensure_utc(ev_lo)


def _row_time(row: Dict[str, Any]) -> Optional[datetime]:
    for key in ("time", "event_time", "ts", "first_seen", "last_seen"):
        dt_val = _parse_ts(row.get(key))
        if dt_val is not None:
            return dt_val
    return None


def _row_time_str(row: Dict[str, Any]) -> str:
    dt_val = _row_time(row)
    if dt_val is not None:
        return _fmt_ts(dt_val)
    return _clean_text(row.get("time") or row.get("event_time") or row.get("ts"))


def _is_system_account(val: str) -> bool:
    return incident_keys.person({"user_name": val}) is None


def _infra_role(val: str, tenant_id: str) -> str:
    clean = _clean_text(val)
    if not clean:
        return ""
    addr = case_literals.canonical_address(clean)
    target = addr or clean
    role = infrastructure.role_of(target, tenant_id)
    if role:
        return role
    return infrastructure.platform_network_role(target)


def _is_public_ip(val: str) -> bool:
    addr = case_literals.canonical_address(val)
    if not addr:
        return False
    return deobfuscate.is_public_address(addr)


def _is_valid_ip(val: str) -> str:
    return case_literals.canonical_address(_clean_text(val))


def _row_host(row: Dict[str, Any], tenant_id: str, suppressed: Dict[str, str]) -> str:
    asset = source_systems.affected_asset(row)
    sensor = _clean_text(asset.get("sensor"))
    if sensor and not _clean_text(asset.get("host")):
        suppressed.setdefault(sensor, "sensor")
        return ""
    for candidate in (asset.get("host"), row.get("hostname"), row.get("dst_hostname"), row.get("src_hostname")):
        host = _clean_text(candidate)
        if not host:
            continue
        role = _infra_role(host, tenant_id)
        if role:
            suppressed.setdefault(host, role)
            continue
        if host_key.key_of(host):
            return host
    return ""


def _row_source_host(row: Dict[str, Any], tenant_id: str, suppressed: Dict[str, str]) -> str:
    asset = source_systems.affected_asset(row)
    sensor = _clean_text(asset.get("sensor"))
    if sensor and not _clean_text(asset.get("host")):
        suppressed.setdefault(sensor, "sensor")
    for candidate in (row.get("src_hostname"), asset.get("host"), row.get("hostname")):
        host = _clean_text(candidate)
        if not host:
            continue
        role = _infra_role(host, tenant_id)
        if role:
            suppressed.setdefault(host, role)
            continue
        if host_key.key_of(host):
            return host
    return ""


def _sql_in(values: Sequence[str]) -> str:
    lits = [entity_table.sql_literal(v) for v in dict.fromkeys(v for v in values if v)]
    return ", ".join(lits)


def _collect_pivots(alert: Dict[str, Any], findings: Sequence[Any], tenant_id: str) -> Dict[str, List[str]]:
    hosts: List[str] = []
    users: List[str] = []
    src_ips: List[str] = []
    ext_ips: List[str] = []
    hashes: List[str] = []
    paths: List[str] = []

    def add_unique(bucket: List[str], raw: Any) -> None:
        v = _clean_text(raw)
        if v and v not in bucket:
            bucket.append(v)

    records = _flatten_seed_records(alert, findings)
    for rec in records:
        _extract_record_pivots(rec, tenant_id, hosts, users, src_ips, ext_ips, hashes, paths, add_unique)
    return {
        "hosts": hosts[:8],
        "users": users[:8],
        "src_ips": src_ips[:8],
        "ext_ips": ext_ips[:8],
        "hashes": hashes[:8],
        "paths": paths[:8],
    }


def _flatten_seed_records(alert: Dict[str, Any], findings: Sequence[Any]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if isinstance(alert, dict) and alert:
        records.append(alert)
        for key in ("campaign_member_alerts", "contributing_events"):
            records.extend(r for r in (alert.get(key) or []) if isinstance(r, dict))
    for item in findings or ():
        if not isinstance(item, dict):
            continue
        records.append(item)
        records.extend(r for r in (item.get("hits") or [])[:25] if isinstance(r, dict))
        cr = item.get("check_rows")
        if isinstance(cr, dict) and isinstance(cr.get("rows"), list):
            records.extend(row_profile.rows_as_dicts(cr["rows"], cr.get("columns"))[:25])
    return records


def _extract_record_pivots(
    rec: Dict[str, Any],
    tenant_id: str,
    hosts: List[str],
    users: List[str],
    src_ips: List[str],
    ext_ips: List[str],
    hashes: List[str],
    paths: List[str],
    add_unique: Callable[[List[str], Any], None],
) -> None:
    asset = source_systems.affected_asset(rec)
    for h in (asset.get("host"), rec.get("hostname"), rec.get("src_hostname"), rec.get("dst_hostname")):
        hv = _clean_text(h)
        if hv and not _infra_role(hv, tenant_id) and host_key.key_of(hv):
            add_unique(hosts, hv)
    for field in ("user_key", "user_name", "actor_user", "target_user"):
        uv = _clean_text(rec.get(field))
        scope = account_scope.of_record(rec, field, uv)
        if uv and not _is_system_account(uv) and (scope is None or account_scope.names_machine(uv, scope)):
            add_unique(users, uv)
    for ip_col in ("src_ip", "dst_ip"):
        ip_val = _is_valid_ip(rec.get(ip_col))
        if not ip_val or _infra_role(ip_val, tenant_id):
            continue
        if ip_col == "src_ip":
            add_unique(src_ips, ip_val)
        if _is_public_ip(ip_val):
            add_unique(ext_ips, ip_val)
    _extract_obs_pivots(rec, tenant_id, ext_ips, hashes, paths, add_unique)


def _extract_obs_pivots(
    rec: Dict[str, Any],
    tenant_id: str,
    ext_ips: List[str],
    hashes: List[str],
    paths: List[str],
    add_unique: Callable[[List[str], Any], None],
) -> None:
    obs_ips = rec.get("obs_ip")
    tokens = obs_ips if isinstance(obs_ips, (list, tuple)) else str(obs_ips or "").split()
    for tok in tokens:
        ip_val = _is_valid_ip(tok)
        if ip_val and _is_public_ip(ip_val) and not _infra_role(ip_val, tenant_id):
            add_unique(ext_ips, ip_val)
    for h_col in ("file_hash", "process_hash"):
        hv = _clean_text(rec.get(h_col))
        if hv and hv.lower() not in _EMPTY_HASHES:
            add_unique(hashes, hv)
    obs_h = rec.get("obs_hash")
    h_toks = obs_h if isinstance(obs_h, (list, tuple)) else str(obs_h or "").split()
    for tok in h_toks:
        if tok and tok.lower() not in _EMPTY_HASHES:
            add_unique(hashes, tok)
    for p_col in ("file_path", "url_path"):
        pv = _clean_text(rec.get(p_col))
        if pv and pv != "/":
            add_unique(paths, pv)


def _scout_windows(alert: Dict[str, Any], lookback_days: int) -> Tuple[str, str, str, str]:
    lo_raw, hi_raw = entity_scope.incident_span(alert)
    lo, hi = _ensure_utc(lo_raw), _ensure_utc(hi_raw)
    if lo is None or hi is None:
        anchor = _parse_ts(entity_scope.alert_anchor(alert)) or datetime.now(timezone.utc)
        lo = anchor - timedelta(hours=12)
        hi = anchor + timedelta(hours=4)
    ev_lo = _alert_onset(alert) or lo
    hist_end = ev_lo - timedelta(seconds=1)
    hist_start = ev_lo - timedelta(days=max(30, min(90, int(lookback_days))))
    return _fmt_ts(lo), _fmt_ts(hi), _fmt_ts(hist_start), _fmt_ts(hist_end)


def build_scout_queries(
    alert: Dict[str, Any],
    findings: Sequence[Any],
    *,
    tenant_id: str,
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
    neighbourhood_limit: int = DEFAULT_NEIGHBOURHOOD_LIMIT,
    lookback_limit: int = DEFAULT_LOOKBACK_LIMIT,
) -> List[Dict[str, Any]]:
    """Build bounded, tenant-scoped ClickHouse SQL queries for C1-C3 and H1-H2."""
    if not isinstance(tenant_id, str) or not tenants.valid(tenant_id):
        return []
    pivots = _collect_pivots(alert or {}, findings or (), tenant_id)
    nb_start, nb_end, hist_start, hist_end = _scout_windows(alert or {}, lookback_days)
    cols = ", ".join(c for c in _SCOUT_SELECT_COLS if c in lake_schema.EVENT_COLUMNS)
    queries: List[Dict[str, Any]] = []

    q1 = _build_auth_query(cols, pivots, nb_start, nb_end, neighbourhood_limit)
    if q1:
        queries.append(q1)
    q2 = _build_egress_query(cols, pivots, nb_start, nb_end, neighbourhood_limit)
    if q2:
        queries.append(q2)
    q3 = _build_contrastive_query(cols, pivots, nb_start, nb_end, neighbourhood_limit)
    if q3:
        queries.append(q3)
    q4 = _build_hist_external_query(cols, pivots, hist_start, hist_end, lookback_limit)
    if q4:
        queries.append(q4)
    q5 = _build_hist_cross_host_query(cols, pivots, hist_start, hist_end, lookback_limit)
    if q5:
        queries.append(q5)
    return queries


def _build_auth_query(cols: str, pivots: Dict[str, List[str]], start: str, end: str, limit: int) -> Optional[Dict[str, Any]]:
    ors: List[str] = []
    if pivots["src_ips"]:
        ors.append(f"src_ip IN ({_sql_in(pivots['src_ips'])})")
    if pivots["users"]:
        in_u = _sql_in(pivots["users"])
        ors.append(f"(user_key IN ({in_u}) OR user_name IN ({in_u}) OR target_user IN ({in_u}) OR actor_user IN ({in_u}))")
    if not ors:
        return None
    auth_filter = (
        "(category_uid = 3 OR class_uid = 3002 OR ifNull(rule_id, '') ILIKE '%auth%' "
        "OR ifNull(rule_id, '') ILIKE '%logon%' "
        "OR rule_id IN ('win_eid_4624', 'win_eid_4625', 'auth-success-windows', "
        "'auth-success-windows-network', 'auth-fail-windows') "
        "OR ifNull(outcome, '') IN ('success', 'allowed', 'failure', 'failed', 'denied'))"
    )
    sql = (
        f"SELECT {cols} FROM {{events}} "
        f"WHERE ({' OR '.join(ors)}) AND {auth_filter} "
        f"AND time BETWEEN '{start}' AND '{end}' "
        f"ORDER BY time DESC LIMIT {int(limit)}"
    )
    return {"name": "neighbourhood_auth", "sql": sql, "limit": int(limit), "before": ""}


def _build_egress_query(cols: str, pivots: Dict[str, List[str]], start: str, end: str, limit: int) -> Optional[Dict[str, Any]]:
    if not pivots["hosts"]:
        return None
    in_h = _sql_in(pivots["hosts"])
    ports = ", ".join(str(p) for p in sorted(LATERAL_ADMIN_PORTS))
    sql = (
        f"SELECT {cols} FROM {{events}} "
        f"WHERE (hostname IN ({in_h}) OR src_hostname IN ({in_h})) "
        f"AND (class_uid IN (4001, 3002) OR dst_port IN ({ports}) "
        f"OR ifNull(direction, '') IN ('outbound', 'inbound') OR ifNull(dst_ip, '') != '') "
        f"AND time BETWEEN '{start}' AND '{end}' "
        f"ORDER BY time DESC LIMIT {int(limit)}"
    )
    return {"name": "neighbourhood_host_egress", "sql": sql, "limit": int(limit), "before": ""}


def _build_contrastive_query(cols: str, pivots: Dict[str, List[str]], start: str, end: str, limit: int) -> Optional[Dict[str, Any]]:
    ors: List[str] = []
    if pivots["hosts"]:
        in_h = _sql_in(pivots["hosts"])
        ors.append(f"(hostname IN ({in_h}) OR dst_hostname IN ({in_h}))")
    if pivots["src_ips"]:
        ors.append(f"src_ip IN ({_sql_in(pivots['src_ips'])})")
    if pivots["users"]:
        in_u = _sql_in(pivots["users"])
        ors.append(f"(user_key IN ({in_u}) OR user_name IN ({in_u}))")
    if not ors:
        return None
    sql = (
        f"SELECT {cols} FROM {{events}} "
        f"WHERE ({' OR '.join(ors)}) "
        f"AND time BETWEEN '{start}' AND '{end}' "
        f"ORDER BY time DESC LIMIT {int(limit)}"
    )
    return {"name": "neighbourhood_contrastive", "sql": sql, "limit": int(limit), "before": ""}


def _build_hist_external_query(cols: str, pivots: Dict[str, List[str]], start: str, end: str, limit: int) -> Optional[Dict[str, Any]]:
    if not pivots["ext_ips"]:
        return None
    in_ip = _sql_in(pivots["ext_ips"])
    obs_checks = [f"has(splitByChar(' ', ifNull(obs_ip, '')), {entity_table.sql_literal(ip)})" for ip in pivots["ext_ips"]]
    sql = (
        f"SELECT {cols} FROM {{events}} "
        f"WHERE (dst_ip IN ({in_ip}) OR src_ip IN ({in_ip}) OR {' OR '.join(obs_checks)}) "
        f"AND time BETWEEN '{start}' AND '{end}' "
        f"ORDER BY time DESC LIMIT {int(limit)}"
    )
    return {"name": "historical_external_contact", "sql": sql, "limit": int(limit), "before": end}


def _build_hist_cross_host_query(cols: str, pivots: Dict[str, List[str]], start: str, end: str, limit: int) -> Optional[Dict[str, Any]]:
    ors: List[str] = []
    if pivots["hashes"]:
        in_hash = _sql_in(pivots["hashes"])
        ors.append(f"(file_hash IN ({in_hash}) OR process_hash IN ({in_hash}))")
    if pivots["paths"]:
        in_path = _sql_in(pivots["paths"])
        ors.append(f"(file_path IN ({in_path}) OR url_path IN ({in_path}))")
    if pivots["users"]:
        in_user = _sql_in(pivots["users"])
        ors.append(f"(user_key IN ({in_user}) OR user_name IN ({in_user}))")
    if not ors:
        return None
    sql = (
        f"SELECT {cols} FROM {{events}} "
        f"WHERE ({' OR '.join(ors)}) "
        f"AND time BETWEEN '{start}' AND '{end}' "
        f"ORDER BY time ASC LIMIT {int(limit)}"
    )
    return {"name": "historical_cross_host_sighting", "sql": sql, "limit": int(limit), "before": end}


def _call_query_fn(
    query_fn: Optional[Callable[..., Dict[str, Any]]],
    sql: str,
    tenant_id: str,
    limit: int,
    before: str,
    query_name: str,
) -> Dict[str, Any]:
    target = query_fn if query_fn is not None else query_clickhouse
    if target is None:
        return {"error": "query_clickhouse is unavailable in this environment", "error_kind": "clickhouse_unavailable"}
    payload = {"sql": sql, "tenant_id": tenant_id, "limit": limit, "before": before, "scope": "all"}
    if hasattr(target, "func") and callable(target.func):
        return target.func(sql=sql, tenant_id=tenant_id, limit=limit, before=before)
    if hasattr(target, "invoke") and not str(getattr(type(target), "__module__", "")).startswith("unittest.mock"):
        return target.invoke({"sql": sql, "tenant_id": tenant_id, "limit": limit, "before": before})
    return _invoke_callable(target, payload, sql, tenant_id, limit, before, query_name)


def _invoke_callable(
    fn: Callable[..., Dict[str, Any]],
    payload: Dict[str, Any],
    sql: str,
    tenant_id: str,
    limit: int,
    before: str,
    query_name: str,
) -> Dict[str, Any]:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(sql, tenant_id, limit, before)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(sql=sql, tenant_id=tenant_id, limit=limit, before=before, query_name=query_name)
    kwargs = {"sql": sql, "tenant_id": tenant_id, "limit": limit, "before": before, "query_name": query_name}
    matched = {k: v for k, v in kwargs.items() if k in params}
    if matched:
        return fn(**matched)
    if len(params) == 1:
        return fn(payload)
    args = [sql, tenant_id, limit, before]
    return fn(*args[:len(params)])


def _is_auth_fail(row: Dict[str, Any]) -> bool:
    outcome = _clean_text(row.get("outcome")).lower()
    if outcome in _FAIL_OUTCOMES:
        return True
    rule = _clean_text(row.get("rule_id")).lower()
    if any(tok in rule for tok in _AUTH_FAIL_TOKENS):
        return True
    return row.get("http_status") in (401, 403, "401", "403")


def _is_auth_success(row: Dict[str, Any]) -> bool:
    outcome = _clean_text(row.get("outcome")).lower()
    if outcome in _SUCC_OUTCOMES:
        return True
    rule = _clean_text(row.get("rule_id")).lower()
    return any(tok in rule for tok in _AUTH_SUCC_TOKENS)


def _record_c1_row(
    row: Dict[str, Any],
    tenant_id: str,
    suppressed: Dict[str, str],
    actor_fails: Dict[Tuple[str, str], Dict[str, List[Dict[str, Any]]]],
    actor_succs: Dict[Tuple[str, str], Dict[str, List[Dict[str, Any]]]],
) -> None:
    host = _row_host(row, tenant_id, suppressed)
    if not host:
        return
    actors = _row_auth_actors(row, tenant_id, suppressed)
    if not actors:
        return
    if _is_auth_fail(row):
        for actor in actors:
            actor_fails.setdefault(actor, {}).setdefault(host, []).append(row)
        return
    if _is_auth_success(row):
        for actor in actors:
            actor_succs.setdefault(actor, {}).setdefault(host, []).append(row)


def _detect_c1_fail_then_success(
    rows: List[Dict[str, Any]],
    alert: Dict[str, Any],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> List[ScoutLead]:
    actor_fails: Dict[Tuple[str, str], Dict[str, List[Dict[str, Any]]]] = {}
    actor_succs: Dict[Tuple[str, str], Dict[str, List[Dict[str, Any]]]] = {}
    for row in rows:
        _record_c1_row(row, tenant_id, suppressed, actor_fails, actor_succs)

    alert_fail_host = host_key.key_of(_clean_text(source_systems.affected_asset(alert).get("host") or alert.get("hostname")))
    alert_is_fail = _is_auth_fail(alert)
    leads: List[ScoutLead] = []
    for actor, fail_by_host in actor_fails.items():
        succ_by_host = actor_succs.get(actor) or {}
        if not succ_by_host:
            continue
        lead = _build_c1_lead(actor, fail_by_host, succ_by_host, alert_fail_host, alert_is_fail)
        if lead is not None:
            leads.append(lead)
    return leads


def _row_auth_actors(row: Dict[str, Any], tenant_id: str, suppressed: Dict[str, str]) -> List[Tuple[str, str]]:
    actors: List[Tuple[str, str]] = []
    ip_val = _is_valid_ip(row.get("src_ip"))
    if ip_val:
        role = _infra_role(ip_val, tenant_id)
        if role:
            suppressed.setdefault(ip_val, role)
        else:
            actors.append(("ip", ip_val))
    user_val = _clean_text(row.get("user_key") or row.get("user_name") or row.get("target_user") or row.get("actor_user"))
    if user_val and not _is_system_account(user_val):
        actors.append(("user", user_val.lower()))
    return actors


def _build_c1_lead(
    actor: Tuple[str, str],
    fail_by_host: Dict[str, List[Dict[str, Any]]],
    succ_by_host: Dict[str, List[Dict[str, Any]]],
    alert_fail_host: str,
    alert_is_fail: bool,
) -> Optional[ScoutLead]:
    fail_hosts = {host_key.key_of(h): h for h in fail_by_host if host_key.key_of(h)}
    other_succ = {hk: h for h in succ_by_host for hk in (host_key.key_of(h),) if hk and hk not in fail_hosts}
    if not other_succ:
        return None
    fail_rows = [r for h in fail_by_host.values() for r in h]
    if len(fail_rows) < 2 and not (alert_is_fail and alert_fail_host in fail_hosts):
        return None
    succ_rows = [r for hk, h in succ_by_host.items() if host_key.key_of(hk) in other_succ for r in h]
    evidence = (fail_rows[:5] + succ_rows[:5])
    eids = list(dict.fromkeys(str(r.get("event_id") or "").strip() for r in evidence if str(r.get("event_id") or "").strip()))
    if not eids:
        return None
    hosts = list(dict.fromkeys([*fail_by_host.keys(), *other_succ.values()]))
    users = list(dict.fromkeys(_clean_text(r.get("user_key") or r.get("user_name") or r.get("target_user")) for r in evidence))
    ips = list(dict.fromkeys(_is_valid_ip(r.get("src_ip")) for r in evidence))
    src_a = next(iter(fail_by_host))
    dst_b = next(iter(other_succ.values()))
    kind, actor_val = actor
    return ScoutLead(
        lead_id=f"C1-{kind}-{actor_val}",
        pattern=PATTERN_C1,
        title=f"Auth failure burst on {src_a} with success on {dst_b} by {kind} `{actor_val}`",
        summary=(
            f"Same {kind} `{actor_val}` had {len(fail_rows)} authentication failure(s) on `{src_a}` "
            f"and {len(succ_rows)} authentication success(es) on `{dst_b}`."
        ),
        confidence=0.9,
        priority=1,
        event_ids=eids,
        hosts=[h for h in hosts if h],
        users=[u for u in users if u and not _is_system_account(u)],
        ips=[i for i in ips if i],
        evidence_rows=evidence,
        contrastive_note=f"Fail burst ({len(fail_rows)}x) on {src_a} vs success ({len(succ_rows)}x) on {dst_b}",
    )


def _port_int(val: Any) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0


def _detect_c2_outbound_lateral(
    rows: List[Dict[str, Any]],
    alert: Dict[str, Any],
    pivots: Dict[str, List[str]],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> List[ScoutLead]:
    target_keys = {host_key.key_of(h) for h in pivots["hosts"] if host_key.key_of(h)}
    if not target_keys:
        return []
    inbound_t = _earliest_inbound_times(rows, alert, target_keys, tenant_id, suppressed)
    known_ext = {ip for ip in pivots["ext_ips"] if ip}
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        if str(row.get("direction") or "").strip().lower() == "inbound":
            continue
        src_h = _row_source_host(row, tenant_id, suppressed)
        sk = host_key.key_of(src_h)
        if not sk or sk not in target_keys:
            continue
        if not _is_suspicious_outbound(row, sk, inbound_t, known_ext, tenant_id, suppressed):
            continue
        grouped.setdefault(src_h, []).append(row)
    return [lead for host, evs in grouped.items() for lead in [_build_c2_lead(host, evs, tenant_id, suppressed)] if lead]


def _earliest_inbound_times(
    rows: List[Dict[str, Any]],
    alert: Dict[str, Any],
    target_keys: set[str],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Dict[str, datetime]:
    earliest: Dict[str, datetime] = {}
    for rec in [alert, *rows]:
        if not isinstance(rec, dict):
            continue
        if str(rec.get("direction") or "").strip().lower() != "inbound":
            continue
        hk = host_key.key_of(_row_host(rec, tenant_id, suppressed))
        t = _row_time(rec)
        if hk and hk in target_keys and t is not None:
            if hk not in earliest or t < earliest[hk]:
                earliest[hk] = t
    return earliest


def _is_suspicious_outbound(
    row: Dict[str, Any],
    src_hk: str,
    inbound_t: Dict[str, datetime],
    known_ext: set[str],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> bool:
    dst_ip = _is_valid_ip(row.get("dst_ip"))
    dst_host = _clean_text(row.get("dst_hostname"))
    if dst_ip and _infra_role(dst_ip, tenant_id):
        suppressed.setdefault(dst_ip, _infra_role(dst_ip, tenant_id))
        return False
    if dst_host and _infra_role(dst_host, tenant_id):
        suppressed.setdefault(dst_host, _infra_role(dst_host, tenant_id))
        return False
    t_out = _row_time(row)
    t_in = inbound_t.get(src_hk)
    if t_in is not None and t_out is not None and t_out < t_in:
        return False
    port = _port_int(row.get("dst_port"))
    is_admin_port = port in LATERAL_ADMIN_PORTS
    is_new_ext = bool(dst_ip and _is_public_ip(dst_ip) and dst_ip not in known_ext)
    is_explicit_outbound = str(row.get("direction") or "").strip().lower() == "outbound" or bool(dst_host or dst_ip)
    return is_explicit_outbound and (is_admin_port or is_new_ext)


def _build_c2_lead(
    src_host: str,
    evs: List[Dict[str, Any]],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Optional[ScoutLead]:
    eids = list(dict.fromkeys(str(r.get("event_id") or "").strip() for r in evs if str(r.get("event_id") or "").strip()))
    if not eids:
        return None
    hosts: List[str] = [src_host]
    ips: List[str] = []
    ports: List[int] = []
    for r in evs:
        dh = _clean_text(r.get("dst_hostname"))
        if dh and not _infra_role(dh, tenant_id) and dh not in hosts:
            hosts.append(dh)
        else:
            if dh and _infra_role(dh, tenant_id):
                suppressed.setdefault(dh, _infra_role(dh, tenant_id))
        di = _is_valid_ip(r.get("dst_ip"))
        if di and not _infra_role(di, tenant_id) and di not in ips:
            ips.append(di)
        p = _port_int(r.get("dst_port"))
        if p and p not in ports:
            ports.append(p)
    users = list(dict.fromkeys(_clean_text(r.get("user_key") or r.get("user_name")) for r in evs))
    return ScoutLead(
        lead_id=f"C2-{host_key.key_of(src_host)}",
        pattern=PATTERN_C2,
        title=f"Post-inbound outbound lateral/external activity from `{src_host}`",
        summary=(
            f"Targeted host `{src_host}` initiated {len(evs)} outbound connection(s) "
            f"on port(s) {sorted(ports) or ['n/a']} toward {', '.join(ips or hosts[1:] or ['peers'])}."
        ),
        confidence=0.86,
        priority=1,
        event_ids=eids,
        hosts=hosts,
        users=[u for u in users if u and not _is_system_account(u)],
        ips=ips,
        evidence_rows=evs[:10],
        contrastive_note=f"Outbound pivot after compromise/inbound on {src_host}: ports={sorted(ports)}",
    )


def _detect_c3_rare_buckets(
    rows: List[Dict[str, Any]],
    query_str: str,
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Tuple[List[ScoutLead], Dict[str, Any]]:
    if not rows:
        return [], {}
    prof = row_profile.profile(rows, query=query_str)
    if len(rows) < 5:
        return [], prof
    candidate_cols: List[str] = list(_CONTRASTIVE_FIELDS)
    rarest = prof.get("rarest") if isinstance(prof.get("rarest"), dict) else {}
    rarest_col = str(rarest.get("field") or "")
    if rarest_col and rarest_col not in candidate_cols and rarest_col not in ("event_id", "time", "ingest_ts"):
        candidate_cols.insert(0, rarest_col)

    leads: List[ScoutLead] = []
    for col in candidate_cols:
        lead = _rare_bucket_for_column(rows, col, prof, tenant_id, suppressed)
        if lead is not None:
            leads.append(lead)
        if len(leads) >= 3:
            break
    return leads, prof


def _rare_bucket_for_column(
    rows: List[Dict[str, Any]],
    col: str,
    prof: Dict[str, Any],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Optional[ScoutLead]:
    vals = [_clean_text(r.get(col)) for r in rows]
    non_empty = [v for v in vals if v and not (col == "http_status" and v == "0")]
    total_non_empty = len(non_empty)
    if total_non_empty < 5:
        return None
    counts = Counter(non_empty)
    if len(counts) < 2:
        return None
    dom_val, dom_cnt = counts.most_common(1)[0]
    if dom_cnt < 3:
        return None
    rare_items = [
        (val, cnt)
        for val, cnt in counts.items()
        if 1 <= cnt <= 2 and (dom_cnt >= 3 * cnt or (total_non_empty - cnt) >= 4 * cnt)
    ]
    if not rare_items:
        return None
    rare_val, rare_cnt = min(rare_items, key=lambda kv: (0 if (col == "http_status" and kv[0].startswith("2")) else 1, kv[1], kv[0]))
    matched = [r for r in rows if _clean_text(r.get(col)) == rare_val]
    eids = list(dict.fromkeys(str(r.get("event_id") or "").strip() for r in matched if str(r.get("event_id") or "").strip()))
    if not eids:
        return None
    hosts = [h for h in dict.fromkeys(_row_host(r, tenant_id, suppressed) for r in matched) if h]
    users = [u for u in dict.fromkeys(_clean_text(r.get("user_key") or r.get("user_name")) for r in matched) if u and not _is_system_account(u)]
    ips = [i for i in dict.fromkeys(_is_valid_ip(r.get("src_ip") or r.get("dst_ip")) for r in matched) if i and not _infra_role(i, tenant_id)]
    return ScoutLead(
        lead_id=f"C3-{col}-{rare_val[:32]}",
        pattern=PATTERN_C3,
        title=f"Rare `{col}={rare_val}` ({rare_cnt}x) contrasting with dominant `{dom_val}` ({dom_cnt}x)",
        summary=(
            f"Row profile ({prof.get('verdict', 'MIXED')}) surfaced rare bucket `{col}={rare_val}` "
            f"({rare_cnt} row(s)) against {dom_cnt} dominant `{dom_val}` row(s)."
        ),
        confidence=0.82,
        priority=2,
        event_ids=eids,
        hosts=hosts,
        users=users,
        ips=ips,
        evidence_rows=matched[:5],
        contrastive_note=f"{col}: `{rare_val}` x{rare_cnt} vs dominant `{dom_val}` x{dom_cnt}",
    )


def _detect_h1_prior_external_contact(
    hist_rows: List[Dict[str, Any]],
    alert: Dict[str, Any],
    pivots: Dict[str, List[str]],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> List[ScoutLead]:
    ext_set = {ip for ip in pivots["ext_ips"] if ip}
    if not ext_set:
        return []
    ev_lo = _alert_onset(alert)
    grouped: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for row in hist_rows:
        t_row = _row_time(row)
        if ev_lo is not None and t_row is not None and t_row >= ev_lo:
            continue
        matched_ip = _matched_external_ip(row, ext_set)
        if not matched_ip:
            continue
        host_prev = _row_host(row, tenant_id, suppressed)
        user_val = _clean_text(row.get("user_key") or row.get("user_name") or row.get("actor_user"))
        if _is_system_account(user_val):
            user_val = ""
        if not host_prev and not user_val:
            continue
        grouped.setdefault((matched_ip, host_prev, user_val.lower()), []).append(row)
    return [
        lead
        for (ext_ip, host_prev, user_val), evs in grouped.items()
        for lead in [_build_h1_lead(ext_ip, host_prev, user_val, evs)]
        if lead is not None
    ]


def _matched_external_ip(row: Dict[str, Any], ext_set: set[str]) -> str:
    for col in ("dst_ip", "src_ip"):
        ip_val = _is_valid_ip(row.get(col))
        if ip_val and ip_val in ext_set:
            return ip_val
    obs = row.get("obs_ip")
    tokens = obs if isinstance(obs, (list, tuple)) else str(obs or "").split()
    for tok in tokens:
        ip_val = _is_valid_ip(tok)
        if ip_val and ip_val in ext_set:
            return ip_val
    return ""


def _build_h1_lead(
    ext_ip: str,
    host_prev: str,
    user_val: str,
    evs: List[Dict[str, Any]],
) -> Optional[ScoutLead]:
    eids = list(dict.fromkeys(str(r.get("event_id") or "").strip() for r in evs if str(r.get("event_id") or "").strip()))
    if not eids:
        return None
    earliest = min((_row_time_str(r) for r in evs if _row_time_str(r)), default="prior window")
    raw_user = next((_clean_text(r.get("user_key") or r.get("user_name") or r.get("actor_user")) for r in evs if _clean_text(r.get("user_key") or r.get("user_name") or r.get("actor_user"))), user_val)
    return ScoutLead(
        lead_id=f"H1-{ext_ip}-{host_key.key_of(host_prev) or user_val}",
        pattern=PATTERN_H1,
        title=f"Prior contact with attacker IP `{ext_ip}` from `{host_prev or raw_user}` at {earliest}",
        summary=(
            f"External IP `{ext_ip}` currently attacking the estate had {len(evs)} prior connection/activity "
            f"record(s) with internal host `{host_prev or 'unknown'}` / user `{raw_user or 'unknown'}` starting {earliest}."
        ),
        confidence=0.88,
        priority=1,
        event_ids=eids,
        hosts=[host_prev] if host_prev else [],
        users=[raw_user] if (raw_user and not _is_system_account(raw_user)) else [],
        ips=[ext_ip],
        evidence_rows=evs[:10],
        contrastive_note=f"Historical 30-90d contact between {ext_ip} and {host_prev or raw_user} at {earliest}",
    )


def _detect_h2_cross_host_sighting(
    hist_rows: List[Dict[str, Any]],
    alert: Dict[str, Any],
    pivots: Dict[str, List[str]],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> List[ScoutLead]:
    alert_hosts = _collect_pivots(alert, (), tenant_id)["hosts"]
    alert_host_keys = {host_key.key_of(h) for h in alert_hosts if host_key.key_of(h)}
    ev_lo = _alert_onset(alert)
    target_hashes = {h.lower() for h in pivots["hashes"]}
    target_paths = {p.lower() for p in pivots["paths"]}
    target_users = {u.lower() for u in pivots["users"]}
    grouped: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}

    for row in hist_rows:
        host_other = _row_host(row, tenant_id, suppressed)
        hk = host_key.key_of(host_other)
        if not hk or hk in alert_host_keys:
            continue
        t_row = _row_time(row)
        if ev_lo is not None and t_row is not None and t_row > ev_lo:
            continue
        match = _matching_h2_artifact(row, target_hashes, target_paths, target_users)
        if match is None:
            continue
        grouped.setdefault((match[0], match[1], host_other), []).append(row)
    return [
        lead
        for (art_kind, art_val, host_other), evs in grouped.items()
        for lead in [_build_h2_lead(art_kind, art_val, host_other, evs)]
        if lead is not None
    ]


def _matching_h2_artifact(
    row: Dict[str, Any],
    target_hashes: set[str],
    target_paths: set[str],
    target_users: set[str],
) -> Optional[Tuple[str, str]]:
    for col in ("file_hash", "process_hash"):
        hv = _clean_text(row.get(col)).lower()
        if hv and hv in target_hashes:
            return "hash", _clean_text(row.get(col))
    for col in ("file_path", "url_path"):
        pv = _clean_text(row.get(col)).lower()
        if pv and pv in target_paths:
            return "path", _clean_text(row.get(col))
    for col in ("user_key", "user_name", "actor_user"):
        uv = _clean_text(row.get(col)).lower()
        if uv and uv in target_users and not _is_system_account(uv):
            return "user", _clean_text(row.get(col))
    return None


def _build_h2_lead(art_kind: str, art_val: str, host_other: str, evs: List[Dict[str, Any]]) -> Optional[ScoutLead]:
    eids = list(dict.fromkeys(str(r.get("event_id") or "").strip() for r in evs if str(r.get("event_id") or "").strip()))
    if not eids:
        return None
    earliest = min((_row_time_str(r) for r in evs if _row_time_str(r)), default="earlier window")
    users = [u for u in dict.fromkeys(_clean_text(r.get("user_key") or r.get("user_name")) for r in evs) if u and not _is_system_account(u)]
    return ScoutLead(
        lead_id=f"H2-{art_kind}-{host_key.key_of(host_other)}",
        pattern=PATTERN_H2,
        title=f"Earlier {art_kind} sighting `{art_val}` on other host `{host_other}` at {earliest}",
        summary=(
            f"Matching {art_kind} `{art_val}` appeared earlier on tenant host `{host_other}` "
            f"({len(evs)} row(s), earliest {earliest})."
        ),
        confidence=0.84,
        priority=2,
        event_ids=eids,
        hosts=[host_other],
        users=users,
        ips=[i for i in dict.fromkeys(_is_valid_ip(r.get("src_ip")) for r in evs) if i],
        evidence_rows=evs[:10],
        contrastive_note=f"Cross-host early sighting of {art_kind}={art_val} on {host_other} at {earliest}",
    )


def _index_row_entities(
    r: Dict[str, Any],
    host_keys: set[str],
    hosts_lower: set[str],
    users_lower: set[str],
    ips: set[str],
) -> None:
    for col in ("hostname", "fqdn", "src_hostname", "dst_hostname"):
        hv = _clean_text(r.get(col))
        if not hv:
            continue
        hosts_lower.add(hv.lower())
        hk = host_key.key_of(hv)
        if hk:
            host_keys.add(hk)
    for col in ("user_key", "user_name", "actor_user", "target_user"):
        uv = _clean_text(r.get(col))
        if uv:
            users_lower.add(uv.lower())
    for col in ("src_ip", "dst_ip", "device_ip"):
        iv = _is_valid_ip(r.get(col))
        if iv:
            ips.add(iv)
    obs = r.get("obs_ip")
    for tok in (obs if isinstance(obs, (list, tuple)) else str(obs or "").split()):
        iv = _is_valid_ip(tok)
        if iv:
            ips.add(iv)


def _grounding_index(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    rows_by_eid: Dict[str, Dict[str, Any]] = {}
    host_keys: set[str] = set()
    hosts_lower: set[str] = set()
    users_lower: set[str] = set()
    ips: set[str] = set()
    for r in rows:
        eid = str(r.get("event_id") or "").strip()
        if eid:
            rows_by_eid[eid] = r
        _index_row_entities(r, host_keys, hosts_lower, users_lower, ips)
    return {
        "rows_by_eid": rows_by_eid,
        "host_keys": host_keys,
        "hosts_lower": hosts_lower,
        "users_lower": users_lower,
        "ips": ips,
    }


def _verify_single_lead(
    lead: ScoutLead,
    ground: Dict[str, Any],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Tuple[Optional[ScoutLead], Optional[ScoutRejectedLead]]:
    rows_by_eid = ground["rows_by_eid"]
    eids = list(dict.fromkeys(str(eid).strip() for eid in lead.event_ids if str(eid).strip()))
    if not eids:
        return None, ScoutRejectedLead(lead_id=lead.lead_id, pattern=lead.pattern, reason="missing_event_id")
    missing_eids = [eid for eid in eids if eid not in rows_by_eid]
    if missing_eids:
        return None, ScoutRejectedLead(
            lead_id=lead.lead_id,
            pattern=lead.pattern,
            reason="ungrounded_event_id",
            missing_event_ids=missing_eids,
        )
    ev_rows = [rows_by_eid[eid] for eid in eids]
    cited_ground = _grounding_index(ev_rows)
    missing_ents = _find_ungrounded_entities(lead, cited_ground)
    if missing_ents:
        return None, ScoutRejectedLead(
            lead_id=lead.lead_id,
            pattern=lead.pattern,
            reason="ungrounded_entity",
            missing_entities=missing_ents,
        )
    kept_hosts, kept_ips, infra_dropped = _filter_lead_infra(lead, rows_by_eid, eids, tenant_id, suppressed)
    if not kept_hosts and not lead.users and not kept_ips:
        return None, ScoutRejectedLead(
            lead_id=lead.lead_id,
            pattern=lead.pattern,
            reason="infrastructure_only",
            suppressed_infra=infra_dropped,
        )
    verified = lead.model_copy(
        update={
            "event_ids": eids,
            "hosts": kept_hosts,
            "ips": kept_ips,
            "evidence_rows": ev_rows,
            "verified": True,
        }
    )
    return verified, None


def _find_ungrounded_entities(lead: ScoutLead, ground: Dict[str, Any]) -> List[str]:
    missing: List[str] = []
    for h in lead.hosts:
        hc = _clean_text(h)
        if not hc:
            continue
        hk = host_key.key_of(hc)
        if hc.lower() not in ground["hosts_lower"] and hk not in ground["host_keys"]:
            missing.append(f"host:{hc}")
    for u in lead.users:
        uc = _clean_text(u)
        if uc and uc.lower() not in ground["users_lower"]:
            missing.append(f"user:{uc}")
    for ip_raw in lead.ips:
        ic = _is_valid_ip(ip_raw) or _clean_text(ip_raw)
        if ic and ic not in ground["ips"]:
            missing.append(f"ip:{ic}")
    return missing


def _filter_lead_infra(
    lead: ScoutLead,
    rows_by_eid: Dict[str, Dict[str, Any]],
    eids: List[str],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Tuple[List[str], List[str], List[str]]:
    sensor_hosts = set()
    for eid in eids:
        asset = source_systems.affected_asset(rows_by_eid[eid])
        if asset.get("sensor") and not asset.get("host"):
            sensor_hosts.add(host_key.key_of(asset["sensor"]))
    kept_hosts: List[str] = []
    dropped: List[str] = []
    for h in lead.hosts:
        role = _infra_role(h, tenant_id)
        if not role and host_key.key_of(h) in sensor_hosts:
            role = "sensor"
        if role:
            suppressed.setdefault(h, role)
            dropped.append(h)
        elif h not in kept_hosts:
            kept_hosts.append(h)
    kept_ips: List[str] = []
    for ip_val in lead.ips:
        role = _infra_role(ip_val, tenant_id)
        if role:
            suppressed.setdefault(ip_val, role)
            dropped.append(ip_val)
        elif ip_val not in kept_ips:
            kept_ips.append(ip_val)
    return kept_hosts, kept_ips, dropped


def _resolve_route_chat() -> Optional[Callable[..., Any]]:
    if route_chat is not None:
        return route_chat
    try:
        from agents import llm_router
        return llm_router.route_chat
    except Exception as exc:  # noqa: BLE001 — offline host may lack model whitelist
        log.info("[tora-scout] llm_router unavailable (%r) — continuing deterministic", exc)
        return None


def _llm_rank_leads(
    alert: Dict[str, Any],
    candidates: List[ScoutLead],
    retrieved_rows: List[Dict[str, Any]],
    row_profiles: Dict[str, Any],
    wall_budget_s: float = SCOUT_WALL_S,
) -> Tuple[Optional[ScoutDecision], str, str]:
    caller = _resolve_route_chat()
    if caller is None:
        return None, "none", "llm_router unavailable"
    samples = [
        {k: r[k] for k in _SCOUT_SELECT_COLS if k in r and r[k] not in (None, "", [])}
        for r in retrieved_rows[:60]
    ]
    user = Prompt(
        {
            "alert": {k: alert.get(k) for k in ("rule_id", "alert_type", "hostname", "src_ip", "dst_ip", "user_key", "user_name", "time") if alert.get(k)},
            "candidate_leads": [c.model_dump(exclude={"evidence_rows"}) for c in candidates],
            "row_profiles": row_profiles,
            "retrieved_rows": samples,
        },
        label="tora/scout",
        keep=("alert", "candidate_leads"),
        shed=("retrieved_rows", "row_profiles"),
        where={"retrieved_rows": "ClickHouse lake rows"},
    )
    try:
        raw, endpoint = caller(
            SYSTEM_SCOUT,
            user,
            want_json=True,
            think=False,
            wall_budget_s=float(wall_budget_s),
        )
    except Exception as exc:  # noqa: BLE001 — deterministic verified leads survive LLM outage
        log.warning("[tora-scout] LLM ranking skipped (%r)", exc)
        return None, "none", repr(exc)
    obj, detail = llm_json.extract_json_or(raw, {}, endpoint=str(endpoint), what="tora:scout", log=log)
    if detail:
        return None, str(endpoint), detail
    try:
        decision = ScoutDecision.model_validate(obj)
        return decision, str(endpoint), ""
    except Exception as exc:  # noqa: BLE001 — malformed LLM schema falls back fail-closed
        log.warning("[tora-scout] LLM decision validation failed: %r", exc)
        return None, str(endpoint), repr(exc)


def _merge_verified_leads(
    deterministic: List[ScoutLead],
    decision: Optional[ScoutDecision],
    ground: Dict[str, Any],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> Tuple[List[ScoutLead], List[ScoutRejectedLead]]:
    verified: List[ScoutLead] = []
    rejected: List[ScoutRejectedLead] = []
    by_id: Dict[str, ScoutLead] = {}

    for cand in deterministic:
        ok, bad = _verify_single_lead(cand, ground, tenant_id, suppressed)
        if ok is not None:
            by_id[ok.lead_id] = ok
            verified.append(ok)
        elif bad is not None:
            rejected.append(bad)

    if decision is None:
        return verified, rejected

    for item in decision.ranked_leads:
        ok, bad = _verify_single_lead(item, ground, tenant_id, suppressed)
        if bad is not None:
            rejected.append(bad)
            continue
        if ok is None:
            continue
        if ok.lead_id in by_id:
            existing = by_id[ok.lead_id]
            by_id[ok.lead_id] = existing.model_copy(
                update={"priority": ok.priority, "confidence": ok.confidence, "contrastive_note": ok.contrastive_note or existing.contrastive_note, "source": "llm_ranked"}
            )
        else:
            novel = ok.model_copy(update={"source": "llm_proposed"})
            by_id[novel.lead_id] = novel
    final = sorted(by_id.values(), key=lambda x: (x.priority, -x.confidence, x.lead_id))
    return final, rejected


def _build_expanded_entities(
    leads: Sequence[ScoutLead],
    alert: Dict[str, Any],
    tenant_id: str,
    suppressed: Dict[str, str],
) -> List[ExpandedEntity]:
    alert_hosts = {host_key.key_of(h) for h in _collect_pivots(alert, (), tenant_id)["hosts"] if host_key.key_of(h)}
    seen: set[Tuple[str, str]] = set()
    expanded: List[ExpandedEntity] = []
    for lead in leads:
        if not lead.verified or not lead.event_ids:
            continue
        _collect_lead_entities(lead, alert_hosts, tenant_id, suppressed, seen, expanded)
    return expanded


def _collect_lead_entities(
    lead: ScoutLead,
    alert_hosts: set[str],
    tenant_id: str,
    suppressed: Dict[str, str],
    seen: set[Tuple[str, str]],
    expanded: List[ExpandedEntity],
) -> None:
    src = f"tora_scout.{lead.pattern}"
    for h in lead.hosts:
        hk = host_key.key_of(h)
        if not hk or _infra_role(h, tenant_id):
            continue
        key = ("host", hk)
        if key not in seen and (hk not in alert_hosts or lead.pattern in (PATTERN_C1, PATTERN_H1, PATTERN_H2)):
            seen.add(key)
            expanded.append(ExpandedEntity(kind="host", value=h, source=src, reason=lead.title, event_ids=list(lead.event_ids)))
    for u in lead.users:
        if not u or _is_system_account(u):
            continue
        key = ("user", u.lower())
        if key not in seen:
            seen.add(key)
            expanded.append(ExpandedEntity(kind="user", value=u, source=src, reason=lead.title, event_ids=list(lead.event_ids)))
    for ip_val in lead.ips:
        canon = _is_valid_ip(ip_val)
        if not canon or _infra_role(canon, tenant_id):
            continue
        key = ("ip", canon)
        if key not in seen:
            seen.add(key)
            expanded.append(ExpandedEntity(kind="ip", value=canon, source=src, reason=lead.title, event_ids=list(lead.event_ids)))


def run_contrastive_scout(
    alert: Dict[str, Any],
    findings: Sequence[Any] = (),
    *,
    tenant_id: str = "",
    query_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    use_llm: bool = True,
    max_wall_s: float = SCOUT_WALL_S,
) -> ScoutResult:
    """Run bounded ClickHouse contrastive scout + lookback and verify all leads fail-closed."""
    t0 = time.monotonic()
    alert_dict = alert if isinstance(alert, dict) else {}
    resolved_tenant = str(tenant_id or alert_dict.get("tenant_id") or "").strip()
    if not tenants.valid(resolved_tenant):
        return ScoutResult(
            tenant_id=resolved_tenant,
            queries_run=[{"name": "tenant_gate", "error": f"invalid tenant_id {resolved_tenant!r}", "rows_returned": 0}],
            latency_ms=int((time.monotonic() - t0) * 1000),
        )
    queries = build_scout_queries(alert_dict, findings or (), tenant_id=resolved_tenant)
    nb_rows: List[Dict[str, Any]] = []
    hist_rows: List[Dict[str, Any]] = []
    queries_run: List[Dict[str, Any]] = []
    contrastive_sql = ""
    for q in queries:
        rows_got, q_meta = _execute_scout_query(q, resolved_tenant, query_fn)
        queries_run.append(q_meta)
        if q["name"].startswith("historical_"):
            hist_rows.extend(rows_got)
        else:
            nb_rows.extend(rows_got)
        if q["name"] == "neighbourhood_contrastive":
            contrastive_sql = q["sql"]

    all_rows = _dedupe_rows([*nb_rows, *hist_rows])
    suppressed: Dict[str, str] = {}
    pivots = _collect_pivots(alert_dict, findings or (), resolved_tenant)
    c3_leads, prof = _detect_c3_rare_buckets(nb_rows, contrastive_sql, resolved_tenant, suppressed)
    candidates = [
        *_detect_c1_fail_then_success(nb_rows, alert_dict, resolved_tenant, suppressed),
        *_detect_c2_outbound_lateral(nb_rows, alert_dict, pivots, resolved_tenant, suppressed),
        *c3_leads,
        *_detect_h1_prior_external_contact(hist_rows or all_rows, alert_dict, pivots, resolved_tenant, suppressed),
        *_detect_h2_cross_host_sighting(hist_rows or all_rows, alert_dict, pivots, resolved_tenant, suppressed),
    ]
    profiles = {"neighbourhood": prof} if prof else {}
    ground = _grounding_index(all_rows)
    decision, endpoint, llm_err = (None, "none", "")
    rem_wall = float(max_wall_s) - (time.monotonic() - t0)
    if use_llm and (all_rows or candidates):
        if rem_wall >= 2.0:
            decision, endpoint, llm_err = _llm_rank_leads(alert_dict, candidates, all_rows, profiles, wall_budget_s=rem_wall)
        else:
            llm_err = "scout wall budget spent in queries"
    leads, rejected = _merge_verified_leads(candidates, decision, ground, resolved_tenant, suppressed)
    expanded = _build_expanded_entities(leads, alert_dict, resolved_tenant, suppressed)
    latency_ms = int((time.monotonic() - t0) * 1000)
    _emit_scout_ledger(resolved_tenant, queries_run, leads, rejected, expanded, suppressed, latency_ms)
    return ScoutResult(
        tenant_id=resolved_tenant,
        queries_run=queries_run,
        leads=leads,
        rejected_leads=rejected,
        expanded_entities=expanded,
        suppressed_infrastructure=[{"value": k, "role": v} for k, v in sorted(suppressed.items())],
        row_profiles=profiles,
        llm_used=decision is not None,
        llm_endpoint=endpoint,
        llm_error=llm_err,
        latency_ms=latency_ms,
    )


def _execute_scout_query(
    q: Dict[str, Any],
    tenant_id: str,
    query_fn: Optional[Callable[..., Dict[str, Any]]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    try:
        res = _call_query_fn(query_fn, q["sql"], tenant_id, q["limit"], q.get("before") or "", q["name"])
    except Exception as exc:  # noqa: BLE001 — fail-closed query fault tracking
        return [], {"name": q["name"], "sql": q["sql"], "rows_returned": 0, "error": repr(exc)}
    if not isinstance(res, dict) or res.get("error"):
        err = (res or {}).get("error") if isinstance(res, dict) else f"invalid response {type(res).__name__}"
        return [], {"name": q["name"], "sql": q["sql"], "rows_returned": 0, "error": str(err)}
    rows = row_profile.rows_as_dicts(res.get("rows") or [], res.get("columns"))
    return rows, {"name": q["name"], "sql": q["sql"], "rows_returned": len(rows)}


def _dedupe_rows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for idx, r in enumerate(rows):
        eid = str(r.get("event_id") or "").strip()
        key = f"eid:{eid}" if eid else f"idx:{idx}"
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def _emit_scout_ledger(
    tenant_id: str,
    queries_run: List[Dict[str, Any]],
    leads: List[ScoutLead],
    rejected: List[ScoutRejectedLead],
    expanded: List[ExpandedEntity],
    suppressed: Dict[str, str],
    latency_ms: int,
) -> None:
    if not ledger.context().get("ledger_run"):
        return
    ledger.step(
        ledger.STEP_TORA_SCOUT,
        f"scout {tenant_id}: {len(leads)} verified lead(s), {len(rejected)} rejected, {len(expanded)} expanded target(s)",
        scout_leads=len(leads),
        scout_rejected=len(rejected),
        scout_expanded=len(expanded),
        scout_queries=len(queries_run),
        scout_suppressed=len(suppressed),
        latency_ms=latency_ms,
    )


def expand_entity_table(table: Sequence[Dict[str, Any]], scout: ScoutResult) -> List[Dict[str, Any]]:
    """Safely add verified expanded hosts/users/IPs into an entity table copy without duplicates."""
    out = [dict(e) for e in (table or ()) if isinstance(e, dict)]
    if not isinstance(scout, ScoutResult) or not scout.leads:
        return out
    verified_ids = {lead.lead_id: lead for lead in scout.leads if lead.verified and lead.event_ids}
    if not verified_ids:
        return out
    tenant = str(scout.tenant_id or "")
    by_source: Dict[Tuple[str, str], List[str]] = {}
    for item in scout.expanded_entities:
        if _infra_role(item.value, tenant):
            continue
        by_source.setdefault((item.kind, item.source), []).append(item.value)
    for (kind, source), vals in by_source.items():
        cap = len(out) + len(vals) + 16
        entity_table.extend(out, kind, vals, source, tenant=tenant, limit=cap)
    seen = [r for lead in verified_ids.values() if lead.pattern == PATTERN_H2 for r in lead.evidence_rows]
    case_rows.tie(out, {"rows": seen}, "", {}, tenant)
    return out


__all__ = [
    "PATTERN_C1",
    "PATTERN_C2",
    "PATTERN_C3",
    "PATTERN_H1",
    "PATTERN_H2",
    "SCOUT_PATTERNS",
    "LATERAL_ADMIN_PORTS",
    "ExpandedEntity",
    "ScoutLead",
    "ScoutDecision",
    "ScoutRejectedLead",
    "ScoutResult",
    "build_scout_queries",
    "run_contrastive_scout",
    "expand_entity_table",
]
