"""A hunt finding as an ALERT on `soc-hunt-alerts`, which the bridge turns into a case.

The bridge owns everything after the alert, as it does for every other pillar: the case and its
title, dedup and the fold into a campaign, playbook tasks, artifacts and the Kira dispatch. Opening
the case here was a second path beside it that none of those reached. What only the hunt engine
knows stays here: the alert's shape, the rendered hunt body the case shows, and the finding dedup
that keeps a rolling-window re-scan from emitting the same finding again."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from jinja2 import Template

from agents import entity_scope, iris_enrich
from _common import cache
from _common.secret_env import declared
from hunt_engine.sqlguard import outer_group_by

log = logging.getLogger("aletheia.hunt.emit")

KAFKA = os.getenv("KAFKA_BROKERS", "redpanda.aletheia.svc.cluster.local:9092")
HUNT_ALERT_TOPIC = os.getenv("HUNT_ALERT_TOPIC", "soc-hunt-alerts")
DELIVERY_TIMEOUT_S = int(os.getenv("HUNT_DELIVERY_TIMEOUT_S", "30"))

_HUNTS_DIR = Path(os.getenv("HUNTS_DIR", "/etc/aletheia/hunts"))
_BODY_TEMPLATE_DEFAULT = _HUNTS_DIR / "_default-body.md.j2"


def _no_none(v):
    return "n/a" if v is None else v


def _render_body(hunt: dict, finding: dict, rendered_sql: str) -> str:
    match = json.dumps(finding, indent=2, ensure_ascii=False)
    path = _HUNTS_DIR / hunt.get("iris", {}).get("body_template", _BODY_TEMPLATE_DEFAULT)
    if not path.is_file():
        log.warning("[emit] hunt=%s: body template %s missing — the case gets the bare finding, "
                    "without hypothesis, MITRE or query", hunt.get("name"), path)
        return f"```json\n{match}\n```"
    return Template(path.read_text(), finalize=_no_none).render(
        hunt=hunt, finding=finding, match=match, rendered_sql=rendered_sql)


def _render_title(hunt: dict, finding: dict) -> str:
    tmpl = hunt.get("iris", {}).get("case_title", "Hunt finding — {{ hunt.name }}")
    return Template(tmpl, finalize=_no_none).render(**finding, hunt=hunt)


_FURTHER_ENTITY_ALIASES: dict[str, tuple[str, ...]] = {
    "src_ip":    ("ip_a", "ip_b"),
    "user_name": ("target_user", "target"),
    "dns_query": ("base_domain",),
}
_COMMAND_COLUMNS = ("cmd_line", "command", "example_command")
_ACTION_COLUMNS = ("commands", "last_cmd_line", "typed_command", "written_value", "subscription", "evidence", "requests",
                   "paths", "activity_seen", "tools", "lolbins", "binaries", "rmm_tools", "images", "pod_images",
                   "template_images", "processes", "services", "shares", "apis", "kinds", "rules", "triggered_rules")
_ENTITY_ALIASES: dict[str, tuple[str, ...]] = {
    "hostname":  ("hostname", "appliance"),
    "user_name": ("user_name", "actor", "agent", "added_by", "principal"),
    "user_key":  ("user_key",),
    "src_ip":    ("src_ip", "client_ip"),
    "src_uid":   ("src_uid", "client_uid"),
    "dst_ip":    ("dst_ip",),
}


def _finding_alert(hunt: dict, finding: dict, mode: str) -> dict[str, Any]:
    """The finding rendered in the ALERT shape the agent tier speaks — what crosses
    `soc-hunt-alerts`. `seed_playbook_tasks` classifies the playbook from `rule_id` + entities, and
    the bridge's reconcile sweep re-drives the case from this alert; without it they get
    `{tenant_id, rule_id}` parsed back out of the case NAME, and the case has no entity to pivot on."""
    alert: dict[str, Any] = {
        "tenant_id":        finding.get("tenant_id"),
        "rule_id":          hunt["name"],
        "alert_type":       hunt["name"],
        "rule_description": hunt.get("title", hunt["name"]),
        "severity_id":      finding.get("severity_id"),
        "source":           "hunt-engine",
        "hunt_name":        hunt["name"],
        "hunt_mode":        mode,
        "mitre_techniques": hunt.get("mitre_techniques", []),
        "time":             _dedup_ts(finding) or finding.get("found_at"),
        "time_is_discovery": not _dedup_ts(finding),
        "hunt_lookback_days": hunt.get("lookback_days"),
        "hunt_row_key":     _finding_entity(hunt, finding),
        "fired_on":         _fired_on(hunt, finding),
    }
    for canonical, names in _ENTITY_ALIASES.items():
        for n in names:
            v = finding.get(n)
            if isinstance(v, str) and v:
                alert[canonical] = v
                break
    if isinstance(basis := finding.get("user_key_basis"), str) and basis:
        alert["user_key_basis"] = basis
    further = [{canonical: v, "column": n}
               for canonical, names in _FURTHER_ENTITY_ALIASES.items() for n in names
               if isinstance(v := finding.get(n), str) and v and v != alert.get(canonical)]
    if further:
        alert["hunt_entities"] = further
    command = next((v for n in _COMMAND_COLUMNS if isinstance(v := finding.get(n), str) and v.strip()), None)
    if command is not None:
        alert["cmd_line"] = command
    alert["hunt_match"] = {k: v for k, v in finding.items()
                           if k not in ("tenant_id", "severity_id", *iris_enrich.PROVENANCE_KEYS)}
    if len(alert["hunt_match"].get("event_ids") or ()) > entity_scope.HUNT_EVENT_IDS:
        del alert["hunt_match"]["event_ids"]
    return alert


_DEDUP_TTL_MARGIN_S = 6 * 3600

FINDING_OUTCOMES = ("emitted", "deduped", "deduped_at_emit", "dry_run",
                    "rejected", "failed", "not_processed")


class NotDelivered(RuntimeError):
    """The broker did not acknowledge the alert. `rejected`: it answered, and the answer was no."""

    def __init__(self, why: str, rejected: bool = False):
        super().__init__(why)
        self.rejected = rejected


def failure_outcome(error: BaseException) -> str:
    """The outcome of a finding whose way to the topic RAISED: the broker said no, or something else did."""
    return "rejected" if getattr(error, "rejected", False) else "failed"


def _entity_parts(finding: dict) -> list:
    parts = []
    for canonical, names in _ENTITY_ALIASES.items():
        for n in names:
            v = finding.get(n)
            if isinstance(v, str) and v:
                parts.append(f"{canonical}={v}")
                break
    return parts


def _fired_on(hunt: dict, finding: dict) -> list:
    """What the row matched, each value whole, for the bridge and the agents (`agents/fired_on`): its commands as they are,
    and any other column of its action under the hunt's name, for a tool's name alone says less than a command. A list the
    query cut says how many values it left out (`distinct_<column>`). Empty when the row names no action: the hunt's name
    is none, and another rule's case on the same activity is corroborated by it."""
    own = [f"{hunt['name']}: {part}" for part in _row_parts(hunt, finding)]
    commands = []
    for column in _COMMAND_COLUMNS + _ACTION_COLUMNS:
        value = finding.get(column)
        for v in value if isinstance(value, (list, tuple)) else [value]:
            if not (isinstance(v, str) and v.strip()):
                continue
            ran = column in _COMMAND_COLUMNS or column == "commands"
            (commands if ran else own).append(v if ran else f"{hunt['name']}: {column}={v}")
        total = finding.get(f"distinct_{column}")
        if isinstance(value, (list, tuple)) and isinstance(total, int) and total > len(value):
            own.append(f"{hunt['name']}: {total - len(value)} more of its {column}, which the row does not list")
    return list(dict.fromkeys(commands + own))


def _finding_entity(hunt: dict, finding: dict) -> str:
    """What tells this finding from the hunt's others, as `k=v` parts in a fixed order: the entity
    columns `_finding_alert` lifts, then every other column the outer query GROUPS BY. Keyed on the
    entity alone, three WMI event ids on one host shared one watermark, and whichever row ClickHouse
    returned first decided how many of them ever reached a case. A query with no outer GROUP BY
    returns rows, so its other string columns are the identity. Empty for a whole-tenant aggregate."""
    return "|".join(_entity_parts(finding) + _row_parts(hunt, finding))


def _row_parts(hunt: dict, finding: dict) -> list:
    """The columns the hunt's row is told from its others by, less the entities."""
    entity_cols = {n for names in _ENTITY_ALIASES.values() for n in names}
    group = outer_group_by(hunt.get("sql", ""))
    if not group:
        group = [k for k, v in finding.items() if isinstance(v, str) and k not in _DEDUP_TS_KEYS
                 and k not in ("tenant_id", "hunt_name", "hunt_mode", "found_at")]
    return [f"{k}={finding[k]}" for k in group if k not in entity_cols and finding.get(k) not in (None, "")]


_DEDUP_TS_KEYS = ("last_seen", "first_seen", "promoted_at", "created_at",
                  "occurred_at", "event_time", "seen_at", "at")


def _dedup_ts(finding: dict) -> str:
    """The event-time boundary the dedup keys on: last_seen (else first_seen). NOT found_at — that is
    wall-clock, set fresh every run, and keying on it would defeat the dedup entirely. "" when the
    finding carries no event-time → never deduped (a hunt with no timeline is never suppressed)."""
    for k in _DEDUP_TS_KEYS:
        v = finding.get(k)
        if v:
            return str(v)
    return ""


def _hwm_key(hunt_name: str, tenant: str, entity: str, mode: str) -> str:
    return cache.cache_key("hunt:hwm", mode, hunt_name, tenant, entity)


def _seen_key(hunt_name: str, tenant: str, entity: str, ts: str, mode: str) -> str:
    return cache.cache_key("hunt:seen", mode, hunt_name, tenant, entity, ts)


def _reports_key(hunt_name: str, tenant: str, entity: str) -> str:
    return cache.cache_key("hunt:reports", hunt_name, tenant, entity)


_REPORTS_KEPT = 64


def _first_ts(finding: dict) -> str:
    """The event time a finding's row starts at: its `first_seen`, else its one event time (`_dedup_ts`)."""
    return str(finding.get("first_seen") or "") or _dedup_ts(finding)


def _event_ids(finding: dict) -> list:
    """The ids of the events a finding's row read (`event_ids`), each once, as text."""
    ids = finding.get("event_ids")
    return list(dict.fromkeys(str(i).strip() for i in ids if str(i or "").strip())) \
        if isinstance(ids, (list, tuple)) else []


def _read_again(finding: dict, report: dict) -> bool:
    """Whether a finding's row is the row `report` recorded (`_mark_reported`), read again — by its events, never
    by its time alone: the row lies inside the reported row's span, it names at least one event by the event's own
    name, and every event id it names is one the report named. So is a
    row whose id list is past the bound (`entity_scope.HUNT_EVENT_IDS`): the list then names a part of its events,
    and two reads of one large row name different parts. A row with an event the report did not name, or one that
    only falls between the reported first and last event, is not shown to be it either: a backfill that lands inside
    a reported span is other events, and it is emitted for the bridge to decide."""
    ts, first = _dedup_ts(finding), _first_ts(finding)
    lo, hi = str(report.get("lo") or ""), str(report.get("hi") or "")
    if not (ts and first and lo and hi and lo <= first <= ts <= hi):
        return False
    mine, theirs = _event_ids(finding), {str(i) for i in report.get("ids") or []}
    if not any(not i.isdigit() for i in mine) or len(mine) > entity_scope.HUNT_EVENT_IDS:
        return False
    return all(i in theirs for i in mine)


def _other_run_reported(hunt: dict, finding: dict, tenant: str, entity: str, mode: str) -> bool:
    """Whether the hunt's other run already reported this finding (the retro run may read a row
    its live run read, and one row is reported once): the same hunt, tenant and finding identity
    (`_finding_entity`), and the row read again (`_read_again`) against ANY report the other run made inside the
    lookback — every one is kept, not the newest alone, so a later report of the same identity does not make an
    earlier one's re-read new. Either order: the retro run defers to a live report, and the live run to a retro
    report of the same row."""
    got = cache.get_json(_reports_key(hunt["name"], tenant, entity))
    return any(isinstance(r, dict) and r.get("mode") != mode and _read_again(finding, r)
               for r in (got if isinstance(got, list) else []))


def is_duplicate(hunt: dict, finding: dict, mode: str = "live") -> bool:
    """True when this exact finding has ALREADY been emitted, so the run must not emit it again. A
    finding whose last_seen is newer than the watermark is NOT a duplicate — recurring activity is
    still emitted. No-op (False) without a cache backend.

    live and retro keep their own watermark and markers (mode is in the key): a backfill's finding ends before the
    live watermark of its entity and is still the retro run's to report. A finding the other run already reported
    — the same row read again, by its events (`_other_run_reported`) — is never a second alert, whichever run
    read it first."""
    ts = _dedup_ts(finding)
    if not ts:
        return False
    tenant = str(finding.get("tenant_id") or "unknown")
    entity = _finding_entity(hunt, finding)
    hwm = cache.get_json(_hwm_key(hunt["name"], tenant, entity, mode))
    if hwm is not None and ts <= str(hwm):
        return True
    base = "|".join(_entity_parts(finding))
    if base != entity:
        old = cache.get_json(_hwm_key(hunt["name"], tenant, base, mode))
        if old is not None and ts <= str(old):
            return True
    if cache.get_json(_seen_key(hunt["name"], tenant, entity, ts, mode)) is not None:
        return True
    return _other_run_reported(hunt, finding, tenant, entity, mode)


def _mark_reported(hunt: dict, finding: dict, mode: str) -> None:
    """Record that the broker acknowledged this finding's alert: raise the (hunt, tenant, entity)
    watermark (B, monotonic — never lowered) and set the per-finding marker (A); every report also records its
    row — its run, its first and last event and its event ids — for the other run to compare with
    (`_other_run_reported`). TTL spans the hunt's
    own lookback window so a re-scan inside it stays deduped. No-op without a cache backend."""
    ts = _dedup_ts(finding)
    if not ts:
        return
    tenant = str(finding.get("tenant_id") or "unknown")
    entity = _finding_entity(hunt, finding)
    ttl = min(int(hunt.get("lookback_days", 7) or 7), 365) * 86400 + _DEDUP_TTL_MARGIN_S
    hk = _hwm_key(hunt["name"], tenant, entity, mode)
    cur = cache.get_json(hk)
    if cur is None or ts > str(cur):
        cache.set_json(hk, ts, ttl_s=ttl)
    rk = _reports_key(hunt["name"], tenant, entity)
    row = {"mode": mode, "lo": _first_ts(finding), "hi": ts, "ids": _event_ids(finding)}
    had = cache.get_json(rk)
    kept = [r for r in (had if isinstance(had, list) else []) if isinstance(r, dict) and r != row]
    cache.set_json(rk, (kept + [row])[-_REPORTS_KEPT:], ttl_s=ttl)
    cache.set_json(_seen_key(hunt["name"], tenant, entity, ts, mode), 1, ttl_s=ttl)


_PRODUCER: list = []
_PRODUCER_LOCK = threading.Lock()


def _producer():
    with _PRODUCER_LOCK:
        if not _PRODUCER:
            from confluent_kafka import Producer
            _PRODUCER.append(Producer({
                "bootstrap.servers": KAFKA,
                "security.protocol": os.getenv("KAFKA_SECURITY_PROTOCOL", "SASL_SSL"),
                "sasl.mechanism": "SCRAM-SHA-256",
                "sasl.username": declared("KAFKA_USER"),
                "sasl.password": declared("KAFKA_PASSWORD"),
                "ssl.ca.location": os.getenv("KAFKA_CA", "/etc/ssl/aletheia-ca/ca.crt"),
                "acks": "all",
                "message.timeout.ms": DELIVERY_TIMEOUT_S * 1000,
            }))
        return _PRODUCER[0]


def _deliver(key: str, alert: dict) -> str:
    """Produce `alert` and wait for its delivery report; where it landed. Raises NotDelivered.

    `produce()` only queues. The report is the one evidence the alert reached the topic, and the
    finding is marked reported on it alone: marked earlier, an alert the broker never took would leave
    its finding deduped for the whole lookback, with no case anywhere."""
    got: dict = {}
    p = _producer()
    p.produce(HUNT_ALERT_TOPIC, key=key.encode(), value=json.dumps(alert, default=str).encode(),
              on_delivery=lambda err, msg: got.update(err=err, msg=msg))
    deadline = time.monotonic() + DELIVERY_TIMEOUT_S + 5
    while "err" not in got and time.monotonic() < deadline:
        p.poll(0.2)
    if "err" not in got:
        raise NotDelivered(f"no delivery report from {KAFKA} within {DELIVERY_TIMEOUT_S + 5}s")
    err = got["err"]
    if err is not None:
        raise NotDelivered(f"{HUNT_ALERT_TOPIC}: {err}", rejected=err.code() > 0)
    m = got["msg"]
    return f"{m.topic()}[{m.partition()}]@{m.offset()}"


def emit(hunt: dict, finding: dict, rendered_sql: str, mode: str = "live") -> str:
    """Put one finding on HUNT_ALERT_TOPIC; the FINDING_OUTCOMES entry it leaves the run through.

    A retro-hunt finding (mode='retro') is a HISTORICAL backfill detection, not a live incident: its
    `hunt_mode` makes the bridge title the case `[RETRO]`, so the analyst triages it as a look-back."""
    if not (declared("KAFKA_USER") and declared("KAFKA_PASSWORD")):
        log.warning("[emit] no Kafka identity (KAFKA_USER/KAFKA_PASSWORD unset) — hunt=%s tenant=%s "
                    "NOT emitted and not marked, so a pod that has one emits it",
                    hunt["name"], finding.get("tenant_id"))
        return "dry_run"
    if is_duplicate(hunt, finding, mode):
        log.info("[emit] hunt=%s tenant=%s dedup skip — already emitted (entity=%s last_seen=%s)",
                 hunt["name"], finding.get("tenant_id"), _finding_entity(hunt, finding), _dedup_ts(finding))
        return "deduped_at_emit"
    alert = _finding_alert(hunt, finding, mode)
    iris_enrich.lift_provenance(alert, [finding])
    alert["hunt_title"] = _render_title(hunt, finding)
    alert["hunt_body"] = _render_body(hunt, finding, rendered_sql)
    where = _deliver(hunt["name"], alert)
    _mark_reported(hunt, finding, mode)
    log.info("[emit] hunt=%s tenant=%s mode=%s → %s", hunt["name"], finding.get("tenant_id"), mode, where)
    return "emitted"
