"""Look back at the events behind a composite-score crossing.

A THREAT_SCORE_CROSSED alert carries the arithmetic (score, delta, contributor
weights) and the one event that crossed, but not the events the arithmetic ran
on, so a case built from it alone
says "72.0, severity_id=3 weight 6.0" and cannot answer what actually happened.
ThreatScoreJob keys state by (tenant, entity) and decays it on event time, so the
events that produced a crossing are recoverable: they are that entity's events in
the window ending at the alert. The crossing alert is dated by that event clock in
every time field it carries, so a crossing found in a backfill is looked back on in
the period it happened, not at the hour it was ingested.

A crossing's own events answer a second question. In tenant `sys` the platform is
watching itself, so the scored "entities" are its own node, loopback, service
accounts and Kubernetes' own controllers — ambient volume that reaches any
threshold given time. Scoring stays on (the record is kept), but a case is only
worth an analyst's attention when the events include a genuine attack shape:
privilege escalation, container breakout, or remote execution. Those events are
the scored entity's (`scored_events`), read whatever the case's table makes of
it: the platform's plumbing is never a case pivot, and it is exactly what this
gate exists to recognise.

The third question is what the case CANNOT establish (`insufficient`). Every path that opens a case —
the bridge's single case, its campaign umbrella, the hunt writer — asks it here, at creation, so the
planner and the analyst are told which gap they are working around instead of inferring it from what
is absent. It names a gap; it never fills one.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re

from _common.whole import omitted
from agents import (attack_chains, case_literals, entity_scope, entity_table, iris_enrich, playbooks,
                    source_systems)
from agents.tools import row_profile
from agents.incident_keys import person_key

log = logging.getLogger("aletheia.bridge.score_evidence")

_ENTITY_FIELD = {"host": "hostname", "user": "user_name",
                 "src_ip": "src_ip", "dst_ip": "dst_ip"}

LOOKBACK_MIN = int(os.getenv("SCORE_EVIDENCE_LOOKBACK_MIN", "120"))
MAX_EVENTS   = int(os.getenv("SCORE_EVIDENCE_MAX_EVENTS", "25"))
MAX_ENTITIES = int(os.getenv("SCORE_EVIDENCE_MAX_ENTITIES", "12"))

_ATTACK_VENDORS = {"falco", "tetragon"}
_ENTRY_RECORD = "Process entered an AI agent container from outside"

_ATTACK_RULE_PATTERNS = [
    re.compile(r"pods/(exec|attach|portforward)", re.I),
    re.compile(r"^(update|patch):pods/ephemeralcontainers$", re.I),
    re.compile(r"^[a-z]+:nodes/proxy$", re.I),
    re.compile(r"\b(create|update|patch):(cluster)?rolebindings?\b", re.I),
    re.compile(r"\b(create|update|patch):(cluster)?roles?\b", re.I),
    re.compile(r"^(get|list|watch):secrets$", re.I),
    re.compile(r"^create:serviceaccounts/token$", re.I),
    re.compile(r"^(create|update|patch|delete):(mutating|validating)webhookconfigurations$", re.I),
    re.compile(r"^(create|update|patch):certificatesigningrequests(/approval|/status)?$", re.I),
]
_WORKLOAD_WRITE = re.compile(
    r"^(create|update|patch):(pods|deployments|daemonsets|statefulsets|replicasets|jobs|cronjobs)$", re.I)
_HOST_PRIVILEGE = re.compile(r'"(privileged|hostPID|hostNetwork|hostIPC)"\s*:\s*true')
_IMPERSONATED = re.compile(r'"impersonatedUser"\s*:\s*\{')


def _raw_text(ev: dict) -> str:
    raw = ev.get("raw")
    return raw if isinstance(raw, str) else json.dumps(raw) if isinstance(raw, dict) else ""


def _k8s_shape(ev: dict, rid: str) -> str | None:
    """The Kubernetes audit behaviours read from the line itself, beyond its `rule_id`."""
    raw = _raw_text(ev)
    if ev.get("impersonatedUser") or _IMPERSONATED.search(raw):
        return f"k8s: {rid} (impersonated)"
    if _WORKLOAD_WRITE.match(rid) and _HOST_PRIVILEGE.search(raw):
        return f"k8s: {rid} (privileged or host namespace)"
    return None


def _is_attack_shaped(ev: dict) -> str | None:
    """Return a short reason if this event is attack-shaped, else None."""
    vendor = str((ev.get("aletheia") or {}).get("vendor")
                 or ev.get("vendor") or ev.get("device_vendor") or "").strip().lower()
    if vendor in _ATTACK_VENDORS and ev.get("rule_id") != _ENTRY_RECORD:
        return f"{vendor}: {ev.get('rule_id') or ev.get('rule_description') or 'runtime alert'}"
    rid = str(ev.get("rule_id") or "")
    for pat in _ATTACK_RULE_PATTERNS:
        if pat.search(rid):
            return f"k8s: {rid}"
    return _k8s_shape(ev, rid)


def attack_signals(events: list[dict]) -> list[str]:
    """Distinct attack-shaped reasons found among the contributing events."""
    seen: list[str] = []
    for ev in events:
        why = _is_attack_shaped(ev)
        if why and why not in seen:
            seen.append(why)
    return seen


def _flat(rec: dict) -> dict:
    """`rec` with `entity_kind`/`entity_value` also under the flat field, which is where the table
    reads an entity: a ThreatScore, UEBA or AD alert carries its subject only under the pair."""
    field = _ENTITY_FIELD.get(str(rec.get("entity_kind") or "").strip().lower())
    value = str(rec.get("entity_value") or "").strip()
    if field and value and not str(rec.get(field) or "").strip():
        return dict(rec, **{field: value})
    return rec


SET_ASIDE = "evidence_set_aside"


def _set_aside(alert: dict) -> list:
    return [a for a in (alert.get(SET_ASIDE) or []) if isinstance(a, dict)
            and a.get("role") in entity_table.NOT_A_TARGET]


def _named(alert: dict) -> list:
    """The entries of the case's entity table — `entity_table.build`, the table Kira plans over —
    that the alert or a campaign member names, each with its role.

    What a lookback pulled in is left out, because it is not what the case is about: the events on a
    resolver are every host that used it. The events still take part in the table's roles, so a host
    is judged a sensor or a target over the whole case exactly as Kira's table judges it, and so does
    what the lookback's search showed and set aside (SET_ASIDE)."""
    view = _flat(alert)
    members = alert.get("campaign_member_alerts")
    if isinstance(members, list):
        view = dict(view, campaign_member_alerts=[_flat(m) if isinstance(m, dict) else m
                                                  for m in members])
    aside = {(a.get("kind"), a.get("value")): a["role"] for a in _set_aside(alert)}
    return [e if e.get("role") in entity_table.NOT_A_TARGET
            else dict(e, role=aside.get((e.get("kind"), e.get("value")), e.get("role")))
            for e in entity_table.build(view)
            if re.fullmatch(r"(alert|member\[[^\]]*\])\.[a-z_]+", str(e.get("source") or ""))]


def _pivots(alert: dict) -> list:
    """What the lookback searches on and what the case can be investigated by: the named entries
    that are a query target. The ONE answer both give, so a case can never report that it names
    nothing to pivot on and that the lookback on its entities raised.

    One machine's account the case names no machine for is not one (`entity_table.machine_fault`): searched by its
    name alone it would attach every machine's account of that name as this case's events. The name a score
    crossed on is (`_summed_name`)."""
    return [e for e in _named(alert) if entity_table.is_target(e)
            or (e.get("role") not in entity_table.NOT_A_TARGET and _summed_name(alert, e))]


def _summed_name(alert: dict, entry: dict) -> bool:
    """Whether `entry` is the account name a score crossing was keyed on. ThreatScoreJob summed that name's events
    on every machine that wrote it, so they are what the crossing is and the lookback asks the name as the score
    keyed it (`scored_events` does the same): narrowed to one machine it would say the score rested on less than
    it did, and the case a summed event belongs to would no longer be found (`_score_place` in the bridge)."""
    if str(alert.get("alert_type") or "").strip().upper() != "THREAT_SCORE_CROSSED":
        return False
    scored = scored_entity(alert)
    return bool(scored) and scored[0] == "user_name" and str(entry.get("value") or "").lower() == scored[1].lower()


def _unsearched(alert: dict) -> str:
    """The accounts the case names that the lookback did not search because no machine is named for them
    (`entity_table.machine_fault`), each said so: a case that lists an account never reads "names no account".
    "" when there is none, and when the case's entities cannot be read: a status must never block a case."""
    try:
        asked = {(e["kind"], e["value"]) for e in _pivots(alert)}
        gone = [e for e in _named(alert) if e.get("role") not in entity_table.NOT_A_TARGET
                and (e["kind"], e["value"]) not in asked]
    except Exception as e:                       # noqa: BLE001 - a status must never block a case
        log.warning("[score-evidence] the case's entities could not be read (%r)", e)
        return ""
    return "; ".join(f"account `{e['value']}`: its machine is UNKNOWN, not searched" for e in gone[:5]) + (
        f"; and {len(gone) - 5} more account(s) not searched" if len(gone) > 5 else "")


def _window(alert: dict) -> tuple:
    """The bound for this alert's evidence, as datetimes: LOOKBACK_MIN before its earliest
    evidence, ending at its latest.

    The SPAN is `entity_scope.evidence_span` — the same pair the agents' own window is cut from.
    Only the MARGIN is this module's, because a composite score decays with a half-life and the ramp
    is what a crossing needs to show.

    This function used to name its own four time fields and read only strings, and it failed three
    ways at once. A campaign umbrella keeps its times on `campaign_member_alerts` and carries none
    of the four, so it reached the wall-clock fallback and searched a two-hour window thirty hours
    after the incident, returning nothing and reporting it as `none-found`; the planner then declared
    its input INSUFFICIENT and wrote every query from detection metadata alone. An alert timed in
    epoch fell through the same way. And an ISO time with a non-UTC offset was formatted with a
    literal `Z`, moving the window by the offset.

    An undatable alert still falls back to the clock: an unbounded lookback would read the whole
    table, and for a live alert with no producer time the clock is the only anchor there is.

    The end is the NEXT second. An alert's timestamp is recorded to the second while the events it
    fired on are recorded to the millisecond, so a bound rendered at second precision excludes
    everything later in its own second — which is exactly where the events that produced the latest
    detection sit. Measured on case #265: the campaign's newest event was 39 ms past the newest
    member alert and fell outside a window built to contain it.
    """
    lo, hi = entity_scope.evidence_span(alert)
    if lo is None:
        lo = hi = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    return lo - dt.timedelta(minutes=LOOKBACK_MIN), hi + dt.timedelta(seconds=1)


LOOKBACK_FAILED = "lookback-failed"
LOOKBACK_NOT_RUN = "lookback-not-run"
UNSETTLED = "evidence_unsettled"
GATE_UNAVAILABLE = "unavailable"


def status_for(alert: dict, events: list | None) -> str:
    """The one sentence a case carries about its own evidence lookback.

    Written out twice, identically, at the two creation paths — so a fourth outcome would have been
    two edits and the fourth outcome is the one that matters: `none-found` from a window the alert
    dated, and `none-found` from a window anchored on the wall clock because nothing dated it, are
    opposite facts that read as the same string. The first says the entity was quiet; the second
    says nobody knows, and the planner is entitled to be told which it is looking at.

    `None` is two facts for the same reason. A query that raised or was refused left logs UNREAD; an
    alert naming nothing the lookback searches on left nothing to read. The first is a tooling fault
    to fix and the second is the alert's shape, and a case flagged as a failed lookback for having no
    entity sends the reader to a query that never ran. `_pivots` is what `fetch_contributing_events`
    asks, over the same table once it has recorded what its search set aside, so asking it again
    here tells the two apart exactly.
    """
    if events is None:
        if alert.get(UNSETTLED):
            return (f"{LOOKBACK_FAILED} — the search ran, but its zero is UNKNOWN, not absence: "
                    f"{alert[UNSETTLED]}")
        try:
            unnamed = not _pivots(alert)
        except Exception as e:                   # noqa: BLE001 - a status must never block a case
            log.warning("[score-evidence] the case's entities could not be read (%r)", e)
            unnamed = False
        if unnamed:
            aside = _set_aside(alert)
            shown = ", ".join(f"`{a.get('value')}` is " + ("a sensor" if a["role"] == "sensor" else
                                                           "infrastructure")
                              for a in aside[:3]) + (f" and {len(aside) - 3} more"
                                                     if len(aside) > 3 else "")
            gate = (": the self-monitoring gate's own search on the scored entity FAILED, so it "
                    "was opened unexamined" if alert.get("self_monitor_gate") == GATE_UNAVAILABLE
                    else ": neither a quiet entity nor a failed query")
            gone = _unsearched(alert)
            return (f"{LOOKBACK_NOT_RUN} — " + (f"{gone}; the case names nothing else" if gone else
                                               "the case names no host, account, address, domain, file or hash")
                    + " that is a query target" + (f" (its own logs show {shown})" if shown else "")
                    + ", so no log was taken as its evidence" + gate)
        return LOOKBACK_FAILED
    if events:
        gone = _unsearched(alert)
        return f"{len(events)} contributing event(s)" + (f" — {gone}" if gone else "")
    lo, _hi = entity_scope.evidence_span(alert)
    if lo is None:
        return ("none-found — and the window was anchored on the CLOCK: no producer dated this "
                "alert, so the search covered the last few hours rather than the incident. An "
                "empty result here is not evidence the entity was quiet.")
    return "none-found"


_SCOPE = "hot"
_TS = "%Y-%m-%d %H:%M:%S"


def _statement(alert: dict, asks: list) -> str:
    """The lookback's lake statement: the events holding any `(columns, value)` of `asks`, each written by the one
    writer of an entity clause (`entity_scope.predicate`), in this alert's window, newest first; "" when no column
    can be asked for any of them. An ask's third member is the machine of one machine's account, which is then
    asked on that machine's rows only (`entity_scope.account_predicate`)."""
    pred = " OR ".join(dict.fromkeys(c for cols, v, *scope in asks
                                     if (c := entity_scope.account_predicate(cols, v, *scope))))
    if not pred:
        return ""
    lo, hi = _window(alert)
    return (f"SELECT * FROM {{events}} WHERE ({pred}) AND time BETWEEN '{lo.strftime(_TS)}' AND "
            f"'{hi.strftime(_TS)}' ORDER BY time DESC LIMIT {MAX_EVENTS}")


def _unsettled(tenant: str, lo: dt.datetime, since: dt.datetime) -> str:
    """Why a zero from the recent-events table is not "none found", or "" when it is (RS-12). The window must start
    inside the days the table keeps (`query_clickhouse.hot_covers`), and the table must already hold an event that
    arrived at or after `since`, the moment the alert reached the bridge: then it took every event that arrived
    before, the ones that raised the alert among them. An answer that cannot be read is a reason too."""
    from agents.tools.query_clickhouse import HOT_DAYS, hot_covers, query_clickhouse
    if not hot_covers(lo):
        return (f"the window starts {lo.strftime(_TS)}, before the {HOT_DAYS} days the recent-events table keeps, "
                f"so events of its first part may have left it")
    res = query_clickhouse.func(sql="SELECT max(ingest_ts) AS newest FROM {events}", tenant_id=tenant, limit=1,
                                scope=_SCOPE)
    if not isinstance(res, dict) or res.get("error"):
        why = res.get("error") if isinstance(res, dict) else type(res).__name__
        return f"whether the recent-events table had taken the alert's events could not be read ({why})"
    cols, rows = list(res.get("columns") or []), res.get("rows") or []
    newest = entity_scope.parse_ts(rows[0][cols.index("newest")]) if rows and "newest" in cols else None
    if newest is None or newest < since:
        return (f"the newest event the recent-events table holds for this tenant arrived "
                f"{newest.strftime(_TS) if newest else 'never'}, before the alert reached the bridge at "
                f"{since.strftime(_TS)}: the events that raised it may not have reached the table yet")
    return ""


def _search(alert: dict, asks: list) -> list[dict] | None:
    """The events holding any `(columns, value)` of `asks` in this alert's window, newest first; None when the query
    raised or was refused, or answered a zero it cannot stand behind (`_unsettled`, recorded on the alert as
    UNSETTLED). Never raises."""
    tenant = str(alert.get("tenant_id") or "").strip()
    if not tenant:
        log.warning("[score-evidence] the alert names no tenant — the lookback is UNAVAILABLE; it "
                    "is never run as tenant `default`")
        return None
    sql = _statement(alert, asks)
    if not sql:
        log.warning("[score-evidence] no column holds any of %d entit(ies) — lookback UNAVAILABLE", len(asks))
        return None
    since = entity_scope.parse_ts(alert.get("received_at")) or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    try:
        from agents.tools.query_clickhouse import query_clickhouse
        res = query_clickhouse.func(sql=sql, tenant_id=tenant, limit=MAX_EVENTS, scope=_SCOPE)
        if isinstance(res, dict) and not res.get("error") and not res.get("rows"):
            why = _unsettled(tenant, _window(alert)[0], since)
            if why:
                alert[UNSETTLED] = why
                log.warning("[score-evidence] lookback answered no row, and that is UNKNOWN: %s", why)
                return None
    except Exception as e:                       # noqa: BLE001 - enrichment must not break dispatch
        log.warning("[score-evidence] lookback failed (%r) — treating as UNAVAILABLE", e)
        return None
    if not isinstance(res, dict) or res.get("error"):
        log.warning("[score-evidence] lookback error: %s",
                    (res or {}).get("error") if isinstance(res, dict) else res)
        return None
    return [{k: v for k, v in ev.items() if v is not None}
            for ev in row_profile.rows_as_dicts(res.get("rows") or [], res.get("columns"))][:MAX_EVENTS]


def fetch_contributing_events(alert: dict) -> list[dict] | None:
    """The case's events in its window, newest first: those on the entries it names that are a
    query target (`_pivots`).

    Returns None when nothing was taken — the lookback could not run, or the case names nothing to
    search on — and [] when it ran and found nothing; `status_for` says which None it was.

    Each search is judged over the table WITH what it returned, because only the events can tell some
    hosts apart: until the appliance a vendor-less detection names has its own logs in the table, the
    table calls it a target. An entry the returned events show to be a sensor is recorded on the alert
    (SET_ASIDE, the one change this makes to it), what its search returned is dropped, and the search
    runs again on what remains. So every event returned was found on an entry that is a target of the
    table it is attached to, and a case whose every entry was set aside reads `no-entity` with nothing
    attached — never `no-entity` beside a sensor's traffic.

    Never raises — evidence enrichment must not stop a case from being opened.
    """
    alert.pop(UNSETTLED, None)
    try:
        pivots = _pivots(alert)
    except Exception as e:                       # noqa: BLE001 - enrichment must not break dispatch
        log.warning("[score-evidence] the case's entities could not be read (%r) — lookback UNAVAILABLE", e)
        return None
    while pivots:
        searched = pivots[:MAX_ENTITIES]
        out = _search(alert, [(entity_table.holding(e), e["value"], None if _summed_name(alert, e) else e.get("machine"))
                              for e in searched])
        if out is None:
            return None
        try:
            now = {(e["kind"], e["value"]): e["role"]
                   for e in _named(dict(alert, contributing_events=out))}
        except Exception as e:                   # noqa: BLE001 - enrichment must not break dispatch
            log.warning("[score-evidence] the case's entities could not be judged over its events (%r) "
                        "— lookback UNAVAILABLE", e)
            return None
        turned = [{"kind": e["kind"], "value": e["value"], "role": now[(e["kind"], e["value"])]}
                  for e in searched if now.get((e["kind"], e["value"])) in entity_table.NOT_A_TARGET]
        if not turned:
            return out
        alert[SET_ASIDE] = _set_aside(alert) + turned
        log.info("[score-evidence] %s — its own logs show it is not a query target; its search's "
                 "%d event(s) set aside", ", ".join(f"{t['value']} ({t['role']})" for t in turned), len(out))
        gone = {(t["kind"], t["value"]) for t in turned}
        pivots = [e for e in pivots if (e["kind"], e["value"]) not in gone]
    log.info("[score-evidence] no entity to look back on — lookback not run")
    return None


_NO_SCORED_ENTITY = case_literals.NOT_A_VALUE - {"default"}


def scored_entity(alert: dict) -> tuple | None:
    """(field, value) a composite score keyed its crossing on — ThreatScoreJob keys each entity kind
    by one field — or None when the crossing names none. What a mapper writes for an absent field
    (`case_literals.NOT_A_VALUE`) names none: `user_name:"unknown"` is every event that had no
    user, so its newest few say nothing about the ones the score crossed on. A person is scored by
    `user_key` when the crossing carries one."""
    field = _ENTITY_FIELD.get(str(alert.get("entity_kind") or "").strip().lower())
    key = person_key(alert.get("user_key")) if field == "user_name" else ""
    if key:
        return "user_key", key
    value = str(alert.get("entity_value") or "").strip()
    if not field or not value or value.lower() in _NO_SCORED_ENTITY:
        return None
    return field, value


def scored_events(alert: dict) -> list[dict] | None:
    """The events a crossing's arithmetic ran on: the scored entity's, on the field it was keyed by,
    in the scoring window — what the self-monitoring gate reads.

    Not the case's lookback, and not judged by its table: the platform's loopback or one of its
    cluster services is infrastructure there and never a case pivot, and it is exactly the entity
    whose ambient volume the gate exists to recognise. Its events are never attached to the case;
    the gate keeps only the attack shapes it found in them, as the reason it opened one.

    None when the query could not run, or when there is nothing to look back on — `scored_entity`
    tells the two apart. Never raises."""
    scored = scored_entity(alert)
    if not scored:
        return None
    seen = _search(alert, [([scored[0]], scored[1])])
    alert.pop(UNSETTLED, None)
    return seen


INSUFFICIENT_CODES = ("no-entity", "lookback-errored", "source-unknown", "playbook-undeclared",
                      "members-unreadable", "no-chain", "check-failed")
REASON_MAX = iris_enrich.INSUFFICIENT_REASON_CHARS


def _bounded(reason: str) -> str:
    if len(reason) <= REASON_MAX:
        return reason
    sep = "; " if "; " in reason else " — "
    head, _, detail = reason.partition(sep)
    return f"{head}; {omitted(len(sep + detail), 'the alert on this case')}"


def _is_campaign(alert: dict) -> bool:
    return bool(alert.get("campaign")) or str(alert.get("alert_type") or "").upper() == "CAMPAIGN"


def _no_entity(alert: dict) -> str:
    """Nothing the case names is a query target — `_pivots`, the answer the lookback searched by. A
    domain or a file counts as a pivot and a sensor, a resolver or a placeholder does not."""
    if _pivots(alert):
        return ""
    gone = _unsearched(alert)
    if gone:
        return f"no-entity: no query target; {gone}; the case names nothing else to pivot on"
    named = _named(alert)
    held = ", ".join(f"`{e['value']}` ({e['role']})" for e in named[:5]) + (
        f" and {len(named) - 5} more" if len(named) > 5 else "")
    return ("no-entity: no query target; the case names no host, account, address, domain, file or "
            "hash to pivot on" + (f"; only {held}" if held else ""))


def _lookback_errored(alert: dict) -> str:
    if not str(alert.get("evidence_status") or "").startswith(LOOKBACK_FAILED):
        return ""
    return ("lookback-errored: the logs behind this detection are UNREAD, not absent; the evidence "
            "lookback on the case's entities raised, was refused, or ran before they reached the store")


def _gate_unexamined(alert: dict) -> str:
    if alert.get("self_monitor_gate") != GATE_UNAVAILABLE:
        return ""
    return ("check-failed: whether this is the platform's own ambient volume is UNMEASURED; the "
            "self-monitoring gate's search on the scored entity raised, was refused, or ran before its events "
            "reached the store")


def _source_unknown(alert: dict) -> str:
    r = source_systems.resolve(alert)
    if r.get("how") in ("resolution failed", "no alert"):
        return (f"check-failed: whether the source is known is UNMEASURED; which control raised this "
                f"could not be resolved ({r.get('how')})")
    if any(s.get("system") != source_systems.UNKNOWN["system"] for s in r.get("systems") or []):
        return ""
    vendors = [str(v) for v in (r.get("vendors") or [])]
    if vendors:
        return (f"source-unknown: which control saw this, and where it sits on the kill chain, is "
                f"unestablished; no control class maps vendor {', '.join(f'`{v}`' for v in vendors)}")
    return ("source-unknown: which control saw this is unestablished; neither the alert, its events "
            "nor its members carry a source vendor")


def _playbook_undeclared(alert: dict) -> str:
    """Nothing declares the detection's playbook: `playbooks.resolve_playbook`, the one owner of the
    declaration, says so in `undeclared`, in its own words — which name the detection an analyst
    would declare one for. A playbook it resolves to is never read as undeclared here, `generic`
    included: whether a default was decided is the resolver's to say."""
    why = playbooks.resolve_playbook(alert).undeclared
    return f"playbook-undeclared: {why}" if why else ""


def _members_unreadable(alert: dict) -> str:
    gone = [m.get("cid") for m in (alert.get("campaign_member_alerts") or [])
            if isinstance(m, dict) and m.get("alert_unavailable")]
    if not gone:
        return ""
    return (f"members-unreadable: the umbrella's shape and entities are judged without {len(gone)} "
            f"member(s); the alert of {', '.join(f'#{c}' for c in gone)} is in neither the cache nor IRIS")


def _no_chain(alert: dict) -> str:
    """The members match no known attack chain, so no campaign playbook applies and the incident's
    type is undetermined. Judged on the members that could be read — an unreadable one is its own
    reason — and whatever mode formed the umbrella, because a same-entity burst is formed without
    the shape ever being asked. With no member readable there is no shape to match, and saying it
    matched nothing would be a finding made of no evidence."""
    members = [m for m in (alert.get("campaign_member_alerts") or []) if isinstance(m, dict)]
    readable = [m for m in members if not m.get("alert_unavailable")]
    undetermined = ("no-chain: no campaign response is proposed — an analyst chooses it; incident type "
                    "undetermined")
    if not readable:
        return f"{undetermined}: no member alert was readable, so the shape is UNMEASURED"
    m = attack_chains.match(readable)
    if m.get("matched"):
        return ""
    if m.get("reason") == "matching failed":
        return ("check-failed: whether the members form a known chain is UNMEASURED; the chain "
                "matcher raised")
    fit = "fit two or more known chains equally" if m.get("tied") else "match no known chain"
    return f"{undetermined}: the {len(readable)} readable of {len(members)} member(s) {fit}"


def insufficient(alert: dict) -> list[str]:
    """Why this case cannot be investigated as fully as its detection implies — `[]` when nothing
    is missing. Always a list, so a case that carries the key was judged and one that lacks it
    predates the judgement; the two must not read alike.

    A campaign umbrella is judged on its members and its shape, not on a detection playbook: its
    playbook is the chain the members form. A check that raises is reported as `check-failed`,
    never dropped — an unmeasured gap read as no gap is the failure this exists to prevent — and
    nothing here may stop a case from opening."""
    alert = alert if isinstance(alert, dict) else {}
    checks = [_no_entity, _lookback_errored, _gate_unexamined, _source_unknown]
    checks += [_members_unreadable, _no_chain] if _is_campaign(alert) else [_playbook_undeclared]
    reasons: list[str] = []
    for check in checks:
        try:
            why = check(alert)
        except Exception as e:                   # noqa: BLE001 - a flag must never block a case
            log.warning("[score-evidence] sufficiency check %s raised (%r)", check.__name__, e)
            why = (f"check-failed: that gap is UNMEASURED, not absent; {check.__name__.lstrip('_')} "
                   f"raised {type(e).__name__}")
        if why:
            reasons.append(_bounded(why))
    return reasons
