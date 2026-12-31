"""A case's priority band, and Kira's queue by it.

Code computes it, never a model: explainable, cheap, and computed again on every sweep.

* `assess` — the record a case is opened with: the alert's own factors (`base`, PQ0), what the target did with
  the actions it rests on and how far its actor's accepted detections have gone, plus two read from
  ClickHouse, the rule's precision on the FP ledger and an entity in the top tenth of `soc.entity_risk`. When
  that read is unavailable the record says so and its band rests on the alert's own factors.
* `umbrella` — a [CAMPAIGN] umbrella takes the highest band of its members, and a fold never lowers it.
* `entry` / `rescore` — what the bridge keeps of an open case, and the band it takes with the signals read
  now, which the bridge hands to the store's queue to record. Aging, the order and the band a case stands in
  are the store's (`case_state.queue`): one order for every reader, across restarts.
"""
from __future__ import annotations

import logging
import os
import threading
import time

from _common import event_outcome, grouping_policy, secret_env
from agents import attack_chains, crown_jewels

log = logging.getLogger("aletheia.cep_iris_bridge.priority")

_SEVERITY_POINTS = {6: 40, 5: 40, 4: 25, 3: 10}
_ADVANCED = {"TA0040", "TA0010", "TA0008", "TA0006"}
_IMPACT, IMPACT_POINTS = "TA0040", 20
P1_AT, P2_AT = 70, 40
RANK = {"P1": 0, "P2": 1, "P3": 2}
PRECISION_MIN = int(os.getenv("BRIDGE_PQ_PRECISION_MIN", "20"))
PRECISE_AT, NOISY_AT = 0.2, 0.8

VIEW = "soc.bridge_priority_signals"
CH_HOST = os.getenv("CLICKHOUSE_HOST", "clickhouse.aletheia.svc.cluster.local")
CH_PORT = int(os.getenv("CLICKHOUSE_HTTP_PORT", "8123"))
CH_USER = os.getenv("CH_BRIDGE_READER_USER", "bridge_reader")
CH_PASSWORD = secret_env.declared("CH_BRIDGE_READER_PASSWORD")
SIGNALS_TTL_S = int(os.getenv("BRIDGE_PQ_SIGNALS_TTL_S", "300"))
SIGNALS_RETRY_S = int(os.getenv("BRIDGE_PQ_SIGNALS_RETRY_S", "60"))
SIGNALS_TIMEOUT_S = int(os.getenv("BRIDGE_PQ_SIGNALS_TIMEOUT_S", "15"))
UNCONFIGURED = ("CH_BRIDGE_READER_PASSWORD is unset or a template placeholder — declare "
                "clickhouse-service-credentials.bridge-reader-password")


class _Unconfigured(RuntimeError):
    pass


STATE = {"signals_reads": 0, "signals_unreadable": 0, "signals_rows": 0, "signals_read_at": 0,
         "signals_error": "not read yet"}
_SNAP: dict = {"rows": None, "at": 0.0, "tried": 0.0}
_LOCK = threading.Lock()

_ENTITY_FIELDS = (("user_key", "user"), ("hostname", "host"), ("src_ip", "ip"), ("dst_ip", "ip"))


def band_of(score: int) -> str:
    return "P1" if score >= P1_AT else "P2" if score >= P2_AT else "P3"


_hunt, _acted_on, records, outcome, all_refused = (event_outcome.is_hunt, event_outcome.acted_on, event_outcome.records,
                                                   event_outcome.outcome, event_outcome.all_refused)
REFUSED_POINTS, GOT_THROUGH_POINTS = -20, 10
STAGE_POINTS, STAGE_POINTS_MAX = 10, 20


def stages(alert: dict) -> dict:
    """`{tactic: [detection]}` this alert adds to its actor's chain: its detection's tactics, none when every
    action it rests on was refused (an attempt the target turned away moves no intrusion forward)."""
    if all_refused(alert):
        return {}
    det = _rule(alert)
    return {t: [det] for t in attack_chains.tactics_of(alert)} if det else {}


def _base(alert: dict, ti: dict | None = None, chain: dict | None = None) -> tuple:
    score, reasons = 0, []
    try:
        sev = int(alert.get("severity_id") or 0)
    except (TypeError, ValueError):
        sev = 0
    pts = _SEVERITY_POINTS.get(sev, 0)
    score += pts
    reasons.append(f"severity {sev}: +{pts}")
    jewel = crown_jewels.assess(alert)
    if jewel.get("known"):
        declared = str(jewel.get("source") or "").startswith("declared")
        pts = 30 if declared else 10
        score += pts
        reasons.append(f"{'declared crown jewel' if declared else 'inferred crown-jewel candidate'} "
                       f"{jewel.get('asset')}: +{pts}")
    if isinstance(ti, dict) and ti.get("state") == "found" and ti.get("verdict") == "malicious":
        score += 20
        reasons.append("TI says malicious: +20")
    advanced = sorted(set(attack_chains.tactics_of(alert)) & _ADVANCED)
    if advanced:
        score += 20
        reasons.append(f"tactic past entry ({', '.join(advanced)}): +20")
    if _IMPACT in advanced:
        score += IMPACT_POINTS
        reasons.append(f"impact under way ({_IMPACT}): +{IMPACT_POINTS}")
    promoted = (alert.get("aletheia") or {}).get("ueba_promoted") if isinstance(alert.get("aletheia"), dict) else None
    if promoted:
        score += 10
        reasons.append(f"UEBA deviation {promoted.get('deviation')} on {promoted.get('entity')}: +10")
    refused, accepted = outcome(alert)
    if all_refused(alert):
        score += REFUSED_POINTS
        reasons.append(f"every one of the {refused} action(s) it rests on was refused: {REFUSED_POINTS}")
    elif refused and accepted:
        score += GOT_THROUGH_POINTS
        reasons.append(f"refused {refused} time(s), accepted {accepted}: the attempt got through: "
                       f"+{GOT_THROUGH_POINTS}")
    elif refused:
        reasons.append(f"refused {refused} time(s), {len(_acted_on(alert)) - refused} action(s) with no recorded "
                       f"outcome may have got through: +0")
    own = stages(alert)
    if chain and own:
        merged = {t: sorted(set(chain.get(t) or ()) | set(own.get(t) or ())) for t in set(chain) | set(own)}
        extra = attack_chains._distinct_stages(merged) - attack_chains._distinct_stages(own)
        if extra > 0:
            pts = min(STAGE_POINTS * extra, STAGE_POINTS_MAX)
            score += pts
            reasons.append(f"the same actor's accepted detections reach {extra} more kill-chain stage(s) "
                           f"({', '.join(sorted(set(chain) - set(own)))}): +{pts}")
    return score, reasons


def entities(alert: dict) -> list:
    """The case's entities as `soc.entity_risk` keys them: `user:…`, `host:…`, `ip:…`."""
    out = set()
    if not str(alert.get("user_key") or "").strip():
        alert = {**alert, "user_key": alert.get("user_name")}
    for field, kind in _ENTITY_FIELDS:
        v = alert.get(field)
        for x in (v if isinstance(v, (list, tuple)) else [v]):
            s = str(x or "").strip()
            if s:
                out.add(f"{kind}:{s}")
    return sorted(out)


def points(tenant: str, rule: str, ents: list, snap: dict) -> tuple:
    """(points, reasons) the ClickHouse signals give one detection."""
    pts, reasons = 0, []
    prec = (snap.get("rules") or {}).get((tenant, rule))
    if prec:
        fp_rate, labelled = prec
        if labelled < PRECISION_MIN:
            reasons.append(f"rule precision: {labelled} labelled detection(s), under {PRECISION_MIN}: +0")
        elif fp_rate <= PRECISE_AT:
            pts += 15
            reasons.append(f"rule precision: fp_rate {fp_rate} over {labelled} labelled: +15")
        elif fp_rate >= NOISY_AT:
            pts -= 15
            reasons.append(f"rule precision: fp_rate {fp_rate} over {labelled} labelled: -15")
        else:
            reasons.append(f"rule precision: fp_rate {fp_rate} over {labelled} labelled: +0")
    risky = [e for e in ents if (tenant, e) in (snap.get("risky") or set())]
    if risky:
        pts += 10
        reasons.append(f"entity risk in the tenant's top tenth ({', '.join(risky)}): +10")
    return pts, reasons


def _rule(alert: dict) -> str:
    return str(alert.get("rule_id") or alert.get("alert_type") or "")


def assess(alert: dict, ti: dict | None = None, snap: dict | None = None, now: float | None = None,
           chain: dict | None = None) -> dict:
    """The record a case is opened with. `ti` is the bridge enrichment's TI state for the alert's addresses;
    `snap` the signals `current()` holds, None when they could not be read; `chain` the stages its actor's
    earlier accepted detections reached."""
    alert = alert if isinstance(alert, dict) else {}
    base, own = _base(alert, ti, chain)
    score, reasons = base, list(own)
    if snap is not None:
        pts, more = points(str(alert.get("tenant_id") or ""), _rule(alert), entities(alert), snap)
        score += pts
        reasons += more
        said = "rule precision and entity risk read"
    else:
        said = f"rule precision and entity risk UNREAD ({STATE['signals_error']}) — the alert's own factors only"
    rec = {"band": band_of(score), "score": score, "base": base, "base_reasons": own, "reasons": reasons,
           "signals": said, "at": int(time.time() if now is None else now)}
    if all_refused(alert):
        rec["ages"] = False
        rec["reasons"] = reasons + [NO_AGING]
    return rec


NO_AGING = "every action it rests on was refused: it keeps this band while it waits (no aging)"

IMPACT, SWARM_LANE = "impact", "swarm"
SWARM_IDLE = "swarm_idle"


def lane(rec: dict | None) -> str:
    """The lane of a case: its queue entry or its priority record (`ages`, `band`)."""
    rec = rec if isinstance(rec, dict) else {}
    return SWARM_LANE if rec.get("ages") is False and rec.get("band") != "P1" else IMPACT


def swarm_turn(runs: list, now: float, idle: bool) -> str:
    """"" when the swarm lane may take a free slot now, else why not. `runs`: the automatic runs dispatched,
    `(at, lane)` oldest first; `idle`: no impact case could take the slot this sweep."""
    if idle:
        return ""
    pol = grouping_policy.current()
    ahead = sum(1 for at, ln in runs if ln == SWARM_LANE and now - at < 3600)
    if ahead >= pol.swarm_lane_per_hour:
        return f"the swarm lane had its {pol.swarm_lane_per_hour} run(s) of this hour ahead of impact work"
    since = 0
    for _, ln in reversed(runs):
        if ln == SWARM_LANE:
            break
        since += ln == IMPACT
    if since < pol.swarm_lane_every - 1:
        return (f"{since} impact run(s) since the swarm lane's last; it takes one slot in {pol.swarm_lane_every}, or one "
                f"the impact lane leaves idle")
    return ""


def held_at(rec: dict, band: str, why: str) -> dict:
    """Aging still moves it up."""
    return dict(rec, band=_held(rec["band"], band), ceiling=band, ceiling_why=why,
                reasons=list(rec.get("reasons") or []) + [why])


def _held(band: str, ceiling) -> str:
    return ceiling if ceiling in RANK and RANK[band] < RANK[ceiling] else band


def _recorded(alert: dict) -> dict | None:
    rec = alert.get("priority") if isinstance(alert, dict) else None
    return rec if isinstance(rec, dict) and rec.get("band") in RANK else None


def umbrella(prior: dict | None, members: list, snap: dict | None = None, now: float | None = None) -> dict:
    """An umbrella's record: the highest band among its members, held — a fold never lowers it.

    `prior` is the umbrella's record so far (None at open); `members` the alerts folded in now, each carrying
    the record its own case opened with, or assessed here when it has none (an absorbed detection never had a
    case). Waiting is counted from the earliest member case."""
    now = time.time() if now is None else now
    prior = prior if isinstance(prior, dict) and prior.get("band") in RANK else None
    bands = dict((prior or {}).get("member_bands") or {})
    best = (int(prior["score"]), str(prior.get("highest") or "")) if prior else None
    ats = [prior["at"]] if prior and isinstance(prior.get("at"), (int, float)) else []
    refused_only = [prior.get("ages") is False] if prior else []
    for m in members or []:
        if not isinstance(m, dict):
            continue
        own = _recorded(m) or assess(m, None, snap, now)
        refused_only.append(own.get("ages") is False)
        bands[own["band"]] = int(bands.get(own["band"]) or 0) + 1
        who = f"#{m['cid']}" if m.get("cid") else "an absorbed detection"
        label = f"{who} {_rule(m) or '?'}"
        if best is None or int(own["score"]) > best[0]:
            best = (int(own["score"]), label)
        if m.get("cid") and _recorded(m) and isinstance(own.get("at"), (int, float)):
            ats.append(own["at"])
    score, highest = best if best else (0, "no member")
    band = band_of(score)
    why = [f"highest member: {highest} (score {score}, {band})",
           "members by band: " + " · ".join(f"{b} {bands[b]}" for b in sorted(bands))]
    out = {"band": band, "score": score, "base": score, "base_reasons": why, "reasons": list(why),
           "signals": "the members' own records", "member_bands": bands, "highest": highest,
           "at": int(min(ats)) if ats else int(now)}
    if refused_only and all(refused_only):
        out["ages"] = False
        out["reasons"].append(NO_AGING)
    return out


def entry(alert: dict) -> dict:
    """What the bridge keeps of an open case to rank it again, from the alert its case carries: the alert's
    own factors (`base`, and why), its rule and entities for the signals, a known-environment ceiling, and an
    umbrella's members. A case opened before PQ0, or whose record was lost, is assessed again from its alert."""
    rec = _recorded(alert)
    if rec is None:
        base, why = _base(alert)
        rec = {"score": base}
    else:
        base = int(rec.get("base", rec.get("score")) or 0)
        why = list(rec.get("base_reasons") or [f"the alert's own factors at open: {base}"])
    e = {"tenant": str(alert.get("tenant_id") or ""), "rule": _rule(alert), "entities": entities(alert),
         "base": base, "base_reasons": why, "score": int(rec.get("score") or 0),
         "ceiling": rec.get("ceiling"), "ceiling_why": rec.get("ceiling_why") or ""}
    if alert.get("campaign"):
        e["members"] = [entry(m) for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    return e


def rescore(e: dict, snap: dict | None, stored: dict | None = None) -> dict | None:
    """The band `e` takes now, `{"band", "score", "reasons"}`, or None when there is nothing new to say.

    A detection is its base plus the signals read now. With the signals unread it keeps the band the store
    holds (`stored`, its queue entry); only one the store holds no band for is ranked, on its base. An umbrella
    is the highest of its own record and its members' (each rescored, or as recorded when the signals are
    unread) and, with the signals unread, never lower than the store holds: a fold never lowers it."""
    stored = stored or {}
    unranked = stored.get("ranked_by") in (None, "unranked")
    if "members" in e:
        score, who = e["score"], "its record at open"
        for m in e["members"]:
            s = m["score"] if snap is None else m["base"] + points(m["tenant"], m["rule"], m["entities"], snap)[0]
            if s > score:
                score, who = s, f"member {m['rule'] or '?'}"
        if snap is None and not unranked and score <= int(stored.get("score") or 0):
            return None
        reasons = [f"highest of the umbrella's record and its {len(e['members'])} member(s): {who}, score "
                   f"{score}" + ("" if snap is not None else " (as recorded: the signals are unread)")]
    elif snap is not None:
        pts, more = points(e["tenant"], e["rule"], e["entities"], snap)
        score, reasons = e["base"] + pts, list(e["base_reasons"]) + more
    elif unranked:
        score = e["base"]
        reasons = list(e["base_reasons"]) + [f"rule precision and entity risk UNREAD ({STATE['signals_error']})"]
    else:
        return None
    band = band_of(score)
    held = _held(band, e.get("ceiling"))
    if held != band:
        reasons.append(e.get("ceiling_why") or f"held at {held}")
    return {"band": held, "score": int(score), "reasons": reasons}


def current() -> dict | None:
    """The signals as last read, or None when the last read failed or none has happened yet. Never reads:
    the reconcile sweep refreshes them, so an alert's path does not wait on ClickHouse."""
    return _SNAP["rows"]


def refresh(now: float | None = None) -> dict | None:
    """Read the view again when the copy is older than SIGNALS_TTL_S (after a failure, every SIGNALS_RETRY_S).
    None, counted and logged, when it cannot be read: the queue then orders on the bands recorded at open."""
    now = time.time() if now is None else now
    with _LOCK:
        if _SNAP["rows"] is not None and now - _SNAP["at"] < SIGNALS_TTL_S:
            return _SNAP["rows"]
        if _SNAP["rows"] is None and _SNAP["tried"] and now - _SNAP["tried"] < SIGNALS_RETRY_S:
            return None
        _SNAP["tried"] = now
        try:
            rows = _read()
            snap = index(rows)
        except Exception as e:                                       # noqa: BLE001 — said, and read again
            _SNAP["rows"] = None
            STATE["signals_unreadable"] += 1
            STATE["signals_error"] = UNCONFIGURED if isinstance(e, _Unconfigured) else repr(e)
            log.warning("[priority] %s is unreadable (%s) — Kira's queue orders on the bands recorded at "
                        "case open, from each alert's own factors; read again in %ss",
                        VIEW, STATE["signals_error"], SIGNALS_RETRY_S)
            return None
        _SNAP.update(rows=snap, at=now)
        STATE.update(signals_reads=STATE["signals_reads"] + 1, signals_rows=len(rows),
                     signals_read_at=int(now), signals_error="")
        return snap


_CH_LOCK = threading.Lock()


def query(sql: str, parameters: dict | None = None, timeout_s: int = SIGNALS_TIMEOUT_S) -> list:
    """The rows of `sql`, read as bridge_reader. Raises when it was not read: no password, the slot still held by
    the other reader after `timeout_s`, or the query failed."""
    if not CH_PASSWORD:
        raise _Unconfigured(UNCONFIGURED)
    if not _CH_LOCK.acquire(timeout=timeout_s):
        raise TimeoutError(f"bridge_reader's one query slot was still taken after {timeout_s}s")
    try:
        import clickhouse_connect
        from _common.ch_backpressure import Backpressured
        c = Backpressured(clickhouse_connect.get_client(
            host=CH_HOST, port=CH_PORT, username=CH_USER, password=CH_PASSWORD,
            connect_timeout=5, send_receive_timeout=timeout_s))
        try:
            return list(c.query(sql, parameters=parameters).result_rows)
        finally:
            c.close()
    finally:
        _CH_LOCK.release()


def _read() -> list:
    return query(f"SELECT tenant_id, signal, subject, value, basis FROM {VIEW}")


def index(rows: list) -> dict:
    """The view's rows as the lookups `points` makes: rule precision by (tenant, rule), and the set of
    (tenant, entity) in the top tenth of risk."""
    rules, risky = {}, set()
    for tenant, signal, subject, value, basis in rows:
        if signal == "rule":
            rules[(str(tenant), str(subject))] = (round(float(value), 3), int(basis))
        elif signal == "entity":
            risky.add((str(tenant), str(subject)))
    return {"rules": rules, "risky": risky}
