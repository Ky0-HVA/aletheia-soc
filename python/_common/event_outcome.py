"""WHICH EVENTS A DETECTION FIRED ON, AND WHAT THE TARGET DID WITH THEM — one owner for every reader.

The bridge's priority and lane, the SOP sketch's `all_refused` fact, the dual-use lifecycle reasons and the
matrix's trigger assessment (the last two on the detection's own events alone) all ask whether every action an alert
rests on was refused (playbook 3.5 S2); the matrix, the causal edges, the timeline and the provenance a case claims
ask which events raised it. Both live here, in `_common`, so a reader in any image (the agents, the bridge,
sigma_poller through `grouping_policy`) imports the one answer and none keeps a copy (`agents.entity_scope` and
`cep_iris_bridge.priority` import from here).
"""
from __future__ import annotations

import json

_EVENT_IN_RAW = frozenset({"base_rule", "vendor_verdict", "threat_intel"})
_EVENTS_MATCHED = frozenset({"cep", "threat_score", "sigma_realtime"})


def pillar(alert: dict) -> str:
    """The detection pillar an alert declares — top level (Flink) or under `aletheia` (sigma_poller)."""
    got = alert.get("detection_pillar")
    if not got and isinstance(alert.get("aletheia"), dict):
        got = alert["aletheia"].get("detection_pillar")
    return str(got or "").strip().lower()


def triggering_events(alert: dict) -> list[dict]:
    """The event(s) one alert record names as the ones its detection fired on, or `[]` when it names none:
    its tier's, a hunt's matched row, and the record itself when it carries its own event id."""
    a = alert if isinstance(alert, dict) else {}
    tier = pillar(a)
    out: list = []
    if tier in _EVENT_IN_RAW and isinstance(a.get("_raw"), dict) and a["_raw"]:
        out.append(a["_raw"])
    if tier in _EVENTS_MATCHED and isinstance(a.get("matched_events"), list):
        out += [e for e in a["matched_events"] if isinstance(e, dict) and e]
    if isinstance(a.get("hunt_match"), dict) and a["hunt_match"]:
        out.append(a["hunt_match"])
    if str(a.get("event_id") or "").strip():
        out.append(a)
    return out


REFUSED = frozenset({"failure", "blocked", "denied"})
ACCEPTED = frozenset({"success", "allowed"})


def is_hunt(alert: dict) -> bool:
    return isinstance(alert.get("hunt_match"), dict) or bool(str(alert.get("hunt_name") or "").strip())


def acted_on(alert: dict) -> list:
    """The events whose outcome is the detection's: the ones it names as its own when it names any (its tier's `_raw`,
    its matched events, a hunt's matched row, the record itself — `triggering_events`), else its contributing events.
    A hunt is judged on its own row alone (playbook 3.5 S2): its lookback is everything on its entities, a swarm's 403s
    among them, so a hunt whose row states no outcome has none."""
    own = triggering_events(alert)
    return own if is_hunt(alert) else own or list(alert.get("contributing_events") or [])


_REFUSED_COUNTS = ("denied", "refused", "blocked", "failures", "failed")
_ACCEPTED_COUNTS = ("allowed", "accepted", "success", "successes", "succeeded")
_TOTAL_COUNTS = ("reads", "attempts", "requests", "events", "total")


def _count(e: dict, names) -> int | None:
    got = [e[k] for k in names if isinstance(e.get(k), (int, float)) and not isinstance(e.get(k), bool)]
    return int(sum(got)) if got else None


def records(e) -> list:
    """An event and the records it carries as `raw` or `_raw`, a Flink tier's reference text parsed: the gateway's
    event under a Sigma alert, the gateway's event a CEP/realtime/score match names (`MatchExtractors.eventRef` sends
    only its id, time and `raw`)."""
    out, todo = [], [e]
    while todo and len(out) < 4:
        x = todo.pop(0)
        if isinstance(x, str) and x.lstrip().startswith("{"):
            try:
                x = json.loads(x)
            except ValueError:
                continue
        if isinstance(x, dict) and not any(x is y for y in out):
            out.append(x)
            todo += [x.get("raw"), x.get("_raw")]
    return out


def said(e, hunt: bool = False) -> str:
    """The outcome an event's record states, else the one the record it carries states (a Flink tier's reference has
    none of its own); a hunt's row with neither, from its counts: refused when it counts refusals and nothing it counts
    got through, accepted when anything did; "" when it says neither."""
    if not isinstance(e, dict):
        return ""
    own = next((o.strip().lower() for x in records(e) if isinstance(o := x.get("outcome"), str) and o.strip()), "")
    if own or not hunt:
        return own
    refused, accepted, total = _count(e, _REFUSED_COUNTS), _count(e, _ACCEPTED_COUNTS), _count(e, _TOTAL_COUNTS)
    if accepted or (refused is not None and total is not None and total > refused):
        return "success"
    return "failure" if refused else ""


def outcome(alert: dict) -> tuple:
    """(refused, accepted) — of the events the detection rests on (`acted_on`), those whose record says the target
    refused or accepted the action. Most records carry no outcome (a process launch, a DNS answer, an IDS
    signature); those count for neither."""
    hunt = isinstance(alert, dict) and is_hunt(alert)
    got = [said(e, hunt) for e in (acted_on(alert) if isinstance(alert, dict) else [])]
    return sum(o in REFUSED for o in got), sum(o in ACCEPTED for o in got)


def all_refused(alert: dict, own_only: bool = False, on_record: bool = False) -> bool:
    """Every event the detection rests on says the target refused it (playbook 3.5 S2). One with no outcome may be the
    action that got through — the process the blocked download still launched — so it is not refused. An alert that
    names no event and carries none (`acted_on` empty) is not refused: the bridge's impact, signs, group evidence,
    intrusion and points read it this way, so a stamp derived from a lookback never strips an encryption anomaly of
    its impact stage.

    `on_record`: an alert with no event is judged on its own record instead — the bridge's stamp `refused: true` (it
    wrote this answer with the case's evidence in hand), else the outcome the record itself states; its `_raw` is not
    read there (on a tier whose `_raw` is the event it is already one of `triggering_events`, on the others it is a
    detector's bucket). Only the SOP sketch's `all_refused` fact (its swarm lane) asks this way.

    `own_only`: judged on the events the detection names alone (`triggering_events`), never on the lookback nor on the
    bridge's stamp derived from it; one that names none is not refused. Every reading that releases a safety floor or
    calls an attempt contained asks this way: a swarm's 403s around an anomaly say nothing of what the anomaly did."""
    if not isinstance(alert, dict):
        return False
    events, hunt = (triggering_events(alert) if own_only else acted_on(alert)), is_hunt(alert)
    if not events:
        return on_record and not own_only and (
            alert.get("refused") is True or said({k: v for k, v in alert.items() if k != "_raw"}, hunt) in REFUSED)
    return all(said(e, hunt) in REFUSED for e in events)
