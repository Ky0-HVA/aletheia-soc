"""Where an alert and its case come from: the first step of every playbook.

Four answers, written by code from what is recorded and never by a model: which system saw it and from where, which
engine and rule raised it, which events it fired on, and why it became a case. An answer the record does not hold says
UNKNOWN. The first search is bounded by the recorded pivots and incident window. One text (`block`) opens the Summary and the Final Report and is a part no prompt of Kira or VERA drops."""
from __future__ import annotations

import json
import re
from collections import Counter

from _common import event_outcome
from _common.whole import capped, each_kind_first, omitted
from agents import entity_scope, entity_table, fired_on, source_systems

UNKNOWN = "UNKNOWN"
KEY = "opened_on"
MAX_CHARS = 1300
_SIGNATURE_CHARS = 300
ACTIONS_CHARS = 4000
LEADER_ACTIONS_CHARS = 1000
LEADER_CHARS = MAX_CHARS + LEADER_ACTIONS_CHARS

STEP = {
    "playbook": "every playbook", "id": 0, "name": "Origin of the alert and the case",
    "todo": "Before proposing hypotheses, verify ORIGIN against the record. Identify the observer, detector, rule, "
            "triggering events and reason for opening a case. State what the match establishes and what remains unknown.",
    "checks": [], "evidence": "",
    "if_found": "Bound the first search by the named entities and UTC window. Test each plausible cause against those events.",
    "if_empty": "Resolve UNKNOWN from the alert and original logs first. Record any remaining gap before widening scope.",
}

_SEVERITY = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal"}
_ENGINES = {
    "cep": "Aletheia CEP (Flink), a sequence of events", "sigma_realtime": "Sigma rule on Flink",
    "base_rule": "Sigma rule", "sigma": "Sigma rule", "threat_score": "Threat score (Flink), a sum over one entity",
    "vendor_verdict": "the vendor's own verdict", "threat_intel": "Threat intelligence, an IOC match",
    "ti": "Threat intelligence, an IOC match", "ueba": "Aletheia UEBA, a deviation from a baseline",
    "hunt": "Threat hunt over the data lake", "anomaly": "retired anomaly detector (OpenSearch AD)",
}
_RULE_ENGINES = (("cep-", "cep"), ("ueba", "ueba"), ("ioc-match:", "ti"), ("vendor-verdict:", "vendor_verdict"),
                 ("threat_score", "threat_score"), ("sigma", "sigma"))


def opened_on(kind: str, triage: dict) -> dict:
    """The case's kind and its triage columns (`triage_state`, …) as the fact `_why_case` reads. TORA's rationale stays
    out: the planner is told what triage answered, not why another model thought so."""
    state = str(triage.get("triage_state") or "")
    return {"kind": str(kind or ""), "triage": state, "verdict": str(triage.get("triage_verdict") or ""),
            "confidence": triage.get("triage_confidence"),
            "why": "" if state == "ok" else str(triage.get("triage_rationale") or "")}


def engine(alert: dict) -> str:
    """The detector that raised the alert, in words; UNKNOWN when nothing on it names one."""
    if _is_campaign(alert):
        return "campaign correlation (bridge), over cases already open"
    al = alert.get("aletheia") if isinstance(alert.get("aletheia"), dict) else {}
    if str(alert.get("alert_type") or "").upper() == "AD_ANOMALY" or str(alert.get("rule_id") or "").startswith("anomaly:"):
        return _ENGINES["anomaly"]
    for named in (alert.get("detection_pillar"), al.get("detection_pillar")):
        if str(named or "").lower() in _ENGINES:
            return _ENGINES[str(named).lower()]
    if alert.get("hunt_name") or str(alert.get("source") or "").lower() == source_systems.HUNT_SOURCE:
        return _ENGINES["hunt"]
    rule = str(alert.get("rule_id") or alert.get("alert_type") or "").lower()
    by_rule = next((e for p, e in _RULE_ENGINES if rule.startswith(p)), "")
    return _ENGINES.get(by_rule or str(alert.get("detection_engine") or "").lower(), UNKNOWN)


def _t(value) -> str:
    """A recorded value inside a code span of the block: on one line and with no backtick, so no value a log controls can
    open a line of its own in a text that says code wrote it. Never shortened."""
    return " ".join(str(value).split()).replace("`", "'")


def _is_campaign(alert: dict) -> bool:
    return bool(alert.get("campaign")) or str(alert.get("alert_type") or "").upper() == "CAMPAIGN"


def _members(alert: dict) -> list:
    return [m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]


def for_prompt(alert: dict, without=()) -> dict:
    """The alert as a model's prompt carries it, but for the keys `without`: of an incident's detections, one of each
    rule, machine and account before any repeat (`whole.each_kind_first`)."""
    shown = {k: v for k, v in alert.items() if k not in without}
    if _members(alert):
        shown["campaign_member_alerts"] = each_kind_first(
            _members(alert), lambda m: tuple(str(m.get(k) or "") for k in ("rule_id", "alert_type", "hostname", "user_name")))
    return shown


def _detections(alert: dict) -> list:
    """What fired: the alert; of an incident the detection its case was opened on, then those that joined it. An umbrella
    opened over cases (`CAMPAIGN`) has none of its own."""
    if not _is_campaign(alert):
        return [alert]
    own = {k: v for k, v in alert.items() if k not in ("campaign", "campaign_member_alerts", "campaign_reason")}
    return ([] if str(alert.get("alert_type") or "").upper() == "CAMPAIGN" else [own]) + _members(alert)


def _joined(items, n: int, budget: int | None = None) -> str:
    named, more = capped(list(items), n)
    while named and budget and prompt_chars(", ".join(named)) > budget:
        named.pop()
        more += 1
    note = f"{more} more in the case evidence" if more else ""
    return " and ".join(t for t in (", ".join(named), note) if t)


def _value(value) -> str:
    """One recorded value, or a pointer to that value. Count its cost in the JSON prompt."""
    text = _t(value)
    return text if prompt_chars(text) <= 180 else omitted(len(str(value)), "case alert and evidence file")


def _system(alert: dict) -> str:
    got = source_systems.detection_sources(alert)
    if not got["vendors"]:
        around = _joined([f"`{_value(v)}`" for v in got.get("around") or []], 4, budget=210)
        return f"{UNKNOWN}: nothing it fired on names the system that logged it" \
            + (f"; {around} logged around it on the same entities" if around else "")
    return _joined([f"{s['system']} (`{_t(s['vendor'])}`; {s['vantage']})" if s["system"] != source_systems.UNKNOWN["system"]
                    else f"`{_value(s['vendor'])}`, which is mapped to no control class" for s in got["systems"]], 3) \
        + f". Read from {got['how']}"


def _rule(alert: dict) -> str:
    if _is_campaign(alert) and _members(alert):
        rules = Counter((_t(m.get("rule_id") or m.get("alert_type") or UNKNOWN), engine(m)) for m in _detections(alert))
        return _joined([f"`{r}` x{n} ({e})" for (r, e), n in rules.most_common()], 4, budget=240)
    rule = _value(alert.get("rule_id") or alert.get("alert_type") or "")
    name = _value(alert.get("rule_name") or alert.get("hunt_title") or "")
    return (f"`{rule}`" if rule else UNKNOWN) + (f" `{name}`" if name and name != rule else "") + f"; {engine(alert)}"


def _signature(event: dict) -> str:
    """What an event's source calls the rule that matched: whole, or that it is too long for the block."""
    said = _t(event["rule_description"])
    return f"`{said}`" if len(said) <= _SIGNATURE_CHARS else f"(its text, {len(said)} characters, is on the event)"


def _named(alert: dict) -> str:
    """The events the detections name and the rules they carry, a vendor verdict's with the signature
    its source names (the alert's own name is generic); "" when they name none."""
    n, hunts, unnamed, rules, called, sentences = 0, 0, 0, Counter(), {}, []
    for record in _detections(alert):
        own = entity_scope.own_events(record)
        if not own["named"]:
            continue
        n += len(own["named"])
        hunts += sum(e is record.get("hunt_match") for e in own["named"])
        rules.update(_t(r) for r in own["rules"] if r)
        if engine(record) == _ENGINES["vendor_verdict"]:
            for e in (e for e in own["named"] if e.get("rule_description")):
                called.setdefault(_t(e.get("rule_id")), {})[_signature(e)] = None
                sentences.append(_t(e["rule_description"]))
        steps = record.get("steps") if isinstance(record.get("steps"), dict) else {}
        held = Counter(str(e.get("step")) for e in own["named"])
        unnamed += sum(max(int(s.get("count") or 0) - held[str(k)], 0) for k, s in steps.items() if isinstance(s, dict))
    if not n:
        return ""
    first, last = entity_scope.first_event(alert), entity_scope.last_event(alert)
    when = f", {first:%Y-%m-%d %H:%M:%S} to {last:%Y-%m-%d %H:%M:%S} UTC" if first and last else ""
    count = ([f"{n - hunts} event(s) it names"] if n > hunts else []) + ([f"{hunts} matched hunt row(s)"] if hunts else [])
    names = [f"`{r}` {_joined(called.get(r, ()), 2)}".rstrip() for r, _ in rules.most_common()]
    if prompt_chars(", ".join(names)) > 390:
        ns = sum(map(len, called.values()))
        names = [f"`{r}`" for r, _ in rules.most_common()]
        if ns:
            names.insert(0, f"{ns} signature(s) in the case evidence")
    return (" and ".join(count) + (f" and {unnamed} more in its steps" if unnamed else "") + when
            + (", logged as " + _joined(names, 4, budget=390) if names else "")
            + _ran(alert, ", ".join([*names, *sentences])))


def _ran(alert: dict, said: str) -> str:
    """The actions `said` does not hold already: a sequence, a score and a Sigma match name their rule alone. An
    incident's are its own answer (`_actions`), and a score's contributors are said with their weights (`_fired`)."""
    summed = alert.get("contributors") if isinstance(alert.get("contributors"), dict) else {}
    new = [] if _is_campaign(alert) else [f"`{_value(x)}`" for x in fired_on.actions(alert).values()
                                          if _t(x) not in said and x not in summed]
    return (f"; it fired on {_joined(new, 3, budget=390)}" if new else "") \
        + "".join(f"; {x}" for x in ([] if _is_campaign(alert) else _unlisted([alert])))


def _unlisted(detections: list) -> list:
    """That a flood's summary had no room for the names of some of its events (`repeat.not_listed`): said, never left out."""
    more = [fired_on.flood(d).get("not_listed") or {} for d in detections]
    n = sum(int(m.get(k) or 0) for m in more for k, _word, _which in fired_on.FLOOD if k != "rules")
    return [f"{n} event(s) of a flood name others no list holds: {UNKNOWN}"] * bool(n)


_STARTED = re.compile(r"^.{1,80}? started ")


def _one_of_each(said: list) -> list:
    """The actions with one of each kind before the second of any, else as they came: a hundred runs of one program that
    differ in a number are one kind, and the shell among them is another."""
    shapes, programs, ranked = Counter(), Counter(), []
    for i, text in enumerate(said):
        shape, program = re.sub(r"\d+", "0", text), next(iter(_STARTED.sub("", text).split()), "")
        ranked.append((shapes[shape], programs[program], i))
        shapes[shape] += 1
        programs[program] += 1
    return [i for _shape, _program, i in sorted(ranked)]


def _actions(alert: dict) -> str:
    """Every distinct action an incident's detections fired on, each whole: one of each kind first, and of those the
    latest, which is what no run has read. What has no room, or is not in the record, is counted, never shortened."""
    times: dict = {}
    for record in reversed(_detections(alert)):
        for key, said in fired_on.actions(record).items():
            times.setdefault(key, [_t(said) or key, 0])[1] += 1
    shown, room, every = [], LEADER_ACTIONS_CHARS if alert.get("link_group") else ACTIONS_CHARS, list(times.values())
    for said, n in (every[i] for i in _one_of_each([said for said, _n in every])):
        text = f"`{said}`" + (f" x{n}" if n > 1 else "")
        if prompt_chars(text) <= room:
            shown.append(text)
            room -= prompt_chars(text) + 2
    left = len(times) - len(shown)
    unread = int(alert.get("campaign_members_total") or 0) - len(_members(alert))
    return ", ".join(shown + [f"{left} more in the Campaign — members note"] * bool(left)
                     + [f"and what {unread} member(s) not in this record fired on, in the same note"] * (unread > 0)
                     + _unlisted(_detections(alert))) or f"{UNKNOWN}: no detection names what it fired on"


def _fired(alert: dict) -> str:
    """The events the detection names, and what a score or a baseline summed. The lookback is never counted as fired."""
    named = _named(alert)
    said = [named] if named else []
    weights = alert.get("contributors")
    if isinstance(weights, dict) and weights:
        said.append("the score's contributors: " + _joined([f"`{_t(k)}` `{_t(v)}`" for k, v in weights.items()], 4, budget=220))
    if alert.get("ueba_deviation") is not None:
        reasons = _joined([f"`{_t(r)}`" for r in alert.get("reasons") or []], 4, budget=220)
        said.append(f"deviation `{_value(alert['ueba_deviation'])}` on {reasons or UNKNOWN}")
    if said:
        return "; ".join(said)
    n = len([e for e in alert.get("contributing_events") or [] if isinstance(e, dict)])
    return (f"{UNKNOWN}: the detection names no event" + (f"; the {n} event(s) on the case are what its entities did "
                                                           f"around it, not what fired" if n else ""))


_BY_KIND = {"manual": "an analyst opened it by hand", "campaign": "a campaign over cases already open",
            "hunt": "a hunt finding opens its case directly, without TORA's triage"}


def _opened(on: dict) -> str:
    """Why the case opened, from its kind and what triage answered."""
    triage, why = on.get("triage"), f"`{_value(on.get('why') or 'no reason recorded')}`"
    if on.get("kind") in _BY_KIND:
        return _BY_KIND[on["kind"]]
    if triage == "ok":
        if not on.get("verdict"):
            return f"{UNKNOWN}: TORA's verdict was not recorded"
        sure, verdict = on.get("confidence"), str(on.get("verdict") or UNKNOWN).upper()
        told = f", confidence {sure:g}" if isinstance(sure, (int, float)) else ""
        return f"TORA escalated the alert{told}" if verdict == "ESCALATE" else \
            f"TORA answered `{_t(verdict)}`{told}, and the alert could not be filed for review, so it opened a case"
    if triage == "failed":
        return f"by default, because TORA gave no answer: nobody judged the alert ({why})"
    if triage == "not_triaged":
        return f"without triage ({why})"
    return f"{UNKNOWN}: the record does not say how it was triaged"


def _why_case(alert: dict) -> str:
    said = [_opened(alert.get(KEY) if isinstance(alert.get(KEY), dict) else {})]
    if _is_campaign(alert):
        n = alert.get("campaign_members_total") or len(_members(alert)) or len(alert.get("campaign_members") or []) or UNKNOWN
        said.append(f"{n} detection(s) joined it: `{_value(alert.get('campaign_reason') or UNKNOWN)}`")
    said.append(f"severity {_SEVERITY.get(alert.get('severity_id'), UNKNOWN)}")
    al = alert.get("aletheia") if isinstance(alert.get("aletheia"), dict) else {}
    up = al.get("ueba_promoted")
    if isinstance(up, dict):
        said.append(f"raised from Medium by UEBA (entity `{_value(up.get('entity'))}`, deviation `{_value(up.get('deviation'))}`)")
    return "; ".join(said)


def _meaning(alert: dict) -> str:
    """State what the detector established, separately from what the sensor can see."""
    of = _detections(alert)
    if _is_campaign(alert) and not alert.get("campaign_members") and len(of) > 1 and len({d.get("rule_id") for d in of}) == 1:
        many = len({k for d in of for k in fired_on.actions(d)}) > 1
        return _meaning(of[0]) + (". One rule, on more than one action: judge each by itself" if many else "")
    if _is_campaign(alert):
        return "Related detections. Verify the link between members before asserting one incident"
    if event_outcome.all_refused(alert, own_only=True):
        return "Named attempts were refused. Check for another path or a later success"
    if event_outcome.is_hunt(alert):
        return "A query matched stored activity. Verify the matched row and its source events"
    detector = engine(alert)
    if detector == _ENGINES["threat_score"]:
        return "A score crossed its threshold. Check each contribution and its target"
    if detector == _ENGINES["ueba"]:
        return "Activity deviated from a baseline. Establish the action and its cause"
    if detector == _ENGINES["vendor_verdict"]:
        return "The vendor raised a verdict. Verify the action and outcome on the target"
    if detector in {_ENGINES["sigma"], _ENGINES["sigma_realtime"]}:
        return "An event matched a Sigma rule. Check the matched condition and the target response"
    if detector == _ENGINES["cep"]:
        return "A sequence matched. Verify the order, actors and causal links between events"
    if detector == UNKNOWN:
        return UNKNOWN
    return "The detector matched. Verify the cause, target response and impact independently"


def _scope(alert: dict) -> str:
    """The initial investigation, not confirmed impact. Reuse the planner's entity roles but
    restrict the input to the alert and its matches, excluding unrelated activity in the lookback."""
    def direct(record):
        return dict(record, contributing_events=source_systems.fired_records(record))

    scoped = dict(direct(alert), campaign_member_alerts=[direct(m) for m in _members(alert)])
    pivots = [f"{e['kind']} `{_value(e['value'])}`" for e in entity_table.build(scoped)
              if e["role"] not in entity_table.NOT_A_TARGET and e["kind"] != entity_table.SWARM and not e.get("via")]
    first, last = entity_scope.incident_window(alert)
    window = f"{first} to {last} UTC" if first else UNKNOWN
    return f"entities {_joined(pivots, 5, budget=200) or UNKNOWN}, search window {window}"


def _said(answer, alert: dict, failed: str) -> str:
    try:
        return answer(alert)
    except Exception as e:                                            # noqa: BLE001 — said, never a lost case
        return f"{failed}: it could not be read ({type(e).__name__})" if failed else ""


def block(alert: dict) -> str:
    """Keep every origin answer, even when the total exceeds the bridge's initial reservation.
    The leader fits its group table against the actual size of this block."""
    a = alert if isinstance(alert, dict) else {}
    text = "\n".join(f"- **{label}:** {_said(answer, a, UNKNOWN)}." for label, answer in (
        ("System", _system), ("Rule", _rule), ("Fired on", _fired),
        *([("Each action, one of each kind first", _actions)] if _is_campaign(a) else []), ("Why a case", _why_case),
        ("Meaning", _meaning)))
    return f"{text} **Initial scope:** {_said(_scope, a, UNKNOWN)}."


def part(alert: dict) -> str:
    """The block as a part of a text prompt, which keeps it whatever else it leaves out."""
    return f"ORIGIN OF THE ALERT AND THE CASE, read by code from the record:\n{block(alert)}\n\n"


def prompt_chars(text: str) -> int:
    return len(json.dumps(text))
