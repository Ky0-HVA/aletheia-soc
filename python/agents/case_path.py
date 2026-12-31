"""How far the attack reading of a case has come, and what usually comes next.

`read` looks at what `evidence_matrix.fill` holds and asks nothing. A step after the alert is SEEN when an attack cell the score
counts rests on a line of another stage dated after it: it adds what that cell weighs and no more, one launch is one step, and
`tie` says what hangs the line on a detection of the case. The step reached is the furthest one a detection names or a tied line
shows (`attack_tactics.furthest`, the rule every surface reads). The stages that usually follow it
(`attack_chains.USUAL_NEXT`) and were not seen say what the case's checks read of them; none of that speaks for or against the
attack.

What the Final Report says where nobody saw anything is here too: `unseen` tells a stage not seen from an UNKNOWN one,
`next_test` names what an undecided case should ask next, `verdict_of` and the two statuses make its board follow the verdict.
None of them is read by the verdict."""
from __future__ import annotations

from _common import attack_tactics, event_outcome
from agents import account_scope, announced_work, attack_chains, chain_score, checks, entity_scope, hypotheses, incident_keys, \
    task_kind
from agents.tools import deobfuscate

UNTIED = "NOT TIED (no account, machine, address or cause joins it to a detection of the case)"
CAUSE = "a causal edge"
SESSION, ACCOUNT, MACHINE, ADDRESS = ("the same account on the same machine", "the same account", "the same machine",
                                      "the same address")
ROWS, CLEAR = "ROWS, none of them shown here as a step", "NOT SEEN, the source had data"
UNANSWERED, UNASKED = "NOT ANSWERED, no check could tell", "NOT ASKED"
_CAME, _CLEAR, _NOT_RUN = "rows came back", "tested negative", "not run"
SHOWN = 2


def _names(rec: dict) -> dict:
    """The accounts, machines and addresses one detection names (`entity_scope._pivots`: never a sensor or the
    infrastructure), keyed as `chain_score.link` keys a row's. An inside server its line went to stands apart (`server`):
    what that server does next is the case's, and who else reaches it is not."""
    out: dict = {"account": set(), "machine": set(), "address": set(), "server": set()}
    kind = {"user_name": "account", "user_key": "account", "hostname": "machine", "src_ip": "address", "dst_ip": "address"}
    for r in [rec, *event_outcome.triggering_events(rec)]:
        for f, v in entity_scope._pivots({"tenant_id": rec.get("tenant_id"), **r}):
            if f in kind:
                to = "server" if f == "dst_ip" and not deobfuscate.is_public_address(v) else kind[f]
                out[to].add({"account": chain_score._actor, "address": chain_score._source}.get(kind[f], str.lower)(v))
    return out


def _detections(alert: dict) -> list:
    """(how a tie names it, what it names) of the alert, then of each member detection."""
    shared = str(alert.get("entity_value") or "")
    return [("the alert", _names(alert))] + [(entity_scope._member(m, shared)["named"], _names(m))
                                             for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]


def _joined(edges) -> set:
    """The event ids a counted causal edge joins to a detection of this case; an edge between two other cases joins none."""
    ours = lambda end: str((end.get("record") or {}).get("role") or "") in ("this case", "member")      # noqa: E731
    return {str((end.get("line") or {}).get("event_id") or "") for a, b in chain_score._edge_ends(edges)
            for end, other in ((a, b), (b, a)) if ours(other)} - {""}


def _tie(row: dict, unit: dict, names: dict) -> str:
    """What a row shares with one detection. A name every machine has its own of (`system`, `root`) is one account only on
    one machine."""
    from agents import evidence_matrix as em
    lk, entity = chain_score.link(row, unit), str(unit.get("entity") or "")
    machine = em._names_alert_entity(lk.asset or (entity if unit.get("kind") == "host" else ""), names["machine"])
    account = lk.actor in names["account"] and (
        machine or not account_scope.is_local(lk.actor, key=str(row.get("user_key") or "")))
    asked = entity if unit.get("kind") == "ip" else ""
    src, dst, asked = (chain_score._source(str(v)) if v else "" for v in (row.get("src_ip"), row.get("dst_ip"), asked))
    came = src or (asked if asked != dst else "")
    shared = ({src, dst, asked} - {""}) & names["address"] or came in names["server"]
    return (SESSION if account and machine else ACCOUNT if account else MACHINE if machine
            else ADDRESS if shared else "")


def _tied(row: dict, unit: dict, detections: list, joined: set) -> tuple:
    """(rank, how the row hangs on the case): a causal edge first, the alert before a member; (9, "") for nothing."""
    if str(row.get("event_id") or "") in joined:
        return 0, CAUSE
    order = (SESSION, ACCOUNT, MACHINE, ADDRESS)
    got = [(1 + order.index(how) + 4 * bool(i), f"{how} as {who}") for i, (who, names) in enumerate(detections)
           for how in [_tie(row, unit, names)] if how]
    return min(got, key=lambda x: x[0], default=(9, ""))


def _steps(alert: dict, got: dict, held: list, joined: set, own: list, attack: set) -> list:
    """Every dated line after the alert that a counted E2 or E3 attack cell of another stage rests on, the best first: a tied
    one, then the heavier, the closer tie, the later stage."""
    events, order = entity_scope.alert_events(alert), attack_chains.TACTIC_ORDER.index
    at, detections, out = events["last"] or events["first"], _detections(alert), []
    cells = [c for hid in sorted(attack) for c in hypotheses._independent([x for x in got["cells"] if x["hypothesis"] == hid], False)
             if hypotheses.counts(c, False) and not c.get("history") and c.get("weight_tier") in ("E2", "E3")
             and c.get("stage") and c["stage"] not in own]
    rows = [(c, u["unit"], r) for c in cells for u in held for b in u["borne"] if c["ref"] in b["refs"] for r in b["rows"]]
    for c, unit, r in rows if at is not None else ():
        lk = chain_score.link(r)
        if lk.lo is not None and lk.lo > at:
            rank, tie = _tied(r, unit, detections, joined)
            out.append({"stage": c["stage"], "check": c["check"], "kind": unit.get("kind"), "entity": unit.get("entity"),
                        "adds": int(c["weight"]), "tie": tie, "line": lk.line,
                        "_": ((rank == 9, -int(c["weight"]), rank, -order(c["stage"])), (lk.lo, entity_scope._command(r) or lk.line))})
    return sorted(out, key=lambda s: s["_"][0])


def _seen(steps: list) -> dict:
    """{stage: its best step}. One launch is one step, so a line two checks read at two stages is shown at one."""
    out, used = {}, set()
    for s in steps:
        rank_launch = s.pop("_")
        if s["stage"] not in out and rank_launch[1] not in used:
            out[s["stage"]] = s
            used.add(rank_launch[1])
    return out


def _rank(said: str) -> int:
    return {_CAME: 0, _CLEAR: 1, _NOT_RUN: 3}.get(said, 2)


def _answers(units: list) -> dict:
    """{what was said, in the matrix's own words: the checks that said it of some entry}, the best first. A check says two
    things when one account tested negative and one machine could not be read: both are told."""
    said = sorted({(_CAME if "hits" in u or u.get("state") == "below" else str(u.get("status")), u["check"]) for u in units},
                  key=lambda x: (_rank(x[0]), x))
    return {s: [c for x, c in said if x == s] for s in dict.fromkeys(x for x, _ in said)}


def _state(answers: dict) -> int:
    """How far the best check of a stage came: rows, a negative on EVERY entry it was asked of, no answer, not asked."""
    ranks: dict = {}
    for s, ids in answers.items():
        for c in ids:
            ranks.setdefault(c, set()).add(_rank(s))
    return min((0 if 0 in r else r.pop() if len(r) == 1 else 2 for r in ranks.values()), default=3)


def _unseen(stage: str, got: dict, named) -> dict:
    """What the checks of a stage read of the accounts and machines the case's detections name, which is its state. A better
    answer on another entry of the case stands beside it, and is none of these: a peer's negative is no negative of theirs."""
    units = [u for key in ("positives", "blank") for u in got[key] if u.get("stage") == stage]
    mine = _answers([u for u in units if named(u.get("entity"))])
    others = _answers([u for u in units if not named(u.get("entity"))])
    best = _state(mine)
    return {"stage": stage, "state": (ROWS, CLEAR, UNANSWERED, UNASKED)[best], "checks": mine,
            "elsewhere": {s: ids for s, ids in others.items() if _rank(s) < min(best, 2)}}


def read(alert: dict, got: dict, held: list, edges, readings: list) -> dict:
    """`{"own", "members", "reached", "doubt", "seen", "next"}`: the stages the alert names, those only its member detections
    name, the furthest step, whether only a detection that names several says so, the steps seen and what was read of the
    next ones. {} when no detection names a stage and no later step was seen."""
    from agents import evidence_matrix as em
    records = [alert, *(m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict))]
    ents = set().union(*map(em._alert_entities, records))
    attack = {h["id"] for h in [*readings, *got["readings"]] if not hypotheses._benign(h.get("benign")) and not h.get("entry")}
    named = [em._own_stages(r) for r in records]
    own, members = named[0], [s for s in attack_chains.TACTIC_ORDER if s not in named[0] and any(s in x for x in named[1:])]
    seen = _seen(_steps(alert, got, held, _joined(edges), [*own, *members], attack))
    known = {*own, *members, *(s for s, x in seen.items() if x["tie"])}
    if not (known or seen):
        return {}
    reached = attack_tactics.furthest(known)
    return {"own": own, "members": members, "reached": reached, "doubt": reached not in seen and bool(known) and [reached] not in named,
            "seen": [seen[s] for s in attack_chains.TACTIC_ORDER if s in seen],
            "next": [_unseen(s, got, lambda v: em._names_alert_entity(v, ents))
                     for s in attack_chains.USUAL_NEXT.get(reached, ()) if s not in known and s not in seen]}


def _name(stage: str) -> str:
    return f"{attack_chains.TACTIC_NAMES.get(stage, stage)} ({stage})"


def _head(path: dict) -> str:
    names = lambda stages: ", ".join(map(_name, stages))      # noqa: E731
    said = [f"The alert itself names {names(path['own']) or 'no step'}",
            *([f"its member detections {'add' if path['own'] else 'name'} {names(path['members'])}"] if path["members"] else [])]
    reached = (f"if this is an attack it reached {_name(path['reached'])}" if path["reached"]
               else "no detection names a step and no line below is tied to one, so how far an attack got is UNKNOWN")
    return (f"ATTACK PATH: {reached}. {'; '.join(said)}."
            + (" The detection that names it names several steps, so its line may show only an earlier one." if path["doubt"] else ""))


def _said(answers: dict) -> str:
    return "; ".join(f"{s}: " + ", ".join(f"`{c}`" for c in ids[:SHOWN]) + (f" and {len(ids) - SHOWN} more" if len(ids) > SHOWN else "")
                     for s, ids in answers.items())


def _next_line(n: dict) -> str:
    none = ("no check of it was asked of what the case's detections name"
            if any(c.get("stage") == n["stage"] for c in checks.catalogue().values()) else "the catalogue holds no check of this stage")
    return (f"- USUAL NEXT, {_name(n['stage'])}: {n['state']} ({_said(n['checks']) or none})"
            + (f"; on other entries of the case, {_said(n['elsewhere'])}" if n["elsewhere"] else ""))


def lines(path: dict | None) -> list:
    """The path in words, for Kira, VERA and the report; [] when it was not read at all (None)."""
    if path is None:
        return []
    if not path:
        return ["ATTACK PATH: no detection of the case names a step, so how far an attack got is UNKNOWN."]
    out = [_head(path)]
    out += [f"- SEEN after the alert, {_name(s['stage'])}: `{s['check']}` on {s['kind']} `{s['entity']}`, weighs {s['adds']} toward an attack, "
            f"{'tied by ' + s['tie'] if s['tie'] else UNTIED}: `{s['line']}`" for s in path["seen"]]
    out += [_next_line(n) for n in path["next"]]
    if path["next"]:
        return out + ["- A usual next step is a question. Not seen, not answered or not asked says nothing against the attack."]
    last = path["reached"] and not attack_chains.USUAL_NEXT.get(path["reached"])
    return out + ([f"- {_name(path['reached'])} is the last step of the chain: no next one to ask for."] if last else [])


def ask(scope: dict | None) -> str:
    """The path and the job for VERA, and where to look first; "" when neither was read."""
    sc = scope if isinstance(scope, dict) else {}
    said = lines(sc.get("path")) + announced_work.lines(sc.get("work") or {}, sc.get("chains") or {})
    if (sc.get("path") or {}).get("next"):
        said.append("Look first for a line of a USUAL NEXT stage tied to the step reached by account, machine or cause. "
                    "If none, say which source had data and which was blind.")
    return "\n".join(said)


def unseen(not_seen: list, census: dict | None) -> tuple:
    """(the stages NOT SEEN, those that are UNKNOWN) of a report's list of stages no line shows. A stage is not seen when
    a check of it answered, or found nothing in a source counted to hold lines; every other says nothing. The census does
    not name a negative whose source was not counted, so one of them (`unprobed`) leaves every negative of it unknown."""
    c = census if isinstance(census, dict) else {}
    read = {"answered"} if c.get("unprobed") else {"answered", "negative"}
    clear = [n for n in not_seen if read & set((c.get("stages") or {}).get(n["tactic"]) or {})]
    return [_half_read(n, c["stages"][n["tactic"]]) for n in clear], [n for n in not_seen if n not in clear]


def _half_read(stage: dict, by: dict) -> dict:
    """A stage not seen, saying how many of its checks no source answered."""
    unread = {cid for state in ("blind", "failed", "refused", "void", "not-rendered") for cid in by.get(state) or ()}
    asked = {cid for ids in by.values() for cid in ids}
    return dict(stage, when=f"{stage['when']}; {len(unread)} of its {len(asked)} checks had no answer") if unread else stage


def unknown_md(stages: list, census: dict | None) -> str:
    """The stages nothing can be said of, each with what its checks met; "" for none."""
    asked = (census if isinstance(census, dict) else {}).get("stages") or {}
    said = [f"{n['name']} ({n['tactic']}): "
            + (_said({s: list(by) for s, by in (asked.get(n["tactic"]) or {}).items()}) or "no check of it ran") for n in stages]
    return ("**UNKNOWN, not \"not seen\"** (no source that would show these stages was read and had lines): "
            + "; ".join(said) + ".") if said else ""


_TO_ASK = ("not-run", "failed", "void", "refused", "not-rendered")
_ASK = {**dict.fromkeys(_TO_ASK, "Ask it: it was not answered on this run."),
        "no-record": "The source was read and no line of it names this entity: find the name it writes for the entity, then ask again.",
        "blind": "The source had no line of this kind: confirm it is collected for the window, then ask."}
_CHECK_IT = "The answer cannot be relied on: confirm the source is whole for the window, then ask again."
_CLUSTER = {"cloud_audit", "runtime", "pod_log"}


def _weight(check: dict) -> int:
    """What rows of a check would add toward an attack: 0 for one that bears on none."""
    from agents import evidence_matrix as em
    return max((em.WEIGHT_TIERS.get(d["weight_tier"], 0) for d in em.declarations(check)
                if d["tests"] == "support" and d["reading"] == "malicious"), default=0)


def _elsewhere(kind: str, entity: str, needs: set) -> bool:
    """Whether the answer is not to be had of this entity: an address outside has no logs here to read, and no source but
    the cluster's names a service account."""
    return (kind == "ip" and deobfuscate.is_public_address(entity)
            or entity.startswith(incident_keys._K8S_SERVICE_ACCOUNT) and not needs & _CLUSTER)


def _promise(needs: set, state: str, heard: dict, entry: str) -> int:
    """0 for a source that answered on this case, though not of this entity; 1 for one it has not heard from; 2 for one that
    gave rows of this entity and none of this kind, which is close to a no."""
    if state != "blind" and needs & heard.get(entry, set()):
        return 2
    return 0 if needs & set().union(*heard.values()) else 1


def open_tests(census: dict | None) -> list:
    """Every check × entity the case still owes an answer on whose rows would weigh toward an attack, the one to do first
    first: one that only has to be asked, one this entity can answer, one of the playbooks the case ran or cites, the
    source that promises most (`_promise`), the stage that usually comes next, the heavier, the alert's own entity."""
    c, known = census if isinstance(census, dict) else {}, checks.catalogue()
    scope, stages, order, heard, out = c.get("scope") or {}, c.get("stages") or {}, list(known), {}, []
    after = [n["stage"] for n in (scope.get("path") or {}).get("next") or []]
    family = {g.get("family") for g in c.get("gaps") or []} | {str(x["check"]).split(".")[0] for x in c.get("cited") or []}
    for x in c.get("cited") or []:
        heard.setdefault(x.get("id"), set()).update(known.get(x["check"], {}).get("needs") or ())
    owed = [(spot, known.get(x["check"]) or {}, x) for spot in scope.get("unverified_blind_spots") or [] for x in spot["checks"]]
    for spot, check, x in owed:
        cid, state, stage, needs = x["check"], x["status"], str(check.get("stage") or ""), set(check.get("needs") or ())
        kind, entity, entry = (str(spot.get(k) or "") for k in ("kind", "entity", "id"))
        why = str(((stages.get(stage) or {}).get(state) or {}).get(cid) or "")
        if not _weight(check) or why.startswith(checks.NO_NEW_INFORMATION):
            continue
        if state == "no-record" and entity.lower() not in why.lower():
            why = ""
        number = "".join(ch for ch in entry if ch.isdigit())
        rank = (state not in _TO_ASK, _elsewhere(kind, entity, needs), cid.split(".")[0] not in family,
                _promise(needs, state, heard, entry), after.index(stage) if stage in after else len(after),
                -_weight(check), int(number or 99), order.index(cid))
        out.append((rank, {"check": cid, "question": check.get("question") or "", "stage": stage, "state": state, "kind": kind,
                           "entity": entity, "id": entry, "source": checks.needs_text(check), "why": why,
                           "if_attack": check.get("supports") or "", "if_business": check.get("refutes") or ""}))
    return [t for _, t in sorted(out, key=lambda x: x[0])]


def next_test(census: dict | None) -> dict:
    """The one test an undecided case should do next, from what its own checks left open: `{"check", "question", "stage",
    "state", "kind", "entity", "id", "source", "why", "if_attack", "if_business"}`. {} when none is open, or when the
    checks did not run."""
    return next(iter(open_tests(census)), {})


def next_test_md(census: dict | None) -> str:
    """`next_test` in words: the check and the entity, the log source that holds the answer, how to get it, and what rows and
    no rows would mean."""
    t = next_test(census)
    if not t:
        ran = bool((census if isinstance(census, dict) else {}).get("stages"))
        return ("UNKNOWN: " + ("no check that weighs toward an attack is left open, so none of the catalogue's would decide this case."
                               if ran else "the playbook checks did not run on this case, so what is left to ask is not known."))
    meant = [f"**{label}:** {t[k]}" for label, k in (("If an attack", "if_attack"), ("If ordinary work", "if_business")) if t[k]]
    return "\n".join([f"**Check** `{t['check']}` on {t['kind']} `{t['entity']}` ({t['id']}): {t['question']}",
                      f"**Log source:** {t['source']}",
                      f"**State now:** {t['state']}. {_ASK.get(t['state'], _CHECK_IT)}" + (f" ({t['why']})" if t["why"] else ""), *meant])


STANDING = {"TP": "**Attack confirmed**", "FP": "**Not an attack** — no response is called for",
            "REVIEW": "**Undecided** — an analyst decides; the next test is in section 8"}
_ENDED = {"TP": "attack confirmed", "FP": "not an attack", "REVIEW": "undecided"}
_RESPONSE = {"FP": "➖ Not needed", "REVIEW": "⬜ Waits for a verdict"}


def standing(verdict: str, tasks: list) -> str:
    """Where the case stands under a verdict that calls for no response yet, with the response work that began before it."""
    begun = sum(task_kind.is_response(t.get("task_title", "")) and str(t.get("task_status", "")).lower() not in ("", "to do", "canceled")
                for t in tasks or [])
    return STANDING[verdict] + (f". {begun} response task(s) already began or finished: decide whether to undo them" if begun else "")


def verdict_of(report: dict | None) -> str:
    """The verdict a report gives, "" when it gives none: a case without one is still being worked on."""
    r = report if isinstance(report, dict) else {}
    said = str(r.get("proposed_verdict") or r.get("verdict") or "").upper()
    return said if said in STANDING else ""


def investigated(status: str, verdict: str, left: int) -> str:
    """The investigation's status: `status` until there is a verdict, then how it ended. `left`: the agents' tasks nobody
    began, which a finished investigation has none of."""
    if not verdict:
        return status
    if left:
        return f"🟠 Ended with {left} task(s) not run — {_ENDED[verdict]}"
    return f"{'🟠 Ended' if verdict == 'REVIEW' else '✅ Complete'} — {_ENDED[verdict]}"


def response_status(status: str, verdict: str, begun: bool) -> str:
    """A response phase's status under the verdict: work that began is said as it stands, whatever the verdict."""
    return status if begun else _RESPONSE.get(verdict, status)
