"""Merge or separate, proposed after Kira concludes a case.

For each other incident on the case's host — the rows of the host view the run was given (`iris_enrich.host_incident`,
K1), grouped by the incident each belongs to now — one proposal is formed from the edge round K2 kept on the verdict
row (`checks.census` → `edges`, `causal_edges.census`):

  * MERGE is proposed when K2 recorded a counting link between a record of this case (its own detection, an
    umbrella's members) and a record of that incident. Code ACCEPTS it only when it re-checks one such link: its join
    is strong in the shipped catalogue and compared every part of the value; each line is among the lines the store
    kept from the check task that read it (`task_results.facts_json`, written by TORA from the rows) and carries the
    stated value under the join's form; the two lines are two events; each line is of the record it is cited for —
    one of its events, or, for a record naming none, on its host within its time and then no other record's own
    event and, on another case's record, one of the events that case's own detection fired on (unless it names
    none) — so each line is in the evidence of its case; an ordered join's cause line is not after its effect line; a
    same-host join's two lines are on one machine. K2's own verdict on the link is not taken as given, and no
    model's word is read at all. A weak join — a shared public address or name — is kept as support and never carries
    a merge.
  * SEPARATE otherwise: which edge checks ran between the two incidents' stages and what each answered, the links that
    did not count and why, the links code refused and why, the stages that were BLIND, and the links that tie the
    other incident to a third one rather than to this case.

Nothing here folds: each proposal is recorded and shown with what a merge does, and the bridge applies a MERGE code
accepted through its one fold path (`cep_iris_bridge.app._apply_merge`).
"""
from __future__ import annotations

import json
from datetime import timedelta

from agents import attack_chains, causal_edges, checks, entity_scope, host_key, task_kind

STATE = "fold_proposal"
MERGE, SEPARATE = "MERGE", "SEPARATE"
OWN_ROLES = ("this case", "member")
_SLACK = timedelta(seconds=1)
_LIFE_ENDED = ("closed", "deleted")


def _short(check_id) -> str:
    return str(check_id or "").split(".", 1)[-1]


def _shown(value) -> str:
    return json.dumps(value, default=str, ensure_ascii=False)




def _ts(value):
    return entity_scope.parse_ts(value) if value not in (None, "") else None


def _join(check_id: str, name: str) -> dict:
    """The join `name` of pair check `check_id` as the shipped catalogue declares it, {} when it declares none."""
    c = checks.pair_catalogue().get(check_id) or {}
    return next((j for j in c.get("joins") or [] if isinstance(j, dict) and j.get("name") == name), {})


def edge_state(checks_census) -> str:
    """"" when the verdict row holds an edge round that ran, else why no edge can be judged on it."""
    c = checks_census if isinstance(checks_census, dict) else {}
    e = c.get("edges")
    if not isinstance(e, dict):
        return f"the edge checks did not run: {c.get('error') or c.get('note') or 'the verdict row holds no edge round'}"
    if e.get("error"):
        return f"the edge round did not run: {e['error']}"
    return ""


def to_read(checks_census, case_id: int) -> tuple:
    """(the other cases whose check tasks a counting link of this case cites a line from, the other cases such a
    link's record is of and names no event): the stored facts of the first and the own record of the second are what
    the re-check holds the links that could carry a merge to. A record naming its events carries them."""
    e = (checks_census or {}).get("edges") if isinstance(checks_census, dict) else None
    own = {r.get("ref") for r in (e or {}).get("records") or [] if r.get("role") in OWN_ROLES}
    links = [x for p in (e or {}).get("pairs") or [] for x in p.get("links") or [] if isinstance(x, dict)
             and x.get("counts")
             and own & {((x.get(w) or {}).get("record") or {}).get("ref") for w in ("cause", "effect")}]
    tasks = {int(s["task_case_id"]) for x in links for s in (x.get("cause") or {}, x.get("effect") or {})
             if str(s.get("task_case_id") or "").isdigit() and int(s["task_case_id"]) != int(case_id)}
    refs = {((x.get(w) or {}).get("record") or {}).get("ref") for x in links for w in ("cause", "effect")}
    cases = {r["case_id"] for r in (e or {}).get("records") or [] if r.get("ref") in refs
             and r.get("role") not in OWN_ROLES and isinstance(r.get("case_id"), int) and not r.get("event_ids")}
    return sorted(tasks), sorted(cases)


def _stages(edges: dict) -> list:
    """The edge round's stages: as the census keeps them, else from its records' stages (a census written before
    the stages were kept)."""
    if isinstance(edges.get("stages"), list):
        return edges["stages"]
    out = []
    for t in attack_chains.TACTIC_ORDER:
        refs = [r["ref"] for r in edges.get("records") or [] if r.get("tactic") == t]
        if refs:
            out.append({"id": f"S{len(out) + 1}", "tactic": t, "name": attack_chains.TACTIC_NAMES.get(t, t),
                        "records": refs, "why": ""})
    return out



def _said(ln: dict) -> str:
    return f"`{ln.get('event_id') or 'no event id'}` {ln.get('time') or '—'} on `{ln.get('host') or '—'}`"


def _stored(side: dict, fact: str, value, form: str, ev: dict) -> tuple:
    """("", "") when the side's line is among the stored `fact` lines of the task that read it and carries `value`;
    else (code, why)."""
    task = side.get("task_id")
    where = int(side["task_case_id"]) if str(side.get("task_case_id") or "").isdigit() else int(ev["case_id"])
    ln = side.get("line") or {}
    if not str(task or "").isdigit():
        return "evidence-unread", f"the line {_said(ln)} names no check task holding its rows"
    if where in ev["unread"]:
        return "evidence-unread", f"the task census of case #{where} could not be read ({ev['unread'][where]})"
    facts = ev["facts"].get((where, int(task)))
    on = task_kind.task_ref(task, fact)
    if not isinstance(facts, dict):
        return "evidence-unread", f"{on} of case #{where} has no facts in the store's task census"
    lines = facts.get(fact)
    if not isinstance(lines, list):
        return "line-absent", f"{on}'s stored facts hold no `{fact}`"
    host = host_key.key_of(ln.get("host"))
    same = [e for e in lines if isinstance(e, dict) and host_key.key_of(e.get("host")) == host
            and all(str(e.get(k) or "") == str(ln.get(k) or "") for k in ("time", "event_id", "rule_id"))]
    if not same:
        return "line-absent", f"the line {_said(ln)} is not among {on}'s stored `{fact}` lines"
    want = [causal_edges._form(v, form) for v in value or []]
    if any([causal_edges._form(v, form) for v in e.get("value") or []] == want for e in same):
        return "", ""
    return ("value-differs", f"{on}'s stored line {_said(ln)} carries `{_shown(same[0].get('value'))}`, not "
                             f"the stated `{_shown(value)}`")


def _of_record(side: dict, ev: dict) -> tuple:
    """(how the side's line is of the record it is cited for, code, why). By K2's own rule (`causal_edges._owner`)
    run again over the record as the verdict row keeps it, never the record K2 named; then a line placed by host and
    time must be no other record's own event, and, on a record of another case, one of the events that case's own
    detection fired on — `own event` — unless that detection names none. The line is then in the evidence of its
    case."""
    ln = side.get("line") or {}
    eid = str(ln.get("event_id") or "")
    rec = ev["records"].get((side.get("record") or {}).get("ref"))
    if not rec:
        return "", "record-mismatch", "the line maps to no record of the edge round"
    ids = [str(x) for x in rec.get("event_ids") or []]
    lo, hi = _ts(rec.get("lo")), _ts(rec.get("hi"))
    if not ids and (lo is None or hi is None):
        return "", "record-mismatch", f"{rec.get('ref')} names no event and carries no time to hold {_said(ln)} to"
    r = dict(rec, event_ids=ids, lo=lo, hi=hi, why=rec.get("why") or "", host=str(rec.get("host") or ""))
    if causal_edges._owner({"records": [r]}, ln, ev["pad"] + _SLACK) is None:
        return "", "record-mismatch", (f"the line {_said(ln)} is not of {rec.get('ref')}: "
                                       + ("not one of its events" if ids else
                                          f"not on its host `{rec.get('host') or '—'}` within its time"))
    if eid and eid in ids:
        return "event id", "", ""
    other = next((x for x in ev["records"].values() if x.get("ref") != rec.get("ref")
                  and eid and eid in [str(i) for i in x.get("event_ids") or []]), None)
    if other:
        return "", "other-record", (f"the line {_said(ln)}, placed on {rec.get('ref')} by host and time, is "
                                    f"{other['ref']}'s own event ({other.get('label')})")
    cid = rec.get("case_id")
    if rec.get("role") in OWN_ROLES or not isinstance(cid, int):
        return "host and time", "", ""
    own = ev["events"].get(cid)
    if own is None:
        return "", "evidence-unread", f"case #{cid}'s own record could not be read to hold {_said(ln)} to"
    if not own:
        return "host and time", "", ""
    if eid in own:
        return "own event", "", ""
    return "", "not-own-event", (f"the line {_said(ln)} is on case #{cid}'s host in its time and is none of the "
                                 f"{len(own)} event(s) its detection fired on")


def recheck(link: dict, ev: dict) -> dict:
    """Code's re-check of one link K2 recorded: `{code, why, attributed}` — `code` "" when it can carry a merge,
    `weak` when every check holds but its join only supports one, else what failed."""
    cid, name = str(link.get("check") or ""), str(link.get("join") or "")
    jn = _join(cid, name)
    out = {"code": "", "why": "", "attributed": {}}
    if not jn:
        return dict(out, code="join-unknown", why=f"the catalogue declares no join `{name}` of `{cid}`")
    value = link.get("value")
    form = str(jn.get("form") or "lower")
    ca, ef = (link.get("cause") or {}).get("line") or {}, (link.get("effect") or {}).get("line") or {}
    if all(str(ca.get(k) or "") == str(ef.get(k) or "") for k in ("time", "event_id", "rule_id")) \
            and host_key.key_of(ca.get("host")) == host_key.key_of(ef.get("host")):
        return dict(out, code="same-line", why=f"both sides cite one line, {_said(ca)}: a link joins two events")
    for which, fact in (("cause", jn.get("cause")), ("effect", jn.get("effect"))):
        side = link.get(which) or {}
        code, why = _stored(side, f"{cid}.{fact}", value, form, ev)
        if code:
            return dict(out, code=code, why=f"{which}: {why}")
        how, code, why = _of_record(side, ev)
        if code:
            return dict(out, code=code, why=f"{which}: {why}")
        out["attributed"][which] = how
    if list(link.get("compared") or []) != list(range(1, len(value or []) + 1)):
        return dict(out, code="partial", why="compared on part " + ", ".join(str(i) for i in link.get("compared") or [])
                    + " of the value only")
    if jn.get("same_host") and (not host_key.key_of(ca.get("host"))
                                or host_key.key_of(ca.get("host")) != host_key.key_of(ef.get("host"))):
        return dict(out, code="host-differs", why=f"a same-machine join on `{ca.get('host')}` and `{ef.get('host')}`")
    tc, te = _ts(ca.get("time")), _ts(ef.get("time"))
    if jn.get("ordered") and (tc is None or te is None or tc > te):
        return dict(out, code="order", why=f"the cause line {ca.get('time') or 'untimed'} is not before the effect "
                                           f"line {ef.get('time') or 'untimed'}")
    if not jn.get("strong"):
        return dict(out, code="weak", why=f"a `{name}` link supports a merge and never carries one: "
                                          f"{jn.get('means') or 'a weak join'}")
    return out



def _targets(view) -> tuple:
    """(the other incidents on the host, each `{incident_case_id, rows}` in the view's order; why there are none to
    judge, "" when the view was read)."""
    if not isinstance(view, dict):
        return [], "the host view was not given: the host's other cases were not looked at"
    if view.get("error") or not isinstance(view.get("rows"), list):
        return [], f"NOT CHECKED — {view.get('error') or 'the host view carries no rows'}"
    by: dict = {}
    for r in view["rows"]:
        if not isinstance(r, dict):
            continue
        inc = r.get("incident_case_id") if isinstance(r.get("incident_case_id"), int) else \
            r.get("case_id") if isinstance(r.get("case_id"), int) else None
        if inc is not None:
            by.setdefault(inc, []).append(r)
    return [{"incident_case_id": i, "rows": rows} for i, rows in by.items()], ""


def _target(t: dict) -> dict:
    rows = t["rows"]
    return {"incident_case_id": t["incident_case_id"],
            "cases": sorted({r["case_id"] for r in rows if isinstance(r.get("case_id"), int)}),
            "kind": "campaign" if any(r.get("kind") in ("campaign", "absorbed") or
                                      r.get("incident_case_id") not in (None, r.get("case_id")) for r in rows)
            else "case",
            "absorbed": sum(int(r.get("absorbed") or 0) for r in rows),
            "detections": list(dict.fromkeys(str(r.get("detection") or "") for r in rows)),
            "hosts": list(dict.fromkeys(str(r.get("host") or "") for r in rows)),
            "stages": list(dict.fromkeys(s for r in rows for s in r.get("stages") or [])),
            "lifecycle": list(dict.fromkeys(str(r.get("lifecycle") or "not read") for r in rows
                                            if r.get("case_id") in (None, t["incident_case_id"]))) or ["not read"],
            "found_by": list(dict.fromkeys(str(r.get("found_by") or "") for r in rows))}


def _would(umbrella: bool, case_id: int, tg: dict) -> str:
    """What the bridge does with an accepted MERGE (`_apply_merge`): the later-opened incident folds into the
    earlier-opened one, its container, through the one fold path."""
    inc = tg["incident_case_id"]
    if any(x in _LIFE_ENDED for x in tg["lifecycle"]):
        return f"nothing: case #{inc} is {'/'.join(tg['lifecycle'])}, and an analyst's close stands"
    first, later = sorted((int(case_id), int(inc)))
    carried = (umbrella and later == int(case_id)) or (tg["kind"] == "campaign" and later == int(inc))
    return (f"fold #{later} into #{first}, the earlier-opened: its work moves there"
            + (", with the cases folded into it," if carried else "") + f" and it closes Merged into #{first}")


def _link_text(x: dict) -> str:
    ca, ef = x.get("cause") or {}, x.get("effect") or {}

    def side(s, how):
        ln = s.get("line") or {}
        rec = s.get("record") or {}
        return (f"{rec.get('ref') or '—'} `{ln.get('event_id') or 'no event id'}` {ln.get('time') or '—'} on "
                f"`{ln.get('host') or '—'}`" + (f" (by {how})" if how else ""))
    att = (x.get("recheck") or {}).get("attributed") or {}
    return (f"`{_short(x.get('check'))}`/`{x.get('join')}` on `{_shown(x.get('value'))}` — cause "
            f"{side(ca, att.get('cause'))}, effect {side(ef, att.get('effect'))}")


def _pair_name(p: dict) -> str:
    return f"{p.get('from_name')} → {p.get('to_name')}"


def _checks_said(xy: list) -> list:
    """What each edge check answered on each recorded pair of the two incidents' stages."""
    return [{"pair": _pair_name(p), "check": cid, "status": c.get("status"), "why": c.get("why") or "",
             **({"links": c.get("links"), "counted": c.get("counted")} if "links" in c else {})}
            for p in xy for cid, c in (p.get("checks") or {}).items()]


def _one(case_id: int, umbrella: bool, t: dict, edges: dict, state: str, ev: dict) -> dict:
    tg = _target(t)
    inc = tg["incident_case_id"]
    recs = edges.get("records") or []
    by_ref = {r.get("ref"): r for r in recs if isinstance(r, dict)}
    own = {r["ref"] for r in recs if r.get("role") in OWN_ROLES}
    theirs = {r["ref"] for r in recs if r.get("role") not in OWN_ROLES and
              (r.get("incident_case_id") == inc or (r.get("incident_case_id") is None and r.get("case_id") == inc))}
    p = {"case_id": int(case_id), "key": f"case-{inc}", "target": tg, "edges": [], "support": [],
         "not_counting": [], "refused": [], "elsewhere": [], "checks": [], "blind": [], "reasons": []}
    why: list = []
    if state:
        p["reasons"].append("edges-not-run")
        why.append(state)
    elif not theirs:
        p["reasons"].append("not-in-round")
        why.append(f"the edge round held no record of case #{inc}: the host view it was given did not list it")
    else:
        st = _stages(edges)
        x_t = {by_ref[r]["tactic"] for r in own if by_ref[r].get("tactic")}
        y_t = {by_ref[r]["tactic"] for r in theirs if by_ref[r].get("tactic")}
        pairs = edges.get("pairs") or []
        xy = [q for q in pairs if (q.get("from") in x_t and q.get("to") in y_t)
              or (q.get("from") in y_t and q.get("to") in x_t)]
        p["checks"] = _checks_said(xy)
        names = {s.get("id"): s for s in st}
        mine = {s.get("id") for s in st if set(s.get("records") or []) & (own | theirs)}
        p["blind"] = [{"stage": (names.get(x.get("stage")) or {}).get("name") or x.get("stage"),
                       "check": x.get("check"), "why": x.get("why") or ""}
                      for x in edges.get("stage_checks") or [] if x.get("status") == "blind" and x.get("stage") in mine]
        p["blind"] += [{"stage": s.get("name"), "check": "*", "why": s.get("why")} for s in st
                       if s.get("id") in mine and s.get("why")]
        for q in pairs:
            for x in q.get("links") or []:
                a, b = ((x.get("cause") or {}).get("record") or {}).get("ref"), \
                    ((x.get("effect") or {}).get("record") or {}).get("ref")
                if {a, b} & own and {a, b} & theirs:
                    x = dict(x, pair=_pair_name(q), recheck=recheck(x, ev))
                    code = x["recheck"]["code"]
                    if code == "weak":
                        p["support"].append(x)
                    elif not x.get("counts"):
                        p["not_counting"].append(x)
                    elif code:
                        p["refused"].append(x)
                    else:
                        p["edges"].append(x)
                elif x.get("counts") and {a, b} & theirs and not {a, b} & own:
                    other = next((by_ref.get(r) or {} for r in (a, b) if r not in theirs), {})
                    if other:
                        p["elsewhere"].append({"pair": _pair_name(q), "check": x.get("check"), "join": x.get("join"),
                                               "value": x.get("value"),
                                               "with": other.get("incident_case_id") or other.get("case_id")})
        if not x_t:
            p["reasons"].append("this-case-no-stage")
            why.append("this case's records declare no kill-chain stage, so K2 placed none of them on a stage")
        elif not y_t:
            p["reasons"].append("no-stage")
            why.append(f"case #{inc}'s detection declares no kill-chain stage, so K2 placed it on none")
        elif not (x_t - y_t or y_t - x_t) and len(x_t) == 1:
            p["reasons"].append("same-stage")
            why.append(f"both sit only at {(names.get(next(iter(mine), '')) or {}).get('name') or 'one stage'}: K2 "
                       f"joins two stages, never two records of one")
        elif xy:
            ran = "; ".join(f"{q_name}: " + ", ".join(f"`{_short(c['check'])}` {c['status']}"
                                                       + (f" ({c['why']})" if c["why"] else "") for c in cs)
                            for q_name, cs in _by_pair(p["checks"]))
            why.append(f"edge checks between this case's stages and case #{inc}'s — {ran}")
        else:
            why.append(f"no pair of this case's stages and case #{inc}'s was recorded: K2 records a pair across "
                       f"another stage only when it links")
        if p["refused"]:
            p["reasons"].append("refused")
            why.append(f"{len(p['refused'])} counting link(s) refused by code: "
                       + "; ".join(f"{_link_text(x)}: {x['recheck']['why']}" for x in p["refused"]))
        if p["not_counting"]:
            p["reasons"].append("not-counting")
            why.append("link(s) that do not count: " + "; ".join(f"{_link_text(x)}: {x.get('why')}"
                                                                    for x in p["not_counting"]))
        if p["support"] and not p["edges"]:
            p["reasons"].append("weak-only")
            why.append("weak link(s) only, each supporting and none carrying a merge: "
                       + "; ".join(_link_text(x) for x in p["support"]))
        if p["elsewhere"]:
            p["reasons"].append("linked-elsewhere")
            why.append(f"case #{inc}'s counting links join case(s) "
                       + ", ".join(f"#{w}" for w in dict.fromkeys(e["with"] for e in p["elsewhere"]))
                       + ", not this one: those cases' own conclusions propose on them")
        if p["blind"]:
            p["reasons"].append("blind")
            why.append("BLIND: " + "; ".join(f"{b['stage']} `{_short(b['check'])}` — {b['why']}" for b in p["blind"]))
        if not p["reasons"] and not p["edges"]:
            p["reasons"].append("unread" if p["checks"] and all(c["status"] == "unread" for c in p["checks"])
                                else "no-link")
    p["proposed"] = MERGE if p["edges"] or p["refused"] else SEPARATE
    p["decision"] = MERGE if p["edges"] else SEPARATE
    p["accepted"] = bool(p["edges"])
    if p["decision"] == MERGE:
        p["reasons"] = []
    p["why"] = " · ".join(why) if p["decision"] == SEPARATE else (
        f"{len(p['edges'])} edge(s) re-checked by code: " + "; ".join(_link_text(x) for x in p["edges"]))
    p["would"] = _would(umbrella, case_id, tg) if p["decision"] == MERGE else "keep the two linked, not merged"
    return p


def _by_pair(rows: list) -> list:
    out: dict = {}
    for c in rows:
        out.setdefault(c["pair"], []).append(c)
    return list(out.items())


def propose(case_id: int, checks_census: dict | None, view: dict | None, evidence: dict, umbrella: bool = False,
            run_id: str = "", unread: dict | None = None, events: dict | None = None) -> list:
    """One proposal per other incident in the host view (`_one`), each `{run_id, case_id, key, target,
    proposed, decision, accepted, edges, support, not_counting, refused, elsewhere, checks, blind, reasons, why,
    would, folded}`; with no incident to judge, one marker (`key` `view` when the view could not be read, `none` when
    the host holds no other). `evidence` is `{(case id, task id): the facts the store kept from that task}`, `unread`
    `{case id: why}` for a task census that could not be read, `events` `{case id: the events its own detection fired
    on, None when its record could not be read}` for the cases `to_read` names."""
    ck = checks_census if isinstance(checks_census, dict) else {}
    edges = ck.get("edges") if isinstance(ck.get("edges"), dict) else {}
    state = edge_state(ck)
    base = {"run_id": str(run_id or ""), "folded": False, "edge_state": state}
    targets, none_why = _targets(view)
    if not targets:
        key = "view" if none_why else "none"
        return [dict(base, case_id=int(case_id), key=key, proposed=None, decision=None, accepted=False,
                     reasons=["view-unread"] if none_why else [], target=None,
                     why=none_why or "no other case or absorbed detection is on the host within the window")]
    ev = {"facts": evidence or {}, "unread": dict(unread or {}), "events": dict(events or {}), "case_id": int(case_id),
          "pad": causal_edges._pad(), "records": {r.get("ref"): r for r in edges.get("records") or []
                                                  if isinstance(r, dict)}}
    return [dict(base, **_one(case_id, umbrella, t, edges, state, ev)) for t in targets]



def shown(p: dict) -> bool:
    """Whether a proposal gets a line on the case: every one but the marker of a host with no other case."""
    return p.get("key") != "none"


def _target_label(p: dict) -> str:
    tg = p.get("target") or {}
    inc = tg.get("incident_case_id")
    if not tg:
        return "the host's other cases"
    if tg.get("kind") == "campaign":
        return f"incident #{inc}" + (f" ({tg['absorbed']} absorbed detection(s) on the host)" if tg.get("absorbed")
                                     else "")
    return f"case #{inc}"


def summary_entry(p: dict) -> dict:
    """The platform's Summary line of one proposal: `{"kind": "fold_proposal", …}`."""
    if p.get("decision") is None:
        said = f"NOT FORMED — {p.get('why')}"
    elif p.get("decision") == MERGE:
        said = f"MERGE, accepted by code — {p.get('why')} · the platform applies it: {p.get('would')}"
    else:
        said = f"SEPARATE — {p.get('why')}"
    return {"kind": "fold_proposal", "target": _target_label(p), "said": said}


def tally(proposals: list) -> dict:
    """The counts of one run's proposals: formed, MERGE proposed, accepted by code, refused (by the re-check's code),
    SEPARATE (by reason), the BLIND stages named, and the runs that formed none (by why)."""
    t = {"proposals": 0, "merge_proposed": 0, "accepted": 0, "refused": 0, "refused_why": {}, "separate": 0,
         "separate_why": {}, "blind": 0, "unformed": 0, "no_other_case": 0}
    for p in proposals or []:
        if not isinstance(p, dict):
            continue
        if p.get("key") == "none":
            t["no_other_case"] += 1
            continue
        if p.get("decision") is None:
            t["unformed"] += 1
            continue
        t["proposals"] += 1
        t["blind"] += len(p.get("blind") or [])
        if p.get("proposed") == MERGE:
            t["merge_proposed"] += 1
        if p.get("decision") == MERGE:
            t["accepted"] += 1
            continue
        if p.get("proposed") == MERGE:
            t["refused"] += 1
            for x in p.get("refused") or []:
                code = (x.get("recheck") or {}).get("code") or "?"
                t["refused_why"][code] = t["refused_why"].get(code, 0) + 1
        t["separate"] += 1
        for r in p.get("reasons") or ["no-link"]:
            t["separate_why"][r] = t["separate_why"].get(r, 0) + 1
    return t
