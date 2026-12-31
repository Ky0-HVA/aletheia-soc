"""The business chain and the attack chain a case's collected rows draw, and which side they favour.

`evidence_matrix.fill` hands every answered check's rows here, with the rows each declared bearing bore on. Each row is a
`Link`: who (`actor`), from where (`source`), with what (`client`), did what (`action`) to which namespace or object
(`target`), and when (`lo`..`hi`, an aggregate's first and last seen). Its side is the bearing it fell under: malicious
(a bearing toward an attack), benign (toward the benign side), neutral (no bearing), or the alert's own event: an
event of the alert the case was opened on (`entity_scope.alert_events`). The event of a campaign member at another stage
or on another entity is no such thing: it keeps the side a check gives it, and carries the member
and rule it came from (`member`). A member that is the alert firing again is read with the alert: its event is the
alert's own.

- The business chain is the session that runs through the alert: the alert's account, from one source, its links no
  further apart than `GAP`. Only links a check bore toward the benign side are its steps, its continuity and its weight:
  neutral links and the alert's own events only bridge its gaps, and an aggregate whose times run across the alert says
  nothing of where it sits. A member detection's event no check bore toward an attack is read as the alert's own are
  (`_raised`): it bridges, it is no step, and one that departs from the session breaks it. Its cell rests only on
  benign steps after the alert that no cell counts already: a row adds once.
- An attack link of the session's account, source, client and namespaces is a step of the session (`explained`) at E1,
  and at E2 only when the session holds a benign-borne step of the same action and namespace; one that departs from it
  in source, client or namespace interleaves with it.
- The attack chain stands on evidence of its own (`independent`) when a code-run attack cell at E2 or E3 rests on a line
  the session does not explain, an E3 cell decides, or a causal edge (`causal_edges.pair`) has an end outside the
  session that is itself a line a check bore toward an attack at E2 or E3. The alert's own events, E1 alone, a session's
  own steps, or a benign neighbour joined to a session alert never make it so, but for the line a check declares proof by
  itself (`alone`), which is of the session when it is the alert's own event. A member detection's event a check bore
  toward an attack is an attack link like any other: it is not the alert's own. Such a cell still keeps
its attack reading from elimination and makes no benign weight: the chain alone never dismisses the case.

Three rules hold: the chain makes only `support` cells, so neither history nor a business chain ever refutes an attack;
`explained` takes a cell out of the score, never out of what keeps its reading from elimination, and never an E3 cell;
an attack with evidence of its own beside a business chain is `both`, and `hypotheses.verdict` concludes on the attack
(`_attack_chain_guard`), however long the business chain. Pure: no I/O. The constants are measured parameters, their
reasons in CHANGELOG."""
from __future__ import annotations

import collections
from datetime import datetime, timedelta
from typing import Optional

from pydantic import BaseModel

from _common import event_outcome
from agents import case_literals, chain_bridge, entity_scope, hypotheses

GAP = timedelta(minutes=10)
MIN_STEPS = 3
CONTINUITY = 0.8
CITED = 3
WEIGHT_TIER = "B1"
UNKNOWN = "UNKNOWN"
_TIMES = ("time", "event_time", "ts", "@timestamp", "first_seen", "last_seen", "first_time", "last_time")
_ACTOR = ("user_key", "user_name", "actor_user", "actor")
_SOURCE = ("src_ip",)
_CLIENT = ("http_user_agent", "user_agent", "process_name")
_TARGET = ("namespace", "target_ns", "object_namespace", "target_namespace")
_ASSET = ("hostname", "workload")
_RANK = {"neutral": 0, "benign": 1, "malicious": 2, "alert": 3}
_ALL_TIERS = ("E2", "E3")


class Link(BaseModel):
    """One collected row as a link of a chain. A field is None when no column of the row carries it, "" when one does
    and it is empty (a cluster-scoped object's namespace): unknown is never read as a match."""
    key: str
    lo: Optional[datetime] = None
    hi: Optional[datetime] = None
    actor: Optional[str] = None
    source: Optional[str] = None
    client: Optional[str] = None
    action: str = ""
    target: Optional[str] = None
    asset: str = ""
    src_hostname: str = ""
    logon_type: str = ""
    event_id: str = ""
    command: str = ""
    outcome: str = ""
    file_hash: str = ""
    process_hash: str = ""
    side: str = "neutral"
    tier: str = ""
    stage: str = ""
    line: str = ""
    member: str = ""


def _first(row: dict, names: tuple) -> str | None:
    have = [n for n in names if n in row]
    if not have:
        return None
    return next((str(row[n]).strip() for n in have if row.get(n) not in (None, "")), "")


def _actor(v: str | None) -> str | None:
    return None if v is None else (case_literals.keyed_form(v, "account") or v.strip().lower())


def _source(v: str | None) -> str | None:
    return None if v is None else (case_literals.canonical_address(v) or v.strip().lower())


def _times(row: dict) -> list:
    return sorted(t for t in (entity_scope.parse_ts(row.get(k)) for k in _TIMES if row.get(k)) if t is not None)


def link(row: dict, unit: dict | None = None, side: str = "neutral", tier: str = "", stage: str = "") -> Link:
    """A row as a `Link`, whole: its line is every column it carries (`evidence_matrix._line`)."""
    from agents import evidence_matrix
    u = unit if isinstance(unit, dict) else {}
    seen = _times(row)
    actor = _first(row, _ACTOR)
    if not actor and str(u.get("kind") or "").lower() in ("user", "account") and u.get("entity"):
        actor = str(u["entity"])
    eid = str(row.get("event_id") or "")
    line = evidence_matrix._line(row)
    client, target = _first(row, _CLIENT), _first(row, _TARGET)
    if target is None and "/" in str(row.get("workload") or ""):
        target = str(row["workload"]).partition("/")[0]
    return Link(key=eid or f"{seen[0].isoformat() if seen else ''}|{line}", lo=seen[0] if seen else None,
                hi=seen[-1] if seen else None, actor=_actor(actor), source=_source(_first(row, _SOURCE)),
                client=None if client is None else client.lower(), action=str(row.get("rule_id") or "").strip().lower(),
                target=None if target is None else target.lower(), asset=(_first(row, _ASSET) or "").lower(),
                src_hostname=str(row.get("src_hostname") or ""), logon_type=str(row.get("logon_type") or ""),
                event_id=eid, side=side, tier=tier, stage=stage, line=line,
                command=str(row.get("cmd_line") or ""), outcome=event_outcome.said(row),
                file_hash=str(row.get("file_hash") or "").lower(), process_hash=str(row.get("process_hash") or "").lower())


def _bearing_side(decl: dict) -> str:
    toward_attack = (decl.get("reading") == "malicious") == (str(decl.get("tests") or "support") == "support")
    return "malicious" if toward_attack else "benign"


def links_of(rows, unit, borne, *, history_cut=None) -> list:
    """The links of one answered unit: each row with the side the bearings that bore on it give it (`_bearing_side`, an
    attack bearing first). A row dated wholly before the window (`history_cut`) is history and builds no chain."""
    return [lk for _row, lk in _pairs(rows, unit, borne, history_cut)]


def _pairs(rows, unit, borne, history_cut) -> list:
    side_of: dict = {}
    for b in borne or ():
        if b.get("history"):
            continue
        side = _bearing_side(b["decl"])
        for row in b["rows"]:
            prev = side_of.get(id(row))
            if prev is None or _RANK[side] > _RANK[prev[0]]:
                side_of[id(row)] = (side, str(b["decl"].get("weight_tier") or ""), str(b["decl"].get("stage") or ""))
    cut = entity_scope.parse_ts(history_cut) if history_cut else None
    out = []
    historic = {id(row) for b in borne or () if b.get("history") for row in b["rows"]}
    for row in rows or ():
        if id(row) in historic and id(row) not in side_of:
            continue
        lk = link(row, unit, *side_of.get(id(row), ("neutral", "", "")))
        if not (cut is not None and lk.hi is not None and lk.hi < cut):
            out.append((row, lk))
    return out


def _merge(links) -> dict:
    """One link per row (event id, else time and the whole line): each row counts once, on its strongest side, and
    keeps the member detection that fired on it whichever of its links said so."""
    out: dict = {}
    for lk in links:
        prev = out.get(lk.key)
        if prev is None or (_RANK[lk.side], lk.tier) > (_RANK[prev.side], prev.tier):
            lk.member = lk.member or (prev.member if prev is not None else "")
            out[lk.key] = lk
        else:
            prev.member = prev.member or lk.member
    return out


def _raised(lk: Link) -> bool:
    """An event a detection of the case fired on that no check bore toward an attack: the alert's own, or a campaign
    member's. The business chain reads both alike — they bridge its gaps, are no step of it, and one that departs from
    it breaks it — so a detection folded into the case never makes the session easier to complete."""
    return lk.side == "alert" or (bool(lk.member) and lk.side != "malicious")


def _member_links(members: list, links: list) -> list:
    """Each member detection's events as links with no side of their own (a detection is no bearing), under the member
    and rule they came from (`entity_scope.alert_events`' `members`); a link a check returned that is one of a member
    hunt's listed events is named the same."""
    out = []
    for m in members:
        listed = set(m["hunt_ids"])
        out += [link(e).model_copy(update={"member": m["named"]}) for e in m["events"] if isinstance(e, dict)]
        for lk in links:
            if lk.event_id and lk.event_id in listed:
                lk.member = lk.member or m["named"]
    return out


def _across(lk: Link, at) -> bool:
    """An aggregate whose times run across the alert's first second: where it sits is unknown."""
    return lk.side != "alert" and lk.lo is not None and lk.hi is not None and lk.lo < at < lk.hi


def _past(lk: Link, at) -> bool:
    """A link dated wholly past the second the alert began in (`hypotheses.place_rows`' `after`): one in that very second
    may be the alert's own event."""
    return lk.lo is not None and lk.lo.replace(microsecond=0) > at


def _segment(mine: list, at) -> list:
    """The run of links no more than `GAP` apart that holds the alert's own events."""
    dated = sorted((lk for lk in mine if lk.lo is not None and not _across(lk, at)), key=lambda x: x.lo)
    groups, cur, end = [], [], None
    for lk in dated:
        if cur and lk.lo - end > GAP:
            groups.append(cur)
            cur = []
        end = (lk.hi or lk.lo) if not cur else max(end, lk.hi or lk.lo)
        cur.append(lk)
    groups.append(cur)
    return next((g for g in groups if any(x.side == "alert" for x in g)), [])


def _continuity(steps: list) -> float:
    pairs = list(zip(steps, steps[1:]))
    return round(sum(1 for a, b in pairs if b.lo - (a.hi or a.lo) <= GAP) / len(pairs), 2) if pairs else 0.0


def _no_chain(why: str) -> dict:
    return {"complete": False, "spans_alert": False, "weight": "", "why": why, "links": [], "in_seq": set(),
            "inside": set(), "interleaved": [], "foreign": [], "unknown": 0}


def _session_of(links: list, own: list, at) -> tuple:
    """The alert's account, and the run of its non-attack links that holds the alert's events."""
    actor = collections.Counter(lk.actor for lk in own if lk.actor).most_common(1)
    if not actor:
        return "", []
    a = actor[0][0]
    mine = [lk for lk in links if lk.actor == a and lk.side in ("alert", "neutral", "benign")]
    return a, _segment(mine, at)


def business(links: list, alert: dict, blank=()) -> dict:
    """The business chain that runs through the alert (module docstring), with what departs from it."""
    own = [lk for lk in links if lk.side == "alert"]
    at = entity_scope.alert_events(alert)["first"]
    at = at.replace(microsecond=0) if at is not None else None
    if at is None or not own:
        return _no_chain("the alert names no dated event of its own")
    actor, seg = _session_of(links, own, at)
    if not actor or not seg:
        return _no_chain("the alert names no account" if not actor else "no session of the alert's account holds it")
    steps = sorted((lk for lk in seg if not _raised(lk)), key=lambda x: x.lo)
    borne = [lk for lk in steps if lk.side == "benign"]
    lo, hi = seg[0].lo, max(lk.hi or lk.lo for lk in seg)
    sources = {lk.source for lk in steps if lk.source}
    clients = {lk.client for lk in steps if lk.client}
    targets = {lk.target for lk in steps if lk.target is not None}
    b = {"actor": actor, "sources": sorted(sources), "clients": sorted(clients), "targets": sorted(targets),
         "lo": lo, "hi": hi, "links": steps, "steps": len({lk.action for lk in borne if lk.action}),
         "before": sum(1 for lk in steps if (lk.hi or lk.lo) < at), "after": sum(1 for lk in steps if _past(lk, at)),
         "benign_after": [lk for lk in borne if _past(lk, at)], "continuity": _continuity(borne),
         "unplaced": sum(1 for lk in links if lk.actor == actor and _across(lk, at)),
         "blind": _blind(blank), "ueba": UNKNOWN}
    b["spans_alert"] = bool(b["before"] and b["after"])
    _departures(b, links, [lk for lk in links if _raised(lk)])
    b["complete"] = (b["spans_alert"] and b["continuity"] >= CONTINUITY and b["steps"] >= MIN_STEPS
                     and len(sources) == 1 and not b["foreign"] and not b["interleaved"])
    b["weight"] = WEIGHT_TIER if b["complete"] and b["benign_after"] else ""
    b["why"] = _business_said(b)
    return b


def _fits(lk: Link, b: dict) -> bool:
    """A link of the session's account, source, client and namespaces, in its time (`GAP` either side)."""
    return (lk.actor == b["actor"] and lk.source in b["sources"] and lk.client in b["clients"]
            and lk.target in b["targets"] and lk.lo is not None
            and b["lo"] - GAP <= lk.lo and (lk.hi or lk.lo) <= b["hi"] + GAP)


def _departs(lk: Link, b: dict) -> bool:
    """A link that is known to differ from the session in source, client or namespace."""
    return ((lk.source is not None and lk.source not in b["sources"])
            or (lk.client is not None and lk.client not in b["clients"])
            or (lk.target is not None and lk.target not in b["targets"]))


def _in_time(lk: Link, b: dict) -> bool:
    return lk.lo is not None and lk.lo <= b["hi"] and (lk.hi or lk.lo) >= b["lo"]


def _departures(b: dict, links: list, raised: list) -> None:
    """Fill `in_seq` (attack links and detections' events that are steps of the session), `interleaved` (attack links in
    its time that depart from it), `foreign` (its account's other links that depart from it, or a detection's event that
    does: `raised`, the alert's own and a member's) and `unknown` (attack links in its time that lack a field to
    tell)."""
    near = [lk for lk in links if _in_time(lk, b) and (lk.actor == b["actor"] or lk.source in b["sources"])]
    seg = {lk.key for lk in b["links"]}
    b["in_seq"] = {lk.key for lk in [*near, *raised] if (lk.side == "malicious" or _raised(lk)) and _fits(lk, b)}
    b["interleaved"] = [lk for lk in near if lk.side == "malicious" and lk.key not in b["in_seq"] and _departs(lk, b)]
    b["unknown"] = sum(1 for lk in near if lk.side == "malicious" and lk.key not in b["in_seq"] and not _departs(lk, b))
    b["foreign"] = [lk for lk in near if lk.side in ("neutral", "benign") and not _raised(lk) and lk.key not in seg
                    and _departs(lk, b)]
    b["foreign"] += [lk for lk in raised if lk.key not in b["in_seq"] and _departs(lk, b)]
    b["inside"] = seg | b["in_seq"]


def _blind(blank) -> list:
    """The units that answered nothing for a reason other than a tested zero: what the session may hide."""
    keep = ("BLIND", "no record of the entity", "not run", "refused", "void", "failed", "not written", "attempts spent")
    return list(dict.fromkeys(f"`{u.get('check')}` @ {u.get('id')} ({u.get('status')})" for u in blank or ()
                              if isinstance(u, dict) and u.get("status") in keep))


def _business_said(b: dict) -> str:
    gaps = [w for w, bad in (("it does not run through the alert", not b["spans_alert"]),
                             (f"continuity {b['continuity']} < {CONTINUITY}", b["continuity"] < CONTINUITY),
                             (f"{b['steps']} benign-borne step(s) < {MIN_STEPS}", b["steps"] < MIN_STEPS),
                             (f"{len(b['sources'])} sources", len(b["sources"]) != 1),
                             (f"{len(b['foreign'])} link(s) of its account depart from it", bool(b["foreign"])),
                             (f"{len(b['interleaved'])} attack link(s) depart from it", bool(b["interleaved"]))) if bad]
    return (f"the session of `{b['actor']}` from {', '.join(b['sources']) or 'no source'} "
            f"({', '.join(b['clients']) or 'no client'}), {b['lo']:%Y-%m-%d %H:%M:%S}–{b['hi']:%H:%M:%S}: {b['steps']} "
            f"step(s) a check bore benign, {b['before']} link(s) before the alert and {b['after']} after, continuity "
            f"{b['continuity']}, "
            + ("complete" if b["complete"] else "not complete: " + "; ".join(gaps))
            + (f", weight {b['weight']}" if b["weight"] else ", no weight: no check bore a link after the alert "
                                                             "toward the benign side" if b["complete"] else ""))


def _is_attack_cell(c: dict, sides: dict) -> bool:
    return (c.get("by") == "code" and sides.get(c.get("hypothesis")) is False
            and c.get("cell") in (hypotheses.SURVIVED, hypotheses.CONSISTENT) and bool(c.get("decides")))


def _edge_ends(edges) -> list:
    """Each counted link of a causal edge, as its two ends' (event id, time, record role)."""
    out = []
    for p in (edges or {}).get("pairs") or [] if isinstance(edges, dict) else []:
        if not (isinstance(p, dict) and p.get("edge")):
            continue
        out += [(x.get("cause") or {}, x.get("effect") or {}) for x in p.get("links") or []
                if isinstance(x, dict) and x.get("counts")]
    return out


def _end_inside(end: dict, b: dict, own_ids: set) -> bool:
    """Whether an edge's end is the alert's own event or a step of the session — never assumed: an end that names
    neither is outside."""
    line = end.get("line") or {}
    eid = str(line.get("event_id") or "")
    if eid:
        return eid in own_ids or eid in (b.get("inside") or set())
    t = entity_scope.parse_ts(line.get("time"))
    role = str((end.get("record") or {}).get("role") or "")
    return role == "this case" and t is not None and b.get("lo") is not None and b["lo"] <= t <= b["hi"]


def _attack_end(end: dict, merged: dict) -> bool:
    """Whether an edge's end is itself a line a code check bore toward an attack at E2 or E3: not just "not inside" —
    a benign neighbour in another workload or case, joined to a session alert, is no attack of its own."""
    line = end.get("line")
    lk = merged.get(link(line).key) if isinstance(line, dict) and line else None
    return lk is not None and lk.side == "malicious" and lk.tier in _ALL_TIERS


def attack(cells, keys_of: dict, sides: dict, edges, b: dict, alert: dict, chain=None, merged=None) -> dict:
    """The attack chain: its stages, and whether it stands on evidence of its own (module docstring)."""
    own = entity_scope.alert_events(alert)
    own_ids = set(own["hunt_ids"]) | {str(e["event_id"]) for e in own["events"] if e.get("event_id")}
    inside = b.get("inside") or set()
    stages = list(dict.fromkeys([*(s.get("tactic") for s in (chain or {}).get("stages") or [] if isinstance(s, dict)),
                                 *(c.get("stage") for c in cells if _is_attack_cell(c, sides) and c.get("stage"))]))
    why = []
    for c in cells:
        if not _is_attack_cell(c, sides) or c.get("explained"):
            continue
        rest = keys_of.get(c["ref"]) or set()
        if c.get("weight_tier") == "E3" or (c.get("weight_tier") in _ALL_TIERS and (not rest or rest - inside)):
            why.append(f"{c['ref']} rests on a line the business chain does not explain")
    joined = False
    for cause, effect in _edge_ends(edges):
        if any(not _end_inside(e, b, own_ids) and _attack_end(e, merged or {}) for e in (cause, effect)):
            joined |= any(str((e.get("line") or {}).get("event_id") or "") in (own_ids | inside)
                          for e in (cause, effect))
            why.append(f"a causal edge from {cause.get('stage')} to {effect.get('stage')} has an end outside the session "
                       f"that a check bore toward an attack")
    linked = any(lk.side == "malicious" and lk.tier in _ALL_TIERS and lk.actor == b.get("actor")
                 and _in_time(lk, b) for lk in (merged or {}).values() if b.get("lo"))
    of_alert = any(_is_attack_cell(c, sides) and c.get("alone") and c["beyond"] == 0 for c in cells)
    return {"stages": [s for s in stages if s], "independent": bool(why), "why": list(dict.fromkeys(why)),
            "in_session": linked or joined or of_alert}


def compare(b: dict, a: dict) -> tuple:
    """Which side the chains favour: `both` (an attack of its own beside a business chain through the alert), `malicious`,
    `benign` (a complete business chain and no attack of its own), `even` or `none`."""
    if a["independent"] and b["spans_alert"] and a["in_session"]:
        return "both", "attack evidence overlaps a session of the same principal"
    if a["independent"]:
        return "malicious", "an attack chain with evidence of its own, and no business chain through the alert"
    if b["complete"]:
        return "benign", "a complete business chain through the alert, and no attack chain with evidence of its own"
    if b["spans_alert"] or a["stages"]:
        return "even", "neither chain stands on its own"
    return "none", "no chain"


def _reading_for(b: dict, readings) -> dict | None:
    """The benign reading whose claim names the session (its account, a client's name, a namespace), by code: the most
    names, then the id. None when no benign reading names it."""
    names = [b["actor"], *(c.split("/")[0] for c in b["clients"]), *(t for t in b["targets"] if t)]
    names = [n for n in names if len(n) >= 3]
    best = []
    for h in readings or ():
        if not (isinstance(h, dict) and h.get("id") and hypotheses._benign(h.get("benign"))):
            continue
        hit = sum(1 for n in set(names) if n in str(h.get("claim") or "").lower())
        if hit:
            best.append((-hit, str(h["id"]), h))
    return min(best, key=lambda x: x[:2])[2] if best else None


def _benign_counted(cells, keys_of: dict, sides: dict) -> set:
    """The rows a cell already counts toward the benign side on (`hypotheses.counts`): the chain adds nothing on them."""
    out: set = set()
    for c in cells or ():
        side = sides.get(c.get("hypothesis"))
        if side is not None and hypotheses.favours_benign(c, side) and hypotheses.counts(c, side):
            out.update(c.get("event_ids") or ())
            out |= keys_of.get(c.get("ref")) or set()
    return out


def _cells(b: dict, lead: str, readings, counted: set) -> tuple:
    """The business chain's one cell, on the benign reading that names it, when it leads and carries a weight, resting
    only on its benign steps after the alert that no cell counts already (one row adds once); else none, and the chain is
    recorded as the benign part."""
    h = _reading_for(b, readings) if lead == "benign" and b.get("weight") else None
    rows = [lk for lk in b.get("benign_after") or () if lk.key not in counted]
    if h is None or not rows:
        why = b.get("why") or ""
        return [], (why + ("; every benign step after the alert already counts in a cell of its own" if h and why else ""))
    cell = hypotheses.column(f"business chain of `{b['actor']}` through the alert ({b['steps']} step(s), "
                             f"{b['lo']:%Y-%m-%d %H:%M:%S}–{b['hi']:%H:%M:%S})", str(h["id"]), "support",
                             hypotheses.ANSWERED, len(rows), len(rows), weight=1, weight_tier=b["weight"],
                             place={"before": 0, "after": len(rows)})
    cites = {"task_id": None, "lines": [lk.line for lk in rows[:CITED]], "more": max(0, len(rows) - CITED)}
    return [dict(cell, by="code", chain="business", stage="", check="chain.business", entity=b["actor"],
                 cites=cites)], ""


def _counterpart(lk: Link, b: dict) -> bool:
    """Whether the session holds a step a check bore benign on the same action and namespace as an attack link."""
    return bool(lk.action) and any(x.side == "benign" and x.key != lk.key and x.action == lk.action
                                   and x.target == lk.target for x in b.get("links") or ())


def _explains(c: dict, keys: set, b: dict, merged: dict) -> bool:
    """Whether an attack cell is a step of the business chain: E1, or E2 whose every line has a benign-borne counterpart
    in the session; never E3, and only when every line it rests on is inside the session. An attacker on the session's
    own account, address, client and namespace is otherwise indistinguishable from it, so E2 alone keeps counting."""
    if c.get("weight_tier") == "E3" or not keys or not keys <= (b.get("inside") or set()):
        return False
    return c.get("weight_tier") != "E2" or all(k in merged and _counterpart(merged[k], b) for k in keys)


def _approved(known, alert):
    """Only current events matched to a separately confirmed change can supply operational steps.
    The ticket and historical matches never become events. Code's attack bearings still take priority."""
    from agents import known_env
    for entry in (known.get("matched") or []) if isinstance(known, dict) else []:
        if not isinstance(entry, dict) or entry.get("result") != known_env.PASS:
            continue
        covered = {ref for check in entry.get("checks") or [] if known_env.confirmed_apart([check])
                   for ref in check.get("rows") or [] if type(ref) is int}
        for ref in entry.get("rows") or []:
            row = known_env.judged_row(alert, ref) if type(ref) is int and ref in covered else None
            if isinstance(row, dict) and row.get("event_id"):
                yield link(row, side="benign")


def score(held, alert: dict, readings, cells, edges=None, blank=(), *, history_cut=None, chain=None, known=None) -> dict:
    """Both chains over `fill`'s answered units (`held`: `{unit, rows, borne}`), the side they favour, the attack cells the
    business chain explains, and its cell: `{business, attack, lead, why, explained, cells, benign_part}`."""
    links, keys_of, effects = [], collections.defaultdict(set), set()
    for u in held or ():
        pairs = _pairs(u["rows"], u["unit"], u["borne"], history_cut)
        links += [lk for _row, lk in pairs]
        if u["unit"].get("check") == "persistence.service_lifecycle_and_cicd_trigger":
            effects.update(lk.event_id for _row, lk in pairs)
        by_row = {id(r): lk.key for r, lk in pairs}
        for bn in u["borne"]:
            for ref in bn["refs"]:
                keys_of[ref] |= {by_row[id(r)] for r in bn["rows"] if id(r) in by_row}
    own = entity_scope.alert_events(alert)
    links += [link(e, None, "alert") for e in own["events"] if isinstance(e, dict)]
    links += _member_links(own["members"], links)
    for lk in links:
        if lk.event_id in own["hunt_ids"]:
            lk.side = "alert"
    cut = entity_scope.parse_ts(history_cut) if history_cut else None
    links += [x for x in _approved(known, alert) if x.lo and (not cut or x.lo >= cut)]
    merged = _merge(links)
    b = business(list(merged.values()), alert, blank)
    sides = {h.get("id"): hypotheses._benign(h.get("benign")) for h in readings or () if isinstance(h, dict)}
    a = attack(cells or [], keys_of, sides, edges, b, alert, chain, merged)
    b["blind"] = _blind(blank)
    capped = {u["unit"]["check"] for u in held or () if len(u["rows"]) >= 200
              and u["unit"].get("check") in ("cloud.call_trail", "endpoint.logons")}
    if capped:
        b["blind"].extend(f"{cid} reached LIMIT 200. Later actions UNKNOWN. Split the time window." for cid in sorted(capped))
        b.update(complete=False, weight="", why=b["why"] + ". Session coverage UNKNOWN at the row limit")
    lead, why = compare(b, a)
    explained = ({c["ref"] for c in cells or () if _is_attack_cell(c, sides) and _explains(c, keys_of.get(c["ref"]) or set(),
                                                                                         b, merged)}
                 if lead == "benign" else set())
    mine, benign_part = _cells(b, lead, readings, _benign_counted(cells, keys_of, sides))
    anchors = {eid for c in cells or () if _is_attack_cell(c, sides) and not c.get("history")
               and c.get("weight_tier") in _ALL_TIERS and c["ref"] not in explained for eid in c.get("event_ids") or ()}
    bridges = chain_bridge.find(merged, edges, anchors, effects)
    said = f"lead {lead}: {why}. Business chain: {b['why']}" + (
        f". Attack chain: {'; '.join(a['why'])}" if a["why"] else "") + (
        f". {len(explained)} attack cell(s) are steps of the business chain (explained)" if explained else "")
    return {"business": b, "attack": a, "lead": lead, "why": said, "explained": explained, "cells": mine,
            "benign_part": benign_part, "bridges": bridges}


def _lines(links: list) -> dict:
    return {"lines": [lk.line for lk in links[:CITED]], "more": max(0, len(links) - CITED),
            "where": "case check evidence files and ClickHouse incident window"}


def summary(got: dict) -> dict:
    """What `score` read, for `scope.chains`: plain values, each cited line whole, at most `CITED` lines a list with the
    count left out."""
    b, a = got["business"], got["attack"]
    keep = ("actor", "sources", "clients", "targets", "steps", "before", "after", "spans_alert", "continuity", "complete",
            "weight", "unknown", "unplaced", "blind", "ueba")
    biz = {k: b[k] for k in keep if k in b}
    biz.update({k: f"{b[k]:%Y-%m-%d %H:%M:%S}" for k in ("lo", "hi") if b.get(k) is not None})
    biz.update({k: _lines(b[k]) for k in ("foreign", "interleaved") if b.get(k)})
    if b.get("links"):
        biz["session"] = _lines(b["links"])
    return {"lead": got["lead"], "why": got["why"], "business": biz, "attack": dict(a), "bridges": got["bridges"],
            "explained": sorted(got["explained"]), "benign_part": got["benign_part"]}
