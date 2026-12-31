"""Causal edges between the adjacent stages of one incident's kill chain.

An incident's RECORDS are this case's own detection, the detections an umbrella folded or absorbed
(`campaign_member_alerts`), and the other cases and absorbed detections on its host that the host view lists
(`iris_enrich.host_incident`, K1). Each is placed on the kill chain at the first stage it declares
(`attack_chains.tactics_of`, else the tactics its alert names, in `attack_chains.TACTIC_ORDER`); one declaring
none is set aside, said. A STAGE's side is written by code: the events its records fired on, by event id, and for
a record that names none, its host's events within its own time padded by `pad_minutes`. Read by id, a record's line
is its own event, so a second event with one value is not hidden behind the case's own line on that host and time.

Every check of the `causal_edge` domain (agents/playbooks/checks/causal_edge.yaml) is asked of every stage another
readable stage can be joined to, one check task each, run by TORA as written; code reads the rows into lines
(`checks.facts`, `take: lines`) and joins each ADJACENT pair, and each farther pair that links (its lines are read
once per stage): a LINK is a value the earlier stage holds as a cause and the later stage as an effect, on two
different records, each side cited by its line — time, event id, host and rule. A link
COUNTS when its join is strong, every part of the value was compared, both lines map to a record, and an ordered
join's cause line is not later than its effect line. `time_order` says whether the two stages ran in kill-chain
order; it links nothing. A check not answered on either side leaves its join UNREAD, never "no link".

Nothing here merges or separates a case: K3 proposes that over these links, and code verifies them.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import timedelta

from agents import (attack_chains, case_literals, check_sql, checks, entity_scope, entity_table, host_key,
                    infrastructure, task_kind)

DOMAIN = "causal_edge"
KIND = "stage"
_CHECK_KEYS = ("id", "question", "applies_to", "role", "needs", "sql", "reads", "joins", "orders", "supports",
               "refutes", "scope_exempt")
_REQUIRED = ("id", "question", "applies_to", "role", "needs", "sql", "reads", "supports", "refutes")
JOIN_KEYS = ("name", "cause", "effect", "form", "same_host", "ordered", "strong", "ignore", "ignore_suffix",
             "ignore_list", "external_only", "means")
FORMS = ("lower", "account", "address", "domain")
_DOMAIN_KEYS = ("domain", "pair", "pad_minutes", "max_units", "checks")
PLACEHOLDERS = ("{side}", "{events}")
_ANSWERED = ("answered", "negative")
_EVENT_TIMES = ("time", "event_time", "ts", "first_seen", "last_seen")
_LIMIT = re.compile(r"\bLIMIT\s+(\d+)(?:\s+BY\s+\w+)?\s*$", re.I)


def _key(name) -> str:
    return " ".join(str(name or "").lower().replace("&", "and").replace("_", " ").replace("-", " ").split())


_TACTIC_CODE = {_key(n): c for c, n in attack_chains.TACTIC_NAMES.items()}


def _code(t) -> str:
    s = str(t or "").strip()
    return s.upper() if re.fullmatch(r"(?i)ta\d{4}", s) else _TACTIC_CODE.get(_key(s), "")


def _fmt(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S")


def _ts(value):
    return entity_scope.parse_ts(value) if value not in (None, "") else None


def _pad() -> timedelta:
    return timedelta(minutes=int(checks.pair_domain(DOMAIN).get("pad_minutes") or 5))



def _alert_ids(a: dict) -> list:
    """The events a detection fired on (`entity_scope.triggering_events`), by event id; a hunt's, those its finding
    aggregated."""
    hunt = a.get("hunt_match") if isinstance(a.get("hunt_match"), dict) else {}
    ids = [e.get("event_id") for e in entity_scope.triggering_events(a)] + list(hunt.get("event_ids") or [])
    out: list = []
    for i in ids:
        v = str(i or "").strip()
        if v and v.lower() not in case_literals.NOT_A_VALUE and v not in out:
            out.append(v)
    return out


def _alert_times(a: dict) -> list:
    """When a detection's events happened: its own event-time fields (not a hunt's discovery time), the events
    it fired on (`entity_scope.triggering_events`), its CEP steps' first and last."""
    vals = [] if a.get("time_is_discovery") else [a.get(k) for k in _EVENT_TIMES]
    vals += [e.get("time") for e in entity_scope.triggering_events(a) if e is not a]
    hunt = a.get("hunt_match") if isinstance(a.get("hunt_match"), dict) else {}
    vals += [hunt.get("first_seen"), hunt.get("last_seen")] if hunt.get("event_ids") else []
    steps = a.get("steps") if isinstance(a.get("steps"), dict) else {}
    vals += [s.get(k) for s in steps.values() if isinstance(s, dict) for k in ("first_time", "last_time")]
    return sorted(t for t in (_ts(v) for v in vals) if t is not None)


def _alert_tactic(a: dict) -> str:
    return next(iter(attack_chains.stages_of(a)), "")


def _from_alert(a: dict, role: str, shared: str) -> dict:
    host = host_key.of(a)
    times = _alert_times(a)
    det = str(a.get("alert_type") or a.get("rule_id") or a.get("rule_name") or "unnamed detection")
    return {"role": role, "detection": det, "label": f"`{det}` on {entity_scope.member_label(a, shared)}",
            "case_id": int(a["cid"]) if str(a.get("cid") or "").isdigit() else None, "incident_case_id": None,
            "tactic": _alert_tactic(a), "host": host["key"], "address": host["address"],
            "event_ids": _alert_ids(a), "lo": times[0] if times else None, "hi": times[-1] if times else None}


def _from_view(row: dict) -> dict:
    """A host-view row (K1): another case, or a detection another umbrella absorbed, on this case's host."""
    codes = {c for c in (_code(t) for t in row.get("stages") or []) if c}
    times = sorted(t for t in (_ts(row.get(k)) for k in ("time", "last_time", "event_first", "event_last"))
                   if t is not None)
    cid = row.get("case_id") if isinstance(row.get("case_id"), int) else None
    inc = row.get("incident_case_id") if isinstance(row.get("incident_case_id"), int) else None
    role = ("linked" if row.get("found_by") == "link" else
            "absorbed elsewhere" if row.get("kind") == "absorbed" else "same host")
    where = f"case #{cid}" if cid else f"absorbed by case #{inc}" if inc else "case not named"
    det = str(row.get("detection") or "unnamed detection")
    return {"role": role, "detection": det, "label": f"`{det}` on `{row.get('host') or '—'}` ({where})",
            "case_id": cid, "incident_case_id": inc,
            "tactic": next((c for c in attack_chains.TACTIC_ORDER if c in codes), ""),
            "host": host_key.key_of(row.get("host")), "address": "", "event_ids": [str(i) for i in row.get("event_ids") or []],
            "lo": times[0] if times else None, "hi": times[-1] if times else None}


def records(alert: dict, host_view: dict | None = None) -> list:
    """The incident's records, each `{ref, role, label, detection, case_id, incident_case_id, tactic, host, address,
    event_ids, lo, hi, why}` — `host` its key (`host_key`), `address` its own address when it states one, `why` why
    its lines cannot be read, "" when they can. The case's own
    detection, the umbrella's members, then the host view's rows; a record seen twice is kept once."""
    a = alert if isinstance(alert, dict) else {}
    shared = str(a.get("entity_value") or "")
    umbrella = str(a.get("alert_type") or "").upper() == "CAMPAIGN"
    got = [] if umbrella else [_from_alert(a, "this case", shared)]
    got += [_from_alert(m, "member", shared) for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    rows = (host_view or {}).get("rows") if isinstance(host_view, dict) else None
    got += [_from_view(r) for r in rows or [] if isinstance(r, dict)]
    out, seen = [], set()
    for r in got:
        k = (r["detection"], r["host"].lower(), r["lo"], tuple(r["event_ids"]), r["case_id"], r["incident_case_id"])
        if k in seen:
            continue
        seen.add(k)
        r["why"] = ("" if r["event_ids"] or (r["host"] and r["lo"] is not None) else
                    "it names no event of its own, and no host and event time to read its host's events by")
        out.append(dict(r, ref=f"R{len(out) + 1}"))
    return out


def _on_host(key: str, addrs) -> str:
    """A machine's rows in the lake: by its name, or by its own address (`device_ip`) — an IIS row names the server
    by that alone."""
    if case_literals.canonical_address(key):
        return f"device_ip = {entity_table.sql_literal(key)}"
    named = f"hostname = {entity_table.sql_literal(key)}"
    own = sorted(a for a in addrs if a != key)
    return f"({named} OR device_ip IN ({', '.join(entity_table.sql_literal(a) for a in own)}))" if own else named


def _side(recs: list, pad: timedelta) -> tuple:
    """(the stage's side as a lake condition, its earliest and latest bound, "" or why it has none): its records'
    events by id, and each record naming none read as its host's events in its own time, padded."""
    ids: list = []
    spans: dict = {}
    times = [t for r in recs if not r["why"] for t in (r["lo"], r["hi"]) if t is not None]
    for r in recs:
        if r["why"]:
            continue
        ids += [i for i in r["event_ids"] if i not in ids]
        if not r["event_ids"]:
            got = spans.setdefault(r["host"], [set(), []])
            got[0].update([r["address"]] if r.get("address") else [])
            got[1].append((r["lo"] - pad, r["hi"] + pad))
    if not ids and not spans:
        return "", None, None, "no record of this stage names an event of its own, or a host and an event time"
    if not times:
        return "", None, None, "no record of this stage carries an event time to bound its lines by"
    parts = [f"event_id IN ({', '.join(entity_table.sql_literal(i) for i in ids)})"] if ids else []
    for host, (addrs, got) in spans.items():
        merged: list = []
        for lo, hi in sorted(got):
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        parts += [f"({_on_host(host, addrs)} AND time BETWEEN '{_fmt(lo)}' AND '{_fmt(hi)}')" for lo, hi in merged]
    lo, hi = min(times) - pad, max(times) + pad
    return f"({' OR '.join(parts)}) AND time BETWEEN '{_fmt(lo)}' AND '{_fmt(hi)}'", lo, hi, ""


def stages(recs: list, pad: timedelta | None = None) -> list:
    """The stages the records reach, in kill-chain order: `{id, tactic, name, label, key, records, side, lo, hi,
    why}`. `key` names the stage and its side: a stage whose records change is asked again."""
    pad = pad if pad is not None else _pad()
    out = []
    for t in attack_chains.TACTIC_ORDER:
        mine = [r for r in recs if r["tactic"] == t]
        if not mine:
            continue
        side, lo, hi, why = _side(mine, pad)
        name = attack_chains.TACTIC_NAMES.get(t, t)
        out.append({"id": f"S{len(out) + 1}", "tactic": t, "name": name, "records": mine, "side": side,
                    "lo": lo, "hi": hi, "why": why,
                    "label": f"{t} {name} · {len(mine)} record(s)",
                    "key": f"{t}-{hashlib.sha1(side.encode('utf-8')).hexdigest()[:10]}"})
    return out



def render(check: dict, stage: dict) -> dict:
    """{"ch": statement, "why": {"ch": (code, reason)}} for one check and one stage: the check's lists written
    out and its `{side}` written as the stage's, held to the lake channel's standard phraseology over the lake's
    columns — the gate every statement code writes passes."""
    out: dict = {"why": {}}
    stmt, why = checks.expand_lists(str(check.get("sql") or ""))
    if why:
        out["why"]["ch"] = ("list", why)
        return out
    if not stage.get("side"):
        out["why"]["ch"] = ("no-side", stage.get("why") or "the stage has no side to read")
        return out
    stmt = stmt.replace("{side}", stage["side"]).strip()
    say = case_literals.phraseology(stmt, checks.LAKE_COLUMNS)
    if say:
        out["why"]["ch"] = ("say-again", f"outside the lake's standard phraseology — {say}")
        return out
    out["ch"] = stmt
    return out


def _view_state(host_view) -> str:
    """Whether the host view's rows were read: a view that could not be read leaves the host's other cases NOT
    CHECKED, never absent."""
    if not isinstance(host_view, dict):
        return "not given: the host's other cases were not looked at"
    if host_view.get("error") or not isinstance(host_view.get("rows"), list):
        return f"NOT CHECKED — {host_view.get('error') or 'the view carries no rows'}"
    unread = "; ".join(str(x) for x in host_view.get("unread") or [])
    return f"read, {len(host_view['rows'])} row(s)" + (f"; not read: {unread}" if unread else "")


def plan(alert: dict, host_view: dict | None = None) -> dict:
    """The records, their stages, the adjacent pairs, and one unit per check and stage that another readable stage
    can be joined to (`units`, each carrying the statement `render` wrote) or why it was not written
    (`unrendered`)."""
    recs = records(alert, host_view)
    st = stages([r for r in recs if r["tactic"]])
    known = checks.pair_catalogue()
    units, unrendered, alone = [], [], []
    for i, s in enumerate(st):
        others = [x for j, x in enumerate(st) if j != i]
        if not others:
            continue
        if s["side"] and not any(x["side"] for x in others):
            alone.append(s["id"])
            continue
        for cid, c in known.items():
            base = {"check": cid, "id": s["id"], "kind": KIND, "entity": s["label"], "pos": i, "round": "edges",
                    "playbook": DOMAIN, "named": True}
            got = render(c, s)
            if "ch" in got:
                units.append(dict(base, statement=got["ch"], window_start=_fmt(s["lo"]),
                                  window=f"{_fmt(s['lo'])}{checks.WINDOW_SEP}{_fmt(s['hi'])}" if s.get("hi") else "",
                                  question=str(c.get("question") or ""),
                                  identity=checks.identity(cid, KIND, s["key"])))
            else:
                code, why = got["why"]["ch"]
                unrendered.append(dict(base, status="not-rendered", why=f"{code}: {why}", facts={}))
    los = [s["lo"] for s in st if s["lo"] is not None]
    his = [s["hi"] for s in st if s["hi"] is not None]
    return {"records": recs, "unstaged": [r for r in recs if not r["tactic"]], "stages": st,
            "host_view": _view_state(host_view),
            "pairs": [(i, i + 1) for i in range(len(st) - 1)], "units": units, "unrendered": unrendered,
            "alone": alone, "lo": min(los) if los else None, "hi": max(his) if his else None}



def _form(v, form: str) -> str:
    s = "" if v is None else str(v).strip()
    if not s or s.lower() in case_literals.NOT_A_VALUE:
        return ""
    if form == "account":
        return case_literals.keyed_form(s, "account") or s.lower()
    if form == "address":
        return case_literals.canonical_address(s)
    if form == "domain":
        return s.lower().rstrip(".")
    return s.lower()


def _refused(join: dict, value: str, tenant: str) -> bool:
    """A value this join never links on: declared, the estate's infrastructure, or not an address it can use."""
    if value in {str(x).lower() for x in join.get("ignore") or ()}:
        return True
    if any(value.endswith(str(s).lower()) for s in join.get("ignore_suffix") or ()):
        return True
    if join.get("ignore_list"):
        name, _, field = str(join["ignore_list"]).partition(".")
        common = [str(d).lower().rstrip(".") for d in checks.list_values(name, field)]
        if any(value == d or value.endswith("." + d) for d in common):
            return True
    if join.get("form") == "address":
        a = ipaddress.ip_address(value)
        if a.is_loopback or a.is_unspecified or a.is_link_local or a.is_multicast:
            return True
        if join.get("external_only") and not a.is_global:
            return True
    return bool(infrastructure.role_of(value, tenant))


def _owner(stage: dict, line: dict, pad: timedelta) -> dict | None:
    """The record of `stage` a line is of: the one whose events include it by id, else the one on its host whose
    padded time holds it — a line naming no host is of a record that states its own address, which its side read
    it by."""
    eid = str(line.get("event_id") or "")
    for r in stage["records"]:
        if eid and eid in r["event_ids"]:
            return r
    t, host = _ts(line.get("time")), host_key.key_of(line.get("host"))
    for r in stage["records"]:
        on = host == r["host"] if host else bool(r.get("address"))
        if not r["why"] and not r["event_ids"] and t is not None and on and r["lo"] - pad <= t <= r["hi"] + pad:
            return r
    return None


def _who(r: dict | None) -> dict | None:
    return {k: r[k] for k in ("ref", "role", "label", "detection", "case_id", "incident_case_id")} if r else None


def _side_of(stage: dict, line: dict, result: dict, pad: timedelta) -> dict:
    return {"stage": stage["tactic"], "record": _who(_owner(stage, line, pad)),
            "line": {k: line.get(k) for k in ("time", "event_id", "host", "rule_id")},
            "task_id": (result.get("answered_on") or {}).get("task_id") or result.get("task_id"),
            "task_case_id": (result.get("answered_on") or {}).get("case_id")}


def links(join: dict, check_id: str, a: dict, b: dict, ra: dict, rb: dict, tenant: str = "",
          pad: timedelta | None = None) -> list:
    """Every link `join` makes between stage `a`'s lines and stage `b`'s: the value, both sides — the stage, the
    record, the line, the task holding its rows — and whether it COUNTS (`counts`, `why`)."""
    pad = pad if pad is not None else _pad()
    form = str(join.get("form") or "lower")
    cause = (ra.get("facts") or {}).get(f"{check_id}.{join['cause']}") or []
    effect = (rb.get("facts") or {}).get(f"{check_id}.{join['effect']}") or []
    out, seen = [], set()
    for x in cause:
        xv = [_form(v, form) for v in x.get("value") or []]
        if not xv or not xv[0] or _refused(join, xv[0], tenant):
            continue
        for y in effect:
            yv = [_form(v, form) for v in y.get("value") or []]
            if len(yv) != len(xv) or not yv[0]:
                continue
            parts = [i for i in range(len(xv)) if xv[i] and yv[i]]
            if any(xv[i] != yv[i] for i in parts):
                continue
            hx, hy = host_key.key_of(x.get("host")), host_key.key_of(y.get("host"))
            if join.get("same_host") and (not hx or hx != hy):
                continue
            if hx == hy and all(str(x.get(k) or "") == str(y.get(k) or "") for k in ("time", "event_id", "rule_id")):
                continue
            ca, ef = _side_of(a, x, ra, pad), _side_of(b, y, rb, pad)
            if ca["record"] and ef["record"] and ca["record"]["ref"] == ef["record"]["ref"]:
                continue
            k = (tuple(xv), (ca["record"] or {}).get("ref"), (ef["record"] or {}).get("ref"))
            if k in seen:
                continue
            seen.add(k)
            tx, ty = _ts(x.get("time")), _ts(y.get("time"))
            order = ("unread" if tx is None or ty is None else "cause first" if tx < ty else
                     "same time" if tx == ty else "REVERSED")
            whole = len(parts) == len(xv)
            if not join.get("strong"):
                why = "its join supports a merge and never carries one"
            elif not whole:
                why = "compared on part " + ", ".join(str(i + 1) for i in parts) + " of the value only"
            elif not (ca["record"] and ef["record"]):
                why = "a line maps to no record of its stage"
            elif join.get("ordered") and order not in ("cause first", "same time"):
                why = f"the cause line is not before the effect line ({order})"
            else:
                why = ""
            out.append({"check": check_id, "join": join["name"], "means": join.get("means") or "",
                        "value": x.get("value"), "compared": [i + 1 for i in parts], "strong": bool(join.get("strong")),
                        "ordered": bool(join.get("ordered")), "order": order, "cause": ca, "effect": ef,
                        "counts": not why, "why": why})
    return out


def _span(result: dict, check_id: str) -> tuple:
    lines = (result.get("facts") or {}).get(f"{check_id}.span") or []
    firsts = [(t, x) for x in lines if (t := _ts(x.get("time"))) is not None]
    lasts = [t for x in lines for t in (_ts((x.get("last") or {}).get("time") or x.get("time")),) if t is not None]
    if not firsts:
        return None, None, None
    t0, x0 = min(firsts, key=lambda p: p[0])
    return t0, max(lasts) if lasts else t0, x0


def _order(check_id: str, a: dict, b: dict, ra: dict, rb: dict) -> dict:
    """Whether stage `a` began before stage `b`: `consistent`, `overlap` (b began first but a was not over when
    b ended), `REVERSED` (b was over before a began), or `unread`, each first line cited."""
    a0, a1, ax = _span(ra, check_id)
    b0, b1, bx = _span(rb, check_id)
    if a0 is None or b0 is None:
        empty = " and ".join(s["name"] for s, t in ((a, a0), (b, b0)) if t is None)
        return {"status": "unread", "why": f"{empty} read no dated line of its own — its records' events are not "
                                           f"in the lake, or carry no time"}
    status = "consistent" if a0 <= b0 else "REVERSED" if a0 > b1 else "overlap"
    return {"status": status, "from_first": {k: ax.get(k) for k in ("time", "event_id", "host", "rule_id")},
            "to_first": {k: bx.get(k) for k in ("time", "event_id", "host", "rule_id")},
            "from_last": _fmt(a1), "to_last": _fmt(b1)}


def _limit(result: dict) -> int:
    m = _LIMIT.search(str(result.get("statement") or ""))
    return int(m.group(1)) if m else 0


def _read(result: dict | None, stage: dict) -> str:
    """"" when a side's result can be joined, else why not."""
    if result is None:
        return f"{stage['name']}: {stage.get('why') or 'its check task was not written'}"
    if result.get("status") not in _ANSWERED:
        return f"{stage['name']}: {result.get('status')} — {result.get('why') or 'no reason given'}"
    return ""


def pair(stages_: list, i: int, j: int, results: list, tenant: str = "") -> dict:
    """The links between stage i and stage j (j after i) over every pair check, each check's status — `link`,
    `none` (both sides read, no value shared), `partial` (none, over a side whose rows reached its LIMIT) or
    `unread` — and `edge`: a link that counts. `adjacent` when no stage of the incident sits between them;
    `between` names those that do."""
    a, b = stages_[i], stages_[j]
    known = checks.pair_catalogue()
    by = {(r.get("check"), r.get("id")): r for r in results or []}
    out = {"from": a["tactic"], "from_name": a["name"], "to": b["tactic"], "to_name": b["name"],
           "adjacent": j == i + 1, "between": [x["name"] for x in stages_[i + 1:j]], "checks": {},
           "links": [], "edge": False}
    for cid, c in known.items():
        ra, rb = by.get((cid, a["id"])), by.get((cid, b["id"]))
        why = "; ".join(w for w in (_read(ra, a), _read(rb, b)) if w)
        if why:
            out["checks"][cid] = {"status": "unread", "why": why}
            continue
        if c.get("orders"):
            out["checks"][cid] = dict(_order(cid, a, b, ra, rb))
            continue
        got: list = []
        for jn in c.get("joins") or []:
            got += links(jn, cid, a, b, ra, rb, tenant)
            if jn.get("cause") != jn.get("effect"):
                got += [dict(x, against_chain=True) for x in links(jn, cid, b, a, rb, ra, tenant) if x["counts"]]
        full = [s for s, r in ((a, ra), (b, rb)) if _limit(r) and int(r.get("hits") or 0) >= _limit(r)]
        status = "link" if got else "partial" if full else "none"
        out["checks"][cid] = {"status": status, "links": len(got), "counted": sum(1 for x in got if x["counts"]),
                              **({"why": "the rows of " + " and ".join(s["name"] for s in full)
                                         + " reached the statement's LIMIT: a value past it was not read"}
                                 if status == "partial" else {})}
        out["links"] += got
    out["edge"] = any(x["counts"] for x in out["links"])
    return out



def dispatch(alert: dict, run, probe=None, probed: dict | None = None, skip=(),
             host_view: dict | None = None, tenant: str = "") -> dict:
    """The edge round: every unit through the presence probe (`checks._present`: a stage whose
    record kind no source wrote is BLIND, never a negative), the rest handed to `run` — the playbook checks' own
    runner, one check task each — at most `max_units`, then every earlier → later pair of stages joined (`pair`).
    `skip`: what the store answered before, by identity — given as answers (`checks.reusable`), each is cited.
    A stage's lines are read once, so a pair across a stage between costs no statement: every adjacent pair is
    kept, a farther one when it links — a side branch (a tool tampered with between persistence and credential
    access) must not hide the account one created and the other used."""
    p = plan(alert, host_view)
    known = checks.pair_catalogue()
    cap = int(checks.pair_domain(DOMAIN).get("max_units") or 0)
    rec: dict = {**_view(p), "cap": cap, "results": list(p["unrendered"]), "pairs": []}
    if p["units"]:
        units, blind = checks._present(p["units"], probe, p["lo"], p["hi"], probed if probed is not None else {},
                                       set(skip or ()), known)
        got, ran = checks._run_units(units, cap, run, known, _fmt(p["lo"]) if p["lo"] else None,
                                     f"the edge round's cap of {cap} check task(s) was reached before it",
                                     skip if isinstance(skip, dict) else None)
        rec["results"] += blind + got
        rec["dispatched"] = ran
    n = len(p["stages"])
    every = [pair(p["stages"], i, j, rec["results"], tenant) for i in range(n) for j in range(i + 1, n)]
    rec["pairs"] = [x for x in every if x["adjacent"] or x["links"]]
    return rec


def _view(p: dict) -> dict:
    """The plan as a record keeps it: whole, without the datetimes."""
    def rec(r):
        return {k: (_fmt(v) if k in ("lo", "hi") and v is not None else v) for k, v in r.items()}
    return {"records": [rec(r) for r in p["records"]], "unstaged": [r["ref"] for r in p["unstaged"]],
            "host_view": p["host_view"],
            "stages": [{k: (_fmt(v) if k in ("lo", "hi") and v is not None else
                            [r["ref"] for r in v] if k == "records" else v) for k, v in s.items()}
                       for s in p["stages"]],
            "alone": p["alone"], "window": f"{_fmt(p['lo'])} – {_fmt(p['hi'])}" if p["lo"] else ""}



def counts(rec: dict | None) -> dict:
    """{stages, pairs, linked, links, counted, unread, units, statuses} of an edge record."""
    r = rec if isinstance(rec, dict) else {}
    pairs = r.get("pairs") or []
    status: dict = {}
    for x in r.get("results") or []:
        status[x.get("status")] = status.get(x.get("status"), 0) + 1
    adjacent = [p for p in pairs if p.get("adjacent", True)]
    return {"stages": len(r.get("stages") or []), "pairs": len(adjacent) or max(0, len(r.get("stages") or []) - 1),
            "linked": sum(1 for p in adjacent if p.get("edge")),
            "linked_across": sum(1 for p in pairs if not p.get("adjacent", True) and p.get("edge")),
            "links": sum(len(p.get("links") or []) for p in pairs),
            "counted": sum(1 for p in pairs for x in p.get("links") or [] if x.get("counts")),
            "unread": sum(1 for p in pairs for c in (p.get("checks") or {}).values() if c.get("status") == "unread"),
            "units": int(r.get("dispatched") or 0),
            "statuses": status}


def summary(rec: dict | None) -> str:
    if isinstance(rec, dict) and rec.get("error"):
        return f"causal edges: NOT RUN — {rec['error']}"
    c = counts(rec)
    if not c["stages"]:
        return "causal edges: no stage on the kill chain"
    return (f"causal edges: {c['units']} check task(s) on {c['stages']} stage(s) · {c['pairs']} adjacent pair(s), "
            f"{c['linked']} with a link that counts · {c['linked_across']} pair(s) across a stage linked · "
            f"{c['links']} link(s), {c['counted']} counting · {c['unread']} pair check(s) unread")


def census(rec: dict | None) -> dict:
    """What the store keeps beside the conclusion: the counts, the stages, what each check answered on each stage,
    and every pair with its checks and links whole — what K3 reads to propose a merge or a separation."""
    r = rec if isinstance(rec, dict) else {}
    return {"counts": counts(r), "records": r.get("records") or [], "unstaged": r.get("unstaged") or [],
            "stages": [{k: s.get(k) for k in ("id", "tactic", "name", "records", "why")}
                       for s in r.get("stages") or []],
            "stage_checks": [{"stage": x.get("id"), "check": x.get("check"), "status": x.get("status"),
                              "why": x.get("why") or "", "task_id": x.get("task_id")}
                             for x in r.get("results") or [] if isinstance(x, dict)],
            "pairs": r.get("pairs") or [], **({"error": r["error"]} if r.get("error") else {})}


def _rec_name(x: dict | None) -> str:
    return "a record of no stage" if not x else f"{x['ref']} {x['label']}"


def _line_text(side: dict) -> str:
    ln = side.get("line") or {}
    task = f", on {task_kind.task_ref(side['task_id'], DOMAIN)}" if side.get("task_id") else ""
    return (f"{_rec_name(side.get('record'))} — line `{ln.get('event_id') or 'no event id'}` "
            f"{ln.get('time') or '—'} on `{ln.get('host') or '—'}` ({ln.get('rule_id') or 'no rule'}{task})")


def _link_lines(x: dict) -> list:
    head = ("COUNTS" if x["counts"] else f"does not count — {x['why']}") + (
        " · against the kill-chain order: the later stage's line came first" if x.get("against_chain") else "")
    return [f"  - `{x['check'].split('.', 1)[1]}` / `{x['join']}` on "
            f"`{json.dumps(x['value'], default=str, ensure_ascii=False)}` — {x['means']} · {head}",
            f"    - cause: {_line_text(x['cause'])}",
            f"    - effect: {_line_text(x['effect'])} · order: {x['order']}"]


def lines(rec: dict | None) -> list:
    """The edge round, whole, as Markdown lines: each stage and its records, each adjacent pair with every link
    (both lines cited) and every check's status, and what was set aside."""
    r = rec if isinstance(rec, dict) else {}
    if r.get("error"):
        return [f"- **NOT RUN** — {r['error']}: no pair of stages was checked, which is not a pair with no link"]
    if not r.get("stages"):
        return ["- _no record of this incident reaches a kill-chain stage: no pair to check_"]
    by = {x["ref"]: x for x in r.get("records") or []}
    out = [f"- {summary(r)}" + (f" · window {r['window']}" if r.get("window") else ""),
           f"- The host's other cases (K1 view): {r.get('host_view') or 'not given'}"]
    for s in r["stages"]:
        side = "" if s.get("side") else f" — **not read:** {s.get('why')}"
        out.append(f"- **{s['id']} {s['tactic']} {s['name']}**{side}: "
                   + "; ".join(f"{x} {by[x]['label']} ({by[x]['role']})"
                               + (f" — not read: {by[x]['why']}" if by[x].get("why") else "")
                               for x in s.get("records") or [] if x in by))
    if r.get("alone"):
        out.append(f"- Not asked, no readable neighbour: {', '.join(r['alone'])}")
    if r.get("unstaged"):
        out.append("- Set aside, they declare no kill-chain stage: "
                   + "; ".join(f"{x} {by[x]['label']}" for x in r["unstaged"] if x in by))
    for p in r.get("pairs") or []:
        head = "**EDGE**" if p.get("edge") else "no link that counts"
        across = f" (across {', '.join(p['between'])})" if p.get("between") else ""
        out.append(f"- **{p['from_name']} → {p['to_name']}**{across}: {head}")
        for cid, c in (p.get("checks") or {}).items():
            name = cid.split(".", 1)[1]
            if c.get("status") == "link":
                out.append(f"  - `{name}`: {c['links']} link(s), {c['counted']} counting")
            elif "from_first" in c:
                out.append(f"  - `{name}`: {c['status']} — first lines `{c['from_first'].get('event_id')}` "
                           f"{c['from_first'].get('time')} → `{c['to_first'].get('event_id')}` "
                           f"{c['to_first'].get('time')} (ends {c['from_last']} / {c['to_last']})")
            else:
                out.append(f"  - `{name}`: {c.get('status')}" + (f" — {c['why']}" if c.get("why") else ""))
        for x in p.get("links") or []:
            out += _link_lines(x)
    return out


def shown(rec: dict | None) -> bool:
    """Whether the edge round has anything to say: two stages or more, or a round that failed."""
    r = rec if isinstance(rec, dict) else {}
    return bool(r.get("error")) or len(r.get("stages") or []) >= 2


def brief_lines(rec: dict | None) -> list:
    """The edge round as the synthesis and VERA read it: what code found between adjacent stages; [] for an
    incident on fewer than two stages."""
    r = rec if isinstance(rec, dict) else {}
    if not shown(r):
        return []
    return ["", "**CAUSAL EDGES between adjacent kill-chain stages — run by code.** A link is a "
                "value the earlier stage's line holds and the later stage's line holds, each line cited by its "
                "event id; code found it, no model. An UNREAD check is not a negative, and order alone links "
                "nothing. A link is evidence for a merge, never a merge: no case is merged or separated here.", ""] \
        + lines(r)



_PROBE_T = ("2026-10-01 12:00:00.000", "2026-10-01 12:05:00.000")
_PROBE_VALUE = {"lower": "probe-value-1", "account": "probe_user", "address": "93.184.216.34",
                "domain": "probe-c2.example"}


def _probe_stages() -> list:
    t0, t1 = _ts(_PROBE_T[0]), _ts(_PROBE_T[1])
    recs = [{"ref": "R1", "role": "member", "label": "probe earlier", "detection": "probe_a", "case_id": None,
             "incident_case_id": None, "tactic": "TA0002", "host": "probe-host-01", "event_ids": ["probe-a"],
             "lo": t0, "hi": t0, "why": ""},
            {"ref": "R2", "role": "member", "label": "probe later", "detection": "probe_b", "case_id": None,
             "incident_case_id": None, "tactic": "TA0003", "host": "probe-host-01", "event_ids": [],
             "lo": t1, "hi": t1, "why": ""}]
    return stages(recs, timedelta(minutes=5))


def _read_columns(check: dict, fact: str) -> tuple:
    rd = next((x for x in check.get("reads") or [] if isinstance(x, dict) and x.get("fact") == fact), {})
    names = rd.get("column")
    return [str(n) for n in (names if isinstance(names, list) else [names] if names else [])], rd.get("where") or {}


def _probe_rows(check: dict, fact: str, value: str, at: str, eid: str) -> dict:
    names, where = _read_columns(check, fact)
    row = {n: value for n in names}
    row.update({k: (vs[0] if isinstance(vs, list) and vs else vs) for k, vs in where.items()})
    return dict(row, hostname="probe-host-01", line=f"{at}|{eid}|probe_rule", events=1)


def _join_probe(cid: str, check: dict, join: dict) -> list:
    """Each declared join run on two probe stages whose lines share a value: it links them, citing both lines,
    and counts only as declared — and an ordered join whose effect line comes first does not count."""
    st = _probe_stages()
    value = _PROBE_VALUE.get(str(join.get("form") or "lower"), "probe-value-1")
    bad = []
    for at_a, at_b, want in ((_PROBE_T[0], _PROBE_T[1], bool(join.get("strong"))),
                             (_PROBE_T[1], _PROBE_T[0], bool(join.get("strong")) and not join.get("ordered"))):
        ra_row = _probe_rows(check, join["cause"], value, at_a, "probe-a")
        rb_row = _probe_rows(check, join["effect"], value, at_b, "probe-b")
        cols = list(dict.fromkeys([*ra_row, *rb_row]))
        ra = {"status": "answered", "facts": checks.facts(check, cols, [ra_row])}
        rb = {"status": "answered", "facts": checks.facts(check, cols, [rb_row])}
        got = links(join, cid, st[0], st[1], ra, rb, "", timedelta(minutes=5))
        if not got:
            bad.append(f"check `{cid}` join `{join['name']}` links no probe pair sharing `{value}` — its cause or "
                       f"effect reads no line")
            break
        x = got[0]
        if not (x["cause"]["line"].get("event_id") == "probe-a" and x["effect"]["line"].get("event_id") == "probe-b"
                and x["cause"]["record"] and x["effect"]["record"]):
            bad.append(f"check `{cid}` join `{join['name']}` does not cite a line and a record of each side")
        if x["counts"] != want:
            bad.append(f"check `{cid}` join `{join['name']}` counts={x['counts']} with the cause line at {at_a} and "
                       f"the effect line at {at_b}, where it should be {want}")
    return bad


def problems() -> list:
    """Everything wrong with the causal-edge checks, [] when sound — the domain's own keys, each check's keys,
    reads and joins, each statement rendered on a probe stage through the phraseology, the shared reader TORA
    reads it with and the presence probe, and each join run on a probe pair."""
    dom = checks.pair_domain(DOMAIN)
    known = checks.pair_catalogue()
    if not dom or not known:
        return [f"no `{DOMAIN}` pair checks loaded — agents/playbooks/checks/{DOMAIN}.yaml is missing or empty"]
    bad = [f"the `{DOMAIN}` file has unknown key `{k}`" for k in dom if k not in _DOMAIN_KEYS]
    for k in ("pad_minutes", "max_units"):
        if not isinstance(dom.get(k), int) or isinstance(dom.get(k), bool) or dom[k] <= 0:
            bad.append(f"the `{DOMAIN}` file's `{k}` is {dom.get(k)!r}, not a whole number above 0")
    if isinstance(dom.get("max_units"), int) and dom["max_units"] < 2 * len(known):
        bad.append(f"`max_units` {dom['max_units']} cannot run every check on two stages ({2 * len(known)})")
    probe = _probe_stages()
    for cid, c in known.items():
        bad += _check_problems(cid, c, probe)
    return bad


def _check_problems(cid: str, c: dict, probe: list) -> list:
    """Everything wrong with one pair check: its keys, its statement's names, its reads and joins, its statement
    rendered on a probe stage, and each join run on a probe pair."""
    where = f"pair check `{cid}`"
    bad = [f"{where} has unknown key `{k}`" for k in c if k not in _CHECK_KEYS and k != "_domain"]
    bad += [f"{where} lacks `{k}`" for k in _REQUIRED if k not in c]
    if not re.fullmatch(r"[a-z_]+\.[a-z0-9_]+", cid) or cid.split(".", 1)[0] != DOMAIN:
        bad.append(f"{where}: an id is `{DOMAIN}.<name>` in lower case")
    if list(c.get("applies_to") or []) != [KIND] or c.get("role") != "any":
        bad.append(f"{where} applies to {c.get('applies_to')} as role {c.get('role')!r} — a pair check is asked "
                   f"of a `{KIND}`, of any role")
    bad += [f"{where} needs `{n}`, not one of {', '.join(checks.SOURCES)}" for n in c.get("needs") or []
            if n not in checks.SOURCES]
    sql = str(c.get("sql") or "")
    bare = re.sub(r"'(?:[^'\\]|\\.|'')*'", "''", sql)
    bad += [f"{where} `sql` holds `{b}`, which code never fills" for b in dict.fromkeys(checks._BRACED.findall(bare))
            if b not in PLACEHOLDERS and not checks._LIST.fullmatch(b)]
    bad += [f"{where} `sql` never names `{p}`" for p in PLACEHOLDERS if p not in sql]
    facts_read: set = set()
    for rd in c.get("reads") or []:
        if not isinstance(rd, dict) or rd.get("take") != "lines" or not rd.get("fact") or rd["fact"] in facts_read:
            bad.append(f"{where} read {rd!r} is not one named `lines` read")
            continue
        facts_read.add(rd["fact"])
        names, _where = _read_columns(c, rd["fact"])
        bad += [f"{where} read `{rd['fact']}` reads `{n}`, which its sql does not return"
                for n in [*names, *checks.LINE_COLUMNS] if not re.search(rf"\b{re.escape(n)}\b", sql)]
    joins = c.get("joins") or []
    if bool(joins) == bool(c.get("orders")):
        bad.append(f"{where} declares {'both' if joins else 'neither'} `joins` and `orders`")
    if c.get("orders") and not re.search(r"\blast_line\b", sql):
        bad.append(f"{where} orders stages and returns no `last_line`")
    sound = not bad
    names_seen: set = set()
    for jn in joins:
        w = f"{where} join `{(jn or {}).get('name') if isinstance(jn, dict) else jn}`"
        if not isinstance(jn, dict) or not jn.get("name") or jn["name"] in names_seen:
            bad.append(f"{w} is not a mapping with a name of its own")
            continue
        names_seen.add(jn["name"])
        mine = [f"{w} has unknown key `{k}`" for k in jn if k not in JOIN_KEYS]
        mine += [f"{w} `{k}` names `{jn.get(k)}`, a fact the check does not read" for k in ("cause", "effect")
                 if jn.get(k) not in facts_read]
        if jn.get("form", "lower") not in FORMS:
            mine.append(f"{w} form {jn.get('form')!r} is not one of {', '.join(FORMS)}")
        if jn.get("ignore_list"):
            n, _, f = str(jn["ignore_list"]).partition(".")
            if not checks.list_values(n, f):
                mine.append(f"{w} ignores `{jn['ignore_list']}`, a list or field lists.yaml does not hold")
        if not str(jn.get("means") or "").strip():
            mine.append(f"{w} says nothing in `means` — a report reads what the link is")
        bad += mine or (_join_probe(cid, c, jn) if sound else [])
    got = render(c, probe[0])
    for _eng, (code, why) in got["why"].items():
        bad.append(f"{where} does not render on a stage: {code} — {why}")
    if "ch" in got:
        try:
            case_literals.constraints(got["ch"])
        except Exception as e:                                    # noqa: BLE001 — TORA would hand it back
            bad.append(f"{where}: the reader TORA judges a statement by cannot read it ({e})")
        try:
            check_sql.presence(got["ch"], "2026-10-01 11:00:00", "2026-10-01 12:00:00")
        except check_sql.Unmodelled as e:
            bad.append(f"{where} has no presence probe ({e}) — its zero could never be told from a missing source")
    return bad
