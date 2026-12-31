"""From a value the alert names to the other systems' lines that carry it.

An alert often names what another system logs too: a transaction, a change or a ticket number, a token or request id, a
file's hash. No check goes from it to that line, so the case stays on the alert's own machine. Once a run, before the
playbooks, code looks each such value up as a whole value in the lines the tenant's other machines wrote inside the
case's window, and what those lines name (host, account, address, workload) enters the case through the playbooks' own
branch mechanism (`checks.decide_by_code`, `checks._branch_entries`), so the checks written for that kind run on it.

  * THE RULE (`values`): one word of 8 to 128 letters, digits, `-` and `_`, holding a letter and four digits. It is read
    whole from the alert's own record, the lines of the events it fired on, the row a hunt matched, its description and
    its hash and session columns. Not a date, a MAC, an account's SID, a CVE, a `0x…` number (a logon or a handle, local
    to one machine), the id of a rule or of one of those events, a word of such an event's id, nor a name the entity
    table holds. MAX_VALUES at most, what is left out counted.
  * A sensor makes an event's id of its own ids (its customer's, its agent's, a process's), which every line it writes
    carries: they say who reported the event, not what it touched. A word of the id is still a value where the alert
    states it as one, in its description or in a hash, session or correlation column.
  * One statement asks for them all and gives each value its own share of the lines it may return (`LINES_MAX`), so a
    value that many lines carry is itself not read and takes nothing from the others.
  * A value pulls NOTHING, and says so, when its lines name more than the domain's `rare_hosts` of one kind, or when a
    line older than the window carries it: that is a shared or a standing value, not this event's.
  * What a value links is asked last, after every check of what the case holds (`checks.dispatch`): whoever writes the
    values an alert names decides who is linked.
  * The link weighs nothing. The lookup declares no bearing, so it fills no cell: a line found is evidence only through a
    check that reads it on the entry it brought.
  * Not read is UNKNOWN, never "no other line".
"""
from __future__ import annotations

import json
import re
from datetime import timedelta

from _common import run_marker
from agents import case_literals, checks, entity_scope, entity_table, host_key, source_systems

DOMAIN, KIND = "named_value", "value"
LINES, EARLIER = f"{DOMAIN}.other_lines", f"{DOMAIN}.earlier_lines"
MAX_VALUES = 16
LINES_MAX = 200
MAX_SHOWN = 8
OPENS = {"workload": "container", "host": "endpoint", "user": "identity", "ip": "network"}
PULLED, NONE, SHARED, OLDER, UNREAD = "on another system's line", "no other line", "shared", "older than the window", "not read"
_WORD = re.compile(r"[0-9A-Za-z](?:[0-9A-Za-z_-]{6,126})[0-9A-Za-z]")
_NOT_ONE = re.compile(r"\d{4}-\d\d-\d\d|\d{8}t\d|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}$|s-\d-\d|cve-\d|kb\d+$|0x[0-9a-f]+$|t\d{4}[-_]\d{3}$", re.I)
_SPLIT = re.compile(r"[^0-9A-Za-z_-]+")
_COLUMNS = ("file_hash", "process_hash", "obs_hash", "session_id", "correlation_uid")
_POD = re.compile(r"[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9-]*-(?=[a-z]*\d|[^aeiou]{5})[a-z0-9]{5}")
_FUNCTIONS = checks.CHECK_FUNCTIONS + ("arrayJoin", "arrayIntersect")


def _identifier(word: str) -> bool:
    return bool(_WORD.fullmatch(word)) and sum(c.isdigit() for c in word) >= 4 \
        and any(c.isalpha() for c in word) and not _NOT_ONE.match(word)


def _leaves(doc) -> list:
    """Every string of a JSON document its source wrote, in its order; a string that is itself a JSON object is read as
    one."""
    if isinstance(doc, dict):
        return [x for v in run_marker.as_logged(doc).values() for x in _leaves(v)]
    if isinstance(doc, list):
        return [x for v in doc for x in _leaves(v)]
    if not isinstance(doc, str):
        return []
    if doc.lstrip().startswith("{"):
        try:
            return _leaves(json.loads(doc))
        except ValueError:
            return [doc]
    return [doc.strip()]


def values(alert: dict, table: list) -> dict:
    """{"values", "left_out", "own"}: the identifiers the alert itself names, by the rule above, in the order it names
    them; how many more there are; and the words of its events' own ids, which are not looked up."""
    a = alert if isinstance(alert, dict) else {}
    fired = entity_scope.alert_events(a)["named"]
    docs = [d for rec in (a, *fired) for d in source_systems.record_docs(rec)[1:]]
    docs += [d for d in (a.get("hunt_match"),) if isinstance(d, dict)]
    said = [str(rec[c]).rpartition(":")[2] for rec in (a, *fired) for c in _COLUMNS if isinstance(rec.get(c), str)]
    stated = {w.lower() for text in (*said, a.get("rule_description")) for w in _SPLIT.split(str(text or ""))}
    said += [leaf.rpartition("=")[2] for d in docs for leaf in _leaves(d)]
    raw = a.get("raw") if isinstance(a.get("raw"), str) and not a["raw"].lstrip().startswith("{") else ""
    said += _SPLIT.split(f"{a.get('rule_description') or ''} {raw}")
    own = {i.lower() for i in _own_events(a)}
    held = {str(x).lower() for x in [*own, *(a.get(k) for k in ("rule_id", "tenant_id", "sim_run_id"))]}
    of_ids = {part for i in own for part in _SPLIT.split(i)} - stated
    held |= of_ids
    for e in table or []:
        held |= {part for name in [e.get("value"), *(x.get("value") for x in e.get("aliases") or ())]
                 for part in re.split(r"[\\/@.]", str(name or "").lower())} | {str(e.get("value") or "").lower()}
    rules = {str(d["rule"].get("id")).lower() for d in docs if isinstance(d.get("rule"), dict)}
    found = list({w.lower(): w for w in said if _identifier(w) and w.lower() not in held | rules}.values())
    return {"values": found[:MAX_VALUES], "left_out": len(found[MAX_VALUES:]),
            "own": sorted(w for w in of_ids - own if _identifier(w))}


def _own_events(alert: dict) -> set:
    """The ids of the events the alert was raised on: they name its own lines, never another system's."""
    own = entity_scope.alert_events(alert)
    return {str(alert.get("event_id") or "")} | {str(e.get("event_id") or "") for e in own["events"]} | set(own["hunt_ids"])


def _elsewhere(alert: dict, table: list) -> str:
    """The lines another system wrote: not those of the machines the case already asks about, which are the playbooks' to
    read, nor, when the alert names no machine, its own source's. A machine is told by `host_key.key_of`'s rule: its full
    name is it too, an address is whole."""
    own = sorted({host_key.key_of(e["value"]) for e in table
                  if e.get("kind") in ("host", "ip") and entity_table.is_target(e)} - {""})
    if own:
        names = "|".join(re.sub(r"[^0-9a-z_-]", lambda m: "[.]" if m.group() == "." else ".", h) for h in own)
        return f" AND NOT match(ifNull(hostname, ''), {entity_table.sql_literal(f'(?i)^({names})([.]|$)')})"
    source = str(alert.get("device_vendor") or "")
    return f" AND ifNull(device_vendor, '') != {entity_table.sql_literal(source)}" if source else ""


def _unit(cid: str, named: list, span: tuple, elsewhere: str = "") -> dict:
    """One lookup of every value as the unit `checks._run_units` runs; its `statement` "" when it cannot be written."""
    check, literal = checks.check_named(cid), entity_table.sql_literal
    lo, hi = checks._fmt(span[0]), checks._fmt(span[1])
    where = f"match(raw, {literal('(?i)(^|[^0-9a-z_-])(' + '|'.join(named) + ')([^0-9a-z_-]|$)')}){elsewhere}"
    stmt = str(check.get("sql") or "").strip().replace("{value}", where).replace(
        "{named}", literal(",".join(named).lower())).replace("{each}", str(_each(named))).replace(
        "{span}", f"time >= '{lo}' AND time < '{hi}'")
    bad = case_literals.phraseology(stmt, checks.LAKE_COLUMNS, _FUNCTIONS) if stmt else "no such check"
    entity = ", ".join(named)
    return {"check": cid, "id": KIND, "kind": KIND, "entity": entity, "pos": 0, "round": 0, "playbook": DOMAIN,
            "named": True, "names": [], "pins": named, "statement": "" if bad else stmt, "window_start": lo,
            "window": f"{lo}{checks.WINDOW_SEP}{hi}", "question": str(check.get("question") or ""),
            "identity": checks.identity(cid, KIND, entity), "unwritten": bad}


def _each(named: list) -> int:
    """The most lines one of these values is given."""
    return LINES_MAX // len(named)


def entities(row: dict) -> list:
    """`[(kind, value)]` a line names: each pod it says took part and the pod that wrote it, else its machine; its account;
    its source address. The pod a service names is first: the one that asked is what the service's line adds to the case.
    The node a pod's line was collected on is not the pod's machine, nor a sensor the machine it watched."""
    pods = entity_table.workloads(row)
    if pods or any(isinstance(d.get("objectRef"), dict) for d in source_systems.record_docs(row)):
        pods = list(dict.fromkeys(pods + [leaf for d in source_systems.record_docs(row)[1:] for leaf in _leaves(d)
                                          if _POD.fullmatch(leaf)]))
    host = "" if pods or source_systems.reporter(row) else str(row.get("hostname") or "")
    return [("workload", p) for p in reversed(pods)] + [
        (kind, str(v)) for kind, v in (("host", host), ("user", row.get("user_key") or row.get("user_name")),
                                       ("ip", row.get("src_ip"))) if v]


def dispatch(alert: dict, table: list, run, lo, hi) -> dict:
    """The lookup, then for the values it found the same question of the time before the window. `run(unit)` is the
    engine's own path to the lake: its result row, or None when the budget or the wall is spent.
    `{"values": [{value, state, why, lines}], "left_out", "own", "results", "facts"}`; `facts` hold the entities to add, by
    kind."""
    got = values(alert, table)
    rec: dict = {"values": [], "left_out": got["left_out"], "own": got["own"], "results": [], "facts": {}}
    if not got["values"] or lo is None or hi is None:
        return rec
    read = _read(run, rec, _unit(LINES, got["values"], (lo, hi), _elsewhere(alert, table)))
    own = _own_events(alert)
    states = {v: _state(v, read, _each(got["values"]), own) for v in got["values"]}
    named = [v for v, s in states.items() if s["state"] == PULLED]
    if named:
        days = int(checks.backward_domain(DOMAIN).get("lookback_days") or 1)
        past = _read(run, rec, _unit(EARLIER, named, (lo - timedelta(days=days), lo)))
        for v in named:
            _against_the_past(states[v], v, past, days)
    rec["values"] = [dict(s, value=v) for v, s in states.items()]
    for s in rec["values"]:
        for kind, value in s.pop("entities", []) if s["state"] == PULLED else ():
            into = rec["facts"].setdefault(f"{LINES}.{kind}", [])
            into += [value] * (value not in into)
    for r in rec["results"][:1]:
        r["facts"] = dict(r.get("facts") or {}, **rec["facts"])
    return rec


def _read(run, rec: dict, unit: dict) -> dict:
    """{"rows"} of one lookup, each line under one value it carries, or {"why"} when it was not read; its result row is
    kept on `rec`."""
    if not unit["statement"]:
        return {"why": f"no statement could be written ({unit['unwritten']})"}
    r = run(unit)
    if r is None:
        return {"why": "the case's check budget or its wall clock was spent before it"}
    rec["results"].append(r)
    if r.get("status") not in checks._ANSWERED:
        return {"why": f"{r.get('status')}: {r.get('why') or 'no reason given'}"}
    rows = checks._rows_of(r)
    if len(rows) < int(r.get("hits") or 0):
        return {"why": "its lines did not come back with the answer"}
    return {"rows": sorted(rows, key=lambda x: str(x.get("time")))}


def _carrying(value: str, read: dict) -> list:
    return [r for r in read.get("rows") or [] if r.get("value") == value.lower()]


def _state(value: str, read: dict, each: int, own: set) -> dict:
    """What the window's lines make of one value: UNREAD, NONE, SHARED, or PULLED with the entities they name."""
    if "why" in read:
        return {"state": UNREAD, "why": read["why"], "lines": []}
    given = _carrying(value, read)
    mine = [r for r in given if str(r.get("event_id")) not in own]
    found = list(dict.fromkeys(x for r in mine for x in entities(r)))
    few = int(checks.backward_domain(DOMAIN).get("rare_hosts") or 0)
    wide = [k for k in OPENS if sum(1 for kind, _v in found if kind == k) > few]
    if wide:
        return {"state": SHARED, "why": f"its lines name more than {few} of one kind ({', '.join(wide)}): a shared value",
                "lines": mine}
    if len(given) >= each:
        return {"state": UNREAD, "why": f"{each} lines or more carry it, and what the rest name is UNKNOWN", "lines": mine}
    if not mine:
        return {"state": NONE, "why": "no line of another machine in the window carries it", "lines": []}
    return {"state": PULLED, "why": "", "lines": mine, "entities": found}


def _against_the_past(state: dict, value: str, past: dict, days: int) -> None:
    """A value a line older than the window carries pulls nothing, and that line stands first among its lines. One whose
    past was not read still pulls, and says it: a case is not left on one machine because a store did not answer."""
    older = _carrying(value, past)
    if older:
        state.update(state=OLDER, why=f"a line of {older[0].get('time')} already carries it, before the case's window",
                     lines=older + state["lines"])
    elif "why" in past:
        state["why"] = f"whether it is older than the window is UNKNOWN ({past['why']})"
    else:
        state["why"] = f"no line of the {days} days before the window carries it"


def branches(rec: dict) -> list:
    """The branches that add what was found, one per kind, in the playbooks' own form."""
    return [{"playbook": DOMAIN, "when": {"check": LINES, "fact": kind, "above": 0}, "open": opened,
             "entries": {"fact": kind, "kind": kind}, "why": "another system's line carries a value the alert names"}
            for kind, opened in OPENS.items() if rec["facts"].get(f"{LINES}.{kind}")]


def lines(rec: dict | None) -> list:
    """The round for the case's page and for Kira: each value, what became of it, and its lines whole as `_shown` picks
    them; those left out are counted on their own value. A line that carries several values is written once."""
    r = rec if isinstance(rec, dict) else {}
    if r.get("error"):
        return [f"- UNKNOWN: {r['error']}"]
    states, written, out = r.get("values") or [], set(), []
    shown = _shown(states)
    for v, s in enumerate(states):
        out.append(f"- `{s['value']}`: {s['state']}" + (f" ({s['why']})" if s["why"] else "")
                   + (f", {len(s['lines'])} line(s)" if s["lines"] else ""))
        here = [ln for i, ln in enumerate(s["lines"]) if (v, i) in shown]
        for ln in here:
            out.append(_line(ln, ln.get("raw") in written))
            written.add(ln.get("raw"))
        if len(here) < len(s["lines"]):
            out.append(f"  - {len(s['lines']) - len(here)} more line(s) carry it, on the `{DOMAIN}` checks' task")
    if r.get("left_out"):
        out.append(f"- {r['left_out']} more value(s) the alert names were not looked up (at most {MAX_VALUES} a case)")
    if r.get("own"):
        out.append(f"- Not looked up, words of the event's own id: {', '.join(f'`{w}`' for w in r['own'])}. One that names a "
                   "transaction or an object is asked for by hand.")
    return out + [f"Every line found is on the `{DOMAIN}` checks' task. A link by value weighs nothing by itself."] * bool(out)


def _shown(states: list) -> set:
    """The lines to write whole, as (value, place): the first of each value, and MAX_SHOWN of all the others, first
    those that name what no line of their value above them names, then one of each value in turn."""
    order = []
    for v, s in enumerate(states):
        named: set = set()
        for i, ln in enumerate(s["lines"]):
            names = set(entities(ln))
            order.append((i > 0, names <= named, i, v))
            named |= names
    return {(v, i) for _later, _known, i, v in sorted(order)[:sum(1 for s in states if s["lines"]) + MAX_SHOWN]}


def _line(ln: dict, above: bool) -> str:
    return (f"  - {ln.get('time')} `{ln.get('event_id')}` {ln.get('device_vendor')} on `{ln.get('hostname')}`, names "
            + (", ".join(f"{k} `{v}`" for k, v in entities(ln)) or "no one") + ": "
            + ("the line written whole above" if above else str(ln.get("raw"))))
