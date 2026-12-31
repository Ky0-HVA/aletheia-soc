"""Whose row it is: the case's, or another entity's read beside it.

A question may be put to the whole tenant ("which machines ran this?"), and its answer then holds rows of machines and
people the case is not about. Such a row is context: it says what the tenant looks like, not what happened on this
case. Read as evidence it opened readings, stages and technique claims from a command another machine ran. Decided
here, once, where a retrieval is taken in, so every reader after it sees the case's rows alone:

- a row that names any host, workload, account or address of the case is the case's: the same account or address on
  another machine is how lateral movement shows;
- a row that names some of these and none of the case's is another entity's, set apart (`OTHERS`);
- a row that names none of them stays, and is counted as naming none (`UNNAMED`);
- where the question also asked of the case by a column its answer does not show, a row that shows none of the case's
  entities may be about it all the same: it stays, and is counted as not told apart (`UNTOLD`).

The case's entities are its entity table's, and what the investigation found beside one of them joins that table
(`tie`). A row is read by the table's own rules (`entity_table.build`), so a spelling the case holds is known in a row
in its other forms. No I/O.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from agents import account_scope, case_literals, entity_table, host_key, lake_columns
from agents.tools import deobfuscate

OTHERS = "rows_of_other_entities"
UNNAMED = "rows_naming_no_entity"
UNTOLD = "rows_not_told_apart"
_MARKS = (OTHERS, UNNAMED, UNTOLD)
CASE, OTHER, NOBODY = "case", "other", ""
TIED = "deep_dive.row"
_SIGHTED = "tora_scout.CROSS_HOST_EARLY_SIGHTING"
_BESIDE = ("topology.", _SIGHTED)
_NAMING = ("host", "ip", "user", entity_table.WORKLOAD)
_API_OBJECT = re.compile(r"/namespaces/([a-z0-9.-]+)/(?:" + "|".join(entity_table._WORKLOAD_RESOURCES)
                         + r")/([a-z0-9.-]+)", re.I)


_DRAWN = "[bcdfghjklmnpqrstvwxz2456789]"
_POD = re.compile(rf"-(?:{_DRAWN}{{5}}|\d+)$")
_MADE = re.compile(rf"(?:-(?:{_DRAWN}{{5,10}}|\d+))?-{_DRAWN}{{5}}")


class Held(NamedTuple):
    """The case's identities; the sensors and shared infrastructure it holds, so that a row naming only those names
    nobody; and its domains, files and hashes, which many machines share: they tell what a question asked, not whose a
    row is."""
    mine: frozenset
    aside: frozenset = frozenset()
    things: frozenset = frozenset()


def _account(name) -> set:
    """An account's name; a machine account (`WS07$`) is its machine too: another machine's log names it by no other."""
    form = case_literals.keyed_form(str(name), "account")
    machine = host_key.key_of(form[:-1]) if form.endswith("$") else ""
    return {("account", form), ("host", machine)} - {("account", ""), ("host", "")}


def _written(text: str) -> set:
    """The identities a text writes out: its addresses, and the workloads its Kubernetes request paths act on."""
    return ({("ip", case_literals.canonical_address(a)) for a in case_literals.addresses(text)}
            | {(entity_table.WORKLOAD, f"{ns}/{name}".lower()) for ns, name in _API_OBJECT.findall(text)})


def _identities(entry: dict) -> set:
    """`{(kind, form)}` for one table entry: none for a domain, a file or a hash, which many machines share. An account
    one machine holds (`machine`) is that machine; it is a name of its own only where a record says it is a person's."""
    kind, value = entry.get("kind"), str(entry.get("value") or "")
    if kind == "host":
        return {("host", host_key.key_of(value))} - {("host", "")}
    if kind == "ip":
        return {("ip", case_literals.canonical_address(value))} - {("ip", "")}
    if kind == entity_table.WORKLOAD:
        return {(kind, value.lower())}
    if kind != "user":
        return set()
    bound = entry.get("machine") or {}
    names = [value, *(a.get("value") for a in entry.get("aliases") or ())] if not bound or bound.get("person") else []
    return {i for n in names for i in _account(n)} | {("host", h) for h in bound.get("names") or ()}


def _forms(value) -> set:
    """The identities a value a statement pins may be, its kind not known. `<host>\\<name>` may be that host's."""
    v = str(value or "").strip()
    addr = case_literals.canonical_address(v)
    if addr:
        return {("ip", addr)}
    if "/" in v:
        return {(entity_table.WORKLOAD, v.lower())} | _written(v)
    hosts = {host_key.key_of(h) for h in (v, v.split("\\", 1)[0])}
    return {("host", h) for h in hosts if h} | _account(v)


def _beside(entry: dict, sources=_BESIDE) -> bool:
    return str(entry.get("source") or "").startswith(sources)


def held(table) -> Held:
    """The case's identities, from its entity table. A neighbour (`_BESIDE`) is not one: it once talked to a machine of
    the case or holds the same file, and the case has not reached it."""
    mine: set = set()
    aside: set = set()
    things: set = set()
    for e in table or ():
        if e.get("role") in entity_table.NOT_A_TARGET:
            aside |= _identities(e)
        elif not _beside(e):
            mine |= _identities(e)
            things |= set() if e.get("kind") in _NAMING else {str(e.get("value") or "").lower()}
    return Held(frozenset(mine), frozenset(aside), frozenset(things - {""}))


def reads(data, statement) -> dict:
    """What each column of a lake answer reads (`lake_columns`), to tell whose a row is. An empty default
    (`ifNull(user_name, '')`) names nobody, so it does not make its column the statement's own constant."""
    sql = re.sub(r",\s*''(?=\s*\))", "", str(statement or ""))
    return lake_columns.lake_columns((data or {}).get("columns"), sql)


def _same_workload(a: str, b: str) -> bool:
    """A pod carries its maker's name as a prefix (`web` runs `web-6f7c9-x2x`)."""
    return a == b or a.startswith(b + "-") or b.startswith(a + "-")


def _ours(identities, mine) -> bool:
    return any(i in mine for i in identities) or any(
        _same_workload(v, w) for k, v in identities if k == entity_table.WORKLOAD
        for x, w in mine if x == entity_table.WORKLOAD)


def _records(columns, row, reads: dict) -> list:
    """One lake row as records by entity field, the first of them the fields that hold one value each. `reads` is what
    each column reads (`lake_columns.lake_columns`); a column it maps to None is the statement's own constant. A number
    (`uniq(hostname) AS hosts`) names nobody, and each value of a list (`groupArray(hostname)`) is a record."""
    one: dict = {}
    many: list = []
    for col, cell in (row.items() if isinstance(row, dict) else zip(columns or (), row)):
        name = reads.get(str(col).lower(), str(col).lower())
        if name and isinstance(cell, str) and cell and name not in one:
            one[name] = cell
        elif name and isinstance(cell, (list, tuple)):
            many += [{name: v} for v in cell if isinstance(v, str) and v]
    return [dict(r, hunt_match=dict(r)) for r in (one, *many)]


def _entries(rec: dict) -> list:
    return [e for e in entity_table.build(rec) if e.get("kind") in _NAMING]


def _named(entries: list) -> list:
    """The entries a record is about: no sensor or shared infrastructure, and no address its text only mentions
    (`obs_ip`), which can tie a row to the case and never makes it another entity's."""
    return [e for e in entries if e.get("role") not in entity_table.NOT_A_TARGET
            and not str(e.get("source")).endswith(".obs_ip")]


def _outside(value) -> bool:
    return deobfuscate.is_public_address(case_literals.canonical_address(str(value or "")))


def _far_end(entry: dict) -> bool:
    """A public address a row was sent to: every machine of the tenant may call it, so alone it does not say whose the
    row is. An internal one is a machine."""
    return str(entry.get("source")).endswith(".dst_ip") and _outside(entry.get("value"))


def _all(entries: list) -> set:
    return {i for e in entries for i in _identities(e)}


def _is_ours(records: list, entries: list, mine) -> bool:
    """Whether a row names an entity of the case, in a field that names one or written out in its text (`_written`): the
    server a command calls is in the command alone, the pod a request acts on in its path."""
    return _ours(_all(entries), mine) or any(
        _ours(_written(v), mine) for rec in records for k, v in rec.items() if k != "hunt_match")


def _own_pod(entries: list, mine) -> bool:
    """Whether a row is the log line of a pod of the case: such a line has the pod's name as its host, and the case
    holds it as `<namespace>/<pod>`. Only a name Kubernetes gives a pod is one (`_POD`): a machine may be called what a
    Deployment is. The case may hold the pod or what made it (`web` runs `web-6f7c9d4b5-x2wqz`; `web-1` may be a machine).
    A row whose own field names a workload says whose it is by that."""
    hosts = {str(e["value"]).strip().lower() for e in entries if e.get("kind") == "host" and not e.get("via")}
    if any(e.get("kind") == entity_table.WORKLOAD for e in entries):
        return False
    names = {w.split("/", 1)[-1] for k, w in mine if k == entity_table.WORKLOAD}
    return any(_POD.search(h) if h == n else h.startswith(n) and _MADE.fullmatch(h, len(n)) for h in hosts for n in names)


def whose(columns, row, case: Held, reads: dict | None = None, elsewhere: bool = False) -> str:
    """`CASE`, `OTHER` or `NOBODY` for one lake row. `elsewhere`: the question was put to others alone (`_elsewhere`), so
    a row that shows only where it was sent (`_far_end`) is theirs."""
    records = _records(columns, row, reads or {})
    entries = [e for rec in records for e in _entries(rec)]
    if _is_ours(records, entries, case.mine) or _own_pod(entries, case.mine):
        return CASE
    return OTHER if _all([e for e in _named(entries) if elsewhere or not _far_end(e)]) - case.aside else NOBODY


def _short(case: Held, kind: str) -> frozenset:
    """`<name>` of each `system:serviceaccount:<namespace>:<name>`, or `<namespace>/<name>`, of the case: a statement
    and a report often write it alone."""
    end = "/" if kind == entity_table.WORKLOAD else ":"
    return frozenset(form.rsplit(end, 1)[-1] for k, form in case.mine if k == kind)


def _asks(case: Held, things=frozenset()):
    """Whether a value a statement pins is one of the case's, as a predicate: a pod of the case asked by the name its
    own log lines carry (`_own_pod`) is."""
    said = things | _short(case, "account")
    return lambda value: (_ours(_forms(value), case.mine) or str(value or "").strip().lower() in said
                          or _own_pod([{"kind": "host", "value": value}], case.mine))


def _on_case(statement: str, case: Held) -> bool:
    """Whether the statement's own filter already keeps to the case: its rows may show only a connection's far end."""
    return case_literals.every_row_on(statement, _asks(case, _short(case, entity_table.WORKLOAD)))


def _elsewhere(statement: str, case: Held) -> bool:
    """Whether every row a statement keeps is of a machine or an account the case does not hold: its own filter keeps to
    them (`every_row_on`), and it names none of the case's, in a subquery either. An address outside and an account
    every machine has its own of (`root`) are nobody's, as in a row."""
    named = {v for v in case_literals.entity_literals(statement) if not _outside(v) and account_scope.machine(v) is None}
    ours = _asks(case, case.things | _short(case, entity_table.WORKLOAD))
    return not any(ours(v) or _forms(v) & case.aside for v in named) and case_literals.every_row_on(
        statement, named.__contains__)


def _untold(data: dict, statement: str, case: Held, reads: dict, who: list) -> int:
    """How many of the rows that show none of the case's may be about it all the same. The filter also asked of the case
    by a column the answer does not show, and any of them may be there for that; or it asked of the case or of a domain,
    file or hash it holds by any column, and a row that names nobody may be. An answer that shows the requests' paths
    shows whose workload each acts on."""
    shown = {reads.get(n, n) for n in (str(c).lower() for c in data.get("columns") or ())}
    pods = _short(case, entity_table.WORKLOAD)
    paths = any(_API_OBJECT.search(str(r)) for r in returned(data))
    if case_literals.asked_unseen(statement, _asks(case, frozenset() if paths else pods), shown):
        return len(who) - who.count(CASE)
    asked = NOBODY in who and case_literals.asked_unseen(statement, _asks(case, case.things | pods), ())
    return who.count(NOBODY) if asked else 0


def returned(data) -> list:
    """Every row a lake answer holds, those set apart with it."""
    d = data if isinstance(data, dict) else {}
    return [*(d.get("rows") or []), *((d.get(OTHERS) or {}).get("rows") or [])]


def others(data) -> int:
    return len(((data if isinstance(data, dict) else {}).get(OTHERS) or {}).get("rows") or [])


def unsettled(data) -> bool:
    """Whether an admitted answer holds a row that is not known to be the case's: one more entity may settle it."""
    return isinstance(data, dict) and any(k in data for k in _MARKS)


def shown(step: dict, case: Held, reads: dict) -> dict:
    """The step with only the rows that show an entity of the case, for a reader that must say when nothing else shows a
    thing. As it came when every row is the case's."""
    d = step.get("data")
    if not unsettled(d) or not (d.get(UNNAMED) or d.get(UNTOLD)):
        return step
    return {**step, "data": {**d, "rows": [r for r in d["rows"] if whose(d.get("columns"), r, case, reads) == CASE]}}


def only_others(data) -> bool:
    """Whether every row an answer returned is another entity's."""
    return 0 < len(returned(data)) == others(data)


def none_of_the_case(data) -> bool:
    """Whether an answer that returned rows holds none that names an entity of the case, nor was asked of one: it tests
    nothing about this case."""
    rows = returned(data)
    return bool(rows) and len(rows) == others(data) + int(data.get(UNNAMED) or 0)


def tie(table: list, data: dict, statement: str, reads: dict, tenant: str = "") -> bool:
    """Adds to the case's table what a row names beside one of its entities: the machine an account of the case signed
    in to, the address its machine called. One step and no more (a row that names only what was tied ties nothing),
    or one shared server would hand the case the whole tenant; a list of names shares an answer, not an event, and
    ties nothing. True when the table grew."""
    first = held([e for e in table if e.get("source") != TIED])
    rows = returned(data) if first.mine else []
    on_case = bool(rows) and _on_case(statement, first)
    found: dict = {}
    for row in rows:
        one = _records(data.get("columns"), row, reads)[0]
        entries = _entries(one)
        if on_case or _is_ours([one], entries, first.mine):
            for e in _named(entries):
                found.setdefault(e["kind"], {})[str(e["value"])] = None
    grew = False
    for kind, values in found.items():
        got = entity_table.extend(table, kind, values, TIED, tenant, len(values))
        near = [e for e in table if e.get("id") in got["held"] and _beside(e)]
        for e in near:
            e["source"] = TIED
        grew = grew or bool(got["added"] or near)
    return grew


def admit(data: dict, statement: str, case: Held, reads: dict | None = None) -> dict:
    """A lake answer with the rows of other entities set apart, and a note that says so. As it came when the
    statement's own filter keeps to the case, or when the case names no entity to compare by. An answer admitted before
    is judged again whole, by what the case holds now."""
    rows = returned(data)
    if not rows or not case.mine:
        return data
    own = str(data.get("note") or "").replace(_note(data), "").strip() if unsettled(data) else data.get("note")
    out = {k: v for k, v in data.items() if k not in (*_MARKS, "note")}
    elsewhere = _elsewhere(statement, case)
    who = [CASE] * len(rows) if _on_case(statement, case) else [
        whose(data.get("columns"), r, case, reads, elsewhere) for r in rows]
    untold = _untold(data, statement, case, reads or {}, who) if set(who) - {CASE} else 0
    if untold > who.count(NOBODY):
        who = [CASE] * len(rows)
    counted = {UNTOLD: untold, UNNAMED: 0 if untold else who.count(NOBODY)}
    out["rows"] = [r for r, w in zip(rows, who) if w != OTHER]
    if OTHER in who:
        out[OTHERS] = {"columns": data.get("columns"), "rows": [r for r, w in zip(rows, who) if w == OTHER]}
    out.update({k: n for k, n in counted.items() if n})
    note = " ".join(filter(None, (own, _note(out))))
    return {**out, "note": note} if note else out


def of_the_case(data: dict, statement: str, table, tenant: str = "", check=None) -> tuple:
    """One answer judged on its own by the case's table as it was sent (TORA's; the deep dive's table grows with what it
    reads): `(the answer, the same with only the rows that show an entity of the case)`. The rows of other entities are set
    apart in both, and the tool's profile, which counts them too, goes with them. A playbook check's rows are those of
    the entry it is pinned to (`check`), so they are the case's as they came; pinned to a machine that only holds the
    same file (`_SIGHTED`), those that show an entity of the case are. One pinned to a topology neighbour is read as it
    came: an attack's own next machine is often known by that alone."""
    table = [dict(e) for e in table or () if isinstance(e, dict)]
    sighted = bool(check) and any(e.get("id") == check.get("entity") and _beside(e, _SIGHTED) for e in table)
    if check and not sighted:
        return data, data
    by = reads(data, statement)
    tie(table, data, statement, by, tenant)
    case = held(table)
    out = admit(data, statement, case, by)
    out = {k: v for k, v in out.items() if k != "profile"} if others(out) else out
    named = shown({"data": out}, case, by)["data"]
    return (named if sighted else out), named


def context_words(n: int, file=None) -> str:
    """What the report says beside a retrieval's own rows of the `n` it set apart, and the `file` that holds them."""
    name = file.get("name") if isinstance(file, dict) else ""
    return f"{n} row(s) it returned are of other entities, read as context" + (f": `{name}`" if name else "")


_UNTOLD_WHY = ("show no host, workload, account or address of this case in answer to a query that asked of it among "
               "others, so whose they are is UNKNOWN")
_UNNAMED_WHY = "name no host, workload or account, nor an address but a public one they were sent to, so whose they are is UNKNOWN"
UNKNOWN_LINE = " (its row shows no host, workload, account or address of this case: whose it is is UNKNOWN)"


def _note(data: dict) -> str:
    """What the model and the evidence note are told of an answer whose rows are not all the case's."""
    said = []
    if others(data):
        said.append(f"{others(data)} row(s), under `{OTHERS}`, name other hosts, workloads, accounts or addresses and "
                    f"none of this case's: context, never evidence of what happened on this case. A row that shows one "
                    f"of them beside an entity of the case ties it to the case.")
    return " ".join(said + [f"{data[k]} row(s) {why}." for k, why in (
        (UNTOLD, _UNTOLD_WHY), (UNNAMED, _UNNAMED_WHY)) if data.get(k)])


def said(steps) -> str:
    """One line for the report: how many rows of other entities the retrievals `steps` returned, "" when none."""
    got = [s["data"] for s in steps or () if isinstance(s, dict) and isinstance(s.get("data"), dict)]
    other = sum(map(others, got))
    line = [f"{other} row(s) of other hosts, workloads, accounts or addresses, from "
            f"{sum(1 for d in got if others(d))} quer(y/ies) put to more than this case, were read as context: no "
            f"stage, technique or test of this case rests on them."] if other else []
    return " ".join(line + [f"{n} row(s) {why}." for n, why in (
        (sum(int(d.get(k) or 0) for d in got), why) for k, why in ((UNTOLD, _UNTOLD_WHY), (UNNAMED, _UNNAMED_WHY)))
        if n])


def _at(form: str, text: str) -> int:
    """Where `text` names `form` as a whole word, -1 when it does not."""
    m = re.search(r"(?<![\w-])" + re.escape(form) + r"(?![\w-])", text)
    return m.start() if m else -1


def own_timeline(entries, case: Held, steps, reads) -> tuple:
    """(the case's timeline entries, those that open with another entity): the first host, workload, account or address
    the entry names is one only their rows (`OTHERS` of `steps`) hold. The first named is what an entry is about; a
    later one is often what it was compared with ("none of them names <the case's account>"). A name of theirs that is
    only letters (`backup`, `mail`, `service`) may be the plain word: it moves an entry that names no entity of the
    case, and none that names one. `reads(step)` is what each column of that step's answer reads."""
    apart: set = set()
    for s in steps or ():
        block = s["data"].get(OTHERS) if isinstance(s, dict) and isinstance(s.get("data"), dict) else None
        for row in (block or {}).get("rows") or []:
            for rec in _records(block.get("columns"), row, reads(s)):
                apart |= _all(_named(_entries(rec)))
    apart = {form for _kind, form in apart - case.mine - case.aside}
    ours = {form for _kind, form in case.mine} | _short(case, "account") | _short(case, entity_table.WORKLOAD)
    mine, context = [], []
    for e in entries or ():
        text = (" ".join(map(str, e.values())) if isinstance(e, dict) else str(e)).lower()
        _at_, theirs, form = min(((at, k, form) for k, group in ((0, ours), (1, apart)) for form in group
                                  if (at := _at(form, text)) >= 0), default=(0, 0, ""))
        word = form.isalpha() and any(_at(f, text) >= 0 for f in ours)
        (context if theirs and not word else mine).append(e)
    return mine, context
