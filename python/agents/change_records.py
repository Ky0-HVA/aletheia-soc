"""Change records: the work a tenant announced, so that an administrator's deployment can be told
from an attacker's use of the same tools. A record names who does the work and the accounts they use, where, which
actions, and from when to when; `make change-record` writes it, `knowledge-postgres` holds it (`knowledge.add_change`).

THE PERSON WHO DOES THE WORK NEVER APPROVES IT. The names are typed at a command and nothing proves them, so a record
is `claimed` (the scale of `_common.knowledge`) and is never called confirmed.

An action is a kind of `sop_dag.LIFECYCLE_KINDS`, the list a known-environment entry's `lifecycle` uses, alone or
narrowed to one reason (`k8s-control-plane-write:create:deployments`), or an event's own `rule_id` as the log writes it.
A place is a host, a namespace, or one workload as `<namespace>/<name>`; an object no namespace holds is named by its
resource (`clusterrolebindings/<name>`), so a cluster-wide grant is announced by name or not at all.

WHAT A RECORD DOES IN A CASE (`attach`, Kira's run, after the known environment). Every event the case's detections fired
on must match one record on person, place, action and time; the record is then a benign reading of its own in the matrix
(`KE:change:<id>`), resting on this case's rows. By itself it refutes no attack reading, and its check is not one of
`known_env.CONFIRMS_APART`, so it explains no attack step and lifts no floor: a hijacked administrator works inside an
approved window too. A record that also lists its `steps`, the whole command lines in order, is compared with what the hosts
launched (`announced_work`): it refutes the attack readings only when the log holds those steps and nothing beside them, and
a second person has confirmed that case's run after it (`confirmed_*`, `make change-record DO=confirm`). The bridge never
reads a record, so none moves a score, an alert or the opening of a case. One that matches in part supports nothing and says
what differed. A store that did not answer is BLIND, never "no record".
"""
from __future__ import annotations

import datetime as dt
import re
import unicodedata
from typing import Literal, Optional

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

from _common import knowledge, sop_dag
from agents import case_literals, chain_score, entity_scope, entity_table, knowledge_block, known_env, ledger, source_systems

READ_PATH = "/kb/changes"
CHECK = "announced_work"
BLIND = "BLIND"
MARGIN = dt.timedelta(days=1)


class ChangeRecord(BaseModel):
    """One record, sound or refused: the writer builds it before it stores one, and the reader from every row it is given."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")
    change_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    person: str = Field(min_length=1)
    accounts: list[str] = Field(min_length=1)
    hosts: list[str] = []
    namespaces: list[str] = []
    workloads: list[str] = []
    actions: list[str] = Field(min_length=1)
    starts_at: AwareDatetime
    ends_at: AwareDatetime
    reason: str = ""
    steps: list[str] = []
    confirmed_case: str = Field(default="", pattern=r"^[0-9]*$")
    confirmed_by: str = ""
    confirmed_others: list[str] = []
    confirmed_at: Optional[AwareDatetime] = None
    declared_by: str = Field(min_length=1)
    approved_by: str = Field(min_length=1)
    attestation: Literal["claimed"] = knowledge.CLAIMED
    created_at: Optional[AwareDatetime] = None
    closed_at: Optional[AwareDatetime] = None

    @model_validator(mode="after")
    def _sound(self):
        listed = [*self.accounts, *self.hosts, *self.namespaces, *self.workloads, *self.actions]
        if not (self.hosts or self.namespaces or self.workloads):
            raise ValueError("it names no host, namespace or workload")
        if any(not v or "*" in v or "\x00" in v for v in listed):
            raise ValueError("a value is empty or a pattern: each is compared exactly as the log writes it")
        if any(not re.search(r"\w", v) or "\x00" in v for v in (*self.steps, *self.confirmed_others)):
            raise ValueError("a command line is empty or a pattern: each is compared whole, as the log writes it")
        if any("/" not in w.strip("/") for w in self.workloads):
            raise ValueError("a workload is `<namespace>/<name>`, or `<resource>/<name>` for an object no namespace holds")
        if self.ends_at <= self.starts_at:
            raise ValueError("it ends before it starts")
        if not knowledge.is_person(self.approved_by):
            raise ValueError(f"`{self.approved_by}` is an account of the platform and approves nothing")
        if self.confirmed_by and not knowledge.is_person(self.confirmed_by):
            raise ValueError(f"`{self.confirmed_by}` is an account of the platform and confirms nothing")
        if account(self.approved_by) in {account(v) for v in (self.person, *self.accounts)}:
            raise ValueError(f"`{self.approved_by}` does the work and cannot approve it: name a second person")
        if self.confirmed_by and _spelt(self.confirmed_by) in {_spelt(v) for v in (self.person, *self.accounts)}:
            raise ValueError(f"`{self.confirmed_by}` does the work and cannot confirm it: name a second person")
        return self


def account(name) -> str:
    """An account as the platform keys it: its name, without a domain."""
    return case_literals.keyed_form(name, "account") or str(name or "").strip().lower()


def _spelt(name) -> str:
    """A name however it is typed: its words, with no accent, case, punctuation or order. Another name for the same person
    is not seen: nothing proves a typed name."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", account(name).replace("đ", "d")) if not unicodedata.combining(c))
    return "".join(sorted(re.findall(r"[^\W_]+", plain)))


def why_refused(e: ValidationError) -> str:
    """What is wrong with a record, one phrase a problem, naming the field."""
    return "; ".join((".".join(map(str, x["loc"])) + ": " if x["loc"] else "") + x["msg"].removeprefix("Value error, ")
                     for x in e.errors())



def _host(name) -> str:
    return case_literals.keyed_form(name, "host") or str(name or "").strip().lower()


def where(row: dict) -> tuple:
    """`(host, namespaces, objects)` an event names, lower case: a Kubernetes audit record's object, a runtime verdict's
    pod, a hunt row's own columns."""
    objects = {w.lower() for r in (row, {"hunt_match": row}) for w in entity_table.workloads(r)}
    spaces = {w.partition("/")[0] for w in objects} | {chain_score.link(row).target or ""}
    for ref in (doc["objectRef"] for doc in source_systems.record_docs(row) if isinstance(doc.get("objectRef"), dict)):
        spaces.add(str(ref.get("namespace") or "").lower())
        objects.add(f"{ref.get('namespace') or ref.get('resource')}/{ref.get('name') or ''}".lower())
    return _host(row.get("hostname")), spaces - {""}, objects


def _announced(actions: set, row: dict) -> bool:
    """The event's own `rule_id` is announced, or every lifecycle reason code reads on it is, by its kind or whole."""
    reasons = [r.lower() for r in sop_dag.dual_use_lifecycle_reasons(row)]
    return (str(row.get("rule_id") or "").strip().lower() in actions
            or bool(reasons) and all(any(r == a or r.startswith(a + ":") for a in actions) for r in reasons))


def _window(rec: ChangeRecord) -> tuple:
    """`(opens, ends, how each was moved)`: it opens no earlier than the record was written and ends when it was closed."""
    opens, ends = max(rec.starts_at, rec.created_at or rec.starts_at), min(rec.ends_at, rec.closed_at or rec.ends_at)
    return opens, ends, ((", from when it was written" if opens != rec.starts_at else "")
                         + (", when it was closed" if ends != rec.ends_at else ""))


def _elsewhere(rec: ChangeRecord, spaces: set, objects: set) -> list:
    """The objects and namespaces an event names that the record does not: work announced in one namespace says nothing of
    what the same event did in another."""
    named, works = {n.lower() for n in rec.namespaces}, {w.lower() for w in rec.workloads}
    held = {o.partition("/")[0] for o in objects}
    return sorted([o for o in objects if o not in works and o.partition("/")[0] not in named] + list(spaces - named - held))


def differs(rec: ChangeRecord, row: dict) -> dict:
    """`{person|place|action|time: what the event says instead}` for each of the four the record does not announce, {} when
    it announces this event whole."""
    link, (host, spaces, objects), out = chain_score.link(row), where(row), {}
    if link.actor not in {account(a) for a in rec.accounts}:
        out["person"] = f"account `{link.actor or 'none named'}`"
    elsewhere = _elsewhere(rec, spaces, objects)
    if host not in {_host(h) for h in rec.hosts} and (elsewhere or not (objects or spaces)):
        out["place"] = "place " + (", ".join(f"`{x}`" for x in elsewhere or [host] if x) or "none named")
    if not _announced({a.lower() for a in rec.actions}, row):
        out["action"] = f"action `{row.get('rule_id') or 'none named'}`"
    opens, ends, moved = _window(rec)
    lo, hi = (entity_scope.parse_ts(t.isoformat()) for t in (opens, ends))
    if link.lo is None or not lo <= link.lo <= link.hi <= hi:
        out["time"] = f"time `{link.lo or 'none named'}`, and the record covers {opens.isoformat()} to {ends.isoformat()}{moved}"
    return out


def _fired(alert: dict) -> tuple:
    """The events every detection of the case fired on, as `(row, its index in the contributing events, None when it is not
    among them)`, and how many more they count that no row here shows. An event is found by its id, or by its account and
    time when a hunt's row carries no id; one not found is judged as the detection tells it. A sequence's step names its
    first and last event of `count`: the ones between are counted here and compared with nothing."""
    own, out, unseen = entity_scope.alert_events(alert), [], set()
    rows = [(r, i, chain_score.link(r)) for i, r in enumerate(alert.get("contributing_events") or []) if isinstance(r, dict)]
    for e in (own["every"] or own)["events"]:
        me, listed = chain_score.link(e), e.get("event_ids") if isinstance(e.get("event_ids"), list) else []
        ids = {str(x) for x in (me.event_id, *listed) if x}
        held = [(r, i) for r, i, lk in rows if (lk.event_id in ids if ids else r is e or lk.actor == me.actor and
                                                None not in (lk.lo, me.lo) and me.lo <= lk.lo <= me.hi)]
        got = {str(r.get("event_id")) for r, _i in held}
        out += held + ([(e, None)] if not held or me.event_id and me.event_id not in got else [])
        unseen |= ids - got - {me.event_id}
    return out, len(unseen) + _between(alert)


def _between(alert: dict) -> int:
    """How many events the case's detections counted and did not name: between a sequence step's first and last, and behind
    an alert that speaks for the same one again or for a flood (`repeat`)."""
    alerts = [r for r in (alert, *(alert.get("campaign_member_alerts") or [])) if isinstance(r, dict)]
    steps = [s for r in alerts if isinstance(r.get("steps"), dict) for s in r["steps"].values() if isinstance(s, dict)]
    again = [r["repeat"] for r in alerts if isinstance(r.get("repeat"), dict)]
    return (sum(max(0, int(s.get("count") or 0) - 2) for s in steps)
            + sum(max(0, int(r.get("new") or r.get("count") or 0) - 1) for r in again))



FOUR = ("person", "place", "action", "time")


def judge(rec: ChangeRecord, alert: dict) -> dict:
    """`{"whole", "near", "rows", "why"}` of one record against one case: whole when every event its detections fired on
    matches on all four. `rows` are the contributing events it announces, `near` whether it names this person or place."""
    fired, unseen = _fired(alert)
    off = [differs(rec, row) for row, _i in fired]
    wrong = {k: v for d in off for k, v in d.items()}
    said = (f"change record `{rec.change_id}`: {rec.person}, approved by {rec.approved_by}, `{rec.attestation}` (names typed "
            f"at a command, which nothing proves)")
    if fired and not wrong and not unseen:
        rows = [i for i, e in enumerate(alert.get("contributing_events") or []) if isinstance(e, dict) and not differs(rec, e)]
        return {"whole": True, "near": False, "rows": rows + ["alert"] * any(i is None for _r, i in fired),
                "why": f"person, place, action and time of every event this case's detections name match {said}"}
    held = [k for k in FOUR if fired and k not in wrong]
    instead = [*wrong.values(), *([f"{unseen} more event(s) no row here shows"] if unseen else [])]
    return {"whole": False, "near": any("person" not in d or "place" not in d for d in off), "rows": [],
            "why": f"{said}, supports nothing here: {', '.join(held) or 'none of the four'} match(es) on every event, and the "
                   f"case holds {'; '.join(instead) or 'no event to compare'}"}


def ask(tenant, alert: dict, case_id) -> dict:
    """`{"state", "why", "records"}`: the tenant's records around this case's events, by the store's signed read. Never
    raises: what was not read is BLIND."""
    times = [t for lk in map(chain_score.link, (e for e in [alert, *(alert.get("contributing_events") or [])] if isinstance(e, dict)))
             for t in (lk.lo, lk.hi) if t]
    if not times:
        return {"state": BLIND, "why": "the case names no time to ask for", "records": []}
    got, why = knowledge_block.read_signed(READ_PATH, {"tenant_id": tenant, "case_id": case_id,
                                                       "since": min(times) - MARGIN, "until": max(times) + MARGIN})
    if why or got.get("tenant_id") != tenant or not isinstance(got.get("records"), list):
        return {"state": BLIND, "why": why or "the answer is not this tenant's", "records": []}
    return {"state": "read", "why": "", "records": got["records"], "case_id": case_id}


def _work(rec: ChangeRecord, case_id) -> dict:
    """The steps a record lists, where, by whom and when, as `announced_work` compares them; and who confirmed this case's
    run of them: a confirmation of another case says nothing of this one."""
    mine = bool(rec.confirmed_by and rec.confirmed_at) and rec.confirmed_case == str(case_id)
    opens, ends, _moved = _window(rec)
    return {"steps": rec.steps, "hosts": sorted({_host(h) for h in rec.hosts}), "accounts": sorted({account(a) for a in rec.accounts}),
            "opens": opens.isoformat(), "ends": ends.isoformat(), "confirmed_by": rec.confirmed_by if mine else "",
            "confirmed_at": rec.confirmed_at.isoformat() if mine else "", "others": rec.confirmed_others if mine else []}


def _entry(change_id: str, result: str, why: str, *, cause: str, owner: str = "", rows=(), work=None) -> dict:
    """What a record says of the case, in the form of a matched known-environment entry with one check."""
    return {"id": knowledge.CHANGE + change_id, "source": CHECK, "cause": cause, "owner": owner, "disposition": "p3_case",
            "lifecycle": [], "confirmed_apart": [], "rows": list(rows), "result": result, "work": work or {},
            "checks": [{"check": CHECK, "result": result, "why": why, "rows": list(rows)}]}


def attach(known: dict, alert: dict, got: dict) -> None:
    """Put on the case's known-environment record what the records `ask` got say of it, and on the ledger. A record
    that matches whole is a matched entry whose one check passed; one that matches in part is said under `near`; a store
    not read is an entry left UNVERIFIED, which fills no cell."""
    matched, near = [], []
    for row in got["records"]:
        try:
            rec = ChangeRecord.model_validate(row)
        except ValidationError as e:
            near.append({"id": f"{knowledge.CHANGE}{row.get('change_id') if isinstance(row, dict) else '?'}", "why": f"refused: {why_refused(e)}"})
            continue
        j = judge(rec, alert)
        if j["whole"]:
            matched.append(_entry(rec.change_id, known_env.PASS, j["why"], rows=j["rows"], owner=rec.declared_by, work=_work(rec, got.get("case_id")),
                                  cause=f"work announced in change record `{rec.change_id}`" + (f": {rec.reason}" if rec.reason else "")))
        elif j["near"]:
            near.append({"id": knowledge.CHANGE + rec.change_id, "why": j["why"]})
    ledger.step("change_records", f"change records {got['state']}: {len(got['records'])} around this case, {len(matched)} announce(s) "
                f"it, {len(near)} in part{': ' + got['why'] if got['why'] else ''}", change_state=got["state"],
                change_records=[r["id"] for r in matched], change_near=[n["id"] for n in near])
    if got["state"] == BLIND:
        matched.append(_entry("unread", known_env.UNVERIFIED, f"{BLIND}: the change records were not read ({got['why']}), so whether "
                              f"this work was announced is unknown", cause="work the tenant may have announced"))
    known["near"] += near
    known["matched"] += matched
    if matched:
        known["result"] = known_env.overall(m["result"] for m in known["matched"])
