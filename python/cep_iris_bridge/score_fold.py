"""Which open case takes a score crossing.

A crossing is a sum over events, never a detection of one. The same events cross once for the address, once for the
account and once for the machine, and each opened a case; so did a crossing over events a detection's case already held.
It joins the earliest-opened open case that holds an event it summed and brings that case no second actor: a machine
two people work on is scored for both, and its crossing must not carry one's work into the other's case. It opens one
of its own then, and the machine's next crossings join that one. Only who acted in an event an alert fired on is an
actor here: another account's lines in the lookback say that it was on the machine, not that this is its work.

What each case holds is written here for every alert it takes, by whichever step took it, and only a crossing reads it:
the D4 index names the events a case's detection fired on, and a detection of an event a crossing summed is no repeat
of the sum."""
from __future__ import annotations

import re
import time

from _common import cache, grouping_policy
from agents import case_literals, host_key, incident_keys
from agents.tools import deobfuscate
from cep_iris_bridge import score_evidence

KEEP = 8
_OF = "score_of="
_KIND = {"hostname": "host", "user_key": "user_key", "user_name": "user_name", "src_ip": "src_ip"}


def crossed(alert: dict) -> bool:
    return str(alert.get("alert_type") or "").strip().upper() == "THREAT_SCORE_CROSSED"


def _named(kind: str, value) -> str:
    """An entity's value as the bridge's index names it: a machine by its key, an address in canonical form."""
    value = str("" if value is None else value).strip().lower()
    if kind == "host":
        return host_key.key_of(value) if value else ""
    return (case_literals.canonical_address(value) or value) if kind == "src_ip" else value


def scored(alert: dict) -> tuple:
    """(kind, value, field) of the entity a crossing's score was summed for (`score_evidence.scored_entity`, the field
    ThreatScoreJob keyed it by); ("", "", "") when it names none."""
    field, value = score_evidence.scored_entity(alert) or ("", "")
    kind = _KIND.get(field, "")
    value = _named(kind, value) if kind else ""
    return (kind, value, field) if value else ("", "", "")


def carrying(alert: dict, events: list) -> list:
    """The events that carry the scored entity in the field its score was keyed by, so the score summed them; one that
    only names it in another column fed another score."""
    kind, value, field = scored(alert)
    return [e for e in events if kind and isinstance(e, dict) and _named(kind, e.get(field)) == value]


def held_key(tenant: str, host: str, eid: str) -> str:
    return cache.cache_key("d4s", tenant, host, eid)


def _people_key(case: int) -> str:
    return cache.cache_key("case:people", int(case))


def named(events: list, tried) -> set:
    """Each person who acted in `events` (`incident_keys.who_acted`), never an account one only `tried`."""
    return set().union(*(incident_keys.who_acted(e) for e in events if not tried(e)))


def acted(fired: list, everyone: set, tried, kind: str) -> set:
    """Who acted in the events an alert `fired` on: the person each names; where it names none, the outside address it
    came from, for two of those are two actors. The score of an account (`kind`) is still that account's when it crossed
    on an event that only tried it: `everyone` in the events it summed is that account."""
    def actor(e: dict) -> set:
        src = _named("src_ip", e.get("src_ip"))
        outside = deobfuscate.is_public_address(src) and not incident_keys.generic(src)
        return named([e], tried) or ({f"src_ip={src}"} if outside else set())
    out = set().union(*map(actor, fired))
    return out | everyone if kind.startswith("user") and not any(p.startswith("user") for p in out) else out


def own_mark(kind: str, value: str) -> str:
    """What names, beside who acted in a case, the entity whose score it is."""
    return f"{_OF}{kind}={value}" if kind else ""


def _entity(people: set) -> set:
    return {p for p in people if p.startswith(_OF)}


def persons(people: set) -> set:
    """`people` with one name each: an account its domain names is one person on all the machines it was seen on."""
    return {_one(p, people) for p in people}


def _one(name: str, people: set) -> str:
    whole = re.sub(f"=.*{incident_keys.PAIR}", "=", name)
    return whole if whole in people else name


def _second(people: set, theirs: set) -> bool:
    """Whether `people` would bring a case `theirs` acted in another actor: a person beside its person, an address
    beside its address. A person and an address may be one actor's."""
    for kind in ("user", "src_ip"):
        mine, had = ({x for x in s if x.startswith(kind)} for s in (people, theirs))
        new = persons(mine) - {_one(x, mine) for x in mine & had}
        if len(new) > (0 if had else 1):
            return True
    return False


def choose(refs: list, people: set, everyone: set, found: dict, by: str, of: str, nobodys: bool) -> tuple:
    """(case, how many of `refs` it does not hold) over the open cases holding one (`_d4_targets`' first answer): the one
    that took the alert keyed `by` before, else the earliest-opened that gains no second actor (`_second`), else the
    entity's own (`of`, `own_mark`), the only one for an entity that is `nobodys`. A crossing on an event that names no
    actor may be that of any person in the events it summed (`everyone`) who has a case on them. (None, 0) when none does."""
    cases = {c: cache.smembers(_people_key(c)) for c in sorted(found)}
    people = people or everyone & set().union(*cases.values())
    took = [c for c in cases if by and by in found[c]["by"]]
    theirs = [c for c in cases if not nobodys and not _second(people, cases[c])]
    case = next(iter(took or theirs or [c for c in cases if of in cases[c]]), None)
    return case, sum(1 for r in refs if tuple(r[:4]) not in found[case]["refs"]) if case and not took else 0


def within(entries: list | None, lo: int, hi: int, by: str) -> list:
    """The entries of an entity's index whose events meet the seconds `lo`..`hi`, but the alert `by`'s own."""
    return [x for x in entries or [] if isinstance(x, dict) and not (by and x.get("by") == by)
            and all(isinstance(x.get(k), int) for k in ("cid", "lo", "hi")) and max(lo, x["lo"]) <= min(hi, x["hi"])]


def sensors(found: dict) -> set:
    """The machines a case holding one of the events knows as the sensor or appliance that saw it."""
    return {a.partition("=")[2] for got in found.values() for a in got["actors"] if a.startswith("sensor=")}


def hold(tenant: str, case: int, summed: tuple, by: str, own: bool, of: str = "") -> None:
    """Case `case` took the alert keyed `by`. `summed` (the bridge's `_summed`): the events it rests on, who acted in those
    it fired on and the machines that only saw them. `own`: the alert opened the case, so its events follow it out of an
    incident that is split; `of`: as the score of an entity that is no one actor's (`own_mark`)."""
    refs, people, seen_by, _everyone = summed
    ttl = grouping_policy.current().campaign_chain_ttl_s
    for one in people | ({of} - {""}):
        cache.sadd(_people_key(case), one, ttl)
    for host, eid, lo, hi, mark, counts, row in refs:
        key = held_key(tenant, host, eid)
        rest = [x for x in cache.get_json(key) or [] if isinstance(x, dict) and x.get("cid") != int(case)]
        cache.set_json(key, (rest + [{"cid": int(case), "lo": lo, "hi": hi, "by": by, "mark": list(mark), "own": own,
                                      "actors": [f"sensor={host}"] if host in seen_by else [], "at": time.time(),
                                      "counts": bool(counts), "row": row}])[-KEEP:], ttl)


def joined(case: int, member: int) -> None:
    """Case #member folded into #case: who acted in it acted there."""
    theirs = cache.smembers(_people_key(member))
    for one in theirs - _entity(theirs):
        cache.sadd(_people_key(case), one, grouping_policy.current().campaign_chain_ttl_s)

