"""`read` compares the record's command lines with the launches of the hosts it names (`endpoint.command_timeline`) and says
what is `open`. The work is whole when nothing is:
  1. the launches were read, from a session's gap (`chain_score.GAP`) before the first step to one after the last;
  2. every step ran in order, letter for letter, under an account of the record and inside its window;
  3. one hand ran them: no step came from another session, from a parent that is neither the first step's nor a step, or
     from a program of the same name in a folder others may write to;
  4. nothing ran beside them: no launch from a gap before the first step to one after the last, whoever's it is, and none
     anywhere in what was read that names a file of the work or runs from its folder, but those of other accounts the
     confirming person named as the host's own;
  5. every event a detection fired on, and every line a check bore toward an attack, is one of the steps or counts steps alone,
     and no check returned a line of another account on those hosts in the hours read, but those the confirming person named;
  6. a second person confirmed this case's run more than a gap after its last step.
That a launch ran before the work too is history and excuses nothing. The log of a hijacked session that runs exactly the
announced commands is the log of the work, so no row stands in for that person's word.

`settle` acts on whole work alone: its lines leave the attack side and each attack reading gets one refuting cell citing
them. What was not read of the later stages stays `hypotheses.verdict`'s to ask (`_gaps_that_hold`). No I/O."""
from __future__ import annotations

import datetime as dt
import itertools
import posixpath
import re
from typing import NamedTuple, Optional

from agents import (attack_chains, backward_hunt, chain_score, change_records, checks, entity_scope, host_key, hypotheses,
                    task_kind)

LAUNCHES, CAP = "endpoint.command_timeline", 200
UNCONFIRMED = f"no second person confirmed this case's run more than {chain_score.GAP.seconds // 60} minutes after its last step"
_INSTALLED = re.compile(r"^[a-z]:\\program files( \(x86\))?\\", re.I)
_LOCAL = re.compile(r"^/usr/local/s?bin/")
_STARTS = re.compile(r"(?=[a-z]:[\\/])|(?:(?<=[=@])|(?<=[-/a-z0-9][a-z0-9]:))(?=[\\/])")


class Ran(NamedTuple):
    """One launch. An empty `parent` or `session` is one the sensor did not say, and is compared with nothing."""
    host: str
    actor: Optional[str]
    text: str
    at: Optional[dt.datetime]
    parent: str
    program: str
    session: str
    image: str
    line: str

    def event(self) -> tuple:
        """The launch, whichever sensor recorded it: two records of one command line in one second are one launch."""
        return self.host, self.actor, self.text, self.at and self.at.replace(microsecond=0)


def _text(command) -> str:
    return " ".join(str(command or "").split())


def _program(path) -> str:
    return re.split(r"[\\/]", str(path or "").strip().lower())[-1]


def _seconds(row: dict) -> list:
    return [t.replace(microsecond=0) for t in chain_score._times(row)]


def _ran(row: dict, unit: dict) -> Ran:
    """A row as a launch, on the host it names or the one it was asked of."""
    lk, seconds = chain_score.link(row, unit), _seconds(row)
    host = lk.asset or (unit.get("entity") if unit.get("kind") == "host" else "")
    actor = chain_score._actor(chain_score._first(row, (*chain_score._ACTOR, "account"))) or lk.actor
    return Ran(host_key.key_of(host), actor, _text(entity_scope._command(row)), lk.lo if len(set(seconds)) == 1 else None,
               _program(row.get("parent_process_name")), _program(row.get("process_name")), str(row.get("session_id") or "").lower(),
               str(row.get("process_path") or ""), lk.line)


def _launches(work: dict, held: list) -> dict:
    """{host of the record: its launches in time order}."""
    out: dict = {h: [] for h in work["hosts"]}
    for u in held:
        for x in (_ran(r, u["unit"]) for r in u["rows"] if u["unit"].get("check") == LAUNCHES):
            out.get(x.host, []).append(x)
    return {h: sorted(v, key=lambda x: x.at or dt.datetime.min) for h, v in out.items()}


def _unread(launches: dict, steps: list, window) -> list:
    """The hosts whose launches do not reach a gap past both ends of the work. A read cut at its limit loses its oldest. A
    host that shows no launch is one the log does not tell from a host not collected."""
    lo, hi = checks._span(window) or (None, None)
    early, late = (steps[0].at - chain_score.GAP, steps[-1].at + chain_score.GAP) if steps else (None, None)
    return [h for h, v in launches.items() if not v or steps and (
        lo is None or hi < late or (v[0].at or lo if len(v) >= CAP else lo) > early)]


def _in_order(work: dict, ran: list) -> list:
    """The launch of each step after the one before it, None when not found."""
    opens, ends = (entity_scope.parse_ts(work[k]) for k in ("opens", "ends"))
    mine = [x for x in ran if x.actor in work["accounts"] and x.at and opens <= x.at <= ends]
    out = []
    for step in work["steps"]:
        hit = next((i for i, x in enumerate(mine) if x.text == _text(step)), None)
        out.append(None if hit is None else mine[hit])
        mine = mine if hit is None else mine[hit + 1:]
    return out


def _on_linux(alert) -> set:
    """The hosts an event of the case places on Linux by the source that wrote it. A sensor that runs on several systems does
    not say, and a host no event names is not known for one."""
    rows = [r for r in (alert if isinstance(alert, dict) else {}).get("contributing_events") or [] if isinstance(r, dict)]
    return {host_key.key_of(r.get("hostname")) for r in rows
            if attack_chains._platform_from_sources(attack_chains._extract_source_tokens(r), r) == "linux"}


def _by_another_hand(steps: list, linux: set) -> list:
    """The records of the steps, every sensor's, that no launch of the work accounts for: another session than the first one
    stated on that host, or a parent that is neither the first one stated nor the program of a step before it, or a program of
    the step's name in a folder that others may write to and that the command does not say."""
    session, parent, programs, out = {}, {}, {}, []
    for x in steps:
        known = programs.setdefault(x.host, set())
        if (x.session and x.session != session.setdefault(x.host, x.session)
                or x.parent and x.parent != parent.setdefault(x.host, x.parent) and x.parent not in known
                or x.image and x.image.lower() not in x.text.lower()
                and not (backward_hunt._SYSTEM.search(x.image) or _INSTALLED.search(x.image) or x.host in linux and _LOCAL.search(x.image))):
            out.append(x)
        known.add(x.program)
    return out


def _paths(word: str) -> set:
    """The paths one word says, each as its parts, two at least so that no drive or root is one: from its start and from each
    place a path starts in it, up to a colon that starts another, as said and with its dots worked out. A part with a
    wildcard names what its folder holds, so the path ends there; a first part with a dash is a switch or a folder: both."""
    out = set()
    for i in (0, *(m.start() for m in _STARTS.finditer(word))):
        said = re.split(r"(?<=..):(?=[\\/])", word[i:])[0].replace("\\", "/")
        for path in (said, posixpath.normpath(said)):
            p = tuple(itertools.takewhile(lambda x: not {"*", "?"} & set(x), filter(None, path.split("/"))))
            out |= {p, p[1:]} if p and p[0][0] == "-" else {p}
    return {p for p in out if len(p) > 1 and p[0] != "dev"}


def _files(command: str) -> set:
    """The files and folders a command line names. It is read every way, as words, as words once the quotes and carets are
    gone, and each quoted span as one path with its spaces, whole and up to its first switch or operator: a file too many
    holds a case, a file too few ends one."""
    said = command.lower()
    out = {w for text in (said, re.sub("[\"'^]", "", said)) for w in re.split(r"""[\s"'`<>|&;=,()]+""", text)}
    for whole in map(str.strip, re.findall(r'"([^"]*)"', said)):
        out |= {whole, re.split(r"\s+(?=[-/<>|&;])|[<>|&;]", whole)[0]}
    return {p for w in out for p in _paths(w)}


def _split(command: str) -> tuple:
    """(program, arguments) of a command line."""
    return (command[1:].partition('"') if command.startswith('"') else command.partition(" "))[::2]


def _files_of(steps: list) -> set:
    """What the steps name: their arguments, and a program that is not one of the system's own."""
    out = set()
    for program, argued in map(_split, map(_text, steps)):
        out |= _files(argued) | (set() if backward_hunt._SYSTEM.search(program) else _paths(program.lower()))
    return out


def _touches(launch: Ran, files: set) -> bool:
    """Whether an argument of the launch is a file or folder of the work, one inside it, or one that holds it, or the program
    itself is one or lies inside one."""
    program, argued = _split(launch.text)
    return any(a[:min(len(a), len(f))] == f[:min(len(a), len(f))] for a in _files(argued) for f in files) or any(
        p[:len(f)] == f for p in _paths(program.lower()) | _paths(launch.image.lower()) for f in files)


def _beside(work: dict, ran: list, steps: list) -> list:
    """Every launch that is no step and is of the work's time, one span for every account, or of its files, with whether the
    confirming person named it as the host's own: never one of the doer's."""
    if not steps:
        return []
    lo, hi, files = steps[0].at - chain_score.GAP, steps[-1].at + chain_score.GAP, _files_of(work["steps"])
    others, whole = {_text(o) for o in work["others"]}, {x.event() for x in steps}
    return [(x, x.actor not in work["accounts"] and x.text in others) for x in ran if x.event() not in whole and (
        x.at is None or lo <= x.at <= hi or _touches(x, files))]


def _toward_an_attack(held: list, alert) -> list:
    """The events the detections fired on, and every row a check bore toward an attack, each as (launch, row)."""
    fired = [(_ran(row, {}), row) for row, _i in change_records._fired(alert if isinstance(alert, dict) else {})[0]]
    return fired + [(_ran(r, u["unit"]), r) for u in held for b in u["borne"]
                    if chain_score._bearing_side(b["decl"]) == "malicious" for r in b["rows"]]


def _of_others(work: dict, held: list, window) -> list:
    """Every row a check returned on a host of the record, in the hours read, that names an account not of the record, with
    whether the confirming person named it, by its command or by the whole line the report shows. A row that says no time is
    not known to lie outside those hours. The launches themselves are `_beside`'s."""
    lo, hi = checks._span(window) or (dt.datetime.min, dt.datetime.max)
    others, out = {_text(o) for o in work["others"]}, []
    for u, row in ((u["unit"], r) for u in held if u["unit"].get("check") != LAUNCHES for r in u["rows"]):
        x, at = _ran(row, u), chain_score._times(row)
        if x.host in work["hosts"] and x.actor and x.actor not in work["accounts"] and not (at and (at[-1] < lo or at[0] > hi)):
            out.append((x, x.text in others or _text(x.line) in others))
    return out


def nothing_followed(work: dict, scope: dict) -> bool:
    """Whether the scope holds what `evidence_matrix._trigger_verdict` asks of a contained attempt: a corroborated negative on
    the asset the alert acted on, at a stage after every one the alert names."""
    from agents import evidence_matrix as em
    after = em._later_stages({}, scope.get("retained_causal_triggers"), past_all=True) or work.get("later") or ()
    return any(r["stage"] in after and em._names_alert_entity(r["entity"], set(work.get("assets") or ())) for r in scope.get("ruled_out_channels") or ())


def _is_step(x: Ran, row: dict, steps: list) -> bool:
    """Whether a line adds nothing to the records of the steps: it is one of them, two sensors' count of one included, or a
    check's count of launches that are all among them. Such a count begins and ends on a step of its account, parent and
    program and is no larger than their records in between: one more is a launch the timeline did not show."""
    count, seconds = str(row.get("launches") or row.get("runs") or 0), _seconds(row)
    if count in ("0", "1", "2") and x.event() in {s.event() for s in steps}:
        return True
    like = [s for s in steps if x.program and (s.host, s.actor, s.program) == (x.host, x.actor, x.program)
            and ("parent_process_name" not in row or s.parent == x.parent) and seconds and seconds[0] <= s.event()[3] <= seconds[-1]]
    return (count.isdigit() and 0 < int(count) <= len(like) and {seconds[0], seconds[-1]} <= {s.event()[3] for s in like}
            and x.text in {"", *(s.text for s in like)})


def _compare(work: dict, held: list, alert, window) -> dict:
    from agents import evidence_matrix as em
    launches = _launches(work, held)
    ran = sorted((x for v in launches.values() for x in v), key=lambda x: x.at or dt.datetime.min)
    got = _in_order(work, ran)
    seen, linux = [x for x in got if x], _on_linux(alert)
    records = [x for x in ran if x.event() in {s.event() for s in seen}]
    unread, strays, beside = _unread(launches, seen, window), _by_another_hand(records, linux), _beside(work, ran, seen)
    unplaced = sorted({x.host for x in strays if _LOCAL.search(x.image) and x.host not in linux})
    theirs = _of_others(work, held, window)
    odd = list(dict.fromkeys([x.line for x, row in _toward_an_attack(held, alert) if not _is_step(x, row, records)]
                             + [x.line for x, own in theirs if not own]))
    said_at = entity_scope.parse_ts(work["confirmed_at"])
    out = {"steps": [{"step": s, "line": x.line if x else ""} for s, x in zip(work["steps"], got)],
           "inserted": [x.line for x, own in beside if not own], "excused": list(dict.fromkeys(x.line for x, own in beside + theirs if own)),
           "assets": sorted(em._alert_entities(alert, assets_only=True)), "later": sorted(em._later_stages(alert, [], past_all=True) or ()),
           "strays": [x.line for x in strays], "odd": odd, "confirmed_by": work["confirmed_by"], "unread": bool(unread or not launches)}
    missing = sum(x is None for x in got)
    out["open"] = [w for w, bad in (
        (f"the launches of {', '.join(unread) or 'any host'} were not read whole", unread or not launches),
        (f"{missing} of {len(got)} step(s) not in the log under its accounts, in order and in its window", missing),
        (f"{len(strays)} step(s) from another session, parent or program than the work's" + (
            f" (no event of the case says {', '.join(unplaced)} runs Linux, and /usr/local is a user's on some Macs)" if unplaced else ""), strays),
        (f"{len(out['inserted'])} launch(es) beside its steps", out["inserted"]),
        (f"{len(odd)} line(s) a detection fired on, a check bore toward an attack or another account left on its hosts are no step of it", odd),
        (UNCONFIRMED, not (said_at and seen and said_at > seen[-1].at + chain_score.GAP))) if bad]
    return out


def _listed(known) -> list:
    return [m for m in (known or {}).get("matched") or [] if isinstance(m, dict) and m.get("result") == "pass" and (m.get("work") or {}).get("steps")]


def asks(known, entries) -> list:
    """The launches of each host a matched record names, as (check, entry id): what `read` compares its steps with."""
    hosts = {h for m in _listed(known) for h in m["work"]["hosts"]}
    return [(LAUNCHES, e["id"]) for e in entries or () if isinstance(e, dict) and e.get("id")
            and host_key.key_of(e.get("value") or e.get("entity")) in hosts]


def confirmed(known) -> bool:
    """Whether a person has confirmed this case's run of a record's steps: the log is then read again."""
    return any(m["work"]["confirmed_at"] for m in _listed(known))


def cited(known, answered: dict) -> dict:
    """What a run cites instead of asking. Of a confirmed run, no answer: one read before the work ended holds neither its
    last steps nor what ran beside them. A unit past its attempts is no answer and stays."""
    return {k: a for k, a in answered.items() if a.get(task_kind.SPENT_OUT)} if confirmed(known) else answered


def read(known, held: list, alert, window) -> dict:
    """The listed work with the fewest things open, {} when no matched record lists its steps."""
    got = [dict(_compare(m["work"], held, alert, window), id=m["id"]) for m in _listed(known)]
    return min(got, key=lambda g: len(g["open"]), default={})


def settle(work: dict, out: dict, readings: list) -> None:
    """Whole work, on `evidence_matrix.fill`'s answer. An older line the backward hunt found (`entry`) and a row that did not
    come back were compared with no step, so both stand."""
    if not work or work["open"]:
        return
    ke, lines = f"KE:{work['id']}", [s["line"] for s in work["steps"]]
    attack = [h["id"] for h in [*readings, *out["readings"]] if not hypotheses._benign(h.get("benign")) and not h.get("entry")]
    for c in out["cells"]:
        if c["hypothesis"] in attack:
            c.update(explained=True, announced=work["id"])
    out["undecided"] = [u for u in out["undecided"] if u.get("reading") != "malicious" or not u.get("rows")]
    if all(h["id"] != ke for h in out["readings"]):
        out["readings"].append({"id": ke, "claim": f"work announced step by step and confirmed: `{work['id']}`", "benign": True})
    beside = f"nothing beside them but {len(work['excused'])} line(s) named as the host's own" if work["excused"] else "no launch beside them"
    said = f"announced work `{work['id']}`: {len(lines)} of {len(lines)} steps, {beside}, confirmed by {work['confirmed_by']}"
    for hid, tests, kw in [*((h, "refute", {}) for h in attack), (ke, "support", {"weight": 2, "weight_tier": "B2"})]:
        cell = hypotheses.column(said, hid, tests, hypotheses.ANSWERED, len(lines), len(lines), place={"before": 0, "after": len(lines)}, **kw)
        out["cells"].append(dict(cell, by="code", stage="", check=LAUNCHES, entity=work["id"], cites={"task_id": None, "lines": lines, "more": 0}))


def lines(work: dict, chains: dict) -> list:
    """The benign side in words: the job a record lists, or what the alert's session shows when none does."""
    if not work:
        biz = (chains or {}).get("business") or {}
        other = biz.get("foreign") or {}
        return [f"JOB: no change record lists the steps of this work, so whether the log holds all of them is UNKNOWN. Seen of it: "
                f"account `{biz['actor']}`, source {', '.join(biz.get('sources') or []) or 'UNKNOWN'}, {biz.get('lo')} to {biz.get('hi')}, "
                f"{len(other.get('lines') or []) + int(other.get('more') or 0)} line(s) of it or of the alert name a source, client "
                f"or namespace its other lines do not."] if biz.get("actor") else []
    out = [f"JOB `{work['id']}`: " + ("whole and confirmed by " + work["confirmed_by"] if not work["open"] else "it does not explain the case: " + "; ".join(work["open"]) + ".")]
    none = "NOT FOUND, its host's launches were not read whole" if work["unread"] else "MISSING"
    out += [f"- step {i} {'SEEN' if s['line'] else none}: `{s['line'] or s['step']}`" for i, s in enumerate(work["steps"], 1)]
    out += [f"- {word}: `{x}`" for key, word in (
        ("strays", "FROM ANOTHER SESSION, PARENT OR PROGRAM"), ("inserted", "INSERTED"),
        ("excused", f"the host's own by the word of {work['confirmed_by']}"), ("odd", "toward an attack or of another account, no step")) for x in work[key]]
    return out + (["- What would change this: a second person confirms this case's run."] if work["open"] == [UNCONFIRMED] else [])
