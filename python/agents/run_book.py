"""What a case's runs tested, kept from one run to the next.

A run an analyst asked for (a redo, a phase again) plans nothing, so it had no reading and no test: it scored an empty
matrix, and its REVIEW took the place of a TP. A task one run handed back came to the next as its question alone, and
its answer filled no cell.

Each run writes its book: its readings with their ids, what each task tests, and at its end the cells that decided. The
next run takes the readings up under the same ids, gives each task its test back, and keeps a cell until the question
that filled it is answered again. The rows of the store are `iris_enrich.run_books` and `record_run_book`. Nothing here
decides a verdict: a cell taken up is scored with the rest by the one scorer (`hypotheses.verdict`).

The entities are numbered anew on each run, so `E7` of one run is another entity on the next: what a book keeps names an
entity by its value (`_spelled`, `_named`). A number left in it is some earlier run's, and reads as UNKNOWN."""
from __future__ import annotations

import re

from agents import hypotheses

TEST = ("hypothesis", "tests", "bears_if", "expect", "entity")
_READING = ("id", "claim", "benign", "predicts", "refuted_if", "stages", "stages_dropped")
_NUMBER = re.compile(r"(?<![\w.%\\-])\{?E(\d+)\}?(?![\w-]|\.\w)")
_CHECK = "check `"


def _spelled(row: dict, table) -> dict:
    """A reading or a task of this run's plan, each entity number in its words written as the value `table` gives it. One
    the table does not hold stays as written."""
    value = {str(e.get("id")): str(e.get("value")) for e in table or ()}
    return {k: _NUMBER.sub(lambda m: value.get(f"E{m[1]}", m[0]), v)
            if k in ("claim", "predicts", "refuted_if", "q", "expect") and isinstance(v, str) else v for k, v in row.items()}


def _said(h: dict) -> tuple:
    """What makes two readings one: the side and the claim, in the same words."""
    return hypotheses._benign(h.get("benign")), " ".join(hypotheses._text(h.get("claim")).casefold().split())


def read(got) -> dict:
    """The case's book from the store's answer (`iris_enrich.run_books`): `readings` as its latest run had them,
    `tests` by task id, the `cells` of the latest run that ended and `decided`, every cell its verdict stood on, that
    verdict (`was`), whether a run of the case ended before (`ran`), and `unread` when the store did not answer. An
    earlier run's test or cell counts only for a reading that is still the same one under its id: a run that could not
    read the book numbered its own from the start."""
    g = got if isinstance(got, dict) else {}
    books = [b for b in g.get("books") or [] if isinstance(b, dict)]
    readings = [h for h in (books[-1] if books else {}).get("readings") or [] if isinstance(h, dict) and h.get("id")]
    now = {h["id"]: _said(h) for h in readings}
    out = {"readings": readings, "tests": {}, "cells": [], "decided": [], "was": {}, "ran": bool(g.get("ran")),
           "unread": str(g.get("error") or "")}
    for b in books:
        same = {h["id"] for h in b.get("readings") or [] if isinstance(h, dict) and now.get(h.get("id")) == _said(h)}
        out["tests"].update({k: t for k, t in (b.get("tests") or {}).items() if t.get("hypothesis") in same})
        if "cells" in b:
            out["cells"] = [c for c in b["cells"] if c.get("hypothesis") in same]
            out["decided"] = [tuple(d) for d in b.get("decided") or []]
            out["was"] = dict(b.get("was") or {})
    return out


def shown(book: dict) -> list:
    """The readings the planner is told of (`case_record.earlier_readings`): no result of a test, which would lead it."""
    return [dict({k: h.get(k) for k in ("id", "claim", "benign")}, **(
        {"entities": "UNKNOWN: an E-number in this claim is an earlier run's and names no entry of `entities`"}
        if _NUMBER.search(hypotheses._text(h.get("claim"))) else {})) for h in book["readings"]]


def _restated(h: dict, was: dict) -> bool:
    """Whether the plan's reading is the one held under its id, in other words: an attack at the same stages, which is what
    opens the checks that test it. A benign one is never taken for another: what shows one job would clear a second."""
    now = set(hypotheses.stages(h.get("stages")))
    return (bool(now) and now == set(hypotheses.stages(was.get("stages")))
            and not hypotheses._benign(h.get("benign")) and not hypotheses._benign(was.get("benign")))


def _claims_too(was: dict, h: dict) -> dict:
    """The stages an attack held from an earlier run claims beside its own now that the plan ranks it again: no check is
    opened for them (`stages_dropped`), and the logs of each are needed before the case can end as harmless."""
    of = lambda x: hypotheses.stages([*(x.get("stages") or []), *(x.get("stages_dropped") or [])], None)     # noqa: E731
    more = [] if hypotheses._benign(was.get("benign")) else [t for t in of(h) if t not in of(was)]
    return {"stages_dropped": [*(was.get("stages_dropped") or []), *more]} if more else {}


def _free(taken: set) -> str:
    return next(f"H{n}" for n in range(1, len(taken) + 2) if f"H{n}" not in taken)


def taken_up(plan: dict, book: dict, table=()) -> dict:
    """`plan` with the readings earlier runs tested. One it ranks again keeps the id it was tested under; a new one gets
    an id no earlier one has, and its tasks follow; one it leaves out stays, behind the plan's own (`earlier`): leaving a
    reading out is no test of it. A held attack in other words (`_restated`) keeps the held words: taken for a new reading,
    the old one stood untested beside it and no run could end in a false positive. Where the plan states the held one too,
    in its own words, the other is a new reading. What the plan wrote itself is `_spelled` by this run's `table`; a held
    reading keeps its words, whose numbers are not this table's. Applied twice it changes nothing, the `table` given once."""
    held = {h["id"]: h for h in book["readings"]}
    by_claim = {_said(h): i for i, h in held.items()}
    plan = dict(plan, **{k: [_spelled(x, table) if isinstance(x, dict) and _said(x) not in by_claim else x for x in plan[k]]
                         for k in ("hypotheses", "tora_tasks") if isinstance(plan.get(k), list)})
    if not held:
        return plan
    raw = plan.get("hypotheses")
    kept = {by_claim.get(_said(h)) for h in raw if isinstance(h, dict)} if isinstance(raw, list) else set()
    out, moved, taken = [], {}, set(held)
    for h in raw if isinstance(raw, list) else []:
        if not isinstance(h, dict) or hypotheses.is_seed(h.get("id")):
            out.append(h)
            continue
        hid = hypotheses._text(h.get("id"))
        same = by_claim.get(_said(h)) or (hid if hid in held and (
            not hypotheses._text(h.get("claim")) or hid not in kept and _restated(h, held[hid])) else "")
        if same and any(isinstance(x, dict) and x.get("id") == same for x in out):
            moved[hid] = same
            continue
        moved[hid] = same or (hid if hid and hid not in taken else _free(taken))
        taken.add(moved[hid])
        out.append(dict(held[same], **_claims_too(held[same], h), **({"earlier": True} if h.get("earlier") else {})) if same
                   else dict(h, id=moved[hid]))
    ranked = {x.get("id") for x in out if isinstance(x, dict)}
    out += [dict(h, earlier=True) for i, h in held.items() if i not in ranked]
    tasks = [dict(t, hypothesis=moved[hypotheses.tag(t)]) if isinstance(t, dict) and hypotheses.tag(t) in moved else t
             for t in plan.get("tora_tasks") or []]
    return dict(plan, hypotheses=out, **({"tora_tasks": tasks} if tasks else {}))


def tested(pairs: list, book: dict) -> list:
    """`[(task, id)]` with each task of an earlier run, or asked again by an analyst (`redo_of`), carrying the test it was
    planned as: its brief holds the question and the statement, and no reading."""
    out = []
    for t, tid in pairs:
        task = t if isinstance(t, dict) else {"q": str(t)}
        was = {} if hypotheses.tag(task) else book["tests"].get(str(task.get("redo_of") or tid or "")) or {}
        out.append(({**was, **task}, tid) if was else (t, tid))
    return out


def paired(ach: dict, book: dict, vera_task_id) -> dict:
    """The reading VERA is sent to refute and the one it is weighed against. An open deep dive of an earlier run keeps the
    reading its task was opened with, when the book says which; none otherwise: sent this run's first one, VERA would be
    told to prove one reading and to refute another."""
    if vera_task_id is None:
        return ach
    hid = (book["tests"].get(str(vera_task_id)) or {}).get("hypothesis")
    lead = next((h for h in ach["hypotheses"] if h["id"] == hid), None)
    rest = [h for h in ach["hypotheses"] if lead and h is not lead]
    return {"leading": lead, "alternative": next((h for h in rest if h["benign"] != lead["benign"]),
                                                 rest[0] if rest else None)}


def standing(book: dict, columns: list, pairs: list, planned: bool) -> list:
    """The cells of earlier runs that this one keeps beside its own `columns`. A cell goes once its question is answered
    again, by its task, by the redo of it (`redo_of`) or in the same words; asked and not answered, it stays. VERA writes
    each refutation test anew, so an earlier one goes only for a new one that decides. And a run `planned` anew read new
    logs, which a benign reading's "no row matched" from before them does not speak for: that cell goes too."""
    redone = {tid: t.get("redo_of") for t, tid in pairs if isinstance(t, dict)}
    again = set()
    for c in columns:
        if c.get("task_id") and c.get("state") != hypotheses.BLIND:
            again |= {("task", c["task_id"]), ("task", redone.get(c["task_id"])), ("q", c.get("hypothesis"), c.get("q"))}
        elif not c.get("task_id") and c.get("decides"):
            again.add(("ref", c.get("hypothesis"), c.get("ref")))
    benign = {h["id"] for h in book["readings"] if hypotheses._benign(h.get("benign"))}

    def kept(c: dict) -> bool:
        mine = ({("task", c["task_id"]), ("q", c.get("hypothesis"), c.get("q"))} if c.get("task_id")
                else {("ref", c.get("hypothesis"), c.get("ref"))})
        return not mine & again and not (planned and c.get("hypothesis") in benign and c.get("cell") == hypotheses.SURVIVED)
    return [c for c in book["cells"] if kept(c)]


def _named(cell: dict, asked: dict) -> str:
    """What a cell is called on every run of its case. A check's: the check, the kind and value of the entity it was asked of
    (`asked`, by this run's number) and the fact it read, without the count, which grows with the log."""
    ref, r = str(cell.get("ref")), asked.get(cell.get("entity"))
    if not r or not ref.startswith(_CHECK):
        return ref
    return f"{_CHECK}{cell.get('check')}` @ {r.get('kind')} `{r.get('entity')}` — {ref.partition(' — ')[2].partition('=')[0]}"


def _decided(matrix, checked) -> list:
    """Every cell that decides, `(reading, name, how it bore)`. `checked`: the run's record of its checks."""
    asked = {r.get("id"): r for r in (checked or {}).get("results") or [] if isinstance(r, dict)}
    return sorted({(str(m.get("id")), _named(c, asked), str(c.get("cell"))) for m in matrix or [] if isinstance(m, dict)
                   for c in m.get("cells") or [] if isinstance(c, dict) and c.get("decides")})


def opening(readings: list, pairs: list) -> dict:
    """A run's book once its tasks are on the board: a run that dies after this left the next one its readings and tests."""
    return {"readings": [{k: h[k] for k in _READING if k in h} for h in readings],
            "tests": {str(tid): {k: t[k] for k in TEST if t.get(k)} for t, tid in pairs
                      if tid and isinstance(t, dict) and hypotheses.tag(t)}}


def closing(readings: list, pairs: list, columns: list, book: dict, rule: dict, run: str, vera: tuple, checked=None) -> dict:
    """A run's book at its end: the opening one, each cell of a task or of VERA that decided (`columns`; a playbook
    check's comes back from its own stored answer), and the verdict with every cell it stood on. A run that reached no
    verdict keeps the one before it. `vera`: the deep dive's task and the reading it was sent to refute."""
    out = opening(readings, pairs)
    if all(vera):
        out["tests"][str(vera[0])] = {"hypothesis": vera[1]["id"], "tests": "refute"}
    out["cells"] = [{k: v for k, v in c.items() if k != "duplicate"} for c in columns
                    if c.get("decides") and not hypotheses.is_seed(c.get("hypothesis"))]
    if rule:
        return dict(out, decided=_decided(rule.get("matrix"), checked),
                    was={"run": run, "verdict": rule.get("verdict"), "clause": rule.get("clause")})
    return dict(out, decided=book["decided"], was=book["was"])


def since(book: dict, rule: dict, pairs: list, checked=None) -> dict:
    """What this verdict changed of the one before it: `{"run", "verdict", "clause", "new", "gone"}`, the cells that decide
    now and did not, and the ones that did and no longer do. A task asked again that got the same answer changed nothing.
    A run that kept its checks' entities by number cannot be compared on them: both lists say UNKNOWN for its checks, and
    only the other cells are compared. {} on a case no run had scored."""
    if not book["was"].get("verdict"):
        return {}
    redo = {f"task #{tid}": f"task #{t['redo_of']}" for t, tid in pairs if isinstance(t, dict) and t.get("redo_of")}
    now = {(hid, redo.get(ref, ref), cell): (hid, ref, cell) for hid, ref, cell in _decided(rule.get("matrix"), checked)}
    then, unknown = set(book["decided"]), []
    if any(re.match(_CHECK + r"[^`]*` @ E\d+ ", ref) for _hid, ref, _cell in then):
        now = {k: v for k, v in now.items() if not k[1].startswith(_CHECK)}
        then = {d for d in then if not d[1].startswith(_CHECK)}
        unknown = [("playbook checks", "of that run", "UNKNOWN, it kept their entities by number only")]
    return dict(book["was"], new=sorted(v for k, v in now.items() if k not in then) + unknown,
                gone=sorted(then - set(now)) + unknown)
