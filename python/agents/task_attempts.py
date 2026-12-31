"""How many times one task may fail on a case, and how it ends when it has.

The loop this bounds is the case's. Within a run a task is tried once: `_tora_task` dispatches it with at most one
revision, and a batch runs a unit once. But a failed task goes back to To do (`iris_enrich.record_task_error`, TORA's
`_settle_task` and `_record_batch`), a case with an agent task not Done gets no Final Incident Report
(`iris_enrich._finish`), and the bridge's sweep then runs the WHOLE case again until `BRIDGE_KIRA_MAX_ATTEMPTS`,
each run asking the task again. Nothing counted per task, so one task that always fails spent every run of its case
and left it exhausted with no report.

Now each run's failure is charged in the store to the task's identity (`task_kind.attempt_key`). A run ends a task
(`settle`) that has spent `MAX_ATTEMPTS`, or whose failure is all that would send the case round again, so it costs
no run of its own: Done, with the status `task_kind.ATTEMPTS_SPENT` and why, on the case and the ledger. A task past
its attempts is not asked again by any run; an analyst's redo asks it. A run in which no store answered anything is a
store fault, charged to no task (`store_answered`): the case's own attempts bound that. VERA's deep dive is not one of
these: with no report there is nothing to conclude, and the case's attempts are its bound."""
from __future__ import annotations

import os

from agents import iris_enrich, task_kind, tora_task

MAX_ATTEMPTS = int(os.getenv("KIRA_TASK_MAX_ATTEMPTS", "2"))
FAILED = "attempt-failed"


def begin(read) -> dict:
    """A run's account of its tasks' attempts, from what the store holds (`iris_enrich.task_attempts`); a read that
    failed starts it from nothing, said in `unread`, and the case's own attempts still bound the run."""
    got = read if isinstance(read, dict) else {}
    held = got.get("attempts")
    return {"attempts": dict(held) if isinstance(held, dict) else {}, "failed": {}, "answered": False, "skipped": {},
            "unread": str(got.get("error") or "")}


def over(task, tries: dict) -> dict | None:
    """The stored row of a task past its attempts, or None."""
    row = (tries or {}).get("attempts", {}).get(task_kind.attempt_key(task))
    return row if isinstance(row, dict) and int(row.get("n") or 0) >= MAX_ATTEMPTS else None


def asked_again(row: dict) -> str:
    """Why a task past its attempts is not asked, and who can ask it."""
    return (f"{task_kind.ATTEMPTS_SPENT}: failed on {row.get('n')} of {MAX_ATTEMPTS} attempts on this case, not asked "
            f"again on its own (last: {row.get('why') or 'no reason kept'}). An analyst's redo asks it")


def spent_units(tries: dict) -> dict:
    """The check units past their attempts, as `checks.reusable` takes an answer: run nowhere, costing no part of the
    cap, each read as `task_kind.ATTEMPTS_SPENT`."""
    return {k: {task_kind.SPENT_OUT: True, "not_run": asked_again(row)}
            for k, row in (tries or {}).get("attempts", {}).items()
            if str(k).startswith("check:") and over({"check": True, "identity": str(k)[len("check:"):]}, tries)}


def split(tasks: list, tries: dict) -> tuple:
    """(tasks to dispatch, those past their attempts), keeping the order. Entries are tasks or (task, id) pairs."""
    keep, gone = [], []
    for t in tasks or []:
        (gone if over(t[0] if isinstance(t, tuple) else t, tries) else keep).append(t)
    return keep, gone


def failed(out) -> bool:
    """This try got no answer that asking again could get. A hand-back no statement can fix (`case`) is recorded and
    Done, and one routed to a query writer is VERA's: neither is a failed attempt."""
    if not isinstance(out, dict):
        return True
    rej = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else {}
    return str(rej.get("action") or "") != "case" and tora_task.settled(out) in ("failed", "returned")


def _why(out) -> str:
    if not isinstance(out, dict):
        return f"no result came back ({type(out).__name__})"
    rej = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else None
    return str(out.get("error") or out.get("retrieval_error")
               or (tora_task.hand_back_error(rej) if rej else "") or "no reason given")


def saw(tries: dict, task, task_id, out) -> None:
    """One breadth task's try, on what came back from it."""
    if isinstance(out, dict) and not out.get("not_run") and tora_task.settled(out) == "answered":
        tries["answered"] = True
    if failed(out):
        q = task.get("q") if isinstance(task, dict) else task
        tries["failed"][task_kind.attempt_key(task)] = {"title": str(q or ""), "task_id": task_id or 0, "why": _why(out)}


def handed_back(tries: dict, question: str, task_id, why: str) -> None:
    """A question handed to a deep dive that returned no report: unanswered, and the task goes back to To do."""
    tries["failed"][task_kind.attempt_key(question)] = {"title": str(question or ""), "task_id": task_id or 0,
                                                        "why": str(why or "")}


def saw_unit(tries: dict, unit: dict, out) -> None:
    """One check unit's try. Its task is its playbook's (`on_task`), which holds every unit of the playbook."""
    if isinstance(out, dict) and not out.get("not_run") and tora_task.settled(out) == "answered":
        tries["answered"] = True
    if failed(out):
        tries["failed"][task_kind.attempt_key(unit)] = {
            "title": str(unit.get("identity") or ""), "task_id": (out.get("on_task") if isinstance(out, dict) else 0) or 0,
            "why": _why(out), "domain": task_kind.unit_domain(unit.get("check"))}


def store_answered(tries: dict, record: dict | None) -> bool:
    """Whether any store answered on this run: a task, a unit, or a presence probe's count. One that ran as written and
    found nothing is an answer; a run that cited every earlier answer still probed what it asked."""
    probed = (record or {}).get("probed") if isinstance(record, dict) else None
    return bool(tries.get("answered")) or any(isinstance(p, dict) and "records" in p for p in (probed or {}).values())


def settle(tries: dict, alone: bool) -> list:
    """The run's failed tasks as rows for the store: `{key, title, task_id, why, domain?, n, of, ended, reason}`. Ended
    at `MAX_ATTEMPTS`, or below it when `alone`: nothing but these failures keeps the case open, so asking again would
    spend a whole run on them."""
    rows = []
    for key, f in tries["failed"].items():
        n = int((tries["attempts"].get(key) or {}).get("n") or 0) + 1
        ended = n >= MAX_ATTEMPTS or bool(alone)
        said = (f"failed on {n} of {MAX_ATTEMPTS} attempts on this case" if n >= MAX_ATTEMPTS else
                f"failed on attempt {n} of {MAX_ATTEMPTS}, and nothing else keeps this case open, so it costs the case "
                f"no further run")
        rows.append(dict(f, key=key, n=n, of=MAX_ATTEMPTS, ended=ended,
                         reason=f"{said} (last: {f.get('why') or 'no reason given'}). An analyst's redo asks it again"))
    return rows


def ended_rows(tries: dict, rows: list = ()) -> list:
    """Every task of the case that has ended on its attempts: what the store held, then this run's, each key once."""
    out = {k: dict(r, key=k) for k, r in (tries or {}).get("attempts", {}).items()
           if isinstance(r, dict) and r.get("ended")}
    out.update({r["key"]: r for r in rows or [] if r.get("ended")})
    return list(out.values())


def units_ended(record: dict | None, rows: list) -> int:
    """The units of `record` that ended on this run's `rows`, from `failed` to `task_kind.ATTEMPTS_SPENT`, each with
    why: what the census and the Final Report read. How many."""
    done = {r["key"]: r for r in rows or [] if r.get("ended")}
    rec = record if isinstance(record, dict) else {}
    n = 0
    for part in (rec, rec.get("edges"), rec.get("backward")):
        for x in (part.get("results") or []) if isinstance(part, dict) else []:
            r = done.get(task_kind.attempt_key(x)) if isinstance(x, dict) and x.get("identity") else None
            if r and failed(x.get("out")):
                x.update(status=task_kind.ATTEMPTS_SPENT, why=r["reason"], facts={}, hits=None)
                n += 1
    return n


def spent_finding(case_id: int, task, task_id, row: dict) -> dict:
    """A task past its attempts that a run would have dispatched: closed, said on the case, and a finding like any task
    that got no answer. Asked of nothing."""
    q = task.get("q") if isinstance(task, dict) else str(task)
    why = asked_again(row)
    if task_id:
        iris_enrich.record_task_error(case_id, task_id, task_kind.title(task_kind.TORA, q),
                                      f"{task_kind.ATTEMPTS_SPENT.upper()} — {why}", revert=False)
        iris_enrich.mark_task_done(case_id, task_id)
    return {"q": q, "error": why, task_kind.SPENT_OUT: True, "outcome_mark": iris_enrich.outcome_mark({"error": why})}
