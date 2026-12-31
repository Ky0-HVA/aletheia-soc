"""How far the agents got on one case — the one ladder `make agent-stats` and `make agent-status` print.

Each tool used to judge a case its own way, and the two disagreed on the same case at the same time: a
case the bridge had handed to an analyst read HANDOFF in one and PARTIAL in the other (#207, #213). Pure:
the case's note titles and task board, and the facts only the bridge holds, are the caller's.

A Final Incident Report is written only when every agent task is Done, so one beside open
agent tasks predates them. HANDOFF is the one handoff there is: the bridge gave up after its automatic
attempts (the EXHAUSTED note) and the case is an analyst's.
"""
from __future__ import annotations

from agents import task_kind

TRIAGE = "Kira — Triage Analysis"
SYNTHESIS = "Kira — Findings & Synthesis"
REPORT = "Final Incident Report"
ERRORS = ("Kira — Orchestration Error", "Kira — Dispatch Error")
TASK_ERRORS = "Agent Task Errors"
ATTEMPTS = "Kira — Tasks that spent their attempts"
INTERIM = "Kira — Interim Analysis"
EXHAUSTED = "Kira — automatic re-drive EXHAUSTED"


def agent_tasks(tasks, done_status) -> tuple[list, list]:
    """(done, open) agent-owned tasks: the platform's, other than the analyst's `[Response]` ones."""
    mine = [t for t in tasks or [] if task_kind.is_platform(t) and not task_kind.is_response(t.get("task_title"))]
    return ([t for t in mine if t.get("task_status_id") == done_status],
            [t for t in mine if t.get("task_status_id") != done_status])


def open_by_kind(tasks: list) -> dict:
    """`{kind: count}` of open agent tasks, by their title's kind (`[Investigate]`, `[TORA]`, `[VERA]`)."""
    out: dict = {}
    for t in tasks or []:
        title = t.get("task_title")
        k = (task_kind.PHASE if task_kind.is_phase(title) else task_kind.TORA if task_kind.is_tora(title)
             else task_kind.VERA if task_kind.is_vera(title) else "other")
        out[k] = out.get(k, 0) + 1
    return out


def verdict(titles, tasks, done_status, running: bool = False, folded: bool = False) -> dict:
    """`{"verdict", "why", "done", "open"}` — `open` is the open agent tasks' titles. `running`: Kira works it
    now, so a re-run shows the last run's notes beside this run's open tasks. `folded`: the fold closed it as
    Merged into its incident's container, where the incident is investigated."""
    titles = set(titles or ())
    done, left = agent_tasks(tasks, done_status)
    out = {"done": len(done), "open": [str(t.get("task_title") or "?") for t in left]}
    synth, report = SYNTHESIS in titles, REPORT in titles
    task_err = TASK_ERRORS in titles
    if folded:
        return dict(out, verdict="FOLDED", why="closed as Merged into its incident's container, investigated there")
    if running:
        return dict(out, verdict="RUNNING", why="Kira is working it now")
    if synth and report and not left:
        return dict(out, verdict="COMPLETE", why="Synthesis + Final Report ok")
    if EXHAUSTED in titles:
        return dict(out, verdict="HANDOFF",
                    why=f"Kira gave up after its automatic attempts, {len(left)} agent task(s) open — an "
                        f"analyst's now (the '{EXHAUSTED}' note)")
    if synth and report and not task_err:
        return dict(out, verdict="STRANDED",
                    why=f"the Final Report predates {len(left)} open agent task(s), nothing recorded as failed — "
                        f"the bridge re-queues it")
    if any(e in titles for e in ERRORS) and not (synth and report):
        return dict(out, verdict="STALLED", why="error note recorded — open the case for the reason")
    if TRIAGE in titles or synth or report:
        miss = [m for m, ok in (("Synthesis", synth), ("FinalReport", report)) if not ok]
        why = ["missing " + ",".join(miss)] if miss else []
        why += [f"{len(left)} agent task(s) not Done"] if left else []
        why += [f"'{INTERIM}' written — the bridge re-queues it"] if INTERIM in titles else []
        why += [f"'{TASK_ERRORS}' — a failed task is pending its retry"] if task_err else []
        return dict(out, verdict="PARTIAL", why="; ".join(why))
    if done:
        return dict(out, verdict="UNEXPLAINED",
                    why=f"{len(done)} agent task(s) DONE and NO Kira note — open the case")
    return dict(out, verdict="NOT-STARTED", why="no Kira notes and no agent task done")


def ended_md(rows: list, cell, after: str = "") -> str:
    """The tasks of a case that ended on their attempts, for its note and the Final Report: each named, with how many
    runs it failed on and why, through the note's table escape (`iris_enrich.cell`), with `after` behind it. "" with none."""
    rows = [r for r in rows or [] if isinstance(r, dict)]
    if not rows:
        return ""
    return "\n".join([
        f"**{len(rows)} task(s) ended `{task_kind.ATTEMPTS_SPENT}`: no answer, and not a tested negative.** They are not "
        f"asked again on their own; `{task_kind.redo_hint('tora')}` asks a task and a `redo:<check id>` tag a check.", "",
        "| Task | Failed runs | Why |", "|---|---|---|",
        *(f"| `{cell(r.get('title') or r.get('key'))}` | {int(r.get('n') or 0)} | {cell(r.get('reason') or r.get('why'))} |"
          for r in rows)]) + after
