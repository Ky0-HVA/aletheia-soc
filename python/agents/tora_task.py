"""What TORA writes on its own `[TORA]` task (design G7), rendered — pure, no IRIS call: the task body (the
answer whole, then the retrieval lines fitted to `iris_enrich.TASK_BODY_MAX` by priority, and what did not
fit declared), the error text of a hand-back, the facts a check's rows yield, and TORA's Summary line.
`tora_agent._settle_task` writes them; Kira reads `void_note` and `hand_back_error` for its own routing."""
from __future__ import annotations

import json

from agents import iris_enrich, task_kind

def hand_back_error(rejected: dict) -> str:
    """A hand-back no rewrite fixes, as the task's error: the code, what TORA says to do about it,
    and the store's own sentence."""
    return (f"TORA handed the query back ({rejected.get('why_code') or 'no code given'} → "
            f"{rejected.get('action') or 'no action given'}): "
            f"{iris_enrich.inline(rejected.get('error')) or 'no reason given'}")


DROP_NOTE_MAX = 180


def void_note(out: dict) -> str:
    """Why a zero row count says nothing, in one sentence, or "".

    `degraded` is the human sentence and already names the fields; `unknown_fields` is its
    machine-readable twin. Rendering both printed the field list twice — two sources saying one thing,
    which is the doubling this codebase keeps having to undo. The sentence wins where there is one.
    """
    deg = str(out.get("degraded") or "").strip()
    unk = [str(x) for x in (out.get("unknown_fields") or [])]
    if not (deg or unk):
        return ""
    if deg:
        return iris_enrich.inline(deg)
    return "field(s) the index does not have: " + ", ".join(unk)


RETRIEVAL_HEAD = ["", "---", "", "**Retrieval**", ""]
TABLE_HEAD = ["| what | value |", "|---|---|"]
HEAD_COST = sum(len(x) + 1 for x in RETRIEVAL_HEAD + TABLE_HEAD)


def result_block(task, out: dict) -> str:
    """What went to TORA and what came back, on the task, for a human to judge.

    The task used to carry the answer alone. An analyst could then see THAT a task ran and what it
    concluded, but not what was asked of the data — so "no such activity" was indistinguishable from
    "the query matched nothing because it was malformed", which is exactly how one case closed a real
    intrusion as quiet. The query that RAN, where it ran, and how many rows came back are the three
    facts that separate those, and none of them were on the task.

    THE BUDGET IS FITTED, NOT ASSUMED. `iris_enrich.TASK_BODY_MAX` budgets the retrieval LINES:
    measured on a task with a long answer, a long query, a long profile verdict and a retrieval
    error, the block once came to 4196 characters and everything from the coverage warning onward
    was lost. Lines are now dropped whole and counted; the answer above them is written whole.

    A question TORA handed back is recorded here too, as NOT answered: the statement handed back and
    the code — never a row count, because nothing answered it.
    The hand-back and the tested-negative rows are `iris_enrich.outcome_row`'s, the one wording the
    case census and Kira's conclusion line read back.

    So each retrieval line is built with a PRIORITY, the lines are fitted to the budget in priority
    order, whatever did not fit is declared, and the answer receives what is left. The priorities are
    the argument: a coverage gap and a failed retrieval change what the analyst does next, the model
    endpoint and the standing footer do not.
    """
    rejected = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else {}
    handed = rejected
    ran = str(out.get("query") or "").strip()
    _ROW_CELL, _TASK_NOTE = 400, "the case note for this task"
    _ERRORS_NOTE = "the Agent Task Errors note"
    src = str(out.get("qsrc") or "")
    total = None if handed else out.get("hits")
    rows: list = []
    _void = void_note(out)
    outcome = iris_enrich.outcome_row(out) if (handed or not _void) else ""
    if outcome:
        rows.append((5, outcome))
    if handed:
        rows.append((6, "| What happens next | Kira revises the statement once, or hands the question to "
                        "VERA's deep dive — nothing ran here in its place. |"))
    elif ran:
        rows.append((30, f"| Query RUN | `{iris_enrich.cell(ran, _ROW_CELL, 'the brief above')}` |"))
    if src:
        rows.append((50, f"| Answered by | {iris_enrich.cell(iris_enrich.SOURCE_WORDS.get(src, src))} |"))
    pv = str(out.get("profile_verdict") or "").strip()
    if pv:
        rows.append((60, f"| What the rows CONTAIN | {iris_enrich.cell(pv, _ROW_CELL, _TASK_NOTE)} |"))
    nc = [g for g in (out.get("not_covered") or []) if isinstance(g, dict)]
    if nc:
        top = " · ".join(f"`{g.get('rule')}` ×{g.get('rows')}" for g in nc[:3])
        rows.append((10, "| ⚠ Coverage | "
                         + iris_enrich.cell(f"PARTIAL — {len(nc)} other detection(s) fired on this entity in "
                                 f"the same window that this query did not match: {top}"
                                 + (" · …" if len(nc) > 3 else "")
                                 + ". They are unexamined, not cleared; the full list with sample "
                                   "rows is on the case note for this task.", 600, _TASK_NOTE)
                         + " |"))
    elif out.get("coverage") == "full":
        rows.append((70, "| Coverage | full — every detection on this entity in this window is "
                         "one this query matched, so this answer is not a slice of something "
                         "larger. |"))
    if isinstance(total, int):
        rows.append((20, f"| Rows returned | **{total}**"
                         + ("  ⚠ zero rows from a query that could not match — see Query meaning."
                            if not total and _void else "")
                         + " |"))
    if _void:
        rows.append((12, "| ⚠ Query meaning | "
                         + iris_enrich.cell(f"the query did NOT mean what it said: {_void}. A clause on an "
                                 f"unknown field matches nothing and raises nothing, so a zero row "
                                 f"count here is NOT evidence of absence.", 600, _TASK_NOTE) + " |"))
    if out.get("retrieval_error"):
        rows.append((15, f"| ⚠ Retrieval | FAILED: "
                         f"`{iris_enrich.cell(out['retrieval_error'], 200, _ERRORS_NOTE)}` — this "
                         f"is not a null result, it is a query that never ran. |"))
    if out.get("memo"):
        rows.append((45, "| ♻ Served from cache | this answer was computed on an earlier dispatch "
                         "of the SAME question and re-used, not re-queried. Nothing was retrieved "
                         "just now. |"))
    _ef = out.get("evidence_file") if isinstance(out.get("evidence_file"), dict) else {}
    if _ef.get("name"):
        _parts = len(_ef.get("parts") or []) if isinstance(_ef.get("parts"), list) else 0
        rows.append((25, f"| Evidence file | `{iris_enrich.cell(_ef['name'])}` — "
                         f"{_ef.get('rows', '?')} row(s)"
                         + (f" in {_parts} files split between rows, this the first" if _parts > 1 else "")
                         + " · sha256 "
                         f"`{iris_enrich.cell(_ef.get('sha256'))}` · on the "
                         f"**Evidences** tab |"))
    if out.get("endpoint"):
        rows.append((80, f"| Model | `{iris_enrich.cell(out['endpoint'])}`"
                         + (f" · {out['latency_ms']} ms"
                            if isinstance(out.get("latency_ms"), int) else "")
                         + " |"))
    rows.append((90, "\n**Not satisfied with this?** Re-run either query in the brief above by "
                     "hand — they are printed in full and are copy-paste ready. If the query was "
                     "wrong, correct it in the brief above, then add a task titled "
                     f"`{task_kind.redo_hint('tora')}` with this task's id, or reopen this task once the case "
                     "is complete: a new task runs the statement the brief carries, and this answer stays. "
                     "A comment is not read."))

    cap = iris_enrich.TASK_BODY_MAX
    keep: set = set()
    used = HEAD_COST
    for i in sorted(range(len(rows)), key=lambda j: rows[j][0]):
        cost = len(rows[i][1]) + 1
        if used + cost > cap - iris_enrich.LEAD_MIN - DROP_NOTE_MAX:
            continue
        keep.add(i)
        used += cost
    dropped = len(rows) - len(keep)
    retrieval = [rows[i][1] for i in range(len(rows)) if i in keep]
    if dropped:
        retrieval.append(f"- _{dropped} further retrieval line(s) did not fit this task body — the "
                         f"full query→result evidence is on the case note for this task._")

    tbl = [r for r in retrieval if r.startswith("|")]
    prose = [r for r in retrieval if not r.startswith("|")]
    block = list(RETRIEVAL_HEAD)
    if tbl:
        block += TABLE_HEAD + tbl
    block += prose
    ans = str(out.get("answer") or "").strip() or "_no answer returned_"
    if handed:
        ans = (f"**Not answered by TORA.** The query was handed back "
               f"({handed.get('why_code') or 'no code given'} → {handed.get('action') or 'no action given'}): "
               f"{iris_enrich.inline(rejected.get('error')) or 'no reason given'}")
    return ans + "\n" + "\n".join(block)


def provenance(out: dict) -> str:
    """The retrieval facts as PLAIN text — `record_task_error` renders `detail` inside a code fence,
    where markdown does not.

    A failed task is the one that most needs this: `result_block` is written on an answer, so a hard
    retrieval failure would otherwise record a reason string and neither the query nor where it ran.
    """
    rej = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else {}
    bits = []
    if rej:
        bits.append(f"handed back     : {rej.get('why_code') or '?'} → {rej.get('action') or '?'}")
        if rej.get("statement"):
            bits.append(f"statement       : {iris_enrich.inline(rej['statement'])}")
        if rej.get("error"):
            bits.append(f"store said      : {iris_enrich.inline(rej['error'])}")
        if rej.get("hint"):
            bits.append(f"hint            : {iris_enrich.inline(rej['hint'])}")
    elif out.get("query"):
        bits.append(f"query that ran  : {iris_enrich.inline(out['query'])}")
    if out.get("qsrc"):
        bits.append(f"answered by     : {iris_enrich.SOURCE_WORDS.get(out['qsrc'], out['qsrc'])}")
    if isinstance(out.get("hits"), int) and not rej:
        bits.append(f"rows returned   : {out['hits']}")
    if out.get("retrieval_error"):
        bits.append(f"retrieval error : {iris_enrich.inline(out['retrieval_error'])}")
    return "\n".join(bits) or "no retrieval provenance came back with this failure"


def expectation_note(task, out: dict) -> str:
    """How the result stands against the brief's `Expected output`, in one line.

    Deliberately NOT a judgement of the answer — no check here can read prose and decide whether it
    addressed a hypothesis. It reports the two facts a reader would otherwise have to dig for: what
    was expected, and how many rows the retrieval actually returned (`hits` is the RETRIEVED count,
    not a number the model produced). Zero hits with a clean run is a real finding, so it is stated
    as one rather than hidden behind a green tick."""
    exp = (task.get("expect") if isinstance(task, dict) else "") or ""
    hits = out.get("hits")
    handed = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else {}
    if handed:
        got = (f"NOT answered — the query was handed back "
               f"({handed.get('why_code') or 'no code given'}), for Kira to revise or hand to VERA's deep "
               f"dive")
    else:
        got = (f"retrieval returned **{hits}** row(s)" if isinstance(hits, int)
               else "retrieval count unknown")
        if isinstance(hits, int) and hits == 0:
            got += (" — from a query that could not match, so NOT evidence of absence"
                    if void_note(out)
                    else " — 0 log records exist for the entity in the store over this window, so NOT a tested negative"
                    if iris_enrich.retrieval_state(out) == getattr(iris_enrich, "NO_LOGS", "no-logs")
                    else " — no store counted the entity's log records, so UNKNOWN and NOT a tested negative"
                    if iris_enrich.retrieval_state(out) == getattr(iris_enrich, "LOGS_UNKNOWN", "logs-unknown")
                    else " — a tested negative, which is evidence, not a failure")
    return f"{got}. Expected: {iris_enrich.inline(exp)}" if exp else f"{got}."


def summary_line(task_id, out, question: str = "") -> dict:
    """TORA's Summary line for one task: how it ended and how many rows came back."""
    res = out if isinstance(out, dict) else {"error": "no result"}
    hits = res.get("hits")
    rows = (hits if isinstance(hits, int) else len(hits) if isinstance(hits, list)
            else len(res.get("rows") or []))
    return {"kind": "task", "task": task_id,
            "outcome": f"{iris_enrich.retrieval_state(res)} · {rows} row(s) · {question or res.get('q') or ''}"}


def facts_md(check: dict, out: dict) -> tuple:
    """`(facts line, what the check expects, the facts)` of a check unit: the facts code reads from its rows."""
    from agents import checks
    entry = checks.check_named(check.get("id"))
    got = checks.read_result(entry, out, check.get("window_start"))
    cid = str(check.get("id") or "")
    shown = " · ".join(f"`{k[len(cid) + 1:]}` = {json.dumps(v, default=str, ensure_ascii=False)}"
                       for k, v in got["facts"].items())
    return (f"**Facts code read from these rows:** {shown or '_none_ — ' + (got['why'] or 'no fact declared')}",
            entry.get("supports") or "", got["facts"])


TRANSIENT = ("unavailable", "backpressure", "timeout")


def settled(out: dict) -> str:
    if not isinstance(out, dict) or out.get("error") or out.get("retrieval_error"):
        return "failed"
    if out.get("not_run"):
        return "not run"
    rej = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else None
    if rej:
        action, code = str(rej.get("action") or ""), str(rej.get("why_code") or "")
        return "returned" if action == "retry" or code in TRANSIENT or action not in ("rewrite", "write", "case") \
            else "unable"
    return "answered"


def unit_census(unit: dict, out: dict, run_id: str = "") -> dict | None:
    """The store's row of one answered check unit, keyed by its identity (`task_kind.unit_key`): the census its
    answer reads to (`iris_enrich.task_census`, the one reading a task's answer is counted by), the question it asks,
    the facts code read from its rows, the rows the Final Report cites (`incident_report.keep`, which a later run
    citing this answer has no other way to reach) and the window it read. None for a unit that did not answer: like a
    task that failed or was handed back, it leaves no census."""
    from agents import checks, incident_report
    if settled(out) != "answered":
        return None
    check = unit.get("check") if isinstance(unit.get("check"), dict) else {}
    line, expect, facts = facts_md(check, out)
    body = iris_enrich._RESULT_MARK + f"{line}\n\n{result_block({'expect': expect}, out)}"
    c = iris_enrich.task_census(task_kind.title(task_kind.TORA, unit.get("q")), body)
    if c is None:
        return None
    ident = str(unit.get("identity") or "")
    kept = incident_report.keep(checks.check_named(check.get("id")), out.get("check_rows"), facts,
                                check.get("window_start"))
    stored = dict(facts, **{incident_report.KEPT: kept}) if kept else facts
    return dict(c, task_id=task_kind.unit_key(ident), run_id=str(run_id or ""), task_identity=ident,
                facts_json=json.dumps(stored, ensure_ascii=False, sort_keys=True, default=str) if stored else "",
                check_window=str(check.get("window") or ""))


_TABLE_STATUS = {"answered": "{hits} row(s)", "negative": "0 rows — tested negative",
                 "void": "VOID — not run as written", "refused": "REFUSED by the store", "failed": "FAILED",
                 "not-run": "NOT RUN", "blind": "BLIND — no source", "no-record": "NO RECORD of the entity",
                 "not-rendered": "NOT WRITTEN", "skipped": "not asked",
                 task_kind.ATTEMPTS_SPENT: "ATTEMPTS SPENT — not asked again"}
_TABLE_ORDER = ("answered", "refused", "void", "failed", task_kind.ATTEMPTS_SPENT, "negative", "not-run", "no-record",
                "blind", "not-rendered",
                "skipped")
CHECKS_TABLE_MAX = 14000


def checks_table(domain: str, rows: list, note: str = "", evidence: dict | None = None) -> str:
    """The results table of one playbook's check units on its `[TORA] [checks <playbook>]` task: each unit the run
    planned on it — its check, entry, question, status, the facts code read and where an earlier answer it cites
    is — every value whole. Past CHECKS_TABLE_MAX whole rows are left out from the end of `_TABLE_ORDER`, counted,
    with where each is. `note` is the evidence note of every statement and what came back; `evidence` the file of
    its rows."""
    rank = {s: i for i, s in enumerate(_TABLE_ORDER)}
    rows = sorted((r for r in rows or [] if isinstance(r, dict)),
                  key=lambda r: (rank.get(str(r.get("status")), len(rank)), str(r.get("id")), str(r.get("check"))))
    counts: dict = {}
    for r in rows:
        counts[str(r.get("status"))] = counts.get(str(r.get("status")), 0) + 1
    head = [f"**{len(rows)} check unit(s) of the `{domain}` playbook on this case** — "
            + " · ".join(f"{s} {n}" for s, n in counts.items()) + ".",
            "Code wrote each statement from the check catalogue; TORA ran the units as one batch through the agents' "
            "data tool, and the store keeps each unit's answer by its check and entry, which the next run, the next "
            "case on the host and a fold cite instead of asking again.", ""]
    if note:
        head.append(f"**Statements and what came back:** note **{note}**  ")
    if isinstance(evidence, dict) and evidence.get("name"):
        head.append(f"**Evidence file:** `{iris_enrich.cell(evidence['name'])}` — {evidence.get('rows', '?')} "
                    f"row(s) · sha256 `{iris_enrich.cell(evidence.get('sha256'))}` · on the **Evidences** tab  ")
    lines = ["| Check | Entry | Question | Status | Facts code read | Why / cited from |", "|---|---|---|---|---|---|"]
    used, kept, left = sum(len(x) + 1 for x in head + lines), [], []
    for r in rows:
        cid = str(r.get("check") or "")
        facts = " · ".join(f"`{k[len(cid) + 1:]}` = {json.dumps(v, default=str, ensure_ascii=False)}"
                           for k, v in (r.get("facts") or {}).items())
        was = r.get("answered_on") if isinstance(r.get("answered_on"), dict) else {}
        why = (f"cited: case #{was.get('case_id')}" + (f" over {was['window']}" if was.get("window") else "")
               if was else str(r.get("why") or ""))
        row = (f"| `{iris_enrich.cell(cid)}` | {iris_enrich.cell(r.get('id'))} {iris_enrich.cell(r.get('kind'))} "
               f"`{iris_enrich.cell(r.get('entity'))}` | {iris_enrich.cell(r.get('question'))} | "
               f"{_TABLE_STATUS.get(str(r.get('status')), str(r.get('status'))).format(hits=r.get('hits'))} | "
               f"{iris_enrich.cell(facts) if facts else 'None'} | {iris_enrich.cell(why) if why else 'None'} |")
        if used + len(row) + 1 > CHECKS_TABLE_MAX:
            left.append(r)
            continue
        kept.append(row)
        used += len(row) + 1
    tail = []
    if left:
        by: dict = {}
        for r in left:
            by[str(r.get("status"))] = by.get(str(r.get("status")), 0) + 1
        tail = ["", f"_{len(left)} unit(s) left out of this table to keep it readable ("
                + ", ".join(f"{s} {n}" for s, n in by.items())
                + "): every unit, with its status and why, is in **Kira — Triage Analysis** §6, its rows on the "
                  "note and file above, and its answer in the store._"]
    return "\n".join(head + [""] + lines + kept + tail)
