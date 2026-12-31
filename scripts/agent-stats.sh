#!/usr/bin/env bash
set -uo pipefail
NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"          # see agent-status.sh — one override across all three scripts

if [ "${AGENT_STATS_JSON:-0}" != 1 ]; then
  echo "== Aletheia AI agent performance =="
fi
$KUBE -n "${NS}" exec -i deploy/cep-iris-bridge -- \
  env AGENT_STATS_JSON="${AGENT_STATS_JSON:-0}" AGENT_STATS_EPOCH="${AGENT_STATS_EPOCH:-}" python - <<'PY'
import io
import json
import os
import re
import sys
import time
from datetime import datetime
from agents import iris_enrich as ie, task_kind
try:
    from agents import case_progress
except ImportError:
    print("UNMEASURED: rebuild agents; this image has no case_progress ladder", file=sys.stderr)
    raise SystemExit(2)

snapshot_mode = os.getenv("AGENT_STATS_JSON") == "1"
snapshot_rows, snapshot_complete = [], True
snapshot_started = time.time()
if snapshot_mode:
    try:
        from agents.queue_snapshot import case_sample
    except ImportError:
        print("UNMEASURED: rebuild agents; this image has no queue snapshot reader", file=sys.stderr)
        raise SystemExit(2)
    if not os.getenv("AGENT_STATS_EPOCH", "").strip():
        print("EPOCH is required; use one label until the IRIS store is reset/restored", file=sys.stderr)
        raise SystemExit(2)
    snapshot_output, sys.stdout = sys.stdout, io.StringIO()

def _ts(s):
    s = str(s or "")
    for f in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            return datetime.strptime(s[:26], f)
        except Exception:
            pass
    return None

def _note_body(cid, title):
    """A note's body, "" when the case has no such note, None when the read FAILED. An unreadable
    note says nothing about what it holds: whatever its body would have counted is UNMEASURED for
    that case, and one failed read must not end the report for every other case."""
    try:
        body = ie.get_note_body(cid, title)
    except Exception:
        return None
    return (body or "") if isinstance(body, str) or body is None else None

# Read open AND closed cases, retaining transport and shape failures. The legacy
# list_all_cases() collapses them to [], which cannot establish an empty cohort.
if not hasattr(ie, "all_cases_or_error"):
    print("UNMEASURED: rebuild agents; this image has no strict all-case reader", file=sys.stderr)
    raise SystemExit(2)
_case_read = ie.all_cases_or_error()
cases_raw = _case_read.get("rows") if isinstance(_case_read, dict) and not _case_read.get("error") else _case_read
if not isinstance(cases_raw, list):
    print("cases unavailable — IRIS/transport error:", str(cases_raw)[:200], file=sys.stderr)
    raise SystemExit(2)
cases = [c for c in (cases_raw or []) if isinstance(c, dict)]
snapshot_complete = len(cases) == len(cases_raw)
# Who closed each closed case, as the case state store records it (design G6): the fold's reason, or the
# analyst's. A close it has not recorded yet is the snapshot's UNKNOWN.
_closers = {}
if cases:
    _life = ie.case_lifecycle([{"case_id": c.get("case_id") or c.get("id"), "iris_epoch": ie.iris_epoch(c),
                                "closed": True} for c in cases if c.get("case_close_date") or c.get("close_date")])
    for _e in (_life.get("cases") or []) if isinstance(_life, dict) and not _life.get("error") else []:
        if not _e.get("recorded"):
            _closers[int(_e["case_id"])] = ie.CLOSE_ANALYST
        elif _e.get("state") == "closed":
            _closers[int(_e["case_id"])] = _e.get("close_reason") or ie.CLOSE_ANALYST
if not cases and not snapshot_mode:
    print("  (no cases)"); raise SystemExit

# `seeded` vs `asg`: the 6 playbook tasks are created when the CASE is created, before any agent is
# dispatched, so counting them as assigned work made VERA read "498 assigned / 0 done — 0%" on a run
# where the agents were merely behind. Tasks on a case Kira has not orchestrated yet are analyst-
# workable INVENTORY; only tasks on an orchestrated case are agent debt, and DONE% is over those.
AG = {"TORA": {"asg": 0, "done": 0, "seeded": 0}, "checks": {"asg": 0, "done": 0, "seeded": 0},
      "VERA": {"asg": 0, "done": 0, "seeded": 0}}
analyst_open = 0
# Boards IRIS would not serve. Counted apart because a case that contributed no task rows because
# nobody could read them is not the same as a case with no work on it, and averaging the second
# over the first is how a DONE% stays high while the reads are failing.
unreadable = 0
durations = []                     # seconds, done agent tasks with parseable open+update
kira = {"orchestrated": 0, "completed": 0, "orch_err": 0, "disp_err": 0}
task_err_cases = 0
# WHAT HAPPENED TO THE QUERIES KIRA HANDED TORA, per TASK. TORA runs exactly the query it is given:
# a query that cannot answer as written comes back as a HAND-BACK with a declared `why_code`, Kira
# rewrites it once, and what it cannot fix goes to VERA as a failed question. A query that ran as
# written and matched nothing is a TESTED NEGATIVE — an answer, not a failure. None of these shows
# in the error rate, which counts Kira CRASHING. Read off the mark `iris_enrich.outcome_mark` puts on
# each breadth task of the Findings & Synthesis note, through its own reader, so this script and the
# writer cannot drift apart by wording. An image whose `iris_enrich` has no reader is UNMEASURED.
tora_outcome = ie.outcome_counts("") if hasattr(ie, "outcome_counts") else None
tora_outcome_cases = 0
# Concluded cases whose note carries no mark are out of every count below, so how many is printed:
# in a population of old and new notes the counts are over the marked cases only.
tora_outcome_unmarked = 0
# A note that could not be read is neither: it may carry marks, so it is not "unmarked".
tora_outcome_unreadable = 0
# Who acts on each code. A code TORA adds later is still counted and printed — without an owner line.
_WHY_OWNER = {
    "no-query":           "the task reached TORA with no query — whoever built the task sent none",
    "no-window":          "no incident window ON THE ALERT — nothing about a query can fix it",
    "engine-refused":     "the store refused the statement — planner prompt/grammar",
    "unknown-field":      "a field no index has — Kira's field list",
    "ill-typed":          "a clause its field's type cannot hold — the query could not run as written",
    "entity-not-in-case": "a host/address/account the case never held — the plan invented its subject",
    "unavailable":        "a store never judged it (ClickHouse not answering) — store health",
    "backpressure":       "ClickHouse was FULL — the server never read the query; load, not a fault",
}
# KIRA'S OWN STATEMENTS, judged before any ran: the plan's lake SQL held to the case's
# entity table (`kira_agent._entity_check`, the reader TORA and VERA judge by). A refused statement
# never reaches TORA, so none of it is in the outcomes above. Read off the one `[kira-plan-check: …]`
# mark on the same Findings & Synthesis note, through its own reader, so the plan-time and the
# dispatch-time counts are over the same cases. A kind is `<store>.<code>`.
plan_check = ie.plan_check_counts("") if hasattr(ie, "plan_check_counts") else None
plan_cases = plan_cases_refused = plan_unmarked = 0
plan_tenants: dict = {}
# `os` names a mark written while Kira still planned Lucene (before OpenSearch left on 2026-12-14).
_STORE = {"os": "Lucene (older marks)", "ch": "lake SQL", "task": "task field"}
_KIND_WORDS = {
    "say-again":           "lake SQL outside the standard phraseology — SAY AGAIN, unread and unrun",
    "invented":            "a value no entry of the case's entity table holds — an invented subject",
    "unknown-placeholder": "an id the table does not list, or a brace word no code fills",
    "other-spelling":      "another spelling of an entry — code writes the one the stores hold",
    "wrong-column":        "an entry asked of a column that never holds its kind",
    "joined-column":       "equality on a lake column that joins every value an event carries",
    "pattern":             "a wildcard, regex, range or block selecting a subject — it pins none",
    "bare-id":             "an id without braces, read as a value",
    "not-a-target":        "a sensor or infrastructure entry as what the task is about",
    "unwritable":          "code could not write the table's values into the statement",
    "unreadable":          "a statement the reader could not read for its subjects",
}


def _add(into: dict, got: dict) -> None:
    """`got`'s counts added into `into`: numbers, and maps of numbers one level down."""
    for k, v in got.items():
        if isinstance(v, dict):
            bucket = into.setdefault(k, {})
            for kk, n in v.items():
                bucket[kk] = bucket.get(kk, 0) + n
        elif isinstance(v, int) and not isinstance(v, bool):
            into[k] = into.get(k, 0) + v


# KIRA'S RUNNING LIST, read ONCE, before the cases. A case Kira is re-running carries the last run's
# Findings and Final Report beside this run's To-Do tasks, which the ladder below read as STRANDED —
# a permanent fault — while the case was being worked (lab #62). The source `make agent-status`
# prints as KIRA RUNNING: the bridge's read of Kira's /health at its last sweep. Unreadable, it is
# None and no case is called RUNNING.
h, h_error = {}, None
try:
    import httpx
    h = httpx.get("http://localhost:8080/health", timeout=5).json()
    if not isinstance(h, dict):
        raise ValueError(f"/health answered a {type(h).__name__}, not an object")
except Exception as e:
    h, h_error = {}, e
kira_running = ([str(x) for x in h["kira_running"]] if isinstance(h.get("kira_running"), list)
                else None)
running_ids: list = []
stranded_ids: list = []
stranded_open: dict = {}
verdict = {"COMPLETE": 0, "PARTIAL": 0, "RUNNING": 0, "HANDOFF": 0, "STRANDED": 0, "STALLED": 0,
           "UNEXPLAINED": 0, "FOLDED": 0, "NOT-STARTED": 0}

for c in cases:
    cid = c.get("case_id") or c.get("id")
    if not cid:
        snapshot_complete = False
        continue
    # Read the Kira notes FIRST: whether this case was ever dispatched decides how to read its
    # tasks (agent debt vs seeded inventory), so it cannot be resolved after the task loop.
    try:
        _notes = ie.list_case_notes(cid)
        _b = ie.case_tasks_or_error(cid)
    except Exception as e:
        _notes = _b = {"error": str(e)}
    _note_rows = _notes.get("notes") if isinstance(_notes, dict) else None
    _readable_notes = (isinstance(_note_rows, list) and not _notes.get("error")
                       and all(isinstance(n, dict) and n.get("title") for n in _note_rows))
    _titles = {n["title"] for n in _note_rows} if _readable_notes else set()
    if snapshot_mode:
        _is_closed = bool(c.get("case_close_date") or c.get("close_date"))
        _close_reason = _closers.get(int(cid), "") if _is_closed and str(cid).isdigit() else ""
        # Why the case closed decides SUPERSEDED from CLOSED; unrecorded, the sample is the reader's UNKNOWN.
        _listing = _notes if (_close_reason or not _is_closed) else {"error": "the store has not recorded who closed it"}
        _sample = case_sample(c, _b, _listing, ie.TASK_DONE, _close_reason)
        snapshot_rows.append(_sample)
        snapshot_complete = snapshot_complete and _sample["state"] != "UNKNOWN"
    if (not _readable_notes or not isinstance(_b, dict) or _b.get("error")
            or not isinstance(_b.get("rows"), list)
            or any(not isinstance(t, dict) or t.get("task_status_id") is None for t in _b["rows"])):
        unreadable += 1
        continue
    triage = "Kira — Triage Analysis" in _titles
    synth = "Kira — Findings & Synthesis" in _titles
    report = "Final Incident Report" in _titles
    oe = "Kira — Orchestration Error" in _titles
    de = "Kira — Dispatch Error" in _titles
    _task_err = "Agent Task Errors" in _titles
    if _task_err:
        task_err_cases += 1
    if synth and tora_outcome is not None:
        # The same note the ANALYST reads on the case, not a second spelling of the fact.
        _findings = _note_body(cid, "Kira — Findings & Synthesis")
        _oc = ie.outcome_counts(_findings or "")
        if _findings is None:
            tora_outcome_unreadable += 1
        elif _oc["tasks"]:
            tora_outcome_cases += 1
            _add(tora_outcome, _oc)
        else:
            tora_outcome_unmarked += 1
        if plan_check is not None and _findings is not None:
            _pc = ie.plan_check_counts(_findings)
            if _pc["marks"]:
                plan_cases += 1
                _add(plan_check, _pc)
                _tn = plan_tenants.setdefault(_pc["tenant"] or "?",
                                              {"cases": 0, "written": 0, "refused": 0})
                _tn["cases"] += 1
                _tn["written"] += sum(_pc["written"].values())
                _tn["refused"] += sum(_pc["refused"].values())
                plan_cases_refused += 1 if _pc["refused"] else 0
            else:
                plan_unmarked += 1
    dispatched = triage or synth or report or oe or de

    # ONE read, and a STRICT one. The verdict below needs the same list to name a STRANDED case's
    # open phases, and fetching it twice would be a second IRIS request per case for a list already
    # in hand. Strict because `list_case_tasks` answers `[]` for an unreadable board: the case then
    # contributed no assigned work to any agent's row while still counting in `cases`, so DONE%
    # was computed over a denominator that had quietly shrunk.
    _tasks = _b.get("rows") or []
    for t in _tasks:
        done = t.get("task_status_id") == ie.TASK_DONE
        if not task_kind.is_platform(t):          # an analyst's own task — a request among them — is no agent work
            continue
        if task_kind.is_response(t.get("task_title")):
            analyst_open += 0 if done else 1
            continue
        # A playbook's check task holds a batch of check units, not one breadth question.
        who = ("checks" if getattr(task_kind, "checks_domain", lambda _t: None)(t.get("task_title")) else
               "TORA" if task_kind.owner_role(t.get("task_title")) == "tora" else "VERA")
        if not dispatched:
            # Seeded at case creation, no agent has been handed this case yet. Counting it as
            # assigned-and-not-done reports a queue as a failure.
            AG[who]["seeded"] += 1
            continue
        AG[who]["asg"] += 1
        if done:
            AG[who]["done"] += 1
            od, lu = _ts(t.get("task_open_date")), _ts(t.get("task_last_update"))
            if od and lu and lu >= od:
                durations.append((lu - od).total_seconds())
    if triage or synth or report:
        kira["orchestrated"] += 1
    if synth and report:
        kira["completed"] += 1
    kira["orch_err"] += 1 if oe else 0
    kira["disp_err"] += 1 if de else 0

    # One ladder for this tool and `make agent-status` (`case_progress.verdict`).
    _v = case_progress.verdict(_titles, _tasks, ie.TASK_DONE,
                               running=kira_running is not None and str(cid) in kira_running,
                               folded=str(cid).isdigit() and _closers.get(int(cid)) == ie.CLOSE_SUPERSEDED)
    verdict[_v["verdict"]] = verdict.get(_v["verdict"], 0) + 1
    if _v["verdict"] == "RUNNING":
        running_ids.append(cid)
    elif _v["verdict"] == "STRANDED":
        stranded_ids.append(cid)
        stranded_open[cid] = _v["open"]

def pct(a, b):
    return f"{(100*a//b) if b else 0}%"

if unreadable:
    print(f"  ⚠ {unreadable} case(s) had an UNREADABLE task board or notes and are in none of the per-agent")
    print("     numbers above — DONE% is over the cases that could be read, not over all of them.")
_closed = sum(1 for c in cases if c.get("case_close_date"))
print(f"  cases: {len(cases)} ({_closed} closed/done · {len(cases) - _closed} open)  ·  "
      + " · ".join(f"{k} {v}" for k, v in verdict.items() if v))
if kira_running:
    _apart = [c for c in kira_running if c not in {str(x) for x in running_ids}]
    print(f"  RUNNING {verdict['RUNNING']} — Kira is working "
          + " · ".join(f"#{c}" for c in kira_running[:8])
          + (f" (+{len(kira_running) - 8})" if len(kira_running) > 8 else "")
          + " now, as the bridge's last sweep read it.")
    print("    Judged when the run ends: until then a re-run case shows the last run's report beside")
    print("    this run's open tasks." + (f" {len(_apart)} of these are in no verdict above (unread, or "
                                          f"not in the case list)." if _apart else ""))
if verdict["STRANDED"]:
    _ids = " · ".join(f"#{c}" for c in stranded_ids[:8])
    print(f"  ⚠ STRANDED {verdict['STRANDED']} — {_ids}: a Final Report beside agent task(s) still open, and")
    print("    NOTHING recorded as failed. A Final Report is written only when every agent task is Done, so")
    print("    these tasks arrived after it (a fold, an absorb) or the report predates that rule. The bridge")
    print("    re-queues such a case until BRIDGE_KIRA_MAX_ATTEMPTS, then reads it HANDOFF; one that stays")
    print("    STRANDED across sweeps is not being re-queued — `make agent-status` STORE ORDER says where it is.")
    for _c in stranded_ids[:8]:
        _t = stranded_open.get(_c) or []
        _shown = " · ".join(_t[:4]) + (f" (+{len(_t) - 4})" if len(_t) > 4 else "")
        print(f"      #{_c}: {len(_t)} open — {_shown or 'none readable'}")
    print("    Open one:  make case-summary CASE=<id>")
    if kira_running is None:
        print("    ⚠ Kira's running list was not read ("
              + (f"{h_error}" if h_error is not None else "this bridge's /health has no kira_running")
              + "), so a case Kira")
        print("      is re-running now is counted STRANDED here; `make agent-status` (KIRA RUNNING) says which.")
print()
print(f"  {'AGENT':<7} {'ASSIGNED':>8} {'DONE':>6} {'OPEN':>6} {'DONE%':>6} {'SEEDED':>7}   role")
print("  " + "-" * 72)
print(f"  {'Kira':<7} {kira['orchestrated']:>8} {kira['completed']:>6} "
      f"{kira['orchestrated']-kira['completed']:>6} {pct(kira['completed'],kira['orchestrated']):>6} "
      f"{'—':>7}   orchestrations")
for who, role in (("TORA", "breadth micro-tasks"), ("checks", "TORA: one task a playbook, its check units"),
                  ("VERA", "deep-dive + phases")):
    a = AG[who]
    print(f"  {who:<7} {a['asg']:>8} {a['done']:>6} {a['asg']-a['done']:>6} "
          f"{pct(a['done'],a['asg']):>6} {a['seeded']:>7}   {role}")
print(f"  {'analyst':<7} {analyst_open:>8} {'—':>6} {analyst_open:>6} {'—':>6} {'—':>7}   "
      f"[Response] tasks (yours by design)")
_seeded = AG["TORA"]["seeded"] + AG["checks"]["seeded"] + AG["VERA"]["seeded"]
if _seeded:
    print(f"  SEEDED = the {_seeded} playbook task(s) on cases Kira has not orchestrated yet. They are")
    print("           created with the CASE so an analyst can work it by hand — a queue, not a miss;")
    print("           DONE% above is over DISPATCHED work only. Backlog draining? watch it fall.")
print()

total_err = kira["orch_err"] + kira["disp_err"]
denom = kira["orchestrated"] + kira["orch_err"] + kira["disp_err"]
print(f"  errors:   Kira orchestration {kira['orch_err']} · dispatch {kira['disp_err']} "
      f"· error-rate {pct(total_err, denom)} of orchestration attempts")
print(f"            cases with an 'Agent Task Errors' note (failed TORA/VERA tasks): {task_err_cases}")
# NOT in the error rate above, whatever that rate reads: it counts Kira CRASHING, and a query that
# came back unanswered leaves Kira running.
if tora_outcome is None:
    print("  TORA task outcomes: UNMEASURED — this image's iris_enrich has no outcome reader; "
          "rebuild agents.")
elif not tora_outcome["tasks"]:
    print("  TORA task outcomes: UNMEASURED — no Findings & Synthesis note carries a "
          f"`[tora-outcome: …]` mark ({tora_outcome_unmarked} concluded case(s) read),")
    print("            so this is no reading of zero hand-backs: the notes predate the mark, or no "
          "case has concluded.")
else:
    _st, _hb, _rw = tora_outcome["state"], tora_outcome["handed_back"], tora_outcome["rewrite"]
    _words = {"rows": "returned rows",
              "tested-negative": "TESTED NEGATIVE — ran as written, 0 rows: an answer, not a failure",
              "no-logs": "0 rows where every store counted 0 records of the entity — missing telemetry, not a negative",
              "logs-unknown": "0 rows where no store counted the entity's records — UNKNOWN (BLIND), not a negative",
              "handed-back": "ended HANDED BACK — nothing ran in its place, no answer",
              "failed": "failed",
              "void": "0 rows from a query the store did NOT run as written — not evidence of absence",
              "empty": "0 rows from a result naming no store asked — not shown to be tested"}
    print(f"  TORA task outcomes: {tora_outcome['tasks']} breadth task(s) on {tora_outcome_cases} "
          f"case(s) — NOT counted in the rate above")
    if tora_outcome_unmarked:
        print(f"            {tora_outcome_cases} of {tora_outcome_cases + tora_outcome_unmarked} "
              f"concluded case(s) carry marks; {tora_outcome_unmarked} UNMEASURED and in none of "
              "the counts below (their notes predate the mark, or the case had no breadth task)")
    for _k in list(_words) + sorted(set(_st) - set(_words)):
        if _st.get(_k):
            print(f"              {_st[_k]:>4}  {_words.get(_k, _k)}")
    print(f"            hand-backs of the planned query, by why_code: {sum(_hb.values())}"
          + (" — who acts on each:" if _hb else ""))
    for _k, _n in sorted(_hb.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"              {_n:>4}  {_k:<19} "
              f"{_WHY_OWNER.get(_k, 'a code this script has no owner line for — read the note')}")
    if _hb:
        # Per store: an older mark may name Kira's Lucene, which failed for other reasons than its SQL.
        # `.get`: an image older than the store token has no such bucket, and every hand-back on it
        # names no store.
        _eng = tora_outcome.get("engine") or {}
        _none = sum(_hb.values()) - sum(_eng.values())
        print("            by the store whose statement was handed back: "
              + " · ".join(f"{_STORE.get(_s, _s)} {_n}" for _s, _n in sorted(_eng.items()))
              + (f"{' · ' if _eng else ''}{_none} naming no store (no statement, or a mark older "
                 f"than the store)" if _none else ""))
    print(f"            Kira's rewrites: {_rw.get('answered', 0)} succeeded (the rewrite answered) · "
          f"{_rw.get('failed', 0) + _rw.get('none-produced', 0)} failed"
          + (f" ({_rw['none-produced']} of them produced no rewrite, so nothing was dispatched)"
             if _rw.get("none-produced") else ""))
    for _key, _what in (("rewrite_handed_back", "rewrites TORA handed back again, by why_code"),
                        ("rewrite_refused", "rewrites Kira's own entity check refused, none run, "
                                            "by kind")):
        if tora_outcome.get(_key):
            print(f"              {_what}: " + " · ".join(
                f"{_k} {_n}" for _k, _n in sorted(tora_outcome[_key].items(),
                                                  key=lambda kv: (-kv[1], kv[0]))))
    print(f"            questions sent to VERA: {tora_outcome['to_vera']}")
if tora_outcome_unreadable:
    print(f"            ⚠ {tora_outcome_unreadable} concluded case(s) had a Findings & Synthesis note that "
          "could NOT BE READ —")
    print("              UNMEASURED and in none of the outcome counts: neither a case without marks "
          "nor one without hand-backs.")
if plan_check is None:
    print("  Kira's statements: UNMEASURED — this image's iris_enrich has no plan-check reader; "
          "rebuild agents.")
elif not plan_cases:
    print("  Kira's statements: UNMEASURED — no Findings & Synthesis note carries a "
          f"`[kira-plan-check: …]` mark ({plan_unmarked} concluded case(s) read),")
    print("            so this is no reading of zero refusals: the notes predate the mark, or no case "
          "has concluded.")
else:
    _w, _r = plan_check["written"], plan_check["refused"]
    _tw, _tr = sum(_w.values()), sum(_r.values())
    print(f"  Kira's statements, held to the case's entity table BEFORE dispatch: {_tw} written on "
          f"{plan_cases} case(s), {_tr} refused ({pct(_tr, _tw)}) — none of those reached TORA")
    if plan_unmarked:
        print(f"            {plan_cases} of {plan_cases + plan_unmarked} concluded case(s) carry the "
              f"mark; {plan_unmarked} UNMEASURED and in none of the counts below")
    for _s in sorted(set(_w) | set(_r)):
        print(f"              {_r.get(_s, 0):>4} of {_w.get(_s, 0):<4} {_STORE.get(_s, _s):<9} "
              f"refused ({pct(_r.get(_s, 0), _w.get(_s, 0))})")
    print(f"            per case: {_tr / plan_cases:.2f} refused statement(s) · {plan_cases_refused} "
          f"of {plan_cases} case(s) had one or more")
    _kinds: dict = {}
    for _sk, _n in plan_check["kinds"].items():
        _s, _, _kind = _sk.partition(".")
        _row = _kinds.setdefault(_kind, {})
        _row[_s] = _row.get(_s, 0) + _n
    print(f"            refusals by kind, once per task and store: {sum(plan_check['kinds'].values())}"
          + (" — what each one is:" if _kinds else ""))
    for _kind, _row in sorted(_kinds.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        print(f"              {sum(_row.values()):>4}  {_kind:<19} "
              f"{_KIND_WORDS.get(_kind, 'a kind this script has no line for — read the Triage note')}  ("
              + " · ".join(f"{_STORE.get(_s, _s)} {_n}" for _s, _n in sorted(_row.items())) + ")")
    print(f"            tasks: {plan_check['tasks']} judged · {plan_check['refused_tasks']} refused · "
          f"{plan_check['recovered']} corrected by the one re-ask · {plan_check['still']} still "
          f"refused, not dispatched")
    print("            per tenant: " + " · ".join(
        f"{_t} {_v['refused']} of {_v['written']} refused ({pct(_v['refused'], _v['written'])}) on "
        f"{_v['cases']} case(s)" for _t, _v in sorted(plan_tenants.items())))

if durations:
    durations.sort()
    n = len(durations)
    p50 = durations[n // 2]
    p95 = durations[min(n - 1, int(n * 0.95))]
    print(f"  task time: n={n} done · avg {sum(durations)/n:.0f}s · p50 {p50:.0f}s · p95 {p95:.0f}s "
          f"(IRIS open->done)")
else:
    print("  task time: IRIS task timestamps unavailable — per-call latency_ms is in the agent logs "
          "(enable a metrics index for aggregation).")

try:
    # The one /health read, made before the cases for Kira's running list.
    if h_error is not None:
        raise h_error
    up = time.time() - float(h.get("started", time.time()))
    per_h = (h.get("cases", 0) / up * 3600) if up > 0 else 0
    print(f"  throughput: bridge up {up/3600:.1f}h · cases {h.get('cases',0)} · reconciled "
          f"{h.get('reconciled',0)} · campaigns {h.get('campaigns',0)} · ~{per_h:.1f} cases/h")
    # ARRIVAL vs DRAIN, same window. A NOT-STARTED count alone cannot tell a queue that is moving
    # from one that never will: 157 of 182 reads identically whether the backlog clears in an hour
    # or grows forever. Both rates are since this bridge started, which is the only reason they can
    # be subtracted. `kira_dispatched` is absent on a bridge older than the counter — that is not
    # zero dispatches, and it says so instead of computing a deficit from a missing key.
    if "kira_dispatched" not in h:
        print("  dispatch: UNMEASURED — this bridge predates the dispatch counters.")
    else:
        # OUTCOMES, NOT A VERDICT. These used to be subtracted from `cases` to declare whether the
        # queue grows, and the two are different populations: `cases` counts what THIS bridge
        # opened, while a dispatch can be a retry of an old case, a hunt-created case or a campaign
        # member, and the reconcile sweep re-drives the same case more than once. A rate computed
        # from cold boot also cannot be extrapolated over a corpus that arrived in one burst.
        _acc, _rej = h.get("kira_dispatched", 0), h.get("kira_dispatch_rejected", 0)
        _unk, _fail = h.get("kira_dispatch_unknown", 0), h.get("kira_dispatch_failed", 0)
        print(f"  dispatch outcomes since this bridge started: {_acc} ACCEPTED (2xx) · {_rej} "
              f"REFUSED (4xx/5xx) · {_unk} no answer inside the client budget · {_fail} unreachable")
        if _unk:
            # `/orchestrate` registers the run and answers 202 at once, so a lost answer means Kira's
            # event loop was blocked or the pod was restarting — not that a run is long.
            print("            ⚠ a dispatch got no answer: `/orchestrate` answers 202 at once, so Kira "
                  "was blocked or\n            restarting. The bridge's next sweep reads Kira's running "
                  "list (`/health`) to tell.")
        if _rej or _fail:
            print("            a refused or unreachable dispatch leaves the case with nothing "
                  "working it — each\n            one wrote a `Kira — Dispatch Error` note on its "
                  "case; those are the ones to open.")
        print("  backlog: UNMEASURED — a queue delta needs two snapshots of the SAME population "
              "(unique\n           cases eligible for work, with supersession and reopen resolved), "
              "and this reads one\n           snapshot of arrivals against a count of dispatch "
              "attempts. Those do not subtract.")
except Exception as e:
    print(f"  throughput: bridge /health unreadable ({e})")
if snapshot_mode:
    sys.stdout = snapshot_output
    print(json.dumps({"schema": 1, "epoch": os.environ["AGENT_STATS_EPOCH"],
                      "started_at": snapshot_started, "finished_at": time.time(),
                      "bridge_started": h.get("started"), "complete": snapshot_complete,
                      "cases": snapshot_rows}, ensure_ascii=False))
    if not snapshot_complete:
        raise SystemExit(2)
PY
rc=$?
if [ "${rc}" -ne 0 ]; then
  echo "  agent-stats could not complete its read (exit ${rc}); see the reported error." >&2
  exit "${rc}"
fi
