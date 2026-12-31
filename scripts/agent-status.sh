#!/usr/bin/env bash
set -uo pipefail
NS="${NS:-aletheia}"
CASES="${CASES:-15}"
KUBE="${KUBE:-kubectl}"

echo "== agent-status: AI completion of the ${CASES} most recent open cases =="
$KUBE -n "${NS}" exec -i deploy/cep-iris-bridge -- \
  env CASES="${CASES}" python - <<'PY'
import os
from agents import iris_enrich as ie, task_kind
try:
    from agents import case_progress
except ImportError:
    print("  UNMEASURED: rebuild agents; this image has no case_progress ladder")
    raise SystemExit(2)

N = int(os.environ.get("CASES", "15"))
_RUNNING: set = set()

# THE QUEUE FIRST, from the scheduler that decided it. The table below lists the NEWEST open cases,
# which is the far end of the walk, so on its own it made a moving queue look stuck.
try:
    import httpx
    _h = httpx.get("http://127.0.0.1:8080/health", timeout=5).json()
    _RUNNING = {str(c) for c in _h.get("kira_running") or []}
    _q = _h.get("queue") or {}
    _run = ", ".join(f"#{c}" for c in _h.get("kira_running") or []) or "nothing"
    print(f"  KIRA RUNNING: {_run}")
    if _q:
        print(f"  QUEUE: {_q.get('eligible', 0)} case(s) waiting for Kira · next: "
              f"{', '.join('#' + str(c) for c in _q.get('head') or []) or '—'} · "
              f"{len(_q.get('exhausted') or [])} handed to an analyst "
              f"{' '.join('#' + str(c) + ' (' + str((_q.get('exhausted_why') or {}).get(str(c)) or 'attempt_cap') + ')' for c in _q.get('exhausted') or [])}"
              f" · sweep {_q.get('sweep_s')}s")
        # PQ1: the queue is ordered by band after aging, FIFO within a band.
        _bands = _q.get("bands") or {}
        if _bands:
            print("  BANDS: " + " · ".join(
                f"{b} {v.get('waiting', 0)} waiting (longest {int(v.get('oldest_waited_s') or 0) // 60} min, "
                f"{v.get('aged_in', 0)} aged in)" for b, v in sorted(_bands.items()))
                  + f" · {_q.get('unranked', 0)} unranked · signals {_q.get('signals')}")
            print("  NEXT BY BAND: " + ", ".join(
                f"#{h.get('case')} {h.get('band') or 'unranked'}"
                + (f" (aged from {h.get('scored')})" if h.get("aged") else "")
                + (f" {int(h['waited_s']) // 60} min" if h.get("waited_s") is not None else "")
                for h in _q.get("head_bands") or []))
    else:
        print("  QUEUE: no sweep has published its state yet (a bridge older than this script, or just started)")
except Exception as e:                                      # noqa: BLE001 — the table still prints
    print(f"  QUEUE: the bridge's /health could not be read ({e!r}) — slot and queue unknown")

try:
    cases = ie.list_open_cases()
except Exception as e:
    print("  cannot list cases:", e); raise SystemExit(1)
# Defensive: list_open_cases is a dual-role tool — on a transport error it can hand back a
# dict ({"error":…}) instead of a list; sorting that would iterate its string keys. Coerce
# to a list of case dicts and bail with a clear message rather than an AttributeError.
if isinstance(cases, dict):
    print("  cannot list cases (got a dict, not a list — IRIS/transport error):",
          str(cases)[:200]); raise SystemExit(1)
cases = [c for c in (cases or []) if isinstance(c, dict)]
# The order itself, as the bridge reads it each sweep: the store's (`case_queue`), the same for
# every reader and across a bridge restart. Every open case with a record is in it; the sweep skips the ones
# running, complete or handed to an analyst (past the attempt cap, or nothing new since its last run).
try:
    _sq = ie.case_queue([{"case_id": c.get("case_id"), "iris_epoch": ie.iris_epoch(c)} for c in cases])
    if not isinstance(_sq, dict) or _sq.get("error"):
        print(f"  STORE ORDER: unreadable ({_sq.get('error') if isinstance(_sq, dict) else _sq})")
    else:
        _o = _sq.get("order") or []
        print("  STORE ORDER: " + (", ".join(
            f"#{e['case_id']} {e['band']}" + (f" (aged from {e['scored']})" if e.get("aged") else "")
            + (f" tried {e['attempts']}" if e.get("attempts") else "") + (" EXHAUSTED" if e.get("exhausted") else "")
            for e in _o[:8]) or "—") + f" · {len(_o)} ranked · {len(_sq.get('absent') or [])} with no record")
except Exception as e:                                      # noqa: BLE001 — the table still prints
    print(f"  STORE ORDER: could not be read ({e!r})")
cases = sorted(cases, key=lambda c: (c.get("case_id") or c.get("id") or 0), reverse=True)[:N]
if not cases:
    print("  (no open cases)"); raise SystemExit

def stall_reason(cid):
    """Pull the Stage/Reason out of the error note instead of telling the operator to open the case.

    27 identical "error note recorded - open the case for the reason" lines is a diagnosis the tool
    already has and refuses to give: `_error_note` writes `- **Stage:** \`plan\`` and
    `- **Reason:** ...` into the note body. Opening 27 cases by hand to read one word each is how a
    stall stays undiagnosed for a whole session."""
    import re as _re
    for title in ("Kira — Orchestration Error", "Kira — Dispatch Error"):
        try:
            body = ie.get_note_body(cid, title)
            st = _re.search(r"\*\*Stage:\*\*\s*`([^`]+)`", body)
            rs = _re.search(r"\*\*Reason:\*\*\s*`?([^`\n]+)", body)
            bk = _re.search(r"\*\*Breakers:\*\*\s*local=`?([^`\s]+)`?\s*.\s*fallback=`?([^`\s]+)", body)
            if st or rs:
                stage = st.group(1) if st else "?"
                # The BREAKER STATES first, then prose. The reason for a plan stall is
                # "both endpoints exhausted on heavy task: local=X fallback=Y" and the old `[:44]` cut it
                # at "…on heavy task: loca" — losing both states, which are the entire diagnosis. Which
                # lane refused is the answer; the sentence around it is not.
                why = _re.findall(r"\*\*Last (local|fallback) failure:\*\*\s*`([^`]*)`", body)
                if bk:
                    return (f"STALLED at {stage} · breakers local={bk.group(1)} "
                            f"fallback={bk.group(2)}" + "".join(f" · last {l}: {w}" for l, w in why))
                return f"STALLED at {stage}: {(rs.group(1) if rs else '')[:58]}"
        except Exception:
            pass
    return None

tot = {}
print(f"  {'CASE':<6} {'VERDICT':<12} {'AGENT TASKS':<13} {'ANALYST':<9} REASON / NOTES")
print("  " + "-" * 92)
for c in cases:
    cid = c.get("case_id") or c.get("id")
    # STRICT reads. `list_case_tasks` answers `[]` for an unreadable board, and the ladder then reads it as
    # "every agent task is finished": a case IRIS would not serve rendered as `COMPLETE  0/0 done`.
    _board, _notes = ie.case_tasks_or_error(cid), ie.list_case_notes(cid)
    _rows = _notes.get("notes") if isinstance(_notes, dict) and not _notes.get("error") else None
    if _board.get("error") or not isinstance(_rows, list):
        tot["UNREADABLE"] = tot.get("UNREADABLE", 0) + 1
        print(f"  #{str(cid):<5} {'UNREADABLE':<12} {'?/? done':<13} {'?':>2} to-do  IRIS would not serve this "
              f"case's {'task board' if _board.get('error') else 'notes'}: {_board.get('error') or _notes}")
        continue
    tasks = _board.get("rows") or []
    an_todo = sum(1 for t in tasks if task_kind.is_platform(t) and task_kind.is_response(t.get("task_title"))
                  and t.get("task_status_id") != ie.TASK_DONE)
    # One ladder for this tool and `make agent-stats` (`case_progress.verdict`).
    r = case_progress.verdict({str(n.get("title") or "") for n in _rows if isinstance(n, dict)}, tasks,
                              ie.TASK_DONE, running=str(cid) in _RUNNING)
    v, why = r["verdict"], r["why"]
    if v == "STALLED":
        why = stall_reason(cid) or why
    tot[v] = tot.get(v, 0) + 1
    at = f"{r['done']}/{r['done'] + len(r['open'])} done"
    print(f"  #{str(cid):<5} {v:<12} {at:<13} {an_todo:>2} to-do  {why}")
print("  " + "-" * 92)
print("  totals:", " - ".join(f"{k}={v}" for k, v in tot.items()))
if tot.get("UNREADABLE"):
    print(f"  ⚠ {tot['UNREADABLE']} case(s) UNREADABLE — their boards were not judged and are in no")
    print("     verdict above. That is a fault in the IRIS read, not in the agents.")
print("  NOTE: ANALYST 'to-do' = the 4 response tasks (Containment->Lessons) are YOURS by")
print("        design, not an agent miss. COMPLETE counts only the agent-owned tasks.")
print(f"        This is the {N} most-recent OPEN cases — a FINISHED case is CLOSED and drops out")
print("        of this view; for the true completion RATE over ALL cases run: make agent-stats.")
PY
rc=$?
if [ "${rc}" -ne 0 ]; then
  echo "  (skipped — is cep-iris-bridge Running? check: make debug-all section 2)"
  exit 1
fi
