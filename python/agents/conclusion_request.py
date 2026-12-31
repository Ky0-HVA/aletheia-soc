"""What goes to iris-mcp with a run's conclusion, what is read there instead, and what is said when none was stored.

`iris_enrich.conclude_case` is one MCP call, and a server refuses a request past `mcp_common.MAX_REQUEST_BYTES`. So
nothing in it grows with the incident unbounded: an incident's members, with their source events, are read from the
store by the call itself (`members_now`), and the log rows of the run's findings are bounded together (`with_rows`). A
run that stored no conclusion records why (`failure`), and the bridge's re-queue row states it (`words`). The reads are
the caller's; nothing here does I/O.
"""
from __future__ import annotations

import json
import logging

from agents import task_kind
from mcp_common import MAX_REQUEST_BYTES

log = logging.getLogger("aletheia.conclusion_request")

MEMBER_KEYS = ("campaign_member_alerts", "campaign_members", "campaign_members_total",
               "campaign_member_alerts_reduced", "campaign_member_alerts_omitted")
ROWS_MAX_BYTES = MAX_REQUEST_BYTES // 2


def without_members(alert: dict) -> dict:
    """A case's alert as `conclude_case` is sent it: an incident's without its members, any other as it is."""
    return {k: v for k, v in alert.items() if k not in MEMBER_KEYS} if alert.get("campaign") else alert


def members_now(alert: dict, record) -> tuple:
    """`(alert, None)`, an incident's alert sent without its members with what the store holds of them NOW — them, the
    worst severity, every technique — so a detection absorbed while the run worked is in its conclusion; any other alert
    as it is. `(alert, error answer)` when `record` (`iris_enrich.case_record` of the case) cannot be read: a conclusion
    is not written over an incident without its members."""
    if not isinstance(alert, dict) or not alert.get("campaign") or MEMBER_KEYS[0] in alert:
        return alert, None
    rec = record()
    if rec.get("error"):
        return alert, dict(rec, error=f"conclude_case refused: the incident's members could not be read ({rec['error']})")
    return {**alert, **{k: rec["alert"][k] for k in (*MEMBER_KEYS, "severity_id", "mitre_techniques")
                        if k in rec["alert"]}}, None


def with_rows(findings: list, read, limit: int = ROWS_MAX_BYTES) -> list:
    """The findings, each with the log rows its evidence file holds (`read(file id)`) for the report's §11: an assertion
    carries the lines that support it. A file that cannot be read costs its own rows, never the report. Past `limit`
    bytes together a finding goes without any of its rows, never with some: §11 names the file that holds them."""
    out, used, left = [], 0, []
    for f in findings:
        f = dict(f) if isinstance(f, dict) else f
        out.append(f)
        file = f.get("evidence_file") if isinstance(f, dict) else None
        if not isinstance(file, dict) or not file.get("id"):
            continue
        try:
            rows = read(file["id"])
        except Exception as e:                                    # noqa: BLE001
            log.warning("[conclusion] evidence file %s unreadable for the report (%r) — §11 carries the groups without "
                        "its rows", file.get("name"), e)
            continue
        size = len(json.dumps(rows, ensure_ascii=False, default=str).encode("utf-8", "replace"))
        if used + size > limit:
            left.append(str(file.get("name") or file["id"]))
            continue
        f["rows"], used = rows, used + size
    if left:
        log.warning("[conclusion] the rows of %d finding(s) are not in the report, past %d bytes together — they are whole "
                    "in %s", len(left), limit, ", ".join(left))
    return out


def failure(got, seconds: float) -> dict:
    """Why a run that reached its conclusion did not conclude the case, from what `conclude_case` answered (`got`) after
    `seconds`: `{"step", "seconds", "error", "error_kind"}`. A verdict row that is stored all the same is finished by
    the bridge's sweep (`iris_enrich.finish_conclusion`); a case with none is re-queued."""
    said = got if isinstance(got, dict) else {"error": str(got)}
    error = said.get("error") or ("its verdict row is stored; " + ", ".join(
        f"{k}={said.get(k)}" for k in ("note", "line", "silent")) if "note" in said else "an answer that says nothing")
    return {"step": "conclude_case", "seconds": round(seconds, 1), "error": str(error),
            "error_kind": str(said.get("error_kind") or "")}


def words(agent_tasks: list, q: dict, verdict: dict | None) -> str:
    """Why a case whose agent work is done runs again, as far as the store tells: its last run's verdict row is stored
    and the rest of its conclusion is not, or none is, with the step that failed as Kira recorded it (`unconcluded`)."""
    run, why = str(q.get("auto_dispatch_id") or q.get("dispatch_id") or ""), q.get("unconcluded")
    n = sum(1 for t in agent_tasks or [] if not task_kind.is_response(t.get("task_title")))
    done = f"all {n} agent task(s) are Done" if n else "the case has no agent task"
    if run and str((verdict or {}).get("dispatch_id") or "") == run:
        return f"{done} and its run's verdict is stored, but its Final Incident Report or its Summary line is not written"
    if not why:
        return f"{done} and its run stored no verdict: why is not known, the run left no reason in the store"
    error = " ".join(str(why.get("error") or "").split())
    return f"{done} and its run stored no verdict: {why.get('step')} failed after {why.get('seconds')}s ({error})"
