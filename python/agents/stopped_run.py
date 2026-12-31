"""The verdict row of a run VERA's declared stop (`no_conclusion`) left with agent tasks open. The row is the run's own — the
verdict rule's, a TP the checks code ran already show or else REVIEW — with the stop's cause under `checks_json.stopped`. Nothing of a Final Incident Report goes with
it: no note, no Summary line, no `concluded` transition (the gate of `iris_enrich._finish`), and
`finish_conclusion` never finishes it into one. The bridge's re-run reads the `interim` row alone.

A stop never displaces a conclusion: on a case whose latest verdict row concluded the case, no stopped row is written,
so that row stays the one `case_record`, `case_precedent` and the next `conclude_case` read (a concluded case the
bridge runs again for a new member, whose run then stops, keeps its verdict). One thing does: the attack that code-run
checks show, on a case concluded as anything else. Kept back, the case would stay a false positive with its attack proven.
"""
from __future__ import annotations

import json
import logging

log = logging.getLogger("aletheia.iris_enrich")


def _checks(row: dict | None) -> dict:
    try:
        got = json.loads((row or {}).get("checks_json") or "{}")
    except (TypeError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def cause(row: dict | None) -> str:
    """The declared stop a verdict row records, or "": a row of a run that concluded the case."""
    stopped = _checks(row).get("stopped")
    return str(stopped.get("cause") or "") if isinstance(stopped, dict) else ""


def row_of(row: dict, report: dict | None, got: dict, prior: dict | None) -> dict | None:
    """The verdict row a stopped run leaves, or None: no declared stop, no agent task open (a silent check keeps its
    own path), or `prior` — the case's latest verdict row — a conclusion, which only a TP displaces, and not another TP."""
    code = str((report or {}).get("no_conclusion") or "").strip()
    raised = row.get("ai_final_verdict") == "TP" != (prior or {}).get("ai_final_verdict")
    if not code or not (got or {}).get("open_tasks") or (prior and not cause(prior) and not raised):
        return None
    stopped = {"cause": code, "open": got.get("open_by_kind") or {}}
    return dict(row, checks_json=json.dumps(dict(_checks(row), stopped=stopped), ensure_ascii=False, sort_keys=True,
                                            default=str))


def store(case_id: int, row: dict, report: dict | None, got: dict, prior: dict | None, state) -> bool:
    """`row_of`'s row stored through `state` (`_common.case_state`); False when there is none or it was not written."""
    held = row_of(row, report, got, prior)
    if not held:
        return False
    try:
        state.put("case_verdicts", [held], role="kira")
    except (state.StateUnavailable, ValueError) as e:
        log.warning("[state] stopped verdict row case=%s failed: %r", case_id, e)
        return False
    log.info("[state] STOPPED case=%s run=%s verdict=%s cause=%s open=%s — verdict row, no Final Incident Report",
             case_id, row.get("run_id"), row.get("ai_final_verdict"), cause(held), got.get("open_by_kind") or {})
    return True
