"""Kira's playbook check batch: one HTTP `POST /checks` to TORA.

TORA runs the code-rendered check units (`checks.dispatch`), stores every answer under its unit key and
returns the results in unit order. A batch TORA does not answer comes back as `{"error": why}` per unit.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import httpx
from pydantic import BaseModel, ConfigDict, Field

from agents import ledger

log = logging.getLogger("aletheia.first_move")

_DEFAULT_TORA_URL = "http://tora-agent.aletheia.svc.cluster.local:8080"
_CHECKS_PARALLEL_MAX = int(os.getenv("TORA_CHECKS_PARALLEL_MAX", "8"))
_DEFAULT_CONCURRENCY = 4
_DEFAULT_TIMEOUT_S = 120.0


class FirstMoveBatchResult(BaseModel):
    """Structured result envelope returned by `run_first_move_batch`."""

    model_config = ConfigDict(extra="forbid")

    case_id: int = 0
    tenant_id: str = ""
    results: List[Dict[str, Any]] = Field(default_factory=list)
    stored: int = 0
    total_units: int = 0
    answered_units: int = 0
    rejected_units: int = 0
    error_units: int = 0
    not_run_units: int = 0
    latency_ms: int = 0


def tora_alert(alert: Optional[Dict[str, Any]], held: Sequence[Any] = ()) -> Dict[str, Any]:
    """The case's own record as TORA reads it: the alert without its members, and what the case holds (`held`): its entity
    table's entries, whole, and any bare value code wrote a statement on. TORA's `entity-not-in-case` check reads their
    values, and `case_rows` reads from the entries whose a row is. Kira's `/task` and `/scout` bodies and this module's
    `/checks` batch all send this one record."""
    out = {k: v for k, v in alert.items() if k != "campaign_member_alerts"} if isinstance(alert, dict) else {}
    vals = [v if isinstance(v, dict) else str(v) for v in held if v]
    if vals:
        out["entity_table"] = vals
    return out


def _post_checks(
    case_id: int,
    tenant_id: str,
    units: Sequence[Dict[str, Any]],
    *,
    run_id: str,
    alert_time: Any,
    alert: Optional[Dict[str, Any]],
    held: Sequence[Any],
    deadline: float,
    width: int,
    tora_url: str,
    timeout_s: float,
    httpx_post: Optional[Callable[..., Any]],
) -> Tuple[List[Dict[str, Any]], int]:
    left = deadline - time.monotonic() if deadline else None
    body: Dict[str, Any] = {
        "case_id": case_id,
        "tenant_id": tenant_id,
        "run_id": run_id,
        "alert_time": alert_time,
        "concurrency": width,
        "units": [dict(u) for u in units],
    }
    if left is not None:
        body["deadline_s"] = max(0.0, left)
    rec = tora_alert(alert, held)
    if rec:
        body["alert"] = rec
    waves = -(-len(units) // max(1, width))
    timeout = (max(0.0, left) if left is not None else timeout_s * waves) + timeout_s
    post_fn = httpx_post if httpx_post is not None else httpx.post
    url = f"{tora_url.rstrip('/')}/checks"
    got, why, stored = None, "", 0
    try:
        resp = post_fn(url, json=body, timeout=timeout)
        data = resp.json() if getattr(resp, "status_code", 500) < 400 else None
        if isinstance(data, dict):
            got = data.get("results")
            stored = int(data.get("stored") or 0)
        if getattr(resp, "status_code", 500) >= 400:
            why = f"TORA answered HTTP {resp.status_code}"
    except httpx.TimeoutException as exc:
        why = f"the batch had no answer in {timeout:.0f}s ({exc!r})"
    except Exception as exc:  # noqa: BLE001 — return unit errors instead of crashing run
        why = repr(exc)
    if not isinstance(got, list) or len(got) != len(units):
        held_n = len(got) if isinstance(got, list) else "no"
        why = why or f"TORA's batch answer held {held_n} result(s) for {len(units)}"
        log.warning("[first-move] case=%s check batch failed: %s", case_id, why)
        return [{"error": why} for _ in units], 0
    return [dict(o) if isinstance(o, dict) else {"error": f"TORA returned {type(o).__name__}"} for o in got], stored


def _tally_one(r: Dict[str, Any]) -> str:
    if r.get("not_run"):
        return "not_run"
    if r.get("query_rejected"):
        return "rejected"
    if r.get("error") or r.get("retrieval_error"):
        return "errors"
    return "answered"


def _tally_results(results: Sequence[Dict[str, Any]]) -> Tuple[int, int, int, int]:
    counts = {"answered": 0, "rejected": 0, "errors": 0, "not_run": 0}
    for r in results:
        counts[_tally_one(r)] += 1
    return counts["answered"], counts["rejected"], counts["errors"], counts["not_run"]


def run_first_move_batch(
    case_id: int,
    tenant_id: str,
    units: Sequence[Dict[str, Any]],
    *,
    alert_time: Any = None,
    alert: Optional[Dict[str, Any]] = None,
    held: Sequence[Any] = (),
    deadline: float = 0.0,
    run_id: str = "",
    concurrency: Optional[int] = None,
    tora_url: Optional[str] = None,
    timeout_s: Optional[float] = None,
    httpx_post: Optional[Callable[..., Any]] = None,
) -> FirstMoveBatchResult:
    """Send a batch of wire-shaped check units to TORA `POST /checks`; results in unit order."""
    t0 = time.monotonic()
    unit_list = [dict(u) for u in (units or ()) if isinstance(u, dict)]
    if not unit_list:
        return FirstMoveBatchResult(case_id=int(case_id or 0), tenant_id=str(tenant_id or ""))
    width = max(1, min(int(concurrency or _DEFAULT_CONCURRENCY), _CHECKS_PARALLEL_MAX, len(unit_list)))
    resolved_url = str(tora_url or os.getenv("TORA_URL", _DEFAULT_TORA_URL)).strip() or _DEFAULT_TORA_URL
    results, stored = _post_checks(
        case_id,
        tenant_id,
        unit_list,
        run_id=run_id or str(ledger.context().get("ledger_run") or ""),
        alert_time=alert_time,
        alert=alert,
        held=held,
        deadline=deadline,
        width=width,
        tora_url=resolved_url,
        timeout_s=float(timeout_s or _DEFAULT_TIMEOUT_S),
        httpx_post=httpx_post,
    )
    answered, rejected, errors, not_run = _tally_results(results)
    return FirstMoveBatchResult(
        case_id=int(case_id or 0),
        tenant_id=str(tenant_id or ""),
        results=results,
        stored=stored,
        total_units=len(unit_list),
        answered_units=answered,
        rejected_units=rejected,
        error_units=errors,
        not_run_units=not_run,
        latency_ms=int((time.monotonic() - t0) * 1000),
    )


__all__ = [
    "FirstMoveBatchResult",
    "run_first_move_batch",
    "tora_alert",
]
