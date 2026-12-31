"""S9.6 — Threat-score weight nudger (bounded HITL learning).

Analyst verdict on a Pillar-2 (threat-score) case nudges the contributor
weights: TP → ×1.02, FP/BENIGN → ×0.98. Persisted by PATCH on the
`threat-score-weights` ConfigMap; Flink re-reads it every 10 min (S7.1).

Bounds (the safety the loop MUST have — unbounded weight learning drifts):
  - Absolute clamp:  weight ∈ [FLOOR, CEIL].
  - Monthly band:    weight may move at most ±BAND (default 20%) from its
    value at the START of the current month. A companion `_nudge_state.json`
    key in the CM stores that per-weight monthly baseline + the month marker;
    it resets on month rollover. This caps runaway drift from a burst of
    same-direction verdicts.

Safety unchanged: in-cluster K8s API only, SA scoped to get/patch this one CM,
idempotent (re-reads current value before patching).
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
from typing import Any

from kubernetes import client, config

log = logging.getLogger("aletheia.feedback.nudger")

NS         = os.getenv("FLINK_NAMESPACE", "aletheia")
CM_NAME    = os.getenv("WEIGHTS_CM",      "threat-score-weights")
CM_KEY     = "threat-score-weights.yaml"
STATE_KEY  = "_nudge_state.json"
NUDGE_UP   = 1.02
NUDGE_DOWN = 0.98
FLOOR      = float(os.getenv("NUDGE_FLOOR", "0.1"))
CEIL       = float(os.getenv("NUDGE_CEIL", "50.0"))
BAND       = float(os.getenv("NUDGE_MONTHLY_BAND", "0.2"))
_WEIGHT_DIGITS = 4


def _api():
    try:
        config.load_incluster_config()
    except Exception:
        config.load_kube_config()
    return client.CoreV1Api()


def _month() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")


def _load_state(cm_data: dict, weights: dict) -> dict:
    """Return {month, baseline}; reset baseline to current weights on rollover."""
    month = _month()
    try:
        state = json.loads(cm_data.get(STATE_KEY, "") or "{}")
    except (json.JSONDecodeError, TypeError):
        state = {}
    if state.get("month") != month or not state.get("baseline"):
        state = {"month": month, "baseline": dict(weights)}
    return state


def _multiplier(verdict_tag: str) -> float | None:
    if verdict_tag in ("TP_CONFIRMED", "TP_LATER"):
        return NUDGE_UP
    if verdict_tag in ("FP_DISMISSED", "BENIGN_ENV"):
        return NUDGE_DOWN
    return None


def nudge(contributors: dict[str, float], verdict_tag: str, undo: str = "",
          applied: dict | None = None) -> dict[str, Any]:
    """Nudge the weights the case's contributors name, for `verdict_tag`.

    `undo` is the verdict an analyst's correction replaces, and `applied` what that verdict's nudge
    returned as `applied`: the factor each weight was ACTUALLY moved by. That move is taken back
    first, then this verdict's step applied, each clamped to the same monthly band. Applied on top
    of the old nudge instead, one case would move the weights twice, in opposite directions.

    Only a recorded move is taken back. A nudge the band stopped moved nothing, and dividing by the
    multiplier it was stopped at takes back a step that never happened — the weight then travels
    twice as far as a plain verdict moves it. With no record, nothing is taken back."""
    if not contributors:
        return {"skipped": "no contributors"}
    old, mul = _multiplier(undo), _multiplier(verdict_tag)
    if undo and old == mul:
        return {"skipped": f"{undo} and {verdict_tag} nudge the weights the same way"}
    names = [c.split(":", 1)[0] for c in contributors]
    slack = 0.5 * 10 ** -_WEIGHT_DIGITS / FLOOR + 1e-9
    moved = {k: f for k, f in (applied or {}).items() if isinstance(f, (int, float))
             and NUDGE_DOWN ** names.count(k) - slack <= f <= NUDGE_UP ** names.count(k) + slack}
    if not moved and not mul:
        return {"skipped": "verdict tag not actionable"}

    api = _api()
    cm = api.read_namespaced_config_map(CM_NAME, NS)
    cm_data = cm.data or {}
    weights = json.loads(cm_data[CM_KEY])
    state = _load_state(cm_data, weights)
    baseline = state["baseline"]

    changed: dict[str, tuple[float, float]] = {}
    clamped: list[str] = []
    now: dict[str, float] = {}
    took_back: list[str] = []
    for weight_key in names:
        if weight_key not in weights:
            continue
        base = float(baseline.get(weight_key, weights[weight_key]))
        lo = max(FLOOR, base * (1.0 - BAND))
        hi = min(CEIL,  base * (1.0 + BAND))
        was = back = weights[weight_key]
        if weight_key in moved:
            back = min(hi, max(lo, was / moved.pop(weight_key)))
            took_back.append(weight_key)
        elif not mul:
            continue
        new = min(hi, max(lo, back * mul)) if mul else back
        if abs(new - was) < 1e-9:
            clamped.append(weight_key)
            continue
        weights[weight_key] = round(new, _WEIGHT_DIGITS)
        changed[weight_key] = (round(was, 3), round(new, 3))
        if abs(weights[weight_key] - back) >= 1e-9:
            now[weight_key] = round(now.get(weight_key, 1.0) * weights[weight_key] / back, 8)

    if not changed and not clamped:
        return {"skipped": "no overlapping contributors"}

    cm.data[CM_KEY] = json.dumps(weights, indent=2)
    cm.data[STATE_KEY] = json.dumps(state)
    api.patch_namespaced_config_map(CM_NAME, NS, cm)
    log.info("[nudger] tag=%s undo=%s took_back=%s changed=%s clamped=%s month=%s",
             verdict_tag, undo or "-", took_back, changed, clamped, state["month"])
    return {"verdict_tag": verdict_tag, "changes": changed, "applied": now,
            "clamped_at_limit": clamped, "month": state["month"],
            **({"undone": undo} if took_back else {})}
