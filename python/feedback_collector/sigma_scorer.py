"""S9.5: per-tenant Sigma rule health, from Flink's counters and the FP ledger.

The close-the-loop half (`update`: the rule's `last_verdict` and a tuning proposal on its registry document) wrote the
`.aletheia-sigma-rules` registry, an OpenSearch index removed with OpenSearch. Until the rule
lifecycle has its PostgreSQL schema (OSR-1, step 1), `update` records nothing and says so; the FP rate it judged from
is still measured, in ClickHouse `soc.detection_fp_rate`, and the tuning proposals made from it are `tuning`'s (FT3).
Nothing here ever set or cleared a mute.
"""
from __future__ import annotations

import logging
import os

from _common import sigma_telemetry
from feedback_collector import case_outcomes, rule_proposals

log = logging.getLogger("aletheia.feedback.sigma")

WINDOW_DAYS       = int(os.getenv("SIGMA_TUNING_WINDOW_DAYS", "30"))


def update(rule_id: str, verdict_tag: str) -> dict:
    """The close's `sigma` sink: a named skip until the rule lifecycle has a store. Never retried — no retry
    gives it one — and never an error, so the close finishes on its other sinks."""
    if not rule_id:
        return {"skipped": "no rule_id"}
    return {"ok": True, "rule_id": rule_id, "verdict": verdict_tag, "skipped": rule_proposals.UNAVAILABLE}


def _recent_case_outcomes() -> list[dict]:
    """Fetch recent analyst outcomes from ClickHouse for per-tenant Sigma health. A simulator label is a sweep's
    truth, every simulated detection TP, its benign controls too: it scores a sweep, never a rule's health."""
    if not case_outcomes.configured():
        return []
    try:
        sql = (
            "SELECT tenant_id, rule_id, alert_type, label FROM soc.case_outcomes FINAL "
            "WHERE label_source = 'analyst' "
            f"AND opened_at >= now() - toIntervalDay({WINDOW_DAYS})"
        )
        rows = case_outcomes._client().query(sql).result_rows or []
    except Exception as e:                                         # noqa: BLE001
        log.warning("[sigma-scorer] case_outcomes unreadable for telemetry (%r)", e)
        return []
    return [
        {
            "tenant_id": row[0],
            "rule_id": row[1],
            "alert_type": row[2],
            "label": row[3],
        }
        for row in rows
        if len(row) >= 4
    ]


def tenant_rule_health(
    runtime_counters: dict[str, dict[str, int]],
    *,
    tenant_overrides: dict[str, dict[str, list[str]]] | None = None,
    rule_titles: dict[str, str] | None = None,
    rule_missing_fields: dict[str, list[str]] | None = None,
) -> list[dict]:
    """Compute per-(tenant, rule) telemetry and health state combining Flink counters with FP outcomes."""
    rows = sigma_telemetry.compute_rule_health(
        runtime_counters,
        _recent_case_outcomes(),
        tenant_overrides=tenant_overrides,
        rule_titles=rule_titles,
        rule_missing_fields=rule_missing_fields,
    )
    return [item.model_dump() for item in rows]


def preview_tenant_toggle(
    overrides: dict[str, dict[str, list[str]]],
    payload: dict,
) -> dict[str, dict[str, list[str]]]:
    """Validate and apply a per-tenant Sigma mode change (`enabled` | `score_only` | `disabled`)."""
    req = sigma_telemetry.TenantRuleToggleRequest.model_validate(payload)
    return sigma_telemetry.apply_tenant_toggle(overrides, req)
