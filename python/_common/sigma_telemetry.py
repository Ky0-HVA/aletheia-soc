"""Per-tenant Sigma rule observability: hit rate, missing-context ratio, analyst FP rate, and tenant controls."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RuleMode = Literal["enabled", "score_only", "disabled"]
HealthState = Literal[
    "HEALTHY",
    "MISSING_TELEMETRY_CONTEXT",
    "HIGH_FP_TUNE_OR_DISABLE",
    "DISABLED_BY_TENANT",
    "SCORE_ONLY_BY_TENANT",
    "IDLE",
    "UNMEASURED",
]

SIGMA_RULE_MODES: tuple[str, ...] = ("enabled", "score_only", "disabled")
SIGMA_HEALTH_STATES: tuple[str, ...] = (
    "HEALTHY",
    "MISSING_TELEMETRY_CONTEXT",
    "HIGH_FP_TUNE_OR_DISABLE",
    "DISABLED_BY_TENANT",
    "SCORE_ONLY_BY_TENANT",
    "IDLE",
    "UNMEASURED",
)


class SigmaRuleTelemetry(BaseModel):
    """Operational counters and tuning diagnosis for one (tenant, rule_id)."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    title: str = ""
    mode: RuleMode = "enabled"
    evaluated: int = Field(default=0, ge=0)
    matched: int = Field(default=0, ge=0)
    missing_context: int = Field(default=0, ge=0)
    suppressed_by_tenant: int = Field(default=0, ge=0)
    missing_fields: list[str] = Field(default_factory=list)
    tp_count: int = Field(default=0, ge=0)
    fp_count: int = Field(default=0, ge=0)
    benign_count: int = Field(default=0, ge=0)
    fp_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    missing_context_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    health_state: HealthState = "UNMEASURED"
    unmeasured_reason: str = ""


class TenantRuleToggleRequest(BaseModel):
    """Validated per-tenant Sigma mode change emitted from SOC Portal to compiler overrides."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    mode: RuleMode
    reason: str = Field(min_length=3, max_length=500)


def _counter_unreadable(ctr: dict | None) -> str:
    if ctr is None:
        return "missing Flink runtime counter"
    status = str(ctr.get("status") or "").strip().upper()
    if status in {"UNMEASURED", "UNKNOWN", "ERROR", "TIMEOUT"}:
        return f"runtime telemetry {status.lower()}"
    if ctr.get("unread") or ctr.get("unwired"):
        return "runtime telemetry unread/unwired"
    if ctr.get("error"):
        return f"runtime telemetry error: {ctr.get('error')}"
    return ""


def _health_state(
    mode: RuleMode,
    evaluated: int,
    matched: int,
    missing_context_rate: float,
    fp_rate: float,
    judged: int,
    *,
    runtime_ok: bool = True,
    outcomes_ok: bool = True,
    has_counter: bool = True,
    runtime_wired: bool = True,
    counter_issue: str = "",
) -> tuple[HealthState, str]:
    if mode == "disabled":
        return "DISABLED_BY_TENANT", ""
    if mode == "score_only":
        return "SCORE_ONLY_BY_TENANT", ""
    if not runtime_ok:
        return "UNMEASURED", "Flink runtime telemetry unreadable"
    if not has_counter:
        return "UNMEASURED", "missing Flink runtime counter for rule"
    if counter_issue:
        return "UNMEASURED", counter_issue
    if evaluated == 0 and matched > 0:
        return "UNMEASURED", "inconsistent runtime counter (matched > 0 with evaluated == 0)"
    if evaluated == 0 and matched == 0:
        if not runtime_wired or not outcomes_ok:
            return "UNMEASURED", "Flink runtime evaluated == 0 (metrics unwired or unread)"
        return "IDLE", ""
    if evaluated > 0 and matched == 0 and missing_context_rate >= 0.5:
        return "MISSING_TELEMETRY_CONTEXT", ""
    if not outcomes_ok:
        return "UNMEASURED", "case outcomes telemetry unreadable"
    if judged >= 3 and fp_rate >= 0.5:
        return "HIGH_FP_TUNE_OR_DISABLE", ""
    return "HEALTHY", ""


def _collect_verdicts(
    case_outcomes: list[dict] | None,
    keys: set[tuple[str, str]],
) -> dict[tuple[str, str], dict[str, int]]:
    verdicts: dict[tuple[str, str], dict[str, int]] = {}
    for row in case_outcomes or ():
        tid = str(row.get("tenant_id") or "").strip()
        rk = str(row.get("rule_id") or row.get("alert_type") or "").strip()
        if not (tid and rk):
            continue
        keys.add((tid, rk))
        bucket = verdicts.setdefault((tid, rk), {"tp": 0, "fp": 0, "benign": 0})
        lbl = str(row.get("label") or row.get("analyst_verdict") or "").upper()
        if lbl.startswith("TP"):
            bucket["tp"] += 1
        elif lbl.startswith("FP"):
            bucket["fp"] += 1
        elif lbl.startswith("BENIGN"):
            bucket["benign"] += 1
    return verdicts


def _resolve_rule_mode(
    overrides: dict[str, dict[str, list[str]]],
    tid: str,
    rk: str,
    bare: str,
) -> RuleMode:
    ov = overrides.get(tid) or {}
    if rk in (ov.get("disabled") or ()) or bare in (ov.get("disabled") or ()):
        return "disabled"
    if rk in (ov.get("score_only") or ()) or bare in (ov.get("score_only") or ()):
        return "score_only"
    return "enabled"


def compute_rule_health(
    runtime_counters: dict[str, dict] | None,
    case_outcomes: list[dict] | None,
    *,
    tenant_overrides: dict[str, dict[str, list[str]]] | None = None,
    rule_titles: dict[str, str] | None = None,
    rule_missing_fields: dict[str, list[str]] | None = None,
    runtime_readable: bool = True,
    outcomes_readable: bool = True,
    expected_rules: list[tuple[str, str]] | None = None,
) -> list[SigmaRuleTelemetry]:
    """Merge Flink runtime counters (`tenant|ruleKey`) with `soc.case_outcomes` verdicts."""
    overrides = tenant_overrides or {}
    titles = rule_titles or {}
    mfields = rule_missing_fields or {}
    counters = runtime_counters if isinstance(runtime_counters, dict) else {}
    runtime_ok = bool(runtime_readable and runtime_counters is not None)
    outcomes_ok = bool(outcomes_readable and case_outcomes is not None)
    keys: set[tuple[str, str]] = set()

    for raw_k in counters:
        if "|" in raw_k:
            tid, rk = raw_k.split("|", 1)
            keys.add((tid, rk))
    for tid, rk in expected_rules or ():
        if tid and rk:
            keys.add((tid, rk))
    verdicts = _collect_verdicts(case_outcomes, keys)

    if not keys and (not runtime_ok or not outcomes_ok):
        reason = "Flink runtime telemetry unreadable" if not runtime_ok else "case outcomes telemetry unreadable"
        return [SigmaRuleTelemetry(tenant_id="_unknown", rule_id="_telemetry", health_state="UNMEASURED", unmeasured_reason=reason)]

    runtime_wired = any(int((c or {}).get("evaluated") or 0) > 0 for c in counters.values() if isinstance(c, dict))
    out: list[SigmaRuleTelemetry] = []
    for tid, rk in sorted(keys):
        ctr_raw = counters.get(f"{tid}|{rk}")
        has_counter = isinstance(ctr_raw, dict)
        ctr = ctr_raw if has_counter else {}
        ev = int(ctr.get("evaluated") or 0)
        mc = int(ctr.get("missing_context") or 0)
        matched = int(ctr.get("matched") or 0)
        bare = rk.split(":", 1)[1] if ":" in rk else rk
        mode = _resolve_rule_mode(overrides, tid, rk, bare)
        v = verdicts.get((tid, rk), {"tp": 0, "fp": 0, "benign": 0})
        judged = v["tp"] + v["fp"]
        fp_rate = round(v["fp"] / judged, 4) if judged else 0.0
        mc_rate = round(mc / ev, 4) if ev else 0.0
        state, reason = _health_state(
            mode, ev, matched, mc_rate, fp_rate, judged,
            runtime_ok=runtime_ok,
            outcomes_ok=outcomes_ok,
            has_counter=has_counter,
            runtime_wired=runtime_wired,
            counter_issue=_counter_unreadable(ctr_raw) if has_counter else "",
        )
        out.append(SigmaRuleTelemetry(
            tenant_id=tid,
            rule_id=rk,
            title=titles.get(rk, titles.get(bare, "")),
            mode=mode,
            evaluated=ev,
            matched=matched,
            missing_context=mc,
            suppressed_by_tenant=int(ctr.get("suppressed_by_tenant") or 0),
            missing_fields=list(mfields.get(rk, [])) if mc > 0 else [],
            tp_count=v["tp"],
            fp_count=v["fp"],
            benign_count=v["benign"],
            fp_rate=fp_rate,
            missing_context_rate=mc_rate,
            health_state=state,
            unmeasured_reason=reason,
        ))
    return out


def apply_tenant_toggle(
    overrides: dict[str, dict[str, list[str]]],
    req: TenantRuleToggleRequest,
) -> dict[str, dict[str, list[str]]]:
    """Return updated `tenant_overrides` after setting `req.mode` for `req.tenant_id` / `req.rule_id`."""
    next_ov = {
        tid: {k: list(v) for k, v in (cfg or {}).items()}
        for tid, cfg in (overrides or {}).items()
    }
    t_cfg = next_ov.setdefault(req.tenant_id, {"disabled": [], "score_only": []})
    for key in ("disabled", "score_only"):
        t_cfg[key] = [r for r in t_cfg.get(key, []) if r != req.rule_id]
    if req.mode in ("disabled", "score_only"):
        t_cfg[req.mode].append(req.rule_id)
    return next_ov
