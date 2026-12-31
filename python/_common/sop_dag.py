"""Declarative Staged Decision DAG for Alert Intake & SOP Routing (`sop-decision-dag/v1`).

Formalizes intake, known-environment routing, triage safety floors, grouping/correlation,
and dispatch sinks as a bounded, acyclic, non-Turing-complete directed graph exportable to the
SOC Portal UI while enforcing L0 recall guardrails at load and contract verification time.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re

from _common import decision_stamp, event_outcome

SCHEMA_ID = "sop-decision-dag/v1"

STAGES = (
    "hygiene",
    "known_env_and_safety_floor",
    "correlation",
    "priority_and_lane",
    "dispatch_route",
)

SINKS_CASELESS = frozenset({"sink_dropped", "sink_filed_iris_alert"})
SINKS_CASE = frozenset({"sink_folded_or_absorbed", "sink_case_opened_or_linked"})
ALL_SINKS = SINKS_CASELESS | SINKS_CASE

OPERATORS = ("eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "is_true", "is_false")

FACT_VOCABULARY: dict[str, dict[str, str]] = {
    "age_over_max": {
        "type": "bool",
        "stage": "hygiene",
        "what": "True when a non-hunt alert is older than L1 `case_max_age_days`",
    },
    "self_monitor_quiet": {
        "type": "bool",
        "stage": "hygiene",
        "what": "True when a self-monitoring tenant's THREAT_SCORE_CROSSED alert carries a scored entity whose lookback ran and showed no attack signal",
    },
    "is_hunt": {
        "type": "bool",
        "stage": "hygiene",
        "what": "True when the finding originates from a scheduled or retro hunt",
    },
    "guard_floor": {
        "type": "bool",
        "stage": "known_env_and_safety_floor",
        "what": "True when prompt-injection / unscannable field guard requires retention",
    },
    "touches_crown_jewel": {
        "type": "bool",
        "stage": "known_env_and_safety_floor",
        "what": "True when an alert touches a declared L3 crown jewel asset or tier-0 account",
    },
    "dual_use_lifecycle_trigger": {
        "type": "bool",
        "stage": "known_env_and_safety_floor",
        "what": "True when an event restarts/stops a service, kills a process, or cycles a CI/CD runner, and no known-environment entry declaring that activity was confirmed apart from the alert by an independent record (`lifecycle_floor`)",
    },
    "ke_result": {
        "type": "str",
        "stage": "known_env_and_safety_floor",
        "what": "KE1 confirm outcome (`pass`, `fail`, `unverified`, `no-match`)",
    },
    "ke_disposition": {
        "type": "str",
        "stage": "known_env_and_safety_floor",
        "what": "Matched KE entry disposition (`iris_alert` or `p3_case`)",
    },
    "severity_id": {
        "type": "int",
        "stage": "known_env_and_safety_floor",
        "what": "OCSF severity_id (1=Info .. 5=Critical, 6=Fatal)",
    },
    "tora_verdict": {
        "type": "str",
        "stage": "known_env_and_safety_floor",
        "what": "L1 TORA triage verdict (`FP`, `ESCALATE`, `NOT_TRIAGED`)",
    },
    "all_refused": {
        "type": "bool",
        "stage": "correlation",
        "what": "True when every triggering event carries a target refusal outcome",
    },
    "dedup_hit": {
        "type": "bool",
        "stage": "correlation",
        "what": "True when an open case owns the same signature, entity, and actors in window",
    },
    "keep_apart": {
        "type": "bool",
        "stage": "correlation",
        "what": "True when analyst keep-apart overrides block automatic merge",
    },
    "absorb_or_campaign_hit": {
        "type": "bool",
        "stage": "correlation",
        "what": "True when an active campaign umbrella or swarm absorbs the detection",
    },
    "same_host_or_shared_source": {
        "type": "bool",
        "stage": "correlation",
        "what": "True when same-host or shared-source link edges connect to nearby open cases",
    },
    "priority_band": {
        "type": "str",
        "stage": "priority_and_lane",
        "what": "Queue band assigned (`P1`, `P2`, `P3`)",
    },
    "lane": {
        "type": "str",
        "stage": "priority_and_lane",
        "what": "Kira scheduling lane (`impact` or `swarm`)",
    },
    "retry_held": {
        "type": "bool",
        "stage": "priority_and_lane",
        "what": "True when IRIS case creation could not complete and the detection is held in the case state store (`case_alert`) for retry (`alert.retry_held`)",
    },
}

L0_GUARDRAILS: tuple[dict[str, str], ...] = (
    {
        "id": "l0.never_drop_safety_floor",
        "what": "Alerts matching guard_floor, crown jewels, Critical severity, or dual_use_lifecycle_trigger never route to a case-less sink",
    },
    {
        "id": "l0.acyclic_forward_stages",
        "what": "Edges strictly advance within or forward along STAGES; loops and dynamic eval are forbidden",
    },
    {
        "id": "l0.total_else_transitions",
        "what": "Every decision node terminates with an explicit default `else` branch",
    },
)

_LIFECYCLE_TECHNIQUES = frozenset({"T1489", "T1529", "T1543", "T1569", "T1554"})
_LIFECYCLE_RULES = frozenset({
    "win_eid_7036",
    "win_eid_7040",
    "win_eid_7045",
    "win_eid_4697",
    "new_service_persistence",
    "service_spawns_shell",
    "service_stop_or_restart",
    "process_terminated",
})
_K8S_LIFECYCLE_RULES = frozenset({
    "kube_privileged_workload",
    "kube_rbac_drift",
    "k8s_privesc_chain",
    "kube_admission_webhook_tamper",
    "kube_network_policy_tamper",
    "kube_networkpolicy_tamper",
})
_K8S_WRITE_RULE_RX = re.compile(
    r"^(?:create|update|patch|delete|replace):(?:"
    r"roles?|clusterroles?|rolebindings?|clusterrolebindings?|"
    r"serviceaccounts?|configmaps?|secrets?|"
    r"deployments?|daemonsets?|statefulsets?|replicasets?|"
    r"pods?|jobs?|cronjobs?|validatingwebhookconfigurations?|"
    r"mutatingwebhookconfigurations?|networkpolic(?:y|ies)"
    r")(?:$|[:/])",
    re.IGNORECASE,
)
_K8S_LIFECYCLE_CMD_RX = re.compile(
    r"\b(?:helm\s+(?:upgrade|install|rollback)|kubectl\s+(?:apply|patch|set|delete|replace|create|rollout|exec))\b",
    re.IGNORECASE,
)
_KILL_PROCS = frozenset({"kill", "pkill", "killall", "taskkill", "taskkill.exe"})
_SVC_CONTROL_PROCS = frozenset({"systemctl", "service", "sc", "sc.exe"})
_CICD_RUNNER_TOKENS = (
    "gitlab-runner",
    "github-runner",
    "runner.listener",
    "runner.worker",
    "jenkins",
    "buildkite-agent",
    "argoexec",
    "tekton-controller",
)
_CICD_RUNNER_SET = frozenset({
    *(t for t in _CICD_RUNNER_TOKENS),
    *(f"{t}.exe" for t in _CICD_RUNNER_TOKENS if not t.endswith(".exe") and "controller" not in t),
})
_LIFECYCLE_CMD_RX = re.compile(
    r"(?:"
    r"\bsystemctl\s+(?:restart|stop|reload|try-restart|kill|start|enable)\b|"
    r"\bservice\s+\S+\s+(?:restart|stop|reload|start)\b|"
    r"\bsc(?:\.exe)?\s+(?:stop|start|config|create|delete)\b|"
    r"\bnet\s+(?:stop|start)\b|"
    r"\b(?:stop-service|restart-service|start-service)\b|"
    r"\bdocker\s+(?:restart|stop|kill|start)\b|"
    r"\bkubectl\s+rollout\s+restart\b|"
    r"\b(?:kill|pkill|killall|taskkill(?:\.exe)?)\b"
    r")",
    re.IGNORECASE,
)
_CICD_BOUNDARY_RX = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "|".join(re.escape(tok) for tok in sorted(_CICD_RUNNER_SET, key=len, reverse=True))
    + r")(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


def _basename(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return text.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _tech_tokens(rec: dict) -> list[str]:
    out: list[str] = []
    for key in ("mitre_techniques", "techniques", "technique_id"):
        raw = rec.get(key)
        items = raw if isinstance(raw, (list, tuple)) else [raw] if raw else []
        for item in items:
            code = str(item or "").strip().upper()
            if code:
                out.append(code)
    return out


def _k8s_audit_write_rule(rec: dict) -> str:
    obj = rec.get("objectRef")
    if not isinstance(obj, dict):
        return ""
    verb = str(rec.get("verb") or "").strip().lower()
    res = str(obj.get("resource") or "").strip().lower()
    candidate = f"{verb}:{res}" if verb and res else ""
    return candidate if candidate and _K8S_WRITE_RULE_RX.match(candidate) else ""


def _record_cmd_text(rec: dict) -> str:
    parts = [
        str(rec.get(k) or "")
        for k in ("cmd_line", "command_line", "CommandLine", "command")
        if rec.get(k)
    ]
    out_fields = rec.get("output_fields")
    if isinstance(out_fields, dict) and out_fields.get("proc.cmdline"):
        parts.append(str(out_fields["proc.cmdline"]))
    return " ".join(parts)


def _record_rule_reasons(rec: dict) -> list[str]:
    reasons: list[str] = []
    for key in ("rule_id", "alert_type", "detector_name", "hunt_name"):
        val = str(rec.get(key) or "").strip().lower()
        if val in _LIFECYCLE_RULES:
            reasons.append(f"service-lifecycle-rule:{val}")
        if val in _K8S_LIFECYCLE_RULES:
            reasons.append(f"k8s-control-plane-rule:{val}")
        if _K8S_WRITE_RULE_RX.match(val):
            reasons.append(f"k8s-control-plane-write:{val}")
    k8s_write = _k8s_audit_write_rule(rec)
    if k8s_write:
        reasons.append(f"k8s-control-plane-write:{k8s_write}")
    return reasons


def _record_lifecycle_reasons(rec: dict) -> list[str]:
    reasons: list[str] = [
        f"lifecycle-technique:{tech}"
        for tech in _tech_tokens(rec)
        if tech.split(".", 1)[0] in _LIFECYCLE_TECHNIQUES
    ]
    reasons.extend(_record_rule_reasons(rec))
    proc = _basename(rec.get("process_name"))
    parent = _basename(rec.get("parent_process_name"))
    cmd_text = _record_cmd_text(rec)
    if proc in _KILL_PROCS or parent in _KILL_PROCS or _LIFECYCLE_CMD_RX.search(cmd_text):
        reasons.append("process-or-service-lifecycle-cmd")
    elif proc in _SVC_CONTROL_PROCS and cmd_text.strip():
        reasons.append("process-or-service-lifecycle-cmd")
    if _K8S_LIFECYCLE_CMD_RX.search(cmd_text):
        reasons.append("k8s-control-plane-cli")
    if reasons:
        actors = (
            proc,
            parent,
            _basename(rec.get("user_name")),
            _basename(rec.get("actor_user")),
            _basename(rec.get("target_user")),
        )
        if any(tok in _CICD_RUNNER_SET for tok in actors) or (cmd_text and _CICD_BOUNDARY_RX.search(cmd_text)):
            reasons.append("cicd-runner-context")
    return reasons


def dual_use_lifecycle_reasons(alert: dict) -> list[str]:
    """Return ordered reasons when `alert` represents a non-refused process kill, service lifecycle event,
    or CI/CD runner activation trigger; `[]` otherwise."""
    if not isinstance(alert, dict) or event_outcome.all_refused(alert, own_only=True):
        return []
    candidates: list[dict] = event_outcome.records(alert)
    for key in ("matched_events", "contributing_events"):
        items = alert.get(key)
        if not isinstance(items, list):
            continue
        for item in items[:50]:
            if isinstance(item, dict):
                candidates.extend(event_outcome.records(item))
    seen: list[str] = []
    for rec in candidates:
        for reason in _record_lifecycle_reasons(rec):
            if reason not in seen:
                seen.append(reason)
    return seen


LIFECYCLE_KINDS = ("lifecycle-technique", "service-lifecycle-rule", "process-or-service-lifecycle-cmd",
                   "cicd-runner-context", "k8s-control-plane-rule", "k8s-control-plane-write", "k8s-control-plane-cli")


def lifecycle_kinds(reasons) -> set:
    """The kinds of lifecycle activity `dual_use_lifecycle_reasons` named."""
    return {str(r).split(":", 1)[0] for r in reasons or ()}


def is_dual_use_lifecycle_trigger(alert: dict) -> bool:
    """True when `alert` involves a live process kill, service lifecycle change, or CI/CD runner trigger."""
    return bool(dual_use_lifecycle_reasons(alert))


LIFECYCLE_KEPT, LIFECYCLE_LIFTED = "ke.lifecycle_floor_kept", "ke.lifecycle_floor_lifted"
KE_PASS = "pass"


def lifecycle_floor(record: dict, alert: dict) -> dict:
    """Whether a dual-use lifecycle trigger on `alert` keeps its case: `{held, code, entry, why}`, `code` "" when the
    alert carries no trigger (`dual_use_lifecycle_reasons`). One rule for the bridge's KE2 route, TORA's ESCALATE floor
    and this sketch's `dual_use_lifecycle_trigger` fact. It is lifted (`LIFECYCLE_LIFTED`) only by a matched entry of
    the known-environment record `record` that passed, declares in `lifecycle` every kind of lifecycle activity the
    alert shows, and was confirmed apart from the alert by an independent record of this very activity
    (`confirmed_apart`, set by `known_env.assess` from `known_env.CONFIRMS_APART`, e.g. a change or maintenance record).
    No check kind reads such a record yet: what was seen before (history, a lookback pattern) or the host's group only
    supports a benign reading and never lifts a malicious floor, so today every trigger keeps it
    (`LIFECYCLE_KEPT`, "no independent confirmation source"). A match on names, an entry that declares no such activity,
    or a record that is not a pass keeps it too."""
    a = alert if isinstance(alert, dict) else {}
    reasons = dual_use_lifecycle_reasons(a)
    if not reasons:
        return {"held": False, "code": "", "entry": "", "why": "no dual-use lifecycle trigger on the alert"}
    kinds = lifecycle_kinds(reasons)
    r = record if isinstance(record, dict) else {}
    why = f"the known-environment result is {r.get('result') or 'absent'}, not a pass"
    passed = [m for m in r.get("matched") or [] if isinstance(m, dict) and m.get("result") == KE_PASS] \
        if r.get("result") == KE_PASS else []
    for m in passed:
        declared = set(m.get("lifecycle") or [])
        apart = [str(c) for c in m.get("confirmed_apart") or []]
        if not kinds <= declared:
            why = (f"entry `{m.get('id')}` declares {sorted(declared) or 'no lifecycle activity'}, not "
                   f"{sorted(kinds - declared)}")
        elif not apart:
            why = (f"entry `{m.get('id')}` declares this lifecycle activity, but no independent confirmation source "
                   f"confirmed it: what was seen before or the host's group only supports, never lifts the floor")
        else:
            return {"held": False, "code": LIFECYCLE_LIFTED, "entry": str(m.get("id")),
                    "why": f"entry `{m.get('id')}` declares {sorted(kinds)} and {', '.join(apart)} confirmed it apart "
                           f"from the alert"}
    return {"held": True, "code": LIFECYCLE_KEPT, "entry": "", "why": why}


DEFAULT_DAG: dict = {
    "schema_id": SCHEMA_ID,
    "status": "illustrative",
    "executed_by_bridge": False,
    "runtime_note": (
        "Illustrative 5-stage sketch only; cep_iris_bridge/app.py (_handle) executes imperative routing "
        "(including self-monitor drop, retry hold, and campaign/dedup before KE/TORA) and does not evaluate "
        "this DAG yet."
    ),
    "entry_node": "n_age_gate",
    "stages": list(STAGES),
    "l0_guardrails": list(L0_GUARDRAILS),
    "fact_vocabulary": copy.deepcopy(FACT_VOCABULARY),
    "nodes": [
        {
            "id": "n_age_gate",
            "stage": "hygiene",
            "layer": "L1",
            "kind": "decision",
            "label": "Intake Age Gate",
            "what": "Drop non-hunt alerts older than case_max_age_days before spending LLM calls",
            "position": {"x": 80, "y": 140},
        },
        {
            "id": "n_safety_floor",
            "stage": "known_env_and_safety_floor",
            "layer": "L0",
            "kind": "decision",
            "label": "Recall-First L0 Safety Floor",
            "what": "Hold guard_floor, crown jewels, Critical+ severity, and dual-use service/process/CI-CD lifecycle triggers on the case path",
            "position": {"x": 340, "y": 140},
        },
        {
            "id": "n_ke_p3_hold",
            "stage": "known_env_and_safety_floor",
            "layer": "L0",
            "kind": "decision",
            "label": "Safety-Held KE Annotation (P3 Floor)",
            "what": "Keep case open at >=P3 for correlation even if a KE entry matches (attaches KE note)",
            "position": {"x": 620, "y": 40},
        },
        {
            "id": "n_ke_gate",
            "stage": "known_env_and_safety_floor",
            "layer": "L3",
            "kind": "decision",
            "label": "Known-Environment Route (KE2)",
            "what": "Route verified iris_alert KE passes to case-less IRIS Alert; hold p3_case passes",
            "position": {"x": 620, "y": 240},
        },
        {
            "id": "n_tora_gate",
            "stage": "known_env_and_safety_floor",
            "layer": "L1",
            "kind": "decision",
            "label": "L1 TORA Triage Gate",
            "what": "File every TORA FP as an IRIS Alert; escalate everything else to correlation",
            "position": {"x": 900, "y": 240},
        },
        {
            "id": "n_correlation_gate",
            "stage": "correlation",
            "layer": "L0",
            "kind": "decision",
            "label": "Dedup / Absorb / Keep-Apart Correlation",
            "what": "Summary node (not a single rule): folds exact duplicates or active campaigns when keep_apart does not veto (bridge outcome facts until SD-2)",
            "summary_only": True,
            "evaluation_mode": "summary_not_rule",
            "runtime_note": (
                "Summary only, not a single executable rule: reads bridge correlation outcomes "
                "(`dedup_hit`, `keep_apart`, `absorb_or_campaign_hit`) until SD-2 expands correlation into ordered rules."
            ),
            "position": {"x": 1180, "y": 140},
        },
        {
            "id": "n_priority_lane",
            "stage": "priority_and_lane",
            "layer": "L1",
            "kind": "decision",
            "label": "Priority Band & Lane Assignment",
            "what": "Assign impact vs swarm lane and P1..P3 queue band before opening/linking case",
            "position": {"x": 1440, "y": 140},
        },
        {
            "id": "sink_dropped",
            "stage": "dispatch_route",
            "layer": "L0",
            "kind": "sink",
            "case_retained": False,
            "label": "Dropped / Kept Out of Queue",
            "position": {"x": 340, "y": 400},
        },
        {
            "id": "sink_filed_iris_alert",
            "stage": "dispatch_route",
            "layer": "L3",
            "kind": "sink",
            "case_retained": False,
            "label": "Filed as IRIS Alert (No Case)",
            "position": {"x": 900, "y": 400},
        },
        {
            "id": "sink_folded_or_absorbed",
            "stage": "dispatch_route",
            "layer": "L0",
            "kind": "sink",
            "case_retained": True,
            "label": "Folded / Absorbed into Open Case or Incident",
            "position": {"x": 1440, "y": 320},
        },
        {
            "id": "sink_case_opened_or_linked",
            "stage": "dispatch_route",
            "layer": "L0",
            "kind": "sink",
            "case_retained": True,
            "label": "Case Opened (and Linked on Same Host / Shared Source)",
            "position": {"x": 1700, "y": 140},
        },
    ],
    "edges": [
        {
            "id": "e_age_stale",
            "from": "n_age_gate",
            "to": "sink_dropped",
            "order": 1,
            "label": "stale non-hunt > case_max_age_days",
            "stamp_code": "alert.dropped_stale",
            "when": [
                {"fact": "age_over_max", "op": "is_true"},
                {"fact": "is_hunt", "op": "is_false"},
            ],
        },
        {
            "id": "e_age_self_monitor",
            "from": "n_age_gate",
            "to": "sink_dropped",
            "order": 2,
            "label": "self-monitoring score crossing with no attack signal",
            "stamp_code": "alert.dropped_self_monitor",
            "when": [
                {"fact": "self_monitor_quiet", "op": "is_true"},
                {"fact": "is_hunt", "op": "is_false"},
            ],
        },
        {
            "id": "e_age_else",
            "from": "n_age_gate",
            "to": "n_safety_floor",
            "order": 3,
            "label": "fresh or hunt",
            "else": True,
        },
        {
            "id": "e_safety_hold",
            "from": "n_safety_floor",
            "to": "n_ke_p3_hold",
            "order": 1,
            "label": "L0 safety floor (guard / jewel / Critical+ / dual-use lifecycle)",
            "when_any": [
                {"fact": "guard_floor", "op": "is_true"},
                {"fact": "touches_crown_jewel", "op": "is_true"},
                {"fact": "dual_use_lifecycle_trigger", "op": "is_true"},
                {"fact": "severity_id", "op": "gte", "value": 5},
            ],
        },
        {
            "id": "e_safety_else",
            "from": "n_safety_floor",
            "to": "n_ke_gate",
            "order": 2,
            "label": "standard triage path",
            "else": True,
        },
        {
            "id": "e_hold_ke_pass",
            "from": "n_ke_p3_hold",
            "to": "n_correlation_gate",
            "order": 1,
            "label": "KE pass retained at P3 floor",
            "priority_floor": "P3",
            "when": [{"fact": "ke_result", "op": "eq", "value": "pass"}],
        },
        {
            "id": "e_hold_else",
            "from": "n_ke_p3_hold",
            "to": "n_correlation_gate",
            "order": 2,
            "label": "bypass FP dismissal -> correlate",
            "else": True,
        },
        {
            "id": "e_ke_p4",
            "from": "n_ke_gate",
            "to": "sink_filed_iris_alert",
            "order": 1,
            "label": "KE pass (disposition=iris_alert)",
            "stamp_code": "ke.filed_p4",
            "when": [
                {"fact": "ke_result", "op": "eq", "value": "pass"},
                {"fact": "ke_disposition", "op": "eq", "value": "iris_alert"},
            ],
        },
        {
            "id": "e_ke_p3",
            "from": "n_ke_gate",
            "to": "n_correlation_gate",
            "order": 2,
            "label": "KE pass (disposition=p3_case)",
            "priority_floor": "P3",
            "when": [
                {"fact": "ke_result", "op": "eq", "value": "pass"},
                {"fact": "ke_disposition", "op": "eq", "value": "p3_case"},
            ],
        },
        {
            "id": "e_ke_else",
            "from": "n_ke_gate",
            "to": "n_tora_gate",
            "order": 3,
            "label": "no KE pass",
            "else": True,
        },
        {
            "id": "e_tora_fp",
            "from": "n_tora_gate",
            "to": "sink_filed_iris_alert",
            "order": 1,
            "label": "TORA FP (filed IRIS Alert)",
            "stamp_code": "tora.filed_fp",
            "when": [{"fact": "tora_verdict", "op": "eq", "value": "FP"}],
        },
        {
            "id": "e_tora_else",
            "from": "n_tora_gate",
            "to": "n_correlation_gate",
            "order": 2,
            "label": "ESCALATE or NOT_TRIAGED",
            "else": True,
        },
        {
            "id": "e_corr_dedup",
            "from": "n_correlation_gate",
            "to": "sink_folded_or_absorbed",
            "order": 1,
            "label": "dedup hit (keep_apart=false)",
            "stamp_code": "dedup.duplicate",
            "when": [
                {"fact": "keep_apart", "op": "is_false"},
                {"fact": "dedup_hit", "op": "is_true"},
            ],
        },
        {
            "id": "e_corr_absorb",
            "from": "n_correlation_gate",
            "to": "sink_folded_or_absorbed",
            "order": 2,
            "label": "campaign / swarm absorbed (keep_apart=false)",
            "stamp_code": "absorb.actor_marker",
            "when": [
                {"fact": "keep_apart", "op": "is_false"},
                {"fact": "absorb_or_campaign_hit", "op": "is_true"},
            ],
        },
        {
            "id": "e_corr_else",
            "from": "n_correlation_gate",
            "to": "n_priority_lane",
            "order": 3,
            "label": "new case (with optional same-host link)",
            "else": True,
        },
        {
            "id": "e_prio_retry",
            "from": "n_priority_lane",
            "to": "sink_dropped",
            "order": 1,
            "label": "IRIS case creation failed -> held for retry",
            "stamp_code": "alert.retry_held",
            "when": [{"fact": "retry_held", "op": "is_true"}],
        },
        {
            "id": "e_prio_swarm",
            "from": "n_priority_lane",
            "to": "sink_case_opened_or_linked",
            "order": 2,
            "label": "refused-only swarm lane",
            "stamp_code": "alert.opened",
            "when": [{"fact": "all_refused", "op": "is_true"}],
        },
        {
            "id": "e_prio_else",
            "from": "n_priority_lane",
            "to": "sink_case_opened_or_linked",
            "order": 3,
            "label": "impact lane open + host link",
            "stamp_code": "alert.opened",
            "else": True,
        },
    ],
}


def _match_clause(clause: dict, facts: dict) -> bool:
    fact = clause.get("fact")
    op = clause.get("op")
    actual = facts.get(fact)
    target = clause.get("value")
    if op == "is_true":
        return bool(actual) is True
    if op == "is_false":
        return bool(actual) is False
    if op == "eq":
        return actual == target
    if op == "neq":
        return actual != target
    if op == "in":
        return actual in (target or ())
    if op == "not_in":
        return actual not in (target or ())
    if actual is None or target is None:
        return False
    if op == "gt":
        return actual > target
    if op == "gte":
        return actual >= target
    if op == "lt":
        return actual < target
    if op == "lte":
        return actual <= target
    return False


def _edge_matches(edge: dict, facts: dict, policy: object = None) -> bool:
    if edge.get("else"):
        return True
    if isinstance(edge.get("when"), list):
        return all(_match_clause(c, facts) for c in edge["when"])
    if isinstance(edge.get("when_any"), list):
        return any(_match_clause(c, facts) for c in edge["when_any"])
    return False


def alert_facts(
    alert: dict,
    *,
    ke_record: dict | None = None,
    triage: dict | None = None,
    age_over: bool = False,
    self_monitor_quiet: bool = False,
    retry_held: bool = False,
    is_hunt: bool | None = None,
    dedup_hit: bool = False,
    keep_apart: bool = False,
    absorb_hit: bool = False,
    same_host: bool = False,
    touches_crown_jewel: bool = False,
    guard_floor: bool = False,
) -> dict:
    """Extract normalized scalar routing facts from an alert and intake state."""
    a = alert if isinstance(alert, dict) else {}
    ke = ke_record if isinstance(ke_record, dict) else {}
    tr = triage if isinstance(triage, dict) else {}
    hunt_flag = (
        bool(is_hunt)
        if is_hunt is not None
        else (
            isinstance(a.get("hunt_match"), dict)
            or bool(str(a.get("hunt_name") or "").strip())
            or str(a.get("_engine") or "").strip().lower() == "hunt"
        )
    )
    matched_ke = [m for m in ke.get("matched") or [] if isinstance(m, dict) and m.get("result") == KE_PASS]
    ke_disp = str(matched_ke[0].get("disposition") or "iris_alert") if matched_ke else "iris_alert"
    if any(m.get("disposition") == "p3_case" for m in matched_ke):
        ke_disp = "p3_case"
    try:
        sev = int(a.get("severity_id") or 0)
    except (TypeError, ValueError):
        sev = 0
    prio = a.get("priority") if isinstance(a.get("priority"), dict) else {}
    band = str(prio.get("band") or "P3")
    refused = event_outcome.all_refused(a, on_record=True)
    verdict = "NOT_TRIAGED" if hunt_flag else str(tr.get("verdict") or "ESCALATE").upper()
    return {
        "age_over_max": bool(age_over),
        "self_monitor_quiet": bool(self_monitor_quiet),
        "is_hunt": hunt_flag,
        "guard_floor": bool(guard_floor),
        "touches_crown_jewel": bool(touches_crown_jewel),
        "dual_use_lifecycle_trigger": lifecycle_floor(ke, a)["held"],
        "ke_result": str(ke.get("result") or "no-match"),
        "ke_disposition": ke_disp,
        "severity_id": sev,
        "tora_verdict": verdict,
        "all_refused": refused,
        "dedup_hit": bool(dedup_hit),
        "keep_apart": bool(keep_apart),
        "absorb_or_campaign_hit": bool(absorb_hit),
        "same_host_or_shared_source": bool(same_host),
        "priority_band": band,
        "lane": "swarm" if refused else "impact",
        "retry_held": bool(retry_held),
    }


def evaluate_trace(facts: dict, dag: dict | None = None, policy: object = None) -> dict:
    """Deterministically trace `facts` through `dag` from `entry_node` to a terminal sink."""
    g = dag if isinstance(dag, dict) else DEFAULT_DAG
    by_id = {n["id"]: n for n in g.get("nodes") or [] if isinstance(n, dict) and n.get("id")}
    edges_from: dict[str, list[dict]] = {}
    for e in g.get("edges") or []:
        if isinstance(e, dict) and e.get("from"):
            edges_from.setdefault(str(e["from"]), []).append(e)
    for lst in edges_from.values():
        lst.sort(key=lambda x: (1 if x.get("else") else 0, int(x.get("order") or 999)))

    cur = str(g.get("entry_node") or "")
    path: list[dict] = []
    visited: set[str] = set()
    stamp_code = ""
    priority_floor = ""
    while cur and cur not in visited and len(visited) <= len(by_id) + 1:
        visited.add(cur)
        node = by_id.get(cur) or {}
        if node.get("kind") == "sink":
            return {
                "sink": cur,
                "case_retained": bool(node.get("case_retained")),
                "stamp_code": stamp_code,
                "priority_floor": priority_floor,
                "path": path,
            }
        chosen = next((e for e in edges_from.get(cur, []) if _edge_matches(e, facts, policy)), None)
        if chosen is None:
            return {"sink": "", "case_retained": False, "error": f"no outgoing match at {cur}", "path": path}
        if chosen.get("stamp_code"):
            stamp_code = str(chosen["stamp_code"])
        if chosen.get("priority_floor"):
            priority_floor = str(chosen["priority_floor"])
        path.append({"node": cur, "edge": chosen.get("id"), "to": chosen.get("to"), "label": chosen.get("label")})
        cur = str(chosen.get("to") or "")
    return {"sink": "", "case_retained": False, "error": f"cycle or missing node at {cur}", "path": path}


def _clause_problems(clause: object, edge_id: str, vocab: dict) -> list[str]:
    if not isinstance(clause, dict):
        return [f"edge `{edge_id}` carries non-dict condition {clause!r}"]
    bad: list[str] = []
    fact = clause.get("fact")
    op = clause.get("op")
    if fact not in vocab:
        bad.append(f"edge `{edge_id}` references unknown fact {fact!r}")
    if op not in OPERATORS:
        bad.append(f"edge `{edge_id}` uses unknown operator {op!r}")
    if op not in ("is_true", "is_false") and "value" not in clause:
        bad.append(f"edge `{edge_id}` operator {op!r} omits `value`")
    return bad


def _safety_probe_problems(dag: dict) -> list[str]:
    bad: list[str] = []
    base = {
        "age_over_max": False,
        "self_monitor_quiet": False,
        "is_hunt": False,
        "guard_floor": False,
        "touches_crown_jewel": False,
        "dual_use_lifecycle_trigger": False,
        "ke_result": "pass",
        "ke_disposition": "iris_alert",
        "severity_id": 2,
        "tora_verdict": "FP",
        "all_refused": False,
        "dedup_hit": False,
        "keep_apart": False,
        "absorb_or_campaign_hit": False,
        "same_host_or_shared_source": False,
        "priority_band": "P3",
        "lane": "impact",
        "retry_held": False,
    }
    probes = (
        ("guard_floor", {"guard_floor": True}),
        ("touches_crown_jewel", {"touches_crown_jewel": True}),
        ("dual_use_lifecycle_trigger", {"dual_use_lifecycle_trigger": True}),
        ("severity_id>=5", {"severity_id": 5}),
    )
    for label, override in probes:
        res = evaluate_trace({**base, **override}, dag)
        sink = res.get("sink")
        if sink in SINKS_CASELESS or not res.get("case_retained"):
            bad.append(f"safety guardrail violated: `{label}` routed to case-less/failed sink {sink!r}")
    return bad


def _topology_problems(
    nodes: dict[str, dict],
    edges: list[dict],
    entry: str,
    stage_idx: dict[str, int],
) -> tuple[list[str], dict[str, list[dict]]]:
    bad: list[str] = []
    outgoing: dict[str, list[dict]] = {nid: [] for nid in nodes}
    indeg: dict[str, int] = {nid: 0 for nid in nodes}
    for e in edges:
        src, dst = str(e.get("from") or ""), str(e.get("to") or "")
        if src not in nodes or dst not in nodes:
            continue
        if stage_idx[str(nodes[dst].get("stage"))] < stage_idx[str(nodes[src].get("stage"))]:
            bad.append(f"edge `{e.get('id')}` goes backwards in stages: {src} -> {dst}")
        outgoing[src].append(e)
        indeg[dst] += 1

    queue = [nid for nid, deg in indeg.items() if deg == 0]
    visited_topo = 0
    while queue:
        cur = queue.pop(0)
        visited_topo += 1
        for e in outgoing[cur]:
            nxt = str(e["to"])
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    if visited_topo != len(nodes):
        bad.append("DAG contains a cycle")

    seen: set[str] = set()
    walk = [entry] if entry in nodes else []
    while walk:
        cur = walk.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        walk.extend(str(e["to"]) for e in outgoing[cur] if str(e["to"]) in nodes)
    unreachable = sorted(set(nodes) - seen)
    if unreachable:
        bad.append(f"unreachable DAG nodes: {unreachable}")
    return bad, outgoing


def validate_dag(dag: dict) -> list[str]:
    """Validate structure, acyclicity, totality, closed vocabulary, reason codes, and L0 safety floors."""
    if not isinstance(dag, dict):
        return ["SOP DAG must be a JSON object"]
    bad: list[str] = []
    stages = list(dag.get("stages") or [])
    if tuple(stages) != STAGES:
        bad.append(f"stages {stages!r} != {list(STAGES)!r}")
    stage_idx = {s: i for i, s in enumerate(STAGES)}

    nodes_raw = dag.get("nodes") or []
    nodes: dict[str, dict] = {}
    for n in nodes_raw:
        if not isinstance(n, dict) or not n.get("id"):
            bad.append(f"invalid node entry {n!r}")
            continue
        nid = str(n["id"])
        if nid in nodes:
            bad.append(f"duplicate node id `{nid}`")
        nodes[nid] = n
        if n.get("stage") not in stage_idx:
            bad.append(f"node `{nid}` has unknown stage {n.get('stage')!r}")

    entry = str(dag.get("entry_node") or "")
    if entry not in nodes:
        bad.append(f"entry_node {entry!r} not present in nodes")

    vocab = dag.get("fact_vocabulary") if isinstance(dag.get("fact_vocabulary"), dict) else FACT_VOCABULARY
    edges = [e for e in (dag.get("edges") or []) if isinstance(e, dict)]
    for e in edges:
        eid = str(e.get("id") or "?")
        src, dst = str(e.get("from") or ""), str(e.get("to") or "")
        if src not in nodes:
            bad.append(f"edge `{eid}` source `{src}` not in nodes")
        if dst not in nodes:
            bad.append(f"edge `{eid}` target `{dst}` not in nodes")
        sc = e.get("stamp_code")
        if sc and sc not in decision_stamp.REASON_CODES:
            bad.append(f"edge `{eid}` references unknown decision_stamp code {sc!r}")
        for c in (e.get("when") or []) if isinstance(e.get("when"), list) else []:
            bad.extend(_clause_problems(c, eid, vocab))
        for c in (e.get("when_any") or []) if isinstance(e.get("when_any"), list) else []:
            bad.extend(_clause_problems(c, eid, vocab))

    topo_bad, outgoing = _topology_problems(nodes, edges, entry, stage_idx)
    bad.extend(topo_bad)

    for nid, n in nodes.items():
        if n.get("kind") == "sink":
            if outgoing[nid]:
                bad.append(f"sink node `{nid}` must have no outgoing edges")
        elif not any(e.get("else") for e in outgoing[nid]):
            bad.append(f"decision node `{nid}` lacks an unconditional `else` branch")

    if not bad:
        bad.extend(_safety_probe_problems(dag))
    return bad


def unmapped_reason_codes(dag: dict | None = None) -> list[str]:
    """Ordered `decision_stamp.REASON_CODES` that carry no corresponding `stamp_code` edge in `dag`."""
    g = dag if isinstance(dag, dict) else DEFAULT_DAG
    mapped = {
        str(e["stamp_code"])
        for e in (g.get("edges") or [])
        if isinstance(e, dict) and e.get("stamp_code")
    }
    return sorted(set(decision_stamp.REASON_CODES) - mapped)


def portal_dag() -> dict:
    """Deep copy of DEFAULT_DAG annotated with reason-code coverage and deterministic `dag_sha256` for SOC Portal."""
    doc = copy.deepcopy(DEFAULT_DAG)
    mapped = sorted({
        str(e["stamp_code"])
        for e in (doc.get("edges") or [])
        if isinstance(e, dict) and e.get("stamp_code")
    })
    doc["mapped_reason_codes"] = mapped
    doc["unmapped_reason_codes"] = unmapped_reason_codes(doc)
    body = {k: v for k, v in doc.items() if k != "dag_sha256"}
    doc["dag_sha256"] = "sha256:" + hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return doc
