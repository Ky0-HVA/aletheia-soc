"""Agent reasoning ledger — the auditable trail of what the AI actually did, STEP BY STEP.

REPLAYABLE MEANS THE SEQUENCE, NOT THE TRANSCRIPT. `make case-replay` reconstructs the ordered steps
and proves none is missing; it cannot re-run the model, because the prompt bodies are deliberately
not here (see below). A reader who takes "replayable" to mean the exchange can be reproduced will be
wrong, and an audit asking for every prompt and response will not find them on this platform.

Every LLM call and every agent decision becomes a structured step: which case, which agent, which
node, what it did, what it found. It ships to the LAKE as `tenant=sys` events (via the gateway
`ocsf_audit_llm` mapper), so the agents' own behaviour is queryable AND detectable. This is what lets
a prompt-injected TORA draining the lake FIRE something instead of nothing (the platform's
long-standing blind spot: it could not see itself). `make case-replay` reads one case's steps back.

It is NOT mirrored to the case Timeline: a step stamped with the time it was written put 90–95% of
every Timeline on the AI's clock, not the incident's (docs/architecture.md, not in this release). The case
shows the agents' work on its tasks and notes.

Records carry prompt/response SIZES, never the prompt bodies — so the trail is safe to put on a
collected stream. A response is in its record only when it is short (`response_summary`); a longer
one is left out whole and the field says so.
That is a deliberate trade and a stated LIMIT: full-transcript retention would need a private store
keyed by content hash with only references on the case, which this platform does not have. What an
auditor can be shown today is the step sequence, its integrity, and the query→result evidence notes
— not the text sent to or returned by the model.
Context (case_id/agent/node) is carried in a ContextVar the agent sets once, so the low-level router
picks it up without every call site passing it.
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time

from _common.whole import whole_or_omit

log = logging.getLogger("aletheia.ledger")

LEDGER_MARKER = "ALETHEIA_LEDGER "

LEDGER_PATH = os.getenv("LLM_AUDIT_LOG", "")
_LOCK = threading.Lock()

_NUMERIC_RE = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")

_CTX: contextvars.ContextVar = contextvars.ContextVar("ledger_ctx", default={})

_RUNS: dict[str, dict] = {}
_RUNS_MAX = 256


def _run_slot(run_id: str) -> dict:
    slot = _RUNS.get(run_id)
    if slot is None:
        if len(_RUNS) >= _RUNS_MAX:
            for stale in list(_RUNS)[:len(_RUNS) - _RUNS_MAX + 1]:
                _RUNS.pop(stale, None)
        slot = _RUNS[run_id] = {"seq": 0, "prev": ""}
    return slot


def set_context(case_id, agent: str, node: str = "", **extra) -> None:
    """Bind the current case/agent/node for every step emitted on this task. Called once when an
    agent starts working a case; the router and later steps inherit it.

    `extra` carries any additional correlation key. Triage runs BEFORE a case exists — it is what
    decides whether one is opened — so `case_id` is legitimately None there and the alert's own id is
    the only thing tying those records together. Without it the earliest reasoning, including a
    guardrail hit on the raw log, is unjoinable to anything.

    A fresh `ledger_run` is minted here unless the caller passes one, so a run is exactly "one agent
    working one case" — the unit an analyst replays.
    """
    _CTX.set({"case_id": (int(case_id) if str(case_id or "").isdigit() else case_id),
              "agent": agent, "node": node,
              "ledger_run": str(extra.pop("ledger_run", "") or secrets.token_hex(8)),
              **{k: v for k, v in extra.items() if v not in (None, "")}})


def bind_node(node: str) -> None:
    ctx = dict(_CTX.get() or {})
    ctx["node"] = node
    _CTX.set(ctx)


def context() -> dict:
    return dict(_CTX.get() or {})


_INT_FIELDS   = {"latency_ms", "queue_ms", "hits", "urls", "iterations", "tora_task_count", "hypothesis_count",
                 "system_chars", "user_chars", "response_chars", "http_code", "ledger_seq",
                 "prompt_tokens", "completion_tokens", "prompt_eval_ms", "eval_ms", "thinking_chars",
                 "entity_refused", "entity_recovered", "duplicates_dropped", "answered_earlier",
                 "rebind_code_fixed", "rebind_model_fixed", "rebind_refused", "rebind_model_calls",
                 "record_insufficient",
                 "record_set_aside", "carried_tora", "carried_vera",
                 "guard_hits", "guard_fields", "guard_failed",
                 "prompt_omitted",
                 "checks_count", "checks_rendered", "checks_unrendered", "checks_blind",
                 "checks_no_entity", "checks_branch_rendered", "checks_branch_unrendered",
                 "host_role_dual",
                 "checks_dispatched", "checks_answered", "checks_negative", "checks_unanswered",
                 "checks_not_run", "checks_rounds", "checks_branch_code", "checks_branch_kira", "checks_branch_unseen",
                 "checks_branch_high", "checks_branch_low", "checks_branch_held",
                 "checks_opened_by_reading",
                 "checks_covered", "checks_free_form", "checks_covered_readmitted", "checks_covered_refused",
                 "checks_silent", "checks_unprobed",
                 "checks_no_record",
                 "checks_cap", "checks_reused_host", "checks_readmitted", "checks_branch_entries",
                 "checks_probes", "checks_probe_ms", "checks_run_ms",
                 "checks_stopped", "checks_case_cap", "checks_explore", "checks_explore_reserve",
                 "checks_batches", "checks_iris_tasks", "checks_record_failed",
                 "checks_attempts_spent", "attempts", "attempts_cap",
                 "matrix_cells", "matrix_undecided", "matrix_positives", "matrix_blank", "matrix_timeline",
                 "matrix_ke_cells", "matrix_ke_own_rows", "matrix_ruled_out_channels",
                 "matrix_retained_triggers",
                 "proposals", "proposals_check", "proposals_source", "proposals_vera", "proposals_filled",
                 "proposals_asked", "proposals_open", "proposals_moot",
                 "ke_declared", "ke_in_scope", "ke_matched", "ke_pass", "ke_fail", "ke_unverified",
                 "ke_problems",
                 "kb_returned", "kb_dropped", "kb_sources", "kb_left_out", "kb_shown", "kb_used", "kb_cited",
                 "kb_dropped_no_record", "kb_dropped_superseded", "kb_dropped_revoked", "kb_dropped_expired",
                 "kb_dropped_past_valid", "kb_dropped_this_incident", "kb_dropped_lesson", "kb_dropped_duplicate",
                 "kb_dropped_foreign", "kb_dropped_simulation",
                 "kb_seeds", "kb_seeds_left_out", "kb_seeds_shown", "kb_seeds_used", "kb_seeds_named",
                 "seeded_tasks",
                 "tagged_tasks", "bears_if_declared",
                 "ledger_part", "ledger_parts",
                 "scout_leads", "scout_rejected", "scout_expanded", "scout_queries", "scout_suppressed",
                 "first_move_units", "first_move_answered",
                 "reason_len"}
_FLOAT_FIELDS = {"ts", "confidence"}
_BOOL_FIELDS  = {"injection", "error", "degraded", "vera", "seeded"}
_WORD_NUM = {"none": 0.0, "very low": 0.1, "low": 0.3, "medium": 0.6, "moderate": 0.6,
             "high": 0.9, "very high": 0.95, "critical": 1.0, "certain": 1.0}


def _coerce(rec: dict) -> dict:
    out: dict = {}
    for k, v in rec.items():
        if v is None:
            continue
        try:
            if k in _BOOL_FIELDS:
                out[k] = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes")
            elif k in _INT_FIELDS or k in _FLOAT_FIELDS:
                if isinstance(v, bool):
                    n = float(v)
                elif isinstance(v, (int, float)):
                    n = float(v)
                else:
                    s = str(v).strip().lower().rstrip("%")
                    n = _WORD_NUM.get(s, float(s) if _NUMERIC_RE.fullmatch(s) else None)
                if n is None:
                    continue
                out[k] = int(n) if k in _INT_FIELDS else round(float(n), 6)
            elif isinstance(v, (dict, list)):
                out[k] = json.dumps(v, default=str, ensure_ascii=False)
            else:
                out[k] = str(v)
        except Exception:                                         # noqa: BLE001 — never lose a record
            out[k] = str(v)
    return out


PART_FIELD_MAX = 8191
_ENVELOPE = ("ts", "case_id", "case_tenant", "alert_id", "trace_id", "agent", "node", "ledger_run",
             "ledger_seq")
_NOT_SPLIT = frozenset(_ENVELOPE) | {"kind", "ledger_prev", "ledger_keys", "ledger_hash"}

_BODY_ROOM = {"response_summary": 240}
_BODY_WHERE = "not kept — the ledger records a response's size (`response_chars`), not its body"


def _pieces(s: str, cap: int) -> list:
    """`s` in pieces of at most `cap` characters that join back to `s`; a piece ends after a space
    when the second half of its window has one, so a word is seldom divided."""
    out, i = [], 0
    while len(s) - i > cap:
        j = s.rfind(" ", i + cap // 2, i + cap) + 1 or i + cap
        out.append(s[i:j])
        i = j
    out.append(s[i:])
    return out


def _parts(rec: dict) -> list:
    """The records written for `rec`: itself, or its parts when a field is over `PART_FIELD_MAX`."""
    split = {k: _pieces(v, PART_FIELD_MAX) for k, v in rec.items()
             if isinstance(v, str) and len(v) > PART_FIELD_MAX and k not in _NOT_SPLIT}
    if not split:
        return [rec]
    n = max(len(p) for p in split.values())
    meta = {"ledger_parts": n, "ledger_split": ",".join(sorted(split))}
    env = {k: rec[k] for k in _ENVELOPE if k in rec}
    out = [{**rec, **{k: p[0] for k, p in split.items()}, "ledger_part": 1, **meta}]
    for i in range(1, n):
        out.append({**env, "kind": "part", "ledger_part": i + 1, **meta,
                    **{k: p[i] for k, p in split.items() if i < len(p)}})
    return out


def record_hash(rec: dict) -> str:
    """The record's identity, over the fields the AGENT wrote — named by `ledger_keys`.

    Canonical: sorted keys, no spaces. The replay tool recomputes this from what the LAKE stored, so
    the two sides must serialise identically — sort order is not cosmetic here, it is the contract.

    The projection is the whole fix. Hashing "everything except the hash" was correct at the moment
    of writing and wrong one hop later: a ledger record travels stdout → collector → gateway VRL →
    the lake, and the pipeline ADDS fields on the way (`aletheia.vendor`, `tenant_id`, `time`,
    `class_uid`, `ingest_ts`). The verifier then hashed the agent's fields plus the pipeline's and
    disagreed with the writer on EVERY record — 20 of 20 on a real case, which is not an integrity
    report, it is a broken check that cannot say anything. One added field is enough.

    `ledger_keys` is written by the agent, covered by the hash, and lists exactly what was hashed —
    so a field the agent adds later is still covered automatically (the original intent), while a
    field the pipeline adds is ignored, and neither side has to know what the other appends.
    """
    body = {k: v for k, v in rec.items() if k != "ledger_hash"}
    keys = str(rec.get("ledger_keys") or "")
    if keys:
        want = set(keys.split(",")) | {"ledger_keys"}
        body = {k: v for k, v in body.items() if k in want}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), default=str,
                   ensure_ascii=False).encode()).hexdigest()[:32]


def write(event: dict) -> None:
    """Emit one ledger event on stdout for the collector (and the jsonl when LLM_AUDIT_LOG is set):
    one line, or one per part (`_parts`). Callers go through `step`.

    Never raises — an audit that can throw would take the investigation with it, and the whole point
    is that the agent's work is recorded, not blocked. `flush` is not optional: stdout is
    block-buffered when it is not a tty, so without it a record can sit in the buffer indefinitely
    and an audit trail that arrives eventually is not an audit trail.
    """
    try:
        rec = _coerce({"ts": round(time.time(), 3), **(context()), **(event or {})})
        with _LOCK:
            run = str(rec.get("ledger_run") or "")
            if run:
                slot = _run_slot(run)
                slot["seq"] += 1
                rec["ledger_seq"] = slot["seq"]
                rec["ledger_prev"] = slot["prev"]
                rec["ledger_keys"] = ",".join(sorted(
                    k for k in rec if k not in ("ledger_hash", "ledger_keys")))
                rec["ledger_hash"] = slot["prev"] = record_hash(rec)
            lines = [json.dumps(p, default=str, ensure_ascii=False) for p in _parts(rec)]
            for line in lines:
                print(LEDGER_MARKER + line, flush=True)
            if LEDGER_PATH:
                os.makedirs(os.path.dirname(LEDGER_PATH), exist_ok=True)
                with open(LEDGER_PATH, "a", encoding="utf-8") as fh:
                    fh.write("".join(line + "\n" for line in lines))
    except Exception as e:                                        # noqa: BLE001
        log.debug("[ledger] write failed: %r", e)


STEP_TORA_SCOUT = "tora_scout"


def step(kind: str, detail: str = "", **fields) -> None:
    """A reasoning/decision step: kind ∈ {plan, checks, dispatch, query, tool, finding, verdict, error,
    llm_call, knowledge, knowledge_used, task_attempt, tora_scout}. `detail` is the human-readable line; `fields` are the structured facts (engine, query,
    hits, entity, tool, verdict…) queried in the lake.

    The one place a ledger record is bounded, and nothing in it is cut: callers pass values whole, a
    model's answer is whole or left out whole (`_BODY_ROOM`), and a record with a field over
    `PART_FIELD_MAX` is written as numbered parts (`_parts`)."""
    rec = {"kind": str(kind), **({"detail": str(detail)} if detail not in (None, "") else {}),
           **fields}
    for k, room in _BODY_ROOM.items():
        if rec.get(k) is not None:
            rec[k] = whole_or_omit(rec[k], room, _BODY_WHERE)
    write(rec)
