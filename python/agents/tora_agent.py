"""TORA — Triage Operations & Response Agent.

L1 triage: classify incoming OCSF alert as FP (auto-close) or ESCALATE.
Uses the hybrid LLM router (local lane → the declared backup lane `llm-backup`).
"""
from __future__ import annotations

import concurrent.futures
import contextvars
import datetime as dt
import json
import logging
import os
import re
import time
import uuid
from typing import TypedDict

import httpx
from fastapi import BackgroundTasks, FastAPI
from fastapi.responses import JSONResponse

from agents.llm_router import RouterUnavailable, breaker_status, lane_banner, route_chat
from _common import ch_backpressure
from _common import sop_dag, tora_verdict
from agents import iris_enrich, knowledge_block, ledger, playbook_guide, task_kind, tora_task
from agents import entity_scope
from agents import entity_table, tora_scout
from agents import case_literals, case_rows, row_judgement, store_rule
from agents import attack_chains, content, hypotheses, known_env, recorded
from agents.tools import row_profile
from agents.tools.query_clickhouse import ROW_SPAN, TABLE_PLACEHOLDERS, hot_covers, query_clickhouse
from agents.tools.soc_context import entity_context
from agents.llm_json import extract_json_or
from agents import guardrails
from agents.guardrails import injection_detected, mark_injection
from agents import phishing_tool
from agents.tools.deobfuscate import decode_from_alert
from _common import cache
from _common import case_memory
from _common.embed import embed as _embed_shared
from _common.whole import Prompt

log = logging.getLogger("aletheia.tora")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

SYSTEM = """You are TORA, an SOC L1 triage agent.
Given an OCSF alert + recent context, return a single JSON object:
  {"verdict":"FP"|"ESCALATE","confidence":0..1,"rationale":"..."}
Rules:
- severity_id >= 4 or class_uid in (2004,4001,4002) → ESCALATE.
- confidence < 0.5 → ESCALATE (human-in-the-loop).
- if phishing_checks shows is_phishing=true with high confidence → ESCALATE.
- decoded_command, when present, is the DE-OBFUSCATED command line, decoded mechanically. Triage what
  it does, not the fact that it was encoded. If decoded_command.undecodable is true the payload is
  unanalysed — never FP it, and never invent what the encoded blob contained.
- Your rationale rests on the alert and recent_context, and never names an item of related_knowledge.
- Output JSON only.""" + "\n" + knowledge_block.RULE

PHISH_ESCALATE_CONF = float(os.getenv("TORA_PHISH_ESCALATE_CONF", "0.6"))

class TState(TypedDict, total=False):
    alert:     dict
    tenant_id: str
    context:   dict
    phishing:  list
    decoded:   dict
    verdict:   dict
    endpoint:  str
    known_env: dict
    knowledge: dict


_QDRANT_URL  = os.getenv("QDRANT_URL", "http://qdrant.aletheia.svc.cluster.local:6333")
_EMBED_URL   = os.getenv("EMBED_URL", os.getenv("LOCAL_OLLAMA_URL", "http://ollama-local:11434"))
_EMBED_MODEL = os.getenv("EMBED_MODEL", "bge-m3")


_QUERY_FAULTS = ("engine-refused", "unknown-field")


_EMBED_DIM = int(os.getenv("EMBED_DIM", str(case_memory.EMBED_DIM_DEFAULT)))
_EMBED_TIMEOUT_S = int(os.getenv("EMBED_TIMEOUT_S", "30"))
_EMBED_KEEP_ALIVE = os.getenv("EMBED_KEEP_ALIVE", os.getenv("ROUTER_KEEP_ALIVE", "30m"))
_QDRANT_TIMEOUT_S = int(os.getenv("QDRANT_TIMEOUT_S", "15"))


def _ensure_memory_collection(coll: str) -> bool:
    """Create the precedent collection if it is absent. True when it exists afterwards.

    The config comes from `case_memory.collection_config` rather than from a literal here: a
    collection created at one dimension rejects every search embedded at another, and that arrives
    as an empty recall — indistinguishable from no memory yet. Two writers, one contract.
    """
    try:
        if httpx.get(f"{_QDRANT_URL}/collections/{coll}",
                     timeout=_QDRANT_TIMEOUT_S).status_code == 200:
            return True
        r = httpx.put(f"{_QDRANT_URL}/collections/{coll}",
                      json=case_memory.collection_config(_EMBED_DIM),
                      timeout=_QDRANT_TIMEOUT_S)
        if r.status_code >= 400:
            log.warning("[tora] could not create precedent collection %s → %s %s",
                        coll, r.status_code, r.text)
            return False
        log.info("[tora] created precedent collection %s (dim %d)", coll, _EMBED_DIM)
        return True
    except Exception as e:                                        # noqa: BLE001
        log.warning("[tora] precedent collection check failed for %s: %r", coll, e)
        return False


def _embed(text: str) -> list:
    """Delegated to `_common.embed`, which both embedding callers now share — see the module for why
    the cold load needs its own clock."""
    return _embed_shared(text)


def _remember_observed(tenant_id: str, key: str, ident: dict | None, case_id, question: str,
                       engine: str, query: str, hits: int, answer: str,
                       refused: dict | None = None, by: str = "") -> None:
    """Write ONE `observed` entry: what was asked, what was run, and what came back.

    The precedent store used to fill ONLY when an analyst closed a case with a verdict tag, and
    DFIR-IRIS 2.4.27 exposes `case_tags` on neither endpoint — so nothing could read a verdict, so
    nothing was ever written. Measured: 444 cases, 0 tagged, an empty collection. A store whose fill
    rate depends on an optional manual step is empty on day one and at the moment it would have
    helped.

    Agent work fills it instead, from the first case, so an entry no longer waits on a human
    verdict. What is stored is deliberately not a conclusion: `kind=observed` is written with no
    verdict and the recall labels it so, because an agent's own judgement fed back as precedent is
    the platform agreeing with itself. The ANALYST's verdict reaches it at the close:
    `feedback_collector.qdrant_writer` sets it on every entry of the case, found by `iris_case_id` —
    the adjudicated point is keyed on the alert, so no shared id joins the two.

    The most useful thing here is the QUERY. TORA's measured failure mode is writing a query that
    matches nothing and reading the zero as absence; a store that can answer "for this detection
    shape, the query that returned rows was X, and this narrower one returned none" accumulates
    operational knowledge no rule expresses and no prompt carries. Best-effort throughout — memory
    is an optimisation, and a case must never fail because a write to it did.

    `refused` is the statement the store refused on the way to this answer (loop A) and `by` the
    agent that wrote the revision: it makes the entry a query lesson, which Kira and VERA are given
    by detection shape before they write a statement."""
    if not (key and _QDRANT_URL):
        return
    try:
        coll = case_memory.collection(tenant_id)
    except case_memory.NotATenant as e:
        log.warning("[tora] observed-memory write REFUSED: %s — no collection was named from it", e)
        return
    try:
        pid = case_memory.observed_point_id(case_id, question)
        point = {
            **case_memory.identity_filter(ident),
            "kind":        case_memory.KIND_OBSERVED,
            "iris_case_id": int(case_id) if str(case_id).isdigit() else case_id,
            "question":    question,
            "engine":      engine or "ch",
            "query":       str(query),
            "rows":        int(hits or 0),
            "retrieved":   bool(hits),
            "answer":      str(answer),
            "recall_key":  key,
            "tenant_id":   tenant_id,
            **({"lesson":         "query_fix",
                "refused_query":  str(refused.get("query") or ""),
                "refused_why":    str(refused.get("why_code") or ""),
                "refused_fields": [str(x) for x in refused.get("unknown_fields") or []],
                "by":             by}
               if refused else {}),
        }
        case_memory.store_observed(case_memory.observed_record(tenant_id, pid, key, point, case_id=case_id,
                                                               question=question, author=by or "tora"))
    except Exception as e:                                        # noqa: BLE001
        log.warning("[tora] observed-memory entry for %s could not be built: %r", coll, e)
        return
    if not _ensure_memory_collection(coll):
        return
    try:
        emb = _embed(key)
    except Exception as e:                                        # noqa: BLE001
        log.warning("[tora] observed-memory EMBED failed (%s, %ss) for %s: %r — the precedent store "
                    "is not filling and nothing else in this platform would say so",
                    _EMBED_MODEL, _EMBED_TIMEOUT_S, coll, e)
        return
    try:
        r = httpx.put(f"{_QDRANT_URL}/collections/{coll}/points",
                  params={"wait": "false"},
                  json={"points": [{"id": pid, "vector": emb, "payload": {**point, **emb.declared}}]},
                  timeout=_QDRANT_TIMEOUT_S)
        if r.status_code >= 400:
            log.warning("[tora] observed-memory write REFUSED %s → %s %s — the precedent store is "
                        "NOT filling", coll, r.status_code, r.text)
    except Exception as e:                                        # noqa: BLE001
        log.warning("[tora] observed-memory UPSERT failed for %s: %r — the embed succeeded, so this "
                    "is Qdrant or the collection, not the embedder", coll, e)


def _refusal_of(payload: dict) -> dict | None:
    """The refused statement this answer is a revision of — Kira's record of it — or None.

    Only a query fault makes the pair a lesson: a revision after a store that was full or down, or
    after an invented entity, says nothing about which fields or grammar the store accepts."""
    rev = payload.get("revision_of") if isinstance(payload.get("revision_of"), dict) else {}
    return rev if rev.get("query") and rev.get("why_code") in _QUERY_FAULTS else None


_CONTEXT_H = int(os.getenv("TORA_CONTEXT_H", "24"))
_TS = "%Y-%m-%d %H:%M:%S"


def _context_ask(alert: dict) -> tuple:
    """`(statement, window start, window end, why not asked)` of the triage context: this rule's events in the
    `_CONTEXT_H` hours up to the alert's latest evidence, newest first, on the recent-events table. Not asked when the
    alert names no rule or carries no time: an unbounded or rule-less read is not this question."""
    rid = str(alert.get("rule_id") or "").strip()
    _lo, hi = entity_scope.evidence_span(alert)
    if not rid:
        return "", "", "", "the alert names no rule_id, so no other firing of its rule could be asked"
    if hi is None:
        return "", "", "", f"the alert carries no time, so the {_CONTEXT_H} hours before it could not be bounded"
    w0 = (hi - dt.timedelta(hours=_CONTEXT_H)).strftime(_TS)
    w1 = (hi + dt.timedelta(seconds=1)).strftime(_TS)
    return (f"SELECT * FROM {{events}} WHERE rule_id = {entity_table.sql_literal(rid)} "
            f"AND time BETWEEN '{w0}' AND '{w1}' ORDER BY time DESC LIMIT 20", w0, w1, "")


def _node_pull_context(state: TState) -> TState:
    """Pull this rule's recent firings from the recent-events table + the knowledge store, phishing and decoding."""
    alert = state["alert"] or {}
    q, w0, w1, why = _context_ask(alert)
    res = ({"error": why, "error_kind": "not-asked"} if why else
           query_clickhouse.invoke({"sql": q, "tenant_id": state["tenant_id"], "limit": 20, "scope": "hot",
                                    "neighbourhood": entity_scope.sql_predicate(
                                        {**alert, "tenant_id": state["tenant_id"]}, w0, w1)}))
    unread = _unread(res)
    if not unread and not _retrieved_rows(res)[1] and not hot_covers(w0):
        unread = (f"not tried: the window starts {w0}, before the days the recent-events table keeps, so "
                  f"a zero there is not this rule's silence")
    state["context"] = {"unreadable": unread} if unread else res
    if unread:
        log.warning("[tora] context pull for %s could not be read (%s) — triage runs without it, "
                    "never FP", q or alert.get("rule_id"), unread)
    ledger.step("query", f"tora_context: {q or why}", engine="ch", retrieval_source="tora_context",
                query=q, hits=0 if unread else _retrieved_rows(res)[1], error=bool(unread),
                **({"error_detail": unread} if unread else {}))
    state["knowledge"] = knowledge_block.ask(state["tenant_id"], state["alert"], caller="tora",
                                             known_env=state.get("known_env"))
    a = state["alert"]
    urls = phishing_tool.extract_urls(a.get("url"), a.get("uri"), a.get("request_url"),
                                      a.get("referrer"), a.get("raw"), a.get("rule_description"))
    if urls:
        state["phishing"] = phishing_tool.check_urls(urls)
        ledger.step("tool", f"check_url: {urls[0]}", tool="check_url", urls=len(urls))
    else:
        state["phishing"] = []
    state["decoded"] = decode_from_alert(a)
    if state["decoded"]:
        ledger.step("tool", f"deobfuscate: {state['decoded'].get('layers')}", tool="deobfuscate",
                    layers=",".join(state["decoded"].get("layers") or []),
                    undecodable=bool(state["decoded"].get("undecodable")))
    return state


def _node_classify(state: TState) -> TState:
    knowledge = knowledge_block.block(state.get("knowledge"), state["tenant_id"], caller="tora")
    user = Prompt({
        "alert":           state["alert"],
        "decoded_command": state.get("decoded") or {},
        "phishing_checks": state.get("phishing", []),
        knowledge_block.PROMPT_KEY: knowledge,
        "playbook_skill":  playbook_guide.tora_skill(state.get("alert") or {}),
        "recent_context":  state.get("context") or {},
    }, label="tora/triage", keep=("alert",),
        shed=(knowledge_block.PROMPT_KEY, "playbook_skill", "recent_context", "alert", "phishing_checks", "decoded_command"),
        where={"alert": "the case", knowledge_block.PROMPT_KEY: knowledge_block.WHERE,
               "playbook_skill": "the active IR playbook",
               "recent_context": f"the recent-events table, this rule over the {_CONTEXT_H} hours before the alert"})

    try:
        raw, endpoint = route_chat(SYSTEM, user, want_json=True)
    except RouterUnavailable as e:
        log.warning("[tora] router unavailable: %s", e)
        state["endpoint"] = "none"
        state["verdict"] = {"verdict": "ESCALATE", "confidence": 0.0,
                             "rationale": f"LLM router unavailable: {e}"}
        return state
    state["endpoint"] = endpoint
    knowledge_block.mark_used(knowledge, user, raw, by="tora/triage")
    obj, _detail = extract_json_or(raw, {}, endpoint=str(endpoint), what="tora:verdict", log=log)
    if _detail:
        state["verdict"] = {"verdict": "ESCALATE", "confidence": 0.0,
                             "rationale": "non-JSON output"}
        return state
    v = str(obj.get("verdict", "ESCALATE")).upper()
    conf = max(0.0, min(1.0, float(obj.get("confidence", 0.0))))
    rationale = str(obj.get("rationale", ""))
    alert = state.get("alert", {})
    floor = []
    try:
        if int(alert.get("severity_id", 0) or 0) >= 4:
            floor.append("severity_id>=4")
    except (TypeError, ValueError):
        pass
    if alert.get("class_uid") in (2004, 4001, 4002, "2004", "4001", "4002"):
        floor.append(f"class_uid={alert.get('class_uid')}")
    floor += guardrails.floor_reasons(alert)
    lifecycle = sop_dag.lifecycle_floor(state.get("known_env"), alert)
    if lifecycle["held"]:
        floor.append("dual-use-lifecycle-trigger")
    if lifecycle["code"]:
        rationale = f"[{lifecycle['code']}{': ' + lifecycle['entry'] if lifecycle['entry'] else ''}] " + rationale
    if any(p.get("is_phishing") and float(p.get("confidence") or 0) >= PHISH_ESCALATE_CONF
           for p in state.get("phishing", [])):
        floor.append("phishing-url-detected")
    if (state.get("decoded") or {}).get("undecodable"):
        floor.append("undecodable-encoded-payload")
    if (state.get("context") or {}).get("unreadable"):
        floor.append("context-unavailable")
    floor += [f"{name}-not-shown-whole" for name, part in (("alert", "alert"), ("context", "recent_context"))
              if part in user.not_shown]
    if conf < 0.5:
        floor.append("confidence<0.5")
    if knowledge_block.names_an_item(rationale):
        floor.append("rationale-rests-on-knowledge")
    if floor and v != "ESCALATE":
        v = "ESCALATE"
        rationale = f"[safety-floor: {', '.join(floor)}] " + rationale
    state["verdict"] = {
        "verdict":    v if v in ("FP", "ESCALATE") else "ESCALATE",
        "confidence": conf,
        "rationale":  rationale,
        **({"prompt_not_shown": user.not_shown} if user.not_shown else {}),
    }
    return state


class _LinearTriageGraph:
    """Two-step sequential triage pipeline replacing linear LangGraph wrapper."""

    def invoke(self, state: dict) -> dict:
        cur = _node_pull_context(dict(state))
        return _node_classify(cur)


def _build_graph():
    return _LinearTriageGraph()


GRAPH = _build_graph()
app = FastAPI(title="TORA")


@app.get("/health")
async def health():
    breakers = breaker_status()
    healthy = breakers["local"] != "open" or breakers["fallback"] != "open"
    return {
        "status":  "ok" if healthy else "degraded",
        "role":    "TORA",
        "breakers": breakers,
        "content": content.status(),
        "verdict_reports": dict(tora_verdict.TALLY),
    }


_FEEDBACK_URL = os.getenv("FEEDBACK_URL", "http://feedback-collector.aletheia.svc.cluster.local:8080")


def _write_verdict(alert: dict, verdict: dict, tenant_id: str,
                   endpoint: str, latency_ms: int) -> None:
    """Report TORA's verdict to the feedback collector, signed (`_common.tora_verdict`): an alert the gate turns away
    opens no case, so this report is its FP-ledger row (`case_outcomes.gate_write`), and the only count of a simulated
    attack the gate dropped. Fire-and-forget; a failure is logged with its status and body and counted
    (`tora_verdict.TALLY`), never blocks triage."""
    try:
        doc = {
            "ts":               dt.datetime.utcnow().isoformat() + "Z",
            "tenant_id":        tenant_id,
            "alert_id":         alert.get("event_id") or alert.get("alert_id"),
            "rule_id":          alert.get("rule_id"),
            "alert_type":       alert.get("alert_type"),
            "detection_pillar": alert.get("aletheia", {}).get("detection_pillar", "base_rule"),
            "vendor":           alert.get("aletheia", {}).get("vendor"),
            "severity_id":      alert.get("severity_id"),
            "ai_verdict":       verdict.get("verdict"),
            "ai_confidence":    verdict.get("confidence"),
            "ai_rationale":     verdict.get("rationale"),
            "llm_endpoint":     endpoint,
            "latency_ms":       latency_ms,
        }
        for k in (*case_memory.IDENTITY_FIELDS, "entity_kind", "entity_value",
                  *iris_enrich.PROVENANCE_KEYS):
            v = alert.get(k)
            if k not in doc and v not in (None, "", [], {}):
                doc[k] = [str(x) for x in v] if isinstance(v, (list, tuple)) else str(v)
        body = json.dumps(doc, default=str).encode()
        sig = tora_verdict.signature(body)
        if not sig:
            log.warning("[tora] verdict NOT reported — this pod holds no %s, and the collector refuses an "
                        "unsigned one: an alert the gate turned away is in no FP ledger", tora_verdict.SECRET_ENV)
            tora_verdict.tally("unsigned")
            return
        r = httpx.post(f"{_FEEDBACK_URL}/tora-verdict", content=body, timeout=10,
                       headers={"Content-Type": "application/json", tora_verdict.HEADER: sig})
        r.raise_for_status()
        tora_verdict.tally("ok")
    except Exception as e:
        body = e.response.text if isinstance(e, httpx.HTTPStatusError) else ""
        tora_verdict.tally("refused")
        log.warning("[tora] verdict write-back failed: %r %s — its FP-ledger row is lost (/health verdict_reports)",
                    e, body)


@app.post("/triage")
def triage(payload: dict):
    t0 = time.monotonic()
    alert = mark_injection(payload.get("alert") or payload)
    tenant = str(alert.get("tenant_id") or "").strip()
    if not tenant:
        log.error("[tora] triage refused: the alert names no tenant_id")
        return {"error": "the alert names no tenant_id — triage was not run against tenant `default`"}
    ledger.set_context(payload.get("case_id") or alert.get("case_id"), "tora", "triage", case_tenant=tenant,
                       alert_id=alert.get("event_id") or alert.get("alert_id"),
                       trace_id=uuid.uuid4().hex[:12])
    guard = guardrails.open_run(alert)
    if injection_detected(alert):
        ledger.step("finding", "prompt-injection neutralized in the alert before triage",
                    injection=True, entity=alert.get("src_ip") or alert.get("hostname"))
    if guardrails.scan_failed(alert):
        ledger.step("finding", "the injection guard could not scan the alert before triage: never an FP",
                    injection=True, error=True, guard_failed=len(guard.alert_failed),
                    guard_fail_reason=",".join(f"{f.field}:{f.reason}" for f in guard.alert_failed))
    out = GRAPH.invoke({"alert": alert, "tenant_id": tenant,
                        "known_env": payload.get(known_env.KEY) if known_env.is_record(payload.get(known_env.KEY)) else {}})
    out["latency_ms"] = int((time.monotonic() - t0) * 1000)
    v = out.get("verdict", {}) or {}
    held = guardrails.floor_reasons(alert, guard)
    if held and isinstance(out.get("verdict"), dict):
        v[guardrails.FLOOR_KEY] = held
    ledger.step("verdict", f"{v.get('verdict', '?')} · confidence={v.get('confidence', '?')}",
                verdict=v.get("verdict"), confidence=v.get("confidence"),
                endpoint=out.get("endpoint", "unknown"), latency_ms=out["latency_ms"],
                alert_type=alert.get("alert_type") or alert.get("rule_id"))
    _write_verdict(alert, v, tenant, out.get("endpoint", "unknown"), out["latency_ms"])
    return out


_FACT_FIELDS = ("hostname", "user_name", "src_ip", "dst_ip", "process_name", "rule_id")
_FACT_TOP = 3
_ROW_TIME_FIELDS = ("time", "event_time", "ts")

HAND_BACK = {
    "no-query":           "write",
    "engine-refused":     "rewrite",
    "unknown-field":      "rewrite",
    "entity-not-in-case": "rewrite",
    "unreadable":         "rewrite",
    "no-window":          "case",
    "unavailable":        "retry",
    "backpressure":       "retry",
}


def _has_rows(ctx) -> bool:
    """Did this retrieval actually return anything? The caller handles the error case.

    Checks every shape the tools return -- `rows` (ClickHouse), `nodes` (entity baseline), `hits` --
    because a key left out here reads as an empty result, which is the same
    defect this guard exists to catch, pointed the other way."""
    if not isinstance(ctx, dict):
        return False
    if "columns" in ctx:
        return _retrieved_rows(ctx)[1] > 0
    if isinstance(ctx.get("total"), int) and ctx["total"] > 0:
        return True
    return any(ctx.get(k) for k in ("hits", "rows", "nodes"))


def _when(payload: dict) -> str:
    """`entity_scope.BEFORE` when the task asks about its entity's history before the alert, else "".
    The planner says so (`when`); every store's bound for the task is read off it."""
    return entity_scope.BEFORE if str(payload.get("when") or "").strip().lower() == entity_scope.BEFORE else ""


def _incident_window(payload: dict) -> tuple[str, str]:
    """(start, end) for this task — ONE definition, in `entity_scope`; for a question about the
    history before the alert, the end is the first event that raised it (`_when`).

    Three modules computed this independently and had already diverged: this one read a
    different set of time fields from the other two, so an alert carrying only `event_time` or
    `ts` produced NO window here and a correct one there — an unbounded query, which is not a
    wider search but a search of the wrong period that cannot say so.
    """
    return entity_scope.incident_window(payload, _when(payload))


def _retrieved_rows(ctx: dict) -> tuple:
    """`(rows as dicts, total matched)` for one retrieval, read by the SHAPE the tool returned — the
    lake answers `columns`/`rows`, a tool of dicts `hits`/`total`, whatever the source is called. A scalar
    aggregate (`SELECT count() …`) is one row whose single column IS the number, beside the span the
    lake tool dates an aggregate by (`ROW_SPAN`)."""
    if "columns" in ctx:
        cols, rows = ctx.get("columns") or [], ctx.get("rows") or []
        return [dict(zip(cols, r)) for r in rows], row_profile.lake_matched(cols, rows, ctx.get("total_at_least"),
                                                                         ROW_SPAN)
    matched = ctx.get("hits") or []
    return matched, ctx.get("total", len(matched))


def _unread(ctx) -> str:
    """Why one tool answer is not a result `_retrieved_rows` can read, or "": not a dict, an
    `error`, or neither shape it reads — which it would read as zero rows."""
    if not isinstance(ctx, dict):
        return f"the tool returned {type(ctx).__name__}"
    if ctx.get("error"):
        return f"{ctx.get('error_kind') or 'error'}: {' '.join(str(ctx['error']).split())}"
    if "columns" in ctx or isinstance(ctx.get("hits"), list):
        return ""
    return (f"the tool returned neither `hits` nor `columns`/`rows` "
            f"(keys: {', '.join(map(str, ctx)) or 'none'})")


_UNAVAILABLE_KINDS = ("clickhouse_unavailable", "mcp_unavailable", "mcp_timeout")


def _refusal_code(res: dict) -> str:
    """Why a store refused a statement, as a `HAND_BACK` code. ONE classifier, so the same refusal is one code
    whichever reader (TORA, the lessons it records) asks."""
    return ("backpressure" if ch_backpressure.is_backpressure(RuntimeError(str(res.get("error") or "")))
            else "unavailable" if res.get("error_kind") in _UNAVAILABLE_KINDS
            else "unknown-field" if res.get("unknown_fields")
            else "engine-refused")


_TASK_MEMO_TTL_S = int(os.getenv("TORA_TASK_MEMO_TTL_S", str(6 * 3600)))
_TASK_ROWS = 200


_SQL_SHAPE = re.compile(r"^\s*\(?\s*(?:WITH|SELECT)\b", re.I)
NOT_SQL = ("not a lake statement: TORA runs ClickHouse SQL only — the search index is retired and a Lucene query "
           "is never translated. Write `SELECT … FROM {events} WHERE …` with no time clause: the incident window "
           "is applied to {events} for you (`{processes}`, for ancestry, has no time)")
NO_WINDOW_BOUND = ("it names no time of its own and no incident window could be derived for this case to hold it "
                   "to, so it was not run: run as written it would search the whole lake")
_LAKE_TABLES = tuple("{" + t + "}" for t in TABLE_PLACEHOLDERS)


def _engine_of(query: str) -> str:
    """`ch` when the text is a lake statement, else "" (no engine) — decided by the text alone, never by a label.
    TORA runs `ch` only: anything else (a Lucene query out of habit) is handed back `unreadable` with `NOT_SQL` and
    never translated."""
    q = query or ""
    return "ch" if _SQL_SHAPE.match(q) or any(t in q for t in _LAKE_TABLES) else ""


def _task_memo_key(payload: dict) -> str:
    return cache.cache_key(
        "tora_task",
        payload.get("case_id") or payload.get("iris_case_id") or "nocase",
        payload.get("tenant_id"),
        str(payload.get("alert_time") or ""),
        (payload.get("question") or "").strip().lower(),
        json.dumps(payload.get("entities") or {}, sort_keys=True, default=str),
        str(payload.get("query") or ""),
        _when(payload),
        json.dumps(payload.get(row_judgement.KEY) or [], sort_keys=True, default=str),
        json.dumps([payload.get("alert"), payload.get("campaign_member_alerts")], sort_keys=True, default=str),
    )


_FORWARD = (
    ("profile", lambda v: v),
    ("neighbourhood", lambda v: v),
    ("degraded", lambda v: str(v)),
    ("unknown_fields", lambda v: [str(x) for x in v]),
    ("truncated", lambda v: bool(v)),
    ("total_at_least", lambda v: int(v)),
)


_LEARNED_MAX = 8


def _fault_of(res: dict) -> str:
    """The `HAND_BACK` code of one answer that did not run its statement as written, or "": a code an
    agent's own check wrote (`error_kind` one of `HAND_BACK`'s — no store judged that statement) as
    written; a store's refusal as `_refusal_code` reads it; else a field the store lacks."""
    if str(res.get("error_kind") or "") in HAND_BACK:
        return str(res["error_kind"])
    if res.get("error"):
        return _refusal_code(res)
    return "unknown-field" if res.get("unknown_fields") else ""


@app.post("/lessons/learned")
def lessons_learned(payload: dict, background: BackgroundTasks):
    """Loop A's write half for revisions another agent wrote and ran itself — VERA's, relayed by
    Kira, which holds the alert's recall key and can reach TORA. Each pair is a statement a store did
    not run as written and the next one, which did. Held to the rules a revision of Kira's is held to
    before `task` records it — the first a query fault (`_QUERY_FAULTS`), the second run as written —
    and stored by `_remember_observed` after the answer, so the caller never waits on the embedder.
    No tenant, no write."""
    tenant, key = str(payload.get("tenant_id") or ""), str(payload.get("memory_key") or "")
    by = str(payload.get("by") or "").strip().lower()
    if not (tenant and key and re.fullmatch(r"[a-z]{2,16}", by)):
        return JSONResponse({"error": "tenant_id, memory_key and by are required"}, status_code=400)
    if not _QDRANT_URL:
        return JSONResponse({"error": "no QDRANT_URL on TORA"}, status_code=503)
    try:
        case_memory.collection(tenant)
    except case_memory.NotATenant as e:
        log.warning("[tora] loop A: revisions by %s REFUSED: %s", by, e)
        return JSONResponse({"error": str(e)}, status_code=400)
    recorded, skipped = 0, []
    for pair in (payload.get("pairs") or [])[:_LEARNED_MAX]:
        pair = pair if isinstance(pair, dict) else {}
        refused, ran = (pair.get(k) if isinstance(pair.get(k), dict) else {} for k in ("refused", "ran"))
        first, then = str(refused.get("statement") or "").strip(), str(ran.get("statement") or "").strip()
        why = _fault_of(refused)
        if not (first and then) or first == then:
            skipped.append("no revision")
        elif _engine_of(then) != "ch":
            skipped.append("the revision is not a lake statement")
        elif why not in _QUERY_FAULTS:
            skipped.append(f"the first statement was no query fault ({why or 'it ran as written'})")
        elif ran.get("error") or _not_as_written(ran):
            skipped.append("the revision did not run as written")
        else:
            try:
                rows = max(0, int(ran.get("rows") or 0))
            except (TypeError, ValueError):
                rows = 0
            background.add_task(
                _remember_observed, tenant, key, payload.get("memory_identity"), payload.get("case_id"),
                f"[{by}] revised: {first}", f"{by}_{_engine_of(then)}", then, rows,
                f"{rows} row(s) — {by}'s revision of a statement the store refused ({why})",
                refused={"query": first, "why_code": why,
                         "unknown_fields": [str(x) for x in refused.get("unknown_fields") or []]},
                by=by)
            recorded += 1
    log.info("[tora] loop A: %d revision(s) by %s recorded for %s case %s, %d skipped%s", recorded,
             by, tenant, payload.get("case_id"), len(skipped),
             f" — {'; '.join(dict.fromkeys(skipped))}" if skipped else "")
    return {"recorded": recorded, "skipped": skipped}


def _not_as_written(ctx: dict) -> str:
    """The store's own account of running something other than the statement it was given — `degraded`, or a
    field the store lacks — or "" when it ran it as written."""
    said = str(ctx.get("degraded") or "").strip()
    if said:
        return said
    unknown = [str(x) for x in ctx.get("unknown_fields") or []]
    return f"field(s) the store does not have: {', '.join(unknown)}" if unknown else ""


def _ran(runs: list, engine: str, source: str, statement: str, ctx) -> dict:
    """One store asked, recorded in `runs` in the order the stores were asked: the statement, what
    came back, and — `void` — the store's sentence when it did not run that statement as written:
    it ran something else, or it refused and ran nothing. The ledger step carries the statement,
    the row count and whether the store refused it, NOT `void`: a void leg is told from a tested
    negative on the `stores` entry the caller receives."""
    ctx = ctx if isinstance(ctx, dict) else {"error": f"the tool returned {type(ctx).__name__}"}
    code = _refusal_code(ctx) if ctx.get("error") else ""
    rows = 0 if code else _retrieved_rows(ctx)[1]
    void = (f"the store never ran it ({code}: {' '.join(str(ctx.get('error')).split())})"
            if code else _not_as_written(ctx))
    rec = {"engine": engine, "source": source, "statement": statement, "ctx": ctx,
           "rows": rows, "why_code": code, "void": void,
           **({} if code else row_profile.entity_count(engine, statement, ctx))}
    runs.append(rec)
    ledger.step("query", f"{source}: {statement}", engine=engine, retrieval_source=source,
                query=statement, hits=rows, error=bool(code))
    if code:
        log.warning("[tora-task] %s refused (%s) kind=%s err=%s q=%r", source, code,
                    ctx.get("error_kind"), ctx.get("error"), statement)
    return ctx


def _stores(runs: list) -> list:
    """Every store asked, as the caller reads it: the engine, the exact statement, what came back,
    `void` — the store's sentence when it did not run that statement as written, else "" — and
    `entity_rows` / `entity_rows_over` when the store's neighbourhood counted the entity's log records
    (`row_profile.entity_count`). A zero is a tested negative only over entries whose `void` is empty
    and that counted records in the window (`row_profile.window_rows` above 0); with none counted there it is
    UNKNOWN (`iris_enrich.LOGS_UNKNOWN`)."""
    return [{"engine": r["engine"], "source": r["source"], "statement": r["statement"],
             "rows": r["rows"], "why_code": r["why_code"], "void": r["void"],
             **{k: r[k] for k in ("entity_rows", "entity_rows_over", "scope") if k in r}} for r in runs]


def _off_case(payload: dict, statement: str) -> tuple:
    """`(names, unread)` for one statement, read before any store is asked: the host, address and
    account literals it pins that nothing handed over for this case carries — its entities, its
    alert, its campaign members and their contributing events — each once, in the order it names
    them; and `unread`, "" when the shared reader read it, else the reader's reason it could not.

    A statement the reader cannot read is not run, whatever was handed over: which subject it pins
    is unknown, so its zero cannot be told from a zero about a host the plan invented, nor its rows
    from rows about one. `off_case_literals` reads such a statement as naming nothing, so the
    reader's own reading (`constraints`, which raises `Unreadable`) is asked first. With nothing
    handed over a statement that reads names nothing: no reference is not proof of an invention.

    A member's contributing events are handed to the reader on their own, as the members are: the
    bridge stores whole member alerts, and an event inside one sits deeper than the reader walks."""
    members = payload.get("campaign_member_alerts")
    events = [e for m in (members if isinstance(members, list) else []) if isinstance(m, dict)
              and isinstance(m.get("contributing_events"), list) for e in m["contributing_events"]]
    refs = [payload.get("entities"), payload.get("alert"), members, events]
    if not statement:
        return [], ""
    try:
        case_literals.constraints(statement)
        return list(dict.fromkeys(case_literals.off_case_literals((statement,), refs))), ""
    except Exception as e:                                        # noqa: BLE001 — any fault: not read
        why = " ".join(str(e).split()) or type(e).__name__
        log.warning("[tora-task] the case check could not read %r (%s) — it is not run",
                    statement, why)
        return [], why


def _not_read(unread: str) -> str:
    """The hand-back's account of a statement the case check could not read."""
    return (f"the case check could not read the statement ({unread}), so which host, address or "
            f"account it asks about is unknown and it was not run — write it plainer")


def _hand_back(payload: dict, runs: list, t0: float, why_code: str, engine: str, statement: str,
               res: dict | None = None, error: str = "", foreign=()) -> dict:
    """The query back to the caller that wrote it, with the store's own account of why it did not
    answer, and nothing run in its place. Never memoised: the same statement fails the same way, and
    a revision is a different memo key.

    `foreign` is every host, address or account the task's statements pin that nothing handed over
    for this case carries, whatever the code: never empty on `entity-not-in-case`, and read by
    whoever asks the question next, because no zero about one of those literals answers it. It is
    carried whole — a refusal set cut short lets the literal past the cut through."""
    res = res or {}
    rejected = {"engine": engine, "statement": statement, "why_code": why_code,
                "action": HAND_BACK[why_code],
                "error_kind": str(res.get("error_kind") or ""),
                "error": str(res.get("error") or error),
                "unknown_fields": [str(x) for x in res.get("unknown_fields") or []],
                "hint": str(res.get("hint") or ""),
                "foreign": [str(x) for x in foreign]}
    ledger.step("hand_back", f"{why_code}: {statement}", why_code=why_code,
                action=rejected["action"], engine=engine, query=statement)
    log.info("[tora-task] handed back (%s → %s) case=%s: %r", why_code, rejected["action"],
             payload.get("case_id"), statement)
    return {"query_rejected": rejected, "query": str(payload.get("query") or "").strip(), "hits": 0,
            "stores": _stores(runs), "latency_ms": int((time.monotonic() - t0) * 1000)}


def _facts(rows: list, total) -> dict:
    """What the rows show, computed: how many matched, the most frequent values of the fields a
    finding is told by, and when the activity was first and last seen — over the rows in hand."""
    top = {}
    for field in _FACT_FIELDS:
        counts: dict = {}
        for r in rows:
            v = r.get(field) if isinstance(r, dict) else None
            if v not in (None, "", [], {}):
                counts[str(v)] = counts.get(str(v), 0) + 1
        if counts:
            top[field] = [[v, n] for v, n in
                          sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:_FACT_TOP]]
    seen = sorted(d for d in (entity_scope.parse_ts(next((r.get(k) for k in _ROW_TIME_FIELDS
                                                          if r.get(k)), None))
                              for r in rows if isinstance(r, dict)) if d is not None)
    facts = {"rows_matched": int(total or 0), "rows_read": len(rows), "top": top}
    if seen:
        facts["first_seen"] = seen[0].strftime("%Y-%m-%d %H:%M:%S")
        facts["last_seen"] = seen[-1].strftime("%Y-%m-%d %H:%M:%S")
    return facts


def _store_name(r: dict, w0: str, w1: str) -> str:
    return "the recent-events table" if r.get("scope") == "hot" else "the lake"


def _answer_line(facts: dict, runs: list, w0: str, w1: str) -> str:
    """The answer's own sentences, written by code from the facts, so the count, the groups, the
    period and the stores asked never depend on a model."""
    asked = "; ".join(f"{_store_name(r, w0, w1)}: "
                      + (f"NOT CHECKED ({r['why_code']})" if r["why_code"] else
                         f"{r['rows']}" + (", NOT run as written" if r["void"] else ""))
                      for r in runs)
    n = facts["rows_matched"]
    if not n:
        written = [r for r in runs if not r["void"]]
        no_logs = [r for r in written if row_profile.counted_rows(r) == 0]
        uncounted = [r for r in written if row_profile.counted_rows(r) is None]
        kept = [r for r in written if (row_profile.counted_rows(r) or 0) > 0 and row_profile.window_rows(r) is None]
        with_logs = [r for r in written if (row_profile.window_rows(r) or 0) > 0]
        void = "".join(f" NOT CHECKED on {_store_name(r, w0, w1)} — {r['void']}." if r["why_code"]
                       else f" Not run as written on {_store_name(r, w0, w1)} — {r['void']} — so "
                            f"that zero is NOT evidence of absence." for r in runs if r["void"])
        if not written:
            return f"0 rows matched ({asked}).{void}"
        absent_note = "".join(f" No log records exist for the case's entities in "
                              f"{_store_name(r, w0, w1)} {row_profile.over_words(r)}, so that zero is NOT "
                              f"evidence of absence." for r in no_logs)
        unknown_note = "".join(f" {_store_name(r, w0, w1)} counted none of the case's entities' log records, "
                               f"so whether they logged there in this window is UNKNOWN and that zero is NOT "
                               f"evidence of absence." for r in uncounted)
        kept_note = "".join(f" {_store_name(r, w0, w1)} holds {row_profile.counted_rows(r)} log record(s) of the "
                            f"case's entities {row_profile.over_words(r)}, not counted for this window, so whether "
                            f"they logged there in this window is UNKNOWN and that zero is NOT a tested negative."
                            for r in kept)
        if not with_logs and not uncounted and not kept:
            where = " and ".join(_store_name(r, w0, w1) for r in no_logs)
            return (f"0 rows matched ({asked}). No log records exist for the case's entities in "
                    f"{where} over this window (0 entity events in store), so this zero is absence "
                    f"of logs, NOT a tested negative.{void}")
        if not with_logs:
            return (f"0 rows matched ({asked}). No store counted log records of the case's entities in this "
                    f"window, so this zero is UNKNOWN, NOT a tested negative."
                    f"{absent_note}{unknown_note}{kept_note}{void}")
        return (f"0 rows matched ({asked}). The query ran as written"
                + ("" if len(with_logs) == len(runs) else
                   " only on " + " and ".join(_store_name(r, w0, w1) for r in with_logs))
                + f", so this is a tested negative over "
                  f"{'those stores' if len(with_logs) > 1 else 'that store'} (entity logs exist in the window and "
                  f"the queried event did not occur)."
                + absent_note + unknown_note + kept_note + void)
    parts = [f"{'at least ' if facts.get('matched_at_least') else ''}{n} row(s) matched ({asked})."]
    if facts.get("top"):
        parts.append(f"Most frequent among the {facts['rows_read']} row(s) read — " + "; ".join(
            f"{f}: " + ", ".join(f"{v} ({c})" for v, c in pairs)
            for f, pairs in facts["top"].items()) + ".")
    if facts.get("first_seen"):
        parts.append(f"First seen {facts['first_seen']}, last seen {facts['last_seen']}.")
    if facts.get("store_notice"):
        parts.append(f"The store reports: {facts['store_notice']}.")
    return " ".join(parts)


def _settle_task(case_id: int, task_id: int, payload: dict, out: dict) -> str:
    """TORA's own `[TORA]` task (design G7): how this run ended, recorded on the task Kira opened for it.
    `answered` (the answer on the task, Done), `handed back` (the hand-back on the task, left In progress for
    Kira's one revision or VERA's deep dive), `unable` (a hand-back nothing will fix: recorded, Done),
    `returned` (a store that never judged it: back to To do) or `failed` (`tora_task.settled`). Then TORA's line
    in its own section of the Summary. Kira writes none of it. The answer is recorded under the question Kira says
    the task asks (`identity`): what a later run, or the incident this case folds into, reads instead of asking
    again. A check unit has no task of its own: its batch records it (`_run_batch`, `_record_batch`)."""
    q = str(payload.get("question") or "")
    ident = str(payload.get("identity") or "")
    title = task_kind.title(task_kind.TORA, q)
    brief = {"expect": payload.get("expect") or ""}
    run_id = str(payload.get("run_id") or "")
    rej = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else None
    ended = tora_task.settled(out)
    if ended == "failed":
        iris_enrich.record_task_error(case_id, task_id, title, str(out.get("error") or out.get("retrieval_error")),
                                      detail=tora_task.provenance(out))
    elif ended == "returned":
        iris_enrich.record_task_error(case_id, task_id, title, tora_task.hand_back_error(rej),
                                      detail=tora_task.provenance(out))
    elif rej and str(rej.get("action") or "") == "case":
        ended = "unable"
        iris_enrich.record_task_error(case_id, task_id, title, "UNABLE — " + tora_task.hand_back_error(rej),
                                      detail=tora_task.provenance(out), revert=False)
        iris_enrich.mark_task_done(case_id, task_id)
    elif rej:
        ended = "handed back"
        iris_enrich.record_task_result(case_id, task_id, tora_task.result_block(brief, out),
                                       met_expectation=tora_task.expectation_note(brief, out), run_id=run_id,
                                       identity=ident)
    else:
        iris_enrich.record_task_result(case_id, task_id, tora_task.result_block(brief, out),
                                       evidence=iris_enrich.tora_evidence_title(q, task_id),
                                       met_expectation=tora_task.expectation_note(brief, out), run_id=run_id,
                                       identity=ident)
        iris_enrich.mark_task_done(case_id, task_id)
    iris_enrich.summary_append(case_id, [tora_task.summary_line(task_id, out, q)])
    return ended


@app.post("/task")
def task(payload: dict):
    """One task Kira sent: `_run_task`, and — when the task has its IRIS task (`iris_task_id`) — TORA's own
    record of it there (design G7): In progress when it starts, then the answer or the hand-back and the
    status (`_settle_task`), and TORA's line in its own Summary section. A run that raises is recorded
    as a failure on the task and answered as one."""
    cid = payload.get("case_id") or payload.get("iris_case_id")
    tid = int(payload.get("iris_task_id") or 0)
    if cid and tid:
        iris_enrich.mark_task_inprogress(int(cid), tid)
    try:
        out = _run_task(payload)
    except Exception as e:                                        # noqa: BLE001 — recorded, then answered
        log.warning("[tora-task] case=%s task=%s raised: %r", cid, tid, e)
        out = {"error": repr(e)}
    if cid and tid:
        try:
            ended = _settle_task(int(cid), tid, payload, out if isinstance(out, dict) else {"error": repr(out)})
            log.info("[tora-task] case=%s task=%s recorded on the task: %s", cid, tid, ended)
        except Exception as e:                                    # noqa: BLE001 — the answer still goes back
            log.warning("[tora-task] case=%s task=%s: the outcome could NOT be recorded on the task: %r",
                        cid, tid, e)
    return out


_CHECKS_PARALLEL_MAX = int(os.getenv("TORA_CHECKS_PARALLEL_MAX", "8"))


def _unit_task(payload: dict, unit: dict) -> dict:
    """One check unit of a batch as `_run_task` reads a task: the batch's case, tenant, run, window and record, the
    unit's question, identity, statement and check; no entity set (the statement names its entry) and no IRIS task."""
    base = {k: payload[k] for k in ("case_id", "tenant_id", "run_id", "alert_time", "alert", "campaign_member_alerts")
            if k in payload}
    return dict(base, question=str(unit.get("q") or ""), identity=str(unit.get("identity") or ""),
                query=str(unit.get("statement") or ""), entities={}, redo=bool(unit.get("redo")),
                check=unit.get("check") if isinstance(unit.get("check"), dict) else {})


@app.post("/checks")
def checks_batch(payload: dict):
    """Kira's check units of one round as one batch, with no IRIS task each (`_run_batch`)."""
    return _run_batch(payload)


@app.post("/checks/record")
def checks_record(payload: dict):
    """The run's playbook checks on IRIS once they end, one task a playbook (`_record_batch`)."""
    return _record_batch(payload)


@app.post("/scout")
def scout_route(payload: dict):
    """Run bounded contrastive + lookback scout queries for an alert and return a JSON ScoutResult."""
    body = payload if isinstance(payload, dict) else {}
    alert = body.get("alert") if isinstance(body.get("alert"), dict) else body
    findings = body.get("findings") if isinstance(body.get("findings"), list) else []
    tenant = str(body.get("tenant_id") or alert.get("tenant_id") or "").strip()
    use_llm = bool(body.get("use_llm", True))
    return tora_scout.run_contrastive_scout(alert, findings, tenant_id=tenant, use_llm=use_llm).model_dump(mode="json")


def _run_batch(payload: dict) -> dict:
    """Kira's check units of one round as one batch, with no IRIS task each. Each unit's statement
    runs through `_run_task` — the path, the data tool and the agent identity a task runs on: the lake as
    agent_reader, through the `soc.agent_events_*` views, scoped to the batch's tenant — `concurrency` at a time,
    and one not started by `deadline_s` is not run. Every answer goes to the store under its unit key
    (`task_kind.unit_key`) with the question it asks, the facts code read from its rows and the window it read, in
    one write for the batch (`tora_task.unit_census`): what the citations, the K2/K3 re-checks, the host's next
    case and a fold read. Nothing is written on IRIS here; the run's checks go on their playbooks' tasks once they
    end (`_record_batch`). `{"results": [...], "stored": n}`, results in unit order, each with how it `settled`."""
    units = [u for u in payload.get("units") or [] if isinstance(u, dict)]
    left = payload.get("deadline_s")
    deadline = time.monotonic() + float(left) if isinstance(left, (int, float)) and not isinstance(left, bool) else 0.0
    width = max(1, min(int(payload.get("concurrency") or 1), _CHECKS_PARALLEL_MAX, len(units) or 1))

    def one(u: dict) -> dict:
        if deadline and time.monotonic() > deadline:
            return {"not_run": "the check run's wall clock was spent before it started"}
        try:
            got = _run_task(_unit_task(payload, u), record=False)
        except Exception as e:                                    # noqa: BLE001 — that unit's own fault
            log.warning("[tora-checks] case=%s unit %s raised: %r", payload.get("case_id"), u.get("identity"), e)
            return {"error": repr(e)}
        return dict(got) if isinstance(got, dict) else {"error": f"the task returned {type(got).__name__}"}
    outs: list = []
    if units:
        with concurrent.futures.ThreadPoolExecutor(max_workers=width) as ex:
            futs = [ex.submit(contextvars.copy_context().run, one, u) for u in units]
        for f in futs:
            try:
                outs.append(f.result())
            except Exception as e:                                # noqa: BLE001
                outs.append({"error": repr(e)})
    run_id = str(payload.get("run_id") or "")
    rows = []
    for u, o in zip(units, outs):
        try:
            row = tora_task.unit_census(u, o, run_id)
        except Exception as e:                                    # noqa: BLE001 — that unit's census, said
            log.warning("[tora-checks] case=%s unit %s: its answer could NOT be read for the store: %r",
                        payload.get("case_id"), u.get("identity"), e)
            row = None
        rows += [row] if row else []
    stored = 0
    cid = payload.get("case_id")
    if cid and rows:
        got = iris_enrich.record_unit_results(int(cid), rows)
        stored = int(got.get("stored") or 0) if isinstance(got, dict) else 0
    log.info("[tora-checks] case=%s %d unit(s) at %d a time: %s · %d answer(s) stored", cid, len(units), width,
             ", ".join(f"{k} {v}" for k, v in sorted({s: sum(1 for o in outs if tora_task.settled(o) == s)
                                                      for s in map(tora_task.settled, outs)}.items())), stored)
    return {"results": [dict(o, settled=tora_task.settled(o), task_id=task_kind.unit_key(u.get("identity")))
                        for u, o in zip(units, outs)], "stored": stored}


def _unit_steps(rows: list) -> list:
    """`(kind, statement, result)` of each of one playbook's units that ran, for its evidence note: the statement and
    what came back, the rows whole."""
    steps = []
    for r in rows:
        out = r.get("out") if isinstance(r.get("out"), dict) else {}
        if not out or out.get("not_run") or out.get("answered_earlier"):
            continue
        cr = out.get("check_rows") if isinstance(out.get("check_rows"), dict) else {}
        rej = out.get("query_rejected") if isinstance(out.get("query_rejected"), dict) else None
        said = out.get("answer") or (tora_task.hand_back_error(rej) if rej else out.get("error")) or ""
        steps.append((str(out.get("qsrc") or "kira_ch"), str(out.get("query") or r.get("statement") or ""),
                      {"answer": said, "columns": cr.get("columns") or [], "rows": cr.get("rows") or [],
                       "total": out.get("hits"), "degraded": out.get("degraded")}))
    return steps


def _unit_rows(rows: list) -> list:
    """Every row the playbook's units returned, whole, each beside the unit (`unit`) that asked it."""
    got = []
    for r in rows:
        cr = (r.get("out") or {}).get("check_rows") if isinstance(r.get("out"), dict) else None
        cols = [str(c) for c in (cr or {}).get("columns") or []]
        for row in (cr or {}).get("rows") or []:
            got.append({"unit": str(r.get("identity") or ""),
                        "row": dict(zip(cols, row)) if isinstance(row, (list, tuple)) else row})
    return got


def _record_batch(payload: dict) -> dict:
    """The run's playbook checks on IRIS once they end, one `[TORA] [checks <playbook>]` task per
    playbook the checks are written in (`holders`, opened by Kira): its results table — every unit the run planned
    on it, with its status, the facts code read and where an earlier answer it cites is (`tora_task.checks_table`)
    — its evidence note (each statement and what came back) and one evidence file of every row; then Done, or To do
    while a unit failed or its store never judged it, so the next run asks it again, with those units on one row of
    the Agent Task Errors note. One line of TORA's Summary part for the run. `{"recorded": {playbook: task id}}`."""
    cid = int(payload.get("case_id") or 0)
    holders = {str(k): int(v) for k, v in (payload.get("holders") or {}).items() if str(v).isdigit() and int(v)}
    rows = [r for r in payload.get("results") or [] if isinstance(r, dict)]
    if not cid or not holders:
        return {"recorded": {}, "error": "no case or no task to record the checks on"}
    done, lines = {}, []
    for domain, tid in sorted(holders.items()):
        mine = [r for r in rows if task_kind.unit_domain(r.get("check")) == domain]
        if not mine:
            continue
        name = f"{domain} playbook checks"
        note = iris_enrich.tora_evidence_title(name, tid)
        steps = _unit_steps(mine)
        if steps:
            iris_enrich.record_tool_evidence(
                cid, "TORA",
                [{"kind": k, "query": q, "result": iris_enrich.evidence_result(res)} for k, q, res in steps],
                note_title=note, question=name)
        evidence = None
        got = _unit_rows(mine)
        if got:
            evidence = iris_enrich.store_evidence_file(
                cid, name, got, description=f"TORA check units of the {domain} playbook: every row each unit's "
                                            f"statement returned, beside the unit that asked it.\n")
        ended = {tora_task.settled(r.get("out")) for r in mine if isinstance(r.get("out"), dict)}
        again = [r for r in mine if isinstance(r.get("out"), dict)
                 and tora_task.settled(r["out"]) in ("failed", "returned", "unable")]
        iris_enrich.record_checks_task(cid, tid, tora_task.checks_table(domain, mine, note if steps else "", evidence))
        if again:
            iris_enrich.record_task_error(
                cid, tid, task_kind.checks_title(domain),
                f"{len(again)} check unit(s) did not answer: " + "; ".join(
                    f"{r.get('identity')} — {tora_task.settled(r['out'])}: "
                    + (tora_task.hand_back_error(r["out"]["query_rejected"])
                       if isinstance(r["out"].get("query_rejected"), dict) else str(r["out"].get("error") or ""))
                    for r in again),
                revert=bool(ended & {"failed", "returned"}))
        if not (ended & {"failed", "returned"}):
            iris_enrich.mark_task_done(cid, tid)
        done[domain] = tid
        lines.append({"kind": "task", "task": tid,
                      "outcome": f"{len(mine)} check unit(s) of the {domain} playbook · "
                                 + ", ".join(f"{s} {sum(1 for r in mine if r.get('status') == s)}"
                                             for s in dict.fromkeys(str(r.get("status")) for r in mine))})
    if lines:
        iris_enrich.summary_append(cid, lines)
    return {"recorded": done}


def _run_task(payload: dict, record: bool = True):
    """Run the query the caller wrote and report what it returned — or hand it back.

    TORA writes no query. `query` runs exactly as given, in the incident window, on the store that holds the period it
    reads (`store_rule`; a zero is asked again of the other store); a `query` that is not
    a lake statement is handed back `unreadable` (`NOT_SQL`) and never run. A query that could not answer as
    written comes back as `query_rejected` (codes, actions and fields: `HAND_BACK`) and nothing runs in its
    place. A query that ran as written and matched nothing is a result — a tested negative only where the lake
    counted the case's entities in the window (`_answer_line`); a store that ran something else is `void` on its
    `stores` entry, and then the zero is void (`degraded`), not a negative."""
    ledger.set_context(payload.get("case_id"), "tora", "task", case_tenant=payload.get("tenant_id"))
    check = payload.get("check") if isinstance(payload.get("check"), dict) else None
    if not str(payload.get("tenant_id") or "").strip():
        log.error("[tora-task] case=%s refused: the task names no tenant_id", payload.get("case_id"))
        return {"error": "the task names no tenant_id — refused rather than run against tenant `default`"}
    t0 = time.monotonic()
    memo_k = _task_memo_key(payload)
    memo = None if payload.get("redo") else cache.get_json(memo_k)
    if memo is not None:
        memo = dict(memo)
        memo["memo"] = True
        memo["latency_ms"] = int((time.monotonic() - t0) * 1000)
        log.info("[tora-task] MEMO hit case=%s tenant=%s q=%r",
                 payload.get("case_id"), payload.get("tenant_id"),
                 payload.get("question") or "")
        return memo
    question = payload.get("question", "")
    tenant = payload["tenant_id"]
    entities = payload.get("entities") or {}
    w0, w1 = _incident_window(payload)
    ceiling = {"before": w1} if _when(payload) and w1 else {}
    nbs = entity_scope.sql_predicate({**entities, "tenant_id": tenant}, w0, w1)
    kq = str(payload.get("query") or "").strip()
    runs: list = []
    if not kq:
        return _hand_back(payload, runs, t0, "no-query", "", "",
                          error="the task carried no query, and TORA writes none", foreign=[])
    if _engine_of(kq) != "ch":
        return _hand_back(payload, runs, t0, "unreadable", "ch", kq, error=NOT_SQL, foreign=[])
    marked = case_literals.WINDOW_START in kq
    kq, unfilled = case_literals.with_window(kq, w0, w1)
    foreign, unread = _off_case(payload, kq)
    if unfilled:
        return _hand_back(payload, runs, t0, "unreadable" if w0 and w1 else "no-window", "ch", kq,
                          error=unfilled, foreign=foreign)
    if unread:
        return _hand_back(payload, runs, t0, "unreadable", "ch", kq, error=_not_read(unread),
                          foreign=foreign)
    unbound = "{events}" in kq and not case_literals.names_its_time(kq)
    if unbound and not (w0 and w1):
        return _hand_back(payload, runs, t0, "no-window", "ch", kq, error=NO_WINDOW_BOUND, foreign=foreign)
    bounds = {"after": w0, "before": w1} if unbound else ceiling
    scope = store_rule.scope_for(kq, hot_covers, w0 if marked or unbound else "")
    first = _ran(runs, "ch", "kira_ch", kq, query_clickhouse.invoke(
        {"sql": kq, "tenant_id": tenant, "limit": _TASK_ROWS, "scope": scope, "neighbourhood": nbs, **bounds}))
    runs[-1]["scope"] = scope
    if first.get("error"):
        return _hand_back(payload, runs, t0, runs[-1]["why_code"], "ch", kq, first,
                          foreign=foreign)
    again = store_rule.recheck(kq, scope, runs[-1]["rows"], False)
    if again:
        second = _ran(runs, "ch", "kira_ch", kq, query_clickhouse.invoke(
            {"sql": kq, "tenant_id": tenant, "limit": _TASK_ROWS, "scope": again, "neighbourhood": nbs, **bounds}))
        runs[-1]["scope"] = again
        if second.get("error"):
            runs[-2]["void"] = store_rule.unconfirmed(runs[-1]["void"], again)
        elif runs[-1]["rows"]:
            log.warning("[tora-task] case=%s %s answered 0 and %s %d row(s) for %r", payload.get("case_id"),
                        store_rule.WORDS[scope], store_rule.WORDS[again], runs[-1]["rows"], kq)
    last = runs[-1]
    if foreign and not _has_rows(last["ctx"]):
        return _hand_back(payload, runs, t0, "entity-not-in-case", "ch", kq, last["ctx"],
                          f"the planner's query matched 0 row(s) in the lake — it named {', '.join(foreign)}, "
                          f"which nothing handed over for this case carries", foreign=foreign)
    ctx, qsrc, query = last["ctx"], last["source"], last["statement"]
    kept, named = case_rows.of_the_case(ctx, query, (payload.get("alert") or {}).get("entity_table"), tenant, check)
    read = ctx if check else kept
    ev_hits, total, apart = _retrieved_rows(read)[0], _retrieved_rows(ctx)[1], case_rows.others(read)
    urls = phishing_tool.extract_urls(question, json.dumps(ev_hits, default=str))
    phishing = phishing_tool.check_urls(urls) if urls else []
    baseline = {}
    focus = next((str(entities[k]) for k in ("hostname", "user_name", "src_ip", "dst_ip")
                  if entities.get(k)), "")
    if focus:
        got = entity_context.invoke({"entity": focus, "tenant_id": tenant})
        if not got.get("error"):
            baseline = {"entity": focus, "verdict": got.get("verdict")}
    facts = _facts(list(ev_hits), total)
    if ctx.get("truncated"):
        facts["matched_at_least"] = True
    if ctx.get("degraded"):
        facts["store_notice"] = str(ctx["degraded"])
    flagged = [{"url": p.get("url"), "confidence": p.get("confidence")} for p in phishing
               if isinstance(p, dict) and p.get("is_phishing")]
    if flagged:
        facts["phishing"] = flagged
    if baseline.get("verdict"):
        facts["baseline"] = {"entity": focus, "verdict": str(baseline["verdict"])}
    answer, endpoint = " ".join(filter(None, (_answer_line(facts, runs, w0, w1), case_rows.said([{"data": read}])))), "none"
    out = {"answer": answer, "facts": facts}
    out["hits"] = total - apart if ev_hits else total
    if apart:
        out["context"] = case_rows.context_words(apart)
    out["stores"] = _stores(runs)
    for _key, _fit in _FORWARD:
        _val = read.get(_key)
        if _val and (total or _key not in ("degraded", "unknown_fields")):
            out[_key] = _fit(_val)
    if not total and all(r["void"] for r in runs):
        out["degraded"] = " · ".join(r["void"] for r in runs)
    if out.get("profile", {}).get("verdict"):
        out["profile_verdict"] = str(out["profile"]["verdict"])
    if check and isinstance(ctx.get("columns"), list):
        out["check_rows"] = {"columns": list(ctx["columns"]), "rows": list(ctx.get("rows") or [])}
    _shown, _sure = (attack_chains.observed_techniques(recorded.observed_values([_retrieved_rows(d)[0]])) for d in (kept, named))
    _sure = {o["technique"] for o in _sure}
    for o in _shown:
        o["what"] += "" if o["technique"] in _sure else case_rows.UNKNOWN_LINE
    if _shown:
        out["observed_techniques"] = _shown
    _raised = {"alert": payload.get("alert"), "campaign_member_alerts": payload.get("campaign_member_alerts")}
    _place = hypotheses.place_rows(list(ev_hits or []), _raised)
    if _place["beyond"] is not None:
        out.update(beyond_the_alert=_place["beyond"], before_the_alert=_place["before"], after_the_alert=_place["after"])
    _clauses = row_judgement.parse(payload.get(row_judgement.KEY))
    if _clauses:
        _cut = (bool(ctx.get("truncated")) or (type(total) is int and total - apart > len(ev_hits or []))
                or row_judgement.limited(query, len(ev_hits or [])))
        out[row_judgement.JUDGED] = row_judgement.judge(_clauses, list(ev_hits or []), _raised, cut=_cut)
    _nb = ctx.get("neighbourhood") or {}
    _missed = [{"rule": g.get("value"), "rows": g.get("count")}
               for g in (_nb.get("by_rule") or []) if not g.get("covered")]
    _missed = sorted(_missed, key=lambda g: -(g.get("rows") or 0))
    if _nb:
        out["coverage"] = "partial" if _missed else "full"
        out["not_covered"] = _missed
    out["qsrc"] = qsrc
    out["query"] = query
    out["endpoint"] = endpoint
    out["latency_ms"] = int((time.monotonic() - t0) * 1000)
    log.info("[tora-task] tenant=%s total=%d qsrc=%s q=%r question=%r", tenant, total, qsrc, query, question)
    if not check:
        _remember_observed(tenant, str(payload.get("memory_key") or ""),
                           payload.get("memory_identity"), payload.get("case_id"),
                           question, qsrc, query, total, answer,
                           refused=None if last["void"] else _refusal_of(payload), by="kira")
    case_id = payload.get("case_id") or payload.get("iris_case_id")
    if case_id and record:
        try:
            iris_enrich.record_tool_evidence(
                case_id, "TORA",
                [*[{"kind": r["source"], "query": r["statement"],
                    "result": iris_enrich.evidence_result(
                        r["ctx"], source=r["source"],
                        answer=(f"NOT CHECKED ({r['why_code']}) — {r['void']}"
                                if r["why_code"] else None))}
                   for r in runs[:-1]],
                 {"kind": qsrc, "query": query,
                  "result": iris_enrich.evidence_result(
                      ctx, answer=answer, total=total, source=qsrc, phishing_checks=phishing)}],
                note_title=iris_enrich.tora_evidence_title(
                    question, payload.get("iris_task_id") or payload.get("task_seq") or 0),
                question=question)
        except Exception as e:                                    # noqa: BLE001
            log.debug("[tora-task] evidence write failed: %r", e)
        try:
            ev_rows = list(ev_hits or [])
            if not ev_rows:
                log.info("[tora-task] no rows retrieved — no evidence file for case %s", case_id)
            else:
                ef = iris_enrich.store_evidence_file(
                    case_id, question or query or "retrieval", ev_rows,
                    description=(f"TORA retrieval. Query: {query or question}\n"
                                 f"Answered by: {qsrc} · {total} row(s) matched, "
                                 f"{len(ev_rows)} stored (every row the statement returned"
                                 + (f" but {apart} of other entities, stored apart" if apart else "")
                                 + (f"; a row cap (the statement's LIMIT or the tool's {_TASK_ROWS}) "
                                    f"cut the result, so this is NOT all of it"
                                    if ctx.get("truncated") else "") + ")." + "\n"))
                if ef:
                    out["evidence_file"] = ef
                else:
                    log.warning("[tora-task] evidence file NOT stored for case %s (%d row(s)) — "
                                "the rows are on the note only", case_id, len(ev_rows))
            if apart:
                block = read[case_rows.OTHERS]
                out["context"] = case_rows.context_words(apart, iris_enrich.store_evidence_file(
                    case_id, f"context {question or query}", row_profile.rows_as_dicts(block["rows"], block["columns"]),
                    description=(f"TORA retrieval. Query: {query}\nThe rows it returned that name none of this case's "
                                 f"entities: context, not evidence of this case: {apart}.\n")))
        except Exception as e:                                    # noqa: BLE001
            log.warning("[tora-task] evidence file RAISED for case %s: %r — the rows are on the "
                        "note only", case_id, e)
    if total and not any(r["why_code"] for r in runs):
        cache.set_json(memo_k, out, _TASK_MEMO_TTL_S)
    return out


if __name__ == "__main__":
    import uvicorn
    content.start()
    log.info("%s", lane_banner("tora"))
    uvicorn.run(app, host="0.0.0.0", port=8080)
