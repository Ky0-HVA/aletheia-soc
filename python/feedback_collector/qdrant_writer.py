"""S9.3 — the adjudicated precedent: the canonical record, then its index point.

When an analyst closes an IRIS case with a verdict, the record goes to the knowledge store FIRST
(`_common.knowledge`), then a compact representation of the alert is embedded and upserted into the
`tora_memory_<tenant>` collection, and the verdict is set on TORA's own `observed` entries of the case. The one
retrieval reads it back (`feedback_collector.retrieval`): ids from the index, the text from the store.

The store is the record and Qdrant an index built from it: a store that did not answer writes no point and the
sink retries, and an index that did not answer loses nothing, is counted, and is caught up by the retry or by
`make kb-reindex` (`reindex`).

Embedding: `_common.embed` (in-cluster Ollama, no external). The payload is whole; only the vector's
input carries the model's limit, declared on the point (`embed_input_*`).
"""
from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from _common import case_memory, knowledge
from _common.embed import embed as _embed_shared
from feedback_collector.case_sweep import AI_FINAL_KEYS

log = logging.getLogger("aletheia.feedback.qdrant")

QDRANT_URL    = os.getenv("QDRANT_URL", "http://qdrant.aletheia.svc.cluster.local:6333")
EMBED_KEEP_ALIVE = os.getenv("EMBED_KEEP_ALIVE", os.getenv("ROUTER_KEEP_ALIVE", "30m"))
EMBED_TIMEOUT_S  = int(os.getenv("EMBED_TIMEOUT_S", "30"))
EMBED_URL     = os.getenv("EMBED_URL",  os.getenv("LOCAL_OLLAMA_URL",
                          "http://ollama-heavy.aletheia.svc.cluster.local:11434"))
EMBED_MODEL   = os.getenv("EMBED_MODEL", "bge-m3")
EMBED_DIM     = int(os.getenv("EMBED_DIM", "1024"))


def _ensure_collection(c: httpx.Client, name: str) -> None:
    r = c.get(f"{QDRANT_URL}/collections/{name}")
    if r.status_code == 200:
        return
    c.put(f"{QDRANT_URL}/collections/{name}",
          json=case_memory.collection_config(EMBED_DIM)).raise_for_status()
    log.info("[qdrant] created %s", name)


def _embed(text: str) -> list[float]:
    """Delegated to `_common.embed` — the second copy of this call is what let both of them miss
    `keep_alive` and both mis-time the cold load."""
    return _embed_shared(text)


def recall_text(case: dict) -> str:
    """The retrieval key — delegated to `_common.case_memory.recall_key`, which the reader imports too.

    This used to build the string here while `tora_agent` built the same string separately, and the
    comment that lived on it said the drift would be invisible because it degrades ranking rather
    than raising anything. A format that two components must agree on is one function, not two
    copies and a warning.

    The key is also behaviour now rather than `rule/src_ip/user/hostname`: an embedding model has no
    representation for an IP, so similarity over identifiers ranked on "does rule_id match" plus
    noise. Identity moved to the payload, where an exact filter is cheaper and explainable.
    """
    return case_memory.recall_key(case)


def _to_summary(case: dict) -> str:
    """Compact text representation for the PAYLOAD — not for the vector; see `write_outcome`.

    The query-shaped key first, then the reasoning.

    The reasoning is the part worth storing — a bare rule/IP/user tuple recalls a case but tells
    the model nothing about why a human called it. `analyst_notes` carries the human's own words
    (the sweep collects them from the case's non-agent notes); `ai_rationale` carries what the
    model thought at the time, which is what makes a disagreement legible later."""
    return (
        f"{recall_text(case)} "
        f"verdict={case.get('ai_verdict','') or ''} "
        f"rationale={case.get('ai_rationale') or ''} "
        f"analyst_notes={case.get('analyst_notes') or ''}"
    )


def _case_id(v) -> int | None:
    """An IRIS case id as both writers store it, an int: Qdrant matches 7 and "7" as two values."""
    return int(v) if str(v).isdigit() else None


def _stamp_observed(c: httpx.Client, collection: str, case_id: int | None, verdict: str,
                    at) -> int:
    """Set the analyst's verdict on every `observed` entry of `case_id`; returns how many there are.

    TORA writes those entries with no verdict and under ids of their own — sha1(case|question),
    against sha1(alert) for the adjudicated point — so nothing joined the two, and the queries that
    served a case were recalled without the human's verdict on it. The kind stays `observed`.
    Counted first, because a filter that matches nothing answers exactly like one that matched."""
    if case_id is None:
        return 0
    flt = {"must": [{"key": "kind", "match": {"value": case_memory.KIND_OBSERVED}},
                    {"key": "iris_case_id", "match": {"value": case_id}}]}
    r = c.post(f"{QDRANT_URL}/collections/{collection}/points/count",
               json={"filter": flt, "exact": True})
    r.raise_for_status()
    n = int(((r.json() or {}).get("result") or {}).get("count") or 0)
    if n:
        stamp = {"analyst_verdict": verdict, **({"adjudicated_at": at} if at else {})}
        c.post(f"{QDRANT_URL}/collections/{collection}/points/payload", params={"wait": "true"},
               json={"filter": flt, "payload": stamp}).raise_for_status()
    return n


def _adjudicated_point(tenant_id: str, alert_id: str, case: dict, analyst_verdict: str, iris_case_id) -> dict:
    """The adjudicated point's payload, whole. The vector and what it read are added when it is indexed."""
    return {
        "alert_id":        alert_id,
        "rule_id":         case.get("rule_id"),
        "ai_verdict":      case.get("ai_verdict"),
        "ai_confidence":   case.get("ai_confidence"),
        **{k: case.get(k) or None for k in AI_FINAL_KEYS},
        "analyst_verdict": analyst_verdict,
        "iris_case_id":    _case_id(iris_case_id),
        "closed_at":       case.get("analyst_closed_at"),
        "summary":         _to_summary(case),
        "analyst_notes":   str(case.get("analyst_notes") or ""),
        "kind":            case_memory.KIND_ADJUDICATED,
        **case_memory.identity_filter(case),
        "tenant_id":       tenant_id,
    }


def _canonical(tenant_id: str, point_id: int, key: str, point: dict, case: dict, analyst_verdict: str,
               iris_case_id, observed_case_id) -> dict:
    """The record, before anything is indexed. The reviewer is the login IRIS recorded on the close, never a name a
    request declares. `{"record", "stamped"}`; raises `knowledge.Unavailable` or `knowledge.Refused`."""
    reviewer = str(case.get("closed_by") or "")
    cid = _case_id(iris_case_id)
    record = knowledge.record_adjudicated(
        tenant_id, knowledge.PRECEDENT, case_memory.natural_key(point_id),
        case_memory.record_body(point_id, key, point), reviewer=reviewer,
        reviewer_verified=knowledge.personal_login(reviewer), author="feedback-collector", case_id=cid,
        iris_epoch=case.get("iris_epoch"),
        source_refs=[{"type": "case", "case_id": cid, "iris_epoch": str(case.get("iris_epoch") or ""),
                      "alert_id": point.get("alert_id"), "verdict_from": "IRIS: tag, Analyst Verdict note or Outcome"}])
    stamped = knowledge.stamp_observed(tenant_id, _case_id(observed_case_id), analyst_verdict,
                                       case.get("analyst_closed_at"))
    return {"record": record, "stamped": stamped}


def _index_failed(tenant_id: str, stored: dict, why) -> None:
    """Counted in the store, and said. A failure to count it changes nothing: the record stands, and the status read
    still sees a current revision the index does not hold."""
    try:
        knowledge.index_failed(tenant_id, stored["record"]["record_id"], repr(why))
    except (knowledge.KnowledgeError, KeyError, TypeError) as e:
        log.warning("[qdrant] the index failure of tenant %s could not be counted: %r", tenant_id, e)


def _index_done(tenant_id: str, stored: dict) -> None:
    try:
        for rid, rev in [(stored["record"]["record_id"], stored["record"]["revision"]), *stored.get("stamped", ())]:
            knowledge.index_done(tenant_id, rid, rev)
    except (knowledge.KnowledgeError, KeyError, TypeError) as e:
        log.warning("[qdrant] the index landed and tenant %s's store could not record it: %r — make kb-status "
                    "reads it as lag, and make kb-reindex writes it again", tenant_id, e)


def write_outcome(tenant_id: str, alert_id: str, case: dict, analyst_verdict: str, *,
                  iris_case_id=None, observed_case_id=None) -> dict[str, Any]:
    """Store one feedback document, then upsert its index point, idempotent on (alert_id), then set the verdict on
    the `observed` entries of `observed_case_id`, the case whose agents investigated the alert.

    `iris_case_id` is the case the analyst adjudicated, which a later case's 'Seen before' note
    points at. It used to be read off `case`, which the HITL sweep never fills with it, so every
    adjudicated point carried null and that note's Case column read "—".

    A tenant outside the grammar is refused before the store, the embedder or Qdrant is asked: `permanent`,
    since no retry makes it a tenant."""
    try:
        collection = case_memory.collection(tenant_id)
    except case_memory.NotATenant as e:
        log.warning("[qdrant] alert_id=%s NOT written: %s — no collection was named from it", alert_id, e)
        return {"ok": False, "permanent": True, "stage": "tenant", "err": str(e)}
    point_id = case_memory.adjudicated_point_id(alert_id)
    point = _adjudicated_point(tenant_id, alert_id, case, analyst_verdict, iris_case_id)
    key = case_memory.embed_text(case)
    try:
        stored = _canonical(tenant_id, point_id, key, point, case, analyst_verdict, iris_case_id, observed_case_id)
    except knowledge.Refused as e:
        log.warning("[qdrant] alert_id=%s REFUSED by the knowledge store: %s", alert_id, e)
        return {"ok": False, "permanent": True, "stage": "store", "err": str(e)}
    except knowledge.Unavailable as e:
        log.warning("[qdrant] alert_id=%s NOT stored, so NOT indexed: %s — the sink retries next sweep", alert_id, e)
        return {"ok": False, "stage": "store", "err": str(e)}
    try:
        vec = _embed(key)
    except Exception as e:
        log.warning("[qdrant] embed failed (alert=%s): %r — the record stands, the index does not hold it", alert_id, e)
        _index_failed(tenant_id, stored, e)
        return {"ok": False, "stage": "embed", "err": str(e), "stored": True}
    try:
        with httpx.Client(timeout=15) as c:
            _ensure_collection(c, collection)
            c.put(f"{QDRANT_URL}/collections/{collection}/points", params={"wait": "true"},
                  json={"points": [{"id": point_id, "vector": vec, "payload": {**point, **vec.declared}}]}
                  ).raise_for_status()
            try:
                observed = _stamp_observed(c, collection, _case_id(observed_case_id), analyst_verdict,
                                           case.get("analyst_closed_at"))
            except Exception as e:                               # noqa: BLE001 — said, and retried
                log.warning("[qdrant] alert_id=%s: the adjudicated point landed, the verdict on case %s's "
                            "observed entries did NOT (%r) — the sink retries both next sweep",
                            alert_id, observed_case_id, e)
                _index_failed(tenant_id, stored, e)
                return {"ok": False, "stage": "observed", "err": str(e), "point_id": point_id, "stored": True}
    except Exception as e:                                       # noqa: BLE001 — the record stands; said and counted
        log.warning("[qdrant] alert_id=%s: the record stands, the index does NOT hold it (%r) — the sink retries next "
                    "sweep, and make kb-reindex writes it from the record", alert_id, e)
        _index_failed(tenant_id, stored, e)
        return {"ok": False, "stage": "index", "err": str(e), "point_id": point_id, "stored": True}
    _index_done(tenant_id, stored)
    log.info("[qdrant] upserted alert_id=%s verdict=%s coll=%s case=%s; verdict set on %d observed "
             "entr%s of case %s", alert_id, analyst_verdict, collection, iris_case_id, observed,
             "y" if observed == 1 else "ies", observed_case_id)
    return {"ok": True, "collection": collection, "point_id": point_id, "observed": observed,
            "record": stored["record"]}


REINDEX_STOP_AFTER = int(os.getenv("KB_REINDEX_STOP_AFTER", "5"))


def _reindex_one(c: httpx.Client, collection: str, tenant_id: str, e: dict, dry: bool) -> str:
    """One record to the index, or out of it: what ended is removed. Its outcome's name."""
    body = e.get("body") if isinstance(e.get("body"), dict) else {}
    point_id = body.get("point_id")
    if not isinstance(point_id, int) or not isinstance(body.get("point"), dict):
        return "unreadable"
    if e["attestation"] in knowledge.ENDED:
        if not dry:
            c.post(f"{QDRANT_URL}/collections/{collection}/points/delete", params={"wait": "true"},
                   json={"points": [point_id]}).raise_for_status()
            knowledge.index_done(tenant_id, e["record_id"], e["revision"])
        return "removed"
    key = case_memory.stored_text(body)
    if not key:
        return "no_key"
    if not dry:
        vec = _embed(key)
        c.put(f"{QDRANT_URL}/collections/{collection}/points", params={"wait": "true"},
              json={"points": [{"id": point_id, "vector": vec, "payload": {**body["point"], **vec.declared}}]}
              ).raise_for_status()
        knowledge.index_done(tenant_id, e["record_id"], e["revision"])
    return "indexed"


def reindex(tenant_id: str, everything: bool = False, dry: bool = False) -> dict[str, Any]:
    """Write the index from the store: the records whose current revision it does not hold, or with `everything`
    every record of an indexed kind (a wiped or re-modelled index). A point nothing in the store names is left where
    it is and is `make kb-status`'s to count. Raises `knowledge.Unavailable` when the store cannot be read."""
    collection = case_memory.collection(tenant_id)
    out = {"tenant": tenant_id, "indexed": 0, "removed": 0, "no_key": 0, "unreadable": 0, "failed": 0, "stopped": False}
    after, in_a_row = "", 0
    with httpx.Client(timeout=15) as c:
        if not dry:
            _ensure_collection(c, collection)
        while not out["stopped"]:
            page = knowledge.index_pending(tenant_id, everything=everything, after=after)
            if not page:
                break
            for e in page:
                after = e["record_id"]
                try:
                    out[_reindex_one(c, collection, tenant_id, e, dry)] += 1
                    in_a_row = 0
                except knowledge.KnowledgeError:
                    raise
                except Exception as x:                           # noqa: BLE001 — counted, the rest still tried
                    out["failed"] += 1
                    in_a_row += 1
                    log.warning("[qdrant] record %s of tenant %s not indexed: %r", e["record_id"], tenant_id, x)
                    knowledge.index_failed(tenant_id, e["record_id"], repr(x))
                    if in_a_row >= REINDEX_STOP_AFTER:
                        out["stopped"] = True
                        break
    return out
