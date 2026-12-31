"""The one retrieval of the knowledge store. Kira, TORA, VERA and the analyst's note read this call
(`POST /kb/retrieve`, `agents.knowledge_block`); nothing else searches the index or reads a record for a case.

Each store does one job. Qdrant answers "which records behave like this" with ids and a score, and no payload is asked for.
ClickHouse (`soc.value_sightings`) answers "where else was this exact value seen", and Qdrant's identity
filter then finds the records about those entities, as ids again. The text always comes from the canonical store: an index
hit whose record is gone, revoked, expired or superseded is dropped and counted, so a stale point can never speak.

The tenant bounds every read: it names the collection and is a `must` of every filter, it is a predicate of the lake
query, and it is the store's transaction. Each record's own tenant is then checked again, and `knowledge_block` checks once
more before anything enters a prompt.

Three scores stay apart: `similarity` (how alike the case is, semantic and exact named apart), `trust` (who attested it,
how long it holds, how old it is), and support for a hypothesis, which is not here: that comes only from this case's logs
(`evidence_matrix`). Nothing here ranks by what a precedent concluded. Ten cases folded from one incident are one source:
each item carries its `independence_group`, the incident's container, and sources are counted by it.

A source that could not be asked is named in `sources`, and `state` says so: never read as "nothing known".
"""
from __future__ import annotations

import datetime as dt
import logging
import os

import httpx

from _common import case_memory, knowledge, tenants, utc
from _common.embed import embed as _embed
from _common.metrics import counter
from agents import lesson_gate, precedents
from feedback_collector import case_outcomes

log = logging.getLogger("aletheia.feedback.retrieval")

QDRANT_URL = os.getenv("QDRANT_URL", "http://qdrant.aletheia.svc.cluster.local:6333")
QDRANT_TIMEOUT_S = int(os.getenv("QDRANT_TIMEOUT_S", "15"))
MIN_SCORE = float(os.getenv("KB_MIN_SCORE", "0.55"))
PRECEDENTS_ASKED = int(os.getenv("KB_PRECEDENTS_ASKED", "15"))
LESSONS_ASKED = int(os.getenv("KB_LESSONS_ASKED", "15"))
SIGHTINGS_READ = int(os.getenv("KB_SIGHTINGS_READ", "100"))
ENTITIES_ASKED = int(os.getenv("KB_SIGHTED_ENTITIES_ASKED", "8"))
ITEMS_MAX = int(os.getenv("KB_ITEMS_MAX", "24"))

CALLERS = ("kira", "tora", "vera", "analyst")
READ, PARTIAL, UNAVAILABLE = "read", "partial", "unavailable"
DROP_NO_RECORD, DROP_PAST_VALID, DROP_THIS_INCIDENT = "no_record", "past_valid_until", "this_incident"
DROP_LESSON, DROP_DUPLICATE, DROP_FOREIGN = "lesson_no_longer_holds", "duplicate_lesson", "foreign_tenant"
DROP_REASONS = (DROP_NO_RECORD, *knowledge.ENDED, DROP_PAST_VALID, DROP_THIS_INCIDENT, DROP_LESSON, DROP_DUPLICATE,
                DROP_FOREIGN, "simulation")
NOT_BUILT = {"state": "not_built", "why": "soc.entity_links comes with its writer: a table nobody writes "
                                         "would read as empty"}
_IDENTITY = [k for k in case_memory.IDENTITY_FIELDS if k != "tenant_id"]
_ATTESTED = {knowledge.ADJUDICATED: 0, knowledge.VERIFIED: 1, knowledge.OBSERVED: 2, knowledge.CLAIMED: 3}

_RETRIEVALS = counter("knowledge_retrievals_total", "Knowledge retrievals by how they ended", ["state"])
_DROPPED = counter("knowledge_dropped_total", "Index hits and records a retrieval dropped", ["reason"])
for _s in (READ, PARTIAL, UNAVAILABLE):
    _RETRIEVALS.labels(_s).inc(0)
for _r in DROP_REASONS:
    _DROPPED.labels(_r).inc(0)

_SIGHTINGS_SQL = """
SELECT value_type, value, entity_type, entity_id, min(first_seen) AS first_seen, max(last_seen) AS last_seen,
       sum(hits) AS hits, uniqExact(day) AS days
FROM soc.value_sightings FINAL
WHERE tenant_id = {t:String} AND value_type IN {types:Array(String)} AND value IN {values:Array(String)}
GROUP BY value_type, value, entity_type, entity_id
ORDER BY last_seen DESC
LIMIT {limit:UInt32}
"""


def _must_tenant(tenant: str) -> dict:
    return {"key": "tenant_id", "match": {"value": tenant}}


_IS_LESSON = {"key": "lesson", "match": {"value": "query_fix"}}


def _search(c: httpx.Client, coll: str, vector, flt: dict, limit: int) -> dict:
    """`{point id: score}`: ids and a score, no payload. {} for a collection that does not exist yet."""
    r = c.post(f"{QDRANT_URL}/collections/{coll}/points/search",
               json={"vector": vector, "limit": limit, "with_payload": False, "with_vector": False,
                     "score_threshold": MIN_SCORE, "filter": flt})
    if r.status_code == 404:
        return {}
    r.raise_for_status()
    return {int(h["id"]): float(h.get("score") or 0.0) for h in r.json().get("result") or []}


def _scroll(c: httpx.Client, coll: str, flt: dict, limit: int) -> list:
    """Point ids a filter matches, by no vector: the records about an entity a value was seen on."""
    r = c.post(f"{QDRANT_URL}/collections/{coll}/points/scroll",
               json={"limit": limit, "with_payload": False, "with_vector": False, "filter": flt})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return [int(p["id"]) for p in (r.json().get("result") or {}).get("points") or []]


def _semantic(c: httpx.Client, tenant: str, view: dict) -> tuple:
    """`({"precedent": {id: score}, "lesson": {id: score}}, source)`: entity-scoped first, then this tenant's, and the
    lessons by detection shape. The one string embedded is `case_memory.embed_text`'s."""
    empty = {knowledge.PRECEDENT: {}, knowledge.LESSON: {}}
    key = str(view.get("key") or "")
    if not key:
        return empty, {"state": "not_asked", "why": "the alert has no detection shape to recall by"}
    coll = case_memory.collection(tenant)
    vector = _embed(key)
    own = _must_tenant(tenant)
    hits = dict(empty)
    scoped = case_memory.qdrant_filter(view.get("identity") or {}, tenant)
    found: dict = {}
    if scoped:
        found.update(_search(c, coll, vector, {**scoped, "must_not": [_IS_LESSON]}, PRECEDENTS_ASKED))
    if len(found) < PRECEDENTS_ASKED:
        wide = _search(c, coll, vector, {"must": [own], "must_not": [_IS_LESSON]}, PRECEDENTS_ASKED)
        found.update({k: v for k, v in wide.items() if k not in found})
    hits[knowledge.PRECEDENT] = found
    hits[knowledge.LESSON] = _search(c, coll, vector, {"must": [own, _IS_LESSON]}, LESSONS_ASKED)
    return hits, {"state": READ, "hits": len(found) + len(hits[knowledge.LESSON])}


def _sightings(tenant: str, values: list) -> tuple:
    """`(rows, source)`: where this case's strong values were seen in this tenant, each row its value, entity, first and
    last time, hits and days. An `(type, value)` pair the query's two lists let through only by crossing is left out."""
    if not values:
        return [], {"state": "not_asked", "why": "the alert carries no strong value"}
    if not case_outcomes.configured():
        return [], {"state": UNAVAILABLE, "why": case_outcomes.UNCONFIGURED}
    pairs = {(v["value_type"], v["value"]) for v in values}
    c = case_outcomes._client()
    try:
        got = c.query(_SIGHTINGS_SQL, parameters={"t": tenant, "types": sorted({p[0] for p in pairs}),
                                                  "values": sorted({p[1] for p in pairs}), "limit": SIGHTINGS_READ + 1})
    finally:
        c.close()
    rows = [dict(zip(got.column_names, r)) for r in got.result_rows]
    more = max(0, len(rows) - SIGHTINGS_READ)
    rows = [r for r in rows[:SIGHTINGS_READ] if (r["value_type"], r["value"]) in pairs]
    for r in rows:
        r["hits"], r["days"] = int(r["hits"]), int(r["days"])
        r["first_seen"], r["last_seen"] = (x.isoformat() if isinstance(x, dt.datetime) else str(x)
                                           for x in (r["first_seen"], r["last_seen"]))
    return rows, {"state": READ, "rows": len(rows), "not_read": more}


def _sighted_elsewhere(c: httpx.Client, tenant: str, view: dict, rows: list) -> tuple:
    """`(ids, entities)`: the records about the entities this case's values were seen on, other than its own."""
    mine = {str(v) for k, v in (view.get("identity") or {}).items() if k != "tenant_id"}
    entities = list(dict.fromkeys(str(r["entity_id"]) for r in rows if str(r["entity_id"]) not in mine))[:ENTITIES_ASKED]
    if not entities:
        return [], entities
    flt = {"must": [_must_tenant(tenant)], "must_not": [_IS_LESSON],
           "should": [{"key": k, "match": {"value": e}} for e in entities for k in _IDENTITY]}
    return _scroll(c, case_memory.collection(tenant), flt, PRECEDENTS_ASKED * 2), entities


def _age_days(rec: dict, now: dt.datetime):
    when = utc.parse(rec.get("revised_at") or rec.get("created_at"))
    return max(0, (now - when).days) if when else None


def _past_valid(rec: dict, now: dt.datetime) -> bool:
    until = utc.parse(rec.get("valid_until")) if rec.get("valid_until") else None
    return bool(until and until < now)


def _compare(view: dict, point: dict, key: str) -> tuple:
    """`(same, differs, lacks)` of this case against a precedent's record, by code. `lacks` is what this case does not
    yet hold to test it: a value to compare, or a behaviour the record names and no line of this case has shown."""
    here, there = case_memory.parse_key(view.get("key")), case_memory.parse_key(key)
    same, differs, lacks = [], [], []
    for f in ("detection", "pillar"):
        if here.get(f) and there.get(f):
            if here[f] == there[f]:
                same.append({"field": f, "value": here[f]})
            else:
                differs.append({"field": f, "here": here[f], "there": there[f]})
        elif there.get(f):
            lacks.append(f"this case's alert names no {f} to compare")
    for f, noun in (("techniques", "technique"), ("processes", "process")):
        h, t = set(here.get(f) or ()), set(there.get(f) or ())
        if h & t:
            same.append({"field": f, "value": sorted(h & t)})
        if h ^ t and h and t:
            differs.append({"field": f, "only_here": sorted(h - t), "only_there": sorted(t - h)})
        lacks += [f"no line of this case yet shows {noun} `{x}`" for x in sorted(t - h)]
    identity = view.get("identity") or {}
    for f in _IDENTITY:
        mine, theirs = str(identity.get(f) or ""), str(point.get(f) or "")
        if mine and theirs:
            if mine == theirs:
                same.append({"field": f, "value": mine})
            else:
                differs.append({"field": f, "here": mine, "there": theirs})
        elif theirs:
            lacks.append(f"this case has no `{f}` to compare")
    rule, theirs = str(view.get("rule_id") or ""), str(point.get("rule_id") or "")
    if rule and theirs and rule != theirs:
        differs.append({"field": "rule_id", "here": rule, "there": theirs})
    return same, differs, lacks


def _group(rec: dict, held: dict) -> dict:
    """The record's independence group: the incident its basis case belongs to, or the record itself with no case."""
    cid = rec.get("basis_case_id")
    if cid is None:
        return {"id": f"record:{rec['record_id']}", "container_case_id": None, "basis_case_id": None}
    container = int((held.get(int(cid)) or {}).get("container") or cid)
    return {"id": f"incident:{container}", "container_case_id": container, "basis_case_id": int(cid)}


def _sources_of(rec: dict, group: dict) -> list:
    """The record's pointers, a case named by its incident's container (the reference runs child → container,
    and a closed child is not where the work is)."""
    out = []
    for ref in rec.get("source_refs") or []:
        if isinstance(ref, dict) and ref.get("type") in ("case", "task") and group.get("container_case_id"):
            out.append({**ref, "case_id": group["container_case_id"]})
        elif isinstance(ref, dict):
            out.append(ref)
    return out


def _item(rec: dict, group: dict, now: dt.datetime, tenant: str) -> dict:
    return {"tenant_id": tenant, "record_id": rec["record_id"], "revision": rec.get("revision"),
            "ref": knowledge.ref(rec["record_id"], rec.get("revision")), "kind": rec["kind"],
            "attestation": rec["attestation"],
            "trust": {"attestation": rec["attestation"], "reviewer": rec.get("reviewer"),
                      "reviewer_verified": bool(rec.get("reviewer_verified")), "valid_until": rec.get("valid_until"),
                      "age_days": _age_days(rec, now)},
            "independence_group": group, "source": _sources_of(rec, group),
            "holds_while": {"valid_until": rec.get("valid_until"), "review_condition": rec.get("review_condition")}}


def _precedent(rec: dict, score, view: dict, sighted: dict, group: dict, now, tenant: str) -> dict:
    body = rec.get("body") if isinstance(rec.get("body"), dict) else {}
    point = body.get("point") if isinstance(body.get("point"), dict) else {}
    same, differs, lacks = _compare(view, point, case_memory.stored_text(body))
    exact = [{"via": "identity", "field": s["field"]} for s in same if s["field"] in _IDENTITY]
    for f in _IDENTITY:
        for r in sighted.get(str(point.get(f) or "")) or ():
            exact.append({"via": "value_sightings", "field": f, **r})
    content = {k: point[k] for k in ("analyst_verdict", "analyst_notes", "closed_at", "adjudicated_at", "rule_id", "rows",
                                     "retrieved", "question", "answer", "rationale", "summary")
               if point.get(k) not in (None, "", [], {})}
    if point.get("query"):
        try:
            asked, spelled = lesson_gate.as_template(str(point["query"]), [point.get(k) for k in _IDENTITY])
        except Exception:                                         # noqa: BLE001 — any reader fault
            asked, spelled = "", ["unread"]
        if asked.strip() and not spelled:
            content["asked"] = asked
            lacks.append(f"this case's own answer to `{asked}`")
    if content.get("analyst_verdict"):
        lacks.append("that verdict is that case's: this case's own lines must support or refute each reading")
    return {**_item(rec, group, now, tenant),
            "similarity": {"semantic": score, "exact": exact, "same": same,
                           "same_entity": any(e["via"] == "identity" for e in exact)},
            "differs": differs, "lacks": lacks, "content": content}


def _lesson(rec: dict, score, group: dict, now, tenant: str) -> tuple:
    """`(item, why dropped)`: a lesson holds only if today's gates pass what ran instead, and goes as a template."""
    body = rec.get("body") if isinstance(rec.get("body"), dict) else {}
    held, why = lesson_gate.held_lesson(body.get("point") if isinstance(body.get("point"), dict) else {})
    if held is None:
        return None, why
    return {**_item(rec, group, now, tenant), "similarity": {"semantic": score, "exact": [], "same": [], "same_entity": False},
            "differs": [], "lacks": [], "content": {k: v for k, v in held.items() if k != "case_id"}}, ""


def _known_env_items(tenant: str, ke: dict, records: dict, now, dropped: dict) -> list:
    """The entries a case's known-environment record matched: the entry as the store attests it, and the result of its
    `confirm` checks on this case's own rows, the one route from here to evidence (the checks are code on this case's logs,
    and the rows are what a report cites). An entry the store has not imported is `claimed`, as the file's are."""
    out = []
    for m in (ke or {}).get("matched") or []:
        if not isinstance(m, dict) or not m.get("id"):
            continue
        rid = knowledge.record_id(tenant, knowledge.TENANT_CONTEXT, f"ke:{m['id']}")
        rec = records.get(rid)
        if rec and (rec["attestation"] in knowledge.ENDED or _past_valid(rec, now)):
            why = rec["attestation"] if rec["attestation"] in knowledge.ENDED else DROP_PAST_VALID
            dropped[why] = dropped.get(why, 0) + 1
            continue
        group = {"id": f"declared:{m['id']}", "container_case_id": None, "basis_case_id": None}
        base = (_item(rec, group, now, tenant) if rec else
                {"tenant_id": tenant, "record_id": "", "revision": None, "ref": f"KE:{m['id']}",
                 "kind": knowledge.TENANT_CONTEXT, "attestation": knowledge.CLAIMED,
                 "trust": {"attestation": knowledge.CLAIMED, "reviewer": None, "reviewer_verified": False,
                           "valid_until": None, "age_days": None},
                 "independence_group": group,
                 "source": [{"type": "file", "configmap": "aletheia-known-env", "key": f"{tenant}.yaml", "entry": m["id"]}],
                 "holds_while": {"valid_until": None, "review_condition": "the entry's own `review_by`"}})
        checks = [{k: c.get(k) for k in ("check", "result", "why", "rows")} for c in m.get("checks") or [] if isinstance(c, dict)]
        out.append({**base, "similarity": {"semantic": None, "exact": [{"via": "known_env", "field": "scope and match"}],
                                           "same": [], "same_entity": True},
                    "differs": [], "lacks": [f"`{c['check']}` {c['result']}: {c['why']}" for c in checks if c["result"] != "pass"],
                    "content": {"entry": m["id"], "cause": m.get("cause"), "owner": m.get("owner"), "result": m.get("result"),
                                "checks": checks, "ran_on": "this case's own rows"}})
    return out


def _value_lines(rows: list, view: dict) -> list:
    """One line per value of this case: where else it was seen. Its own entities say nothing new and are not counted."""
    mine = {str(v) for k, v in (view.get("identity") or {}).items() if k != "tenant_id"}
    by: dict = {}
    for r in rows:
        v = by.setdefault((r["value_type"], r["value"]), {"value_type": r["value_type"], "value": r["value"], "entities": [],
                                                          "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                                                          "days": 0})
        v["first_seen"], v["last_seen"] = min(v["first_seen"], r["first_seen"]), max(v["last_seen"], r["last_seen"])
        v["days"] = max(v["days"], r["days"])
        if str(r["entity_id"]) not in mine:
            v["entities"].append({"entity_type": r["entity_type"], "entity_id": r["entity_id"], "first_seen": r["first_seen"],
                                  "last_seen": r["last_seen"], "hits": r["hits"], "days": r["days"]})
    return list(by.values())


def _by_entity(rows: list) -> dict:
    """The lake's rows by the entity they were seen on, for the precedents about it."""
    out: dict = {}
    for r in rows:
        out.setdefault(str(r["entity_id"]), []).append(r)
    return out


def _rank(item: dict) -> tuple:
    """Same entity first, then a value of this case seen on its entity, then who attested it, then how alike. What it
    concluded plays no part."""
    sim = item["similarity"]
    return (not sim["same_entity"], not sim["exact"], _ATTESTED.get(item["attestation"], 9), -float(sim["semantic"] or 0.0))


def _seeds(tenant: str, view: dict, case_id) -> tuple:
    """`(what a plan is offered, source)`: the hypotheses of this tenant's incidents on the same detection or playbook shape, by
    exact lookup, never by similarity (`precedents.candidates`). Asked for a plan alone, when the case names its shape."""
    shapes = precedents.shape_keys(view.get("shape"))
    if not shapes:
        return {}, {"state": "not_asked", "why": "this caller plans nothing, or the case names no detection and no playbook"}
    records = knowledge.with_shapes(tenant, shapes, precedents.RECORDS_READ)
    bases = [r.get("basis_case_id") for r in records if r.get("basis_case_id") is not None]
    mine = [case_id] if str(case_id or "").isdigit() else []
    held = knowledge.containers(tenant, [*bases, *mine])
    own = ((held.get(int(case_id)) or {}).get("container") or int(case_id)) if mine else None
    eligible = [r for r in records if precedents.investigated(r, tenant, view["shape"])]
    got = precedents.candidates(tenant, eligible, held, own=own, shapes=shapes)
    return got, {"state": READ, "records": got["read"], "incidents": got["incidents"], "seeds": len(got["seeds"]),
                 "left_out": got["left_out"], "records_beyond": max(0, len(records) - got["read"])}


def retrieve(tenant, view: dict, *, caller: str, case_id=None, known_env: dict | None = None) -> dict:
    """The knowledge bearing on one case: `{"tenant_id", "caller", "case_id", "state", "sources", "items", "sightings",
    "returned", "dropped", "dropped_total", "independent_sources", "left_out", "asked"}`. Each item: `record_id`, `revision`,
    `ref`, `kind`, `attestation`, `similarity` (`semantic`, `exact`, `same`, `same_entity`), `trust`, `independence_group`,
    `source`, `holds_while`, `differs`, `lacks`, `content`. `seeds` are what a plan's `view["shape"]` is offered (`_seeds`),
    `seed_sources` their records' pointers, which no prompt reads. Raises `NotATenant` and `Refused`, before any store is asked;
    a store that cannot be asked is `state`, never an exception."""
    tenant = tenants.checked(tenant)
    if caller not in CALLERS:
        raise knowledge.Refused(f"`{caller}` is not a caller of the knowledge store: {', '.join(CALLERS)}")
    view = view if isinstance(view, dict) else {}
    now = dt.datetime.now(dt.timezone.utc)
    sources: dict = {"entity_links": NOT_BUILT}
    dropped = {r: 0 for r in DROP_REASONS}
    hits = {knowledge.PRECEDENT: {}, knowledge.LESSON: {}}
    sighted_ids: list = []
    rows: list = []
    with httpx.Client(timeout=QDRANT_TIMEOUT_S) as c:
        try:
            hits, sources["qdrant"] = _semantic(c, tenant, view)
        except Exception as e:                                    # noqa: BLE001 — named, the rest still read
            log.warning("[retrieval] the index of tenant %s could not be asked: %r", tenant, e)
            sources["qdrant"] = {"state": UNAVAILABLE, "why": repr(e)}
        try:
            rows, sources["value_sightings"] = _sightings(tenant, list(view.get("values") or []))
        except Exception as e:                                    # noqa: BLE001 — named, the rest still read
            log.warning("[retrieval] the lake's sightings of tenant %s could not be read: %r", tenant, e)
            sources["value_sightings"] = {"state": UNAVAILABLE, "why": repr(e)}
        if rows and sources["qdrant"]["state"] == READ:
            try:
                sighted_ids, _entities = _sighted_elsewhere(c, tenant, view, rows)
            except Exception as e:                                # noqa: BLE001 — named, the rest still read
                sources["qdrant"] = {"state": UNAVAILABLE, "why": repr(e)}
    points = {pid: (knowledge.PRECEDENT, score) for pid, score in hits[knowledge.PRECEDENT].items()}
    points.update({pid: (knowledge.LESSON, score) for pid, score in hits[knowledge.LESSON].items()})
    points.update({pid: (knowledge.PRECEDENT, None) for pid in sighted_ids if pid not in points})
    ids = {knowledge.record_id(tenant, kind, case_memory.natural_key(pid)): (pid, kind, score)
           for pid, (kind, score) in points.items()}
    ke_ids = [knowledge.record_id(tenant, knowledge.TENANT_CONTEXT, f"ke:{m['id']}")
              for m in (known_env or {}).get("matched") or [] if isinstance(m, dict) and m.get("id")]
    items: list = []
    records: dict = {}
    held: dict = {}
    try:
        records = knowledge.read_many(tenant, [*ids, *ke_ids])
        bases = [r.get("basis_case_id") for r in records.values() if r.get("basis_case_id") is not None]
        held = knowledge.containers(tenant, [*bases, *([case_id] if str(case_id or "").isdigit() else [])])
        sources["store"] = ({"state": READ, "read": len(records)} if ids or ke_ids else
                            {"state": "not_asked", "why": "the index and the case named no record"})
    except knowledge.Unavailable as e:
        log.warning("[retrieval] the store of tenant %s could not be read: %s", tenant, e)
        sources["store"] = {"state": UNAVAILABLE, "why": str(e)}
    if sources["store"]["state"] != UNAVAILABLE:
        own = ((held.get(int(case_id)) or {}).get("container") or int(case_id)) if str(case_id or "").isdigit() else None
        sighted = _by_entity(rows)
        seen_lessons = set()
        for rid, (_pid, kind, score) in ids.items():
            rec = records.get(rid)
            if rec is None:
                dropped[DROP_NO_RECORD] += 1
                continue
            body = rec.get("body") if isinstance(rec.get("body"), dict) else {}
            point = body.get("point") if isinstance(body.get("point"), dict) else {}
            if rec.get("stored_tenant", tenant) != tenant or str(point.get("tenant_id") or tenant) != tenant:
                dropped[DROP_FOREIGN] += 1
                log.error("[retrieval] record %s read for tenant %s names another: dropped", rid, tenant)
                continue
            if rec["attestation"] in knowledge.ENDED:
                dropped[rec["attestation"]] += 1
                continue
            if _past_valid(rec, now):
                dropped[DROP_PAST_VALID] += 1
                continue
            group = _group(rec, held)
            if kind == knowledge.LESSON:
                item, why = _lesson(rec, score, group, now, tenant)
                if item is None:
                    dropped[DROP_LESSON] += 1
                    log.info("[retrieval] lesson %s of tenant %s no longer holds: %s", rid, tenant, why)
                    continue
                pair = (item["content"].get("refused_query"), item["content"].get("query"))
                if pair in seen_lessons:
                    dropped[DROP_DUPLICATE] += 1
                    continue
                seen_lessons.add(pair)
                items.append(item)
            elif precedents.simulated(body) or (own is not None and group["container_case_id"] == own):
                dropped["simulation" if precedents.simulated(body) else DROP_THIS_INCIDENT] += 1
            else:
                items.append(_precedent(rec, score, view, sighted, group, now, tenant))
    items.sort(key=_rank)
    items = _known_env_items(tenant, known_env, records, now, dropped) + items
    left_out = max(0, len(items) - ITEMS_MAX)
    items = items[:ITEMS_MAX]
    seeded: dict = {}
    try:
        seeded, sources["seeds"] = _seeds(tenant, view, case_id)
    except knowledge.KnowledgeError as e:
        log.warning("[retrieval] the seeds of tenant %s could not be read: %s", tenant, e)
        sources["seeds"] = {"state": UNAVAILABLE, "why": str(e)}
    states = {s.get("state") for s in sources.values()}
    state = (UNAVAILABLE if sources["store"]["state"] == UNAVAILABLE else PARTIAL if UNAVAILABLE in states else READ)
    _RETRIEVALS.labels(state).inc()
    for why, n in dropped.items():
        if n:
            _DROPPED.labels(why).inc(n)
    return {"tenant_id": tenant, "caller": caller, "case_id": case_id, "state": state, "sources": sources, "items": items,
            "sightings": _value_lines(rows, view), "returned": len(items), "dropped": {k: v for k, v in dropped.items() if v},
            "dropped_total": sum(dropped.values()),
            "independent_sources": len({i["independence_group"]["id"] for i in items if i["kind"] != knowledge.LESSON}),
            "left_out": left_out, "asked": {"values": len(view.get("values") or []), "values_left": int(view.get("values_left") or 0)},
            "seeds": seeded.get("seeds") or [], "seed_sources": seeded.get("sources") or [],
            "seeds_left_out": int(seeded.get("left_out") or 0)}
