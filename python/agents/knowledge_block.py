"""The knowledge store as agents and an analyst read it: `ask` is the one call, `block` what a prompt
carries of its answer, `lesson_lines` what a revision needs, `mark_used` what the ledger counts. The IRIS note is rendered
from the same answer (`iris_enrich.precedent_note_md`).

KNOWLEDGE IS NEVER EVIDENCE. It suggests a hypothesis or a check; it fills no cell, moves no verdict, lowers no severity
and closes nothing (`hypotheses.verdict` refuses a cell naming an item, and nothing that decides is handed one). A known-
environment entry's `confirm` check is code on this case's own rows: its result, on those rows, is the only way from here to
evidence.

THE TENANT IS CHECKED AGAIN HERE, before anything enters a prompt: an answer for another tenant is no answer, and an item
naming another tenant is dropped and counted, whatever the store said. Nothing raises: a store that did not answer is
`state: unavailable`, which a prompt and the note say, and never reads as "nothing known".

A plan's answer also holds `hypothesis_seeds` (`agents.precedents`): readings earlier incidents of this shape were tested with,
labelled as untested, to be tested here. What an agent is shown of an item keeps that case's values out: only the identity fields this case shares, by name; that
case's statement only as a template; its analyst's words only on an item about this entity. A value it could copy is one
no check of this case holds. The contract keeps them for the analyst's note.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os

import httpx

from _common import case_memory, knowledge, secret_env, tenants
from agents import hypotheses, ledger, precedents

log = logging.getLogger("aletheia.knowledge_block")

PROMPT_KEY = "related_knowledge"
TITLE = "Related knowledge"
WHERE = "the knowledge store, by each item's `ref`, and the case's `Seen before — prior handling` note"
RETRIEVE_TIMEOUT_S = float(os.getenv("KNOWLEDGE_RETRIEVE_TIMEOUT_S", "30"))
RETRIEVE_PATH = "/kb/retrieve"
MOVE_TIMEOUT_S = float(os.getenv("KNOWLEDGE_MOVE_TIMEOUT_S", "3"))
SHOWN = {knowledge.TENANT_CONTEXT: 4, knowledge.PRECEDENT: 4, knowledge.LESSON: 5, knowledge.CLAIM: 2}
SIGHTINGS_SHOWN = 5
READ, PARTIAL, UNAVAILABLE = "read", "partial", "unavailable"
DROP_FIELDS = {"no_record": "kb_dropped_no_record", "superseded": "kb_dropped_superseded", "revoked": "kb_dropped_revoked",
               "expired": "kb_dropped_expired", "past_valid_until": "kb_dropped_past_valid",
               "this_incident": "kb_dropped_this_incident", "lesson_no_longer_holds": "kb_dropped_lesson",
               "duplicate_lesson": "kb_dropped_duplicate", "foreign_tenant": "kb_dropped_foreign",
               "simulation": "kb_dropped_simulation"}
_PRECEDENT_RECORD = ("analyst_verdict", "closed_at", "adjudicated_at", "rule_id", "rows", "retrieved", "asked")
_IDENTITY = tuple(k for k in case_memory.IDENTITY_FIELDS if k != "tenant_id")

RULE = (f"`{PROMPT_KEY}` ({TITLE}) is what this tenant's knowledge store holds that may bear on this case: other cases' "
        "precedents, query lessons, the tenant's declared environment. IT IS NOT EVIDENCE. Use it to think of a hypothesis to "
        "test or a check to run, and to widen a search. It fills no matrix cell, supports or refutes no reading, justifies no "
        "verdict, lowers no severity and closes nothing, and no value in it is this case's: `{E#}` stands for that case's "
        "entity. A conclusion rests only on log lines of this case. A known-environment item's `confirm` result ran on this "
        "case's own rows: it says what to test, and a finding cites those rows, not the item. A `hypothesis_seeds` entry is a "
        f"reading earlier incidents of this shape were tested with ({hypotheses.SEED_LABEL}): its counts say how it ended there, "
        "and it still has to be tested here. `similarity` says how alike, "
        "`trust` who attested it and how old it is, `differs` what code found different, `lacks` what this case must still "
        "show to test it, `independence_group` which incident it came from, so items of one incident are one source. A `state` "
        "other than `read` means part of the store could not be asked: that is not 'nothing known'. Never give an item's "
        "`ref` as a reason.")


def unavailable(tenant, caller: str, why: str, case_id=None) -> dict:
    """The answer when there is none: said, never an empty store."""
    return {"tenant_id": str(tenant or ""), "caller": caller, "case_id": case_id, "state": UNAVAILABLE, "items": [],
            "sightings": [], "returned": 0, "dropped": {}, "dropped_total": 0, "independent_sources": 0, "left_out": 0,
            "sources": {"api": {"state": UNAVAILABLE, "why": str(why)}}}


def _held_to_tenant(contract: dict, tenant: str) -> dict:
    """The answer with every item naming another tenant out, counted, and said."""
    items = contract.get("items") if isinstance(contract.get("items"), list) else []
    mine = [i for i in items if isinstance(i, dict) and i.get("tenant_id") == tenant]
    if len(mine) == len(items):
        return contract
    foreign = len(items) - len(mine)
    log.error("[knowledge] %d item(s) of an answer for tenant %s name another tenant: dropped before any prompt", foreign,
              tenant)
    dropped = dict(contract.get("dropped") or {})
    dropped["foreign_tenant"] = int(dropped.get("foreign_tenant") or 0) + foreign
    return {**contract, "items": mine, "returned": len(mine), "dropped": dropped,
            "dropped_total": int(contract.get("dropped_total") or 0) + foreign}


def _ledger_fields(c: dict) -> dict:
    return {"retrieval_source": "knowledge", "engine": "knowledge", "hits": int(c.get("returned") or 0),
            "kb_state": str(c.get("state") or ""), "kb_caller": str(c.get("caller") or ""),
            "kb_tenant_path": str(c.get("tenant_path") or ""),
            "kb_returned": int(c.get("returned") or 0), "kb_dropped": int(c.get("dropped_total") or 0),
            "kb_sources": int(c.get("independent_sources") or 0), "kb_left_out": int(c.get("left_out") or 0),
            **{DROP_FIELDS[k]: int(n) for k, n in (c.get("dropped") or {}).items() if k in DROP_FIELDS},
            "kb_unavailable": sorted(k for k, s in (c.get("sources") or {}).items()
                                     if isinstance(s, dict) and s.get("state") == UNAVAILABLE),
            "kb_items": [i.get("ref") for i in c.get("items") or [] if isinstance(i, dict)],
            "kb_seeds": len(c.get("seeds") or []), "kb_seeds_left_out": int(c.get("seeds_left_out") or 0)}


def _recorded(contract: dict) -> dict:
    c = contract
    ledger.step("knowledge", f"knowledge {c.get('state')}: {c.get('returned', 0)} item(s) from "
                f"{c.get('independent_sources', 0)} source(s), {c.get('dropped_total', 0)} dropped", **_ledger_fields(c))
    return c


def read_signed(path: str, asked: dict) -> tuple:
    """`(answer, "")` of one read of the store's API, signed with the read credential, or `({}, why)`. Never raises."""
    url, secret = os.getenv("KNOWLEDGE_API_URL", ""), secret_env.declared(knowledge.READ_SECRET_ENV)
    if not url or not secret:
        return {}, f"{knowledge.READ_SECRET_ENV if url else 'KNOWLEDGE_API_URL'} is not set on this pod"
    try:
        sent = json.dumps(asked, default=str).encode()
        r = httpx.post(f"{url}{path}", content=sent, timeout=RETRIEVE_TIMEOUT_S,
                       headers={"Content-Type": "application/json",
                                knowledge.READ_HEADER: knowledge.read_signature(secret, "POST", path, sent)})
        body = r.json()
    except Exception as e:                                        # noqa: BLE001 — a retrieval never costs the case
        log.warning("[knowledge] the store did not answer %s for tenant %s: %r", path, asked.get("tenant_id"), e)
        return {}, repr(e)
    if r.status_code >= 400 or not isinstance(body, dict):
        why = body.get("detail") if isinstance(body, dict) else body
        log.warning("[knowledge] the store answered %s to %s for tenant %s: %s", r.status_code, path, asked.get("tenant_id"), why)
        return {}, f"HTTP {r.status_code}: {why}"
    return body, ""


def ask(tenant, alert: dict, *, caller: str, case_id=None, known_env: dict | None = None) -> dict:
    """The knowledge bearing on this case, as `feedback_collector.retrieval.retrieve` answers it, on the ledger. `tenant`
    is only what the caller believes: the server takes it from the case when one is named and refuses a mismatch
    (`feedback_collector.kb_access`), and a refusal reads as `unavailable`. Never raises."""
    try:
        tenants.checked(tenant)
    except tenants.NotATenant as e:
        return _recorded(unavailable(tenant, caller, str(e), case_id))
    matched = [m for m in (known_env or {}).get("matched") or [] if not str(m.get("id")).startswith(knowledge.CHANGE)]
    ke = {"tenant": known_env.get("tenant"), "result": known_env.get("result"), "matched": matched} if matched else None
    try:
        view = case_memory.case_view(alert)
        if caller == "kira":
            view["shape"] = precedents.shape_of(alert)
    except Exception as e:                                        # noqa: BLE001 — a retrieval never costs the case
        log.warning("[knowledge] no question could be made of this case for tenant %s: %r", tenant, e)
        return _recorded(unavailable(tenant, caller, repr(e), case_id))
    body, why = read_signed(RETRIEVE_PATH, {"tenant_id": tenant, "caller": caller, "case_id": case_id, "view": view, "known_env": ke})
    if why or not isinstance(body.get("items"), list):
        return _recorded(unavailable(tenant, caller, why or "the answer holds no list of items", case_id))
    if body.get("tenant_id") != tenant:
        log.error("[knowledge] an answer for tenant %s names tenant %s: not read", tenant, body.get("tenant_id"))
        return _recorded(unavailable(tenant, caller, "the answer names another tenant", case_id))
    return _recorded(_held_to_tenant(body, tenant))


def _exact_view(e: dict) -> dict:
    """A match as an agent reads it: the field by name, or this case's own value and how far it reached."""
    if e.get("via") == "value_sightings":
        return {"via": "value_sightings", "value_type": e.get("value_type"), "value": e.get("value"),
                "first_seen": e.get("first_seen"), "last_seen": e.get("last_seen"), "days": e.get("days")}
    return {"via": e.get("via"), "field": e.get("field")}


def _differs_view(d: dict) -> dict:
    """A difference as an agent reads it: behaviour whole, an identity with this case's side only."""
    if d.get("field") in _IDENTITY:
        return {"field": d.get("field"), "here": d.get("here"), "there": "another value, on that record"}
    return d


def _case_of(item: dict) -> str:
    group = item.get("independence_group") or {}
    return f"incident #{group['container_case_id']}" if group.get("container_case_id") else str(group.get("id") or "")


def _lean(value):
    """`value` without what says nothing: a None, an empty list or map, a False. Each field an item does not have costs
    the prompt its name."""
    if isinstance(value, dict):
        return {k: v for k, v in ((k, _lean(x)) for k, x in value.items()) if v not in (None, [], {}, False, "")}
    if isinstance(value, list):
        return [_lean(x) for x in value]
    return value


def _item_view(item: dict) -> dict:
    """One item as a prompt carries it. `same_entity` absent is False; a score is two decimals."""
    sim = item.get("similarity") or {}
    trust = item.get("trust") or {}
    content = item.get("content") or {}
    semantic = sim.get("semantic")
    out = {"ref": item.get("ref"), "kind": item.get("kind"), "attestation": item.get("attestation"),
           "similarity": {"semantic": round(float(semantic), 2) if isinstance(semantic, (int, float)) else None,
                          "same_entity": bool(sim.get("same_entity")),
                          "exact": [_exact_view(e) for e in sim.get("exact") or []],
                          "same": [s for s in sim.get("same") or [] if s.get("field") not in _IDENTITY]},
           "trust": {"named_reviewer": bool(trust.get("reviewer")) and trust.get("reviewer") != knowledge.TAG_REVIEW,
                     "reviewer_verified": bool(trust.get("reviewer_verified")),
                     "age_days": trust.get("age_days")},
           "independence_group": _case_of(item), "holds_while": item.get("holds_while") or {},
           "differs": [_differs_view(d) for d in item.get("differs") or []], "lacks": item.get("lacks") or []}
    if item.get("kind") == knowledge.PRECEDENT:
        record = {k: content[k] for k in _PRECEDENT_RECORD if k in content}
        if sim.get("same_entity") and str(content.get("analyst_notes") or "").strip():
            record["analyst_wrote"] = str(content["analyst_notes"])
        out["content"] = record
    else:
        out["content"] = content
    return _lean(out)


def _held_seeds(contract: dict, tenant: str) -> list:
    """What a plan is offered of its precedents, whole, each another tenant's dropped here as an item is: the hypothesis, its
    test, its counts. No verdict of a precedent, and no case's value, is in one (`precedents.candidates`)."""
    seeds = [s for s in contract.get("seeds") or [] if isinstance(s, dict)]
    mine = [s for s in seeds if s.get("tenant_id") == tenant]
    if len(mine) != len(seeds):
        log.error("[knowledge] %d seed(s) of an answer for tenant %s name another tenant: dropped before any prompt",
                  len(seeds) - len(mine), tenant)
    return [{k: v for k, v in s.items() if k != "tenant_id"} for s in mine[:precedents.SEEDS_MAX]]


def block(contract, tenant, *, caller: str) -> dict:
    """The related-knowledge block: whole items, by kind, one precedent per independent source, with what was left out
    counted and where it is, what was dropped and why, and what could not be asked. The tenant is checked again here."""
    c = contract if isinstance(contract, dict) else unavailable(tenant, caller, "no answer was read")
    if c.get("tenant_id") != tenant:
        log.error("[knowledge] the block for tenant %s was handed an answer for %r: nothing of it enters a prompt", tenant,
                  c.get("tenant_id"))
        c = unavailable(tenant, caller, "the answer names another tenant")
    c = _held_to_tenant(c, tenant)
    chosen, not_shown, one_source = [], {}, {}
    used_groups: set = set()
    taken: dict = {}
    for item in c.get("items") or []:
        kind = item.get("kind")
        group = (item.get("independence_group") or {}).get("id")
        if kind == knowledge.PRECEDENT and group in used_groups:
            one_source[group] = one_source.get(group, 0) + 1
            continue
        if taken.get(kind, 0) >= SHOWN.get(kind, 0):
            not_shown[kind] = not_shown.get(kind, 0) + 1
            continue
        taken[kind] = taken.get(kind, 0) + 1
        used_groups.add(group)
        chosen.append(item)
    order = (knowledge.TENANT_CONTEXT, knowledge.PRECEDENT, knowledge.LESSON, knowledge.CLAIM)
    chosen.sort(key=lambda i: order.index(i.get("kind")) if i.get("kind") in order else len(order))
    values = [v for v in c.get("sightings") or [] if isinstance(v, dict)]
    out = {"title": TITLE, "tenant_id": tenant, "state": c.get("state"),
           "independent_sources": int(c.get("independent_sources") or 0), "items": [_item_view(i) for i in chosen]}
    if values:
        out["value_sightings"] = [{"value_type": v.get("value_type"), "value": v.get("value"),
                                   "other_entities": len(v.get("entities") or []), "first_seen": v.get("first_seen"),
                                   "last_seen": v.get("last_seen"), "days": v.get("days")} for v in values[:SIGHTINGS_SHOWN]]
    left = sum(not_shown.values()) + sum(one_source.values()) + int(c.get("left_out") or 0) + max(0, len(values) - SIGHTINGS_SHOWN)
    if left:
        out["not_shown"] = {"items": left, **_lean({"by_kind": not_shown, "of_a_source_shown": sum(one_source.values()),
                                                    "beyond_the_retrieval": int(c.get("left_out") or 0),
                                                    "value_sightings": max(0, len(values) - SIGHTINGS_SHOWN)}), "where": WHERE}
    if c.get("dropped"):
        out["dropped"] = c["dropped"]
    seeds = _held_seeds(c, tenant)
    if seeds:
        out[hypotheses.SEEDS_KEY] = seeds
        if c.get("seeds_left_out"):
            out["seeds_not_shown"] = {"hypotheses": int(c["seeds_left_out"]), "where": WHERE}
    not_read = {k: s.get("why") for k, s in (c.get("sources") or {}).items()
                if isinstance(s, dict) and s.get("state") == UNAVAILABLE}
    if not_read:
        out["not_read"] = {**not_read, "means": "UNAVAILABLE: this is not 'nothing known'"}
    elif not out["items"]:
        out["none_found"] = "the store was asked and holds nothing on this case's shape or values"
    return out


def lesson_lines(the_block) -> list | str:
    """Loop A's lessons as one line each, for the step that writes a statement; a sentence when there are none, one that
    tells "could not ask" from "none recorded"."""
    b = the_block if isinstance(the_block, dict) else {}
    lessons = [i.get("content") or {} for i in b.get("items") or [] if i.get("kind") == knowledge.LESSON]
    stale = int((b.get("dropped") or {}).get("lesson_no_longer_holds") or 0)
    said = "recalled for this shape no longer pass today's gates and were dropped"
    if not lessons:
        if b.get("not_read") or b.get("state") == UNAVAILABLE:
            return "UNAVAILABLE: the store could not be asked; this is not 'no lessons'"
        return f"none that holds today: {stale} {said}" if stale else "none recorded for this detection shape"
    lines = [f"REFUSED ({x.get('refused_why') or 'no code'}"
             + (f"; no such field: {', '.join(map(str, x['refused_fields']))}" if x.get("refused_fields") else "")
             + f"): `{' '.join(str(x.get('refused_query') or '').split())}` → RAN INSTEAD: "
               f"`{' '.join(str(x.get('query') or '').split())}` → {int(x.get('rows') or 0)} row(s)" for x in lessons]
    return lines + ([f"{stale} more {said}"] if stale else [])


def names_an_item(text) -> bool:
    return knowledge.names_an_item(text)


def mark_used(the_block, prompt, answer, *, by: str) -> dict:
    """On the ledger, once per prompt it entered, and returned: how many of the block's items and seeds the router left in, and
    how many the model named. Whether a model's reasoning leaned on one no count can say, so `kb_cited` is a floor."""
    b = the_block if isinstance(the_block, dict) else {}
    items = b.get("items") or []
    gone = (getattr(prompt, "not_shown", None) or {}).get(PROMPT_KEY) or {}
    left = len(items) if isinstance(gone, dict) and gone.get("whole") else min(len(items), int(gone.get("items") or 0)) \
        if isinstance(gone, dict) else 0
    said = str(answer or "")
    cited = sum(1 for i in items if str(i.get("ref") or "\x00").split("@")[0] in said)
    seeds = b.get(hypotheses.SEEDS_KEY) or []
    gone_whole = isinstance(gone, dict) and gone.get("whole")
    ledger.step("knowledge_used", f"{by}: {len(items) - left} of {len(items)} knowledge item(s) reached the model, "
                f"{cited} named in its answer", retrieval_source="knowledge_used", kb_by=by, kb_state=str(b.get("state") or ""),
                kb_shown=len(items), kb_used=len(items) - left, kb_left_out=left, kb_cited=cited,
                kb_seeds_shown=len(seeds), kb_seeds_used=0 if gone_whole else len(seeds),
                kb_seeds_named=sum(1 for s in seeds if str(s.get("id") or "\x00") in said))
    return {"state": str(b.get("state") or ""), "shown": len(items), "used": len(items) - left, "cited": cited,
            "seeds_shown": len(seeds), "seeds_used": 0 if gone_whole else len(seeds)}


def triage_md(the_block) -> list:
    """The block on the Triage note, as the planner read it. Knowledge, so `measure-agent-quality` cuts this item from what
    it grades against (`KNOWLEDGE_MARK`, its own copy)."""
    b = the_block if isinstance(the_block, dict) else {}
    lines = [f"{KNOWLEDGE_MARK} {b.get('state') or 'not asked'} · {len(b.get('items') or [])} item(s) from "
             f"{int(b.get('independent_sources') or 0)} independent source(s) — never evidence on this case"]
    for i in b.get("items") or []:
        lines.append(f"  - `{i.get('ref')}` {i.get('kind')} · {i.get('attestation')} · {i.get('independence_group')}"
                     f" · semantic {(i.get('similarity') or {}).get('semantic')} · same entity "
                     f"{bool((i.get('similarity') or {}).get('same_entity'))}")
        lines += [f"    - lacks: {x}" for x in i.get("lacks") or []]
    if b.get("not_shown"):
        lines.append(f"  - {b['not_shown']['items']} more, not shown: {b['not_shown']['where']}")
    for s in b.get(hypotheses.SEEDS_KEY) or []:
        lines.append(f"  - `{s.get('id')}` {'benign' if s.get('benign') else 'malicious'}: {s.get('claim')} — {s.get('label')}")
    if b.get("dropped"):
        lines.append("  - dropped: " + ", ".join(f"{k} {v}" for k, v in sorted(b["dropped"].items())))
    if b.get("not_read"):
        lines.append("  - NOT READ, which is not 'nothing known': "
                     + "; ".join(f"{k}: {v}" for k, v in sorted(b["not_read"].items()) if k != "means"))
    return lines


KNOWLEDGE_MARK = f"- {TITLE}:"


def _signed_post(path: str, payload: dict, timeout: float):
    url = os.getenv("KNOWLEDGE_API_URL", "")
    secret = secret_env.declared("IRIS_WEBHOOK_SECRET")
    if not (url and secret):
        raise RuntimeError("KNOWLEDGE_API_URL or IRIS_WEBHOOK_SECRET is not set on this pod")
    body = json.dumps(payload, default=str).encode()
    return httpx.post(f"{url}{path}", content=body, timeout=timeout,
                      headers={"Content-Type": "application/json",
                               "X-Iris-Signature": hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()})


def case_moved(tenant, case_id, container_case_id, *, reason: str, iris_epoch: str = "") -> str:
    """A fold or a split moved this case: its conclusions are superseded and its records follow the container
    (`knowledge.supersede_for_case`, through the store's owner). "" when the store has it, else why not. Never raises: the
    caller counts it and asks again, and the move stands either way."""
    try:
        r = _signed_post(f"/kb/cases/{int(case_id)}/moved", {"tenant_id": tenant, "container_case_id": int(container_case_id),
                                                             "iris_epoch": iris_epoch or "", "actor": "cep-iris-bridge",
                                                             "reason": reason}, MOVE_TIMEOUT_S)
    except (httpx.HTTPError, RuntimeError, ValueError, TypeError) as e:
        return repr(e)
    return "" if r.status_code < 400 else f"HTTP {r.status_code}: {r.text}"
