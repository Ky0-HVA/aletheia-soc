"""The retrieval key for agent precedent memory — behaviour, never identifiers.

ONE definition, imported by both ends. The writer and the reader used to build this string
separately, and the module that wrote it said so: *"a drift between the two ends is invisible — it
degrades ranking rather than raising anything."* Two copies of a format cannot be kept in agreement
by a comment, so there is one copy and both sides import it.

WHY BEHAVIOUR AND NOT IDENTIFIERS. The key was:

    rule={rule_id} src_ip={src_ip} user={user_name} hostname={hostname}

Four of those tokens are identical scaffolding in every document, and the values are identifiers —
`203.0.113.66` and `198.51.100.22` are not "near" each other in any sense an embedding model
learned. Cosine similarity over that string ranks on "does rule_id match", plus noise: an exact
lookup wearing a vector costume, and the one retrieval a structured index does better and cheaper.

A vector store earns its keep on exactly one question — *the same story with different identifiers* —
and that question can only be asked if the identifiers are OUT of the vector. They belong in the
payload filter, which is exact, cheap and explainable. Identity filters; behaviour embeds.

CONSTRAINT THAT SHAPES EVERYTHING HERE: the key must be buildable at TRIAGE time, from the alert
alone, before any investigation has run — otherwise the reader cannot form the query. So it uses
only what a detection carries when it fires: what fired, which techniques it declares, which pillar
produced it, and which processes appear in the events underneath it.

No imports beyond the standard library and `_common`, deliberately: `_common` is below `agents` in
the layering, and a key builder that reaches upward for a tactic table would invert that for no gain.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import urllib.request

from _common import knowledge, tenants

log = logging.getLogger("aletheia.case_memory")

KIND_OBSERVED = "observed"
KIND_ADJUDICATED = "adjudicated"

IDENTITY_FIELDS = ("tenant_id", "hostname", "user_name", "src_ip", "dst_ip")

EMBED_DIM_DEFAULT = 1024


def collection_config(dim: int = EMBED_DIM_DEFAULT) -> dict:
    """The body for `PUT /collections/<name>` — one definition, both writers."""
    return {"vectors": {"size": int(dim), "distance": "Cosine"}}


NotATenant = tenants.NotATenant


def collection(tenant_id) -> str:
    """`tora_memory_<tenant>` — the one builder of a precedent collection name, and Qdrant's only
    tenant boundary. Raises `NotATenant` for a value outside the tenant grammar, before any URL holds
    it: the caller refuses and asks nothing."""
    return f"tora_memory_{tenants.checked(tenant_id)}"


def tenant_of_collection(name) -> str:
    """The tenant a precedent collection belongs to, or "" for any other name: `collection` read backwards."""
    prefix = collection("x")[:-1]
    tenant = str(name or "")[len(prefix):] if str(name or "").startswith(prefix) else ""
    return tenant if tenants.valid(tenant) else ""


def _point_int(text: str) -> int:
    return int(hashlib.sha1(text.encode()).hexdigest()[:15], 16)


def adjudicated_point_id(alert_id: str) -> int:
    """An alert's adjudicated point: one per alert, so a changed verdict replaces it."""
    return _point_int(str(alert_id))


def observed_point_id(case_id, question: str) -> int:
    """One task's `observed` point: the same task on the same case overwrites it."""
    return _point_int(f"{case_id}|{question}")


def precedent_point_id(case_id, iris_epoch: str = "", generation: int = 0) -> int:
    """A concluded incident's point: one per container, so a re-sweep or a re-run replaces it. A later `generation` is the one
    written after its verdict changed and the record that said the old one was superseded."""
    return _point_int(f"incident|{case_id}|{iris_epoch or ''}|{int(generation or 0)}")


def natural_key(point_id) -> str:
    """The knowledge store's key for an index point: a re-sweep or a re-import finds the record it wrote."""
    return f"qdrant:{point_id}"


def record_kind(point: dict) -> str:
    """The knowledge store's kind for an index point: a query lesson, or a precedent."""
    return knowledge.LESSON if point.get("lesson") == "query_fix" else knowledge.PRECEDENT


def record_body(point_id, key: str, point: dict) -> dict:
    """What the knowledge store keeps of an index point, and all `make kb-reindex` needs to write it again: the
    text that was embedded, whole, and the payload."""
    return {"point_id": int(point_id), "recall_key": str(key or ""), "point": point}


def stored_text(body: dict) -> str:
    """The text a stored record is embedded from: what `embed_text` returned when it was written, not a second
    derivation of it."""
    return str(body.get("recall_key") or "") if isinstance(body, dict) else ""


REVIEW_OBSERVED = "what the lake held for this question; read again when its case is folded, split or closed"
REVIEW_LESSON = "today's query gates refuse the statement at recall"
STAMP_FIELDS = ("analyst_verdict", "adjudicated_at")


def observed_record(tenant_id: str, point_id, key: str, point: dict, *, case_id=None, question: str = "",
                    author: str = "tora") -> dict:
    """An agent's `observed` point as a proposal to the knowledge store: `knowledge.propose`'s arguments."""
    kind = record_kind(point)
    return {"tenant_id": tenant_id, "kind": kind, "natural_key": natural_key(point_id), "attestation": knowledge.OBSERVED,
            "body": record_body(point_id, key, point), "author": author, "case_id": case_id,
            "review_condition": REVIEW_LESSON if kind == knowledge.LESSON else REVIEW_OBSERVED,
            "source_refs": [{"type": "task", "case_id": case_id, "question": question}],
            "indexed_by_writer": True, "carry": list(STAMP_FIELDS)}


def store_observed(record: dict) -> bool:
    """Send one `observed_record` to the knowledge store's owner, BEFORE the index is written. TORA holds no database
    credential. False, and said, when it did not land: the index write still goes ahead, the retrieval drops a point no
    record backs and counts it, and `make kb-status` names the gap."""
    url = os.getenv("KNOWLEDGE_API_URL", "")
    if not url:
        return False
    req = urllib.request.Request(f"{url}/kb/propose", data=json.dumps(record, default=str).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=float(os.getenv("KNOWLEDGE_API_TIMEOUT_S", "10"))):
            return True
    except (OSError, ValueError) as e:
        log.warning("[case_memory] the knowledge store did NOT take %s of tenant %s (%r): the point goes to the index "
                    "alone, and make kb-status counts it", record.get("natural_key"), record.get("tenant_id"), e)
        return False


def _techniques(alert: dict) -> list:
    """Every ATT&CK technique the alert declares, across the shapes producers use."""
    m = alert.get("mitre")
    out = list(m.get("techniques") or []) if isinstance(m, dict) else (
        list(m) if isinstance(m, list) else [])
    v = alert.get("mitre_techniques")
    out += v if isinstance(v, list) else ([v] if isinstance(v, str) and v else [])
    seen: list = []
    for t in out:
        t = str(t).strip().upper()
        if t and t not in seen:
            seen.append(t)
    return sorted(seen)


def _processes(alert: dict) -> list:
    """Process names from the events underneath the detection — the behaviour, in words.

    `powershell.exe`, `rundll32.exe`, `cipher.exe` are tokens an embedding model has real
    representations for, and two intrusions that ran the same tools are genuinely near each other.
    Sorted so the string does not depend on event order, which is not part of the behaviour. Every
    name, none dropped: the key is stored whole, and the model's input bound is `embed`'s alone.
    """
    names: set = set()
    for ev in list(alert.get("contributing_events") or []):
        if isinstance(ev, dict) and ev.get("process_name"):
            names.add(str(ev["process_name"]).lower())
    for m in list(alert.get("campaign_member_alerts") or []):
        if not isinstance(m, dict):
            continue
        if m.get("process_name"):
            names.add(str(m["process_name"]).lower())
        for ev in list(m.get("contributing_events") or []):
            if isinstance(ev, dict) and ev.get("process_name"):
                names.add(str(ev["process_name"]).lower())
    return sorted(names)


def recall_key(alert: dict) -> str:
    """The embedded key for one alert. Identical shape on the write and the read side.

    Fields appear in a FIXED order and an absent one is omitted rather than emitted empty: a run of
    `field=` with nothing after it is scaffolding that every document shares, which is precisely
    what made the old key rank on nothing.
    """
    if not isinstance(alert, dict):
        return ""
    parts = []
    what = (alert.get("rule_description") or alert.get("alert_type")
            or alert.get("rule_id") or "")
    if what:
        parts.append(f"detection={what}")
    tech = _techniques(alert)
    if tech:
        parts.append("techniques=" + " ".join(tech))
    pillar = alert.get("detection_pillar") or (alert.get("aletheia") or {}).get("detection_pillar") \
        if isinstance(alert.get("aletheia"), dict) else alert.get("detection_pillar")
    if pillar:
        parts.append(f"pillar={pillar}")
    procs = _processes(alert)
    if procs:
        parts.append("processes=" + " ".join(procs))
    return " ".join(parts)


KEY_INPUT_FIELDS = ("rule_description", "alert_type", "rule_id", "mitre", "mitre_techniques",
                    "detection_pillar", "aletheia", "contributing_events")


def key_inputs(alert: dict) -> dict:
    """The subset of `alert` that `recall_key` consumes, so a projection can stay key-identical.

    `contributing_events` is slimmed to the one field `_processes` reads, each name once, so carrying
    it costs the process names rather than the events.
    """
    if not isinstance(alert, dict):
        return {}
    out = {k: alert[k] for k in KEY_INPUT_FIELDS if alert.get(k) not in (None, "", [], {})}
    ev = out.get("contributing_events")
    if isinstance(ev, list):
        names = dict.fromkeys(str(e["process_name"]) for e in ev
                              if isinstance(e, dict) and e.get("process_name"))
        out["contributing_events"] = [{"process_name": n} for n in names]
        if not out["contributing_events"]:
            out.pop("contributing_events")
    return out


def identity_filter(alert: dict) -> dict:
    """The identifiers, for the payload — exact-matched at query time, never embedded."""
    if not isinstance(alert, dict):
        return {}
    return {k: str(alert[k]) for k in IDENTITY_FIELDS if alert.get(k)}


def embed_text(d: dict) -> str:
    """THE STRING BOTH ENDS EMBED. One function, because a vector store compares vectors and nothing
    tells you when the two sides built theirs from different text.

    They did. The reader embedded `recall_key(alert)` alone; both writers embedded `recall_key(...)`
    plus several hundred characters of outcome prose — the verdict, the model's rationale, the
    analyst's own words, the retrieved row count, the query that was run. Cosine was then computed
    between a short behaviour key and a long behaviour-plus-outcome blob and compared against a 0.55
    floor. The mismatch cannot raise anything: it depresses every score, so the store reads exactly
    like one nobody has written to.

    The outcome prose does not belong in the vector on its own terms either, and this module already
    says why: *identity filters; behaviour embeds*. A query is formed at TRIAGE time, from an alert
    that has no outcome yet, so outcome text in the stored vector can only move the point away from
    every query that will ever be made. It stays in the payload, which is where TORA reads it from
    for the prompt anyway."""
    return recall_key(d)


_FILTER_MAX_ENTITIES = 6


def qdrant_filter(alert: dict, tenant_id: str = "") -> dict:
    """A Qdrant filter scoping recall to this alert's own entities. `{}` when there are none, which
    the caller must read as "ask tenant-wide instead" and never as "match nothing"."""
    ident = identity_filter(alert)
    tenant = str(tenant_id or ident.get("tenant_id") or alert.get("tenant_id") or "")
    should = [{"key": k, "match": {"value": v}}
              for k, v in ident.items() if k != "tenant_id"][:_FILTER_MAX_ENTITIES]
    if not should:
        return {}
    f: dict = {"should": should}
    if tenant:
        f["must"] = [{"key": "tenant_id", "match": {"value": tenant}}]
    return f


_VALUE_FIELDS = (("file_hash", "hash", True), ("process_hash", "hash", True), ("obs_hash", "hash", True),
                 ("dns_query", "domain", True), ("obs_hostname", "domain", True),
                 ("original_file_name", "original_file_name", True), ("http_user_agent", "user_agent", False),
                 ("obs_url", "url", False), ("obs_email", "email", True))
_VALUE_SPLIT = frozenset(("obs_hash", "obs_hostname", "obs_url", "obs_email"))
_ADDRESS_FIELDS = ("src_ip", "dst_ip", "obs_ip")
VALUES_ASKED = int(os.getenv("KB_VALUES_ASKED", "24"))


def _external(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def _alert_rows(alert: dict) -> list:
    """The alert and its members: an umbrella's values are its members'."""
    return [alert, *(m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict))]


def strong_values(alert: dict) -> list:
    """`[{"value_type", "value"}]`: the values of this case an exact lookup can find, each whole and once."""
    seen: dict = {}
    for row in _alert_rows(alert if isinstance(alert, dict) else {}):
        for field, kind, fold in _VALUE_FIELDS:
            raw = row.get(field)
            for v in (raw if isinstance(raw, (list, tuple)) else
                      str(raw or "").split() if field in _VALUE_SPLIT else [raw] if raw else []):
                text = str(v or "").strip()
                if text:
                    seen[(kind, text.lower() if fold else text)] = 1
        for field in _ADDRESS_FIELDS:
            raw = row.get(field)
            for v in (raw if isinstance(raw, (list, tuple)) else str(raw or "").split()):
                if _external(str(v)):
                    seen[("ip_external", str(v))] = 1
    return [{"value_type": k, "value": v} for k, v in seen]


_KEY_PARTS = re.compile(r" (?=(?:techniques|pillar|processes)=)")


def parse_key(key) -> dict:
    """What `recall_key` wrote, back as fields: `{"detection", "techniques", "pillar", "processes"}`, each only when
    the key holds it."""
    out: dict = {}
    for part in _KEY_PARTS.split(str(key or "")):
        name, _, text = part.partition("=")
        if name in ("techniques", "processes"):
            out[name] = text.split()
        elif name in ("detection", "pillar") and text:
            out[name] = text
    return out


def case_view(alert: dict) -> dict:
    """What one case asks the knowledge store with, built from the alert alone: the embedded key (`embed_text`, the
    string every writer embeds), its identity (`identity_filter`), its strong values (`strong_values`, `values_left`
    beyond those asked) and its rule, for what code compares."""
    if not isinstance(alert, dict):
        return {"key": "", "identity": {}, "values": [], "values_left": 0, "rule_id": ""}
    values = strong_values(alert)
    return {"key": embed_text(alert), "identity": identity_filter(alert), "values": values[:VALUES_ASKED],
            "values_left": max(0, len(values) - VALUES_ASKED), "rule_id": str(alert.get("rule_id") or alert.get("alert_type") or "")}
