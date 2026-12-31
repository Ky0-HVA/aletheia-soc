"""`make kb-status`: is the memory layer alive, and does the knowledge store hold it? Runs in feedback-collector, which
holds every path it reads. Read-only.

Per tenant: Qdrant points by kind · closed cases with and without an analyst's verdict (the FP ledger) · retrievals, what
they returned and dropped and why, and what reached a prompt (the agent ledger) · records by kind and attestation · index lag.

The first three are the store's precondition, and read on an image that predates the store. A source that cannot be
read is named and printed as UNREADABLE, never as zero: this layer has failed before by looking exactly like an empty
one. A completed read exits 0 with its verdict; STRICT=1 returns it: 1 ATTENTION or FAIL, 4 UNMEASURED. 2 is a fault
of this tool. Prints counts and names, no record.
"""
import os
import sys

import httpx

DAYS = int(os.getenv("KB_STATUS_DAYS") or 30)
UNREADABLE = "UNREADABLE"
QDRANT_URL = os.getenv("QDRANT_URL", "http://qdrant.aletheia.svc.cluster.local:6333")
NO_TENANT = "(no tenant on the record)"


def qdrant() -> dict:
    """{tenant: {points, observed, query_fix, adjudicated, other}}. Raises when Qdrant cannot be read."""
    from _common import case_memory
    out = {}
    with httpx.Client(timeout=15) as c:
        r = c.get(f"{QDRANT_URL}/collections")
        r.raise_for_status()
        for name in sorted(x["name"] for x in r.json()["result"]["collections"]):
            tenant = case_memory.tenant_of_collection(name)
            if not tenant:
                continue

            def count(*must, none=()):
                got = c.post(f"{QDRANT_URL}/collections/{name}/points/count",
                             json={"exact": True, "filter": {"must": list(must), "must_not": list(none)}})
                got.raise_for_status()
                return int(got.json()["result"]["count"])

            kind = lambda v: {"key": "kind", "match": {"value": v}}
            lesson = {"key": "lesson", "match": {"value": "query_fix"}}
            row = {"points": count(), "query_fix": count(lesson),
                   "observed": count(kind(case_memory.KIND_OBSERVED), none=[lesson]),
                   "adjudicated": count(kind(case_memory.KIND_ADJUDICATED))}
            row["other"] = row["points"] - row["query_fix"] - row["observed"] - row["adjudicated"]
            out[tenant] = row
    return out


def closed_cases() -> dict:
    """{tenant: {with_verdict, without_verdict, platform}}, per case, as the FP ledger holds them."""
    from feedback_collector import case_outcomes
    if not case_outcomes.configured():
        raise RuntimeError(case_outcomes.UNCONFIGURED)
    c = case_outcomes._client()
    try:
        got = c.query("""SELECT tenant_id, countIf(v), countIf(NOT v), countIf(NOT v AND p) FROM (
                           SELECT tenant_id, case_id, max(analyst_verdict != '') AS v, max(label_source = 'platform') AS p
                           FROM soc.case_outcomes FINAL
                           WHERE case_id > 0 AND (closed_at IS NOT NULL OR analyst_verdict != '')
                           GROUP BY tenant_id, case_id) GROUP BY tenant_id""")
    finally:
        c.close()
    return {str(t): {"with_verdict": int(a), "without_verdict": int(b), "platform": int(p)}
            for t, a, b, p in got.result_rows}


def recall() -> dict:
    """The agent ledger's retrieval counts. The ledger is in the lake (`audit_llm`, tenant `sys`), and this pod holds
    no lake reader: its one ClickHouse account writes case outcomes, and soc-data-mcp admits only the agents and the
    bridge. Raised, so the source prints UNREADABLE and the verdict is UNMEASURED, never "never asked"."""
    raise RuntimeError("the agent ledger is in the lake (audit_llm, tenant sys) and feedback-collector holds no lake "
                       "reader for it; retrieval and use counts are UNMEASURED here")


def isolation() -> dict:
    from _common import knowledge
    return knowledge.isolation_probe()


def store(tenants: set) -> dict:
    """{tenant: status}: `tenants` and whichever else holds a record."""
    from _common import knowledge
    return {t: knowledge.status(t) for t in sorted(tenants | set(knowledge.tenants_known())) if t != NO_TENANT}


def _read(name: str, fn, unread: dict, default):
    try:
        return fn()
    except ImportError as e:
        unread[name] = f"this image has no {e.name}: rebuild it"
    except Exception as e:                                      # noqa: BLE001 — any fault is this source's, named
        unread[name] = repr(e)
    return default


def _records_line(records: dict) -> str:
    return "; ".join(f"{k}: " + " ".join(f"{a}={n}" for a, n in sorted(v.items())) for k, v in sorted(records.items())) or "none"


def _life(q, r) -> str:
    """The precondition's reading for one tenant."""
    if q == UNREADABLE or r == UNREADABLE:
        return "UNMEASURED"
    if not (q or {}).get("points"):
        return "EMPTY: no point to recall"
    if not (r or {}).get("asked"):
        return "NEVER ASKED: points exist and no recall was recorded"
    if not r.get("with_hits"):
        return "NEVER HITS: every recall came back empty; check that the two ends embed one string"
    if r.get("used_steps") and not r.get("used"):
        return "NEVER USED: retrievals returned items and none reached a prompt"
    return "LIVE"


def main() -> int:
    unread: dict = {}
    points = _read("qdrant", qdrant, unread, UNREADABLE)
    cases = _read("fp-ledger", closed_cases, unread, UNREADABLE)
    recalls = _read("agent-ledger", recall, unread, UNREADABLE)
    every = set(points if isinstance(points, dict) else ()) | set(cases if isinstance(cases, dict) else ()) \
        | set(recalls if isinstance(recalls, dict) else ())
    probe = _read("tenant-isolation", isolation, unread, UNREADABLE)
    stored = _read("store", lambda: store(every), unread, UNREADABLE)
    if isinstance(stored, dict):
        every |= set(stored)

    print(f"== knowledge store: kb-status (recall over the last {DAYS} days) ==")
    for name, why in sorted(unread.items()):
        print(f"  {name}: {UNREADABLE}: {why}")
    if isinstance(probe, dict):
        print(f"  tenant isolation: {'holds' if probe['holds'] else 'DOES NOT HOLD'} (role {probe['role']}, "
              f"{probe['tenants']} tenant(s) holding records)")
        for why in probe["failed"]:
            print(f"    ✗ {why}")

    attention = []
    for t in sorted(every):
        q = points.get(t, {}) if isinstance(points, dict) else UNREADABLE
        c = cases.get(t, {}) if isinstance(cases, dict) else UNREADABLE
        r = recalls.get(t, {}) if isinstance(recalls, dict) else UNREADABLE
        s = stored.get(t) if isinstance(stored, dict) else UNREADABLE
        if t == NO_TENANT:
            print(f"  {t}: recall asked {r.get('asked', 0)} · with hits {r.get('with_hits', 0)}: written before triage "
                  f"named its tenant")
            continue
        print(f"  tenant {t}")
        print("    qdrant points : " + (UNREADABLE if q == UNREADABLE else
              f"{q.get('points', 0)} = observed {q.get('observed', 0)} · query_fix {q.get('query_fix', 0)} · "
              f"adjudicated {q.get('adjudicated', 0)} · other {q.get('other', 0)}"))
        print("    closed cases  : " + (UNREADABLE if c == UNREADABLE else
              f"with a verdict {c.get('with_verdict', 0)} · without {c.get('without_verdict', 0)}, of which "
              f"platform-closed {c.get('platform', 0)} (as the FP ledger holds them)"))
        print("    retrieval     : " + (UNREADABLE if r == UNREADABLE else
              f"asked {r.get('asked', 0)} · with hits {r.get('with_hits', 0)} ({r.get('hits', 0)} items) · store not read "
              f"{r.get('not_read', 0)} · dropped {r.get('dropped', 0)}"
              + (" (" + ", ".join(f"{k} {v}" for k, v in sorted(r["drops"].items())) + ")" if r.get("drops") else "")))
        print("    uses          : " + (UNREADABLE if r == UNREADABLE else
              f"reached a prompt {r.get('used', 0)} of {r.get('shown', 0)} shown · left out by the router "
              f"{r.get('left_out', 0)} · named by a model {r.get('cited', 0)}" if r.get("used_steps") else
              "UNMEASURED: no use is recorded, which an image older than the one retrieval also reads as"
              if r.get("asked") else "none asked"))
        life = _life(q, r)
        print(f"    memory layer  : {life}")
        if life not in ("LIVE", "UNMEASURED"):
            attention.append(f"{t}: {life}")
        if s == UNREADABLE:
            print(f"    records       : {UNREADABLE}")
        elif s is not None:
            print(f"    records       : {_records_line(s['records'])}")
            print(f"    reviewers     : adjudicated under a login IRIS recorded for one person "
                  f"{s['adjudicated_reviewer_verified']} · verdicts with no named reviewer "
                  f"{s['verdicts_without_a_named_reviewer']}")
            if s.get("incident_drafts") is not None:
                print(f"    incidents     : drafts {s['incident_drafts']} · reviewed by case tag, no author on record "
                      f"{s['reviewed_by_tag_unattributed']}")
            held = sum(n for k in ("precedent", "lesson") for a, n in s["records"].get(k, {}).items()
                       if a not in ("superseded", "revoked", "expired"))
            gap = "" if q == UNREADABLE else f" · index points {q.get('points', 0)} against {held} records"
            print(f"    index         : lag {s['index_lag']} · failures {s['index_failures']}{gap}")
            if s.get("cases_moved") is not None:
                print(f"    relations     : {s['cases_moved']} case(s) under another incident's container")
            if s["index_lag"]:
                attention.append(f"{t}: index lag {s['index_lag']} (make kb-reindex)")
            if q != UNREADABLE and q.get("points", 0) != held:
                attention.append(f"{t}: {q.get('points', 0)} index points against {held} records (make kb-reindex ALL=1)")

    failed = isinstance(probe, dict) and not probe["holds"]
    if failed:
        print("  VERDICT: FAIL: a tenant's records can be read across tenants")
        code = 1
    elif unread:
        print(f"  VERDICT: UNMEASURED: {', '.join(sorted(unread))} could not be read")
        code = 4
    elif attention:
        print("  VERDICT: ATTENTION")
        for line in attention:
            print(f"    · {line}")
        code = 1
    else:
        print("  VERDICT: OK")
        code = 0
    return code if os.getenv("STRICT") else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:                                      # noqa: BLE001 — named, never a traceback
        print(f"  ✗ kb-status could not finish: {e!r}")
        sys.exit(2)
