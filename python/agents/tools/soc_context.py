"""Entity context an investigating agent can ASK for, instead of inferring from raw events.

Kira receives `topology.nodes`/`topology.edges` injected into its plan prompt. TORA and VERA — the
agents that retrieve the evidence and write the verdict — received it in no form at all, so every
context question (is this host a server, is this account's egress normal, has this binary run here
before) either became a free-text scan of the events union or went unasked. Blast radius was then
rendered by `network_zones`/`crown_jewels` into the report and read like an agent's conclusion.

Two questions, one call:
  * BASELINE     — first_seen / last_seen / event_count for the entity itself. "Is this new here?"
  * NEIGHBOURS   — what this entity has co-occurred with, from the entity graph. "What does it reach?"

Both come from `soc.entity_nodes` / `soc.entity_edges`, which `hunt_engine/refresh.py` already
maintains — the data existed and nothing exposed it. Same SECURITY DEFINER views and per-connection
tenant setting as every other agent read: no new trust boundary, and `agent_reader` still holds no
grant on the underlying tables.
"""
from __future__ import annotations

import logging
import os
from typing import Any

from langchain_core.tools import tool

from agents.tools.query_clickhouse import _TENANT_RE, _client

log = logging.getLogger("aletheia.tools.context")

_NODE_VIEW = os.getenv("CLICKHOUSE_ENTITY_NODE_VIEW", "soc.agent_entity_nodes")
_EDGE_VIEW = os.getenv("CLICKHOUSE_ENTITY_EDGE_VIEW", "soc.agent_entity_edges")
_MAX_NEIGHBOURS = int(os.getenv("SOC_CONTEXT_MAX_NEIGHBOURS", "25"))


@tool("entity_context")
def entity_context(entity: str, tenant_id: str, kind: str = "") -> dict[str, Any]:
    """Baseline and neighbourhood for ONE entity — a host, account, IP, process or module.

    Use this BEFORE calling something anomalous or naming a blast radius. It answers "has this been
    seen here before, and for how long" and "what has it touched" from the entity graph, which no
    events query can answer without a full scan.

    Args:
        entity: the entity id — hostname, user name, IP, or a `host|process` pair. Matched as a
                substring, so a bare hostname finds its process and module rows too.
        tenant_id: mandatory. Must match ^[a-z0-9_-]{1,32}$.
        kind: optional filter — host, account, process, parent_child, module, ip.
    """
    from agents import mcp_client
    if mcp_client.transport("soc-data") != "inproc":
        return mcp_client.call("soc-data", "entity_context",
                               {"entity": entity, "tenant_id": tenant_id, "kind": kind})
    if not isinstance(tenant_id, str) or not _TENANT_RE.fullmatch(tenant_id):
        return {"error": f"tenant_id rejected — must match {_TENANT_RE.pattern}",
                "error_kind": "tenant_sanitize"}
    if not entity or not isinstance(entity, str):
        return {"error": "entity is required", "error_kind": "bad_entity"}

    node_sql = (f"SELECT entity_type, entity_id, first_seen, last_seen, event_count "
                f"FROM {_NODE_VIEW} WHERE entity_id ILIKE %(e)s "
                + ("AND entity_type = %(k)s " if kind else "")
                + f"ORDER BY event_count DESC LIMIT {_MAX_NEIGHBOURS}")
    edge_sql = (f"SELECT edge_type, src_type, src_id, dst_type, dst_id, last_seen, event_count "
                f"FROM {_EDGE_VIEW} WHERE src_id ILIKE %(e)s OR dst_id ILIKE %(e)s "
                f"ORDER BY event_count DESC LIMIT {_MAX_NEIGHBOURS}")
    params = {"e": f"%{entity}%", "k": kind}

    try:
        client = _client(tenant_id)
        nodes = client.query(node_sql, parameters=params)
        edges = client.query(edge_sql, parameters=params)
    except Exception as e:                                  # noqa: BLE001
        log.exception("[context] entity lookup failed")
        return {"error": str(e), "error_kind": "query"}

    node_rows = [dict(zip(nodes.column_names, r)) for r in nodes.result_rows]
    edge_rows = [dict(zip(edges.column_names, r)) for r in edges.result_rows]

    if not node_rows:
        return {"nodes": [], "edges": edge_rows, "verdict": "NO_BASELINE",
                "meaning": (f"`{entity}` has no row in the entity baseline for tenant "
                            f"`{tenant_id}`. Either it is genuinely first-seen here — which is the "
                            f"finding — or `entity-graph-refresh` has not run since it appeared. "
                            f"Say which one you are claiming; do not assert novelty from this alone.")}
    return {"nodes": node_rows, "edges": edge_rows, "verdict": "BASELINED",
            "meaning": (f"{len(node_rows)} baseline row(s) and {len(edge_rows)} graph edge(s). "
                        f"`first_seen` is how long this entity has been known here; the edges are "
                        f"what it has actually touched — a blast radius named from anything else "
                        f"is asserted, not observed.")}
