"""Entity graph — 1-hop neighbours over soc.entity_edges.

Read-only queries against the derived adjacency tables (refreshed by the
entity-graph-refresh CronJob). Login edges (class_uid 3001, user→host) +
network edges (4001, host→dst_ip). Consumed by cep_iris_bridge (1-hop on every
case) and the per-case topology map Kira reads. A failed read raises: [] means the graph
holds no edge for the entity, never that it could not be read.
"""
from __future__ import annotations

from hunt_engine import ch


def _client():
    return ch.client(connect_timeout=5, send_receive_timeout=30)


def neighbors(tenant_id: str, entity: str, limit: int = 100) -> list[dict]:
    """Adjacent entities of `entity` (either endpoint of an edge)."""
    if not entity:
        return []
    rows = _client().query(
        """
        SELECT edge_type, src_type, src_id, dst_type, dst_id,
               event_count, toString(last_seen) AS last_seen
        FROM soc.entity_edges FINAL
        WHERE tenant_id = {t:String}
          AND (src_id = {e:String} OR dst_id = {e:String})
        ORDER BY last_seen DESC
        LIMIT {lim:UInt32}
        """,
        parameters={"t": tenant_id, "e": entity, "lim": limit},
    ).result_rows

    out, seen = [], set()
    for edge_type, st, sid, dt, did, cnt, last in rows:
        other = (dt, did) if sid == entity else (st, sid)
        key = (other[0], other[1], edge_type)
        if key in seen:
            continue
        seen.add(key)
        out.append({"entity_type": other[0], "entity_id": other[1],
                    "edge_type": edge_type, "event_count": cnt, "last_seen": last})
    return out
