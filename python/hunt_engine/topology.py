"""Network topology — assets · coverage · per-case map.

Read-only over soc.assets (rebuilt from the last 14 days of events) + the entity graph.
Coverage = hosts with NO endpoint-agent product = monitoring blind spots. The per-case map is
what cep_iris_bridge posts as the 'Network Topology' IRIS note.
"""
from __future__ import annotations

import hashlib
import logging
import os

from agents import source_systems
from hunt_engine import ch

from hunt_engine import entity_graph

log = logging.getLogger("aletheia.hunt.topology")

ENDPOINT_PRODUCTS = set(
    (os.getenv("ENDPOINT_PRODUCTS", "wazuh,falcon,defender,windows,macos,auditd")).lower().split(","))
ENDPOINT_VENDORS = set(
    (os.getenv("ENDPOINT_VENDORS", "wazuh,crowdstrike")).lower().split(","))


def _client():
    return ch.client(connect_timeout=5, send_receive_timeout=30)


def assets(tenant_id: str, limit: int = 500) -> list[dict]:
    try:
        rows = _client().query(
            """
            SELECT device_key, products, vendors, max_severity, event_count,
                   toString(last_seen) AS last_seen
            FROM soc.assets
            WHERE tenant_id = {t:String}
            ORDER BY max_severity DESC, event_count DESC
            LIMIT {lim:UInt32}
            """, parameters={"t": tenant_id, "lim": limit}).result_rows
    except Exception as e:
        log.warning("[topology] assets query FAILED — reporting UNREADABLE, not empty: %r", e)
        return None
    return [{"asset_id": r[0], "products": list(r[1] or []), "vendors": list(r[2] or []),
             "role": _role(r[0], list(r[2] or [])),
             "max_severity": r[3], "event_count": r[4], "last_seen": r[5]} for r in rows]


def _role(asset_id: str, vendors: list) -> str:
    """`sensor` when every control reporting under this name is a reporting appliance, else `host`.

    The inventory keys a row on `hostname`, and the gateway fills a firewall's `hostname` from its
    `devname` — so the appliance is stored as a host, and with no endpoint product on it would read as
    an unmonitored one. Which vendors report as appliances is `source_systems`' decision; it is asked
    with this row's vendors as the records seen under the name."""
    where = source_systems.affected_asset(
        {"hostname": asset_id,
         "contributing_events": [{"hostname": asset_id, "vendor": v} for v in vendors]})
    return "sensor" if where.get("sensor") == asset_id else "host"


def _is_blind(products: list[str], vendors: list[str] = ()) -> bool:
    """True when no endpoint control reports on this host.

    Either axis settles it. `soc.assets` stores product and vendor separately and this read
    only products, so `crowdstrike`/`falcon` — one row, two columns — answered blind. Both columns
    were already SELECTed; the vendor one had no reader.
    """
    covered = (any(str(p).lower() in ENDPOINT_PRODUCTS for p in (products or []))
               or any(str(v).lower() in ENDPOINT_VENDORS for v in (vendors or [])))
    return not covered


def coverage(tenant_id: str) -> dict:
    """Monitoring coverage summary — blind-spot hosts (no endpoint product).

    `readable` is part of the answer. Without it a failed asset read and a tenant with no assets
    both rendered `total_hosts=0, blind_spots=[]`, and the caller printed no blind spots — the
    reassuring reading of a number nobody could obtain.
    """
    a = assets(tenant_id)
    if a is None:
        return {"tenant_id": tenant_id, "readable": False, "total_hosts": None,
                "covered_hosts": None, "appliances": None, "blind_spots": [],
                "why": "the asset inventory could not be read — coverage is UNKNOWN, not complete"}
    hosts = [x for x in a if x.get("role") != "sensor"]
    blind = [h["asset_id"] for h in hosts if _is_blind(h["products"], h["vendors"])]
    return {"tenant_id": tenant_id, "readable": True, "total_hosts": len(hosts),
            "covered_hosts": len(hosts) - len(blind), "appliances": len(a) - len(hosts),
            "blind_spots": blind}


def case_topology(alert: dict, max_expanded: int = 8) -> dict:
    """Per-case topology: the case's entities + 1-hop neighbours, annotated
    with monitoring product + blind-spot flag, plus a coverage callout.

    A campaign umbrella's entities are its own and every member's, so its one map covers what each
    member's map covered when that member opened. Only the first `max_expanded` entities are asked
    for neighbours — one ClickHouse read each, inside the caller's request timeout — and the rest are
    listed under `neighbours.unexpanded`, so the map never implies it looked where it did not.

    Coverage is a fact about the inventory, so a host is a `blind_spot` only when the inventory LISTS
    it with no endpoint product. A host missing from it carries `inventory: absent` (or `unreadable`
    when the read failed): its coverage is unknown, and calling it blind would tell the planner that
    absence of evidence there is absence of visibility.

    `neighbours` is part of the answer: `found`, `none`, or `unavailable` with the reason, because a
    graph with no edges is also what a failed neighbour read draws."""
    tenant = str(alert.get("tenant_id") or "").strip()
    if not tenant:
        log.warning("[topology] the alert names no tenant_id — no map drawn")
        return {"tenant_id": None, "nodes": [], "edges": [],
                "neighbours": {"state": "unavailable",
                               "reason": "the alert names no tenant — assets and the entity graph "
                                         "are read per tenant"}}
    seeds, hostnames = [], set()
    for rec in [alert] + [m for m in (alert.get("campaign_member_alerts") or [])
                          if isinstance(m, dict)]:
        for field, v in (("hostname", rec.get("hostname")), ("src_ip", rec.get("src_ip")),
                         ("dst_ip", rec.get("dst_ip")), ("user", rec.get("user_key") or rec.get("user_name"))):
            if v and v not in seeds:
                seeds.append(v)
            if v and field == "hostname":
                hostnames.add(v)
    _a = assets(tenant)
    asset_by_id = None if _a is None else {a["asset_id"]: a for a in _a}
    nodes, edges, by_id = [], [], {}

    def _add_node(eid: str, etype: str, hop: int):
        if not eid:
            return None
        if eid in by_id:
            return by_id[eid]
        a = (asset_by_id or {}).get(eid)
        prods, vends = (a or {}).get("products", []), (a or {}).get("vendors", [])
        node = {"id": eid, "type": etype, "hop": hop, "products": prods, "vendors": vends,
                "blind_spot": False, "max_severity": (a or {}).get("max_severity", 0)}
        if etype == "host":
            if a and a.get("role") == "sensor":
                node["type"] = "sensor"
            node["inventory"] = ("unreadable" if asset_by_id is None
                                 else "listed" if a else "absent")
            node["blind_spot"] = node["type"] == "host" and bool(a) and _is_blind(prods, vends)
        by_id[eid] = node
        nodes.append(node)
        return node

    failed, unexpanded, expanded = [], [], 0
    for s in seeds:
        if _add_node(s, "host" if s in hostnames else "entity", 0)["type"] == "sensor":
            continue
        if expanded >= max_expanded:
            unexpanded.append(s)
            continue
        expanded += 1
        try:
            got = entity_graph.neighbors(tenant, s, limit=25)
        except Exception as e:                                # noqa: BLE001 — any read fault
            log.warning("[topology] neighbours of %s UNREADABLE: %r", s, e)
            failed.append(f"{s}: {e!r}")
            continue
        for n in got:
            _add_node(n["entity_id"], n["entity_type"], 1)
            edges.append({"src": s, "dst": n["entity_id"], "edge_type": n["edge_type"]})
    neighbours = ({"state": "unavailable", "reason": "; ".join(failed)} if failed
                  else {"state": "found" if edges else "none"})
    if unexpanded:
        neighbours["unexpanded"] = unexpanded
    return {"tenant_id": tenant, "seeds": seeds, "nodes": nodes, "edges": edges,
            "neighbours": neighbours, "coverage": coverage(tenant),
            "mermaid": _mermaid(nodes, edges)}


def _mermaid(nodes: list[dict], edges: list[dict]) -> str:
    """Air-gap-safe Mermaid graph string for the IRIS note."""
    def _nid(x: str) -> str:
        return "n_" + hashlib.sha1(str(x).encode("utf-8", "replace")).hexdigest()[:12]
    lines = ["graph LR"]
    for n in nodes:
        tag = "🚨" if n.get("blind_spot") else ""
        lines.append(f'  {_nid(n["id"])}["{n["id"]} {tag}"]')
    for e in edges:
        lines.append(f'  {_nid(e["src"])} -->|{e["edge_type"]}| {_nid(e["dst"])}')
    return "\n".join(lines)
