"""One key per machine across log sources.

A machine answers to its short name, its full DNS name and its own addresses, and each source names it by one of
them: a Windows event by `Computer`, an IIS line only by `s-ip`, which the gateway writes as the row's own address
(`device_ip`, OCSF device.ip). The key folds them: a name to its first DNS label, an address whole, lowercase. `of`
decides a record's key once — from the host the record names, else the machine its own address (else its source
address) is bound to in `soc.assets` (`address_binding`, the bridge's), else its own address itself — and the bridge
stamps it on the alert as `host_identity`. The K0 links, the K1 host view and the K2 stage records read that stamp,
or `of` on an alert written before it. A flow's destination is never a key: on an outbound connection it is the far
end, so only a field the mapper declares the machine's own (`device_ip`) is.
"""
from __future__ import annotations

from agents import case_literals, infrastructure, source_systems
from agents.case_literals import key_of

FIELD = "host_identity"
NAMED = "hostname"
ON_HOST = "on-host telemetry"
OWN_BOUND = "own address bound"
SOURCE_BOUND = "source address bound"
OWN_ADDRESS = "own address"
BASES = (NAMED, ON_HOST, OWN_BOUND, SOURCE_BOUND, OWN_ADDRESS)
NAME_BASES = (NAMED, ON_HOST, OWN_BOUND, SOURCE_BOUND)


def own_address(alert) -> str:
    """The address the record states is its writer's own — `device_ip` of the alert, else of the one record it was
    raised on (`_raw`, a hunt's matched row) — canonical; "" when none states one."""
    a = alert if isinstance(alert, dict) else {}
    for rec in (a, a.get("_raw"), a.get("hunt_match")):
        if isinstance(rec, dict):
            got = key_of(rec.get("device_ip"))
            if got and case_literals.canonical_address(got):
                return got
    return ""


def named(alert) -> str:
    """The host a record names: its `hostname`, else a host `entity_value`, as written; "" when it names none."""
    a = alert if isinstance(alert, dict) else {}
    name = str(a.get("hostname") or "").strip()
    if not name and str(a.get("entity_kind") or "").strip().lower() in ("host", "hostname"):
        name = str(a.get("entity_value") or "").strip()
    return name


def of(alert) -> dict:
    """`{"key", "basis", "address"}` of the machine a record is on: `key` as `key_of` ("" when it names none),
    `basis` one of BASES ("" with no key), `address` its own address when the record states one ("" for a sensor's,
    which is the sensor's). The stamp `host_identity` when the record carries one."""
    a = alert if isinstance(alert, dict) else {}
    got = a.get(FIELD)
    if isinstance(got, dict) and isinstance(got.get("key"), str):
        return {"key": got["key"], "basis": str(got.get("basis") or ""), "address": str(got.get("address") or "")}
    own, name = own_address(a), named(a)
    if key_of(name):
        asset = source_systems.affected_asset(a)
        if asset.get("sensor") and key_of(asset["sensor"]) == key_of(name):
            host = key_of(asset.get("host"))
            return {"key": host, "basis": ON_HOST if host else "", "address": ""}
        return {"key": key_of(name), "basis": NAMED, "address": own}
    bound = a.get("address_binding") if isinstance(a.get("address_binding"), dict) else {}
    if bound.get("state") == "bound" and key_of(bound.get("hostname")):
        mine = bound.get("field") == "device_ip"
        return {"key": key_of(bound["hostname"]), "basis": OWN_BOUND if mine else SOURCE_BOUND, "address": own}
    if own and not infrastructure.role_of(own, str(a.get("tenant_id") or "")):
        return {"key": own, "basis": OWN_ADDRESS, "address": own}
    return {"key": "", "basis": "", "address": own}


def addresses(alert) -> list:
    """`[(key, address, field)]` — each address a record states is its named machine's own: its own address
    (`device_ip`) on a record `of` keys by a machine's name, and the address `soc.assets` bound to that machine
    (`address_binding`, its own or its source address at the record's time). Never a flow's destination; [] for
    a record keyed by no name."""
    a = alert if isinstance(alert, dict) else {}
    got = of(a)
    if got["basis"] not in NAME_BASES or not got["key"]:
        return []
    out = [(got["key"], got["address"], "device_ip")] if got["address"] else []
    bound = a.get("address_binding") if isinstance(a.get("address_binding"), dict) else {}
    ip = case_literals.canonical_address(str(bound.get("ip") or ""))
    if (bound.get("state") == "bound" and key_of(bound.get("hostname")) == got["key"] and key_of(ip)
            and ip != got["address"]):
        out.append((got["key"], ip, f"address_binding.{bound.get('field') or 'ip'}"))
    return out
