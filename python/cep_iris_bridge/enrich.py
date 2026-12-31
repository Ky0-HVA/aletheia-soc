"""Per-alert enrichment: TI · threat-score · entity-graph 1-hop · UEBA delta · the machine an address was.

Every enricher answers with a state — `found`, `none`, or `unavailable` with the
reason — and never raises into case creation. An unreachable backend is
`unavailable`, never an empty contribution that reads as "nothing found".
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import itertools
import logging
import os
import threading
import time

import httpx

from agents import case_literals
from agents.incident_keys import person_key, real as _real
from cep_iris_bridge import container_verdict, priority

log = logging.getLogger("aletheia.bridge.enrich")

HUNT_URL  = os.getenv("TOPOLOGY_URL", "http://hunt-engine.aletheia.svc.cluster.local:8080")
REDIS_URL = os.getenv("CACHE_REDIS_URL", "")


def entity_neighbors(alert: dict) -> dict:
    """1-hop entity-graph neighbours for the alert's primary entity, as a state."""
    ent = alert.get("hostname") or alert.get("src_ip") or alert.get("user_key") or alert.get("user_name")
    if not ent:
        return {"state": "none", "entity": None, "neighbors": []}
    down = {"state": "unavailable", "entity": ent, "neighbors": []}
    tenant = str(alert.get("tenant_id") or "").strip()
    if not tenant:
        return {**down, "reason": "the alert names no tenant — the entity graph is read per tenant"}
    try:
        r = httpx.get(f"{HUNT_URL}/entity/neighbors",
                      params={"entity": ent, "tenant_id": tenant}, timeout=8)
    except httpx.HTTPError as e:
        return {**down, "reason": f"hunt-engine unreachable: {e!r}"}
    if r.status_code >= 400:
        return {**down, "reason": f"hunt-engine HTTP {r.status_code}: {r.text}"}
    try:
        nbrs = r.json().get("neighbors")
    except (ValueError, AttributeError):
        nbrs = None
    if not isinstance(nbrs, list):
        return {**down, "reason": f"hunt-engine HTTP {r.status_code} carried no neighbour list: "
                                  f"{r.text!r}"}
    return {"state": "found" if nbrs else "none", "entity": ent, "neighbors": nbrs}


def threat_intel(alert: dict) -> dict:
    """TI state for the alert's external address via ti-enrich-mcp, the TI egress carve-out
    (Redis-memoised there). The destination is asked first; a lookup the enricher skips as
    non-global (an internal target of an inbound attack) or that fails hands over to the source.
    `found` carries the actionable verdict itself; `none` names what was asked; `unavailable`
    names why nothing answered. A failed lookup is listed under `failed` on every state it did not
    decide."""
    failed = []
    for ioc in [x for x in dict.fromkeys((alert.get("dst_ip"), alert.get("src_ip"))) if x]:
        v = _lookup(ioc, "ip")
        if v.get("skipped"):
            continue
        if v.get("error") or not v.get("verdict"):
            failed.append(f"{ioc}: {v.get('error') or 'the answer carried no verdict'}")
            continue
        extra = {"failed": failed} if failed else {}
        if v.get("verdict") in ("malicious", "suspicious"):
            return {**v, "state": "found", **extra}
        return {"state": "none", "asked": ioc, "not_asked": v.get("not_asked") or [], **extra}
    if failed:
        return {"state": "unavailable", "reason": "; ".join(failed)}
    return {"state": "none", "asked": None, "not_asked": []}


def _lookup(ioc: str, ioc_type: str) -> dict:
    """ti-enrich-mcp's answer for one IOC of a known type, or {"error": <why>} — never {} standing in
    for one. It is the only TI process: one holder of the provider keys and their shared quota."""
    from agents import mcp_client
    v = mcp_client.call("ti-enrich", "enrich_ioc", {"ioc": ioc, "ioc_type": ioc_type})
    return v if isinstance(v, dict) and v else {"error": f"not a TI answer: {str(v)[:120]!r}"}


def enrich(alert: dict) -> dict:
    """Attach enrichment context to the alert (returns a new dict)."""
    out = dict(alert)
    out["_enrichment"] = {
        "neighbors": entity_neighbors(alert),
        "ti":        threat_intel(alert),
    }
    return out


ADDRESS_VIEW = "soc.bridge_address_holders"
ADDRESS_SLACK_S = int(os.getenv("BRIDGE_ADDRESS_SLACK_S", "3600"))
ADDRESS_CACHE_S = int(os.getenv("BRIDGE_ADDRESS_CACHE_S", "900"))
ADDRESS_CACHE_MAX = int(os.getenv("BRIDGE_ADDRESS_CACHE_MAX", "20000"))
ADDRESS_RETRY_S = int(os.getenv("BRIDGE_ADDRESS_RETRY_S", "60"))
ADDRESS_TIMEOUT_S = int(os.getenv("BRIDGE_ADDRESS_TIMEOUT_S", "5"))
_ADDRESS_STATES = ("bound", "shared", "unresolved", "unread")
ADDRESS_STATE = {**{s: 0 for s in _ADDRESS_STATES}, "reads": 0, "cached": 0, "error": "not read yet",
                 "by_field": {f: {s: 0 for s in _ADDRESS_STATES} for f in ("device_ip", "src_ip")}}
_HOLDERS: dict = {}
_ADDRESS_DOWN = {"at": 0.0, "why": ""}
_ADDRESS_LOCK = threading.Lock()


def _utc(epoch: int) -> str:
    return dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def held_by(rows, start: int, end: int) -> dict:
    """Which machine held an address over [start, end] (epoch seconds), from `rows` of (machine, first report,
    last report), one per machine that reported the address as its own. `bound` names the one machine; `shared`
    when two machines' spans overlap anywhere (NAT, a VIP, DHCP churn — A → B → A reads as A across B's time)
    or both reach the window; `unresolved` when none does."""
    spans: dict = {}
    for host, first, last in rows or ():
        h = str(host or "").strip()
        if h:
            f, la = spans.get(h, (int(first), int(last)))
            spans[h] = (min(f, int(first)), max(la, int(last)))
    out = {"holders": len(spans), "window": [_utc(start), _utc(end)]}
    clash = next(((a, b) for (a, (fa, la)), (b, (fb, lb)) in itertools.combinations(sorted(spans.items()), 2)
                  if fa <= lb and fb <= la), None)
    if clash:
        return {**out, "state": "shared", "why": f"`{clash[0]}` and `{clash[1]}` both reported it as their own "
                                                  f"over overlapping periods — a shared address names no machine"}
    near = sorted(h for h, (f, la) in spans.items() if f <= end and la >= start)
    if len(near) > 1:
        return {**out, "state": "shared", "why": f"{', '.join(f'`{h}`' for h in near)} each held it within the "
                                                  f"window — it changed hands there"}
    if not near:
        return {**out, "state": "unresolved",
                "why": (f"{len(spans)} machine(s) reported it as their own, none within the window" if spans
                        else "no machine reported it as its own address")}
    f, la = spans[near[0]]
    return {**out, "state": "bound", "hostname": near[0], "held": [_utc(f), _utc(la)],
            "why": f"the one machine that reported it as its own address (`device_ip`), from {_utc(f)} to {_utc(la)}"}


def address_holder(tenant: str, ip: str, at: dt.datetime) -> dict:
    """`held_by` for `ip` in `tenant` over the hour of `at` widened by ADDRESS_SLACK_S each side, or `unread` with
    the reason when the view could not be read — counted, said once per ADDRESS_RETRY_S, never raised."""
    try:
        spelled = sorted({ip.lower(), str(ipaddress.ip_address(ip))})
    except ValueError:
        return {"state": "unresolved", "why": f"`{ip}` is not an address"}
    hour = int(at.timestamp()) // 3600
    key, now = (tenant, ip, hour), time.monotonic()
    with _ADDRESS_LOCK:
        hit = _HOLDERS.get(key)
        if hit and hit[0] > now:
            ADDRESS_STATE["cached"] += 1
            return dict(hit[1])
        if _ADDRESS_DOWN["why"] and now - _ADDRESS_DOWN["at"] < ADDRESS_RETRY_S:
            return {"state": "unread", "why": f"{ADDRESS_VIEW} could not be read: {_ADDRESS_DOWN['why']}"}
    try:
        rows = priority.query(f"SELECT device_key, toUnixTimestamp(held_from), toUnixTimestamp(held_to) "
                              f"FROM {ADDRESS_VIEW} WHERE tenant_id = {{t:String}} AND has({{ips:Array(String)}}, ip)",
                              {"t": tenant, "ips": spelled}, ADDRESS_TIMEOUT_S)
    except Exception as e:                                       # noqa: BLE001 — said, counted, asked again later
        why = priority.UNCONFIGURED if isinstance(e, priority._Unconfigured) else repr(e)
        with _ADDRESS_LOCK:
            _ADDRESS_DOWN.update(at=now, why=why)
            ADDRESS_STATE["error"] = why
        log.warning("[enrich] %s is unreadable (%s) — no alert address binds to a machine; read again in %ss",
                    ADDRESS_VIEW, why, ADDRESS_RETRY_S)
        return {"state": "unread", "why": f"{ADDRESS_VIEW} could not be read: {why}"}
    got = held_by(rows, hour * 3600 - ADDRESS_SLACK_S, (hour + 1) * 3600 + ADDRESS_SLACK_S)
    with _ADDRESS_LOCK:
        _ADDRESS_DOWN.update(at=0.0, why="")
        ADDRESS_STATE["reads"] += 1
        ADDRESS_STATE["error"] = ""
        if len(_HOLDERS) >= ADDRESS_CACHE_MAX:
            for k in [k for k, (until, _) in _HOLDERS.items() if until <= now] or list(_HOLDERS)[:len(_HOLDERS) // 2]:
                _HOLDERS.pop(k, None)
        _HOLDERS[key] = (now + ADDRESS_CACHE_S, got)
    return dict(got)


_ENTITY_PREF = ("hostname", "src_ip", "src_uid", "user_key", "user_name", "dst_ip")

_PLACEHOLDER = case_literals.NOT_A_VALUE


def primary_entity(alert: dict) -> str | None:
    """The alert's primary entity as `kind=value` (lowercased), for a correlation key.

    A placeholder does not end the search — it is skipped and the next preference is tried, so an
    alert with `hostname="unknown"` and a real `src_ip` still correlates on the address."""
    for f in _ENTITY_PREF:
        v = person_key(alert.get(f)) if f == "user_key" else _real(alert.get(f))
        if v:
            return f"{f}={v.lower()}"
    ev = _real(alert.get("entity_value"))
    if ev:
        return f"{alert.get('entity_kind') or 'entity'}={ev.lower()}"
    return None


def primary_technique(alert: dict) -> str | None:
    """The alert's primary ATT&CK technique id, across the shapes producers use:
    mitre={'techniques':[...]}, mitre=[...] (CEP cep-rules style), or mitre_techniques=[...]."""
    m = alert.get("mitre")
    cand = m.get("techniques") if isinstance(m, dict) else (m if isinstance(m, list) else [])
    if not cand:
        v = alert.get("mitre_techniques")
        cand = v if isinstance(v, list) else ([v] if isinstance(v, str) and v else [])
    for t in cand or []:
        t = str(t).strip().upper()
        if t:
            return t
    return None


def base_technique(tech: str) -> str:
    """`T1110.001` → `T1110`. A sub-technique and its parent are the same incident.

    Two engines describing one activity rarely agree on the depth of the id: Flink's
    `SSH_BRUTE_FORCE_SUCCESS` declares `T1110.001`, while a Sigma rule for the same credential attack
    typically declares `T1110`. Compared as strings those are different signatures, so the pre-create
    dedup misses and the second engine opens a second case — which the campaign merge then closes as
    superseded. Two cases, one incident, and an analyst reading a case that was born to be closed.

    Folding at the parent is safe because dedup is already narrow in two other dimensions: the SAME
    entity and the SAME 10-minute event-time bucket. `T1110.001` (guessing) and `T1110.003` (spraying)
    against one source inside ten minutes IS one incident. `measure-agent-quality` grades ATT&CK with
    the same rule in both directions; this is the platform applying that rule consistently rather than
    knowing it in one place and not the other.
    """
    return str(tech or "").split(".", 1)[0].strip().upper()


def dedup_signature(alert: dict) -> str | None:
    """Stable per-incident signature for pre-create dedup: technique when known, else rule id, and a runtime sensor's
    own rule beside it (`container_verdict`).
    None only when the alert has neither — which the bridge's alert gate already precludes."""
    tech = primary_technique(alert)
    if tech:
        return f"T:{base_technique(tech)}"
    rid = str(alert.get("alert_type") or alert.get("rule_id") or "").strip()
    rule = container_verdict.of(alert)[0]
    return f"R:{rid}:{rule}" if rule else f"R:{rid}" if rid else None


_TOPIC_ENGINE = {
    "soc-cep-alerts":     "cep",
    "soc-sigma-alerts":   "sigma",
    "soc-anomaly-alerts": "anomaly",
    "soc-ti-alerts":      "ti",
    "soc-ueba-signals":   "ueba",
    "soc-hunt-alerts":    "hunt",
}


def detection_engine(alert: dict, topic: str = "") -> str:
    """The pillar that raised this alert: cep | sigma | anomaly | ti | ueba | hunt | unknown.

    `unknown` is a real answer, not a default to hide behind: corroboration is only evidence when you
    can name both engines, and counting an unnamed one would inflate the very signal it feeds."""
    if topic and topic in _TOPIC_ENGINE:
        return _TOPIC_ENGINE[topic]
    src = str(alert.get("source") or alert.get("aletheia_source") or "").strip().lower()
    if src == "hunt-engine" or alert.get("hunt_name"):
        return "hunt"
    got = str(alert.get("detection_engine") or "").strip().lower()
    return got if got in set(_TOPIC_ENGINE.values()) | {"hunt"} else "unknown"
