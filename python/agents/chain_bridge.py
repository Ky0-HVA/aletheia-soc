"""Open a mixed reading from observed links. No new weight for the link or a model's suggestion."""
from __future__ import annotations

import shlex
from datetime import timedelta

from _common import event_outcome
from agents import host_key

MAX_READINGS = 2
RECOVERY_WINDOW = timedelta(hours=1)


def _service(link, verbs):
    """A single service command, without shell composition or guessed arguments."""
    try:
        words = shlex.split(link.command)
    except ValueError:
        return ""
    if len(words) != 3 or words[0].split("/")[-1] != "systemctl" or words[1] not in verbs:
        return ""
    return words[2] if not words[2].startswith("-") else ""


def _links(edges):
    """Only strong joins already accepted by causal_edges.links, with both event identities."""
    for pair in (edges or {}).get("pairs") or []:
        if not pair.get("edge"):
            continue
        for x in pair.get("links") or []:
            start = (x.get("cause", {}).get("line") or {}).get("event_id")
            end = (x.get("effect", {}).get("line") or {}).get("event_id")
            if start and end and start != end and x.get("counts") and x.get("strong") and x.get("join"):
                yield str(start), str(end), x


def _remote_logon(origin, login):
    """The target recorded a successful network or RDP logon from the actual source machine."""
    if not origin or not login or login.action != "win_eid_4624" or login.logon_type not in {"3", "10"}:
        return False
    src, dst = host_key.key_of(origin.asset), host_key.key_of(login.asset)
    remote = login.src_hostname.strip().lower().rstrip(".")
    return bool(src and dst and src != dst and origin.asset.rstrip(".") == remote
                and origin.outcome == login.outcome == "success" and origin.hi and login.lo and origin.hi < login.lo)


def _spread(merged, links, attacks):
    """An account flows by SID from one proven attack to a different machine's remote logon.
    An independent attack succeeds there, in that very session (issuer and logon ID).
    Matching IPs, file hashes, session names or neighbouring tactics alone cannot establish this."""
    proven = {a.event_id: a for a in attacks if a.event_id and a.outcome == "success"}
    sessions = {}
    for a, b, edge in links:
        if edge["join"] == "one_session":
            sessions.setdefault(a, []).append(b)
            sessions.setdefault(b, []).append(a)
    for a, b, edge in links:
        if edge["join"] != "obtained_then_logged_on" or not edge.get("ordered") or edge.get("order") != "cause first":
            continue
        origin, login = proven.get(a), merged.get(b)
        if not _remote_logon(origin, login):
            continue
        for c in sessions.get(b, ()):
            effect = proven.get(c)
            if (effect and effect.asset == login.asset and login.hi and effect.lo and login.hi < effect.lo
                    and effect.stage not in ("", "TA0008") and len({a, b, c}) == 3):
                return {"events": [a, b, c], "lines": [origin.line, login.line, effect.line]}
    return {}


def _relation(a, b, joins):
    if not a.hi or not b.lo or a.hi >= b.lo or a.event_id == b.event_id:
        return ""
    if a.outcome in event_outcome.REFUSED or b.outcome in event_outcome.REFUSED:
        return ""
    join = joins.get((a.event_id, b.event_id))
    if join == "same_hash_ran" and a.file_hash and a.file_hash == b.process_hash:
        return "tainted_artefact"
    if not a.asset or a.asset != b.asset or b.lo - a.hi > RECOVERY_WINDOW:
        return ""
    stopped = _service(a, {"stop"})
    if (stopped and stopped == _service(b, {"start", "restart"}) and a.actor and b.actor and a.actor != b.actor
            and a.outcome == "success" and b.outcome == "success"):
        return "caused_by"
    return ""


def _impact(effect, attacks, joins):
    """A successful restart or a new connection is no evidence that data was stolen."""
    for x in attacks:
        if (x.stage == "TA0040" and x.action in ("vsphere-vmpoweredoffevent", "vsphere-vmremovedevent")
                and x.outcome == "success" and effect.hi and x.lo and effect.hi < x.lo
                and joins.get((effect.event_id, x.event_id)) in ("parent_of", "same_hash_ran", "obtained_then_acted")):
            return x
    return None


def _reading(a, b, kind, impact):
    why = ("a changed artefact ran in a later job" if kind == "tainted_artefact"
           else "a service stop prompted a recovery action")
    return {"kind": kind, "cause": a.event_id, "effect": b.event_id,
            "claim": f"Test whether {why} ({a.event_id} → {b.event_id})",
            "impact": "succeeded" if impact else "UNKNOWN",
            "impact_event": impact.event_id if impact else "",
            "lines": [x.line for x in (a, b, impact) if x is not None]}


def find(merged, edges, refs, effects):
    """An E2/E3 row and an observed operational event. The latter can be an event a detection of the case fired on:
    the alert itself, or a campaign member's (`chain_score.Link.member`).
    Reconstruct an ordered connection even when missing session telemetry prevented a lead."""
    links = list(_links(edges))
    joins = {(a, b): x["join"] for a, b, x in links if x.get("ordered") and x.get("order") == "cause first"}
    attacks = [x for x in merged.values() if x.side == "malicious" and x.tier in ("E2", "E3")
               and x.event_id in refs]
    operations = [x for x in merged.values() if x.event_id and (x.side == "alert" or x.member or x.event_id in effects)]
    out = []
    for a in sorted(attacks, key=lambda x: (x.tier, x.event_id), reverse=True):
        for b in sorted(operations, key=lambda x: x.event_id):
            kind = _relation(a, b, joins)
            if kind:
                out.append(_reading(a, b, kind, _impact(b, attacks, joins)))
    out.sort(key=lambda r: r["impact"] != "succeeded")
    return {"verified": out[:MAX_READINGS], "more": max(0, len(out) - MAX_READINGS),
            "spread": _spread(merged, links, attacks)}


def expand(readings, cells, scope):
    """A new row reuses the cause's strongest check and an independently linked consequence.
    The original evidence remains in its other hypotheses. No scores are transferred between rows."""
    bridges = ((scope.get("chains") or {}).get("bridges") or {}).get("verified") or []
    added, supports = [], []
    known = {r.get("id") for r in readings if isinstance(r, dict)}
    for i, bridge in enumerate(bridges[:MAX_READINGS], 1):
        hid = f"J{i}"
        proof = _proof(bridge, cells, readings)
        if not proof or hid in known:
            continue
        added.append({"id": hid, "benign": False, "claim": bridge["claim"], "bridge": bridge,
                      "opened_by": "ordered events of this case", "stages": sorted({c["stage"] for c in proof if c.get("stage")})})
        supports.extend(dict(c, hypothesis=hid) for c in proof)
    return added, supports


def _proof(bridge, cells, readings):
    from agents import hypotheses
    malicious = {h["id"] for h in readings if isinstance(h, dict) and h.get("id") and not hypotheses._benign(h.get("benign"))
                 and not h.get("seeded") and not hypotheses.is_seed(h["id"])}
    valid = [c for c in cells if c.get("by") == "code" and c.get("weight_tier") in ("E2", "E3")
             and c.get("hypothesis") in malicious and c.get("cell") in (hypotheses.SURVIVED, hypotheses.CONSISTENT)
             and not c.get("history") and hypotheses.counts(c, False) and (c.get("cites") or {}).get("lines")]
    proof = []
    for eid in filter(None, (bridge.get("cause"), bridge.get("impact_event"))):
        matched = [c for c in valid if eid in (c.get("event_ids") or ())]
        if not matched:
            return []
        proof.append(max(matched, key=lambda c: c["weight"]))
    return proof
