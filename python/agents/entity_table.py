"""The case's entities as one numbered table, E1…En, that a plan names and code writes into a query.

A planner that writes an entity's value can write one the case never held: case #79's plan named
`host-123`, and both stores' zero about it read as the estate's silence. A planner that writes `{E2}`
cannot.

Which host a record is ABOUT is `source_systems.affected_asset`'s answer, and which value is the
estate's plumbing is `infrastructure.role_of`'s — the rules Kira's `_entities` pivots by. Here they
MARK an entry instead of dropping it: a sensor or an infrastructure value is listed with its role and
is never a query target, because an entity that silently vanishes reads like one the detection never
carried. Whether a host is a sensor is asked of the whole case, never of one record: a host any
on-host record names is where the activity ran, whatever else watched it.

Pure: the standard library and modules that import nothing of a service.
"""
from __future__ import annotations

import ipaddress
import json
import re

from _common import lake_schema
from _common.whole import whole_or_omit
from agents import account_scope, case_literals, host_key, infrastructure, source_systems
from agents.tools import deobfuscate

_FIELDS = (("fqdn", "host", "target"), ("src_ip", "ip", "actor"), ("dst_ip", "ip", "target"),
           ("user_name", "user", "actor"), ("dns_query", "domain", "target"),
           ("file_path", "file", "actor"),
           ("src_hostname", "host", "actor"), ("dst_hostname", "host", "target"),
           ("actor_user", "user", "actor"), ("target_user", "user", "target"),
           ("user_key", "user", "actor"),
           ("process_hash", "hash", "actor"), ("file_hash", "hash", "actor"),
           ("obs_ip", "ip", "target"), ("obs_hostname", "domain", "target"), ("obs_hash", "hash", "actor"))
COLUMNS = {"hostname": ("host",), **{f: (k,) for f, k, _r in _FIELDS if k != "file"},
           "dst_hostname": ("host", "domain")}
COLUMNS_DOC = (
    "An entity id written alone asks every column that holds its kind — "
    + "; ".join(f"{label}: " + ", ".join(c for c in lake_schema.EVENT_COLUMNS
                                         if kind in COLUMNS.get(c, ()))
                for kind, label in (("host", "a host"), ("user", "an account"),
                                    ("ip", "an address"), ("domain", "a domain"),
                                    ("hash", "a hash")))
    + ". A hash is `algo:value` (`sha256:…`) wherever it is held. `obs_ip`, `obs_hostname` and `obs_hash` "
      "hold every address, DNS name and hash an event MENTIONS, its command line and URLs included: a "
      "one space-joined string in the lake, where a value is one of its tokens "
      "(`has(splitByChar(' ', ifNull(obs_ip, '')), '…')`), never the whole column"
    + ". `actor_user` is the account that acted and `target_user` the one acted on (the account a "
      "logon is FOR); `user_name` keeps what each source always put there; no account carries its "
      "domain (`actor_domain`, `target_domain`). `user_key` is the person behind every spelling of the "
      "account, and `user_key_basis` how sure that link is — `name` is an INFERRED link that may join two "
      "people. `device_name` is the device that WROTE the log, never the entity's host.")
_FULL_NAMES = ("fqdn", "obs_hostname")
_SHORT_NAMES = ("hostname",)
_JOINED = ("obs_ip", "obs_hostname", "obs_hash")
_KEYED = {"host": "host", "user": "account"}
_URL_HOST = re.compile(r"https?://([A-Za-z0-9_.-]+)", re.I)
_HOSTNAME = deobfuscate._OBS_HOST
_NESTED = ("contributing_events", "campaign_member_alerts")
WORKLOAD = "workload"
SWARM = "swarm"
SWARM_COVER_CHECK = "cloud.swarm_got_through"


def _refused_mark(alert: dict) -> bool:
    return alert.get("refused") is True


def _tried_mark(alert: dict) -> bool:
    return alert.get("account_tried") is True


def _swarm_actor(m: dict, tried) -> str:
    """Who acted in one detection of a swarm: its account (`user_key`, else `user_name`), else its source address — the
    source first when the account is only the one its logon tried (`tried`): one sprayer's thirty guessed accounts are
    one actor. The account stays when no source names anyone."""
    acct = m.get("user_key") or m.get("user_name")
    first = (m.get("src_ip"), acct) if acct and tried(m) else (acct, m.get("src_ip"))
    return str(next((x for x in first if str(x or "").strip()), "") or "").strip().lower()


def swarm_of(case: dict, refused=_refused_mark, tried=_tried_mark) -> dict | None:
    """`{"rules", "actors"}` of a swarm — an incident of two or more actors every detection of which rested on refused
    actions alone (`refused`, the bridge's mark on each alert by default) — or None. An actor is `_swarm_actor`'s: a
    tried account (`tried`, the bridge's `account_tried` mark by default) is no actor. One actor's refused attempt
    followed by its success is not a swarm: it is one intrusion."""
    case = case if isinstance(case, dict) else {}
    seen = [x for x in [case] + [m for m in case.get("campaign_member_alerts") or [] if isinstance(m, dict)] if x]
    who = {_swarm_actor(m, tried) for m in seen} - {""}
    if len(who) < 2 or not all(refused(m) for m in seen):
        return None
    return {"rules": sorted({str(m.get("rule_id") or m.get("alert_type") or "") for m in seen} - {""}),
            "actors": sorted(who)}
_WORKLOAD_RESOURCES = ("pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs")
_K8S_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_NODE_KIND = {"host": "host", "sensor": "host", "user": "user", "ip": "ip"}
NOT_A_TARGET = ("sensor", "infra")
_OWN_VANTAGE = ("on-host", "origin")
_OWN_END = {"outbound": "src", "inbound": "dst"}
_SHORT_SUFFIX = ".short_name"
RENDER_LIMIT = 40
_RENDER_MAX = 120
_LINE_SEPARATORS = ("\x85", "\u2028", "\u2029")

_PLACEHOLDER = case_literals.PLACEHOLDER_ID
_ENGINES = {"ch": "ch", "sql": "ch"}
_BEFORE = set(" \t\r\n(,=<>[")
_AFTER = set(" \t\r\n),]=<>;")
_SQL_OPENS = ("WHERE", "AND", "OR", "NOT", "HAVING")
_SQL_CLOSES = ("AND", "OR", ")", "GROUP", "ORDER", "LIMIT", "HAVING", ";", "")
_SQL_TOKEN = re.compile(r"[A-Za-z_][\w$]*|\d+(?:\.\d+)?|!=|<>|<=|>=|==|\S")


def _full_name(value) -> bool:
    """Whether a host's or a domain's name has a domain part — the gateway's rule, which keeps such a
    name whole in `fqdn` and cuts it at its first dot in `hostname`."""
    v = str(value or "").strip()
    return "." in v and not case_literals.canonical_address(v)


def _hash_value(text) -> bool:
    """Whether `text` is a hash as the gateway writes one, `algo:value` (`deobfuscate`'s rule)."""
    algo, _, digest = str(text or "").strip().lower().partition(":")
    return (deobfuscate._HASH_ALGO.get(len(digest)) == algo
            and bool(deobfuscate._OBS_HASH.fullmatch(digest)))


def _values(v, joined: bool = False) -> list:
    if isinstance(v, (list, tuple)):
        return list(v)
    return v.split() if joined and isinstance(v, str) else [v]


def _text(value) -> str:
    """A field's value as an entry's text: "" for none, a structure, or what a mapper writes for nothing
    (`case_literals.NOT_A_VALUE`)."""
    v = "" if value is None or isinstance(value, (bool, dict, list)) else str(value).strip()
    return "" if v.lower() in case_literals.NOT_A_VALUE else v


def named(entry: dict) -> bool:
    """Whether the detection itself names the entry — the alert, its decoded command, a campaign
    member, or the own address of a host one of them names — rather than the case reaching it
    through an event or the topology."""
    src = str(entry.get("source") or "")
    return src.startswith(("alert", "decoded_command")) or (src.startswith("member[")
                                                            and ".event[" not in src)


def own_addresses(rec: dict) -> list:
    """`[(host, address, field)]` — each address `rec` states is its host's own, by the rule above
    `_OWN_VANTAGE`; `field` is the column it was read from."""
    host = str(rec.get("hostname") or "").strip() if isinstance(rec, dict) else ""
    vantage = str((source_systems._SYSTEMS.get(source_systems._own_vendor(rec)) or {}).get("vantage")
                  or "") if host else ""
    if not vantage.startswith(_OWN_VANTAGE) or host.lower() in case_literals.NOT_A_VALUE:
        return []
    way = str(rec.get("direction") or "").strip().lower()
    key = case_literals.keyed_form(host, "host")
    out = []
    for end in ("src", "dst"):
        v = rec.get(f"{end}_ip")
        addr = case_literals.canonical_address(v) if isinstance(v, str) else ""
        if not addr or addr in case_literals.NOT_A_VALUE or ipaddress.ip_address(addr).is_loopback \
                or ipaddress.ip_address(addr).is_link_local:
            continue
        said = case_literals.keyed_form(str(rec.get(f"{end}_hostname") or ""), "host")
        if _OWN_END.get(way) == end or (way == "internal" and key and said == key):
            out.append((host, addr, f"{end}_ip"))
    return out


def finding_records(record: dict) -> list:
    """The further entities a hunt finding names besides its subject — the travel pair's second
    address, the account acted on, the queried domain — as `[(where, entity)]`: each entity holds one
    value under the lake column whose kind it is, `where` names the finding's own column
    (`hunt_match.ip_b`). `hunt_engine.iris_writer` writes them; this table and the case's IOC and
    Asset tabs read them here, so all three hold the same ones."""
    return [(f"hunt_match.{e.get('column') or i}", e)
            for i, e in enumerate(record.get("hunt_entities") or []) if isinstance(e, dict)]


def workload_value(namespace, name) -> str:
    """`<namespace>/<name>`, "" when either is not a name the API server accepts."""
    ns, nm = (str(x or "").strip() for x in (namespace, name))
    return f"{ns}/{nm}" if _K8S_NAME.fullmatch(ns) and _K8S_NAME.fullmatch(nm) else ""


def workloads(rec: dict) -> list:
    """The workloads a record names, each once: a hunt row's `namespace` with its `workload` or `pod`, and each
    `<namespace>/<name>` of its `pods` or `workloads`; a Kubernetes audit record's object when it is a pod or makes pods
    (`objectRef`, or the `generateName` prefix a create names it by, which is its maker's name); a Falco verdict's
    pod (`k8s.ns.name`, `k8s.pod.name`); a pod log line's pod (`kubernetes.pod_name`, the line's `hostname`)."""
    out: list = []

    def put(namespace, name) -> None:
        v = workload_value(namespace, name)
        if v and v not in out:
            out.append(v)
    hm = rec.get("hunt_match") if isinstance(rec, dict) else None
    if isinstance(hm, dict):
        put(hm.get("namespace"), hm.get("workload") or hm.get("pod"))
        for p in [x for k in ("pods", "workloads") if isinstance(hm.get(k), list) for x in hm[k]]:
            put(*(str(p).split("/", 1) if "/" in str(p) else ("", "")))
    f = source_systems.runtime_fields(rec)
    put(f.get("k8s.ns.name"), f.get("k8s.pod.name"))
    for doc in source_systems.record_docs(rec):
        ref, body = doc.get("objectRef"), doc.get("requestObject")
        if isinstance(ref, dict) and ref.get("resource") in _WORKLOAD_RESOURCES:
            meta = body.get("metadata") if isinstance(body, dict) and isinstance(body.get("metadata"), dict) else {}
            put(ref.get("namespace"), ref.get("name") or meta.get("name") or str(meta.get("generateName") or "")
                .rstrip("-"))
        pod = doc.get("kubernetes")
        if isinstance(pod, dict):
            put(pod.get("pod_namespace"), pod.get("pod_name"))
    return out


def build(case: dict, topology: dict | None = None) -> list:
    """The table: `[{id, kind, value, role, source}]`, `E1`… in the order found — the alert, each
    campaign member, the contributing events (the alert's, then each member's), the further entities
    a hunt finding names (`finding_records`: the alert's, then each member's), then the topology.

    `kind` is host · ip · user · domain · file · hash · workload (`workloads`); `role` is actor · target · sensor ·
    infra; `source` is where the value was read (`alert.dst_ip`, `member[12].user_name`, `event[0].obs_ip`,
    `hunt_match.ip_b.src_ip`, `event[3].workload`, `topology.neighbour`, `topology.blind_spot`).

    What a mapper writes for a field it had nothing to put in (`case_literals.NOT_A_VALUE`) is no
    entry: the record carried no such entity. One entry per identity: the same value found again —
    another case of a name, another notation of an address — keeps its first entry, except that a
    sighting as a sensor or as infrastructure
    marks it so: a value that is never a query target somewhere is not one anywhere; and a name is one
    identity whether a host field or a domain column holds it, a host once a host field does; an account's
    spelling a record pairs with its person (`user_key`) is the person's entry, found where the spelling
    is, which lists every spelling so paired under `aliases` with the record's `user_key_basis`. A host is a
    sensor only when no on-host record of the case names it — `affected_asset`'s rule, asked over
    every record at once — and a host whose first DNS label is such a sensor's is that sensor. The
    topology adds the neighbours it reached from an entry the case asks about, never through a
    sensor or infrastructure (every host that talked to the resolver is not this case's
    neighbourhood), and marks what the inventory lists as a sensor; its seeds are the case's own
    fields, read above by the rules here, so they are not read again from it.

    Then a target host the case holds by its full DNS name is held by its first label too, by the rule
    above `_SHORT_SUFFIX`: the short name stands where the full name stands — listed after the rest if
    the table lacks it, with `source` the full name's own plus `.short_name` and `via` the field that
    held the full name, lifted the same way when the detection names the full name and the case
    reached the short one only through an event — and the full name's entry carries `short_name`, the
    id it is asked by on `hostname`, the column that never holds a full name.

    Last, each address a record states is a target host's own (`own_addresses`, and `host_key.addresses`:
    its `device_ip`, or the address `soc.assets` bound to it) stands where that host stands: listed after
    the rest if the table lacks it, with `source` the host's own plus `.own_address` and `via` the record
    field that stated it; an entry of it the case reached only through an event or the topology is lifted
    the same way when the detection names the host (`named`). What the case asks of the host it so asks
    of the address, and the host's entry lists it under `addresses`: a check asks the host by it too
    (`checks.render`), since a source that names the machine only by its address (an IIS line, `s-ip`)
    answers there.

    An account one machine holds (`account_scope`: the gateway's `user_key_basis` `local`, a built-in name or a
    numeric uid, and nothing written of it that says a domain's) carries `machine`,
    `{"names", "addresses", "uids", "hostless"}`: the machine each record gives it — its key's, else the host the
    record is about — with that host's own addresses the table holds, and, from a source that names no machine,
    the id that source gives it. `condition` asks it only on the rows so bound; with nothing to bind it to it is
    asked by its name and said to be unbound (such a source's), or listed and asked nowhere."""
    case = case if isinstance(case, dict) else {}
    tenant = str(case.get("tenant_id") or "")
    table: list = []
    index: dict = {}

    members = [(f"member[{m.get('cid') or i}]", m)
               for i, m in enumerate(case.get("campaign_member_alerts") or []) if isinstance(m, dict)]
    records = [("alert", case)] + members
    records += [(f"event[{i}]", ev) for i, ev in enumerate(case.get("contributing_events") or [])
                if isinstance(ev, dict)]
    for where, m in members:
        records += [(f"{where}.event[{i}]", ev) for i, ev in enumerate(m.get("contributing_events") or [])
                    if isinstance(ev, dict)]
    records += finding_records(case)
    records += [(f"{where}.{at}", e) for where, m in members for at, e in finding_records(m)]
    flat = [{k: v for k, v in rec.items() if k not in _NESTED} for _w, rec in records]
    any_on_host = bool(source_systems.affected_asset({"campaign_member_alerts": flat}).get("host"))
    spellings: dict = {}
    for rec in flat:
        asset = source_systems.affected_asset(rec)
        for name in (asset.get("host"), asset.get("sensor")):
            if name:
                spellings.setdefault(str(name).lower(), set()).add(str(name))
    on_host_memo: dict = {str(rec.get("hostname") or "").lower(): True for rec in flat if source_systems.own_log(rec)}
    persons: set = set()
    keyed: dict = {}
    for rec in flat:
        names, keys = ([t for t in map(_text, _values(rec.get(f))) if t] for f in ("user_name", "user_key"))
        if len(names) == 1 and len(keys) == 1 and names[0].lower() != keys[0].lower():
            got = keyed.setdefault(names[0].lower(), {}).setdefault(
                keys[0].lower(), {"value": names[0], "key": keys[0], "basis": ""})
            got["basis"] = got["basis"] or str(rec.get("user_key_basis") or "").strip().lower()
    as_keys = {k for by_key in keyed.values() for k in by_key}
    person_of = {n: next(iter(by_key.values())) for n, by_key in keyed.items()
                 if len(by_key) == 1 and n not in as_keys}

    def on_host(host: str) -> bool:
        """Whether an on-host record of the case names `host`, in any letter case."""
        key = host.lower()
        if key not in on_host_memo:
            on_host_memo[key] = any_on_host and any(
                source_systems.affected_asset({"hostname": name, "campaign_member_alerts": flat})
                .get("host") == name for name in spellings.get(key, set()) | {host})
        return on_host_memo[key]

    def add(kind: str, value, role: str, source: str, basis: str = "", scope: dict | None = None) -> None:
        v = _text(value)
        if not v:
            return
        pair = person_of.get(v.lower()) if kind == "user" else None
        if pair and scope is not None and not account_scope.same_machine(pair["key"], scope):
            pair = None
        if pair and not account_scope.key_host(pair["key"]):
            scope = None
        if pair:
            v, basis = pair["key"], basis or pair["basis"]
        addr = case_literals.canonical_address(v)
        if addr and kind in ("host", "ip", "domain"):
            kind = "ip"
        elif kind == "ip":
            return
        if role == "sensor" and on_host(v):
            role = "target"
        if infrastructure.role_of(addr or v, tenant):
            role = "infra"
        key = (kind, addr or (v if kind == "file" else v.lower()))
        other = ({"host": "domain", "domain": "host"}.get(kind), key[1])
        if other in index:
            if kind == "host":
                index[key] = index.pop(other)
                table[index[key]]["kind"] = "host"
            else:
                key = other
        at = index.get(key)
        if at is None:
            index[key] = len(table)
            table.append({"id": f"E{len(table) + 1}", "kind": kind, "value": v, "role": role,
                          "source": source, **({"basis": basis} if basis else {})})
        else:
            if role in NOT_A_TARGET and table[at]["role"] != "infra":
                table[at]["role"] = role
            if basis and not table[at].get("basis"):
                table[at]["basis"] = basis
        if scope is not None and kind == "user":
            account_scope.merge(table[index[key]].setdefault("machine", {}), scope)
        elif kind == "user":
            persons.add(index[key])

    def record(rec: dict, where: str) -> None:
        asset = source_systems.affected_asset(rec)
        own = str(rec.get("hostname") or "").strip()
        if asset.get("host"):
            add("host", asset["host"], "target",
                f"{where}.hostname" if asset["host"] == own else f"{where}.affected_asset")
        if asset.get("sensor"):
            add("host", asset["sensor"], "sensor", f"{where}.hostname")
        about = source_systems.affected_asset({k: v for k, v in rec.items() if k not in _NESTED}).get("host")
        for field, kind, role in _FIELDS:
            basis = str(rec.get("user_key_basis") or "").strip().lower() if field == "user_key" else ""
            for v in _values(rec.get(field), field in _JOINED):
                add(kind, v, role, f"{where}.{field}", basis,
                    account_scope.of_record(rec, field, v, about) if kind == "user" else None)
        for v in _values(rec.get("involved_users")):
            add("user", v, "actor", f"{where}.involved_users", "",
                account_scope.of_record(rec, "involved_users", v, about))
        for v in workloads(rec):
            add(WORKLOAD, v, "target", f"{where}.{WORKLOAD}")

    swarm = swarm_of(case)
    if swarm:
        add(SWARM, "accepted around the swarm of " + ", ".join(swarm["rules"]), "target", "alert.campaign_member_alerts")
    for where, rec in records:
        record(rec, where)
    for e in table:
        paired = [{"value": p["value"], "basis": p["basis"]} for p in person_of.values()
                  if e["kind"] == "user" and p["key"].lower() == e["value"].lower()]
        if paired:
            e["aliases"] = [{"value": e["value"]}, *paired]

    topo = topology if topology is not None else case.get("topology")
    nodes = [n for n in (topo.get("nodes") if isinstance(topo, dict) else None) or []
             if isinstance(n, dict) and str(n.get("id") or "").strip()]

    def hop_of(node: dict) -> int:
        try:
            return int(node.get("hop") or 0)
        except (TypeError, ValueError):
            return 0

    def entry_of(value) -> dict | None:
        key = _key(value)
        return next((e for e in table if key in {_key(x) for x in [e["value"], *(
            a["value"] for a in e.get("aliases") or ())]}), None)

    def opens(node: dict) -> bool:
        """Whether the graph is followed on from this node: never from a sensor or infrastructure,
        and from a seed only when its entry is one the case asks about."""
        if str(node.get("type") or "").lower() == "sensor" or infrastructure.role_of(
                case_literals.canonical_address(str(node["id"])) or str(node["id"]), tenant):
            return False
        if hop_of(node) == 0:
            e = entry_of(node["id"])
            return bool(e) and e["role"] not in NOT_A_TARGET
        return True

    by_id = {str(n["id"]): n for n in nodes}
    links: dict = {}
    for edge in (topo.get("edges") if isinstance(topo, dict) else None) or []:
        if isinstance(edge, dict):
            a, b = str(edge.get("src") or ""), str(edge.get("dst") or "")
            links.setdefault(a, set()).add(b)
            links.setdefault(b, set()).add(a)
    frontier = [i for i, n in by_id.items() if hop_of(n) == 0 and opens(n)]
    reached = set(frontier)
    while frontier:
        at = frontier.pop()
        for nxt in links.get(at, ()):
            if nxt in by_id and nxt not in reached:
                reached.add(nxt)
                if opens(by_id[nxt]):
                    frontier.append(nxt)

    for node in nodes:
        kind = _NODE_KIND.get(str(node.get("type") or "").lower())
        if not kind:
            continue
        hop, nid = hop_of(node), str(node["id"])
        if str(node.get("type")).lower() == "sensor" and (hop == 0 or nid in reached):
            add(kind, nid, "sensor", "topology.sensor")
        elif hop >= 1 and nid in reached:
            add(kind, nid, "target",
                "topology.blind_spot" if node.get("blind_spot") else "topology.neighbour",
                scope=account_scope.machine(nid) if kind == "user" else None)

    sensors = {case_literals.keyed_form(e["value"], "host") for e in table
               if e["kind"] == "host" and e["role"] == "sensor"}
    for e in table:
        if (e["kind"] == "host" and e["role"] not in NOT_A_TARGET
                and case_literals.keyed_form(e["value"], "host") in sensors and not on_host(e["value"])):
            e["role"] = "sensor"

    fulls: dict = {}
    for e in table:
        if e["kind"] == "host" and _full_name(e["value"]):
            fulls.setdefault(case_literals.keyed_form(e["value"], "host"), set()).add(e["value"].lower())
    for e in [x for x in table if x["kind"] == "host" and x["role"] not in NOT_A_TARGET]:
        short = case_literals.keyed_form(e["value"], "host")
        if not _full_name(e["value"]) or len(fulls.get(short, ())) != 1:
            continue
        mine = f"{e['source']}{_SHORT_SUFFIX}"
        at = index.get(("host", short))
        if at is None:
            add("host", str(e["value"]).strip().split(".", 1)[0], e["role"], mine)
            at = index.get(("host", short))
            if at is None:
                continue
            table[at]["via"] = e["source"]
        elif table[at]["role"] not in NOT_A_TARGET and named(e) and not named(table[at]):
            table[at].update(source=mine, via=e["source"])
        if table[at]["role"] not in NOT_A_TARGET:
            e["short_name"] = table[at]["id"]

    claims: dict = {}
    for where, rec in records:
        for host, addr, field in own_addresses(rec) + host_key.addresses(rec):
            claims.setdefault(addr, {}).setdefault(case_literals.keyed_form(host, "host"),
                                                   f"{where}.{field}")
    for addr, by in claims.items():
        hosts = [e for e in table if len(by) == 1 and e["kind"] == "host" and e["role"] not in NOT_A_TARGET
                 and case_literals.keyed_form(e["value"], "host") in by]
        if not hosts:
            continue
        host = hosts[0]
        mine, via = f"{host['source']}.own_address", by[case_literals.keyed_form(host["value"], "host")]
        at = index.get(("ip", addr))
        if at is None:
            add("ip", addr, host["role"], mine)
            at = index.get(("ip", addr))
            if at is None:
                continue
            table[at]["via"] = via
        elif table[at]["role"] not in NOT_A_TARGET and named(host) and not named(table[at]):
            table[at].update(source=mine, via=via)
        if table[at]["role"] not in NOT_A_TARGET:
            for h in hosts:
                h.setdefault("addresses", [])
                if table[at]["id"] not in h["addresses"]:
                    h["addresses"].append(table[at]["id"])
    _machine_addresses(table)
    for at in persons:
        if isinstance(table[at].get("machine"), dict):
            table[at]["machine"]["person"] = True
    _attach_aliases(table, tenant)
    return table


def _machine_addresses(table: list) -> None:
    """Give each account of one machine (`machine`) the own addresses the table holds for that machine — the
    `addresses` of its host entry that are query targets — so it is asked where the machine is named only by its
    address too."""
    by_id = {str(e.get("id")): e for e in table}
    own: dict = {}
    for h in table:
        if h.get("kind") == "host":
            own.setdefault(host_key.key_of(h.get("value")), []).extend(
                str(by_id[i]["value"]) for i in h.get("addresses") or ()
                if i in by_id and by_id[i].get("role") not in NOT_A_TARGET)
    for e in table:
        if isinstance(e.get("machine"), dict):
            e["machine"]["addresses"] = list(dict.fromkeys(a for n in e["machine"]["names"] for a in own.get(n, ())))


_NOT_AN_ACCOUNT = ("system", "local service", "network service", "anonymous logon")


def extend(table: list, kind: str, values, source: str, tenant: str = "", limit: int = 0) -> dict:
    """{added, held, left_out, not_asked}: the values a branch's fact found (`checks.dispatch`) as entries of
    `kind` appended to `table` by `build`'s rules — a placeholder is no entry, an address is an `ip` whatever it
    was found as, infrastructure is no target — `limit` at most, those the table held counted among them, the rest
    counted in `left_out`. A value the table already holds, by its identity or, a host, by its machine
    (`host_key`), is that entry (`held`: the ids). `not_asked`: what was found and is no entity to ask, with why.

    An account each machine has its own of (`account_scope.machine`: a built-in name, a numeric uid) that the
    table does not hold is `not_asked`: a fact names the value and not the machine whose row held it, and asked by
    its name alone it is every machine's account. The gateway's key of one (`<host>\\<name>`) is added as written."""
    out: dict = {"added": [], "held": [], "left_out": 0, "not_asked": []}
    index = {(e["kind"], _key(a["value"])): e for e in table if e.get("id") for a in e.get("aliases") or ()}
    index.update({(e["kind"], _key(e["value"])): e for e in table if e.get("id")})
    machines = {host_key.key_of(e["value"]): e for e in table if e.get("kind") == "host" and host_key.key_of(e["value"])}
    for value in values or ():
        v = _text(value)
        if not v:
            continue
        addr = case_literals.canonical_address(v)
        k = "ip" if addr and kind in ("host", "ip") else kind
        if k == "ip" and not addr:
            out["not_asked"].append(f"`{v}`: not an address")
            continue
        if k == WORKLOAD and not workload_value(*(v.split("/", 1) if "/" in v else ("", ""))):
            out["not_asked"].append(f"`{v}`: not a workload, `<namespace>/<name>`")
            continue
        bare = v.rsplit("\\", 1)[-1].lower()
        if k == "user" and (bare.endswith("$") or bare in _NOT_AN_ACCOUNT):
            out["not_asked"].append(f"`{v}`: a machine account or the system's own")
            continue
        if infrastructure.role_of(addr or v, tenant):
            out["not_asked"].append(f"`{v}`: infrastructure, not a query target")
            continue
        have = index.get((k, addr or v.lower())) or (machines.get(host_key.key_of(v)) if k == "host" else None)
        if have is not None:
            if have.get("role") in NOT_A_TARGET:
                out["not_asked"].append(f"`{v}`: a {have['role']}, not a query target")
            elif have["id"] not in out["held"]:
                out["held"].append(have["id"])
            continue
        if k == "user" and account_scope.machine(v) is not None:
            out["not_asked"].append(f"`{v}`: an account each machine has its own of, found without its machine — "
                                    f"asked by its name alone it would read every machine's")
            continue
        if len(out["added"]) + len(out["held"]) >= limit:
            out["left_out"] += 1
            continue
        e = {"id": f"E{len(table) + 1}", "kind": k, "value": v, "role": "target", "source": source}
        table.append(e)
        out["added"].append(e)
        index[(k, addr or v.lower())] = e
        if k == "host" and host_key.key_of(v):
            machines[host_key.key_of(v)] = e
    _attach_aliases(out["added"], tenant)
    return out


def _account_parts(value: str) -> tuple:
    """(prefix, name, suffix) of an account as written: `CORP\\longnh` → (`CORP\\`, `longnh`, ``),
    `longnh@lab` → (``, `longnh`, `@lab`), `longnh` → (``, `longnh`, ``)."""
    if "\\" in value:
        head, name = value.rsplit("\\", 1)
        return head + "\\", name, ""
    if "@" in value:
        name, dom = value.split("@", 1)
        return "", name, "@" + dom
    return "", value, ""


def _attach_aliases(table: list, tenant: str) -> None:
    """Give each account entry every account its person held (KE `identities`), each with the
    dates that bound it: asked alone, `longnh` after it was reissued as `longnh1` reads the reissue as silence.
    An alias is written in the spelling it extends — the entry's own and each its records pair with it (`build`),
    whose basis it keeps (`longnh@lab` → `longnh1@lab`). A revoked account keeps no
    upper bound — its use after the revocation is the evidence; an end date bounds a name only when the
    declarations give that name to another person later, which is what the bound tells apart."""
    from agents import known_env
    people = known_env.identity_declarations(tenant).get("identities") or [] if tenant else []
    if not people or not table:
        return
    owners: dict = {}
    for person in people:
        for a in person.get("accounts") or ():
            owners.setdefault(str(a["name"]).lower(), set()).add(str(person.get("person")))
    for e in table:
        if e.get("kind") != "user":
            continue
        got: dict = {}
        for own in e.get("aliases") or ({"value": e.get("value")},):
            prefix, name, suffix = _account_parts(str(own.get("value") or ""))
            person = next((p for p in people if any(isinstance(a, dict) and str(a["name"]).lower() == name.lower()
                                                     for a in p.get("accounts") or ())), None)
            if person is None:
                got.setdefault(str(own.get("value") or "").lower(), own)
                continue
            e.setdefault("person", str(person.get("person")))
            for a in (x for x in person.get("accounts") or () if isinstance(x, dict)):
                spelling = f"{prefix}{a['name']}{suffix}"
                got.setdefault(spelling.lower(), {
                    "value": spelling, "valid_from": a.get("valid_from"),
                    "valid_to": (a.get("valid_to") if a.get("state", "active") != "revoked"
                                 and len(owners.get(str(a['name']).lower(), ())) > 1 else None),
                    **({"basis": own["basis"]} if "basis" in own else {})})
        if e.get("person"):
            e["aliases"] = list(got.values())


def render(table: list, limit: int = RENDER_LIMIT) -> str:
    """The table as a prompt shows it: one line per entry, the value JSON-quoted so a space, a quote
    or a line break inside it cannot run into the next word or line, and at most `limit` lines —
    with how many more there are, so a cut is never silent.

        E1 host "lab-host-02" target (alert)
        E3 user "adm.x@lab" actor, person (user_key_basis upn), also "adm.x" (user_key_basis upn) (alert)
        E4 ip "8.8.8.8" infra, not a query target (alert)
        E9 host "lab-host-41" target (topology, blind spot)

    One machine's account (`machine`) says how its name is asked, or that it is asked nowhere (`_scope_said`)."""
    def quote(value) -> str:
        quoted = json.dumps(whole_or_omit(str(value or ""), _RENDER_MAX, "the alert and its events"),
                            ensure_ascii=False)
        for sep in _LINE_SEPARATORS:
            quoted = quoted.replace(sep, f"\\u{ord(sep):04x}")
        return quoted

    lines = []
    for e in (table or [])[:max(limit, 0)]:
        role = e.get("role") or ""
        tag = f"{role}, not a query target" if role in NOT_A_TARGET else role
        basis = e.get("basis")
        if basis:
            tag += (", person by INFERENCE (user_key_basis name — may join two people)" if basis == "name"
                    else f", person (user_key_basis {basis})")
        tag += "".join(f", also {quote(a['value'])}" + (f" (user_key_basis {a['basis']})" if a["basis"] else "")
                       for a in e.get("aliases") or () if "basis" in a)
        tag += _scope_said(e, quote)
        src = str(e.get("source") or "")
        origin = re.split(r"[.\[]", src, 1)[0] + (", blind spot" if src.endswith("blind_spot") else "")
        lines.append(f"{e.get('id')} {e.get('kind')} {quote(e.get('value'))} {tag} ({origin})")
    rest = len(table or []) - len(lines)
    if rest > 0:
        lines.append(f"… and {rest} more not listed ({table[len(lines)]['id']}–{table[-1]['id']})")
    return "\n".join(lines)



def listing(table: list) -> list:
    """The entity table as every prompt lists it — the plan's, the re-ask's and the revision's: one `render` line per
    entry, at most `RENDER_LIMIT`, and the rest counted by id.

    Past the limit the entries listed are chosen, not the first found: the alert's own; then what the
    plan is told to leave alone or to name by its role — the sensors, the infrastructure, the blind
    spots; then each campaign member's own; then the topology's neighbours; the events' last. The
    chosen lines keep the table's id order, and the table keeps its own: `substitute` names the ids it
    holds from it, and every consumer reads it by id."""
    rows = [e for e in table or [] if isinstance(e, dict)]
    if len(rows) <= RENDER_LIMIT:
        return [ln for ln in render(rows).split("\n") if ln]

    def band(e: dict) -> int:
        src = str(e.get("source") or "")
        if src.startswith(("alert", "decoded_command")):
            return 0
        if e.get("role") in NOT_A_TARGET or src == "topology.blind_spot":
            return 1
        if src.startswith(("member[", "group[")) and ".event[" not in src:
            return 2
        return 3 if src.startswith("topology") else 4
    order = sorted(range(len(rows)), key=lambda i: band(rows[i]))
    lines = [ln for ln in render([rows[i] for i in sorted(order[:RENDER_LIMIT])]).split("\n") if ln]
    left = sorted(order[RENDER_LIMIT:])
    spans, start = [], left[0]
    for at, nxt in zip(left, left[1:] + [None]):
        if nxt != at + 1:
            spans.append(str(rows[start].get("id")) + ("" if at == start else f"–{rows[at].get('id')}"))
            start = nxt
    return lines + [f"… and {len(left)} more not listed ({', '.join(spans)})"]


def for_plan(alert: dict, topology: dict | None = None, decoded: dict | None = None) -> list:
    """The table a plan lists (`kira_agent.orchestrate`, and a link group's room, `iris_enrich.group_room`): `build`
    over the alert, its events and the topology, with each indicator a de-obfuscated command names (`decoded`,
    `deobfuscate.decode_from_alert`) under the observable column the decoder typed it by, as `decoded_command`: the
    alert's own, hidden by the encoding, so a task after it is not refused as invented."""
    iocs = (decoded.get("iocs") if isinstance(decoded, dict) else None) or {}
    seen, hidden = {}, set()
    for col in ("obs_ip", "obs_hostname", "obs_hash"):
        own = alert.get(col)
        own = list(own) if isinstance(own, (list, tuple)) else str(own or "").split()
        held = {str(v).strip().lower() for v in own}
        new = [str(v).strip() for v in (iocs.get(col) if isinstance(iocs, dict) else None) or []
               if str(v).strip() and str(v).strip().lower() not in held]
        if new:
            seen[col] = own + new
            hidden |= {(f"alert.{col}", v.lower()) for v in new}
    table = build(dict(alert, **seen), topology)
    for e in table:
        if (e.get("source"), str(e.get("value")).strip().lower()) in hidden:
            e["source"] = "decoded_command"
    return table

def sql_literal(value) -> str:
    """A value as a lake string literal: a backslash doubled, a quote doubled the SQL way. Never
    `\\'` — the lake tool reads that as a backslash closing the literal whenever that is what
    terminates the statement, and the value would end there."""
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def _span(s: str, i: int):
    """`(end, what)` of a quoted string, a quoted name or a comment opening at `i`, or None. `what`
    is `quote` for the lake's string quote — the one a placeholder may stand alone in."""
    c, n = s[i], len(s)

    def to(close: str, j: int, doubled: bool = False) -> int:
        while j < n:
            if s[j] == "\\":
                j += 2
            elif s[j] == close:
                if doubled and s[j + 1:j + 2] == close:
                    j += 2
                    continue
                return j + 1
            else:
                j += 1
        return -1
    if c == "'":
        return to("'", i + 1, doubled=True), "quote"
    if c in '"`':
        return to(c, i + 1, doubled=True), "quoted name"
    if s.startswith("--", i):
        end = s.find("\n", i)
        return (n if end < 0 else end), "comment"
    if s.startswith("/*", i):
        end = s.find("*/", i + 2)
        return (-1 if end < 0 else end + 2), "comment"
    return None


def _tokens(s: str) -> list:
    """`(offset, token)` of each token of `s` but a comment: `{E#}` for a placeholder, its opening
    character for a quoted value or a quoted name, a SQL word or number upper-cased, and any other
    character as itself."""
    out, i, n = [], 0, len(s)
    while i < n:
        if s[i].isspace():
            i += 1
            continue
        m = _PLACEHOLDER.match(s, i)
        if m:
            out.append((i, "{E#}"))
            i = m.end()
            continue
        span = _span(s, i)
        if span:
            if span[1] != "comment":
                out.append((i, s[i]))
            i = n if span[0] < 0 else span[0]
            continue
        m = _SQL_TOKEN.match(s, i)
        out.append((i, m.group(0).upper()))
        i = m.end()
    return out


def _alone_at(s: str) -> set:
    """The offset of each placeholder in `s` standing alone as a whole condition: one between the
    words that join conditions — after WHERE, AND, OR, NOT, HAVING or a bracket opened where a
    condition starts, and before AND, OR, a closing bracket or the next clause — never the AND of
    `BETWEEN a AND b`, nor `IS NOT`."""
    toks = _tokens(s)
    found, groups, prev, between = set(), [], "", False
    for k, (at, tok) in enumerate(toks):
        nxt = toks[k + 1][1] if k + 1 < len(toks) else ""
        opens = prev in _SQL_OPENS or (prev == "(" and bool(groups) and groups[-1])
        if tok == "{E#}" and opens and nxt in _SQL_CLOSES:
            found.add(at)
        elif tok == "(":
            groups.append(opens)
        elif tok == ")" and groups:
            groups.pop()
        if tok == "BETWEEN":
            between = True
        elif tok == "AND" and between:
            between, tok = False, "BETWEEN AND"
        elif tok == "NOT" and prev == "IS":
            tok = "IS NOT"
        prev = tok
    return found


def _ids(table: list) -> str:
    ids = [str(e.get("id")) for e in table or [] if isinstance(e, dict)]
    return f"the table holds {ids[0]}–{ids[-1]}" if ids else "the table is empty"


def holding(e: dict) -> list:
    """The columns that hold entry `e`'s value, in the lake's declaration order: each of `COLUMNS`
    that `_holds` it, and the column the table read it from when the lake has that column and
    `COLUMNS` does not list it — a file's `file_path`."""
    read_from = str(e.get("source") or "").rsplit(".", 1)[-1]
    return [c for c in lake_schema.EVENT_COLUMNS
            if (_holds(e, [c]) if c in COLUMNS else c == read_from)]


def asked_on(kind: str, value, field: str = "") -> list:
    """The columns a `kind` value read from `field` is asked on — `holding`, less the joined ones:
    where a neighbourhood looks for a host or an account."""
    return [c for c in holding({"kind": kind, "value": value, "source": field}) if c not in _JOINED]


def condition(e: dict, statement: str, engine: str) -> str:
    """What a placeholder standing alone as a whole condition of `statement` is written as: entry
    `e` asked of every column that holds it (`holding`) — over one other table alone, of that table's own —
    by `entity_scope.predicate`, the writer of every entity clause the neighbourhoods carry too; an account
    by `entity_scope.account_predicate`, which asks one machine's account (`machine`) only on that machine's
    rows. "" when no such column holds it, or it is one machine's account and no machine is known for it."""
    from agents import entity_scope
    s = str(statement or "")
    tables = [t for t in case_literals.LAKE_COLUMNS if t in s]
    own = (case_literals.LAKE_COLUMNS[tables[0]] if len(tables) == 1 and tables[0] != "{events}"
           else None)
    cols = [c for c in holding(e) if own is None or c in own]
    scope = e.get("machine") if e.get("kind") == "user" else None
    aliases = e.get("aliases")
    if not aliases:
        return entity_scope.account_predicate(cols, e.get("value"), scope, own)
    timed = own is None
    parts = []
    for a in aliases:
        clause = entity_scope.account_predicate(cols, a["value"], scope, own)
        window = _alias_window(a) if timed and clause else ""
        if clause:
            parts.append(f"({clause} AND {window})" if window else clause)
    return parts[0] if len(parts) == 1 else ("(" + " OR ".join(parts) + ")" if parts else "")


def _alias_window(alias: dict) -> str:
    """The dates an alias holds as the lake's time clause — "" when it has none."""
    lo, hi = alias.get("valid_from"), alias.get("valid_to")
    if lo is None and hi is None:
        return ""
    return " AND ".join(([f"time >= '{lo} 00:00:00'"] if lo else []) + ([f"time < '{hi} 00:00:00'"] if hi else []))


def _scope_said(e: dict, quote) -> str:
    """How the listing says an account of one machine (`machine`) is asked (`condition`): on which machine or by
    which id, that its answer is not bound to one account, or that it is not asked at all."""
    scope = e.get("machine") if isinstance(e.get("machine"), dict) else None
    if scope is None:
        return ""
    on = ", ".join(quote(n) for n in [*scope["names"], *scope["addresses"]])
    ids = ", ".join(quote(u) for u in scope.get("uids") or ())
    if account_scope.unbound(scope):
        return (", an account of a source that names no machine, with no id for it: its name is asked on the rows "
                "that name no machine, NOT BOUND to one account — a row is this one's only if the row says so")
    if not on and not ids:
        return ", one machine's account and no machine is named for it: NOT ASKED, its scope is UNKNOWN"
    whose = "an account of a source that names no machine" if scope.get("hostless") else "one machine's account"
    return f", {whose}: its name is asked " + " or ".join(
        x for x in (f"on {on}" if on else "", f"with its id {ids} (`actor_uid`)" if ids else "") if x) + " only"


def machine_fault(e: dict, text, alone: bool) -> str:
    """Why `text`, a spelling of entry `e`, may not be written into a statement — "" when it may. One machine's
    account (`machine`) is asked by its name only together with what binds it, which code does for an id standing
    `alone` as a condition (`condition`): written as a value on a column, its name is every machine's account of
    that name; and with nothing to bind it to, unless its source names no machine (`account_scope.unbound`), it
    is asked nowhere. A spelling written with its machine (the gateway's key of it) is written anywhere."""
    scope = e.get("machine") if e.get("kind") == "user" else None
    if not isinstance(scope, dict) or account_scope.names_machine(text, scope):
        return ""
    ref = "{" + str(e.get("id")) + "}"
    if not account_scope.known(scope) and not account_scope.unbound(scope):
        return (f"is an account each machine has its own of (`{e.get('value')}`), and the case names no machine "
                f"for it: by its name alone it would read every machine's, so its scope is UNKNOWN and it is not "
                f"asked — ask the host it was seen on")
    if alone:
        return ""
    on = ", ".join([*(scope.get("names") or ()), *(scope.get("addresses") or ()), *(scope.get("uids") or ())])
    whose = "an account of a source that names no machine" if scope.get("hostless") else "one machine's account"
    return (f"is {whose}, and its name alone is every machine's account of that name — write {ref} "
            f"alone as a condition (`{ref} AND …`): code asks it together with what binds it "
            f"({on or 'the rows that name no machine'})")


def is_target(e: dict) -> bool:
    """Whether entry `e` is asked at all: no sensor and no infrastructure (`NOT_A_TARGET`), and not one machine's
    account the case names no machine for (`machine_fault`) — that one the listing shows as not asked (`render`),
    and no check, lookback or plan asks it."""
    return e.get("role") not in NOT_A_TARGET and not machine_fault(e, e.get("value"), True)


def outside_directories(e: dict) -> str:
    """Why account `e` is in no directory (`account_scope.outside_directories`), "" when one may hold it."""
    return account_scope.outside_directories(e.get("value"), e.get("basis"), e.get("machine")) if e.get("kind") == "user" else ""


def substitute(statement: str, table: list, engine: str) -> str:
    """`statement` with every `{E#}` replaced by that entry's value, written as a lake string literal
    (`sql_literal`) — or, standing alone as a whole condition (`WHERE {E3} AND …`, `NOT {E4}`), as the
    condition that asks for the entry on every column that holds it (`condition`).

    A placeholder is a whole value. Bare (`hostname = {E1}`, `user_name IN ({E2}, {E3})`) or alone in
    quotes (`'{E1}'`) it is written as the literal; anywhere else — inside a longer quoted string, a
    comment, a quoted name, glued to a word (`'%'||{E1}`) — the value would be written into a token it
    cannot be escaped for, so that raises, as an id the table does not hold does, and one standing
    alone that no column of the statement's table holds, and one machine's account written as a value
    or with no machine known for it (`machine_fault`). ValueError, its message naming the fault in
    words a planner can act on.

    `engine` names the lake ("ch"/"sql"): a statement that is not a lake statement
    (`case_literals.engine_of`) raises, as a Lucene query does — it is never translated; and so does
    a value holding a lake table placeholder, which the lake tool would expand inside the literal.

    A sensor or infrastructure entry is written like any other: setting one aside (`NOT {E4}`) is a
    legitimate clause. Whether the result ASKS about one is `asks_about`."""
    if not _ENGINES.get(str(engine or "").strip().lower()):
        raise ValueError(f"unknown engine {engine!r}: the lake's SQL ('ch') is the one store")
    s = str(statement or "")
    if case_literals.engine_of(s) != "ch":
        raise ValueError(case_literals.NOT_LAKE + ": a lake statement leads with SELECT/WITH or reads "
                         "a lake table")
    by_id = {str(e.get("id") or "").upper(): e for e in table or [] if isinstance(e, dict)}
    standing = _alone_at(s)

    def literal(m, whole: bool = False) -> str:
        e = by_id.get(f"E{int(m.group(1))}")
        if e is None:
            raise ValueError(f"{m.group(0)} is not an entity id — {_ids(table)}")
        value = str(e.get("value"))
        if any(t in value for t in case_literals._LAKE_TABLES):
            raise ValueError(f"{m.group(0)}'s value holds a lake table placeholder, which the stores "
                             f"would read as a table, not as the value — it cannot be written into "
                             f"a statement")
        unscoped = machine_fault(e, value, whole)
        if unscoped:
            raise ValueError(f"{m.group(0)} {unscoped}")
        if not whole:
            return sql_literal(value)
        asked = condition(e, s, "ch")
        if not asked:
            raise ValueError(f"{m.group(0)} stands alone as a condition, and no column of the table "
                             f"this statement reads holds it ({e.get('kind')})"
                             + (" — ask {events}" if "{processes}" in s else ""))
        return asked

    out, i, n = [], 0, len(s)
    while i < n:
        span = _span(s, i)
        if span:
            end, what = span
            body = s[i:] if end < 0 else s[i:end]
            alone = _PLACEHOLDER.fullmatch(body[1:-1].strip()) if what == "quote" and end > 0 else None
            if alone:
                out.append(literal(alone))
            elif _PLACEHOLDER.search(body):
                ph = _PLACEHOLDER.search(body).group(0)
                raise ValueError(f"{ph} is inside a "
                                 f"{'longer quoted value' if what == 'quote' else what}: a "
                                 f"placeholder is a whole value — write {ph} alone, as the whole "
                                 f"value")
            else:
                out.append(body)
            i = n if end < 0 else end
            continue
        m = _PLACEHOLDER.match(s, i)
        if m:
            before = s[i - 1] if i else " "
            after = s[m.end()] if m.end() < n else " "
            if before not in _BEFORE or after not in _AFTER:
                cure = (" Write the id alone as a condition (`{E2} AND …`); code asks every column "
                        "that holds it" if before in "=<>!" else "")
                raise ValueError(f"{m.group(0)} is joined to {s[max(i - 1, 0):m.end() + 1]!r}: a "
                                 f"placeholder is a whole value — no wildcard, word or quote may "
                                 f"touch it.{cure}")
            out.append(literal(m, i in standing))
            i = m.end()
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def placeholders(statement: str) -> list:
    """The entity ids `statement` names, `E1`…, each once in the order written."""
    return list(dict.fromkeys(f"E{int(m.group(1))}" for m in _PLACEHOLDER.finditer(statement or "")))


def alone_ids(statement: str, engine: str = "") -> list:
    """The entity ids `statement` writes standing alone as a whole condition, each once in the order
    written, read as the lake's SQL; `engine` as for `judge`."""
    s = str(statement or "")
    return list(dict.fromkeys(f"E{int(_PLACEHOLDER.match(s, at).group(1))}"
                              for at in sorted(_alone_at(s))))


FAULTS = ("invented", "other-spelling", "wrong-column", "joined-column", "pattern",
          "unknown-placeholder", "bare-id", "not-a-target", "unwritable", "unreadable")


def _mentions(value: str, runs=()) -> list:
    """The entities a value names wherever it stands, as `(text, kind)`, each once: every address
    written in it, and every URL's host the gateway would type a DNS name (`_HOSTNAME`) — in a
    pattern, in its fixed text too, where its escapes are read (`http\\://…`, `10\\.9\\.9\\.9`)."""
    out: list = []
    for text in (value, *runs):
        out += [(a, "ip") for a in case_literals.addresses(text)]
        out += [(h, "domain") for h in _URL_HOST.findall(text) if _HOSTNAME.match(h.lower())]
    return list(dict.fromkeys(out))


def _fits(runs, start: bool, end: bool, value: str) -> bool:
    """Whether a pattern's fixed text can match `value`, any letter case: each run found in order,
    the first opening the value when `start`, the last closing it when `end`. A leftmost walk with
    `str.find`, so its time is linear in the value whatever the runs."""
    v, rs = value.lower(), [r.lower() for r in runs]
    if not rs:
        return True
    lo, hi = 0, len(v)
    if start:
        if not v.startswith(rs[0]):
            return False
        lo, rs = len(rs[0]), rs[1:]
        if end and not rs:
            return lo == len(v)
    if end and rs:
        if not v.endswith(rs[-1]) or len(v) - len(rs[-1]) < lo:
            return False
        hi, rs = len(v) - len(rs[-1]), rs[:-1]
    for r in rs:
        at = v.find(r, lo, hi)
        if at < 0:
            return False
        lo = at + len(r)
    return True


def _key(value: str) -> str:
    """An entry's identity: an address in canonical form, a name in lower case."""
    v = str(value).strip()
    return case_literals.canonical_address(v) or v.lower()


def _holds(e: dict, cols) -> bool:
    """Whether one of `cols` holds the entry's value: the column the table read it from, or one that
    holds values of its kind (`COLUMNS`). A host's or a domain's full DNS name (`_full_name`) is held
    by every column that holds domains as well; `fqdn` and `obs_hostname` hold only such a name, and
    `hostname` never one, wherever the table read it — the store keeps the first label there, so
    `hostname = {E#}` for a full name is a zero on a host the case holds."""
    read_from = str(e.get("source") or "").rsplit(".", 1)[-1]
    kind = e.get("kind")
    full = kind in ("host", "domain") and _full_name(e.get("value"))

    def holds(col: str) -> bool:
        if col in _SHORT_NAMES and full:
            return False
        if col == read_from:
            return True
        kinds = COLUMNS.get(col, ())
        return full if col in _FULL_NAMES else kind in kinds or (full and "domain" in kinds)

    return any(holds(col) for col in cols)


def _host_shaped(text: str) -> bool:
    labels = text.split(".")
    return all(lb and lb[0] != "-" and lb[-1] != "-" and all(ch.isalnum() or ch in "-_" for ch in lb)
               for lb in labels)


def _account_shaped(text: str) -> bool:
    name = text.rsplit("\\", 1)[-1].split("@", 1)[0]
    return (bool(name) and not any(ch.isspace() for ch in text) and name[0].isalnum()
            and (name[-1].isalnum() or name[-1] == "$"))


def _whole(text: str, kinds) -> bool:
    """Whether `text` is shaped like a whole identity of one of `kinds` — what a pattern's fixed text
    must be to name an entity rather than a piece of one: `host-123` can be a host, `web-` and `.corp`
    cannot, and `evil-cdn` is no domain by the gateway's rule (`_HOSTNAME`)."""
    for k in kinds:
        if ((k == "ip" and case_literals.canonical_address(text))
                or (k == "domain" and _HOSTNAME.match(text.lower()))
                or (k == "hash" and _hash_value(text))
                or (k == "host" and _host_shaped(text)) or (k == "user" and _account_shaped(text))):
            return True
    return False


class _Entries:
    """The table as the spellings that name each entry: its value exactly as held; its identity — an
    address in any notation, a name in any letter case, with no padding — and, for a host or an
    account kind, the platform's keyed form of it (a host's first DNS label, an account without its
    domain), as `case_literals.off_case_literals` holds a case's own entities."""

    def __init__(self, table: list):
        self.entries = [e for e in table or []
                        if isinstance(e, dict) and str(e.get("value") or "").strip()]
        self.by_id = {str(e.get("id") or "").upper(): e for e in self.entries}
        self.by_value: dict = {}
        self.by_form: dict = {"host": {}, "account": {}}
        for e in self.entries:
            v = str(e["value"]).strip()
            self.by_value.setdefault(_key(v), []).append(e)
            k = _KEYED.get(e.get("kind"))
            form = case_literals.keyed_form(v, k) if k else ""
            if form:
                self.by_form[k].setdefault(form, []).append(e)

    def named(self, text: str, kinds=()) -> list:
        """Every entry `text` names, first found first: by its identity, or — when none has it — for
        a host or an account kind among `kinds`, by the keyed form."""
        got = list(self.by_value.get(_key(text), ()))
        for k in dict.fromkeys(_KEYED[x] for x in kinds if x in _KEYED):
            form = case_literals.keyed_form(text, k) if not got else ""
            got += [e for e in self.by_form[k].get(form, ()) if all(e is not x for x in got)]
        return got

    def entry(self, text: str, kinds=()):
        """The first entry `text` names, or None."""
        got = self.named(text, kinds)
        return got[0] if got else None

    def find(self, text: str, cols, kinds) -> tuple:
        """`(entry, exact)` for a whole value written on `cols`: the entry it names — one those
        columns hold before one they do not, one written exactly as held before another spelling —
        and whether it is written exactly as held. `(None, False)` when it names none."""
        got = sorted(self.named(text, kinds),
                     key=lambda e: (not _holds(e, cols), str(e["value"]) != text))
        return (got[0], str(got[0]["value"]) == text) if got else (None, False)

    def admits(self, c) -> bool:
        """Whether a pattern can match an entry's value."""
        return any(_fits(c.runs, c.start, c.end, str(e["value"])) for e in self.entries)


def _example(table: list, cols=()) -> str:
    """An id to show beside a refusal — of an entry one of `cols` holds (any entry when no column is
    named), never a sensor's or the infrastructure's: a small model writes the example it is shown.
    "" when the table holds none."""
    pick = next((e for e in table or [] if isinstance(e, dict) and e.get("id")
                 and e.get("role") not in NOT_A_TARGET and (not cols or _holds(e, cols))), None)
    return "{" + str(pick["id"]) + "}" if pick else ""


def _pattern_names(c, held: _Entries, kinds) -> tuple:
    """`(invented, meant)` of a refused selector pattern: what it spells that no entry holds, and the
    entry it spells when one does. A one-address block spells its address, a placeholder its entry,
    and a pattern with one piece of fixed text that text — an entry by any spelling of it, and
    otherwise a value no entry holds only when the text is shaped like a whole identity of the
    column's kind (`host-123` of `host-123*`) and the pattern cannot match an entry. A fragment
    (`web-` of `web-*`, `.corp`), a pattern in several pieces, a range and a wider block spell none."""
    if c.how == "range":
        return [], None
    if c.how == "cidr":
        one = case_literals.one_address(c.value)
        e = held.entry(one, ("ip",)) if one else None
        return ([one] if one and e is None else []), e
    m = _PLACEHOLDER.fullmatch(c.value.strip())
    if m:
        return [], held.by_id.get(f"E{int(m.group(1))}")
    if len(c.runs) != 1 or _PLACEHOLDER.search(c.runs[0]):
        return [], None
    run = c.runs[0]
    e = held.entry(run, kinds)
    if e is not None or not _whole(run, kinds) or held.admits(c):
        return [], e
    return [run], None


def judge(statement: str, table: list, engine: str = "") -> dict:
    """Each value is read by `case_literals.constraints`, the reader TORA and VERA judge a statement
    by. An id standing alone as a whole condition (`WHERE {E3} AND …`) asks about its entry on
    every column that holds it (`condition`), so no column of it can be wrong. On a column that
    names an entity (`COLUMNS`, or a field pattern such as `*` that reaches one):
    - a value asked for is an id (`{E2}`) or a whole value exactly as an entry holds it. Another
      spelling of an entry — its FQDN for its short name, its account with a domain, another letter
      case, padding, another notation of an address — is refused, naming the id it meant: code writes
      the spelling the stores hold; so is the name of one machine's account (`machine_fault`), which
      only its id alone asks, together with its machine. A value no entry holds is `invented`. An entry is asked only of a
      column that holds it (`_holds`): a short name is never in `fqdn`, a host never in `src_ip`. On
      the lake a column that joins several values (`obs_ip`, `obs_hostname`, `obs_hash`) is asked for
      one of its tokens (`has(splitByChar(' ', ifNull(obs_ip, '')), {E2})`), never with equality.
      Each refusal of the column points at the id alone.
    - a pattern or a network block — a wildcard, a regex, a fuzzy term, a range, a CIDR block, LIKE,
      a search function, a function of the column — is refused as a selector, whether or not it
      could match an entry: it pins no subject a zero can be judged by. It is allowed only as an
      exclusion. Only a pattern that matches every value (`LIKE '%'`, `.*`) asks nothing but
      that a value exists; one built of classes or one-character wildcards chooses by shape. A refusal
      names the entry the pattern spells when it spells one.
    - an exclusion claims nothing: what it sets aside is never invented.
    Anywhere else an address or a URL's host is an entity, so one no entry holds is `invented`; a bare
    word is not read — no shape tells an invented `host-123` from `psexec`. A brace word or an id in
    brackets or escaped (`{host}`, `[E1]`, `\\{E1\\}`) is refused wherever it stands, since code fills
    only `{E#}`; an id without braces on an entity column is told to add them. The entries the
    statement asks about — by id, by a whole value, by a pattern that spells one, or by an address or
    a URL host inside any value it asks for — are `asks`, and a sensor or an infrastructure entry
    among them is refused: never a query target. An example id a refusal shows is of an entry the
    column holds and never a sensor's or the infrastructure's.

    `engine` is "ch"/"sql", the lake, or "" — read as written: a statement that is not a lake
    statement (a Lucene query) is `unreadable` and cannot be written (`substitute`), never translated. Returns
    `{"statement", "faults", "invented", "asks"}`: `statement` is the statement with each id written
    out (`substitute`), "" when it cannot be; `faults` the reasons it may not run, each
    `{code, column, written, id, why}` with `code` one of `FAULTS` and `why` a sentence a planner can
    act on; `invented` the values it claims that no entry holds, each once in the order written; and
    `asks` the entries it asks about. It runs only when `faults` is empty."""
    s = str(statement or "")
    eng = _ENGINES.get(str(engine or "").strip().lower(), "")
    table = [e for e in table or [] if isinstance(e, dict)]
    held = _Entries(table)
    faults: list = []
    invented: list = []
    asks: list = []

    def fault(code: str, why: str, c=None, e=None) -> None:
        faults.append({"code": code, "column": c.column if c else "", "written": c.value if c else "",
                       "id": str(e.get("id") or "") if e else "", "why": why})

    def invent(text: str, c) -> None:
        if text not in invented:
            invented.append(text)
            fault("invented", f"spells out {text}, which no entry of the entity table holds — write "
                              f"an entity by its id", c)

    def ask(e) -> None:
        if e is not None and all(e is not x for x in asks):
            asks.append(e)

    def target(e) -> bool:
        return e is not None and e.get("role") not in NOT_A_TARGET

    def instead(e) -> str:
        """The form that asks a target entry where it is held: its id alone, as a condition."""
        if not target(e):
            return ""
        ref = "{" + str(e.get("id")) + "}"
        return (f" — write {ref} alone as a condition (`{ref} AND …`): code asks every column "
                f"that holds it ({', '.join(holding(e))})")

    def placed(c, cols, e, written: str) -> bool:
        """Whether entry `e`, asked of `c`'s column, is asked where that column holds it and as the
        store reads it — else the fault, naming the id and the form that asks it where it is held."""
        if not _holds(e, cols):
            fault("wrong-column", f"{written}asks {c.column} for {e.get('id')}, a {e.get('kind')} "
                                  f"{c.column} never holds{instead(e)}", c, e)
            return False
        if c.column in _JOINED and c.how != "token":
            fault("joined-column", f"{written}asks {c.column} for {e.get('id')} by equality, but the "
                                   f"lake's {c.column} joins every value an event carries, so only an "
                                   f"event carrying nothing else would match{instead(e)}", c, e)
            return False
        return True

    try:
        read = case_literals.constraints(s, eng)
    except case_literals.Unreadable as e:
        read = []
        fault("unreadable", f"could not be read for its entities ({e}) — write it again, flatter")
    for c in read:
        cols = case_literals.covered(c.column, COLUMNS)
        kinds = tuple(dict.fromkeys(k for col in cols for k in COLUMNS[col]))
        v = c.value.strip()
        if c.form == case_literals.UNKNOWN:
            escaped = _PLACEHOLDER.fullmatch(v)
            example = _example(table, cols)
            fault("unknown-placeholder",
                  f"writes {v} escaped, so no code fills it and the store reads the braces as text — "
                  f"write {{E{int(escaped.group(1))}}} without backslashes" if escaped else
                  f"writes {c.value}, which is not an id the entity table lists — write one of its ids "
                  f"in braces" + (f", e.g. {example}" if example else ""), c)
            continue
        if c.form == case_literals.BARE_ID:
            if cols:
                fault("bare-id", f"writes {v} without braces, so it reads as a value — write "
                                 f"{{{v.upper()}}}", c)
                if c.polarity == case_literals.SELECT:
                    ask(held.by_id.get(v.upper()))
            continue
        if c.polarity == case_literals.EXCLUDE:
            continue
        if c.form == case_literals.PLACEHOLDER:
            m = _PLACEHOLDER.fullmatch(v)
            e = held.by_id.get(f"E{int(m.group(1))}") if m else None
            ask(e)
            if e is not None and cols:
                placed(c, cols, e, "")
            continue
        if cols and c.form == case_literals.PATTERN:
            if case_literals.matches_any(c) or (
                    c.how == "function" and not any(ch.isalnum() for ch in v)):
                continue
            names, meant = _pattern_names(c, held, kinds)
            ask(meant)
            ref = ("{" + str(meant.get("id")) + "}" if target(meant) and _holds(meant, cols)
                   else _example(table, cols))
            how = (f" (`{ref}`)" if ref else f" (the table holds none that {c.column} holds)")
            fault("pattern", f"matches {c.column} by a pattern ({c.value}) — a value there is an "
                             f"entity, asked by its id alone as a condition{how} or not at all; a "
                             f"pattern there may only set values aside (NOT …)", c, meant)
            for name in names:
                if name not in invented:
                    invented.append(name)
            continue
        if _PLACEHOLDER.search(v):
            for m in _PLACEHOLDER.finditer(v):
                ask(held.by_id.get(f"E{int(m.group(1))}"))
            continue
        if cols:
            if not any(ch.isalnum() for ch in v):
                continue
            e, exact = held.find(c.value, cols, kinds)
            if e is None:
                invent(v, c)
                continue
            ask(e)
            unscoped = machine_fault(e, v, False)
            if unscoped:
                fault("other-spelling", f"writes {v}, which names {e.get('id')}: it {unscoped}", c, e)
                continue
            spelled = "" if exact else f"writes {v}, which is {e.get('id')} written another way — "
            if placed(c, cols, e, spelled) and not exact:
                fault("other-spelling", f"writes {v}, which is {e.get('id')} written another way — "
                                        f"write {{{e.get('id')}}}: code writes the spelling the "
                                        f"stores hold", c, e)
            continue
        if c.form == case_literals.WHOLE:
            ask(held.entry(v))
        if c.how == "range":
            continue
        for text, kind in _mentions(c.value, c.runs):
            e = held.entry(text, (kind,))
            if e is not None:
                ask(e)
            else:
                invent(text, c)
    named = {f["written"].strip() for f in faults if f["code"] == "unknown-placeholder"}
    bare = re.sub(r"'(?:[^'\\]|\\.)*'", "''", s)
    for word in dict.fromkeys(re.findall(r"\{\s*\w+\s*\}", bare)):
        if (_PLACEHOLDER.fullmatch(word) or word in named
                or re.sub(r"\s", "", word) in case_literals._LAKE_TABLES):
            continue
        fault("unknown-placeholder",
              f"reads {word}, which code never fills: the lake has only "
              f"{' and '.join(case_literals._LAKE_TABLES)}, and an id stands alone as a "
              f"condition — `WHERE {{E2}} AND …`, no quotes and no lookup table")
    for e in asks:
        if e.get("role") in NOT_A_TARGET:
            fault("not-a-target", f"asks about {e.get('id')} ({e['role']}) — a sensor or "
                                  f"infrastructure is never a query target", e=e)
    try:
        written = substitute(s, table, engine or "ch")
    except ValueError as e:
        written = ""
        fault("unwritable", str(e))
    return {"statement": written, "faults": faults, "invented": invented, "asks": asks}


BARE_ACCOUNT = "account-not-bound"


def _bind_hint(e: dict, text: str, lookup: bool) -> str:
    """What to write instead of the name `text` of entry `e` alone: the gateway's key of it, its machine, or the
    id its source gives it. A baseline `lookup` knows an account by its key only, so one whose source names no
    machine has no baseline that is its own."""
    scope = e.get("machine") or {}
    names, uids = scope.get("names") or [], scope.get("uids") or []
    if lookup and not names:
        return (" Its source names no machine, so its history cannot be told from every machine's account of that "
                "name: no baseline is read for it — UNKNOWN, which is not \"never seen\".") if scope.get("hostless") else ""
    key = str(e.get("value")) if account_scope.names_machine(e.get("value"), scope) else ""
    if lookup:
        return f" Look it up by the key its events carry in `user_key` (`{key or names[0] + chr(92) + text}`)."
    how = [f"by the key its events carry in `user_key` (`{key}`)" if key else "",
           f"together with its machine (`hostname` {', '.join(names)})" if names else "",
           f"together with its id (`actor_uid` {', '.join(uids)})" if uids else ""]
    return " Ask it " + ", or ".join(h for h in how if h) + "." if any(how) else ""


def bare_account(action: str, subject: str, case: dict) -> tuple | None:
    """`(code, why, message)` refusing what an agent wrote itself — a lake statement, or the entity of an
    `entity_context` lookup — because it asks one machine's account of the case by its name alone; None when it
    may run. `user_name = 'root'` reads every machine's `root`, and the baseline of `root` is every machine's
    history: neither is this case's evidence (`machine_fault`). A statement that also names what binds the
    account — its machine, its address, the id its source gives it — is the agent's own binding and runs; so does
    the gateway's key of it (`<host>\\<name>`), and a lookup of a name a host of the case also carries. The name of
    an account nothing can bind (`account_scope.unbound`) is asked in a statement as it always was, and has no
    baseline of its own to look up. What cannot be read is the off-case check's to refuse, not this one's."""
    held = _Entries(build(case if isinstance(case, dict) else {}))
    lookup = action == "entity_context"
    try:
        read = [] if lookup else [c for c in case_literals.constraints(str(subject or ""), "ch")
                                  if c.polarity == case_literals.SELECT and c.form == case_literals.WHOLE]
    except case_literals.Unreadable:
        return None
    named = [(c.value.strip(), case_literals.covered(c.column, COLUMNS)) for c in read] or [
        (p.strip(), ()) for p in str(subject or "").split("|") if lookup and p.strip()]
    pinned = {v.lower() for v, _cols in named}
    for v, cols in named:
        e = next((x for x in held.named(v, ("user",)) if x.get("kind") == "user"), None)
        scope = (e.get("machine") or {}) if e is not None else {}
        why = machine_fault(e, v, False) if e is not None else ""
        spared = (pinned & {str(x).lower() for k in ("names", "addresses", "uids") for x in scope.get(k) or ()}
                  or (cols and not any("user" in COLUMNS[c] for c in cols))
                  or (lookup and any(x.get("kind") == "host" for x in held.named(v, ("host",))))
                  or (not lookup and account_scope.unbound(scope)))
        if why and not spared:
            return (BARE_ACCOUNT, f"asks {e.get('id')} by its name alone",
                    f"REFUSED, not run ({BARE_ACCOUNT}): `{v}` {why.split(' — write ')[0]}."
                    + _bind_hint(e, v, lookup))
    return None


def literals_outside(statement: str, table: list) -> list:
    """The values `statement` claims that no entry of `table` holds — `judge`'s `invented`. Raises
    `case_literals.Unreadable` for a statement too deep to read: what cannot be read is not passed."""
    got = judge(statement, table)
    unread = [f["why"] for f in got["faults"] if f["code"] == "unreadable"]
    if unread:
        raise case_literals.Unreadable(unread[0])
    return got["invented"]


def asks_about(statement: str, table: list) -> list:
    """The entries `statement` asks about, each once in the order asked — `judge`'s `asks`. A query
    ABOUT a sensor or an infrastructure value is told from one that sets it aside (`NOT dst_ip:{E4}`),
    which asks about nothing, and from a pattern, which hunts across whatever it matches."""
    return judge(statement, table)["asks"]
