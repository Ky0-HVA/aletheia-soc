"""WHAT MAKES TWO CASES ONE INCIDENT: the values a case is joined on, who acted, and the window.

The bridge folds a case into an incident on these when it opens (K0′, `cep_iris_bridge.app`); the split re-reads them
once the container concludes (K4, `incident_split`); the host view lists them (K1, `iris_enrich.host_incident`). Each
had written its own: the split's accounts kept the tenant's role accounts, an account the gateway marks `local` and
a key spelled from a placeholder — all of which the fold refuses as no one's — so K4 could split what the fold had
joined on the same evidence; and the fold and the host view each read a 72 h window of their own (lab 10-27: 30
folds, 4 split back). One owner; every reader reads it. Pure but for the grouping policy's tables (`no_one`,
`service_accounts`, `generic_values`), the tenant's declared role accounts and the entity table's sensor reading.
"""
from __future__ import annotations

import logging
import re

from _common import event_outcome, grouping_policy
from agents import case_literals, entity_table, host_key, infrastructure, known_env, source_systems

log = logging.getLogger("aletheia.incident_keys")

WINDOW_S = 72 * 3600
ENTITY_KINDS = ("src_ip", "dst_ip", "user_key", "user_name", "hostname")
ACTOR_KINDS = ("user_key", "user_name", "src_ip", "session_id")
PERSON_KINDS = ("user_key", "user_name")
ENTITY_KIND_FIELD = {"host": "hostname", "user": "user_name", "src_ip": "src_ip", "dst_ip": "dst_ip"}


def real(v) -> str:
    """The value, or "" when it is absent or a placeholder standing in for absent (`case_literals.NOT_A_VALUE`)."""
    s = str(v or "").strip()
    return "" if s.lower() in case_literals.NOT_A_VALUE else s


def person_key(v) -> str:
    """A `user_key`, or "" when the name it was made from is a placeholder: the gateway keys every account
    name it is given, and Windows writes `-` for an absent subject, so `-@corp` names no one."""
    k = real(v)
    return k if real(k.rsplit("\\", 1)[-1].split("@", 1)[0]) else ""


def generic(value: str) -> bool:
    """Whether `value`, as the caller compares it, is no value to join on: empty, a placeholder
    (`case_literals.NOT_A_VALUE`, code) or one every host shares (the policy's `generic_values`)."""
    return not value or value in case_literals.NOT_A_VALUE or value in grouping_policy.current().tables.generic_values




def not_a_target(alert: dict) -> set:
    """Lowercased values the case's entity table marks a sensor or infrastructure (`entity_table`).

    A firewall or VPN alert's `hostname` is the appliance that watched (`pa-vm-edge`, `vpn-gw-01`), so
    keyed on it every attacker that appliance saw folded into one case. A TI hit names its control
    only on `_raw`, so that event is read as the record under the alert."""
    raw = alert.get("_raw") if isinstance(alert.get("_raw"), dict) else alert.get("raw")
    view = (dict(alert, contributing_events=[raw])
            if isinstance(raw, dict) and not alert.get("contributing_events") else alert)
    try:
        return {str(e.get("value") or "").lower() for e in entity_table.build(view, topology={})
                if e.get("role") in entity_table.NOT_A_TARGET}
    except Exception as e:   # noqa: BLE001 — a role lookup must never block case creation
        log.info("[incident-keys] entity roles unavailable (%r) — correlating on the alert as named", e)
        return set()

def person(alert: dict) -> tuple | None:
    """(kind, value) of the person an alert names, or None when its account is no one's.

    `user_key` is the gateway's: one value per person in a tenant, however the source spelled the
    account. An alert that carries none correlates on `user_name` as written.
    A local or shared account is the gateway's `user_key_basis` `local` and a computer account (`…$`)
    gets no key; on an alert with no key, both are refused by name."""
    if str(alert.get("user_key_basis") or "").strip().lower() == "local":
        return None
    if str(alert.get("user_key") or "").strip():
        key = person_key(alert.get("user_key"))
        return ("user_key", key) if key else None
    name = str(alert.get("user_name") or "").strip()
    if not name and str(alert.get("entity_kind") or "").strip().lower() == "user":
        name = str(alert.get("entity_value") or "").strip()
    low, no_one = name.lower(), grouping_policy.current().tables.no_one
    if not name or low in no_one or low.rsplit("\\", 1)[-1].split("@", 1)[0] in no_one or low.endswith("$"):
        return None
    return "user_name", name


_ROLE_SESSION = re.compile(r"(?i)^(arn:[^:]+:sts::\d+:assumed-role/(?!awsreservedsso_)[^/]+)/.*$")


def involved(alert: dict) -> list:
    """Who acted in a CEP match on an address or a role, which names no one person of its own (`involved_users`): a
    role once, whatever its sessions are called. They join and tell apart detections; none is `person`, so none is
    merged on (`account_weak`)."""
    named = alert.get("involved_users")
    keys = [_ROLE_SESSION.sub(r"\1", str(v or "").strip()) for v in (named if isinstance(named, list) else [])]
    return [k for k in dict.fromkeys(keys) if person({"user_name": k})]


def accounts_md(alert: dict) -> str:
    """The account an alert names, else each it says acted under its address or role (`involved_users`)."""
    named = [alert["user_name"]] if alert.get("user_name") else alert.get("involved_users") or []
    return ", ".join(f"`{u}`" for u in named)


DOMAIN_BASES = ("upn", "netbios", "cert")
BARE = "name"
_K8S_WEAK_PREFIXES = ("system:node:", "system:kube-", "system:serviceaccount:kube-system:")
_K8S_SERVICE_ACCOUNT = "system:serviceaccount:"
_OWN_BASES = (host_key.NAMED, host_key.ON_HOST, host_key.OWN_BOUND)
PAIR = "\x1f"


def _basis(alert: dict, kind: str, value: str) -> str:
    """How an account is tied to its person: the gateway's `user_key_basis`, else as its name is written — with its
    domain (`upn`, `netbios`) or with none (`name`)."""
    basis = str(alert.get("user_key_basis") or "").strip().lower()
    if basis:
        return basis
    written = str(alert.get("user_name") or (value if kind == "user_name" else "")).strip()
    return "upn" if "@" in written else "netbios" if "\\" in written else BARE


def bare_host(alert: dict) -> tuple:
    """(the key of the one machine a bare-name account of the alert is held to, "" with none; why there is none).
    The machine the alert itself is on, by a machine's name (`host_key.of`, `_OWN_BASES`), when every event the
    detection fired on that names a machine names that one. An alert on no machine of its own, on an address no
    machine is bound to, or resting on events of several machines holds its account to no one machine; nor does one
    on a container's record (`_container`): its account is its image's, and the node runs many."""
    got = host_key.of(alert)
    key = got["key"]
    if not key or got["basis"] == host_key.SOURCE_BOUND:
        return "", "the alert names no host of its own"
    if got["basis"] not in _OWN_BASES or case_literals.canonical_address(key):
        return "", f"its host `{key}` is an address, no machine's own name"
    events = [r for e in event_outcome.triggering_events(alert) for r in event_outcome.records(e)]
    named = {h["key"] for h in map(host_key.of, events) if h["basis"] in (host_key.NAMED, host_key.ON_HOST)}
    others = sorted(named - {key, ""})
    if others:
        return "", (f"the events it fired on are on {len(others) + 1} machines ("
                    + ", ".join(f"`{h}`" for h in [key, *others]) + ")")
    box = _container([alert, *events])
    if box:
        return "", f"it is the account of {box} on node `{key}`, held to no one machine"
    return key, ""


def _container(recs) -> str:
    """The workload (`entity_table.workloads`) or container (`source_systems.in_container`) the first of `recs` that
    is a container's names, "" when none is: a process on the node itself is not."""
    for r in recs:
        box = entity_table.workloads(r)
        if box:
            return f"workload `{box[0]}`"
        if source_systems.in_container(r):
            cid = str(source_systems.runtime_fields(r).get("container.id") or "").strip()
            return f"container `{cid}`" if cid else "a container"
    return ""


def account_weak(alert: dict) -> str:
    """Why the person an alert names is no actor to MERGE on (playbook §3.2 G1), "" when it is one: a domain or cert
    account — `user_key_basis` `upn`, `netbios`, or `cert`, or with no basis a name written with its domain — that is
    no default service account, no Kubernetes node/control-plane account, and no token-authenticated Kubernetes
    ServiceAccount (`k8s_sa`) or application (`uid`). A bare name the gateway gave the tenant's domain (`name`) may be two people (FM-05):
    it is an actor only together with the one machine the alert is on (`bare_host`), a machine its
    caller has still to read (`account_actor`). A Kubernetes ServiceAccount is no machine's under any basis."""
    who = person(alert)
    if not who:
        return ("G1: its match is on an address or a role, no one person's" if involved(alert) else
                "G1: the alert names no person")
    kind, value = who
    bare = value.lower().rsplit("\\", 1)[-1].split("@", 1)[0]
    if bare in grouping_policy.current().tables.service_accounts:
        return f"G1: `{value}` is a default service account (grouping policy `service_accounts`), shared by machines"
    if bare.startswith(_K8S_WEAK_PREFIXES):
        return f"G1: `{value}` is a Kubernetes node or control-plane account, shared by the cluster"
    basis = _basis(alert, kind, value)
    if basis == "k8s_sa":
        return (f"G1: account `{value}` is a token-authenticated Kubernetes ServiceAccount (`user_key_basis` k8s_sa), "
                f"shared across workloads")
    if basis == "uid":
        return (f"G1: account `{value}` is an application's directory object id (`user_key_basis` uid), shared by every "
                f"workload that holds its credential")
    if basis in DOMAIN_BASES:
        return ""
    held = (f"G1: account `{value}` rests on a bare name (`user_key_basis` {basis}), an inference that may join two "
            f"people")
    if basis != BARE:
        return held
    if bare in grouping_policy.current().tables.no_one or value.lower() in grouping_policy.current().tables.no_one:
        return f"G1: `{value}` is a name no one person holds (grouping policy `no_one`), on any host"
    if bare.startswith(_K8S_SERVICE_ACCOUNT):
        return f"{held}; a Kubernetes ServiceAccount is its workloads', held to no one machine"
    host, miss = bare_host(alert)
    return "" if host else f"{held}; no one host holds it to one actor: {miss}"


def account_actor(alert: dict, host_weak) -> tuple:
    """(why the person an alert names is no actor to MERGE on (playbook §3.2 G1), "" when it is one; the identity it
    is merged as). A domain or cert account is its value on whatever machine. A bare name `account_weak` lets through
    is an actor only as the PAIR of the account and its one host, `<host>` `PAIR` `<name>`, which
    no account's own identity can equal: the same name on another host is another actor, the same pair on two alerts
    is one. `host_weak(alert, host)`: the caller's reading of why that machine holds no account to one actor — the
    bridge's, a host many people cross or one key of two machines — "" when it does."""
    why, who = account_weak(alert), person(alert)
    if why or not who:
        return why, ""
    value = str(who[1]).strip()
    host = bare_host(alert)[0] if _basis(alert, *who) == BARE else ""
    held = host_weak(alert, host) if host else ""
    if held:
        return (f"G1: account `{value}` rests on a bare name, and its one host `{host}` holds it to no one actor: "
                f"{held}"), ""
    return "", (f"{host}{PAIR}{value}" if host else value).lower()


def who_acted(record: dict) -> set:
    """The names, as `user=identity`, of the person one event record names, none for no one: any account together with the
    machine the record is on (G1), so one bare name, or one uid, on two machines is two people, and a domain or cert
    account by its value too, so it is one on both, and the one its machine's other sources name bare (one `user_key`).
    One machine's own account is no value to merge on (`person`) and still someone: only a system uid (under 1000: root,
    `www-data`), a desktop session's own (`dwm-1`, `umfd-0`) and a name of the policy's `no_one` are on every machine."""
    name = str(record.get("user_name") or "").strip().lower()
    local = str(record.get("user_key_basis") or "").strip().lower() == "local" \
        and not (name.isdigit() and int(name) < 1000) and not name.startswith(("dwm-", "umfd-"))
    who = person({"user_name": record.get("user_key") or name} if local else record)
    if not who:
        return set()
    host, value = host_key.of(record)["key"], who[1].lower()
    held = f"user={host}{PAIR if host else ''}{value}"
    return {held, f"user={value}"} if _basis(record, *who) in DOMAIN_BASES else {held}


def bound_host(value, ident) -> str:
    """The machine an account's identity names beside its value (`account_actor`'s pair), "" when the identity is
    the value alone."""
    v, i = str(value or "").strip().lower(), str(ident or "").strip().lower()
    return i[:-len(v) - 1] if v and i.endswith(PAIR + v) else ""


def marker_name(value, ident) -> str:
    """The name an incident's marker on an actor is kept under: a bare-name account's pair with its one host
    (`bound_host`), so each pair keeps its own marker; any other actor's own value, as before."""
    return str(ident) if bound_host(value, ident) else value


def unnamed(mine, theirs, record: bool = True) -> set:
    """The actors one record of an event states (`field=value`, the bridge's `_event_mark`) in fields another record
    of the same event leaves out (a hunt row that did not select them): that event's own actors, so the same-event
    fold's D1 reads the two records alike whichever arrived first. A field both name is compared there, never here.
    `record` False: the other is a hunt row's id over its span, no one event's record, and nothing is read off it."""
    named = {str(m).split("=", 1)[0] for m in theirs or ()}
    return {str(m) for m in mine or () if record and str(m).split("=", 1)[0] in set(ACTOR_KINDS) - named}


def elsewhere(value, ident) -> str:
    """Why a case holding the same account as ANOTHER identity is linked, never merged (G1): the account is an actor
    only with the machine its identity names (`bound_host`). "" for an identity that is the value alone."""
    host = bound_host(value, ident)
    return (f"G1: account `{value}` rests on a bare name, one actor only together with its one host `{host}`: on "
            f"another host, or held to no one host, it is another actor") if host else ""


def account_said(alert: dict, ident: str = "") -> str:
    """What a fold's reason adds about the account it may rest on (the bridge's `_inferred`). `ident`: the identity
    the alert's account is merged as (`account_actor`). A bare name held to its one host: both are named, and that
    the name on another host is another actor (G1)."""
    who = person(alert)
    host = bound_host(who[1], ident) if who else ""
    if host:
        return (f" — the account `{who[1]}` rests on a bare name (`user_key_basis` {_basis(alert, *who)}), an actor "
                f"to merge on only together with its one host `{host}` (playbook §3.2 G1): the same name "
                f"on another host is another actor, and two people sharing the name on this host would be joined here")
    if alert.get("user_key") and str(alert.get("user_key_basis") or "").strip().lower() == BARE:
        return (f" — the account `{alert.get('user_name') or alert['user_key']}` is tied to `{alert['user_key']}` "
                f"by INFERENCE (`user_key_basis` name: a bare name given the tenant's domain), so a fold on it "
                f"may join two people")
    return ""


def role_account(low: str, tenant: str) -> bool:
    """A tenant-declared role account (KE `role_accounts`): one several people or a process use, which
    identifies no one, so it is never a pivot — what `root` and `system` get. A bare declaration matches the name under
    any domain spelling; a declared `name@domain` matches only itself."""
    roles = known_env.identity_declarations(tenant).get("role_accounts") or set()
    return bool(roles) and (low in roles or low.rsplit("\\", 1)[-1].split("@", 1)[0] in roles)


def entities(alert: dict) -> list:
    """(kind, value) pairs to correlate on, in preference order; drops generic/loopback/machine
    values so a shared NAT egress IP or a SYSTEM account doesn't over-merge unrelated cases."""
    out, seen = [], set()
    _tenant = str(alert.get("tenant_id") or "")
    skip = not_a_target(alert)

    def _add(kind: str, val: str) -> None:
        val = str(val or "").strip()
        low = val.lower()
        if not kind or not val or generic(low) or low in skip:
            return
        if kind in ("src_ip", "dst_ip") and infrastructure.role_of(val, _tenant):
            return
        if kind in PERSON_KINDS and role_account(low, _tenant):
            return
        if (kind, low) in seen:
            return
        seen.add((kind, low))
        out.append((kind, val))

    who = person(alert)
    host = host_key.of(alert)
    for kind in ENTITY_KINDS:
        if kind == "hostname":
            if host["basis"] in (host_key.NAMED, host_key.ON_HOST):
                _add(kind, host["key"])
        elif kind not in PERSON_KINDS:
            _add(kind, alert.get(kind))
        elif who and who[0] == kind:
            _add(*who)
    for key in [] if who else involved(alert):
        _add("user_key", key)
    field = ENTITY_KIND_FIELD.get(str(alert.get("entity_kind") or "").strip().lower())
    if field == "hostname":
        _add(field, host_key.key_of(alert.get("entity_value")))
    elif field not in PERSON_KINDS:
        _add(field, alert.get("entity_value"))
    if "hostname" in ENTITY_KINDS and host["basis"] in (host_key.OWN_BOUND, host_key.SOURCE_BOUND):
        _add("hostname", host["key"])
    return out



def actors(alert: dict) -> list:
    """(kind, value) of who acted in an alert: its joined values (`entities`) of an actor kind."""
    return [(k, v) for k, v in entities(alert) if k in ACTOR_KINDS]


def actor_set(alert: dict) -> set:
    """`actors` as `kind=value`, lower-cased: what the split compares and attributes work by."""
    return {f"{k}={str(v).lower()}" for k, v in actors(alert)}
