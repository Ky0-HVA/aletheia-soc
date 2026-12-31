"""Which addresses are the customer's INFRASTRUCTURE rather than an actor.

A public DNS resolver is the clearest case and the one that cost a measurement cycle. Every DNS
exfiltration event carries the resolver as `dst_ip`, all members of the campaign agreed on it, so the
umbrella INHERITED `8.8.8.8` as one of its entities — and from there: TORA pivoted on it and
retrieved **2957 rows** of every host in the estate talking to Google DNS, and `enrich_case` filed it
on the IOC tab, where an analyst reads an address labelled `ip-dst` as the C2 it is not.

The knowledge that a public resolver is not an indicator already existed, in one set in the bridge,
consulted in exactly one place — the correlation pivot. Four other paths walked the same field and
none of them asked. So it lives here now, and every path that turns an alert field into a pivot or an
indicator asks the same question.

TWO LAYERS, and the second is the one that matters:

  * **Built-in defaults** — public resolvers, loopback, placeholders. Universal, so no operator
    should have to declare Google DNS to get a correct query.
  * **The operator-confirmed `aletheia-infrastructure` ConfigMap, per tenant** — internal resolvers,
    proxies, NTP, the egress NAT. `8.8.8.8` is only the VISIBLE case: a customer's own resolver at
    `10.0.50.53` produces the identical non-discriminating query with nothing to notice, and there
    are as many DNS providers as there are customers.

Declaring an address here says *"this is where traffic converges, not who acted"*. It is never a
pivot and never an IOC — and it is still STATED on the case, with its role, because an entity that
silently disappears is indistinguishable from one the detection never carried. That is the whole
difference between dropping a value and understanding the estate.

Confirmed declarations only, for the same reason `network_zones` takes only confirmed baselines: this
file decides what the platform will NOT investigate, so a generated one could hide an attacker's
egress by describing it as infrastructure.

File format, one file per tenant (`<tenant>.txt`), `#` comments, blank lines ignored:

    # /etc/aletheia-infrastructure/acme.txt
    internal resolver:  10.0.50.53, 10.0.50.54
    egress NAT:         203.0.113.10
    proxy:              10.0.60.0/24

The KEY is the role, free text, and it is what the case prints. `_shared.txt` applies to every
tenant, for an MSP whose own management range is the same everywhere.
"""
from __future__ import annotations

import ipaddress
import logging
import os

from _common import last_good, tenants

log = logging.getLogger("aletheia.infra")

INFRA_DIR = os.getenv("INFRASTRUCTURE_DIR", "/etc/aletheia-infrastructure")

_BUILTIN: dict[str, tuple] = {
    "public DNS resolver": ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
                            "149.112.112.112", "208.67.222.222", "208.67.220.220",
                            "2001:4860:4860::8888", "2606:4700:4700::1111"),
    "loopback": ("127.0.0.1", "::1", "localhost"),
    "unspecified address": ("0.0.0.0", "::", "-", "n/a", "unknown", "none", "null"),
}

_BUILTIN_SUFFIX: dict[str, tuple] = {
    "cluster-internal service address": (".svc.cluster.local",),
}

_BUILTIN_BUCKET: dict[str, tuple] = {
    "platform object storage": ("soc-checkpoints", "soc-staging", "soc-vault", "soc-backups"),
}

SHARED = "_shared"

PLATFORM_NETWORKS: tuple[str, ...] = (
    "10.42.0.0/16",
    "10.43.0.0/16",
    "10.10.99.0/24",
    "172.17.0.0/16",
    "172.18.0.0/16",
    "172.19.0.0/16",
    "172.20.0.0/16",
    "::/128",
)
_PLATFORM_NETS = tuple(ipaddress.ip_network(cidr) for cidr in PLATFORM_NETWORKS)


def platform_network_role(value: object) -> str:
    """Return `'platform control-plane network'` when `value` parses as an IP inside `PLATFORM_NETWORKS`, else `''`."""
    v = str(value or "").strip()
    if not v:
        return ""
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        return ""
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    if any(addr.version == net.version and addr in net for net in _PLATFORM_NETS):
        return "platform control-plane network"
    return ""


def scope_of(name: str) -> str:
    """The tenant a declaration file is for, or SHARED, by its name `<scope>.txt`; "" when it names neither."""
    stem, dot, ext = str(name or "").rpartition(".")
    return stem if dot and ext == "txt" and (stem == SHARED or tenants.valid(stem)) else ""


def parse(text: str) -> tuple:
    """([(role, network-or-literal)], everything wrong) of one file: `<role> : <ip|cidr|name>[, ...]` per line. A
    value that is no network is a literal, so a resolver's name can be declared. One unsound line refuses the file:
    a line dropped in silence is a declaration that stopped applying."""
    out, bad = [], []
    for i, raw in enumerate(str(text).splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        role, colon, nets = line.partition(":")
        role, values = role.strip(), [n.strip() for n in nets.split(",") if n.strip()]
        if not colon or not role or not values:
            bad.append(f"line {i} `{line}` is not `<role> : <ip|cidr|name>[, ...]`")
            continue
        for n in values:
            if any(c.isspace() for c in n):
                bad.append(f"line {i}: `{n}` holds a space; values are separated by commas")
                continue
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                out.append((role, n.lower()))
                continue
            if net.prefixlen == 0:
                bad.append(f"line {i}: `{n}` is every address, which would make no address an actor or an indicator")
            else:
                out.append((role, net))
    return out, bad


def name_problem(name: str) -> str:
    """"" when `name` is a file the reader reads, why not otherwise."""
    return "" if scope_of(name) else \
        f"`{name}` names no tenant: a file is `<tenant>.txt`, or `{SHARED}.txt` for every tenant"


def problems(name: str, text: str) -> list:
    """Everything wrong with one key of the `aletheia-infrastructure` ConfigMap, [] when sound."""
    return [name_problem(name)] if name_problem(name) else parse(text)[1]


_FILES = last_good.Reader("infrastructure", lambda: INFRA_DIR, name_problem, lambda _path, text: parse(text))


def _scopes(tenant: str) -> list:
    """The declarations a tenant's addresses are judged by: its own file's, then the shared one's."""
    names = ([tenant] if tenants.valid(tenant) and tenant != SHARED else []) + [SHARED]
    return [_FILES.read(f"{n}.txt").value or [] for n in names]


def role_of(value, tenant: str = "") -> str:
    """The infrastructure ROLE of this value, or "" when it is not infrastructure.

    A role and not a boolean: the case prints it. "excluded" tells an analyst nothing; "public DNS
    resolver" tells them why the address they can see in the raw log is not on the IOC tab.
    """
    v = str(value or "").strip().lower()
    if not v:
        return ""
    for role, vals in _BUILTIN.items():
        if v in vals:
            return role
    host = v.split("://", 1)[-1].split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0].strip("[]")
    for role, sufs in _BUILTIN_SUFFIX.items():
        if any(host.endswith(sfx) for sfx in sufs):
            return role
    if v.startswith("s3://"):
        bucket = v[len("s3://"):].split("/", 1)[0]
        for role, buckets in _BUILTIN_BUCKET.items():
            if bucket in buckets:
                return role
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        addr = None
    for declared in _scopes(str(tenant or "").strip().lower()):
        for role, net in declared:
            if isinstance(net, str):
                if v == net:
                    return role
            elif addr is not None and addr in net:
                return role
    return ""


def excluded(alert: dict, fields=("src_ip", "dst_ip")) -> dict:
    """{field: (value, role)} for every address field on this alert that is infrastructure.

    The callers use it two ways and both matter: to leave the value OUT of a pivot and an IOC, and to
    say on the case which value was left out and why.
    """
    tenant = str((alert or {}).get("tenant_id") or "")
    out: dict = {}
    for f in fields:
        v = str((alert or {}).get(f) or "").strip()
        if not v:
            continue
        r = role_of(v, tenant)
        if r:
            out[f] = (v, r)
    return out


def note_md(alert: dict) -> str:
    """One line per excluded address, or "" — for the case, so nothing vanishes silently."""
    got = excluded(alert)
    if not got:
        return ""
    rows = " · ".join(f"`{f}` = `{v}` ({r})" for f, (v, r) in sorted(got.items()))
    return ("**Infrastructure, not an indicator:** " + rows +
            ". These are where traffic converges, not who acted — they are excluded from the "
            "correlation pivot, from the agents' queries and from the IOC tab. A DNS-based detection "
            "carries the resolver as its destination; the indicator is the QUERIED NAME.  \n")


def status() -> dict:
    """For the diagnostic: how many roles are declared, per tenant, and each file refused now."""
    try:
        names = sorted(n for n in os.listdir(INFRA_DIR) if scope_of(n))
    except OSError:
        names = []
    got = {n[:-len(".txt")]: _FILES.read(n) for n in names}
    return {"dir": INFRA_DIR, "builtin_roles": len(_BUILTIN),
            "tenants": {t: len(r.value or []) for t, r in got.items()}, **_FILES.standing()}
