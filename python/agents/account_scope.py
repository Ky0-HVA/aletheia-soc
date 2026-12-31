"""WHICH ACCOUNT IS ONE MACHINE'S, and which machine: decided here, once, for every agent.

The gateway keys an account that exists on one machine only as `<host>\\<name>` (`user_key_basis` `local`: a
built-in name, a numeric uid, a name whose domain is the host's own), because the same name on two machines is two
accounts. Asked of the lake by its name alone it is every machine's: a case about one server's built-in account
read another server's activity under that name as its own, and went on to investigate machines the case never
touched.

`machine` answers, for one spelling of an account, whether it is such an account and which machine it belongs
to. `entity_scope.account_predicate` writes the clause from that answer, and every writer of an account's clause
passes through it: the entity table's `{E#}`, the neighbourhoods, the bridge's lookback, VERA's templates. A
domain, UPN or Kubernetes identity is a person's across the tenant and is not touched.

The gateway's basis is not the last word. It calls an account `local` by its name alone (`root`, `admin`, a
number) whatever domain the event wrote beside it, so a UPN or a domain account with such a name arrives `local`:
what is written of the account decides first (`_elsewhere`). And a source that names no machine at all (a cloud
control plane) has no machine to bind to: its account is bound to the id the source gives it (`actor_uid`), or,
with none, asked as it always was and said to be unbound.

Pure: the standard library, `_common` and modules that import nothing of a service.
"""
from __future__ import annotations

from agents import case_literals, host_key, source_systems

LOCAL = "local"
AUTHORITIES = frozenset({"nt authority", "builtin", "nt service", "iis apppool", "workgroup", "window manager",
                         "font driver host", "nt virtual machine"})


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def key_host(key) -> str:
    """The machine in the gateway's key of one machine's account, `<host>\\<name>`, lower-case; "" for any other
    key — a person's is `<name>@<domain>`."""
    k = _text(key).lower()
    return k.rsplit("\\", 1)[0] if "\\" in k and "@" not in k else ""


def _elsewhere(spelling, domain, hosts) -> bool:
    """Whether what is written of an account says it is not one machine's: a UPN (`name@domain`), or a domain —
    written before the name (`DOMAIN\\name`) or stated by the record (`actor_domain`, `target_domain`) — that is
    neither one of `hosts`, the machine's own names, nor an authority every machine has (`AUTHORITIES`)."""
    s = _text(spelling).lower()
    if "@" in s:
        return True
    written = s.rsplit("\\", 1)[0] if "\\" in s else ""
    return any(d and d not in AUTHORITIES and host_key.key_of(d) not in hosts
               for d in (written, _text(domain).lower()))


def is_local(spelling, basis="", key="", host="", domain="") -> bool:
    """Whether `spelling` names an account one machine holds.

    Never when it is written as a person's (`_elsewhere`; `host` and the key's machine are the machine's own
    names, `domain` the one the record states for it), whatever the basis: the gateway gives `local` to a built-in
    or numeric name of any domain. Else the gateway's verdict when the record carries it: `basis` `local` is, any
    other basis is a person's. With no basis, its key when that is the gateway's `<host>\\<name>` of this name
    (an alert passed on without its basis); any other key is a person's. With neither, only what the gateway itself
    would key so: a numeric uid, or a name the grouping policy holds as no one person's (the built-in and system
    accounts every machine has its own of)."""
    written = _text(spelling).lower()
    name = case_literals.keyed_form(written, "account")
    hosts = {h for h in (host_key.key_of(key_host(key)), host_key.key_of(host)) if h}
    if not name or _elsewhere(written, domain, hosts):
        return False
    said = _text(basis).lower()
    if said:
        return said == LOCAL
    if key_host(key):
        return case_literals.keyed_form(_text(key), "account") == name
    if _text(key):
        return False
    from agents import incident_keys
    return name.isdigit() or (not written.endswith("$") and incident_keys.person({"user_name": written}) is None)


def machine(spelling, basis="", key="", host="", domain="") -> dict | None:
    """None when `spelling` is a person's across the tenant; else what the account is bound to,
    `{"names", "addresses", "uids", "hostless"}`: the names its machine's rows carry in `hostname`
    (`host_key.key_of`: the short name the gateway stores, lower-case) — the machine in the gateway's key, else
    `host`, the machine the record is about — and that machine's own addresses. `uids` and `hostless` are
    `of_record`'s to fill, for an account of a source that names no machine. All empty: the account is asked
    nowhere, never across the tenant (`entity_scope.account_predicate`)."""
    if not is_local(spelling, basis, key, host, domain):
        return None
    named = host_key.key_of(key_host(key)) or host_key.key_of(host)
    return {"names": [named] if named else [], "addresses": [], "uids": [], "hostless": False}


def _stated_domain(rec: dict, field: str, value: str) -> str:
    """The domain the record states for the account `value` it carries in `field`: `actor_domain` or
    `target_domain` of the role that names it — as the gateway reads it for `user_name`."""
    name = case_literals.keyed_form(value, "account")
    for role in ("actor", "target"):
        who = _text(rec.get(f"{role}_user")).lower()
        if field == f"{role}_user" or (field in ("user_name", "user_key") and who and who in (value.lower(), name)):
            return _text(rec.get(f"{role}_domain"))
    return ""


def of_record(rec: dict, field: str, value, host="") -> dict | None:
    """`machine` for the account `value` a record carries in `field` (`user_name`, `user_key`, `actor_user`,
    `target_user`). The record's `user_key_basis` and `user_key` describe its `user_name`, and the key itself:
    another account of the record (who it acted on) is read by its spelling alone. `host`: the machine the record
    is about; the addresses are those the record states are that machine's own (`host_key.addresses`).

    A record of a source that names no machine (`source_systems.names_no_host`) binds the account it shows acting
    to the id the source gives it (`actor_uid`, a column of both stores) and marks the scope `hostless`: with no
    id it is asked by its name as before and said to be unbound, not left unasked."""
    rec = rec if isinstance(rec, dict) else {}
    v, name = _text(value), _text(rec.get("user_name"))
    mine = field == "user_key" or (bool(v) and v.lower() == name.lower())
    key = v if field == "user_key" else rec.get("user_key")
    scope = machine(v, rec.get("user_key_basis") if mine else "", key if mine else "", host,
                    _stated_domain(rec, field, v))
    hosts = {h for h in (host_key.key_of(key_host(key)), host_key.key_of(host)) if h}
    if scope is None or (mine and _elsewhere(name, _stated_domain(rec, "user_name", name), hosts)):
        return None
    scope["addresses"] = [a for k, a, _f in host_key.addresses(rec) if k in scope["names"]]
    if not scope["names"] and source_systems.names_no_host(rec):
        actor = _text(rec.get("actor_user")) or _text(rec.get("user_name"))
        uid = _text(rec.get("actor_uid"))
        scope["hostless"] = True
        scope["uids"] = [uid] if uid and field != "target_user" and actor.lower() == v.lower() else []
    return scope


def merge(held: dict, scope: dict) -> None:
    """Add what another record says of the same account to `held`: every machine and id it was seen with, and
    whether any of its records is a source's that names no machine."""
    for k in ("names", "addresses", "uids"):
        held[k] = list(dict.fromkeys([*(held.get(k) or ()), *(scope.get(k) or ())]))
    held["hostless"] = bool(held.get("hostless") or scope.get("hostless"))


def names_machine(spelling, scope: dict) -> bool:
    """Whether `spelling` is written with a machine `scope` names — the gateway's key of the account,
    `<host>\\<name>`: it says whose it is, so it is asked as written, and every other spelling of the account
    (its name, `NT AUTHORITY\\…`) together with the machine."""
    host = host_key.key_of(key_host(spelling))
    return bool(host) and host in (scope.get("names") or ())


def same_machine(key, scope: dict) -> bool:
    """Whether the machine's account `scope` describes can be the one `key` names: any key that is not one
    machine's (a person's), else the gateway's `<host>\\<name>` of a machine `scope` names."""
    return not key_host(key) or names_machine(key, scope)


def known(scope: dict | None) -> bool:
    """Whether the account has something to be asked with: a machine, or the id its source gives it."""
    return bool(scope and (scope.get("names") or scope.get("addresses") or scope.get("uids")))


def unbound(scope: dict | None) -> bool:
    """Whether the account is asked by its name alone because nothing can bind it: its source names no machine
    and gave it no id. Its answer may hold another account of the same name, and says so (`entity_table.render`)."""
    return bool(scope) and not known(scope) and bool(scope.get("hostless"))


def outside_directories(spelling, basis="", scope: dict | None = None) -> str:
    """Why no directory, identity provider or mail service holds the account, in words; "" when one may.

    One machine's `root` is in none: `scope` names the machine, and no record of the case gives the spelling to a
    person (`person`, `entity_table.build`). A cluster's own is in none: a `system:` name, which Kubernetes keeps for
    itself, that the API server's audit authenticated (`basis`), never the spelling alone, which anyone may type at a
    sign-in. Of any other local name (`administrator`, a number) the name does not say whose it is: ""."""
    name = case_literals.keyed_form(_text(spelling), "account").lower()
    if name == "root" and known(scope) and not scope.get("hostless") and not scope.get("person"):
        return f"the account exists on {' and '.join(scope.get('names') or scope.get('addresses'))} only"
    if _text(spelling).lower().startswith("system:") and _text(basis).lower() in ("k8s_sa", "cert"):
        return "the account is the Kubernetes cluster's own"
    return ""
