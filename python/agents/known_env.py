"""The known-environment catalogue (KE): what a tenant's IT declared as its own routine —
a backup agent, a software-deployment tool, an internal scanner — each entry with checks code runs on
the logs to show that THIS occurrence is that routine.

ONE DECLARATION FILE PER TENANT, written by a person. The `aletheia-known-env` ConfigMap holds one key
per tenant (`<tenant>.yaml`), mounted at KNOWN_ENV_DIR beside the crown jewels. The file also holds the
tenant's hostname convention (read by `checks.host_role`) and its host groups. Nothing here writes an
entry, and no value read from a log becomes one (A6-01): a forged log line must not declare itself
known. Machine proposals (KE3) are `proposed` and live outside this file.

An entry matches an alert when its `scope` names the alert's detection and every `match` field holds
on the alert's own record, value for value (`MATCH`). Its `confirm` checks then run over the rows in
hand — the alert and the contributing events its lookback took — and each returns the rows it judged.
A check that cannot decide is UNVERIFIED, never a pass; a match alone is never "benign".

`history` is the one check that reads past the rows in hand: code writes its statement from the values the entry declares, and
the case's run asks it through the agents' views (`history_units`, `take_history`), so a gate that holds no such tool records it
UNVERIFIED. Only a row that reached the platform before the alert's first event counts (`ingest_ts`, which the gateway writes): a
line backdated into the lake with the alert it would excuse arrives after it, and is counted apart, never read as routine.

KE1: `assess` returns a record, the bridge logs and counts it before the TORA gate and carries it to Kira on the alert, and
Kira writes it to the ledger and the Triage note. `sim_run_id` is never read: a simulated attack that matches and passes is
the number `check-attack-acceptance` reports and the lab measures (it must be 0). The agents read a matched entry as
knowledge (`knowledge_block`, `kind: tenant_context`), which suggests what to test and decides nothing.

A check's RESULT on this case's rows is evidence, the one route from tenant context to evidence:
`evidence_matrix` reads a pass or a fail into the cell of the entry's own benign reading, citing the rows it judged. A match
alone fills nothing, UNVERIFIED leaves the cell blank, and a pass decides nothing by itself (`hypotheses.verdict`).

KE2 acts on a pass (`route`) in the bridge: P4 becomes an IRIS Alert instead of a case (one that could not be
filed takes the normal path), and a Critical alert or a `p3_case` entry keeps its case, held at P3, as does a dual-use
lifecycle trigger no entry declared in `lifecycle` and confirmed apart from the alert: a `confirm` check that reads an
independent record of this very activity passed (`CONFIRMS_APART`, `confirmed_apart`, `sop_dag.lifecycle_floor`). No
such check kind exists yet, so today the floor is kept for every lifecycle trigger. An entry that can reach P4 carries a
check that reads past the alert (`_p4_problems`); the bridge reads neither kind, so today no pass reaches P4.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import os
import re

import yaml

from _common import lake_schema, last_good, sop_dag, tenants
from _common.whole import omitted
from agents import entity_scope, entity_table

log = logging.getLogger("aletheia.known_env")

KNOWN_ENV_DIR = os.getenv("KNOWN_ENV_DIR", "/etc/aletheia-known-env")
KEY = "known_env"
STAGE = "KE1 — recorded, nothing changed"
TENANT = tenants.GRAMMAR
_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")

FILE_KEYS = ("hostname_convention", "host_groups", "entries", "role_accounts", "vpn_pools", "identities")
IDENTITY_KEYS = ("person", "accounts", "reason", "approved_by")
ACCOUNT_KEYS = ("name", "source", "valid_from", "valid_to", "state")
ACCOUNT_STATES = ("active", "revoked")
_REQUIRED = ("id", "tenant", "state", "scope", "match", "cause", "confirm", "owner", "approved_by",
             "review_by")
ENTRY_KEYS = _REQUIRED + ("state_reason", "disposition", "evidence", "lifecycle")
STATES = ("active", "disabled")
DISPOSITIONS = ("iris_alert", "p3_case")
SCOPE = {"rules": "rule_id", "hunts": "hunt_name", "alert_types": "alert_type"}
MATCH = {"host": ("hostname",), "host_group": ("hostname",), "process_path": ("process_path",),
         "hash": ("process_hash", "file_hash"), "parent_process": ("parent_process_name",),
         "src_subnet": ("src_ip",), "dst_subnet": ("dst_ip",), "domain": ("dns_query", "fqdn"),
         "actor_user": ("actor_user",), "target_user": ("target_user",)}
_FOLD = {"host", "host_group", "hash", "domain"}
_SUBNETS = {"src_subnet", "dst_subnet"}
HISTORY = "history"
CHANGE_RECORD = "change_record"
CHECKS = ("hash_in", "parent_is", "schedule", "asset_group", "count_at_most", HISTORY)
ALL_CHECKS = CHECKS + (CHANGE_RECORD,)
_CHANGE_KINDS = ("change", "maintenance", "deployment")
_CHANGE_KEYS = ("kind", "source", "ticket", "approved_by")
HISTORY_CHECK = f"known_env.{HISTORY}"
HISTORY_DAYS_MAX = 365
_HISTORY_KEYS = ("same", "days", "at_least", "schedule")
_HISTORY_FILE = "the `[TORA] [checks known_env]` task's evidence file"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_HASH = re.compile(r"^[a-z0-9]+:[0-9a-f]+$")
_OFFSET = re.compile(r"^([+-])(\d{2}):(\d{2})$")
_HHMM = re.compile(r"^(\d{2}):(\d{2})$")

PASS = sop_dag.KE_PASS
FAIL, UNVERIFIED, NO_MATCH = "fail", "unverified", "no-match"
P4, P3 = "p4", "p3"
TOOK = "ke2"



def _strings(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x.strip() for x in v)


def _date(v):
    if isinstance(v, dt.datetime):
        return v.date()
    if isinstance(v, dt.date):
        return v
    try:
        return dt.date.fromisoformat(str(v))
    except ValueError:
        return None


def _minutes(hhmm) -> int | None:
    m = _HHMM.fullmatch(str(hhmm or ""))
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        return None
    return int(m.group(1)) * 60 + int(m.group(2))


def _offset(text) -> dt.timedelta | None:
    m = _OFFSET.fullmatch(str(text or ""))
    if not m or int(m.group(2)) > 14 or int(m.group(3)) > 59:
        return None
    delta = dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return delta if m.group(1) == "+" else -delta


def _change_problems(arg, where: str) -> list:
    if not isinstance(arg, dict) or not arg or set(arg) - set(_CHANGE_KEYS):
        return [f"{where} takes `kind`, `source` and optional `ticket`, `approved_by`"]
    bad = []
    if arg.get("kind") not in _CHANGE_KINDS:
        bad.append(f"{where} `kind` must be one of {', '.join(_CHANGE_KINDS)}")
    if not isinstance(arg.get("source"), str) or not str(arg.get("source") or "").strip():
        bad.append(f"{where} needs a non-empty `source`")
    for opt in ("ticket", "approved_by"):
        if opt in arg and (not isinstance(arg[opt], str) or not arg[opt].strip()):
            bad.append(f"{where} `{opt}` must be a non-empty string")
    return bad


def _check_problems(item, where: str) -> list:
    if not isinstance(item, dict) or len(item) != 1:
        return [f"{where}: a check is one mapping `<check>: <parameters>`, one of {', '.join(ALL_CHECKS)}"]
    (name, arg), = item.items()
    where = f"{where} `{name}`"
    if name not in ALL_CHECKS:
        return [f"{where} is not a check — the closed list is {', '.join(ALL_CHECKS)}"]
    if name == CHANGE_RECORD:
        return _change_problems(arg, where)
    if name == "hash_in":
        if not _strings(arg):
            return [f"{where} needs a non-empty list of hashes"]
        return [f"{where}: `{h}` is not written as the lake writes a hash (`sha256:<hex>`, lower case)"
                for h in arg if not _HASH.fullmatch(h)]
    if name == "parent_is":
        return [] if _strings(arg) else [f"{where} needs a non-empty list of process names"]
    if name == "count_at_most":
        ok = isinstance(arg, int) and not isinstance(arg, bool) and arg > 0
        return [] if ok else [f"{where} needs a positive whole number of events"]
    if name == HISTORY:
        return _history_problems(arg, where)
    if name == "asset_group":
        if not isinstance(arg, dict) or not arg or set(arg) - {"products", "vendors"}:
            return [f"{where} needs `products` and/or `vendors` (the asset inventory's columns)"]
        return [f"{where} `{k}` is not a non-empty list of names" for k, v in arg.items() if not _strings(v)]
    bad = []
    if not isinstance(arg, dict) or set(arg) - {"utc_offset", "start", "end", "days"}:
        return [f"{where} takes `utc_offset`, `start`, `end` and optional `days`"]
    if _offset(arg.get("utc_offset")) is None:
        bad.append(f"{where} names no zone: `utc_offset` is `+HH:MM` or `-HH:MM` (a schedule without "
                   f"its zone moves with the machine reading it)")
    lo, hi = _minutes(arg.get("start")), _minutes(arg.get("end"))
    if lo is None or hi is None or lo == hi:
        bad.append(f"{where} needs `start` and `end` as distinct `HH:MM`")
    days = arg.get("days")
    if days is not None and (not _strings(days) or set(days) - set(DAYS)):
        bad.append(f"{where} `days` are from {', '.join(DAYS)}")
    return bad


def _whole(v, top: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v <= top


def _history_problems(arg, where: str) -> list:
    if not isinstance(arg, dict) or set(arg) - set(_HISTORY_KEYS):
        return [f"{where} takes {', '.join(_HISTORY_KEYS)}"]
    bad = []
    if not _strings(arg.get("same")) or set(arg["same"]) - set(MATCH):
        bad.append(f"{where} `same` is a non-empty list from the match list, {', '.join(MATCH)}")
    if not _whole(arg.get("days"), HISTORY_DAYS_MAX):
        bad.append(f"{where} `days` is how far back it reads, 1 to {HISTORY_DAYS_MAX}")
    if not _whole(arg.get("at_least"), arg["days"] if _whole(arg.get("days"), HISTORY_DAYS_MAX) else HISTORY_DAYS_MAX):
        bad.append(f"{where} `at_least` is how many of those days must show it, 1 to `days`")
    if arg.get("schedule") is not None:
        bad += _check_problems({"schedule": arg["schedule"]}, where)
    return bad


def _match_problems(match, groups: dict, where: str) -> list:
    if not isinstance(match, dict) or not match:
        return [f"{where} `match` names no field — scope alone would cover every alert of a detection"]
    bad = []
    for key, val in match.items():
        if key not in MATCH:
            bad.append(f"{where} `match` names `{key}`, not one of the closed list {', '.join(MATCH)}")
            continue
        vals = [val] if isinstance(val, str) else val
        if not _strings(vals):
            bad.append(f"{where} `match.{key}` is not a value or a non-empty list of values")
            continue
        for v in vals:
            if v != v.strip() or "*" in v:
                bad.append(f"{where} `match.{key}` value {v!r} is a pattern or padded: values compare "
                           f"exactly as the log writes them")
            if key == "host_group" and v not in groups:
                bad.append(f"{where} `match.host_group` names `{v}`, which `host_groups` does not declare")
            if key in _SUBNETS:
                try:
                    net = ipaddress.ip_network(v, strict=True)
                except ValueError:
                    bad.append(f"{where} `match.{key}` value `{v}` is not a network address/prefix")
                    continue
                if net.prefixlen == 0:
                    bad.append(f"{where} `match.{key}` `{v}` is every address")
            if key == "hash" and not _HASH.fullmatch(v):
                bad.append(f"{where} `match.hash` `{v}` is not written as the lake writes a hash "
                           f"(`sha256:<hex>`, lower case)")
    return bad


READS_PAST_THE_ALERT = (HISTORY, CHANGE_RECORD)


def _p4_problems(e: dict, where: str) -> list:
    """An entry whose pass can file its alert as a P4 IRIS Alert, out of Kira's queue (disposition `iris_alert`, the
    default), carries a check that reads past the alert; `p3_case` keeps the case and needs none."""
    confirm = e.get("confirm") if isinstance(e.get("confirm"), list) else []
    if (e.get("disposition") or "iris_alert") != "iris_alert" or not confirm:
        return []
    if any(isinstance(c, dict) and set(c) & set(READS_PAST_THE_ALERT) for c in confirm):
        return []
    return [f"{where} can file its alert as a P4 IRIS Alert (disposition `iris_alert`, the default) on checks of the "
            f"alert's own rows alone: add a `{HISTORY}` or `{CHANGE_RECORD}` check, which reads past the alert, or "
            f"declare `disposition: p3_case`"]


def _entry_problems(e, tenant: str, groups: dict) -> list:
    if not isinstance(e, dict):
        return ["an entry is not a mapping"]
    where = f"entry `{e.get('id')}`"
    bad = [f"{where} has unknown key `{k}` — the closed list is {', '.join(ENTRY_KEYS)}"
           for k in e if k not in ENTRY_KEYS]
    bad += [f"{where} lacks `{k}`" for k in _REQUIRED if e.get(k) in (None, "", [], {})]
    if e.get("id") and not _ID.fullmatch(str(e["id"])):
        bad.append(f"{where}: an id is lower case, `[a-z0-9][a-z0-9_.-]*`")
    if e.get("tenant") and e["tenant"] != tenant:
        bad.append(f"{where} names tenant `{e['tenant']}` in the file of tenant `{tenant}`")
    if e.get("state") and e["state"] not in STATES:
        bad.append(f"{where} state `{e['state']}` is not one of {', '.join(STATES)} — `proposed` is the "
                   f"machine's (KE3) and is never declared here")
    if e.get("state") == "disabled" and not str(e.get("state_reason") or "").strip():
        bad.append(f"{where} is disabled with no `state_reason`")
    for k in ("cause", "owner", "approved_by"):
        if e.get(k) is not None and not str(e[k]).strip():
            bad.append(f"{where} `{k}` is blank")
    scope = e.get("scope")
    if scope is not None:
        if (not isinstance(scope, dict) or set(scope) - set(SCOPE)
                or not any(_strings(v) for v in scope.values())):
            bad.append(f"{where} `scope` names at least one of {', '.join(SCOPE)}, each a list of names")
        else:
            bad += [f"{where} `scope.{k}` is not a non-empty list of names" for k, v in scope.items()
                    if not _strings(v)]
    if e.get("match") is not None:
        bad += _match_problems(e["match"], groups, where)
    confirm = e.get("confirm")
    if confirm is not None:
        if not isinstance(confirm, list) or not confirm:
            bad.append(f"{where} `confirm` is a non-empty list of checks")
        else:
            for item in confirm:
                bad += _check_problems(item, f"{where} confirm")
                same = item.get(HISTORY, {}).get("same") if isinstance(item, dict) and isinstance(item.get(HISTORY), dict) else None
                for key in same if isinstance(same, list) else ():
                    if key in MATCH and key not in (e.get("match") or {}):
                        bad.append(f"{where} confirm `history` compares `{key}`, which its `match` does not declare")
    if e.get("review_by") is not None and _date(e["review_by"]) is None:
        bad.append(f"{where} `review_by` is not a date (YYYY-MM-DD)")
    if e.get("disposition") is not None and e["disposition"] not in DISPOSITIONS:
        bad.append(f"{where} disposition `{e['disposition']}` is not one of {', '.join(DISPOSITIONS)}")
    bad += _p4_problems(e, where)
    lc = e.get("lifecycle")
    if lc is not None and (not _strings(lc) or set(lc) - set(sop_dag.LIFECYCLE_KINDS)):
        bad.append(f"{where} `lifecycle` is a list of the lifecycle activities it declares, each one of "
                   f"{', '.join(sop_dag.LIFECYCLE_KINDS)}")
    ev = e.get("evidence")
    if ev is not None and (not isinstance(ev, list)
                           or not all(isinstance(c, int) and not isinstance(c, bool) and c > 0 for c in ev)):
        bad.append(f"{where} `evidence` is a list of case ids")
    return bad


def problems(doc, tenant: str) -> list:
    """Everything wrong with one tenant's declaration file, [] when sound."""
    if not TENANT.fullmatch(str(tenant or "")):
        return [f"`{tenant}` is not a tenant name ({TENANT.pattern})"]
    if doc in (None, {}):
        return []
    if not isinstance(doc, dict):
        return ["the file is not a mapping"]
    bad = [f"unknown key `{k}` — the closed list is {', '.join(FILE_KEYS)}"
           for k in doc if k not in FILE_KEYS]
    conv = doc.get("hostname_convention")
    if conv is not None:
        if not isinstance(conv, dict) or set(conv) - {"server", "endpoint"}:
            bad.append("`hostname_convention` holds `server` and/or `endpoint` patterns")
        else:
            for role, pat in conv.items():
                try:
                    re.compile(str(pat))
                except re.error as e:
                    bad.append(f"`hostname_convention.{role}` does not compile ({e})")
    groups = doc.get("host_groups") or {}
    if not isinstance(groups, dict):
        bad.append("`host_groups` maps a group name to its host names")
        groups = {}
    bad += [f"host group `{g}` is not a non-empty list of host names" for g, hosts in groups.items()
            if not _ID.fullmatch(str(g)) or not _strings(hosts)]
    bad += _identity_problems(doc)
    entries = doc.get("entries")
    if entries is None:
        return bad
    if not isinstance(entries, list):
        return bad + ["`entries` is a list"]
    seen = set()
    for e in entries:
        bad += _entry_problems(e, tenant, groups)
        eid = e.get("id") if isinstance(e, dict) else None
        if eid is not None and eid in seen:
            bad.append(f"entry id `{eid}` is declared twice")
        seen.add(eid)
    return bad


class _OneKeyLoader(yaml.SafeLoader):
    """PyYAML's safe loader, except that a mapping key written twice refuses the document: the second would drop
    the first in silence."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for k, _v in node.value:
            key = self.construct_object(k, deep=deep)
            if not isinstance(key, (str, int, float, bool)):
                continue
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"the key `{key}` is written twice", k.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def parse_yaml(text):
    """The document of a declaration file; raises yaml.YAMLError, also on a mapping key written twice."""
    return yaml.load(text, Loader=_OneKeyLoader)                  # noqa: S506, a SafeLoader subclass


def name_problem(name: str) -> str:
    """"" when `name` is a file the reader of the `aletheia-known-env` ConfigMap reads (`<tenant>.yaml`), why not
    otherwise."""
    tenant, dot, ext = str(name or "").rpartition(".")
    return "" if dot and ext == "yaml" and TENANT.fullmatch(tenant) else \
        f"`{name}` names no tenant: a file is `<tenant>.yaml`"


def file_problems(name: str, text: str) -> list:
    """Everything wrong with one key of the `aletheia-known-env` ConfigMap, [] when sound: `<tenant>.yaml`."""
    if name_problem(name):
        return [name_problem(name)]
    try:
        doc = parse_yaml(text)
    except yaml.YAMLError as e:
        return [f"the file does not parse: {e}"]
    return problems(doc, str(name).rpartition(".")[0])


def _overlaps(a_lo, a_hi, b_lo, b_hi) -> bool:
    """Do two validity windows [lo, hi) share a day? None is an open end."""
    return (a_lo or dt.date.min) < (b_hi or dt.date.max) and (b_lo or dt.date.min) < (a_hi or dt.date.max)


def _identity_problems(doc) -> list:
    """Everything wrong with the tenant's identity declarations. Merging two accounts into one person narrows what
    is detected, so each person needs `approved_by`; an account held by two people over the same dates is refused."""
    bad = []
    roles = doc.get("role_accounts")
    if roles is not None and not _strings(roles):
        bad.append("`role_accounts` is a non-empty list of account names")
    pools = doc.get("vpn_pools")
    if pools is not None:
        if not _strings(pools):
            bad.append("`vpn_pools` is a non-empty list of CIDRs")
        else:
            for net in pools:
                try:
                    ipaddress.ip_network(net, strict=False)
                except ValueError:
                    bad.append(f"`vpn_pools` entry `{net}` is not a CIDR")
    people = doc.get("identities")
    if people is None:
        return bad
    if not isinstance(people, list):
        return bad + ["`identities` is a list"]
    held: dict = {}
    for i, person in enumerate(people):
        where = f"identities[{i}]"
        if not isinstance(person, dict):
            bad.append(f"{where} is not a mapping")
            continue
        bad += [f"{where} has no `{k}`" for k in IDENTITY_KEYS if not person.get(k)]
        bad += [f"{where} key `{k}` is unknown — the closed list is {', '.join(IDENTITY_KEYS)}"
                for k in person if k not in IDENTITY_KEYS]
        accounts = person.get("accounts")
        if accounts is not None and not isinstance(accounts, list):
            bad.append(f"{where}.accounts is a list")
            continue
        for j, acct in enumerate(accounts or []):
            aw = f"{where}.accounts[{j}]"
            name = str(acct.get("name") or "").strip() if isinstance(acct, dict) else ""
            if not name:
                bad.append(f"{aw} needs a `name`")
                continue
            bad += [f"{aw} key `{k}` is unknown — the closed list is {', '.join(ACCOUNT_KEYS)}"
                    for k in acct if k not in ACCOUNT_KEYS]
            state = acct.get("state", "active")
            if state not in ACCOUNT_STATES:
                bad.append(f"{aw} `state` is one of {', '.join(ACCOUNT_STATES)}")
            lo, hi = acct.get("valid_from"), acct.get("valid_to")
            dlo, dhi = (_date(lo) if lo is not None else None), (_date(hi) if hi is not None else None)
            bad += [f"{aw} `{k}` is not a date" for k, v, d in (("valid_from", lo, dlo), ("valid_to", hi, dhi))
                    if v is not None and d is None]
            if dlo and dhi and dlo >= dhi:
                bad.append(f"{aw} `valid_from` is not before `valid_to`")
            if state == "revoked" and dhi is None:
                bad.append(f"{aw} is `revoked` with no `valid_to`, the day it stopped being valid")
            owner = str(person.get("person") or "")
            for other, olo, ohi in held.get(name.lower(), []):
                if other != owner and _overlaps(olo, ohi, dlo, dhi):
                    bad.append(f"account `{name}` is declared for `{other}` and `{owner}` over the same dates")
            held.setdefault(name.lower(), []).append((owner, dlo, dhi))
    return bad


def _identity_parse(path: str, text: str) -> tuple:
    """(the identity declarations of one tenant file, parsed; everything wrong with them)."""
    try:
        doc = parse_yaml(text) or {}
    except yaml.YAMLError as e:
        return None, [f"the file does not parse: {e}"]
    if not isinstance(doc, dict):
        return None, ["the file is not a mapping"]
    bad = _identity_problems(doc)
    if bad:
        return None, bad
    return {"role_accounts": {a.lower() for a in doc.get("role_accounts") or ()},
            "vpn_pools": [ipaddress.ip_network(n, strict=False) for n in doc.get("vpn_pools") or ()],
            "identities": [dict(person, accounts=[dict(a, valid_from=_date(a["valid_from"]) if a.get("valid_from")
                                                       else None,
                                                       valid_to=_date(a["valid_to"]) if a.get("valid_to") else None)
                                                  for a in person["accounts"]])
                           for person in doc.get("identities") or ()]}, []


_IDENTITY = last_good.Reader("known-env identity", lambda: KNOWN_ENV_DIR, name_problem, _identity_parse)


def identity_declarations(tenant: str) -> dict:
    """The tenant's identity declarations, parsed: `role_accounts` (lower-cased), `vpn_pools` (networks) and
    `identities` (as declared). A file that is unreadable or holds one unsound declaration is refused whole; then
    the version in force is the last sound one this process read, else the writer's validated copy, else none
    (`last_good`). {} when no version is in force. What is returned is shared: read it only."""
    if not TENANT.fullmatch(str(tenant or "")):
        return {}
    return _IDENTITY.read(f"{tenant}.yaml").value or {}


def schema_problems() -> list:
    """The closed match list names only lake columns."""
    return [f"match `{k}` compares `{c}`, which is not a lake column" for k, cols in MATCH.items()
            for c in cols if c not in lake_schema.EVENT_COLUMNS]



def load(tenant: str) -> tuple:
    """(the tenant's declarations, why they could not be read or ""). No file is no declaration."""
    if not TENANT.fullmatch(str(tenant or "")):
        return {}, f"`{tenant}` is not a tenant name"
    path = os.path.join(KNOWN_ENV_DIR, f"{tenant}.yaml")
    try:
        with open(path, encoding="utf-8") as fh:
            doc = parse_yaml(fh.read()) or {}
    except FileNotFoundError:
        return {}, ""
    except (OSError, yaml.YAMLError) as e:
        log.warning("[known-env] %s is unreadable — no entry of tenant %s is evaluated: %r",
                    path, tenant, e)
        return {}, f"{tenant}.yaml is unreadable: {e!r}"
    if not isinstance(doc, dict):
        return {}, f"{tenant}.yaml is not a mapping"
    return doc, ""


def entries(tenant: str, today: dt.date | None = None) -> dict:
    """{"active": [entry…], "inactive": [{id, state, why}], "problems": [...], "groups": {...}}. An
    entry with a problem, or a second one under an id, is refused whole; one past `review_by` is off."""
    doc, trouble = load(tenant)
    groups = doc.get("host_groups") if isinstance(doc.get("host_groups"), dict) else {}
    out = {"active": [], "inactive": [], "groups": groups,
           "problems": [trouble] if trouble else problems(doc, tenant)}
    today = today or dt.datetime.now(dt.timezone.utc).date()
    listed = doc.get("entries") if isinstance(doc.get("entries"), list) else []
    seen: set = set()
    for e in listed:
        eid = str(e.get("id")) if isinstance(e, dict) else "?"
        bad = _entry_problems(e, tenant, groups) or (
            [f"entry id `{eid}` is declared twice"] if eid in seen else [])
        seen.add(eid)
        if bad:
            out["inactive"].append({"id": eid, "state": "refused", "why": bad[0]})
        elif e["state"] != "active":
            out["inactive"].append({"id": eid, "state": e["state"], "why": str(e.get("state_reason"))})
        elif _date(e["review_by"]) < today:
            out["inactive"].append({"id": eid, "state": "expired",
                                    "why": f"review_by {_date(e['review_by'])} has passed"})
        else:
            out["active"].append(e)
    return out


def hostname_convention(tenant: str) -> dict:
    """The tenant's own {server, endpoint} hostname patterns, {} when it declares none."""
    doc, _ = load(tenant)
    conv = doc.get("hostname_convention")
    if not isinstance(conv, dict) or problems({"hostname_convention": conv}, tenant):
        return {}
    return {k: str(v) for k, v in conv.items() if k in ("server", "endpoint") and v}



def _row_values(row: dict, key: str) -> list:
    out = []
    for col in MATCH[key]:
        v = row.get(col)
        for x in v if isinstance(v, (list, tuple)) else [v]:
            if x not in (None, ""):
                out.append(str(x))
    return out


def _holds(key: str, declared, row: dict, groups: dict) -> tuple:
    """(holds, why not) for one match field on one record."""
    have = _row_values(row, key)
    if not have:
        return False, f"{key}: the record carries no {' / '.join(MATCH[key])}"
    vals = [declared] if isinstance(declared, str) else list(declared)
    if key == "host_group":
        vals = [h for g in vals for h in groups.get(g) or []]
    if key in _SUBNETS:
        nets = [ipaddress.ip_network(v) for v in vals]
        for h in have:
            try:
                ip = ipaddress.ip_address(h)
            except ValueError:
                continue
            if any(ip.version == n.version and ip in n for n in nets):
                return True, ""
        return False, f"{key}: `{', '.join(have)}` is in no declared network"
    fold = key in _FOLD
    want = {v.casefold() if fold else v for v in vals}
    if any((h.casefold() if fold else h) in want for h in have):
        return True, ""
    return False, f"{key}: `{', '.join(have)}` is not declared"


def matches(entry: dict, row: dict, groups: dict) -> tuple:
    """(every match field holds on `row`, why the first one does not)."""
    for key, declared in (entry.get("match") or {}).items():
        ok, why = _holds(key, declared, row, groups)
        if not ok:
            return False, why
    return True, ""


def in_scope(entry: dict, alert: dict) -> bool:
    return any(str(alert.get(field) or "") in (entry.get("scope") or {}).get(k, [])
               for k, field in SCOPE.items() if alert.get(field))



def _time(row: dict):
    return entity_scope.parse_ts(row.get("time") or row.get("event_time") or row.get("ts"))


def _over(rows, take, allowed, fold=False, what="value") -> dict:
    """Every value `take` reads on the rows is declared → pass; one is not → fail; none read →
    unverified."""
    want = {a.casefold() if fold else a for a in allowed}
    seen, off = [], []
    for ref, row in rows:
        for v in take(row):
            seen.append(ref)
            if (v.casefold() if fold else v) not in want:
                off.append((ref, v))
    if off:
        return {"result": FAIL, "why": f"{len(off)} {what}(s) not declared: "
                + ", ".join(f"`{v}` (row {ref})" for ref, v in off), "rows": _refs(r for r, _ in off)}
    if not seen:
        return {"result": UNVERIFIED, "why": f"no row of this entry records a {what}", "rows": []}
    return {"result": PASS, "why": f"every {what} recorded is declared", "rows": _refs(seen)}


def _refs(refs) -> list:
    return list(dict.fromkeys(refs))


def judged_row(alert: dict, ref):
    """The stored row a check's reference names: the alert's own fields for `alert`, a contributing event by its index.
    None when this copy of the alert does not hold it."""
    if ref == "alert":
        return _own(alert or {})
    events = (alert or {}).get("contributing_events") or []
    return events[ref] if isinstance(ref, int) and not isinstance(ref, bool) and 0 <= ref < len(events) else None


def _in_schedule(t, arg: dict) -> tuple:
    """(whether moment `t` falls in the declared window, the date of the night it belongs to, `t` in the window's zone).
    A window past midnight belongs to the day it opened on."""
    local = t + _offset(arg["utc_offset"])
    lo, hi = _minutes(arg["start"]), _minutes(arg["end"])
    mins = local.hour * 60 + local.minute
    inside = (lo <= mins < hi) if lo < hi else (mins >= lo or mins < hi)
    opened = (local - dt.timedelta(days=1)).date() if lo > hi and mins < hi else local.date()
    return inside and DAYS[opened.weekday()] in set(arg.get("days") or DAYS), opened, local


def _schedule(rows, arg: dict) -> dict:
    days = set(arg.get("days") or DAYS)
    dated, outside = [], []
    for ref, row in rows:
        t = _time(row)
        if t is None:
            continue
        inside, _opened, local = _in_schedule(t, arg)
        dated.append(ref)
        if not inside:
            outside.append((ref, local.strftime(f"%a %H:%M {arg['utc_offset']}")))
    window = f"{arg['start']}–{arg['end']} {arg['utc_offset']} on {', '.join(d for d in DAYS if d in days)}"
    if outside:
        return {"result": FAIL, "why": f"{len(outside)} row(s) outside {window}: "
                + ", ".join(f"row {r} at {w}" for r, w in outside), "rows": _refs(r for r, _ in outside)}
    if not dated:
        return {"result": UNVERIFIED, "why": "no row of this entry carries a time", "rows": []}
    return {"result": PASS, "why": f"every row falls in {window}", "rows": _refs(dated)}


def _asset_group(rows, arg: dict, inventory) -> dict:
    hosts = list(dict.fromkeys(h for _ref, row in rows for h in _row_values(row, "host")))

    def naming(names) -> list:
        return _refs(ref for ref, row in rows if set(_row_values(row, "host")) & set(names))
    if not hosts:
        return {"result": UNVERIFIED, "why": "no row of this entry names a host", "rows": []}
    if inventory is None:
        return {"result": UNVERIFIED, "why": "the asset inventory (soc.assets) was not read here",
                "rows": []}
    out, unread, bad, off = [], [], [], []
    for h in hosts:
        state, node = inventory(h)
        seen = {"host": h, "inventory": state, "products": list(node.get("products") or []),
                "vendors": list(node.get("vendors") or [])}
        out.append(seen)
        if state != "listed":
            unread.append(f"`{h}` is {state} in the inventory")
            continue
        hit = any(str(p).casefold() in {x.casefold() for x in arg.get(k) or []}
                  for k in ("products", "vendors") for p in seen[k])
        if not hit:
            bad.append(f"`{h}` lists {', '.join(seen['products'] + seen['vendors']) or 'nothing'}")
            off.append(h)
    if bad:
        return {"result": FAIL, "why": "not in the declared group: " + "; ".join(bad), "rows": naming(off),
                "inventory": out}
    if unread:
        return {"result": UNVERIFIED, "why": "; ".join(unread), "rows": [], "inventory": out}
    return {"result": PASS, "why": "every host lists a declared product or vendor", "rows": naming(hosts),
            "inventory": out}


def _count(rows, n: int, events, cap) -> dict:
    mine = [ref for ref, _row in rows if ref != "alert"]
    if events is None:
        return {"result": UNVERIFIED, "why": "the lookback took no events (it did not run or found no "
                                             "entity), so the count is unknown", "rows": []}
    if len(mine) > n:
        return {"result": FAIL, "why": f"{len(mine)} of this entry's events in the lookback, more than {n}",
                "rows": mine}
    if cap is None or len(events) >= cap:
        return {"result": UNVERIFIED, "why": f"{len(mine)} event(s) seen, but the lookback "
                + (f"stopped at its cap of {cap}" if cap is not None else "cap is not known here")
                + ", so more may exist", "rows": mine}
    return {"result": PASS, "why": f"{len(mine)} of this entry's events in the lookback, at most {n}",
            "rows": mine}


def _lake_time(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S")


def _history_conditions(entry: dict, same: list, alert: dict, groups: dict) -> list | None:
    """The lake conditions of `same`: what the entry declares that this alert holds, never a value read from the log alone (A6-01).
    None when the entry's declaration does not cover the alert."""
    out = []
    for key in same:
        declared = (entry.get("match") or {}).get(key)
        vals = [declared] if isinstance(declared, str) else list(declared or ())
        if key == "host_group":
            vals = [h for g in vals for h in groups.get(g) or []]
        have = _row_values(alert, key)
        if key in _SUBNETS:
            col = MATCH[key][0]
            nets = [v for v in vals if _holds(key, [v], alert, groups)[0]]
            if not nets:
                return None
            out.append(f"isIPv4String({col}) AND " + _any(f"isIPAddressInRange({col}, {entity_table.sql_literal(n)})"
                                                         for n in dict.fromkeys(nets)))
            continue
        fold = key in _FOLD
        held = {(h.casefold() if fold else h) for h in have}
        mine = [v for v in vals if (v.casefold() if fold else v) in held]
        if not mine:
            return None
        cols = MATCH[key]
        out.append(_any(f"{c} = {entity_table.sql_literal(v)}" for c in cols for v in dict.fromkeys(mine)))
    return out


def _any(terms) -> str:
    terms = list(terms)
    return terms[0] if len(terms) == 1 else "(" + " OR ".join(terms) + ")"


def _utc_hours(arg: dict) -> list:
    """The UTC hours a declared window touches: what the statement asks; `_in_schedule` reads each row against the window whole."""
    lo, hi = _minutes(arg["start"]), _minutes(arg["end"])
    off = int(_offset(arg["utc_offset"]).total_seconds() // 60)
    return sorted({((lo + m - off) // 60) % 24 for m in range((hi - lo) % (24 * 60))})


def _history_statements(entry: dict, arg: dict, alert: dict, groups: dict) -> dict | None:
    """`{"rows", "reach", "lo", "hi"}`: an hour's line of what the entry declares, over the `days` before the alert's first event, each
    saying whether it reached the platform before that event; and how far back the tenant's lake holds what did. None when the
    alert names no time, or the entry does not cover it."""
    first = entity_scope.first_event(alert)
    conds = _history_conditions(entry, arg["same"], alert, groups)
    if first is None or conds is None:
        return None
    first = first.replace(microsecond=0)
    lo, hi = _lake_time(first - dt.timedelta(days=arg["days"])), _lake_time(first)
    span = [f"time >= '{lo}'", f"time < '{hi}'"]
    sched = arg.get("schedule")
    hours = _utc_hours(sched) if sched else list(range(24))
    if sched:
        span.append(f"toHour(time) IN ({', '.join(map(str, hours))})")
    return {"lo": lo, "hi": hi,
            "rows": ("SELECT toStartOfHour(time) AS hour, ingest_ts < " f"'{hi}'" " AS arrived_before, min(time) AS first_seen, "
                     "max(time) AS last_seen, count() AS records, any(event_id) AS an_event, any(hostname) AS host, "
                     "any(src_ip) AS source, any(dst_ip) AS destination, any(user_name) AS account, any(process_path) AS image "
                     f"FROM {{events}} WHERE {' AND '.join(span + conds)} GROUP BY hour, arrived_before ORDER BY hour "
                     f"LIMIT {2 * arg['days'] * len(hours)}"),
            "reach": (f"SELECT count() AS records, min(time) AS earliest FROM {{events}} WHERE time >= '{lo}' AND time < '{hi}' "
                      f"AND ingest_ts < '{hi}'")}


def _match_one_change(h: str, t, arg: dict, state: str, rec) -> tuple[str, str]:
    if state in ("rejected", "cancelled", "outside_window"):
        return FAIL, f"change record for `{h}` is `{state}`"
    if state != "confirmed" or not isinstance(rec, dict):
        return UNVERIFIED, f"`{h}` is {state} in the change record source"
    tid = str(rec.get("id") or rec.get("ticket") or "").strip()
    appr = str(rec.get("approved_by") or "").strip()
    if not tid or not appr:
        return UNVERIFIED, f"change record for `{h}` lacks an id or approval"
    if arg.get("ticket") and str(arg["ticket"]).strip() != tid:
        return FAIL, f"change record `{tid}` does not match declared ticket `{arg['ticket']}`"
    if arg.get("kind") and str(rec.get("kind") or "").strip() != arg["kind"]:
        return FAIL, f"change record `{tid}` kind is `{rec.get('kind')}`, expected `{arg['kind']}`"
    if arg.get("approved_by") and appr != str(arg["approved_by"]).strip():
        return FAIL, f"change record `{tid}` approver `{appr}` does not match `{arg['approved_by']}`"
    start, end = entity_scope.parse_ts(rec.get("start")), entity_scope.parse_ts(rec.get("end"))
    if (start and t < start) or (end and t > end):
        return FAIL, f"`{h}` at {t.isoformat()} falls outside `{tid}` maintenance window"
    return PASS, tid


def _change_record(rows, arg: dict, change_records) -> dict:
    pairs = [(ref, h, _time(row)) for ref, row in rows for h in _row_values(row, "host")]
    pairs = [(ref, h, t) for ref, h, t in pairs if t is not None]
    if not pairs:
        return {"result": UNVERIFIED, "why": "no row of this entry carries both a host and a time", "rows": []}
    if change_records is None:
        return {"result": UNVERIFIED, "why": "no independent change or maintenance record source was read here",
                "rows": []}
    ok_refs, bad_refs, unread, tickets, why_fail = [], [], [], [], []
    for ref, h, t in pairs:
        state, rec = change_records(h, t, arg)
        outcome, detail = _match_one_change(h, t, arg, state, rec)
        if outcome == FAIL:
            bad_refs.append(ref)
            why_fail.append(detail)
        elif outcome == PASS:
            ok_refs.append(ref)
            tickets.append(detail)
        else:
            unread.append(detail)
    if bad_refs:
        return {"result": FAIL, "why": "; ".join(dict.fromkeys(why_fail)), "rows": _refs(bad_refs)}
    if unread:
        return {"result": UNVERIFIED, "why": "; ".join(dict.fromkeys(unread)), "rows": []}
    return {"result": PASS, "why": "confirmed apart by " + ", ".join(dict.fromkeys(tickets)),
            "rows": _refs(ok_refs)}


def run_check(item: dict, rows, events, inventory, cap, change_records=None) -> dict:
    (name, arg), = item.items()
    if name == HISTORY:
        return {"check": name, "result": UNVERIFIED, "rows": [], HISTORY: "unread",
                "why": "it reads the lake: the case's own run asks it, and this copy holds no answer"}
    if name == "hash_in":
        got = _over(rows, lambda r: _row_values(r, "hash"), arg, fold=True, what="hash")
    elif name == "parent_is":
        got = _over(rows, lambda r: _row_values(r, "parent_process"), arg, what="parent process")
    elif name == "schedule":
        got = _schedule(rows, arg)
    elif name == "asset_group":
        got = _asset_group(rows, arg, inventory)
    elif name == CHANGE_RECORD:
        got = _change_record(rows, arg, change_records)
    else:
        got = _count(rows, arg, events, cap)
    return {"check": name, **got}


def _combine(results) -> str:
    """One entry: a failed check fails it, every check passed passes it, anything else is unverified."""
    results = list(results)
    if FAIL in results:
        return FAIL
    return PASS if results and all(r == PASS for r in results) else UNVERIFIED


def overall(results) -> str:
    """The alert: any matched entry failed → fail (a deviation is never outvoted); else one passed →
    pass; else unverified."""
    results = list(results)
    return FAIL if FAIL in results else PASS if PASS in results else UNVERIFIED


def inventory_from(topology):
    """host → (inventory state, node) from a case topology (`/topology/case`), or a callable that
    reads one when first asked."""
    memo: dict = {}

    def look(host: str) -> tuple:
        if "topo" not in memo:
            memo["topo"] = topology() if callable(topology) else topology
        topo = memo["topo"]
        if not isinstance(topo, dict) or "nodes" not in topo:
            return "unreadable", {}
        for node in topo.get("nodes") or []:
            if isinstance(node, dict) and str(node.get("id") or "").casefold() == host.casefold():
                return str(node.get("inventory") or "absent"), node
        return "absent", {}
    return look


def _critical(alert: dict) -> bool:
    try:
        return int(alert.get("severity_id") or 0) >= 5
    except (TypeError, ValueError):
        return False


CONFIRMS_APART: tuple = (CHANGE_RECORD,)


def confirmed_apart(checks) -> list:
    """The `confirm` checks of one matched entry that confirmed it apart from the alert: a passed check of a kind in
    `CONFIRMS_APART`. `sop_dag.lifecycle_floor` reads the list."""
    return [str(c.get("check")) for c in checks or [] if isinstance(c, dict) and c.get("check") in CONFIRMS_APART
            and c.get("result") == PASS]


_USER_WRITABLE_DLL_DIRS = (
    "/appdata/local/temp/",
    "/appdata/roaming/",
    "/users/public/",
    "/programdata/",
    "/windows/temp/",
    "/downloads/",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
)


def _is_user_writable_dll(path: str) -> bool:
    """True when a loaded module path sits under a user-writable directory."""
    norm = str(path or "").strip().replace("\\", "/").lower()
    return bool(norm) and any(marker in norm for marker in _USER_WRITABLE_DLL_DIRS)


def _decode_raw_dict(raw) -> dict:
    """Return `raw` as a dict when already structured or a JSON object string."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.lstrip().startswith("{"):
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _nested_image_loaded(doc: dict) -> str:
    """Extract direct or Sysmon `data.win.eventdata.imageLoaded` value from one event mapping."""
    direct = doc.get("image_loaded") or doc.get("ImageLoaded")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    data = doc.get("data")
    win = data.get("win") if isinstance(data, dict) else None
    evdata = win.get("eventdata") if isinstance(win, dict) else None
    loaded = evdata.get("imageLoaded") or evdata.get("ImageLoaded") if isinstance(evdata, dict) else None
    return loaded.strip() if isinstance(loaded, str) else ""


def _row_image_loaded(row) -> str:
    """Return full loaded module path carried by a row or its raw payload, un-truncated."""
    if not isinstance(row, dict):
        return ""
    found = _nested_image_loaded(row)
    if found:
        return found
    raw_doc = _decode_raw_dict(row.get("raw")) or _decode_raw_dict(row.get("_raw"))
    return _nested_image_loaded(raw_doc) if raw_doc else ""


def _sideloaded_dlls(alert: dict, extra_rows=None) -> list[str]:
    """Full user-writable `image_loaded` values carried by the triggering alert or matched rows."""
    pool = [alert] if isinstance(alert, dict) else []
    pool.extend(entity_scope.own_events(alert or {}).get("events") or ())
    if extra_rows:
        pool.extend(r for r in extra_rows if isinstance(r, dict))
    out: list[str] = []
    for row in pool:
        loaded = _row_image_loaded(row)
        if loaded and _is_user_writable_dll(loaded) and loaded not in out:
            out.append(loaded)
    return out


def _route(result: str, alert: dict, dispositions, floor: dict) -> str:
    if result != PASS or _sideloaded_dlls(alert):
        return ""
    if _critical(alert) or "p3_case" in dispositions or floor.get("held"):
        return P3
    return P4


def route(record: dict, alert: dict) -> str:
    r = record if isinstance(record, dict) else {}
    a = alert if isinstance(alert, dict) else {}
    return _route(r.get("result"), a, [m.get("disposition") for m in r.get("matched") or [] if m.get("result") == PASS],
                  sop_dag.lifecycle_floor(r, a))


def _would(result: str, alert: dict, passed: list, floor: dict) -> str:
    """What KE2 does with this result: the words of `route`, recorded with the assessment."""
    dispositions = [e.get("disposition") for e in passed]
    took = _route(result, alert, dispositions, floor)
    if took == P3:
        if _critical(alert):
            return "P3 case with the check results (a Critical alert is never an IRIS Alert)"
        if "p3_case" in dispositions:
            return "P3 case with a note (the entry's disposition)"
        return (f"P3 case with the check results (`{floor.get('code')}`: a dual-use service or runner lifecycle "
                f"event keeps its case for host correlation — {floor.get('why')})")
    if took == P4:
        return ("P4 — IRIS Alert with the entry id and its rows, not Kira's queue"
                + (f" (`{floor.get('code')}`: {floor.get('why')})" if floor.get("code") == sop_dag.LIFECYCLE_LIFTED else ""))
    if result == FAIL:
        return "the normal path, priority +10: a deviation from a known pattern"
    if result == UNVERIFIED:
        return "the normal path, recorded UNVERIFIED"
    return "the normal path"


def assess(alert: dict, events=None, inventory=None, cap=None, today=None, source: str = "bridge",
           change_records=None) -> dict:
    """The KE1 record for one alert: which declared entries are in scope, which match its record, and
    each matched entry's checks over the rows in hand. `events` is the lookback's answer (None when it
    took none); `inventory` answers `asset_group` (`inventory_from`); `change_records` answers `change_record`;
    `cap` is the lookback's size bound. Rows are named by reference — `alert`, or an event's index — never copied."""
    alert = alert if isinstance(alert, dict) else {}
    tenant = str(alert.get("tenant_id") or "")
    got = entries(tenant, today)
    scoped = [e for e in got["active"] if in_scope(e, alert)]
    rows = [("alert", alert)] + [(i, e) for i, e in enumerate(events or []) if isinstance(e, dict)]
    matched, near = [], []
    for e in scoped:
        ok, why = matches(e, alert, got["groups"])
        if not ok:
            near.append({"id": e["id"], "why": why})
            continue
        mine = [(ref, row) for ref, row in rows if matches(e, row, got["groups"])[0]]
        checks = [run_check(item, mine, events, inventory, cap, change_records=change_records)
                  for item in e["confirm"]]
        sideloaded = _sideloaded_dlls(alert, events)
        if sideloaded:
            checks.append({"check": "image_loaded_guard", "result": FAIL, "values": sideloaded,
                           "why": "triggering alert loads module from user-writable path: " + ", ".join(sideloaded)})
        matched.append({"id": e["id"], "cause": str(e["cause"]), "owner": str(e["owner"]),
                        "disposition": e.get("disposition") or "iris_alert", "lifecycle": list(e.get("lifecycle") or []),
                        "confirmed_apart": confirmed_apart(checks), "rows": _refs(ref for ref, _row in mine),
                        "checks": checks,
                        "result": _combine(c["result"] for c in checks)})
    result = overall(m["result"] for m in matched) if matched else NO_MATCH
    passed = {m["id"] for m in matched if m["result"] == PASS}
    rec = {"stage": STAGE, "source": source, "tenant": tenant, "file": f"{tenant}.yaml",
           "declared": len(got["active"]), "in_scope": len(scoped), "matched": matched, "near": near,
           "inactive": got["inactive"], "problems": got["problems"], "result": result}
    rec["lifecycle_floor"] = sop_dag.lifecycle_floor(rec, alert)
    rec["would"] = _would(result, alert, [e for e in scoped if e["id"] in passed], rec["lifecycle_floor"])
    return rec


def is_record(value) -> bool:
    return isinstance(value, dict) and value.get("stage") == STAGE


def history_units(record: dict, alert: dict, today=None) -> list:
    """The statements a record's unread `history` checks ask, as the check units the case's run sends through TORA: two per check
    (`part` `rows` and `reach`). Each is written from the entry as it is declared now; one no longer active stays UNVERIFIED."""
    r = record if isinstance(record, dict) else {}
    got = entries(str(r.get("tenant") or ""), today)
    active = {e["id"]: e for e in got["active"]}
    units = []
    for m in r.get("matched") or []:
        entry = active.get(m.get("id"))
        items = [x for x in entry["confirm"] if HISTORY in x] if entry else []
        unread = [c for c in m.get("checks") or [] if c.get(HISTORY) == "unread"]
        for i, (item, _c) in enumerate(zip(items, unread)):
            st = _history_statements(entry, item[HISTORY], alert if isinstance(alert, dict) else {}, got["groups"])
            for part in ("rows", "reach") if st else ():
                units.append({"check": HISTORY_CHECK, "id": f"KE:{entry['id']}", "kind": "known_env", "entity": entry["id"],
                              "entry": entry["id"], "index": i, "part": part, "statement": st[part], "window_start": st["lo"],
                              "window": f"{st['lo']} – {st['hi']}", "arg": item[HISTORY],
                              "identity": f"{HISTORY_CHECK} @ entry:{entry['id']}.{i}.{part}", "playbook": "known_env",
                              "question": (f"did `{entry['id']}` run on {item[HISTORY]['at_least']} of the {item[HISTORY]['days']} days "
                                           f"before this alert, on rows that reached the platform before it?"
                                           if part == "rows" else
                                           "how far back does the tenant's lake hold what reached it before this alert?")})
    return units


def _rows_of(out) -> list | None:
    """The lake rows of a unit's answer as dicts; None when it did not answer."""
    if not isinstance(out, dict) or out.get("error") or out.get("not_run") or out.get("query_rejected") or out.get("degraded"):
        return None
    got = out.get("check_rows")
    if not isinstance(got, dict) or not isinstance(got.get("rows"), list):
        return None
    cols = [str(c) for c in got.get("columns") or []]
    return [x if isinstance(x, dict) else dict(zip(cols, x)) for x in got["rows"]]


def _judge_history(arg: dict, hi: str, rows: list | None, reach: list | None, task_id) -> dict:
    """One history check from its two answers. Enough prior days is a pass, citing the lines; too few, on a lake that reaches back
    far enough to have shown them, a fail with nothing to cite; otherwise UNVERIFIED. Lines that reached the platform after the
    alert count for nothing and are said."""
    base = {"check": HISTORY, "rows": [], HISTORY: "read", "lines": [], "task_id": task_id, "where": _HISTORY_FILE}
    if rows is None or reach is None:
        return dict(base, result=UNVERIFIED, why="the lake did not answer its statement")
    def arrived(r) -> bool:
        return str(r.get("arrived_before")).strip().lower() in ("1", "true")
    late = sum(int(r.get("records") or 0) for r in rows if not arrived(r))
    said = f"; {late} record(s) dated before the alert reached the platform after it, and do not count" if late else ""
    sched, days, kept = arg.get("schedule"), set(), []
    first = entity_scope.parse_ts(hi)
    tonight = (_in_schedule(first, sched)[1] if sched else first.date()) if first is not None else None
    for r in rows:
        a, b = entity_scope.parse_ts(r.get("first_seen")), entity_scope.parse_ts(r.get("last_seen"))
        if not arrived(r) or a is None or b is None:
            continue
        if sched:
            (ok_a, night, _l), (ok_b, _n, _m) = _in_schedule(a, sched), _in_schedule(b, sched)
            if not (ok_a and ok_b):
                continue
        else:
            night = a.date()
        if night == tonight:
            continue
        days.add(night)
        kept.append(r)
    want = int(arg["at_least"])
    if len(days) >= want:
        return dict(base, result=PASS, lines=kept, why=f"seen on {len(days)} of the {arg['days']} days before this alert, at least "
                                                        f"{want} declared" + said)
    earliest = entity_scope.parse_ts((reach[0] if reach else {}).get("earliest"))
    if earliest is None or first is None or (first - earliest).days < want:
        return dict(base, result=UNVERIFIED, why=f"seen on {len(days)} day(s), and the lake holds too little that arrived before this "
                                                 f"alert to show {want}" + said)
    return dict(base, result=FAIL, why=f"seen on {len(days)} of the {arg['days']} days before this alert, fewer than the {want} declared"
                                       + said)


def take_history(record: dict, units: list, outs: list) -> dict:
    """The record, in place, with what its history statements answered: each check judged, its entry and the record combined again."""
    r = record if isinstance(record, dict) else {}
    byk = {(u["entry"], u["index"], u["part"]): (u, o) for u, o in zip(units or [], outs or [])}
    for m in r.get("matched") or []:
        unread = [c for c in m.get("checks") or [] if c.get(HISTORY) == "unread"]
        for i, c in enumerate(unread):
            pair = byk.get((m.get("id"), i, "rows")), byk.get((m.get("id"), i, "reach"))
            if None in pair:
                continue
            (u, o), (_u, o2) = pair
            c.clear()
            c.update(_judge_history(u["arg"], u["window"].split(" – ")[1], _rows_of(o), _rows_of(o2),
                                    o.get("task_id") if isinstance(o, dict) else None))
        m["result"] = _combine(c["result"] for c in m.get("checks") or [])
    if r.get("matched"):
        r["result"] = overall(m["result"] for m in r["matched"])
        r["would"] = "the path the gate chose: a history is read by the case's run, after it"
    return r


def read_history(record: dict, alert: dict, run) -> dict:
    """`take_history` over what `run(units)` answers, in place; with nothing to read, nothing is asked. The lifecycle
    floor is read again over the combined results, so the stored one never predates them, and `would` (which the
    ledger and the Triage note print) says it with its reason code."""
    units = history_units(record, alert)
    if not units:
        return record
    r = take_history(record, units, run(units))
    if isinstance(r, dict) and r.get("matched"):
        floor = r["lifecycle_floor"] = sop_dag.lifecycle_floor(r, alert if isinstance(alert, dict) else {})
        if floor.get("code"):
            r["would"] = f"{r.get('would')} — `{floor['code']}`: {floor['why']}"
    return r


def own_rows_only(record: dict) -> int:
    """How many of a record's results rest on rows in hand alone: what `evidence_matrix` leaves undecided on a hunt's alert."""
    return sum(c.get("result") in (PASS, FAIL) and c.get("check") != HISTORY
               for m in (record or {}).get("matched") or [] for c in m.get("checks") or [])


def failed(alert: dict, why: str, source: str = "bridge") -> dict:
    """The record of an assessment that raised: UNVERIFIED, never a pass or a no-match."""
    rec = {"stage": STAGE, "source": source, "tenant": str((alert or {}).get("tenant_id") or ""),
           "file": "", "declared": 0, "in_scope": 0, "matched": [], "near": [], "inactive": [],
           "problems": [f"the assessment failed: {why}"], "result": UNVERIFIED}
    rec["lifecycle_floor"] = sop_dag.lifecycle_floor(rec, alert or {})
    rec["would"] = _would(UNVERIFIED, alert or {}, [], rec["lifecycle_floor"])
    return rec


def declared(tenant: str, row: dict, alert: dict | None = None) -> str:
    """`declared: <entry id>` when an active entry of the tenant matches this record and its scope
    names the alert's detection; otherwise `not declared`, with why. Never "benign"."""
    if not tenant:
        return "not declared"
    got = entries(tenant)
    hits = [e for e in got["active"] if matches(e, row or {}, got["groups"])[0]]
    for e in hits:
        if alert is None or in_scope(e, alert):
            return f"declared: {e['id']}"
    if hits:
        e = hits[0]
        return (f"not declared for this detection — entry `{e['id']}` declares it for "
                + "; ".join(f"{k} {', '.join(v)}" for k, v in (e.get("scope") or {}).items()))
    if got["problems"]:
        return f"not declared — tenant `{tenant}`'s declarations have problems: {got['problems'][0]}"
    return "not declared"



def counts(record: dict) -> dict:
    by = {PASS: 0, FAIL: 0, UNVERIFIED: 0}
    for m in (record or {}).get("matched") or []:
        by[m.get("result")] = by.get(m.get("result"), 0) + 1
    return by


def summary(record: dict) -> str:
    """The ledger step's and the bridge log's one line."""
    r = record or {}
    hits = ", ".join(f"{m['id']} {m['result']}" for m in r.get("matched") or []) or "none"
    return (f"KE: {r.get('file') or '—'} {r.get('declared', 0)} active · "
            f"{r.get('in_scope', 0)} in scope · matched {hits} · result {r.get('result')} · "
            f"{len(r.get('problems') or [])} declaration problem(s) · KE2 would take {r.get('would')}")


def ledger_fields(record: dict) -> dict:
    r = record or {}
    by = counts(r)
    return {"ke_source": str(r.get("source") or ""), "ke_result": str(r.get("result") or ""),
            "ke_declared": int(r.get("declared") or 0), "ke_in_scope": int(r.get("in_scope") or 0),
            "ke_matched": len(r.get("matched") or []), "ke_pass": by[PASS], "ke_fail": by[FAIL],
            "ke_unverified": by[UNVERIFIED], "ke_problems": len(r.get("problems") or []),
            "ke_entries": {m["id"]: m["result"] for m in r.get("matched") or []},
            "ke_history": sum(c.get(HISTORY) == "read" for m in r.get("matched") or [] for c in m.get("checks") or []),
            "ke_would": str(r.get("would") or "")}


def _tick(text) -> str:
    return str(text).replace("`", "'")


_EVENTS_FILE = "the case's contributing-events evidence file"
BENIGN_READING = "a benign reading, tested on this case's rows"


def triage_md(record: dict, alert: dict, room: int) -> list:
    """The Triage note's known-environment section within `room` characters. Each row an entry's
    checks judged is shown whole or left out whole with where it is."""
    r = record or {}
    took = r.get(TOOK)
    head = ["", "## 5. Known environment — " + (f"KE2 {_tick(took)}" if took else BENIGN_READING), "",
            "_Code matched this alert against the tenant's declared known environment and ran each "
            "matched entry's checks over the rows in hand: the alert and its contributing events. A "
            "match is a benign hypothesis to test, never a verdict; a check that could not decide is "
            "UNVERIFIED, never a pass. A check that passed or failed on rows past the alert fills that "
            "reading's cell in the verdict rule's matrix, citing them; one limited to the alert's own rows is recorded and is not "
            "evidence; a pass never decides alone. "
            + ("" if took else "Nothing here changed the queue or the band. ") + "The plan was not given it._  ", "",
            f"**Declarations:** `{r.get('file') or '—'}` · {r.get('declared', 0)} active entr(ies) · "
            f"{r.get('in_scope', 0)} in scope for this detection · {len(r.get('matched') or [])} matched · "
            f"**result: {r.get('result')}** · computed by {r.get('source')}  ",
            f"**KE2 took:** {_tick(took)}  " if took else f"**KE2 would take:** {r.get('would')}  "]
    for p in r.get("problems") or []:
        head.append(f"- declaration problem (entry refused): {_tick(p)}")
    for m in r.get("matched") or []:
        head += ["", f"**Benign hypothesis `KE:{m['id']}`** — {_tick(m.get('cause'))} (owner "
                     f"{_tick(m.get('owner'))}) · **{m['result']}**  "]
        for c in m.get("checks") or []:
            at = f" · rows {', '.join(map(str, c['rows']))}" if c.get("rows") else ""
            head.append(f"- `{c['check']}` — **{c['result']}** — {_tick(c.get('why'))}{at}")
            for line in c.get("lines") or []:
                head.append("  - " + _tick(json.dumps(line, ensure_ascii=False, default=str)))
            for inv in c.get("inventory") or []:
                head.append(f"  - inventory `{_tick(inv['host'])}`: {inv['inventory']} · products "
                            f"{', '.join(map(_tick, inv['products'])) or '—'} · vendors "
                            f"{', '.join(map(_tick, inv['vendors'])) or '—'}")
    if r.get("near"):
        head += ["", "**In scope, not matched:**"]
        head += [f"- `{n['id']}` — {_tick(n['why'])}" for n in r["near"]]
    if r.get("inactive"):
        head += ["", "**Off:** " + " · ".join(f"`{i['id']}` {i['state']}" for i in r["inactive"])]
    refs = _refs(ref for m in r.get("matched") or [] for c in m.get("checks") or []
                 for ref in c.get("rows") or [])
    rows = []
    for ref in refs:
        row = judged_row(alert, ref)
        where = "the alert in the Evidence Appendix note" if ref == "alert" else _EVENTS_FILE
        if row is None:
            rows.append(([f"- row {ref}: not in this copy of the alert — {where} holds it"], None))
            continue
        text = json.dumps(row, ensure_ascii=False, default=str)
        rows.append(([f"- row {ref}: {omitted(len(text), where)}"],
                     [f"- row {ref}:", "  ```json", "  " + text, "  ```"]))
    title = ["", "**Rows the checks judged** (whole, or left out whole with where they are):"] if rows else []
    chosen = [short for short, _full in rows]
    total = _cost(head + title) + sum(_cost(c) + 1 for c in chosen)
    for i, (short, full) in enumerate(rows):
        if full is not None and total - _cost(short) + _cost(full) <= room:
            total += _cost(full) - _cost(short)
            chosen[i] = full
    lines = head + title + [ln for c in chosen for ln in c]
    if _cost(lines) <= room:
        return lines
    short = head[:8] + ["**Not shown:** this note is at its size ceiling — the `known_env` ledger step of "
                        "this run carries the counts.  "]
    return short if _cost(short) <= room else []


def _cost(lines) -> int:
    """The length of `lines` joined by newlines."""
    return max(0, sum(len(x) + 1 for x in lines) - 1)


def _own(alert: dict) -> dict:
    """The alert's own fields: its events, members and this record are shown on their own."""
    return {k: v for k, v in alert.items() if k not in ("contributing_events", "campaign_member_alerts", KEY)}
