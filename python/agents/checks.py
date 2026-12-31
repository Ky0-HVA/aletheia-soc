"""The check catalogue: the questions code asks the stores, each written once and named by its id.

A check (agents/playbooks/checks/*.yaml) says what it asks (`question`), of which kind of entity
(`applies_to`), on which host role (`role`), which log sources can answer it (`needs`, any one of
them: without all of them the answer is BLIND, never "none"), its statement (`sql` over the lake),
how code reads the lake rows into facts (`reads`), and which reading those facts support or refute.
A base playbook names its checks by id (`checks:`) and the rules that open another playbook from a
fact (`branches:`); a domain file marked `context: true` runs for every case, first.

CODE writes every statement, never a model: `{entity}` becomes the case's entry through
`entity_table.judge` — the gate a planner's statement passes, so an entry standing alone asks every
column that holds its kind and a value is escaped for its store — `{entity.src}`/`{entity.dst}` the
entry as one end of a connection (`SIDES`), a workload's `{entity}` and `{workload}` each source's own
`raw` keys (`WORKLOAD`), `{list:<list>.<field>}` a code-owned list (lists.yaml)
written out as literals, `{window}` the incident window (`entity_scope.incident_span`; `first_seen`
on `{processes}`), `{baseline}` the `baseline_days` before it, by the host's role; `{events}` and
`{processes}` stay for the lake tool. Each name is replaced exactly, never by `str.format`: the
statements hold braces of their own. `scan_urgency` and `tool_features` turn the facts into a judgement's inputs (`brief`).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import timedelta
from urllib.parse import urlparse

from agents import (attack_chains, case_literals, check_sql, content, crown_jewels, entity_scope, entity_table,
                    hypotheses, known_env, mechanisms, playbooks, response_actions, reused_rows, source_systems,
                    task_kind)

log = logging.getLogger("aletheia.checks")

SIDES = {"{entity.src}": {"ip": ("src_ip",), "host": ("src_hostname", "hostname")},
         "{entity.dst}": {"ip": ("dst_ip",), "host": ("dst_hostname", "hostname")}}
OWN_ADDRESS = {"hostname": "device_ip", "{entity.src}": "src_ip", "{entity.dst}": "dst_ip"}
_OWN_HOST = re.compile(r"(?<![\w.])hostname = \{entity\}")
WORKLOAD = {
    "k8s_audit": ("JSONExtractString(raw, 'objectRef', 'namespace')",
                  (("JSONExtractString(raw, 'objectRef', 'name')", "template"),
                   ("JSONExtractString(raw, 'requestObject', 'metadata', 'generateName')", "prefix"))),
    "falco": ("JSONExtractString(raw, 'output_fields', 'k8s.ns.name')",
              (("JSONExtractString(raw, 'output_fields', 'k8s.pod.name')", "pod"),)),
    "k8s_pod": ("JSONExtractString(raw, 'kubernetes', 'pod_namespace')",
                (("JSONExtractString(raw, 'kubernetes', 'pod_name')", "pod"),)),
}
WORKLOAD_FUNCTIONS = ("JSONExtractString", "startsWith", "substring", "length", "match")
CHECK_FUNCTIONS = ("match", "has", "extract", "extractAll")
GENERATED = "^(-[0-9]{1,10}|-[bcdfghjklmnpqrstvwxz0-9]{6,10})?(-[bcdfghjklmnpqrstvwxz0-9]{5}|-[0-9]{1,4})?-?$"
PLACEHOLDERS = ("{entity}", *SIDES, "{workload}", "{window}", "{baseline}", "{events}", "{processes}")
_ENTITY_NAMES = ("{entity}", *SIDES)
FLAGGED_COLUMNS = ("cmd_line", "process_name", "parent_process_name", "dst_ip", "rule_id")
_FLAGGED = re.compile(r"\{flagged:([a-z_]+)\}")
_SQL_FLAGGED = re.compile(r"\b([A-Za-z_]\w*)\s+(NOT\s+IN|IN)\s+\{flagged:([a-z_]+)\}", re.I)
_LIST = re.compile(r"\{list:([a-z_]+)\.([a-z_]+)\}")
_SQL_LIST = re.compile(r"\b(lower\([A-Za-z_]\w*\)|[A-Za-z_]\w*)\s+(NOT\s+IN|IN|ILIKE)\s+\{list:([a-z_]+)\.([a-z_]+)\}", re.I)
LIST_FIELDS = {"process": str, "marker": str, "flags": str, "domain": str, "app_id": str,
               "parent": str, "service_marker": str, "task_marker": str, "log_marker": str,
               "ports": int, "session": str, "helpers": str}
_ITEM_LABELS = ("name", "kind", "crown")
APPLIES_TO = {"host": ("host",), "user": ("user",), "ip": ("ip",), "domain": ("domain",),
              "url": (), "file": ("file", "hash"), "workload": (entity_table.WORKLOAD,),
              "swarm": (entity_table.SWARM,)}
SWARM_ACCEPTED = "outcome IN ('success', 'allowed')"
ROLES = ("endpoint", "server", "any")
SOURCES = {
    "on_host": "an endpoint control on the host itself (Sysmon or the Security log via Wazuh, an EDR, "
               "auditd)",
    "network": "connection records (class 4001) that name the host: a firewall, an IDS, the host's "
               "own network events",
    "domain_controller": "the domain controllers' Security log (Kerberos, directory changes)",
    "idp": "the identity provider's sign-in and admin log",
    "vpn": "the VPN concentrator's sign-ins",
    "m365": "the Microsoft 365 audit log",
    "targets": "the logon records of the machines it reached (their Security log via Wazuh, auditd)",
    "web": "the service's access log or the WAF/CDN in front of it (IIS, nginx/Apache, F5, Cloudflare)",
    "app_log": "the web application's own diagnostic log on the server (SharePoint ULS)",
    "agent_ledger": "the platform's own agents' reasoning ledger and the lake's query audit (tenant sys)",
    "cloud_audit": "the cloud or cluster control plane's audit log (CloudTrail, Azure Activity Log, Kubernetes "
                   "audit, vCenter events)",
    "saas_audit": "the SaaS suite's audit log (Microsoft 365 Unified Audit Log, Google Workspace Reports)",
    "mail_flow": "the mail platform's or gateway's message trace — sender, recipients, attachments, links; "
                 "no source ingests one today",
    "file_reads": "file-read auditing on the host — object access on the file (Security 4663 under a read SACL); "
                  "Sysmon records a file's creation, never a read",
    "image_loads": "image-load events (Sysmon event 7), which most Sysmon configurations leave out",
    "runtime": "a container runtime sensor's verdicts naming the pod a process ran in (Falco on the node)",
    "pod_log": "the pods' own stdout and stderr, collected with the pod's namespace and name (Kubernetes container "
               "logs)",
}
DIRECTORY_SOURCES = frozenset({"domain_controller", "idp", "m365", "saas_audit", "mail_flow"})
SOURCE_VANTAGES = mechanisms.SOURCE_VANTAGES
SOURCE_VENDORS = {
    "on_host": ("wazuh", "crowdstrike", "defender", "os_windows", "os_macos", "auditd"),
    "network": ("paloalto", "fortinet", "checkpoint", "junos", "cisco", "suricata", "f5", "crowdstrike", "defender",
                "wazuh", "os_windows"),
    "domain_controller": ("os_windows", "wazuh"),
    "idp": ("idp",),
    "vpn": ("vpn", "edge_vpn"),
    "m365": ("o365",),
    "targets": ("os_windows", "wazuh", "auditd", "os_linux"),
    "web": ("iis", "webproxy", "f5", "cloudflare", "coraza"),
    "app_log": ("sharepoint_uls",),
    "agent_ledger": ("audit_llm", "ch_audit"),
    "cloud_audit": ("cloudtrail", "azure", "k8s_audit", "vsphere"),
    "saas_audit": ("o365", "gworkspace"),
    "mail_flow": (),
    "file_reads": ("os_windows", "wazuh"),
    "image_loads": ("os_windows", "wazuh"),
    "runtime": ("falco",),
    "pod_log": ("k8s_pod",),
}
SOURCE_RECORDS = {"file_reads": "rule_id = 'win_eid_4663'", "image_loads": "rule_id = 'win_eid_7'"}
REWRITTEN = {"win_eid_4624": ("auth-success-windows", "auth-success-windows-network"),
             "win_eid_4625": ("auth-fail-windows",),
             "win_eid_5140": ("smb-session",), "win_eid_5145": ("smb-session",)}
TAKES = ("rows", "values", "sum", "max", "union", "new", "seen_before", "json", "lines", "escalations", "guessed")
BASELINE_TAKES = ("new", "seen_before")
LINE_COLUMNS = ("hostname", "line")
ESCALATION_COLUMNS = ("the pid", "the parent's pid", "the account", "the process", "when it was first seen")
_CHECK_KEYS = ("id", "question", "applies_to", "role", "needs", "baseline", "sql", "reads",
               "supports", "refutes", "stage", "bears", "mechanism", "proof_role", "scope_exempt")
_READ_KEYS = ("fact", "take", "column", "where", "in", "path", "since", "before")
BRANCH_ENTRIES = 3
BRANCH_KINDS = ("host", "user", "ip", entity_table.WORKLOAD)
TAIL_SLICE = 4
QUIET_SLICES = 2
NO_NEW_INFORMATION = "no new information"
DUPLICATES = "duplicates"
WINDOW_SEP = " – "
_REQUIRED = ("id", "question", "applies_to", "role", "needs", "reads", "supports", "refutes")
_ID = re.compile(r"[a-z_]+\.[a-z0-9_]+")
_BRACED = re.compile(r"\{[^{}]*\}")
LAKE_COLUMNS = case_literals.LAKE_COLUMNS



def _load() -> dict:
    """{"checks": {id: check}, "domains": {domain: file}, "order": [id…], "pairs": {id: check}} of the content
    bundle in force (`agents.content`), derived once per bundle. A domain file marked `pair: true` holds
    checks asked of a kill-chain stage, joined between two (`agents.causal_edges`): they are under
    `pairs`, never in the entity catalogue a playbook names. One marked `backward: true` holds checks asked of a value
    (`agents.backward_hunt`, `agents.named_values`), under `backward`, for the same reason."""
    bundle = content.current()
    got = bundle.derived.get("checks")
    if got is None:
        got = bundle.derived.setdefault("checks", _derive(bundle.layer("checks")))
    return got


def _derive(docs: dict) -> dict:
    """The catalogue `_load` returns, from the check layer's files."""
    out: dict = {"checks": {}, "domains": {}, "order": [], "dupes": [], "lists": {}, "pairs": {},
                 "pair_domains": {}, "backward": {}, "backward_domains": {}}
    for name, doc in sorted(docs.items()):
        if not isinstance(doc, dict):
            continue
        if isinstance(doc.get("lists"), dict):
            out["lists"].update(doc["lists"])
            continue
        domain = str(doc.get("domain") or name)
        pair = doc.get("pair") is True
        backward = doc.get("backward") is True
        (out["backward_domains"] if backward else out["pair_domains"] if pair else out["domains"])[domain] = doc
        for c in doc.get("checks") or []:
            cid = str(c.get("id") or "") if isinstance(c, dict) else ""
            if cid in out["checks"] or cid in out["pairs"] or cid in out["backward"]:
                out["dupes"].append(cid)
                continue
            if backward:
                out["backward"][cid] = dict(c, _domain=domain)
                continue
            if pair:
                out["pairs"][cid] = dict(c, _domain=domain)
                continue
            out["checks"][cid] = dict(c, _domain=domain)
            out["order"].append(cid)
    return out


def catalogue() -> dict:
    """{id: check}, in file order."""
    return _load()["checks"]


def pair_catalogue() -> dict:
    """{id: check} of the checks asked of a kill-chain stage and joined between two, in file order."""
    return _load().get("pairs") or {}


def pair_domain(domain: str) -> dict:
    """The domain file of pair checks named `domain`, {} when none loaded."""
    return (_load().get("pair_domains") or {}).get(domain) or {}


def backward_catalogue() -> dict:
    """{id: check} of the backward hunt's checks (`agents.backward_hunt`), in file order."""
    return _load().get("backward") or {}


def backward_domain(domain: str) -> dict:
    """The domain file of the backward hunt's checks named `domain`, {} when none loaded."""
    return (_load().get("backward_domains") or {}).get(domain) or {}


def check_named(cid) -> dict:
    """The check `cid` names, of any catalogue, {} when none holds it."""
    return catalogue().get(cid) or pair_catalogue().get(cid) or backward_catalogue().get(cid) or {}


def context_ids() -> list:
    """The checks every case runs first: those of each domain file marked `context: true`."""
    loaded = _load()
    ctx = {d for d, doc in loaded["domains"].items() if doc.get("context") is True}
    return [i for i in loaded["order"] if loaded["checks"][i]["_domain"] in ctx]


def host_role_config() -> dict:
    """The `host_role` domain file: the default hostname convention, baseline days and behaviour
    thresholds. A tenant's own convention is in its known-environment file (`known_env`)."""
    return _load()["domains"].get("host_role") or {}


def lists() -> dict:
    """{list: [item…]} — the code-owned lists (checks/lists.yaml)."""
    return _load().get("lists") or {}


def list_values(name: str, field: str) -> list:
    """The `field` values of every item of list `name`, each once, in file order."""
    out: list = []
    for item in lists().get(name) or ():
        for v in (item.get(field) or ()) if isinstance(item, dict) else ():
            if v not in out:
                out.append(v)
    return out


@content.pinned
def playbook_checks(categories) -> tuple:
    """(check ids, branches) every playbook in `categories` declares — base or attack — in order,
    each once; a branch carries the playbook that declared it."""
    ids: list = []
    branches: list = []
    for cat in categories or ():
        pb = playbooks.playbook_named(cat)
        for cid in pb.get("checks") or []:
            if cid not in ids:
                ids.append(cid)
        branches += [dict(b, playbook=cat) for b in pb.get("branches") or [] if isinstance(b, dict)]
    return ids, branches


PARENT_CHECKS = {"db_workers": ("web_attack.database_abuse",)}
PARENT_COLUMNS = ("parent_process_name", "parent")


@content.pinned
def parent_checks(alert: dict) -> tuple:
    """(check ids, branches) the case is owed for the parent its alert names, whatever raised it and whichever playbook
    guides it: a database server that started a program is read as one. The branches are those the endpoint playbook
    declares on the same checks."""
    parents = {p.lower() for column in PARENT_COLUMNS for p in flagged_values(alert, column)}
    ids = [cid for name, cids in PARENT_CHECKS.items() if parents & {str(v).lower() for v in list_values(name, "process")}
           for cid in cids]
    branches = playbook_checks(["endpoint"])[1] if ids else []
    return ids, [b for b in branches if (b.get("when") or {}).get("check") in ids]


def chain_stage_openings(alert: dict) -> list:
    """The attack playbooks a campaign's chain asks for: each stage of its matched chain (`attack_chains.match`)
    that no member detection evidenced, opened by code with the stage as the reason. A stage before or within
    what was seen happened undetected — hunt it; one after may still be coming — get ahead of it."""
    members = [m for m in (alert or {}).get("campaign_member_alerts") or [] if isinstance(m, dict)]
    m = attack_chains.match(members) if members else {}
    if not m.get("matched"):
        return []
    out = []
    for when, tactics in (("happened and no member detection evidenced it",
                           list(m.get("missing_before") or []) + list(m.get("missing_within") or [])),
                          ("may still be coming", list(m.get("missing_after") or []))):
        for t in tactics:
            for pb in playbooks.stage_playbooks(t):
                out.append({"from": f"chain:{m['chain']}", "open_playbook": pb, "stage": t, "decided_by": "code",
                            "open": True, "unread": [],
                            "why": f"{m['label']}: {attack_chains.TACTIC_NAMES.get(t, t)} ({t}) {when}"})
    return out


def _matching_stage_playbooks(tactic: str, base_set: set[str]) -> list[str]:
    out = []
    for pb in playbooks.stage_playbooks(tactic):
        surfaces = [str(s).strip() for s in (playbooks.playbook_named(pb).get("surfaces") or []) if str(s).strip()]
        if not base_set or not surfaces or (set(surfaces) & base_set):
            out.append(pb)
    return out


def reading_openings(readings, base_categories=None) -> list:
    """The attack playbooks the plan's malicious readings ask for: each stage a reading claims (`hypotheses.stages`),
    opened by code with the reading as the reason — the checks that test it. A benign reading claims none. A playbook
    is opened because a reading predicts what its checks look for, not because a fact could not be read."""
    base_set = {str(c).strip() for c in (base_categories or ()) if str(c).strip()}
    out = []
    for h in readings or []:
        if not isinstance(h, dict) or h.get("benign"):
            continue
        for t in h.get("stages") or []:
            for pb in _matching_stage_playbooks(t, base_set):
                out.append({"from": f"reading {h.get('id')}", "open_playbook": pb, "stage": t,
                            "hypothesis": str(h.get("id") or ""), "decided_by": "code", "open": True, "unread": [],
                            "why": f"{h.get('id')} claims {attack_chains.TACTIC_NAMES.get(t, t)} ({t}): "
                                   f"{h.get('claim') or ''}"})
    return out



def _fmt(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S")


def baseline_days(role: str) -> int:
    """How far back `{baseline}` reaches for a host of `role`; a role not decided reads as a server."""
    days = host_role_config().get("baseline_days") or {}
    return int(days.get(role) or days.get("unknown") or 30)


def _literal(value) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return entity_table.sql_literal(value)


def expand_lists(stmt: str) -> tuple:
    """(`stmt` with every list it names written out as literals, "" or why it cannot be):
    `col IN {list:…}` → `col IN ('a', 'b')`, `col ILIKE {list:…}` → `(col ILIKE '%a%' OR …)`."""
    bad: list = []

    def values(name: str, field: str) -> list:
        vals = list_values(name, field)
        if not vals:
            bad.append(f"`{{list:{name}.{field}}}` names no value — no such list or field")
        return vals

    def lake(m):
        col, op = m.group(1), re.sub(r"\s+", " ", m.group(2).upper())
        vals = values(m.group(3), m.group(4))
        if not vals:
            return m.group(0)
        if op != "ILIKE":
            return f"{col} {op} (" + ", ".join(_literal(v) for v in vals) + ")"
        if any(not isinstance(v, str) for v in vals):
            bad.append(f"`{{list:{m.group(3)}.{m.group(4)}}}` holds numbers, which ILIKE cannot match")
            return m.group(0)
        return "(" + " OR ".join(f"{col} ILIKE {_literal('%' + v + '%')}" for v in vals) + ")"

    out = _SQL_LIST.sub(lake, stmt)
    if not bad and _LIST.search(out):
        bad.append("a `{list:…}` stands where code writes none — after `<column> IN` / `NOT IN` / `ILIKE`")
    return out, (bad[0] if bad else "")


def flagged_values(alert: dict, column: str) -> list:
    """The distinct values the alert's own events (`entity_scope.own_events`) carry in `column`."""
    out: list = []
    for e in entity_scope.own_events(alert or {})["events"]:
        v = str(e.get(column) or "").strip() if isinstance(e, dict) else ""
        if v and v not in out:
            out.append(v)
    return out


def expand_flagged(stmt: str, alert: dict) -> tuple:
    """(`stmt` with each `<column> IN {flagged:<column>}` written as the alert's own values, "" or why it cannot be)."""
    if not _FLAGGED.search(stmt):
        return stmt, ""
    bad: list = []

    def lake(m):
        col = m.group(3)
        if col not in FLAGGED_COLUMNS:
            bad.append(f"`{{flagged:{col}}}` is not one of {', '.join(FLAGGED_COLUMNS)}")
            return m.group(0)
        vals = flagged_values(alert, col)
        if not vals:
            bad.append(f"the alert's own events carry no `{col}`")
            return m.group(0)
        op = re.sub(r"\s+", " ", m.group(2).upper())
        return f"{m.group(1)} {op} (" + ", ".join(_literal(v) for v in vals) + ")"
    out = _SQL_FLAGGED.sub(lake, stmt)
    if not bad and _FLAGGED.search(out):
        bad.append("a `{flagged:…}` stands where code writes none — after `<column> IN` / `NOT IN`")
    return out, (bad[0] if bad else "")


def own_ids(entry: dict, table: list) -> list:
    """The ids of a host entry's own addresses (`OWN_ADDRESS`) the table holds as query targets."""
    if entry.get("kind") != "host":
        return []
    held = {str(e.get("id")) for e in table or () if isinstance(e, dict) and e.get("kind") == "ip"
            and e.get("role") not in entity_table.NOT_A_TARGET}
    return [i for i in entry.get("addresses") or () if str(i) in held]


def names_of(entry: dict, table: list) -> list:
    """The values a rendered statement asks an entry by: its own, an account's aliases, a host's own addresses,
    and what one machine's account is asked with (its machine, or the id its source gives it)."""
    by_id = {str(e.get("id")): e for e in table or () if isinstance(e, dict)}
    got = [entry.get("value")] + [a.get("value") for a in entry.get("aliases") or () if isinstance(a, dict)]
    got += [by_id[i].get("value") for i in own_ids(entry, table)]
    scope = entry.get("machine") if isinstance(entry.get("machine"), dict) else {}
    got += [*(scope.get("names") or ()), *(scope.get("addresses") or ()), *(scope.get("uids") or ())]
    return list(dict.fromkeys(str(v) for v in got if v not in (None, "")))


def _own(column: str, ids: list) -> str:
    """A host's own addresses as one alternative on `column`, bounded by the incident window."""
    alt = " OR ".join(f"{column} = {{{i}}}" for i in ids)
    return f"({'(' + alt + ')' if len(ids) > 1 else alt} AND {{window}})"


def _sides(stmt: str, entry: dict, own=()) -> tuple:
    """(`stmt` with `{entity.src}`/`{entity.dst}` written as the columns that hold that end for the
    entry's kind, and a host asked by its own addresses `own` beside its name; "" or why the kind has
    no such end)."""
    tables = [t for t in LAKE_COLUMNS if t in stmt]

    def holds(col: str) -> bool:
        return bool(tables) and all(col in LAKE_COLUMNS[t] for t in tables)
    if own and holds(OWN_ADDRESS["hostname"]):
        stmt = _OWN_HOST.sub(lambda m: f"({m.group(0)} OR {_own(OWN_ADDRESS['hostname'], own)})", stmt)
    for name, by_kind in SIDES.items():
        if name not in stmt:
            continue
        cols = by_kind.get(str(entry.get("kind")))
        if not cols:
            return stmt, f"`{name}` is one end of a connection, which a {entry.get('kind')} is not"
        parts = [f"{c} = {{entity}}" for c in cols]
        if own and holds(OWN_ADDRESS[name]):
            parts.append(_own(OWN_ADDRESS[name], own))
        stmt = stmt.replace(name, parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")")
    return stmt, ""


def _named_by(vendor: str) -> str:
    """The condition a record of `vendor` holds when it names the workload `{entity}` (`WORKLOAD`)."""
    ns, names = WORKLOAD[vendor]
    me = "concat({entity}, '-')"
    alts = []

    def made(whole: str, maker: str) -> str:
        return f"startsWith({whole}, {maker}) AND match(substring({whole}, length({maker})), '{GENERATED}')"
    for name, how in names:
        rec = f"concat({ns}, '/', {name})" if how == "prefix" else f"concat({ns}, '/', {name}, '-')"
        either = [f"({made(rec, me)})"] + ([f"({made(me, rec)})"] if how != "pod" else [])
        alts.append(f"({name} != '' AND ({' OR '.join(either)}))" if how == "prefix" else " OR ".join(either))
    return " OR ".join(alts)


def _workload(stmt: str, check: dict, entry: dict) -> tuple:
    """(`stmt` with `{entity}` of a workload written as each source the check needs naming it, and `{workload}` as
    the one a row names; whether code wrote either; "" or why it cannot be)."""
    asked = entry.get("kind") == entity_table.WORKLOAD and "{entity}" in stmt
    if not asked and "{workload}" not in stmt:
        return stmt, False, ""
    vendors = list(dict.fromkeys(v for n in check.get("needs") or () for v in SOURCE_VENDORS.get(n, ())
                                 if v in WORKLOAD))
    if not vendors:
        return stmt, True, "no source it needs names a workload (`WORKLOAD`)"
    if "{workload}" in stmt:
        if len(vendors) > 1:
            return stmt, True, f"`{{workload}}` is one source's, and it needs {', '.join(vendors)}"
        ns, names = WORKLOAD[vendors[0]]
        stmt = stmt.replace("{workload}", f"concat({ns}, '/', {names[0][0]})")
    if asked:
        stmt = stmt.replace("{entity}", "(" + " OR ".join(_named_by(v) for v in vendors) + ")")
    return stmt, True, ""


def render(check: dict, entry: dict, table: list, alert: dict, role: str = "unknown") -> dict:
    """{"ch": statement, "why": {"ch": reason}, "baseline_from": the baseline window's start, only where the
    statement reads `{baseline}`} for one check and one entry of the case's entity table: the check's `sql`, written
    as Kira's own statement is written and held to the same gates — the lake's standard phraseology over the lake's
    columns and `CHECK_FUNCTIONS`, then `entity_table.judge`. A statement that fails one is not rendered, and `why` says
    which. One code wrote a workload's expressions into (`_workload`) may call the functions they call, and no other."""
    out: dict = {"why": {}}
    template = check.get("sql")
    if not template:
        return out
    lo, hi = entity_scope.incident_span(alert)
    stmt, why = expand_lists(str(template))
    if why:
        return dict(out, why={"ch": ("list", why)})
    stmt, why = expand_flagged(stmt, alert)
    if why:
        return dict(out, why={"ch": ("flagged", why)})
    stmt, why = _sides(stmt, entry, own_ids(entry, table))
    if why:
        return dict(out, why={"ch": ("side", why)})
    stmt, wrote, why = _workload(stmt, check, entry)
    if why:
        return dict(out, why={"ch": ("workload", why)})
    if entry.get("kind") == entity_table.SWARM and "{entity}" in stmt:
        stmt = stmt.replace("{entity}", SWARM_ACCEPTED)
    fns = WORKLOAD_FUNCTIONS if wrote else CHECK_FUNCTIONS
    if lo is None:
        return dict(out, why={"ch": ("no-window", "the alert carries no time to bound the incident window by")})
    col = "first_seen" if "{processes}" in stmt and "{events}" not in stmt else "time"
    start = lo - timedelta(days=baseline_days(role))
    if "{baseline}" in stmt:
        out["baseline_from"] = _fmt(start)
    stmt = (stmt.replace("{window}", f"{col} BETWEEN '{_fmt(lo)}' AND '{_fmt(hi)}'")
            .replace("{baseline}", f"{col} BETWEEN '{_fmt(start)}' AND '{_fmt(lo)}'"))
    stmt = stmt.replace("{entity}", "{" + str(entry.get("id")) + "}").strip()
    say = case_literals.phraseology(stmt, LAKE_COLUMNS, fns)
    if say:
        out["why"]["ch"] = ("say-again", f"outside the lake's standard phraseology — {say}")
        return out
    got = entity_table.judge(stmt, table, "ch")
    if got["faults"]:
        f = got["faults"][0]
        out["why"]["ch"] = (str(f.get("code")), str(f.get("why")))
        return out
    say = case_literals.phraseology(got["statement"], LAKE_COLUMNS, fns)
    if say:
        out["why"]["ch"] = ("say-again", f"written out, outside the standard phraseology — {say}")
        return out
    out["ch"] = got["statement"]
    return out



def _json_at(text, paths) -> list:
    try:
        doc = json.loads(text) if isinstance(text, str) else text
    except (TypeError, ValueError):
        return []
    for p in paths or ():
        cur = doc
        for k in str(p).split("/"):
            cur = cur.get(k) if isinstance(cur, dict) else None
        if cur not in (None, ""):
            return [cur]
    return []


def in_time(rows: list, rd: dict, window_start) -> list:
    """The rows a read keeps by time: those whose `since` column is at or after the incident window's start, and
    whose `before` column is before it. `window_start` is parsed."""
    for key, kept in (("since", lambda t: t >= window_start), ("before", lambda t: t < window_start)):
        if rd.get(key):
            at = [(r, entity_scope.parse_ts(r.get(rd[key]))) for r in rows]
            rows = [r for r, t in at if t is not None and kept(t)]
    return rows


def facts(check: dict, columns, rows, window_start=None) -> dict:
    """{`<check id>.<fact>`: value} — what `reads` makes of the lake rows a check returned. A value
    is a number or a list; a fact over a column the rows lack is left out, never zero. A `hostname` that names the
    device a sensor's row was written by (`source_systems.reporter`) is no machine the row reached, so no value."""
    cols = [str(c) for c in columns or ()]
    recs = [dict(zip(cols, r)) if not isinstance(r, dict) else r for r in rows or ()]
    out: dict = {}
    for rd in check.get("reads") or ():
        names = rd.get("column")
        names = [str(n) for n in (names if isinstance(names, list) else [names] if names else [])]
        where = rd.get("where") or {}
        if any(n not in cols for n in names) or (recs and any(k not in cols for k in where)):
            continue
        keep = [r for r in recs if all(str(r.get(k)) in {str(v) for v in vs}
                                       for k, vs in where.items())]
        if rd.get("since") or rd.get("before"):
            ws = entity_scope.parse_ts(window_start)
            if ws is None or any(str(rd[k]) not in cols for k in ("since", "before") if rd.get(k)):
                continue
            keep = in_time(keep, rd, ws)
        take = rd.get("take")
        if take == "rows":
            val = len(keep)
        elif take in ("values", "union", "json"):
            seen: list = []
            for r in keep:
                watched = source_systems.reporter(r) if "hostname" in names else ""
                for n in names:
                    v = None if watched and n == "hostname" else r.get(n)
                    items = (_json_at(v, rd.get("path")) if take == "json" else
                             list(v) if take == "union" and isinstance(v, (list, tuple)) else [v])
                    for x in items:
                        if x not in (None, "") and x not in seen and (
                                not rd.get("in") or str(x) in {str(i) for i in rd["in"]}):
                            seen.append(x)
            val = seen
        elif take in ("sum", "max"):
            nums = [float(r.get(names[0])) for r in keep
                    if isinstance(r.get(names[0]), (int, float)) and not isinstance(r.get(names[0]), bool)]
            val = (sum(nums) if take == "sum" else max(nums, default=0)) if nums else 0
            val = int(val) if float(val).is_integer() else val
        elif take in ("new", "seen_before"):
            ws = entity_scope.parse_ts(window_start)
            if ws is None:
                continue
            seen_at = [entity_scope.parse_ts(r.get(names[0])) for r in keep]
            val = sum(1 for t in seen_at if t is not None and (t >= ws if take == "new" else t < ws))
        elif take == "lines":
            if any(c not in cols for c in LINE_COLUMNS):
                continue
            val = _lines(keep, names)
        elif take == "escalations":
            val = _escalations(keep, names, rd.get("in") or ())
        else:
            continue
        out[f"{check['id']}.{rd['fact']}"] = val
    return out


def _escalations(recs: list, names: list, above_all) -> list:
    """Each process that ran as an account of `above_all` (SYSTEM, root) with a parent, the latest row of its parent
    pid no later than it, that ran as another: `<parent's account> → <account>: <process>`, once each. The account
    changed, whatever the tool was called; a parent not on the rows says nothing, and a machine account is SYSTEM."""
    pid, ppid, user, proc, seen = names
    top = {str(x).lower() for x in above_all}

    def bare(row) -> str:
        return str(row.get(user) or "").rsplit("\\", 1)[-1].strip()
    out: list = []
    for r in recs:
        if bare(r).lower() not in top:
            continue
        ups = [p for p in recs if str(p.get(pid)) == str(r.get(ppid)) and str(p.get(seen)) <= str(r.get(seen))]
        up = bare(max(ups, key=lambda p: str(p.get(seen)))) if ups else ""
        if up and up.lower() not in top and not up.endswith("$"):
            line = f"{up} → {bare(r)}: {r.get(proc)}"
            if line not in out:
                out.append(line)
    return out


def _line_of(text) -> dict:
    """`<time>|<event_id>|<rule_id>` as {time, event_id, rule_id}, each whole."""
    at, _, rest = str(text or "").partition("|")
    eid, _, rule = rest.partition("|")
    return {"time": at.strip(), "event_id": eid.strip(), "rule_id": rule.strip()}


def _lines(recs: list, names: list) -> list:
    """One line per value of `names` and host — `{value, host, time, event_id, rule_id, events}`, the earliest
    row's, `last` the latest one's when the rows carry `last_line` — in time order. A row holding no part of the
    value holds no line; a part it lacks is None, never dropped from the value."""
    by: dict = {}
    for r in recs:
        value = [None if r.get(n) in (None, "") else r.get(n) for n in names]
        if all(v is None for v in value) or not str(r.get("line") or "").strip():
            continue
        host = str(r.get("hostname") or "")
        first = _line_of(r.get("line"))
        last = _line_of(r.get("last_line")) if r.get("last_line") not in (None, "") else None
        n = r.get("events")
        n = int(n) if isinstance(n, int) and not isinstance(n, bool) or str(n).isdigit() else 1
        key = (json.dumps(value, default=str, ensure_ascii=False), host.lower())
        got = by.get(key)
        if got is None:
            by[key] = dict(first, value=value, host=host, events=n, **({"last": last} if last else {}))
            continue
        got["events"] += n
        if first["time"] < got["time"]:
            got.update(first)
        if last and (not got.get("last") or last["time"] > got["last"]["time"]):
            got["last"] = last
    return sorted(by.values(), key=lambda x: (x["time"], x["host"]))


def _size(value) -> float:
    return len(value) if isinstance(value, (list, tuple, set)) else float(value or 0)



_NOT_ASSESSED = ("subnet role — soc.assets holds no host's own address and soc.network_flows is not "
                 "granted to agent_reader_role: no topology by subnet")


def _convention(tenant: str) -> tuple:
    """The tenant's declared {server, endpoint} pair, which replaces the default whole."""
    own = known_env.hostname_convention(str(tenant or ""))
    if own:
        return own, f"tenant {tenant}'s declared convention"
    default = (host_role_config().get("hostname_convention") or {}).get("default") or {}
    return default, "the default convention"


def host_role(host: str, tenant: str = "", known: dict | None = None) -> dict:
    """{role, confidence, method, evidence, not_assessed} for one host: `role` is server, endpoint,
    dual or unknown, decided by the tenant's hostname convention first and then by the behaviour
    facts `known` holds (`host_role.*`, from `facts`). A behaviour that contradicts the name — a
    workstation serving others, a server someone works at every day — or behaviour of both kinds is
    `dual`: a red finding, and a response task to separate the roles."""
    cfg = host_role_config()
    th = cfg.get("behaviour") or {}
    label = str(host or "").strip().lower().split(".", 1)[0]
    patterns, whose = _convention(tenant)
    named, evidence = "", []
    for role in ("server", "endpoint"):
        pat = patterns.get(role)
        if pat and label and re.search(pat, label, re.I):
            named = role
            evidence.append(f"hostname `{label}` matches the {role} pattern `{pat}` ({whose})")
            break
    k = known or {}

    def got(fact):
        return k.get(f"host_role.{fact}")

    server, person = [], []
    if got("service_processes.services"):
        server.append(f"runs service processes: {', '.join(map(str, got('service_processes.services')))}")
    if _size(got("dc_kerberos.tickets")) > 0:
        server.append(f"issued {got('dc_kerberos.tickets')} Kerberos ticket(s): a domain controller")
    if _size(got("inbound_services.max_peers")) >= th.get("inbound_peers", 3):
        server.append(f"{got('inbound_services.max_peers')} peers connect in to one service port "
                      f"({', '.join(map(str, got('inbound_services.service_ports') or []))})")
    if _size(got("accounts_and_hours.accounts")) >= th.get("many_accounts", 5):
        server.append(f"{got('accounts_and_hours.accounts')} distinct accounts log on")
    if _size(got("accounts_and_hours.hours")) >= th.get("round_the_clock_hours", 18):
        server.append(f"logons in {_size(got('accounts_and_hours.hours')):.0f} distinct hours of the day")
    if (_size(got("logon_mechanism.network_logons")) >= th.get("network_logons", 20)
            and not _size(got("logon_mechanism.interactive_days"))):
        server.append(f"{got('logon_mechanism.network_logons')} network logons and no console logon")
    if _size(got("logon_mechanism.interactive_days")) >= th.get("interactive_days", 3):
        person.append(f"console logons on {got('logon_mechanism.interactive_days')} day(s)")
    read = any(key.startswith("host_role.") for key in k)
    if server or person:
        evidence += [f"behaviour: {s}" for s in server + person]
    serves, used = bool(server) or named == "server", bool(person) or named == "endpoint"
    if (server and person) or (named == "server" and person) or (named == "endpoint" and server):
        role = "dual"
    elif serves:
        role = "server"
    elif used:
        role = "endpoint"
    else:
        role = "unknown"
    method = "+".join(m for m, on in (("hostname", bool(named)), ("behaviour", bool(server or person)))
                      if on) or "none"
    side = server if role == "server" else person if role == "endpoint" else server + person
    if role == "unknown":
        confidence = "none"
    elif role == "dual":
        confidence = "high" if server and person else "medium"
    elif named == role and side:
        confidence = "high"
    else:
        confidence = "high" if len(side) >= 2 else "medium" if (side or named) else "low"
    if not named:
        evidence.insert(0, f"hostname `{label or '?'}` matches neither pattern of {whose}")
    if not read:
        evidence.append("behaviour not read yet: the host_role checks below would read it")
    return {"host": str(host or ""), "role": role, "confidence": confidence, "method": method,
            "evidence": evidence, "behaviour_read": read, "not_assessed": [_NOT_ASSESSED]}


def role_tasks(record: dict) -> list:
    """[(title, description)] — a `[Response]` task advising to separate the roles of each host found
    dual FROM ROWS. A name alone never is: a convention is the estate's claim about itself."""
    out = []
    for r in (record or {}).get("roles") or []:
        if r.get("role") != "dual" or "behaviour" not in str(r.get("method")):
            continue
        host = r.get("host") or "?"
        out.append((task_kind.title(task_kind.RESPONSE, f"Lessons: separate the server and workstation roles of {host}"),
                    f"`{host}` is used as a workstation and also serves other machines, so a "
                    f"compromise of the person's session reaches every machine that depends on the "
                    f"service. Move the service to a dedicated server, or stop daily interactive use. "
                    f"Advice only — nothing was changed.\n\nEvidence:\n"
                    + "\n".join(f"- {e}" for e in r.get("evidence") or [])))
    return out



_URGENCY_KEYS = ("precise_pairs", "sweep_ports", "sweep_hosts", "open_share", "blocked_share")
_FOLLOW_UP = ("lateral_movement.logons_from_address.targets", "lateral_movement.logons_from_host.targets")
_RECOMMEND = {
    "urgent": "Raise the priority band and isolate the source now: a precise scan means "
              "the attacker already knows where to go.",
    "recon": "Normal priority: the source is still exploring. Follow what it reaches next.",
    "undetermined": "Code cannot separate a precise scan from a sweep on the facts read: the agent "
                    "judges from the facts below and names the ones it used."}


def service_of(port) -> dict:
    """{port, name, crown} of the service the port map names, {port} alone when none does."""
    try:
        p = int(port)
    except (TypeError, ValueError):
        return {"port": port}
    for item in lists().get("services") or ():
        if p in (item.get("ports") or ()):
            return {"port": p, "name": item.get("name"), "crown": item.get("crown") or ""}
    return {"port": p}


def _label(name) -> str:
    """A target as compared across records: an address as written, a name by its first label."""
    s = str(name or "").strip().lower()
    return s if re.fullmatch(r"[\d.]+|[0-9a-f:]+", s) else s.split(".", 1)[0]


def _crown_targets(names, open_ports, tenant: str = "") -> list:
    """What makes a scan's target a crown target: a name the TENANT declared or the telemetry
    infers (`crown_jewels`), or a crown service that answered."""
    out = []
    for n in names or ():
        for r in (crown_jewels.assess({"hostname": str(n), "tenant_id": tenant}).get("roles") or []):
            out.append(f"target `{n}` is a {r.get('label')} ({r.get('source')})")
            break
    for p in open_ports or ():
        s = service_of(p)
        if s.get("crown"):
            out.append(f"port {p} ({s['name']}) answered — a {s['crown']} service")
    return out


def scan_urgency(known: dict, tenant: str = "") -> dict:
    """A precise scan — few address:port pairs, hitting services that answer or crown
    targets — or one a logon onto a scanned target followed, is URGENT: the attacker already knows
    the estate. A sweep of every port or a whole range is RECON: still exploring. Anything else is
    UNDETERMINED and left to the agent. The thresholds are declared data (discovery_scan.yaml
    `urgency`); a fact or threshold not there decides nothing and is named in `missing`."""
    k = known or {}
    th = (_load()["domains"].get("discovery_scan") or {}).get("urgency") or {}

    def got(fact):
        return k.get(f"discovery_scan.{fact}")

    used = {f: k[f] for f in sorted(k) if f.startswith(("discovery_scan.", "lateral_movement.logons_from_"))}
    missing = [f"discovery_scan.reach.{f}" for f in ("pairs", "hosts", "ports") if got(f"reach.{f}") is None]
    missing += [f"urgency.{t}" for t in _URGENCY_KEYS if t not in th]
    base = {"facts": used, "thresholds": th, "missing": missing}
    if missing:
        return dict(base, urgency="undetermined", band="keep", rule="not assessed: facts or thresholds "
                    "missing", recommend=_RECOMMEND["undetermined"], targeted=[], broad=[], services=[],
                    crown=[], followed_by_logon=[])
    pairs, hosts, ports = (_size(got(f"reach.{f}")) for f in ("pairs", "hosts", "ports"))
    allowed, blocked = _size(got("services_probed.allowed")), _size(got("services_probed.blocked"))
    answered = allowed / (allowed + blocked) if allowed + blocked else None
    open_ports = got("services_probed.open_ports") or []
    names = got("targets.names") or []
    scanned = {_label(t) for t in list(got("targets.targets") or []) + list(names)}
    followed = sorted({str(t) for f in _FOLLOW_UP for t in (k.get(f) or []) if _label(t) in scanned})
    crown = _crown_targets(names, open_ports, tenant)
    precise = pairs <= th["precise_pairs"]
    opened = answered is not None and answered >= th["open_share"]
    refused = answered is not None and 1 - answered >= th["blocked_share"]
    targeted = [f"{pairs:.0f} address:port pairs ≤ {th['precise_pairs']}: precise"] if precise else []
    if opened:
        targeted.append(f"{answered:.0%} of the probes answered ≥ {th['open_share']:.0%}: it hit open "
                        f"services")
    targeted += crown + [f"`{t}` was scanned, then received a logon from the source" for t in followed]
    broad = []
    if ports >= th["sweep_ports"]:
        broad.append(f"{ports:.0f} distinct ports ≥ {th['sweep_ports']}: a port sweep")
    if hosts >= th["sweep_hosts"]:
        broad.append(f"{hosts:.0f} distinct hosts ≥ {th['sweep_hosts']}: a range sweep")
    if refused:
        broad.append(f"{1 - answered:.0%} of the probes refused ≥ {th['blocked_share']:.0%}: closed or "
                     f"filtered")
    if answered is None:
        broad.append("no probe outcome (allowed or blocked) recorded by these sources: whether the "
                     "services answered is unknown")
    if followed:
        urgency, rule = "urgent", "a scanned target then received a logon from the source"
    elif ports >= th["sweep_ports"] or hosts >= th["sweep_hosts"]:
        urgency, rule = "recon", "a sweep of every port or a whole range"
    elif precise and (opened or crown):
        urgency, rule = "urgent", "precise, and it hit open services or crown targets"
    elif crown and opened:
        urgency, rule = "urgent", "crown services answered"
    elif refused:
        urgency, rule = "recon", "mostly refused: closed or filtered"
    else:
        urgency, rule = "undetermined", "neither precise on open or crown services nor a sweep"
    return dict(base, urgency=urgency, band="raise" if urgency == "urgent" else "keep", rule=rule,
                recommend=_RECOMMEND[urgency], targeted=targeted, broad=broad, crown=crown,
                followed_by_logon=followed,
                services=[service_of(p) for p in got("services_probed.ports") or []])



_NAMED_BY = ("remote_tools", "vpn_overlay", "scanners", "capture_tools", "downloaders")
_URL = re.compile(r"https?://[^\s'\"<>|]+", re.I)


def _stem(name) -> str:
    base = re.split(r"[\\/]", str(name or "").strip().lower())[-1]
    return base.removesuffix(".mui").removesuffix(".exe")


def _marker_hit(marker: str, text: str) -> bool:
    return bool(re.search(".*".join(map(re.escape, marker.lower().split("%"))), text))


def _path_kind(path) -> str:
    p = str(path or "").lower().replace("\\", "/")
    if not p:
        return ""
    return next((str(i.get("name")) for i in lists().get("paths") or ()
                 if any(m in p for m in i.get("marker") or ())), "other")


def _urls(text) -> list:
    found = _URL.findall(str(text or "")) + re.findall(r"HostUrl=(\S+)", str(text or ""))
    return list(dict.fromkeys(u.rstrip(".,;)\\") for u in found))


def _list_hits(name: str, orig: str, cmd: str) -> tuple:
    """(name matches, command markers): where the running name or the built-with name is a listed
    process, and which listed markers and flags the command carries."""
    names, markers = [], []
    for lst in _NAMED_BY:
        for item in lists().get(lst) or ():
            procs = {str(p).lower() for p in item.get("process") or ()}
            names += [{"list": lst, "item": item.get("name"), "by": by}
                      for by, value in (("name", name), ("original name", orig))
                      if value and value.lower() in procs]
            markers += [{"list": lst, "item": item.get("name"), "marker": m}
                        for m in [*(item.get("marker") or ()), *(item.get("flags") or ())]
                        if cmd and _marker_hit(str(m), cmd.lower())]
    return names, markers


def _delivered(path: str, name: str, downloads) -> list:
    """The download rows that wrote this binary's path, or name it in what their command was given: the programs the line
    runs are taken out (curl did not bring curl, unless it was asked to), and the name is a word of its own and no
    directory (`sh` is not in `setup.sh`, nor `node` in `node_modules` or `versions/node/`)."""
    where = path.lower().replace("\\", "/")
    ran = re.compile(r"""^\s*(?:"[^"]*"|\S+)|(?:[|;&]|\s[-/]c)\s*["']?\S+""")
    word = re.compile(rf"(?<![a-z0-9.]){re.escape(name.lower())}(?![a-z0-9/\\]|_modules)")
    return [{"by": d.get("process_name"), "file": d.get("file_path"), "command": d.get("command"),
             "source": d.get("source"), "at": d.get("first_seen"),
             "urls": _urls(f"{d.get('command') or ''} {d.get('record') or ''}")}
            for d in downloads or ()
            if (where and str(d.get("file_path") or "").lower().replace("\\", "/") == where)
            or (name and word.search(ran.sub(" ", str(d.get("command") or "").lower())))]


def tool_features(binaries, downloads=(), spread=None, tenant: str = "", host: str = "",
                  alert: dict | None = None) -> list:
    """One feature record per binary — what identifies it beyond its name, for Kira and VERA to judge
: its hash for threat intel (a miss is unknown, never clean), the name it was
    built with against the name it runs under, the command's structure, its path and parent, what
    wrote it to disk and from where, and how far it is spread in the estate. `binaries` are rows of
    `tool.binaries` or `discovery_scan.scan_tool`, `downloads` rows of `tool.downloads`, `spread`
    {hash or name: {hosts, first_seen}} from `endpoint.file_spread` when read. Whether IT declared the
    binary is the tenant's known-environment answer for `host` and `alert`: `declared: <entry>` or
    `not declared`. A list match is a feature like the others: no record carries a verdict."""
    out = []
    for b in binaries or ():
        name, orig = str(b.get("process_name") or ""), str(b.get("original_file_name") or "")
        path, cmd = str(b.get("process_path") or ""), str(b.get("command") or b.get("cmd_line") or "")
        digest = str(b.get("process_hash") or b.get("file_hash") or "")
        names, markers = _list_hits(name, orig, cmd)
        delivered = _delivered(path, name, downloads)
        urls = _urls(cmd)
        seen = (spread or {}).get(digest) or (spread or {}).get(name)
        rec = {"binary": name, "path": path, "path_kind": _path_kind(path), "original_name": orig,
               "renamed": (_stem(orig) != _stem(name)) if orig and name else None, "hash": digest,
               "ti": ("look it up in threat intel — a miss is unknown, never clean" if digest
                      else "no hash recorded: threat intel cannot be asked"),
               "parent": b.get("parent_process_name") or "",
               "account": b.get("account") or b.get("user_name") or "",
               "launches": b.get("launches") or b.get("runs"), "first_seen": b.get("first_seen"),
               "name_matches": names, "command_markers": markers, "downloaded": delivered, "urls": urls,
               "url_hosts": sorted({urlparse(u).hostname or ""
                                    for u in urls + [x for d in delivered for x in d["urls"]]} - {""}),
               "estate": seen or "not read — endpoint.file_spread answers it for the hash or path"}
        rec["declared"] = known_env.declared(tenant, {
            "hostname": host or b.get("hostname"), "process_path": path, "process_hash": digest,
            "parent_process_name": rec["parent"]}, alert)
        rec["features"] = [f for f, on in (
            ("hash", bool(digest)), ("renamed", rec["renamed"] is True), ("path", bool(rec["path_kind"])),
            ("command structure", bool(markers)), ("name", bool(names)),
            ("download source", bool(delivered or urls)), ("parent", bool(rec["parent"])),
            ("estate spread", bool(seen))) if on]
        out.append(rec)
    return out



def host_control_only(check: dict, kind) -> bool:
    """Whether only the host's own endpoint control answers `check` on an entry of `kind`: the one case the entity graph
    can say a source is missing (`_blind`), since another source a check names may still hold the rows."""
    return set(check.get("needs") or ()) - set(SOURCE_RECORDS) == {"on_host"} and kind == "host"


def _blind(check: dict, entry: dict, nodes: dict) -> str:
    """Why the entry cannot be answered for want of a source, "" when not known to be missing — only
    a check the host's own control alone answers (`host_control_only`)."""
    if host_control_only(check, entry.get("kind")):
        node = nodes.get(str(entry.get("value") or "").lower())
        if isinstance(node, dict) and node.get("blind_spot"):
            return (f"needs {SOURCES['on_host']}, and the entity graph lists no endpoint control "
                    f"reporting on this host")
    return ""


def _render_checks(ids, ctx: dict, only=None) -> dict:
    """{rendered, unrendered, blind, skipped, no_entity, unscoped, missing, scope} for the checks `ids`, each
    rendered for every entry of the table it applies to — of the entries `only` names, when given. `scope`: each
    check and the entries it was rendered for, what the run owes a status (`_silent`). `unscoped`: each check and
    the account of its kind it was NOT asked of because the case names no machine for it (`ctx["unscoped"]`,
    `entity_table.machine_fault`) — a gap the record carries, never an entry the case does not have."""
    out: dict = {"rendered": [], "unrendered": [], "blind": [], "skipped": [], "no_entity": [], "unscoped": [],
                 "missing": [i for i in ids if i not in ctx["known"]], "scope": {}}
    targets, roles = ctx["targets"], ctx["roles"]
    for cid in ids:
        check = ctx["known"].get(cid)
        if not check:
            continue
        kinds = {k for a in check.get("applies_to") or () for k in APPLIES_TO.get(a, ())}
        entries = [e for e in targets if e.get("kind") in kinds and (only is None or e["id"] in only)]
        gone = [e for e in ctx.get("unscoped") or () if e.get("kind") in kinds and (only is None or e["id"] in only)]
        out["unscoped"] += [{"check": cid, "id": e["id"], "entity": str(e.get("value"))} for e in gone]
        if not entries:
            if only is None and not gone:
                out["no_entity"].append(cid)
            continue
        out["scope"][cid] = [e["id"] for e in entries]
        for e in entries:
            base = {"check": cid, "id": e["id"], "entity": str(e.get("value")),
                    "pos": targets.index(e), "names": names_of(e, ctx["table"])}
            role = (roles.get(e["id"]) or {}).get("role", "unknown")
            if check.get("role") not in (None, "any") and role not in (check["role"], "dual", "unknown"):
                out["skipped"].append(dict(base, why=f"the check is for a {check['role']}; this host "
                                                     f"is a {role}"))
                continue
            none = _no_such_account(check, e)
            if none:
                out["skipped"].append(dict(base, why=none))
                continue
            why = _blind(check, e, ctx["nodes"])
            if why:
                out["blind"].append(dict(base, needs=list(check.get("needs") or []), why=why))
                continue
            got = render(check, e, ctx["table"], ctx["alert"], role)
            if e.get("short_name") and (got["why"].get("ch") or ("",))[0] == "wrong-column":
                continue
            code, text = got["why"].get("ch") or ("", "")
            if code == "flagged":
                out["skipped"].append(dict(base, why=text))
            elif "ch" in got:
                out["rendered"].append(dict(base, engine="ch", statement=got["ch"],
                                            **({"baseline_from": got["baseline_from"]} if got.get("baseline_from")
                                               else {})))
            elif code:
                out["unrendered"].append(dict(base, engine="ch", code=code, why=text))
    return out


def _edge_fields(r: dict) -> dict:
    """The `checks` ledger step's causal-edge counts, present at zero."""
    from agents import causal_edges
    c = causal_edges.counts(r.get("edges"))
    from agents import backward_hunt
    b = backward_hunt.counts(r.get("backward"))
    return {"checks_back_units": b["units"], "checks_back_values": b["values"], "checks_back_matches": b["matches"],
            "checks_back_sightings": b["sightings"], "checks_back_blind": b["blind"], "checks_back_unread": b["not_read"],
            "checks_back_dwell_days": b["dwell_days"], "checks_back_failed": int(bool((r.get("backward") or {}).get("error"))),
            "checks_edge_stages": c["stages"], "checks_edge_pairs": c["pairs"],
            "checks_edge_units": c["units"], "checks_edge_linked": c["linked"],
            "checks_edge_linked_across": c["linked_across"], "checks_edge_links": c["links"],
            "checks_edge_counted": c["counted"], "checks_edge_unread": c["unread"],
            "checks_edge_failed": int(bool((r.get("edges") or {}).get("error")))}



_IDENTITY = re.compile(re.escape(task_kind.UNIT_TASK_HEAD) + r"([a-z_]+\.[a-z0-9_]+) @ ([a-z]+):([^\]\s]+)\]")
_VALUE_MAX = 48


def identity(check_id: str, kind: str, value) -> str:
    """`<check id> @ <kind>:<value>`, the value as `#<sha1, 12>` where a title cannot hold it."""
    v = str(value if value is not None else "").strip()
    if not v or len(v) > _VALUE_MAX or re.search(r"[\]\s]", v):
        v = "#" + hashlib.sha1(v.encode("utf-8", "replace")).hexdigest()[:12]
    return f"{check_id} @ {kind}:{v}"


def title_identity(title) -> tuple | None:
    """(check id, kind, value or `#digest`) of a check unit's own task on a board written before units ran as a
    batch; None for any other."""
    m = _IDENTITY.match(str(title or ""))
    return (m.group(1), m.group(2), m.group(3)) if m else None


def _base_ids(alert: dict) -> list:
    ids, _ = playbook_checks(playbooks.categories_for(alert))
    known = catalogue()
    return [i for i in dict.fromkeys(context_ids() + parent_checks(alert)[0] + ids) if i in known]


@content.pinned
def planner_view(alert: dict) -> list:
    """What the planner is told code runs on this case: the context checks and every check of its
    base playbooks, each by id, question and the kinds of entity it is asked of — every entry of
    those kinds."""
    known = catalogue()
    return [{"id": cid, "asks": known[cid].get("question"), "of": list(known[cid].get("applies_to") or [])}
            for cid in _base_ids(alert)]


def _no_such_account(check: dict, entry: dict) -> str:
    """Why the check has nothing to ask of this account: every source it needs records a directory's accounts, and
    this one is in no directory (`entity_table.outside_directories`). "" when a source it needs may hold it."""
    needs = set((check or {}).get("needs") or ())
    why = entity_table.outside_directories(entry) if needs and needs <= DIRECTORY_SOURCES else ""
    return f"{why}: in no directory, identity provider, VPN or mail service, which is all this check reads" if why else ""


def asked_of(check: dict, entry: dict) -> bool:
    """Whether a check runs on this entry: its kind is one the check is asked of, it is a target at all, and a source
    the check needs can hold it (`_no_such_account`)."""
    kinds = {k for a in (check or {}).get("applies_to") or () for k in APPLIES_TO.get(a, ())}
    return entry.get("kind") in kinds and entity_table.is_target(entry) and not _no_such_account(check, entry)


def _fills_no_cell(check: dict, task: dict, hyps) -> str:
    """Why a check cannot stand in for a task tagged with a hypothesis: its rows fill no cell of that reading in the
    task's direction, so the reading would lose its test. "" for an untagged task, or a check that fills the cell."""
    from agents import evidence_matrix
    hid, way = hypotheses.tag(task), hypotheses._text(task.get("tests")).lower()
    if not hid or any(d["tests"] == way and hid in {h["id"] for h in evidence_matrix._takers(d, hyps)}
                      for d in evidence_matrix.declarations(check) if d["reading"]):
        return ""
    return f"its rows fill no `{way or 'undirected'}` cell of {hid}"


def free_form(tasks, table, alert: dict, hyps=()) -> tuple:
    """(the planner's tasks that still run, those a check covers, the claims of cover code refused).

    Cover is per question. A task goes only when it names the check that asks its question (`DUPLICATES`), and that
    check runs on this case and is asked of the task's entity: a question no check asks stays the planner's whatever
    its entity's kind, and it is what finds an incident no playbook knows. A claim that does not hold leaves the task
    running, with why, and so does a task tagged with one of `hyps` (the plan's readings, the leading one first) whose
    cell the check would leave empty (`_fills_no_cell`). A
    dropped task keeps itself (`task`), so that `settle_covered` can run it after all."""
    known, runs, lead_id = catalogue(), set(_base_ids(alert)), next(iter(hyps or ()), {}).get("id") or ""
    by_value: dict = {}
    for e in table or []:
        if isinstance(e, dict) and e.get("id"):
            by_value.setdefault(str(e.get("value")).strip().lower(), e)
    kept, covered, refused = [], [], []
    for t in tasks or []:
        said = hypotheses._text(t.get(DUPLICATES)) if isinstance(t, dict) else ""
        if (hypotheses.names_nothing(said) or (lead_id and hypotheses.refutes(t, lead_id))
                or (hypotheses.is_seed(hypotheses.tag(t)) and hypotheses.refutes(t, hypotheses.tag(t)))):
            kept.append(t)
            continue
        ent = by_value.get(str(t.get("entity")).strip().lower()) if t.get("entity") else None
        why = ("it names no entry of the case" if ent is None else "the catalogue has no such check" if said not in known
               else "the check does not run on this case" if said not in runs
               else f"the check is not asked of {ent.get('id')} ({ent.get('kind')})" if not asked_of(known[said], ent)
               else _fills_no_cell(known[said], t, hyps))
        if why:
            kept.append(t)
            refused.append({"q": str(t.get("q") or ""), "check": said, "why": why})
            continue
        covered.append({"q": str(t.get("q") or ""), "id": ent.get("id"), "kind": ent.get("kind"),
                        "entity": str(ent.get("value")), "check": said, "task": t,
                        **({"short_name": ent["short_name"]} if ent.get("short_name") else {})})
    return kept, covered, refused


_ANSWERED = ("answered", "negative")
_DELIBERATE = ("skipped",)
_UNANSWERED = ("void", "refused", "failed", "not-run", "blind", "no-record", "not-rendered", task_kind.ATTEMPTS_SPENT)
NO_UNIT, UNPROBED = "no unit", "unprobed"
ASKED_NOTHING = ("not-run", "blind", "no-record", "not-rendered", "skipped", NO_UNIT, UNPROBED)


def read_result(check: dict, out, window_start=None) -> dict:
    """{status, why, facts, hits} of one dispatched check, from TORA's result. `answered` (rows) and
    `negative` (none, from a statement run as written) carry what `reads` makes of the lake rows TORA
    forwarded (`check_rows`); `void` (a store did not run it as written), `refused` (handed back),
    `failed` and `not-run` carry why and no fact — a fact not read decides nothing. A check answered before
    (`answered_earlier`: on the case, a member of its umbrella, or another case on its host, `reusable`) carries
    the facts the store kept from it, cited by its task, case and the window it read."""
    from agents import iris_enrich
    if not isinstance(out, dict):
        return {"status": "failed", "why": f"no result came back ({type(out).__name__})",
                "facts": {}, "hits": None}
    if out.get("not_run"):
        return {"status": task_kind.ATTEMPTS_SPENT if out.get(task_kind.SPENT_OUT) else "not-run",
                "why": str(out["not_run"]), "facts": {}, "hits": None}
    was = out.get("answered_earlier")
    if isinstance(was, dict):
        where = {"host": " on the same host", "member": ", a member of this umbrella,"}.get(str(was.get("via")), "")
        back = out.get("check_rows") if isinstance(out.get("check_rows"), dict) else {}
        rows_from = was.get("rows_from") if isinstance(was.get("rows_from"), dict) else {}
        return {"status": "answered" if was.get("rows") else "negative",
                "facts": (facts(check, back["columns"], back.get("rows") or [], window_start)
                          if isinstance(back.get("columns"), list) else dict(was.get("facts") or {})),
                "hits": int(was.get("rows") or 0),
                "answered_on": {"case_id": was.get("case_id"), "task_id": was.get("task_id"),
                                **{k: was[k] for k in ("via", "window") if was.get(k)},
                                **({"rows_from": rows_from} if back and rows_from else {})},
                "why": f"answered on {task_kind.task_ref(was.get('task_id'), out.get('identity') or out.get('q'))} "
                       f"of case #{was.get('case_id')}{where}"
                       + (f" over {was['window']}" if was.get("window") else "") + " — not asked again"
                       + (f"; its {len(back.get('rows') or [])} row(s) read back from `{rows_from.get('file')}`, "
                          f"sha256 checked" if back and rows_from.get("file") else "")
                       + (f"; its rows were not read back ({was['rows_unread']})" if was.get("rows_unread") else "")}
    state = iris_enrich.retrieval_state(out)
    status = {iris_enrich.ROWS: "answered", iris_enrich.TESTED_NEGATIVE: "negative",
              getattr(iris_enrich, "LOGS_UNKNOWN", "logs-unknown"): "negative",
              getattr(iris_enrich, "NO_LOGS", "no-logs"): "no-record",
              iris_enrich.VOID: "void", iris_enrich.HANDED_BACK: "refused"}.get(state, "failed")
    got: dict = {"status": status, "why": "", "facts": {}, "hits": out.get("hits")}
    rows = out.get("check_rows") if isinstance(out.get("check_rows"), dict) else {}
    if status in _ANSWERED:
        if isinstance(rows.get("columns"), list):
            got["facts"] = facts(check, rows["columns"], rows.get("rows") or [], window_start)
        else:
            got["why"] = "no lake rows came back with the result, so code read no fact from it"
    elif status == "refused":
        rej = out["query_rejected"]
        got.update(why=f"handed back `{rej.get('why_code') or '?'}` → {rej.get('action') or '?'}: "
                       f"{rej.get('error') or 'no reason given'}",
                   why_code=str(rej.get("why_code") or ""))
    elif status == "void":
        got["why"] = iris_enrich.void_words(out)
    else:
        got["why"] = str(out.get("error") or out.get("retrieval_error")
                         or "no row count came back, so nothing says what ran")
    return got


def _shown(value) -> str:
    return json.dumps(value, default=str, ensure_ascii=False) if isinstance(value, (list, dict)) else str(value)


_UNSEEN = ("no-record", "blind")
_HOLDS_OPEN = ("blind",)
_RANK = {"high": 0, "low": 1}
HELD_RANK = 2


def _rank_of(value, strong) -> str:
    """What a passing value says: `high` past the rule's `strong`, or on a rule that declares none."""
    return "high" if strong is None or _size(value) > float(strong) else "low"


def _unread_lines(unread: list, key: str = "") -> list:
    return [f"{r['id']} `{r['entity']}`: BLIND — {r['blind_why']}" if key in (r.get("blind_facts") or {})
            else f"{r['id']} `{r['entity']}`: {r.get('status')} — {r.get('why') or 'no reason given'}" for r in unread]


def unscoped_of(table) -> list:
    """The accounts of `table` no check asks: one machine's, with no machine named for them
    (`entity_table.is_target`). Not the sensors and the infrastructure, which are no one's to ask."""
    return [e for e in table or () if isinstance(e, dict) and e.get("id")
            and e.get("role") not in entity_table.NOT_A_TARGET and not entity_table.is_target(e)]


def _not_asked(cid, unscoped) -> str:
    """Why check `cid` is not settled by what it read: the accounts of its kind it was not asked of (`unscoped`).
    "" when it was asked of every entry of its kind."""
    who = list(dict.fromkeys(f"{u['id']} `{u['entity']}`" for u in unscoped or () if u.get("check") == cid))
    return (f"`{cid}` was not asked of {', '.join(who)}: one machine's account and the case names no machine for "
            f"it — its scope is UNKNOWN, which is no answer") if who else ""


def decide_by_code(branch: dict, results: list, no_entity=(), later=(), unscoped=()) -> dict:
    """The playbooks' one branch rule, judged on the facts read of the entries the detection or a branch names.

    One signal opens: OPEN when the fact passes the rule's `above`, its everyday value, on any entry. `strong` only
    ranks it — `confidence` `high` past it or where the rule declares none, `low` under it — and the rank is the
    order the opened playbooks run in, never whether they open.

    A fact no record could show never closes. BLIND on an entry (no source writes the kind) holds the playbook open
    (`held`, `not_checked`): what else it asks may be readable, so its checks run after every other, as nothing's
    evidence, and it is not `opened`. A playbook held this way holds no other: its BLIND facts are only NOT CHECKED,
    or case 142's eleven playbooks come back (lab 10-26: 391 units with no record, no cell filled). Where every
    unread entry merely holds no record of the kind (`no-record`), the branch is `not_checked` and stays unsettled.
    `dispatch` reads a branch again when its check answers on another entry, so either can still open. A fact BLIND
    against a baseline that holds no record of what it counts, or none counted (`blind_facts`), holds the playbook
    open as BLIND does: no later read against the same baseline can open it, and what else it asks may be readable.

    Closed when its check has no entry of its kind, runs only on the case's other entries (`later`), or was read on
    every entry it applies to and passes on none. A check that would close this way while an account of its kind
    was not asked, because the case names no machine for it (`unscoped`), is `not_checked`, never closed: of that
    account nothing was read. A store that did not answer leaves it undecided (`decided_by`
    None), each unread entry with why: Kira's to judge, unless its playbook is itself only held."""
    w = branch.get("when") or {}
    cid, above, strong = w.get("check"), w.get("above", 0), w.get("strong")
    key = f"{cid}.{w.get('fact')}"
    d = {"from": branch.get("playbook"), "open_playbook": branch.get("open"), "rule": key,
         "above": above, "declared": branch.get("why"), "decided_by": "code", "open": False,
         "why": "", "unread": []}
    if strong is not None:
        d["strong"] = strong
    mine = [r for r in results if r.get("check") == cid and r.get("named", True)]
    read = [(r, r["facts"][key]) for r in mine if key in (r.get("facts") or {})]
    hits = [(r, v) for r, v in read if _size(v) > float(above or 0)]
    unread = [r for r in mine if r.get("status") not in _DELIBERATE and key not in (r.get("facts") or {})]
    read_words = ", ".join(f"{r['id']} = {_shown(v)}" for r, v in read)
    gone = _not_asked(cid, unscoped)
    if gone and not hits and (not mine or not unread):
        return dict(d, not_checked=True,
                    why=(f"`{key}` ≤ {above} on every entry read: {read_words}; but " if read else "") + gone)
    if hits:
        r, v = max(hits, key=lambda x: _size(x[1]))
        rank = _rank_of(v, strong)
        d.update(open=True, entity=r["id"], value=v, confidence=rank,
                 why=f"`{key}` = {_shown(v)} > {above} on {r['id']} `{r['entity']}`"
                     + (f", {rank} confidence (high past {strong})" if strong is not None else ""))
    elif not mine:
        d["why"] = ("no entry of its kind on this case" if cid in (no_entity or ()) else
                    "it applies to no entry the detection names — the case's other entries run "
                    "last, and their facts are reported, not branched on" if cid in (later or ())
                    else f"`{cid}` did not run on this case")
    elif not unread:
        d["why"] = (f"`{key}` ≤ {above} on every entry read: {read_words}" if read
                    else "; ".join(dict.fromkeys(str(r.get("why")) for r in mine)) or "no entry was asked")
    elif all(r.get("status") in _UNSEEN or key in (r.get("blind_facts") or {}) for r in unread):
        base = [r for r in unread if key in (r.get("blind_facts") or {})]
        holds = (bool(base) or any(r.get("status") in _HOLDS_OPEN for r in unread)) and not branch.get("via_held")
        d.update(not_checked=True, held=holds, unread=_unread_lines(unread, key),
                 why=(f"`{key}` ≤ {above} on every entry read: {read_words}; " if read else "")
                 + ("NOT CHECKED against a baseline that holds nothing to compare it with, or was not counted"
                    if len(base) == len(unread) else "NOT CHECKED where no record could show it")
                 + " — not evidence either way, and the branch stays open: "
                 + (f"`{branch.get('open')}` is held open, its checks run last" if holds else
                    "its playbook is only held open, and holds no other" if base else
                    "a later read of the fact can still open it"))
    elif branch.get("via_held"):
        d.update(not_checked=True, unread=_unread_lines(unread),
                 why=f"`{key}` unread, on a playbook only held open on a fact no source writes — nothing to judge it by")
    else:
        d.update(decided_by=None, unread=_unread_lines(unread))
    return d


def _rows_of(result: dict) -> list:
    """The lake rows TORA forwarded for one dispatched check, each as a dict."""
    got = (result.get("out") or {}).get("check_rows") if isinstance(result.get("out"), dict) else None
    cols = [str(c) for c in (got or {}).get("columns") or []]
    return [x if isinstance(x, dict) else dict(zip(cols, x)) for x in (got or {}).get("rows") or []]


def _entry_facts(results: list, eid: str, prefixes: tuple) -> dict:
    return {k: v for r in results if r.get("id") == eid
            for k, v in (r.get("facts") or {}).items() if k.startswith(prefixes)}


def _urgencies(results: list, tenant: str = "") -> list:
    """`scan_urgency` for each entry whose scan reach was read."""
    out = []
    for r in results:
        if r.get("check") == "discovery_scan.reach" and r.get("facts"):
            got = scan_urgency(_entry_facts(results, r["id"], ("discovery_scan.",
                                                                "lateral_movement.logons_from_")), tenant)
            out.append(dict(got, id=r["id"], entity=r["entity"]))
    return out


def _tools(results: list, tenant: str, alert: dict) -> list:
    """`tool_features` for each binary a host's `tool.binaries` or `discovery_scan.scan_tool` rows
    name, beside that host's `tool.downloads` rows and the spread `endpoint.file_spread` read for the
    case's file entries."""
    spread = {r["entity"]: {"hosts": (r.get("facts") or {}).get("endpoint.file_spread.hosts"),
                            "new_hosts": (r.get("facts") or {}).get("endpoint.file_spread.new_hosts")}
              for r in results if r.get("check") == "endpoint.file_spread" and r.get("facts")}
    out = []
    for r in results:
        bins = _rows_of(r) if r.get("check") in ("tool.binaries", "discovery_scan.scan_tool") else []
        if not bins:
            continue
        downloads = [x for d in results if d.get("id") == r["id"] and d.get("check") == "tool.downloads"
                     for x in _rows_of(d)]
        out += [dict(f, id=r["id"], host=r["entity"], check=r["check"])
                for f in tool_features(bins, downloads, spread, tenant, r["entity"], alert)]
    return out


def playbook_cap(cap: int, reserve: int, explored=None) -> int:
    """The check tasks the playbook may dispatch of a case's `cap`: all but what exploration — the planner's breadth
    tasks — took of its `reserve`; what it left of the reserve returns to the playbook. With `explored` unknown, the
    whole reserve is held: the playbook's floor, the budget the acceptance gate proves the contracts at."""
    r = max(0, int(reserve))
    return max(0, int(cap) - (r if explored is None else min(max(0, int(explored)), r)))


def settle_covered(record: dict, wall_left: bool = True) -> list:
    """Each task `free_form` dropped, with how its covering unit ended (`status`, `why`, `task_id`), and the tasks to run
    after all: a unit that asked its question of nothing (`ASKED_NOTHING`) covers no task, so the task is the planner's
    again, in plan order, on what the exploration reserve has left (`explore`, whose `spent` this adds to). Past the
    reserve, or with the wall spent, it stays dropped and says so (`not_readmitted`): the check's question is VERA's if
    the unit was not run."""
    r = record if isinstance(record, dict) else {}
    results = r.get("results") or []
    bare = {(x.get("check"), x.get("id")) for x in unprobed(r)}
    explore = r.get("explore") if isinstance(r.get("explore"), dict) else {}
    room = max(0, int(explore.get("reserve") or 0) - int(explore.get("spent") or 0))
    back = []
    for c in (r.get("free_form") or {}).get("covered") or []:
        unit = next((x for x in results if x.get("check") == c["check"] and x.get("id") in (c["id"], c.get("short_name"))), None)
        c["status"] = (NO_UNIT if unit is None else UNPROBED if (unit.get("check"), unit.get("id")) in bare
                       else str(unit.get("status")))
        c["why"] = str((unit or {}).get("why") or ("no unit of the check ran on the entry" if unit is None else ""))
        if unit is not None and unit.get("task_id"):
            c["task_id"] = unit["task_id"]
        if c["status"] not in ASKED_NOTHING:
            continue
        if room > 0 and wall_left:
            room -= 1
            c["readmitted"] = True
            back.append(c["task"])
        else:
            c["not_readmitted"] = "the check run's wall clock is spent" if not wall_left else "the exploration reserve is spent"
    if explore:
        explore["spent"] = int(explore.get("spent") or 0) + len(back)
    return back


def _answered_rows(rows: list) -> tuple:
    """(units of the slice a store answered, whether any with rows). A unit refused, failed or blind says nothing either
    way. A cited answer ran nowhere, so it is no try; its rows still say the slice's entries are not silent."""
    ran = [r for r in rows if "out" in r and not r.get("answered_on") and r.get("status") in _ANSWERED]
    return len(ran), any(r.get("status") == "answered" and r.get("hits") for r in rows)


def _run_units(units: list, left: int, run, known: dict, start, why_over: str, reuse=None) -> tuple:
    """(result rows in unit order, how many ran) for `units`: each `reuse` holds by its identity read from that
    answer (`reusable`), run nowhere and costing no part of `left`; of the rest the first `left` handed to `run`
    and read (`read_result`), the others recorded not run with `why_over`."""
    reuse = reuse if isinstance(reuse, dict) else {}
    fresh = [u for u in units if task_kind.identity(u) not in reuse]
    take = fresh[:max(0, left)]
    outs = list(run(take) or []) if take else []
    got = {id(u): (outs[i] if i < len(outs) else {"not_run": "the dispatcher returned no result for it"})
           for i, u in enumerate(take)}
    rows = []
    for u in units:
        was = reuse.get(task_kind.identity(u))
        if was is not None and was.get(task_kind.SPENT_OUT):
            out = dict(was, q=f"{u.get('identity')} — {u.get('question')}", check=u["check"])
        elif was is not None:
            out = {"answered_earlier": was, "q": f"{u.get('identity')} — {u.get('question')}",
                   "task_id": was.get("task_id"), "check": u["check"],
                   **({"check_rows": was["check_rows"]} if isinstance(was.get("check_rows"), dict) else {})}
        elif id(u) in got:
            out = got[id(u)]
        else:
            rows.append(dict(u, status="not-run", facts={}, hits=None, why=why_over))
            continue
        rows.append(dict(u, **read_result(known[u["check"]], out, start),
                         task_id=out.get("task_id") if isinstance(out, dict) else None, out=out))
    return rows, len(take)


def _span(text) -> tuple | None:
    """(from, to) of a window written `<from> – <to>` (WINDOW_SEP), None when it is not one."""
    a, sep, b = str(text or "").partition(WINDOW_SEP)
    lo, hi = entity_scope.parse_ts(a.strip()), entity_scope.parse_ts(b.strip())
    return (lo, hi) if sep and lo is not None and hi is not None else None


def reusable(answers, lo=None, hi=None, tenant: str = "") -> dict:
    """{identity: answer} of the answers the store holds (`iris_enrich.answered_work`) this run cites instead of
    asking again: never another tenant's; one written with its window (`window`) only when that window overlaps
    this run's, and a zero only when its window covers this run's — a zero clears only the time it read. Another
    case's answer (`via` host) counts only with its window; the case's own, or a member's, written before windows
    were kept, counts as before. A bare identity is an answer with nothing kept."""
    items = answers.items() if isinstance(answers, dict) else ((i, {}) for i in answers or ())
    out: dict = {}
    for ident, a in items:
        a = a if isinstance(a, dict) else {}
        if tenant and a.get("tenant_id") and str(a["tenant_id"]) != str(tenant):
            continue
        span = _span(a.get("window"))
        if span is None:
            if a.get("via") != "host":
                out[ident] = a
            continue
        if lo is None or hi is None or span[1] < lo or span[0] > hi:
            continue
        if not int(a.get("rows") or 0) and (span[0] > lo or span[1] < hi):
            continue
        out[ident] = a
    return out



def needs_text(check: dict) -> str:
    """The sources that can answer a check, by name: what a BLIND answer says is missing."""
    return " or ".join(SOURCES[n] for n in check.get("needs") or () if n in SOURCES) or "no source it declares"


def _ask(statements, probe, probed: dict) -> None:
    """Each probe statement not yet in `probed`, asked once through `probe`, its count or why it is unread."""
    new = [s for s in dict.fromkeys(statements) if s not in probed]
    if not new:
        return
    try:
        got, failed = list(probe(new) or []), ""
    except Exception as e:                                        # noqa: BLE001 — unread, never "no source"
        got, failed = [], f"the presence probe failed ({e!r})"
    for i, sql in enumerate(new):
        g = got[i] if i < len(got) and isinstance(got[i], dict) else {
            "error": failed or "the probe returned no answer for it"}
        n = g.get("records")
        probed[sql] = ({"records": n} if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else
                       {"unread": str(g.get("error") or "the probe answered no record count")})


def _present(units: list, probe, lo, hi, probed: dict, skip, known: dict) -> tuple:
    """(units to dispatch, rows not dispatched). Three counts per unit, each statement asked once per run
    (`probed`) through `probe`, the run's data tool, which answers `{"records": n}` or `{"error": why}`:
      * the KIND it reads for the tenant in the window (`check_sql.presence`) — none, and the unit is BLIND;
      * each source it needs that no other stands in for (`SOURCE_RECORDS`), the same way — kept on the unit,
        whose zero over none of it is BLIND once it ran (`_unseen`);
      * where the kind is there, the records of it that name the unit's entry (`names`) in the time its
        statement reads (`check_sql.entity_presence`) — none, and the unit has no record of the entity
        (`no-record`): no value could have made it answer, so it is not dispatched and its zero is no negative.
    A unit whose probe could not be written, asked or read is dispatched with that count `unread`, so its zero
    is never shown as one a source stands behind (`unprobed`). A unit the case or a member of its umbrella
    answered before (`skip`, by `task_kind.identity`) is not probed, but for its baseline: a fourth count, of the kind
    a statement reading `{baseline}` reads over the baseline window it reads (`_baseline_probe`), is kept on every such
    unit as `baseline_presence`, cited or not, for `_baseline_unseen` to read its facts by. A unit's `presence` names the
    window its counts were asked over (`window`), which is what a zero there is a zero of."""
    if lo is None or not units:
        return units, []
    lo_t, hi_t = _fmt(lo), _fmt(hi)
    cited = skip if isinstance(skip, dict) else {}
    base = {i: b for i, b in ((i, _baseline_probe(u, lo, cited.get(task_kind.identity(u))))
                              for i, u in enumerate(units)) if b}
    if probe is None:
        none = "this run asks no presence probe"
        return [dict(u, presence={"unread": none},
                     **({"baseline_presence": {"unread": none, "window": base[i]["window"]}} if i in base else {}))
                for i, u in enumerate(units)], []
    asked: dict = {}
    needs: dict = {}
    for i, u in enumerate(units):
        if task_kind.identity(u) in skip:
            continue
        try:
            asked[i] = check_sql.presence(u["statement"], lo_t, hi_t)
        except check_sql.Unmodelled as e:
            asked[i] = {"unread": f"the record kind of its statement could not be read ({e})"}
        needs[i] = {n: check_sql.presence(f"SELECT count() AS records FROM {{events}} WHERE {SOURCE_RECORDS[n]}",
                                          lo_t, hi_t)["sql"]
                    for n in (known[u["check"]].get("needs") or ()) if n in SOURCE_RECORDS}
    _ask([p["sql"] for p in asked.values() if "sql" in p] + [q for v in needs.values() for q in v.values()]
         + [b["sql"] for b in base.values() if "sql" in b], probe, probed)
    held = {i: (dict(probed.get(b["sql"], {}), kind=b["kind"], probe=b["sql"], window=b["window"]) if "sql" in b
                else b) for i, b in base.items()}
    seen: dict = {}
    entity: dict = {}
    for i, p in asked.items():
        seen[i] = dict(probed.get(p.get("sql"), {}), kind=p["kind"], probe=p["sql"]) if "sql" in p else dict(p)
        seen[i]["window"] = f"{lo_t}{WINDOW_SEP}{hi_t}"
        if needs.get(i):
            seen[i]["sources"] = {n: dict(probed.get(q, {}), probe=q) for n, q in needs[i].items()}
        if (seen[i].get("records") or 0) > 0 and units[i].get("names"):
            try:
                entity[i] = check_sql.entity_presence(units[i]["statement"], units[i]["names"])
            except check_sql.Unmodelled as e:
                seen[i]["entity"] = {"unread": f"the entry's records could not be counted ({e})"}
    _ask([p["sql"] for p in entity.values()], probe, probed)
    for i, p in entity.items():
        seen[i]["entity"] = dict(probed.get(p["sql"], {}), probe=p["sql"])
    keep, absent = [], []
    for i, u in enumerate(units):
        p = seen.get(i)
        if i in held:
            u = dict(u, baseline_presence=held[i])
        if p is None:
            keep.append(u)
        elif p.get("records") == 0:
            absent.append(dict(u, status="blind", facts={}, hits=None, presence=p,
                               why=f"no record of the kind it reads ({p['kind']}) for the tenant in the window "
                                   f"{lo_t} – {hi_t}: the presence probe counted 0 — it needs "
                                   f"{needs_text(known[u['check']])}"))
        elif (p.get("entity") or {}).get("records") == 0:
            absent.append(dict(u, status="no-record", facts={}, hits=None, presence=p,
                               why=f"the source holds {p['records']} record(s) of the kind it reads ({p['kind']}) "
                                   f"in the window {lo_t} – {hi_t}, and none names {u.get('kind')} "
                                   f"`{u.get('entity')}` in the time it reads — not a negative: nothing about this "
                                   f"entry was there to say no"))
        else:
            keep.append(dict(u, presence=p))
    return keep, absent


def _baseline_probe(u: dict, lo, was=None) -> dict:
    """The baseline's presence probe of a unit whose statement reads `{baseline}` (`baseline_from`, which `render`
    wrote): `check_sql.presence` of its statement over the baseline window that statement reads, from its start to the
    incident window's (`lo`) — `{"sql", "kind", "table", "window"}`, or why it cannot be written. {} for any other
    unit. An answer cited from the store over its own window (`was`, `reusable`) was read against that window's
    baseline, as long, so that is the one counted."""
    if not u.get("baseline_from"):
        return {}
    start, end = entity_scope.parse_ts(u["baseline_from"]), lo
    span = _span(was.get("window")) if isinstance(was, dict) else None
    if span is not None and start is not None:
        start, end = span[0] - (lo - start), span[0]
    a, b = (_fmt(start) if start is not None else u["baseline_from"]), _fmt(end)
    try:
        return dict(check_sql.presence(u["statement"], a, b), window=f"{a}{WINDOW_SEP}{b}")
    except check_sql.Unmodelled as e:
        return {"unread": f"the record kind of its statement could not be read ({e})", "window": f"{a}{WINDOW_SEP}{b}"}


def baseline_facts(check: dict) -> set:
    """The facts of a check that say what is new or old against its baseline: a `new` or `seen_before` count, and a
    read kept `since` the window's start or `before` it (`facts`, `in_time`)."""
    return {f"{check.get('id')}.{rd.get('fact')}" for rd in check.get("reads") or () if isinstance(rd, dict)
            and (rd.get("take") in BASELINE_TAKES or rd.get("since") or rd.get("before"))}


def _baseline_why(p: dict) -> str:
    """Why a unit's baseline-relative facts are BLIND, from its baseline probe (`_present`), "" when they stand."""
    n = p.get("records")
    if isinstance(n, int) and not isinstance(n, bool) and n > 0:
        return ""
    if n == 0:
        return (f"the baseline is empty: no record of the kind it reads ({p.get('kind')}) for the tenant in the baseline "
                f"window {p.get('window')} — the presence probe counted 0 (it counts, it does not date: when the "
                f"tenant's records of it start is UNMEASURED); what it calls new or seen before is measured against "
                f"nothing")
    return (f"the baseline's records were not counted ({p.get('unread') or 'the probe answered no record count'}) over "
            f"{p.get('window')}: UNKNOWN against the baseline, never new and never seen before")


def _baseline_unseen(rows: list, known: dict) -> list:
    """`rows` with each answered unit's baseline-relative facts (`baseline_facts`) moved to `blind_facts`, with why
    (`blind_why`), where its baseline probe counted none of the kind it reads, or could not count: against an empty
    baseline every value is new, so the fact is BLIND — no cell; a branch on it opens nothing, it holds its playbook
    open (`decide_by_code`). Its other facts stand. One an answer cited
    from the store does not hold is BLIND too, its value None: whatever it held, it was read against a baseline counted
    empty — its own window's (`_baseline_probe`)."""
    out = []
    for r in rows:
        why = _baseline_why(r["baseline_presence"]) if isinstance(r.get("baseline_presence"), dict) else ""
        gone = sorted(baseline_facts(known.get(r.get("check")) or {})) if why else []
        if r.get("status") == "answered" and gone:
            facts = r.get("facts") or {}
            r = dict(r, facts={k: v for k, v in facts.items() if k not in gone},
                     blind_facts={k: facts.get(k) for k in gone}, blind_why=why)
        out.append(r)
    return out


def _unseen(rows: list) -> list:
    """`rows` with each zero over a source it needs that the tenant's lake holds none of (`SOURCE_RECORDS`)
    read BLIND: what it asks is what only that source records, so its other records cannot say no."""
    out = []
    for r in rows:
        gone = [n for n, c in ((r.get("presence") or {}).get("sources") or {}).items() if c.get("records") == 0]
        if r.get("status") == "negative" and gone and not r.get("answered_on"):
            r = dict(r, status="blind", facts={},
                     why="0 rows, and the zero clears nothing: it asks what only "
                         + " or ".join(SOURCES[n] for n in gone)
                         + " records, and the presence probe counted 0 such records for the tenant in the window")
        out.append(r)
    return out


def _silent(results: list, targets: list, ids, known: dict, scope: dict | None = None) -> list:
    """Each check × entry the run owes a status — every check of each playbook it ran, on every entry of the
    kind the check is asked of, or on the entries `scope` says each was rendered for — and holds none of. A
    full DNS name its short name stands for (`entity_table`'s `short_name`) has the short name's status."""
    have = {(r.get("check"), r.get("id")) for r in results}
    out = []
    for cid in (scope if scope is not None else ids):
        kinds = {k for a in (known.get(cid) or {}).get("applies_to") or () for k in APPLIES_TO.get(a, ())}
        owed = set(scope[cid]) if scope is not None else None
        for e in targets:
            if e.get("kind") not in kinds or (owed is not None and e["id"] not in owed) \
                    or (cid, e["id"]) in have or (cid, e.get("short_name")) in have:
                continue
            out.append({"check": cid, "id": e["id"], "kind": str(e.get("kind")), "entity": str(e.get("value")),
                        "why": "no status: no row says it was answered, blind, refused or not run"})
    return out


def _named(e: dict) -> bool:
    """Whether an entry runs first and decides branches: the detection names it, or a branch code opened did."""
    return entity_table.named(e) or bool(e.get("branch"))


def _branch_entries(branch: dict, d: dict, results: list, ctx: dict, tenant: str) -> list:
    """The ids of the entries an open branch names (`entries: {fact, kind[, check]}`): the values its fact — or,
    with `check`, that check's fact — holds on each entry the branch passed on, added to the run's table by
    `entity_table.extend` and marked by the playbook opened (`branch`), at most BRANCH_ENTRIES, the rest counted on
    the decision (`entries`). An entry the table already held is named for it too, and the playbook runs on it whoever
    named it first: a host a branch named for `lateral_movement` still owes `endpoint`'s checks."""
    spec = branch.get("entries")
    if not isinstance(spec, dict) or not d.get("open"):
        return []
    w = branch.get("when") or {}
    when, above = f"{w.get('check')}.{w.get('fact')}", float(w.get("above") or 0)
    cid = str(spec.get("check") or w.get("check"))
    key = f"{cid}.{spec.get('fact')}"
    passed = {r["id"] for r in results if r.get("check") == w.get("check") and r.get("named", True)
              and _size((r.get("facts") or {}).get(when)) > above}
    values: list = []
    for r in results:
        got = (r.get("facts") or {}).get(key) if r.get("check") == cid and r.get("id") in passed else None
        values += [x for x in (got if isinstance(got, list) else []) if x not in values]
    if not values:
        return []
    got = entity_table.extend(ctx["table"], str(spec.get("kind")), values, f"branch.{d.get('from')}.{key}", tenant,
                              BRANCH_ENTRIES)
    by_id = {e["id"]: e for e in ctx["targets"]}
    promoted = [i for i in got["held"] if i in by_id and not _named(by_id[i])]
    for e in got["added"]:
        ctx["targets"].append(e)
    for e in got["added"] + [by_id[i] for i in promoted]:
        e["branch"] = d["open_playbook"]
    d["entries"] = {"from": key, "added": [{k: e[k] for k in ("id", "kind", "value")} for e in got["added"]],
                    "named": promoted, "held": [i for i in got["held"] if i not in promoted],
                    "left_out": got["left_out"], "not_asked": got["not_asked"]}
    return [e["id"] for e in got["added"]] + [i for i in got["held"] if i in by_id]


def reached(rec: dict, table: list) -> list:
    """The entries the branches of a run reached, `{id, kind, value}`: those they added (`entries`) and those of `table`
    they named. One the case held only as a neighbour (`case_rows`) is listed without the `source` that says so: a
    machine a branch walked to is the case's from then on, whoever found it first."""
    named = {i for d in rec.get("decisions") or () for i in (d.get("entries") or {}).get("named") or ()}
    return [*(rec.get("entries") or ()), *({k: e[k] for k in ("id", "kind", "value")} for e in table if e.get("id") in named)]


@content.pinned
def dispatch(alert: dict, table: list, tenant: str, run, decide, cap: int,
             topology: dict | None = None, plan_check: dict | None = None, free=None,
             probe=None, answered=(), host_view: dict | None = None, clock=None,
             explore: dict | None = None, readings=(), propose=None, restore=None) -> dict:
    """The engine run for real, a round at a time: the context checks on
    every host; then, with each host's role read from their rows — so its baseline is its role's —
    the base playbooks' checks; then the checks of every playbook a branch opened, until none opens.
    A round renders its checks for every entry of the table they are asked of (`_render_checks`), and
    hands `run` one unit per check and entry carrying the lake statement `render` wrote; `run`
    returns TORA's results in order, `{"not_run": why}` for one it did not start. Code reads each
    result's facts and decides each branch whose fact it read; `decide(undecided, facts)` is Kira's
    judgement on the rest, one `{open, why}` each. A branch that opens on a fact naming hosts, accounts or
    addresses (`entries`) adds them as entries (`_branch_entries`), and the playbook it opens runs on them —
    on them alone when it was open already. A branch not open is read again when its check answers on another
    entry: the entry a branch named on the next machine of a chain can open what the first machine's facts did not.

    The `cap` units the run may dispatch are spent in this order: on the entries the detection names, the units
    whose fact a branch still waits on, then the others; then the same on the entries a branch named — of a round,
    beyond its deciding units on the detection's entries, at most half of what is left while a branch may still
    open a playbook (the rest wait); a playbook opened at high confidence before one at low (`decide_by_code`); then
    the units that waited, once no playbook is left to open, those of a check that only declares its line proof by itself
    last (`alone`: it reads again what a wide check beside it read, and takes no unit of the playbooks that one opens);
    then the checks of a playbook only held open on a fact
    no source writes (`held`, never `opened`); then the case's
    other entries — an event's values, the topology's neighbours — whose facts are reported, not branched on, a
    slice at a time (TAIL_SLICE): after QUIET_SLICES slices in a row answered with no rows, the rest are recorded
    not run, NO_NEW_INFORMATION. Where another system's line carries a value the alert names (`named_values`), what that
    line names comes after all of these, and the other entries are then asked whole. A branch whose fact waits is
    decided once it is read. A unit past
    the cap is recorded not run, with why, and is VERA's to ask (`not_run_questions`). A unit the store answered
    before (`answered`, read through `reusable`: this case, a member of its umbrella, or another case on its host,
    with a window that covers it) is cited, not run, and costs no part of the cap; one whose rows the evidence matrix
    reads carries them, read back from the answering case's evidence file when its round comes (`restore`, Kira's
    `reused_rows.reader`; none, cited without them), or is cited without them, its facts kept, when they cannot be
    read back whole, listed under `restore`. `free` is what became of the
    planner's tasks; `explore` (`{cap, reserve, spent}`) the case's budget the playbook's `cap` is a share of
    (`playbook_cap`), kept on the record.

    Before a unit is dispatched, `probe` (the run's data tool, `_present`) asks whether the tenant's lake holds
    any record of the kind the check reads in the window: none, and the check is BLIND with its source named,
    never a tested negative. A unit answered before is not probed. `clock` (seconds left on the run's wall,
    the probes' and the units' together): a round that starts with none left probes and runs nothing, its
    units not run with why. The record keeps what the probes and the units took (`wall`). Every check × entry
    the run owes a status and holds none of is `silent` (D10): a case whose run left one is not COMPLETE.

    Last, what the budget has left goes to the backward hunt (`backward_hunt.dispatch`), when the chain's
    first stage has no evidence, under `backward`; a fault in it costs that round, never the checks.

    Before it, the causal-edge round (`causal_edges.dispatch`): the edge checks of every kill-chain
    stage of the incident — its members' and the host view's (`host_view`, K1) — through the same probe and
    `run`, on a cap of their own, and every adjacent pair of stages joined, under `edges`. A fault in it
    costs the edges, never the playbook checks.

    Beside the base playbooks, code opens the attack playbooks of the stages a campaign's chain has not seen
    (`chain_stage_openings`) and of the stages the plan's malicious readings claim (`readings`,
    `reading_openings`): the checks that test them.

    Once no playbook is left to run, `propose(record, named entries)` names the (check, entry) pairs that could fill a
    blank cell of a reading still standing (`evidence_matrix.wanted`). Those the cap and the wall leave room for run as
    a last round before the case's other entries, and their rows are read like any check's; `proposed` keeps what ran
    and what was left. Nothing is filled by being proposed."""
    import time
    from agents import causal_edges, evidence_matrix, named_values
    alert = alert if isinstance(alert, dict) else {}
    cats = playbooks.categories_for(alert)
    _ids, branches = playbook_checks(cats)
    owed, owed_branches = parent_checks(alert)
    branches += owed_branches if "endpoint" not in cats else []
    table = [dict(e) for e in table or [] if isinstance(e, dict)]
    targets = [e for e in table if e.get("id") and entity_table.is_target(e)]
    roles = {e["id"]: host_role(e.get("value"), tenant) for e in targets if e.get("kind") == "host"}
    known = catalogue()
    narrow = {cid for cid, c in known.items() if (ds := evidence_matrix.declarations(c)) and all(d["alone"] for d in ds)}
    ctx = {"known": known, "targets": targets, "roles": roles, "table": table, "alert": alert, "unscoped": unscoped_of(table),
           "nodes": {str(n.get("id") or "").lower(): n for n in (topology or {}).get("nodes") or []
                     if isinstance(n, dict)} if isinstance(topology, dict) else {}}
    lo, hi = entity_scope.incident_span(alert)
    start = _fmt(lo) if lo is not None else None
    rec: dict = {"playbooks": cats, "checks": _base_ids(alert), "cap": int(cap),
                 "window": f"{_fmt(lo)}{WINDOW_SEP}{_fmt(hi)}" if lo is not None else "",
                 "plan_check": plan_check if isinstance(plan_check, dict) else {},
                 "free_form": free if isinstance(free, dict) else {}, "rounds": [], "results": [],
                 "no_entity": [], "missing": [], "decisions": [], "opened": [], "held": [], "roles": [], "entries": [],
                 "urgency": [], "tools": [], "silent": [], "probed": {}, "unscoped": [],
                 "wall": {"probe_s": 0.0, "run_s": 0.0}, "content": content.current().hash,
                 "explore": dict(explore) if isinstance(explore, dict) else {}}
    reuse = reusable(answered, lo, hi, tenant)
    rec["restore"] = {"s": 0.0, "unread": []}
    capped = f"the case's cap of {int(cap)} check task(s) was reached before it"
    walled = "the check run's wall clock was spent before its round started"

    def spent() -> bool:
        try:
            return clock is not None and float(clock()) <= 0
        except (TypeError, ValueError):
            return False

    def blank_round() -> bool:
        """Once: a wave of what `propose` names, on what is left of the cap and the wall. Whether it added one."""
        nonlocal propose
        ask, propose = propose, None
        if ask is None:
            return False
        try:
            want = list(dict.fromkeys(tuple(p) for p in ask(rec, [e for e in targets if _named(e)]) or ()))
        except Exception as e:                                    # noqa: BLE001 — costs the proposals, never the checks
            log.warning("[checks] the blank-cell round failed: %r", e)
            rec["proposed"] = {"ran": [], "left": [], "error": repr(e)}
            return False
        want = [(c, i) for c, i in want if c in known and (c, i) not in pairs]
        room = 0 if spent() else max(0, left)
        why = walled if spent() else capped
        rec["proposed"] = {"ran": [{"check": c, "id": i} for c, i in want[:room]],
                           "left": [{"check": c, "id": i, "why": why} for c, i in want[room:]]}
        by: dict = {}
        for c, i in want[:room]:
            by.setdefault(c, []).append(i)
        if by:
            waves.append((HELD_RANK, [("the blank cells", [c], ids) for c, ids in by.items()]))
        return bool(by)

    def read_back(units: list) -> None:
        """The rows of the answers this round cites whose rows the matrix reads, read back from the answering case's
        evidence file (`reused_rows.carry`, within its budget of the wall); one not read back whole is cited without them."""
        got = reused_rows.carry(reuse, known, [task_kind.identity(u) for u in units], restore, clock,
                                rec["restore"]["s"])
        rec["restore"] = {"s": round(rec["restore"]["s"] + got["s"], 3), "unread": rec["restore"]["unread"] + got["unread"]}

    def present(units: list) -> tuple:
        t0 = time.monotonic()
        try:
            return _present(units, probe, lo, hi, rec["probed"], reuse, known)
        finally:
            rec["wall"]["probe_s"] += time.monotonic() - t0

    def admit(units: list, left: int, why: str) -> tuple:
        t0 = time.monotonic()
        try:
            got, ran = _run_units(units, left, run, known, start, why, reuse)
        finally:
            rec["wall"]["run_s"] += time.monotonic() - t0
        return _baseline_unseen(_unseen(got), known), ran

    def look_up(unit: dict) -> dict | None:
        """One lookup of the alert's own values (`named_values`), probed and run as a check's unit is, on the case's cap
        and wall; None when either is spent."""
        nonlocal left
        if spent() or left <= 0:
            return None
        ask, absent = _present([unit], probe, *_span(unit["window"]), rec["probed"], {}, backward_catalogue())
        got, ran = _run_units(ask, left, run, backward_catalogue(), start, capped)
        left -= ran
        return (absent + got)[0]

    opened, done, left, later, deferred = list(cats), set(), max(0, int(cap)), [], []
    pairs: set = set()
    scope: dict = {}
    pending = [dict(b) for b in branches]
    unsettled: list = []
    waves = [(0, [("context", context_ids(), None)]),
             (0, [*([("the alert's parent process", owed, None)] if owed else []), *((c, playbook_checks([c])[0], None) for c in cats)])]
    staged = []
    for d in chain_stage_openings(alert) + reading_openings(readings, base_categories=cats):
        pb = d["open_playbook"]
        d["already_open"] = pb in opened
        if not d["already_open"]:
            opened.append(pb)
            staged.append(pb)
            pending += [dict(b, playbook=pb) for b in playbooks.playbook_named(pb).get("branches") or []
                        if isinstance(b, dict)]
        rec["decisions"].append(d)
    rec["opened"] += staged
    if staged:
        waves.append((0, [(pb, list(playbooks.playbook_named(pb).get("checks") or []), None) for pb in staged]))
    linked: list = []
    try:
        rec["named_values"] = named_values.dispatch(alert, table, look_up, lo, hi)
        rec["results"] += rec["named_values"].pop("results")
        linked = named_values.branches(rec["named_values"])
        done.add(named_values.LINES)
    except Exception as e:                                        # noqa: BLE001 — costs the lookup, never the checks
        log.warning("[checks] the lookup of the alert's values failed: %r", e)
        rec["named_values"] = {"error": f"the lookup of the values the alert names failed ({e!r})"}
    while waves or deferred or blank_round() or linked:
        if not waves and not deferred:
            pending, linked, deferred, later = pending + linked, [], later, []
        n = len(rec["rounds"])
        answered_at = len(rec["results"])
        if not waves or (deferred and min(r for r, _w in waves) >= HELD_RANK):
            back, deferred = sorted(deferred, key=lambda u: u["check"] in narrow), []
            got, ran = admit(back, 0 if spent() else left, walled if spent() else capped)
            left -= ran
            rec["results"] += got
            rec["rounds"].append({"round": n, "playbooks": ["the units that waited"], "checks": len({u["check"] for u in back}),
                                  "units": len(back), "blind": 0, "no_record": 0, "dispatched": ran,
                                  "not_run": sum(1 for r in got if r.get("status") == "not-run"), "later": 0,
                                  "readmitted": ran})
        else:
            wave = waves.pop(min(range(len(waves)), key=lambda i: waves[i][0]))[1]
            owner: dict = {}
            fresh_ids: list = []
            parts: list = []
            for pb, pb_ids, only in wave:
                if only is None:
                    for cid in pb_ids:
                        if cid not in done and cid not in owner:
                            owner[cid] = pb
                            fresh_ids.append(cid)
                else:
                    ids_only = [c for c in pb_ids if c in known]
                    for cid in ids_only:
                        owner.setdefault(cid, pb)
                    parts.append(_render_checks(ids_only, ctx, set(only)))
            ids = list(owner)
            done.update(fresh_ids)
            parts.insert(0, _render_checks(fresh_ids, ctx))
            part: dict = {k: [] for k in ("rendered", "unrendered", "blind", "skipped", "no_entity", "missing",
                                          "unscoped")}
            claimed = set(pairs)
            for p in parts:
                mine = set()
                for k in part:
                    for x in p[k]:
                        if isinstance(x, dict) and (x["check"], x["id"]) in claimed:
                            continue
                        if isinstance(x, dict):
                            mine.add((x["check"], x["id"]))
                        part[k].append(x)
                claimed |= mine
            for p in parts:
                for cid, eids in p["scope"].items():
                    scope.setdefault(cid, [])
                    scope[cid] += [i for i in eids if i not in scope[cid]]
            rec["no_entity"] += part["no_entity"]
            rec["unscoped"] += [u for u in part["unscoped"] if u not in rec["unscoped"]]
            rec["missing"] += part["missing"]
            order = {cid: i for i, cid in enumerate(ids)}

            def base(x, n=n, owner=owner) -> dict:
                return {"check": x["check"], "id": x["id"], "entity": x["entity"],
                        "kind": str(targets[x["pos"]].get("kind")), "pos": x["pos"], "round": n,
                        "playbook": owner[x["check"]], "named": _named(targets[x["pos"]]),
                        "names": x["names"]}
            rows = ([dict(base(x), status="blind", why=x["why"], facts={}) for x in part["blind"]]
                    + [dict(base(x), status="skipped", why=x["why"], facts={}) for x in part["skipped"]]
                    + [dict(base(x), status="not-rendered", why=f"{x['code']}: {x['why']}", facts={})
                       for x in part["unrendered"] if x["engine"] == "ch"])
            units = sorted((dict(base(x), statement=x["statement"], window_start=start, window=rec["window"],
                                 **({"baseline_from": x["baseline_from"]} if x.get("baseline_from") else {}),
                                 question=str(known[x["check"]].get("question") or ""),
                                 identity=identity(x["check"], str(targets[x["pos"]].get("kind")), x["entity"]))
                            for x in part["rendered"] if x["engine"] == "ch"),
                           key=lambda u: (u["pos"], order.get(u["check"], 0)))
            pairs |= {(x["check"], x["id"]) for x in rows + units}
            written = len(units)
            if n > 1 and not rows and not units and all(only is not None for _p, _i, only in wave):
                continue
            if spent():
                absent = []
                rows += [dict(u, status="not-run", facts={}, hits=None, why=walled) for u in units]
                units = []
            else:
                read_back(units)
                units, absent = present(units)
            rows += absent
            first = [u for u in units if n == 0 or u["named"]]
            later += [u for u in units if not (n == 0 or u["named"])]
            fresh = [u for u in first if task_kind.identity(u) not in reuse]
            held_back = [u for u in fresh if u["check"] in narrow]
            fresh = [u for u in fresh if u["check"] not in narrow]
            waits = {(b.get("when") or {}).get("check") for b in pending}
            lent = {e["id"] for e in targets if e.get("branch") and not entity_table.named(e)}
            fresh.sort(key=lambda u: (targets[u["pos"]].get("kind") != entity_table.SWARM, u["id"] in lent,
                                      u["check"] not in waits))
            share = left if n == 0 or not (any(r < HELD_RANK for r, _w in waves) or pending) else max(
                sum(1 for u in fresh if u["check"] in waits and u["id"] not in lent), (left + 1) // 2)
            deferred += fresh[share:] + held_back
            got, ran = admit([u for u in first if task_kind.identity(u) in reuse] + fresh[:share], left, capped)
            left -= ran
            rec["results"] += rows + got
            rec["rounds"].append({"round": n, "playbooks": [pb for pb, _i, _o in wave], "checks": len(ids),
                                  "units": written, "blind": sum(1 for x in absent if x["status"] == "blind"),
                                  "no_record": sum(1 for x in absent if x["status"] == "no-record"),
                                  "dispatched": ran, "reused": sum(1 for r in got if r.get("answered_on")),
                                  "not_run": sum(1 for r in got if r.get("status") == "not-run"),
                                  "waiting": len(fresh[share:]) + len(held_back), "later": len(units) - len(first)})
            if n == 0:
                for e in targets:
                    if e["id"] in roles:
                        roles[e["id"]] = host_role(e.get("value"), tenant,
                                                   _entry_facts(got, e["id"], ("host_role.",)))
                continue
        waiting = {u["check"] for u in deferred}
        ready = [b for b in pending if (b.get("when") or {}).get("check") in done
                 and (b.get("when") or {}).get("check") not in waiting]
        pending = [b for b in pending if b not in ready]
        not_yet = {u["check"] for u in later}
        made = [decide_by_code(b, rec["results"], rec["no_entity"], not_yet, rec["unscoped"]) for b in ready]
        asked = [d for d in made if d["decided_by"] is None]
        if asked:
            facts_read = {f"{r['check']}@{r['id']}": r["facts"] for r in rec["results"] if r.get("facts")}
            try:
                answers, failed = list(decide(asked, facts_read) or []), ""
            except Exception as e:                                # noqa: BLE001 — a judgement lost
                answers, failed = [], f"Kira's judgement failed ({e!r})"
            for i, d in enumerate(asked):
                a = answers[i] if i < len(answers) and isinstance(answers[i], dict) else {}
                d.update(decided_by="kira", open=a.get("open") is True,
                         why=str(a.get("why") or "").strip()
                         or f"{failed or 'Kira gave no decision'} — it stays closed")
        answered_now = {r.get("check") for r in rec["results"][answered_at:] if r.get("named", True)} - waiting
        moved = []
        for b, d in unsettled:
            if (b.get("when") or {}).get("check") in answered_now:
                again = decide_by_code(b, rec["results"], rec["no_entity"], not_yet, rec["unscoped"])
                if again["decided_by"] == "code" and (again["open"] or d.get("decided_by") == "code"):
                    was_held = d.get("held")
                    d.clear()
                    d.update(again)
                    if again["open"] or (again.get("held") and not was_held):
                        moved.append((b, d))
        new = []
        settled = list(zip(ready, made))
        for b, d in settled + moved:
            target = d["open_playbook"]
            named_now = _branch_entries(b, d, rec["results"], ctx, tenant)
            rec["entries"] += [x for x in (d.get("entries") or {}).get("added") or []]
            rank = _RANK.get(str(d.get("confidence")), 0)
            if named_now:
                mine = set(playbooks.playbook_named(str(target)).get("checks") or [])
                lifted = [u for u in later if u["id"] in named_now and u["check"] in mine]
                later = [u for u in later if not (u["id"] in named_now and u["check"] in mine)]
                deferred += [dict(u, named=True) for u in lifted]
            if d["open"] and target in opened:
                d["already_open"] = True
                owed = [c for c in playbooks.playbook_named(target).get("checks") or []
                        if any((c, i) not in pairs for i in named_now)]
                if owed:
                    waves.append((rank, [(target, owed, named_now)]))
            elif d["open"] and playbooks.playbook_named(str(target)):
                opened.append(target)
                if target in rec["held"]:
                    rec["held"].remove(target)
                    rec["opened"].append(target)
                    waves = [(min(r, rank) if w[0][0] == target else r, w) for r, w in waves]
                    for x in pending + [u for u, _d in unsettled]:
                        if x.get("playbook") == target:
                            x.pop("via_held", None)
                    continue
                new.append((target, rank, named_now))
                pending += [dict(b2, playbook=target)
                            for b2 in playbooks.playbook_named(target).get("branches") or []
                            if isinstance(b2, dict)]
            elif d.get("held"):
                if target in opened or target in rec["held"]:
                    d["already_open"] = True
                elif playbooks.playbook_named(str(target)):
                    rec["held"].append(target)
                    pending += [dict(b2, playbook=target, via_held=True)
                                for b2 in playbooks.playbook_named(target).get("branches") or []
                                if isinstance(b2, dict)]
                    waves.append((HELD_RANK, [(target, list(playbooks.playbook_named(target).get("checks") or []), None)]))
        rec["decisions"] += made
        unsettled = [(b, d) for b, d in unsettled + settled if not d["open"]]
        rec["opened"] += [pb for pb, _r, _n in new]
        waves += [(r, [(pb, list(playbooks.playbook_named(pb).get("checks") or []), None)]) for pb, r, _n in new]
        waves += [(HELD_RANK, [(pb, list(playbooks.playbook_named(pb).get("checks") or []), named)]) for pb, _r, named in new if named]
    if later:
        late = sorted(later, key=lambda u: (u["pos"], u["round"]))
        cut = f"{capped} — the entries the detection names ran first"
        got, ran, quiet, i = [], 0, 0, 0
        while i < len(late) and quiet < QUIET_SLICES and left - ran > 0 and not spent():
            j = i + 1
            while j < len(late) and (j - i < TAIL_SLICE or late[j]["pos"] == late[j - 1]["pos"]):
                j += 1
            part, n = admit(late[i:j], left - ran, cut)
            got, ran, i = got + part, ran + n, j
            tried, found = _answered_rows(part)
            quiet = 0 if found else quiet + bool(tried)
        rest = late[i:]
        why = (walled if spent() else cut if left - ran <= 0 else
               f"{NO_NEW_INFORMATION}: {QUIET_SLICES} slices in a row of the case's other entries were answered "
               f"with no rows")
        part, _n = admit(rest, 0, why) if rest else ([], 0)
        got += part
        left -= ran
        rec["results"] += got
        rec["rounds"].append({"round": len(rec["rounds"]), "playbooks": ["the case's other entries"],
                              "checks": len({u["check"] for u in later}), "units": len(later),
                              "dispatched": ran, "reused": sum(1 for r in got if r.get("answered_on")),
                              "not_run": sum(1 for r in got if r.get("status") == "not-run"), "later": 0,
                              "stopped": sum(1 for r in got if _stopped(r))})
    rec["roles"] = [dict(roles[i], id=i) for i in roles]
    rec["urgency"] = _urgencies(rec["results"], str(tenant or ""))
    rec["tools"] = _tools(rec["results"], tenant, alert)
    rec["silent"] = _silent(rec["results"], targets, done, known, scope)
    rec["wall"] = {k: round(v, 3) for k, v in rec["wall"].items()}
    try:
        rec["edges"] = causal_edges.dispatch(alert, run, probe, rec["probed"], reuse, host_view, tenant)
    except Exception as e:                                        # noqa: BLE001 — costs the edges, never the checks
        log.warning("[checks] the causal-edge round failed: %r", e)
        rec["edges"] = {"error": f"the causal-edge round failed ({e!r})"}
    try:
        from agents import backward_hunt
        rec["backward"] = backward_hunt.dispatch(alert, rec["results"], run, left, reuse, host_view, tenant, spent)
    except Exception as e:                                        # noqa: BLE001 — costs that round, never the checks
        log.warning("[checks] the backward hunt failed: %r", e)
        rec["backward"] = {"error": f"the backward hunt failed ({e!r})"}
    return rec


@content.pinned
def rerun(check_ids, alert: dict, table: list, tenant: str, run, cap: int, topology: dict | None = None, probe=None,
          clock=None) -> dict:
    """No branch opens: it asks one question again, and a new plan is a
    request of its own. The record `dispatch` keeps, so the matrix, the synthesis and the census read it alike."""
    import time
    alert = alert if isinstance(alert, dict) else {}
    table = [dict(e) for e in table or [] if isinstance(e, dict)]
    targets = [e for e in table if e.get("id") and entity_table.is_target(e)]
    known = catalogue()
    ctx = {"known": known, "targets": targets, "table": table, "alert": alert, "unscoped": unscoped_of(table),
           "roles": {e["id"]: host_role(e.get("value"), tenant) for e in targets if e.get("kind") == "host"},
           "nodes": {str(n.get("id") or "").lower(): n for n in (topology or {}).get("nodes") or []
                     if isinstance(n, dict)} if isinstance(topology, dict) else {}}
    lo, hi = entity_scope.incident_span(alert)
    start = _fmt(lo) if lo is not None else None
    rec: dict = {"playbooks": [], "checks": list(check_ids), "cap": int(cap),
                 "window": f"{_fmt(lo)}{WINDOW_SEP}{_fmt(hi)}" if lo is not None else "", "plan_check": {}, "free_form": {},
                 "rounds": [], "results": [], "no_entity": [], "missing": [], "decisions": [], "opened": [], "held": [],
                 "roles": [], "entries": [], "urgency": [], "tools": [], "silent": [], "probed": {},
                 "wall": {"probe_s": 0.0, "run_s": 0.0}, "content": content.current().hash, "explore": {},
                 "redo": list(check_ids)}
    part = _render_checks(list(check_ids), ctx)
    rec["no_entity"], rec["missing"], rec["unscoped"] = list(part["no_entity"]), list(part["missing"]), part["unscoped"]

    def base(x) -> dict:
        return {"check": x["check"], "id": x["id"], "entity": x["entity"], "kind": str(targets[x["pos"]].get("kind")),
                "pos": x["pos"], "round": 0, "playbook": str(known[x["check"]].get("_domain") or ""),
                "named": _named(targets[x["pos"]]), "names": x["names"]}
    rows = ([dict(base(x), status="blind", why=x["why"], facts={}) for x in part["blind"]]
            + [dict(base(x), status="skipped", why=x["why"], facts={}) for x in part["skipped"]]
            + [dict(base(x), status="not-rendered", why=f"{x['code']}: {x['why']}", facts={})
               for x in part["unrendered"] if x["engine"] == "ch"])
    units = [dict(base(x), statement=x["statement"], window_start=start, window=rec["window"],
                  **({"baseline_from": x["baseline_from"]} if x.get("baseline_from") else {}),
                  question=str(known[x["check"]].get("question") or ""),
                  identity=identity(x["check"], str(targets[x["pos"]].get("kind")), x["entity"]))
             for x in part["rendered"] if x["engine"] == "ch"]
    walled = "the check run's wall clock was spent before it started"
    try:
        out_of_time = clock is not None and float(clock()) <= 0
    except (TypeError, ValueError):
        out_of_time = False
    written = len(units)
    if out_of_time:
        got, ran, absent = [dict(u, status="not-run", facts={}, hits=None, why=walled) for u in units], 0, []
    else:
        t0 = time.monotonic()
        units, absent = _present(units, probe, lo, hi, rec["probed"], {}, known)
        t1 = time.monotonic()
        got, ran = _run_units(units, max(0, int(cap)), run, known, start,
                              f"the case's cap of {int(cap)} check task(s) was reached before it", {})
        got = _baseline_unseen(_unseen(got), known)
        rec["wall"] = {"probe_s": round(t1 - t0, 3), "run_s": round(time.monotonic() - t1, 3)}
    rec["results"] = rows + absent + got
    rec["rounds"].append({"round": 0, "playbooks": ["an analyst's redo"], "checks": len(check_ids), "units": written,
                          "blind": sum(1 for x in absent if x["status"] == "blind"),
                          "no_record": sum(1 for x in absent if x["status"] == "no-record"), "dispatched": ran, "reused": 0,
                          "not_run": sum(1 for r in got if r.get("status") == "not-run"), "waiting": 0, "later": 0})
    return rec


def unanswered(record: dict) -> list:
    """Every check and entry the run did not answer, each with its status and why — `skipped`
    (`_DELIBERATE`) is a decision and is not among them."""
    return [x for x in (record or {}).get("results") or [] if x.get("status") in _UNANSWERED]


def _unread_why(x: dict) -> str:
    """Why a result's presence was not counted: its kind's, its entry's or a needed source's probe."""
    p = x.get("presence") or {}
    return str(p.get("unread") or (p.get("entity") or {}).get("unread")
               or next((c.get("unread") for c in (p.get("sources") or {}).values() if (c or {}).get("unread")), "")
               or "unread")


def unscoped_said(record: dict) -> str:
    """The accounts the run did not ask because the case names no machine for them, each whole with the checks
    left unasked: a gap of the run, said wherever its outcome is. "" when there is none."""
    by: dict = {}
    for u in (record or {}).get("unscoped") or ():
        by.setdefault((str(u.get("id")), str(u.get("entity"))), []).append(str(u.get("check")))
    return "; ".join(f"{i} `{v}` ({len(dict.fromkeys(c))} check(s): {', '.join(dict.fromkeys(c))})"
                     for (i, v), c in by.items())


def unprobed(record: dict) -> list:
    """The tested negatives no presence probe stands behind: their source's records, a source's they need, or
    their entry's were not counted (`_present`)."""
    def unread(p: dict) -> bool:
        return ("records" not in p or ("entity" in p and "records" not in (p["entity"] or {}))
                or any("records" not in (c or {}) for c in (p.get("sources") or {}).values()))
    return [x for x in (record or {}).get("results") or [] if x.get("status") == "negative"
            and not x.get("answered_on") and unread(x.get("presence") or {})]


def _stage_statuses(r: dict) -> dict:
    """{stage: {status: {check: why}}} of every unit whose check declares a kill-chain stage: what a report says of a
    stage nothing showed, since a BLIND check or one not run says nothing either way."""
    known = catalogue()
    out: dict = {}
    for x in r.get("results") or []:
        stage = (known.get(x.get("check")) or {}).get("stage")
        if stage and x.get("status") != "skipped":
            out.setdefault(str(stage), {}).setdefault(str(x.get("status")), {}).setdefault(str(x["check"]), str(x.get("why") or ""))
    return out


def _gaps(r: dict) -> dict:
    """What the run's checklist left unanswered, as codes the chat says in words:
    `gaps`, one row a kill-chain stage, playbook and status — `{"stage": <TA code, "" for a check that declares
    none>, "family": <playbook>, "status", "n"}` — and `needs`, `{source: units}` of the BLIND units, each source the
    check names as one that would answer it (`SOURCES`). Codes and counts, never an entity."""
    known, rows, needs = catalogue(), {}, {}
    for x in unanswered(r):
        check = known.get(x.get("check")) or {}
        key = (str(check.get("stage") or ""), str(x.get("playbook") or check.get("_domain")
                                                  or task_kind.unit_domain(x.get("check"))), str(x.get("status")))
        rows[key] = rows.get(key, 0) + 1
        if x.get("status") == "blind":
            for n in check.get("needs") or ():
                if n in SOURCES:
                    needs[n] = needs.get(n, 0) + 1
    return {"gaps": [{"stage": s, "family": f, "status": st, "n": n} for (s, f, st), n in sorted(rows.items())],
            "needs": needs}


def census(record: dict | None, error: str = "", not_run: str = "", spent=(), unread: str = "") -> dict:
    """The run's checklist as the store keeps it beside the conclusion (D10): how many check × entry pairs
    took each status, those with none (`silent`, each named), and the answered ones a conclusion cites
    (`cited`: the task that holds their rows, here or on a member), and what it left unanswered by stage, playbook
    and status with the sources its blind checks need (`_gaps`). A run whose engine did not run is silent
    whole (`error`), unless the run asked for no plan (`not_run`). `spent`: the case's tasks that ended on their
    attempts (`task_attempts.ended_rows`), which the Final Report lists. `unread`: why the tests of the case's earlier runs
    could not be read, which leaves them silent on this one (`run_book.read`). `content`: the hash of the signed bundle the
    checks were read from."""
    got = _census(record, error, not_run)
    if unread:
        got["silent"] = [*got["silent"], {"check": "*", "id": "", "kind": "", "entity": "",
                                          "why": f"what earlier runs of this case tested could not be read — {unread}"}]
    return dict(got, task_attempts=list(spent)) if spent else got


def _census(record: dict | None, error: str, not_run: str) -> dict:
    r = record if isinstance(record, dict) else {}
    if not r.get("rounds"):
        if not_run:
            return {"status": {}, "silent": [], "cited": [], "note": not_run}
        return {"status": {}, "cited": [], "error": error or "the engine did not run",
                "silent": [{"check": "*", "id": "", "kind": "", "entity": "",
                            "why": f"the playbook checks did not run on this run — {error or 'no record'}"}]}
    c = {k: v for k, v in _status_counts(r).items() if v}
    if r.get("no_entity"):
        c["no-entity"] = len(set(r["no_entity"]))
    if r.get("missing"):
        c["missing"] = len(set(r["missing"]))
    unp = unprobed(r)
    from agents import causal_edges
    return {"status": c, "silent": list(r.get("silent") or []),
            "unprobed": len(unp), "probes": len(r.get("probed") or {}),
            "cited": [{"check": x["check"], "id": x["id"], "entity": x["entity"], "hits": x.get("hits"),
                       "task_id": (x.get("answered_on") or {}).get("task_id") or x.get("task_id"),
                       "case_id": (x.get("answered_on") or {}).get("case_id")}
                      for x in r.get("results") or [] if x.get("status") == "answered"],
            "stages": _stage_statuses(r), **_gaps(r),
            **({"content": r["content"]} if r.get("content") else {}),
            **({"scope": r["scope"]} if isinstance(r.get("scope"), dict) else {}),
            **({"edges": causal_edges.census(r["edges"])} if "edges" in r else {}),
            **(_backward_census(r["backward"]) if "backward" in r else {})}


def _backward_census(rec: dict) -> dict:
    from agents import backward_hunt
    return {"backward": backward_hunt.census(rec)}


def vera_questions(record: dict) -> list:
    """The checks whose statement went to a store and did not answer — handed back, failed, or not
    run as written — as questions VERA writes its own statement for (`failed_questions`)."""
    return [{"question": f"{x['identity']} — {x['question']}", "why_code": x.get("why_code") or x["status"],
             "statement": x.get("statement") or "", "check": x["check"]}
            for x in (record or {}).get("results") or []
            if x.get("status") in ("void", "refused", "failed")]


def _stopped(x: dict) -> bool:
    """Whether a unit was not run because the case's other entries had stopped adding anything."""
    return x.get("status") == "not-run" and str(x.get("why") or "").startswith(NO_NEW_INFORMATION)


def not_run_questions(record: dict) -> list:
    """The units the run's cap or wall left not run, those on the entries the detection or a branch names
    first, as questions VERA asks with the statement code wrote (`failed_questions`, `why_code` `not-run`). A unit
    stopped for no new information is not handed over: VERA's questions are its own exploration's budget."""
    rows = [x for x in (record or {}).get("results") or [] if x.get("status") == "not-run" and x.get("statement")
            and not _stopped(x)]
    held = set((record or {}).get("held") or ())
    return [{"question": f"{x['identity']} — {x['question']}", "why_code": "not-run",
             "statement": x["statement"], "check": x["check"]}
            for x in sorted(rows, key=lambda x: (not x.get("named"), x.get("playbook") in held))]


def _reuse_counts(r: dict) -> dict:
    """{reused, from_host, readmitted, entries, stopped, proposed, explore}: the units cited from an earlier answer
    (`from_host`: another case's on the host), the units that waited and then ran, the entries branches named, the
    units stopped for no new information, those asked for a blank cell, and the case's budget beside the playbook's
    (`explore`)."""
    on = [(x.get("answered_on") or {}) for x in r.get("results") or [] if x.get("answered_on")]
    return {"reused": len(on), "from_host": sum(1 for a in on if a.get("via") == "host"),
            "readmitted": sum(int(x.get("readmitted") or 0) for x in r.get("rounds") or []),
            "entries": len(r.get("entries") or []),
            "stopped": sum(1 for x in r.get("results") or [] if _stopped(x)),
            "proposed": len((r.get("proposed") or {}).get("ran") or []),
            "explore": r.get("explore") if isinstance(r.get("explore"), dict) else {}}


def _status_counts(r: dict) -> dict:
    out = {s: 0 for s in _ANSWERED + _UNANSWERED + _DELIBERATE}
    for x in r.get("results") or []:
        out[x.get("status")] = out.get(x.get("status"), 0) + 1
    return out


def _dispatched(r: dict) -> int:
    return sum(1 for x in r.get("results") or [] if x.get("status") in _ANSWERED
               + ("void", "refused", "failed") and not x.get("answered_on"))


def summary(record: dict) -> str:
    """The ledger step's one line."""
    from agents import causal_edges
    r = record or {}
    c = _status_counts(r)
    kira = (r.get("plan_check") or {}).get("written") or {}
    by = [d.get("decided_by") for d in r.get("decisions") or []]
    u, w = _reuse_counts(r), r.get("wall") or {}
    return (f"dispatch: {_dispatched(r)} check task(s) in {len(r.get('rounds') or [])} round(s) for "
            f"{' + '.join(r.get('playbooks') or []) or '—'}"
            + (f" → opened {' + '.join(r['opened'])}" if r.get("opened") else "")
            + (f" → held open {' + '.join(r['held'])}" if r.get("held") else "")
            + f" · answered {c['answered']} · tested negative {c['negative']} · void {c['void']} · "
              f"refused {c['refused']} · failed {c['failed']} · not run {c['not-run']} · blind "
              f"{c['blind']} · no record of the entity {c['no-record']} · not written {c['not-rendered']} · "
              f"attempts spent {c[task_kind.ATTEMPTS_SPENT]} · SILENT {len(r.get('silent') or [])} · "
              f"negatives no probe stands behind {len(unprobed(r))} · branches decided by code "
              f"{by.count('code')} ({_rank_counts(r)['high']} high, {_rank_counts(r)['low']} low, "
              f"{_unseen_branches(r)} NOT CHECKED, {len(r.get('held') or [])} playbook(s) held open), "
              f"by Kira {by.count('kira')} · "
              f"Kira wrote {sum(kira.values())}, "
              f"{_covered_words(r)}"
            + f" · cap {r.get('cap')}{_explore_text(u['explore'])}: cited from an earlier answer {u['reused']} "
              f"({u['from_host']} from another case on the host), waited then ran {u['readmitted']}, entries named by "
              f"a branch {u['entries']}, stopped for no new information {u['stopped']} · "
              f"probes {len(r.get('probed') or {})} in {w.get('probe_s', 0)}s, check tasks in {w.get('run_s', 0)}s"
            + (f" · {causal_edges.summary(r['edges'])}" if causal_edges.shown(r.get("edges")) else "")
            + _backward_summary(r))


def _backward_summary(r: dict) -> str:
    from agents import backward_hunt
    return f" · {backward_hunt.summary(r['backward'])}" if backward_hunt.shown(r.get("backward")) else ""


def ledger_fields(record: dict) -> dict:
    """The structured facts of the `checks` ledger step: the base rounds under `checks_*`, the opened
    playbooks' under `checks_branch_*`, the outcome counts as ints, the rest as one census."""
    r = record or {}
    c = _status_counts(r)
    res = r.get("results") or []
    first = [x for x in res if x.get("round", 0) <= 1]
    later = [x for x in res if x.get("round", 0) > 1]
    roles: dict = {}
    for row in r.get("roles") or []:
        roles[row["role"]] = roles.get(row["role"], 0) + 1
    by = [d.get("decided_by") for d in r.get("decisions") or []]
    pc = r.get("plan_check") or {}
    free = r.get("free_form") or {}
    u = _reuse_counts(r)
    return {"checks_playbooks": " + ".join(r.get("playbooks") or []),
            "checks_count": len(r.get("checks") or []),
            "checks_rendered": sum(1 for x in first if x.get("statement")),
            "checks_unrendered": sum(1 for x in first if x.get("status") == "not-rendered"),
            "checks_blind": c["blind"], "checks_no_record": c["no-record"],
            "checks_no_entity": len(set(r.get("no_entity") or [])),
            "checks_branch_playbooks": " + ".join(r.get("opened") or []),
            "checks_branch_rendered": sum(1 for x in later if x.get("statement")),
            "checks_branch_unrendered": sum(1 for x in later if x.get("status") == "not-rendered"),
            "host_role_dual": roles.get("dual", 0),
            "checks_dispatched": _dispatched(r),
            "checks_answered": c["answered"], "checks_negative": c["negative"],
            "checks_unanswered": c["void"] + c["refused"] + c["failed"],
            "checks_not_run": c["not-run"], "checks_attempts_spent": c[task_kind.ATTEMPTS_SPENT],
            "checks_rounds": len(r.get("rounds") or []),
            "checks_silent": len(r.get("silent") or []), "checks_unprobed": len(unprobed(r)),
            "checks_branch_code": by.count("code"), "checks_branch_kira": by.count("kira"),
            "checks_branch_unseen": _unseen_branches(r),
            "checks_branch_high": _rank_counts(r)["high"], "checks_branch_low": _rank_counts(r)["low"],
            "checks_branch_held": len(r.get("held") or []),
            "checks_opened_by_reading": sum(1 for d in r.get("decisions") or [] if d.get("hypothesis")
                                            and d.get("open") and not d.get("already_open")),
            "checks_covered": len(free.get("covered") or []),
            "checks_free_form": int(free.get("kept") or 0),
            "checks_covered_readmitted": sum(1 for x in free.get("covered") or [] if x.get("readmitted")),
            "checks_covered_refused": len(free.get("refused") or []),
            "checks_cap": int(r.get("cap") or 0), "checks_reused_host": u["from_host"],
            "checks_readmitted": u["readmitted"], "checks_branch_entries": u["entries"],
            "checks_stopped": u["stopped"], "checks_case_cap": int(u["explore"].get("cap") or r.get("cap") or 0),
            "checks_explore": int(u["explore"].get("spent") or 0),
            "checks_explore_reserve": int(u["explore"].get("reserve") or 0),
            "checks_probes": len(r.get("probed") or {}),
            "checks_probe_ms": int(1000 * float((r.get("wall") or {}).get("probe_s") or 0)),
            "checks_run_ms": int(1000 * float((r.get("wall") or {}).get("run_s") or 0)),
            **_edge_fields(r),
            "checks_census": {"status": c, "roles": roles, "rounds": r.get("rounds") or [],
                              "silent": [f"{x['check']}@{x['id']}" for x in r.get("silent") or []],
                              "probes": len(r.get("probed") or {}),
                              "opened": r.get("opened") or [], "held": r.get("held") or [],
                              "entries": [f"{e.get('id')} {e.get('kind')} {e.get('value')}"
                                          for e in r.get("entries") or []],
                              "decisions": [f"{d.get('from')}: {d.get('rule')} > {d.get('above')} → "
                                            f"{d.get('open_playbook')} {_state_word(d)} by {d.get('decided_by')}"
                                            + (f", {d['confidence']} confidence" if d.get("confidence") else "")
                                            for d in r.get("decisions") or []],
                              "refused": sorted({x.get("why_code") or "" for x in res
                                                 if x.get("status") == "refused"}),
                              "kira_written": pc.get("written") or {},
                              "kira_refused": pc.get("refused") or {}}}


_BADGE = {"answered": "{hits} row(s)", "negative": "0 rows — tested negative",
          "void": "VOID — a store did not run it as written", "refused": "REFUSED by the store",
          "failed": "FAILED — no answer", "not-run": "NOT RUN", "blind": "BLIND — no source",
          "no-record": "NO RECORD of the entity", "not-rendered": "NOT WRITTEN",
          "skipped": "not asked, for the reason given",
          task_kind.ATTEMPTS_SPENT: "ATTEMPTS SPENT — not asked again"}


def _at(x: dict) -> str:
    return f"`{x['check']}` @ {x['id']} {x['kind']} `{x['entity']}`"


def _unseen_branches(r: dict) -> int:
    """The branches left unsettled because no record could show their fact (`decide_by_code`, NOT CHECKED)."""
    return sum(1 for d in r.get("decisions") or [] if d.get("not_checked"))


def _rank_counts(r: dict) -> dict:
    """The branches that opened, by what their fact said (`decide_by_code`)."""
    ranks = [d.get("confidence") for d in r.get("decisions") or [] if d.get("open")]
    return {"high": ranks.count("high"), "low": ranks.count("low")}


def _state_word(d: dict) -> str:
    return ("OPEN" if d.get("open") else "HELD OPEN" if d.get("held") else "NOT CHECKED" if d.get("not_checked")
            else "closed")


def _decision_line(d: dict) -> str:
    head = (f"**OPEN** `{d.get('open_playbook')}`" if d.get("open") and not d.get("already_open")
            else f"open (already running) `{d.get('open_playbook')}`" if d.get("open")
            else f"held open `{d.get('open_playbook')}`" if d.get("held")
            else f"NOT CHECKED `{d.get('open_playbook')}`" if d.get("not_checked")
            else f"closed `{d.get('open_playbook')}`")
    if d.get("hypothesis"):
        return f"- {head} ({d.get('from')} claims stage {d['stage']}) — code: {d.get('why')}"
    if d.get("stage"):
        return f"- {head} (`{d.get('from')}`, stage {d['stage']} not evidenced) — code: {d.get('why')}"
    who = "Kira" if d.get("decided_by") == "kira" else "code"
    return (f"- {head} (rule of `{d.get('from')}`: `{d.get('rule')}` > {d.get('above')}"
            + (f", high past {d['strong']}" if d.get("strong") is not None else "") + f") — {who}: "
            f"{d.get('why')}" + (f" · unread: {'; '.join(d['unread'])}" if d.get("unread") else "")
            + _entries_text(d.get("entries")))


def _entries_text(got) -> str:
    """What a branch named from its fact (`_branch_entries`), whole, with what it left out counted."""
    if not isinstance(got, dict):
        return ""
    bits = [", ".join(f"{e['id']} {e['kind']} `{e['value']}`" for e in got.get("added") or [])]
    bits += [f"named already held {', '.join(got.get('named') or [])}" if got.get("named") else "",
             f"{got['left_out']} more found, not added (at most {BRANCH_ENTRIES} a branch)" if got.get("left_out") else "",
             "not asked: " + "; ".join(got["not_asked"]) if got.get("not_asked") else ""]
    bits = [b for b in bits if b]
    return f" · entries from `{got.get('from')}`: " + (" · ".join(bits) if bits else "none it did not hold")


def _tool_line(t: dict) -> str:
    bits = [f"path {t['path_kind']}" if t.get("path_kind") else "",
            "RENAMED from " + f"`{t['original_name']}`" if t.get("renamed") is True else "",
            "named in " + ", ".join(f"{m['list']}/{m['item']} by {m['by']}" for m in t["name_matches"])
            if t.get("name_matches") else "",
            "command markers " + ", ".join(f"`{m['marker']}`" for m in t["command_markers"])
            if t.get("command_markers") else "",
            "downloaded by " + ", ".join(str(d.get("by")) for d in t["downloaded"]) if t.get("downloaded") else "",
            "URLs " + ", ".join(t["urls"]) if t.get("urls") else "",
            f"hash `{t['hash']}` ({t['ti']})" if t.get("hash") else str(t.get("ti") or ""),
            f"parent `{t['parent']}`" if t.get("parent") else "",
            f"declared: {t['declared']}" if t.get("declared") else ""]
    return (f"- {t['id']} `{t['host']}`: `{t['binary']}` ({t.get('check')}) — "
            + " · ".join(b for b in bits if b))


def _telling(t: dict) -> bool:
    """A feature record that tells the binary apart from the estate's own: renamed, listed by name
    or command, delivered by a download, or run from a temporary or user-writable path."""
    return bool(t.get("renamed") is True or t.get("name_matches") or t.get("command_markers")
                or t.get("downloaded") or t.get("urls") or t.get("path_kind") in ("temp", "user-writable"))


def brief(record: dict) -> str:
    """The run as the synthesis and VERA read it: what each check answered, with the facts code read
    from its rows, values whole; each branch and who decided it; the scan urgency; the binaries
    whose features tell them apart; and every check not answered, with why — a BLIND or NOT RUN
    check is not a negative. "" when the engine did not run."""
    r = record or {}
    if not r.get("rounds"):
        return ""
    res = r.get("results") or []
    c = _status_counts(r)
    lines = [f"**PLAYBOOK CHECKS — run by code: {_dispatched(r)} check task(s) on "
             f"`{' + '.join(r.get('playbooks') or []) or '—'}`"
             + (f", and on `{' + '.join(r['opened'])}` a branch opened" if r.get("opened") else
                ", no branch opened another playbook")
             + (f", and on `{' + '.join(r['held'])}` held open on a fact no source writes — its checks ran last, as "
                "nothing's evidence" if r.get("held") else "")
             + f" · window {r.get('window') or 'none'}.** Code wrote each statement from the check "
               "catalogue and TORA ran it as written, a round's units as one batch; each fact below is what code "
               "read from its rows, and the rows are on its playbook's `[TORA] [checks …]` task's evidence file. A BLIND, "
               "NOT RUN or NOT WRITTEN check is not a negative: nothing was asked; nor is one with NO RECORD of "
               "the entity: no record of its kind named it.", _budget_line(r), ""]
    rows = [x for x in res if x.get("status") == "answered"]
    lines.append(f"Answered with rows ({len(rows)}):")
    for x in rows:
        got = " · ".join(f"{k[len(x['check']) + 1:]}={_shown(v)}" for k, v in (x.get("facts") or {}).items())
        lines.append(f"- [{_BADGE['answered'].format(hits=x.get('hits'))}] {_at(x)} — "
                     f"{got or x.get('why') or 'no fact read'}" + (f" ({x['why']})" if x.get("answered_on") else "")
                     + (" · BLIND " + ", ".join(k[len(x['check']) + 1:] for k in x["blind_facts"])
                        + f" — {x.get('blind_why')}" if x.get("blind_facts") else ""))
    neg = [x for x in res if x.get("status") == "negative"]
    unp = unprobed(r)
    if neg:
        lines += ["", f"Tested negative — ran as written, 0 rows, over a source that holds records of the "
                      f"kind it reads ({len(neg) - len(unp)}): "
                  + (", ".join(f"`{x['check']}@{x['id']}`" + (f" ({x['why']})" if x.get("answered_on") else "")
                               for x in neg if x not in unp) or "none")]
    if unp:
        lines += [f"Tested negative with NO presence probe behind it — its source's or its entry's records were not "
                  f"counted, so this zero may be a missing source or a missed entry ({len(unp)}): "
                  + ", ".join(f"`{x['check']}@{x['id']}` ({_unread_why(x)})" for x in unp)]
    if r.get("decisions"):
        lines += ["", "Branches:"] + [_decision_line(d) for d in r["decisions"]]
    for u in r.get("urgency") or []:
        lines += ["", f"Scan urgency of {u['id']} `{u['entity']}` (code): **{u.get('urgency')}** — "
                      f"{u.get('rule')}. {u.get('recommend')}"
                  + (f" Targeted: {'; '.join(u['targeted'])}." if u.get("targeted") else "")
                  + (f" Broad: {'; '.join(u['broad'])}." if u.get("broad") else "")
                  + (f" Missing: {', '.join(u['missing'])}." if u.get("missing") else "")]
    tools = r.get("tools") or []
    telling = [t for t in tools if _telling(t)]
    if tools:
        lines += ["", f"Tool features — {len(tools)} binar(y/ies) read, {len(telling)} with a feature "
                      f"that tells it apart (the rest run from a system or installed path, unrenamed, "
                      f"named in no list, delivered by no download; they are on their tasks):"]
        lines += [_tool_line(t) for t in telling]
    from agents import causal_edges
    lines += causal_edges.brief_lines(r.get("edges"))
    from agents import backward_hunt, named_values
    lines += backward_hunt.brief_lines(r.get("backward"))
    said = named_values.lines(r.get("named_values"))
    lines += ["", "Values the alert names, looked up in the other systems' lines:", *said] if said else []
    gaps = unanswered(r)
    lines += ["", f"Not answered ({len(gaps)}) — void {c['void']}, refused {c['refused']}, failed "
                  f"{c['failed']}, not run {c['not-run']}, blind {c['blind']}, no record of the entity "
                  f"{c['no-record']}, not written "
                  f"{c['not-rendered']}, attempts spent {c[task_kind.ATTEMPTS_SPENT]}:"]
    lines += _gap_lines(gaps) or ["- none"]
    lines += _silent_lines(r)
    return "\n".join(lines)


def _covered_words(r: dict) -> str:
    free = r.get("free_form") or {}
    gone = free.get("covered") or []
    back = sum(1 for x in gone if x.get("readmitted"))
    return f"{len(gone)} task(s) covered by a check" + (f", {back} of them run after all: the check asked nothing" if back else "")


def _explore_text(e: dict) -> str:
    """The case's budget the playbook's cap is a share of, "" when the run was given none."""
    if not e.get("cap"):
        return ""
    return (f" of the case's {e['cap']}, {e.get('spent', 0)} of a reserve of {e.get('reserve', 0)} spent on the "
            f"planner's own tasks")


def _budget_line(r: dict) -> str:
    """How the run spent its cap: what it cited instead of asking, what waited, what branches named, what stopped
    for no new information, what is left for VERA."""
    u, c = _reuse_counts(r), _status_counts(r)
    return (f"Budget: {_dispatched(r)} of a cap of {r.get('cap')} check task(s){_explore_text(u['explore'])} · "
            f"{u['reused']} cited from an earlier answer, not asked again ({u['from_host']} from another case on the "
            f"host) · {u['readmitted']} ran after waiting for the playbooks a branch might open · {u['entries']} "
            f"entr(y/ies) named by a branch · {u['proposed']} asked for a blank cell of a reading · "
            f"{c['not-run'] - u['stopped']} not run, each handed to VERA as a "
            f"question · {u['stopped']} not run on the case's other entries once {QUIET_SLICES} slices in a row "
            f"found no rows (no new information)")


def _silent_lines(r: dict) -> list:
    """The checks the run owed a status and left without one: the case is not COMPLETE while one stands,
    and the next run asks them again."""
    gone = r.get("silent") or []
    if not gone:
        return []
    return ["", f"**SILENT ({len(gone)}) — no status, so this case is not COMPLETE; the next run asks them "
                f"again:**"] + [f"- `{x['check']}` @ {x['id']} {x['kind']} `{x['entity']}` — {x['why']}"
                                for x in gone]


def _gap_lines(gaps: list) -> list:
    """The checks not answered, one line per status, entry and reason, each check named."""
    grouped: dict = {}
    for x in gaps:
        grouped.setdefault((x["status"], x["id"], x["kind"], x["entity"], x.get("why") or "no reason given"),
                           []).append(x["check"])
    return [f"- {_BADGE[st]} · {eid} {kind} `{ent}` — {why}: " + ", ".join(f"`{c}`" for c in cs)
            for (st, eid, kind, ent, why), cs in grouped.items()]


def triage_md(record: dict) -> list:
    """The playbook checks' section of the "Kira — Triage Analysis" note, whole — the note is written in
    parts when long: counts, the planner's tasks the checks covered, each host's role as its rows
    read, every branch and who decided it, every check not answered with why, then the answered
    ones by name (their facts are in the synthesis note, their rows on their tasks)."""
    r = record or {}
    c = _status_counts(r)
    free = r.get("free_form") or {}
    out = ["", "## 6. Playbook checks — dispatched", "",
           "_Code wrote each statement from the check catalogue and the entity table; TORA ran a round's "
           "units as one batch, and each playbook's are on one `[TORA] [checks <playbook>]` task with their "
           "results table, the store keeping each unit's answer by its check and entry; code read the facts from its rows and "
           "decided each branch on the entries the detection or a branch names, held open what no source could show, and "
           "Kira decided those a store did not answer. The facts are in **Kira — Findings & Synthesis**._  ",
           "",
           f"**Playbooks:** `{' + '.join(r.get('playbooks') or []) or '—'}`"
           + (f" → opened `{' + '.join(r['opened'])}`" if r.get("opened") else "")
           + (f" → held open `{' + '.join(r['held'])}`" if r.get("held") else "")
           + f" · **rounds:** {len(r.get('rounds') or [])} · **check tasks:** {_dispatched(r)} "
             f"(answered {c['answered']} · tested negative {c['negative']} · void {c['void']} · "
             f"refused {c['refused']} · failed {c['failed']}) · **not run:** {c['not-run']} (cap "
             f"{r.get('cap')}) · **blind:** {c['blind']} (presence probes {len(r.get('probed') or {})}) · "
             f"**no record of the entity:** {c['no-record']} · **attempts spent:** {c[task_kind.ATTEMPTS_SPENT]} · "
             f"**SILENT:** {len(r.get('silent') or [])} · **not asked, with why below:** "
             f"{c['skipped']} · **not written:** {c['not-rendered']} · **no entity of their kind:** "
             + (", ".join(f"`{x}`" for x in dict.fromkeys(r.get("no_entity") or [])) or "none")
             + " · **NOT ASKED, the account's machine UNKNOWN:** " + (unscoped_said(r) or "none") + "  ",
           f"**Window:** {r.get('window') or '_none — the alert carries no time_'}  ",
           f"**{_budget_line(r)}**  ",
           f"**Kira's own tasks:** {int(free.get('kept') or 0)} kept · {_covered_words(r)}"
           + "".join(f"; «{x['q']}» ({x['id']} {x['kind']}) ← `{x['check']}`: {x.get('status') or 'not settled'}"
                     + (" — it ran after all" if x.get("readmitted") else
                        f" — not run: {x['not_readmitted']}" if x.get("not_readmitted") else "")
                     for x in free.get("covered") or [])
           + "".join(f"; «{x['q']}» stays: it names `{x['check']}`, but {x['why']}" for x in free.get("refused") or [])]
    out += ["", "**Host role** (read from the context checks' rows)"]
    for v in r.get("roles") or []:
        red = "**RED — dual role.** " if v.get("role") == "dual" else ""
        out.append(f"- {red}`{v.get('host')}` ({v.get('id')}): **{v.get('role')}** · confidence "
                   f"{v.get('confidence')} · method {v.get('method')}")
        out += [f"  - {e}" for e in v.get("evidence") or []]
    if not r.get("roles"):
        out.append("- _no host in the entity table_")
    if r.get("decisions"):
        out += ["", "**Branches**"] + [_decision_line(d) for d in r["decisions"]]
    for u in r.get("urgency") or []:
        out.append(f"- scan urgency of {u['id']} `{u['entity']}`: **{u.get('urgency')}** — {u.get('rule')}")
    from agents import causal_edges
    if causal_edges.shown(r.get("edges")):
        out += ["", "**Causal edges between adjacent kill-chain stages** (code joined each pair of "
                    "stages on the lines both sides hold; a link is evidence for a merge, never a merge)"]
        out += causal_edges.lines(r["edges"])
    from agents import backward_hunt
    if backward_hunt.shown(r.get("backward")):
        out += ["", "**Backward hunt** (the first stage showed nothing, so code asked the lake for the case's "
                    "strong values across the whole retention, by exact value)"]
        out += backward_hunt.lines(r["backward"])
    from agents import named_values
    said = named_values.lines(r.get("named_values"))
    out += ["", "**Values the alert names, looked up in the other systems' lines**", *said] if said else []
    gaps = unanswered(r)
    out += ["", f"**Not answered ({len(gaps)})**"] + (_gap_lines(gaps) or ["- none"])
    skipped = [x for x in r.get("results") or [] if x.get("status") in _DELIBERATE]
    if skipped:
        out += ["", f"**Not asked: no question to ask, so no gap ({len(skipped)})**"] + _gap_lines(skipped)
    out += _silent_lines(r)
    unp = unprobed(r)
    if unp:
        out.append(f"**Tested negative, no presence probe behind it ({len(unp)}):** " + ", ".join(
            f"`{x['check']}@{x['id']}` — {_unread_why(x)}" for x in unp) + "  ")
    held = [x for x in r.get("results") or [] if x.get("blind_facts")]
    if held:
        out.append(f"**BLIND against the baseline — answered, the facts that count against it read nothing "
                   f"({len(held)}):** " + ", ".join(
                       f"`{x['check']}@{x['id']}` " + " · ".join(f"`{k[len(x['check']) + 1:]}` = {_shown(v)}"
                                                                for k, v in x["blind_facts"].items())
                       + f" — BLIND: {x.get('blind_why')}" for x in held) + "  ")
    for label, status in (("Answered", "answered"), ("Tested negative", "negative")):
        out.append(f"**{label}:** " + (", ".join(f"`{x['check']}@{x['id']}`" for x in r.get("results") or []
                                                 if x.get("status") == status) or "_none_") + "  ")
    before = [x for x in r.get("results") or [] if isinstance(x.get("answered_on"), dict)]
    if before:
        out.append("**Answered before, not asked again:** " + ", ".join(
            f"`{x['check']}@{x['id']}` ({task_kind.task_ref(x['answered_on'].get('task_id'), x.get('identity'))} of "
            f"case #{x['answered_on'].get('case_id')}"
            + (" on the same host" if x["answered_on"].get("via") == "host" else "")
            + (f", over {x['answered_on']['window']}" if x["answered_on"].get("window") else "") + ")"
            for x in before) + "  ")
    return out



_PROBE_VALUES = {"host": ("probe-host-01", "alert.hostname"), "user": ("probe_user", "alert.user_name"),
                 "ip": ("10.0.0.1", "alert.src_ip"), "domain": ("probe.example", "alert.dns_query"),
                 "file": ("C:\\probe\\x.exe", "alert.file_path"),
                 "hash": ("md5:d41d8cd98f00b204e9800998ecf8427e", "alert.obs_hash"),
                 entity_table.WORKLOAD: ("probe-ns/probe-app", f"alert.{entity_table.WORKLOAD}")}


def _probe_table() -> list:
    return [{"id": f"E{i}", "kind": k, "value": v, "role": "target", "source": s}
            for i, (k, (v, s)) in enumerate(_PROBE_VALUES.items(), 1)]


def rewrite_misses(statement: str) -> list:
    """[(rule id, [what it becomes that the statement does not select])] — each id of `REWRITTEN` a rendered
    statement selects without every id the gateway rewrites it to."""
    vals, pats = check_sql.selected(check_sql.where_of(statement)[1], "rule_id")

    def asks(rid: str) -> bool:
        return rid in vals or any(check_sql.like(p, rid) for p in pats)
    return [(rid, miss) for rid, to in REWRITTEN.items() if asks(rid)
            for miss in [[t for t in to if not asks(t)]] if miss]


_ATTACK_KEYS = ("category", "description", "checks", "branches", "response_tasks", "checklist", "stages",
                "surfaces", "investigation_phases", "tora_hints", "decision_logic", "expected_outcomes",
                "common_mistakes", "escalate_if", "time_budget", "exercises")
_TACTIC = re.compile(r"TA\d{4}")


def _response_task_problems(cat: str, tasks) -> list:
    """Everything wrong with one playbook's response tasks: each an action an analyst decides, declared with
    what approving it risks (`playbooks.response_task`)."""
    bad = []
    for t in tasks or []:
        if not isinstance(t, dict):
            bad.append(f"playbook `{cat}` response task {t!r} is a bare string: it declares no approval, blast "
                       f"radius or reversibility for the analyst who decides it")
            continue
        w = f"playbook `{cat}` response task `{t.get('id')}`"
        bad += [f"{w} has unknown key `{k}`" for k in t if k not in playbooks.RESPONSE_TASK_KEYS]
        bad += [f"{w} lacks `{k}`" for k in ("id", "action", "requires_approval", "reversible", "blast_radius")
                if t.get(k) in (None, "")]
        if str(t.get("id") or "").split("-", 1)[0] not in playbooks.RESPONSE_PHASES:
            bad.append(f"{w}: the id starts with no phase ({', '.join(playbooks.RESPONSE_PHASES)})")
        if t.get("blast_radius") not in playbooks.BLAST_RADII:
            bad.append(f"{w}: blast_radius {t.get('blast_radius')!r} is not one of {', '.join(playbooks.BLAST_RADII)}")
        if t.get("requires_approval") and not t.get("approver_role"):
            bad.append(f"{w} requires approval and names no approver_role")
        if (t.get("blast_radius") in ("service", "data", "enterprise") or t.get("reversible") is False) \
                and not t.get("precautions"):
            bad.append(f"{w} is irreversible or reaches a service, data or the enterprise and states no precautions")
        if t.get("auto_execute") and (t.get("requires_approval") or not t.get("reversible")
                                      or t.get("blast_radius") != "single_ip"):
            bad.append(f"{w}: auto_execute is only for a reversible single_ip action that needs no approval")
    ids = [t.get("id") for t in tasks or [] if isinstance(t, dict)]
    bad += [f"playbook `{cat}` declares response task `{i}` twice" for i in set(ids) if ids.count(i) > 1]
    return bad


def _list_problems() -> list:
    """Everything wrong with lists.yaml: each list a non-empty sequence of named items, each field a
    non-empty list of its declared type, a port a port, a crown a crown_jewels role."""
    bad: list = []
    if not lists():
        return ["no code-owned list loaded — agents/playbooks/checks/lists.yaml is missing or empty"]
    for name, items in lists().items():
        if not isinstance(items, list) or not items:
            bad.append(f"list `{name}` is not a non-empty sequence of items")
            continue
        seen: set = set()
        for item in items:
            label = (item or {}).get("name") if isinstance(item, dict) else None
            where = f"list `{name}` item `{label}`"
            if not label or label in seen:
                bad.append(f"{where}: every item has a name, once per list")
            seen.add(label)
            for k, v in (item.items() if isinstance(item, dict) else ()):
                kind = LIST_FIELDS.get(k)
                if kind is None:
                    if k not in _ITEM_LABELS:
                        bad.append(f"{where} has unknown field `{k}`")
                    elif k == "crown" and v not in crown_jewels.ROLES:
                        bad.append(f"{where}: crown `{v}` is not a crown_jewels role")
                    continue
                ok = isinstance(v, list) and v and all(
                    isinstance(x, kind) and not isinstance(x, bool) and (
                        0 < x < 65536 if kind is int else bool(x.strip()) and "\n" not in x) for x in v)
                if not ok:
                    bad.append(f"{where} field `{k}` is not a non-empty list of "
                               f"{'ports' if kind is int else 'strings'}")
    crown = {p for i in lists().get("services") or () if isinstance(i, dict) and i.get("crown") == "database"
             for p in i.get("ports") or ()}
    if crown != set(list_values("database_services", "ports")):
        bad.append(f"list `database_services` holds ports {sorted(set(list_values('database_services', 'ports')))}, and "
                   f"`services` crowns {sorted(crown)} a database: a lateral check and a scan's target would disagree")
    return bad


def _entries_problems(cat: str, b: dict, known: dict, runs) -> list:
    """What is wrong with a branch's `entries`: a list fact of a check the playbook runs, and a kind code asks."""
    spec = b.get("entries")
    if spec is None:
        return []
    w = b.get("when") or {}
    where = f"playbook `{cat}` branch on `{w.get('check')}.{w.get('fact')}` → `{b.get('open')}`"
    if not isinstance(spec, dict) or set(spec) - {"fact", "kind", "check"}:
        return [f"{where}: `entries` is `{{fact, kind[, check]}}`"]
    cid = str(spec.get("check") or w.get("check"))
    rd = next((x for x in (known.get(cid) or {}).get("reads") or [] if x.get("fact") == spec.get("fact")), None)
    bad = []
    if rd is None or rd.get("take") not in ("values", "union"):
        bad.append(f"{where}: `entries` names `{cid}.{spec.get('fact')}`, which is no list of values a check reads")
    elif cid not in runs:
        bad.append(f"{where}: `entries` reads `{cid}`, which the playbook does not run")
    if spec.get("kind") not in BRANCH_KINDS:
        bad.append(f"{where}: `entries` kind {spec.get('kind')!r} is not one of {', '.join(BRANCH_KINDS)}")
    return bad


def problems() -> list:
    """Everything wrong with the catalogue and the playbooks' references to it, [] when sound."""
    loaded = _load()
    bad = [f"check id `{d}` is declared twice" for d in loaded.get("dupes") or []]
    if not loaded["checks"]:
        return bad + ["the check catalogue is empty — no file under agents/playbooks/checks/ loaded"]
    probe = _probe_table()
    alert = {"time": "2026-10-01T12:00:00Z", "contributing_events": [
        {"event_id": "probe-1", "time": "2026-10-01T12:00:00Z", "hostname": _PROBE_VALUES["host"][0],
         "cmd_line": "probe.exe /flag", "process_name": "probe.exe", "parent_process_name": "parent.exe",
         "dst_ip": _PROBE_VALUES["ip"][0], "rule_id": "probe_rule"}]}
    for cid, c in loaded["checks"].items():
        where = f"check `{cid}`"
        bad += [f"{where} has unknown key `{k}`" for k in c if k not in _CHECK_KEYS and k != "_domain"]
        bad += [f"{where} lacks `{k}`" for k in _REQUIRED if k not in c]
        from agents import evidence_matrix
        bad += evidence_matrix.problems(cid, c)
        bad += mechanisms.check_problems(cid, c)
        if not _ID.fullmatch(cid) or cid.split(".", 1)[0] != c["_domain"]:
            bad.append(f"{where}: an id is `<domain>.<name>` in lower case, and its file's domain is "
                       f"`{c['_domain']}`")
        bad += [f"{where} applies to `{a}`, not one of {', '.join(APPLIES_TO)}"
                for a in c.get("applies_to") or [] if a not in APPLIES_TO]
        if c.get("role") not in ROLES:
            bad.append(f"{where} has role {c.get('role')!r}, not one of {', '.join(ROLES)}")
        bad += [f"{where} needs `{n}`, not one of {', '.join(SOURCES)}" for n in c.get("needs") or []
                if n not in SOURCES]
        sql = str(c.get("sql") or "")
        if not sql:
            bad.append(f"{where} has no `sql`")
        bad += [f"{where} `sql` holds `{b}`, which code never fills"
                for b in dict.fromkeys(_BRACED.findall(re.sub(r"'(?:[^'\\]|\\.|'')*'", "''", sql)))
                if b not in PLACEHOLDERS and not _LIST.fullmatch(b)
                and not (_FLAGGED.fullmatch(b) and b[9:-1] in FLAGGED_COLUMNS)]
        bad += [f"{where} `sql` names `{m.group(0)}`, a list or field lists.yaml does not hold"
                for m in _LIST.finditer(sql) if not list_values(m.group(1), m.group(2))
                or m.group(2) not in LIST_FIELDS]
        if sql and not any(n in sql for n in _ENTITY_NAMES):
            bad.append(f"{where} `sql` never names `{{entity}}` — a check is about an entity")
        if sql and "{window}" not in sql:
            bad.append(f"{where} `sql` is not bounded by `{{window}}`")
        if bool(c.get("baseline")) != ("{baseline}" in sql):
            bad.append(f"{where}: `baseline: true` and a `{{baseline}}` in its sql go together")
        facts_seen = set()
        for rd in c.get("reads") or []:
            if not isinstance(rd, dict):
                bad.append(f"{where} has a `reads` entry that is not a mapping")
                continue
            bad += [f"{where} read `{rd.get('fact')}` has unknown key `{k}`" for k in rd
                    if k not in _READ_KEYS]
            if rd.get("take") not in TAKES:
                bad.append(f"{where} read `{rd.get('fact')}` takes {rd.get('take')!r}, not one of "
                           f"{', '.join(TAKES)}")
            if rd.get("fact") in facts_seen or not rd.get("fact"):
                bad.append(f"{where} reads fact {rd.get('fact')!r} twice or without a name")
            facts_seen.add(rd.get("fact"))
            names = rd.get("column")
            names = names if isinstance(names, list) else [names] if names else []
            if rd.get("take") != "rows" and not names:
                bad.append(f"{where} read `{rd.get('fact')}` names no column")
            bad += [f"{where} read `{rd.get('fact')}` reads column `{n}`, which its sql does not "
                    f"return" for n in names if not re.search(rf"\b{re.escape(str(n))}\b", sql)]
            if (rd.get("take") == "new" or rd.get("since")) and not c.get("baseline"):
                bad.append(f"{where} read `{rd.get('fact')}` keeps what is new in the window, which needs a baseline")
            if rd.get("take") == "seen_before" and not c.get("baseline"):
                bad.append(f"{where} read `{rd.get('fact')}` counts what was seen before the window, which needs a "
                           f"baseline")
            for key in ("since", "before"):
                if rd.get(key) and not re.search(rf"\b{re.escape(str(rd[key]))}\b", sql):
                    bad.append(f"{where} read `{rd.get('fact')}` is kept `{key}` `{rd[key]}`, which its sql does "
                               f"not return")
            if rd.get("before") and (rd.get("take") == "new" or not c.get("baseline")):
                bad.append(f"{where} read `{rd.get('fact')}` keeps what came before the window, which needs a "
                           f"baseline and is no `new` count")
            if rd.get("take") == "json" and not rd.get("path"):
                bad.append(f"{where} read `{rd.get('fact')}` is `json` with no `path`")
            if rd.get("take") == "escalations" and len(names) != len(ESCALATION_COLUMNS):
                bad.append(f"{where} read `{rd.get('fact')}` is `escalations` over {len(names)} column(s), not its "
                           f"{len(ESCALATION_COLUMNS)}: {', '.join(ESCALATION_COLUMNS)}")
        rewrites: set = set()
        for a in c.get("applies_to") or []:
            entry = next((e for e in probe if e["kind"] in APPLIES_TO.get(a, ())), None)
            if entry is None:
                continue
            got = render(c, entry, probe, alert)
            bad += [f"{where} does not render for a {a} on the lake: {code} — {why}"
                    for code, why in got["why"].values()]
            rewrites |= {(rid, tuple(miss)) for rid, miss in (rewrite_misses(got["ch"]) if "ch" in got else ())}
        bad += [f"{where} selects `{rid}` on the lake and not {', '.join(f'`{m}`' for m in miss)}, "
                f"which the gateway rewrites it to — it reads nothing where the rewrite applies"
                for rid, miss in sorted(rewrites)]
    attack = playbooks.attack_playbooks()
    opened = set()
    for cat, pb in [*playbooks._all().items(), *attack.items()]:
        if cat in attack:
            bad += [f"attack playbook `{cat}` has unknown key `{k}`" for k in pb if k not in _ATTACK_KEYS]
            bad += [f"attack playbook `{cat}` lacks `{k}`" for k in ("description", "checks",
                                                                    "response_tasks") if not pb.get(k)]
            bad += [f"attack playbook `{cat}` response task {t!r} declares no phase (Contain, Eradicate, "
                    f"Recover, Lessons)" for t in pb.get("response_tasks") or []
                    if not response_actions.phase_of(playbooks.response_task(t)["title"])]
            stages = pb.get("stages") or []
            if not stages:
                bad.append(f"attack playbook `{cat}` declares no `stages` — no campaign missing a stage would open it")
            bad += [f"attack playbook `{cat}` stage {s!r} is not an ATT&CK tactic id (TA0011)"
                    for s in stages if not _TACTIC.fullmatch(str(s))]
        bad += _response_task_problems(cat, pb.get("response_tasks"))
        for cid in pb.get("checks") or []:
            if cid not in loaded["checks"]:
                bad.append(f"playbook `{cat}` names check `{cid}`, which the catalogue lacks")
        for b in pb.get("branches") or []:
            w = (b or {}).get("when") or {}
            c = loaded["checks"].get(str(w.get("check")))
            if c is None or w.get("fact") not in {rd.get("fact") for rd in c.get("reads") or []}:
                bad.append(f"playbook `{cat}` branches on `{w.get('check')}.{w.get('fact')}`, a fact "
                           f"no check reads")
            elif w.get("check") not in (pb.get("checks") or []):
                bad.append(f"playbook `{cat}` branches on `{w.get('check')}`, which it does not run — "
                           f"its fact is never read there")
            if not isinstance(w.get("above", 0), (int, float)) or isinstance(w.get("above"), bool):
                bad.append(f"playbook `{cat}` branches above {w.get('above')!r}, not a number")
            elif w.get("strong") is not None and (not isinstance(w["strong"], (int, float)) or isinstance(w["strong"], bool)
                                                  or w["strong"] < w.get("above", 0)):
                bad.append(f"playbook `{cat}` ranks `{w.get('check')}.{w.get('fact')}` high past {w.get('strong')!r}, "
                           f"not a number at or past its `above`")
            bad += [f"playbook `{cat}` branch on `{w.get('check')}.{w.get('fact')}` has unknown key `{k}`"
                    for k in w if k not in ("check", "fact", "above", "strong")]
            if not playbooks.playbook_named(str((b or {}).get("open"))):
                bad.append(f"playbook `{cat}` branches to `{(b or {}).get('open')}`, which is neither "
                           f"a base nor an attack playbook")
            if not str((b or {}).get("why") or "").strip():
                bad.append(f"playbook `{cat}` has a branch with no `why`")
            bad += _entries_problems(cat, b or {}, loaded["checks"], pb.get("checks") or [])
            opened.add(str((b or {}).get("open")))
    bad += [f"attack playbook `{a}` is opened by no branch — nothing would ever run it"
            for a in attack if a not in opened]
    bad += _list_problems()
    from agents import backward_hunt, causal_edges
    bad += mechanisms.catalogue_problems(loaded, SOURCES)
    bad += causal_edges.problems()
    bad += backward_hunt.problems()
    return bad
