#!/usr/bin/env python3
"""Compile Sigma rules into the predicate file ThreatScoreJob matches on the normalised OCSF event.

    python3 scripts/sigma-compile.py [--rules DIR] [--out FILE]
    python3 scripts/sigma-compile.py --baseline FILE [--max-shrink-pct N] [--accept-rules N] ...
    python3 scripts/sigma-compile.py --check            # every rule we own must compile

Sources, counted apart: the rules we own (`sigma/rules/*.yml`) and the community rules measurement let in
(`sigma/community`, files unchanged, each with its sha256 and the level it is priced at in `manifest.yaml`; it is
never raised by itself). A rule is translated
through an explicit Sigma-field → OCSF-field map for its logsource; a rule that needs anything outside
that map is SKIPPED whole, never matched in part, and the report says why. The map, the gates and the
skip reasons are in docs/sigma-on-flink.md, not in this release.

Refusals exit 2 and write nothing. With `--baseline` (the rule file the cluster runs, as `make sigma-rules-build`
fetches it): a set that holds more than `--max-shrink-pct` percent fewer rules than the baseline, in
total or in one source. `--accept-rules N` accepts such a set when N is exactly its rule count.

Offline by design: stdlib + PyYAML; pySigma is not needed and is not imported.
"""
from __future__ import annotations

import argparse
import base64
import collections
import fnmatch
import gzip
import hashlib
import ipaddress
import itertools
import json
import pathlib
import re
import sys
import zlib

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
FORMAT = "aletheia-sigma/1"
MAX_PLAIN_BYTES = 900_000
MAX_SHRINK_PCT, MAX_SHRINK_PCT_MIN, MAX_SHRINK_PCT_MAX = 50, 10, 90
LEVELS = ("low", "medium", "high", "critical")
COMMUNITY = REPO / "sigma" / "community"
COMMUNITY_PRICES = LEVELS[:3]
KIND = ("tactic", "techniques", "kill_chain")
KILL_CHAIN = ("Reconnaissance", "Weaponization", "Delivery", "Exploitation", "Installation", "Command and Control",
              "Actions on Objectives")
TACTICS = {"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", "execution": "TA0002",
           "persistence": "TA0003", "privilege-escalation": "TA0004", "defense-evasion": "TA0005", "stealth": "TA0005",
           "defense-impairment": "TA0005", "credential-access": "TA0006", "discovery": "TA0007",
           "lateral-movement": "TA0008", "collection": "TA0009", "exfiltration": "TA0010",
           "command-and-control": "TA0011", "impact": "TA0040"}
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class Skip(Exception):
    """The rule cannot be evaluated exactly on the normalised event; `reason` names why."""


Field = collections.namedtuple("Field", "ocsf kind lowered path", defaults=(None,))
STR = lambda f, lowered=False: Field(f, "str", lowered)          # noqa: E731
IP = lambda f: Field(f, "ip", False)                             # noqa: E731
BASENAME = lambda f, path=None: Field(f, "basename", True, path)  # noqa: E731
IMAGE = BASENAME("process_name", "process_path")
ACCOUNT = Field("user_name", "account", False, "actor_domain")

WIN_COMMON = {"EventID": Field("rule_id", "eventid", False), "Computer": STR("computer", True)}
WIN_PROC = {**WIN_COMMON, "Image": IMAGE,
            "ParentImage": BASENAME("parent_process_name"), "CommandLine": STR("cmd_line"),
            "User": ACCOUNT, "ProcessId": STR("process_pid"),
            "ParentProcessId": STR("parent_pid"), "LogonId": STR("session_id"),
            "OriginalFileName": STR("original_file_name"),
            "ParentCommandLine": STR("parent_cmd_line")}
LINUX_PROC = {"Image": IMAGE, "CommandLine": STR("cmd_line"),
              "ParentImage": BASENAME("parent_process_name"), "ParentCommandLine": STR("parent_cmd_line")}
ANY_PROC = {"Image": IMAGE, "CommandLine": STR("cmd_line")}
WIN_ACTOR = {**WIN_COMMON, "Image": IMAGE, "User": ACCOUNT}
WIN_REG = {**WIN_ACTOR, "TargetObject": STR("reg_key"), "Details": STR("reg_value")}
WIN_REG_RENAME = {**WIN_ACTOR, "TargetObject": STR("reg_key"), "NewName": STR("reg_value")}
WIN_FILE = {**WIN_ACTOR, "TargetFilename": STR("file_path")}
WIN_IMAGE_LOAD = {**WIN_ACTOR, "ImageLoaded": STR("image_loaded", True)}
WIN_DNS = {**WIN_ACTOR, "QueryName": STR("dns_query", True)}
WIN_NET = {**WIN_ACTOR, "DestinationIp": IP("dst_ip"), "SourceIp": IP("src_ip"),
           "DestinationPort": STR("dst_port"), "SourcePort": STR("src_port"),
           "Protocol": STR("protocol", True),
           "DestinationHostname": STR("dst_hostname", True), "SourceHostname": STR("src_hostname", True)}
WIN_PROC_END = {**WIN_COMMON, "Image": IMAGE, "ProcessId": STR("process_pid")}
WIN_SERVICE = {**WIN_COMMON, "SubjectUserName": STR("actor_user"),
               "SubjectDomainName": STR("actor_domain"), "SubjectUserSid": STR("actor_uid"),
               "LogonType": STR("logon_type")}
WEBSERVER = {"cs-uri-stem": STR("url_path"), "cs-uri-query": STR("url_query"),
             "cs-method": STR("http_method"), "cs-user-agent": STR("http_user_agent"),
             "cs-referer": STR("http_referer"), "c-ip": IP("src_ip"), "s-ip": IP("dst_ip"),
             "cs-username": ACCOUNT, "sc-status": Field("rule_id", "iis_status", False)}
DNS = {"query": STR("dns_query", True)}

PROCESS_GATE = {"class_uid": [1007], "activity_id": [1]}


def _eids(*n: int) -> dict:
    return {"rule_id": [f"win_eid_{i}" for i in n]}


LOGSOURCES = {
    ("windows", "process_creation"):    (PROCESS_GATE, WIN_PROC),
    ("linux", "process_creation"):      (PROCESS_GATE, LINUX_PROC),
    (None, "process_creation"):         (PROCESS_GATE, ANY_PROC),
    ("windows", "registry_set"):        (_eids(13), WIN_REG),
    ("windows", "registry_event"):      (_eids(12, 13, 14), WIN_REG),
    ("windows", "registry_rename"):     (_eids(14), WIN_REG_RENAME),
    ("windows", "file_event"):          (_eids(11), WIN_FILE),
    ("windows", "file_delete"):         (_eids(23, 26), WIN_FILE),
    ("windows", "image_load"):          (_eids(7), WIN_IMAGE_LOAD),
    ("windows", "dns_query"):           (_eids(22), WIN_DNS),
    ("windows", "wmi_event"):           (_eids(19, 20, 21), WIN_COMMON),
    ("windows", "network_connection"):  (_eids(3), WIN_NET),
    ("windows", "process_termination"): (_eids(5), WIN_PROC_END),
    (None, "webserver"):                ({"rule_id_prefix": "iis_"}, WEBSERVER),
    (None, "dns"):                      ({"rule_id": ["suricata_dns"]}, DNS),
}
WINDOWS_SERVICE = ({"rule_id_prefix": "win_eid_"}, WIN_SERVICE)
REWRITTEN_EIDS = {4624, 4625, 5140, 5145}
SIGMA_EXPR = REPO / "flink-jobs/src/main/java/io/aletheia/soc/sigma/SigmaExpr.java"


def unread_targets() -> list:
    m = re.search(r"static final String\[\] FIELDS = \{(.*?)\};", SIGMA_EXPR.read_text(encoding="utf-8"),
                  re.S)
    if not m:
        return ["<SigmaExpr.FIELDS not found>"]
    read = set(re.findall(r'"([a-z_]+)"', m.group(1)))
    maps = [fields for _, fields in LOGSOURCES.values()] + [WINDOWS_SERVICE[1]]
    return sorted({t for fm in maps for f in fm.values() for t in (f.ocsf, f.path) if t} - read)


def resolve_logsource(ls) -> tuple:
    if not isinstance(ls, dict):
        raise Skip("logsource: missing")
    product = str(ls.get("product") or "").lower() or None
    category = str(ls.get("category") or "").lower() or None
    service = str(ls.get("service") or "").lower() or None
    name = f"{product or '-'}/{category or service or '-'}"
    if category and service:
        raise Skip(f"logsource:{product or '-'}/{category}+{service}")
    if category:
        hit = LOGSOURCES.get((product, category))
        if hit:
            return name, hit
    elif product == "windows" and service:
        return name, WINDOWS_SERVICE
    raise Skip(f"logsource:{name}")


STAR, ONE = object(), object()


def parse_sigma_string(s: str) -> list:
    """Literal characters and the two wildcards. `\\` escapes `*`, `?` and itself; before any other
    character it is a literal backslash, as in pySigma."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            if i + 1 < len(s) and s[i + 1] in "*?\\":
                out.append(s[i + 1])
                i += 2
                continue
            out.append("\\")
        elif c == "*":
            out.append(STAR)
        elif c == "?":
            out.append(ONE)
        else:
            out.append(c)
        i += 1
    return out


def _has_wildcard(tokens: list) -> bool:
    return any(t is STAR or t is ONE for t in tokens)


def _text(tokens: list) -> str:
    return "".join(tokens)


def normalise(op: str, tokens: list) -> tuple:
    """(op, value) after wildcards: `*x*` is contains, `x*` startswith, `*x` endswith; anything else
    with a wildcard inside is a glob, evaluated by an iterative matcher, never a backtracking regex."""
    if op == "contains":
        tokens = [STAR] + tokens + [STAR]
    elif op == "startswith":
        tokens = tokens + [STAR]
    elif op == "endswith":
        tokens = [STAR] + tokens
    collapsed = []
    for t in tokens:
        if not (t is STAR and collapsed and collapsed[-1] is STAR):
            collapsed.append(t)
    lead = bool(collapsed) and collapsed[0] is STAR
    trail = len(collapsed) > 1 and collapsed[-1] is STAR
    inner = collapsed[int(lead):len(collapsed) - int(trail)]
    if not _has_wildcard(inner):
        text = _text(inner)
        if lead and trail:
            return ("exists", None) if text == "" else ("contains", text)
        if lead:
            return ("exists", None) if text == "" else ("endswith", text)
        if trail:
            return ("exists", None) if text == "" else ("startswith", text)
        return ("null", None) if text == "" else ("eq", text)
    pat = "".join("*" if t is STAR else "?" if t is ONE else ("\\" + t if t in "*?\\" else t)
                  for t in collapsed)
    return "glob", pat


def _basename(name: str, op: str, value) -> tuple:
    """Sigma's Image/ParentImage is a full path; OCSF keeps its lowercased basename. Only a test
    that is decided by the basename alone survives: `endswith '\\x.exe'` is `== 'x.exe'`, and
    `endswith 'x.exe'` (no separator) is the same suffix test on the basename. A directory, an
    equality or a substring needs the path: the caller moves it to the field's `path` column, or
    skips the rule when the field has none."""
    if op in ("null", "exists"):
        return op, value
    seps = "\\/"
    if op == "endswith":
        if value[:1] in seps and not any(c in seps for c in value[1:]) and len(value) > 1:
            return "eq", value[1:]
        if not any(c in seps for c in value):
            return "endswith", value
    raise Skip(f"value:{name}|{op} needs the full path")


def _account(spec: Field, name: str, op: str, value, cased: bool) -> dict:
    """Sigma's User is `DOMAIN\\name` as written; the gateway keeps `name` (spec.ocsf) and the domain
    (spec.path) apart, so the test is rebuilt over both. A value with one backslash pins each side;
    one without it is the name alone (eq/endswith), the domain or the name (contains), or the
    domain, else a name with no domain (startswith)."""
    n, d = spec.ocsf, spec.path

    def t(field, o, v=None):
        return leaf(field, o, [] if v is None else [v], cased=cased)

    no_domain = {"not": t(d, "exists")}
    if op in ("null", "exists"):
        return t(n, op)
    if op not in ("eq", "contains", "startswith", "endswith") or value.count("\\") > 1:
        raise Skip(f"value:{name}|{op} needs the account as written")
    if "\\" in value:
        dom, acct = value.split("\\", 1)
        if op == "eq":
            if not dom or not acct:
                raise Skip(f"value:{name} is not DOMAIN\\name")
            return all_of([t(d, "eq", dom), t(n, "eq", acct)])
        if op == "startswith":
            if not dom:
                raise Skip(f"value:{name}|startswith opens with the separator")
            return t(d, "eq", dom) if not acct else all_of([t(d, "eq", dom), t(n, "startswith", acct)])
        if op == "endswith":
            if not acct:
                raise Skip(f"value:{name}|endswith ends with the separator")
            return all_of([t(d, "exists") if not dom else t(d, "endswith", dom), t(n, "eq", acct)])
        parts = ([t(d, "endswith", dom)] if dom else [t(d, "exists")]) + ([t(n, "startswith", acct)] if acct else [])
        return all_of(parts)
    if op == "eq":
        return all_of([t(n, "eq", value), no_domain])
    if op == "endswith":
        return t(n, "endswith", value)
    if op == "contains":
        return any_of([t(d, "contains", value), t(n, "contains", value)])
    return any_of([t(d, "startswith", value), all_of([no_domain, t(n, "startswith", value)])])


_WINDASH = re.compile(r"\B[-/]\b")
_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")


def windash(s: str) -> list:
    """pySigma's windash: a `-` or `/` that starts a word, in each of its Windows spellings."""
    spots = [m.start() for m in _WINDASH.finditer(s)]
    if len(spots) > 3:
        raise Skip("modifier:windash expands past 125 variants")
    out = []
    for combo in itertools.product(_DASHES, repeat=len(spots)):
        chars = list(s)
        for at, dash in zip(spots, combo):
            chars[at] = dash
        out.append("".join(chars))
    return out


def encode(s: str, chain: list) -> list:
    """The encoding modifiers, applied in order to the value's bytes, as pySigma does."""
    if chain not in (["utf16le"], ["base64"], ["base64offset"], ["utf16le", "base64"],
                     ["utf16le", "base64offset"]):
        raise Skip(f"modifier:{'|'.join(chain)} (encoding order)")
    data, outs = s.encode("utf-8"), None
    for step in chain:
        if step == "utf16le":
            if not s.isascii():
                raise Skip("modifier:wide on a non-ASCII value")
            data = s.encode("utf-16-le")
        elif step == "base64":
            data = base64.b64encode(data)
        elif step == "base64offset":
            starts, ends = (0, 2, 3), (None, -3, -2)
            outs = [base64.b64encode(i * b" " + data)[starts[i]:ends[(len(data) + i) % 3]].decode()
                    for i in range(3)]
    return outs if outs is not None else [data.decode("latin-1")]


MATCH_MODS = {"contains", "startswith", "endswith", "re", "cidr", "exists"}


def leaf(field: str, op: str, values: list, **extra) -> dict:
    node = {"field": field, "op": op}
    if values:
        node["values"] = values
    node.update({k: v for k, v in extra.items() if v})
    return node


def any_of(nodes: list) -> dict:
    flat = []
    for n in nodes:
        flat.extend(n["any"] if set(n) == {"any"} else [n])
    return flat[0] if len(flat) == 1 else {"any": flat}


def all_of(nodes: list) -> dict:
    flat = []
    for n in nodes:
        flat.extend(n["all"] if set(n) == {"all"} else [n])
    return flat[0] if len(flat) == 1 else {"all": flat}


def translate_item(key: str, value, fields: dict, ls_name: str) -> dict:
    parts = str(key).split("|")
    name, mods = parts[0], parts[1:]
    if not name:
        raise Skip("keywords (a value with no field)")
    spec = fields.get(name)
    if spec is None:
        raise Skip(f"field:{name} @{ls_name}")
    match, every, cased, dash, chain, flags = None, False, False, False, [], ""
    for m in mods:
        if m in MATCH_MODS:
            if match:
                raise Skip(f"modifier:{match}|{m}")
            match = m
        elif m == "all":
            every = True
        elif m == "cased":
            cased = True
        elif m == "windash":
            dash = True
        elif m in ("wide", "utf16le"):
            chain.append("utf16le")
        elif m in ("base64", "base64offset"):
            chain.append(m)
        elif m in ("i", "m", "s") and match == "re":
            flags += m
        else:
            raise Skip(f"modifier:{m}")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise Skip(f"value:{name} has an empty list")
    if cased and spec.lowered:
        raise Skip(f"modifier:cased on {name}, which the gateway lowercases")

    if spec.kind in ("eventid", "iis_status"):
        if mods:
            raise Skip(f"modifier:{'|'.join(mods)} on {name}")
        ids = []
        for v in values:
            try:
                n = int(str(v))
            except ValueError:
                raise Skip(f"value:{name} {v!r} is not a number")
            if spec.kind == "eventid" and n in REWRITTEN_EIDS:
                raise Skip(f"value:EventID {n} (the gateway rewrites its rule_id)")
            ids.append(f"win_eid_{n}" if spec.kind == "eventid" else f"iis_{n}")
        if every and len(set(ids)) > 1:
            raise Skip(f"value:{name}|all of different numbers can never hold")
        return leaf("rule_id", "eq", sorted(set(ids)))

    if match == "exists":
        if len(values) != 1 or not isinstance(values[0], bool):
            raise Skip(f"value:{name}|exists needs one boolean")
        node = leaf(spec.ocsf, "exists", [])
        return node if values[0] else {"not": node}

    if match == "re":
        if chain or dash:
            raise Skip(f"modifier:re with an encoding on {name}")
        target = spec.ocsf
        if spec.kind == "account":
            raise Skip(f"value:{name}|re needs the account as written")
        if spec.kind == "basename":
            if not spec.path:
                raise Skip(f"value:{name}|re needs the full path")
            target = spec.path
        if spec.lowered and "i" not in flags:
            raise Skip(f"modifier:re on {name}, which the gateway lowercases, without |i")
        pats = []
        for v in values:
            p = str(v)
            if "(?P=" in p:
                raise Skip("value:re uses a named back-reference")
            try:
                re.compile(p)
            except re.error as e:
                raise Skip(f"value:re does not compile ({e})")
            pats.append(p.replace("(?P<", "(?<"))
        return leaf(target, "re", pats, every=every, flags="".join(sorted(set(flags))))

    if match == "cidr":
        if spec.kind != "ip":
            raise Skip(f"modifier:cidr on {name}")
        nets = []
        for v in values:
            try:
                nets.append(str(ipaddress.ip_network(str(v), strict=False)))
            except ValueError:
                raise Skip(f"value:cidr {v!r} is not a network")
        return leaf(spec.ocsf, "cidr", nets, every=every)

    base = match or "eq"
    per_value = []
    for v in values:
        if v is None:
            if chain or dash or match:
                raise Skip(f"value:{name} null with a modifier")
            per_value.append([(spec.ocsf, "null", None)])
            continue
        if isinstance(v, bool):
            raise Skip(f"value:{name} is a boolean")
        if isinstance(v, (dict, list)):
            raise Skip(f"value:{name} is not a scalar")
        s = str(v)
        if chain:
            if _has_wildcard(parse_sigma_string(s)):
                raise Skip("modifier:base64 of a wildcard value")
            variants = encode(s, chain)
            if "base64offset" in chain and base != "contains":
                raise Skip("modifier:base64offset without contains")
            tokens_list = [list(x) for x in variants]
        else:
            tokens_list = [parse_sigma_string(x) for x in (windash(s) if dash else [s])]
        group = []
        for tokens in tokens_list:
            op, text = normalise(base, tokens)
            if text is not None and not cased:
                text = text.lower()
            if spec.kind == "account":
                group.append((None, "@node", _account(spec, name, op, text, cased)))
                continue
            target = spec.ocsf
            if spec.kind == "basename":
                try:
                    op, text = _basename(name, op, text)
                except Skip:
                    if not spec.path:
                        raise
                    target = spec.path
            group.append((target, op, text))
        per_value.append(group)

    def nodes_for(group: list) -> list:
        by_key = collections.OrderedDict()
        built = []
        for target, op, text in group:
            if op == "@node":
                built.append(text)
                continue
            vals = by_key.setdefault((target, op), [])
            if text is not None and text not in vals:
                vals.append(text)
        return built + [leaf(target, op, vals, cased=cased) for (target, op), vals in by_key.items()]

    if every:
        groups = [nodes_for(g) for g in per_value]
        if all(len(g) == 1 and len(g[0].get("values", ())) == 1 for g in groups) \
                and len({(g[0]["field"], g[0]["op"]) for g in groups}) == 1:
            return leaf(groups[0][0]["field"], groups[0][0]["op"],
                        [g[0]["values"][0] for g in groups], every=True, cased=cased)
        return all_of([any_of(g) for g in groups])
    return any_of(nodes_for([x for g in per_value for x in g]))


def translate_identifier(name: str, body, fields: dict, ls_name: str) -> dict:
    if isinstance(body, dict):
        if not body:
            raise Skip(f"detection:{name} is empty")
        return all_of([translate_item(k, v, fields, ls_name) for k, v in body.items()])
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        return any_of([translate_identifier(name, x, fields, ls_name) for x in body])
    raise Skip("keywords (a value with no field)")


_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def parse_condition(text: str, resolve) -> dict:
    if "|" in text:
        raise Skip("aggregation (condition with `|`)")
    toks = _TOKEN.findall(text)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        if pos >= len(toks):
            raise Skip("condition: ends early")
        pos += 1
        return toks[pos - 1]

    def p_or():
        nodes = [p_and()]
        while peek() == "or":
            take()
            nodes.append(p_and())
        return any_of(nodes)

    def p_and():
        nodes = [p_not()]
        while peek() == "and":
            take()
            nodes.append(p_not())
        return all_of(nodes)

    def p_not():
        if peek() == "not":
            take()
            return {"not": p_not()}
        return p_atom()

    def p_atom():
        t = take()
        low = t.lower()
        if t == "(":
            n = p_or()
            if take() != ")":
                raise Skip("condition: unbalanced parentheses")
            return n
        if peek() == "of":
            take()
            target = take()
            if low in ("1", "any"):
                return any_of(resolve(target))
            if low == "all":
                return all_of(resolve(target))
            raise Skip(f"condition: `{t} of`")
        if low in ("and", "or", "not", "of", "them", ")", "near"):
            raise Skip(f"condition: unexpected `{t}`")
        return resolve(t, single=True)[0]

    node = p_or()
    if pos != len(toks):
        raise Skip(f"condition: trailing `{' '.join(toks[pos:])}`")
    return node


def required(node: dict, field: str):
    """The values `field` must equal for `node` to hold, or None when it does not pin one."""
    if "field" in node:
        if node["field"] != field or node["op"] != "eq" or node.get("cased"):
            return None
        vals = node["values"]
        return None if node.get("every") and len(vals) > 1 else set(vals)
    if "all" in node:
        sets = [s for s in (required(c, field) for c in node["all"]) if s is not None]
        return set.intersection(*sets) if sets else None
    if "any" in node:
        sets = [required(c, field) for c in node["any"]]
        return set.union(*sets) if all(s is not None for s in sets) else None
    return None


def positive_fields(node: dict) -> list[str]:
    """Distinct OCSF fields in positive match branches (outside `not`) for missing-context telemetry."""
    found: set[str] = set()
    stack: list[dict] = [node]
    while stack:
        cur = stack.pop()
        if not isinstance(cur, dict):
            continue
        if "field" in cur and cur.get("op") != "null":
            found.add(str(cur["field"]))
        for k in ("all", "any"):
            for child in cur.get(k) or ():
                stack.append(child)
    return sorted(found)


def _author(val) -> str:
    if isinstance(val, list):
        return ", ".join(" ".join(str(x).split()) for x in val if x is not None and str(x).strip())
    return " ".join(str(val or "").split())


def compile_rule(doc, source: str) -> dict:
    if not isinstance(doc, dict):
        raise Skip("not a rule (YAML is not a mapping)")
    if "correlation" in doc:
        raise Skip("correlation rule")
    if "filter" in doc and "detection" not in doc:
        raise Skip("filter rule")
    if doc.get("action"):
        raise Skip(f"rule collection (action: {doc.get('action')})")
    rid = str(doc.get("id") or "").strip().lower()
    if not UUID.match(rid):
        raise Skip("id: not a UUID")
    status = str(doc.get("status") or "").lower()
    if status in ("deprecated", "unsupported"):
        raise Skip(f"status:{status}")
    level = str(doc.get("level") or "").lower()
    if level == "informational":
        raise Skip("level:informational (priced at 0)")
    if level not in LEVELS:
        raise Skip(f"level:{level or 'missing'}")
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise Skip("detection: no condition")
    if "timeframe" in det:
        raise Skip("aggregation (timeframe)")
    ls_name, (gate, fields) = resolve_logsource(doc.get("logsource"))
    idents = {str(k): v for k, v in det.items() if k not in ("condition", "timeframe")}
    cache: dict = {}

    def resolve(target: str, single: bool = False) -> list:
        if single:
            if target not in idents:
                raise Skip(f"condition: unknown identifier `{target}`")
            names = [target]
        elif target.lower() == "them":
            names = [n for n in idents if not n.startswith("_")]
        else:
            names = [n for n in idents if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise Skip(f"condition: `{target}` names no identifier")
        for n in names:
            if n not in cache:
                cache[n] = translate_identifier(n, idents[n], fields, ls_name)
        return [cache[n] for n in names]

    cond = det["condition"]
    conds = cond if isinstance(cond, list) else [cond]
    if not conds or not all(isinstance(c, str) for c in conds):
        raise Skip("condition: not a string")
    expr = any_of([parse_condition(c, resolve) for c in conds])

    gate = json.loads(json.dumps(gate))
    pinned = required(expr, "rule_id")
    if pinned is not None:
        if "rule_id" in gate:
            pinned &= set(gate["rule_id"])
        elif "rule_id_prefix" in gate:
            prefix = gate.pop("rule_id_prefix")
            pinned = {r for r in pinned if r.startswith(prefix)}
        if not pinned:
            raise Skip("unsatisfiable: its EventID is outside its logsource")
        gate["rule_id"] = sorted(pinned)
    author = _author(doc.get("author"))
    rule = {"id": rid, "title": str(doc.get("title") or "").strip(),
            **({"author": author} if author else {}),
            "level": level, "source": source, "logsource": ls_name,
            "tags": [t for t in (doc.get("tags") if isinstance(doc.get("tags"), list) else [])
                     if isinstance(t, str)],
            "gate": gate, "match": expr, "required_fields": positive_fields(expr)}
    names = required(expr, "process_name")
    if names:
        rule["index"] = sorted(names)
    return rule


def own_rules(folder: pathlib.Path):
    for path in sorted(folder.rglob("*.yml")) + sorted(folder.rglob("*.yaml")):
        rel = str(path.relative_to(REPO)) if path.is_relative_to(REPO) else str(path)
        try:
            docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
        except yaml.YAMLError as e:
            yield rel, None, f"yaml: {str(e).splitlines()[0]}"
            continue
        if len(docs) != 1:
            yield rel, None, "rule collection (several YAML documents)"
            continue
        yield rel, docs[0], None


def _tactics(doc: dict) -> set:
    """The ATT&CK tactics the rule's own tags name. SigmaHQ writes Defense Evasion as two."""
    return {TACTICS[t[7:]] for t in (str(x).lower() for x in doc.get("tags") or []) if t[7:] in TACTICS}


def _refusal(want: dict, doc: dict, sha: str):
    """Why a community file is no rule here, or None: `want` is its manifest row, empty when it has none."""
    price, own = want.get("priced_as"), str(doc.get("level") or "").lower()
    if not want:
        return "community: not in the manifest"
    if sha != want.get("sha256"):
        return "community: not the file the manifest lists"
    if price not in COMMUNITY_PRICES or own not in LEVELS or LEVELS.index(price) > LEVELS.index(own):
        return f"community: priced as `{price}`, a rule of level `{own}`"
    if want.get("tactic") not in _tactics(doc) or want.get("kill_chain") not in KILL_CHAIN:
        return f"community: `{want.get('tactic')}` is no tactic of its own tags, or `{want.get('kill_chain')}` no phase"
    return None


def community_rules(folder: pathlib.Path):
    """The third-party rules `manifest.yaml` lists, as `own_rules` yields them, `level` set to the level each is priced at.
    A file that is not the one listed, not listed at all, or priced over its own level is an error, never a rule."""
    listed = (yaml.safe_load((folder / "manifest.yaml").read_text(encoding="utf-8")) or {}).get("rules") or {}
    base = folder.relative_to(REPO) if folder.is_relative_to(REPO) else folder
    docs = {str(pathlib.Path(rel).relative_to(base)): (rel, doc, err) for rel, doc, err in own_rules(folder)}
    docs.pop("manifest.yaml", None)
    for name in sorted(set(listed) | set(docs)):
        rel, doc, err = docs.get(name, (f"{folder.name}/{name}", None, "community: listed in the manifest, no such file"))
        want = listed.get(name) or {}
        err = err or _refusal(want, doc, hashlib.sha256((folder / name).read_bytes()).hexdigest())
        yield rel, None if err else dict(doc, level=want["priced_as"], **{k: want[k] for k in KIND}), err


REGISTRY = REPO / "detections" / "registry.yaml"


def realtime_approved() -> dict:
    """{rule id: (registry id, its techniques)} of every rule the registry approves to be raised as it matches
    (`engine: sigma_realtime`, `sigma_rule`): ThreatScoreJob raises each match of such a rule as that detection's alert,
    with the detection's techniques — the bridge's dedup signature, so the hunt that finds the same act on the same host
    folds into the case the rule opened instead of opening its own."""
    doc = yaml.safe_load(REGISTRY.read_text(encoding="utf-8")) or {}
    return {str(d.get("sigma_rule") or "").strip().lower(): (str(d["id"]), [str(t) for t in d.get("mitre_techniques") or []])
            for d in doc.get("detections") or [] if isinstance(d, dict) and d.get("engine") == "sigma_realtime"}


def stamp_realtime(compiled: list, approved: dict) -> list:
    """What does
    not hold, in words: an approved rule that is not compiled, or not critical; a critical rule with no approval."""
    problems, ours = [], {}
    for r in compiled:
        ours[r["id"]] = r
        if r["id"] in approved and r["level"] == "critical":
            r["realtime"], r["realtime_techniques"] = approved[r["id"]]
    for rid, (det, techniques) in sorted(approved.items(), key=lambda kv: kv[1][0]):
        if not techniques:
            problems.append(f"{det}: no mitre_techniques in detections/registry.yaml — its alert would carry no "
                            f"technique, and the bridge could not fold the hunt that finds the same act into its case")
        r = ours.get(rid)
        if r is None:
            problems.append(f"{det}: its sigma_rule `{rid}` is no compiled rule of sigma/rules")
        elif r["level"] != "critical":
            problems.append(f"{det}: its rule `{rid}` is {r['level']}, and only a critical rule is raised in real time")
    for rid, r in sorted(ours.items()):
        if r["level"] == "critical" and rid not in approved:
            problems.append(f"critical rule `{rid}` ({r['source']}) has no `engine: sigma_realtime` entry in "
                            f"detections/registry.yaml: it would only price the score")
    return problems


def rule_counts(path: pathlib.Path) -> dict:
    """{"total": n, "sources": {source: n}} of the compiled rule file at `path`: plain JSON, gzip, or the base64 a
    ConfigMap's binaryData prints. ValueError names why `path` is not such a file."""
    try:
        raw = path.read_bytes()
    except OSError as e:
        raise ValueError(f"it is not a readable file ({e.strerror or e})") from e
    try:
        if not raw.strip():
            raise ValueError("it is empty")
        if raw[:2] != b"\x1f\x8b" and not raw.lstrip().startswith(b"{"):
            raw = base64.b64decode(raw.strip(), validate=True)
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, OSError, EOFError, zlib.error) as e:
        raise ValueError(f"it is not a rule file as JSON, gzip or base64 of either ({str(e).splitlines()[0]})") from e
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("rules"), list):
        raise ValueError(f"it is not an {FORMAT} rule file")
    sources = doc["report"].get("sources") if isinstance(doc.get("report"), dict) else None
    return {"total": len(doc["rules"]),
            "sources": {str(k): v["compiled"] for k, v in (sources if isinstance(sources, dict) else {}).items()
                        if isinstance(v, dict) and isinstance(v.get("compiled"), int)}}


def shrink_losses(base: dict, new: dict, pct: int) -> list:
    """Why `new` may not replace `base` (both as rule_counts returns): one line per count, the total and each source
    of the baseline, that is more than `pct` percent lower. SigmaMatcher.load applies the same arithmetic."""
    pairs = [("total", base["total"], new["total"])]
    pairs += [(f"source {k}", n, new["sources"].get(k, 0)) for k, n in base["sources"].items()]
    return [f"{what} {was} -> {now}" + ("" if now else " (gone)")
            for what, was, now in pairs if (was - now) * 100 > was * pct]


def baseline_refusal(path: pathlib.Path, new: dict, pct: int) -> str:
    """Why the set counted in `new` may not replace the rule file at `path`, "" when it may: it lost too much, or
    it brings a source the cluster does not run. Prints the baseline's counts: the one place that says what runs."""
    try:
        base = rule_counts(path)
    except ValueError as e:
        return f"the baseline {path} cannot be compared, {e}"
    print(f"  baseline {path}: {base['total']} rule(s)" + "".join(f" · source {k} {n}" for k, n in base["sources"].items()),
          flush=True)
    losses = shrink_losses(base, new, pct)
    if losses:
        return f"this compile holds more than {pct}% fewer rules than the baseline: " + "; ".join(losses)
    added = [f"source {k} {n}" for k, n in new["sources"].items()
             if n and base["sources"] and not base["sources"].get(k) and k != "sigma/community"]
    return "this compile adds a rule source the baseline does not run: " + "; ".join(added) if added else ""


def report(rules_read: int, compiled: list, skipped: collections.Counter, by_source: dict,
           notes: list) -> dict:
    by_ls = collections.Counter(r["logsource"] for r in compiled)
    by_level = collections.Counter(r["level"] for r in compiled)
    return {"rules_read": rules_read, "compiled": len(compiled), "skipped": sum(skipped.values()),
            "compiled_by_logsource": dict(by_ls.most_common()),
            "compiled_by_level": {lv: by_level[lv] for lv in LEVELS if by_level[lv]},
            "skipped_by_reason": dict(skipped.most_common()),
            "sources": by_source, "notes": notes}


def print_report(rep: dict, skipped_rules: list, top: int) -> None:
    print(f"sigma-compile: {rep['rules_read']} rule(s) read — {rep['compiled']} compiled, "
          f"{rep['skipped']} skipped")
    for src, n in rep["sources"].items():
        print(f"  source {src}: {n['read']} read, {n['compiled']} compiled")
    if rep["compiled_by_logsource"]:
        print("  compiled by logsource: " + " · ".join(f"{k} {v}" for k, v in
                                                       rep["compiled_by_logsource"].items()))
        print("  compiled by level:     " + " · ".join(f"{k} {v}" for k, v in
                                                       rep["compiled_by_level"].items()))
    if rep["skipped_by_reason"]:
        kinds = collections.Counter()
        for reason, n in rep["skipped_by_reason"].items():
            kinds[reason.split(":", 1)[0].split(" ", 1)[0]] += n
        print("  skipped by kind:       " + " · ".join(f"{k} {v}" for k, v in kinds.most_common()))
        print(f"  skipped by reason (top {top}):")
        for reason, n in list(rep["skipped_by_reason"].items())[:top]:
            print(f"    {n:6d}  {reason}")
    for src, reason in skipped_rules[:20]:
        print(f"  SKIPPED {src}: {reason}")
    for note in rep["notes"]:
        print(f"  NOTE {note}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rules", default=str(REPO / "sigma" / "rules"),
                    help="directory of the Sigma rules we own (default: sigma/rules)")
    ap.add_argument("--community", help="directory of the community rules and their manifest.yaml (default: sigma/community, "
                                        "when it exists and --rules is not given another directory)")
    ap.add_argument("--out", default=str(REPO / ".aletheia-sigma" / "sigma-rules.json"),
                    help="compiled rules; written gzipped when the name ends .gz or the JSON is past "
                         f"{MAX_PLAIN_BYTES} bytes (ThreatScoreJob reads either)")
    ap.add_argument("--baseline", help="the rule file the cluster runs (JSON, gzip, or base64 of either); a set "
                                       "that lost more than --max-shrink-pct of it is refused")
    ap.add_argument("--max-shrink-pct", type=int, default=MAX_SHRINK_PCT,
                    help=f"percent of the baseline's rules, in total or in one source, the set may lose "
                         f"(default {MAX_SHRINK_PCT}, {MAX_SHRINK_PCT_MIN}..{MAX_SHRINK_PCT_MAX})")
    ap.add_argument("--accept-rules", type=int, metavar="N",
                    help="accept a set the baseline comparison refuses when it holds exactly N rules")
    ap.add_argument("--tenant-overrides", help="optional JSON mapping tenant_id -> {disabled:[], score_only:[]}")
    ap.add_argument("--check", action="store_true",
                    help="compile, write nothing, fail if any rule is skipped")
    ap.add_argument("--top", type=int, default=25, help="skip reasons to list")
    a = ap.parse_args(argv)

    folder = pathlib.Path(a.rules)
    if not folder.is_dir():
        print(f"sigma-compile: {folder} is not a directory", file=sys.stderr)
        return 2
    if not MAX_SHRINK_PCT_MIN <= a.max_shrink_pct <= MAX_SHRINK_PCT_MAX:
        print(f"sigma-compile: REFUSED: --max-shrink-pct={a.max_shrink_pct} is outside "
              f"{MAX_SHRINK_PCT_MIN}..{MAX_SHRINK_PCT_MAX}. Nothing written.", file=sys.stderr)
        return 2
    notes: list = []
    sources = [("sigma/rules", own_rules(folder))]
    theirs = pathlib.Path(a.community) if a.community else COMMUNITY if folder.resolve() == REPO / "sigma" / "rules" else None
    if theirs and (a.community or theirs.is_dir()):
        sources.append(("sigma/community", community_rules(theirs)))

    compiled, skipped, skipped_rules, seen = [], collections.Counter(), [], set()
    by_source: dict = {}
    for label, items in sources:
        stat = by_source.setdefault(label, {"read": 0, "compiled": 0})
        for src, doc, err in items:
            stat["read"] += 1
            try:
                if err:
                    raise Skip(err)
                rule = compile_rule(doc, src)
                if rule["id"] in seen:
                    raise Skip("id: duplicate (the first source wins)")
            except Skip as s:
                skipped[str(s)] += 1
                skipped_rules.append((src, str(s)))
                continue
            except Exception as e:
                why = f"error:{type(e).__name__}: {e}"
                skipped[why] += 1
                skipped_rules.append((src, why))
                print(f"  ERROR {src}: {why}", file=sys.stderr)
                continue
            if label == "sigma/community":
                rule["community"] = True
                rule.update({k: doc[k] for k in KIND})
            seen.add(rule["id"])
            compiled.append(rule)
            stat["compiled"] += 1
    compiled.sort(key=lambda r: r["id"])
    realtime_problems = stamp_realtime(compiled, realtime_approved())
    for p in realtime_problems:
        print(f"  REALTIME {p}", file=sys.stderr)
    rep = report(sum(s["read"] for s in by_source.values()), compiled, skipped, by_source, notes)
    print_report(rep, skipped_rules, a.top)

    if a.check:
        unread = unread_targets()
        if unread:
            print(f"sigma-compile --check: FAIL — the map targets {unread}, which SigmaExpr.FIELDS does "
                  "not read: ThreatScoreJob rejects every rule naming one", file=sys.stderr)
            return 1
        if realtime_problems:
            print("sigma-compile --check: FAIL — a rule raised in real time is the owner's approval of one critical "
                  "rule of ours", file=sys.stderr)
            return 1
        if skipped or not compiled:
            print("sigma-compile --check: FAIL — a rule we ship that does not compile is a detection "
                  "that silently never runs", file=sys.stderr)
            return 1
        print(f"sigma-compile --check: ok — all {len(compiled)} rule(s) compile: "
              + ", ".join(f"{n['compiled']} of {src}" for src, n in by_source.items()))
        return 0

    out = pathlib.Path(a.out)
    new = {"total": len(compiled), "sources": {k: v["compiled"] for k, v in by_source.items()}}
    if a.accept_rules is not None and a.accept_rules != new["total"]:
        print(f"sigma-compile: REFUSED: --accept-rules names {a.accept_rules} rule(s) and this compile holds "
              f"{new['total']}. Nothing written. The accepted count is the one this compile prints.", file=sys.stderr)
        return 2
    if a.baseline is not None:
        why = baseline_refusal(pathlib.Path(a.baseline), new, a.max_shrink_pct)
        if why and a.accept_rules is None:
            print(f"sigma-compile: REFUSED: {why}. Nothing written."
                  + f" To accept exactly this set: `make sigma-rules-cm SIGMA_ACCEPT_RULES={new['total']}`.",
                  file=sys.stderr)
            return 2
        print(f"  accepted by --accept-rules {a.accept_rules}: {why}" if why else
              f"  no source is new and no count is more than {a.max_shrink_pct}% under the baseline")
    payload = {"format": FORMAT, "generated_by": "scripts/sigma-compile.py", "report": rep,
               "rules": compiled}
    if a.tenant_overrides:
        ov_path = pathlib.Path(a.tenant_overrides)
        try:
            ov_doc = json.loads(ov_path.read_text(encoding="utf-8"))
            if isinstance(ov_doc, dict):
                payload["tenant_overrides"] = ov_doc
        except (OSError, ValueError) as e:
            print(f"sigma-compile: REFUSED: invalid --tenant-overrides `{a.tenant_overrides}`: {e}", file=sys.stderr)
            return 2
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    packed = out.suffix == ".gz" or len(body) > MAX_PLAIN_BYTES
    if packed:
        plain, body = len(body), gzip.compress(body, mtime=0)
        if len(body) > MAX_PLAIN_BYTES:
            print(f"sigma-compile: REFUSED: {plain} bytes of rules are {len(body)} gzipped, past the "
                  f"{MAX_PLAIN_BYTES} one ConfigMap carries. Nothing written.", file=sys.stderr)
            return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(body)
    print(f"  wrote {out} ({len(body)} bytes{', gzip' if packed else ''}, {len(compiled)} rule(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
