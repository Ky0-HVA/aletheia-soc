"""A compiled Sigma rule matched against one lake row, as ThreatScoreJob's matcher matches it — for the offline gates.

`sigma-compile.py` writes each rule as a gate (`class_uid`, `activity_id`, `rule_id`, `rule_id_prefix`) and a predicate
tree (`all` / `any` / `not` over leaves); `SigmaMatcher.java` and `SigmaExpr.java` evaluate them on the stream. This is
the same evaluation on a row the gateway mapped (`gateway_vrl`), so a scenario's events can be asked which of our rules
the stream would match — the acceptance gate (`engine: sigma_realtime`) and `predict-outbreak` read it.

Mirrored from the Java, op by op: values lowercased unless `cased` (a regex and a CIDR as written), `every` = all values
must hold, `eq`/`contains`/`startswith`/`endswith`/`glob`/`re`/`cidr`/`null`/`exists`, the field `computer` read as the
row's FQDN else its hostname. Not mirrored: the regex step budget (a row here is the simulator's, never an attacker's).
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _value(row: dict, field: str):
    if field == "computer":
        return row.get("fqdn") or row.get("hostname")
    v = row.get(field)
    return None if v is None else str(v)


def _glob(pattern: str, s: str) -> bool:
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out += re.escape(pattern[i + 1])
            i += 2
            continue
        out += ".*" if c == "*" else "." if c == "?" else re.escape(c)
        i += 1
    return re.fullmatch(out, s, re.S) is not None


def _test(op: str, value: str, s: str, flags: str) -> bool:
    if op == "eq":
        return s == value
    if op == "contains":
        return value in s
    if op == "startswith":
        return s.startswith(value)
    if op == "endswith":
        return s.endswith(value)
    if op == "glob":
        return _glob(value, s)
    if op == "re":
        f = (re.I if "i" in flags else 0) | (re.M if "m" in flags else 0) | (re.S if "s" in flags else 0)
        return re.search(value, s, f) is not None
    raise ValueError(f"op `{op}`")


def leaf(node: dict, row: dict) -> bool:
    op, field = node["op"], node["field"]
    raw = _value(row, field)
    if op in ("null", "exists"):
        empty = raw is None or raw == ""
        return empty if op == "null" else not empty
    every = bool(node.get("every"))
    values = [str(v) for v in node.get("values") or []]
    if op == "cidr":
        try:
            addr = ipaddress.ip_address(raw or "")
        except ValueError:
            return False
        for v in values:
            if (addr in ipaddress.ip_network(v, strict=False)) != every:
                return not every
        return every
    cased = bool(node.get("cased")) or op == "re"
    if raw is None:
        return False
    s = raw if cased else raw.lower()
    for v in values:
        if _test(op, v if cased else v.lower(), s, str(node.get("flags") or "")) != every:
            return not every
    return every


def evaluate(node: dict, row: dict) -> bool:
    if "all" in node:
        return all(evaluate(n, row) for n in node["all"])
    if "any" in node:
        return any(evaluate(n, row) for n in node["any"])
    if "not" in node:
        return not evaluate(node["not"], row)
    return leaf(node, row)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def matches(rule: dict, row: dict) -> bool:
    """Whether the stream's matcher would report `rule` on `row`: its gate, then its predicate."""
    gate = rule.get("gate") or {}
    if "class_uid" in gate and _int(row.get("class_uid")) not in gate["class_uid"]:
        return False
    if "activity_id" in gate and _int(row.get("activity_id")) not in gate["activity_id"]:
        return False
    rid = str(row.get("rule_id") or "")
    if "rule_id" in gate and rid not in gate["rule_id"]:
        return False
    if gate.get("rule_id_prefix") and not rid.startswith(gate["rule_id_prefix"]):
        return False
    return evaluate(rule["match"], row)


@lru_cache(maxsize=1)
def compiled_rules() -> tuple:
    """([compiled rule], {source: why it is not compiled}) of `sigma/rules` and `sigma/community`, compiled as the deploy does; a rule raised
    in real time carries its registry id as `realtime`."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("sigma_compile", REPO / "scripts" / "sigma-compile.py")
    sc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sc)
    compiled, skipped = [], {}
    theirs = sc.community_rules(sc.COMMUNITY) if sc.COMMUNITY.is_dir() else ()
    for src, doc, err in (*sc.own_rules(REPO / "sigma" / "rules"), *theirs):
        if err:
            skipped[src] = err
            continue
        try:
            compiled.append(sc.compile_rule(doc, src))
        except sc.Skip as e:
            skipped[src] = str(e)
    sc.stamp_realtime(compiled, sc.realtime_approved())
    return compiled, skipped


def realtime_rules() -> dict:
    """{registry id: compiled rule} of every rule raised in real time."""
    return {r["realtime"]: r for r in compiled_rules()[0] if r.get("realtime")}
