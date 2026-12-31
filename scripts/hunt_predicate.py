#!/usr/bin/env python3
"""An approximate evaluator for the SINGLE-EVENT part of a hunt's WHERE clause.

Three scripts need to ask "would this hunt's pattern match this one event": the negative fixtures
(`check-fp-fixtures`), the false-positive measurement (`measure-hunt-fp`) and the evasion measurement
(`measure-hunt-evasion`). One shared model keeps them from disagreeing about what a hunt matches —
three private regex evaluators would drift, and the two measurements would then report numbers that
cannot be compared with each other.

It is an APPROXIMATION of ClickHouse, deliberately narrow: it models the predicate forms the hunts
actually use against a single row, and reports every fragment it could NOT model in `unparsed`.
That flag is the whole point. A predicate this module does not understand is silently permissive — the
conjunct is treated as a structural gate and ignored — which is the safe direction for a false-positive
gate (it over-reports matches, so it fails loudly) and the DANGEROUS direction for an evasion
measurement (an unparsed pattern would look un-evadable). Callers that need soundness must check
`understood` and report UNMEASURED rather than a verdict.

Not modelled, by design: GROUP BY/HAVING aggregation (`min_having` / `group_by_keys` expose the pieces
a caller can aggregate itself), window functions, joins, anti-joins, subqueries, arithmetic. Nested
boolean structure is flattened: conjuncts split at top-level AND only, and the predicates inside one
conjunct are treated as OR-ed — so a parenthesised `(x AND y)` is read as `(x OR y)`. That is
permissive in the same direction as an unparsed predicate.

Parse and evaluation are split: `compile_sql()` does all the regex work over the SQL once, and
`Compiled.match(ev)` is then cheap enough to run a hunt over a 50k-event corpus.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

FIELDS = ("process_name", "parent_process_name", "cmd_line", "rule_description", "user_name",
          "hostname", "src_ip", "dst_ip", "rule_id", "process_pid", "parent_pid", "session_id",
          "http_method", "url_path", "url_query", "http_referer", "http_user_agent",
          "reg_key", "reg_value", "file_path", "image_loaded", "dns_query",
          "wmi_target", "class_uid",
          "actor_user", "actor_domain", "actor_uid", "target_user", "target_domain", "target_uid",
          "logon_type", "auth_protocol", "src_hostname", "dst_hostname", "direction",
          "device_vendor", "device_product", "device_name", "outcome", "http_status",
          "process_hash", "file_hash", "process_path", "original_file_name", "parent_cmd_line",
          "app_name", "bytes_in", "bytes_out", "fqdn")

_STR_FN = re.compile(
    r"\b(match|positionCaseInsensitive|position|multiSearchAny|hasAny|extract|replaceOne|"
    r"startsWith|endsWith|splitByChar|arrayStringConcat)\s*\(", re.I)
_RE_LIKE = re.compile(r"(NOT\s+)?(I?LIKE)\s+'([^']*)'", re.I)
_EQ_IN = re.compile(r"(JSONExtractString\s*\([^)]*\)|\b[a-z_]+\b)\s*(=|!=|IN|NOT\s+IN)\s*"
                    r"('[^']*'|\([^)]*\)|-?\d+(?:\.\d+)?\b)", re.I)
_NUMERIC = re.compile(r"\(?\s*-?\d+(?:\.\d+)?(?:\s*,\s*-?\d+(?:\.\d+)?)*\s*\)?")
_RE_JSON = re.compile(r"JSONExtractString\s*\(\s*raw\s*((?:,\s*'[^']+'\s*)+)\)", re.I)
_RE_IN_OP = re.compile(r"\bIN\s*(\([^)]*\))", re.I)


def _calls(text: str, fname: str) -> list:
    """Every top-level call to `fname`, as (start, end, [args]), with balanced parens.

    A flat `(.*?)` regex cannot read these: the hunts nest calls that themselves contain quoted
    commas — `positionCaseInsensitive(coalesce(JSONExtractString(raw,'ParentImage'),''), 'w3wp.exe')`.
    A regex matched the wrong span there, consumed it, and produced NO predicate while still
    reporting the hunt as fully modelled — a hunt with zero predicates reads as "matches nothing",
    which in an evasion measurement looks exactly like a hunt that cannot be evaded.
    """
    out = []
    for m in re.finditer(rf"\b{fname}\s*\(", text, re.I):
        i, depth, in_str = m.end() - 1, 0, False
        j = i
        while j < len(text):
            ch = text[j]
            if ch == "'":
                in_str = not in_str
            elif not in_str:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
            j += 1
        if depth != 0:
            continue
        args, depth, cur, in_str = [], 0, "", False
        for ch in text[i + 1:j]:
            if ch == "'":
                in_str = not in_str
                cur += ch
            elif ch == "," and depth == 0 and not in_str:
                args.append(cur)
                cur = ""
            else:
                if not in_str:
                    depth += 1 if ch in "([" else -1 if ch in ")]" else 0
                cur += ch
        args.append(cur)
        out.append((m.start(), j + 1, [a.strip() for a in args]))
    return out


def _is_basename(expr: str) -> bool:
    """Was the value stripped to a basename before the comparison?

    `replaceRegexpOne(<expr>, '^.*[\\/]', '')` is the idiom every process hunt uses to compare an
    image PATH against a list of executable names."""
    if not re.search(r"replaceRegexpOne\s*\(", expr, re.I):
        return False
    stripped = expr.replace("\\", "")
    return "'^.*[/]'" in stripped


def _lhs_before(text: str, idx: int) -> str:
    """The expression immediately left of `idx` — a bare column, or a call with balanced parens."""
    j = idx
    while j > 0 and text[j - 1].isspace():
        j -= 1
    if j > 0 and text[j - 1] == ")":
        depth, k, in_str = 0, j - 1, False
        while k >= 0:
            ch = text[k]
            if ch == "'":
                in_str = not in_str
            elif not in_str:
                if ch == ")":
                    depth += 1
                elif ch == "(":
                    depth -= 1
                    if depth == 0:
                        break
            k -= 1
        m = re.search(r"[A-Za-z_][A-Za-z0-9_]*$", text[:k])
        return text[(m.start() if m else k):j]
    m = re.search(r"[A-Za-z_][A-Za-z0-9_.]*$", text[:j])
    return m.group(0) if m else ""


def _like_regex(pat: str) -> str:
    """A SQL LIKE pattern as a regex. `%` is any run, `_` is one char, and `\\x` is a LITERAL x.

    The escape handling is the part that matters: `LIKE 'svc\\_%'` means "svc, then a literal
    underscore" — treating that `_` as the single-char wildcard built a regex demanding a backslash in
    the data, so the pattern matched nothing and the hunt looked un-evadable."""
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            out.append(re.escape(pat[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "%" else "." if c == "_" else re.escape(c))
        i += 1
    return "".join(out)


def _like_pred(src, pat: str, insensitive: bool):
    """LIKE compares the WHOLE string, so the compiled regex is applied with fullmatch."""
    try:
        return _Pred("like", src,
                     re.compile(_like_regex(pat.replace("\\\\", "\\")),
                                re.I if insensitive else 0),
                     lower=insensitive)
    except re.error:
        return None


def _literal(arg: str) -> str | None:
    m = re.fullmatch(r"'(.*)'", arg, re.S)
    return m.group(1) if m else None


def _list_literals(arg: str) -> list:
    """The strings in `['a','b']` or `('a','b')`."""
    return re.findall(r"'([^']*)'", arg)


@dataclass
class Verdict:
    fires: bool
    reasons: list = field(default_factory=list)
    understood: bool = True
    unparsed: list = field(default_factory=list)
    discriminating: int = 0


def reachable_on_attack_corpus(hunts: dict) -> tuple:
    """(reachable, unreachable) hunt names on a corpus of simulated attacks — the honest floor in HUNTS.

    `verify-attack-sim` measures the hunt pillar as `cardinality(hunt_name)` — distinct hunts that
    fired — and compared it against the SCENARIO count. Those are different units, and 39 was only
    close to 41 by coincidence; there is no reason the number of hunts firing should equal the number
    of scenarios. A floor in hunts has to be the hunts this corpus can actually make fire.

    Two families cannot, whatever the platform does:

      * **volume/statistical** — no string predicate at all. They key on rates, cardinality or a
        baseline over time, and a ~3k-event sweep in one afternoon has none of that.
      * **`ai_agent_*`** — they read the agent LEDGER (`tenant=sys`), a stream the attack simulator
        does not write. Injecting vendor telemetry cannot move them.

    Excluding them turns an arbitrary comparison into a reachable one, and names what was excluded so
    the exclusion is reviewable rather than a quietly lowered bar."""
    reach, un = [], {}
    for name, y in sorted(hunts.items()):
        sql = strip_comments(y.get("sql") or "")
        if not sql.strip():
            un[name] = "no sql"
            continue
        if name.startswith("ai_agent_"):
            un[name] = "reads the agent ledger (tenant=sys), not attack telemetry"
            continue
        if re.search(r"startsWith\(\s*rule_id\s*,\s*'k8s-pod-'\s*\)", sql, re.I):
            un[name] = "reads pod stdout (k8s_pod), which the simulator does not write — measured on the range"
            continue
        if re.search(r"'aletheia'\s*,\s*'vendor'\s*\)\s*=\s*'falco'", sql, re.I):
            un[name] = "needs a login on a node Falco has just alerted on, which no scenario writes — measured on the range"
            continue
        if re.search(r"'create:pods'\s*\)\s*\)\s+AS\s+pod_started", sql, re.I):
            un[name] = "needs one identity that reads secrets and then starts a pod, which no scenario writes — measured on a recording"
            continue
        if re.search(r"\bAS\s+taken_by\b", sql, re.I):
            un[name] = "needs a second account signing in from the machine whose credentials were taken, which no scenario writes — measured on constructed rows"
            continue
        if re.search(r"'apparmor-denied'|'nftables-zone-drop'", sql, re.I):
            un[name] = "reads host containment telemetry (AppArmor / nftables), which the simulator does not write — measured on the host"
            continue
        if re.search(r"device_product\s+IN\s*\(\s*'coraza'\s*,\s*'crowdsec'\s*\)", sql, re.I):
            un[name] = "reads host WAF/IPS telemetry (Coraza / CrowdSec), which the simulator does not write — measured on the host"
            continue
        if not sum(len(g.preds) for g in compile_sql(sql).groups):
            un[name] = "volume/statistical — needs a baseline over time, not a one-afternoon sweep"
            continue
        if re.search(r"NOT\s+IN\s*\(\s*SELECT", sql, re.I) or _baseline_anti_join(sql):
            un[name] = "anti-join against a baseline — reachable live, not on a sweep"
            continue
        reach.append(name)
    return reach, un


def _baseline_anti_join(sql: str) -> bool:
    """Is this a one-pass anti-join: a counter over a BASELINE window required to be zero?

    The shape is `countIf(<flag>) AS n` where the flag is a window strictly older than the hunt's
    own lookback, plus `n = 0` in a later filter. Both halves must be present — a hunt that merely
    counts a baseline is not asserting absence."""
    counters = set(re.findall(r"countIf\s*\(\s*(\w+)\s*\)\s+AS\s+(\w+)", sql, re.I))
    if not counters:
        return False
    flags = {f for f, _ in counters}
    baseline_flags = {f for f in flags
                      if re.search(r"\btime\s*<\s*now\(\)\s*-\s*INTERVAL[^)]*\)?\s*(?:DAY|HOUR)"
                                   r"[\s\S]{0,80}?\bAS\s+" + re.escape(f) + r"\b", sql, re.I)}
    zeroed = {n for n in re.findall(r"(\w+)\s*=\s*0\b", sql)}
    return any(n in zeroed for f, n in counters if f in baseline_flags)


def min_having(sql: str) -> int:
    """The smallest `HAVING <agg> >= N`; 1 when the hunt fires on a single row."""
    m = re.findall(r"HAVING\s+[\w()]+\s*>=\s*(\d+)", strip_comments(sql), re.I)
    return min((int(x) for x in m), default=1)


_WINDOW_FUNNEL = re.compile(r"\bwindowFunnel\s*\(\s*(\d+)\s*\)\s*\(", re.I)


def is_multi_event(sql: str) -> bool:
    """True when one event cannot make a finding: a threshold above 1, an anti-join, or a CTE.

    `_baseline_anti_join` is here for the same reason it is in the reachability split: an anti-join
    written as one pass — a baseline counter required to be zero — needs rows from OUTSIDE the live
    window exactly as `NOT IN (SELECT …)` does, so one event still cannot make a finding. Listing
    only the correlated spellings meant a hunt rewritten to a single scan was suddenly modelled
    row-by-row, and the false-positive fixtures then read its shell list as matching benign
    PowerShell — a risk the hunt does not carry, invented by the model that lost the baseline.

    Read with the comments stripped, as `where_body` reads: `\\bWITH\\b` is case-insensitive, so a
    comment saying "died with code 184" made a single-row hunt a CTE, and the fixture gates skipped
    it as one that cannot fire on a row."""
    sql = strip_comments(sql)
    return (min_having(sql) > 1
            or bool(re.search(r"\bIN\s*\(\s*SELECT\b", sql, re.I))
            or "base AS" in sql
            or bool(re.search(r"\bWITH\b", sql, re.I))
            or _WINDOW_FUNNEL.search(sql) is not None
            or _baseline_anti_join(sql))


def group_by_keys(sql: str) -> list:
    """The GROUP BY expressions, so a caller can aggregate a corpus the way the hunt would."""
    m = re.search(r"\bGROUP\s+BY\b(.*?)(\bHAVING\b|\bORDER\s+BY\b|\bLIMIT\b|$)", strip_comments(sql),
                  re.I | re.S)
    if not m:
        return []
    return [p.strip() for p in m.group(1).split(",") if p.strip()]


from hunt_engine.sqlguard import strip_sql_comments as strip_comments   # noqa: E402

def where_body(sql: str) -> str:
    sql = strip_comments(sql)
    m = re.search(r"\bWHERE\b(.*?)(\bGROUP\s+BY\b|\bHAVING\b|$)", sql, re.I | re.S)
    return m.group(1) if m else sql


def and_groups(where: str) -> list:
    """Split a WHERE body into top-level AND conjuncts, respecting parentheses.

    A hunt fires only when EVERY discriminating conjunct holds, so an OAuth hunt gated on
    `eventType IN (…) AND raw contains a sensitive scope` must not be judged by either half alone."""
    groups, depth, cur = [], 0, ""
    for tok in re.split(r"(\bAND\b|\(|\))", where, flags=re.I):
        if tok == "(":
            depth += 1
            cur += tok
        elif tok == ")":
            depth -= 1
            cur += tok
        elif tok.upper() == "AND" and depth == 0:
            groups.append(cur)
            cur = ""
        else:
            cur += tok
    groups.append(cur)
    return [g.strip() for g in groups if g.strip()]


def _source(expr: str):
    """What this expression reads: ('raw', path) | ('col', name) | ('rawblob', None) |
    ('any', [src, …]) | None.

    Field-TARGETED rather than searching the whole raw blob: `ParentImage contains 'w3wp.exe'` must
    not be satisfied by a `w3wp.exe` sitting in `Image`. Handles the nested form
    `JSONExtractString(raw,'dns','rrname')`.

    `coalesce(...)` returns EVERY alternative, in order. A hunt reading a field that moved between
    schema versions writes `coalesce(col, JSONExtractString(raw,'col'), JSONExtractString(raw,
    'VendorName'), '')` — three places the same value can live. Resolving that to only the first
    JSON path (which is what a plain `_RE_JSON.search` does, since it scans left to right and stops)
    evaluates a NARROWER predicate than the hunt runs: the FP count comes out low and the evasion
    count comes out un-evadable, both for a reason that is a property of this model."""
    alts = _calls(expr, "coalesce")
    if alts:
        srcs = []
        for a in alts[0][2]:
            if not a.strip().strip("'"):
                continue
            s = _source(a)
            if s and s not in srcs:
                srcs.append(s)
        if len(srcs) > 1:
            return ("any", srcs)
        if srcs:
            return srcs[0]
    j = _RE_JSON.search(expr)
    if j:
        return ("raw", re.findall(r"'([^']+)'", j.group(1)))
    for f in FIELDS:
        if re.search(rf"\b{f}\b", expr):
            return ("col", f)
    if re.search(r"\braw\b", expr):
        return ("rawblob", None)
    return None


def _text(ev: dict, src) -> tuple[str, str]:
    kind, ref = src
    if kind == "any":
        for alt in ref:
            text, label = _text(ev, alt)
            if text:
                return (text, label)
        return ("", "coalesce(" + ",".join(_text(ev, a)[1] for a in ref) + ")")
    if kind == "col":
        return ("" if ev.get(ref) is None else str(ev[ref]), ref)
    if kind == "rawblob":
        return (str(ev.get("raw") or ""), "raw")
    node = ev.get("raw") or {}
    if isinstance(node, str):
        try:
            node = json.loads(node)
        except (ValueError, TypeError):
            return ("", "raw." + ".".join(ref))
    for key in ref:
        node = node.get(key) if isinstance(node, dict) else None
        if node is None:
            break
    return (str(node or ""), "raw." + ".".join(ref))


@dataclass
class _Pred:
    kind: str
    src: tuple
    arg: object
    lower: bool = True
    basename: bool = False


@dataclass
class _Group:
    preds: list = field(default_factory=list)
    unparsed: list = field(default_factory=list)
    raw: str = ""
    negate: bool = False
    gates: list = field(default_factory=list)


@dataclass
class Compiled:
    groups: list = field(default_factory=list)
    unparsed: list = field(default_factory=list)
    full_scan: bool = False

    @property
    def understood(self) -> bool:
        return not self.unparsed

    def match(self, ev: dict) -> Verdict:
        v = Verdict(fires=False, understood=self.understood, unparsed=list(self.unparsed))
        for g in self.groups:
            for p in g.gates:
                text, _ = _text(ev, p.src)
                if text and text.lower() not in p.arg:
                    return v
            if not g.preds:
                continue
            v.discriminating += 1
            hit = None
            for p in g.preds:
                text, label = _text(ev, p.src)
                if p.basename:
                    text = re.split(r"[\\/]", text)[-1]
                if p.kind == "match":
                    if text and p.arg.search(text.lower() if p.lower else text):
                        hit = f"{label}~/{p.arg.pattern[:40]}/ on {text[:44]!r}"
                elif p.kind == "pos":
                    if p.arg and p.arg in text.lower():
                        hit = f"{label} contains {p.arg!r}"
                elif p.kind == "like":
                    if p.arg.fullmatch(text):
                        hit = f"{label} LIKE /{p.arg.pattern[:36]}/ on {text[:40]!r}"
                elif p.kind == "affix":
                    anchor, tok = p.arg
                    low = text.lower()
                    if tok and (low.endswith(tok) if anchor == "end" else low.startswith(tok)):
                        hit = f"{label} {anchor}s with {tok!r}"
                elif p.kind == "in":
                    if text.lower() in p.arg:
                        hit = f"{label}={text!r}"
                if hit:
                    break
            if g.negate:
                if hit:
                    return v
                v.reasons.append(f"excluded-by none of {len(g.preds)} pattern(s)")
                continue
            if not hit:
                return v
            v.reasons.append(hit)
        v.fires = bool(v.discriminating) and len(v.reasons) == v.discriminating
        return v


def compile_sql(sql: str) -> Compiled:
    """Parse the hunt's single-row patterns once. All regex work over the SQL happens here.

    Normally the WHERE clause. Some hunts compute each signal as a SELECT-list alias
    (`… AS worker_spawn`) and the outer clause is just `WHERE worker_spawn OR webshell_write`; the
    patterns then live outside any WHERE, and reading only the WHERE yielded ZERO predicates — a hunt
    that matches nothing, which in an evasion measurement is indistinguishable from one that cannot be
    evaded. So when the WHERE carries no pattern, fall back to the whole statement and flag it: the
    boolean structure is flattened further, which is permissive (a surviving pattern anywhere reads as
    CAUGHT), never falsely alarming."""
    out = _compile_scope(where_body(sql))
    if not any(g.preds for g in out.groups):
        full = _compile_scope(strip_comments(sql))
        if any(g.preds for g in full.groups):
            full.full_scan = True
            return full
    return out


def _compile_scope(text: str) -> Compiled:
    out = Compiled()
    for raw_group in and_groups(text):
        g = _Group(raw=" ".join(raw_group.split())[:120])
        g.negate = bool(re.match(r"^\s*NOT\s*\(", raw_group, re.I))
        spans: list = []
        negated: list = []

        for start, end, args in _calls(raw_group, "match"):
            spans.append((start, end))
            if len(args) != 2:
                continue
            rx = _literal(args[1])
            src = _source(args[0])
            if rx is None or not src:
                continue
            low = bool(re.match(r"lower\s*\(", args[0], re.I))
            try:
                g.preds.append(_Pred("match", src,
                                     re.compile(rx.replace("\\\\", "\\"), re.I if low else 0),
                                     lower=low))
            except re.error as e:
                g.unparsed.append(f"uncompilable regex ({e}): {rx[:40]}")

        for fname in ("positionCaseInsensitive", "position"):
            for start, end, args in _calls(raw_group, fname):
                spans.append((start, end))
                if len(args) != 2:
                    continue
                if not raw_group[end:].lstrip().startswith(">"):
                    continue
                tok = _literal(args[1])
                src = _source(args[0])
                if tok is None or not src:
                    continue
                g.preds.append(_Pred("pos", src, tok.replace("\\\\", "\\").lower()))

        for fname, anchor in (("endsWith", "end"), ("startsWith", "start")):
            for start, end, args in _calls(raw_group, fname):
                spans.append((start, end))
                if len(args) != 2:
                    continue
                tok, src = _literal(args[1]), _source(args[0])
                if tok is None or not src:
                    continue
                g.preds.append(_Pred("affix", src, (anchor, tok.replace("\\\\", "\\").lower())))

        not_like: list = []
        for m in _RE_LIKE.finditer(raw_group):
            spans.append(m.span())
            if m.group(1):
                negated.append(m.span())
                nsrc = _source(_lhs_before(raw_group, m.start()))
                if nsrc:
                    not_like.append((nsrc, m.group(3), m.group(2).upper() == "ILIKE"))
                continue
            src = _source(_lhs_before(raw_group, m.start()))
            if not src:
                continue
            pr = _like_pred(src, m.group(3), m.group(2).upper() == "ILIKE")
            if pr:
                g.preds.append(pr)

        for fname in ("multiSearchAnyCaseInsensitive", "multiSearchAny", "hasAny"):
            for start, end, args in _calls(raw_group, fname):
                spans.append((start, end))
                if len(args) != 2:
                    continue
                src = _source(args[0])
                toks = _list_literals(args[1])
                if not (src and toks):
                    continue
                for t in toks:
                    g.preds.append(_Pred("pos", src, t.replace("\\\\", "\\").lower()))

        nums: list = []
        for m in _EQ_IN.finditer(raw_group):
            op = m.group(2).upper()
            start_eq, end_eq = m.span()
            spans.append(m.span())
            if op.startswith("!") or op.startswith("NOT"):
                negated.append((start_eq, end_eq))
                continue
            src = _source(m.group(1))
            if not src:
                continue
            vals = {v.strip().strip("'").lower() for v in m.group(3).strip("()").split(",")}
            if not any(vals):
                continue
            (nums if _NUMERIC.fullmatch(m.group(3)) else g.preds).append(_Pred("in", src, vals))

        for m in _RE_IN_OP.finditer(raw_group):
            if any(s <= m.start() < e for s, e in spans):
                continue
            spans.append(m.span())
            if re.search(r"\bNOT\s*$", raw_group[:m.start()], re.I):
                negated.append(m.span())
                continue
            lhs = _lhs_before(raw_group, m.start())
            src = _source(lhs)
            if not src:
                continue
            vals = {v.strip().strip("'").lower() for v in m.group(1).strip("()").split(",")}
            if not any(vals):
                continue
            (nums if _NUMERIC.fullmatch(m.group(1)) else g.preds).append(
                _Pred("in", src, vals, basename=_is_basename(lhs)))

        if nums and not g.preds and not g.negate:
            g.gates.extend(nums)

        if not g.preds and not g.negate and len(not_like) == 1:
            pr = _like_pred(*not_like[0])
            if pr:
                g.preds.append(pr)
                g.negate = True
                negated.clear()

        consumed = 0
        for m in list(_STR_FN.finditer(raw_group)) + list(_RE_LIKE.finditer(raw_group)):
            if any(s <= m.start() < e for s, e in spans):
                if not any(s <= m.start() < e for s, e in negated):
                    consumed += 1
                continue
            frag = raw_group[m.start():m.start() + 60].strip().replace("\n", " ")
            if frag not in g.unparsed:
                g.unparsed.append(frag)
        if consumed and not g.preds:
            g.unparsed.append(f"consumed {consumed} string call(s) but modelled no predicate: "
                              + raw_group.strip()[:60].replace("\n", " "))
        out.groups.append(g)
        out.unparsed.extend(f for f in g.unparsed if f not in out.unparsed)
    return out


def _gates_hold(c: Compiled, ev: dict) -> bool:
    """`c`'s row-kind gates hold for `ev`, and so does every conjunct of it that models a pattern."""
    for g in c.groups:
        for p in g.gates:
            text, _ = _text(ev, p.src)
            if text and text.lower() not in p.arg:
                return False
    return not any(g.preds for g in c.groups) or c.match(ev).fires


def _until_unbalanced(text: str) -> str:
    """`text` up to the `)` that closes a parenthesis opened before it: the inner WHERE of a subquery
    ends there."""
    depth, in_str = 0, False
    for i, ch in enumerate(text):
        if ch == "'":
            in_str = not in_str
        elif not in_str:
            depth += 1 if ch == "(" else -1 if ch == ")" else 0
            if depth < 0:
                return text[:i]
    return text


@dataclass
class Signals:
    """A hunt whose outer filter is `<alias> OR <alias> …` over signals its SELECT list defines: each
    signal read from its own expression, its top-level ANDs kept, and the subquery's WHERE, which every
    row meets first. `compile_sql` reads the same hunt flattened into one OR, which any single token
    satisfies."""
    inner: Compiled
    signals: list

    @property
    def understood(self) -> bool:
        return self.inner.understood and all(c.understood for _, c in self.signals)

    def match(self, ev: dict) -> Verdict:
        unparsed = list(self.inner.unparsed) + [u for _, c in self.signals for u in c.unparsed]
        v = Verdict(fires=False, understood=self.understood, unparsed=unparsed)
        if not _gates_hold(self.inner, ev):
            return v
        for alias, c in self.signals:
            got = c.match(ev)
            v.discriminating = max(v.discriminating, got.discriminating)
            if got.fires:
                v.fires = True
                v.reasons += [f"{alias}: {r}" for r in got.reasons]
        return v


def compile_signals(sql: str) -> Signals | None:
    """The hunt as its SELECT-list signals (`Signals`), or None when its outer filter is not one or
    more boolean aliases joined by OR, each defined as `( … ) AS <alias>` with a pattern this module
    models."""
    s = strip_comments(sql)
    wheres = [m for m in re.finditer(r"\bWHERE\b", s, re.I)]
    if len(wheres) < 2:
        return None
    outer = re.match(r"(.*?)(\bGROUP\s+BY\b|\bHAVING\b|\bORDER\s+BY\b|\bLIMIT\b|$)", s[wheres[-1].end():],
                     re.I | re.S).group(1)
    names = [n.strip() for n in re.split(r"\bOR\b", outer, flags=re.I)]
    if not names or not all(re.fullmatch(r"[A-Za-z_]\w*", n) for n in names):
        return None
    signals = []
    for n in names:
        m = re.search(rf"\)\s*AS\s+{re.escape(n)}\b", s)
        if not m:
            return None
        expr = _lhs_before(s, m.start() + 1)
        if not expr.startswith("("):
            return None
        c = _compile_scope(expr[1:-1])
        if not any(g.preds for g in c.groups):
            return None
        signals.append((n, c))
    inner = _compile_scope(_until_unbalanced(s[wheres[0].end():wheres[-1].start()]))
    return Signals(inner, signals)


def sequence_steps(sql: str) -> tuple | None:
    """(seconds, [[signal alias, …] per step]) of a hunt that fires on a sequence (`windowFunnel`), each step read from its
    expression, or None."""
    s = strip_comments(sql)
    m = _WINDOW_FUNNEL.search(s)
    sig = compile_signals(sql)
    if not m or sig is None:
        return None
    depth, parts, cur = 1, [], ""
    for ch in s[m.end():]:
        depth += (ch == "(") - (ch == ")")
        if depth == 0:
            break
        if ch == "," and depth == 1:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    known = {a for a, _c in sig.signals}
    steps = [[w for w in re.findall(r"[A-Za-z_]\w*", p) if w in known] for p in parts[1:]]
    return (int(m.group(1)), steps) if len(steps) >= 2 and all(steps) else None


def sequence_fires(sql: str, rows: list) -> bool:
    """Whether some machine's rows hold every step of the hunt's sequence, in order, inside its window: rows joined by the
    host they name, else the address they report as their own. One row of a step is no finding, so a corpus with only
    one step predicts none."""
    got = sequence_steps(sql)
    if got is None:
        return False
    from _common import utc
    seconds, steps = got
    sig = compile_signals(sql)
    of = dict(sig.signals)
    hosts: dict = {}
    for r in rows:
        if not _gates_hold(sig.inner, r):
            continue
        host = str(r.get("hostname") or r.get("device_ip") or "").lower()
        at = utc.parse(r.get("time"))
        if not host or at is None:
            continue
        host = host if re.fullmatch(r"[0-9.]+", host) else host.split(".")[0]
        for i, aliases in enumerate(steps):
            if any(of[a].match(r).fires for a in aliases):
                hosts.setdefault(host, {}).setdefault(i, []).append(at)
    for times in hosts.values():
        reached = times.get(0) or []
        for i in range(1, len(steps)):
            reached = [b for b in times.get(i, []) if any(a <= b and (b - a).total_seconds() <= seconds for a in reached)]
        if reached:
            return True
    return False


def compile_hunt(sql: str):
    """The hunt as one row is matched against it: its SELECT-list signals when it filters on them
    (`Signals`), else its WHERE (`Compiled`). Read through `compile_sql` alone, a signals hunt is
    flattened into one OR, so any single token fires it — and an exclusion inside a signal
    (`NOT (match(process_path, '^/(usr|bin)/'))`) reads as a pattern to match."""
    return compile_signals(sql) or compile_sql(sql)


def evaluate(sql: str, ev: dict) -> Verdict:
    """Convenience for one-off checks; compile once yourself when running over a corpus."""
    return compile_hunt(sql).match(ev)


def load_hunts() -> dict:
    """{name: yaml} of every hunt in hunts/ with a name and SQL; a file starting `_` is a template."""
    import yaml
    out = {}
    for f in sorted((Path(__file__).resolve().parents[1] / "hunts").glob("*.yaml")):
        if f.name.startswith("_"):
            continue
        y = yaml.safe_load(f.read_text()) or {}
        if y.get("name") and y.get("sql"):
            out[y["name"]] = y
    return out


def in_window(rows: list, lookback_days: int, now) -> list:
    """The rows a hunt with this `lookback_days` would actually read at `now`.

    The scenarios span up to 91 days by design while hunt lookbacks run from 1 to 100, so a hunt whose
    window is shorter than its scenario's span sees only the tail of the attack live. LOWER bound only:
    the hunt's `{{ window }}` is `time > now() - INTERVAL N DAY` with no upper bound, and a row with no
    parseable time is kept, permissive like the rest of the predicate model."""
    import datetime as dt
    from _common import utc
    if lookback_days <= 0:
        return rows
    floor = now - dt.timedelta(days=lookback_days)
    return [r for r in rows if (w := utc.parse(r.get("time") or r.get("timestamp"))) is None or w >= floor]


_INSTALL_TEST = re.compile(r"\bmatch\(x, '((?:[^'\\]|\\.)*)'\), \[lowerUTF8.*?\br\.run_at \+ INTERVAL (\d+) MINUTE.*?"
                           r"\bi\.begun = concat\(coalesce\(\w\.(process|parent)_pid\b", re.S)
_INSTALL_GRADE = re.compile(r"\bAS (install_only|by_install)\b")


def of_install(sql: str, rows: list) -> list | None:
    """The launches that belong to an install, as the hunt's SQL tests it: the launch, and the one that started it when the
    hunt looks that one up, began within the hunt's minutes of an install run of the same account on the host. None when the
    hunt has no such test."""
    from _common import utc
    test = _INSTALL_TEST.search(sql)
    if not test:
        return None
    install, minutes, side = re.compile(test.group(1).replace("\\\\", "\\")), int(test.group(2)), test.group(3)

    def key(r, which):
        name = "process_name" if which == "process" else "parent_process_name"
        return r.get("hostname"), str(r.get(f"{which}_pid") or ""), str(r.get(name) or "").lower(), str(r.get("time"))[:10]
    launches = [(r, utc.parse(r.get("time")), (r.get("hostname"), r.get("user_name"))) for r in rows if r.get("class_uid") == 1007]
    runs: dict = {}
    for r, at, who in launches:
        if at and who[1] and install.search(str(r.get("cmd_line") or "").lower()):
            runs.setdefault(who, []).append(at)
    begun: dict = {}
    for r, at, who in launches:
        run = max((t for t in runs.get(who, ()) if at and t <= at), default=None)
        if run and r.get("process_pid") and (at - run).total_seconds() <= 60 * minutes:
            begun[key(r, "process")] = max(run, begun.get(key(r, "process"), run))
    return [r for r, at, _who in launches if at and (run := begun.get(key(r, side))) and 0 <= (at - run).total_seconds() <= 60 * minutes]


def read_rows(sql: str, rows: list) -> list:
    """The rows the hunt reads: an install's launches alone when the install test is its filter."""
    return rows if _INSTALL_GRADE.search(sql) else rows if (owned := of_install(sql, rows)) is None else owned


def install_leads(hunt: dict, rows: list, now) -> int:
    """How many first-ever pairs the hunt returns on these rows when every shell of each belongs to an install: all leads,
    stored with no case. 0 when one pair is a finding, or when the hunt grades no pair so. The baseline this needs is the
    rows' own, older than the hunt's lookback; elsewhere this model reads no baseline."""
    sql = hunt.get("sql") or ""
    owned = of_install(sql, rows) if _INSTALL_GRADE.search(sql) else None
    if owned is None:
        return 0
    owned, shell = {id(r) for r in owned}, compile_hunt(strip_comments(sql))
    launches = [r for r in rows if r.get("class_uid") == 1007 and r.get("parent_process_name")]
    recent = {id(r) for r in in_window(launches, int(hunt.get("lookback_days", 7)), now)}
    past, pairs = set(), {}
    for r in launches:
        pair = tuple(str(r.get(k) or "").lower() for k in ("hostname", "parent_process_name", "process_name"))
        if id(r) not in recent:
            past |= {pair, pair[:2]}
        elif shell.match(r).fires:
            pairs.setdefault(pair, []).append(id(r) in owned)
    first = [all(by) for pair, by in pairs.items() if pair not in past and pair[:2] in past]
    return len(first) if all(first) else 0


def fires(sql: str, rows: list, lookback_days: int = 0, now=None) -> bool:
    """Does this hunt raise a finding on these rows read at `now`: some GROUP BY group reaches its HAVING floor.

    Only over a predicate the model fully understands. A matched row next to a conjunct the model could not read is
    NOT a finding. Volume and anti-join hunts never reach here: `reachable_on_attack_corpus` excludes them. A sequence
    (`windowFunnel`) fires on its steps in order on one machine, never on a row of one of them."""
    import collections
    seen = read_rows(sql, in_window(rows, lookback_days, now))
    if sequence_steps(sql):
        return sequence_fires(sql, seen)
    c = compile_hunt(sql)
    if not c.understood:
        return False
    matched = [r for r in seen if c.match(r).fires]
    if not matched:
        return False
    keys = [k.strip() for k in group_by_keys(sql) if k.strip().isidentifier()]
    top = (collections.Counter(tuple(str(r.get(k, "")) for k in keys) for r in matched)
           .most_common(1)[0][1] if keys else len(matched))
    return top >= min_having(sql)
