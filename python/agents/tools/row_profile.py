"""What a retrieved row-set actually CONTAINS — grouped, counted, and judged.

The reported problem, verbatim: a query comes back with many rows and the case shows no idea what
those rows are, what they mean, or whether there is evidence in them. Measured: one task reported
`Rows returned: 2957` and an answer of "no suspicious activity", and neither the analyst nor Kira
could tell whether 2957 rows had been read, whether they were all the same thing, or whether the one
interesting row was in there. A COUNT IS NOT EVIDENCE — it is a claim that evidence exists.

So every retrieval returns a profile of its own rows, computed here, from the rows the caller already
holds. No extra query and no store-side aggregation, and therefore no query it does not work for.

WHAT THE PROFILE SAYS, and why each part is there:

  * **A constant column is the QUERY only when the filter asked for that value.** A field the
    filter pinned, with one value across 2957 rows, is the predicate echoing back, and naming it
    separately is what stops a reader mistaking their own filter for a discovery. A constant the
    filter did NOT ask for is something the rows share that nobody asked for — on the DNS case
    `dst_ip = 8.8.8.8`, the resolver behind a hostname search — and calling it the predicate hides
    it. A field is not asked for by being SELECTED, by being EXCLUDED (`NOT hostname:"web-01"` asks
    for every other host), or by a test that pins no value (`notEmpty(dst_ip)`,
    `isIPv4String(dst_ip)`, `dst_ip:*`): the rows' shared value in each of those is a finding.
    Without the filter text neither is claimed.
  * **Varying columns, with counts.** `1 690 of one detection and 5 of another` is the finding, and
    neither number means anything without the other.
  * **The RAREST group, with sample rows.** A sample of the 1 690-row bucket proves nothing anybody
    doubted. The small bucket is what a conclusion rests on, so that is where the content goes.
  * **The time span.** Rows spread over a month and rows inside one minute are different findings
    from the same count.
  * **A verdict in one line**, so the reader is not asked to derive it: whether this row-set is
    SINGULAR (few enough rows to read directly — decided FIRST, because every field of one row is
    constant), MIXED (several shapes, the counts are the picture), or UNIFORM (one shape repeated).

Pure and dependency-free: it is given rows and returns a dict, so it is testable without a store
and cannot fail a retrieval that succeeded.
"""
from __future__ import annotations

import re
from collections import Counter

from _common.whole import whole_or_omit

_DIMENSIONS = ("rule_id", "alert_type", "class_uid", "event_id", "process_name",
               "parent_process_name", "user_name", "hostname", "src_ip", "dst_ip",
               "dns_query", "file_path", "url_path")
_TIME_FIELDS = ("time", "event_time", "ts", "first_seen", "last_seen", "@timestamp")
_BULK = ("raw", "_raw", "cmd_line", "message", "description", "rule_description")
_SCOPE = ("tenant_id",)

MAX_TOP = 5
MAX_SAMPLES = 2
MAX_VAL = 120


def _value(v, n: int = MAX_VAL) -> str:
    """`v` as the profile shows it: whole, or past `n` left out whole with a pointer to the rows."""
    return whole_or_omit("" if v is None else v, n, "the rows in this retrieval's evidence file")


_ZERO_IS_VALUE = frozenset({"class_uid", "category_uid", "activity_id"})


def _said(v, col: str = "") -> str:
    """`v` as text, "" for absent/empty. Keeps integer 0 only on OCSF enum columns where 0 is a value."""
    if isinstance(v, bool):
        return "True" if v else ""
    if not v:
        return "0" if type(v) is int and col in _ZERO_IS_VALUE else ""
    return str(v).strip()


def lake_matched(columns, rows, total_at_least=None, span=()) -> int:
    """How many records a lake answer matched. A scalar aggregate (`SELECT count() …`, beside the `span` columns
    the lake tool dates it by, `query_clickhouse.ROW_SPAN`) is ONE
    row whose number IS the count, so `[[0]]` matched nothing; read as one row it skipped the widen-and-retry and
    entered the refutation test as "returned rows". A capped answer counts at least one past the cap."""
    rows = rows or []
    vals = [v for c, v in zip(columns or [], rows[0]) if c not in span] if len(rows) == 1 else []
    if len(vals) == 1 and type(vals[0]) in (int, float):
        return int(vals[0])
    return int(total_at_least or len(rows))


def rows_as_dicts(rows, columns) -> list:
    """ClickHouse hands back tuples plus a column list; a caller may hold dicts already."""
    if not rows:
        return []
    if isinstance(rows[0], dict):
        return [r for r in rows if isinstance(r, dict)]
    cols = list(columns or [])
    return [dict(zip(cols, r)) for r in rows if isinstance(r, (list, tuple))]


_QUOTED = re.compile(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"")
_JOINS = re.compile(r"\b(?:AND|OR)\b|&&|\|\|", re.I)
_EXCLUDES = re.compile(r"\b(?i:NOT)\b|!=|<>|\bnot[A-Z]\w*\s*\(|(?:^|[\s(])[-!](?=[\w(])")
_OPENS_EXCLUDED = re.compile(r"(?:\b(?i:NOT)|(?:^|[\s(])[-!])\s*$")
_BARE = re.compile(r"(?:\\.|[^\s(),=<>!:\[\]{}])+")
_WILD = re.compile(r"[%*?^$]+")


def _norm(s) -> str:
    """Case-folded, backslashes dropped: an escape in the filter and none in the row are one value."""
    return str(s).replace("\\", "").lower()


def _clauses(flt: str) -> list:
    """`[(clause, clause with its quoted values blanked)]` for every clause that does not EXCLUDE.

    Negated itself (`hostname != 'x'`, `NOT hostname:"x"`) or inside a negated group
    (`NOT (a OR b)`), a clause asks for every value but the one it names — so the one the rows
    share is never it."""
    masked = _QUOTED.sub(lambda m: " " * len(m.group(0)), flt)
    excluded, stack = [], []
    for i, ch in enumerate(masked):
        if ch == "(":
            stack.append(bool(stack and stack[-1]) or bool(_OPENS_EXCLUDED.search(masked[:i])))
        elif ch == ")" and stack:
            stack.pop()
        excluded.append(bool(stack and stack[-1]))
    out, at = [], 0
    for cut in list(_JOINS.finditer(masked)) + [None]:
        end = cut.start() if cut else len(masked)
        part = masked[at:end]
        lead = at + len(part) - len(part.lstrip("( \t\r\n"))
        if part.strip() and not _EXCLUDES.search(part) and not (lead < end and excluded[lead]):
            out.append((flt[at:end], part))
        at = cut.end() if cut else end
    return out


def _pins(lit: str, value: str, quoted: bool) -> bool:
    """Does this literal ask for this value? A bare token must BE it (`class_uid = 4001`,
    `hostname:web-01`, and `severity_id >= 4` does not pin 5); a quoted literal or a wildcard term
    must CONTAIN it piece by piece (`'%metrics-cdn%'`, `*metrics-cdn*`). A term of wildcards alone
    (`dst_ip:*`) pins nothing."""
    lit, value = _norm(lit), _norm(value)
    if not quoted and not _WILD.search(lit):
        return lit == value
    pieces = [p for p in _WILD.split(lit) if p]
    return bool(pieces) and all(p in value for p in pieces)


def _asked_for(field: str, value, clauses: list) -> bool:
    """A clause that names this field as a whole word (`ip` is not named by `src_ip`) and carries a
    literal pinning the value every row shares. Names are read with the quoted values blanked, so a
    search term is never a field; values are read from the clause as written."""
    named = re.compile(rf"(?<!\w){re.escape(field)}(?!\w)")
    for text, masked in clauses:
        if not named.search(masked):
            continue
        lits = ([(q[1:-1].replace("''", "'"), True) for q in _QUOTED.findall(text)]
                + [(t, False) for t in _BARE.findall(masked)])
        if any(_pins(lit, value, quoted) for lit, quoted in lits):
            return True
    return False


def profile(rows, columns=None, total: int | None = None, query: str | None = None) -> dict:
    """Group + count + judge one row-set. `{}` when there is nothing to profile.

    `total` is what the STORE matched when that is more than the page — a profile of the page must
    never be read as a profile of the result, and saying which it is costs one field.

    `query` is the FILTER that ran, and only that: a SQL statement's own WHERE/PREWHERE/HAVING, never
    its SELECT list or the platform's scope around it. A constant field is the
    query's own predicate only when a clause of it that does not exclude asks for that value. `None`
    means the filter is not known here, and then no constant field is called either the predicate or
    something beyond it; `""` is a statement with no filter, which asked for nothing.
    """
    recs = rows_as_dicts(rows, columns)
    if not recs:
        return {}
    n = len(recs)
    present = [c for c in _DIMENSIONS if any(_said(r.get(c), c) for r in recs)]
    extra = [c for c in (recs[0].keys() if recs else ())
             if c not in present and c not in _BULK and c not in _TIME_FIELDS and c not in _SCOPE
             and any(_said(r.get(c), c) for r in recs)]
    constant: dict = {}
    varying: list = []
    whole_top: dict = {}
    for col in present + sorted(extra):
        vals = Counter(str(r.get(col)) for r in recs if _said(r.get(col), col))
        if not vals:
            continue
        if len(vals) == 1 and sum(vals.values()) == n:
            constant[col] = _value(next(iter(vals)))
            continue
        whole_top[col] = vals.most_common(MAX_TOP)
        varying.append({"field": col, "distinct": len(vals),
                        "top": [{"value": _value(v), "count": c} for v, c in whole_top[col]]})

    span = {}
    for tf in _TIME_FIELDS:
        seen = sorted(str(r[tf]) for r in recs if str(r.get(tf) or "").strip())
        if seen:
            span = {"field": tf, "first": seen[0], "last": seen[-1]}
            break

    rare = {}
    ranked = [v for v in varying if v["field"] in _DIMENSIONS and 1 < v["distinct"] <= 50]
    if ranked:
        dim = min(ranked, key=lambda v: v["top"][-1]["count"])
        least = dim["top"][-1]
        want = whole_top[dim["field"]][-1][0]
        def _row(r):
            return {k: _value(v) for k, v in r.items()
                    if k not in _BULK and _said(v, k)}

        seen_s, samples = set(), []
        for r in recs:
            if not _said(r.get(dim["field"]), dim["field"]) or str(r.get(dim["field"])) != want:
                continue
            proj = _row(r)
            key = tuple(sorted(proj.items()))
            if key in seen_s:
                continue
            seen_s.add(key)
            samples.append(proj)
            if len(samples) >= MAX_SAMPLES:
                break
        rare = {"field": dim["field"], "value": least["value"], "count": least["count"],
                "samples": samples}

    clauses = _clauses(query or "")
    predicate = sorted(c for c in constant if _asked_for(c, recs[0].get(c), clauses))
    shared = sorted(c for c in constant if c not in predicate)
    if n <= 5:
        verdict = (f"SINGULAR — {n} row(s), few enough to read directly rather than by summary")
    elif varying:
        verdict = (f"MIXED — {len(varying)} field(s) vary across {n} row(s); the counts below are "
                   f"the shape of the result, and the rarest group is where a finding would be")
    elif not constant:
        verdict = (f"UNIFORM — {n} row(s) and no profiled field carries a value, so there is "
                   f"nothing here to group them by")
    elif query is None:
        verdict = (f"UNIFORM — every one of {n} row(s) carries the same values in every profiled "
                   f"field; one shape repeated")
    elif shared:
        verdict = (f"UNIFORM — one shape repeated, and {', '.join(f'`{c}`' for c in shared)} "
                   f"{'is' if len(shared) == 1 else 'are'} identical in every row WITHOUT the filter "
                   f"asking for {'that value' if len(shared) == 1 else 'those values'}: what these "
                   f"rows share that nobody asked for, not the predicate echoing back")
    else:
        verdict = ("UNIFORM — every row carries the same values in every profiled field and the "
                   "filter asks for each of those values, so this row-set is the query's own "
                   "predicate repeated. It establishes that the entity was active, and nothing "
                   "beyond that")
    out = {"rows_profiled": n, "verdict": verdict,
           "constant": constant, "varying": varying}
    if query is not None:
        out["predicate"] = predicate
    if span:
        out["span"] = span
    if rare:
        out["rarest"] = rare
    if isinstance(total, int) and total > n:
        out["of_total"] = total
        out["is_page"] = True
    return out


def profile_md(p: dict) -> str:
    """The profile as the block that goes on the case — the analyst's half of "is this evidence?"."""
    if not p:
        return ""
    head = f"**Result profile — {p.get('rows_profiled', 0)} row(s)"
    if p.get("is_page"):
        head += f" of {p['of_total']} matched (this is the PAGE, not the result)"
    head += f":** {p.get('verdict', '')}"
    out = [head]
    sp = p.get("span") or {}
    if sp:
        out.append(f"- Span (`{sp['field']}`): `{sp['first']}` → `{sp['last']}`")
    const = p.get("constant") or {}
    named = set(p.get("predicate") or ())

    def _kv(keys) -> str:
        return " · ".join(f"`{k}`=`{const[k]}`" for k in sorted(keys))

    if const and "predicate" not in p:
        out.append("- Identical in every row: " + _kv(const))
    elif const:
        if named:
            out.append("- Identical in every row and asked for by the filter (this is the QUERY, "
                       "not a finding): " + _kv(named))
        if set(const) - named:
            out.append("- Identical in every row and NOT asked for by the filter (shared by the "
                       "rows, not the predicate echoing back): " + _kv(set(const) - named))
    varying = p.get("varying") or []
    for v in varying[:6]:
        tops = " · ".join(f"`{t['value']}` ×{t['count']}" for t in v["top"])
        out.append(f"- `{v['field']}` — {v['distinct']} distinct: {tops}")
    if len(varying) > 6:
        out.append(f"- _…{len(varying) - 6} more varying field(s) not listed_")
    r = p.get("rarest") or {}
    if r:
        out.append(f"- **Rarest group** — `{r['field']}`=`{r['value']}` ×{r['count']}. A sample of "
                   f"the largest group proves nothing anyone doubted; this is where a finding would "
                   f"be:")
        for smp in r.get("samples") or []:
            out.append("    - " + " · ".join(f"`{k}`=`{val}`" for k, val in smp.items()))
    return "\n".join(out)


def neighbourhood_md(nb: dict) -> str:
    """What the hypothesis did NOT ask about — the block that stops one confirmed finding reading as
    the whole incident.

    A task queries for what the playbook told it to look for, so its answer can only confirm or fail
    to confirm THAT. Every event nobody hypothesised stays invisible however relevant it is, and the
    result profile cannot help: it describes the hypothesis's own rows. This describes the entity's
    whole window and marks which groups the narrow query already covered, so the reader — model or
    analyst — sees the answer sitting inside everything else that happened.
    """
    if not nb:
        return ""
    rules = nb.get("by_rule") or []
    if nb.get("coverage_known") is False:
        if not rules:
            return ""
        out = [f"**What else happened on this entity in this window** — `"
               f"{nb.get('entity_query', '')}` matched **{nb.get('rows_in_window', 0)}** "
               f"row(s) across {len(rules)} detection(s). The query above tested one hypothesis, so "
               f"its answer bounds that hypothesis only; this is the surrounding activity. Which of "
               f"these the query already covered cannot be determined — its result carries no "
               f"`rule_id` — so nothing here is claimed as missed:"]
        for g in sorted(rules, key=lambda x: -(x.get("count") or 0))[:8]:
            span = (f" · `{g.get('first')}` → `{g.get('last')}`"
                    if g.get("first") and g.get("first") != g.get("last") else "")
            out.append(f"- `{g['value']}` ×{g['count']}{span}")
        if len(rules) > 8:
            out.append(f"- _…{len(rules) - 8} further detection(s)_")
        return "\n".join(out)
    missed = [g for g in rules if not g.get("covered")]
    covered = [g for g in rules if g.get("covered")]
    head = (f"**What the query did NOT ask about** — `{nb.get('entity_query', '')}` matched "
            f"**{nb.get('rows_in_window', 0)}** row(s) across {len(rules)} detection(s) in "
            f"{nb.get('window') or 'this window'}: {len(covered)} covered by the query above, "
            f"**{len(missed)} not**")
    if nb.get("coverage_exact") is False:
        head += " _(coverage measured on the returned page, not the whole result — treat the gap as\n"
        head += "    indicative)_"
    if not missed:
        return (head + ".  \n_Every detection active on this entity in this window is one the query "
                       "already matched, so the answer above is not a slice of something larger._")
    out = [head + f" ({nb.get('missed_rows', 0)} row(s)). These are related events the hypothesis "
                  f"did not cover — read them before treating the answer above as the whole "
                  f"incident:"]
    for g in sorted(missed, key=lambda x: -x.get("count", 0))[:8]:
        span = (f" · `{g.get('first')}` → `{g.get('last')}`"
                if g.get("first") and g.get("first") != g.get("last") else "")
        out.append(f"- `{g['value']}` ×{g['count']}{span}")
        for smp in (g.get("samples") or [])[:1]:
            if isinstance(smp, dict):
                bits = " · ".join(f"`{k}`=`{_value(smp[k])}`" for k in
                                  ("hostname", "user_name", "process_name", "src_ip", "dst_ip")
                                  if str(smp.get(k) or "").strip())
                if bits:
                    out.append(f"    {bits}")
    if len(missed) > 8:
        out.append(f"- _…{len(missed) - 8} further detection(s) not covered_")
    cls = [g for g in (nb.get("by_class") or []) if not g.get("covered")]
    if cls:
        out.append("- Event CLASSES the query did not touch: "
                   + " · ".join(f"`{g['value']}` ×{g['count']}" for g in cls[:6])
                   + (f" · …{len(cls) - 6} more" if len(cls) > 6 else ""))
    return "\n".join(out)


OVER_WINDOW = "window"

_CLASS_EQ_RX = re.compile(r"\bclass_uid\s*(?:=|:)\s*(\d+)\b", re.IGNORECASE)
_CLASS_IN_RX = re.compile(r"\bclass_uid\s+IN\s*\(\s*([\d\s,]+)\s*\)", re.IGNORECASE)
_CLASS_OR_RX = re.compile(r"\bclass_uid\s*:\s*\(\s*([^)]+)\s*\)", re.IGNORECASE)
_IMPLIED_CLASSES = (
    ("1007", re.compile(r"\b(?:process_name|parent_process_name|process_path|cmd_line|command_line|"
                        r"original_file_name|process_hash|pid|parent_pid)\b", re.IGNORECASE)),
    ("4001", re.compile(r"\b(?:dst_port|src_port|bytes_in|bytes_out|network_bytes)\b", re.IGNORECASE)),
    ("4003", re.compile(r"\b(?:dns_query|dns_rcode|dns_answers)\b", re.IGNORECASE)),
    ("3002", re.compile(r"\b(?:auth_protocol|logon_type)\b", re.IGNORECASE)),
)


def _queried_classes(statement: str) -> set[str]:
    """OCSF `class_uid` values the statement filters on (explicit first, else implied by class-specific fields)."""
    stmt = str(statement or "")
    out = set(_CLASS_EQ_RX.findall(stmt))
    for grp in _CLASS_IN_RX.findall(stmt) + _CLASS_OR_RX.findall(stmt):
        out.update(re.findall(r"\d+", grp))
    if out:
        return out
    for cid, rx in _IMPLIED_CLASSES:
        if rx.search(stmt):
            out.add(cid)
    return out


def _class_rows(nb: dict, total_rows: int, queried: set[str]) -> int | None:
    """Entity log count restricted to `queried` classes; None when `by_class` is present and cannot prove logs
    for that class. Legacy fixtures omitting `by_class` fall back to `total_rows`; a lake neighbourhood always
    emits `by_class`."""
    if total_rows == 0:
        return 0
    if "by_class" not in nb or nb.get("by_class") is None:
        return total_rows
    by_class = nb.get("by_class")
    if not isinstance(by_class, list) or not by_class:
        return None
    matched = sum(
        int(g.get("count") or 0)
        for g in by_class
        if isinstance(g, dict) and _said(g.get("value"), "class_uid") in queried
    )
    return matched if matched > 0 else None


def entity_count(engine: str, statement: str, data) -> dict:
    """`{entity_rows, entity_rows_over}` for one store's answer, as a `stores` entry carries it; {} when it counted
    nothing — no neighbourhood, a failed one, a store other than the lake (`ch`), a statement over `{processes}`
    alone, or a class-scoped query whose entity only logged other OCSF classes. TORA's and VERA's store entries both
    take it from here."""
    d = data if isinstance(data, dict) else {}
    nb = d.get("neighbourhood") if isinstance(d.get("neighbourhood"), dict) else {}
    er = nb.get("rows_in_window")
    if engine != "ch" or ("{processes}" in str(statement or "") and "{events}" not in str(statement or "")):
        return {}
    if not isinstance(er, int) or isinstance(er, bool):
        return {}
    queried = _queried_classes(statement)
    if queried:
        er = _class_rows(nb, er, queried)
        if er is None:
            return {}
    return {"entity_rows": er, "entity_rows_over": OVER_WINDOW}


def counted_rows(store: dict) -> int | None:
    """How many log records of the case's entities a store counted, None when it counted none (`entity_count`)."""
    er = (store or {}).get("entity_rows")
    return er if isinstance(er, int) and not isinstance(er, bool) else None


def window_rows(store: dict) -> int | None:
    """How many log records of the case's entities a store counted in the incident window, None when it counted none
    there: no count, or a count over another span, which never shows the entities logged in the window (an agent
    that stopped shipping two days before still has its older records there)."""
    n = counted_rows(store)
    return n if n is not None and (store or {}).get("entity_rows_over") == OVER_WINDOW else None


def over_words(store: dict) -> str:
    """Over what a store counted the entity's records: the window, or a span other than the window."""
    return "in the window" if (store or {}).get("entity_rows_over") == OVER_WINDOW else "outside the window"
