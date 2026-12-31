"""LangGraph tool — issue SELECT queries against ClickHouse.

ClickHouse reads Iceberg via the iceberg() table function backed by the
REST catalog. Tenant isolation is enforced at the Python layer: every
query is rewritten with a non-bypassable AND tenant_id = ?  predicate.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any

import clickhouse_connect
from langchain_core.tools import tool

from _common import cache
from _common.ch_backpressure import Backpressured, is_backpressure
from agents.tools import row_profile

log = logging.getLogger("aletheia.tools.ch")

_CH_HOST = os.getenv("CLICKHOUSE_HOST", "clickhouse.aletheia.svc.cluster.local")
_CH_PORT = int(os.getenv("CLICKHOUSE_HTTP_PORT", "8123"))

_DEFAULT_VIEW = os.getenv("CLICKHOUSE_DEFAULT_VIEW", "soc.agent_events_all")
_HOT_TABLE    = "soc.agent_events_recent"
HOT_DAYS      = 7
_PROC_VIEW    = "soc.agent_process_events"
_IDENTITY_VIEW = "soc.agent_identities"
_ASSET_VIEW = "soc.agent_assets"
_SIGHTING_VIEW = "soc.agent_value_sightings"
_COVERAGE_VIEW = "soc.agent_source_coverage"
TABLE_PLACEHOLDERS = ("events", "processes", "identities", "assets", "sightings", "coverage")
_BEFORE_RE = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")

_SELECT_RE = re.compile(r"^\s*(WITH\b|SELECT\b)", re.IGNORECASE)


_CLIENTS: dict = {}
AGENT_CH_RETRIES = 2


def hot_covers(start) -> bool:
    """Whether every event timed from `start` on (a naive UTC datetime, or `YYYY-MM-DD HH:MM:SS`) can be in the
    recent-events table. It holds what ARRIVED in the last `HOT_DAYS` days, and an event arrives after it happened, so a
    window starting inside those days is wholly there; one starting earlier may have rows that already left. A zero
    from such a window is not a tested negative (RS-12). An unreadable `start` covers nothing."""
    import datetime as _dt
    try:
        lo = start if isinstance(start, _dt.datetime) else _dt.datetime.strptime(str(start), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return False
    return lo >= _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) - _dt.timedelta(days=HOT_DAYS)


def _account(tenant_id: str) -> tuple[str, str]:
    """`agent_reader_<tenant>` and its password. A tenant this pod holds no account for is refused
    here, loudly, and never read through a shared identity: there is none."""
    var = f"CLICKHOUSE_PASSWORD_{tenant_id.upper()}"
    password = os.getenv(var, "")
    if not password:
        raise PermissionError(f"tenant {tenant_id!r} has no lake account in this pod ({var} is unset); "
                              f"each tenant reads through its own account")
    return f"agent_reader_{tenant_id}", password


def _client(tenant_id: str):
    client = _CLIENTS.get(tenant_id)
    if client is None:
        user, password = _account(tenant_id)
        client = _CLIENTS.setdefault(tenant_id, Backpressured(clickhouse_connect.get_client(
            host=_CH_HOST, port=_CH_PORT, username=user, password=password,
            autogenerate_session_id=False), retries=AGENT_CH_RETRIES))
    return client


from _common.tenants import GRAMMAR as _TENANT_RE  # noqa: E402
from _common.lake_schema import (EVENT_COLUMNS as EVENT_COLUMN_NAMES,  # noqa: E402
                                 EVENT_COLUMNS_DOC as EVENT_COLUMNS,
                                 COLUMN_TYPES_DOC,
                                 PROCESS_ALIASES as _PROC_ALIASES, PROCESS_COLUMNS as _PROC_COLUMNS,
                                 IDENTITY_COLUMNS, ASSET_COLUMNS, SIGHTING_COLUMNS, COVERAGE_COLUMNS)





_PROC_ABSENT = tuple(sorted(
    (set(EVENT_COLUMN_NAMES) - set(_PROC_COLUMNS) - set(_PROC_ALIASES))
    | {"url", "domain", "file_name", "parent_process"}))


_PARENT_NAMES = ("parent_process_name", "parent_process")
_PARENT_SELF_JOIN = ("SELECT c.hostname, c.process_name, c.cmd_line, p.process_name AS parent "
                     "FROM {processes} AS c LEFT JOIN {processes} AS p "
                     "ON c.ppid = p.pid AND c.hostname = p.hostname "
                     "WHERE <your filter on c.> ORDER BY c.first_seen LIMIT 50")


def _proc_hint(missing=()) -> str:
    """What to tell a caller that asked the process table for something it does not have."""
    hint = ("`{processes}` has no `raw` and no network or time columns. Its columns are: "
            + ", ".join(_PROC_COLUMNS)
            + ". Pivot on hostname/user_name/process_name, and use first_seen/last_seen for time. "
              "For network, file or port detail use `{events}` instead.")
    if any(m in _PARENT_NAMES for m in missing or ()):
        hint = ("The PARENT's name is not a column: join the table to itself on ppid = pid, e.g. "
                + _PARENT_SELF_JOIN + " " + hint)
    return hint


def _proc_absent_result(names: list) -> dict:
    """The one refusal shape for "`{processes}` has no such column", for both pre-flights.

    Three sites produce this fact — these two, which know it with certainty before any I/O, and the
    code-47 handler, which learns it from the server. Each built its own dict, and only the last
    carried `unknown_fields`. That key is load-bearing: TORA reads it to tell "the planner named a
    field no table has" from "the query never ran at all", so the two paths that were SURE were the
    two whose refusal was filed as a planner grammar fault. Built in one place now, so a key added
    for one caller cannot be missing from the others.
    """
    return {"error": f"`{{processes}}` has no column(s): {', '.join(names)}",
            "error_kind": "proc_column_absent", "unknown_fields": list(names),
            "hint": _proc_hint(names)}


def _proc_absent_names(sql: str) -> list:
    """Event-only column names used in a `{processes}`-only statement, in the order they appear."""
    bound = _bound_names(sql)
    _, used = _rewrite_words(sql, lambda w: w if w in _PROC_ABSENT and w not in bound else None)
    return used


_SERVER_CODE = re.compile(r"\bcode:\s*(\d+)", re.I)
_PREWHERE_SHARED_EXPR = re.compile(r"Code: 10\b.*NOT_FOUND_COLUMN_IN_BLOCK", re.S)
_UNKNOWN_ID_NAME = re.compile(
    r"Unknown expression (?:or function )?identifier\s*[`'\"]?([A-Za-z_][\w.]*)"
    r"|Identifier\s*[`'\"]?([A-Za-z_][\w.]*?)[`'\"]?\s*cannot be resolved from"
    r"|Missing columns:\s*[`'\"]([A-Za-z_][\w.]*)"
    r"|\bUNKNOWN_IDENTIFIER\b", re.I)


def _unknown_identifier(err: str, known) -> list:
    """The column a code-47 names, ONLY when `known` confirms the table does not have it.

    The confirmation is what makes this safe to report — an extracted name that IS a real column is
    dropped, so nothing claims a cause it cannot support. It is not sufficient on its own: a capture
    that stops short of the real name yields a token no list contains, which passes the check and
    reports a column nobody asked for. So the capture has to be right first.
    """
    m = _UNKNOWN_ID_NAME.search(err or "")
    if not m:
        return []
    name = next((g for g in m.groups() if g), "").rsplit(".", 1)[-1]
    return [name] if name and name not in known else []


def _events_hint(missing: list) -> str:
    """What to tell a caller that asked the events view for a column it does not have.

    The previous sentence said process/port/file/command detail "lives in `raw`". That was true of
    an older lake and is now false — `process_name`, `cmd_line`, `file_path`, `url_path` and
    `dst_port` are all real columns — so the advice steered the model off the column it wanted and
    into `raw ILIKE '%…%'`, which answers a coarser question. `{processes}` has named its real
    columns since the pre-flight shipped; this is the same sentence for the other table, built from
    the generated list so it cannot drift from the DDL.
    """
    head = (f"`{{events}}` has no column {', '.join('`%s`' % m for m in missing)}. "
            if missing else "that column is not in the lake view. ")
    import difflib
    near = list(dict.fromkeys(c for m in missing
                              for c in difflib.get_close_matches(m, EVENT_COLUMN_NAMES, n=3, cutoff=0.6)))
    if near:
        head += "Closest: " + ", ".join(f"`{c}`" for c in near) + ". "
    return (head + "Its columns are: " + EVENT_COLUMNS
            + ". Detail that is genuinely not among them — a hash, a vendor-specific field — is in "
              "`raw`: JSONExtractString(raw, '<key>'[, '<nested key>'…]), one argument per level, or match "
              "with raw ILIKE '%term%'.")


_PROC_ALIAS_BIND = re.compile(r"\{processes\}\s+(?:AS\s+)?([A-Za-z_]\w*)", re.I)
_EVENTS_ALIAS_BIND = re.compile(r"\{events\}\s+(?:AS\s+)?([A-Za-z_]\w*)", re.I)
_OTHER_ALIAS_BIND = (re.compile(r"\)\s+(?:AS\s+)?([A-Za-z_]\w*)", re.I),
                     re.compile(r"\b(?:FROM|JOIN)\s+(?!\{)[A-Za-z_]\w*\s+(?:AS\s+)?([A-Za-z_]\w*)", re.I))
_SQL_WORDS = {"as", "on", "where", "join", "left", "right", "inner", "outer", "select",
              "group", "order", "limit", "having", "union", "and", "or",
              "final", "prewhere", "settings", "sample", "using", "cross", "array",
              "any", "all", "global", "with", "offset", "qualify", "window", "format"}
_OUTPUT_ALIAS = re.compile(r"\bAS\s+([A-Za-z_]\w*)", re.I)
_QUALIFIED_NAME = re.compile(r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\b")


def _unwrap_parens(sql: str) -> str:
    """`(SELECT …)` → `SELECT …`, only while the first `(` closes at the last character. TORA routes a
    parenthesised statement to the lake as SQL; the SELECT gate below read it as not a SELECT."""
    while sql.startswith("(") and sql.endswith(")"):
        depth, m = 0, _masked(sql, identifiers=False)
        for i, ch in enumerate(m):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(m) - 1:
                return sql
        sql = sql[1:-1].strip()
    return sql


_TOKEN = re.compile("(?P<name>[A-Za-z0-9_$]+|`[^`]*`|\"[^\"]*\"|\u201c[^\u201d]*\u201d)|\\S")
_ENDS_TABLES = frozenset(("where", "prewhere", "group", "order", "limit", "having", "window", "qualify",
                          "union", "intersect", "except", "select", "with"))
_CALL_TOKEN = {"extract": "from", "trim": "from", "substring": "from", "position": "in",
               **dict.fromkeys(("in", "notin", "globalin", "globalnotin", "nullin", "notnullin",
                                "globalnullin", "globalnotnullin"), ",")}


def _scope_escape(sql: str) -> str:
    """Why a model statement could leave the tool's tenant scope, or "".

    The tool binds `{events}`/`{processes}` to `(SELECT * FROM view WHERE tenant_id = '<t>')`, and the
    views filter on `getSetting('tenant_id')`. A SETTINGS clause can reset that setting, so none is
    accepted: the tool sets its own on the connection. A table the statement names itself — a
    `db.table` or a table function after FROM, JOIN or a comma of the FROM list, a `db.table` as the
    right side of IN — is wrapped only by an outer `WHERE tenant_id` a constant column satisfies. A
    `)` the statement never opened closes the tool's own wrapper, and what follows it runs outside.

    `sql` is the statement as ClickHouse receives it — after this tool's rewrites, before the wrapper —
    read through the server's lexer; reading anything else let `'\\''` hide a SETTINGS clause. The
    FROM inside `EXTRACT(HOUR FROM toDateTime(time))` names no table; refusing it refused VERA's
    off-hours statements."""
    code = _masked(sql, identifiers=False)
    toks = [(m.group().lower(), m.start(), m.end(), m.group("name") is not None and not m.group().isdigit())
            for m in _TOKEN.finditer(code)]

    def tok(j: int) -> str:
        return toks[j][0] if 0 <= j < len(toks) else ""

    def is_name(j: int) -> bool:
        return 0 <= j < len(toks) and toks[j][3]

    def source(j: int, calls: bool) -> str:
        """The table named at token `j` that the binding does not cover: `db.table`, or `f(`. A
        placeholder right after a name is a call too: `{events}` is bound as a parenthesised query."""
        if is_name(j) and tok(j + 1) == "." and is_name(j + 2):
            return sql[toks[j][1]:toks[j + 2][2]]
        if calls and is_name(j) and tok(j + 1) in ("(", "{"):
            return sql[toks[j][1]:toks[j + 1][2]]
        return ""

    def in_set(j: int) -> str:
        """IN's right side at token `j` when it names a table, in parentheses or not; the first element
        of a tuple is not one."""
        n = 0
        while tok(j + n) == "(":
            n += 1
        got = source(j + n, calls=False)
        return got if got and not (n and tok(j + n + 3) == ",") else ""

    if any(name and t == "settings" for t, _, _, name in toks):
        return "it carries a SETTINGS clause"
    frames = [[None, None]]
    for k, (t, _, _, name) in enumerate(toks):
        frame = frames[-1]
        if t == "(":
            own = None
            if is_name(k - 1) and tok(k - 2) != ".":
                own = "," if tok(k - 1)[0] in "`\"\u201c" else _CALL_TOKEN.get(tok(k - 1))
            frames.append([own, None])
            continue
        if t == ")":
            if len(frames) == 1:
                return "it closes a parenthesis it never opened, which ends the tool's own wrapper early"
            frames.pop()
            continue
        if name and t in _ENDS_TABLES:
            frame[1] = None
            if t in ("select", "with"):
                frame[0] = None
            continue
        got = ""
        if t == frame[0]:
            frame[0] = None
            got = in_set(k + 1) if t == "," else ""
        elif t in ("from", "join"):
            frame[1] = "arrays" if t == "join" and tok(k - 1) == "array" else "tables"
            got = source(k + 1, calls=True) if frame[1] == "tables" else ""
        elif t == "," and frame[1] == "tables":
            got = source(k + 1, calls=True)
        elif t == "in":
            got = in_set(k + 1)
        if got:
            return f"it reads `{' '.join(got.split())}`, which is not one of the case's placeholders"
    return ""


_LIMIT_AT = re.compile(r"\bLIMIT\s+(\d+)(?:\s*,\s*(\d+))?(\s+BY\b)?", re.I)


def _outer_limit(sql: str):
    """The row count the statement's own outermost LIMIT allows, or None: none written, or only `LIMIT n BY`,
    which bounds each group and not the answer. Read with every bracket's contents blanked."""
    view, depth, flat = _masked(sql, identifiers=False), 0, []
    for c in view:
        depth -= c == ")"
        flat.append(c if depth <= 0 else " ")
        depth += c == "("
    found = [m for m in _LIMIT_AT.finditer("".join(flat)) if not m.group(3)]
    return int(found[-1].group(2) or found[-1].group(1)) if found else None


def _masked(sql: str, identifiers: bool = True) -> str:
    """`sql` as ClickHouse's own lexer reads it, same length so offsets still line up: comments and
    heredocs blanked, each string literal blanked between its quotes, a quoted identifier kept as
    written — or blanked between its quotes when `identifiers` is False.

    A search TERM is not a column reference. `cmd_line ILIKE '%c.exe%'` contains `c.exe`, and with
    `c` bound to `{processes}` the alias-qualified passes below would read `exe` as a column the
    table does not have and refuse a working query.

    The SERVER's reading, from the one lexer the hunt runner shares. A mask that toggled on every `'`
    lost its place at `'\\''`, at a backquoted `it's` and at a `‘…’` literal, and blanked the rest of
    the statement from every check that reads this one.
    """
    from _common.ch_lexer import code_view
    return code_view(sql, identifiers)


def _proc_aliases_in(sql: str) -> set:
    """Alias letters that UNAMBIGUOUSLY name `{processes}` in this statement.

    `_PROC_ALIAS_BIND` is scope-free — it scans a flat string with no notion of subquery — so a
    letter bound to `{processes}` inside a subquery also captures the same letter bound to
    `{events}`, to a CTE, or to a derived table outside it. One alias, two tables, and the
    pre-flight cannot tell which reference it is looking at. It drops the letter rather than
    guessing: an unchecked query fails at the server as it always did, while a wrong rejection
    refuses a query that would have worked. Guessing is the only option that is worse than both.
    """
    mask = _masked(sql)
    proc = {m.group(1).lower() for m in _PROC_ALIAS_BIND.finditer(mask)} - _SQL_WORDS
    other = {m.group(1).lower() for rx in _OTHER_ALIAS_BIND for m in rx.finditer(mask)}
    other |= {m.group(1).lower() for m in _EVENTS_ALIAS_BIND.finditer(mask)}
    return proc - (other - _SQL_WORDS) - _SQL_WORDS


def _proc_absent_qualified(sql: str) -> list:
    """Names the process table does not have, reached through an alias BOUND to `{processes}`.

    The bare-name check above is deliberately restricted to statements that use one table, because a
    bare name in a mixed statement could belong to either side. That reasoning is about REWRITING —
    an ALIAS names its table, so there is nothing to guess. Measured live: VERA joined the process
    table to a `{events}` subquery and asked for `p.parent_process_name`; `proc_only` was false, the
    pre-flight was skipped, and it failed at the server as code 47 instead — one round trip and one
    of the five iterations VERA has, spent on a hint that was already computable here.

    Because the alias names the table, this asks the REAL column list rather than the closed list of
    names already known to be wrong. That closed list has only ever grown by one name at a time and
    every name arrived as a production failure first. `file_hash` was the next: measured live, the
    pre-flight named the `dst_ip` beside it and let `file_hash` through to come back as code 47,
    costing the deep dive two of the five iterations it has.

    The wider test needs its subtractions, each one a statement that would otherwise be refused
    though it works: a name `_PROC_ALIASES` repairs is repaired above rather than rejected here, the
    caller's own `AS` output name is not a column reference, and an alias naming both tables is
    dropped by `_proc_aliases_in`. The bare path keeps the closed list — there the alias is missing,
    so the table is a guess, and a guess must only ever refuse what is certainly wrong.
    """
    aliases = _proc_aliases_in(sql)
    if not aliases:
        return []
    mask = _masked(sql)
    outputs = {m.group(1) for m in _OUTPUT_ALIAS.finditer(mask)}
    out: list = []
    for m in _QUALIFIED_NAME.finditer(mask):
        name = m.group(2)
        if (m.group(1).lower() in aliases and name not in _PROC_COLUMNS
                and name not in outputs and name not in out):
            out.append(name)
    return out


def _rewrite_proc_qualified(sql: str) -> tuple:
    """Mixed statements: map `p.time` → `p.first_seen` where `p` names `{processes}`.

    The bare rewrite is off in a mixed statement because a bare name could belong to either table.
    An alias-qualified name could not — the same argument that lets the absence check run here. It
    ran without this, so one statement's `c.severity_id` was REFUSED in a mixed query and silently
    REPAIRED in a single-table one: one distinction, two answers, and `severity_id` was the most
    frequent planner-query failure there is.
    """
    aliases = _proc_aliases_in(sql)
    if not aliases:
        return sql, []
    mask, changed, out, at = _masked(sql), [], [], 0
    for m in _QUALIFIED_NAME.finditer(mask):
        alias, name = m.group(1), m.group(2)
        target = _PROC_ALIASES.get(name)
        if alias.lower() not in aliases or target is None:
            continue
        if name not in changed:
            changed.append(name)
        out.append(sql[at:m.start()])
        out.append(f"{alias}.{target}")
        at = m.end()
    out.append(sql[at:])
    return "".join(out), changed


def _rewrite_words(sql: str, pick) -> tuple[str, list]:
    """Walk identifiers outside string literals; `pick(word)` returns a replacement or None.

    The one walk every bare-name rewrite goes through, because a second copy of its rules drifts: skip
    what the server reads as a literal, a heredoc or a comment (`_masked`), skip a name right after
    `AS` (the caller's own alias), and replace EVERY occurrence identically so a `GROUP BY`/`ORDER BY`
    still matches the projection. A qualified `p.parent_pid` tokenises as `p` `.` `parent_pid`, so the
    table alias is preserved."""
    import re as _re
    changed: list = []
    code, word_at = _masked(sql), _re.compile(r"[A-Za-z_][A-Za-z0-9_]*").match
    out, i = [], 0
    while i < len(sql):
        m = word_at(code, i)
        if not m:
            out.append(sql[i])
            i += 1
            continue
        word = m.group(0)
        prev = "".join(out)[-40:].rstrip().lower()
        rep = None if prev.endswith(" as") else pick(word)
        if rep is not None:
            out.append(rep)
            if word not in changed:
                changed.append(word)
        else:
            out.append(word)
        i += len(word)
    return "".join(out), changed


_LAMBDA_HEAD = re.compile(r"([A-Za-z_]\w*|\([\w\s,]*\))\s*->")


def _bound_names(sql: str) -> set:
    """Names the statement binds itself: an `AS` output name (a CTE's or a subquery's column among
    them) and a lambda's parameters. Scope-free, like every reading of this flat string."""
    mask = _masked(sql)
    return ({m.group(1) for m in _OUTPUT_ALIAS.finditer(mask)}
            | {w for m in _LAMBDA_HEAD.finditer(mask) for w in re.findall(r"[A-Za-z_]\w*", m.group(1))})


def _rewrite_proc_columns(sql: str) -> tuple[str, list]:
    """`{processes}`-only statements: map the names a model reaches for (`_PROC_ALIASES`) onto the
    real columns.

    Safe precisely because the statement uses ONE table: in a mixed statement a bare name could
    belong to either side and guessing would corrupt one silently — that reasoning does not apply
    when `{events}` is absent.

    Only a FREE reference is a column. A name the statement binds (`_bound_names`) is its own:
    `WITH x AS (SELECT first_seen AS time FROM {processes}) SELECT time FROM x` reads x's `time`,
    and renamed to `first_seen` it names a column x does not have. Bound anywhere, the name is left
    alone everywhere — a statement that uses one name both ways goes to ClickHouse as written."""
    bound = _bound_names(sql)
    return _rewrite_words(sql, lambda w: None if w in bound else _PROC_ALIASES.get(w))


_AGGS = ("count(", "sum(", "avg(", "min(", "max(", "any(", "anylast(", "uniq(", "uniqexact(",
         "grouparray(", "groupuniqarray(", "argmin(", "argmax(", "quantile(", "median(", "topk(",
         "stddev", "varpop(", "varsamp(", "countif(", "sumif(", "avgif(")


ROW_SPAN = ("first_seen", "last_seen")
_TOP_WORDS = re.compile(r"\b(select|from|join|union|intersect|except|with|group\s+by)\b", re.I)
_AGG_CALL = re.compile(r"(?<![\w.])(?:" + "|".join(re.escape(a.rstrip("(")) + (r"\w*" if not a.endswith("(") else "")
                                                   for a in _AGGS) + r")\s*\(", re.I)


def _dated_aggregate(sql: str) -> tuple[str, list]:
    """`sql` with `minOrNull(time) AS first_seen, maxOrNull(time) AS last_seen` at the end of its select list when
    it is one SELECT aggregating `{events}` alone — no WITH, UNION or JOIN at its top, no DISTINCT — and names
    neither column; otherwise unchanged."""
    mask = _masked(sql, identifiers=False)
    depth, at = 0, []
    for i, ch in enumerate(mask):
        at.append(depth)
        depth += 1 if ch == "(" else -1 if ch == ")" else 0
    top = [(m.start(), " ".join(m.group(1).lower().split())) for m in _TOP_WORDS.finditer(mask) if not at[m.start()]]
    words = [w for _, w in top]
    if (not words or words[0] != "select" or words.count("select") != 1 or words.count("from") != 1
            or {"join", "union", "intersect", "except", "with"} & set(words)):
        return sql, []
    start = top[0][0] + len("select")
    frm = next(p for p, w in top if w == "from")
    head = mask[start:frm]
    if (not re.match(r"\s*\{events\}(?![\w{])", mask[frm + len("from"):])
            or re.match(r"\s*distinct\b", head, re.I) or re.search(r"\b(first_seen|last_seen)\b", head, re.I)
            or not ("group by" in words or _AGG_CALL.search(head))):
        return sql, []
    return (sql[:frm].rstrip() + ", minOrNull(time) AS first_seen, maxOrNull(time) AS last_seen " + sql[frm:],
            list(ROW_SPAN))


_CIDR_LIT = r"'(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)/\d{1,3}'"
_CIDR_ONLY = re.compile(_CIDR_LIT)
_ANY_LIT = r"'(?:[^'\\]|\\.|'')*'"
_IP_COL = r"\b((?:[A-Za-z_]\w*\.)?(?:[A-Za-z_]\w*_)?ip)\b"
_CIDR_CMP = re.compile(_IP_COL + r"\s*(==|=|!=|<>)\s*(" + _CIDR_LIT + ")", re.I)
_IP_IN_LIST = re.compile(_IP_COL + r"\s+(NOT\s+)?IN\s*\(\s*(" + _ANY_LIT + r"(?:\s*,\s*" + _ANY_LIT
                         + r")*)\s*\)", re.I)


def _range_test(col: str, lits: list, negate: bool) -> str:
    """The membership test a network comparison means, guarded the way the platform's own hunts are:
    `isIPAddressInRange` cannot read a value that is not an address, so rows with none stay out.

    The family comes from EVERY literal, single addresses included: a list holding `'2001:db8::1'`
    beside `'10.0.0.0/8'` guarded by `isIPv4String` alone would carry a v6 term no row can meet."""
    v6 = {":" in lit for lit in lits}
    guard = (f"isIPv6String({col})" if v6 == {True} else f"isIPv4String({col})" if v6 == {False}
             else f"(isIPv4String({col}) OR isIPv6String({col}))")
    terms = [f"isIPAddressInRange({col}, {lit})" if _CIDR_ONLY.fullmatch(lit) else f"{col} = {lit}"
             for lit in lits]
    test = terms[0] if len(terms) == 1 else "(" + " OR ".join(terms) + ")"
    return f"({guard} AND {'NOT ' if negate else ''}{test})"


def _cidr_as_value(sql: str) -> list:
    """`[(as written, the range test it means)]` for each network compared to an address column as
    text, EXCLUSIONS FIRST: `!=`/NOT IN matches every row, internal hosts included, and reads as a
    result, where `=`/IN matches nothing and at least looks wrong. `sql` carries no comments — a
    comparison inside one never runs, and refusing it refuses a statement ClickHouse would answer."""
    mask, found = _masked(sql), []
    for m in _CIDR_CMP.finditer(sql):
        if mask[m.start(1):m.end(1)] == m.group(1):
            neg = m.group(2) in ("!=", "<>")
            found.append((not neg, m.start(), m.group(0), _range_test(m.group(1), [m.group(3)], neg)))
    for m in _IP_IN_LIST.finditer(sql):
        lits = re.findall(_ANY_LIT, m.group(3))
        if mask[m.start(1):m.end(1)] == m.group(1) and any(_CIDR_ONLY.fullmatch(x) for x in lits):
            neg = bool(m.group(2))
            found.append((not neg, m.start(), m.group(0), _range_test(m.group(1), lits, neg)))
    return [(" ".join(written.split()), fix) for _, _, written, fix in sorted(found)]


_HINT_KEPT = 400
_CIDR_WHY = (". An address column holds one address, never a network: compared as text a CIDR matches "
             "every row, internal hosts included (!=, NOT IN), or nothing (=, IN).")


def _cidr_result(found: list) -> dict:
    lead, fixes = f"Replace {'it' if len(found) == 1 else 'them, in that order,'} with ", []

    def more(n: int) -> str:
        return f"; {n} more after these" if n else ""

    for i, (_, fix) in enumerate(found):
        if len(lead + "; ".join(fixes + [f"`{fix}`"]) + more(len(found) - i - 1)) > _HINT_KEPT:
            break
        fixes.append(f"`{fix}`")
    if fixes:
        hint = lead + "; ".join(fixes) + more(len(found) - len(fixes)) + _CIDR_WHY
    else:
        hint = ("Too long to hand back whole: inside `isIPv4String(<column>) AND …` (isIPv6String "
                "for v6), test each network with `isIPAddressInRange(<column>, '<network>')`, OR "
                "them, and put NOT before the group for != / NOT IN" + _CIDR_WHY)
    return {"error": "a network compared to an address column as text: "
                     + "; ".join(f"`{w}`" for w, _ in found),
            "error_kind": "cidr_as_value",
            "hint": hint}


_FILTER_START = re.compile(r"\b(?:PREWHERE|WHERE|HAVING)\b", re.I)
_FILTER_END = re.compile(r"(?:PREWHERE|WHERE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT|WINDOW|QUALIFY|"
                         r"SETTINGS|FORMAT|UNION|INTERSECT|EXCEPT)\b", re.I)


def _filter_of(sql: str) -> str:
    """The statement's own FILTER — every WHERE/PREWHERE/HAVING body, joined — for the row profile.

    Never the SELECT list: a projected column is not a value anybody asked for, and handing over the
    whole statement let every column it selected pass for the predicate, the DNS resolver every row
    shares among them. Never the platform's tenant scope, which is wrapped around this statement
    after it is read. `sql` carries no comments."""
    mask, bodies = _masked(sql), []
    for m in _FILTER_START.finditer(mask):
        depth, end = 0, len(mask)
        for i in range(m.end(), len(mask)):
            ch = mask[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if not depth:
                    end = i
                    break
                depth -= 1
            elif (not depth and not (mask[i - 1].isalnum() or mask[i - 1] == "_")
                  and _FILTER_END.match(mask, i)):
                end = i
                break
        bodies.append(sql[m.end():end].strip())
    return " AND ".join(b for b in bodies if b)


_NB_SQL_BAN = re.compile(r"(;|--|/\*|\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b"
                         r"|\bdrop\b|\balter\b|\battach\b|\bsystem\b|\bformat\b)", re.I)


_NB_TTL_S = int(os.getenv("NEIGHBOURHOOD_TTL_S", "900"))


def _ch_neighbourhood(client, predicate: str, table: str, columns, rows, limit: int,
                      tenant_id: str = "") -> dict:
    """What ELSE fired on this entity in this window — the lake half of the coverage question.

    A task queries what the playbook told it to look for, so its answer can only confirm or fail to
    confirm THAT hypothesis; the row profile describes the hypothesis's own rows and cannot reach
    outside it. This groups the ENTITY's whole activity over the same window instead.

    WHAT IS CLAIMED, and what deliberately is not. The caller's SELECT is
    arbitrary: a `SELECT count()` or a `SELECT hostname, cmd_line` carries no `rule_id`, and there is
    then no honest way to say what it covered. So coverage is claimed ONLY when `rule_id` is in the
    projection, and `coverage_known` says which case this is. A block asserting six missed detections
    that the query in fact matched would be worse than no block — a fabricated gap sends an analyst
    to look for an incident that is not there.
    """
    pred = str(predicate or "").strip()
    if not pred:
        return {}
    from _common.ch_lexer import spans
    if (any(k in ("comment", "heredoc") or e > len(pred) for k, _, e in spans(pred + " "))
            or _NB_SQL_BAN.search(_masked(pred))):
        raise ValueError("neighbourhood predicate rejected — it must be a plain entity comparison")
    ck = cache.cache_key("ch-nb", tenant_id, pred)
    cached = cache.get_json(ck)
    if cached is None:
        q = (f"SELECT rule_id, count() AS row_count, min(time) AS first_seen, "
             f"max(time) AS last_seen, any(hostname) AS hostname, any(user_name) AS user_name, "
             f"any(src_ip) AS src_ip, any(dst_ip) AS dst_ip "
             f"FROM (SELECT * FROM {table} WHERE ({pred})) "
             f"GROUP BY rule_id ORDER BY row_count DESC LIMIT 25")
        res = client.query(q)
        cols = list(res.column_names)
        recs = [{k: (v if isinstance(v, (int, float, type(None))) else str(v))
                 for k, v in zip(cols, r)} for r in res.result_rows]
        q_cls = (f"SELECT class_uid, count() AS row_count "
                 f"FROM (SELECT * FROM {table} WHERE ({pred})) "
                 f"GROUP BY class_uid ORDER BY row_count DESC LIMIT 16")
        res_cls = client.query(q_cls)
        cols_cls = list(res_cls.column_names)
        cls_recs = [{k: (v if isinstance(v, (int, float, type(None))) else str(v))
                     for k, v in zip(cols_cls, r)} for r in res_cls.result_rows]
        cache.set_json(ck, {"rules": recs, "classes": cls_recs}, _NB_TTL_S)
    elif isinstance(cached, dict):
        recs = cached.get("rules") or []
        cls_recs = cached.get("classes") or []
    else:
        recs, cls_recs = cached, []

    col_names = [str(c) for c in (columns or [])]
    known = "rule_id" in col_names
    covered: set = set()
    if known:
        i = col_names.index("rule_id")
        covered = {str(r[i]) for r in (rows or []) if len(r) > i and r[i] is not None}
    known_cls = "class_uid" in col_names
    covered_cls: set = set()
    if known_cls:
        ic = col_names.index("class_uid")
        covered_cls = {str(r[ic]) for r in (rows or []) if len(r) > ic and r[ic] is not None}
    groups = []
    for r in recs:
        val = str(r.get("rule_id"))
        groups.append({"value": val, "count": r.get("row_count") or 0,
                       "covered": (val in covered) if known else True,
                       "first": str(r.get("first_seen") or ""),
                       "last": str(r.get("last_seen") or ""),
                       "samples": [{k: r.get(k) for k in
                                    ("hostname", "user_name", "src_ip", "dst_ip") if r.get(k)}]})
    by_class = [
        {"value": str(r.get("class_uid")), "count": r.get("row_count") or 0,
         "covered": (str(r.get("class_uid")) in covered_cls) if known_cls else True}
        for r in cls_recs if r.get("class_uid") is not None
    ]
    missed = [g for g in groups if not g["covered"]]
    return {"entity_query": pred, "window": "the predicate's own window",
            "rows_in_window": sum(g["count"] for g in groups),
            "coverage_known": known,
            "coverage_exact": known and len(rows or []) < int(limit),
            "by_rule": groups, "by_class": by_class,
            "missed_rule_count": len(missed),
            "missed_rows": sum(g["count"] for g in missed)}


REFUSED_BEFORE_RUN = ("sql_kind", "unknown_placeholder", "cidr_as_value", "proc_column_absent",
                      "scope_escape", "function_not_allowed", "explain_refused", "not_a_log_field")
_NOT_CALLS = frozenset(("select", "from", "where", "prewhere", "having", "and", "or", "not", "in", "as",
                        "on", "join", "using", "by", "limit", "offset", "over", "when", "then", "else",
                        "case", "exists", "all", "union", "with", "between", "is", "distinct", "values",
                        "interval", "filter", "array", "global"))
_FN_CALL = re.compile(r"(::\s*|\bAS\s+)?(?:`([^`]*)`|\"([^\"]*)\"|\b([A-Za-z_]\w*))\s*\(", re.I)


def _calls_off_list(sql: str, allowed) -> list:
    """The functions `sql` calls that `allowed` does not hold, as written, once each. Read as the server
    lexes it: a name inside a value is no call, a quoted name before `(` is one, and a type after AS or
    `::` (`CAST(x AS Nullable(String))`) is none."""
    have = {f.lower() for f in allowed}
    off: list = []
    for m in _FN_CALL.finditer(_masked(sql)):
        name = next(g for g in m.groups()[1:] if g is not None)
        if m.group(1) or not name or name.lower() in _NOT_CALLS or name.lower() in have or name in off:
            continue
        off.append(name)
    return off


@tool("query_clickhouse")
def query_clickhouse(sql: str, tenant_id: str, limit: int = 200,
                     scope: str = "all", neighbourhood: str = "",
                     explain: bool = False, before: str = "", after: str = "",
                     measurement: bool = False) -> dict[str, Any]:
    """Run a read-only ClickHouse query scoped to one tenant.

    Args:
        sql: SELECT/WITH statement. Writes are rejected.
             Use the placeholder `{events}` instead of a literal table
             name; it expands to the lake (default) or the recent-events
             table based on `scope`. Plain hard-coded `FROM soc.events_all` is
             also accepted. `{processes}` expands to the process-ancestry
             table (pid/ppid as real columns) for parent/child and session
             questions the events view cannot answer. `{identities}` holds
             each person (`user_key`) with every spelling and uid of their
             account; `{assets}` each machine (`device_key`) with its FQDNs. `{sightings}` where a strong
             value was seen, by machine and day; `{coverage}` what a machine sent, by kind and day.
        tenant_id: Mandatory filter. Must match ^[a-z0-9_-]{1,32}$.
        limit: Hard row cap applied even if the query lacks LIMIT.
        scope: "all" (default, the lake: hot+archive UNION) or "hot" (the
               recent-events table: what arrived in the last 7 days, written
               within seconds; `hot_covers` says whether a window is inside it).
        neighbourhood: optional SQL predicate naming only the ENTITY and the window, with none of
               the hypothesis — e.g. `(hostname = 'web-01' OR src_ip = '10.0.50.7') AND time
               BETWEEN '<start>' AND '<end>'`. The query above tests one hypothesis, so its answer
               can only confirm or fail to confirm that one; this groups the entity's whole activity
               over the same window so the events nobody asked about are visible beside it. Set by
               platform code, not by a model.
        explain: check the statement before it runs — every function it calls must be one of
               `case_literals.LAKE_FUNCTIONS`, and ClickHouse must EXPLAIN it as it would run it,
               under this tenant's account and view. A statement either refuses is not run
               (`REFUSED_BEFORE_RUN`). Set by platform code for a model's own statement.
        before: `YYYY-MM-DD HH:MM:SS` — `{events}` holds only rows timed strictly before it, and
               `{processes}` only processes first seen before it, whatever the statement asks: a
               question about an entity's history before an alert, which the alert's own events
               must not answer. Set by platform code, never by a model.
        after: `YYYY-MM-DD HH:MM:SS` — `{events}` holds only rows timed at or after it: with `before`, the
               incident window code holds a statement to when the statement names no time of its own.
               Set by platform code, never by a model.
        measurement: the statement is a measurement tool's own and may scope itself to one injected run
               (`run_marker`); any other statement that names a run's marks is refused. Set by the
               tool's code, never for a statement an agent asks.
    """
    from agents import mcp_client
    if mcp_client.transport("soc-data") != "inproc":
        return mcp_client.call("soc-data", "query_clickhouse",
                               {"sql": sql, "tenant_id": tenant_id, "limit": limit,
                                "scope": scope, "neighbourhood": neighbourhood, "explain": explain,
                                "before": before, "after": after, "measurement": measurement})
    sql = _unwrap_parens(str(sql or "").strip().rstrip(";").rstrip())
    if not _SELECT_RE.match(sql):
        return {"error": "only SELECT/WITH allowed",
                "error_kind": "sql_kind"}
    if not isinstance(tenant_id, str) or not _TENANT_RE.fullmatch(tenant_id):
        return {"error": f"tenant_id rejected — must match {_TENANT_RE.pattern}",
                "error_kind": "tenant_sanitize"}
    unknown = sorted(set(re.findall(r"\{([A-Za-z_]\w*)\}", _masked(sql))) - set(TABLE_PLACEHOLDERS))
    if unknown:
        valid = " and ".join("{" + t + "}" for t in TABLE_PLACEHOLDERS)
        return {"error": f"unknown table placeholder(s) {', '.join('{' + u + '}' for u in unknown)} — "
                         f"the lake has only {valid}",
                "error_kind": "unknown_placeholder",
                "unknown_fields": ["{" + u + "}" for u in unknown],
                "hint": f"select FROM {valid}; filter by their columns — there is no other table"}
    from _common.run_marker import named_in
    if not measurement and named_in(sql):
        return {"error": "refused before it ran: the statement reads a field no log source writes",
                "error_kind": "not_a_log_field",
                "hint": "take out every name that is neither a column of the table nor a key the log source "
                        "itself writes in `raw`, and ask what the event records"}
    from _common.ch_lexer import strip_sql_comments
    asked = _filter_of(strip_sql_comments(sql))

    sql = sql.rstrip().rstrip(";").rstrip()

    notices: list = []

    def _apply(fn, phrasing, *args) -> None:
        nonlocal sql
        sql, items = fn(sql, *args)
        if items:
            notices.append(phrasing(items) if callable(phrasing)
                           else phrasing.format(items=", ".join(items)))

    def _declared(result: dict) -> dict:
        """`result` with every rewrite made so far. Each return after the first `_apply` goes through
        here: a caller told only that the statement failed or was refused would take the statement
        that was judged for the one it wrote."""
        if notices:
            result["notice"] = " · ".join(notices)
        return result

    from _common.lake_sql_passes import escape_backslashes, normalise_ts_literals, rewrite_hastoken
    _apply(escape_backslashes,
           "doubled {items} — a lone backslash inside a string literal is the value's own (a "
           "DOMAIN\\account, a path); left single, ClickHouse reads it as an escape and either "
           "refuses the statement (code 62) or searches for a control byte")
    cidr = _cidr_as_value(strip_sql_comments(sql))
    if cidr:
        return _declared(_cidr_result(cidr))
    wants_proc = "{processes}" in sql
    proc_only = wants_proc and "{events}" not in sql
    if proc_only:
        _apply(_rewrite_proc_columns,
               lambda it: ("mapped " + ", ".join(it) + " onto the real {processes} columns ("
                           + ", ".join(f"{k}→{v}" for k, v in _PROC_ALIASES.items() if k in it)
                           + ") — that table has no `time` and no `parent_pid`"))
        absent = _proc_absent_names(sql)
        if absent:
            return _declared(_proc_absent_result(absent))
    elif wants_proc:
        _apply(_rewrite_proc_qualified,
               lambda it: ("mapped " + ", ".join(f"{k}→{_PROC_ALIASES[k]}" for k in it)
                           + " on the {processes} side of this join — that table has no `time`, no "
                             "`parent_pid` and no `severity_id`"))
    if wants_proc:
        absent = _proc_absent_qualified(sql)
        if absent:
            return _declared(_proc_absent_result(absent))
    _apply(rewrite_hastoken,
           "rewrote {items} as membership in the column's space split — `hasToken` refuses a value "
           "holding a separator (code 36), which is every address and domain")
    _apply(normalise_ts_literals,
           "normalised {items} to ClickHouse datetime literals (UTC, space separator, no offset) — "
           "ISO-8601 is rejected as code 53", proc_only)

    escape = _scope_escape(sql)
    if escape:
        return _declared({
            "error": f"refused before it ran: {escape}. The tool scopes every statement to this "
                     f"case's tenant, and this one could step outside that scope",
            "error_kind": "scope_escape",
            "hint": "read only {events}, {processes}, {identities}, {assets}, {sightings} or {coverage} (or a "
                    "subquery/CTE over them), with no "
                    "SETTINGS clause"})
    if explain:
        from agents.case_literals import LAKE_FUNCTIONS
        off = _calls_off_list(sql, LAKE_FUNCTIONS)
        if off:
            return _declared({
                "error": f"refused before it ran: {', '.join(f + '()' for f in off)} — not a function "
                         f"an agent may call on the lake",
                "error_kind": "function_not_allowed",
                "hint": "call only these: " + ", ".join(sorted(LAKE_FUNCTIONS, key=str.lower))})
    _apply(_dated_aggregate, "added {items} to each row — when the events it counts began and ended, so it can "
                             "be told from the events that raised the alert")

    views = {t: cols for t, cols in (("{identities}", IDENTITY_COLUMNS), ("{assets}", ASSET_COLUMNS),
                                     ("{sightings}", SIGHTING_COLUMNS), ("{coverage}", COVERAGE_COLUMNS))
             if t in sql}
    reads_lake = wants_proc or "{events}" in sql or not views
    target = _HOT_TABLE if scope == "hot" else _DEFAULT_VIEW
    for name, bound_at in (("before", before), ("after", after)):
        if bound_at and not _BEFORE_RE.fullmatch(str(bound_at)):
            return _declared({"error": f"refused before it ran: `{name}` {bound_at!r} is not YYYY-MM-DD HH:MM:SS",
                              "error_kind": "bad_before"})
    scoped = (f"(SELECT * FROM {target} WHERE tenant_id = '{tenant_id}'"
              + (f" AND time >= '{after}'" if after else "") + (f" AND time < '{before}'" if before else "") + ")")
    proc_scoped = (f"(SELECT * FROM {_PROC_VIEW} WHERE tenant_id = '{tenant_id}'"
                   + (f" AND first_seen < '{before}'" if before else "") + ")")
    bound = {"{events}": scoped, "{processes}": proc_scoped,
             **{"{" + t + "}": f"(SELECT * FROM {view} WHERE tenant_id = '{tenant_id}')"
                for t, view in (("identities", _IDENTITY_VIEW), ("assets", _ASSET_VIEW),
                                ("sightings", _SIGHTING_VIEW), ("coverage", _COVERAGE_VIEW))}}
    places = list(re.finditer(r"\{(?:" + "|".join(TABLE_PLACEHOLDERS) + r")\}", _masked(sql, identifiers=False)))
    inlined = bool(places)
    if (before or after) and not inlined:
        return _declared({"error": "refused before it ran: `before`/`after` bound {events} and {processes}, and "
                                   "this statement names its table itself", "error_kind": "bad_before"})
    for m in reversed(places):
        sql = sql[:m.start()] + bound[m.group()] + sql[m.end():]

    cap = int(limit)
    own_limit = _outer_limit(sql)
    wrapped = (f"SELECT * FROM ({sql}) LIMIT {cap + 1}" if inlined else
               f"SELECT * FROM ({sql}) WHERE tenant_id = '{tenant_id}' LIMIT {cap + 1}")

    def _failed(e: Exception) -> dict:
        """What a failure of `wrapped` — its EXPLAIN or its run — tells the caller."""
        err = {"error": str(e)}
        if not _SERVER_CODE.search(str(e)):
            err["error_kind"] = "clickhouse_unavailable"
        if _UNKNOWN_ID_NAME.search(str(e)):
            known = ((_PROC_COLUMNS if proc_only else
                      EVENT_COLUMN_NAMES if not wants_proc else
                      tuple(_PROC_COLUMNS) + tuple(EVENT_COLUMN_NAMES)) if reads_lake else ()) + tuple(
                c for cols in views.values() for c in cols)
            missing = _unknown_identifier(str(e), known)
            err["hint"] = (_proc_hint(missing) if wants_proc else _events_hint(missing) if reads_lake else
                           " ".join(f"`{t}` columns: {', '.join(c for c in cols if c != 'tenant_id')}."
                                    for t, cols in views.items())
                           + (f" None is `{'`, `'.join(missing)}`." if missing else ""))
            if missing:
                err["unknown_fields"] = missing
        if "hint" not in err and re.search(r"\bcode:\s*215\b", str(e), re.I):
            err["hint"] = ("every selected column must be inside an aggregate (count(), any(), min(), "
                           "max(), groupArray()) or named in GROUP BY — this statement selects one that "
                           "is neither")
        if "hint" not in err and re.search(r"\bcode:\s*43\b", str(e), re.I):
            err["hint"] = ("a string column may be NULL, and an array or has() over it must read "
                           "ifNull(col, '') — wrap the column, not the array")
        return _declared(err)

    if explain:
        try:
            _client(tenant_id).query(f"EXPLAIN {wrapped}")
        except Exception as e:
            err = _failed(e)
            code = _SERVER_CODE.search(str(e))
            refused = bool(code) and not is_backpressure(e)
            if refused:
                err["error_kind"] = "explain_refused"
            log.warning("[ch] EXPLAIN %s — not run: %s",
                        f"refused, code {code.group(1)}" if refused else "did not judge it",
                        " ".join(str(e).split()))
            return err
    try:
        try:
            rows = _client(tenant_id).query(wrapped)
        except Exception as e:                                         # noqa: BLE001
            if not _PREWHERE_SHARED_EXPR.search(str(e)):
                raise
            log.warning("[ch] Code 10 from the Parquet reader's PREWHERE — once more without it: %s",
                        " ".join(str(e).split()))
            rows = _client(tenant_id).query(wrapped, settings={"optimize_move_to_prewhere": 0})
        got = rows.result_rows[:cap]
        out = {"rows": got, "columns": rows.column_names}
        if len(rows.result_rows) > cap:
            out["truncated"] = True
            out["total_at_least"] = cap + 1
        elif own_limit is not None and 1 < own_limit == len(got):
            out["truncated"] = True
            out["total_at_least"] = own_limit
            notices.append(f"the statement's own LIMIT {own_limit} was reached, so {own_limit} is the least it "
                           f"matched, not the count")
        out["profile"] = row_profile.profile(got, rows.column_names, query=asked)
        if neighbourhood:
            try:
                nb = _ch_neighbourhood(_client(tenant_id), neighbourhood, scoped,
                                       rows.column_names, got, limit,
                                       tenant_id=tenant_id)
                if nb:
                    out["neighbourhood"] = nb
            except Exception as e:                                # noqa: BLE001
                log.info("[ch] neighbourhood unavailable (%r) — the narrow answer still stands", e)
                out["neighbourhood_error"] = str(e)
        return _declared(out)
    except Exception as e:
        log.exception("[ch] query failed")
        return _failed(e)
