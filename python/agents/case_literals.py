"""What a query statement asks of each column, and which host, address or account the case never held.

The one reading of a statement for every agent that judges one: TORA hands a statement back by it,
VERA refuses one by it, and the entity table holds a plan's statement to it, so no two of them can
disagree on what a statement asks. Standard library only: an agent imports it without importing the
other agent's service.

A statement is read as the lake's SQL, the one store an agent queries; any other statement is
refused as unreadable, never translated. `constraints` is that reading: every value the statement
constrains a column by, with its form (a whole value, a pattern, a `{E#}` placeholder, a brace word
or a bracketed id no code fills, a bare `E1`), its polarity (asked for, or set aside by `NOT`, `!=`,
`NOT IN`, `NOT LIKE`), and a
pattern's fixed text. Polarity is what the predicate CHOOSES: `position(hostname, 'v') != 0` asks
for `v`, `= 0` sets it aside. Only the clauses that choose rows are read; a select list labels the
rows they chose (`if(user_name = 'SYSTEM', 'sys', 'usr') AS k`) and asks nothing.

A subject — what TORA and VERA judge a statement by — is a whole value asked for on a column that
names an actor (`ENTITY_COLUMNS`), and an address asked for anywhere. What a statement sets aside, a
range bound, a block of more than one address and a pattern name no actor: a planner excluding the
resolver is not asking about it. A subject is held when the case carries it as written, an address in
any notation of it, or the same identity the way the platform keys it — a host by its first DNS
label, an account by its name without the domain — in a field that names a host or an account. The
keyed form is shorter than the value, so it is looked for only where the case names an entity: `c2`
in a rule's prose does not make `c2.evil.io` the case's.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from typing import NamedTuple

from _common import lake_schema, lake_sql_passes

ENTITY_COLUMNS = {"hostname": "host", "fqdn": "host", "src_ip": "ip", "dst_ip": "ip",
                  "user_name": "account", "src_hostname": "host", "dst_hostname": "host",
                  "actor_user": "account", "target_user": "account", "user_key": "account"}
_ENTITY_COLUMNS = ENTITY_COLUMNS
NOT_A_VALUE = frozenset({"unknown", "none", "null", "n/a", "na", "-", "--", "?", "nil",
                         "not_available", "notavailable", "default", "<none>", "(none)", "<na>", "0.0.0.0",
                         "::"})
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SQL_SHAPE = re.compile(r"^\s*\(?\s*(?:WITH|SELECT)\b", re.I)
NOT_LAKE = ("not a lake statement: the lake's SQL is the one grammar read — the search index is retired, and a "
            "Lucene query is never read nor translated")
_LAKE_TABLES = ("{events}", "{processes}", "{identities}", "{assets}", "{sightings}", "{coverage}")

WHOLE, PATTERN, PLACEHOLDER, UNKNOWN, BARE_ID = (
    "whole", "pattern", "placeholder", "unknown-placeholder", "bare-id")
SELECT, EXCLUDE = "select", "exclude"
PLACEHOLDER_ID = re.compile(r"\{\s*[Ee](\d+)\s*\}")
_UNFILLED = re.compile(r"\{[^{}\s'\"]*\}|\[\s*[Ee]\d+\s*\]|<\s*[Ee]\d+\s*>")
_BARE_ID = re.compile(r"[Ee]\d+")


class Unreadable(ValueError):
    """A statement the reader will not read: nested deeper than any planner writes."""


class Constraint(NamedTuple):
    """One value a statement constrains a column by.

    `column` is lower-case, without a `.keyword` suffix or a table prefix; "" for free text or an
    argument whose column is not one; a field pattern (`*`, `host*`) as written. `value` is the value
    as the store reads it, a pattern as written. `form` is WHOLE, PATTERN, PLACEHOLDER, UNKNOWN or
    BARE_ID, and `how` a pattern's kind — `wildcard`, `regex`, `fuzzy`, `range`, `cidr`, `like`,
    `search`, or `function` (a function of the column, or of the value, compared; or a string given
    to a function of the column) — `token` for a whole value compared with one token of the column
    (`hasToken`), "" otherwise.
    `polarity` is SELECT or EXCLUDE. `runs` is a pattern's fixed text in order (a range's bounds, a
    block as written, a compared value), and `start`/`end` whether its first run opens and its last
    closes every value it matches. `literal` is whether the store reads the value as text — quoted, or
    a term — rather than as syntax: an unquoted `{E1}` is a query parameter to the lake, a bare `E1`
    a column."""
    column: str
    value: str
    form: str
    how: str
    polarity: str
    runs: tuple
    start: bool
    end: bool
    literal: bool


def _put(out: list, column: str, value: str, form: str, neg: bool, how: str = "", runs=(),
         start: bool = True, end: bool = True, literal: bool = True) -> None:
    out.append(Constraint(column, value, form, how, EXCLUDE if neg else SELECT, tuple(runs),
                          start, end, literal))


def covered(column: str, names) -> list:
    """The columns of `names` a constraint's column asks: itself, or each one a field pattern (`*`,
    `host*`) matches."""
    c = (column or "").lower()
    if "*" in c or "?" in c:
        return [n for n in names if fnmatch.fnmatchcase(n, c)]
    return [c] if c in names else []


def _kind(column: str):
    """The identity a column names: None for one that names none, "" for a field pattern that
    reaches columns of more than one."""
    kinds = {ENTITY_COLUMNS[c] for c in covered(column, ENTITY_COLUMNS)}
    return None if not kinds else kinds.pop() if len(kinds) == 1 else ""


def _network(value: str):
    """A CIDR-written value: None when it is not one, else the one address it names (`10.9.9.9/32`)
    or "" for a block — a range of addresses, not one of them."""
    if "/" not in value:
        return None
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    return str(net.network_address) if net.num_addresses == 1 else ""


def is_block(value: str) -> bool:
    """A CIDR block of more than one address — a range a statement bounds, never an actor."""
    return _network(value) == ""


def one_address(value: str) -> str:
    """The address a single-address CIDR (`/32`, `/128`) names, or ""."""
    return _network(value) or ""


_PREFIX = re.compile(r"/(\d{1,3})(?![\w./-])")
_HEX_RUN = re.compile(r"[0-9A-Fa-f:.]+")


def _word_char(c: str) -> bool:
    return c.isalnum() or c == "_"


def addresses(text: str) -> list:
    """Each address written in `text` — a dotted quad or an IPv6 address — once, however many
    notations spell it: in a URL (`http://10.9.9.9/a.ps1`) as anywhere, and one that opens a block of
    more than one address not at all. An IPv6 run holds a decimal digit: an all-letter one (`::Add`,
    `dead::beef`) is a word far more often than an address. It is a whole token: `std::cout` is not
    `d::c`, and a static member — `[IntPtr]::Add` — is not `::add`."""
    found: dict = {}
    for m in _IPV4.finditer(text):
        prefix = _PREFIX.match(text, m.end())
        if canonical_address(m.group(0)) and (not prefix or int(prefix.group(1)) >= 32):
            found.setdefault(canonical_address(m.group(0)), m.group(0))
    for m in _HEX_RUN.finditer(text):
        start, end, run = m.start(), m.end(), m.group(0)
        if start and (_word_char(text[start - 1]) or text[start - 1] == "]"):
            continue
        if end < len(text) and _word_char(text[end]):
            cut = run.rfind(".")
            if cut < 0:
                continue
            run, end = run[:cut], start + cut
        run = run.rstrip(".:")
        prefix = _PREFIX.match(text, end)
        if (run.count(":") >= 2 and re.search(r"\d", run) and canonical_address(run)
                and (not prefix or int(prefix.group(1)) >= 128)):
            found.setdefault(canonical_address(run), run)
    return list(found.values())


def _wild_shape(pattern: str, wild: str) -> tuple:
    """`(runs, start, end)` of a wildcard pattern: the fixed text split at each unescaped character
    of `wild`, a backslash making the next character literal — and whether the text opens and closes
    every match, which a wildcard at that end undoes."""
    runs, cur, i, start, end = [], [], 0, True, True
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            cur.append(pattern[i + 1])
            i += 2
            end = True
            continue
        if c in wild:
            if cur:
                runs.append("".join(cur))
            elif not runs:
                start = False
            cur, end = [], False
        else:
            cur.append(c)
            end = True
        i += 1
    if cur:
        runs.append("".join(cur))
    return runs, start and bool(runs), end and bool(runs)


def _regex_shape(body: str) -> tuple:
    """`(runs, start, end)` of a regular expression: the fixed text every match holds, in order — a
    class (`[0-9]`, `\\d`) and any operator end a run, and a character a quantifier may repeat zero
    times is not fixed — and whether the first run opens and the last closes every match. The lake's
    re2 anchors only at a leading `^` or a trailing `$`.

    An alternation has no text every match holds, so the expression as written is its one run, which
    no value contains: an alternation is never read as naming only what the case holds."""
    if "|" in body:
        return [body], True, True
    head = body.startswith("^")
    tail = body.endswith("$") and not body.endswith("\\$")
    s = body[1 if head else 0:len(body) - 1 if tail else len(body)]
    runs, cur, i, n = [], [], 0, len(s)
    first_fixed = last_fixed = True

    def cut(variable: bool = True):
        nonlocal first_fixed, last_fixed
        if cur:
            runs.append("".join(cur))
            cur.clear()
        if variable:
            first_fixed = first_fixed and bool(runs)
            last_fixed = False
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            if s[i + 1].isalnum():
                cut()
            else:
                cur.append(s[i + 1])
                last_fixed = True
            i += 2
            continue
        if c == "[":
            cut()
            j = i + 1
            while j < n and s[j] != "]":
                j += 2 if s[j] == "\\" else 1
            i = j + 1
            continue
        if c in "*?{":
            if cur:
                cur.pop()
            cut()
            j = s.find("}", i) if c == "{" else i
            i = n if j < 0 else j + 1
            continue
        if c in ".^$+()~#@&<>\"":
            cut()
        else:
            cur.append(c)
            last_fixed = True
        i += 1
    cut(variable=False)
    return runs, head and first_fixed and bool(runs), tail and last_fixed and bool(runs)


def _form(raw: str, value: str) -> str:
    """The form a value takes by what it holds: `raw` as the statement wrote it, `value` as the store
    reads it. A placeholder is one only as written — an escaped `\\{E1\\}` is a brace word no code
    fills, as is `{host}`."""
    if PLACEHOLDER_ID.fullmatch(raw.strip()):
        return PLACEHOLDER
    if _UNFILLED.fullmatch(value.strip()):
        return UNKNOWN
    return WHOLE


_S_PART = r"`(?:[^`\\]|\\.)*`|\"(?:[^\"\\]|\\.)*\"|[A-Za-z_][\w$]*"
_S_TOKEN = re.compile(
    r"(?P<space>\s+|--[^\n]*|/\*.*?\*/)"
    r"|(?P<str>'(?:[^'\\]|\\.|'')*')"
    r"|(?P<brace>\{\s*[Ee]\d+\s*\}|\{[^{}\s'\"]*\})"
    r"|(?P<name>(?:" + _S_PART + r")(?:\.(?:" + _S_PART + r"))*)"
    r"|(?P<op>!=|<>|<=|>=|==|=|<|>)"
    r"|(?P<open>[(\[])"
    r"|(?P<close>[)\]])"
    r"|(?P<comma>,)"
    r"|(?P<other>->|.)", re.S)
_S_SEGMENT = re.compile(_S_PART + r"|[^.]+")
_S_BREAK = {"AND", "OR", "XOR", "WHERE", "PREWHERE", "HAVING", "ON", "USING", "WHEN", "THEN", "ELSE",
            "END", "CASE", "SELECT", "FROM", "GROUP", "ORDER", "BY", "LIMIT", "OFFSET", "SETTINGS",
            "UNION", "ALL", "FORMAT", "JOIN", "AS", "DISTINCT", "WITH"}
_S_WORDS = _S_BREAK | {"NOT", "IN", "GLOBAL", "IS", "NULL", "TRUE", "FALSE", "LIKE", "ILIKE",
                       "REGEXP", "BETWEEN", "INTERVAL", "ASC", "DESC", "INNER", "LEFT", "RIGHT",
                       "FULL", "OUTER", "CROSS", "ARRAY", "ANY", "SEMI", "ANTI", "ASOF", "FINAL",
                       "SAMPLE", "NULLS", "FIRST", "LAST", "EXISTS"}
_S_NEGATING = {"not": "", "notequals": "equals", "notin": "in", "globalnotin": "in",
               "notlike": "like", "notilike": "ilike"}
_S_INFIX = {"equals": ("op", "="), "in": ("name", "IN"), "globalin": ("name", "IN"),
            "like": ("name", "LIKE"), "ilike": ("name", "ILIKE")}
_S_MEMBER = ("has", "hasany", "hasall", "indexof", "countequal")
_S_SEARCH = (("startswith", "search", (True, False)), ("endswith", "search", (False, True)),
             ("position", "search", (False, False)), ("locate", "search", (False, False)),
             ("multisearch", "search", (False, False)), ("hastoken", "token", None),
             ("countsubstrings", "search", (False, False)), ("multifuzzymatch", "regex", None),
             ("multimatch", "regex", None), ("countmatches", "regex", None),
             ("match", "regex", None), ("isipaddressinrange", "cidr", None))
_S_FUNCTION = ("function", (False, False))
_S_SPLIT = ("splitby", "tokens", "alphatokens")
_S_RETURNS = ("ifnull", "coalesce", "if", "multiif")
_S_COUNTING = re.compile(r"position|locate|index|count")
_S_AGGREGATE = re.compile(
    r"^(count|sum|avg|min|max|any|uniq|group|quantile|median|argmin|argmax|topk|stddev|var|corr"
    r"|covar|entropy|first_value|last_value|nth_value|sequence|windowfunnel|retention|histogram"
    r"|delta|kurt|skew|rank|row_number|dense_rank|ntile|lag|lead)"
    r"|(?<!^)(?<!^multi)(if|state|merge|array|distinct|ornull|ordefault|foreach|resample|map)$")
_S_LABEL = ("if", "multiif", "ifnull", "coalesce")
_S_FILTERS = {"WHERE", "PREWHERE", "HAVING", "ON", "QUALIFY"}
_S_CLAUSES = {"SELECT", "WITH", "FROM", "JOIN", "GROUP", "ORDER", "LIMIT", "OFFSET", "SETTINGS",
              "FORMAT", "UNION", "EXCEPT", "INTERSECT", "USING", "WINDOW", "INTO"}
_S_MIRROR = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
_CH_ESCAPES = {c: c for c in lake_sql_passes.CH_ESCAPES}
_HEX2 = re.compile(r"[0-9A-Fa-f]{2}")
_ALIAS_TOKENS = 20_000


class _Group(list):
    """A parenthesised or bracketed run of SQL tokens."""


def _sql_string(token: str) -> str:
    """A single-quoted SQL literal as the lake reads it: `''` and the escapes above decoded, `\\xHH`
    a byte, and a lone backslash kept."""
    body, out, i = token[1:-1], [], 0
    while i < len(body):
        c, nxt = body[i], body[i + 1:i + 2]
        if c == "'" and nxt == "'":
            out.append("'")
            i += 2
        elif c == "\\" and nxt in ("x", "X") and _HEX2.fullmatch(body[i + 2:i + 4]):
            out.append(chr(int(body[i + 2:i + 4], 16)))
            i += 4
        elif c == "\\" and nxt and nxt in _CH_ESCAPES:
            out.append(_CH_ESCAPES[nxt])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _sql_tree(sql: str) -> list:
    """The statement's tokens, each bracketed run a `_Group`. An id written bare (`E1`) is its own
    token, never a column; a lake table placeholder is a table name."""
    root: list = []
    cur, stack = root, []
    for m in _S_TOKEN.finditer(sql):
        kind, text = m.lastgroup, m.group(0)
        if kind == "space":
            continue
        if kind == "open":
            g = _Group()
            cur.append(g)
            stack.append(cur)
            cur = g
        elif kind == "close":
            if stack:
                cur = stack.pop()
        elif kind == "name" and _BARE_ID.fullmatch(text):
            cur.append(("bare", text))
        elif kind == "brace" and text in _LAKE_TABLES:
            cur.append(("name", text))
        else:
            cur.append((kind, text))
    return root


def _word(t) -> str:
    return t[1].upper() if isinstance(t, tuple) and t[0] == "name" else ""


def _name_column(text: str) -> str:
    """A column reference as its column: the last dotted part, unquoted, lower-case."""
    return _S_SEGMENT.findall(text)[-1].strip('`"').lower()


def _aliases(items: list, found: dict, fn: str = "") -> None:
    """Each `<expression> AS <name>` at any level, as name → the expression's tokens — a WITH
    constant, a select-list expression. `CAST(x AS String)` names a type, not an alias."""
    start = 0
    for i, t in enumerate(items):
        if isinstance(t, _Group):
            prev = items[i - 1] if i else None
            _aliases(t, found, prev[1].lower() if isinstance(prev, tuple) and prev[0] == "name"
                     else "")
            continue
        w = _word(t)
        if t[0] == "comma" or (w in _S_BREAK and w != "AS"):
            start = i + 1
        elif (w == "AS" and i > start and i + 1 < len(items) and isinstance(items[i + 1], tuple)
              and items[i + 1][0] in ("name", "bare") and "cast" not in fn):
            found.setdefault(_name_column(items[i + 1][1]), items[start:i])
            start = i + 2


def _bind(tree: list) -> list:
    """The tree with each name an alias stands for replaced by what it stands for, so
    `WITH 'v' AS h … WHERE hostname = h` asks `hostname = 'v'` — the lake resolves an alias before a
    column of the same name. An alias is followed to the end of its chain, never into itself. Raises
    `Unreadable` when the result nests deeper than `_MAX_NESTING` or expands past `_ALIAS_TOKENS`."""
    found: dict = {}
    _aliases(tree, found)
    if not found:
        return tree
    budget = [_ALIAS_TOKENS]

    def sub(items, level: int, inside: frozenset):
        if level > _MAX_NESTING or len(inside) > _MAX_NESTING:
            raise Unreadable(f"nested deeper than {_MAX_NESTING} brackets, its aliases followed")
        out = _Group() if isinstance(items, _Group) else []
        for i, t in enumerate(items):
            budget[0] -= 1
            if budget[0] < 0:
                raise Unreadable(f"its aliases expand past {_ALIAS_TOKENS} tokens")
            if isinstance(t, _Group):
                out.append(sub(t, level + 1, inside))
                continue
            name = (_name_column(t[1]) if t[0] == "name" and len(_S_SEGMENT.findall(t[1])) == 1
                    else "")
            if (name in found and name not in inside
                    and not (i and _word(items[i - 1]) == "AS")
                    and not (i + 1 < len(items) and isinstance(items[i + 1], _Group))):
                out.extend(sub(found[name], level, inside | {name}))
            else:
                out.append(t)
        return out
    return sub(tree, 0, frozenset())


def _split(items: list, commas_only: bool = False) -> list:
    """The predicates of one level. `BETWEEN a AND b` keeps its AND."""
    out, cur, between = [], [], False
    for t in items:
        w = _word(t)
        if w == "AND" and between and not commas_only:
            between = False
            cur.append(t)
            continue
        if (isinstance(t, tuple) and t[0] == "comma") or (w in _S_BREAK and not commas_only):
            if cur:
                out.append(cur)
            cur, between = [], False
            continue
        between = between or w == "BETWEEN"
        cur.append(t)
    if cur:
        out.append(cur)
    return out


def _columns(items: list) -> list:
    """The columns an expression reads — lower-case, without a table prefix or quoting. A name after
    `AS` is defined there (an alias, `CAST`'s type), never read."""
    out = []
    for i, t in enumerate(items):
        if isinstance(t, _Group):
            out += _columns(t)
        elif (t[0] == "name" and t[1].upper() not in _S_WORDS and not t[1].startswith("{")
              and not (i + 1 < len(items) and isinstance(items[i + 1], _Group))
              and not (i and _word(items[i - 1]) == "AS")):
            out.append(_name_column(t[1]))
    return out


def _one_column(items: list) -> str:
    """The column an expression reads when it reads exactly one, else ""."""
    cols = set(_columns(items))
    return next(iter(cols)) if len(cols) == 1 else ""


def _bare(items: list) -> bool:
    """Whether an expression is the column itself, or a tuple or array of columns
    (`(hostname, fqdn)`, `[hostname, fqdn]`) — no function of one."""
    if len(items) != 1:
        return False
    t = items[0]
    if isinstance(t, _Group):
        parts = _split(t, commas_only=True)
        return bool(parts) and all(_bare(p) for p in parts)
    return t[0] == "name" and bool(_columns([t]))


def _split_of(items: list) -> bool:
    """Whether an expression cuts one column's value into the tokens it was JOINED from: a split on
    the space the lake joins a column's values with (`splitByChar(' ', c)`, `splitByWhitespace(c)`).
    Only then is a member of it one whole value. Any other separator or tokenizer (`','`, `'.'`,
    `tokens`, `alphaTokens`) cuts somewhere else — a held value with a dot or a hyphen is never one
    of its pieces — so it is a function of the column like any other."""
    if not (len(items) == 2 and isinstance(items[0], tuple) and items[0][0] == "name"
            and isinstance(items[1], _Group) and len(set(_columns(items[1]))) == 1):
        return False
    fn, parts = items[0][1].lower(), _split(items[1], commas_only=True)
    if fn == "splitbywhitespace":
        return len(parts) == 1
    if fn in ("splitbychar", "splitbystring") and len(parts) == 2:
        sep = parts[0]
        return (len(sep) == 1 and isinstance(sep[0], tuple) and sep[0][0] == "str"
                and _sql_string(sep[0][1]) == " ")
    return False


def _leaves(items: list, wrapped: bool = False) -> list:
    """Each string, placeholder and bare id in an expression, with whether a function wraps it
    (`lower('X')`, `toIPv4('…')`) — its value is then computed, not written."""
    out = []
    for i, t in enumerate(items):
        if isinstance(t, _Group):
            prev = items[i - 1] if i else None
            out += _leaves(t, wrapped or (isinstance(prev, tuple) and prev[0] == "name"
                                          and prev[1].upper() not in _S_WORDS))
        elif t[0] in ("str", "brace", "bare"):
            out.append((t, wrapped))
    return out


def _like(value: str) -> tuple:
    """`(literal, is_pattern)` for a LIKE operand: an unescaped `%` or `_` makes it a pattern."""
    if re.search(r"(?<!\\)[%_]", value):
        return value, True
    return re.sub(r"\\([%_\\])", r"\1", value), False


def _sql_value(out: list, col: str, tok, neg: bool, op: str = "", computed: bool = False,
               token: bool = False) -> None:
    """One string, placeholder or bare id compared with a column by `op` ("" for free text).
    `computed`: a function of the column, or of the value, is what is compared; `token`: one of the
    column's tokens is — the value is compared whole with it."""
    kind, text = tok
    value = _sql_string(text) if kind == "str" else text
    form = BARE_ID if kind == "bare" else _form(text[1:-1] if kind == "str" else text, value)
    how, runs, start, end = "", (), True, True
    if form != UNKNOWN:
        if op in ("LIKE", "ILIKE") and form == WHOLE:
            lit, wild = _like(value)
            if wild:
                how = "like"
                runs, start, end = _wild_shape(value, "%_")
            else:
                value = lit
        elif op == "REGEXP":
            how = "regex"
            runs, start, end = _regex_shape(value)
        elif op in ("<", ">", "<=", ">="):
            how, runs = "range", (value,)
        if not how and form == WHOLE and _network(value) is not None:
            how, runs = "cidr", (value,)
        if not how and computed and op:
            how, runs = "function", (value,)
        if not how and token and op in ("=", "IN") and form in (WHOLE, PLACEHOLDER):
            _put(out, col, value, form, neg, "token", literal=kind == "str")
            return
    _put(out, col, value, PATTERN if how else form, neg, how, runs, start, end, kind == "str")


def _ask(side: list, other: list, op: str, out: list, neg: bool) -> None:
    """The values of `other` asked of each column `side` reads: whole when `side` is the column
    itself, or a tuple or array of columns (`'v' IN (hostname, fqdn)` asks `v` of both); a whole token
    when it is a split of the column; through a function of it otherwise."""
    cols = list(dict.fromkeys(_columns(side)))
    bare, token = _bare(side), _split_of(side)
    for tok, wrapped in _leaves(other):
        for col in cols:
            _sql_value(out, col, tok, neg, op, wrapped or not (bare or token), token and not wrapped)


def _read_sql(items: list, out: list, neg: bool) -> None:
    """A statement, or an expression inside one. The clauses that choose rows (`WHERE`, `PREWHERE`,
    `HAVING`, a join's `ON`) are read predicate by predicate, and so is `GROUP BY`, whose
    expressions choose what each returned row counts; every other clause only for what does choose
    rows inside it (`_projection`). What stands before any clause word — a bracketed predicate, a
    function's argument — is read as choosing."""
    grouped = any(_word(t) == "GROUP" for t in items)
    section, run = "filter", []
    for t in items:
        w = _word(t)
        if w in _S_FILTERS or w in _S_CLAUSES:
            _section(section, run, out, neg, grouped)
            section = ("filter" if w in _S_FILTERS else "select" if w == "SELECT"
                       else "group" if w == "GROUP" else "other")
            run = []
        else:
            run.append(t)
    _section(section, run, out, neg, grouped)


def _section(section: str, run: list, out: list, neg: bool, grouped: bool = False) -> None:
    if section == "filter":
        for pred in _split(run):
            _predicate(pred, out, neg)
    elif section == "group" or (section == "select" and grouped):
        for item in _split(run, commas_only=True):
            if len(item) >= 2 and _word(item[-2]) == "AS":
                item = item[:-2]
            _read_sql([t for t in item if _word(t) != "BY"], out, neg)
    else:
        _projection(run, out, neg, section == "select")


def _aggregates(fn: str, args: list) -> bool:
    """Whether a select-list call's value depends on WHICH rows satisfy its arguments: an aggregate
    (by name, or by an `-If`/`-State`/… combinator), or any call but a conditional that holds a
    comparison. A call not known to be a row's own label is read as choosing — the reading that
    refuses — so an aggregate this does not name cannot count an invented host unread."""
    if _S_AGGREGATE.search(fn):
        return True
    if fn in _S_LABEL or not fn:
        return False
    return any(_ops(part, [_word(t) for t in part]) or "CASE" in [_word(t) for t in part]
               for part in _split(args, commas_only=True))


def _projection(items: list, out: list, neg: bool, aggregates: bool) -> None:
    """A clause that chooses no rows — an ungrouped select list, a WITH list, a FROM, ORDER BY —
    read only for what chooses rows inside it: a statement of its own (`(SELECT … WHERE …)`), a
    `FILTER (WHERE …)`, and in a select list every argument of a call that aggregates
    (`countIf(hostname = 'v')`, `sum(hostname = 'v')`, `max(position(hostname, 'v') > 0)` each ask
    what `WHERE hostname = 'v'` would). A row's own label — `if(user_name = 'x', 'a', 'b') AS k`,
    `startsWith(hostname, 'lab-') AS lab` — asks nothing. An alias used where rows are chosen was
    put there by `_bind`, so a label defined here is read where it is used."""
    for i, t in enumerate(items):
        if not isinstance(t, _Group):
            continue
        if t and (_word(t[0]) in ("SELECT", "WITH") or _word(t[0]) in _S_FILTERS):
            _read_sql(t, out, neg)
            continue
        prev = items[i - 1] if i else None
        fn = prev[1].lower() if isinstance(prev, tuple) and prev[0] == "name" else ""
        if aggregates and _aggregates(fn, t):
            _read_sql(t, out, neg)
        else:
            _projection(t, out, neg, aggregates)


def _ops(p: list, words: list) -> list:
    """Where the comparison operators of one level stand. `like(c, 'v')` and `in(c, …)` open a
    predicate as calls, not as the operator of the same name."""
    return [i for i, t in enumerate(p)
            if (isinstance(t, tuple) and t[0] == "op")
            or (words[i] in ("IN", "LIKE", "ILIKE", "REGEXP")
                and not (i == 0 and len(p) > 1 and isinstance(p[1], _Group)))]


def _number(items: list):
    """The number a constant is — `0`, `1`, `-1`, `0.5`, `true`, `false` — or None."""
    if len(items) == 1 and _word(items[0]) in ("TRUE", "FALSE"):
        return float(_word(items[0]) == "TRUE")
    if not items or not all(isinstance(t, tuple) and t[0] == "other" for t in items):
        return None
    try:
        return float("".join(t[1] for t in items))
    except ValueError:
        return None


def _test(items: list) -> str:
    """What an expression's value says of the test it makes: "bool" when it is 1 where the test holds
    and 0 where it fails (a comparison, `match`, `has`, `startsWith`, `hasToken`…); "count" when it is
    0 where the test fails and a count or a position where it holds (`position`, `indexOf`,
    `countSubstrings`…); "" when neither is known."""
    if len(items) == 1 and isinstance(items[0], _Group):
        inner = list(items[0])
        words = [_word(t) for t in inner]
        if any(w in ("AND", "OR", "XOR", "NOT") for w in words):
            return "bool"
        return _test(inner)
    words = [_word(t) for t in items]
    if _ops(items, words) or "NOT" in words:
        return "bool"
    if (len(items) == 2 and isinstance(items[0], tuple) and items[0][0] == "name"
            and isinstance(items[1], _Group)):
        fn = items[0][1].lower()
        if (fn in _S_NEGATING or fn in _S_INFIX or fn in _S_MEMBER
                or any(fn.startswith(prefix) for prefix, _h, _a in _S_SEARCH)):
            return "count" if _S_COUNTING.search(fn) else "bool"
    return ""


def _numbers(items: list):
    """The numbers a constant side holds — one, or the members of an `IN (…)` list — or None."""
    k = _number(items)
    if k is not None:
        return [k]
    if len(items) == 1 and isinstance(items[0], _Group):
        found = [_number(part) for part in _split(items[0], commas_only=True)]
        if found and all(n is not None for n in found):
            return found
    return None


def _compares(v: float, op: str, ks: list):
    if op == "IN":
        return v in ks
    k = ks[0]
    return {"=": v == k, "==": v == k, "!=": v != k, "<>": v != k, "<": v < k, "<=": v <= k,
            ">": v > k, ">=": v >= k}.get(op)


def _denies(side: list, op: str, other: list):
    """What comparing the test `side` makes with the constant `other` chooses: True when it chooses
    exactly the rows where the test FAILS (`= 0`, `< 1`, `IN (0)`, `!= 1` of a test that is 1 where
    it holds), False when exactly the rows where it HOLDS (`!= 0`, `> 0`, `= 1` of such a test), and
    None when neither is known — no constant, a function whose value is not zero exactly when its
    test fails, a count compared with 1. None must be read as asking under ANY negation: the
    negation of an unknown choice is as unknown, and asking is the reading that refuses."""
    ks, kind = _numbers(other), _test(side)
    if ks is None or not kind:
        return None
    holds = [1.0] if kind == "bool" else sorted(
        {1.0, 2.0, 1e9} | {float(int(k) + d) for k in ks for d in (-1, 0, 1) if int(k) + d >= 1})
    fails, chosen = _compares(0.0, op, ks), [_compares(v, op, ks) for v in holds]
    if fails is None:
        return None
    if fails and not any(chosen):
        return True
    if not fails and all(chosen):
        return False
    return None


def _polarity(neg: bool, denies) -> bool:
    return False if denies is None else neg != denies


def _side(items: list, out: list, neg: bool) -> None:
    """One side of a comparison: a comparison itself when it holds an operator, else an operand."""
    if _ops(items, [_word(t) for t in items]):
        _predicate(items, out, neg)
    else:
        _operand(items, out, neg)


def _predicate(p: list, out: list, neg: bool) -> None:
    """One predicate, read by what it chooses. Each `NOT` at its level (`NOT x = 'v'`,
    `x NOT IN (…)`, `NOT (…)`) sets it aside — twice is to ask again — but not the NOT of
    `IS NOT NULL`, which is that test's own word. `<`, `>` and `BETWEEN` bound; `=`, `==`, `IN`,
    `LIKE`, `ILIKE` and `REGEXP` ask the other side's values of each column the one side reads,
    whatever function wraps it (`lower(hostname) = 'v'`, `'v' = hostname`), a tuple's columns each
    theirs (`(hostname, src_ip) IN (('a', 'b'))`). Comparisons chain left to right, so the last
    operator is applied last: `x LIKE 'v' = 0` compares `x LIKE 'v'` with 0.

    `!=` and `<>` set aside the values compared with the column. What the column's side itself
    tests — a search, a membership, a comparison in brackets — is asked or set aside by what the
    comparison makes of its result (`_denies`): `position(c, 'v') != 0`, `= 1` and `> 0` ask for `v`,
    `= 0` and `< 1` set it aside."""
    words = [_word(t) for t in p]
    nots = {i for i, w in enumerate(words) if w == "NOT" and not (i and words[i - 1] == "IS")}
    if nots:
        neg = neg != (len(nots) % 2 == 1)
        p = [t for i, t in enumerate(p) if i not in nots]
        words = [w for i, w in enumerate(words) if i not in nots]
    if "BETWEEN" in words:
        at = words.index("BETWEEN")
        side, rest = p[:at], p[at + 1:]
        bounds = [t for t, _w in _leaves(rest)]
        if _one_column(side) and bounds:
            values = [_sql_string(x) if kind == "str" else x for kind, x in bounds]
            _put(out, _one_column(side), " AND ".join(values), PATTERN, neg, "range", values,
                 literal=all(kind == "str" for kind, _x in bounds))
        upper = next((rest[i + 1:] for i, t in enumerate(rest) if _word(t) == "AND"), [])
        _side(side, out, _polarity(neg, _denies(side, "<=", upper)))
        return
    ops = _ops(p, words)
    if not ops:
        _operand(p, out, neg)
        return
    if len(ops) > _MAX_NESTING:
        raise Unreadable(f"more than {_MAX_NESTING} comparisons chained in one predicate")
    at = ops[-1]
    op = words[at] or p[at][1]
    left, right = p[:at], p[at + 1:]
    if left and _word(left[-1]) == "GLOBAL":
        left = left[:-1]
    asked = neg != (op in ("!=", "<>"))
    cmp = "=" if op in ("==", "!=", "<>") else op
    if _tuple(left, right, cmp, out, asked):
        return
    for side, other, mirrored in ((left, right, False), (right, left, True)):
        if _columns(side) and not _columns(other):
            _ask(side, other, cmp, out, asked)
            _side(side, out, _polarity(neg, _denies(side, _S_MIRROR.get(op, op) if mirrored
                                                    else op, other)))
            return
    _side(left, out, neg)
    _side(right, out, neg)


def _tuple(left: list, right: list, op: str, out: list, neg: bool) -> bool:
    """`(c1, c2) IN (('a', 'b'), …)` or `(c1, c2) = ('a', 'b')`: each value asked of the column in
    its place. False when the predicate is not one."""
    if op not in ("=", "IN") or len(left) != 1 or not isinstance(left[0], _Group) or _columns(right):
        return False
    cols = _split(left[0], commas_only=True)
    if len(cols) < 2 or not all(_one_column(c) for c in cols) or len(right) != 1 \
            or not isinstance(right[0], _Group):
        return False
    inner = right[0]
    rows = [t for t in inner if isinstance(t, _Group)] if any(
        isinstance(t, _Group) for t in inner) else [inner]
    for row in rows:
        for side, part in zip(cols, _split(row, commas_only=True)):
            _ask(side, part, "=", out, neg)
    return True


def _operand(items: list, out: list, neg: bool) -> None:
    """An expression that is not itself a comparison: a column, a literal, a call or a group."""
    i = 0
    while i < len(items):
        t = items[i]
        if isinstance(t, _Group):
            _read_sql(t, out, neg)
        elif t[0] in ("str", "brace"):
            _sql_value(out, "", t, neg)
        elif t[0] == "name" and i + 1 < len(items) and isinstance(items[i + 1], _Group):
            _call(t[1].lower(), items[i + 1], out, neg)
            i += 1
        i += 1


def _call(fn: str, args: list, out: list, neg: bool) -> None:
    """A function call. A negating one sets its comparison aside; the ones that ARE a comparison are
    read as the comparison they spell — `equals(c, 'v')` as `c = 'v'`, `has(['v'], c)` as
    `c IN ['v']`. Any other call of a column — each argument that reads one and is not itself a
    comparison, whose values are its own (`if(hostname = 'x', 'a', 'b')`) — asks each string argument
    of every such column: a search (`startsWith(hostname, 'v')`, `match(hostname, '^v$')`,
    `multiSearchAny(concat(hostname, fqdn), ['v'])`) read with that function's grammar, `hasToken` as
    a whole token, and any other function (`levenshteinDistance(hostname, 'v')`) as a pattern on the
    column. A split's string is its separator, and a default or a branch (`ifNull`, `coalesce`, `if`)
    is a value the call returns. A call of no column reads its arguments."""
    if fn in _S_NEGATING:
        neg, fn = not neg, _S_NEGATING[fn]
        if not fn:
            _read_sql(args, out, neg)
            return
    parts = _split(args, commas_only=True)
    if len(parts) == 2 and fn in _S_INFIX:
        _predicate(parts[0] + [_S_INFIX[fn]] + parts[1], out, neg)
        return
    if len(parts) == 2 and fn in _S_MEMBER:
        _predicate(parts[1] + [("name", "IN")] + parts[0], out, neg)
        return
    search = next(((how, anchor) for prefix, how, anchor in _S_SEARCH if fn.startswith(prefix)),
                  _S_FUNCTION)
    cols = list(dict.fromkeys(c for part in parts if not _ops(part, [_word(t) for t in part])
                              for c in _columns(part)))
    for part in parts:
        items = part[0] if len(part) == 1 and isinstance(part[0], _Group) else part
        strings = [t for t in items if not (isinstance(t, tuple) and t[0] == "comma")]
        if cols and strings and all(isinstance(t, tuple) and t[0] in ("str", "brace")
                                    for t in strings):
            if fn.startswith(_S_SPLIT) or fn in _S_RETURNS:
                continue
            for t in strings:
                for col in cols:
                    _searched(out, col, t, neg, *search)
        elif cols and not _columns(part) and any(t[0] in ("str", "brace") for t, _w in _leaves(part)):
            if fn.startswith(_S_SPLIT) or fn in _S_RETURNS:
                continue
            for t, _wrapped in _leaves(part):
                if t[0] in ("str", "brace"):
                    for col in cols:
                        _sql_value(out, col, t, neg, "=", computed=True)
        else:
            _read_sql(part, out, neg)


def _searched(out: list, col: str, tok, neg: bool, how: str, anchor) -> None:
    """One string a call asks of a column, read with that call's grammar. Given to a function not
    known as a search, a string with no letter or digit (`ifNull(user_name, '')`) is a default or a
    separator, never a value the column is searched for."""
    kind, text = tok
    value = _sql_string(text) if kind == "str" else text
    literal = kind == "str"
    form = _form(text[1:-1] if literal else text, value)
    if form == UNKNOWN:
        _put(out, col, value, UNKNOWN, neg, literal=literal)
    elif how == "token":
        _put(out, col, value, form, neg, how, literal=literal)
    elif how == "function" and form == WHOLE and not any(ch.isalnum() for ch in value):
        return
    elif how == "regex":
        _put(out, col, value, PATTERN, neg, how, *_regex_shape(value), literal)
    elif how == "cidr":
        _put(out, col, value, PATTERN, neg, how, [value], literal=literal)
    else:
        _put(out, col, value, PATTERN, neg, how, [value], *anchor, literal)


def matches_any(c) -> bool:
    """Whether a pattern matches every value a column holds — `*`, `?*`, `%`, `.*`, `.+`,
    `[* TO *]`, a /0 block: it asks only that the column holds one, never which. A pattern built of
    classes or one-character wildcards (`?????-???`, `[a-z]+-[0-9]+`) matches a shape, which chooses."""
    v = c.value.strip()
    if c.how == "wildcard":
        return "*" in v and set(v) <= {"*", "?"} and v.count("?") <= 1
    if c.how == "like":
        return "%" in v and set(v) <= {"%", "_"} and v.count("_") <= 1
    if c.how == "regex":
        body = v[1:-1] if len(v) > 1 and v[0] == v[-1] == "/" else v
        return re.fullmatch(r"\^?\.[*+]\??\$?", body) is not None
    if c.how == "range":
        return not c.runs
    if c.how == "cidr":
        try:
            return ipaddress.ip_network(v, strict=False).prefixlen == 0
        except ValueError:
            return False
    return False


_MAX_NESTING = 64


def _nesting(s: str) -> int:
    depth = deepest = 0
    for c in s:
        if c in "([":
            depth += 1
            deepest = max(deepest, depth)
        elif c in ")]":
            depth = max(depth - 1, 0)
    return deepest


def engine_of(statement: str) -> str:
    """`ch` when the statement is a lake statement — decided the way TORA tells one — else "": the lake is
    the one store, and a statement in another grammar runs nowhere."""
    s = statement or ""
    return "ch" if _SQL_SHAPE.match(s) or any(t in s for t in _LAKE_TABLES) else ""


WINDOW_START, WINDOW_END = "'<window start>'", "'<window end>'"
WINDOW_BOUND = "'<window bound>'"
_WINDOW_MARK = re.compile(r"<\s*window\s+[^<>']*>", re.I)


def window_marks(statement: str) -> list:
    """Each window placeholder `statement` carries, once, in the order written, however spelled."""
    return list(dict.fromkeys(m.group(0) for m in _WINDOW_MARK.finditer(statement or "")))


def with_window(sql: str, w0: str, w1: str) -> tuple:
    """`(sql, why)`: `sql` with `WINDOW_START`/`WINDOW_END` written as `w0`/`w1`, the case's window as
    lake literals (`entity_scope.incident_window`). `why` is "" when no placeholder is left, else
    why the statement may not run: no window to write, or a placeholder no window fills —
    `WINDOW_BOUND`, or one spelled another way. Nothing is guessed: a bound code cannot write is
    refused, never dropped, since a statement without it asks a different period."""
    s = str(sql or "")
    if not window_marks(s):
        return s, ""
    if w0 and w1:
        s = s.replace(WINDOW_START, f"'{w0}'").replace(WINDOW_END, f"'{w1}'")
    left = window_marks(s)
    if not left:
        return s, ""
    if not (w0 and w1):
        return s, (f"it is bounded by {', '.join(left)}, and no incident window could be derived "
                   f"for this case to write there, so it was not run")
    return s, (f"it carries {', '.join(left)}, and code writes the window only where {WINDOW_START} "
               f"and {WINDOW_END} stand, so it was not run rather than a bound guessed")


_OWN_TIME = re.compile(r"'\d{4}-\d{2}-\d{2}|\b(?:now|now64|today|yesterday)\s*\(|\bINTERVAL\b", re.I)


def names_its_time(statement: str) -> bool:
    """Whether a lake statement names a time of its own, its comments left out. One that does not is held to the
    incident window by code (the `after`/`before` of `query_clickhouse`): the prompts leave the window to code, and
    run as written it searched the whole lake, a period nobody asked that the answer could not name."""
    from _common.ch_lexer import strip_sql_comments
    return bool(_OWN_TIME.search(strip_sql_comments(str(statement or ""))))


def constraints(statement: str, engine: str = "") -> list:
    """Every value `statement` constrains a column by, as `Constraint`s in the order written — the
    one reading every agent judges a statement by, in the lake's SQL. `engine` "ch" reads it as SQL
    whatever its shape, for a caller that sends it to the lake by action (VERA's `ch_sql`); otherwise
    it must be a lake statement by TORA's rule (`engine_of`). Raises `Unreadable` for a statement
    that is not one (a Lucene query is never read, nor translated: `NOT_LAKE`) and for one nested
    deeper than `_MAX_NESTING`, its aliases followed."""
    out: list = []
    s = statement or ""
    if engine != "ch" and engine_of(s) != "ch":
        raise Unreadable(NOT_LAKE)
    if _nesting(s) > _MAX_NESTING:
        raise Unreadable(f"nested deeper than {_MAX_NESTING} brackets")
    _read_sql(_bind(_sql_tree(s)), out, False)
    return out


def _subjects(read: list) -> dict:
    """Each subject once, in the order written, with its identity kind: a value the store reads as
    text, asked for whole on a column that names an actor — or compared whole through a function of it
    (`lower(hostname) = 'v'`) — and an address asked for anywhere: whole, in a URL, in a pattern's
    text. What is set aside, a range bound, a block of more than one address, any other pattern and
    an unquoted placeholder — syntax, never a value — name no subject."""
    found: dict = {}
    for c in read:
        if c.polarity != SELECT:
            continue
        kind = _kind(c.column)
        lit = c.value.strip()
        if kind is not None and lit and c.literal and (c.form != PATTERN or c.how == "function"):
            found.setdefault(lit, kind)
        if c.how != "range":
            for text in (c.value, *c.runs):
                for a in addresses(text):
                    found.setdefault(a, "ip")
    return found


def _pins(statement: str, engine: str = "") -> dict:
    """The subjects of one statement; one too deep to read names none."""
    try:
        return _subjects(constraints(statement, engine))
    except Unreadable:
        return {}


def _where(tree: list) -> list:
    """The tokens of a statement's own WHERE and PREWHERE, joined by AND as the lake joins them; [] when it has none."""
    out: list = []
    inside = False
    for t in tree:
        w = _word(t)
        if w in _S_FILTERS or w in _S_CLAUSES:
            inside = w in ("WHERE", "PREWHERE")
            if inside and out:
                out.append(("name", "AND"))
            continue
        if inside:
            out.append(t)
    return out


def _parts(items: list, word: str) -> list:
    """`items` cut at each `word` of its level. The AND of a BETWEEN stays with it."""
    out, cur, between = [], [], False
    for t in items:
        w = _word(t)
        if w == word and not (word == "AND" and between):
            out.append(cur)
            cur = []
            continue
        between = w == "BETWEEN" or (between and w != "AND")
        cur.append(t)
    return [*out, cur]


def _texts(c) -> list:
    """What one constraint asks a column for: its value, the text a pattern requires, the addresses in either."""
    said = [c.value.strip(), *c.runs]
    return said + [a for t in said for a in addresses(t)]


def _selects(items: list) -> bool:
    return any(_word(t) == "SELECT" or (isinstance(t, _Group) and _selects(t)) for t in items)


def _pinned(items: list, holds) -> bool:
    """Whether every row this condition keeps names a subject `holds` accepts: each branch of an OR, any part of an AND.
    What a subselect chooses is not read: the machines an address of the case reached are other machines."""
    branches = _parts(items, "OR")
    if len(branches) > 1:
        return all(_pinned(b, holds) for b in branches)
    parts = _parts(items, "AND")
    if len(parts) > 1:
        return any(_pinned(p, holds) for p in parts)
    if _selects(items):
        return False
    if len(items) == 1 and isinstance(items[0], _Group):
        return _pinned(items[0], holds)
    out: list = []
    _predicate(items, out, False)
    asked = [c for c in out if c.polarity == SELECT]
    return bool(asked) and all(c.how != "range" and any(map(holds, _texts(c))) for c in asked)


def _hidden(items: list, holds, shown) -> bool:
    """Whether a branch of this condition asks for a subject `holds` accepts by a column `shown` does not list."""
    for word in ("OR", "AND"):
        parts = _parts(items, word)
        if len(parts) > 1:
            return any(_hidden(p, holds, shown) for p in parts)
    if _selects(items):
        return False
    if len(items) == 1 and isinstance(items[0], _Group):
        return _hidden(items[0], holds, shown)
    out: list = []
    _predicate(items, out, False)
    return any(c.polarity == SELECT and c.how != "range" and c.column not in shown and any(map(holds, _texts(c)))
               for c in out)


def _rows_pinned(tree: list, holds) -> bool:
    """`every_row_on` for one level: its own WHERE, else the one subselect it reads from."""
    if {_word(t) for t in tree} & {"JOIN", "UNION", "INTERSECT", "EXCEPT", "XOR"}:
        return False
    where = _where(tree)
    if where and _pinned(where, holds):
        return True
    source = [tree[i + 1] for i, t in enumerate(tree[:-1]) if _word(t) == "FROM"]
    return len(source) == 1 and isinstance(source[0], _Group) and _rows_pinned(source[0], holds)


def every_row_on(statement: str, holds) -> bool:
    """Whether the statement's own filter keeps only rows that name a subject `holds(value)` accepts, so that each row it
    returns is about one of them whatever columns it shows. False for what cannot be said: a join, a set operation, a
    branch that names no subject, a statement too deep to read."""
    if _nesting(statement or "") > _MAX_NESTING:
        return False
    try:
        return _rows_pinned(_bind(_sql_tree(statement or "")), holds)
    except Unreadable:
        return False


def asked_unseen(statement: str, holds, shown) -> bool:
    """Whether the statement's own filter also asked for a subject `holds(value)` accepts by a column its answer does not
    show (`shown`), so that a row naming another one may be about it all the same."""
    if _nesting(statement or "") > _MAX_NESTING:
        return False
    try:
        return _hidden(_where(_bind(_sql_tree(statement or ""))), holds, shown)
    except Unreadable:
        return False


def entity_literals(statement: str, engine: str = "") -> list:
    """The host, address and account values a planner statement pins, read as the lake's SQL. An
    exclusion, a range, a CIDR block or a pattern is not a subject."""
    return list(_pins(statement, engine))


def canonical_address(value: str) -> str:
    """The canonical form of an address — IPv4-mapped IPv6 as the IPv4 it carries — or ""."""
    try:
        a = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return ""
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a).lower()


_NOT_A_HOST = NOT_A_VALUE | {"localhost", "localhost.localdomain"}


def _address(v: str) -> str:
    """The address a host value is when it is one written with something around it: a root dot (`10.0.0.21.`), a
    port (`10.0.0.21:443`, `[2001:db8::1]:443`), brackets (`[::ffff:10.0.0.21]`) or a prefix length
    (`10.0.0.21/32`); "" when it is a name."""
    for form in (v, v.rstrip("."), v.partition("/")[0]):
        got = canonical_address(form)
        if got:
            return got
    if v.startswith("["):
        inner, _, rest = v[1:].partition("]")
        if not rest or (rest.startswith(":") and rest[1:].isdigit()):
            return canonical_address(inner.partition("/")[0])
        return ""
    return canonical_address(v.rsplit(":", 1)[0].rstrip(".")) if v.count(":") == 1 else ""


def key_of(value) -> str:
    """The key a host value is matched by: an address whole in canonical form, a name's first DNS label, lowercase;
    "" for a placeholder, `localhost` or an address that names no one machine (loopback, unspecified, multicast)."""
    v = str(value or "").strip().lower()
    if not v or v in _NOT_A_HOST:
        return ""
    addr = _address(v)
    if addr:
        a = ipaddress.ip_address(addr)
        return "" if a.is_loopback or a.is_unspecified or a.is_multicast else addr
    return v.split(".", 1)[0]


def _addresses_in(text: str) -> set:
    """Every IPv6-shaped run in the case, canonical. A dotted quad is its own canonical form and is
    found as a token."""
    out = set()
    for m in re.finditer(r"[0-9a-f:.]+", text):
        run = m.group(0)
        if run.count(":") >= 2:
            a = canonical_address(run) or canonical_address(run.rstrip(".:"))
            if a:
                out.add(a)
    return out


def keyed_form(value: str, kind: str) -> str:
    """The form the platform keys an identity on: a host's first DNS label (the gateway stores the
    short name as `hostname` and the FQDN in `fqdn`), an account's name without `DOMAIN\\` or
    `@domain`. "" for an address, which is keyed by its canonical form instead, and for any other kind."""
    v = str(value or "").strip().lower()
    if not v or canonical_address(v):
        return ""
    if kind == "host":
        return v.split(".", 1)[0]
    if kind == "account":
        return v.rsplit("\\", 1)[-1].split("@", 1)[0]
    return ""


def _token_in(value: str, text: str) -> bool:
    return re.search(r"(?<![\w-])" + re.escape(value.lower()) + r"(?![\w-])", text) is not None


_MAX_REF_VALUES = 250_000


def off_case_literals(statements, case_refs, engine: str = "") -> list:
    """The literals `statements` pin that the case never held — `case_refs` being the entities, the
    alert, its campaign members and contributing events that were handed over. `engine` as for
    `constraints`; a statement too deep to read names nothing.

    Held means one of three things. The literal AS WRITTEN occurs anywhere in them as a whole token,
    raw logs and prose included. An address occurs anywhere in canonical form — another notation of
    the same address, never a shorter one. Or a host's first DNS label, or an account's name without
    its domain, equals that same keyed form of a value in a field that names a host or an account
    (`ENTITY_COLUMNS`) — however deeply nested, within the first `_MAX_REF_VALUES`
    values read breadth-first: a member's or a contributing event's included, a value past the bound
    not read. The keyed form is looked for there and nowhere else, because a word of prose is not an
    identity — `Possible C2 beacon` does not hold `c2.evil-domain.com`, and a raw log's `admin` does
    not hold `admin@evil.com`. `[]` when nothing was handed: no reference is not proof of an
    invention."""
    held: list = []
    keyed: dict = {"host": set(), "account": set()}
    queue, i = [("", list(case_refs or []))], 0
    while i < len(queue) and i < _MAX_REF_VALUES:
        key, v = queue[i]
        i += 1
        if isinstance(v, dict):
            queue.extend((str(k).lower(), x) for k, x in v.items())
        elif isinstance(v, (list, tuple)):
            queue.extend((key, x) for x in v)
        elif v not in (None, "") and not isinstance(v, bool):
            held.append(str(v))
            kind = ENTITY_COLUMNS.get(key)
            form = keyed_form(str(v), kind) if kind in keyed else ""
            if form:
                keyed[kind].add(form)
    text = "\n".join(held).lower()
    if not text.strip():
        return []
    pinned: dict = {}
    for s in statements or ():
        for lit, kind in _pins(s, engine).items():
            pinned.setdefault(lit, kind)
    written = None
    out = []
    for lit, kind in pinned.items():
        addr = canonical_address(lit)
        if addr:
            if _token_in(addr, text) or _token_in(lit, text):
                continue
            if written is None:
                written = _addresses_in(text)
            if addr in written:
                continue
        elif _token_in(lit, text) or keyed_form(lit, kind) in keyed.get(kind, ()):
            continue
        out.append(lit)
    return out


_PH_CALLS = (
    "count", "uniq", "uniqExact", "min", "max", "any", "anyLast", "sum", "avg", "groupArray",
    "groupUniqArray", "has", "splitByChar", "ifNull", "lower", "toStartOfHour", "toStartOfDay",
    "toStartOfMinute", "toDate", "toHour",
    "coalesce", "concat", "replaceAll", "arrayStringConcat", "toString",
    "isIPv4String", "isIPv6String", "isIPAddressInRange")
_PH_FUNCTIONS = frozenset(f.lower() for f in _PH_CALLS)
LAKE_FUNCTIONS = _PH_CALLS + (
    "countIf", "uniqIf", "sumIf", "avgIf", "minIf", "maxIf", "argMin", "argMax", "topK", "quantile",
    "median", "if", "multiIf", "nullIf", "isNull", "isNotNull", "assumeNotNull", "empty", "notEmpty",
    "upper", "length", "substring", "position", "positionCaseInsensitive", "startsWith", "endsWith",
    "like", "ilike", "notLike", "notILike", "match", "extract", "extractAll", "multiSearchAny",
    "multiSearchAnyCaseInsensitive", "replaceOne", "replaceRegexpAll", "splitByString", "splitByWhitespace",
    "trimBoth", "hasToken", "hasTokenCaseInsensitive", "JSONExtractString", "JSONExtractRaw", "JSONHas",
    "hasAny", "hasAll", "arrayJoin", "arrayDistinct", "indexOf",
    "toDateTime", "toStartOfFiveMinutes", "toStartOfFifteenMinutes",
    "toStartOfInterval", "toDayOfWeek", "toUnixTimestamp", "dateDiff", "formatDateTime", "toInt64",
    "toUInt64", "toFloat64", "cast", "round")
_PH_KEYWORDS = frozenset((
    "select", "distinct", "from", "as", "where", "and", "or", "not", "in", "like", "ilike", "is",
    "null", "between", "group", "by", "order", "asc", "desc", "limit", "offset", "having"))
_PH_FORBIDDEN = frozenset((
    "with", "case", "when", "then", "else", "end", "union", "intersect", "except", "join", "array",
    "settings", "format", "into", "over", "prewhere", "sample", "final", "global", "using", "window"))
_PH_CONDITION = frozenset(("and", "or", "not", "in", "like", "ilike", "is", "between", "select",
                           "=", "!=", "<>", "<", ">", "<=", ">="))
_PH_PLAIN = frozenset(("''", ",", ".", "*", "-", "=", "!=", "<>", "<", ">", "<=", ">="))
_PH_TOKEN = re.compile(r"\{[^{}]*\}|''|\d+(?:\.\d+)?|[A-Za-z_]\w*|<=|>=|!=|<>|::|->|\|\||\S")
_PH_NAME = re.compile(r"[a-z_]\w*")
_PH_NUMBER = re.compile(r"\d+(?:\.\d+)?")


LAKE_COLUMNS = {"{events}": lake_schema.EVENT_COLUMNS,
                "{processes}": lake_schema.PROCESS_COLUMNS + tuple(lake_schema.PROCESS_ALIASES),
                "{identities}": lake_schema.IDENTITY_COLUMNS, "{assets}": lake_schema.ASSET_COLUMNS,
                "{sightings}": lake_schema.SIGHTING_COLUMNS, "{coverage}": lake_schema.COVERAGE_COLUMNS}


def phraseology(statement: str, columns=LAKE_COLUMNS, functions=()) -> str:
    """"" when `statement` is the lake channel's standard phraseology; else SAY AGAIN's reason, naming
    the first form outside it.

    One SELECT over one of `_LAKE_TABLES` (a table alias after it); conditions joined by
    AND/OR/NOT and parentheses — an `{E#}` alone (`entity_table.condition` writes it out in this same
    phraseology), a column compared with `{E#}`, a literal or a number, IN (…), LIKE/ILIKE,
    IS [NOT] NULL, BETWEEN; only the functions in `_PH_FUNCTIONS`, and no condition inside one;
    GROUP BY, HAVING, ORDER BY, LIMIT. An alias is written with AS and never read in WHERE.

    `columns` maps a table placeholder to the columns that table holds (`LAKE_COLUMNS` unless a caller
    passes another): over one of those tables a name it does not hold is outside the phraseology too,
    read where the reader reads every other name, before any store refuses it. `functions` names the
    further functions a statement code wrote may call: the ones its own expressions call
    (`checks.WORKLOAD_FUNCTIONS`), passed only by the caller that wrote them."""
    allowed = _PH_FUNCTIONS | {str(f).lower() for f in functions or ()}
    raw = str(statement or "").strip().rstrip(";")
    literals = re.findall(r"'(?:[^'\\]|\\.|'')*'", raw)
    if any("\\" in lit.replace("\\\\", "") for lit in literals):
        return "an escape inside a value other than a doubled backslash"
    bare = re.sub(r"'(?:[^'\\]|\\.|'')*'", "''", raw)
    if "\\" in bare:
        return "a backslash outside a value"
    toks = _PH_TOKEN.findall(bare)
    low = [t.lower() for t in toks]
    if not low or low[0] != "select":
        return "it does not start with SELECT"
    if low.count("select") > 1:
        return "a second SELECT — no subquery"
    stack, clause, aliases, table, named = [], "select", set(), "", []
    for i, (t, w) in enumerate(zip(toks, low)):
        prev = low[i - 1] if i else ""
        nxt = low[i + 1] if i + 1 < len(low) else ""
        if t.startswith("{"):
            if prev == "from" and re.sub(r"\s", "", t) in _LAKE_TABLES:
                table = re.sub(r"\s", "", t)
                continue
            if PLACEHOLDER_ID.fullmatch(t):
                continue
            return (f"`{t}` — an entity is `{{E#}}`, and the only tables are "
                    f"{' and '.join(_LAKE_TABLES)}, after FROM")
        if w == "(":
            stack.append("call" if _PH_NAME.fullmatch(prev) and prev not in _PH_KEYWORDS
                         else "list" if prev == "in" else "group")
            continue
        if w == ")":
            if not stack:
                return "an unbalanced `)`"
            stack.pop()
            continue
        if "call" in stack and w in _PH_CONDITION:
            return f"`{t}` inside a function — a condition is written outside every function"
        if not _PH_NAME.fullmatch(w):
            if w in _PH_PLAIN or _PH_NUMBER.fullmatch(w):
                continue
            return f"`{t}`"
        if w in _PH_FORBIDDEN:
            return f"`{t}`"
        if w in _PH_KEYWORDS:
            clause = w if w in ("from", "where", "group", "order", "limit", "having") else clause
            continue
        if nxt == "(":
            if w not in allowed:
                return f"`{t}(…)` — not one of the standard functions"
            continue
        if clause == "from":
            if not (toks[i - 1].startswith("{") or (prev == "as" and i > 1 and toks[i - 2].startswith("{"))):
                return f"`{t}` after FROM — only {' or '.join(_LAKE_TABLES)}, then its alias"
            continue
        if prev == "as":
            aliases.add(w)
            continue
        if prev == ".":
            named.append(w)
            continue
        if clause == "where" and w in aliases:
            return f"`{t}` in WHERE is an alias — name the column itself"
        if prev in ("''", ")") or _PH_NUMBER.fullmatch(prev) or PLACEHOLDER_ID.fullmatch(toks[i - 1] if i else "") \
                or (_PH_NAME.fullmatch(prev) and prev not in _PH_KEYWORDS):
            return f"`{t}` after `{toks[i - 1]}` — an alias is written with AS"
        if nxt != "." and w not in aliases:
            named.append(w)
    if stack:
        return "an unclosed `(`"
    if table in (columns or {}):
        have = {str(c).lower() for c in columns[table]}
        missing = next((c for c in named if c not in have), "")
        if missing:
            return f"`{missing}` — {table} has no such column"
    return ""

