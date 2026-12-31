"""What each column of a lake answer holds, read off the statement that asked it.

A lake answer names its columns as the statement did: `any(hostname) AS h` answers `h`. Whoever reads a row's entities
or grounds a value on it has to know that `h` is a hostname, and that a constant the statement wrote is nothing a store
recorded. Pure: the standard library and the shared statement reader.
"""
from __future__ import annotations

import re

from agents import case_literals

_SQL_WORDS = {"SELECT", "DISTINCT", "AS", "FROM", "WHERE", "PREWHERE", "AND", "OR", "NOT", "IN",
              "IS", "NULL", "TRUE", "FALSE", "LIKE", "ILIKE", "BETWEEN", "CASE", "WHEN", "THEN",
              "ELSE", "END", "INTERVAL", "WITH", "GROUP", "ORDER", "BY", "LIMIT", "ASC", "DESC",
              "SECOND", "MINUTE", "HOUR", "DAY", "WEEK", "MONTH", "YEAR", "GLOBAL", "ANY", "ALL"}
_SQL_NAME = re.compile(r"`((?:[^`\\]|\\.)*)`|\"((?:[^\"\\]|\\.)*)\""
                       r"|(?<![\w$])([A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)*)(\s*\()?")
_SQL_ALIAS = re.compile(r"[(),]|\b(?:SELECT|DISTINCT|FROM|WHERE|PREWHERE|HAVING|GROUP|ORDER|BY"
                        r"|LIMIT|UNION|ALL|WITH|ON|JOIN|SETTINGS)\b"
                        r"|\bAS\s+(`[^`]*`|\"[^\"]*\"|[A-Za-z_][\w$]*)", re.I)
_SQL_NUMBER = re.compile(r"(?<![\w$])\d")
_SQL_UNIT = re.compile(r"'(?:[^'\\]|\\.|'')*'|--[^\n]*|/\*.*?\*/|`(?:[^`\\]|\\.)*`"
                       r'|"(?:[^"\\]|\\.)*"', re.S)
_MAX_ALIASES = 200
_SQL_BEFORE_VALUE = {"SELECT", "DISTINCT", "WITH", "WHERE", "PREWHERE", "HAVING", "ON", "BY", "AND",
                     "OR", "NOT", "IN", "LIKE", "ILIKE", "BETWEEN", "CASE", "WHEN", "THEN", "ELSE"}
_SQL_SET_OPERATION = re.compile(r"\b(?:UNION|INTERSECT|EXCEPT)\b", re.I)
_SQL_UNMASKED = re.compile(r"[#$]|//|/\*|\*/")


def _sql_masked(sql: str) -> str:
    """The statement with each string literal emptied, each comment and placeholder blanked — what
    is left names columns, functions and aliases only. A comment that opens another inside it is
    left as `/*`: the lake nests comments and this mask does not, so where that one ends is not
    read (`_SQL_UNMASKED`)."""
    def unit(m) -> str:
        u = m.group(0)
        if u[0] == "'":
            return "''"
        if u[0] in "-/":
            return " /* " if "/*" in u[2:] else " "
        return u
    return re.sub(r"\{\w+\}", " ", _SQL_UNIT.sub(unit, str(sql or "")))


def _expr_columns(expr: str) -> set:
    """The columns an expression reads: its names that are not a function called or a keyword."""
    out = set()
    for m in _SQL_NAME.finditer(_sql_masked(expr)):
        if m.group(4) or (m.group(3) and m.group(3).upper() in _SQL_WORDS):
            continue
        name = next(g for g in m.groups()[:3] if g is not None)
        out.add(name.rsplit(".", 1)[-1].lower())
    return out


def _only_read(bare: str, name: str) -> bool:
    """Whether a masked statement, its identifier quotes blanked, only ever READS `name`: no
    expression is given the name without `AS` (`'x' name`, `count() name`, `(SELECT …) name`), which
    makes a column of that name the statement's own. A place that cannot be told from such an alias
    is read as one."""
    for m in re.finditer(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])(?!\s*\()", bare, re.I):
        end = m.start()
        while end and bare[end - 1].isspace():
            end -= 1
        start = end
        while start and (bare[start - 1].isalnum() or bare[start - 1] in "_$"):
            start -= 1
        word = bare[start:end].upper()
        if word and word != "AS" and word not in _SQL_BEFORE_VALUE:
            return False
        if not word and end and bare[end - 1] not in ",(.=<>!+-*/%|[":
            return False
    return True


def lake_columns(columns, sql: str, stored: bool = False) -> dict:
    """What each column of a lake answer holds, keyed by its lower-cased name, for the columns whose
    name alone does not say: the entity field it reads when every definition of it reads that one
    field and writes nothing of its own — `lower(hostname)`, `any(user_name) AS account` — or None,
    dropped, when any definition writes a literal, a string or a number, or reads no column: its
    cell may be a value the statement wrote.

    Every definition counts. `<expression> AS <name>` defines the name wherever it stands — a UNION
    branch, a subquery, a WITH — and the answer's column may take any of them, so a constant in one
    branch, or in a subquery whose alias is re-aliased above it, is that column's value; a name
    inside an expression is followed to what it stands for. A name the statement writes after `AS`
    where the mask finds no definition of it — inside what the mask reads as a literal — is
    dropped, and so is one it may have given to an expression without `AS` (`_only_read`). A
    statement the mask does not read whole (`_SQL_UNMASKED`) has every column dropped: where its
    literals end is not known.

    `stored`: only the columns that hold what a store recorded and nothing else — each reads exactly
    one stored column, and none does in a set operation, whose later branches fill a column by
    position whatever it is called."""
    columns = columns if isinstance(columns, (list, tuple)) else ()
    text, defs, starts = _sql_masked(sql), {}, [0]
    if _SQL_UNMASKED.search(text):
        return {str(c).lower(): None for c in columns}
    for m in _SQL_ALIAS.finditer(text):
        t = m.group(0)
        if m.group(1) is not None:
            defs.setdefault(m.group(1).strip('`"').lower(), []).append(text[starts[-1]:m.start()])
        if t == ")":
            starts = starts[:-1] or starts
        else:
            starts = [*(starts if t == "(" else starts[:-1]), m.end()]
    memo: dict = {}
    bare, stored_columns = re.sub(r"[`\"]", " ", text), {}

    def column(name: str):
        if name not in stored_columns:
            stored_columns[name] = {name} if _only_read(bare, name) else None
        return stored_columns[name]

    def alias(name: str):
        if name not in memo:
            memo[name] = column(name)
            got = ([reads(d) for d in defs[name]] if memo[name] and len(memo) <= _MAX_ALIASES
                   else [None])
            memo[name] = None if any(g is None for g in got) else set().union(*got)
        return memo[name]

    def reads(expr: str):
        if "''" in expr or _SQL_NUMBER.search(expr):
            return None
        found: set = set()
        for col in _expr_columns(expr):
            got = alias(col) if col in defs else column(col)
            if got is None:
                return None
            found |= got
        return found or None

    def shown(c: str):
        key = c.lower().strip('`"')
        if key in defs:
            return alias(key)
        if re.search(r"\bAS\s+[`\"]?" + re.escape(key) + r"(?![\w$])", str(sql or ""), re.I):
            return None
        return column(key) if re.fullmatch(r"[A-Za-z_][\w$]*", c) else reads(_sql_masked(c))

    positional = stored and _SQL_SET_OPERATION.search(text)
    out: dict = {}
    for c in columns:
        name = str(c).lower()
        got = shown(str(c))
        field = next(iter(got)) if got and len(got) == 1 else ""
        if got is None or (stored and (positional or not field)):
            out[name] = None
        elif field in case_literals.ENTITY_COLUMNS and field != name:
            out[name] = field
    return out
