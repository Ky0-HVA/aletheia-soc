"""SQL text guards shared by the hunt runner and the offline predicate model.

Deliberately dependency-free: the offline gates import this, and pulling `hunt_engine.runner` for it
dragged in `clickhouse_connect`, which is not installed where those gates run — a shared helper must
not carry the runtime's dependencies with it.
"""
from __future__ import annotations

import re

from _common.ch_lexer import quoted_end as _quoted_end, strip_sql_comments  # noqa: F401


_GROUP_BY = re.compile(r"\bGROUP\s+BY\b(.*?)(?=\b(?:HAVING|ORDER|LIMIT|SETTINGS|UNION|WITH|WINDOW|QUALIFY)\b|$)",
                       re.IGNORECASE | re.DOTALL)


def outer_group_by(sql: str) -> tuple[str, ...]:
    """The plain column names the OUTERMOST query groups by. CTE bodies and subqueries sit inside
    parentheses and are skipped; an expression key (`toStartOfHour(time)`) is left out."""
    s = re.sub(r"'(?:[^'\\]|\\.)*'", "''", strip_sql_comments(sql))
    top, depth = [], 0
    for c in s:
        if c == ")":
            depth -= 1
        if depth == 0:
            top.append(c)
        if c == "(":
            depth += 1
    cols: list[str] = []
    for m in _GROUP_BY.finditer("".join(top)):
        cols += [k.strip() for k in m.group(1).split(",") if re.fullmatch(r"\w+", k.strip())]
    return tuple(dict.fromkeys(cols))
