"""What a stored statement may be, read at recall: a query lesson held to today's gates, and a statement of another case
written as a form with no case in it. The store keeps a lesson forever and the gates move, and another case's
host in a prompt is a value a model may copy, which the entity check then refuses. Pure: the shared reader and the tables.

A stored statement is read only if it is lake SQL: one written for the removed search index is refused when read, never
handed to a prompt as an example.
"""
from __future__ import annotations

import re

from _common import case_memory
from agents import case_literals, entity_table

LESSON_SLOT = "{E#}"


def not_sql(statement: str) -> str:
    """Why `statement` is no lake statement, or "" when it is one: the lake is the one store, so a
    statement in any other grammar asks nothing of it and is never shown as a form to copy."""
    if case_literals.engine_of(statement) == "ch":
        return ""
    return "it is not lake SQL (a search-index query; that store is gone)"


def lesson_fault(refused: str, ran: str, refused_fields) -> str:
    """Why a recalled lesson no longer holds, or "" when it does. Both statements must be lake SQL;
    what ran instead must pass the lake channel's phraseology over the lake's own columns today; and
    the refusal must still be true: one for fields every one of which the lake now has says nothing
    about it."""
    for which, stmt in (("what was refused", refused), ("what ran instead", ran)):
        why = not_sql(stmt)
        if why:
            return f"{which}: {why}"
    say = case_literals.phraseology(ran)
    if say:
        return f"what ran instead is SAY AGAIN today — {say}"
    fields = [str(f) for f in refused_fields or []]
    has = case_literals.LAKE_COLUMNS[next((t for t in ("{processes}", "{identities}", "{assets}")
                                           if t in refused), "{events}")]
    if fields and all(f in has for f in fields):
        return f"the lake has {', '.join(fields)} today, so the refusal no longer holds"
    return ""


def entity_values(statement: str, engine: str) -> set:
    """What `statement` spells that names an entity: each whole value the shared reader reads it to
    ask of, or set aside on, a column the plan writes ids in, and each address it holds anywhere —
    in its text, or in a pattern's fixed text as the reader reads it."""
    read = case_literals.constraints(statement, engine)
    return ({c.value.strip() for c in read if c.literal and c.form == case_literals.WHOLE
             and case_literals.covered(c.column, entity_table.COLUMNS)}
            | {a for c in read for text in (c.value, *c.runs) for a in case_literals.addresses(text)}
            | set(case_literals.addresses(statement)))


def as_template(statement: str, known=()) -> tuple:
    """`(template, spelled)`: `statement` as a form with no case in it, and the entity values it
    still spells where no id can stand.

    `statement` must be lake SQL: any other is refused (`ValueError`, `not_sql`), never templated.
    A lake statement carries its own window, and each datetime literal there becomes the bound it
    stands for, the earliest `case_literals.WINDOW_START` and the latest `WINDOW_END`: copied as
    written, code writes the window of the case that runs it there (`case_literals.with_window`),
    never another case's period. A literal between them is `WINDOW_BOUND`, which no window places,
    so a statement copying it is refused aloud. Then each entity value of the case it ran for — what
    `entity_values` reads, and `known`, the identity the lesson was stored under — is written
    `LESSON_SLOT` wherever it stands as a whole value: a quoted value written as code writes one, or
    a bare term outside any quoted value. What the reader still reads after that — inside a longer
    value or a pattern, or escaped another way — is `spelled`: a template carrying it would hand
    another case's value on."""
    why = not_sql(statement)
    if why:
        raise ValueError(why)
    eng, s = "ch", statement
    when = r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?"
    found = sorted(set(re.findall(f"'({when})'", s)))
    bound = {t: case_literals.WINDOW_START if t == found[0] else case_literals.WINDOW_END
             if t == found[-1] else case_literals.WINDOW_BOUND for t in found}
    s = re.sub(f"'({when})'", lambda m: bound[m.group(1)], s)
    values = entity_values(s, eng) | {str(v).strip() for v in known if str(v or "").strip()}
    values = {v for v in values
              if v.lower() not in case_literals.NOT_A_VALUE and any(ch.isalnum() for ch in v)}
    write = entity_table.sql_literal
    quoted = r"'(?:[^'\\]|\\.|'')*'"
    before, after = ("".join(map(re.escape, sorted(side)))
                     for side in (entity_table._BEFORE, entity_table._AFTER))
    for v in sorted(values, key=len, reverse=True):
        whole, bare = (re.compile(f"(?<![^{before}]){re.escape(lit)}(?![^{after}])")
                       for lit in (write(v), v))
        s = whole.sub(lambda _m: LESSON_SLOT, s)
        s = "".join(part if re.fullmatch(quoted, part, re.S) else bare.sub(lambda _m: LESSON_SLOT, part)
                    for part in re.split(f"({quoted})", s, flags=re.S))
    low = s.lower()
    spelled = entity_values(s, eng) | {v for v in values if re.search(
        r"(?<![\w-])" + re.escape(v.lower()) + r"(?![\w-])", low)}
    return s, sorted(spelled)


def held_lesson(pl: dict) -> tuple:
    """`(lesson, "")` for one recalled payload as it may reach the planner today, or `(None, why)`."""
    refused, ran = str(pl.get("refused_query") or ""), str(pl.get("query") or "")
    known = [pl.get(k) for k in case_memory.IDENTITY_FIELDS if k != "tenant_id"]
    try:
        why = lesson_fault(refused, ran, pl.get("refused_fields"))
        if why:
            return None, why
        (refused, spelled_r), (ran, spelled_q) = as_template(refused, known), as_template(ran, known)
    except Exception as e:                                        # noqa: BLE001 — any reader fault
        return None, f"the shared reader could not read it ({' '.join(str(e).split())})"
    spelled = list(dict.fromkeys(spelled_r + spelled_q))
    if spelled:
        return None, (f"it spells {len(spelled)} value(s) of the case it was learned on where no id "
                      f"can stand")
    return {"refused_query": refused, "refused_why": pl.get("refused_why") or "",
            "refused_fields": pl.get("refused_fields") or [], "query": ran,
            "engine": pl.get("engine") or "", "rows": int(pl.get("rows") or 0),
            "case_id": pl.get("iris_case_id")}, ""
