"""The literal passes the lake tool runs on a statement a model wrote, before ClickHouse reads it.

Pure string functions: each returns `(sql, items)`, and `query_clickhouse` declares every non-empty
`items` in the result's `notice`. A statement whose literals are already as ClickHouse reads them — a
backslash doubled, a `YYYY-MM-DD HH:MM:SS` time — comes back unchanged with no items.
"""
from __future__ import annotations

import re
from typing import Iterator

from _common import utc
from _common.ch_lexer import code_view, quoted_end, spans

CH_ESCAPES = frozenset("\\'\"`/")
_HEX = frozenset("0123456789abcdefABCDEF")


def _literal_end(text: str, i: int, quote_escapes: bool) -> int:
    """End of the `'` literal opening at `i` — the index after its closing quote, `len(text)` when it
    never closes.

    `quote_escapes` says whether `\\'` is read as an escaped quote. Read so, this is the server's own
    answer (`ch_lexer.quoted_end`). Read as a backslash and then the closing quote, it is scanned here:
    that reading is not the server's, so its lexer does not have it."""
    if quote_escapes:
        return quoted_end(text, i)
    j = i + 1
    while j < len(text):
        c, nxt = text[j], text[j + 1:j + 2]
        if c == "\\" and nxt != "'":
            j += 2
            continue
        if c != "'":
            j += 1
            continue
        if nxt != "'":
            return j + 1
        j += 2
    return len(text)


def _literals(sql: str, quote_escapes: bool) -> Iterator[tuple[int, int]]:
    """`(start, end)` of each `'…'` literal of `sql`, in order: the opening quote, and the index after
    the closing one — `len(sql) + 1` for a literal that never closes.

    Where a literal OPENS is the server lexer's answer (`ch_lexer.spans`): an apostrophe inside a
    comment, a quoted identifier, a heredoc or a `‘…’` literal opens nothing. Where it ENDS depends on
    `quote_escapes`, so the lexer is restarted after each end — right after a closing quote, where it
    reads what follows exactly as it reads the start of a text."""
    text, pos = sql + " ", 0
    while pos < len(sql):
        start = next((pos + at for kind, at, _ in spans(text[pos:])
                      if kind == "literal" and text[pos + at] == "'"), None)
        if start is None:
            return
        pos = _literal_end(text, start, quote_escapes)
        yield start, pos


def unterminated(sql: str, quote_escapes: bool = True) -> bool:
    """Does `sql` end still inside a string literal?

    `quote_escapes` says whether `\\'` is read as an escaped quote. That is the ambiguity: a writer
    who ends a Windows path at the close — `'C:\\Users\\'` — writes the same three characters as one
    who means a literal quote, and reading it the second way swallows the terminator. Which reading
    is right is decided by whether the statement still closes.
    """
    return any(end > len(sql) for _, end in _literals(sql, quote_escapes))


def _is_escape(sql: str, i: int, quote_escapes: bool) -> bool:
    """Is the backslash at `i` one ClickHouse decodes to what the writer meant: one of `CH_ESCAPES`
    or `\\xHH`, and `\\'` only while that reading still closes the statement."""
    nxt = sql[i + 1:i + 2]
    hexed = nxt in ("x", "X") and i + 3 < len(sql) and sql[i + 2] in _HEX and sql[i + 3] in _HEX
    return bool(nxt in CH_ESCAPES or hexed) and not (nxt == "'" and not quote_escapes)


def _lone_backslashes(sql: str, start: int, end: int, quote_escapes: bool) -> Iterator[int]:
    """Offsets in `sql[start:end]`, the body of one literal, of each backslash that is not an escape."""
    i = start
    while i < end:
        if sql[i] != "\\":
            i += 1
        elif _is_escape(sql, i, quote_escapes):
            i += 2
        else:
            yield i
            i += 1


def escape_backslashes(sql: str) -> tuple[str, list]:
    """A lone backslash inside a string literal is the writer's, not an escape. Returns (sql, notes).

    Measured live: `Code: 62 … Syntax error: failed at position 217 ('%\\x%')`. The query was asking
    for a Windows path and ClickHouse read `\\x` as the start of a hex escape, found `%` where it
    wanted two hex digits, and refused the whole statement. Where the next character is one of
    a b f n r t v 0 nothing is refused: ClickHouse searches for the control byte, answers 0 rows
    with no error, and the step reads that as absence of activity.

    Only inside literals, and only where the backslash is not one of `CH_ESCAPES` or `\\xHH`: `\\'`,
    `\\\\` and `\\xHH` are left exactly as written, so a caller who escaped correctly is never re-escaped.
    A comment, a quoted identifier, a heredoc and a `‘…’` literal are not touched: the server decodes
    no escape in the last two, and an apostrophe in any of them opens no literal (`_literals`).
    """
    quote_escapes = not (unterminated(sql, quote_escapes=True)
                         and not unterminated(sql, quote_escapes=False))
    out, notes, at = [], [], 0
    for start, end in _literals(sql, quote_escapes):
        for i in _lone_backslashes(sql, start + 1, end - 1, quote_escapes):
            out.append(sql[at:i] + "\\")
            notes.append("\\" + sql[i + 1:i + 2])
            at = i
    return "".join(out) + sql[at:], notes


_HASTOKEN_JOINED = re.compile(
    r"\bhasToken(CaseInsensitive)?\s*\(\s*((?:\w+\.)?(?:indicators|obs_ip|obs_hostname|obs_url|obs_hash|obs_email))"
    r"\s*,\s*('(?:[^'\\]|\\.|'')*')\s*\)", re.I)


def rewrite_hastoken(sql: str) -> tuple[str, list]:
    """`hasToken(obs_ip, 'a.b')` → `has(splitByChar(' ', ifNull(obs_ip, '')), 'a.b')`.

    Only a call the server reads as code: the same text inside a literal is a search term, and
    rewriting it there puts the rewrite's own quotes into that literal; inside a comment or a quoted
    name it is not a call at all."""
    fixed: list = []
    code = code_view(sql, identifiers=False)

    def sub(m):
        ci, col, lit = m.group(1), m.group(2), m.group(3)
        if code[m.start()] != sql[m.start()] or re.fullmatch(r"'[A-Za-z0-9]*'", lit):
            return m.group(0)
        fixed.append(f"hasToken{ci or ''}({col}, {lit})")
        hay = f"ifNull({col}, '')"
        if ci:
            return f"has(splitByChar(' ', lower({hay})), lower({lit}))"
        return f"has(splitByChar(' ', {hay}), {lit})"
    return _HASTOKEN_JOINED.sub(sub, sql), fixed


_TS_LITERAL_RE = re.compile(
    r"'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)(?:\.(\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?'")


def normalise_ts_literals(sql: str, second_precision: bool = False) -> tuple[str, list]:
    """ISO-8601 datetime literals → the only form ClickHouse parses: `'YYYY-MM-DD HH:MM:SS[.ffffff]'`, UTC.

    ClickHouse cannot cast a string carrying a `T` separator or a UTC offset to `DateTime64(6)`. It
    does not coerce and it does not warn — it rejects the statement with code 53 (TYPE_MISMATCH),
    which reaches the agent as a failed step rather than as a hint about the literal.

    Measured on case #89: VERA wrote the incident window as
    `time >= '2026-08-19T08:23:48.000000+00:00'`, was rejected, retried with a space separator but
    kept the offset, was rejected again, retried inside `toDateTime64(...)` — code 6 that time — and
    then stopped. Three queries, zero rows, and the case's evidence note recorded three errors while
    the investigation note recorded nothing at all. Every timestamp the platform hands a model is
    ISO-8601, so this is the shape a model will reach for.

    An offset is CONVERTED, not stripped: dropping `+07:00` would silently shift the window seven
    hours and return a confident wrong answer, which is worse than the error being fixed here.
    `LIKE`/`ILIKE` operands are left alone — there the literal is a search string, not a time.

    `second_precision` is for the PROCESS table, whose `first_seen`/`last_seen` are `DateTime` and
    not `DateTime64(6)`: ClickHouse rejects `'2026-08-26 06:10:08.633'` against a `DateTime` with
    `Cannot convert … to type DateTime`. Measured live, on the same table and the same run as the
    `src_ip` rejection. Dropping the fraction is not a loss of meaning at second granularity: a `>=`
    bound widens by under a second and a `<=` bound still admits the whole second it names. It is
    OFF by default because the events view really is `DateTime64(6)`, and cutting there would
    discard precision the column can hold.

    A literal to the minute gets its `:00`: ClickHouse refuses `'2026-10-22T13:30Z'` with code 41
    (`Cannot parse time component`), on lab 10-22 a Kira statement's whole lake half."""
    changed: list[str] = []

    def fix(m: re.Match) -> str:
        prev = sql[max(0, m.start() - 12):m.start()].rstrip().lower()
        if prev.endswith("like"):
            return m.group(0)
        t = utc.parse(f"{m.group(1)} {m.group(2)}{m.group(4) or ''}")
        if t is None:
            return m.group(0)
        frac = "" if second_precision or not m.group(3) else "." + m.group(3)[:6]
        out = f"'{t:%Y-%m-%d %H:%M:%S}{frac}'"
        if out != m.group(0):
            changed.append(m.group(0))
        return out

    return _TS_LITERAL_RE.sub(fix, sql), changed
