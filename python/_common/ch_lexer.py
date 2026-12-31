"""Where ClickHouse's lexer puts the quoted spans, heredocs and comments of a statement — the one
reading the SQL text checks share: the hunt runner's write-keyword scan, the lake tool's scope check
and rewrites, the offline hunt model.

Every rule is the server's (`src/Parsers/Lexer.cpp` of the ClickHouse the platform runs, 26.3), not
SQL's. A check that reads a statement differently from the server can be walked past: the lake tool
toggled on every `'`, so one `'\\''` — an escaped quote to the server, two literals to the scan — hid
every word after it from the SETTINGS check, and the statement read another tenant's rows.

Dependency-free: the offline gates import it where no runtime package is installed.
"""
from __future__ import annotations

from typing import Iterator

_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_UNICODE_QUOTES = {"\u2018": "\u2019", "\u201c": "\u201d"}
_UNICODE_SPACE = frozenset("\u0085\u00a0\u180e\u2028\u2029\u202f\u205f\u2060\u3000\ufeff"
                           + "".join(map(chr, range(0x2000, 0x200E))))


def quoted_end(sql: str, i: int) -> int:
    """End of the quoted span opening at `i` — a `'` literal, or a `"`/backtick identifier. A backslash
    escapes the next character and a doubled quote is one quote, as ClickHouse reads them. An unclosed
    span runs to the end: the server refuses that statement, so nothing after the quote executes."""
    q, j = sql[i], i + 1
    while j < len(sql):
        if sql[j] == "\\":
            j += 2
        elif sql[j] != q:
            j += 1
        elif sql[j + 1:j + 2] == q:
            j += 2
        else:
            return j + 1
    return len(sql)


def heredoc_end(sql: str, i: int) -> int:
    """End of a `$tag$…$tag$` string opening at `i`, or `i` itself when there is none. The tag is word
    characters, possibly none; without its closing tag a `$` is an ordinary character."""
    tag_end = sql.find("$", i + 1)
    if tag_end < 0 or any(ch not in _WORD for ch in sql[i + 1:tag_end]):
        return i
    tag = sql[i:tag_end + 1]
    close = sql.find(tag, tag_end + 1)
    return i if close < 0 else close + len(tag)


def spans(sql: str) -> Iterator[tuple[str, int, int]]:
    """`(kind, start, end)` of each part of `sql` that is not code, in order: a `literal`, an
    `identifier`, a `heredoc` or a `comment`.

    A comment is `--`, `//`, or `#` followed by a space or `!`, to the end of the line, or a nesting
    `/* … */`; none starts inside a quoted span or a heredoc, and a `$` inside a bare word (`a$b`)
    never starts a heredoc. The one place this reads LESS as code than the server is a number's
    exponent sign followed by `-` (`1e--5`): the server lexes `1e-` there and then refuses that number,
    so the statement never runs."""
    i, n = 0, len(sql)
    while i < n:
        c, pair = sql[i], sql[i:i + 2]
        if c in "'\"`":
            end = quoted_end(sql, i)
            yield ("literal" if c == "'" else "identifier"), i, end
            i = end
            continue
        if c in _UNICODE_QUOTES:
            close = sql.find(_UNICODE_QUOTES[c], i + 1)
            end = n if close < 0 else close + 1
            yield ("literal" if c == "\u2018" else "identifier"), i, end
            i = end
            continue
        if c == "$" and (i == 0 or (sql[i - 1] not in _WORD and sql[i - 1] != "$")):
            end = heredoc_end(sql, i)
            if end > i:
                yield "heredoc", i, end
                i = end
                continue
        if pair in ("--", "//", "# ", "#!"):
            end = sql.find("\n", i)
            end = n if end < 0 else end
        elif pair == "/*":
            depth, end = 1, i + 2
            while end < n and depth:
                if sql[end:end + 2] in ("/*", "*/"):
                    depth += 1 if sql[end] == "/" else -1
                    end += 2
                else:
                    end += 1
        else:
            i += 1
            continue
        yield "comment", i, end
        i = end


def _blank(out: list, sql: str, start: int, end: int) -> None:
    for k in range(start, end):
        if sql[k] != "\n":
            out[k] = " "


def strip_sql_comments(sql: str) -> str:
    """`sql` with every comment blanked to spaces — SAME LENGTH, newlines kept.

    A marker this scan honours and the server does not hides executable text from the write-keyword
    scan; a marker the server honours and this scan does not rejects a hunt for a word in its own
    documentation, and refuses an agent's query for a comparison that never runs.

    QUOTE-AWARE because a blind stripper truncates a literal that legitimately holds a marker —
    `log_clearing` matches on '(…|journalctl --vacuum|…)' — and the dangling quote it leaves pairs with
    the next one in the file, which makes the runner's write-keyword scan permissive.

    BLANKED, not removed, because the server reads a comment as a token separator: removing
    `DROP/**/TABLE` leaves `DROPTABLE`, which `\\bDROP\\b` does not match. Same length also means an
    offset found in the result slices the statement as written.
    """
    out = list(sql)
    for kind, start, end in spans(sql):
        if kind == "comment":
            _blank(out, sql, start, end)
    return "".join(out)


def code_view(sql: str, identifiers: bool = True) -> str:
    """`sql` with only its code left, SAME LENGTH so an offset in it slices the statement as written:
    comments and heredocs blanked, a string literal blanked between its quotes, the Unicode whitespace
    the server skips turned into a space, and a quoted identifier kept as written — or blanked between
    its quotes when `identifiers` is False, for a reader that must not take a name for syntax."""
    out, code_from = list(sql), 0
    for kind, start, end in spans(sql):
        for k in range(code_from, start):
            if sql[k] in _UNICODE_SPACE:
                out[k] = " "
        if kind in ("comment", "heredoc"):
            _blank(out, sql, start, end)
        elif kind == "literal" or not identifiers:
            _blank(out, sql, start + 1, end - 1)
        code_from = end
    for k in range(code_from, len(sql)):
        if sql[k] in _UNICODE_SPACE:
            out[k] = " "
    return "".join(out)
