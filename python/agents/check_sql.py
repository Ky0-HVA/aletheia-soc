"""The lake statements the check catalogue writes, read as a tree — once, for the engine and the gate.

`checks.dispatch` asks, before it hands a check to TORA, whether the lake holds any record of the KIND the
check reads for the tenant in the incident window: a check with no such record is
BLIND, its source named, and never a tested negative. The acceptance gate (`scripts/check-attack-acceptance.py`)
draws the same line on a scenario's mapped rows. Both read "the kind a check reads" here: the conditions of its
statement on `class_uid`/`category_uid`/`activity_id`/`rule_id`, or a column's presence, with every other
condition — the entity, the window, what the record says — taken as holding (`kind_tree`). Where the kind is
there, it asks whether a record of it names the entry in the time the statement reads (`entity_presence`): none,
and the check has no record of the entity — no value could have made it answer, so its zero is no negative either.

The reader models what the catalogue writes — comparisons, IN, LIKE/ILIKE, IS NULL, BETWEEN, AND/OR/NOT,
function calls — and nothing else: a statement it cannot read raises `Unmodelled`, never an empty answer.
"""
from __future__ import annotations

import re

from agents import entity_table

KIND_COLUMNS = frozenset({"class_uid", "category_uid", "activity_id", "rule_id"})
TIME_COLUMNS = ("time", "first_seen", "last_seen", "ingest_ts")
ENTITY_COLUMNS = frozenset(entity_table.COLUMNS) | {"device_ip"}
_NAMED_IN = ENTITY_COLUMNS | {"raw"}
CLAUSES = ("SELECT", "FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT")
TABLES = ("{events}", "{processes}")


class Unmodelled(Exception):
    """A construct this reader does not model: the statement is not read, never read as zero."""


_TOKEN = re.compile(r"""\s*(?:
    (?P<str>'(?:[^'\\]|\\.|'')*') |
    (?P<table>\{(?:events|processes)\}) |
    (?P<num>\d+(?:\.\d+)?)(?![\w]) |
    (?P<id>[A-Za-z_][A-Za-z0-9_]*) |
    (?P<op><=|>=|!=|<>|=|<|>|\(|\)|,|\*|-)
    )""", re.X)


def tokens(text: str) -> list:
    out, i = [], 0
    while i < len(text):
        if text[i:].strip() == "":
            break
        m = _TOKEN.match(text, i)
        if not m or m.end() == i:
            raise Unmodelled(f"cannot read `{text[i:i + 30].strip()}`")
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "str":
            body = val[1:-1]
            val = re.sub(r"\\(.)", r"\1", body.replace("''", "'"))
        elif kind == "num":
            val = float(val) if "." in val else int(val)
        out.append((kind, val))
        i = m.end()
    return out


class Parser:
    def __init__(self, toks: list):
        self.t, self.i = toks, 0

    def peek(self, k: int = 0):
        return self.t[self.i + k] if self.i + k < len(self.t) else (None, None)

    def word(self, *words) -> bool:
        kind, val = self.peek()
        return kind == "id" and str(val).upper() in words

    def take(self, kind=None, val=None):
        tk = self.peek()
        if tk[0] is None or (kind and tk[0] != kind) or (val is not None and tk[1] != val):
            raise Unmodelled(f"expected {val or kind}, read {tk[1]!r}")
        self.i += 1
        return tk

    def expr(self):
        node = self.conj()
        parts = [node]
        while self.word("OR"):
            self.i += 1
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def conj(self):
        parts = [self.neg()]
        while self.word("AND"):
            self.i += 1
            parts.append(self.neg())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def neg(self):
        if self.word("NOT"):
            self.i += 1
            return ("not", self.neg())
        return self.predicate()

    def predicate(self):
        left = self.primary()
        neg = False
        if self.word("NOT") and self.peek(1)[0] == "id" and str(self.peek(1)[1]).upper() in ("IN", "LIKE", "ILIKE", "BETWEEN"):
            self.i += 1
            neg = True
        kind, val = self.peek()
        if kind == "op" and val in ("=", "!=", "<>", "<", ">", "<=", ">="):
            self.i += 1
            return ("cmp", val, left, self.primary())
        if self.word("IN"):
            self.i += 1
            self.take("op", "(")
            items = [self.expr()]
            while self.peek() == ("op", ","):
                self.i += 1
                items.append(self.expr())
            self.take("op", ")")
            return ("in", neg, left, items)
        if self.word("LIKE", "ILIKE"):
            ci = str(self.take()[1]).upper() == "ILIKE"
            return ("like", neg, ci, left, self.primary())
        if self.word("IS"):
            self.i += 1
            isnot = self.word("NOT")
            if isnot:
                self.i += 1
            if not self.word("NULL"):
                raise Unmodelled("IS without NULL")
            self.i += 1
            return ("isnull", isnot, left)
        if self.word("BETWEEN"):
            self.i += 1
            lo = self.primary()
            if not self.word("AND"):
                raise Unmodelled("BETWEEN without AND")
            self.i += 1
            return ("between", neg, left, lo, self.primary())
        return left

    def primary(self):
        kind, val = self.peek()
        if kind == "op" and val == "(":
            self.i += 1
            node = self.expr()
            self.take("op", ")")
            return node
        if kind == "op" and val == "-" and self.peek(1)[0] == "num":
            self.i += 2
            return ("lit", -self.t[self.i - 1][1])
        if kind in ("str", "num"):
            self.i += 1
            return ("lit", val)
        if kind == "op" and val == "*":
            self.i += 1
            return ("star",)
        if kind == "id":
            self.i += 1
            if str(val).upper() == "NULL":
                return ("lit", None)
            if self.peek() == ("op", "("):
                args = self.args()
                params = []
                if self.peek() == ("op", "("):
                    params, args = args, self.args()
                return ("fn", str(val), params, args)
            return ("col", str(val))
        raise Unmodelled(f"unexpected {val!r}")

    def args(self) -> list:
        self.take("op", "(")
        out = []
        if self.peek() != ("op", ")"):
            out.append(self.expr())
            while self.peek() == ("op", ","):
                self.i += 1
                out.append(self.expr())
        self.take("op", ")")
        return out


def parse(toks: list):
    p = Parser(toks)
    node = p.expr()
    if p.i != len(toks):
        raise Unmodelled(f"left unread: {' '.join(str(v) for _k, v in toks[p.i:p.i + 6])}")
    return node


def split_clauses(toks: list) -> dict:
    """{clause: tokens} at depth 0 — the catalogue's statements hold no sub-select."""
    out: dict = {}
    cur, depth = None, 0
    i = 0
    while i < len(toks):
        kind, val = toks[i]
        if kind == "op":
            depth += 1 if val == "(" else -1 if val == ")" else 0
        word = str(val).upper() if kind == "id" else ""
        if depth == 0 and word in CLAUSES:
            if word in ("GROUP", "ORDER"):
                i += 1
            cur = word
            out[cur] = []
        elif cur:
            out[cur].append(toks[i])
        i += 1
    return out


def list_items(toks: list) -> list:
    out, cur, depth = [], [], 0
    for tk in toks:
        if tk[0] == "op":
            depth += 1 if tk[1] == "(" else -1 if tk[1] == ")" else 0
        if depth == 0 and tk == ("op", ","):
            out.append(cur)
            cur = []
        else:
            cur.append(tk)
    if cur:
        out.append(cur)
    return out


def columns_of(node) -> list:
    out: list = []

    def walk(n):
        if isinstance(n, tuple):
            if n and n[0] == "col":
                out.append(n[1])
            for x in n[1:]:
                walk(x)
        elif isinstance(n, list):
            for x in n:
                walk(x)
    walk(node)
    return list(dict.fromkeys(out))


def literals(node) -> list:
    out: list = []

    def walk(n):
        if isinstance(n, tuple):
            if n and n[0] == "lit":
                out.append(n[1])
                return
            for x in n[1:]:
                walk(x)
        elif isinstance(n, list):
            for x in n:
                walk(x)
    walk(node)
    return out


def atoms(node) -> list:
    """The conditions AND/OR/NOT join, each once."""
    if node is None:
        return []
    if node[0] in ("and", "or"):
        return [a for n in node[1] for a in atoms(n)]
    if node[0] == "not":
        return atoms(node[1])
    return [node]


def atom_class(node, value=()) -> str:
    """What one condition of a statement asks: `window` (time), `entity` (the case's entry, by its
    literal `value` — one, or each the statement asks it by), `kind` (which record: class_uid/
    category_uid/activity_id/rule_id, or a column's presence) or `value` (what the record says)."""
    cols = columns_of(node)
    if cols and set(cols) <= set(TIME_COLUMNS):
        return "window"
    want = {str(v).strip().lower() for v in ([value] if isinstance(value, str) else value or ())} - {""}
    if want and cols and set(cols) <= _NAMED_IN and any(
            v is not None and str(v).strip().lower() in want for v in literals(node)):
        return "entity"
    if node[0] == "isnull" or (cols and set(cols) <= KIND_COLUMNS):
        return "kind"
    return "value"


def kind_tree(node, positive: bool = True):
    """The statement's WHERE with every condition but the record kind taken as holding: a condition
    relaxed in place makes the literal it stands in true (under NOT, its negation), as the gate's
    `_holds` relaxes it. True when nothing of the kind is asked (any record), False when nothing can hold,
    else the tree of the kind conditions alone."""
    return relaxed(node, ("kind",), (), positive)


def relaxed(node, keep=("kind",), names=(), positive: bool = True):
    """`kind_tree` keeping the conditions of every class in `keep` (`atom_class`, the entry asked by
    `names`): what the statement asks with the rest taken as holding, so every row it reads holds it."""
    if node is None:
        return True
    k = node[0]
    if k in ("and", "or"):
        kids = [relaxed(n, keep, names, positive) for n in node[1]]
        if k == "and":
            if any(x is False for x in kids):
                return False
            kept = [x for x in kids if x is not True]
            if "entity" in keep:
                kept += [n for n, x in zip(node[1], kids) if x is True and _not_blank_in(n, kept)]
            return True if not kept else kept[0] if len(kept) == 1 else ("and", kept)
        if any(x is True for x in kids):
            return True
        kept = [x for x in kids if x is not False]
        return False if not kept else kept[0] if len(kept) == 1 else ("or", kept)
    if k == "not":
        inner = relaxed(node[1], keep, names, not positive)
        return (not inner) if isinstance(inner, bool) else ("not", inner)
    return node if atom_class(node, names) in keep else positive


def _not_blank_in(node, kept: list) -> bool:
    """Whether `node` says a value a condition in `kept` compares is not blank: a part of that condition, since a blank
    name is a prefix of every one (a workload's `generateName`)."""
    return (node[0] == "cmp" and node[1] == "!=" and node[3] == ("lit", "")
            and any(_text(node[2], _sql_lit) in _text(x, _sql_lit) for x in kept))


def _shown_lit(v) -> str:
    return "NULL" if v is None else f"'{v}'" if isinstance(v, str) else str(v)


def _sql_lit(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, str):
        return "'" + v.replace("\\", "\\\\").replace("'", "''") + "'"
    return str(v)


def _text(node, lit) -> str:
    k = node[0]
    if k == "lit":
        return lit(node[1])
    if k == "col":
        return node[1]
    if k == "star":
        return "*"
    if k in ("and", "or"):
        return "(" + f" {k.upper()} ".join(_text(n, lit) for n in node[1]) + ")"
    if k == "not":
        return "NOT " + _text(node[1], lit)
    if k == "cmp":
        return f"{_text(node[2], lit)} {node[1]} {_text(node[3], lit)}"
    if k == "in":
        return (f"{_text(node[2], lit)} {'NOT ' if node[1] else ''}IN ("
                + ", ".join(_text(n, lit) for n in node[3]) + ")")
    if k == "like":
        return (f"{_text(node[3], lit)} {'NOT ' if node[1] else ''}{'ILIKE' if node[2] else 'LIKE'} "
                f"{_text(node[4], lit)}")
    if k == "isnull":
        return f"{_text(node[2], lit)} IS {'NOT ' if node[1] else ''}NULL"
    if k == "between":
        return (f"{_text(node[2], lit)} {'NOT ' if node[1] else ''}BETWEEN {_text(node[3], lit)} "
                f"AND {_text(node[4], lit)}")
    if k == "fn":
        return f"{node[1]}(" + ", ".join(_text(a, lit) for a in node[3]) + ")"
    return "?"


def source_text(node) -> str:
    """A condition written back for a reader."""
    return _text(node, _shown_lit)


def kind_text(where) -> str:
    """The record a statement reads, for a reader: its kind conditions, or `any record`."""
    got = kind_tree(where)
    if got is True:
        return "any record"
    return "no record (its kind conditions contradict each other)" if got is False else source_text(got)


def _calls(node) -> bool:
    if isinstance(node, tuple):
        return bool(node) and (node[0] == "fn" or any(_calls(x) for x in node[1:]))
    return isinstance(node, list) and any(_calls(x) for x in node)


def where_of(statement: str) -> tuple:
    """(lake table, WHERE tree or None) of one statement the engine wrote."""
    cl = split_clauses(tokens(statement))
    if "SELECT" not in cl or "FROM" not in cl:
        raise Unmodelled("not a SELECT … FROM")
    table = [v for k, v in cl["FROM"] if k == "table"]
    if len(table) != 1 or len(cl["FROM"]) != 1:
        raise Unmodelled("FROM names more than one lake table")
    return table[0], (parse(cl["WHERE"]) if cl.get("WHERE") else None)


def presence(statement: str, lo: str, hi: str) -> dict:
    """The presence probe of one check statement (D10): `{"sql", "kind", "table"}` — how many records of the
    kind it reads the tenant's lake holds between `lo` and `hi` (the incident window, as the engine writes it),
    whatever entity they name and whatever they say. The tool scopes it to the tenant. Raises `Unmodelled` for
    a statement it cannot read, or a kind it would not write as it was written (a function call)."""
    table, where = where_of(statement)
    got = kind_tree(where)
    if got is False:
        raise Unmodelled("its kind conditions contradict each other")
    if got is not True and _calls(got):
        raise Unmodelled("its record kind is a function's result")
    col = "first_seen" if table == "{processes}" else "time"
    cond = f"{col} BETWEEN {_sql_lit(lo)} AND {_sql_lit(hi)}"
    if got is not True:
        cond = f"{_text(got, _sql_lit)} AND {cond}"
    return {"sql": f"SELECT count() AS records FROM {table} WHERE {cond}", "table": table,
            "kind": "any record" if got is True else source_text(got)}


def entity_presence(statement: str, names) -> dict:
    """The entry's presence probe of one check statement: `{"sql", "kind", "table"}` — how many records of the
    kind it reads name the entry, asked by `names` (its value, an account's aliases, a host's own addresses), in
    the time the statement itself reads, whatever they say. Every row the statement can return is one of them, so
    a count of 0 is a zero no value of a record could have changed. Raises `Unmodelled` for a statement it
    cannot read, or one no condition of which names the entry where a row must hold it."""
    table, where = where_of(statement)
    got = relaxed(where, ("kind", "entity", "window"), names)
    if got is False:
        raise Unmodelled("its conditions contradict each other")
    if got is True or not _asks_entity(relaxed(where, ("entity",), names), names):
        raise Unmodelled("no condition every row it reads must hold names the entry")
    return {"sql": f"SELECT count() AS records FROM {table} WHERE {_text(got, _sql_lit)}", "table": table,
            "kind": source_text(got)}


def _asks_entity(node, names, positive: bool = True) -> bool:
    """Whether a condition naming the entry stands outside a NOT in `node`."""
    if not isinstance(node, tuple):
        return False
    if node[0] in ("and", "or"):
        return any(_asks_entity(n, names, positive) for n in node[1])
    if node[0] == "not":
        return _asks_entity(node[1], names, not positive)
    return positive and atom_class(node, names) == "entity"


def selected(node, column: str, positive: bool = True) -> tuple:
    """(values, patterns) a WHERE selects `column` by outside a NOT — equality and IN, LIKE/ILIKE patterns,
    lower-cased: what a row must carry there to be one it reads."""
    vals: list = []
    pats: list = []

    def walk(n, pos: bool) -> None:
        if not isinstance(n, tuple) or not n:
            return
        if n[0] in ("and", "or"):
            for x in n[1]:
                walk(x, pos)
        elif n[0] == "not":
            walk(n[1], not pos)
        elif not pos:
            return
        elif n[0] == "cmp" and n[1] == "=" and ("col", column) in (n[2], n[3]):
            other = n[3] if n[2] == ("col", column) else n[2]
            vals.extend([str(other[1]).lower()] if other[0] == "lit" else [])
        elif n[0] == "in" and not n[1] and n[2] == ("col", column):
            vals.extend(str(x[1]).lower() for x in n[3] if isinstance(x, tuple) and x[0] == "lit")
        elif n[0] == "like" and not n[1] and n[3] == ("col", column) and n[4][0] == "lit":
            pats.append(str(n[4][1]).lower())
    walk(node, positive)
    return vals, pats


def like(pattern: str, value: str) -> bool:
    """Whether a LIKE/ILIKE `pattern` matches `value`, case-folded. A backslash makes the next character literal, as
    the lake reads it (`\\%` is a percent sign, not "anything")."""
    parts = re.findall(r"\\(.)|(.)", str(pattern).lower(), re.S)
    rx = "".join(re.escape(lit) if lit else ".*" if ch == "%" else "." if ch == "_" else re.escape(ch)
                 for lit, ch in parts)
    return re.fullmatch(rx, str(value).lower(), re.S) is not None
