"""Which store a lake statement over `{events}` is asked of, and when a zero from the lake stands.

Two stores hold the events. The lake (`soc.agent_events_all`, Iceberg) stands one Flink commit behind, and holds
nothing of a record its sink could not write. The recent-events table (`soc.agent_events_recent`) is written by
vector-sink within seconds and keeps a row 7 days after it arrived (`query_clickhouse.hot_covers`). A zero from either store is therefore asked again of
the other (AGENTS §4: a zero from one store is not "absent"): the recent table lacks what arrived more than 7 days ago
and what it lost (a sink outage, a rebuild); the lake lacks what its sink lags or dropped. A zero the other store could
not confirm is UNKNOWN, never "no record".

Pure: the caller passes `hot_covers` and the function that runs a statement on a store.
"""
from __future__ import annotations

from _common import utc
from agents import check_sql

HOT, LAKE = "hot", "all"
WORDS = {HOT: "the recent-events table", LAKE: "the lake"}


def _lower(atom) -> object:
    """The lower bound one condition puts on a time column (`check_sql.TIME_COLUMNS`), as written, or None."""
    k = atom[0] if isinstance(atom, tuple) and atom else ""
    if k == "between" and not atom[1] and atom[2][:1] == ("col",) and atom[3][:1] == ("lit",):
        return atom[3][1] if atom[2][1] in check_sql.TIME_COLUMNS else None
    if k != "cmp":
        return None
    op, left, right = atom[1], atom[2], atom[3]
    col, lit = (left, right) if op in (">", ">=") else (right, left) if op in ("<", "<=") else (None, None)
    if col and col[:1] == ("col",) and lit[:1] == ("lit",) and col[1] in check_sql.TIME_COLUMNS:
        return lit[1]
    return None


def _conjuncts(node) -> list:
    """The conditions every row must hold: the WHERE's top-level AND, flattened; never inside an OR or a NOT."""
    if not isinstance(node, tuple) or not node:
        return []
    return [a for n in node[1] for a in _conjuncts(n)] if node[0] == "and" else [node]


def window_floor(statement: str):
    """The earliest time every row `statement` reads must carry — the largest lower bound its WHERE puts on a time
    column outside any OR or NOT (`time >= '…'`, `'…' <= time`, `time BETWEEN '…' AND …`) — as a naive UTC datetime,
    or None when it does not say or the check reader does not model it (a sub-select, a function of the column)."""
    try:
        _table, where = check_sql.where_of(str(statement or ""))
    except check_sql.Unmodelled:
        return None
    got = [utc.parse(b) for b in (_lower(a) for a in _conjuncts(where)) if isinstance(b, str)]
    got = [t.replace(tzinfo=None) for t in got if t is not None]
    return max(got) if got else None


def scope_for(statement: str, covers, held_from: str = "") -> str:
    """HOT when the period `statement` reads starts inside the recent-events table's days (`covers`, i.e.
    `query_clickhouse.hot_covers`), else LAKE. `held_from` is the start of the window code holds the statement to —
    one that names no time of its own, or whose window placeholder code wrote — and is that period's start."""
    start = utc.parse(held_from) if held_from else None
    floor = start.replace(tzinfo=None) if start is not None else window_floor(statement)
    return HOT if floor is not None and covers(floor) else LAKE


def recheck(statement: str, scope: str, matched: int, failed: bool) -> str:
    """The other store a zero must be asked of before it stands — the lake after a zero of the recent-events table,
    that table after a zero of the lake — for a statement over `{events}` that ran; "" otherwise. A positive answer
    from either store needs no second one."""
    if failed or matched or "{events}" not in str(statement or ""):
        return ""
    return {HOT: LAKE, LAKE: HOT}.get(scope, "")


def unconfirmed(why: str, store: str = HOT) -> str:
    """The first store's account when the other (`store`) could not be asked to confirm its zero."""
    return (f"its zero is unconfirmed: {WORDS.get(store, store)}, which can hold rows of this period the other store "
            f"lacks, could not be asked ({' '.join(str(why or '').split()) or 'no reason given'}), so whether the "
            f"records exist is UNKNOWN")


def settle(args: dict, first, invoke, rows_of, step=None):
    """What stands for `first` — `invoke(args)`'s answer on `args["scope"]` (`scope_for`) — once its zero was asked
    again of the other store (`recheck`) with the same `args`: that store's rows; the zero when it has none either; the
    zero marked `degraded` (UNKNOWN, never "no record") when it could not be asked. The caller runs the first ask itself,
    so the payload it sends stays one a reader of its code can check. `rows_of(answer)` is `(rows, error)`; `step`
    (the ledger's) records the second ask."""
    statement, scope = str(args.get("sql") or ""), str(args.get("scope") or "")
    n, err = rows_of(first)
    again = recheck(statement, scope, n, bool(err)) if isinstance(first, dict) else ""
    if not again:
        return first
    second = invoke(dict(args, scope=again))
    got, failed = rows_of(second)
    if step:
        step("query", f"ch_sql ({WORDS[again]}, after a zero of {WORDS[scope]}): {statement}", engine="ch",
             retrieval_source="store_recheck", query=statement, hits=got, error=bool(failed))
    if failed:
        said = unconfirmed(failed, again)
        return dict(first, degraded=f"{first['degraded']} · {said}" if first.get("degraded") else said)
    if not got:
        return first
    said = f"{WORDS[scope]} answered 0 rows; these rows are {WORDS[again]}'s"
    return dict(second, notice=f"{second['notice']} · {said}" if second.get("notice") else said)
