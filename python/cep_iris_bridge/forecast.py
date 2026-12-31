"""Whether a row an undecided case waits for arrived after the run that asked for it.

An attack reading says what the log shows next, and its test keeps that as clauses on one entity (`run_book`,
`row_judgement`). A run concludes minutes after its alert, and its tests ask up to `WINDOW_AFTER_H` hours past the last
event: a row that arrives in those hours was read by nobody unless some rule fired on it. While the hours last, the
case's open tests are asked again by code, from their own clauses, and a test a new row meets is asked for again by the
road an analyst's redo takes: the run scores the whole matrix, nothing here decides. A row not seen says nothing, and an
answer that cannot be read is asked again the next time; neither is written as evidence. Once per case: a busy machine
meets a wide test every hour."""
from __future__ import annotations

import datetime as dt
import logging
import time

from _common import cache
from agents import case_literals, entity_scope, entity_table, hypotheses, query_intent, row_judgement, run_book
from agents.tools import row_profile

SOURCE = "forecast"
EVERY_S = 1800
LATE_S = 900
ROWS = 50
BUDGET_S = 60
REST_S = 3 * 3600
_NAMES = {"eq", "in", "contains", "has"}
_TURN = {"at": 0, "spent": 0.0}
log = logging.getLogger("aletheia.bridge.forecast")


def open_tests(book: dict) -> dict:
    """`{task id: (its test, its clauses)}` of the attack readings' supporting tests that filled no cell."""
    attacks = {h["id"] for h in book["readings"] if not hypotheses._benign(h.get("benign"))}
    filled = {str(c.get("task_id")) for c in book["cells"]}
    out = {}
    for tid, t in book["tests"].items():
        clauses = row_judgement.parse(t.get("bears_if")) or []
        if t.get("hypothesis") in attacks and t.get("tests") == "support" and t.get("entity") and tid not in filled \
                and any(c.op in _NAMES and query_intent.names_subject(c) for c in clauses):
            out[tid] = (t, clauses)
    return out


def statement(test: dict, clauses: list, lo: str, hi: str) -> str:
    """The rows of the test's entity between `lo` and `hi` that meet its clauses, those that arrived last first; "" when
    a clause or the entity cannot be asked of the events."""
    value = str(test["entity"])
    kinds = ("ip",) if case_literals.canonical_address(value) else ("host", "user")
    cols = [c for k in kinds for c in entity_table.asked_on(k, value)]
    try:
        met = [query_intent._compile_ch_filter(c.model_copy(update={"field": query_intent.canonical_field(
            row_judgement._real(c.field), "events")}), False) for c in clauses]
    except ValueError:
        return ""
    of = entity_scope.predicate(cols, value)
    return f"SELECT * FROM {{events}} WHERE {of} AND {' AND '.join(met)} AND time BETWEEN '{lo}' AND '{hi}' " \
           f"ORDER BY ingest_ts DESC LIMIT {ROWS}" if of else ""


def news(rows: list, alert: dict, since: float) -> bool:
    """Whether a row arrived after `since` (epoch seconds) that is none of the alert's own events, where none such had
    before: a test other rows met already was read by the run, and one more of them is not what it waited for."""
    line = dt.datetime.fromtimestamp(since, dt.timezone.utc).replace(tzinfo=None)
    late = [r for r in rows if (at := entity_scope.parse_ts(r.get("ingest_ts"))) and at > line]
    early = [r for r in rows if r not in late]
    beyond = [hypotheses.place_rows(part, alert)["beyond"] if part else 0 for part in (late, early)]
    return bool(beyond[0]) and beyond[1] == 0 and (len(rows) < ROWS or bool(early))


def due(case_id: int, entry: dict, now: float) -> bool:
    """Whether the case is to be asked now: it holds a conclusion, no forecast asked for a run of it yet, the hours of its
    tests may last, it was not asked in the last `EVERY_S`, and the time this one may cost the sweep is not spent."""
    since = (entry.get("concluded_from_ms") or 0) / 1000
    if not since or now > since + entity_scope.WINDOW_AFTER_H * 3600 + LATE_S + EVERY_S \
            or any(r.get("source") == SOURCE for r in entry.get("requests") or []):
        return False
    key = cache.cache_key("forecast:asked", int(case_id))
    if _TURN["at"] != int(now // EVERY_S):
        _TURN.update(at=int(now // EVERY_S), spent=0.0)
    if _TURN["spent"] >= BUDGET_S or cache.get_json(key):
        return False
    cache.set_json(key, 1, EVERY_S)
    return True


def met(entry: dict, alert: dict, books, query, slow=lambda: False) -> list:
    """The ids of the open tests a new row meets, for a case whose stored verdict is undecided. `query(sql)`: the tenant's
    recent events; none is asked once `slow()`."""
    book = run_book.read(books)
    lo, hi = entity_scope.incident_window(alert)
    if book["unread"] or book["was"].get("verdict") != hypotheses.REVIEW or not hi:
        return []
    out = []
    for tid, (test, clauses) in open_tests(book).items():
        sql = "" if slow() else statement(test, clauses, lo, hi)
        got = query(sql) if sql else None
        if not isinstance(got, dict) or got.get("error"):
            continue
        rows = row_profile.rows_as_dicts(got.get("rows") or [], got.get("columns"))
        if news(rows, alert, entry["concluded_from_ms"] / 1000):
            out.append(tid)
    return out


def ask(case_id: int, entry: dict | None, record, books, send) -> int:
    """One turn of a case whose run ended: how many of its tasks were asked for again. The bridge's own `record(case)` (what
    the store holds of it), `books(case)` (`iris_enrich.run_books`) and `send(case, request)`."""
    started = time.time()
    if not due(case_id, entry or {}, started):
        return 0
    from agents.tools.query_clickhouse import query_clickhouse

    def slow() -> bool:
        return _TURN["spent"] + time.time() - started >= BUDGET_S
    try:
        alert = (record(case_id) or {}).get("alert") or {}
        tids = met(entry, alert, books(case_id), lambda sql: query_clickhouse.func(
            sql=sql, tenant_id=entry["tenant_id"], limit=ROWS, scope="hot"), slow) if alert else []
    except Exception as e:                                        # noqa: BLE001 - asked again at its next turn
        log.warning("[bridge] case %s: its open tests could not be asked again (%r)", case_id, e)
        tids = []
    took = time.time() - started
    if slow():
        log.warning("[bridge] the open tests of undecided cases took %.0f s to ask, the last case #%s; no other is asked "
                    "until the next %d minutes", _TURN["spent"] + took, case_id, EVERY_S // 60)
    _TURN["spent"] += took
    cache.set_json(cache.cache_key("forecast:asked", int(case_id)), 1, int(min(REST_S, EVERY_S * (1 + took))))
    return sum(send(case_id, request(tid)) for tid in tids)


def hand_back(case_id: int, lost: list, state) -> None:
    """The requests of a run that ended without answering them. An analyst's waits again and counts against the day's quota;
    the platform's own ends here: no quota counts it, and sent again it would cost a run each time one dies."""
    for own, then in ((False, "pending"), (True, "unserved")):
        ids = [r["request_id"] for r in lost if (r.get("source") == SOURCE) == own]
        if ids:
            state(case_id, ids, then, reason_code="returned")


def request(tid: str) -> dict:
    """The redo of one task as the store keeps a request (`iris_enrich.record_request`)."""
    return {"anchor_task_id": 0, "generation": int(tid), "source": SOURCE, "target_agent": "tora", "action": "redo",
            "args": str(tid), "requester_login": "", "state": "pending",
            "attribution": "the platform: a log row this task's test waits for arrived after the run"}
