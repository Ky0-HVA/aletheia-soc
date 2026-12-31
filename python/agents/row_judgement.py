"""A task's typed judgement of its own rows, and the cell the verdict rule reads off it. Now the plan writes, beside the task and before any row is seen, which rows bear it out (`bears_if`:
clauses of `query_intent.FilterClause`). Code reads every returned row against them; only that judgement decides the
cell. A task with rows and no judgement is blank. `declared` counts the tagged tasks that carry a usable judgement,
which is how much of the plan this rule can decide at all.

What the judgement cannot see is UNKNOWN, never "none matched": a clause on a column no row carries, no match on a
page the store cut short, or no match when some rows lack a column a clause asks a value of. A clause set that names
no value (`time not_null`) matches any row and judges nothing.
"""
from __future__ import annotations

import ipaddress

from pydantic import TypeAdapter

from agents import case_rows, entity_scope, hypotheses, query_intent
from agents.tools import row_profile

KEY = "bears_if"
JUDGED = "judged"
READ = "read"
BY_VERA = "vera_answer"
CITED_ROWS = 3
_CLAUSES = TypeAdapter(list[query_intent.FilterClause])


def parse(spec) -> list | None:
    """The clauses a task declared, or None: not a non-empty list of filter clauses, or none of them names a value
    (`query_intent.names_subject`)."""
    if not isinstance(spec, list) or not spec:
        return None
    try:
        clauses = [_checked(c) for c in _CLAUSES.validate_python(spec, strict=True)]
    except (ValueError, OverflowError):
        return None
    return clauses if any(query_intent.names_subject(c) for c in clauses) else None


def _real(name: str) -> str:
    return "http_user_agent" if name == "user_agent" else name


def _checked(clause):
    normalized = query_intent._normalize_filter(clause.model_copy(update={"field": _real(clause.field)}), "events")
    return normalized.model_copy(update={"field": clause.field})


def breadth(item: dict) -> dict:
    out = {k: item[k] for k in ("beyond", "before_the_alert", "after_the_alert") if type(item.get(k)) is int}
    if isinstance(item.get(JUDGED), dict):
        out[JUDGED] = item[JUDGED]
    return out


def _rows(data) -> list:
    raw = data.get("rows") or data.get("hits") or data.get("nodes") or data.get("data") or []
    return row_profile.rows_as_dicts(raw if isinstance(raw, list) else [], data.get("columns"))


def handed(task, tid) -> dict:
    """What a task's question carries to the deep dive beside its words: the reading it tests and the clauses the plan
    wrote before any row was seen. {} for a task that tests no reading or declared no clause."""
    t = task if isinstance(task, dict) else {}
    if not tid or not hypotheses.tag(t) or parse(t.get(KEY)) is None:
        return {}
    return {"task": tid, "hypothesis": hypotheses.tag(t), "tests": hypotheses._text(t.get("tests")).lower(), KEY: t[KEY]}


def columns(asked: dict) -> list:
    """The lake's columns an answer to a handed question must carry to be judged: those its clauses read, and the two that
    place a row against the alert."""
    read_by = [query_intent.canonical_field(_real(c.field), "events") for c in parse(asked.get(KEY)) or ()]
    return list(dict.fromkeys([*read_by, "time", "event_id"]))


def read(asked: dict, data, alert, statement) -> dict:
    """VERA's answer to a handed question as TORA's own answer is read: how many rows, where they sit against the alert,
    and what `judge` reads off them. {} for a question that carries no clause, and for an answer of no row, which fills
    no cell."""
    clauses, rows = parse(asked.get(KEY)), _rows(data) if isinstance(data, dict) else []
    if not clauses or not rows:
        return {}
    place = hypotheses.place_rows(rows, alert)
    cut = bool(data.get("truncated")) or limited(statement, len(rows) + case_rows.others(data))
    return {READ: {"hits": len(rows), "beyond_the_alert": place["beyond"], "before_the_alert": place["before"],
                   "after_the_alert": place["after"], JUDGED: judge(clauses, rows, alert, cut=cut)}}


def _answers(report) -> list:
    return [r for r in (report or {}).get("failed_questions") or [] if isinstance(r, dict) and r.get("task")
            and isinstance(r.get(READ), dict)]


def take_answers(answered, report) -> None:
    """Puts what VERA answered on the finding of the task she was asked for, where every reader of its cell looks: a task
    TORA could not run, and one whose rows left the cell blank. `answered`: each (finding, its task, the task's id). By the
    whole question (`handed`) and not by the id: two tasks that ask in the same words share one."""
    for f, task, tid in answered or ():
        asked = handed(task, tid)
        got = [r[READ] for r in _answers(report) if asked and all(r.get(k) == v for k, v in asked.items())]
        if got:
            f[BY_VERA] = got[-1]


def board_cells(breadth, report) -> list:
    """The task cells of VERA's own report, one a task: each breadth task that tests a reading, with her answer on it when
    its question was handed to her too, and each task she alone answered."""
    hers = {(r["task"], r.get("hypothesis"), r.get("tests")): r[READ] for r in _answers(report)}
    cells = []
    for b in breadth or ():
        if not isinstance(b, dict) or not b.get("hypothesis"):
            continue
        told = hers.pop((b.get("task"), b["hypothesis"], b.get("tests")), None)
        cells.append(task_cell(f"task #{b['task']}" if b.get("task") else f"breadth task {b.get('id')}", b["hypothesis"],
                               b.get("tests"), hypotheses.STATE_OF.get(b.get("state"), hypotheses.BLIND),
                               dict(b, hits=b.get("rows"), beyond_the_alert=b.get("beyond"), **({BY_VERA: told} if told else {}))))
    return cells + [task_cell(f"task #{tid}", hid, tests, hypotheses.BLIND, {BY_VERA: told})
                    for (tid, hid, tests), told in hers.items()]


def cited_place(data, alert, cited, leaves) -> dict:
    """Only an unambiguous quote locates a row. A value repeated on the trigger and a later row
    does not prove which one the analyst cited. Keep the query totals separate from the cited subset."""
    hits = {s: [] for s in cited}
    for row in _rows(data):
        for value in hits.keys() & {s.strip() for s in leaves(row)}:
            hits[value].append(row)
    picked = {id(v[0]): v[0] for v in hits.values() if len(v) == 1}
    from agents import evidence_matrix
    rows = list(picked.values())
    return {**hypotheses.place_rows(rows, alert), **_ids(rows),
            "lines": [evidence_matrix._line(row) for row in rows[:CITED_ROWS]],
            "more": max(0, len(rows) - CITED_ROWS)}


def _ids(rows) -> dict:
    """Carry identity only when it covers the whole judged set, even outside the display sample."""
    if rows and all(r.get("event_id") for r in rows):
        return {"event_ids": sorted({str(r["event_id"]) for r in rows})}
    return {}


def declared(tasks, warnings: list | None = None) -> dict:
    """`{tagged_tasks, bears_if_declared}`, the plan ledger step's count: the tasks tagged with a hypothesis, and those
    of them whose `bears_if` parses. A tagged task without one stays blank whatever it returns, so the share is what the
    planner left this rule to decide; `warnings`, when given, gets a line naming the tasks that lack one."""
    tagged = [t for t in tasks or () if isinstance(t, dict) and hypotheses.tag(t)]
    n = sum(1 for t in tagged if parse(t.get(KEY)) is not None)
    if warnings is not None and n < len(tagged):
        warnings.append(f"{len(tagged) - n} of {len(tagged)} tagged TORA task(s) carry no usable `bears_if`: their "
                        f"rows stay blank, whatever they return")
    return {"tagged_tasks": len(tagged), "bears_if_declared": n}


def _column(name: str, keys: set) -> str | None:
    """The row column a clause names: as written, else as the intent compiler spells it (`canonical_field`)."""
    if name in keys:
        return name
    try:
        col = query_intent.canonical_field(_real(name), "events")
    except ValueError:
        return None
    return col if col in keys else None


def _number(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _ordered(a, b):
    """`(a, b)` as two numbers, else two instants, else None."""
    na, nb = _number(a), _number(b)
    if na is not None and nb is not None:
        return na, nb
    ta, tb = entity_scope.parse_ts(a), entity_scope.parse_ts(b)
    return (ta, tb) if ta is not None and tb is not None else None


def _same(field: str, have, want) -> bool:
    if isinstance(want, (int, float)) and _number(have) is not None:
        return _number(have) == _number(want)
    h, w = str(have), str(want)
    return h.casefold() == w.casefold() if field in query_intent.LOWERED else h == w


def _in_net(have, net: str) -> bool:
    try:
        ip, n = ipaddress.ip_address(str(have).strip()), ipaddress.ip_network(str(net), strict=False)
    except ValueError:
        return False
    return ip.version == n.version and ip in n


def holds(c, field: str, v) -> bool:
    """Whether value `v` of column `field` meets clause `c`, as `query_intent._compile_ch_filter` asks the lake: `contains`
    without case (ILIKE), a space-joined column by one of its tokens, an array column by one of its elements."""
    op, want = c.op, c.value
    if op in ("is_null", "not_null"):
        return (v in (None, "", [])) == (op == "is_null")
    if v is None:
        return False
    many = v if isinstance(v, list) else str(v).split(" ") if field in query_intent.SPACE_JOINED else [v]
    if op in ("eq", "in", "neq", "not_in"):
        wants = want if isinstance(want, list) else [want]
        hit = any(_same(field, h, w) for h in many for w in wants)
        return hit if op in ("eq", "in") else not hit
    if op == "contains":
        return any(str(want).casefold() in str(h).casefold() for h in many)
    if op == "has":
        return any(str(h) == str(want) for h in many)
    if op == "cidr":
        return any(_in_net(h, want) for h in many)
    pair = _ordered(v, want)
    if pair is None:
        return False
    return {"gt": pair[0] > pair[1], "gte": pair[0] >= pair[1], "lt": pair[0] < pair[1], "lte": pair[0] <= pair[1]}[op]


def limited(statement, size: int) -> bool:
    """Reaching a SQL LIMIT hides a possible match even when the store returned its full page."""
    from agents import causal_edges
    limit = causal_edges._limit({"statement": str(statement or "").rstrip(" ;\n")})
    return 0 < limit <= size


def judge(clauses, rows, alert, *, cut: bool = False) -> dict:
    """What the rows show under the clauses: `{matched, rows, beyond, cited, more}`, `beyond` the matched rows past the
    events that raised the alert (`hypotheses.rows_beyond_the_alert`); `{unknown: why}` when the rows cannot say."""
    rows = [r for r in rows or () if isinstance(r, dict)]
    if not clauses:
        return {"unknown": "no usable condition"}
    if not rows:
        return {"unknown": "no row in hand to read the clauses against"}
    keys = {k for r in rows for k in r}
    named = [(c, _column(c.field, keys)) for c in clauses]
    absent = [c.field for c, col in named if col is None]
    if absent:
        return {"unknown": f"no row carries {', '.join(dict.fromkeys(absent))}"}
    hit = [r for r in rows if all(holds(c, col, r.get(col)) for c, col in named)]
    if cut and not hit:
        return {"unknown": "no row in hand matched, and the store held more rows than it returned"}
    unread = [c.field for c, col in named
              if c.op not in ("is_null", "not_null") and any(r.get(col) is None for r in rows)]
    if not hit and unread:
        return {"unknown": f"no row matched, and some rows carry no {', '.join(dict.fromkeys(unread))}"}
    place = hypotheses.place_rows(hit, alert) if hit else {"beyond": None, "before": None, "after": None}
    return {"matched": len(hit), "rows": len(rows), **place, **_ids(hit or rows),
            "cited": hit[:CITED_ROWS], "more": max(0, len(hit) - CITED_ROWS),
            **({} if hit else {"examined": rows[:CITED_ROWS]})}


def task_cell(ref: str, hypothesis: str, tests: str, state: str, finding) -> dict:
    """The cell of a task the plan tagged: TORA's answer, and where that one decides nothing, VERA's to the same question
    (`BY_VERA`) when a row of hers matched. "None matched" is not taken from her: the statement is her own, and code cannot
    tell that a matching row could have come back from it."""
    f = finding if isinstance(finding, dict) else {}
    cell = _cell(ref, hypothesis, tests, state, f)
    if cell["decides"] or not isinstance(f.get(BY_VERA), dict):
        return cell
    hers = _cell(ref, hypothesis, tests, hypotheses.ANSWERED, f[BY_VERA])
    return dict(hers, via=hypotheses.VIA_VERA) if hers["decides"] and hers["judged"]["matched"] else cell


def _cell(ref: str, hypothesis: str, tests: str, state: str, f: dict) -> dict:
    """One answer as a cell (`hypotheses.column`). Answered, it decides only on its judgement: a refute task
    whose clauses matched refutes on the matched rows, one whose clauses matched none survived on every row; a support
    task is consistent on the matched rows, or found its prediction absent. With no judgement it is blank."""
    j = f.get(JUDGED)
    held = {"before": f.get("before_the_alert"), "after": f.get("after_the_alert")}
    if state != hypotheses.ANSWERED:
        return hypotheses.column(ref, hypothesis, tests, state, f.get("hits"), f.get("beyond_the_alert"))
    if not isinstance(j, dict) or j.get("unknown") or type(j.get("matched")) is not int:
        return hypotheses.column(ref, hypothesis, tests, state, f.get("hits"), f.get("beyond_the_alert"), judged=False)
    refute = hypotheses._text(tests).lower() == "refute"
    if j["matched"]:
        return dict(hypotheses.column(ref, hypothesis, tests, state, j["matched"], j.get("beyond"),
                                      hypotheses.REFUTED if refute else hypotheses.CONSISTENT,
                                      place=j), judged=j, event_ids=j.get("event_ids") or [])
    return dict(hypotheses.column(ref, hypothesis, tests, state, f.get("hits"), f.get("beyond_the_alert"),
                                  hypotheses.SURVIVED if refute else hypotheses.ABSENT, place=held),
                judged=j, event_ids=j.get("event_ids") or [])
