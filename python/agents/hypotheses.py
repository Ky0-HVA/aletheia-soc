"""Competing hypotheses (ACH) — the contract Kira writes, VERA tests and the grader reads, and the
verdict the tests decide (part 2, `verdict`).

Kira used to name ONE hypothesis (`vera_focus`), and nothing anywhere looked for evidence AGAINST it.
Now its plan names 2–4 competing hypotheses, at least one of them benign (a misconfiguration, an admin
doing their job, a scanner the estate runs). Each says what the logs show if it is true (`predicts`) and
what would show it false (`refuted_if`), and every TORA task says which hypothesis it tests, in which
direction. VERA takes the leading hypothesis and the strongest alternative, and must run a test aimed at
the leading one's `refuted_if` before it concludes.

THE CODE JUDGES THE DISCIPLINE, NOT THE PROMPT. A plan offering fewer than two hypotheses, or none on
one side, is recorded on the case as NOT MET. Nothing is invented to make it pass: a missing hypothesis is a
finding about the plan, and a fabricated one would hide it.

The markers below are what the case notes carry and what `scripts/measure-agent-quality.py` reads. That
script runs piped into a pod whose image may predate this module, so it keeps its own copies of them;
`scripts/tests/test_fix_ach_*.py` fails when the two disagree.
"""
from __future__ import annotations

import re

from _common import knowledge
from agents import attack_chains, case_literals, chain_bridge, entity_scope
from agents.tools import row_profile

MIN_HYPOTHESES = 2
MAX_HYPOTHESES = 4
DIRECTIONS = ("support", "refute")

SECTION = "## Hypotheses (ACH)"
DISCIPLINE_MARK = "**Hypothesis discipline:**"
MET, NOT_MET = "MET", "NOT MET"

REFUTATION_SECTION = "## Refutation test"
OUTCOME_MARK = "**Outcome:**"
OUTCOMES = ("survived", "refuted", "not-run")

SEED_PREFIX = "SEED-"
SEED_LABEL = "precedent, not verified"
SEEDS_KEY = "hypothesis_seeds"
MAX_SEED_TASKS = 2
_SEED_NAMED = re.compile(rf"\b{SEED_PREFIX}\d+\b")


def _text(v) -> str:
    return " ".join(str(v or "").split())


def _benign(v) -> bool:
    return v is True or _text(v).lower() in ("true", "yes", "1")


def names_nothing(v) -> bool:
    """Whether a field a plan fills — a task's `hypothesis`, its `entity` — names nothing: text with
    no letter or digit (empty, `-`, `—`), or a word written where there was nothing to write
    (`case_literals.NOT_A_VALUE`: `none`, `N/A`, `null`). The one rule every reader of such a field
    asks, so a task tagged `none` is untagged to the tally, the board and the fan-out alike."""
    t = _text(v)
    return not any(ch.isalnum() for ch in t) or t.lower() in case_literals.NOT_A_VALUE


def is_seed(hid) -> bool:
    """Whether a hypothesis id names a seeded reading: a precedent's suggestion, which no plan ranks and no verdict reads."""
    return _text(hid).upper().startswith(SEED_PREFIX)


def tag(task) -> str:
    """The hypothesis id a task names — "" when it names none (`names_nothing`)."""
    t = _text(task.get("hypothesis")) if isinstance(task, dict) else ""
    return "" if names_nothing(t) else t


MAX_STAGES = 2


def stages(v, most: int | None = MAX_STAGES) -> list:
    """The ATT&CK tactics a reading claims, as the TA codes the chains name (a tactic's name read back to its
    code), at most `most`, in the order written; anything else is dropped."""
    from agents import attack_chains
    out: list = []
    for x in (v if isinstance(v, list) else [v] if v else []):
        code = attack_chains.tactic_code(x)
        if code in attack_chains.TACTIC_NAMES and code not in out:
            out.append(code)
    return out[:most]


def normalise(plan: dict) -> list:
    """The plan's hypotheses, in Kira's order (its ranking), as
    `{id, claim, benign, predicts, refuted_if}`, and `stages` on a malicious reading that claims any
    (`stages`): the playbook checks that look for them are opened by code to test it (`checks.reading_openings`).
    `stages_dropped` are the ones it claims past MAX_STAGES: no check is opened for them, and their logs are needed.
    `earlier` marks one an earlier run tested and this plan left out (`run_book.taken_up`).
    An entry that is not an object or carries no claim is dropped here and counted by `discipline`, and so is a seed the
    plan copied in (`is_seed`): the plan ranks its own readings. An entry with no id — or one that names nothing
    (`names_nothing`) — is labelled by its position, which names it without inventing anything about it."""
    raw = (plan or {}).get("hypotheses")
    out, seen = [], set()
    for i, h in enumerate(raw if isinstance(raw, list) else [], 1):
        if not isinstance(h, dict) or not _text(h.get("claim")) or is_seed(h.get("id")):
            continue
        hid = ("" if names_nothing(h.get("id")) else _text(h.get("id"))) or f"H{i}"
        while hid in seen:
            hid += "'"
        seen.add(hid)
        out.append({"id": hid, "claim": _text(h.get("claim")), "benign": _benign(h.get("benign")),
                    "predicts": _text(h.get("predicts")), "refuted_if": _text(h.get("refuted_if"))})
        claimed = [] if out[-1]["benign"] else stages([*stages(h.get("stages"), None), *stages(h.get("stages_dropped"), None)], None)
        if claimed:
            out[-1]["stages"] = claimed[:MAX_STAGES]
            if claimed[MAX_STAGES:]:
                out[-1]["stages_dropped"] = claimed[MAX_STAGES:]
        if h.get("earlier") is True:
            out[-1]["earlier"] = True
    return out


def _task_test(task: dict, ids: set) -> tuple:
    """(hypothesis id, direction) a task tests, or (None, why not) when it tests none of them."""
    hid, direction = tag(task), _text(task.get("tests")).lower()
    if not hid:
        return None, "untagged"
    if hid not in ids:
        return None, f"a TORA task names hypothesis {hid!r}, which the plan does not have"
    if direction not in DIRECTIONS:
        return None, f"a TORA task on {hid} says neither support nor refute"
    return hid, direction


def refutes(task, hid: str) -> bool:
    """Whether `task` is tagged as a test that would show hypothesis `hid` false — read the way the
    tally reads every task."""
    return isinstance(task, dict) and _task_test(task, {hid}) == (hid, "refute")


def without_history_refutes(plan: dict, tasks: list) -> list:
    """`tasks` with the tag off each one that asks an entity's past (`when`, its own or its intent's) to refute a malicious reading of `plan`. It still runs, and tests no reading."""
    attack = {h["id"] for h in normalise(plan) if not h["benign"]}

    def past(t: dict) -> bool:
        intent = t.get("intent") if isinstance(t.get("intent"), dict) else {}
        return entity_scope.BEFORE in (_text(t.get("when")).lower(), _text(intent.get("when")).lower())
    return [{k: v for k, v in t.items() if k not in ("hypothesis", "tests")}
            if isinstance(t, dict) and past(t) and any(refutes(t, h) for h in attack) else t for t in tasks]


def lead_without_refute_task(plan: dict) -> dict | None:
    """The leading hypothesis when no task of the plan tries to refute it; None when one does, or
    when the plan ranks none. `discipline` names it when the re-ask did not meet it; MET/NOT MET never
    reads it."""
    hyps = normalise(plan)
    if not hyps or any(refutes(t, hyps[0]["id"]) for t in (plan or {}).get("tora_tasks") or []):
        return None
    return hyps[0]


def _tally_tasks(plan: dict, ids: list) -> tuple:
    """({id: {"support": n, "refute": n}}, warnings) over the plan's TORA tasks."""
    tally = {i: {d: 0 for d in DIRECTIONS} for i in ids}
    warnings, untagged = [], 0
    for t in (plan or {}).get("tora_tasks") or []:
        if is_seed(tag(t)):
            continue
        hid, what = _task_test(t, set(ids)) if isinstance(t, dict) else (None, "")
        if hid:
            tally[hid][what] += 1
            continue
        untagged += what == "untagged"
        if what and what != "untagged":
            warnings.append(what)
    if untagged:
        warnings.append(f"{untagged} TORA task{'s name' if untagged != 1 else ' names'} no hypothesis")
    return tally, warnings


def discipline(plan: dict) -> dict:
    """Judge the plan's hypotheses. Returns

        {"met": bool, "problems": [...], "warnings": [...], "hypotheses": [...],
         "leading": dict | None, "alternative": dict | None, "tasks": {id: {"support": n, "refute": n}}}
    `problems` say why it is not met; `warnings` name everything else a reader should know (a
    hypothesis with no test condition, a task tagged with an id no hypothesis has, an untagged task,
    more than `MAX_HYPOTHESES` offered, a leading hypothesis no task tries to refute — which Kira's
    re-ask asks the planner for, `lead_without_refute_task`) without changing the verdict.

    The leading hypothesis is Kira's first. The strongest alternative is the highest-ranked one on the
    OTHER side of benign/malicious, so VERA always weighs the reading that would clear the alert
    against the one that would escalate it; with no such hypothesis it is simply the second."""
    raw = (plan or {}).get("hypotheses")
    hyps = normalise(plan)
    problems, warnings = [], []
    if not isinstance(raw, list):
        problems.append("the plan names no hypotheses")
    elif len(hyps) < len(raw):
        ranked_seeds = sum(1 for h in raw if isinstance(h, dict) and is_seed(h.get("id")))
        if ranked_seeds:
            warnings.append(f"{ranked_seeds} precedent seed(s) ranked as the plan's own reading: dropped, a seed is tested "
                            f"beside the readings and decides nothing")
        if len(raw) - len(hyps) > ranked_seeds:
            none = len(raw) - len(hyps) - ranked_seeds
            warnings.append(f"{none} hypothesis entr{'y' if none == 1 else 'ies'} carried no claim and were dropped")
    own = [h for h in hyps if not h.get("earlier")]
    if len(own) > MAX_HYPOTHESES:
        warnings.append(f"{len(own)} hypotheses offered; the first {MAX_HYPOTHESES} are kept")
        hyps = [h for h in hyps if h.get("earlier") or h in own[:MAX_HYPOTHESES]]
    if isinstance(raw, list) and len(hyps) < MIN_HYPOTHESES:
        problems.append(f"{len(hyps)} hypothesis{'es' if len(hyps) != 1 else ''} — at least "
                        f"{MIN_HYPOTHESES} must compete")
    if hyps and not any(h["benign"] for h in hyps):
        problems.append("no benign hypothesis — nothing competes with the malicious reading")
    if hyps and all(h["benign"] for h in hyps):
        problems.append("no malicious hypothesis — nothing looks for the attack")
    for h in hyps:
        missing = [k for k in ("predicts", "refuted_if") if not h[k]]
        if missing:
            warnings.append(f"{h['id']} states no {' and no '.join(missing)}")

    tally, task_warnings = _tally_tasks(plan, [h["id"] for h in hyps])
    warnings += task_warnings

    leading = hyps[0] if hyps else None
    alternative = None
    if leading:
        alternative = next((h for h in hyps[1:] if h["benign"] != leading["benign"]),
                           hyps[1] if len(hyps) > 1 else None)
    if lead_without_refute_task(plan):
        warnings.append(f"the leading hypothesis {leading['id']} has no refute task — no TORA "
                        f"task looks for what would show it false")
    met = not problems
    return {"met": met, "problems": problems, "warnings": warnings, "hypotheses": hyps,
            "leading": leading, "alternative": alternative, "tasks": tally}


def verdict_line(result: dict) -> str:
    """The one line the Triage note carries and the grader reads."""
    if result.get("met"):
        return f"{DISCIPLINE_MARK} {MET}"
    return f"{DISCIPLINE_MARK} {NOT_MET} — " + "; ".join(result.get("problems") or ["no reason recorded"])


EXONERATING_VERDICTS = {"FP", "FP_DISMISSED", "FALSE_POSITIVE", "BENIGN", "BENIGN_ENV",
                        "NOT_AN_INCIDENT", "CLOSE", "CLOSED", "NO_ACTION"}
_GRAVE_SEVERITIES = ("Fatal", "Critical", "High")


def _read_back(ref: dict, rows: int, campaign: bool) -> str:
    """Why a refutation test's rows did not leave what was detected, "" when they did (`exoneration_gap`): none is
    another event than the alert's own, or, on an umbrella, none is an event after the alert that no detection of the
    case fired on."""
    if type(ref.get("independent")) is int and ref["independent"] == 0:
        return (f"its test returned only the events that raised the alert — none of its {rows} row(s) "
                f"carries an event id other than theirs or a time before the first of them, so the test "
                f"read the alert back instead of testing it")
    if campaign and type(ref.get("independent_after")) is int and ref["independent_after"] == 0:
        return (f"none of its test's {rows} row(s) is an event after the alert other than the ones the campaign's "
                f"detections fired on: a member detection's event, or a row from before the alert, shows what was "
                f"detected or what came earlier, not that the detections are false")
    return ""


def exoneration_gap(report: dict, *, campaign: bool, severity: str) -> str:
    """Why this report's dismissal does not stand — "" when it stands or dismisses nothing. On those cases the
    dismissal stands when the case's own records show no attack technique (`observed_techniques`,
    read by the platform off the alert and the rows, not the model's claim) and the leading
    hypothesis's refutation test ran, returned rows and points AWAY from an incident — the malicious
    lead refuted, or the benign lead survived. An umbrella's reason must also quote a value those rows
    returned (`refutation.cited`).

    The rows must also reach past the events that raised the alert (`refutation.independent`,
    `rows_beyond_the_alert`): a test that returned only those re-read the alert and cannot show it
    false.

    On an umbrella a member detection's event is a row past the alert (`place_rows`), so `independent` no longer
    says the test left the case's own detections. There the rows must hold one dated after the alert that no
    detection of the case fired on (`refutation.independent_after`, the count the benign side reads, `counts`):
    a test that returned only member detections' events read the campaign back. One that returned only rows from
    before the alert, or rows with no time, is refused by the same count: stricter than before members counted."""
    verdict = str(report.get("proposed_verdict") or report.get("verdict") or "").strip().upper()
    if verdict not in EXONERATING_VERDICTS:
        return ""
    grave = "a [CAMPAIGN] umbrella" if campaign else (
        f"a {severity} detection" if severity in _GRAVE_SEVERITIES else "")
    if not grave:
        return ""
    ref = report.get("refutation") if isinstance(report.get("refutation"), dict) else {}
    rows = int(ref.get("rows") or 0)
    outcome = str(ref.get("outcome") or "")
    shown = [o for o in report.get("observed_techniques") or [] if isinstance(o, dict) and o.get("technique")]
    steps = [_text(s).lower() for s in (report.get(VERDICT_RULE) or {}).get("announced") or ()]
    if steps and not campaign and all(_text(o.get("line")) and any(_text(o["line"]).lower() in s for s in steps) for o in shown):
        return ""
    if shown:
        how = ("the case's own records show " + "; ".join(
            f"{o['technique']} {_text(o.get('what'))}".strip() for o in shown[:3])
            + f" (`{_text(shown[0].get('line'))}`)")
    elif ref.get("error"):
        how = "its test query failed"
    elif not ref.get("query"):
        how = "no test of it ran"
    elif rows <= 0:
        how = "its test ran and returned no rows"
    elif _read_back(ref, rows, campaign):
        how = _read_back(ref, rows, campaign)
    elif outcome not in OUTCOMES[:2] or not isinstance(ref.get("benign"), bool):
        how = "its test returned rows that the report never judged"
    elif (outcome == OUTCOMES[1]) == ref["benign"]:
        how = (f"the {'benign' if ref['benign'] else 'malicious'} leading hypothesis {outcome} its "
               f"test, so the rows point toward an incident, not away from one")
    elif campaign and not ref.get("cited"):
        how = "its reason quotes no value the test's rows returned beyond the entity it searched"
    else:
        return ""
    return (f"Proposed `{verdict}` on {grave}, downgraded to REVIEW by the platform: a dismissal there "
            f"needs no attack technique in the case's own records, and the leading hypothesis's "
            f"refutation test to have run, returned rows beyond the events that raised the alert and "
            f"pointed away from an incident"
            + (", with the reason quoting what those rows returned" if campaign else "")
            + f"; {how}. The analyst decides, and can still close it as `{verdict}`.")


ANSWERED, NEGATIVE, BLIND = "answered", "negative", "blind"
SURVIVED, REFUTED = OUTCOMES[0], OUTCOMES[1]
CONSISTENT, ABSENT, SILENT = "consistent", "absent", "silent"
UNDECLARED = "undeclared"
VIA_VERA = "vera"
TP, FP, REVIEW = "TP", "FP", "REVIEW"
STATE_OF = {"rows": ANSWERED, "tested-negative": NEGATIVE}
VERDICT_RULE, MODEL_VERDICT = "verdict_rule", "model_verdict"
MAX_OPENED = 2
OPENED_PREFIX = "X"


def rows_beyond_the_alert(data, alert) -> int | None:
    """How many of a test's rows are NOT the events that raised the alert — None when its rows do not
    say. `data` is a tool's result (`rows`/`hits`/`nodes`/`data`, with `columns`) or a list of rows;
    `alert` the case's record, or a dispatch payload carrying it under `alert` with the members beside
    it. The alert's events are the ones the alert the case was opened on fired on (`entity_scope.
    alert_events`). A row is another event when it
    carries an `event_id` none of them does, outside the time a CEP step matched unnamed events in; a row
    with no id is told by its time: one dated before the second the first of those events happened in, after
    the second the last did (an alert that names none of its events ends when it is dated), or in none of
    their seconds when the alert names them all, is another. Lab #124: the test of "prior login history
    from both IPs" returned the two logins that raised the alert, and the dismissal stood on them.

    When each of those events is one process with its command line (`alert_events`' `processes`: a vendor
    detection names the process it fired on), a row with a command line is told by that identity first:
    another command line, or the same one on another host, is another process; the same one is the alert's
    own only in the second that process ran. Its event id, rule and the detection's own time do not decide: a
    Falcon detection and its process's launch record are two records of one event. What that process wrote, a
    registry value or a file, is another event though it is dated in the same second.

    The name of an event's type decides nothing (`entity_scope.told_from`)."""
    return place_rows(data, alert)["beyond"]


def place_rows(data, alert, *, witnesses=None, own: dict | None = None) -> dict:
    """Where a test's rows sit against the events that raised the alert: `{"beyond", "before", "after"}`. `beyond` is
    `rows_beyond_the_alert`'s count. Of those rows, `before` are dated wholly before the second the first of those events
    happened in, and `after` dated wholly past it; a row with no time, or one whose times run across that second (a lake
    aggregate's `first_seen`..`last_seen` over the alert), is neither: where it sits is unknown. All None when the rows
    do not say. A row in that very second is neither: it may be one of those events.

    In a campaign the events are the opening alert's with the members that are it firing again (`entity_scope.
    alert_events`), so the event of a member at another stage or on another entity is `beyond`, and `before` when it is
    dated so. It is never `after`: `after` is read by the benign side alone (`counts`), and an event a detection of the
    case fired on is no evidence that the case is benign. A row is `after` when it is dated past the first second of
    the alert's own events AND is another event than every detection's (`alert_events`' `every`). That is the count it
    was before members counted at all, but for one case: a row dated between the events of an older member that counts
    (another stage or entity, its events before the alert's) and the alert's was `after` then and is `before` now, so
    it no longer counts for a benign reading on its own. The alert is the detection the case was opened on, not the
    earliest event folded into it.

    `own`: `entity_scope.alert_events(alert)` when the caller has read it already. Telling a campaign's members from
    its alert asks the grouping's reader of every member record, so a caller that places many tests' rows against one
    case (`evidence_matrix.fill`) reads it once."""
    a = alert if isinstance(alert, dict) else {}
    if isinstance(data, dict):
        raw, columns = (data.get("rows") or data.get("hits") or data.get("nodes") or data.get("data")
                        or []), data.get("columns")
    elif isinstance(data, list):
        raw, columns = data, None
    else:
        return {"beyond": None, "before": None, "after": None}
    rows = row_profile.rows_as_dicts(raw if isinstance(raw, list) else [], columns)
    own = own if own is not None else entity_scope.alert_events(a)
    ctx = entity_scope.told_from(own, own["first"], own["last"])
    every = own["every"]
    fired = entity_scope.told_from(every, every["first"], every["last"]) if every else None
    first = ctx["first"]
    beyond = told = before = after = 0
    for r in rows:
        said, other, seen = entity_scope.row_beyond(r, ctx)
        told += said
        beyond += other
        if other and witnesses is not None:
            witnesses.append(r)
        if other and seen and first is not None:
            before += seen[-1] < first
            after += seen[0] > first and (fired is None or entity_scope.row_beyond(r, fired)[1])
    if not (beyond or (rows and told == len(rows))):
        return {"beyond": None, "before": None, "after": None}
    return {"beyond": beyond, "before": before, "after": after}


def _count(v) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def rests_on_knowledge(cell) -> bool:
    """Whether a cell names an item of the knowledge store or a seed, or carries one's id. Knowledge suggests what to test
    and is never what a test found: only a log line of this case fills a cell."""
    return isinstance(cell, dict) and (
        knowledge.names_an_item(cell.get("ref")) or knowledge.names_an_item(cell.get("hypothesis"))
        or bool(_SEED_NAMED.search(_text(cell.get("ref"))))
        or any(cell.get(k) for k in ("record_id", "knowledge_id", "kb_ref")))


def column(ref: str, hypothesis: str, tests: str, state: str, rows=0, beyond=None,
           outcome: str = "", weight: int = 1, weight_tier: str = "", primary: bool = True,
           judged: bool = True, place: dict | None = None, history: bool = False, alone: bool = False) -> dict:
    """One cell of the matrix: a test the investigation ran (`ref`), the hypothesis it bears on and in
    which direction, how it ended (`ANSWERED`, `NEGATIVE`, `BLIND`), its rows, how many reach past the
    alert (`beyond`, None when its rows do not say) and, for a judged test, the judgement (`outcome`).
    `cell` is how it bears — a refute test that matched refutes, one that matched nothing it survived; a
    support test that matched is consistent, one that matched nothing found its prediction absent — and
    `decides` whether it counts: a cell on rows past the alert. Every other cell is blank, and so is one whose
    `ref` names an item of the knowledge store (`rests_on_knowledge`) or a seed. A check code ran is judged by its declared bearing.

    `place` is where the rows sit against the alert (`place_rows`): every caller that holds the rows passes it, and a cell
    without it is the abstract form fixtures write. `history` is a read code declared to stand on what was seen before the
    window (`evidence_matrix.reads_history`, the known environment's history check, the backward hunt). Both feed `counts`.

    `alone` is a check's declaration that its line is proof by itself (`evidence_matrix.problems`): the cell counts
    with no row past the alert, and carries `alone` when that is what it rests on."""
    n = _count(rows)
    tests = _text(tests).lower()
    said = _text(outcome).lower()
    if (state not in (ANSWERED, NEGATIVE) or tests not in DIRECTIONS or said == OUTCOMES[2]
            or (not judged and state == ANSWERED)
            or knowledge.names_an_item(ref) or _SEED_NAMED.search(_text(ref))):
        cell = SILENT
    elif said in (SURVIVED, REFUTED, CONSISTENT, ABSENT):
        cell = said
    elif tests == "refute":
        cell = REFUTED if state == ANSWERED else SURVIVED
    else:
        cell = CONSISTENT if state == ANSWERED else ABSENT
    b = beyond if type(beyond) is int else None
    out = {"ref": _text(ref), "hypothesis": _text(hypothesis), "tests": tests, "state": state,
           "rows": n, "beyond": b, "cell": cell, "decides": cell != SILENT and n > 0 and bool(b),
           "weight": max(1, int(weight or 1)), "weight_tier": str(weight_tier or ""), "primary": bool(primary)}
    if isinstance(place, dict):
        out.update(placed=True, before=_int_or_none(place.get("before")), after=_int_or_none(place.get("after")))
    if history:
        out["history"] = True
    if alone and cell != SILENT and n > 0 and not b:
        out.update(decides=True, alone=True)
    return out


def _int_or_none(v):
    return v if type(v) is int else None


def favours_benign(cell, benign: bool) -> bool:
    """Whether a cell bears toward the benign side: it supports a benign reading, or refutes a malicious one."""
    c = cell.get("cell") if isinstance(cell, dict) else ""
    return c in (SURVIVED, CONSISTENT) if benign else c == REFUTED


def counts(cell, benign: bool) -> bool:
    """Whether a deciding cell counts toward its reading's score and its elimination: the one rule every reader of the
    matrix asks.

    A cell bearing toward an attack counts on any row past the alert's own events, before the alert too (the attack's
    preparation). One bearing toward the benign side counts only on rows past the second the alert began in
    (`place_rows`' `after`), or on a read code declared to stand on history (`history`, which may support a benign
    reading and never refute an attack: AGENTS.md §4): benign rows before the alert alone, undated rows, an aggregate
    that runs across the alert, or the events a campaign's member detections fired on (`place_rows`), are a link of a
    chain (`chain_score`), not evidence on their own. A cell `chain_score`
    found to be a step of the business chain that runs through the alert (`explained`) adds nothing to the score, and
    still keeps its attack reading from elimination (`eliminated`).

    A declared history read can support a benign reading. It cannot refute an attack, even when
    its aggregate includes later rows. `chain_score` reads the same row as
    `unplaced` and builds no link of either chain from it, so such a row is attack evidence here and no step there."""
    if (not isinstance(cell, dict) or not cell.get("decides") or cell.get("explained")
            or cell.get("duplicate") or cell.get("chain_context")):
        return False
    if not favours_benign(cell, benign):
        return True
    after = cell.get("after") if cell.get("placed") else None
    past = type(after) is int and after > 0
    if benign:
        return bool(cell.get("history")) or past or not cell.get("placed")
    return not cell.get("history") and (past or not cell.get("placed"))


def refutation_columns(block) -> list:
    """VERA's refutation test (`refutation`) as the matrix reads it: one cell, on the leading hypothesis it tested.
    [] when no hypothesis was tested."""
    b = block if isinstance(block, dict) else {}
    if not _text(b.get("hypothesis")):
        return []
    ran = bool(_text(b.get("query")) or b.get("kind")) and not (b.get("error") or b.get("error_kind"))
    n = _count(b.get("rows"))
    state = (ANSWERED if n else NEGATIVE) if ran else BLIND
    cited = bool(b.get("cited"))
    place = ({"before": b.get("independent_before"), "after": b.get("independent_after")}
             if "independent_after" in b else None)
    position = b.get("cited_place", place)
    beyond = position.get("beyond") if "cited_place" in b and isinstance(position, dict) else b.get("independent")
    cell = column("VERA's refutation test", b["hypothesis"], "refute", state, n, beyond,
                  str(b.get("outcome") or "") if cited else "", judged=cited, place=position)
    if isinstance(position, dict) and position.get("event_ids"):
        cell["event_ids"] = position["event_ids"]
    if b.get("claim"):
        cell["q"] = b["claim"]
        cell["via"] = VIA_VERA
    if cited and isinstance(position, dict) and position.get("lines"):
        cell["cites"] = {"lines": position["lines"], "more": position.get("more", 0)}
    return [cell]


def opened(chain, uncovered=()) -> list:
    """Readings the evidence opens that the plan did not rank (expansion), at most
    `MAX_OPENED`: a stage of the chain only a recorded line shows — no detection on the case declares it
    (`attack_chains.chain_of_reason`) — and a detection that fired on the case's entities in the window
    that no query examined, whose stage the chain lacks (`uncovered`: `[{rule, rows, tactics}]`). Each
    is malicious, carries the line that opened it, and is tested like any other reading: in this run its
    cells are blank, so it wins nothing and keeps a dismissal from standing over it."""
    ch = chain if isinstance(chain, dict) else {}
    out: list = []
    seen = {s.get("tactic") for s in ch.get("stages") or [] if isinstance(s, dict)}
    for s in ch.get("stages") or []:
        if isinstance(s, dict) and not s.get("detections") and s.get("observed"):
            o = s["observed"][0]
            out.append({"claim": f"{s.get('name')} ({s.get('tactic')}) is a further stage of this attack",
                        "opened_by": f"{o.get('technique')} {_text(o.get('what'))}: `{_text(o.get('line'))}`"})
    for g in uncovered or ():
        tacs = [t for t in (g.get("tactics") or []) if t not in seen] if isinstance(g, dict) else []
        if tacs:
            seen.update(tacs)
            out.append({"claim": f"`{g.get('rule')}` on the same entities is a further stage of this attack "
                                 f"({', '.join(tacs)})",
                        "opened_by": f"`{g.get('rule')}` ×{g.get('rows')} fired on the case's entities in the "
                                     f"window and no query examined it"})
    return [{"id": f"{OPENED_PREFIX}{i}", "benign": False, "predicts": "", "refuted_if": "", **h}
            for i, h in enumerate(out[:MAX_OPENED], 1)]


def alone_said(c: dict) -> str:
    """What a cell that counts with no row past the alert (`column`'s `alone`) rests on, in the words of every reader."""
    return (("the alert's own event" if c["beyond"] == 0 else "they do not say whether they are the alert's own event")
            + ", and the check declares such a line proof by itself")


def _said(c: dict, benign: bool | None = None) -> str:
    """One cell as a reason names it: what ran, how it bore, on how many rows, how many past the alert, and, on a reading
    of side `benign`, why a deciding cell does not count (`counts`)."""
    if benign is not None and c.get("decides") and not counts(c, benign):
        why = ("the linked restart or job is context, with no additional attack weight" if c.get("chain_context") else
               "another check already counted these events" if c.get("duplicate") else
               "a step of the business chain that runs through the alert (`scope.chains`): it adds nothing to the score "
               "and still keeps the reading from elimination" if c.get("explained") else
               "a read of history, which may support a benign reading and never refutes an attack"
               if c.get("history") and not benign else
               "benign rows dated before the alert, undated, an aggregate across it, or events a member detection fired "
               "on: a link of a chain, not evidence on their own")
        return f"{c['ref']} {c['cell']} on {c['rows']} row(s), held — {why}"
    if c.get(UNDECLARED) and not c.get("decides"):
        return (f"{c['ref']} — no test: {c['rows']} row(s), and the task declares no `bears_if`, so it bears on no "
                f"reading and is not counted as a blank")
    if c["state"] == BLIND:
        return f"{c['ref']} — blank: no store answered it as written, or it failed"
    if c["state"] == NEGATIVE:
        return f"{c['ref']} — blank: it matched nothing"
    if c["cell"] == SILENT:
        return (f"{c['ref']} — blank: {c['rows']} row(s), and no typed judgement (a task's `bears_if`, or a value "
                f"of its rows the reason cites) said what they show")
    past = (alone_said(c) if c.get("alone")
            else f"{c['beyond']} of them past the events that raised the alert" if c["beyond"]
            else "blank: none of them past the events that raised the alert" if c["beyond"] == 0
            else "blank: they do not say whether they are the alert's own events")
    asked = ", asked again by VERA," if c.get("via") == VIA_VERA and c.get("task_id") else ""
    return f"{c['ref']}{asked} {c['cell']} on {c['rows']} row(s), {past}"


def _reading(r: dict) -> str:
    return f"{r['id']} ({'benign' if r['benign'] else 'malicious'})"


def _standing(r: dict) -> str:
    """Where one reading stands, as a reason names it: what eliminated it, what supports it, its blanks."""
    if not r["cells"]:
        return f"{_reading(r)}: no test" + (f" — opened by {r['opened_by']}" if r.get("opened_by") else "")
    if r["refuted"]:
        hit = [c for c in r["cells"] if counts(c, r["benign"]) and eliminates(c, r["benign"])][0]
        return f"{_reading(r)} eliminated — {_said(hit)}"
    down = (f" (ranked down by {r['demoted']} on the model's own refutation, which never eliminates an attack nor "
            f"outweighs a line code ran)"
            if r.get("demoted") else "")
    return (f"{_reading(r)} supported by {r['score']}{down} — " + "; ".join(_said(c, r["benign"]) for c in r["cells"]))


def eliminates(cell, benign: bool) -> bool:
    """Whether `cell` can eliminate its reading: a deciding refutation, and for a malicious reading one a test code
    ran decided (`by == "code"`). The model's own `refuted`, or a task it read, sets a malicious reading aside for
    the ranking but never eliminates it: refuting an attack needs independent evidence the mechanism did not
    happen (AGENTS.md §4)."""
    return (isinstance(cell, dict) and bool(cell.get("decides")) and cell.get("cell") == REFUTED
            and (benign or cell.get("by") == "code"))


def eliminated(cells, benign: bool) -> bool:
    """Whether a reading's cells eliminate it for good: one cell `eliminates` it, and for a malicious reading no
    deciding cell still supports it. A line that bears the attack out keeps it standing whatever else refutes it
    (AGENTS.md §4, "show me evidence")."""
    decided = [c for c in cells or () if isinstance(c, dict) and c.get("decides") and not c.get("announced")]
    return any(eliminates(c, benign) for c in decided if counts(c, benign)) and (
        benign or not any(c.get("cell") in (SURVIVED, CONSISTENT) for c in decided))


def _independent(cells: list, benign: bool) -> list:
    """One event can support a reading only once, even across two checks. Keep the stronger
    observation and show the duplicate in the matrix. Never infer identity from a partial page."""
    seen, repeated = set(), set()
    for c in sorted(cells, key=lambda x: (x.get("by") == "code", x.get("weight", 1)), reverse=True):
        if not counts(c, benign) or c["cell"] not in (SURVIVED, CONSISTENT):
            continue
        keys = set(c.get("event_ids") or ())
        unit = None if benign or c.get("by") != "code" or not c.get("check") else (
            c["check"], c.get("entity"), c.get("unit_index"), c.get("mechanism") or "")
        if (keys and keys <= seen) or (unit and unit in seen):
            repeated.add(id(c))
        seen.update(keys, {unit} if unit else ())
    return [dict(c, duplicate=True) if id(c) in repeated else c for c in cells]


def _blanks(cells: list) -> list:
    """A reading's blank cells: the tests aimed at it that decide nothing."""
    return [c for c in cells if not c["decides"] and not c.get(UNDECLARED)]


def _matrix_row(h: dict, cells: list) -> dict:
    """The row of reading `h` over `cells`: the one scorer of the matrix, for a ranked reading (`_build_matrix_rows`) and
    for the attack side of the case (`attack_side`) alike."""
    benign = _benign(h.get("benign"))
    cells = _independent(cells, benign)
    counted = [c for c in cells if counts(c, benign)]
    pos = [c for c in counted if c["cell"] in (SURVIVED, CONSISTENT)]
    tiered_pos = [c for c in pos if str(c.get("weight_tier") or "") in ("E2", "E3")]
    refuted = eliminated(cells, benign)
    demoted = sum(int(c.get("weight") or 1) for c in counted
                  if c["cell"] == REFUTED and not benign and c.get("by") != "code")
    support = sum(int(c.get("weight") or 1) for c in pos)
    floor = sum(int(c.get("weight") or 1) for c in pos if c.get("by") == "code")
    r = {
        "id": _text(h["id"]), "claim": _text(h.get("claim")), "benign": benign, "cells": cells,
        "refuted": refuted, "eliminated": refuted, "demoted": demoted,
        "score": 0 if refuted else max(floor, support - demoted),
        "blank": len(_blanks(cells)),
        "held": sum(1 for c in cells if c["decides"] and not counts(c, benign)),
        "primary_blank": sum(1 for c in _blanks(cells) if c.get("primary", True)),
        "has_weighted_mal": (not benign) and any(bool(c.get("weight_tier")) for c in pos),
        "max_mal_weight": 0 if (refuted or benign) else max((int(c.get("weight") or 1) for c in pos), default=0),
        "max_tiered_mal_weight": 0 if (refuted or benign) else max((int(c.get("weight") or 1) for c in tiered_pos), default=0),
        "vetoed_by_exploit": False,
    }
    r["effective_score"] = r["score"]
    if h.get("opened_by"):
        r["opened_by"] = _text(h["opened_by"])
    if h.get("entry"):
        r["entry"] = True
    if h.get("stages"):
        r["stages"] = [str(t) for t in h["stages"]]
    return r


def _build_matrix_rows(hyps, cols: list) -> list[dict]:
    matrix: list[dict] = []
    for h in hyps or []:
        if (not isinstance(h, dict) or not _text(h.get("id")) or is_seed(h.get("id")) or h.get("seeded")
                or any(r["id"] == _text(h["id"]) for r in matrix)):
            continue
        matrix.append(_matrix_row(h, [c for c in cols if c.get("hypothesis") == _text(h["id"])]))
    return matrix


ATTACK_SIDE = "attack side"


def _stands_for_attack(r: dict) -> bool:
    """Whether row `r` is an attack reading that stands on support of its own: malicious, with a score, and not the
    backward hunt's pair (`entry`), which asks where the attack began and is never a contender. A reading a test code
    ran refuted, and one the model's own refutation set aside (`outcomes`' `set-aside`), score 0: what speaks against
    one attack's mechanism is no evidence about another's, so neither gives the case's attack side anything."""
    return not r["benign"] and not r.get("entry") and r["score"] > 0


def _unit_of(cell: dict) -> tuple:
    """What makes two cells one observation filed under two readings: the unit of the check that answered
    (`evidence_matrix._scope_proof`'s key: its place in the record, the check, the entity, the stage) and the bearing read
    off it (direction, and the `ref` that names the fact and its value). `evidence_matrix._bear` writes one such cell on
    every reading that takes the bearing, and `chain_bridge.expand` copies one onto its joint reading."""
    return tuple(cell.get(k) for k in ("unit_index", "check", "entity", "stage", "tests", "ref"))


def _proof_first(cell: dict) -> bool:
    """Sort key that puts a line of the tiers the floor asks for (`meets_attack_floor`: E2, E3) ahead of the rest."""
    return str(cell.get("weight_tier") or "") not in ("E2", "E3")


def _joined(standing: list) -> dict:
    """The deciding cells of the `standing` attack readings as one row of the matrix's own scorer (`_matrix_row`), each
    observation once. A cell another reading already gave (`_unit_of`) is left out; within one reading every cell stays.
    The scorer counts one event once and, of two lines of the same weight on it, keeps the one it meets first
    (`_independent`): a line of the tiers the floor asks for goes first, so an untiered line of another reading on the
    same event does not take the proof's place. `readings` names the readings a cell was taken from, in the order given."""
    cells, made, seen = [], [], set()
    for r in standing:
        mine = [c for c in r["cells"] if c.get("decides")]
        fresh = [c for c in mine if _unit_of(c) not in seen]
        seen.update(_unit_of(c) for c in mine)
        cells += fresh
        if fresh:
            made.append(r["id"])
    side = _matrix_row({"id": ATTACK_SIDE, "benign": False, "claim": "the attack readings of the case, together"},
                       sorted(cells, key=_proof_first))
    return dict(side, readings=made)


def attack_side(rows) -> dict:
    """The attack side of the case, as one row of the matrix: the standing malicious readings among `rows` read
    together (`_joined`), and never less than the strongest of them read alone.

    Which reading a cell supports and whether the case is an attack are two questions. A plan that names its stages has a
    line of each stage filed under the reading that claims it, and a line no reading claims opens a reading of its own
    (`evidence_matrix._takers`, `_stage_reading`): the attack is then spread over several rows, and the floor asked of one
    row is asked of a part. Everything that asks whether the attack reaches the floor asks this row.

    Standing is a reading with support of its own (`_stands_for_attack`): one eliminated, refuted by a test code ran or
    set aside by the model's refutation scores 0 and gives nothing here, as it gives no other reading anything.

    Reading the rows together can also lose: the model's own refutation of one standing reading is subtracted from the
    whole row, and an event two readings hold counts once. What speaks against one attack's mechanism is no evidence
    about another's, so the side is the joined row unless the strongest standing reading (the most support, ties as
    `_attack_rank` names them) is stronger alone, compared by the floor first (`meets_attack_floor`) and the score
    second. Then that reading's own row is the side and `readings` names it alone: the case is decided as that reading
    decides it. `readings` otherwise names the readings a cell was taken from, in the order of `rows`."""
    standing = [r for r in rows or () if _stands_for_attack(r)]
    side = _joined(standing)
    alone = min(standing, key=lambda r: (-r["effective_score"], _attack_rank(r)), default=None)
    if alone and (meets_attack_floor(alone), alone["effective_score"]) > (meets_attack_floor(side), side["effective_score"]):
        return dict(alone, readings=[alone["id"]])
    return side


def meets_attack_floor(row: dict) -> bool:
    """The weighted evidence floor shared by attribution and the verdict (other vetoes still apply). Asked of the attack
    side of the case (`attack_side`), never of one reading of several."""
    return row["score"] >= 3 and row["max_tiered_mal_weight"] >= 2


def scope_witnesses(readings, columns) -> list:
    """Only scored, independent observations can confirm scope. Rank the checks as the board does.
    A weak clue can corroborate a stronger one but never establishes a stage or affected asset by itself.
    The floor is the case's (`attack_side`): once it is met, the counted cells of the readings the side was made from
    witness, and those of a reading that meets the floor alone. A reading the side left out (the side is its strongest
    reading alone) confirms nothing on that side's floor."""
    rows = _build_matrix_rows(readings, columns)
    side = attack_side(rows)
    made = set(side["readings"]) if meets_attack_floor(side) else set()
    return [c for r in rows if _stands_for_attack(r) and (r["id"] in made or meets_attack_floor(r))
            for c in r["cells"] if c.get("by") == "code" and c.get("cell") in (CONSISTENT, SURVIVED)
            and c.get("weight_tier") in ("E2", "E3") and not c.get("history") and counts(c, False)]


def _attack_rank(r: dict) -> tuple:
    """The order in which attack readings tied on score are named: the earliest stage a reading claims
    (`attack_chains.TACTIC_ORDER`), then its id. Never the plan's order, which the model chose."""
    order = attack_chains.TACTIC_ORDER
    first = min((order.index(t) for t in r.get("stages") or () if t in order), default=len(order))
    return not r.get("bridge"), first, r["id"]


def _mal_w(r: dict, weighted_regime: bool) -> int:
    return int(r.get("max_tiered_mal_weight") or 0) if weighted_regime else int(r.get("max_mal_weight") or 0)


def _apply_exploit_veto(matrix: list[dict], alive: list[dict], side: dict, *, weighted_regime: bool = True) -> None:
    """V2: Confirmed E3 (weight >= 4) or corroborating E2 exploit (tiered weight >= 2 and score >= 3), on the case's
    attack side (`attack_side`) or on one attack reading alone, zeros benign history/KE effective scores so
    maintenance/history consistency cannot override exploit proof."""
    exploit_confirmed = any(
        _mal_w(r, weighted_regime) >= 4 or (_mal_w(r, weighted_regime) >= 2 and r["score"] >= 3)
        for r in (side, *(r for r in alive if not r["benign"])))
    if not exploit_confirmed:
        return
    for r in matrix:
        if r["benign"]:
            r["effective_score"] = 0
            r["vetoed_by_exploit"] = True


def _side_said(side: dict, w: dict) -> str:
    """How a reason names what leads for the attack: the one reading, or, when cells of several readings made the side,
    the side with each of them, what they hold together and the reading the attack is named by."""
    if len(side["readings"]) < 2:
        return _reading(w)
    return (f"the attack side of the case ({' + '.join(side['readings'])}, {side['effective_score']} together), "
            f"named by {_reading(w)},")


def _leaders(alive: list, side: dict) -> tuple[list, int]:
    """`(lead, best)`: the readings that lead, in the order of `alive`, and the score the lead is held by. The attack
    competes as one (`attack_side`) with each benign reading. Higher, the standing attack readings with the most support
    of their own lead; level with the best benign reading, those and it (a tie across sides); lower, the benign
    reading or readings with the most."""
    att = side["effective_score"]
    ben = max((r["effective_score"] for r in alive if r["benign"]), default=0)
    top = max((r["effective_score"] for r in alive if not r["benign"]), default=0)
    lead = [r for r in alive if r["effective_score"] == (ben if r["benign"] else top)
            and (ben >= att if r["benign"] else att >= ben)]
    return lead, max(att, ben)


def _tie_said(lead: list, side: dict) -> str:
    """The two sides of a tie as its reason names them: each reading, the attack readings as their side when several
    made it."""
    mal = [r for r in lead if not r["benign"]]
    if not mal or len(side["readings"]) < 2:
        return " and ".join(_reading(r) for r in lead)
    return " and ".join([_side_said(side, min(mal, key=_attack_rank)).rstrip(","),
                         *(_reading(r) for r in lead if r["benign"])])


def _one_event_unconfirmed(row: dict, weighted_regime: bool) -> bool:
    """Whether `row` leaves a chain that claims several stages from one self-cited event unconfirmed: no E3 exploit check
    and fewer than two stages with a counted line of their own, or, in the weighted regime, no E2/E3 line at all."""
    mal_w = _mal_w(row, weighted_regime)
    pos = [c for c in row["cells"] if counts(c, False) and c["cell"] in (SURVIVED, CONSISTENT)]
    confirmed_stages = {str(c.get("stage") or "") for c in pos if c.get("stage")}
    return (len(confirmed_stages) < 2 and mal_w < 4) or (weighted_regime and mal_w < 2)


def _malicious_caution(w: dict, side: dict, ch: dict, stages: list, why: str, every: str,
                       *, weighted_regime: bool = False) -> tuple[str, str] | None:
    """Return `(clause, reason)` if `stage-uncited` or V1 novelty-floor veto blocks TP, else None. The floor is asked of
    the case's attack side (`side`, `attack_side`); `w` is the reading the attack is named by. What a single self-cited
    event must show beside it is asked of the side and of `w` read alone, and either answers: an event two readings hold
    counts once on the side, which can leave it a stage short of what `w` confirms by itself."""
    bare = [s for s in stages if not s.get("cited")]
    if bare:
        return ("stage-uncited", f"{why}; but the chain of attack does not rest on lines: " + "; ".join(
            f"{s.get('name')} ({s.get('tactic')}), declared by "
            + (", ".join(f"`{d}`" for d in s.get("detections") or []) or "a detection")
            + ", has no collected log line on the case" for s in bare))
    mal_w = _mal_w(side, weighted_regime)
    named = _side_said(side, w)
    if (weighted_regime or side["has_weighted_mal"]) and not meets_attack_floor(side):
        return ("novelty-floor-veto",
                f"{named} leads on novelty/weak signals only (score={side['score']}, "
                f"max_tiered_weight={mal_w}); V1 requires >=3 weighted score and E2/E3 proof — {every}")
    if ch.get("single_event_multi_stage") and all(_one_event_unconfirmed(r, weighted_regime) for r in (side, w)):
        return ("novelty-floor-veto",
                f"{named} claims multiple stages from a single self-cited event without an E3 "
                f"exploit check or independent second-stage confirmation — {every}")
    return None


def _attack_chain_guard(alive: list, sc: dict):
    """The attack reading an interleaved case concludes on: None unless `chain_score` found an attack chain with evidence of its own (`independent`) inside or beside a
    business chain that runs through the alert (`lead == "both"`); then the standing attack reading with the most
    support, ties named as `_attack_rank` names them, or {} when none is supported. A business chain, however long,
    never outweighs such an attack. With no business chain through the alert nothing of the chain's making competes,
    and the cells decide as before."""
    ch = sc.get("chains") if isinstance(sc, dict) else None
    att = ch.get("attack") if isinstance(ch, dict) else None
    if not (isinstance(att, dict) and att.get("independent") and ch.get("lead") == "both"):
        return None
    mal = [r for r in alive if not r["benign"]]
    top = max((r["effective_score"] for r in mal), default=0)
    return min((r for r in mal if r["effective_score"] == top), key=_attack_rank) if top else {}


def _chains_said(sc: dict) -> str:
    """What `chain_score` read of the case's chains, as the reason ends with it; "" when it read none."""
    ch = sc.get("chains") if isinstance(sc, dict) else None
    return f"; chains: {_text(ch.get('why'))}" if isinstance(ch, dict) and ch.get("why") else ""


def _gaps_that_hold(sc: dict) -> list:
    """What the scope could not read and an attack reading of the case needs (`evidence_matrix._holds_dismissal`): the
    blind spots that say so or say nothing of it. The others are gaps the report names, and no reason to hold a dismissal
    back. The session's own list (`chains.business.blind`) repeats the same units, each judged here once; what it holds
    beside them, a read cut at its row limit, holds."""
    spots = [b for b in sc.get("unverified_blind_spots") or () if isinstance(b, dict)]
    units = tuple(f"`{c.get('check')}` @ {b.get('id')} (" for b in spots for c in b.get("checks") or () if c.get("check"))
    session = (sc.get("chains") or {}).get("business") or {}
    return ([b for b in spots if b.get("holds_dismissal", True)]
            + [x for x in session.get("blind") or () if not str(x).startswith(units)])


def _gaps_named(sc: dict) -> str:
    """The blind spots of the scope that say why they are blind (`note`, on an entity), named in the reason of the
    verdict they hold back: an account never asked is said, not folded into "unresolved scope"."""
    named = [f"`{b['entity']}`: {b['note']}" for b in sc.get("unverified_blind_spots") or ()
             if isinstance(b, dict) and b.get("entity") and b.get("note")]
    return (" Not asked: " + "; ".join(dict.fromkeys(named)) + ".") if named else ""


def _tp_conclusion_scope(w: dict, sc: dict) -> str:
    """How far a TP's scope was measured, a label beside the verdict that never changes it. Full only when the scope
    map is present and every stage after the alert, on its own entity, was answered by some check
    (`later_stages_answered`, `evidence_matrix._every_stage_answered`). A scope `assess_scope` did not build (none, the
    matrix-failure fallback, VERA's own tamper or lifecycle flags) carries no `later_stages_answered`: SCOPE_UNMEASURED."""
    if sc.get("blocked_attack_confirmed") or sc.get("trigger_assessment") == "CONTAINED_OR_BLOCKED_ATTEMPT":
        return "CONTAINED_OR_BLOCKED_ATTEMPT"
    if "later_stages_answered" not in sc:
        return "SCOPE_UNMEASURED"
    secondary_gaps = any(not c.get("primary", True) for c in _blanks(w["cells"]))
    if secondary_gaps or sc.get("unverified_blind_spots") or sc.get("pending_scope") or sc.get("later_stages_answered") is not True:
        return "CONFIRMED_PRIMARY_SCOPE_WITH_GAPS"
    return "CONFIRMED_FULL_SCOPE"


def verdict(hyps, columns, chain=None, *, stopped: str = "", scope: dict | None = None) -> dict:
    """The verdict the matrix decides (`_decided`). `stopped`: the deep dive ended without a conclusion, so no test of its
    own is read as settled, and the verdict is REVIEW — unless the case is an attack on the cells code ran alone, which a
    stop does not put in doubt: that TP stands, named by those cells, and what the stop left untested is a gap of its
    scope."""
    got = _decided(hyps, columns, chain, scope)
    if not _text(stopped):
        return got
    code = [c for c in columns or [] if isinstance(c, dict) and c.get("by") == "code"]
    alone = _decided(hyps, code, chain, scope)
    if got["verdict"] == TP == alone["verdict"]:
        full = got["conclusion_scope"] == "CONFIRMED_FULL_SCOPE"
        return dict(alone, matrix=got["matrix"], reason=f"{alone['reason']}; the deep dive stopped without a conclusion (`{_text(stopped)}`): the "
                                f"checks code ran show the attack without it, and what it was still to test is open",
                    conclusion_scope="CONFIRMED_PRIMARY_SCOPE_WITH_GAPS" if full else got["conclusion_scope"])
    return dict({k: v for k, v in got.items() if k not in ("attack_side", "tied_with")}, verdict=REVIEW, clause="stopped",
                reason=f"the deep dive stopped without a conclusion (`{_text(stopped)}`), so no test it ran is read as settled",
                winner="", conclusion_scope="")


def _decided(hyps, columns, chain=None, scope: dict | None = None) -> dict:
    """The verdict the matrix decides: `{"verdict", "clause", "reason", "winner", "matrix", "stages",
    "claimed", "conclusion_scope"}` (weighted & 5-veto aware).

    Each reading's deciding cells are those on rows past the alert, or on a line proof by itself (`column`). One that refutes it
    eliminates the reading; its score is the weighted sum of tests survived/consistent.
    Which reading a cell supports is the row's; whether the case is an attack is asked of the attack side of the case
    (`attack_side`: the standing attack readings' deciding cells together, each observation once, and never less than
    the strongest of them read alone). The side competes with each benign reading for the lead, and clears the floors
    below; `winner` is the standing attack reading with the most support of its own, readings level with it under
    `tied_with`. When cells of several readings made the side the
    reason names them and what they hold together, and the result carries `attack_side`: `{"readings", "score",
    "max_tiered_mal_weight"}`.
    V2 zeros benign effective scores when confirmed E2/E3 exploit evidence stands. V1 holds weak
    novelty-only or single-event multi-stage leads at REVIEW (`novelty-floor-veto`). V0/V3 hold benign
    dismissals when tamper indicators or `never_benign_dismissal` stand. V4 scopes blank-cell counting to
    primary entities once exploit proof (`score >= 3`, `E2/E3`) clears and records `conclusion_scope`
    (`_tp_conclusion_scope`: CONTAINED_OR_BLOCKED_ATTEMPT, CONFIRMED_FULL_SCOPE, CONFIRMED_PRIMARY_SCOPE_WITH_GAPS or
    SCOPE_UNMEASURED on a TP; contained or empty otherwise)."""
    cols = [c for c in columns or [] if isinstance(c, dict) and not rests_on_knowledge(c)]
    ch = chain if isinstance(chain, dict) else {}
    sc = scope if isinstance(scope, dict) else {}
    tested = {c.get("hypothesis") for c in cols if c.get("by") == "code" and c.get("decides")}
    extra = [h for h in sc.get("new_readings") or [] if isinstance(h, dict) and h.get("id") in tested
             and _text(h.get("id")).startswith(f"{OPENED_PREFIX}-") and h.get("benign") is False]
    hyps = [*(hyps or []), *extra]
    matrix = _build_matrix_rows(hyps, cols)
    eligible = [c for r in matrix if not r["refuted"] and not r.get("entry") for c in r["cells"]]
    added, support = chain_bridge.expand(hyps or [], eligible, sc)
    for h in added:
        joint = _build_matrix_rows([h], support)[0]
        matrix.append(dict(joint, bridge=h["bridge"]))
    stages = [s for s in ch.get("stages") or [] if isinstance(s, dict)]
    claimed = [s for s in ch.get("claimed") or [] if isinstance(s, dict)]
    out = {"matrix": matrix, "winner": "", "conclusion_scope": "",
           "stages": [{"tactic": s.get("tactic"), "name": s.get("name"), "cited": bool(s.get("cited")),
                       "lines": int(s.get("lines") or 0), "detections": list(s.get("detections") or [])}
                      for s in stages],
           "claimed": [{"tactic": s.get("tactic"), "name": s.get("name")} for s in claimed]}

    def said(v: str, clause: str, reason: str, winner: str = "", c_scope: str = "") -> dict:
        return dict(out, verdict=v, clause=clause, reason=reason, winner=winner, conclusion_scope=c_scope)

    ranked = [r for r in matrix if not r.get("entry")]
    if not ranked:
        return said(REVIEW, "no-hypotheses", "the plan ranked no hypotheses, so no test was aimed at a "
                                             "reading of the alert")
    every = "; ".join(_standing(r) for r in matrix)
    alive = [r for r in ranked if not r["refuted"]]
    if not alive:
        return said(REVIEW, "all-eliminated", f"every reading was eliminated on rows past the alert, so the "
                                              f"readings do not cover what the rows show — {every}")
    weighted_regime = (
        scope is not None
        or any(bool(c.get("weight_tier")) for r in matrix for c in r["cells"])
    )
    side = attack_side(alive)
    if len(side["readings"]) > 1:
        out["attack_side"] = {k: side[k] for k in ("readings", "score", "max_tiered_mal_weight")}
    _apply_exploit_veto(matrix, alive, side, weighted_regime=weighted_regime)
    every += _chains_said(sc)
    guard = _attack_chain_guard(alive, sc)
    if guard == {}:
        return said(REVIEW, "attack-chain-standing", f"an attack chain stands on evidence of its own beside the business "
                                                     f"chain, and no attack reading is supported — {every}")
    w, tp_clause = guard, "interleaved"
    if guard is None:
        w, tp_clause = None, "malicious-wins"
        lead, best = _leaders(alive, side)
        if not best:
            return said(REVIEW, "undecided", f"no reading is supported on rows past the events that raised the "
                                             f"alert — {every}")
        if len({r["benign"] for r in lead}) > 1:
            return said(REVIEW, "tie", f"{_tie_said(lead, side)} are supported alike, by {best} "
                                       f"each, and the test that tells them apart has not run — {every}")
        w = min(lead, key=_attack_rank)
        if len(lead) > 1 and w["benign"]:
            w = min(lead, key=lambda r: r["blank"])
            out["tied_with"] = [r["id"] for r in lead if r is not w]
        elif len(lead) > 1:
            out["tied_with"] = [r["id"] for r in lead if r is not w]
            every = (f"{' and '.join(_reading(r) for r in lead)} are attack readings supported alike, by "
                     f"{w['effective_score']} each: the case is an attack, which one is not told apart yet — {every}")
    held = w if w["benign"] else side
    used_blank = w["primary_blank"] if (not w["benign"] and held["score"] >= 3 and _mal_w(held, weighted_regime) >= 2) else w["blank"]
    if used_blank > held["effective_score"]:
        return said(REVIEW, "mostly-blank", f"{_reading(w)} leads, but more of its cells are blank than "
                                            f"decide — {every}", w["id"])
    who = _reading(w) if w["benign"] else _side_said(side, w)
    own = [c["ref"] for c in held["cells"] if c.get("alone") and counts(c, held["benign"])]
    past = (f"test(s) past the alert or on a line proof by itself ({', '.join(own)})" if own else "test(s) past the alert")
    why = (f"{who} wins on {held['effective_score']} {past}, and no such test eliminated it — {every}"
           if guard is None else
           f"{who} leads on independent attack evidence during the session. "
           f"Authorization of the surrounding work remains UNKNOWN — {every}")
    if not w["benign"]:
        caution = _malicious_caution(w, side, ch, stages, why, every, weighted_regime=weighted_regime)
        if caution:
            return said(REVIEW, caution[0], caution[1], w["id"])
        aside = ("; the report also claims " + ", ".join(f"{s.get('name')} ({s.get('tactic')})" for s in claimed)
                 + ", which no collected line shows — not a stage of the chain") if claimed else ""
        if w.get("bridge"):
            tp_clause = "bridged-chain"
            why = f"{w['claim']}. Linked impact {w['bridge']['impact']}. " + why
        return said(TP, tp_clause, why + aside, w["id"], _tp_conclusion_scope(w, sc))
    open_ = [r for r in matrix if not r["eliminated"] and not r["benign"]]
    if open_:
        return said(REVIEW, "malicious-standing",
                    f"{why}; but {', '.join(_reading(r) for r in open_)} was not eliminated, and a dismissal "
                    f"needs every malicious reading eliminated", w["id"])
    if sc.get("tamper_veto"):
        return said(REVIEW, "tamper-veto",
                    f"{why}; but V0 log/sensor tamper indicators prevent benign dismissal — {every}", w["id"])
    from agents import announced_work
    work = sc.get("work") or {}
    whole = bool(work) and not work["open"]
    looked = announced_work.nothing_followed(work, sc) if whole else sc.get("ruled_out_channels")
    if (not any(not r["benign"] for r in ranked)
            or (sc.get("trigger_assessment") == "UNVERIFIED_TELEMETRY_GAP" and not looked)
            or sc.get("never_benign_dismissal") or _gaps_that_hold(sc) or sc.get("confirmed_scope")
            or sc.get("pending_scope") or sc.get("blocked_attack_confirmed")
            or sc.get("trigger_assessment") in ("CONFIRMED_MALICIOUS", "CONTAINED_OR_BLOCKED_ATTEMPT")):
        return said(REVIEW, "scope-veto",
                    f"{why}. Unresolved scope, missing telemetry or attack activity prevents dismissal."
                    + _gaps_named(sc), w["id"])
    if whole:
        out["announced"] = [s["line"] for s in work["steps"]]
    return said(FP, "benign-wins", why, w["id"])


def apply(report: dict, got: dict) -> dict:
    """`report` with the verdict `got` decided: `proposed_verdict` is the rule's, the model's own word
    is kept as `model_verdict` (the first time the rule applies to it), and the decision rides as
    `verdict_rule`, with the attack readings level with its winner (`tied_with`) when there are any. A REVIEW's reason
    leads `evidence_gap`, which the no-conclusion notice reads first, replacing the reason an earlier application put
    there; a stop's own gap already says why."""
    rep = dict(report or {})
    prior = rep.get(VERDICT_RULE) if isinstance(rep.get(VERDICT_RULE), dict) else {}
    model = (_text(rep.get(MODEL_VERDICT)).upper() if MODEL_VERDICT in rep
             else _text(rep.get("proposed_verdict") or rep.get("verdict")).upper())
    gap = _text(rep.get("evidence_gap"))
    if prior.get("gap") and prior["gap"] in gap:
        gap = _text(gap.replace(prior["gap"], ""))
    line = (f"REVIEW by the platform's verdict rule (`{got['clause']}`): {got['reason']}. The model "
            f"proposed `{model or 'no verdict'}`." if got["verdict"] == REVIEW and got["clause"] != "stopped"
            else "")
    rep[MODEL_VERDICT] = model
    rep["proposed_verdict"] = got["verdict"]
    rep[VERDICT_RULE] = {**{k: got.get(k) for k in ("verdict", "clause", "reason", "winner", "matrix",
                                                    "stages", "claimed", "conclusion_scope")},
                         **({k: got[k] for k in ("attack_side", "announced") if got.get(k)}),
                         **({"tied_with": list(got["tied_with"])} if got.get("tied_with") else {}),
                         "model": model, "gap": line}
    if line or gap:
        rep["evidence_gap"] = " ".join(x for x in (line, gap) if x)
    else:
        rep.pop("evidence_gap", None)
    return rep


def left_open(report: dict) -> str:
    """What the notice over a report whose deep dive reached no conclusion says of the alert."""
    if _text((report or {}).get("proposed_verdict")).upper() == TP:
        return ("the deep dive did not finish. The alert is a true positive on the checks the platform ran; what the deep "
                "dive was still to test, the extent of the attack among it, is open.")
    return "this investigation neither confirmed nor ruled out the alert."


def verdict_said(report: dict) -> str:
    """The verdict as a document states it: the one recorded, the rule that decided it and the model's
    proposal beside it — and, when an evidence gate held the rule's verdict to REVIEW after it, both."""
    r = report or {}
    v = _text(r.get("proposed_verdict") or r.get("verdict") or REVIEW).upper()
    vr = r.get(VERDICT_RULE) if isinstance(r.get(VERDICT_RULE), dict) else {}
    if not vr.get("verdict"):
        said = _text(r.get("proposed_verdict") or r.get("verdict"))
        return (f"`{v}` — proposed by the model; no verdict rule decided it" if said else
                f"`{v}` — no deep dive proposed a verdict, and no verdict rule decided one")
    held = f", held to `{v}` by the platform's evidence gate" if vr["verdict"] != v else ""
    return (f"`{v}` — decided by the platform's verdict rule (`{vr.get('clause')}`: `{vr['verdict']}`"
            f"{held}); the deep dive's model proposed `{vr.get('model') or 'no verdict'}`")


def _cell(v) -> str:
    """A Markdown table cell, whole: a newline or a `|` would end the row or the column early."""
    t = _text(v)
    return t.replace("|", "\\|") if t else "None"


def _shown(c: dict) -> str:
    """How the matrix table names one cell: how it bore when it decides, else blank, or no test for a task that declares
    no bearing (`UNDECLARED`)."""
    return c.get("cell") if c.get("decides") else "no test" if c.get(UNDECLARED) else "blank"


def _since_lines(vr: dict) -> list:
    """What this verdict changed of the run before (`run_book.since`): both verdicts and the evidence that came or went."""
    was = vr.get("since") or {}
    if not was:
        return []
    came, went = ("; ".join(f"{hid} {_cell(ref)}: {cell}" for hid, ref, cell in was.get(k) or []) or "none"
                  for k in ("new", "gone"))
    now = "the same" if was.get("verdict") == vr["verdict"] else f"`{vr['verdict']}`"
    return [f"**The run before (`{was.get('run')}`):** `{was.get('verdict')}` (`{was.get('clause')}`), now {now}. "
            f"Evidence that decides now and did not then: {came}. Evidence that no longer does: {went}.", ""]


def matrix_md(report: dict, level: str = "##") -> str:
    """The hypothesis × evidence matrix the verdict rule read, code-written: each reading, its side, its
    cells — consistent, refuted, survived or blank, with the rows and how many reach past the alert —
    its support and where it stood. For a report no rule decided, only what it says of other entities' rows."""
    vr = (report or {}).get(VERDICT_RULE)
    context = _text((report or {}).get("context_rows"))
    context = [f"**Other entities:** {context}"] if context else []
    if not isinstance(vr, dict) or not vr.get("verdict"):
        return "".join(f"{line}\n\n" for line in context)
    own_line = any(c.get("alone") for m in vr.get("matrix") or [] if isinstance(m, dict)
                   for c in m.get("cells") or [] if isinstance(c, dict))
    lines = [f"{level} Verdict rule — hypotheses × evidence", "",
             f"**Decided:** `{vr['verdict']}` (`{vr.get('clause')}`) — {_text(vr.get('reason'))}  ",
             f"**The model proposed:** `{vr.get('model') or 'no verdict'}`", "", *_since_lines(vr),
             "_Only a cell whose rows reach past the events that raised the alert counts"
             f"{', or one whose line its check declares proof by itself' if own_line else ''}: one that refutes a "
             "reading eliminates it, the rest support it, and a blank cell — nothing answered, a zero, "
             f"{'any other of the' if own_line else 'the'} alert's own events read back — counts for nothing either way._", ""]
    decided = {"verdict": vr["verdict"], "winner": vr.get("winner"), "matrix": vr.get("matrix") or []}
    stood = {o["hypothesis"]: o["standing"] for o in outcomes(decided)}
    rows = [m for m in decided["matrix"] if isinstance(m, dict)]
    if rows:
        lines += ["| Reading | Side | Evidence | Support | Stood |", "|---|---|---|---|---|"]
        for m in rows:
            cells = "<br>".join(
                f"{_cell(c.get('ref'))}: **{_shown(c)}** "
                f"({_count(c.get('rows'))} row(s), "
                + (f"{alone_said(c)})" if c.get("alone") else
                   f"{c['beyond']} past the alert)" if type(c.get("beyond")) is int else "past the alert: unknown)")
                for c in m.get("cells") or [] if isinstance(c, dict)) or "_no test_"
            opened_by = f" — opened by {_cell(m['opened_by'])}" if m.get("opened_by") else ""
            lines.append(f"| {_cell(m.get('id'))} — {_cell(m.get('claim'))}{opened_by} "
                         f"| {'benign' if m.get('benign') else 'malicious'} | {cells} "
                         f"| {_count(m.get('score'))} | {stood.get(m.get('id'), 'blank')} |")
    lines += ["", *context] if context else []
    seeded = [s for s in vr.get("seeded") or [] if isinstance(s, dict)]
    if seeded:
        lines += ["", f"**{SEED_LABEL.capitalize()}** — readings a precedent suggested, tested on this case's own rows. No score, "
                      "no part in the verdict above.", "",
                  "| Reading | Side | Evidence | Here | Across earlier incidents |", "|---|---|---|---|---|"]
        for s in seeded:
            cells = "<br>".join(f"{_cell(c.get('ref'))}: **{c.get('cell') if c.get('decides') else 'blank'}** "
                                f"({_count(c.get('rows'))} row(s))" for c in s.get("cells") or [] if isinstance(c, dict)) or "_no test_"
            lines.append(f"| {_cell(s.get('id'))} — {_cell(s.get('claim'))} | {'benign' if s.get('benign') else 'malicious'} "
                         f"| {cells} | {_cell(s.get('outcome'))} | {_cell(s.get('earlier'))} |")
    return "\n".join(lines) + "\n\n"


def outcomes(got: dict) -> list:
    out = []
    for r in (got or {}).get("matrix") or []:
        stood = (("won" if got.get("verdict") in (TP, FP) else "led") if r["id"] == got.get("winner")
                 else "eliminated" if r["eliminated"] else SET_ASIDE if r.get("demoted") and not r["score"]
                 else "survived" if r["score"]
                 else "blank")
        out.append({"hypothesis": r["id"], "claim": r["claim"], "benign": r["benign"], "standing": stood,
                    "support": r["score"], "blank": r["blank"],
                    "deciding": [f"{c['ref']} {c['cell']} {c['beyond']}/{c['rows']}" + " alone" * bool(c.get("alone"))
                                 for c in r["cells"] if c["decides"]],
                    **({"opened_by": r["opened_by"]} if r.get("opened_by") else {})})
    return out


STOOD = "stood"
SET_ASIDE = "set-aside"
OUTCOME_OF = {"won": STOOD, "led": STOOD, "survived": STOOD, "eliminated": REFUTED, SET_ASIDE: "blank",
              "blank": "blank"}


def seeded_rows(seeds, columns) -> list:
    """Each seeded reading as this case's own tests left it, beside the matrix and never in it: its cells, and its outcome by
    the arithmetic `verdict` applies to any reading, `stood`, `refuted` or `blank`. `verdict` reads none of this. A cell
    naming an item of the store is left out here too: only this case's rows test a seed."""
    cols = [c for c in columns or [] if isinstance(c, dict) and not rests_on_knowledge(c)]
    out = []
    for s in seeds or []:
        if not isinstance(s, dict) or not is_seed(s.get("id")):
            continue
        cells = [c for c in cols if c.get("hypothesis") == s["id"]]
        counted = [c for c in cells if counts(c, _benign(s.get("benign")))]
        refuted = any(c.get("cell") == REFUTED for c in counted)
        support = 0 if refuted else sum(c.get("cell") in (SURVIVED, CONSISTENT) for c in counted)
        out.append({"id": s["id"], "key": s.get("key"), "claim": _text(s.get("claim")), "benign": _benign(s.get("benign")),
                    "seeded": True, "cells": cells, "tested": bool(counted), "refuted": refuted, "support": support,
                    "blank": len(cells) - len(counted), "refute_tested": any(c.get("tests") == "refute" for c in counted),
                    "outcome": REFUTED if refuted else STOOD if support else "blank",
                    "earlier": _text(s.get("label"))})
    return out
