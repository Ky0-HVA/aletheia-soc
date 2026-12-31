"""Pure projections of the case record and verdict snapshot for the listener and offline contract fixtures."""
import json

from agents import (case_origin, checks, entity_scope, evidence_matrix, hypotheses, iris_enrich, stopped_run,
                    task_kind)
from portal_case_contract import ALERT_IN_CASE
from portal_wire import STATE_WORDS, UNKNOWN, json_digest

_SEARCHED, _BLIND, _NOT_RUN = "searched_empty", "blind", "not_run"
_READING = {hypotheses.ANSWERED: "rows", hypotheses.NEGATIVE: _SEARCHED, hypotheses.BLIND: _BLIND}
UNFILLED = {"negative": _SEARCHED, "answered": _SEARCHED, "blind": _BLIND, "no-record": _BLIND,
            evidence_matrix.BASELINE_BLIND: _BLIND, "not-run": _NOT_RUN, "refused": _NOT_RUN, "void": _NOT_RUN,
            "failed": _NOT_RUN, "not-rendered": _NOT_RUN, task_kind.ATTEMPTS_SPENT: _NOT_RUN}
_LEANS = {"support": "supports", "refute": "refutes", None: "none"}
_BEARING = {hypotheses.CONSISTENT: "supports", hypotheses.SURVIVED: "supports", hypotheses.REFUTED: "refutes"}


def utc(value) -> str:
    at = entity_scope.parse_ts(value)
    return f"{at:%Y-%m-%dT%H:%M:%S}Z" if at else UNKNOWN


def _case(row: dict) -> dict:
    return {k: row[k] for k in ("tenant_id", "case_id", "iris_epoch")}


def _severity(row: dict) -> str:
    return case_origin._SEVERITY.get(row["severity_at_create"], UNKNOWN)


def _opened(row: dict, state: str, record: dict) -> dict:
    """The opening time belongs to the first alert, severity to the whole case, including folded members."""
    if _case(record) != _case(row) or record["alert"].get("tenant_id") != row["tenant_id"]:
        raise ValueError("case record does not belong to the requested case")
    severity = case_origin._SEVERITY.get(record["alert"].get("severity_id"), UNKNOWN)
    return {"case": _case(row), "severity": severity, "opened_at": utc(row["received_at"]),
            "state": state}


def case_row(row: dict, state: str, clocks: list, verdict: dict, record: dict) -> dict:
    """The store owner supplies the lifecycle and clocks. This view never reads the store."""
    running = [c["clock"] for c in clocks if c["end_ms"] is None]
    return {**_opened(row, state, record), "rule_id": row["rule_id"] or UNKNOWN, "pivot": row["pivot"] or UNKNOWN,
            "waiting": "analyst" in running, "platform_verdict": verdict.get("ai_final_verdict") or "none"}


def case_view(row: dict, state: str, title: str, record: dict) -> dict:
    return {**_opened(row, state, record), "title": title, "origin": origin(record["alert"])}


def alert_row(row: dict, filed: dict) -> dict:
    """`row` is the alert's `case_alert` row under `case_system` iris, `filed` the one under `iris_alert` with the same key
    ({} when there is none): only that one holds the number of the IRIS Alert, and it is the number of no case."""
    triage = {"state": row["triage_state"], "why": row["triage_rationale"] or UNKNOWN}
    if triage["state"] == "ok":
        sure = row["triage_confidence"]
        triage.update(verdict=row["triage_verdict"], confidence=UNKNOWN if sure is None else sure)
    shown = {"tenant_id": row["tenant_id"], "alert_key": row["alert_key"], "rule_id": row["rule_id"] or UNKNOWN,
             "severity": _severity(row), "received_at": utc(row["received_at"]), "state": row["state"],
             "reason_code": row["reason_code"] or UNKNOWN, "triage": triage, "alert_json": row["alert_json"]}
    if row["state"] in ALERT_IN_CASE:
        return {**shown, "case": _case(row)}
    was_filed = row["state"] in ("filed", "triaged_fp")
    return {**shown, "case": None, "iris_alert_id": (filed.get("case_id") or UNKNOWN) if was_filed else None}


def alerts(rows: list, filed: dict, may_open, after) -> dict:
    """`rows` as `case_alert` holds them; a case opened by hand has a row there and is no alert. `filed` gives the `iris_alert`
    row of an alert key, `may_open` what IRIS answers for the person and the full case identity."""
    rows = [r for r in rows if r["kind"] != "manual"]
    listed = [r for r in rows if r["state"] not in ALERT_IN_CASE or (r["case_id"] and may_open(_case(r)))]
    return {"items": [alert_row(r, filed.get(r["alert_key"], {})) for r in listed], "left_out": len(rows) - len(listed),
            "next": after}


def origin(alert: dict) -> dict:
    def answer(read) -> dict:
        text = case_origin._said(read, alert, UNKNOWN)
        return {"state": UNKNOWN, "why": text} if text.startswith(UNKNOWN) else {"state": "known", "text": text}

    return {"system": answer(case_origin._system), "rule": answer(case_origin._rule),
            "why_alert": answer(case_origin._fired), "why_case": answer(case_origin._why_case)}


def group(case: dict, members: list, links: list, umbrella: dict, total: int, may_open) -> dict:
    """`members` and `links` as `case_state` reads their tables, `umbrella` the member row that folded this case into
    another ({} when none did), `may_open` checks the full case identity as this person."""
    def entry(relation, cid, epoch, row, basis) -> dict:
        subject = ({"kind": "case", "case_id": cid, "iris_epoch": epoch} if cid else
                   {"kind": "alert", "alert_key": iris_enrich.alert_key(json.loads(row["member_alert_json"])),
                    "rule_id": row["rule_id"] or UNKNOWN})
        target = {"tenant_id": case["tenant_id"], "case_id": cid, "iris_epoch": epoch}
        return {"relation": relation, "subject": subject, "basis": basis or UNKNOWN, "event_at": utc(row.get("event_time")),
                "reason_code": row.get("reason_code") or UNKNOWN, "may_open": not cid or may_open(target)}

    live = [m for m in members if m["role"] in iris_enrich._RECORDED_ROLES and m["state"] in STATE_WORDS["LIVE_STATES"]]
    entries = [entry(m["role"], m["member_case_id"], m["member_iris_epoch"], m, m["fold_basis"]) for m in live]
    entries += [entry("linked", k["linked_case_id"], k["linked_iris_epoch"], k,
                      f"{k['entity_kind']}={k['entity']}: {k['reason']}") for k in links]
    if umbrella:
        entries.append(entry("folded_into", umbrella["umbrella_case_id"], umbrella["iris_epoch"], umbrella,
                             umbrella.get("fold_basis")))
    return {"case": case, "entries": entries, "left_out": max(0, total - len(live))}


def _bears(cell: dict, benign: bool, refs: list) -> dict:
    """What a cell shows. `hypotheses.counts` says whether it decides, never the cell's rows alone."""
    bearing, reading = _BEARING.get(cell["cell"], "none"), _READING[cell["state"]]
    holds = bool(not benign and cell["decides"] and not cell.get("announced") and bearing == "supports")
    judged = cell.get("judged") or {}
    score = {"count_reason": hypotheses._said(cell, benign), "holds_dismissal": holds,
             "rows": UNKNOWN if reading == _BLIND else judged.get("matched", cell["rows"])}
    if reading == _BLIND:
        return {**score, "reading": reading, "bearing": "none", "decides": False, "why": "the test ended without an answer",
                "needs": UNKNOWN}
    if reading == _SEARCHED:
        return {**score, "reading": reading, "bearing": bearing, "decides": False, "coverage": cell.get("coverage") or UNKNOWN}
    decides = bearing != "none" and hypotheses.counts(cell, benign)
    if decides and not refs:
        raise ValueError("deciding cell has no numbered evidence in this run")
    beyond = UNKNOWN if cell["beyond"] is None else cell["beyond"] > 0
    return {**score, "reading": reading, "bearing": bearing, "decides": decides, "beyond_alert": beyond,
            "history_only": bool(cell.get("history")), "refs": refs, **({"alone": True} if decides and cell.get("alone") else {})}


def _asked(cell: dict, named: dict, declaration: dict) -> dict:
    """The question a cell answers and who answered it: the cell's column. `named` gives each entity's value for the id the
    checks use."""
    name, task = cell.get("check"), str(cell["task_id"]) if cell.get("task_id") else None
    question, by = cell.get("q") or cell["ref"], {"kind": "tora_task", "task_id": task or UNKNOWN}
    if name or cell.get("by") == "code":
        question = declaration.get("question") or cell["ref"]
        by = {"kind": "check", "check": name or "backward_hunt", "entity": named.get(cell["entity"], cell["entity"])}
    elif cell.get("via") == hypotheses.VIA_VERA or not cell.get("q"):
        question = cell.get("q") or UNKNOWN
        by = {"kind": "vera_test", "task_id": task}
    return {"question": question, "answered_by": by, "column_key": json_digest([by, question]),
            "stage": cell.get("stage") or UNKNOWN, "weight_tier": cell.get("weight_tier") or UNKNOWN}


def _unit(unit: dict, refs: list, declaration: dict) -> dict:
    """A check's unit that filled no cell: rows that count for nothing, a search that found none, or no answer."""
    reading = "rows" if "tests" in unit or "hits" in unit else UNFILLED[unit.get("state", "blind")]
    shown = {"reading": reading, "bearing": _LEANS[unit.get("tests")], "decides": False, "holds_dismissal": False}
    if reading == "rows":
        beyond = UNKNOWN if unit.get("beyond") is None else unit["beyond"] > 0
        reason = ("no confirmed rows beyond the alert's own events" if "tests" in unit else
                  "the check returned rows but no scoring condition was met for this hypothesis")
        return {**shown, "beyond_alert": beyond, "history_only": False, "refs": refs,
                "rows": unit.get("rows", unit.get("hits", UNKNOWN)), "count_reason": reason}
    needs = declaration.get("needs") or UNKNOWN
    if reading == _SEARCHED:
        return {**shown, "rows": 0, "count_reason": "no matching rows", "coverage": unit.get("coverage") or UNKNOWN}
    why = unit.get("why") or unit["status"]
    return {**shown, "rows": UNKNOWN, "count_reason": why, "why": why, "needs": needs}


def _takers(unit: dict, readings: list, declaration: dict) -> list:
    """Use the scorer's stage precedence for unanswered and unscored checks as well as deciding rows."""
    sides = {unit["reading"]} if unit.get("reading") else evidence_matrix.readings_of(declaration)
    sides = sides or ({"benign"} if unit["kind"] == "known environment" else evidence_matrix.READINGS)
    ids = {r["id"] for side in sides for r in evidence_matrix._takers({"reading": side, "stage": unit.get("stage")}, readings)}
    return [r for r in readings if r["id"] in ids]


def scope_gaps(filled: dict):
    """Carry the agent's scope decision, including unscoped accounts that have no corresponding cell."""
    gaps = (filled.get("scope") or {}).get("unverified_blind_spots")
    if not isinstance(gaps, list):
        return UNKNOWN
    return [{"entity": b.get("entity") or UNKNOWN, "stage": b.get("stage") or UNKNOWN,
             "checks": [{"check": c.get("check") or UNKNOWN, "status": c.get("status") or UNKNOWN}
                        for c in b.get("checks", [])],
             "note": b.get("note") or UNKNOWN, "holds_dismissal": b.get("holds_dismissal", UNKNOWN)}
            for b in gaps]


def matrix(case: dict, run_id: str, at: str, rule: dict, filled: dict, lines: list, stamp: str, *,
           platform_verdict: str = "none") -> dict:
    """`rule` is the report's `verdict_rule`, `filled` what `evidence_matrix.fill` gave (its `undecided`, `blank` and
    `positives`: the verdict rule keeps no unit that filled no cell), `lines` the report's numbered lines."""
    number = {ln["text"]: ln["ref"] for ln in lines}
    if len(number) != len(lines) or len(set(number.values())) != len(lines):
        raise ValueError("ambiguous evidence references")
    units = [*filled["undecided"], *(b for b in filled["blank"] if b.get("state") != "below"), *filled["positives"]]
    plans = {h["id"]: h for h in filled.get("readings", []) if isinstance(h, dict) and h.get("id")}
    named = {u["id"]: u["entity"] for u in units}
    effective = rule if rule.get("verdict") == platform_verdict else dict(rule, verdict=hypotheses.REVIEW)
    standing = {o["hypothesis"]: o["standing"] for o in hypotheses.outcomes(effective)}

    def declaration(unit: dict) -> dict:
        name = unit.get("check")
        if not name:
            return {}
        return filled["checks"].get(name, {}) if "checks" in filled else checks.check_named(name)

    def refs(texts) -> list:
        return list(dict.fromkeys(number[t] for t in texts or [] if t in number))

    def cited(cell) -> list:
        rows = (cell.get("judged") or {}).get("cited") or []
        return refs((cell.get("cites") or {}).get("lines") or list(map(evidence_matrix._line, rows)))

    read = [(r, c, _bears(c, r["benign"], cited(c))) for r in rule["matrix"] for c in r["cells"]]
    seen = {(c["unit_index"], r["id"], False) for r, c, _shown in read if "unit_index" in c}
    readings = [r for r in rule["matrix"] if not r["id"].startswith(hypotheses.OPENED_PREFIX)]
    for u, r in ((u, r) for u in units for r in _takers(u, readings, declaration(u))):
        shown = _unit(u, cited(u) or refs(u.get("lines")), declaration(u))
        at_row = (u.get("unit_index", (u["check"], u["id"])), r["id"], shown["reading"] == _BLIND)
        if at_row not in seen:
            read.append((r, dict(u, entity=u["id"], ref=u["check"]), shown))
        seen.add(at_row)
    return {"state": "stored", "stamp": stamp, "scope_gaps": scope_gaps(filled), "case": case, "run_id": run_id, "at": utc(at),
            "hypotheses": [{"hypothesis_id": r["id"], "statement": r["claim"], "standing": standing[r["id"]],
                            "predicts": plans.get(r["id"], r).get("predicts") or UNKNOWN,
                            "refuted_if": plans.get(r["id"], r).get("refuted_if") or UNKNOWN,
                            "side": "benign" if r["benign"] else "attack"} for r in rule["matrix"]],
            "cells": [{"cell_id": f"C{n}", "hypothesis_id": r["id"], **_asked(c, named, declaration(c)),
                       "examined_rows": (c.get("judged") or {}).get("rows", UNKNOWN), **shown}
                      for n, (r, c, shown) in enumerate(read, 1)]}


def _claims(kept: dict) -> dict:
    if not isinstance(kept.get("claims"), list) or kept.get("error"):
        return {"state": UNKNOWN, "why": "provenance unreadable" if kept.get("error") else "no stored provenance"}
    return {"state": "read", "items": [
        {"kind": "cited", "text": s["text"], "refs": [s["line"]], "not_on_line": s["unheld"],
         "on_line": s.get("on_line", UNKNOWN), "not_printed": s.get("not_printed", UNKNOWN)} if s["line"] else
        {"kind": "uncited", "text": s["text"]} for s in kept["claims"]]}


def _checks(case: dict, row: dict) -> dict:
    if _case(row) != case:
        raise ValueError("report belongs to another case or IRIS epoch")
    return json.loads(row["checks_json"] or "{}")


def stored_matrix(case: dict, row: dict, stamp: str) -> dict:
    checks = _checks(case, row) if row else {}
    snapshot = checks.get("portal_matrix")
    if not snapshot:
        return {"state": "not_stored", "case": case, "show_instead": "getReport"}
    if checks["provenance"].get("error"):
        raise ValueError("matrix evidence is unreadable")
    return matrix(case, row["run_id"], row["at"], snapshot["rule"], snapshot["filled"],
                  checks["provenance"]["lines"], stamp, platform_verdict=row["ai_final_verdict"] or "none")


def _verdict_rule(snapshot: dict, verdict: str):
    rule = snapshot.get("rule") or {}
    if not rule.get("verdict"):
        return UNKNOWN
    return {"verdict": rule["verdict"], "clause": rule.get("clause") or UNKNOWN, "reason": rule.get("reason") or UNKNOWN,
            "gate": None if rule["verdict"] == verdict else snapshot.get("gate") or UNKNOWN}


def report(case: dict, row: dict, person: dict, stamp: str) -> dict:
    """`row` is the run's `case_verdicts` row, with the server's `at`."""
    checks = _checks(case, row)
    stopped = stopped_run.cause(row)
    silent = iris_enrich.silent_checks(row["checks_json"])
    interim = stopped or silent
    rule = (checks.get("portal_matrix") or {}).get("rule") or {}
    follow = rule.get("review_followup") or {}
    root = (checks.get("provenance") or {}).get("root_cause") or {}
    verdict = row["ai_final_verdict"] or "none"
    return {"state": "interim" if interim else "final", "case": case, "run_id": row["run_id"],
            "stop_reason": stopped or ("silent_checks" if silent else None),
            "next_test": follow.get("summary") or follow.get("question") or UNKNOWN,
            "missing": root.get("missing", UNKNOWN),
            "would_fill": evidence_matrix.proposal_lines(rule["proposals"]) if "proposals" in rule else UNKNOWN,
            "since": [s for s in hypotheses._since_lines(rule) if s] if "since" in rule else UNKNOWN,
            "at": utc(row["at"]), "text": row["report_md"], "platform_verdict": verdict,
            "verdict_rule": _verdict_rule(checks.get("portal_matrix") or {}, verdict), "claim_scope": "root_cause",
            "claims": _claims(checks.get("provenance") or {}), "person_verdict": person,
            "stamp": stamp}


def _source(src: dict) -> dict:
    task = str(src["task_id"]) if src.get("task_id") else None
    many = src.get("event_ids") or []
    ids = [src.get("event_id"), *(many if isinstance(many, list) else [many])]
    events = list(dict.fromkeys(str(i) for i in ids if i not in (None, ""))) or UNKNOWN
    if src["by"] == "detection":
        return {"kind": "detection", "event_ids": events, "rule_id": src.get("rule_id") or UNKNOWN}
    if src["by"] == "check":
        return {"kind": "check", "check": src["check"], "window": src.get("window") or UNKNOWN,
                "entity": src.get("entity") or UNKNOWN, "task_id": task, "event_ids": events}
    return {"kind": "task", "question": src.get("question") or src.get("check") or UNKNOWN, "task_id": task,
            "check": src.get("check") or UNKNOWN, "event_ids": events}


def cited_line(case: dict, run_id: str, line: dict) -> dict:
    """`line` is one of `checks_json.provenance.lines`."""
    return {"case": case, "run_id": run_id, "ref": line["ref"], "text": line["text"], "event_at": utc(line["at"]),
            "collected_from": [_source(s) for s in line["from"]]}
