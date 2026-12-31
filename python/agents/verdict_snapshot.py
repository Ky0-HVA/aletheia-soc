"""The matrix behind a verdict row. Preserve the scoring run, never score it again on read."""
from __future__ import annotations

from agents import checks, evidence_matrix, hypotheses, incident_report

_UNITS = ("undecided", "blank", "positives")


def _declaration(name: str) -> dict:
    check = checks.check_named(name)
    return {k: check[k] for k in ("question", "needs", "stage", "bears") if k in check}


def presence_coverage(p: dict):
    """Only counts from successful presence probes. Never persist SQL as evidence."""
    if not p or not p.get("kind") or not p.get("window") or not p.get("records"):
        return "UNKNOWN"
    entity = (p.get("entity") or {}).get("records", "UNKNOWN")
    if entity == 0 or checks.unprobed({"results": [{"status": "negative", "presence": p}]}):
        return "UNKNOWN"
    return {"source": p["kind"], "window": p["window"], "records_of_kind": p["records"], "entity_records": entity}


def _blank(unit: dict) -> dict:
    blank = dict(unit)
    presence = blank.pop("presence", None)
    if blank.get("state") in ("negative", "answered"):
        if not isinstance(blank.get("coverage"), dict):
            blank["coverage"] = presence_coverage(presence)
        if presence and checks.unprobed({"results": [dict(unit, status="negative")]}):
            blank.update(state="blind", status="BLIND", why=checks._unread_why(unit))
    return blank


def units(filled: dict | None) -> dict:
    """Only what the verdict rule lacks, for Kira's conclusion request. A failed fill lacks the
    unit lists and must never become a stored, apparently empty matrix."""
    if not isinstance(filled, dict) or not all(isinstance(filled.get(k), list) for k in _UNITS):
        return {}
    scope = filled.get("scope") or {}
    names = {u["check"] for k in (*_UNITS, "cells") for u in filled.get(k) or [] if u.get("check")}
    declarations = filled.get("checks")
    return {"undecided": filled["undecided"], "positives": filled["positives"],
            "blank": [_blank(b) for b in filled["blank"]], "readings": filled.get("readings") or [],
            "checks": declarations if isinstance(declarations, dict) else {n: _declaration(n) for n in sorted(names)},
            "scope": {k: scope[k] for k in ("unverified_blind_spots",) if k in scope}}


def _blind(unit: dict) -> dict:
    kept = {k: v for k, v in unit.items() if k not in ("hits", "facts", "lines")}
    return dict(kept, state=evidence_matrix.BASELINE_BLIND, status="BLIND", why=unit.get("blind_why") or "")


def _cell(cell: dict) -> dict:
    judgement = cell.get("judged") or {}
    cited = judgement.get("cited") or judgement.get("examined") or []
    if cited:
        more = judgement.get("more", 0) if judgement.get("cited") else judgement["rows"] - len(cited)
        return dict(cell, cites={"lines": [evidence_matrix._line(r) for r in cited], "more": more})
    if cell.get("state") == hypotheses.NEGATIVE:
        return dict(cell, coverage=cell.get("coverage") or "UNKNOWN")
    return cell


def snapshot(report: dict | None, filled: dict | None) -> dict:
    """Keep the rule and the gate separately: the guard can hold a proposed verdict at REVIEW."""
    rule = (report or {}).get(hypotheses.VERDICT_RULE)
    data = units(filled)
    if not data or not isinstance(rule, dict) or not rule.get("matrix"):
        return {}
    blind = {b["unit_index"] for b in data["blank"] if b.get("state") == evidence_matrix.BASELINE_BLIND}
    data["blank"] += [_blind(p) for p in data["positives"] if p.get("blind_facts") and p["unit_index"] not in blind]
    rows = [dict(row, cells=[_cell(c) for c in row["cells"]]) for row in rule["matrix"]]
    return {"rule": dict(rule, matrix=rows), "filled": data, "gate": report.get("evidence_gap") or ""}


def _source(cell: dict, entities: dict) -> dict:
    """A matrix-only witness can be outside both the report's samples and the task's first page."""
    task = cell.get("task_id") or (cell.get("cites") or {}).get("task_id")
    if cell.get("check"):
        entity = cell.get("entity") if "id" in cell else entities.get(cell.get("unit_index"))
        return incident_report._named(by="check", check=cell["check"], entity=entity, task_id=task)
    return incident_report._named(by="finding", task_id=task, question=cell.get("q") or cell.get("ref"))


def provenance(view: dict, snapshot: dict) -> dict:
    """Extend the rendered report's line numbers without renumbering any of its citations.
    A matrix can also cite a row beyond the samples that made it into the report."""
    if not snapshot or not view or view.get("unread"):
        return incident_report.provenance(view)
    filled = snapshot["filled"]
    cells = [c for r in snapshot["rule"]["matrix"] for c in r["cells"]]
    entities = {u["unit_index"]: u["entity"] for u in filled["positives"] if "unit_index" in u}
    sources = {}
    for cell in [*cells, *filled["undecided"], *filled["positives"]]:
        for text in (cell.get("cites") or {}).get("lines") or cell.get("lines") or []:
            if not text:
                continue
            view["refs"].of(text)
            source = _source(cell, entities)
            if source not in sources.setdefault(text, []):
                sources[text].append(source)
    kept = incident_report.provenance(view)
    for line in kept.get("lines") or []:
        if not line["from"]:
            line["from"] = sources.get(line["text"], [])
    return kept


def stored(report: dict | None, filled: dict | None, view: dict, readings=None) -> dict:
    """Additions to checks_json, after the final guard and report rendering."""
    matrix = snapshot(report, filled)
    if matrix:
        matrix["filled"]["readings"] = [*(readings or []), *matrix["filled"]["readings"]]
    return {"provenance": provenance(view, matrix), **({"portal_matrix": matrix} if matrix else {})}
