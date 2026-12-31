"""Read-only Portal adapter. The listener authenticates this request and opens its path case in IRIS.

No service-account IRIS lookups. A page or a group additionally asks the same caller's session about
each case it names. Grants, scoped by UUID, live only for the duration of this request.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Callable

import portal_case_view as view
from _common import case_state as state
from agents import case_origin, iris_enrich
from feedback_collector import case_sweep
from portal_wire import UNKNOWN, json_digest

_TENANT = "lab"
_CURSOR = re.compile(r"(listCases|listAlerts):(-1|[0-9]{1,15}):([A-F0-9]{64})")
STORE_BUDGET_S = float(os.getenv("PORTAL_STORE_BUDGET_S", "12.0"))


class _Invalid(ValueError):
    """Only bad request parameters map to 422. A malformed stored value is a source failure."""


def _scope(row: dict) -> tuple:
    return row["tenant_id"], row["case_id"], row["iris_epoch"]


def _case(row: dict) -> dict:
    return {k: row[k] for k in ("tenant_id", "case_id", "iris_epoch")}


def _page(operation: str, params: dict) -> tuple:
    ms, tie = 2**63 - 1, ""
    if "cursor" in params:
        match = _CURSOR.fullmatch(params["cursor"])
        if not match or match[1] != operation:
            raise _Invalid("cursor", "malformed")
        ms, tie = int(match[2]), match[3]
    limit = min(params["limit"], 12)
    rows = state.portal_page(_TENANT, operation == "listCases", ms, tie, limit + 1)
    if any(r["tenant_id"] != _TENANT for r in rows):
        raise RuntimeError("unexpected tenant in page")
    if len(rows) <= limit:
        return rows, None
    last = rows[limit - 1]
    return rows[:limit], f"{operation}:{last['received_ms']}:{last['tie']}"


def _alerts(rows: list, after, allowed) -> dict:
    visible, filed = [], {}
    for candidate in rows:
        if candidate["state"] in view.ALERT_IN_CASE and not allowed(candidate):
            continue
        key = candidate["alert_key"]
        row = state.alert_by_key(_TENANT, key)
        if not row or _scope(row) != _scope(candidate) or row["state"] != candidate["state"]:
            raise RuntimeError("alert changed during page read")
        visible.append(row)
        if row["state"] in ("filed", "triaged_fp"):
            filed_row = state.alert_by_key(_TENANT, key, state.ALERT_SYSTEM) or {}
            if filed_row and filed_row.get("tenant_id", _TENANT) != _TENANT:
                raise RuntimeError("unexpected tenant in filed alert")
            filed[key] = filed_row
    result = view.alerts(visible, filed, allowed, after)
    result["left_out"] += len(rows) - len(visible)
    return result


def _record(row: dict, container: bool, *, origin: bool) -> dict:
    """The alert portion of case_record, pinned to the UUID opened by the caller."""
    scope = _scope(row)
    alert = json.loads(row["alert_json"])
    if alert.get("tenant_id", _TENANT) != _TENANT:
        raise RuntimeError("unexpected tenant in case alert")
    alert.update(tenant_id=_TENANT)
    alert[case_origin.KEY] = case_origin.opened_on(row["kind"], row)
    if row["kind"] == "campaign" or container:
        members = state.member_summary(*scope)
        keep = iris_enrich.MEMBERS_IN_RECORD // 2
        edges = state.member_edges(*scope, keep + iris_enrich.MEMBERS_REDUCED_IN_RECORD,
                                   iris_enrich.MEMBERS_IN_RECORD - keep) if origin else []
        alert = iris_enrich._with_members(alert, edges, members)
    if origin and container and row["kind"] != "campaign":
        mark = state.container(*scope)
        alert["campaign"] = True
        alert.setdefault("campaign_reason", json.loads(mark["snapshot_json"] or "{}").get("basis")
                         or "the incident's container")
    return {**_case(row), "alert": alert}


def _cases(rows: list, after, allowed, waiting: bool | None) -> dict:
    visible = [row for row in rows if allowed(row)]
    timed = state.sla_cases([_TENANT], visible, int(time.time() * 1000))
    clocks = {_scope(r): r["clocks"] for r in timed}
    items = []
    for candidate in visible:
        scope = _scope(candidate)
        row = state.alert(*scope)
        if not row or _scope(row) != scope:
            raise RuntimeError("case changed during page read")
        life = state.life(state.transitions(*scope))
        runs = state.verdicts(*scope)
        item = view.case_row(row, life["state"], clocks[scope], runs[-1] if runs else {},
                             _record(row, life["container"], origin=False))
        if waiting is None or item["waiting"] == waiting:
            items.append(item)
    return {"items": items, "next": after}


def _group(case: dict, allowed) -> dict:
    tenant, cid, epoch = scope = _scope(case)
    members, total = state.portal_members(*scope)
    links = state.links(tenant, [f"{cid}|{epoch}"])
    if any(r.get("tenant_id", tenant) != tenant for r in (*members, *links)):
        raise RuntimeError("unexpected tenant in group")
    parent = state.umbrella_of(*scope)
    if parent:
        key = iris_enrich.member_key({"cid": cid})
        parent = state.member(tenant, parent["umbrella_case_id"], parent["iris_epoch"], key)
        if (not parent or parent.get("tenant_id", tenant) != tenant or parent["member_iris_epoch"] != epoch
                or parent["state"] != "moved" or parent["role"] not in ("merged", "founding")):
            raise RuntimeError("fold changed during group read")
    owners = {}

    def same_tenant(ref: dict) -> bool:
        if not allowed(ref):
            return False
        key = (ref["case_id"], ref["iris_epoch"])
        if key not in owners:
            owners[key] = state.tenant_of(*key)
        return owners[key] == tenant

    return view.group(case, members, links, parent or {}, total, same_tenant)


def _person(detail: dict) -> dict:
    tag = case_sweep.verdict_tag(detail)
    if not tag and detail.get("verdict_note") is None:
        return {"state": UNKNOWN, "why": "IRIS verdict note not read"}
    tag = tag or case_sweep.verdict_tag({"case_tags": detail["verdict_note"]}) or case_sweep.outcome_verdict(detail)
    if tag:
        return {"state": "given_in_iris", "label": tag}
    if "case_tags" not in detail or detail.get("status_id") is None or detail["verdict_note"]:
        return {"state": UNKNOWN, "why": "IRIS verdict incomplete"}
    return {"state": "none"}


def _report(operation: str, case: dict, detail: dict) -> dict:
    row = state.verdict(*_scope(case)) or {}
    if row and _scope(row) != _scope(case):
        raise LookupError
    person = _person(detail)
    stamp = json_digest([case, row, person, detail])
    if operation == "getMatrix":
        return view.stored_matrix(case, row, stamp)
    if not row:
        return {"state": "not_written", "case": case, "person_verdict": person, "stamp": stamp}
    return view.report(case, row, person, stamp)


def _line(case: dict, run: str, ref: str) -> dict:
    row = state.portal_run(*_scope(case), run)
    if not row:
        raise _Invalid("run_id", "not_in_report")
    provenance = json.loads(row["checks_json"] or "{}").get("provenance") or {}
    if provenance.get("error"):
        raise RuntimeError("provenance unreadable")
    lines = [line for line in provenance.get("lines", []) if line["ref"] == ref]
    if not lines:
        raise _Invalid("ref", "not_in_report")
    if len(lines) != 1:
        raise RuntimeError("ambiguous evidence reference")
    return view.cited_line(case, run, lines[0])


def _detail(operation: str, params: dict, allowed) -> dict:
    scope = _TENANT, params["case_id"], params["iris_epoch"]
    row = state.alert(*scope)
    if not row or _scope(row) != scope:
        raise LookupError
    case = _case(row)
    if operation == "getCase":
        life = state.life(state.transitions(*scope))
        record = _record(row, life["container"], origin=True)
        raw_title = params.get("title")
        title = raw_title if isinstance(raw_title, str) and raw_title.strip() else UNKNOWN
        return view.case_view(row, life["state"], title, record)
    if operation == "getCaseGroup":
        return _group(case, allowed)
    if operation in ("getMatrix", "getReport"):
        return _report(operation, case, params.get("iris_state") or {})
    if operation == "getCitedLine":
        return _line(case, params["run_id"], params["ref"])
    raise LookupError


def _dispatch(operation: str, params: dict, allowed) -> dict:
    if operation not in ("listCases", "listAlerts"):
        return _detail(operation, params, allowed)
    rows, after = _page(operation, params)
    if operation == "listAlerts":
        return _alerts(rows, after, allowed)
    return _cases(rows, after, allowed, params.get("waiting"))


class PortalStore:
    def read(self, operation: str, params: dict, may_open: Callable[[int], str | None]) -> dict:
        grants = {}

        def allowed(ref: dict) -> bool:
            tenant, cid, epoch = _scope(ref)
            if tenant != _TENANT or not cid or not epoch:
                return False
            if cid not in grants:
                grants[cid] = may_open(cid)
            return grants[cid] == epoch

        deadline = time.monotonic() + STORE_BUDGET_S
        try:
            with state.portal_reader(deadline=deadline):
                return _dispatch(operation, params, allowed)
        except _Invalid:
            raise
        except (state.StateUnavailable, KeyError, TypeError, AttributeError, ValueError) as exc:
            raise RuntimeError("case state unreadable") from exc
