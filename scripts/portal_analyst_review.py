"""Offline UI examples for challenging an AI assessment on the case being read.

There is no submission route. A note belongs to the current tab and is discarded on
a change of scope, identity, or report. References have meaning only in that report.
"""
from typing import Annotated, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

from portal_wire import CaseRef, CellRef, LineRef, Stamp, Text


class _Local(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ClaimTarget(_Local):
    kind: Literal["claim"]
    index: int = Field(ge=0, description="Zero-based position in this stamped report, never a durable claim id.")
    issue: Literal["uncited", "value_not_supported", "scope", "alternative_explanation"]


class CellTarget(_Local):
    kind: Literal["cell"]
    cell_id: CellRef
    hypothesis_id: Text
    issue: Literal["bearing", "missing_source", "not_independent", "scope"]


class HypothesisTarget(_Local):
    kind: Literal["hypothesis"]
    hypothesis_id: Text
    issue: Literal["revise", "alternative_explanation"]
    expected_if_true: Text
    refuted_if: Text


class NewHypothesisTarget(_Local):
    kind: Literal["new_hypothesis"]
    side: Literal["attack", "benign"]
    statement: Text
    issue: Literal["missing_hypothesis", "alternative_explanation"]
    expected_if_true: Text
    refuted_if: Text


class OriginTarget(_Local):
    kind: Literal["origin"]
    field: Literal["system", "rule", "why_alert", "why_case"]
    issue: Literal["wrong_origin", "missing_origin", "scope"]


class GroupTarget(_Local):
    kind: Literal["group"]
    index: Optional[Annotated[int, Field(ge=0)]] = Field(
        description="Zero-based position in getCaseGroup entries, or null for case grouping overall.")
    issue: Literal["wrong_grouping", "should_separate", "missing_member", "scope"]


class VerdictTarget(_Local):
    kind: Literal["verdict"]
    issue: Literal["wrong_verdict", "missing_evidence", "premature_fp", "scope"]


class ScopeGapTarget(_Local):
    kind: Literal["scope_gap"]
    index: Optional[Annotated[int, Field(ge=0)]] = Field(
        description="Zero-based position in matrix.scope_gaps for this stamped report, or null overall.")
    issue: Literal["missing_source", "holds_dismissal", "wrong_gap", "scope"]


class LineTarget(_Local):
    kind: Literal["line"]
    ref: LineRef
    issue: Literal["misread_line", "wrong_attribution", "missing_context", "scope"]


TargetUnion = Union[
    ClaimTarget,
    CellTarget,
    HypothesisTarget,
    NewHypothesisTarget,
    OriginTarget,
    GroupTarget,
    VerdictTarget,
    ScopeGapTarget,
    LineTarget,
]


class ReviewDraft(_Local):
    """Analyst's question, never evidence or an instruction to a model."""
    case: CaseRef
    run_id: Text
    stamp: Stamp
    target: Annotated[TargetUnion, Field(discriminator="kind")]
    supporting_refs: List[LineRef]
    contradicting_refs: List[LineRef]
    question: Text
    would_change_if: Text


def build(fixtures: dict) -> dict:
    report = fixtures["fixtures"]["report"]["body"]
    matrix = fixtures["fixtures"]["matrix"]["body"]
    uncited = [c["cell_id"] for c in matrix["cells"] if c["decides"] and not c.get("refs")]
    base = {k: report[k] for k in ("case", "run_id", "stamp")}
    examples = {
        "unsupported_value": dict(base, target=dict(kind="claim", index=1, issue="value_not_supported"),
                                  supporting_refs=["L3"], contradicting_refs=[],
                                  question="Dòng L3 có xác nhận cả hai địa chỉ trong câu không?",
                                  would_change_if="Có dòng cùng phiên ghi địa chỉ thứ hai."),
        "no_citation": dict(base, target=dict(kind="claim", index=3, issue="uncited"),
                            supporting_refs=[], contradicting_refs=[],
                            question="Có chứng cứ nào về việc mật khẩu đã bị lấy?",
                            would_change_if="Có bản ghi truy cập trái phép trực tiếp tới kho mật khẩu."),
        "check_scope": dict(base, target=dict(kind="cell", cell_id="C1", hypothesis_id="H1", issue="scope"),
                            supporting_refs=["L2"], contradicting_refs=[],
                            question="Lần ghi này có nằm trong phạm vi thay đổi được duyệt?",
                            would_change_if="Có phiếu ghi đúng máy, tài khoản, giờ và thao tác."),
        "mixed_activity": dict(base, supporting_refs=["L2"], contradicting_refs=["L3"],
                               target=dict(kind="hypothesis", hypothesis_id="H2", issue="alternative_explanation",
                                           expected_if_true="Phiếu triển khai khớp L2 nhưng không cho phép shell ở L3.",
                                           refuted_if="Cùng phiếu ghi rõ cả hai thao tác và đã xác minh đúng phiên."),
                               question="Có thể triển khai hợp lệ và mở shell trái phép cùng xảy ra không?",
                               would_change_if="Có nhật ký nối từng thao tác với phiên và người thực hiện."),
        "new_hypothesis": dict(base, supporting_refs=["L2"], contradicting_refs=["L3"],
                               target=dict(kind="new_hypothesis", side="benign",
                                           statement="Tác vụ bảo trì định kỳ khởi chạy container đặc quyền trong cửa sổ được duyệt.",
                                           issue="missing_hypothesis",
                                           expected_if_true="Có phiếu thay đổi khớp tài khoản, workload và giờ ở L2.",
                                           refuted_if="Không có phiếu thay đổi hoặc shell L3 chạy ngoài phạm vi phiếu."),
                               question="Cần thêm giả thuyết bảo trì định kỳ vào ma trận để đối chiếu không?",
                               would_change_if="Có phiếu bảo trì khớp tài khoản và xác nhận không có shell trái phép."),
        "origin_system_missing": dict(base, target=dict(kind="origin", field="system", issue="missing_origin"),
                                      supporting_refs=["L1"], contradicting_refs=[],
                                      question="Nguồn hệ thống gốc của alert này có bị thiếu trường vendor ở pipeline không?",
                                      would_change_if="Bản ghi gốc nêu rõ hệ thống phát sinh log và khớp L1."),
        "group_merge_basis": dict(base, target=dict(kind="group", index=0, issue="wrong_grouping"),
                                  supporting_refs=["L1"], contradicting_refs=[],
                                  question="Case #4098 gộp chung vì cùng tài khoản có cùng phiên thao tác với case này không?",
                                  would_change_if="Hai case khác nguồn IP và khác khung giờ triển khai."),
        "verdict_review": dict(base, target=dict(kind="verdict", issue="missing_evidence"),
                               supporting_refs=["L2"], contradicting_refs=[],
                               question="Kết luận REVIEW hiện giữ vì thiếu nguồn runtime hay còn thiếu phép kiểm khởi đầu?",
                               would_change_if="Bổ sung đủ log runtime và log truy cập ban đầu cùng khung giờ."),
        "scope_gap_runtime": dict(base, target=dict(kind="scope_gap", index=1, issue="missing_source"),
                                  supporting_refs=[], contradicting_refs=[],
                                  question="Khoảng trống TA0002 có nguồn runtime nào khác ngoài sensor hiện tại không?",
                                  would_change_if="Có dữ liệu runtime hoặc audit cùng node trong cửa sổ kiểm tra."),
        "line_context": dict(base, target=dict(kind="line", ref="L3", issue="missing_context"),
                             supporting_refs=["L3"], contradicting_refs=[],
                             question="Lệnh trong L3 có đầy đủ tiến trình cha và người gọi trước đó không?",
                             would_change_if="Có bản ghi tiến trình cha cùng phiên xác nhận lệnh thực thi."),
    }
    return {"contract_version": fixtures["contract_version"], "synthetic": True, "local_only": True,
            "schema": ReviewDraft.model_json_schema(), "examples": examples,
            "expected_uncited_decisions": uncited}


def _unique(items, key):
    indexed = {x[key]: x for x in items}
    if len(items) != len(indexed):
        raise ValueError("duplicate " + key)
    return indexed


def _target(target, claims, cells, hypotheses, lines=None, case_view=None, group=None, scope_gaps=None, report=None):
    if isinstance(target, ClaimTarget):
        if target.index >= len(claims):
            return False
        claim = claims[target.index]
        if target.issue == "uncited":
            return claim["kind"] == "uncited"
        if target.issue == "value_not_supported":
            return bool(claim.get("not_on_line"))
        return True
    if isinstance(target, CellTarget):
        return cells.get(target.cell_id, {}).get("hypothesis_id") == target.hypothesis_id
    if isinstance(target, HypothesisTarget):
        return target.hypothesis_id in hypotheses
    if isinstance(target, NewHypothesisTarget):
        return True
    if isinstance(target, OriginTarget):
        if case_view is None:
            return True
        origin = case_view.get("origin") or {}
        if target.field not in origin:
            return False
        return target.issue != "missing_origin" or origin[target.field].get("state") != "known"
    if isinstance(target, GroupTarget):
        return target.index is None or (group is not None and target.index < len(group.get("entries", [])))
    if isinstance(target, VerdictTarget):
        return report is None or report.get("state") in ("final", "interim")
    if isinstance(target, ScopeGapTarget):
        return target.index is None or (isinstance(scope_gaps, list) and target.index < len(scope_gaps))
    if isinstance(target, LineTarget):
        return lines is not None and target.ref in lines
    return False


def _linked(doc, report, matrix, lines, case_view=None, group=None):
    case, run = report["case"], report["run_id"]
    claims = report["claims"]["items"]
    if matrix["stamp"] != report["stamp"]:
        raise ValueError("matrix and report are from different revisions")
    cells = _unique(matrix["cells"], "cell_id")
    hypotheses = _unique(matrix["hypotheses"], "hypothesis_id")
    for item in [matrix, *lines.values()]:
        if (item["case"], item["run_id"]) != (case, run):
            raise ValueError("mixed case, IRIS epoch or run")
    for item in (case_view, group):
        if item is not None and item["case"] != case:
            raise ValueError("mixed case or IRIS epoch")
    for item in [*claims, *cells.values()]:
        if not set(item.get("refs", [])) <= lines.keys():
            raise ValueError("unresolved reference")
    for cell in cells.values():
        h = hypotheses[cell["hypothesis_id"]]
        if cell["decides"] and not cell.get("refs"):
            raise ValueError("deciding cell without a cited line")
        if h["side"] == "attack" and cell.get("history_only") and cell["bearing"] == "refutes" and cell["decides"]:
            raise ValueError("history cannot dismiss attack")
    scope_gaps = matrix.get("scope_gaps")
    for example in doc["examples"].values():
        note = ReviewDraft.model_validate(example)
        if (note.case.model_dump(), note.run_id, note.stamp) != (case, run, report["stamp"]):
            raise ValueError("stale review")
        if not _target(note.target, claims, cells, hypotheses, lines, case_view, group, scope_gaps, report):
            raise ValueError("wrong target")
        refs = note.supporting_refs + note.contradicting_refs
        if not set(refs) <= lines.keys() or len(set(refs)) != len(refs):
            raise ValueError("invalid or contradictory reference")


def _same_run(item, report):
    return item["case"] == report["case"] and item["run_id"] == report["run_id"]


def _check_proofs(rows, report, lines):
    """No UI example may teach dismissing the attack from a missing citation or a different report."""
    matrix = rows["covered_matrix"]["body"]
    if not _same_run(matrix, report) or matrix["stamp"] != report["stamp"]:
        raise ValueError("proof matrix belongs to another report")
    cells = _unique(matrix["cells"], "cell_id")
    if report["case"] != rows["covered_case"]["body"]["case"]:
        raise ValueError("covered case mismatch")
    if matrix.get("scope_gaps") != [] or "resource=configmaps" not in lines["L1"]["text"]:
        raise ValueError("the example lacks evidence contradicting the alert")
    searches = {key for key, cell in cells.items() if cell["reading"] == "searched_empty"
                and isinstance(cell["coverage"], dict) and cell["coverage"]["rows_read"] > 0}
    if any(cell["holds_dismissal"] or cell["reading"] in ("blind", "not_run") for cell in cells.values()):
        raise ValueError("the example still has an open attack indication or an unanswered check")
    for row in rows.values():
        if row["operation"] != "recordVerdict" or row["status"] != 200:
            continue
        request = row["request"]
        if request["judgement"]["verdict"] != "fp_proven":
            continue
        if row["body"]["case"] != report["case"] or request["stamp"] != report["stamp"]:
            raise ValueError("proof refers to the wrong report")
        proof = request["judgement"]["proof"]
        if proof["kind"] == "customer":
            continue
        refs = set(proof["refs"])
        if not refs <= (lines.keys() | searches) or not refs.intersection(lines) or not refs.intersection(searches):
            raise ValueError("unresolved proof")


def _writes(rows):
    reports = [rows[k]["body"] for k in ("report", "report_interim", "report_stopped_tp", "report_judged",
                                            "report_judged_in_iris", "covered_report")]
    versions = {r["stamp"]: r for r in reports}
    if len(versions) != len(reports):
        raise ValueError("distinct revisions share a stamp")
    for item in rows.values():
        if item["operation"] != "recordVerdict" or item["status"] != 200:
            continue
        request, result = item["request"], item["body"]
        before = versions[request["stamp"]]
        if any(before[k] != result[k] for k in ("case", "platform_verdict")) or result["stamp"] in versions:
            raise ValueError("verdict changed case, platform conclusion or reused stamp")
        if any(request[k] != result["person_verdict"][k] for k in ("judgement", "why")):
            raise ValueError("recorded verdict differs from request")
        versions[result["stamp"]] = result
    closed = rows["closed"]
    judged = versions[closed["request"]["stamp"]]
    if (judged["person_verdict"]["state"] != "recorded" or judged["case"] != closed["body"]["case"]
            or closed["body"]["stamp"] in versions):
        raise ValueError("close must follow a recorded human verdict")


def verify(doc: dict, fixtures: dict) -> List[str]:
    """Check the actual exported bodies, including edges a JSON schema cannot check."""
    rows = fixtures["fixtures"]
    try:
        if doc != build(fixtures):
            return ["analyst examples or local schema drifted"]
        bodies = [r["body"] for r in rows.values() if r["operation"] == "getCitedLine" and r["status"] == 200]
        report, covered = rows["report"]["body"], rows["covered_report"]["body"]
        main = _unique([b for b in bodies if _same_run(b, report)], "ref")
        other = _unique([b for b in bodies if _same_run(b, covered)], "ref")
        if len(main) + len(other) != len(bodies):
            raise ValueError("line without a report")
        _linked(doc, report, rows["matrix"]["body"], main, rows["case"]["body"], rows["group"]["body"])
        _check_proofs(rows, covered, other)
        _writes(rows)
    except (KeyError, TypeError, ValueError) as exc:
        return [f"analyst review: {exc}"]
    return []
