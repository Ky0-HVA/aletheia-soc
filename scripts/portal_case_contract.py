"""What each Portal operation of releases 1 and 2 answers and takes. Every closed list comes from the code that owns it."""
from typing import Annotated, List, Literal, Optional, Union

from pydantic import ConfigDict, Field

from _common import decision_stamp
from agents import case_origin, checks, hypotheses, iris_enrich
from feedback_collector import case_sweep
from portal_wire import (CaseRef, CellRef, Digest, LineRef, NotKnown, OPERATIONS, PortalTenant, ROLE_GROUPS, STATE_WORDS,
                         Stamp, Text, TextOrUnknown, TimeOrUnknown, UNKNOWN, Unknown, UtcTime, _Model)

Severity = Literal[(*case_origin._SEVERITY.values(), UNKNOWN)]
PlatformVerdict = Literal[(hypotheses.TP, hypotheses.FP, hypotheses.REVIEW, "none")]
ReasonCode = Literal[(*sorted(decision_stamp.REASON_CODES), UNKNOWN)]
Next = Annotated[Optional[Text], Field(description="The cursor of the next page; null after the last.")]
Opened = Annotated[TimeOrUnknown, Field(description="When the case's first alert was received (`received_at`): the store "
                                                    "keeps no time of the opening. UNKNOWN for a case opened by hand.")]


class Session(_Model):
    login: Text
    user_uuid: Text
    name: Text
    role: Literal[tuple(ROLE_GROUPS)]
    tenants: List[PortalTenant] = Field(max_length=1, description="IRIS customers within this release's scope. Empty: no access.")


ALERT_IN_CASE = ("open", "folded", "duplicate")


class CaseRow(_Model):
    case: CaseRef
    rule_id: TextOrUnknown
    pivot: TextOrUnknown = Field(description="UNKNOWN for an alert that names no main entity.")
    severity: Severity
    opened_at: Opened
    state: Literal[("open", *STATE_WORDS["LIFECYCLE"])]
    waiting: bool = Field(description="The platform has handed the case to an analyst. The store does not know to whom.")
    platform_verdict: PlatformVerdict


class CasePage(_Model):
    items: List[CaseRow]
    next: Next


class Known(_Model):
    state: Literal["known"]
    text: Text


Answer = Annotated[Union[Known, NotKnown], Field(discriminator="state")]


class Origin(_Model):
    """The first step of every playbook, answered by code from the record (`python/agents/case_origin.py`)."""
    system: Answer
    rule: Answer
    why_alert: Answer
    why_case: Answer


class CaseView(_Model):
    case: CaseRef
    title: Text
    severity: Severity
    opened_at: Opened
    state: Literal[("open", *STATE_WORDS["LIFECYCLE"])]
    origin: Origin


class Triaged(_Model):
    state: Literal["ok"]
    verdict: Literal["FP", "ESCALATE"]
    confidence: Union[float, Unknown]
    why: TextOrUnknown = Field(description="TORA's explanation, whole.")


class NotTriaged(_Model):
    state: Literal["not_triaged", "failed"]
    why: TextOrUnknown


class _Alert(_Model):
    tenant_id: PortalTenant
    alert_key: Text
    rule_id: TextOrUnknown
    severity: Severity
    received_at: TimeOrUnknown
    reason_code: ReasonCode = Field(description="The rule that decided what became of the alert.")
    triage: Annotated[Union[Triaged, NotTriaged], Field(discriminator="state")]
    alert_json: Text = Field(description="The alert as the store holds it, whole.")


class AlertOfCase(_Alert):
    state: Literal[ALERT_IN_CASE]
    case: CaseRef


class AlertOfNoCase(_Alert):
    state: Literal[tuple(s for s in STATE_WORDS["ALERT_WITHOUT_CASE"] if s not in ALERT_IN_CASE)]
    case: None
    iris_alert_id: Union[Annotated[int, Field(ge=1)], Unknown, None] = Field(
        description="The IRIS Alert it was filed as, which is no case. Null: not filed. UNKNOWN: filed, number not stored.")


class AlertPage(_Model):
    items: List[Annotated[Union[AlertOfCase, AlertOfNoCase], Field(discriminator="state")]]
    left_out: int = Field(ge=0, description="Alerts of this page that are not listed: IRIS refuses the case, or the row is "
                                            "from before the bridge wrote the case on it. The two are not told apart.")
    next: Next


class CaseSubject(_Model):
    kind: Literal["case"]
    case_id: int = Field(ge=1)
    iris_epoch: Text


class AlertSubject(_Model):
    kind: Literal["alert"]
    alert_key: Text = Field(description="The same key `listAlerts` gives the alert.")
    rule_id: TextOrUnknown


class Grouped(_Model):
    relation: Literal[(*iris_enrich._RECORDED_ROLES, "linked", "folded_into")]
    subject: Annotated[Union[CaseSubject, AlertSubject], Field(discriminator="kind")]
    basis: Text = Field(description="The words the code stored for its decision, or UNKNOWN.")
    reason_code: ReasonCode
    event_at: TimeOrUnknown
    may_open: bool = Field(description="Whether IRIS lets this person open it.")


class CaseGroup(_Model):
    case: CaseRef
    entries: List[Grouped] = Field(description="Empty: the store answered and the case is grouped with nothing.")
    left_out: int = Field(ge=0, description="Members the store holds and this answer does not list.")


class Hypothesis(_Model):
    hypothesis_id: Text
    statement: Text
    predicts: TextOrUnknown
    refuted_if: TextOrUnknown
    side: Literal["attack", "benign"]
    standing: Literal[tuple(hypotheses.OUTCOME_OF)]


class CheckAnswered(_Model):
    kind: Literal["check"]
    check: Text
    entity: Text


class ToraAnswered(_Model):
    kind: Literal["tora_task"]
    task_id: Text


class VeraAnswered(_Model):
    kind: Literal["vera_test"]
    task_id: Optional[Text] = Field(description="The task whose question VERA answered; null for her refutation test.")


class _Cell(_Model):
    cell_id: CellRef
    column_key: Digest = Field(description="Who answered, which question and about which entity: the column. One hypothesis "
                                           "can have several cells in a column, and the screen shows each of them.")
    hypothesis_id: Text
    question: Text
    stage: TextOrUnknown
    weight_tier: TextOrUnknown
    rows: Union[Annotated[int, Field(ge=0, le=9007199254740991)], Unknown] = Field(
        description="Matching rows, independently of lines printed or rows scanned. UNKNOWN for an unanswered test.")
    examined_rows: Union[Annotated[int, Field(ge=0, le=9007199254740991)], Unknown] = Field(
        description="Rows actually checked against the task clauses. A cited example need not be a match.")
    count_reason: Text = Field(description="Why the scoring rule counts or holds this cell.")
    holds_dismissal: bool = Field(description="An attack indication that keeps this hypothesis from elimination, even without score.")
    answered_by: Annotated[Union[CheckAnswered, ToraAnswered, VeraAnswered], Field(discriminator="kind")]


class DecidingCell(_Cell):
    """Rows past the alert's own event that count for or against the hypothesis. But for `AloneCell`, no other cell counts."""
    reading: Literal["rows"]
    bearing: Literal["supports", "refutes"]
    decides: Literal[True]
    beyond_alert: Literal[True]
    history_only: bool
    refs: List[LineRef] = Field(min_length=1)


class AloneCell(_Cell):
    """The alert's own event read back, on a check that declares such a line proof of an attack by itself. It counts."""
    reading: Literal["rows"]
    bearing: Literal["supports"]
    decides: Literal[True]
    alone: Literal[True]
    beyond_alert: Union[Literal[False], Unknown]
    history_only: Literal[False]
    refs: List[LineRef] = Field(min_length=1)


class ContextCell(_Cell):
    """Rows that do not count, whatever they lean toward."""
    reading: Literal["rows"]
    bearing: Literal["supports", "refutes", "none"]
    decides: Literal[False]
    beyond_alert: Union[bool, Unknown]
    history_only: bool
    refs: List[LineRef]


class SearchCoverage(_Model):
    """Scope of an executed search. Scanned rows are not matching rows."""
    source: Text
    start: UtcTime
    end: UtcTime
    rows_read: int = Field(ge=0, le=9007199254740991)


class PresenceCoverage(_Model):
    """Source inventory for a search. Never a scan count."""
    source: Text
    window: Text
    records_of_kind: int = Field(ge=1)
    entity_records: Union[Annotated[int, Field(ge=1)], Unknown]


class EmptyCell(_Cell):
    """The source was read and held nothing. It never refutes."""
    reading: Literal["searched_empty"]
    coverage: Union[SearchCoverage, PresenceCoverage, Unknown]
    bearing: Literal["supports", "none"]
    decides: Literal[False]


class UnansweredCell(_Cell):
    """The source could not be read, or nothing was asked. Not an answer, so it bears on nothing. A check that gave rows has
    this cell too when one of its facts is blind."""
    reading: Literal["blind", "not_run"]
    bearing: Literal["none"]
    decides: Literal[False]
    why: Text
    needs: Union[Annotated[List[Literal[tuple(checks.SOURCES)]], Field(min_length=1)], Unknown] = Field(
        description="The log sources the check reads, any one of which could have answered. UNKNOWN: none is declared.")


Cell = Union[DecidingCell, AloneCell, ContextCell, EmptyCell, UnansweredCell]


class BlindCheck(_Model):
    check: TextOrUnknown
    status: TextOrUnknown


class ScopeGap(_Model):
    """An assessment for an entity and stage. A gap is never negative evidence."""
    entity: TextOrUnknown
    stage: TextOrUnknown
    checks: List[BlindCheck]
    note: TextOrUnknown
    holds_dismissal: Union[bool, Unknown]


class StoredMatrix(_Model):
    state: Literal["stored"]
    stamp: Stamp
    case: CaseRef
    run_id: Text
    at: UtcTime
    hypotheses: List[Hypothesis] = Field(min_length=1)
    cells: List[Cell]
    scope_gaps: Union[List[ScopeGap], Unknown]


class MatrixNotStored(_Model):
    """A case concluded before the matrix was stored. The report's own table is shown instead."""
    state: Literal["not_stored"]
    case: CaseRef
    show_instead: Literal["getReport"]


MatrixView = Annotated[Union[StoredMatrix, MatrixNotStored], Field(discriminator="state")]


def _label(tag: str, **more) -> ConfigDict:
    """The HITL tag a verdict becomes, on its exported schema. `none` writes no tag, so no rule's weight moves."""
    if tag not in (*case_sweep.VALID_TAGS, "none"):
        raise ValueError(f"{tag} is no tag of case_sweep.VALID_TAGS")
    return ConfigDict(json_schema_extra={"x-feedback-label": tag, **more})


class TpWithImpact(_Model):
    model_config = _label("TP_CONFIRMED")
    verdict: Literal["tp_with_impact"]


class TpNoImpact(_Model):
    model_config = _label("TP_CONFIRMED")
    verdict: Literal["tp_no_impact"]


class ProofByEvidence(_Model):
    kind: Literal["evidence"]
    refs: List[Union[LineRef, CellRef]] = Field(min_length=1, description="Lines (`L3`) of the report that was read, or ids of matrix "
                                                       "cells: a search that found nothing has a cell and no line.")


class ProofByCustomer(_Model):
    kind: Literal["customer"]
    confirmed_by: Text
    confirmed_at: UtcTime
    no_impact: Literal[True]


class FpProven(_Model):
    model_config = _label("FP_DISMISSED")
    verdict: Literal["fp_proven"]
    proof: Annotated[Union[ProofByEvidence, ProofByCustomer], Field(discriminator="kind")]


class FpNeedsMonitoring(_Model):
    """The evidence neither proves the attack nor excludes it. No tag says that today: FP_DISMISSED lowers the rule's weight."""
    model_config = _label("none", **{"x-gap": "PU-3"})
    verdict: Literal["fp_needs_monitoring"]
    missing_logs: List[Text] = Field(min_length=1)
    deciding_line: Text = Field(description="The log line that would change the conclusion.")


Judgement = Annotated[Union[TpWithImpact, TpNoImpact, FpProven, FpNeedsMonitoring], Field(discriminator="verdict")]


class NoVerdict(_Model):
    state: Literal["none"]


class RecordedVerdict(_Model):
    state: Literal["recorded"]
    judgement: Judgement
    by: Text
    at: UtcTime
    why: Text


class VerdictInIris(_Model):
    """Given on the IRIS page: a tag, a note or an outcome, which names none of the four."""
    state: Literal["given_in_iris"]
    label: Literal[tuple(case_sweep.VALID_TAGS)]


PersonVerdict = Annotated[Union[NoVerdict, RecordedVerdict, VerdictInIris, NotKnown], Field(discriminator="state")]


class CitedClaim(_Model):
    kind: Literal["cited"]
    text: Text
    refs: List[LineRef] = Field(min_length=1)
    on_line: Union[List[Text], Unknown] = Field(description="Only these values are cited in the printed line. This does not prove the sentence.")
    not_on_line: List[Text] = Field(description="Specific values absent from every record the report read, not just the cited one.")
    not_printed: Union[List[Text], Unknown] = Field(description="Held in the record, absent from the cited line's text.")


class UncitedClaim(_Model):
    """Nothing the platform stored holds this sentence."""
    kind: Literal["uncited"]
    text: Text


class ClaimsRead(_Model):
    state: Literal["read"]
    items: List[Annotated[Union[CitedClaim, UncitedClaim], Field(discriminator="kind")]]


class VerdictRule(_Model):
    verdict: Literal[hypotheses.TP, hypotheses.FP, hypotheses.REVIEW]
    clause: TextOrUnknown
    reason: TextOrUnknown
    gate: Optional[TextOrUnknown] = Field(description="What held the rule's verdict. Null when the case followed the rule.")


class Report(_Model):
    state: Literal["interim", "final"]
    case: CaseRef
    run_id: Text
    at: UtcTime
    text: Text
    stop_reason: Optional[Text]
    next_test: TextOrUnknown
    missing: Union[List[Text], Unknown]
    would_fill: Union[List[Text], Unknown]
    since: Union[List[Text], Unknown]
    claim_scope: Literal["root_cause"] = Field(description="The claims check does not cover the summary or impact.")
    verdict_rule: Union[VerdictRule, Unknown]
    claims: Annotated[Union[ClaimsRead, NotKnown], Field(discriminator="state")]
    platform_verdict: PlatformVerdict
    person_verdict: PersonVerdict
    stamp: Stamp


class ReportNotWritten(_Model):
    """No run has a row in `case_verdicts`. One that left only a note in IRIS has none until `PU-2` writes it. A person may
    still have judged the case."""
    state: Literal["not_written"]
    case: CaseRef
    person_verdict: PersonVerdict
    stamp: Stamp


ReportView = Annotated[Union[Report, ReportNotWritten], Field(discriminator="state")]


class _Source(_Model):
    event_ids: Union[List[Text], Unknown] = Field(description="Opaque source ids, not search parameters or line refs.")


class FromDetection(_Source):
    kind: Literal["detection"]
    rule_id: Text


class FromCheck(_Source):
    entity: TextOrUnknown
    kind: Literal["check"]
    check: Text
    window: Text
    task_id: Optional[Text]


class FromTask(_Source):
    check: TextOrUnknown
    kind: Literal["task"]
    question: Text
    task_id: Optional[Text]


class CitedLine(_Model):
    case: CaseRef
    run_id: Text
    ref: LineRef
    text: Text = Field(description="The whole line, never cut.")
    event_at: TimeOrUnknown
    collected_from: List[Annotated[Union[FromDetection, FromCheck, FromTask], Field(discriminator="kind")]] = Field(
        description="Each detection, check or task that brought the line in. Empty: no stored line is this text.")


class _Access(_Model):
    at: UtcTime
    login: TextOrUnknown
    user_uuid: TextOrUnknown
    address: Text
    action: Literal[OPERATIONS]
    outcome: Literal["allowed", "denied", "unreadable"]


class AccessOfTenant(_Access):
    kind: Literal["tenant"]
    tenant_id: PortalTenant
    case_id: Optional[int] = Field(ge=1)
    iris_epoch: Optional[Text]


class AccessOfNoTenant(_Access):
    """No tenant was established: a sign-in, a call while IRIS gave no answer, or a case number IRIS refused."""
    kind: Literal["no_tenant"]
    asked_case_id: Optional[int] = Field(ge=1, description="The number that was asked for. Nothing else is said of that case.")


class AccessGap(_Model):
    """The log could not be written between these two times. Reads went on and are not listed; every write was refused."""
    kind: Literal["gap"]
    since: Union[UtcTime, Unknown]
    until: UtcTime


class AccessPage(_Model):
    items: List[Annotated[Union[AccessOfTenant, AccessOfNoTenant, AccessGap], Field(discriminator="kind")]]
    next: Next


class VerdictWrite(_Model):
    stamp: Stamp
    why: Text
    judgement: Judgement


class VerdictWritten(_Model):
    """Both verdicts: the person's is added, the platform's stays as it was."""
    case: CaseRef
    person_verdict: RecordedVerdict
    platform_verdict: PlatformVerdict
    stamp: Stamp


class CloseWrite(_Model):
    stamp: Stamp
    why: Text


class CaseClosed(_Model):
    case: CaseRef
    closed_by: Text
    closed_at: UtcTime
    stamp: Stamp
