"""Post-adjudication report guards: verdict-prose consistency, evidence-file citations, and intact root-cause fallback.

Pure transformations over report dicts, alerts, and finding lists:
  * `enforce_verdict_prose_consistency(verdict, report)` — scrubs self-dismissing or premature-conviction
    prose that contradicts the final verdict (especially `REVIEW` / `INCONCLUSIVE`), recording `_report_guard_rewrites`
    on a copy without mutating the caller's dict.
  * `collect_evidence_file_refs(findings, vera_found=None)` — collects distinct non-empty `evidence_file`
    names/ids from check and VERA findings (G2).
  * `render_cited_root_cause_fallback(alert, findings)` — extracts full intact `event_id`, `time`,
    `hostname`/`workload`, and intact command/path fields from triggering/positive events (G11; never truncated).
"""
from __future__ import annotations

import copy
import re

from pydantic import BaseModel

from agents import entity_scope, hypotheses

INCONCLUSIVE_GUARD_TEXT = (
    "INCONCLUSIVE — available telemetry neither confirms nor refutes an attack; "
    "unresolved scope/evidence gaps remain"
)
FP_GUARD_TEXT = "uncorroborated alert pattern — reviewed telemetry does not establish unauthorized activity"
TP_GUARD_TEXT = "corroborated security incident — observed telemetry requires analyst containment and remediation"

_GUARD_TEXTS = (INCONCLUSIVE_GUARD_TEXT, FP_GUARD_TEXT, TP_GUARD_TEXT)

REVIEW_VERDICTS = frozenset({"REVIEW", "INCONCLUSIVE", "UNDETERMINED"})
FP_VERDICTS = frozenset(hypotheses.EXONERATING_VERDICTS)
TP_VERDICTS = frozenset({"TP", "TP_CONFIRMED", "TP_LATER", "TRUE_POSITIVE"})

PROSE_FIELDS = ("summary", "rationale", "root_cause", "impact", "narrative", "conclusion")

_CLAUSE_SPLIT_RX = re.compile(r"(\s*(?:\n+|(?<=[.!?;])\s+))")
_TRAILING_PUNCT_RX = re.compile(r"([.!?;]+)$")
_NEGATION_RX = re.compile(
    r"\b(?:not|no|never|neither|nor|cannot|can't|couldn't|doesn't|does\s+not|did\s+not|"
    r"do\s+not|isn't|is\s+not|was\s+not|won't|will\s+not|unable\s+to|fails?\s+to|"
    r"failed\s+to|without|rule[sd]?\s+out|refute[sd]?|reject(?:s|ed)?)\b",
    re.I,
)

_FP_ASSERTION_PATTERNS = (
    re.compile(
        r"(?:(?:appears?|seems?)\s+to\s+be|likely\s+(?:is|to\s+be)?|is\s+(?:most\s+)?likely|"
        r"assessed\s+as|classified\s+as|determined\s+to\s+be|confirmed\s+as|is|was)?\s*"
        r"(?:a\s+)?false\s+positive\b",
        re.I,
    ),
    re.compile(
        r"(?:(?:appears?|seems?)\s+to\s+be\s+|likely\s+|confirmed\s+|assessed\s+as\s+|"
        r"classified\s+as\s+|is\s+|was\s+)?benign\s+activity\b",
        re.I,
    ),
    re.compile(
        r"\b(?:confirmed|assessed\s+as|classified\s+as|likely|appears?\s+to\s+be|"
        r"seems?\s+to\s+be|is|was)\s+benign\b",
        re.I,
    ),
    re.compile(r"\bfalse\s+alarm\b", re.I),
    re.compile(
        r"\bno\s+(?:attack|intrusion|malicious\s+activity|compromise|security\s+incident)\s+occurred\b",
        re.I,
    ),
)

_TP_ASSERTION_PATTERNS = (
    re.compile(
        r"\bconfirmed\s+(?:a\s+|an\s+)?(?:compromise|intrusion|breach|attack|"
        r"security\s+incident|incident|malicious(?:\s+activity)?|true\s+positive)\b",
        re.I,
    ),
    re.compile(r"\b(?:compromise|intrusion|breach|exploitation)\s+(?:is|was)\s+confirmed\b", re.I),
    re.compile(
        r"(?:(?:appears?|seems?)\s+to\s+be|likely\s+(?:is|to\s+be)?|is\s+(?:most\s+)?likely|"
        r"assessed\s+as|classified\s+as|determined\s+to\s+be|is|was)?\s*(?:a\s+)?true\s+positive\b",
        re.I,
    ),
    re.compile(r"\bactive\s+(?:compromise|intrusion)\b", re.I),
)

_SKIP_FINDING_STATES = frozenset({
    "negative", "blind", "no-record", "not-run", "void", "refused", "failed", "skipped",
    "tested-negative", "no-logs", "logs-unknown", "handed-back",
})
_TIME_FIELDS = ("time", "first_seen", "event_time", "ts", "@timestamp", "timestamp", "last_seen")
_ANCHOR_FIELDS = (
    "cmd_line", "command", "parent_cmd_line", "process_path", "file_path",
    "image_loaded", "url_path", "url_query", "reg_key", "reg_value", "wmi_target",
)
_DETAIL_FIELDS = (*_ANCHOR_FIELDS, "process_name", "rule_id", "rule_description")
_MAX_FALLBACK_EVENTS = 10


class GuardRewrite(BaseModel):
    """Audit record for a single contradictory prose rewrite."""

    field: str
    verdict: str
    matched: str
    replacement: str


def is_guard_phrase(text: str) -> bool:
    """True when `text` is one of the platform's own guarded wording placeholders."""
    clean = str(text or "").strip().rstrip(".!?;").strip()
    return clean in _GUARD_TEXTS


def _verdict_bucket(verdict: str) -> tuple[str, tuple[re.Pattern[str], ...], str]:
    norm = str(verdict or "").strip().upper()
    if norm in REVIEW_VERDICTS:
        return "REVIEW", _FP_ASSERTION_PATTERNS + _TP_ASSERTION_PATTERNS, INCONCLUSIVE_GUARD_TEXT
    if norm in FP_VERDICTS:
        return norm, _TP_ASSERTION_PATTERNS, FP_GUARD_TEXT
    if norm in TP_VERDICTS:
        return norm, _FP_ASSERTION_PATTERNS, TP_GUARD_TEXT
    return norm, (), ""


def _contradictory_match(clause: str, patterns: tuple[re.Pattern[str], ...]) -> str:
    for rx in patterns:
        m = rx.search(clause)
        if not m:
            continue
        prefix = clause[:m.start()].rsplit(",", 1)[-1]
        if _NEGATION_RX.search(prefix):
            continue
        return m.group(0).strip()
    return ""


def _scrub_field(
    field: str, text: str, norm_verdict: str, patterns: tuple[re.Pattern[str], ...], guard_text: str,
) -> tuple[str, list[dict[str, str]]]:
    parts = _CLAUSE_SPLIT_RX.split(text)
    out_parts: list[str] = []
    rewrites: list[dict[str, str]] = []
    prev_was_guard = False
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out_parts.append(part)
            continue
        stripped = part.strip()
        if not stripped:
            out_parts.append(part)
            continue
        matched = _contradictory_match(stripped, patterns)
        if not matched:
            prev_was_guard = is_guard_phrase(stripped)
            out_parts.append(part)
            continue
        punct_m = _TRAILING_PUNCT_RX.search(stripped)
        punct = punct_m.group(1) if punct_m else ""
        replacement = f"{guard_text}{punct}"
        rewrites.append(
            GuardRewrite(field=field, verdict=norm_verdict, matched=stripped, replacement=replacement).model_dump()
        )
        if prev_was_guard and out_parts and idx > 0:
            out_parts.pop()
        else:
            out_parts.append(replacement)
        prev_was_guard = True
    return "".join(out_parts), rewrites


def enforce_verdict_prose_consistency(verdict: str, report: dict) -> dict:
    """Return a copy of `report` whose prose aligns with `verdict`, recording `_report_guard_rewrites`.

    When `verdict` is `REVIEW` (`INCONCLUSIVE`), both self-dismissing FP/benign assertions and
    premature-conviction compromise claims in `summary`, `rationale`, `root_cause`, `impact`
    (plus `narrative`/`conclusion`) are replaced with `INCONCLUSIVE_GUARD_TEXT`. On `FP`/`BENIGN`,
    affirmative compromise claims are scrubbed; on `TP`, false-positive claims are scrubbed.
    Input `report` is never mutated in place.
    """
    out = copy.deepcopy(report) if isinstance(report, dict) else {}
    existing = out.get("_report_guard_rewrites")
    rewrites: list[dict[str, str]] = list(existing) if isinstance(existing, list) else []
    norm_verdict, patterns, guard_text = _verdict_bucket(verdict)
    if not patterns:
        out["_report_guard_rewrites"] = rewrites
        return out
    for field in PROSE_FIELDS:
        val = out.get(field)
        if not isinstance(val, str) or not val.strip():
            continue
        scrubbed, field_rewrites = _scrub_field(field, val, norm_verdict, patterns, guard_text)
        if field_rewrites:
            out[field] = scrubbed
            rewrites.extend(field_rewrites)
    out["_report_guard_rewrites"] = rewrites
    return out


def _ref_from_entry(ef: object) -> str:
    if isinstance(ef, str):
        return ef.strip()
    if not isinstance(ef, dict):
        return ""
    name = str(ef.get("name") or ef.get("filename") or "").strip()
    if name:
        return name
    eid = ef.get("id")
    if eid not in (None, "") and not isinstance(eid, bool):
        return str(eid).strip()
    return ""


def _finding_evidence_refs(item: object) -> list[str]:
    if not isinstance(item, dict):
        return []
    candidates: list[object] = [item.get("evidence_file")]
    for subkey in ("out", "data"):
        sub = item.get(subkey)
        if isinstance(sub, dict):
            candidates.append(sub.get("evidence_file"))
    extra = item.get("evidence_files")
    if isinstance(extra, (list, tuple)):
        candidates.extend(extra)
    refs: list[str] = []
    for cand in candidates:
        ref = _ref_from_entry(cand)
        if ref:
            refs.append(ref)
    return refs


def collect_evidence_file_refs(findings: list, vera_found: list | None = None) -> list[str]:
    """Extract distinct non-empty `evidence_file['name']` / `evidence_file['id']` citations (G2)."""
    refs: list[str] = []
    for source in (findings or (), vera_found or ()):
        if not isinstance(source, (list, tuple)):
            continue
        for item in source:
            refs.extend(_finding_evidence_refs(item))
    return list(dict.fromkeys(refs))


def _dict_rows_from_block(block: object) -> list[dict]:
    if not isinstance(block, dict):
        return []
    cols = [str(c) for c in block.get("columns") or []]
    rows = block.get("rows") or []
    out: list[dict] = []
    for row in rows:
        if isinstance(row, dict):
            out.append(row)
        elif isinstance(row, (list, tuple)) and cols:
            out.append(dict(zip(cols, row)))
    return out


def _positive_finding_rows(findings: list) -> list[dict]:
    out: list[dict] = []
    for f in findings or ():
        if not isinstance(f, dict) or f.get("error"):
            continue
        state = str(f.get("state") or f.get("status") or "").strip().lower()
        if state in _SKIP_FINDING_STATES:
            continue
        out.extend(r for r in f.get("rows") or () if isinstance(r, dict))
        out.extend(_dict_rows_from_block(f.get("check_rows")))
        out.extend(_dict_rows_from_block((f.get("out") or {}).get("check_rows") if isinstance(f.get("out"), dict) else None))
        if isinstance(f.get("hits"), list):
            out.extend(r for r in f["hits"] if isinstance(r, dict))
        data = f.get("data") if isinstance(f.get("data"), dict) else {}
        if isinstance(data.get("hits"), list):
            out.extend(r for r in data["hits"] if isinstance(r, dict))
    return out


def _alert_event_rows(alert: dict) -> list[dict]:
    a = alert if isinstance(alert, dict) else {}
    records = [a] + [m for m in a.get("campaign_member_alerts") or () if isinstance(m, dict)]
    out: list[dict] = []
    for rec in records:
        out.extend(e for e in entity_scope.triggering_events(rec) if isinstance(e, dict))
        out.extend(e for e in rec.get("contributing_events") or () if isinstance(e, dict))
        out.append(rec)
    return out


def _extract_event_id(row: dict) -> str:
    eid = str(row.get("event_id") or "").strip()
    if eid:
        return eid
    eids = row.get("event_ids")
    if isinstance(eids, (list, tuple)):
        full_ids = [str(x).strip() for x in eids if str(x or "").strip()]
        return ", ".join(dict.fromkeys(full_ids))
    return ""


def _extract_host_or_workload(row: dict) -> tuple[str, str]:
    wl = str(row.get("workload") or "").strip()
    if wl:
        return "workload", wl
    wls = row.get("workloads")
    if isinstance(wls, (list, tuple)):
        vals = [str(x).strip() for x in wls if str(x or "").strip()]
        if vals:
            return "workload", ", ".join(dict.fromkeys(vals))
    ns = str(row.get("namespace") or "").strip()
    pod = str(row.get("pod") or row.get("pod_name") or "").strip()
    if ns and pod:
        return "workload", f"{ns}/{pod}"
    for key in ("hostname", "device_name", "Computer", "ComputerName"):
        val = str(row.get(key) or "").strip()
        if val:
            return "hostname", val
    return "", ""


def _has_root_cause_anchor(row: dict, eid: str, target_kind: str) -> bool:
    if eid or target_kind == "workload":
        return True
    return any(str(row.get(k) or "").strip() for k in _ANCHOR_FIELDS)


def _format_intact_value(val: str) -> str:
    clean = str(val)
    if "`" in clean or "\n" in clean:
        fence = "``" if "``" not in clean else "```"
        return f"{fence} {clean} {fence}"
    return f"`{clean}`"


def _row_to_citation(row: dict) -> tuple[tuple[str, str, str, str], str] | None:
    eid = _extract_event_id(row)
    target_kind, target_val = _extract_host_or_workload(row)
    if not _has_root_cause_anchor(row, eid, target_kind):
        return None
    when = next((str(row[k]).strip() for k in _TIME_FIELDS if row.get(k) not in (None, "")), "")
    details = [(k, str(row[k])) for k in _DETAIL_FIELDS if row.get(k) not in (None, "", []) and str(row[k]).strip()]
    if not details and not eid:
        return None
    parts: list[str] = []
    if eid:
        parts.append(f"event_id={_format_intact_value(eid)}")
    if when:
        parts.append(f"time={_format_intact_value(when)}")
    if target_kind and target_val:
        parts.append(f"{target_kind}={_format_intact_value(target_val)}")
    for k, val in details:
        parts.append(f"{k}={_format_intact_value(val)}")
    sig = (eid, when, target_val, details[0][1] if details else "")
    return sig, "- " + " · ".join(parts)


def render_cited_root_cause_fallback(alert: dict, findings: list) -> str:
    """Extract intact `event_id`, `time`, `hostname`/`workload`, and command/path citations for Root Cause (G11).

    Values from telemetry rows are preserved 100% intact (never truncated). When more than
    `_MAX_FALLBACK_EVENTS` distinct events qualify, whole excess rows are counted rather than
    slicing any field.
    """
    candidates = _alert_event_rows(alert) + _positive_finding_rows(findings)
    seen: set[tuple[str, str, str, str]] = set()
    lines: list[str] = []
    for row in candidates:
        built = _row_to_citation(row)
        if not built:
            continue
        sig, line = built
        if sig in seen:
            continue
        seen.add(sig)
        lines.append(line)
    if not lines:
        return ""
    shown = lines[:_MAX_FALLBACK_EVENTS]
    extra = len(lines) - len(shown)
    if extra > 0:
        shown.append(f"- (+{extra} more triggering/positive event(s), intact on the case's evidence files)")
    return "\n".join(shown)
