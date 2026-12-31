"""Drive the HITL loop from IRIS itself, because nothing calls the webhook it was built around.

`/iris/case-closed` was written to be called by DFIR-IRIS on a `case.close` event. IRIS v2.4.27 does
ship an outbound webhook module (`iris_webhooks_module`), but `post_init.register_default_modules`
registers it DISABLED; its case-close hook is an `on_postload` hook, which runs only in a Celery
worker fed by RabbitMQ that this deployment does not run (only `on_preload` hooks run inline); and
every hook is sent with static configured headers, so it cannot produce the body HMAC
`app._verify_sig` requires. Polling is the trigger for those reasons. Nothing has ever called that
endpoint, so:

Measured on the live cluster before this existed: `GET /collections` → `{"collections": []}`.

So the trigger becomes a sweep. IRIS is polled for cases that are CLOSED and carry an analyst's
verdict (one of the five tags, the verdict note, or an Outcome that maps to one), and each one is
fed through the same `process_close` the webhook would have called —
same payload shape, same Redis idempotency, so a re-sweep is free and the HTTP endpoint keeps
working if a webhook ever does appear.

Each sweep also writes the FP ledger (`case_outcomes`, ClickHouse `soc.case_outcomes`): the analyst's
verdict per detection, and for the cases nobody adjudicated the simulator's marker, the AI's final
verdict or the platform's close — each row names its `label_source`, and none of them reaches a
learning sink.

It also stores what each concluded incident left for later cases, and applies the analyst's review tag to it (`_precedents`), and
reads what the analysts ask through tags on open cases, each command once (`_commands`).

Two things it deliberately does NOT do:
  * treat a closed case with no verdict tag as an error, or as a verdict. It is neither: it is an
    analyst who closed without tagging, and the sweep REPORTS the count so "nobody is tagging" and
    "the sweep is broken" stay tellable apart.
  * infer the verdict from anything but what the analyst set: their tag, their verdict note, or the
    case's Outcome. Never from AI output. The whole value of this loop is that a HUMAN decided; a
    heuristic here would feed the agents their own opinions back.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time

from _common import case_memory, knowledge
from agents import case_commands, precedents, task_kind
from feedback_collector import case_outcomes

log = logging.getLogger("aletheia.feedback.sweep")

VALID_TAGS = ("TP_CONFIRMED", "TP_LATER", "FP_DISMISSED", "NEEDS_HUNT", "BENIGN_ENV")

_TAG_SPLIT = re.compile(r"[,;\s]+")

AI_FINAL_KEYS = ("ai_final_verdict", "ai_final_by", "ai_final_conclusion")

SWEEP_MAX_CASES = int(os.getenv("HITL_SWEEP_MAX_CASES", "500"))
CAMPAIGN_FANOUT_MAX = int(os.getenv("HITL_CAMPAIGN_FANOUT_MAX", "25"))

VERDICT_NOTE_TITLE = os.getenv("HITL_VERDICT_NOTE_TITLE", "Analyst Verdict")

OUTCOME_VERDICTS = {1: "FP_DISMISSED",
                    2: "TP_CONFIRMED",
                    4: "TP_CONFIRMED",
                    5: "BENIGN_ENV"}


def outcome_verdict(record) -> str:
    """The verdict the case's Outcome maps to, or "" for Unknown, Not applicable, or no field."""
    sid = record.get("status_id") if isinstance(record, dict) else None
    if isinstance(sid, bool):
        return ""
    try:
        return OUTCOME_VERDICTS.get(int(sid), "")
    except (TypeError, ValueError):
        return ""


def _contradicts(tag: str, outcome: str) -> bool:
    """Whether a tag/note verdict and the mapped Outcome name different verdicts.

    TP_LATER is a true positive whose action waits (docs/hitl-taxonomy.md, not in this release) and NEEDS_HUNT withholds
    a verdict, so a true-positive Outcome agrees with the first and no Outcome contradicts the
    second. Counting either would report a conflict the analyst never expressed."""
    if not (tag and outcome) or tag == "NEEDS_HUNT":
        return False
    return ("TP_CONFIRMED" if tag == "TP_LATER" else tag) != outcome


_TAG_FORMS = {t: re.compile(r"(?<![A-Z0-9])" + t.replace("_", r"[_\-\s]") + r"(?![A-Z0-9])", re.I)
              for t in VALID_TAGS}


def verdict_tag(row: dict) -> str:
    """The analyst's verdict tag on a case row, or "" when they closed without one."""
    tags = row.get("case_tags")
    raw = ",".join(str(t) for t in tags) if isinstance(tags, list) else str(tags or "")
    for t in VALID_TAGS:
        if any(tok.strip().upper() == t for tok in _TAG_SPLIT.split(raw)):
            return t
    for t, rx in _TAG_FORMS.items():
        if rx.search(raw):
            return t
    return ""


_REVIEW_FORMS = {name: re.compile(r"(?<![A-Za-z0-9])kb[:_\-\s]" + name + r"(?![A-Za-z0-9])", re.I) for name in ("approve", "reject")}
CONFLICT = "conflict"


def review_tag(row) -> str:
    """`knowledge.APPROVE_TAG`, `knowledge.REJECT_TAG`, `CONFLICT` for both, or "" for neither."""
    tags = row.get("case_tags") if isinstance(row, dict) else None
    raw = ",".join(str(t) for t in tags) if isinstance(tags, list) else str(tags or "")
    approve, reject = _REVIEW_FORMS["approve"].search(raw), _REVIEW_FORMS["reject"].search(raw)
    return CONFLICT if approve and reject else knowledge.APPROVE_TAG if approve else knowledge.REJECT_TAG if reject else ""


def history_logins(detail) -> list:
    """Every login IRIS's own history names on a case, each once, in time order. It says who changed the case, not what."""
    h = detail.get("modification_history") if isinstance(detail, dict) else None
    items = list(h.items()) if isinstance(h, dict) else list(enumerate(h)) if isinstance(h, list) else []
    dated = []
    for at, e in items:
        if isinstance(e, dict) and str(e.get("user") or "").strip():
            try:
                dated.append((float(at), str(e["user"]).strip()))
            except (TypeError, ValueError):
                continue
    return list(dict.fromkeys(login for _at, login in sorted(dated)))


def has_tags_field(row: dict) -> bool:
    """Whether the row carries `case_tags` AT ALL — absent is a different fact from empty.

    The implementation said the opposite of the docstring: it returned False for an EMPTY value, so
    "the field is not in this response" and "nobody has tagged this case" were one answer. Measured
    on the live instance — the detail endpoint returns `case_tags` among 26 fields, and every closed
    case carries it empty. The platform then reported a FIELD problem for 103 cases while the field
    was there and the analysts simply had not used it. Those need opposite responses: one is a bug
    to fix, the other is a process nobody is running."""
    return isinstance(row, dict) and "case_tags" in row


_FIELDS_REPORTED = False


def _note_body(iris, cid: int, title: str):
    """A note's body, "" when the case has none, and None when it could not be read.

    `get_note_body` raises on a read that failed, and over MCP the same failure arrives as an
    `{"error": …}` envelope instead of a string. Both are "unknown", never "no note": the sweep decides
    who closed a case, and which verdict channel wins, on whether a note is there."""
    try:
        body = iris.get_note_body(int(cid), title)
    except Exception:                                    # noqa: BLE001 — unreadable, said by the caller
        return None
    return body if isinstance(body, str) else None


NOT_A_DETECTION = ("tuning",)
NOT_JUDGED = "NOT_A_DETECTION"


_KB_SETTLED: set = set()


def _settle_folds(entries: list, out: dict) -> None:
    """Each folded case's move in the knowledge store (`knowledge.supersede_for_case`): the retry of the bridge's call, and
    of what a late task wrote since. A failure is counted and asked again next sweep; it stops nothing."""
    if not knowledge.configured():
        return
    for e in entries:
        into = e.get("superseded_by") or e.get("umbrella")
        if not (str(into or "").isdigit() and e.get("tenant_id")) or e.get("state") not in ("closed", "superseded"):
            continue
        key = ("fold", e["tenant_id"], int(e["case_id"]), int(into))
        if key in _KB_SETTLED:
            continue
        try:
            done = knowledge.supersede_for_case(e["tenant_id"], int(e["case_id"]), str(e.get("iris_epoch") or ""),
                                                actor="feedback-collector", container_case_id=int(into),
                                                reason=f"folded into #{int(into)}")
        except (knowledge.KnowledgeError, knowledge.NotATenant) as x:
            out["kb_moves_failed"] += 1
            log.warning("[sweep] case %s's move into #%s did NOT reach the knowledge store (%s) — asked again next sweep",
                        e.get("case_id"), into, x)
            continue
        _KB_SETTLED.add(key)
        out["kb_moved"] += 1
        out["kb_superseded"] += len(done)


def _settle_verdict(iris, row: dict, tag: str, tenant, out: dict) -> None:
    """A case whose verdict changed: the record of an alert this pass did not write again still says the old one, and is
    superseded. Asked only once every alert of the case took the verdict, or a retry would find its record ended."""
    cid = row.get("case_id") or row.get("id")
    key = ("verdict", str(tenant), str(cid), tag)
    if not (tenant and str(cid).isdigit() and knowledge.configured()) or key in _KB_SETTLED:
        return
    try:
        done = knowledge.supersede_for_case(tenant, int(cid), iris.iris_epoch(row), actor="feedback-collector",
                                            reason=f"the analyst's verdict on this case is now {tag}", unless_verdict=tag)
    except (knowledge.KnowledgeError, knowledge.NotATenant) as x:
        out["kb_moves_failed"] += 1
        log.warning("[sweep] case %s's changed verdict did NOT reach the knowledge store (%s) — asked again next sweep", cid, x)
        return
    _KB_SETTLED.add(key)
    out["kb_superseded"] += len(done)


def _closers(iris, rows: list, entries: list | None = None) -> dict | None:
    """Who closed each of these closed cases, as the case state store records it (design G6): the platform's
    reason (`SUPERSEDED_BY_CAMPAIGN`, the fold's — its one close), "" for a human, None for a close the
    store has not recorded yet (the bridge's poll records what IRIS shows, every minute). A case the store
    holds no record of was closed by a human: the platform's close needs the record. `NOT_JUDGED` for a case
    of a kind that judges no detection (`NOT_A_DETECTION`). None for all when the store did not answer.
    `entries` is filled with each case's lifecycle as read."""
    if not rows:
        return {}
    got = iris.case_lifecycle([{"case_id": r.get("case_id") or r.get("id"), "iris_epoch": iris.iris_epoch(r),
                                "closed": True} for r in rows])
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("cases"), list):
        log.warning("[sweep] the cases' lifecycle could not be read (%s) — who closed them is unknown this sweep",
                    got.get("error") if isinstance(got, dict) else got)
        return None
    out = {}
    for e in got["cases"]:
        if not isinstance(e, dict) or not str(e.get("case_id") or "").isdigit():
            continue
        if entries is not None:
            entries.append(e)
        if e.get("kind") in NOT_A_DETECTION:
            out[int(e["case_id"])] = NOT_JUDGED
            continue
        if not e.get("recorded"):
            out[int(e["case_id"])] = ""
        elif e.get("state") == "closed":
            out[int(e["case_id"])] = "" if e.get("close_reason") == iris.CLOSE_ANALYST else str(e.get("close_reason") or "")
        else:
            out[int(e["case_id"])] = None
    return out


def tag_of(iris, row: dict, observed: dict | None = None) -> tuple[str, str]:
    """`(verdict_tag, where_it_came_from)` for one case: list row, detail tags, the verdict note,
    then the analyst's Outcome — and nothing else.

    `/manage/cases/list` does not project `case_tags` (vendor `list_cases_dict`; measured: 100
    closed cases, `rows_carrying_case_tags: 0`). The list read is the cheap one and is kept as the
    fast path; a row without the field falls through to `GET /manage/cases/<id>`, which is the same
    call `build_payload` already makes for the description, so a TAGGED case costs nothing extra.

    The `where` half is not decoration. "no analyst tagged anything" and "the field is not in the
    response I am reading" produce the same empty string, and only one of them is a code fault.

    `observed`, when given, receives what the record that was read carried (`outcome`: the Outcome's
    mapped verdict or "", `outcome_field`: whether `status_id` was there at all, `tags_field`: whether
    `case_tags` was, `note`: whether the verdict note was `absent`, read with `no-verdict` in it, or
    carried the `verdict`), so the caller can check a tag against the Outcome, and word a missing
    verdict from the channels that actually arrived, without reading the case twice. A list row
    carries no `status_id` on v2.4.27, so a verdict found on the list is never compared.
    """
    seen = observed if observed is not None else {}
    if has_tags_field(row) and verdict_tag(row):
        seen.update(outcome=outcome_verdict(row), outcome_field="status_id" in row, tags_field=True, review=review_tag(row))
        return verdict_tag(row), "list"
    cid = row.get("case_id") or row.get("id")
    if not str(cid).isdigit():
        return "", "no-id"
    detail = iris.get_case(int(cid)) or {}
    if not isinstance(detail, dict) or not detail or detail.get("error"):
        return "", "detail-unreadable"
    seen.update(outcome=outcome_verdict(detail), outcome_field="status_id" in detail,
                tags_field=has_tags_field(detail), review=review_tag(detail),
                history=history_logins(detail) if "modification_history" in detail else None)
    if has_tags_field(detail) and verdict_tag(detail):
        return verdict_tag(detail), "detail"
    tags_present = has_tags_field(detail)
    body = _note_body(iris, int(cid), VERDICT_NOTE_TITLE)
    if body is None:
        seen["note"] = "unreadable"
        return "", "note-unreadable"
    seen["note"] = "absent"
    if body:
        t = verdict_tag({"case_tags": body})
        seen["note"] = "verdict" if t else "no-verdict"
        if t:
            return t, "note"
    if seen["outcome"]:
        return seen["outcome"], "outcome"
    if body:
        return "", "note-has-no-verdict"
    if tags_present:
        return "", "no-verdict-set"
    global _FIELDS_REPORTED
    if not _FIELDS_REPORTED:
        _FIELDS_REPORTED = True
        log.info("[sweep] case %s: no `case_tags` on the detail and no verdict note. The detail endpoint "
                 "returns these fields: %s",
                 cid, sorted(k for k in detail if isinstance(k, str))[:60])
    return "", "no-tag-anywhere"


def _field_report(iris, rows: list) -> str:
    """What a case record actually looks like, when neither endpoint yielded a tag.

    Prints the KEY NAMES of one closed case rather than leaving an operator to guess which field
    IRIS calls this. A diagnostic that only says "not found" makes the next step a fishing trip;
    this makes the next run of `make hitl-reconcile` the answer."""
    for r in rows[:1]:
        cid = r.get("case_id") or r.get("id")
        detail = iris.get_case(int(cid)) if str(cid).isdigit() else {}
        return (f"case #{cid} list keys: {sorted(r)} · "
                f"detail keys: {sorted(detail) if isinstance(detail, dict) else detail!r}")
    return "no closed case to sample"


def _analyst_notes(iris, case_id: int) -> str:
    """What the HUMAN wrote on this case — every note the platform did not write.

    This is the part of a closed case worth remembering. The taxonomy's webhook template mapped
    `analyst_notes` to `case.case_review_status`, which is a review-state enum, not prose: even a
    working webhook would have embedded the string "Not reviewed" into agent memory under the name
    of the analyst's reasoning. Enumerating the notes and subtracting the ones the agents wrote is
    the only source that actually holds the reasoning.
    """
    from agents import iris_enrich
    got = iris_enrich.list_case_notes(case_id)
    if not isinstance(got, dict) or got.get("error"):
        return ""
    parts = []
    for n in got.get("notes") or []:
        title = str(n.get("title") or "")
        if iris_enrich.agent_wrote(title):
            continue
        body = iris_enrich.read_note(case_id, n.get("id")) or ""
        if body.strip():
            parts.append(f"[{title}] {body.strip()}")
    return "\n\n".join(parts)


_DETECTION_KEYS = ("alert_type", "hunt_name", "source", "detection_pillar", "campaign", "severity_id",
                   "hostname", "user_name", "src_ip", "dst_ip", "sim_run_id", "sim_scenario")


def _detection_fields(alert: dict, opened: str = "") -> dict:
    """The detection's own `_DETECTION_KEYS`, and `opened_at`: when the case that judges it opened."""
    if not isinstance(alert, dict):
        alert = {}
    out = {k: alert[k] for k in _DETECTION_KEYS if alert.get(k) not in (None, "", [], {})}
    al = alert.get("aletheia")
    if "detection_pillar" not in out and isinstance(al, dict) and al.get("detection_pillar"):
        out["detection_pillar"] = al["detection_pillar"]
    band = (alert.get("priority") or {}).get("band") if isinstance(alert.get("priority"), dict) else None
    if band:
        out["priority_band"] = band
    if opened:
        out["opened_at"] = opened
    return out


def closer_of(detail) -> str:
    """Who closed the case, from the history IRIS itself wrote; "" when it does not say, or names the platform."""
    h = detail.get("modification_history") if isinstance(detail, dict) else None
    items = list(h.items()) if isinstance(h, dict) else list(enumerate(h)) if isinstance(h, list) else []
    closes = []
    for at, e in items:
        if isinstance(e, dict) and "close" in str(e.get("action") or "").lower():
            try:
                closes.append((float(at), str(e.get("user") or "").strip()))
            except (TypeError, ValueError):
                continue
    login = max(closes)[1] if closes else ""
    return login if knowledge.is_person(login) else ""


def _record(iris, row: dict) -> dict:
    """The closed case as the platform recorded it (`iris_enrich.case_record`): its tenant, the alert it
    was opened on, TORA's triage and the AI's verdict — never parsed out of its Summary, where a log line
    can forge all of them (A6-01, B2-01). {} when there is no record or it cannot be read now."""
    cid = row.get("case_id") or row.get("id")
    if not str(cid).isdigit():
        return {}
    got = iris.case_record(int(cid))
    if isinstance(got, dict) and got.get("error"):
        log.info("[sweep] case %s: no record read (%s)", cid, got["error"])
    return got if isinstance(got, dict) and not got.get("error") and isinstance(got.get("alert"), dict) else {}


def build_payload(iris, row: dict, tag: str, notes: bool = True, rec: dict | None = None) -> dict:
    """One closed case → the body the webhook would have delivered, from the case's record. `notes=False`
    skips reading the analyst's notes, which only the learning sinks use."""
    cid = row.get("case_id") or row.get("id")
    rec = _record(iris, row) if rec is None else rec
    alert = rec.get("alert") or {}
    detail = iris.get_case(int(cid)) if notes and str(cid).isdigit() else {}
    triage = rec.get("triage") or {}
    verdict = rec.get("verdict") or {}
    return {
        "verdict_tag": tag,
        "iris_case_id": int(cid) if str(cid).isdigit() else None,
        "case": {
            **case_memory.key_inputs(alert),
            "alert_id":      alert.get("event_id") or alert.get("alert_id") or alert.get("finding_id") or "",
            "tenant_id":     rec.get("tenant_id") or "",
            "rule_id":       str(alert.get("rule_id") or alert.get("alert_type") or ""),
            "ai_verdict":    triage.get("verdict") or "",
            "ai_confidence": triage.get("confidence"),
            "ai_rationale":  str(triage.get("rationale") or ""),
            "ai_proposed_verdict": str(verdict.get("ai_proposed_verdict") or ""),
            **{k: str(verdict.get(k) or "") for k in AI_FINAL_KEYS},
            "src_ip":        alert.get("src_ip") or "",
            "user_name":     alert.get("user_name") or "",
            "hostname":      alert.get("hostname") or "",
            "contributors":  alert.get("contributors") or {},
            "analyst_notes": _analyst_notes(iris, int(cid)) if notes and str(cid).isdigit() else "",
            "analyst_closed_at": row.get("case_close_date") or "",
            "closed_by":     closer_of(detail),
            "iris_epoch":    iris.iris_epoch(detail) if detail else "",
            "needs_hunt":    alert.get("needs_hunt") or "",
            "detection":     _detection_fields(alert, str(row.get("case_open_date")
                                                         or row.get("open_date") or "")),
        },
    }


def _payloads_for(iris, row: dict, tag: str, notes: bool = True) -> list:
    """One verdict → every learning event it actually justifies. With `tag` "" and `notes=False`, the
    same detections for the FP ledger's read of a case nobody adjudicated.

    A `[CAMPAIGN]` umbrella is the ONLY case a human adjudicates for that incident: its members were
    merged and closed uninvestigated by design, and `close_case` writes no verdict to them, so they
    can never carry one. But the umbrella's own identity is synthetic — `rule_id` is
    `CAMPAIGN:<kind>:<value>` — so a verdict recorded against it teaches `sigma_scorer` about a rule
    that does not exist, and stores a precedent under a key no member detection resembles.

    So the verdict is applied where it belongs: once for the umbrella, and once per member under the
    member's OWN rule and key. The members are the umbrella's member rows in the store
    (`iris_enrich.case_members`, a page at a time in the order written until the cap; the rest are counted),
    every one whole and each under the umbrella's tenant: nothing in the
    case's text names a member, an alert id or a tenant to learn under (A6-01). `process_close` is
    idempotent on (case, alert), so a member seen twice costs nothing. One cap, CAMPAIGN_FANOUT_MAX.
    """
    rec = _record(iris, row)
    base = build_payload(iris, row, tag, notes, rec=rec)
    cid = base.get("iris_case_id")
    if rec.get("kind") != "campaign" and rec.get("role") != "container":
        return [base]
    keyed, unkeyed, after, members = [], 0, "", None
    while cid and len({c["alert_id"] for c, _ in keyed}) <= CAMPAIGN_FANOUT_MAX:
        got = iris.case_members(int(cid), after=after) if after else iris.case_members(int(cid))
        if not isinstance(got, dict) or got.get("error"):
            log.warning("[sweep] campaign %s: its member rows could not be read (%s) — %s, this sweep", cid,
                        (got or {}).get("error") if isinstance(got, dict) else got,
                        "the umbrella's own event only" if not keyed else f"the {len(keyed)} member(s) read before")
            if not keyed:
                return [base]
            break
        members = got.get("total", members)
        for r in got.get("rows") or []:
            if not isinstance(r, dict) or r.get("role") not in ("founding", "merged", "absorbed"):
                continue
            case = _member_case(base, r.get("alert") if isinstance(r.get("alert"), dict) else {})
            if _keyed(case):
                keyed.append((case, int(r["member_case_id"]) if int(r.get("member_case_id") or 0) else None))
            else:
                unkeyed += 1
        after = str(got.get("next") or "")
        if not after:
            break
    out, seen, dup = [base], {base["case"].get("alert_id")}, 0
    for case, member_cid in keyed[:CAMPAIGN_FANOUT_MAX]:
        if case["alert_id"] in seen:
            dup += 1
            continue
        seen.add(case["alert_id"])
        out.append({**base, "case": case, "member_case_id": member_cid})
    unread = max(0, members - len(keyed) - unkeyed) if after and isinstance(members, int) else 0
    beyond = max(0, len(keyed) - CAMPAIGN_FANOUT_MAX) + unread
    total = len(keyed) + unkeyed - dup + unread
    what = "campaign verdict" if tag else "campaign"
    if len(out) - 1 < total:
        log.warning("[sweep] %s reached %d of %d member(s) of case %s: %d carry no alert id or rule, "
                    "%d are past the fan-out cap", what, len(out) - 1, total, cid, unkeyed, beyond)
    else:
        log.info("[sweep] %s reached %d of %d member(s) of case %s", what, len(out) - 1, total, cid)
    return out


def _member_case(base: dict, m: dict) -> dict:
    """The umbrella's learning event re-keyed to one member detection — its own rule, alert id, key
    and entities. The verdict, the tenant and the adjudicated case stay the umbrella's.

    `detection` is the member's alone: a stub the block reduced carries no simulator marker, and
    inheriting the umbrella's would label a real detection folded into an injected attack as one."""
    case = dict(base["case"])
    case.update(case_memory.key_inputs(m))
    case["rule_id"] = str(m.get("rule_id") or m.get("alert_type") or "")
    case["alert_id"] = str(m.get("event_id") or m.get("alert_id") or m.get("finding_id") or "")
    case["contributors"] = m.get("contributors") or case.get("contributors") or {}
    for f in ("src_ip", "user_name", "hostname"):
        if m.get(f):
            case[f] = str(m[f])
    case["detection"] = _detection_fields(m, (base["case"].get("detection") or {}).get("opened_at", ""))
    return case


def _keyed(case: dict) -> bool:
    """A member event that can be learned: an alert id and a detection's rule. An umbrella's own
    `CAMPAIGN:` rule is no member's — learned under it, a rule that does not exist is scored."""
    return bool(case["alert_id"] and case["rule_id"] and not case["rule_id"].startswith("CAMPAIGN:"))


def sweep(process, max_cases: int = 0, fresh: bool = False) -> dict:
    """Feed every closed case carrying an analyst's verdict through `process`; return the counts.
    Then write the FP ledger's rows (`_outcomes`); `fresh` re-reads for it every unsettled case not
    read in the last OUTCOME_FRESH_S.

    `process` is `app.process_close` — passed in rather than imported, so this module has no cycle
    back into the FastAPI app and can be exercised against a stub.
    """
    from agents import iris_enrich

    got = iris_enrich.all_cases_or_error()
    rows = got.get("rows") if isinstance(got, dict) and not got.get("error") else got
    if not isinstance(rows, list):
        return {"error": f"could not list cases: {got!r}"[:400]}
    closed = [r for r in rows if isinstance(r, dict) and r.get("case_close_date")]
    cap = max_cases or SWEEP_MAX_CASES
    tagged, src_count, platform = [], {}, {}
    disagrees = 0
    tags_empty, outcome_unset, tags_missing, note_wordless, note_absent = 0, 0, 0, 0, 0
    unreadable = 0
    closed_by: dict = {}
    lifecycles: list = []
    closers = _closers(iris_enrich, closed[:cap], lifecycles)
    human_closes: dict = {}
    for r in closed[:cap]:
        cid = r.get("case_id") or r.get("id")
        why = closers.get(int(cid)) if closers is not None and str(cid).isdigit() else None
        if why is None:
            unreadable += 1
            src_count["closer-unrecorded"] = src_count.get("closer-unrecorded", 0) + 1
            continue
        if why == NOT_JUDGED:
            src_count["not-a-detection"] = src_count.get("not-a-detection", 0) + 1
            continue
        closed_by[int(cid)] = why
        if why:
            platform[why] = platform.get(why, 0) + 1
            continue
        seen: dict = {}
        t, where = tag_of(iris_enrich, r, seen)
        src_count[where] = src_count.get(where, 0) + 1
        if where.endswith("-unreadable"):
            unreadable += 1
            if str(cid).isdigit():
                closed_by.pop(int(cid), None)
            continue
        if str(cid).isdigit():
            human_closes[int(cid)] = {"verdict": t, "review": seen.get("review", ""), "tags_field": bool(seen.get("tags_field")),
                                      "history": seen.get("history"), "closed_at": str(r.get("case_close_date") or "")}
        if _contradicts(t, seen.get("outcome", "")):
            disagrees += 1
        if not t:
            tags_empty += bool(seen.get("tags_field"))
            outcome_unset += bool(seen.get("outcome_field"))
            tags_missing += not seen.get("tags_field")
            note_wordless += seen.get("note") == "no-verdict"
            note_absent += seen.get("note") == "absent"
        tagged.append((r, t))
    todo = [(r, t) for r, t in tagged if t]

    out = {"cases_total": len(rows), "closed": len(closed), "tagged": len(todo),
           "platform_closed": sum(platform.values()), "by_close_reason": platform,
           "awaiting_verdict": len(tagged) - len(todo),
           "unreadable": unreadable,
           "rows_carrying_case_tags": sum(1 for r in closed if has_tags_field(r)),
           "tag_read_from": src_count, "outcome_disagrees": disagrees,
           "processed": 0, "deduped": 0, "failed": 0, "by_verdict": {},
           "corrected": 0,
           "deferred": 0,
           "kb_moved": 0, "kb_superseded": 0, "kb_moves_failed": 0}
    _settle_folds(lifecycles, out)
    try:
        out["commands"] = _commands(iris_enrich, rows)
    except Exception as e:                                  # noqa: BLE001 — what follows must not wait on a tag
        out["commands"] = {"error": repr(e)}
        log.warning("[sweep] the analysts' tag commands were not read this sweep: %r", e)
    if len(closed) > cap:
        out["not_examined"] = len(closed) - cap
    if closed and not todo:
        if not tagged and not unreadable and out["platform_closed"]:
            out["warning"] = (
                f"no case on this instance was closed by a human: all {out['platform_closed']} "
                f"close(s) were the platform's own ("
                + ", ".join(f"{k}×{v}" for k, v in sorted(platform.items())) +
                "). The HITL loop has had no input because nothing has been adjudicated — that is "
                "not an analyst backlog and not a defect in the verdict channel.")
        else:
            said = []
            if tags_empty or outcome_unset or note_wordless:
                read = ", ".join(x for x in (
                    f"`case_tags` read on {tags_empty} and carrying no verdict tag" if tags_empty else "",
                    f"the Outcome read on {outcome_unset} as Unknown or Not applicable"
                    if outcome_unset else "",
                    f"an `{VERDICT_NOTE_TITLE}` note read on {note_wordless} that names none of "
                    f"the five verdict words" if note_wordless else "") if x)
                missing_note = (f", and no `{VERDICT_NOTE_TITLE}` note on {note_absent}"
                                if note_absent else "")
                said.append(f"{len(tagged)} case(s) were closed by a human with no verdict: "
                            f"{read}{missing_note}. Those channels WORK and nobody has adjudicated "
                            f"— set the case's Outcome, tag it, or "
                            + ("put one of the five verdict words in its note."
                               if note_wordless and not note_absent else "write the note."))
            if tags_missing:
                said.append(f"`case_tags` did NOT reach the sweep on {tags_missing} case(s)"
                            + ("" if outcome_unset else ", and neither did the Outcome (`status_id`)")
                            + " — a FIELD or READ problem (see `tag_read_from` and `field_report`), "
                              "not an untagged backlog.")
                out["field_report"] = _field_report(iris_enrich, closed)
            if unreadable:
                said.append(f"{unreadable} closed case(s) could not be read this sweep (see "
                            f"`tag_read_from`): neither learned nor awaiting a verdict, they are read "
                            f"again next sweep.")
            out["warning"] = " ".join(said)
    pending: list = []
    for row, tag in todo:
        try:
            payloads = _payloads_for(iris_enrich, row, tag)
        except Exception as e:                              # noqa: BLE001 — one bad case must not end the sweep
            out["failed"] += 1
            log.warning("[sweep] case %s payload failed: %r", row.get("case_id"), e)
            continue
        whole = True
        for payload in payloads:
            failed = False
            try:
                res = process(payload) or {}
            except Exception as e:                          # noqa: BLE001
                out["failed"] += 1
                log.warning("[sweep] case %s failed: %r", row.get("case_id"), e)
                failed, res = True, {}
            sink = res.get("outcome") if isinstance(res, dict) else None
            if not (isinstance(sink, dict) and sink.get("written")):
                pending.append(case_outcomes.row(payload, payload.get("verdict_tag") or tag))
            if failed or res.get("deferred") or res.get("in_flight"):
                whole = False
            if failed:
                continue
            if res.get("deferred"):
                out["deferred"] += 1
            elif res.get("deduped"):
                out["deduped"] += 1
            else:
                out["processed"] += 1
                out["corrected"] += bool(res.get("corrected"))
                v = res.get("verdict_tag") or tag
                out["by_verdict"][v] = out["by_verdict"].get(v, 0) + 1
        if whole and payloads:
            _settle_verdict(iris_enrich, row, tag, (payloads[0].get("case") or {}).get("tenant_id"), out)
    try:
        _precedents(iris_enrich, rows, lifecycles, human_closes, closed_by, fresh, out)
    except Exception as e:                                  # noqa: BLE001 — what follows must not wait on this store
        out["kb_precedents"] = {"error": repr(e)}
        log.warning("[sweep] the incidents' records were not all stored this sweep: %r", e)
    alerts = _alerts(iris_enrich, rows)
    out["iris_alerts"] = {k: v for k, v in alerts.items() if k != "rows"}
    out["outcomes"] = _outcomes(iris_enrich, rows, closed_by,
                                {int(c) for c in (r.get("case_id") or r.get("id") for r, _ in todo)
                                 if str(c).isdigit()}, pending, fresh, alerts["rows"])
    log.info("[sweep] %s", json.dumps(out, default=str))
    return out


COMMAND_BOARDS_MAX = int(os.getenv("HITL_COMMAND_BOARDS_MAX", "200"))
_BOARD_READ: dict = {}
_NO_RECORD_SAID: set = set()


def _found_tags(iris, ids: list, n: dict) -> tuple:
    """`(found, read)`: `{case: {tag: command}}` of the case tags and of the boards read this sweep, each command with `where`
    and, on a task, `task`; and `{case: "tags" | "both"}`, what was read of each case, by which a tag not found is gone."""
    got = iris.case_tag_rows(ids)
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("tags"), dict):
        raise RuntimeError(f"the open cases' tags could not be read: {got.get('error') if isinstance(got, dict) else got}")
    found, read = {}, {}
    for cid, names in got["tags"].items():
        read[int(cid)] = "tags"
        for c in case_commands.commands(names):
            found.setdefault(int(cid), {})[c["tag"]] = dict(c, where="the case")
    due = sorted(ids, key=lambda c: _BOARD_READ.get(c, 0.0))
    n["boards_not_read"] = max(0, len(due) - COMMAND_BOARDS_MAX)
    now = time.time()
    for cid in due[:COMMAND_BOARDS_MAX]:
        board = iris.case_tasks_or_error(cid)
        if not isinstance(board, dict) or board.get("error"):
            continue
        _BOARD_READ[cid] = now
        if cid in read:
            read[cid] = "both"
        for t in board.get("rows") or []:
            for c in case_commands.commands(t.get("task_tags") if isinstance(t, dict) else None):
                where = f"task #{t.get('id') or t.get('task_id')}"
                dom = task_kind.checks_domain(t.get("task_title"))
                if c["kind"] == case_commands.MERGE:
                    c = {"kind": case_commands.BAD, "tag": f"{c['tag']} on {where}", "why": "a merge is a tag on the case, not on a task"}
                elif c["kind"] == case_commands.REDO and dom != task_kind.unit_domain(c["check"]):
                    c = dict(c, refused="unknown-check")
                found.setdefault(cid, {}).setdefault(c["tag"], dict(c, where=where, task=int(t.get("id") or t.get("task_id") or 0)))
    return found, read


def _asked_by(iris, cid: int, cmd: dict) -> tuple:
    """`(what is recorded of who asked, a person's hand on it)`, as far as IRIS can tell (`case_commands.said_by`), or None when
    the read failed. The case's history for a case tag: an alert merge or a template adds tags too, so a case no person touched
    is no analyst's. The task's last updater for a task tag, which nothing but an IRIS user writes."""
    if cmd.get("task"):
        who = iris.task_requester(cid, cmd["task"])
        if not isinstance(who, dict) or who.get("error"):
            return None
        login = str(who.get("update_login") or "")
        return case_commands.said_by(task_login=login if knowledge.is_person(login) else ""), True
    detail = iris.get_case(cid) or {}
    if not isinstance(detail, dict) or detail.get("error") or "modification_history" not in detail:
        return None
    people = [x for x in history_logins(detail) if knowledge.is_person(x)]
    return case_commands.said_by(people), bool(people)


def _record_command(iris, cid: int, cmd: dict, gen: int, top: int, n: dict) -> None:
    """One command never acted on: its request or its pending merge, and the row that makes it processed. The request goes
    first: asked again after a stop between the two, it answers `already`."""
    said = _asked_by(iris, cid, cmd)
    if said is None:
        n["unread"] += 1
        return
    asked_by, person = said
    tag = cmd["tag"]
    row = {k: cmd[k] for k in ("kind", "tag", "target", "check", "where", "why", "refused") if k in cmd}
    row["asked_by"] = asked_by
    if not person:
        row.update(refused="no-person", why="no person's login is in this case's history, so the tag is not read as an analyst's")
    if cmd["kind"] == case_commands.BAD:
        row["refused"] = "unreadable"
    if cmd["kind"] == case_commands.REDO:
        from agents import checks
        code = str(row.get("refused") or "") or ("" if cmd["check"] in checks.catalogue() else "unknown-check")
        got = iris.record_request(cid, {
            "anchor_task_id": 0, "generation": int(hashlib.sha256(f"tag:{tag}:{gen}".encode()).hexdigest()[:8], 16),
            "source": "tag", "target_agent": "tora", "action": task_kind.REDO_CHECK, "args": cmd["check"],
            "requester_login": "", "attribution": asked_by, "reason_len": len(tag),
            "reason_sha": hashlib.sha256(tag.encode("utf-8")).hexdigest(), "queue_pos": top,
            "state": "unserved" if code else "pending", "reason_code": code})
        if not isinstance(got, dict) or got.get("error"):
            n["unread"] += 1
            log.warning("[sweep] case %s: the request of tag `%s` was not recorded (%s) — read again next sweep", cid, tag,
                        got.get("error") if isinstance(got, dict) else got)
            return
        row.pop("refused", None)
    done = iris.record_transition(cid, iris.TAG_COMMAND, f"{tag}@{gen}", json.dumps(row, ensure_ascii=False))
    if not isinstance(done, dict) or done.get("error"):
        n["unread"] += 1
        log.warning("[sweep] case %s: tag `%s` was not recorded (%s) — read again next sweep", cid, tag,
                    done.get("error") if isinstance(done, dict) else done)
        return
    n[str(cmd["kind"])] += 1
    if row.get("refused"):
        n["refused"] += 1
        iris.write_tag_note(cid)


def _commands(iris, rows: list) -> dict:
    """Read the analysts' tag commands on the open cases and record each once; `{counts}`, or raises what could not be read."""
    opened = {int(c): r for r in rows if isinstance(r, dict) and not r.get("case_close_date")
              for c in [r.get("case_id") or r.get("id")] if str(c).isdigit()}
    n = {"cases_with_commands": 0, "merge": 0, "redo": 0, "bad": 0, "refused": 0, "already": 0, "removed": 0, "unread": 0,
         "no_record": 0, "boards_not_read": 0}
    if not opened:
        return n
    found, read = _found_tags(iris, sorted(opened), n)
    n["cases_with_commands"] = len(found)
    got = iris.tag_commands([{"case_id": c, "iris_epoch": iris.iris_epoch(r)} for c, r in opened.items()])
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("rows"), list):
        raise RuntimeError(f"the commands already read could not be read: {got.get('error') if isinstance(got, dict) else got}")
    seen, gone = {}, {}
    for r in got["rows"]:
        tag, _, gen = str(r.get("transition_id") or "").partition(":")[2].rpartition("@")
        into = seen if r.get("state") == iris.TAG_COMMAND else gone
        into.setdefault(int(r.get("case_id") or 0), {}).setdefault(tag, []).append(gen)
    top = max(opened)
    for cid in sorted(set(found) | set(seen)):
        held = seen.get(cid) or {}
        out_of = gone.get(cid) or {}
        for tag, cmd in (found.get(cid) or {}).items():
            asked = len(held.get(tag) or ())
            if asked > len(out_of.get(tag) or ()):
                n["already"] += 1
                continue
            if cid not in read:
                continue
            _record_or_say(iris, cid, opened[cid], cmd, asked, top, n)
        for tag, gens in held.items():
            if len(gens) <= len(out_of.get(tag) or ()) or tag in (found.get(cid) or {}):
                continue
            if read.get(cid) == "both":
                done = iris.record_transition(cid, iris.TAG_GONE, f"{tag}@{gens[-1]}", "")
                n["removed"] += isinstance(done, dict) and bool(done.get("recorded"))
    return n


def _record_or_say(iris, cid: int, row: dict, cmd: dict, gen: int, top: int, n: dict) -> None:
    """`_record_command`, or, on a case the store holds no record of, the answer in the note alone: no row can be written for it."""
    life = iris.case_lifecycle([{"case_id": cid, "iris_epoch": iris.iris_epoch(row)}])
    entry = next((e for e in (life.get("cases") or []) if isinstance(e, dict)), None) if isinstance(life, dict) else None
    if entry is None:
        n["unread"] += 1
        return
    if entry.get("recorded"):
        _record_command(iris, cid, cmd, gen, top, n)
        return
    n["no_record"] += 1
    key = (cid, cmd["tag"])
    if key not in _NO_RECORD_SAID:
        _NO_RECORD_SAID.add(key)
        iris.write_tag_note(cid, unrecorded=[dict(cmd, refused="no-record", asked_by=case_commands.NO_AUTHOR,
                                                  why="the platform holds no record of this case: assign a task to Kira "
                                                      "Orchestrator first, which records it")])


_PRECEDENT_READ: dict = {}
PRECEDENT_READS_MAX = int(os.getenv("HITL_PRECEDENT_READS_MAX", "200"))


def _remediation(iris, case_id: int) -> tuple:
    """`(what was recorded as done, read)`: the case's `[Response]` tasks an analyst marked Done, IRIS's record of remediation
    taken. The report's recommendations are not it: nothing says they were taken."""
    from agents import task_kind
    got = iris.case_tasks_or_error(case_id)
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("rows"), list):
        return [], False
    return [{"task": str(t.get("task_title") or ""), "status": "Done"} for t in got["rows"]
            if isinstance(t, dict) and task_kind.is_response(t.get("task_title")) and t.get("task_status_id") == iris.TASK_DONE], True


def _review(tenant: str, case_id: int, got: dict, close: dict) -> str:
    """Apply the analyst's tag to the incident's record, and return which of the review states the case is in. A verdict on the
    case makes an approval `adjudicated`, none makes it `verified`; `NEEDS_HUNT` withholds one. Raises the store's errors."""
    if not close.get("tags_field"):
        return "tags_not_read"
    tag, att, rid = close.get("review"), got.get("attestation"), got["record_id"]
    if not tag:
        return "awaiting"
    if tag == CONFLICT:
        return "conflict"
    if att in knowledge.ENDED:
        return "rejected" if att == knowledge.REVOKED and tag == knowledge.REJECT_TAG else "held"
    people = [x for x in close.get("history") or () if knowledge.is_person(x)]
    shown = (f"IRIS records no author for a case tag; its history names {', '.join(people)} as having changed this case, "
             f"not who set the tag" if people else "IRIS records no author for a case tag")
    if tag == knowledge.REJECT_TAG:
        knowledge.revoke(tenant, rid, actor="feedback-collector", reason=f"`{tag}` on case #{case_id}. {shown}")
        return "rejected"
    if close.get("history") is None:
        return "tags_not_read"
    if not people:
        return "no_person"
    to = knowledge.ADJUDICATED if close.get("verdict") and close["verdict"] != "NEEDS_HUNT" else knowledge.VERIFIED
    if att != to and att != knowledge.ADJUDICATED:
        knowledge.review_by_tag(tenant, rid, to, actor="feedback-collector", reason=f"`{tag}` on case #{case_id}. {shown}")
    return "approved"


def _precedents(iris, rows: list, lifecycles: list, closes: dict, closed_by: dict, fresh: bool, out: dict) -> None:
    """Store what the concluded incidents left, and apply the analysts' tags. Fills `out["kb_precedents"]` and `out["kb_review"]`;
    a store that cannot be asked is said there, and each case is read again next sweep. A human's close whose verdict could not be
    read this sweep is left as it stands: read as no verdict, it would take the review off its record."""
    if not knowledge.configured():
        out["kb_precedents"] = {"error": knowledge.UNCONFIGURED}
        return
    closed_ids = {int(c) for r in rows if isinstance(r, dict) and r.get("case_close_date")
                  for c in [r.get("case_id") or r.get("id")] if str(c).isdigit()}
    open_rows = [r for r in rows if isinstance(r, dict) and not r.get("case_close_date")]
    got = iris.case_lifecycle([{"case_id": r.get("case_id") or r.get("id"), "iris_epoch": iris.iris_epoch(r)} for r in open_rows]) \
        if open_rows else {"cases": []}
    n = {"written": 0, "unchanged": 0, "held": 0, "folded_members": 0, "no_matrix": 0, "not_final": 0, "unreadable": 0, "failed": 0,
         "remediation_unread": 0, "not_read": 0}
    entries = list(lifecycles)
    if isinstance(got, dict) and isinstance(got.get("cases"), list):
        entries += [e for e in got["cases"] if isinstance(e, dict)]
    else:
        n["unreadable"] += len(open_rows)
    now, due = time.time(), []
    for e in entries:
        if not str(e.get("case_id") or "").isdigit() or not e.get("recorded") or e.get("kind") in NOT_A_DETECTION:
            continue
        cid = int(e["case_id"])
        if e.get("state") == "superseded" or e.get("close_reason") == iris.CLOSE_SUPERSEDED:
            n["folded_members"] += 1
            continue
        if cid in closed_ids and cid not in closes and not closed_by.get(cid):
            continue
        close = closes.get(cid) or {}
        state = (close.get("verdict", ""), close.get("review", ""), cid in closed_ids, bool(e.get("concluded_any")))
        last = _PRECEDENT_READ.get(cid)
        interval = OUTCOME_FRESH_S if fresh else OUTCOME_OPEN_REREAD_S
        if last and last["state"] == state and (cid in closed_ids or now - last["at"] < interval):
            continue
        due.append((last["at"] if last else 0.0, cid, state, close))
    due.sort(key=lambda d: d[0])
    n["not_read"] = max(0, len(due) - PRECEDENT_READS_MAX)
    for _at, cid, state, close in due[:PRECEDENT_READS_MAX]:
        was = _PRECEDENT_READ.get(cid) or {}
        con = iris.case_precedent(cid)
        if not isinstance(con, dict) or con.get("error"):
            n["unreadable"] += 1
            continue
        kept = {"at": now, "state": state, "review": was.get("review", "")}
        if not con.get("concluded") or not con.get("precedent"):
            n["no_matrix"] += 1
            _PRECEDENT_READ[cid] = dict(kept, review="no_record" if close else "")
            continue
        if con.get("silent"):
            n["not_final"] += 1
            continue
        tenant, epoch = con["tenant_id"], con.get("iris_epoch") or ""
        try:
            if knowledge.containers(tenant, [cid])[cid]["container"] != cid:
                n["folded_members"] += 1
                _PRECEDENT_READ[cid] = kept
                continue
            remediation, read = _remediation(iris, cid) if cid in closed_ids else ([], True)
            n["remediation_unread"] += not read
            for generation in range(precedents.GENERATIONS):
                stored = knowledge.propose(**precedents.record_args(
                    tenant, cid, epoch, con["precedent"], generation=generation, verdict=close.get("verdict", ""),
                    closed_at=close.get("closed_at", ""), remediation=remediation, final=con))
                if stored.get("held") != knowledge.SUPERSEDED:
                    break
            n["held" if stored.get("held") else "written" if stored.get("changed") else "unchanged"] += 1
            kept["review"] = _review(tenant, cid, stored, close) if close else ""
        except (knowledge.KnowledgeError, knowledge.NotATenant) as e:
            n["failed"] += 1
            log.warning("[sweep] case %s's record did NOT reach the knowledge store (%s) — read again next sweep", cid, e)
            continue
        _PRECEDENT_READ[cid] = kept
    review = {k: 0 for k in ("approved", "rejected", "awaiting", "tags_not_read", "conflict", "no_person", "held", "no_record")}
    for cid in closes:
        word = (_PRECEDENT_READ.get(cid) or {}).get("review")
        if word:
            review[word] += 1
    out["kb_precedents"], out["kb_review"] = n, review


ALERTS: dict = {"state": "UNMEASURED", "why": "no sweep has read the platform's IRIS Alerts yet"}
_FILED_AS = {"tora_fp": "FP_DISMISSED", "known_env": "BENIGN_ENV"}
_FILED_VERDICT = {"tora_fp": ("FP", "tora"), "known_env": ("BENIGN", "catalog")}


def _alerts(iris, rows: list) -> dict:
    """This sweep's read of the filed IRIS Alerts: `{rows, state, …counts}` — `rows` the FP-ledger rows of the
    analysts' verdicts. `rows` are the sweep's case rows, where an escalated case's close is read. Each sweep reads the
    newest page and the next of the older ones, so an analyst who overturns an old filing is heard too."""
    try:
        got = iris.alert_actions(ALERTS.get("next_page", 2))
    except Exception as e:                                  # noqa: BLE001 — the poll must not end the sweep
        got = {"error": repr(e)}
    now = int(time.time())
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("alerts"), list):
        why = got.get("error") if isinstance(got, dict) else repr(got)
        older = ALERTS.get("next_page", 2)
        ALERTS.clear()
        ALERTS.update(state="UNMEASURED", why=f"the platform's IRIS Alerts could not be read: {why}", at=now, next_page=older)
        log.warning("[sweep] IRIS Alerts UNMEASURED — %s", ALERTS["why"])
        return {"rows": [], "state": "UNMEASURED", "why": ALERTS["why"]}
    closed = {int(c): r for r in rows if isinstance(r, dict) and r.get("case_close_date")
              for c in [r.get("case_id") or r.get("id")] if str(c).isdigit()}
    n = {"filed_read": len(got["alerts"]), "acted": 0, "verdicts": 0, "overturned": 0, "confirmed": 0,
         "reopened": 0, "escalated": 0, "escalated_closed": 0, "recorded": 0, "record_failed": 0,
         "comments_unread": 0, "store_unread": got.get("unread", 0), "foreign": got.get("foreign", 0),
         "left": got.get("left", 0)}
    out = []
    for a in got["alerts"]:
        case_tag = ""
        for cid in a.get("escalated_cases") or []:
            if cid in closed:
                case_tag, _where = tag_of(iris, closed[cid])
                if case_tag:
                    n["escalated_closed"] += 1
                    break
        tag = case_tag or a.get("verdict") or ""
        reopened = (a.get("now") or {}).get("status") != (a.get("filed") or {}).get("status")
        if not (tag or a.get("escalated_cases") or reopened):
            continue
        n["acted"] += 1
        n["verdicts"] += bool(tag)
        n["escalated"] += bool(a.get("escalated_cases"))
        n["reopened"] += bool(reopened)
        n["comments_unread"] += bool(a.get("unread") or a.get("comments_left"))
        if tag:
            agreed = tag == _FILED_AS.get(a.get("kind"))
            n["confirmed" if agreed else "overturned"] += 1
        action = dict(a, case_verdict=case_tag)
        if iris.analyst_action_id(action) not in (a.get("recorded") or []):
            done = iris.record_alert_action(a["alert_id"], a["iris_epoch"], a["tenant_id"], action)
            n["recorded" if isinstance(done, dict) and done.get("recorded") else "record_failed"] += 1
        if tag:
            row = case_outcomes.row(_alert_payload(a, tag), tag)
            if row:
                out.append(row)
    ALERTS.clear()
    ALERTS.update(state="measured", at=now, next_page=got.get("next", 2), **n)
    return {"rows": out, "state": "measured", **n}


def _alert_payload(a: dict, tag: str) -> dict:
    """One filed alert's ledger payload, as `build_payload` builds a case's: the store's alert and TORA's triage,
    case 0 — the detection never had a case of its own (an escalated one's verdict is the analyst's here)."""
    alert = a.get("alert") if isinstance(a.get("alert"), dict) else {}
    triage = a.get("triage") if isinstance(a.get("triage"), dict) else {}
    said, by = _FILED_VERDICT.get(a.get("kind"), ("", ""))
    if a.get("kind") == "tora_fp":
        said = str(triage.get("verdict") or said).upper()
    det = _detection_fields(alert, str(alert.get("time") or alert.get("event_time") or alert.get("ts") or ""))
    det["priority_band"] = "P4"
    return {"verdict_tag": tag, "iris_case_id": 0, "case": {
        **case_memory.key_inputs(alert), "tenant_id": a.get("tenant_id") or "", "iris_case_id": 0,
        "alert_id": str(alert.get("event_id") or alert.get("alert_id") or alert.get("finding_id") or ""),
        "rule_id": str(alert.get("rule_id") or alert.get("alert_type") or ""),
        "ai_proposed_verdict": said, "ai_final_verdict": said, "ai_final_by": by, "ai_final_conclusion": "",
        "src_ip": alert.get("src_ip") or "", "user_name": alert.get("user_name") or "",
        "hostname": alert.get("hostname") or "", "analyst_closed_at": "", "detection": det}}


_OUTCOME_READ: dict = {}
OUTCOME_OPEN_REREAD_S = float(os.getenv("HITL_OUTCOME_OPEN_REREAD_S", "1800"))
OUTCOME_FRESH_S = 300.0
OUTCOME_READS_MAX = int(os.getenv("HITL_OUTCOME_READS_MAX", "200"))


def _outcomes(iris, rows: list, closed_by: dict, adjudicated: set, pending: list,
              fresh: bool = False, alerts: list = ()) -> dict:
    """Write this sweep's FP ledger rows (`case_outcomes`): `pending` (the analyst's), and the
    simulator / AI / platform rows of every case no analyst adjudicated; `alerts` the analysts' verdicts on the
    filed IRIS Alerts, each in place of the gate's row of the same detection.

    Re-derived from IRIS, because a wiped ClickHouse PVC loses the table. A case is read when it was
    never read, or when it is unsettled and its last read is OUTCOME_OPEN_REREAD_S old; once the
    ClickHouse server has restarted, every case is read again. A case past the sweep's cap, or whose
    close the store has not recorded yet, is not examined: who closed it is unknown. A folded child is not
    either: its detection is a member row of the umbrella that judged it."""
    if not case_outcomes.configured():
        return {"error": case_outcomes.UNCONFIGURED}
    started = case_outcomes.server_started()
    if started is None:
        return {"error": "ClickHouse could not be reached — nothing written this sweep; the next "
                         "sweep derives the rows again"}
    before = case_outcomes.STATE["started"]
    if before is not None and abs(started - before) > 5:
        log.warning("[sweep] ClickHouse restarted since the last sweep and %s may be on a fresh PVC — "
                    "every case is read again for the FP ledger", case_outcomes.TABLE)
        _OUTCOME_READ.clear()
    case_outcomes.STATE["started"] = started
    now, due = time.time(), []
    for r in rows:
        if not isinstance(r, dict):
            continue
        cid = r.get("case_id") or r.get("id")
        if not str(cid).isdigit() or int(cid) in adjudicated:
            continue
        cid = int(cid)
        why = closed_by.get(cid) if r.get("case_close_date") else ""
        if why is None or why == iris.CLOSE_SUPERSEDED:
            continue
        last = _OUTCOME_READ.get(cid)
        if last and (last[1] or now - last[0] < (OUTCOME_FRESH_S if fresh else OUTCOME_OPEN_REREAD_S)):
            continue
        due.append((last[0] if last else 0.0, cid, r, why))
    due.sort(key=lambda d: d[0])
    batch = [p for p in pending if p]
    read, unread = [], 0
    for _, cid, r, why in due[:OUTCOME_READS_MAX]:
        _OUTCOME_READ[cid] = (now, False)
        try:
            payloads = _payloads_for(iris, r, "", notes=False)
        except Exception as e:                              # noqa: BLE001 — read again later
            unread += 1
            log.warning("[sweep] case %s not read for the FP ledger: %r", cid, e)
            continue
        if not str((payloads[0].get("case") or {}).get("tenant_id") or "").strip():
            unread += 1
            continue
        _OUTCOME_READ[cid] = (now, bool(r.get("case_close_date")))
        read.append(cid)
        batch += [x for x in (case_outcomes.row(p, "", why) for p in payloads) if x]
    batch += list(alerts or ())
    res = case_outcomes.write(batch)
    out = {"rows": res.get("written", 0), "cases_read": len(read), "unreadable": unread,
           "alert_rows": len(alerts or ())}
    if res.get("ok"):
        out["by_label_source"] = {s: sum(1 for x in batch if x["label_source"] == s)
                                  for s in sorted({x["label_source"] for x in batch})}
        undated = sum(1 for x in batch if not x["opened_at"])
        if undated:
            out["undated"] = undated
    else:
        for cid in read:
            _OUTCOME_READ.pop(cid, None)
        out.update(error=res.get("err"), rows_not_written=len(batch))
    if len(due) > OUTCOME_READS_MAX:
        out["not_read"] = len(due) - OUTCOME_READS_MAX
    return out
