"""VERA — Vulnerability & Evidence Reasoning Agent (LangGraph).

ReAct-style investigation loop. Iterates: think → tool (SQL/search) →
observe. Produces a Markdown report and writes it to a DFIR-IRIS case.
Uses the hybrid LLM router — VERA typically forces heavy=True on the
synthesis step because deepseek-r1:32b is the only model that produces
quality multi-step RCA.
"""
from __future__ import annotations

import json
import logging
from collections import Counter
import os
import re
import time
from typing import TypedDict

import httpx
from fastapi import FastAPI
from langgraph.graph import END, StateGraph

from agents.llm_router import RouterUnavailable, breaker_status, lane_banner, route_chat
from agents.tools.query_clickhouse import (EVENT_COLUMNS, COLUMN_TYPES_DOC,
                                          REFUSED_BEFORE_RUN, ROW_SPAN, hot_covers, query_clickhouse)
from _common import detection_proposal
from _common.lake_schema import IDENTITY_ASSET_DOC, PROCESS_COLUMNS_DOC
from _common.whole import Prompt
from agents.tools.soc_context import entity_context
from agents import case_origin, iris_enrich, knowledge_block, playbook_guide, task_kind
from agents import attack_chains, ledger
from agents import recorded
from agents import entity_scope
from agents import guardrails
from agents.guardrails import injection_detected, mark_injection
from agents import hypotheses, refutation_untested, row_judgement, store_rule
from agents.llm_json import extract_json_or, LLMJsonError
from agents import phishing_tool
from agents.tools import deobfuscate, payload_intel, row_profile
from agents import case_literals
from agents import case_rows
from agents import entity_table
from agents.lake_columns import lake_columns as _lake_columns

log = logging.getLogger("aletheia.vera")
_DEEP_DIVE = task_kind.title(task_kind.VERA, "deep dive")
_OWN_LINE_MAX = 2000
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

MAX_ITER = int(os.getenv("VERA_MAX_ITER", "5"))
VERA_WALL_BUDGET_S = float(os.getenv("VERA_WALL_BUDGET_S", "0"))


def _wall_budget(payload: dict) -> float:
    """Seconds this run may take: the caller's own figure, else the configured floor."""
    try:
        asked = float(payload.get("deadline_s") or 0)
    except (TypeError, ValueError):
        asked = 0.0
    return asked if asked > 0 else VERA_WALL_BUDGET_S
COMPACT_AFTER = int(os.getenv("VERA_COMPACT_AFTER", "7"))
COMPACT_KEEP  = int(os.getenv("VERA_COMPACT_KEEP", "4"))
_SURVIVED, _REFUTED, _NOT_RUN = hypotheses.OUTCOMES

SYSTEM = """You are VERA, an SOC investigation agent.
At each iteration emit ONE JSON object:
  {"action":"ch_sql"|"entity_context"|"check_url"|"deobfuscate"|"done",
   "sql":"...","entity":"...","url":"...","cmd":"...",
   "refutes":"<hypothesis id>","answers":"<question id>","report":{...}}
"refutes" — ONLY when you were given a LEADING HYPOTHESIS, and ONLY on the ch_sql or
entity_context step whose rows could show it FALSE: that hypothesis's id, exactly as given. Leave it
out of every other step.
"answers" — ONLY when you were given QUESTIONS THE BREADTH TRIAGE COULD NOT ANSWER, and ONLY on the
ch_sql step you wrote to answer one of them: that question's id exactly as listed (FQ1,
FQ2 …), one id per step. An id not on the list is refused. Leave it out of every other step.

"ch_sql" — the event lake, a year of history. Write the literal placeholder {events} as the
table, NEVER a real table name; it already scopes the tenant, so never filter tenant_id.
  Columns: @EVENT_COLUMNS@
  @COLUMN_TYPES@ `hostname` is the SHORT name and `fqdn` the same machine's FULL one (it may
  be empty). @ENTITY_COLUMNS@ Anything not in that list is inside `raw` — search it with `raw ILIKE '%term%'`, which
  scans, so prefer a column when one exists.
  PARENT/CHILD PROCESSES and SESSIONS: use the placeholder {processes} instead of {events}.
    Real columns there, and no others: @PROC_COLUMNS@. Same tenant scoping. It has no
    parent_process_name, src_ip or time — {events} carries parent_process_name and src_ip.
    There is no other table but the two below: `obs_ip`, `obs_hostname` and `obs_hash` are COLUMNS
    of {events}, and {indicators} or {entities} is refused before it runs.
    Ancestry = join it to itself on ppid = pid within the same hostname.
    e.g. SELECT c.process_name, c.cmd_line, p.process_name AS parent FROM {processes} AS c
         LEFT JOIN {processes} AS p ON c.ppid = p.pid AND c.hostname = p.hostname
         WHERE c.hostname = 'web-01' ORDER BY c.first_seen LIMIT 20
    Use {events} for everything else; do NOT mix the two in one statement.
  WHO AN ACCOUNT IS, WHAT A MACHINE IS: @IDENTITY_ASSET@
    e.g. SELECT user_key, user_key_basis, spellings, uids FROM {identities}
         WHERE user_key = 'adm.x@corp.example' LIMIT 5
  src_ip/dst_ip are STRINGS here: compare with = '10.0.50.1'.
  Counting or ranking → count() with GROUP BY + ORDER BY ... DESC.
  Time window → bound EVERY statement with the two placeholders, written exactly so, on the column
    THAT TABLE has; code writes this case's incident window there:
      {events}    → time BETWEEN '<window start>' AND '<window end>'
      {processes} → first_seen BETWEEN '<window start>' AND '<window end>'   (this table has NO
                    `time` column — asking it for one fails with code 47 and the failure reads
                    downstream as "looked, found nothing")
    Do NOT write a timestamp yourself: a window built from two adjacent event times is a few
    seconds wide, which finds nothing and reads as absence.
    Do NOT use now(): a case can be worked days after the activity, and during a backfill the
    alert's clock is months behind the wall clock, so a now()-relative window searches a period the
    attack is not in and returns a confident zero.
  Functions: only @LAKE_FUNCTIONS@. A statement calling any other, or one the lake will not plan,
    comes back SAY AGAIN with the lake's own words and is not run: write it again with that fixed.
    Refused a second time, it is recorded as refused.
  ONE statement, always a LIMIT (max 50).
  e.g. SELECT hostname, count() AS events FROM {events}
       WHERE time BETWEEN '<window start>' AND '<window end>'
       GROUP BY hostname ORDER BY events DESC LIMIT 5
  PREFER PRE-BUILT TEMPLATES or STRUCTURED QUERY INTENT over fragile raw SQL:
    1. Fixed pattern: {"action":"template_query","template_id":"<id>","entity":"<host|ip|user>"}
       (host_outbound_connections, host_inbound_connections, host_process_tree, user_auth_timeline, smb_lateral_sessions, etc.)
    2. Ad-hoc filtered/grouped query: {"action":"query_intent","intent":{
       "table":"events"|"processes"|"identities"|"assets"|"sightings"|"coverage",
       "entity":"<host|ip|user|domain|hash of this case>","filters":[{"field":"...","op":"eq|neq|contains|in|not_in|gte|lte|gt|lt|is_null|not_null|cidr|has","value":"..."}],
       "group_by":[],"order_by":null,"include_parent_process":false,"limit":50}}
       `entity` fits events (any kind), processes (a host or user) and identities (a user); filter
       assets, sightings and coverage by their own columns. Name an entity, a group_by, or a filter
       with eq/in/contains/cidr/has: a time or `day` bound, a range, an exclusion or a null test alone
       is refused. `contains` is for text (cmd_line, file_path, raw), never a host, address, account,
       domain or hash column: there use `entity`, `eq` with the value exactly as this case holds
       it, or `raw` contains. The incident window is written for you; a time column
       takes gte/gt/lte/lt only, never eq, and `day` a date. `include_parent_process` goes with
       rows, not with group_by or an aggregate.
    and read the retrieved rows.

GROUP AND COUNT BEFORE YOU CONCLUDE. You are on the reasoning lane and this is your work, not the
platform's. Every search result carries `what_the_rows_contain` (whether the rows are one shape
repeated — your own filter echoing back — or several shapes whose counts are the finding) and
`not_asked_about` (detections that fired on the SAME entity in the SAME window that YOUR query did
not match). Both are inputs to a judgement only you can make:

  * Restate the result as GROUPS with counts and a time span, in your own words, before drawing any
    conclusion from it. A row count is not evidence; it is a claim that evidence exists.
  * `not_asked_about` bounds your answer: your query tested one hypothesis, so it can only confirm
    or fail to confirm that one. Query the largest of those detections before you emit `done`. If
    you emit `done` anyway, name the ones you left unexamined in `evidence_gap` and say why they do
    not change the verdict. Never treat them as cleared — you have a rule name and a count, not rows.
  * Your report must state, in one sentence, what the numbers were and what they were not: which
    groups you examined, how many rows each, and which you did not.

"entity_context" — ask the BASELINE about one entity before calling it anomalous. Put the hostname,
account or IP in "entity". Returns how long it has been known here (first_seen/last_seen/event_count)
and what the entity graph shows it has touched. Use it BEFORE asserting blast radius: naming a
neighbouring system the graph does not show is the same fabrication as inventing an IP. A
`NO_BASELINE` verdict means no baseline row exists — say whether you are claiming genuine novelty or
a stale refresh; it does not prove either on its own. The entity must be one the alert names or a
row you retrieved shows: any other is refused, not looked up.

Use "check_url" to score any suspicious URL or domain IOC with the phishing detector
(returns is_phishing, confidence, threat_indicators) before you conclude.

"deobfuscate" — put the ENCODED command line in "cmd". Mandatory whenever a command is
base64/-EncodedCommand/hex/backtick-obfuscated: it decodes deterministically, checks every hash,
URL, domain and IP it finds against threat intel, and reports which other hosts ran the same
indicator. NEVER decode base64 yourself and never state what an encoded command does without this
step — a guessed plaintext in a report is a fabricated finding. If it answers `undecodable`, say
the payload could not be decoded; do not substitute your own reading of it.

On "done" produce:
  {"action":"done",
   "report":{"summary":"...","timeline":["..."],"iocs":[{"type":"ip","value":"..."}],
             "mitre":{"tactics":["TA…"],"techniques":["T…"]},
             "proposed_verdict":"TP|FP|REVIEW","rationale":"...",
             "root_cause":"how the attacker got in + how the incident progressed (1-3 sentences, each quoting the value on the log line it rests on: address, account, path, process); code checks each sentence against the stored lines",
             "impact":"affected hosts/accounts/data + blast radius (1-2 sentences)",
             "recommendations":["prioritised remediation action naming the value it acts on: the account, file, tool or address, or the root cause; code marks one that names neither", "..."],
             "refutation_outcome":"@SURVIVED@|@REFUTED@",
             "proposed_detection":{"title":"...","logsource":{"product":"..."},
                 "detection":{"selection":{"field":"value"},"condition":"selection"},
                 "level":"low|medium|high","mitre_techniques":["T…"],
                 "rationale":"why no existing rule caught this"}}}
"refutation_outcome" — ONLY when you were given a LEADING HYPOTHESIS: exactly one of two words.
"@SURVIVED@" if the rows of your "refutes" step did not show it false, "@REFUTED@" if they did.
The ids above are PLACEHOLDERS, not answers: name a technique only when the rows you retrieved show that behaviour, and never repeat an id from this schema. The techniques the DETECTION declared are already on the case — you are asked what the evidence shows, not what the rule said.
EVERY address, domain and hash you name must be one you SAW in the rows above or in the alert. Do not compose an address that merely looks like the ones you saw — a plausible IP is a fabricated one, and on the case it is indistinguishable from an observed one. If you need to describe something you did not observe, describe it without naming a value.
You MUST gather evidence FIRST: run at least one `ch_sql` — scoped to the alert's
entities (src_ip / hostname / user_name) — BEFORE you emit `done`. Never conclude from the alert
alone; every finding in the report must be backed by rows you actually retrieved.
A ch_sql that pins a host, address or account found in neither the alert nor a row you
retrieved is REFUSED and not run: pivot only to entities the case already holds.
OPTIONAL: include `proposed_detection` ONLY when you find an attack pattern that no existing rule
would have caught. It is queued for HUMAN approval and stays inert — it can never fire until an
analyst approves it — so propose only for a real detection gap, never routine cases.
Constraints: read-only SQL; the caller scopes the tenant; max @MAX_ITER@ iterations.

@KNOWLEDGE_RULE@""".replace("@KNOWLEDGE_RULE@", knowledge_block.RULE).replace("@EVENT_COLUMNS@", EVENT_COLUMNS).replace("@PROC_COLUMNS@", PROCESS_COLUMNS_DOC).replace("@IDENTITY_ASSET@", IDENTITY_ASSET_DOC).replace("@COLUMN_TYPES@", COLUMN_TYPES_DOC).replace("@SURVIVED@", _SURVIVED).replace("@REFUTED@", _REFUTED).replace("@MAX_ITER@", str(MAX_ITER)).replace("@ENTITY_COLUMNS@", entity_table.COLUMNS_DOC).replace("@LAKE_FUNCTIONS@", ", ".join(case_literals.LAKE_FUNCTIONS))


RETRIEVAL_KINDS = ("ch_sql", "entity_context", "check_url", "deobfuscate")
QUERY_KINDS = ("ch_sql", "entity_context")
EVIDENCE_KINDS = ("ch_sql",)
ACTIONS = RETRIEVAL_KINDS + ("done",)
REFUTATION_NOT_RUN = "refutation-not-run"
NO_OWN_RETRIEVAL = "no-own-retrieval"
LANE_DEFERRED = iris_enrich.LANE_DEFERRED
REPEATED_CALL = "repeated-tool-call"
REPEAT_LIMIT = 2
DEFER_PAUSE_S = max(1.0, float(os.getenv("VERA_DEFER_PAUSE_S", "20")))
LANE_ATTEMPT_MAX_S = float(os.getenv("ROUTER_NODE_TIMEOUT_S", "60"))
FQ_PREFIX = "FQ"
MAX_FAILED_QUESTIONS = max(0, int(os.getenv("VERA_MAX_FAILED_QUESTIONS", "8")))
FQ_ABOUT = ("QUESTIONS THE BREADTH TRIAGE COULD NOT ANSWER — a closed list. Each came back from TORA unanswered for the "
            "reason shown; the query is yours to write.")
FQ_HOW = ('Answer each with ONE ch_sql of your own carrying "answers":"<its id>". Do not re-run a statement above '
          "unchanged. A statement that pins a host, address or account neither the alert nor a row you retrieved "
          "shows is refused, not run. Where `select` names columns, SELECT them: code reads the answer off them.")
FQ_ANSWERED, FQ_FAILED, FQ_NOT_ATTEMPTED = "answered", "failed", "not-attempted"
BF_PREFIX = "B"
MAX_BREADTH_FINDINGS = max(0, int(os.getenv("VERA_MAX_BREADTH_FINDINGS", "8")))
ENTITY_NOT_IN_CASE = "entity-not-in-case"
UNREADABLE = "unreadable"
NOT_SQL = "not-sql"
FLOOR_NOTE = ("evidence floor — the platform queried the alert's own entities because no query of "
              "yours had retrieved a row")


def _incident_window(alert: dict) -> tuple[str, str]:
    """(start, end) for this case — ONE definition, in `entity_scope`.

    Three modules computed this independently and had already diverged: this one read a
    different set of time fields from the other two, so an alert carrying only `event_time` or
    `ts` produced NO window here and a correct one there — an unbounded query, which is not a
    wider search but a search of the wrong period that cannot say so.
    """
    return entity_scope.incident_window(alert)


class VState(TypedDict, total=False):
    alert:        dict
    window_widened: bool
    tenant_id:    str
    iris_case_id: int | None
    history:      list[dict]
    evidence:     list[dict]
    scope_pivot:  str
    focus:        str
    hypothesis:   dict | None
    alternative:  dict | None
    previous_attempt: str
    summary:      str
    iteration:    int
    final:        dict
    endpoint:     str
    step:         dict
    nudged_report: bool
    nudge_deadline: int
    draft_report: dict
    deadline_at: float
    wall_budget_s: float
    failed_questions: list[dict]
    breadth_findings: list[dict]
    check_cells: list[dict]
    matrix_scope: dict
    say_again: bool
    answers_refused: bool
    related_knowledge: dict | None
    checks: str
    entity_table: list
    asked: dict
    repeats: int
    repeats_in_a_row: int


def _reads(step: dict) -> dict:
    """What each column of a lake step's answer reads (`case_rows.reads`)."""
    return case_rows.reads(step.get("data"), step.get("query"))


def _take_in(state: VState, step: dict) -> None:
    """The one place a lake answer enters this run: the rows of entities the case does not hold are set
    apart (`case_rows`) before any reader sees them, so none of the readers below decides it again.

    An entity the answer shows beside one of the case's joins the case, and an earlier answer is
    judged again by it: the order the questions were asked in does not decide whose a row is."""
    if not _tool_rows(step.get("data"))[0]:
        return
    table = state.setdefault("entity_table", entity_table.build(state.get("alert") or {}))
    grew = case_rows.tie(table, step["data"], str(step.get("query") or ""), _reads(step),
                         str(state.get("tenant_id") or ""))
    case = case_rows.held(table)
    for s in [step] + [e for e in (state.get("evidence") or []) if grew and case_rows.unsettled(e.get("data"))]:
        s["data"] = case_rows.admit(s["data"], str(s.get("query") or ""), case, _reads(s))


def _record(state: VState, step: dict) -> None:
    """Append one step to the transcript AND, when it retrieved something, to the permanent record.

    `_compact_history` folds older steps into a prose summary and REPLACES them — which is right for
    the prompt, whose budget is the reason compaction exists, and wrong for everything downstream.
    The evidence note, the IOC grounding and the "N quer(y/ies) ran" count all read the same list, so
    on a long investigation the early retrievals were gone from the case: an IOC first seen in step 1
    graded as ungrounded, and the rows an intrusion's initial access lives in were not on the case at
    all. Compaction is a PROMPT economy; it must not be a records-retention policy.

    So a retrieval lands in two places. `think` steps stay in the transcript only — they retrieved
    nothing, and a summary of reasoning is what compaction is for.
    """
    if step.get("kind") == "ch_sql":
        _take_in(state, step)
    state.setdefault("history", []).append(step)
    if str(step.get("kind") or "") in RETRIEVAL_KINDS:
        state.setdefault("evidence", []).append(step)


def _compact_history(state: VState) -> None:
    """Fold history older than the recent window into `state['summary']` so a long run keeps its early
    findings instead of losing them to a last-N truncation.

    DETERMINISTIC, and it was not. A light-lane `route_chat` rewrote the folded steps into prose, and
    what it was shown was `json.dumps(step['data'])[:800]` — a mid-object cut whose FIRST key is
    `hits`, twenty full OCSF `_source` docs. Every judgement the prompt ordered it to preserve — row
    counts, the row profile, coverage, unknown fields, dropped clauses — is assigned AFTER `hits` and
    was therefore structurally absent from its input, on a model call placed right before the report's.

    There is no prose to lose: the step contract has no free-text reasoning field, and the fold was
    shown `data` only, so the model never saw the step's own query either.
    """
    hist = state.get("history", [])
    if len(hist) <= COMPACT_AFTER:
        return
    test = _judged_test(state)
    old = [e for e in hist[:-COMPACT_KEEP] if e is not test]
    recent = [e for e in hist[:-COMPACT_KEEP] if e is test] + hist[-COMPACT_KEEP:]
    prior = (state.get("summary") or "").strip()
    folded = [_fold_step(e) for e in old]
    state["summary"] = "\n".join((prior.split("\n") if prior else []) + folded)
    state["history"] = recent
    log.info("[vera] compaction folded %d step(s) — summary %d line(s), %d char(s): %s",
             len(old), state["summary"].count("\n") + 1, len(state["summary"]), " | ".join(folded))


def _sum_error(v):
    return str(v) if v else None


def _sum_hint(v):
    """The tool's own instruction for recovering from the error beside it.

    It goes in the LEAD, next to `error`, and not in `_STEP_RAW`: raw blocks are appended after the
    rows and take whatever budget is left, and on a failed step there are no rows — the hint is the
    only content that step carries: it names the columns that DO exist, which is the whole of its
    usefulness.

    Registered at all because it was not: the query tool has returned `hint` on every unknown-column
    failure for some time — naming the process table's real columns and sending the caller to
    `{events}` for network detail — and `_step_digest` keeps only the keys these two registries name,
    so the text was dropped and the model saw `_unsummarised_blocks: ["hint"]`. The advice was
    written, returned, and never read."""
    return str(v) if v else None


def _sum_total(v):
    return v if isinstance(v, int) else None


def _sum_profile(v):
    return str(v["verdict"]) if isinstance(v, dict) and v.get("verdict") else None


def _sum_unknown_fields(v):
    """Column or table names the statement used that the lake does not have.

    The lake refuses such a statement, so whatever it answered is not evidence of absence — it is a
    query that did not mean what it said. That is a JUDGEMENT about the retrieval, so it belongs in
    the lead, ahead of the rows: at the end of the dump it is the first thing a budget leaves out.
    """
    if not v:
        return None
    names = v if isinstance(v, list) else [v]
    return {"fields_the_lake_does_not_have": [str(x) for x in names],
            "means": "those clauses matched nothing and raised nothing — a zero row count here is "
                     "NOT evidence of absence, and the query has to be corrected before the answer "
                     "means anything"}


def _sum_truncated(v):
    """The tool's row cap cut the answer: the rows are the first page, not every match."""
    return "yes — the rows are the first page, not every match" if v else None


def _sum_total_at_least(v):
    """A floor, not a count: the cap stopped the read one row past it."""
    return v if isinstance(v, int) and v > 0 else None


def _sum_degraded(v):
    """The retrieval degraded — a parse fallback, or a clause on a field that does not exist. Same
    reason as above: it changes what the rows mean, so it goes ahead of them."""
    return str(v) if v else None


def _sum_neighbourhood(v):
    if not isinstance(v, dict):
        return None
    missed = [g for g in (v.get("by_rule") or []) if not g.get("covered")]
    if not missed:
        return None
    return {"window": v.get("window"), "rows_on_entity": v.get("rows_in_window"),
            "detections_not_matched": [{"rule": g.get("value"), "rows": g.get("count")}
                                       for g in sorted(missed,
                                                       key=lambda x: -(x.get("count") or 0))]}


def _sum_is_phishing(v):
    return v if isinstance(v, bool) else None


def _sum_confidence(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _sum_verdict_hint(v):
    """The decoder's own one-line reading: layers peeled, the worst reputation among the indicators,
    spread across hosts, and an undecodable blob called unanalysed rather than benign."""
    return str(v) if v else None


def _sum_plaintext(v):
    """The command after decoding — on an encoded-command case, the thing the case is about."""
    return str(v) if v else None


def _sum_iocs(v):
    """The indicators pulled out of the plaintext, payload identifiers first as `payload_intel`
    ranks them — the values the next query pivots on."""
    if not isinstance(v, dict):
        return None
    got = [f"{kind}: {', '.join(map(str, v[kind]))}"
           for kind in ("obs_hash", "obs_url", "obs_hostname", "obs_ip", "obs_email", "paths") if v.get(kind)]
    return "; ".join(got) if got else None


def _sum_verdict(v):
    """`entity_context`'s baseline verdict. NO_BASELINE is a finding, and beside a row count of zero
    it read as a lookup that found nothing."""
    return str(v) if v else None


_STEP_SUMMARISERS: dict = {
    "error":         ("error", _sum_error),
    "hint":          ("how_to_fix_it", _sum_hint),
    "total":         ("total_matched", _sum_total),
    "truncated":      ("result_was_capped", _sum_truncated),
    "total_at_least": ("total_matched_at_least", _sum_total_at_least),
    "profile":       ("what_the_rows_contain", _sum_profile),
    "neighbourhood": ("not_asked_about", _sum_neighbourhood),
    "unknown_fields": ("query_named_fields_that_do_not_exist", _sum_unknown_fields),
    "degraded":       ("retrieval_degraded", _sum_degraded),
    "is_phishing":    ("url_is_phishing", _sum_is_phishing),
    "confidence":     ("phishing_confidence", _sum_confidence),
    "verdict_hint":   ("what_the_decode_shows", _sum_verdict_hint),
    "plaintext":      ("command_after_decoding", _sum_plaintext),
    "iocs":           ("indicators_in_the_command", _sum_iocs),
    "verdict":        ("baseline_verdict", _sum_verdict),
}
_STEP_RAW = ("note", "hits", "rows", "columns", "answer", "notice", "meaning",
             "neighbourhood_error", "error_kind", "nodes", "edges", case_rows.OTHERS, case_rows.UNNAMED,
             case_rows.UNTOLD,
             "url", "threat_indicators", "model_version", "layers", "undecodable", "reason", "ti",
             "spread", "spread_unavailable", "markdown")


def _step_lead(d: dict) -> dict:
    """The JUDGEMENTS about one retrieval — what the rows contain, what the query could not do.

    One owner, because two readers need the same thing: `_step_digest` puts it in front of the rows
    for the model, and `_fold_step` makes it the whole of what a step is remembered by once the rows
    themselves are out of budget.
    """
    lead: dict = {}
    for key, (out_name, fn) in _STEP_SUMMARISERS.items():
        try:
            got = fn(d.get(key))
        except Exception:                                         # noqa: BLE001 — never lose a step
            got = None
        if got is not None:
            lead[out_name] = got
    return lead


def _fold_step(step: dict) -> str:
    """One folded step in one line: what was asked, what came back, and what that means — whole.

    `query` comes from the STEP, not from `data` — `query_clickhouse` never echoes the statement
    back, so a fold built from `data` alone reports row counts with no record of what was asked.

    What came back is said in the tool's own terms: a row count only for a `QUERY_KINDS` step, whose
    result is rows. Every other step printed `-> 0 row(s)` too, a URL verdict or a decoded command
    among them. ONE physical line: the prompt keeps or leaves out whole lines.
    """
    d = step.get("data") if isinstance(step.get("data"), dict) else {}
    n, err = _tool_rows(d)
    asked = " ".join(str(step.get("query") or "").split())
    lead = _step_lead(d)
    note = step.get("note") or d.get("note")
    if note:
        lead["note"] = str(note)
    got = f"ERROR {err}" if err else (f"{n} row(s)" if step.get("kind") in QUERY_KINDS else "")
    return (f"[{step.get('kind')}]" + (f" {asked}" if asked else "")
            + (f" [refutation test of {step['refutes']}]" if step.get("refutes") else "")
            + (f" [answers {step['answers']}]" if step.get("answers") else "")
            + (f" -> {got}" if got else " ->" if lead else "")
            + (" " + json.dumps(lead, default=str) if lead else "")).replace("\n", " ").strip()


def _step_digest(step: dict) -> dict:
    """One history step as the model sees it — the JUDGEMENTS first, then the rows, every value whole.

    This was `json.dumps(data)[:1500]`, and `hits` is the first key: twenty OCSF rows are several
    times that budget, so the row profile and the coverage block were computed, attached to the
    result and clipped off before the model ever read them. A clamp does not report what it dropped
    — the feature is simply absent, which is indistinguishable from never having been built.

    So the judgements go in front of the evidence they are about: what the rows CONTAIN, and what
    the query did NOT ask about. The router's budget leaves out whole rows and values, largest list
    first, and tells the model what it left out.
    """
    d = step.get("data")
    if not isinstance(d, dict):
        return {"step": step.get("kind"), "data": d}
    lead = _step_lead(d)
    unknown = {k: d[k] for k in d if k not in _STEP_SUMMARISERS and k not in _STEP_RAW}
    if unknown:
        lead["_unsummarised_blocks"] = unknown
    return {"step": step.get("kind"), **({"refutation_test_of": step["refutes"]} if step.get("refutes") else {}),
            **({"judgements": lead} if lead else {}),
            "rows": {k: v for k, v in d.items() if k in _STEP_RAW}}


def _hypothesis_brief(state: VState) -> str:
    """The competing hypotheses as the model reads them, and the one act the gate will check for.

    The instruction is here, but the RULE is not: `_refutation_steps` decides whether the test ran,
    from what the act node recorded, and a model that only says it tested anything is not believed.
    The field it is told to write, `refutes`, is one `_act_of` ignores, so marking a step changes
    nothing about which tool runs."""
    lead = state.get("hypothesis") or {}
    alt = state.get("alternative") or {}

    def one(label: str, h: dict) -> str:
        unstated = "not stated by the planner"
        false_if = h.get("refuted_if") or f"{unstated} — test what would contradict its prediction"
        return (f"{label} [{h.get('id')}, {'benign' if h.get('benign') else 'malicious'}]: "
                f"{iris_enrich.inline(h.get('claim'))}\n"
                f"  If it is true the logs show: "
                f"{iris_enrich.inline(h.get('predicts') or unstated)}\n"
                f"  It is FALSE if: {iris_enrich.inline(false_if)}\n")

    hid = lead.get("id")
    return (one("LEADING HYPOTHESIS", lead)
            + (one("STRONGEST ALTERNATIVE", alt) if alt else "")
            + f"\nPUT THE LEADING HYPOTHESIS AT RISK BEFORE YOU CONCLUDE. Run at least one ch_sql "
              f"or entity_context whose rows could show {hid} FALSE — aimed at its \"FALSE "
              f"if\" line, not at more of what it predicts — and put \"refutes\":\"{hid}\" in that "
              f"step's JSON. A `done` with no such step is not accepted as a conclusion. In the "
              f"`done` report add \"refutation_outcome\":\"{_SURVIVED}\" if those rows did not show "
              f"{hid} false, or \"{_REFUTED}\" if they did, and weigh the alternative in `rationale`."
              f"\n\n")


def _failed_questions_sent(payload: dict) -> tuple:
    """(the closed list, how many were not taken) from Kira's `failed_questions`.

    Numbered HERE, by position, so the id the model is shown and the id `_mark_answer` accepts come
    from one list. An entry with no question text is not a question and gets no id. Past the cap the
    rest are counted, not dropped in silence: the report says how many were never put to the model."""
    got = payload.get("failed_questions")
    out: list = []
    for item in got if isinstance(got, list) else []:
        q = " ".join(str(item.get("question") or "").split()) if isinstance(item, dict) else ""
        if q:
            fq = {"id": f"{FQ_PREFIX}{len(out) + 1}", "question": q,
                  "why_code": str(item.get("why_code") or "").strip(),
                  "statement": str(item.get("statement") or "").strip(),
                  **dict(zip(("of", "asks"), playbook_guide.check_question(item.get("check"), q))),
                  **row_judgement.handed(item, item.get("task"))}
            foreign = item.get("foreign")
            names = list(dict.fromkeys(" ".join(x.split()) for x in foreign
                                       if isinstance(x, str) and x.strip())
                         ) if isinstance(foreign, list) else []
            if names:
                fq["foreign"] = names
            out.append(fq)
    if len(out) > MAX_FAILED_QUESTIONS:
        log.warning("[vera] %d failed question(s) sent; the first %d are put to the model and the "
                    "rest are reported as not taken", len(out), MAX_FAILED_QUESTIONS)
    return out[:MAX_FAILED_QUESTIONS], max(0, len(out) - MAX_FAILED_QUESTIONS)


def _failed_question_now(state: VState, fq: dict) -> str:
    """Where one failed question stands, from what the act node RECORDED — never from the model."""
    step = _answer_of(state, fq)
    if step is None:
        return "not asked yet"
    fault = _answer_fault(step, fq, state)
    refused = (step.get("data") or {}).get("error_kind") == ENTITY_NOT_IN_CASE
    if fault and (refused or _reran_off_case(step, fq, state)):
        what = ("was REFUSED and not run: its subject is not in this case" if refused else
                "ran the handed-back statement unchanged: its zero is the one TORA refused, for a "
                "subject that is not in this case")
        return (f"your {step.get('kind')} {what}. Answer it only over hosts, addresses and accounts "
                f"the alert names or your rows show, or leave it unanswered")
    if fault:
        return (f"your {step.get('kind')} FAILED: {iris_enrich.inline(fault)} — write it "
                f"again, corrected")
    return f"answered by your {step.get('kind')} → {_tool_rows(step.get('data'))[0]} row(s)"


def _failed_questions_brief(state: VState):
    """The questions the breadth triage could not answer, as a closed numbered list, "" when none.

    TORA runs only the query it is given; a question whose query failed comes back, and the one
    model left to write it is this one. The list is closed so the tag on the answering step can be
    checked, and each item carries its standing from the record so the model sees what is left. Each
    value has its own position: the guard leaves the platform's words as written (a check's question as
    the catalogue words it, `asks`, apart from the entity it was asked of, `of`; `guardrails.PLATFORM_FIELDS`)
    and reads every value a log, a tool or a model wrote."""
    fqs = state.get("failed_questions") or []
    names = [x for fq in fqs for x in fq.get("foreign") or []]
    still = _off_case_names(names, _case_refs(state)) if names else set()
    items = []
    for fq in fqs:
        off = [x for x in fq.get("foreign") or [] if x in still]
        more = f" and {len(off) - 4} more" if len(off) > 4 else ""
        items.append({"id": fq["id"], **({k: fq[k] for k in ("of", "asks")} if fq.get("asks") else {"question": fq["question"]}),
                      "handed_back_as": fq.get("why_code") or "no reason code",
                      "statement": iris_enrich.inline(fq["statement"]) if fq.get("statement") else "none was written",
                      **({"not_in_case": f"{', '.join(off[:4])}{more} — a statement naming "
                                         f"{'them' if len(off) > 1 else 'it'} is refused"} if off else {}),
                      **({"select": ", ".join(row_judgement.columns(fq))} if fq.get("task") else {}),
                      "now": _failed_question_now(state, fq)})
    return {"about": FQ_ABOUT, "questions": items, "how_to_answer": FQ_HOW} if fqs else ""


def _breadth_findings_sent(payload: dict) -> tuple:
    """(the numbered list, how many were not taken) from Kira's `breadth_findings`: each breadth task
    that answered — its question, the statement as it ran and on which stores, the row count and how
    it ended, the hypothesis it tested and TORA's readback of the rows, each whole on one line, so
    the prompt shows what the grounding reads; and, for the verdict rule, its task id and how
    many of its rows reach past the alert. An entry with no statement ran nothing and gets no id."""
    got = payload.get("breadth_findings")
    out: list = []
    no_logs_st = getattr(iris_enrich, "NO_LOGS", "no-logs")
    unknown_st = getattr(iris_enrich, "LOGS_UNKNOWN", "logs-unknown")
    for item in got if isinstance(got, list) else []:
        stmt = " ".join(str(item.get("statement") or "").split()) if isinstance(item, dict) else ""
        state = str(item.get("state") or "") if stmt else ""
        if state not in (iris_enrich.ROWS, iris_enrich.TESTED_NEGATIVE, no_logs_st, unknown_st, iris_enrich.VOID):
            continue
        try:
            rows = max(0, int(item.get("rows") or 0))
        except (TypeError, ValueError):
            rows = 0
        bf = {"id": f"{BF_PREFIX}{len(out) + 1}", "state": state, "rows": rows,
              "question": iris_enrich.inline(item.get("question")),
              "statement": stmt, "stores": iris_enrich.inline(item.get("stores")),
              "readback": iris_enrich.inline(item.get("readback"))}
        hyp = str(item.get("hypothesis") or "").strip()
        if hyp:
            bf["hypothesis"] = hyp
            bf["tests"] = str(item.get("tests") or "").strip().lower()
        bf.update(row_judgement.breadth(item))
        if item.get("task"):
            bf["task"] = item["task"]
        out.append(bf)
    if len(out) > MAX_BREADTH_FINDINGS:
        log.warning("[vera] %d answered breadth task(s) sent; the first %d are put to the model and "
                    "the rest are on the case's TORA notes", len(out), MAX_BREADTH_FINDINGS)
    return out[:MAX_BREADTH_FINDINGS], max(0, len(out) - MAX_BREADTH_FINDINGS)


def _breadth_findings_brief(state: VState) -> str:
    """The breadth tasks that answered, as the model reads them, "" when none — each statement as it
    ran, how it ended and one row, so the deep dive builds on them instead of asking again. The
    refutation test stays the model's own step: `_refutation_steps` reads only what this run ran."""
    bfs = state.get("breadth_findings") or []
    if not bfs:
        return ""
    no_logs_st = getattr(iris_enrich, "NO_LOGS", "no-logs")
    badge = {iris_enrich.ROWS: "{n} row(s)",
             iris_enrich.TESTED_NEGATIVE: "0 rows — tested negative over the stores named",
             no_logs_st: "0 rows — no entity logs in the stores named, so NOT a tested negative",
             getattr(iris_enrich, "LOGS_UNKNOWN", "logs-unknown"):
                 "0 rows — the stores named counted no entity logs, so UNKNOWN and NOT a tested negative",
             iris_enrich.VOID: "0 rows — a store did not run it as written, so NOT evidence of absence"}
    lines = ["ALREADY ANSWERED BY THE BREADTH TRIAGE — each statement below ran as shown, and its "
             "result is stated; its rows are on the case. Do NOT run one of them again to see its "
             "result: build on it, and aim your own queries where it did not reach. A test of a "
             "leading hypothesis you are asked for is still a step you run."]
    for b in bfs:
        tag = (f" · tests {b['hypothesis']}" + (f" ({b['tests']})" if b.get("tests") else "")
               if b.get("hypothesis") else "")
        lines += [f"{b['id']} [{badge[b['state']].format(n=b['rows'])}]{tag} — {b['question']}",
                  f"  ran{' on ' + b['stores'] if b.get('stores') else ''}: {b['statement']}"]
        if b.get("readback"):
            lines.append(f"  result: {b['readback']}")
    return "\n".join(lines) + "\n\n"


def _knowledge_sent(payload: dict, tenant: str):
    """The block Kira read for this deep dive from the one retrieval (`knowledge_block.ask`), held to this run's tenant
    again before any prompt: VERA reads what Kira did, and has no call of its own. None when nothing was sent, or it
    names another tenant."""
    got = payload.get("related_knowledge")
    if not isinstance(got, dict):
        return None
    if got.get("tenant_id") != tenant:
        log.error("[vera] a knowledge block for tenant %r was sent for tenant %s: not read", got.get("tenant_id"), tenant)
        return None
    return got


def _knowledge_brief(state: VState) -> str:
    """The block, for the step that writes the next statement. Never silent: "none held" and "could not ask" read alike
    unless each says which it is."""
    got = state.get("related_knowledge")
    if not isinstance(got, dict):
        return (f"{knowledge_block.TITLE}: UNAVAILABLE — none was sent with this deep dive; this is not 'nothing "
                f"known'.\n\n")
    lines = [f"{knowledge_block.TITLE} (state {got.get('state')}, {got.get('independent_sources') or 0} independent "
             f"source(s)) — never evidence on this case:"]
    if any(i.get("kind") == "lesson" for i in got.get("items") or []):
        lines.append("Query lessons among them describe the stores, not this case. Never repeat a refused field or form; "
                     "prefer the one that ran. {E#} marks where an entity stood: write THIS case's entity there, never a value "
                     "from a lesson; '<window start>'/'<window end>' stay as written, code fills this case's window; "
                     "'<window bound>' is a bound of that case no window here places — bound by the two alone.")
    lines += [json.dumps(i, default=str, ensure_ascii=False) for i in got.get("items") or []]
    for k in ("value_sightings", "not_shown", "dropped", "not_read", "none_found"):
        if got.get(k):
            lines.append(f"{k}: {json.dumps(got[k], default=str, ensure_ascii=False)}")
    return "\n".join(lines) + "\n\n"


def _closing_ask(state: VState) -> str:
    """What the last two steps of the run must be, decided by CODE from what the act node recorded.

    The refutation ask lives on `done`, and a run that spends every iteration querying never emits
    one: it ends on the cap with its test unjudged, and the case reads "not-run" over test queries
    that ran. So the run is told one step ahead that its last step is `done`, and the judgement it
    owes is a choice of two words about ONE named query and its row count — read here from the
    record, not left for the model to recall. A test whose query FAILED has no rows to judge: the
    second-to-last step is told to re-run it, and the last is offered no words. A run with no row of
    the model's own cannot conclude, so the second-to-last step is told to retrieve one.
    "" before the second-to-last step."""
    it = int(state.get("iteration", 0))
    last = max(MAX_ITER, int(state.get("nudge_deadline") or 0))
    if it < last - 1:
        return ""
    hid = str((state.get("hypothesis") or {}).get("id") or "")
    test = _judged_test(state) if hid else None
    err = _tool_rows(test.get("data"))[1] if test else None
    own = _own_rows(state) or len(_own_valid_zeros(state))
    kinds = "ch_sql or entity_context" if own else "ch_sql"
    if it < last:
        if hid and (test is None or err or _tool_rows(test.get("data"))[0] == 0):
            this = ((f" Your test of {hid} FAILED: {iris_enrich.inline(err)}. Make THIS "
                     f"step that test again, corrected" if err else
                     refutation_untested.retry_zero(hid) if test is not None else
                     f" No step is tagged as the test of {hid} yet: make THIS step that test")
                    + f" — one {kinds} aimed at its \"FALSE if\" line, with \"refutes\":\"{hid}\".")
        elif not own:
            this = (" No query of yours has retrieved a row yet: make THIS step a ch_sql "
                    "over the alert's entities.")
        else:
            this = ""
        return "ONE STEP LEFT AFTER THIS ONE, and that step MUST be `done`." + this
    must = 'THIS IS YOUR LAST STEP. It MUST be {"action":"done","report":{...}}'
    ends = "so this run ends as REVIEW with no conclusion whatever the report says."
    if not hid:
        return must + (" — a query emitted now runs, but no step is left to read its rows." if own
                       else f". No query of yours retrieved a row, {ends}")
    if test is None:
        return must + f'. No step was tagged "refutes":"{hid}", {ends}'
    ran = f'{test.get("kind")} `{iris_enrich.inline(test.get("query"))}` → '
    if err or _tool_rows(test.get("data"))[0] == 0:
        return must + refutation_untested.last_step(hid, ran, iris_enrich.inline(err) if err else "", ends)
    return ('THIS IS YOUR LAST STEP. It MUST be {"action":"done","report":{..., '
            f'"refutation_outcome":"{_SURVIVED}" or "{_REFUTED}"}}}}. Your test of {hid} was '
            f'{ran}{_tool_rows(test.get("data"))[0]} row(s). '
            f'"{_SURVIVED}" = those rows did not show {hid} false; "{_REFUTED}" = they did.')


def _lane_wait(state: VState, tries: int, err) -> tuple:
    """`(pause, "")` to ask the heavy lane again, or `(None, why)` to stop.

    Another attempt starts only where one lasting `LANE_ATTEMPT_MAX_S` still ends inside the budget:
    an attempt begun later is work the caller has stopped waiting for. The pause doubles with each
    refusal and is clamped to that latest start, so a lane that keeps refusing is asked a handful of
    times across the budget, the last at the latest moment an answer could still be used. A caller
    that set no budget has nothing to wait within, so it is not waited for."""
    deadline = float(state.get("deadline_at") or 0.0)
    if not deadline:
        return None, "the caller set no budget to wait within"
    left = deadline - time.monotonic()
    room = left - LANE_ATTEMPT_MAX_S
    if room < DEFER_PAUSE_S:
        return None, (f"{max(0.0, left):.0f}s of the budget was left, under the "
                      f"{DEFER_PAUSE_S + LANE_ATTEMPT_MAX_S:.0f}s one more attempt needs "
                      f"({DEFER_PAUSE_S:.0f}s pause + {LANE_ATTEMPT_MAX_S:.0f}s, the node cap one "
                      f"call on this lane is budgeted)")
    pause = min(DEFER_PAUSE_S * 2 ** (tries - 1), room)
    log.warning("[vera] VERA_DEFER case=%s attempt=%d — the reasoning lane did not answer (%s); "
                "asking the SAME lane again in %.0fs, %.0fs of budget left; breakers=%s",
                state.get("iris_case_id"), tries, err, pause, left, breaker_status())
    return pause, ""


def _stopped(state: VState, code: str, summary: str, gap: str) -> dict:
    """The report of a run the platform stopped before the model concluded: a declared stop.

    What the run established before the stop is kept — the draft a nudge saved, its rationale
    included — because the caller renders an absent report as fixed text that reads like a finding.
    `code` is the `no_conclusion` that marks the stop (`hypotheses.verdict`, `stopped`). The
    stop's reason LEADS `evidence_gap`, ahead of any gap the draft already carried: the note opens with
    that field and the trigger task carries it, so the reason that matters is read first."""
    rep = dict(state.get("draft_report") or {})
    rep.update(summary=rep.get("summary") or summary, no_conclusion=code,
               evidence_gap=f"{gap} {rep['evidence_gap']}" if rep.get("evidence_gap") else gap)
    rep.setdefault("iocs", [])
    rep.setdefault("timeline", [])
    rep.setdefault("mitre", {"tactics": [], "techniques": []})
    return rep


def _lane_deferred(state: VState, err, tries: int, why_stop: str) -> dict:
    """The report of a run the reasoning lane never answered in time, under `LANE_DEFERRED`."""
    gap = (f"No conclusion: the reasoning lane did not answer — {tries} attempt(s) at this step "
           f"({iris_enrich.inline(str(err))}), and {why_stop}. VERA writes its queries only "
           f"on that lane, so the step was waited for, not handed to a smaller model. What this report "
           f"carries was established before the stop; the case is left for the reconcile to re-drive.")
    log.error("[vera] VERA_DEFER stage=stop case=%s attempts=%d — %s; verdict REVIEW, no "
              "conclusion; breakers=%s", state.get("iris_case_id"), tries, why_stop, breaker_status())
    return _stopped(state, LANE_DEFERRED, "NO REPORT — the reasoning lane did not answer inside this "
                                          "run's budget.", gap)


def _node_think(state: VState) -> VState:
    state.setdefault("history", [])
    state["iteration"] = state.get("iteration", 0) + 1
    _compact_history(state)
    summary = state.get("summary", "")
    w0, w1 = _incident_window(state["alert"])
    window = (f"INCIDENT WINDOW (UTC): {w0} .. {w1}\n"
              f"Bound every query to it by writing '<window start>' and '<window end>': code puts "
              f"these two times there. It is anchored on the EARLIEST detection in this case, not "
              f"on the clock and not on when the case was opened.\n\n") if w0 else ""
    focus = str(state.get("focus") or "").strip()
    closing = _closing_ask(state)
    from agents import case_path
    raw_line = state["alert"].get("raw")
    apart = bool(raw_line) and len(json.dumps(raw_line, default=str)) <= _OWN_LINE_MAX
    user = Prompt({
        "hypothesis": (_hypothesis_brief(state) if state.get("hypothesis") else
                       f"HYPOTHESIS TO PROVE OR DISPROVE (from the orchestrator): {focus}"
                       if focus else ""),
        "path": case_path.ask(state.get("matrix_scope")),
        "origin": case_origin.part(state["alert"]).rstrip() + "\n- **{name}, the first step:** {todo} {if_found} "
                  "{if_empty}".format(**case_origin.STEP),
        "previous_attempt": (f"THE LAST DEEP DIVE ON THIS CASE REACHED NO CONCLUSION: {state['previous_attempt']}. "
                             f"Its investigation phases stay open until a deep dive concludes — do not end on the "
                             f"same stop." if state.get("previous_attempt") else ""),
        "failed_questions": _failed_questions_brief(state),
        "breadth_findings": _breadth_findings_brief(state),
        **playbook_guide.vera_skill(state.get("alert"), state.get("checks") or ""),
        "checks": state.get("checks") or "",
        "triggering": _triggering_brief(state),
        "Alert line": {"raw": raw_line} if apart else "",
        "Alert": case_origin.for_prompt(state["alert"], without=("raw",) if apart else ()),
        "window": window,
        knowledge_block.PROMPT_KEY: _knowledge_brief(state),
        "Investigation so far (compacted)": summary.split("\n") if summary else "",
        "Recent steps": [_step_digest(e) for e in state["history"]],
        "ask": f"Iteration {state['iteration']}/{MAX_ITER}. Emit ONE JSON step."
               + (f"\n{closing}" if closing else ""),
    }, label="vera/think", text=True, keep=("origin", "Alert", "Recent steps"),
        front=("Investigation so far (compacted)", "Recent steps"),
        shed=(knowledge_block.PROMPT_KEY, "skill", "skill_rules", "Alert", "Recent steps",
              "Investigation so far (compacted)", "triggering", "checks", "path", "breadth_findings", "failed_questions", "window"))
    force = state["iteration"] >= MAX_ITER - 1
    tries = 0
    while True:
        try:
            raw, endpoint = route_chat(SYSTEM, user, force_heavy=force, want_json=True)
            break
        except RouterUnavailable as e:
            tries += 1
            pause, why_stop = _lane_wait(state, tries, e)
            if pause is None:
                state["endpoint"] = "none"
                state["final"] = _lane_deferred(state, e, tries, why_stop)
                return state
            time.sleep(pause)
    state["endpoint"] = endpoint
    if state["iteration"] == 1:
        knowledge_block.mark_used(state.get("related_knowledge"), user, raw, by="vera/think")
    step, _detail = extract_json_or(
        raw, {"action": "done",
              "report": {"summary": "parse_error", "proposed_verdict": "REVIEW"}},
        endpoint=str(endpoint), what="vera:think", log=log)
    _record(state, {"kind": "think", "data": step})
    state["step"] = step
    return state


def _act_of(step: dict) -> str:
    """The canonical action. A small model often mislabels `action` but still fills the right
    field, so infer from the PAYLOAD when the name isn't one we know — else VERA silently
    no-ops and loops to the cap without ever querying (the bug this guards)."""
    a = str(step.get("action") or "").strip().lower()
    if a == "template_query" or (step.get("template_id") and a in ("", "template_query", "ch_sql")):
        return "ch_sql"
    if a == "query_intent" or (isinstance(step.get("intent"), dict) and a in ("", "query_intent", "ch_sql")):
        return "ch_sql"
    if a in ACTIONS:
        return a
    if step.get("sql"):    return "ch_sql"
    if step.get("entity"): return "entity_context"
    if a == "os_search" or step.get("query"):  return "ch_sql"
    if step.get("url"):    return "check_url"
    if step.get("cmd"):    return "deobfuscate"
    if step.get("report"): return "done"
    return a or "unknown"


_OWN_SPACE = re.compile(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`|\$\$.*?\$\$"
                        r"|(?:--|#|//)[^\n]*\n?|/\*.*?\*/|/(?:[^/\\\n]|\\.)*/|\\.|\s+", re.S)


def _call_key(action: str, step: dict) -> str:
    """The question one tool call puts, canonical, or "" for a step that calls no tool: the tool and
    the arguments its branch in `_node_act` passes, keys sorted. A statement's whitespace is collapsed
    only between its units; a value is kept exactly, since a space in it may be what it asks."""
    def plain(s) -> str:
        return _OWN_SPACE.sub(lambda m: " " if m.group(0).isspace() else m.group(0), str(s)).strip()
    args = {"ch_sql": lambda: {"sql": plain(step.get("sql", ""))},
            "entity_context": lambda: {"entity": str(step.get("entity") or ""),
                                       "kind": str(step.get("kind", ""))},
            "check_url": lambda: {"url": str(step.get("url", ""))},
            "deobfuscate": lambda: {"cmd": str(step.get("cmd") or step.get("command") or "")},
            }.get(action)
    return json.dumps({"tool": action, "args": args()}, sort_keys=True) if args else ""


def _remember(state: VState, key: str, action: str, before: int) -> None:
    """Keep where the model's own call from this act was ANSWERED, under its `_call_key`. A call that
    failed — an error, a timeout, a refusal — is not kept: asked again, it runs again."""
    ev = state.get("evidence") or []
    at = next((i for i in range(len(ev) - 1, before - 1, -1) if isinstance(ev[i], dict)
               and ev[i].get("kind") == action and ev[i].get("by") != "platform"), None)
    data = ev[at].get("data") if at is not None else None
    if isinstance(data, dict) and not _tool_rows(data)[1] and not data.get("error_kind"):
        state.setdefault("asked", {})[key] = {"at": at, "iteration": int(state.get("iteration", 0))}


def _repeat(state: VState, action: str, served: dict, step: dict) -> None:
    """A call this run already answered: answered again from its record, run nothing, and give back
    the iteration the think node counted for it. The step's marks land on that record.
    `REPEAT_LIMIT` in a row end the run (`REPEATED_CALL`)."""
    rec = state["evidence"][served["at"]]
    state["iteration"] = int(state.get("iteration", 0)) - 1
    state["repeats"] = int(state.get("repeats") or 0) + 1
    run = int(state.get("repeats_in_a_row") or 0)
    asked = f"{action}: {rec.get('query')}"
    ledger.step("finding", f"repeat not run ({run} in a row), answered from iteration "
                           f"{served['iteration']}: {asked}",
                repeat=True, tool=action, in_a_row=run, same_as_iteration=served["iteration"])
    if state.get("hypothesis"):
        _mark_refutation(state, step, [rec])
    if state.get("failed_questions"):
        _mark_answer(state, step, [rec])
    if run >= REPEAT_LIMIT:
        gap = (f"No conclusion: the model asked {run} times in a row for tool calls this run had "
               f"already answered (the last: {action} `{iris_enrich.inline(rec.get('query'))}`, "
               f"answered at iteration {served['iteration']}), so the run was stopped after "
               f"{state['iteration']} iteration(s). What this report carries was established before "
               f"the stop.")
        log.warning("[vera] stopped (%s) — %d calls in a row already answered; last %s",
                    REPEATED_CALL, run, asked)
        ledger.step("finding", f"stopped ({REPEATED_CALL}): {run} calls in a row already answered",
                    stopped=REPEATED_CALL, in_a_row=run)
        state["final"] = _stopped(state, REPEATED_CALL, "NO REPORT — VERA was stopped for asking again "
                                                        "for answers it already had.", gap)
        return
    log.info("[vera] act %s REPEAT — answered from iteration %s, not run, no iteration spent "
             "(%d in a row): %s", action, served["iteration"], run, rec.get("query"))
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    _record(state, {"kind": "think", "data": {
        "note": (f"ALREADY ASKED — you ran this exact {action} at iteration {served['iteration']}. It "
                 f"was not run again and cost no iteration; its answer, the same as then, is below. "
                 f"Ask something different — another statement or value — or emit `done`. Asking "
                 f"{REPEAT_LIMIT - run} more time(s) in a row for an answer you already have ends "
                 f"this run with no conclusion."
                 + (f" The answer's own note: {data['note']}" if data.get("note") else "")),
        **{k: v for k, v in data.items() if k != "note"}}})


def _tool_rows(out) -> tuple[int, str | None]:
    """(row count, error) — an errored query is NOT a query that found nothing.

    `len(out.get("rows") or [])` is 0 for both, so a query ClickHouse REFUSED was logged as
    `→ 0 row(s)` and recorded in the ledger as `hits=0`. Measured live: VERA asked `{processes}` for
    `src_ip`/`dst_ip`, which that table does not have, got code 47 four times, and every one read as
    "looked, found nothing" — to the operator, to the ledger, and to the evidence grade, which then
    counts the case as queried-but-empty instead of as a tool failure.
    """
    if not isinstance(out, dict):
        return 0, None
    if out.get("error"):
        return 0, str(out["error"])
    if "columns" in out:
        return row_profile.lake_matched(out.get("columns"), case_rows.returned(out), out.get("total_at_least"),
                                       ROW_SPAN), None
    return len(out.get("rows") or out.get("hits") or out.get("nodes")
               or out.get("data") or []), None


_SQL_TS = re.compile(r"'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?'")


def _widen_to_incident_window(sql: str, w0: str, w1: str) -> tuple[str, str]:
    """Re-bound a query whose own time window is narrower than the incident window.

    The prompt tells the model to copy the window it was given verbatim. It does not: on case #218
    it derived `12:16:58 → 12:17:03` — FIVE SECONDS — from two adjacent contributing-event
    timestamps, matched nothing, and that zero was then reported as an investigation. A window built
    around one event answers "was this event here", which is already known, instead of "what else
    happened around it", which is the question.

    Deliberately a RETRY, not a pre-emption: this is only ever called after the model's own query ran
    and returned zero rows, so a narrow query that finds something is never touched. Returns
    `("", "")` when there is nothing to widen — fewer than two literals, or a window already at least
    as wide as the incident's."""
    if not (w0 and w1):
        return "", ""
    found = [f"{d} {t}" for d, t in _SQL_TS.findall(sql or "")]
    if len(found) < 2:
        return "", ""
    lo, hi = min(found), max(found)
    if lo <= w0 and hi >= w1:
        return "", ""
    def _swap(m) -> str:
        got = f"{m.group(1)} {m.group(2)}"
        return f"'{w0}'" if got == lo else (f"'{w1}'" if got == hi else m.group(0))
    wider = _SQL_TS.sub(_swap, sql)
    if wider == sql:
        return "", ""
    return wider, f"`{lo}` → `{hi}` is inside the incident window `{w0}` → `{w1}`"


def _floor_query(state: VState) -> bool:
    """Retrieve the alert's own entities, deterministically, when the model has queried nothing.

    The `done` guard below refuses a conclusion drawn from the alert alone — but only while there
    are iterations left to nudge with. At the cap it was skipped, so a model that kept emitting
    `done` bought its report anyway, with `history` holding nothing but `think` steps. That is the
    whole of G2 `NEVER QUERIED` and most of G1: with no retrieval there is no evidence, so every
    indicator the report names is ungrounded by construction.

    Nudging alone cannot fix that — it asks the same model that just failed to write a query to
    write one. So the platform writes it. The rows land in `history` BEFORE the report is produced,
    which is the part that matters: the model reasons over them, rather than the grade being handed
    rows the conclusion never saw. Returns True when a query actually ran.

    The query is the alert's own entities by `entity_scope`'s one rule — the rule TORA's and Kira's
    neighbourhoods ask by — so the floor and a breadth task about one case name the same entities.
    No model involved: the entities are a fact the platform holds before the investigation starts."""
    alert = {**(state.get("alert") or {}), "tenant_id": state.get("tenant_id") or ""}
    w0, w1 = _incident_window(state.get("alert") or {})
    pred = entity_scope.sql_predicate(alert, w0, w1)
    if not pred:
        log.warning("[vera] evidence floor: the alert names no address, host, account or queried "
                    "name a neighbourhood may pivot on — nothing to retrieve deterministically")
        return False
    floor = f"SELECT * FROM {{events}} WHERE {pred} ORDER BY time DESC LIMIT 20"
    floor_args = {"sql": floor, "tenant_id": state["tenant_id"], "neighbourhood": pred,
                  "scope": store_rule.scope_for(floor, hot_covers, w0)}
    out = store_rule.settle(floor_args, query_clickhouse.invoke(floor_args), query_clickhouse.invoke, _tool_rows,
                            ledger.step)
    n, err = _tool_rows(out)
    log.info("[vera] evidence floor ran (model queried nothing): %d row(s)%s — %s",
             n, f" ERROR {err}" if err else "", floor)
    ledger.step("query", f"evidence-floor: {floor}", engine="ch", retrieval_source="evidence_floor",
                query=floor, hits=n, error=bool(err))
    _record(state, {"kind": "ch_sql", "query": floor, "data": out, "by": "platform", "note": FLOOR_NOTE})
    return not err


_NB_WINDOW = re.compile(r"\) AND time BETWEEN '[^']+' AND '[^']+'$")


def _window_count(stmt: str, d: dict) -> dict:
    """`row_profile.entity_count`, read only when the neighbourhood was bounded by the incident window.
    With no window the count spans every row the scope holds, and a zero beside it would read as a
    tested negative of a period nobody asked (RS-12), so it counts nothing and the zero stays UNKNOWN."""
    nb = d.get("neighbourhood") if isinstance(d, dict) else None
    if not (isinstance(nb, dict) and _NB_WINDOW.search(str(nb.get("entity_query") or ""))):
        return {}
    return row_profile.entity_count("ch", stmt, d)


def _is_floor(h) -> bool:
    """Is `h` the evidence floor's record (`_floor_query`)?"""
    return isinstance(h, dict) and h.get("by") == "platform" and h.get("note") == FLOOR_NOTE


def _triggering_brief(state) -> str:
    """The events on the case when it opened, grouped, for the prompt AHEAD of the alert: the ones its
    detections fired on (`entity_scope.own_events`'s `named`) and the other events of their entities in the
    window (the bridge's lookback), counted apart — the lookback is what else those entities did, not what
    fired.

    The prompt budget can leave the alert's events and `raw` out, so on a campaign VERA reported
    "no shadow copy deletions observed … insufficient event data" beside 136 copies of
    `vssadmin.exe delete shadows /all /quiet` (lab case #40)."""
    alert = state.get("alert") or {}
    members = [m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    fired = [e for e in entity_scope.own_events(alert)["named"] if isinstance(e, dict) and e is not alert
             and all(e is not m for m in members)]
    ids = {str(e.get("event_id")) for e in fired if e.get("event_id")}
    window = [e for x in [alert] + members for e in x.get("contributing_events") or [] if isinstance(e, dict)
              and not (e.get("event_id") and str(e["event_id"]) in ids)]
    rows = fired + window
    rows += [{k: v for k, v in m.items() if not isinstance(v, (list, dict))} for m in members]
    if not rows:
        return ""
    ran = Counter(str(r.get("cmd_line") or r.get("rule_description") or "").strip() for r in rows)
    ran.pop("", None)
    what = [f"- `{iris_enrich.inline(v)}` ×{n}" for v, n in ran.most_common(5)]
    if len(ran) > 5:
        what.append(f"- … {len(ran) - 5} more distinct")
    prof = row_profile.profile_md(row_profile.profile(rows))
    return (f"EVIDENCE ON THE CASE — the {len(fired)} event(s) its detections fired on and the {len(window)} "
            f"other event(s) of their entities in the window, collected when it opened; the second are what "
            f"else those entities did, not what fired. It is already on the case: say what it shows before "
            f"calling anything absent.\n"
            + (prof + "\n" if prof else "")
            + ("What they ran or described:\n" + "\n".join(what) + "\n" if what else "") + "\n")


def _alert_refs(state) -> list:
    """The alert, its members, its contributing events and its members' — what the case held before
    this run retrieved anything. Each is passed on its own, as TORA passes them, so the check's depth
    reaches their fields: the bridge stores whole member alerts, events and all."""
    alert = state.get("alert") or {}
    members = alert.get("campaign_member_alerts")
    events = [e for m in (members if isinstance(members, list) else []) if isinstance(m, dict)
              and isinstance(m.get("contributing_events"), list) for e in m["contributing_events"]]
    return [alert, members, alert.get("contributing_events"), events]


def _case_refs(state, stored: bool = False) -> list:
    """What this case holds, as TORA's check reads its references: the alert's refs, and what this
    run's retrievals OBSERVED — rows, aggregation buckets and their samples, the neighbourhood, a
    baseline's graph edges (`_observations`). A value a store reported for this case is the case's,
    whether it arrived as a row on the page or as a bucket past it. `stored`: only what a store
    recorded — of VERA's own lake projection, the columns that read a stored one (`_observations`).

    The observed values only, never a result's notices and never a statement: `degraded`
    and a refusal quote the statement that was run, so reading them would let one query
    make its own subject look held to the next. Each keeps the field it was observed in: the shared
    check holds a host by its short name, or an account without its domain, only where a field
    names a host or an account, so a row's `user_name: dan` holds `CORP\\dan` only with its field."""
    seen = [{f: v} for e in (state.get("evidence") or [])
            if isinstance(e, dict) and e.get("kind") in RETRIEVAL_KINDS
            for f, v in _observations(e, fields=True, stored=stored)]
    return _alert_refs(state) + [seen, _given_rows(state)]


def _leaves(v) -> list:
    if isinstance(v, dict):
        return [x for y in v.values() for x in _leaves(y)]
    if isinstance(v, (list, tuple)):
        return [x for y in v for x in _leaves(y)]
    return [] if v is None or v == "" or isinstance(v, bool) else [str(v)]


def _holds_text(state, text: str) -> bool:
    """Does `text` occur, whole, inside one value a store recorded for the case — runs of whitespace
    aside?

    What a decoder's input is judged by: a command copied off the alert or a stored row decodes to
    what the case carried, and one the model composed decodes to what the model wrote. Held only
    from what a store recorded (`_case_refs(stored=True)`): a lake answer is the model's own
    projection, and a projection can return the model's text as a column of every row, so of a lake
    row only a column that reads a stored one holds its text. Case counts: base64 and hex decode by
    it, so a re-cased copy is a different payload."""
    t = " ".join(str(text or "").split())
    return bool(t) and any(t in " ".join(leaf.split())
                           for leaf in _leaves(_case_refs(state, stored=True)))


def _as_statement(value: str) -> str:
    """One bare entity as the statement the shared reader reads. The column only chooses which
    spellings of the identity count — an account's without its domain, a host's short name; the
    reader keys an address by its own shape whatever the column."""
    v = str(value or "").strip()
    column = "user_name" if ("\\" in v or "@" in v) else "hostname"
    return f"{column} = {entity_table.sql_literal(v)}"


def _off_case_names(names, refs: list) -> set:
    """Which names of `foreign` lists the case still does not hold.

    TORA's list carries no identity kind, so a name is read in each column it can stand for — an
    account when it is spelled as one, else a host and an account — and is off-case when either
    reading finds the case never held it: a host reading alone keys `bob.smith` by `bob` and lets an
    account the case never held pass as a host it does. The cost: an FQDN whose short name a row
    shows stays refused as written; the short name is the case's to query.

    Every name is read in one call per column — the shared check keys a literal by the first column
    it meets in a call, and each call walks every reference, the rows observed included — so the
    references are walked twice whatever the number of names."""
    names = [x for x in dict.fromkeys(names) if isinstance(x, str) and x.strip()]
    hosts = [f"hostname = {entity_table.sql_literal(x)}" for x in names if "\\" not in x and "@" not in x]
    accounts = [f"user_name = {entity_table.sql_literal(x)}" for x in names]
    off: set = set()
    for statements in (hosts, accounts):
        if statements:
            off.update(case_literals.off_case_literals(statements, refs, "ch"))
    return {x for x in names if x.strip() in off}


def _pinned(action: str, subject: str) -> list:
    """The statements the off-case check reads for one dispatch. A ch_sql statement is read
    as written. An entity_context entity is bare — `web-01`, or a `host|process` pair — so each part
    is put as the statement it stands for."""
    s = str(subject or "")
    if action != "entity_context":
        return [s]
    return [_as_statement(p) for p in s.split("|") if p.strip()]


_ENGINE = "ch"
_AS_VALUE = ("'", "SELECT 1 WHERE raw = '%s '")
_DOTTED_QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_ANY_RUN, _ANY_ONE = ("*",), ("?",)


def _glob(pieces: list, text: str) -> bool:
    """Does the whole of `text` match `pieces`? Greedy, going back only to the last any-run, so its
    cost is bounded by the product of the two lengths — a pattern of many `*` against a long,
    repetitive name cannot stall the dispatch the way a backtracking regex does."""
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pieces) and (pieces[p] == _ANY_ONE or pieces[p] == text[t]):
            p, t = p + 1, t + 1
        elif p < len(pieces) and pieces[p] == _ANY_RUN:
            star, mark, p = p, t, p + 1
        elif star >= 0:
            mark += 1
            p, t = star + 1, mark
        else:
            return False
    while p < len(pieces) and pieces[p] == _ANY_RUN:
        p += 1
    return p == len(pieces)


_FIXED_TEXT = ("wildcard", "like", "regex", "search", "function")


def _shape(c):
    """A pattern the shared reader read, as `_fits` reads one: `(pieces, letters and digits it
    fixes)` — its fixed runs in order, lower-cased, with an any-run between two runs and at each end
    the pattern leaves open — or None when it fixes no text. Every gap is an any-run: a `?`, a class
    or a `.` fixes none of the subject's letters or digits, and that is all `_fits` asks of a gap."""
    if c.form != case_literals.PATTERN or c.how not in _FIXED_TEXT or not c.runs:
        return None
    pieces: list = [] if c.start else [_ANY_RUN]
    for i, run in enumerate(c.runs):
        pieces += ([_ANY_RUN] if i else []) + list(run.lower())
    return (pieces + ([] if c.end else [_ANY_RUN]),
            sum(ch.isalnum() for run in c.runs for ch in run))


def _escapes_read(statement: str) -> str:
    """`statement` with every escape in it read as the lake reads one inside a value, wherever it
    stands: `'evil\\x2d99'` after ORDER BY is `evil-99` to the lake, in a clause the shared reader
    does not read as choosing rows. The decoding is the reader's own (`Constraint.value`): the whole
    statement is put to it as ONE lake string, with the quote that would end the value blanked, and
    a space before the closing one so a last backslash escapes nothing. Raises when the reader does
    not give it back as one value: what cannot be decoded is not run."""
    quote, asked = _AS_VALUE
    read = case_literals.constraints(asked % statement.replace(quote, " "), _ENGINE)
    if len(read) != 1:
        raise case_literals.Unreadable("its escapes could not be read")
    return read[0].value


def _as_read(action: str, statement: str) -> tuple:
    """`(text, read)`: what a dispatched statement puts to its store. `read` is the shared reader's
    reading of it (`case_literals.constraints`, in the lake's grammar): each
    value it constrains a column by, decoded as the store decodes it, and each pattern's fixed text.
    `text` is the statement with its escapes decoded (`_escapes_read`) beside each of those values
    and runs, lower-cased, so a whole-token match finds `evil-99` in `evil\\-99` and in
    `'evil\\x2d99'` as the store does, in whichever clause it stands.

    The whole statement stays in the text because the reader reads only the clauses that choose
    rows, and a subject written in a select list still reaches the answer — a projection returns it
    as a column of every row. The cost: a comment naming the subject is refused with the statement.
    A bare entity is read as written. Raises when the reader will not read the statement
    (`case_literals.Unreadable`)."""
    s = str(statement or "")
    if action != "ch_sql":
        return s.lower(), []
    read = case_literals.constraints(s, _ENGINE)
    return "\n".join([_escapes_read(s),
                      *(v for c in read for v in (c.value, *c.runs))]).lower(), read


def _identity_spellings(literal: str) -> list:
    """The literal lower-cased, then the form the platform keys that identity on — a host's first DNS
    label, an account's name without `DOMAIN\\` or `@domain`, the IPv4 an IPv4-mapped address
    carries. An address has no shorter name."""
    v = " ".join(str(literal or "").split()).lower()
    if not v:
        return []
    out = [v]
    mapped = re.fullmatch(r"::ffff:(" + _DOTTED_QUAD.pattern + r")", v)
    if mapped:
        out.append(mapped.group(1))
    elif "\\" in v or "@" in v:
        out.append(v.rsplit("\\", 1)[-1].split("@", 1)[0])
    elif ":" not in v and not _DOTTED_QUAD.fullmatch(v):
        out.append(v.split(".", 1)[0])
    return [x for x in dict.fromkeys(out) if x.strip()]


_GENERIC_LABELS = frozenset({"root", "www", "login", "admin", "system", "guest", "test", "user",
                             "default"}) | case_literals.NOT_A_VALUE


def _token_in(value: str, text: str) -> bool:
    return re.search(r"(?<![\w-])" + re.escape(value) + r"(?![\w-])", text) is not None


def _fits(pattern: tuple, spelling: str) -> bool:
    """Does a wildcard pattern ask for `spelling`? When it matches it whole and leaves free none of
    its letters or digits: `evil?99` and `*evil*99*` ask for `evil-99`; `*`, `*e*` and `evil*` ask
    for anything, and name nothing by it. The count is checked first: it costs nothing."""
    pieces, fixed = pattern
    return fixed >= sum(c.isalnum() for c in spelling) and _glob(pieces, spelling)


def _known_off_case(state, refs: list) -> list:
    """The subjects this run already knows the case never held, and that nothing it holds now shows.

    Pinned by a statement TORA handed back or VERA refused, or named in a question's `foreign` list —
    TORA's finding over every statement the task carried, the planner's lake SQL included. Each is
    read by the shared check against the case as it stands: a subject a later row shows is the
    case's, and a `foreign` entry the reader does not read as a subject is not one. The references
    are walked three times, whatever the number of statements and names (`_off_case_names`)."""
    fqs = [fq for fq in state.get("failed_questions") or [] if isinstance(fq, dict)]
    said = [fq["statement"] for fq in fqs if fq.get("statement")]
    said += [s for e in (state.get("evidence") or [])
             if isinstance(e, dict) and (e.get("data") or {}).get("error_kind") == ENTITY_NOT_IN_CASE
             for s in _pinned(str(e.get("kind") or ""), e.get("query"))]
    named = case_literals.off_case_literals(said, refs, _ENGINE) if said else []
    names = [x for fq in fqs for x in fq.get("foreign") or [] if isinstance(x, str)]
    off = _off_case_names(names, refs) if names else set()
    return list(dict.fromkeys(named + [x for x in names if x in off]))


def _named_off_case(state, action: str, statement: str, read: tuple, refs: list) -> list:
    """The subjects known to be off-case (`_known_off_case`) that `statement` asks its store for,
    however written; `read` is `_as_read`'s reading of it.

    Looked for as a whole token in what the statement puts to its store — not by field: a rewording
    no grammar anticipates, a bare `'x'` or `raw ILIKE '%x%'`, asks the store for `x` too — and in
    each pattern whose fixed text spells it out (`_shape`), a regular expression's included. Any spelling of the same identity counts, except a shorter one the case
    itself holds, which names the case's own value just as well, and a generic label
    (`_GENERIC_LABELS`)."""
    text, constrained = read
    if not text.strip():
        return []
    patterns = [p for p in (_shape(c) for c in constrained) if p]
    named, case_text = [], None
    for x in _known_off_case(state, refs):
        written, *shorter = _identity_spellings(x) or [""]
        if shorter:
            if case_text is None:
                case_text = " ".join(_leaves(refs)).lower()
            shorter = [s for s in shorter if not _token_in(s, case_text)]
        spellings = [s for s in (written, *shorter) if s and s not in _GENERIC_LABELS]
        if (any(_token_in(s, text) for s in spellings)
                or any(_fits(p, s) for p in patterns for s in spellings)):
            named.append(x)
    return named


def _refuse_off_case(state: VState, action: str, statement: str) -> dict | None:
    """The record of a ch_sql/entity_context REFUSED because it pins an entity the case
    does not hold, or because the shared reader cannot read it — or None when it may run.

    Checked here, where the statement is dispatched, and not on the answer afterwards: a check on
    the answer is beaten by any rewording of the same statement, and a zero about a host the case
    never held reads downstream as a tested negative about the estate — as a baseline lookup's
    `NO_BASELINE` on such a host reads as novelty. Nothing is run — no store is asked, so there is
    no zero to misread. A statement the reader cannot read pins a subject no one can name, so it is
    refused as TORA hands one back: `unreadable`, to be written plainer."""
    try:
        read = _as_read(action, statement)
    except Exception as e:                                        # noqa: BLE001 — any fault: not read
        why = " ".join(str(e).split()) or type(e).__name__
        return _refused(action, statement, UNREADABLE, f"could not read it ({why})",
                        f"REFUSED, not run ({UNREADABLE}): write it plainer, with fewer brackets "
                        f"and aliases — the case check could not read it ({why}), and which host, "
                        f"address or account a query asks about is read before it runs.")
    refs = _case_refs(state)
    foreign = (case_literals.off_case_literals(_pinned(action, statement), refs, _ENGINE)
               or _named_off_case(state, action, statement, read, refs))
    if not foreign:
        return _refused(action, statement, *bare) if (bare := entity_table.bare_account(action, statement, state.get("alert"))) else None
    named = iris_enrich.inline(foreign[0], 30, "this step's ledger record") + (
        f" and {len(foreign) - 1} more" if len(foreign) > 1 else "")
    return _refused(action, statement, ENTITY_NOT_IN_CASE, f"pins {', '.join(foreign)}",
                    f"REFUSED, not run ({ENTITY_NOT_IN_CASE}): {named} appear(s) in neither the "
                    f"alert nor any row this run retrieved — do not query it again; query the "
                    f"entities the alert names or your rows show. A query about an entity the case "
                    f"never held is evidence of nothing.")


def _say_again(state: VState, sql: str, out, pending: bool) -> bool:
    """The rewrite refused again, or a refusal no iteration is left to answer, is recorded as
    refused by the caller."""
    kind = out.get("error_kind") if isinstance(out, dict) else None
    if kind not in REFUSED_BEFORE_RUN or pending or \
            state.get("iteration", 0) >= max(MAX_ITER, int(state.get("nudge_deadline") or 0)):
        return False
    state["say_again"] = True
    error, hint = str(out.get("error") or ""), str(out.get("hint") or "")
    log.info("[vera] act ch_sql SAY AGAIN (%s) — %s — %s", kind, " ".join(error.split()), sql)
    ledger.step("query", f"ch_sql SAY AGAIN ({kind}): {sql}", engine="ch", retrieval_source="say_again",
                query=str(sql), hits=0, error=True)
    _record(state, {"kind": "think", "data": {"note":
        f"SAY AGAIN — the lake refused your ch_sql before it ran, and it is not on the record: {error}"
        + (f" How to fix it: {hint}" if hint else "")
        + " Write the statement again with that fixed. Refused a second time, it is recorded as refused."}})
    return True


def _refused(action: str, statement: str, code: str, why: str, error: str, asked: str = "") -> dict:
    """The record of a statement refused where it was dispatched, under `code`: logged, on the
    ledger with that code, and never run. `asked` is the action the model wrote when it is not
    `action`, so the ledger still tells an `os_search` attempt from a bare `ch_sql`."""
    said = f"{action} (asked as {asked})" if asked and asked != action else action
    log.warning("[vera] act %s REFUSED (%s): %s — %s", said, code, why, statement)
    ledger.step("query", f"{said} REFUSED ({code}): {statement}",
                engine="ch", retrieval_source=action,
                query=statement, hits=0, error=True, why_code=code)
    return {"kind": action, "query": statement, "data": {"error_kind": code, "error": error}}


def _mark_refutation(state: VState, step: dict, acted: list) -> None:
    """Carry the model's `refutes` mark from its act JSON onto the retrieval that act RECORDED.

    A mark is only a claim until it sits on a step the act node itself ran and recorded — a tool
    result or a tool error. So it lands on the model's own retrieval from THIS act and nowhere else:
    a `refutes` on a `done`, on an action that ran nothing, or on the platform's floor or widened
    retry marks nothing, and the gate goes on reading "not run". `acted` is what this act recorded,
    or the record a repeat was answered from; a record marked as the leading hypothesis's test keeps
    that mark, the only one the gate reads."""
    said = step.get("refutes")
    if said is None or said is False or not str(said).strip():
        return
    ran = [e for e in acted
           if isinstance(e, dict) and e.get("kind") in QUERY_KINDS and e.get("by") != "platform"]
    if not ran:
        log.warning("[vera] the model marked a %r step as its refutation test and that step "
                    "retrieved nothing — the mark is not recorded", step.get("action"))
        return
    lead = str((state.get("hypothesis") or {}).get("id") or "")
    named = str(said).strip()
    named = lead if (said is True or named.lower() == lead.lower()) else named
    if ran[-1].get("refutes") == lead != named:
        log.warning("[vera] a repeat marked as the test of %s answers from the test of %s — kept",
                    named, lead)
        return
    ran[-1]["refutes"] = named
    log.info("[vera] refutation test of %s recorded: %s", ran[-1]["refutes"], ran[-1].get("kind"))


def _mark_answer(state: VState, step: dict, acted: list) -> None:
    """Carry the model's `answers` id onto the retrieval THIS act recorded — if the id is on the list.

    The list is closed: an id it does not hold is refused, not kept as written, and the model is told
    once which ids exist. A mark lands only on the model's own ch_sql from this act — never
    on the platform's floor or widened retry, and never on an act that ran no such query of the
    model's own. A zero or an error IS marked: whether the marked step answered is `_answer_fault`'s
    question, asked when the list is read, so a failed attempt shows as failed rather than unasked.
    `acted` is read as `_mark_refutation` reads it."""
    said = step.get("answers")
    if said is None or said is False or not str(said).strip():
        return
    ids = [fq["id"] for fq in state.get("failed_questions") or []]
    named = str(said).strip().upper() if isinstance(said, str) else ""
    if named not in ids:
        log.warning("[vera] a %r step was tagged \"answers\":%r, which is not on the list %s — "
                    "refused", step.get("action"), said, ids)
        if not state.get("answers_refused"):
            state["answers_refused"] = True
            _record(state, {"kind": "think", "data": {"note":
                f"REFUSED — \"answers\":{json.dumps(said, default=str)} names no question on your "
                f"list, so that step answers nothing. The ids are {', '.join(ids)}: use one exactly "
                f"as listed."}})
        return
    ran = [e for e in acted
           if isinstance(e, dict) and e.get("kind") in EVIDENCE_KINDS and e.get("by") != "platform"]
    if not ran:
        log.warning("[vera] a %r step was tagged as answering %s and ran no ch_sql of the "
                    "model's own — the mark is not recorded", step.get("action"), named)
        return
    if ran[-1].get("answers") not in (None, named):
        log.warning("[vera] a repeat tagged as answering %s answers from the step that answered %s — "
                    "kept", named, ran[-1]["answers"])
        return
    ran[-1]["answers"] = named
    log.info("[vera] %s answered by %s", named, ran[-1].get("kind"))


def _asked_again(query: str, handed: str) -> bool:
    """Does a step's statement ask what `handed` asked — as written, runs of whitespace aside?"""
    a, b = " ".join(str(query or "").split()), " ".join(str(handed or "").split())
    return bool(a and b) and a == b


def _reran_off_case(step: dict, fq: dict | None, state) -> bool:
    """Is `step` the statement TORA handed back as entity-not-in-case, asked again to a zero, when
    that statement itself names nothing the alert lacks?

    TORA refuses a question for the subject its statements pin together, the planner's lake SQL
    included, and VERA is sent only the head statement. When the subject was only in that SQL, the
    head names the case's own entities, passes the dispatch check, and asked again as written
    (`_asked_again`) returns the zero TORA already
    had and refused as an answer. When the head itself pins the subject, the dispatch check owns it:
    refused while nothing holds it, a real answer once a row does."""
    if not fq or fq.get("why_code") != ENTITY_NOT_IN_CASE:
        return False
    handed = str(fq.get("statement") or "")
    if not _asked_again(step.get("query"), handed):
        return False
    rows, err = _tool_rows(step.get("data"))
    return not rows and not err and not case_literals.off_case_literals([handed], _alert_refs(state or {}),
                                                                         _ENGINE)


def _answer_fault(step: dict, fq: dict | None = None, state=None) -> str | None:
    """Why a recorded retrieval still answers failed question `fq` with nothing, or None.

    Its error — a refusal to run included — or a clause the store could not apply: a field it does
    not have matched nothing and raised nothing, so its rows or its zero are not an answer to the
    question asked. The same line TORA draws between a
    result and a hand-back. Or TORA's own refused zero, re-run unchanged (`_reran_off_case`)."""
    data = step.get("data")
    err = _tool_rows(data)[1]
    if err:
        return err
    d = data if isinstance(data, dict) else {}
    if d.get("unknown_fields"):
        return f"no such field: {', '.join(map(str, d['unknown_fields']))}"
    if _reran_off_case(step, fq, state):
        return (f"the statement handed back as {ENTITY_NOT_IN_CASE}, run again unchanged — its zero "
                f"is the one TORA already refused as an answer, for a subject this statement does "
                f"not name")
    return None


def _answer_of(state, fq: dict) -> dict | None:
    """The ONE recorded step that answers failed question `fq`: the last without a fault, else the
    last — the same rule as `_judged_test`, so a corrected query supersedes a failed one."""
    steps = [e for e in (state.get("evidence") or [])
             if isinstance(e, dict) and e.get("answers") == fq["id"]
             and e.get("kind") in EVIDENCE_KINDS
             and e.get("by") != "platform" and isinstance(e.get("data"), dict)]
    if not steps:
        return None
    return next((e for e in reversed(steps) if not _answer_fault(e, fq, state)), steps[-1])


def _settle_failed_questions(out: dict, report: dict, not_taken: int = 0) -> dict:
    """The report's `failed_questions` block: each question on the list and what answered it.

    Written by CODE from the record, over any list the model put in its own JSON. `answered` is a
    well-formed query of VERA's own that ran — zero rows included, since a well-formed zero is a
    tested negative; `failed` is one that errored, named what the store cannot apply, or was refused
    before it ran; `not-attempted` is a question no step answered. Questions sent past the cap are
    counted here too, even when none was put to the model."""
    rep = dict(report or {})
    block = []
    fqs = out.get("failed_questions") or []
    names = [x for fq in fqs for x in fq.get("foreign") or []]
    off = _off_case_names(names, _case_refs(out)) if names else set()
    for fq in fqs:
        row = dict(fq, status=FQ_NOT_ATTEMPTED)
        if fq.get("foreign"):
            row.pop("foreign")
            still = [x for x in fq["foreign"] if x in off]
            if still:
                row["foreign"] = still
        step = _answer_of(out, fq)
        if step is not None:
            counted = (any(c["decides"] for c in hypotheses.refutation_columns(rep.get("refutation")))
                       and step is _judged_test(out) and step["refutes"] == fq.get("hypothesis"))
            fault = _answer_fault(step, fq, out)
            row.update(status=FQ_FAILED if fault else FQ_ANSWERED, kind=step.get("kind"),
                       query=str(step.get("query") or ""), rows=_tool_rows(step.get("data"))[0])
            row.update({"error": fault} if fault else {} if counted else
                       row_judgement.read(fq, step.get("data"), out.get("alert"), step.get("query")))
        block.append(row)
    rep["failed_questions"] = block
    if not_taken:
        rep["failed_questions_not_taken"] = not_taken
    answered = sum(1 for r in block if r["status"] == FQ_ANSWERED)
    ledger.step("finding", f"failed questions answered: {answered} of {len(block)}",
                answered=answered, asked=len(block), not_taken=not_taken)
    return rep


def _refutation_steps(state) -> list:
    """The recorded retrievals that tested the leading hypothesis's `refuted_if`.

    Read from `evidence` — append-only, written by the act node from what a tool returned — never from
    the model's JSON and never from `history`, which compaction rewrites."""
    lead = str((state.get("hypothesis") or {}).get("id") or "")
    return [e for e in (state.get("evidence") or [])
            if isinstance(e, dict) and lead and e.get("refutes") == lead
            and e.get("kind") in QUERY_KINDS and e.get("by") != "platform"
            and isinstance(e.get("data"), dict)]


def _judged_test(state) -> dict | None:
    """The ONE recorded test an outcome judges: the last whose rows reach past the events that raised the
    alert, else the last that answered, else the last. A model that corrects a failing query is judged
    on the correction, and one asked for a test beyond the alert (`_refutation_ask`) on that test. One
    owner, because the last-step prompt names this query to the model and the refutation block reports
    it, and the two must agree."""
    tests = _refutation_steps(state)
    if not tests:
        return None
    answered = [e for e in tests if not _tool_rows(e.get("data"))[1]]
    return next((e for e in reversed(answered)
                 if hypotheses.rows_beyond_the_alert(e.get("data"), state.get("alert"))),
                answered[-1] if answered else tests[-1])


def _own_rows(state) -> int:
    """Rows of this case the MODEL's own ch_sql retrieved — what a conclusion may rest on.

    The platform's evidence floor and widened retry are excluded: they are handed to the model, and a
    report written over them alone is the platform's backstop, not an investigation. So is an answer
    all of whose rows are other entities' (`case_rows`): it says nothing of this case. The `done`
    guard in `_node_act` counts the same thing inline."""
    return sum(_tool_rows(h.get("data"))[0]
               for h in (state.get("evidence") or state.get("history") or [])
               if isinstance(h, dict) and h.get("kind") in EVIDENCE_KINDS
               and h.get("by") != "platform" and not _tool_rows(h.get("data"))[1]
               and not case_rows.only_others(h.get("data")))


_WINDOW_SAID = "in ch_sql by '<window start>'/'<window end>' (code fills them)"


def _own_valid_zeros(state) -> list:
    """Clean, non-void, full-window ch_sql steps of the model's own that matched 0 rows.

    Excludes failed or refused steps (`_answer_fault`), degraded/void steps (`iris_enrich.void_words`),
    platform-run steps, and narrow SQL slivers smaller than the incident window (`_widen_to_incident_window`)."""
    w0, w1 = _incident_window((state or {}).get("alert") or {})
    out = []
    for h in ((state or {}).get("evidence") or (state or {}).get("history") or []):
        if not (isinstance(h, dict) and h.get("kind") in EVIDENCE_KINDS and h.get("by") != "platform"):
            continue
        d = h.get("data")
        if not isinstance(d, dict) or _tool_rows(d) != (0, None):
            continue
        if _answer_fault(h) or iris_enrich.void_words(d):
            continue
        if _widen_to_incident_window(str(h.get("query") or ""), w0, w1)[0]:
            continue
        out.append(h)
    return out


def _entity_counts(steps) -> list:
    """What the lake counted of this case's entities' log records in the incident window across these retrievals
    (`row_profile.entity_count`). A failed step counts nothing; the list holds no number nobody measured."""
    window = []
    for h in steps or []:
        if not (isinstance(h, dict) and h.get("kind") in EVIDENCE_KINDS and isinstance(h.get("data"), dict)):
            continue
        d, stmt = h["data"], str(h.get("query") or "")
        if _tool_rows(d)[1]:
            continue
        got = _window_count(stmt, d)
        if got:
            window.append(got["entity_rows"])
    return window


def _telemetry_reading(window: list) -> tuple[str, str]:
    """`(label, words)` for zero-row retrievals, by what the lake counted in the incident window (`_entity_counts`).
    One owner of the wording, for the report's gap and the task's retrieval block: nothing counted is UNKNOWN (BLIND),
    never "did not occur"; zero counted is missing telemetry; records counted in the window make the zero a tested
    negative there."""
    if not window:
        return ("Telemetry UNKNOWN (BLIND)",
                "no store counted this case's entities' log records (no neighbourhood was measured), so these zeros "
                "are neither a tested negative nor a sign that the queried activity did not occur")
    if not any(window):
        return ("Telemetry absent",
                "the queried store(s) hold 0 log records for this case's entities in the incident window")
    return ("Event absent in available logs",
            f"the lake holds {max(window)} log event(s) for this case's entities in the incident window — the "
            f"queried activity is a tested negative there")


def _zero_telemetry_gap(own_zeros: list, record_so_far: list) -> str:
    """What VERA's own valid full-window zero-row queries say, by what the stores counted of the case's entities'
    records over those queries alone (`_telemetry_reading`): a count another step took — the platform's evidence
    floor, a query on another pivot — is no count of the store these zeros ran on, and is said apart as the floor's
    own. No wording names a verdict: the rule decides it later, and these zeros alone exonerate nothing whatever it
    decides."""
    label, words = _telemetry_reading(_entity_counts(own_zeros))
    ran = f"VERA ran {len(own_zeros)} valid full-window quer(y/ies) of its own and matched 0 rows"
    fw = _entity_counts([h for h in record_so_far or [] if _is_floor(h)])
    floor = (f" Apart from these queries, the platform's evidence floor counted {max(fw)} log event(s) for this "
             f"case's entities in the incident window — the floor's own query, not a count behind these zeros."
             if any(fw) else "")
    tail = (" Absence of logs is not evidence of benign activity, so these zeros alone cannot exonerate the "
            "detection.")
    return f"{label}: {ran}; {words}" + ("" if words.endswith(".") else ".") + floor + tail


def _settle_zero_own_rows(state: VState, step: dict, ran: bool) -> bool:
    """Handle `done` when `_own_rows == 0` after the platform floor has run if needed.
    Returns True when the step was nudged back to `think`, False when `done` proceeds."""
    after_floor = state.get("evidence") or state.get("history") or []
    own_zeros = _own_valid_zeros(state)
    floor_rows = sum(_tool_rows(h.get("data"))[0] for h in after_floor
                     if _is_floor(h) and not _tool_rows(h.get("data"))[1])
    if not own_zeros or (ran and floor_rows > 0 and state.get("iteration", 0) < MAX_ITER):
        if state.get("iteration", 0) < MAX_ITER:
            log.info("[vera] premature 'done' with 0 rows of the model's own → nudge%s",
                     " (floor query ran)" if ran else "")
            _record(state, {"kind": "think", "data": {"note":
                ("The alert's own entities have now been queried FOR you and the rows are in "
                 "your history above — use them to aim your own query. " if ran else "") +
                "REJECTED — no query of YOUR OWN has retrieved a row of this case (the platform's rows, "
                "a query that matched nothing, rows of other entities and a baseline lookup are not "
                "your evidence). "
                f"Bound it by the whole INCIDENT WINDOW ({_WINDOW_SAID}) before "
                "narrowing anything, then run at least one ch_sql "
                "over the alert's entities (src_ip/hostname/user_name) FIRST."}})
            return True
        log.warning("[vera] 'done' at the iteration cap with 0 rows of the model's own — "
                    "no conclusion, so the verdict rule reads REVIEW")
        step.setdefault("report", {})
        step["report"]["no_conclusion"] = NO_OWN_RETRIEVAL
        step["report"]["evidence_gap"] = (
            "No query of the model's own retrieved a row of this case before it wrote this report (a "
            "query that failed, matched nothing or matched only other entities retrieves none). Any "
            "rows on the evidence note were retrieved by the platform's evidence floor, not by the "
            "model, so this report was not drawn from rows it retrieved — treat it as unverified.")
        return False
    step.setdefault("report", {})
    gap_zero = _zero_telemetry_gap(own_zeros, after_floor)
    was_gap = str(step["report"].get("evidence_gap") or "").strip()
    step["report"]["evidence_gap"] = f"{gap_zero} {was_gap}".strip() if was_gap else gap_zero
    log.info("[vera] 'done' with %d clean full-window zero-row quer(y/ies) — concluding, the verdict the "
             "rule's (%s)", len(own_zeros), gap_zero.split(":", 1)[0])
    return False


def _model_outcome(report: dict) -> str | None:
    """The model's judgement of its refutation test, when it gave one the contract can carry."""
    said = (report or {}).get("refutation_outcome")
    if said is None and isinstance((report or {}).get("refutation"), dict):
        said = report["refutation"].get("outcome")
    said = str(said or "").strip().lower()
    return said if said in (_SURVIVED, _REFUTED) else None


def _refutation_ask(state: VState, report: dict) -> str:
    """What the refutation gate still needs, worded for the nudge; "" when it needs nothing.

    Four different gaps. No recorded test is the one the gate exists for. A test whose query FAILED
    returned no rows to judge, so it is asked to be repaired, not judged. A test that reached no row past
    the events that raised the alert decides nothing (`hypotheses.verdict`), so it is asked for once
    more, aimed beyond them. A test that ran with no judgement is the model's to close, and it is asked
    in the same breath because the one nudge is the only ask there is."""
    hid = str((state.get("hypothesis") or {}).get("id") or "")
    test = _judged_test(state)
    if test is None:
        return (f"NOT CONCLUDED — no step you ran tested the leading hypothesis {hid} against its "
                f"\"FALSE if\" condition. Run one ch_sql or entity_context whose rows could "
                f"show {hid} false, with \"refutes\":\"{hid}\" in that step's JSON, then emit `done` "
                f"with \"refutation_outcome\":\"{_SURVIVED}\" or \"{_REFUTED}\". Without it this "
                f"investigation ends as REVIEW with no conclusion, whatever the report says.")
    err = _tool_rows(test.get("data"))[1]
    if err:
        return (f"NOT CONCLUDED — your test of {hid} FAILED: {iris_enrich.inline(err)}. "
                f"A query that failed tested nothing. Run it again, corrected, with "
                f"\"refutes\":\"{hid}\" in that step's JSON, then emit `done` with "
                f"\"refutation_outcome\":\"{_SURVIVED}\" or \"{_REFUTED}\".")
    if _tool_rows(test.get("data"))[0] == 0 and test not in _own_valid_zeros(state):
        return (f"NOT DECIDED — your test of {hid} matched 0 rows over less than the whole incident window, so "
                f"its zero says nothing of the window. Run it again bounded by the whole window "
                f"({_WINDOW_SAID}), with \"refutes\":\"{hid}\" in that step's JSON, "
                f"then emit `done` with \"refutation_outcome\":\"{_SURVIVED}\" or \"{_REFUTED}\". Without it "
                f"this test decides nothing and the case stands as REVIEW.")
    if _tool_rows(test.get("data"))[0] == 0:
        return refutation_untested.whole_window_zero_ask(hid, _SURVIVED, _REFUTED)
    if case_rows.none_of_the_case(test.get("data")):
        return refutation_untested.others_ask(hid, _tool_rows(test["data"])[0], _SURVIVED, _REFUTED)
    if not hypotheses.rows_beyond_the_alert(test.get("data"), state.get("alert")):
        return (f"NOT DECIDED — your test of {hid} ({_tool_rows(test.get('data'))[0]} row(s)) reached no "
                f"row past the events that raised the alert: an alert read back is not evidence for or "
                f"against itself. Run one ch_sql whose rows could show {hid} false and reach "
                f"beyond those events — other events of the same entities, or before the first of them — "
                f"with \"refutes\":\"{hid}\" in that step's JSON, then emit `done` with "
                f"\"refutation_outcome\":\"{_SURVIVED}\" or \"{_REFUTED}\". Without it this test "
                f"decides nothing and the case stands as REVIEW.")
    if _model_outcome(report) is None:
        return (f"Your report does not judge the refutation test you ran on {hid}: emit `done` with "
                f"\"refutation_outcome\":\"{_SURVIVED}\" if its rows did not show {hid} false, or "
                f"\"{_REFUTED}\" if they did.")
    return ""


_BARE_VALUE = re.compile(r"[\d\s.,:+\-/TZ]*|true|false|null|none", re.I)
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def _cited(text, data, state) -> list:
    """The values of a test's rows that `text` quotes, up to five — beyond the entity the test was
    keyed on, which any reason names, so naming it cites nothing the test found."""
    said = str(text or "").lower()
    if not said or not isinstance(data, dict):
        return []
    alert = state.get("alert") if isinstance(state.get("alert"), dict) else {}
    keyed = {str(v).strip().lower() for v in [state.get("scope_pivot")] + [
        alert.get(k) for k in ("hostname", "user_name", "src_ip", "dst_ip")] if v}
    rows = data.get("rows") or data.get("hits") or data.get("nodes") or data.get("data") or []
    got: list = []
    for v in dict.fromkeys(_leaves(rows)[:2000]):
        s = v.strip()
        if (len(s) < 5 or s.lower() in keyed or s.lower() not in said
                or (_BARE_VALUE.fullmatch(s) and not _IPV4.fullmatch(s))):
            continue
        got.append(s)
        if len(got) == 5:
            break
    return got


def _settle_refutation(out: dict, report: dict) -> dict:
    """The report's `refutation` block, and no conclusion without the test.

    ONE owner, applied where every exit of the graph passes — the model's `done`, the iteration cap, the wall clock, a
    router failure — so no path reaches the case without it. `query` and `rows` are FACTS from the recorded step;
    `outcome` is the model's judgement of them, and `not-run` is the code's, which overrides any judgement the model
    offered for a test that never ran. A test that ran and found no row past the alert is a recorded `not-run` fact, no
    stop. Any other `not-run` puts the report in the no-conclusion state (REVIEW, a `no_conclusion` reason `_concluded`
    reads), so its phases stay open for a human and the model's verdict is named in the banner, not asserted."""
    lead = out.get("hypothesis") or {}
    rep = dict(report or {})
    claimed_raw = rep.pop("refutation_outcome", None)
    claimed = _model_outcome({"refutation_outcome": claimed_raw, "refutation": rep.get("refutation")})
    test = _judged_test(out)
    hid = lead.get("id")
    block = {"hypothesis": hid, "claim": lead.get("claim"), "benign": bool(lead.get("benign")),
             "query": "", "rows": 0, "outcome": _NOT_RUN}
    if test:
        n, err = _tool_rows(test.get("data"))
        nobody = case_rows.none_of_the_case(test.get("data"))
        apart = n if nobody else case_rows.others(test.get("data"))
        n -= apart
        block.update(query=str(test.get("query") or ""), kind=test.get("kind"), rows=n)
        if test["data"].get("error_kind"):
            block["error_kind"] = test["data"]["error_kind"]
        if err:
            block["error"] = err
            block["why"] = (f"the test query failed: {iris_enrich.inline(err)} — a query "
                            f"that failed tested nothing"
                            + (f"; the report's own `{claimed}` judges no rows" if claimed else ""))
        else:
            block["outcome"] = claimed or _NOT_RUN
            block["cited"] = _cited(rep.get("rationale"), test.get("data"), out)
            place = hypotheses.place_rows(test.get("data"), out.get("alert"))
            if block["cited"]:
                block["cited_place"] = row_judgement.cited_place(test["data"], out.get("alert"), block["cited"], _leaves)
            beyond = place["beyond"]
            if beyond is not None and not nobody:
                block.update(independent=beyond, independent_before=place["before"], independent_after=place["after"])
            if apart:
                block["context"] = apart
            if nobody:
                block.update(outcome=_NOT_RUN, why=refutation_untested.none_of_the_case(apart, claimed))
            elif not claimed or n == 0 or beyond == 0:
                block.update(outcome=_NOT_RUN, why=refutation_untested.why_not_judged(n, claimed, _SURVIVED, _REFUTED))
    else:
        ran = [e for e in (out.get("evidence") or [])
               if isinstance(e, dict) and e.get("kind") in QUERY_KINDS
               and isinstance(e.get("data"), dict)]
        block["ran"] = [{"kind": e.get("kind"), "rows": _tool_rows(e["data"])[0],
                         "query": iris_enrich.inline(e.get("query")),
                         **({"by": "platform"} if e.get("by") == "platform" else {}),
                         **({"error": _tool_rows(e["data"])[1]} if _tool_rows(e["data"])[1] else {}),
                         **({"error_kind": e["data"]["error_kind"]}
                            if e["data"].get("error_kind") else {})} for e in ran]
        own = sum(1 for e in ran if e.get("by") != "platform")
        block["why"] = (f"no query VERA ran was marked \"refutes\":\"{hid}\" — "
                        + (f"{own} of its own ran (listed under Refutation test), so which of them, "
                           f"if any, tested {hid}'s refuted_if is not established" if own else
                           f"it ran no query of its own, so {hid} was never put at risk")
                        + (f"; the report's own `{claimed_raw}` is not evidence of one"
                           if str(claimed_raw or "").strip() else ""))
    rep["refutation"] = block
    ledger.step("finding", f"refutation test of {block['hypothesis']}: {block['outcome']}",
                hypothesis=block["hypothesis"], refutation=block["outcome"], rows=block["rows"],
                query=str(block["query"]))
    if block["outcome"] != _NOT_RUN:
        return rep
    if test and not block.get("error") and (block["rows"] == 0 or block.get("independent") == 0):
        gap = (f"The refutation test of {block['hypothesis']} ran and decides nothing: {block['why']}"
               f"{'; ' + str(test['data']['degraded']) if test['data'].get('degraded') else ''}.")
        rep["evidence_gap"] = f"{rep['evidence_gap']} {gap}" if rep.get("evidence_gap") else gap
        return rep
    was = rep.get("proposed_verdict")
    rep.setdefault("no_conclusion", REFUTATION_NOT_RUN)
    gap = (f"No conclusion: {block['why']}. The model proposed `{was or 'no verdict'}`; it settles nothing "
           f"until the leading hypothesis is tested against what would show it false.")
    rep["evidence_gap"] = f"{rep['evidence_gap']} {gap}" if rep.get("evidence_gap") else gap
    log.warning("[vera] refutation test of %s NOT run — the model's %s stands as REVIEW, no conclusion (%s)",
                block["hypothesis"], was, block["why"])
    return rep


def _vera_scope(out: dict) -> dict:
    """Compute/augment V0 tamper and V3 dual-use guard scope before VERA writes any IRIS verdict."""
    from _common import sop_dag
    from agents import evidence_matrix
    sc = dict(out.get("matrix_scope") or {}) if isinstance(out.get("matrix_scope"), dict) else {}
    alert = out.get("alert") if isinstance(out.get("alert"), dict) else {}
    ev = out.get("evidence") or out.get("history") or []
    if not sc.get("tamper_veto"):
        tamper = evidence_matrix._detect_tamper_veto(alert, []) or any(
            isinstance(h, dict) and evidence_matrix._TAMPER_RE.search(json.dumps(h, default=str)) for h in ev
        )
        if tamper:
            sc["tamper_veto"] = True
    if sop_dag.is_dual_use_lifecycle_trigger(alert) and not out.get("matrix_scope"):
        sc.setdefault("retained_causal_triggers", [{
            "entity": str(alert.get("hostname") or ""),
            "reasons": sop_dag.dual_use_lifecycle_reasons(alert),
        }])
        sc["never_benign_dismissal"] = True
    return sc


def _decide(out: dict, report: dict) -> dict:
    """The verdict this run's evidence decides (`hypotheses.verdict`), on the report, the model's own word
    kept beside it: over the leading hypothesis, its alternative and the readings the evidence opened
    (`hypotheses.opened`), filled by VERA's refutation test and the breadth tasks it was sent, and held
    to the chain of attack the case's records show (`attack_chains.chain_of_reason`). Kira decides again
    over the whole board (`kira_agent._verdict_by_rule`)."""
    lead, alt = out.get("hypothesis") or {}, out.get("alternative") or {}
    cols = row_judgement.board_cells(out.get("breadth_findings"), report)
    cols += [c for c in out.get("check_cells") or [] if isinstance(c, dict) and c.get("decides")]
    cols += hypotheses.refutation_columns(report.get("refutation"))
    chain = attack_chains.chain_of_reason(out.get("alert"), report)
    got = hypotheses.verdict([h for h in (lead, alt) if h] + hypotheses.opened(chain), cols, chain,
                             stopped=str(report.get("no_conclusion") or ""), scope=_vera_scope(out))
    rep = hypotheses.apply(report, got)
    log.info("[vera] verdict %s by rule %s — the model proposed %s: %s", got["verdict"], got["clause"],
             rep.get(hypotheses.MODEL_VERDICT) or "no verdict", got["reason"])
    ledger.step("finding", f"verdict rule: {got['verdict']} ({got['clause']})", verdict=got["verdict"],
                clause=got["clause"], model_verdict=rep.get(hypotheses.MODEL_VERDICT) or "")
    return rep


def _compile_template_step(step: dict, state: VState) -> tuple[dict, dict | None]:
    """Compile `template_id` + `entity` via Layer 6 templates, or return a clean `_refused` step."""
    from agents import sql_templates

    tid = str(step.get("template_id") or "").strip()
    ent = str(step.get("entity") or "").strip()
    w0, w1 = _incident_window(state.get("alert") or {})
    try:
        req = sql_templates.TemplateQueryRequest(
            tenant_id=str(state.get("tenant_id") or ""), template_id=tid, entity=ent,
            start_time=w0 or "", end_time=w1 or "", limit=int(step.get("limit") or 100), alert=state.get("alert") or {},
        )
        return dict(step, sql=sql_templates.render_template(req)), None
    except Exception as exc:  # noqa: BLE001 — return clean refusal, never crash
        return step, _refused("ch_sql", tid or ent, "invalid_template_args", str(exc),
                               f"REFUSED, not run (invalid_template_args): {exc}")


def _compile_intent_step(step: dict, state: VState) -> tuple[dict, str, dict | None]:
    """Compile a structured `query_intent` step or return a clean `_refused` payload."""
    from agents import query_intent

    table = entity_table.build(state.get("alert") or {})
    compiled, act, err = query_intent.compile_vera_step(step, table, case_refs=_case_refs(state))
    if err:
        return compiled, act, _refused(
            act, err["subject"], err["code"], err["why"],
            f"REFUSED, not run ({err['code']}): {err['why']}",
        )
    return compiled, act, None


def _node_act(state: VState) -> VState:
    if state.get("final"):
        return state
    step = state.pop("step", None) or {}
    pending, state["say_again"] = bool(state.get("say_again")), False
    before = len(state.get("evidence") or [])
    if not step:
        log.error("[vera] act reached with NO step — the think node produced nothing, or the state "
                  "schema is not carrying it. VERA cannot query in this state; treating as done.")
        _record(state, {"kind": "think", "data": {"error": "no step reached the act node"}})
        return state
    action, asked = _act_of(step), str(step.get("action") or "").strip().lower()
    if action != asked:
        log.warning("[vera] non-canonical action %r → inferred %r (keys=%s)",
                    step.get("action"), action, sorted(step))
    unfilled, tpl_refused = "", None
    if action == "ch_sql" and (step.get("template_id") or str(step.get("action") or "").strip().lower() == "template_query"):
        step, tpl_refused = _compile_template_step(step, state)
    elif isinstance(step.get("intent"), dict) or str(step.get("action") or "").strip().lower() == "query_intent":
        step, action, tpl_refused = _compile_intent_step(step, state)
    if action in ("ch_sql", "os_search") and not tpl_refused and not str(step.get("sql") or "").strip():
        asked = f"{asked or '?'} compiled for {action}" if action != "ch_sql" else asked or "?"
        action, said = "ch_sql", str(step.get("query") or "")
        tpl_refused = _refused(action, said, NOT_SQL, "no SQL statement in `sql`",
                               f"REFUSED, not run ({NOT_SQL}): the step was `{asked}`; write it as "
                               f"ClickHouse SQL in `sql` with \"action\":\"ch_sql\" — `os_search` and "
                               f"Lucene queries are gone, and a statement outside `sql` is not run.",
                               asked=asked)
    if action == "ch_sql" and not tpl_refused:
        sql, unfilled = case_literals.with_window(str(step.get("sql") or ""),
                                                  *_incident_window(state.get("alert") or {}))
        step = dict(step, sql=sql)
    key = _call_key(action, step)
    served = (state.get("asked") or {}).get(key) if key else None
    state["repeats_in_a_row"] = int(state.get("repeats_in_a_row") or 0) + 1 if served else 0
    if served:
        _repeat(state, action, served, step)
        return state
    subject = {"ch_sql": step.get("sql", ""),
               "entity_context": step.get("entity") or ""}.get(action, step.get("query", "*"))
    refused = tpl_refused or (_refuse_off_case(state, action, str(subject))
               if action in EVIDENCE_KINDS or action == "entity_context" else None)
    if unfilled and not refused:
        refused = _refused(action, str(subject), UNREADABLE, unfilled,
                           f"REFUSED, not run ({UNREADABLE}): {unfilled}.")
    if action == "ch_sql" and not refused:
        sql = step.get("sql", "")
        nbs = entity_scope.sql_predicate({**(state.get("alert") or {}), "tenant_id": state["tenant_id"]},
                                         *_incident_window(state["alert"]))
        model_args = {"sql": sql, "tenant_id": state["tenant_id"], "neighbourhood": nbs, "explain": True,
                      "scope": store_rule.scope_for(sql, hot_covers)}
        out = store_rule.settle(model_args, query_clickhouse.invoke(model_args), query_clickhouse.invoke, _tool_rows,
                                ledger.step)
        if _say_again(state, sql, out, pending):
            return state
        n, err = _tool_rows(out)
        if err:
            log.warning("[vera] act ch_sql FAILED — %s — %s", err, sql)
        else:
            log.info("[vera] act ch_sql → %d row(s) — %s", n, sql)
        ledger.step("query", f"ch_sql: {sql}", engine="ch", retrieval_source="ch_sql", query=str(sql), hits=n,
                    error=bool(err))
        if not err and n == 0 and not state.get("window_widened"):
            w0, w1 = _incident_window(state.get("alert") or {})
            wider, why = _widen_to_incident_window(str(sql), w0, w1)
            if wider:
                state["window_widened"] = True
                wide_args = {"sql": wider, "tenant_id": state["tenant_id"], "neighbourhood": nbs,
                             "scope": store_rule.scope_for(wider, hot_covers)}
                out2 = store_rule.settle(wide_args, query_clickhouse.invoke(wide_args), query_clickhouse.invoke,
                                         _tool_rows, ledger.step)
                n2, err2 = _tool_rows(out2)
                log.info("[vera] ch_sql returned 0 over a narrow window (%s) — re-ran widened: %d row(s)%s", why, n2, f" ERROR {err2}" if err2 else "")
                ledger.step("query", f"ch_sql (widened): {wider}", engine="ch", retrieval_source="incident_window_retry",
                            query=wider, hits=n2, error=bool(err2))
                _record(state, {"kind": "ch_sql", "query": wider, "data": out2, "by": "platform", "note": f"widened — {why}"})
        _record(state, {"kind": "ch_sql", "query": sql, "data": out})
    elif action == "entity_context" and not refused:
        ent = str(step.get("entity") or "")
        out = entity_context.invoke(
            {"entity": ent, "tenant_id": state["tenant_id"], "kind": step.get("kind", "")})
        n, err = _tool_rows(out)
        if err:
            log.warning("[vera] act entity_context FAILED — %s — %s", err, ent)
        else:
            log.info("[vera] act entity_context → %s, %d node(s) %d edge(s) — %s",
                     out.get("verdict"), len(out.get("nodes") or []), len(out.get("edges") or []), ent)
        ledger.step("query", f"entity_context: {ent}", engine="ch", retrieval_source="entity_context",
                    query=ent, hits=len(out.get("nodes") or []), error=bool(err))
        _record(state, {"kind": "entity_context", "query": ent, "data": out})
    elif action == "check_url":
        out = phishing_tool.check_phishing_url(step.get("url", ""))
        log.info("[vera] act check_url — %s", step.get("url", ""))
        ledger.step("tool", f"check_url: {step.get('url', '')}", tool="check_url",
                    url=str(step.get("url", "")))
        _record(state, {"kind": "check_url", "query": step.get("url", ""), "data": out})
    elif action == "deobfuscate":
        cmd = str(step.get("cmd") or step.get("command") or "")
        out = payload_intel.analyse_command(cmd, state["tenant_id"])
        log.info("[vera] act deobfuscate — layers=%s undecodable=%s ti=%d spread=%d",
                 (out or {}).get("layers"), (out or {}).get("undecodable"),
                 len((out or {}).get("ti") or []), len((out or {}).get("spread") or []))
        ledger.step("tool", f"deobfuscate: {cmd}", tool="deobfuscate",
                    layers=",".join((out or {}).get("layers") or []),
                    undecodable=bool((out or {}).get("undecodable")))
        held = _holds_text(state, cmd)
        _record(state, {"kind": "deobfuscate", "query": cmd, "data": out, "input_held": held})
        if not held:
            log.info("[vera] deobfuscate input is in neither the alert nor a retrieved row — its "
                     "decode is not filed as the case's command: %s", cmd)
        elif state.get("iris_case_id") and out:
            try:
                iris_enrich.add_note(int(state["iris_case_id"]), "Decoded command",
                                     payload_intel.to_markdown(out))
            except Exception as e:                       # noqa: BLE001 — a note must never fail a run
                log.info("[vera] decoded-command note failed (non-fatal): %r", e)
    elif action == "done":
        _record_so_far = state.get("evidence") or state.get("history") or []
        retrieved = sum(_tool_rows(h.get("data"))[0] for h in _record_so_far
                        if isinstance(h, dict) and h.get("kind") in EVIDENCE_KINDS
                        and h.get("by") != "platform" and not _tool_rows(h.get("data"))[1]
                        and not case_rows.only_others(h.get("data")))
        if retrieved == 0:
            floored = any(_is_floor(h) for h in _record_so_far)
            ran = False if floored else _floor_query(state)
            if _settle_zero_own_rows(state, step, ran):
                return state
        rep = step.get("report") or {}
        if step.get("refutation_outcome") and not rep.get("refutation_outcome"):
            rep = {**rep, "refutation_outcome": step["refutation_outcome"]}

        def _blank(k: str) -> bool:
            v = rep.get(k)
            return not (list(v) if isinstance(v, (list, tuple)) else str(v or "").strip())

        thin = [k for k in ("summary", "rationale",
                            "root_cause", "impact", "recommendations") if _blank(k)]
        _corpus = _retrieved_corpus(state)
        fabricated = _ungrounded_in_prose(rep, _corpus)
        refute_ask = _refutation_ask(state, rep) if state.get("hypothesis") else ""
        _deadline = float(state.get("deadline_at") or 0.0)
        _left = (_deadline - time.monotonic()) if _deadline else 0.0
        _hop = ((float(state.get("wall_budget_s") or 0.0) - _left)
                / max(1, int(state.get("iteration", 0)) + int(state.get("repeats") or 0))) \
            if _deadline else 0.0
        _test = _judged_test(state) if refute_ask else None
        _need = 2 if refute_ask and (_test is None or _tool_rows(_test.get("data"))[1]
                                     or not hypotheses.rows_beyond_the_alert(
                                         _test.get("data"), state.get("alert"))) else 1
        if _need == 2 and _deadline and _hop < _left <= 2 * _hop and (thin or fabricated) \
                and not state.get("nudged_report"):
            rep = dict(rep)
            rep["cut_short"] = (f"The wall-clock budget left one iteration ({_left:.0f}s, "
                                f"{_hop:.0f}s each), and the refutation test needed two, so it was "
                                f"not asked for.")
            refute_ask, _need = "", 1
        if (thin or fabricated or refute_ask) and not state.get("nudged_report") and _deadline \
                and _left <= _hop * _need:
            state["nudged_report"] = True
            log.warning("[vera] NOT nudging for %s — %.0fs left is under this run's own %.0fs per "
                        "iteration, so the ask would be cut before it could be answered",
                        ",".join(thin + (["refutation test"] if refute_ask else [])) or "-",
                        _left, _hop)
            rep = dict(rep)
            rep["cut_short"] = (
                f"The wall-clock budget ended before "
                f"{', '.join(thin + (['the refutation test'] if refute_ask else []))} could be "
                f"established. "
                f"The deep dive was not asked to complete them: {_left:.0f}s remained and an "
                f"iteration on this run cost {_hop:.0f}s.")
        elif (thin or fabricated or refute_ask) and not state.get("nudged_report"):
            state["nudged_report"] = True
            state["nudge_deadline"] = int(state.get("iteration", 0)) + _need
            state["draft_report"] = {k: v for k, v in rep.items()
                                     if not (refute_ask and k in ("refutation_outcome", "refutation"))}
            log.info("[vera] one nudge: missing %s · ungrounded in prose %s%s",
                     ",".join(thin) or "-", ",".join(fabricated) or "-",
                     " · refutation test not run or not judged" if refute_ask else "")
            _complete = (
                "REPORT INCOMPLETE — emit `done` again with the SAME findings plus these fields, "
                f"grounded in the rows you already retrieved: {', '.join(thin)}. `summary` = what "
                "happened, in an analyst's words; `rationale` = which retrieved rows led you to "
                "that verdict; `root_cause` = how the activity started and progressed; `impact` = "
                "which hosts/accounts/data are affected; `recommendations` = prioritised actions. "
                "If the evidence genuinely does not support one, say so IN that field — do not "
                "leave it empty." + (
                    "\n\nAND: these values appear in your report but in NO row you retrieved and "
                    "not in the alert — " + "; ".join(fabricated) + ". Remove each one, or describe "
                    "what it stands for without naming a value. A value no row holds is written "
                    "on the case as unverified wherever you leave it: an address nobody retrieved "
                    "reads to the analyst exactly like one that was." if fabricated else ""))
            _record(state, {"kind": "think", "data": {"note":
                (refute_ask + (f"\n\n{_complete}" if (thin or fabricated) else "")) if refute_ask
                else _complete}})
            return state
        log.info("[vera] act done — verdict=%s on %d retrieved row(s)%s",
                 rep.get("proposed_verdict"), retrieved,
                 f" (report still missing {','.join(thin)})" if thin else "")
        draft = state.get("draft_report") or {}
        if draft:
            merged = dict(draft)
            merged.update({k: v for k, v in (rep or {}).items()
                           if (list(v) if isinstance(v, (list, tuple)) else str(v or "").strip())})
            rep = merged
        state["final"] = rep or {"summary": "no report", "proposed_verdict": "REVIEW", "no_conclusion": "empty-report"}
    elif refused:
        _record(state, refused)
    else:
        log.warning("[vera] UNRECOGNISED action %r — no-op; step=%s",
                    action, json.dumps(step, default=str))
    acted = (state.get("evidence") or [])[before:]
    if state.get("hypothesis"):
        _mark_refutation(state, step, acted)
    if state.get("failed_questions"):
        _mark_answer(state, step, acted)
    if key:
        _remember(state, key, action, before)
    if not state.get("final") and \
            state.get("iteration", 0) >= max(MAX_ITER, int(state.get("nudge_deadline") or 0)):
        state["final"] = state.get("draft_report") or _no_report()
        log.warning("[vera] iteration cap reached with no report from the model — returning an "
                    "explicit no-report verdict (iteration=%s)", state.get("iteration"))
    return state


_node_act_step = _node_act


def _node_act(state: VState) -> VState:
    state = _node_act_step(state)
    deadline = float(state.get("deadline_at") or 0.0)
    if not deadline or state.get("final") or time.monotonic() < deadline:
        return state
    draft = dict(state.get("draft_report") or {})
    draft.setdefault("summary", "")
    draft["cut_short"] = (
        f"This deep dive was STOPPED at its wall-clock budget after "
        f"{state.get('iteration', 0)} iteration(s). What is reported was established before the "
        f"cut; what is absent was not investigated, and must not be read as a negative finding.")
    log.warning("[vera] wall-clock budget reached after %s iteration(s) — returning the report as "
                "it stood. Running past the caller leaves a case whose two task boards disagree.",
                state.get("iteration", 0))
    state["final"] = draft
    return state


def _route(state: VState) -> str:
    if state.get("final"):
        return END
    _cap = max(MAX_ITER, int(state.get("nudge_deadline") or 0))
    if state.get("iteration", 0) >= _cap:
        return END
    return "think"


def _build_graph():
    g = StateGraph(VState)
    g.add_node("think", _node_think)
    g.add_node("act",   _node_act)
    g.set_entry_point("think")
    g.add_edge("think", "act")
    g.add_conditional_edges("act", _route, {"think": "think", END: END})
    return g.compile()


GRAPH = _build_graph()
app = FastAPI(title="VERA")


def _iris_post_note(case_id: int, title: str, content: str) -> dict | None:
    if not case_id:
        return None
    return {"ok": iris_enrich.add_note(case_id, title, content)}


def _observations(rec: dict, fields: bool = False, stored: bool = False, own: bool = False) -> list:
    """What ONE recorded retrieval observed, read per tool — the one reading the IOC grounding, the
    prose check and the off-case check all use. `fields=True` gives `(field, value)` pairs.

    A key name cannot say it: a row may carry a real `url`. The TOOL can. `check_url` scores the URL
    the model passed and retrieves nothing, so all it returns is that URL and features of it. A
    `deobfuscate` decodes the text the model passed, so its plaintext and indicators are the case's
    only when that text was (`input_held`, judged at dispatch); otherwise only the spread rows count,
    which the lake returned. The query tools' rows, buckets and baseline edges are what a store
    recorded — `entity_context` names its entity only in notices, and a lookup on an entity the case
    never held is refused before it runs.

    A lake answer is the model's own projection: read through its columns (`_lake_columns`), and
    its `profile` not at all — computed from the same rows and keyed by the same column names, it
    would bring back the constant the column reading drops. `stored`: only what a store recorded —
    of that projection, the cells of a column that reads one stored column and nothing else, so a
    command found only in the lake holds its text and a constant the statement wrote does not.
    `own`: without the rows of other entities (`case_rows`): they were seen, and they say nothing of
    what happened on this case."""
    kind, data = rec.get("kind"), rec.get("data")
    if kind == "check_url":
        return []
    if kind == "deobfuscate" and not rec.get("input_held"):
        spread = data.get("spread") if isinstance(data, dict) else None
        data = [s.get("rows") for s in spread or [] if isinstance(s, dict)]
    columns = None
    if kind == "ch_sql" and isinstance(data, dict):
        data = {k: v for k, v in data.items() if k != "profile" and not (own and k == case_rows.OTHERS)}
        columns = _lake_columns(data.get("columns"), str(rec.get("query") or ""), stored)
    pairs = recorded.observed_fields(data, columns=columns)
    return pairs if fields else [v for _f, v in pairs]


def _observed(value: str, corpus: str) -> bool:
    """Does `value` occur in the corpus AS A VALUE, not as a fragment of a longer one?

    `in` matched `10.0.0.1` inside `10.0.0.10` and `evil.com` inside `notevil.com`, so a wrong
    indicator one character short of a real one was corroborated by the real one.
    """
    v = value.strip().lower()
    if not v:
        return False
    return re.search(r"(?<![\w.\-:])" + re.escape(v) + r"(?![\w.\-])", corpus) is not None


_PROSE_SKIP = {"iocs", "uncorroborated_iocs"}


def _prose_values(report: dict) -> str:
    """Every STRING the report states, without its field names — the surface G1 scans.

    Keys are excluded deliberately: `root_cause` and `cmd_line` are dotted-ish tokens a naive
    extractor reads as indicators, and a field name is not an assertion.
    """
    out: list = []

    def walk(v):
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            for k, sub in v.items():
                if k not in _PROSE_SKIP:
                    walk(sub)
        elif isinstance(v, (list, tuple)):
            for sub in v:
                walk(sub)

    for key, val in (report or {}).items():
        if key not in _PROSE_SKIP:
            walk(val)
    return "\n".join(out)


def _ungrounded_in_prose(report: dict, corpus: str) -> list:
    """Indicators the report's PROSE asserts that appear in nothing this run retrieved, as
    `"<kind>: <value>"` — what the one nudge names to the model.

    `_ground_iocs` covers `report["iocs"]` — the IOC tab, ONE surface out of five. The summary, the
    rationale, the root cause, the impact and the timeline are where a report actually names its
    indicators, and nothing compared them against what was retrieved. Traced by hand on the
    2026-09-14 run: of the addresses G1 reported ungrounded on case #73, three appear nowhere in the
    simulator's corpus at all — invented in prose, on a page where they read exactly like the ones
    read off a log.

    The reading is `iris_enrich.unheld_values`, the one `_withhold_prose` and Kira's synthesis use:
    addresses, networks and hashes, a version string not taken for an address. Not
    `deobfuscate.extract_iocs`, which answers "is this worth a TI lookup" and so drops the private
    addresses an invented one is usually spelled as. The model is asked once; what it keeps is
    withheld at the exit (`_withhold_prose`)."""
    if not isinstance(report, dict) or not report:
        return []
    return [f"{k}: {v}" for k, v in iris_enrich.unheld_values(_prose_values(report), corpus)][:12]


_PROSE_TEXT = ("summary", "rationale", "root_cause", "impact", "evidence_gap", "narrative",
               "conclusion")
_PROSE_LISTS = ("recommendations", "lessons", "references", "timeline", "timeline_context")


def _withhold_prose(report: dict, corpus: str) -> dict:
    """The report with every address, network and hash its prose names that this run never saw —
    in no row a retrieval returned, no row the breadth triage handed over and not in the alert —
    defanged where it stands (`iris_enrich.withhold_unheld`) and listed as `withheld_values` with the
    field it was in, which the note prints under `Asserted but NOT corroborated`.

    The nudge asks the model once to drop such a value; this is what happens to the ones it kept, and
    to every report that never reached the nudge — the iteration cap and the wall clock hand back a
    draft nobody asked. Left as written, a value no row holds read on the case exactly like one a row
    holds: the harm the groundedness grade measures."""
    rep = dict(report or {})
    held: list = []

    def fix(text, field: str):
        if not isinstance(text, str):
            return text
        new, bad = iris_enrich.withhold_unheld(text, corpus)
        for kind, value in bad:
            if {"kind": kind, "value": value, "field": field} not in held:
                held.append({"kind": kind, "value": value, "field": field})
        return new

    for key in _PROSE_TEXT:
        if isinstance(rep.get(key), str):
            rep[key] = fix(rep[key], key)
    for key in _PROSE_LISTS:
        got = rep.get(key)
        if isinstance(got, str):
            rep[key] = fix(got, key)
        elif isinstance(got, list):
            rep[key] = [{k: fix(v, key) for k, v in x.items()} if isinstance(x, dict) else fix(x, key)
                        for x in got]
    if isinstance(rep.get("iocs"), list):
        rep["iocs"] = [{k: (v if k in ("type", "value") else fix(v, "iocs")) for k, v in i.items()}
                       if isinstance(i, dict) else i for i in rep["iocs"]]
    if held:
        rep["withheld_values"] = list(rep.get("withheld_values") or []) + held
        log.warning("[vera] %d value(s) the report names are in no row retrieved and not in the "
                    "alert — written unverified, listed under 'Asserted but NOT corroborated': %s",
                    len(held), "; ".join(f"{w['kind']} {w['value']} ({w['field']})" for w in held))
    return rep


def _given_rows(state) -> list:
    """What the breadth triage handed over that a source recorded — each answer's readback
    (`_breadth_findings_sent`). TORA retrieved it for this case and it is on it."""
    return [{"readback": b.get("readback") or ""}
            for b in state.get("breadth_findings") or [] if isinstance(b, dict)]


def _seen_values(alert: dict, history: list, given=(), own: bool = False) -> list:
    """Every value this run actually SAW: the alert's, each retrieval's rows, and the rows the
    breadth triage handed over (`_given_rows`). `own`: of the rows, this case's alone."""
    seen = recorded.observed_values(alert or {})
    for h in history or []:
        if isinstance(h, dict) and h.get("kind") in RETRIEVAL_KINDS:
            seen += _observations(h, own=own)
    return seen + recorded.observed_values(list(given or ()))


def _retrieved_corpus(state) -> str:
    """Everything this run actually SAW — the same corpus `_ground_iocs` grounds the IOC tab on."""
    return "\n".join(_seen_values(state.get("alert") or {},
                                  state.get("evidence") or state.get("history") or [],
                                  _given_rows(state))).lower()


def _ground_iocs(report: dict, history: list, alert: dict, given=()) -> dict:
    """Split the report's IOC list by whether the value appears anywhere VERA actually SAW it.

    `enrich_case` writes `report["iocs"]` onto the case IOC tab, where an entry is a DFIR artifact —
    a thing the investigation found. An indicator the model named but never retrieved reads there
    exactly like one pulled from a log, which is the harm G1 measures; 75 of them were live across
    the graded window, five and six at a time on single cases.

    Corroborated = the value occurs in the triggering alert, in a row of this case some query returned
    (another machine's row is context, `case_rows`), or in a row the breadth triage handed over (`given`). That is a deliberately generous test: it asks
    whether VERA had any grounds at all, not whether the model's interpretation is right. Anything
    failing it did not come from this case's data.

    They are NOT deleted — a suppressed hallucination is one nobody can review. They move to
    `uncorroborated_iocs`, which the report renders under its own heading and `enrich_case` never
    sees, so the IOC tab stays a record of what was found."""
    corpus = "\n".join(_seen_values(alert, history, given, own=True)).lower()
    ok, bad = [], []
    for i in (report.get("iocs") or []):
        if not isinstance(i, dict):
            continue
        val = str(i.get("value") or "").strip()
        if val and _observed(val, corpus):
            ok.append({**i, "type": iris_enrich.ioc_type_of(val, alert)})
        else:
            bad.append(i)
    report["iocs"] = ok
    if bad:
        report["uncorroborated_iocs"] = bad
        log.warning("[vera] %d IOC(s) asserted but present in no row of this case and not in the alert "
                    "— kept in the report, withheld from the IOC tab: %s",
                    len(bad), [str(i.get("value")) for i in bad])
    return report


def _ground_techniques(report: dict, history: list, alert: dict, given=(), table=()) -> dict:
    """Split the report's ATT&CK techniques by whether this case evidences them — what `_ground_iocs`
    does for indicators, over the same values.

    `mitre.techniques` is the model's, and it reached the VERA note, the Final Report's ATT&CK and
    references sections, the Summary and the campaign form unchanged, held back only by a prompt
    sentence. The measured claims were guesses — T1106 for `-enc`, T1070.004 for `vssadmin delete
    shadows`, T1105 for a SQL injection — while the command line that names the real one sat in the
    alert. A claim stays when a detection on the case declares it or a recorded value shows it
    (`attack_chains.ground_techniques`); the rest moves to `unverified_techniques`, rendered under its
    own heading, never deleted. What the values show is kept as `observed_techniques`, with the line.

    `mitre` is normalised first: nothing else shapes the model's report, and a bare list or string
    here would fail `{**m}`, and with it the whole investigation, at its exit.

    A technique shown only by a row that names no entity of the case says so where it is cited (`table`)."""
    m = report.get("mitre")
    if isinstance(m, str):
        m = [m] if m.strip() else []
    m = m if isinstance(m, dict) else ({"techniques": list(m)} if isinstance(m, list) else {})
    values = _seen_values(alert, history, given, own=True)
    got = attack_chains.ground_techniques(m.get("techniques") or [], alert, values)
    report["mitre"] = {**m, "techniques": got["grounded"]}
    case = case_rows.held(table)
    named = [case_rows.shown(h, case, _reads(h)) if h.get("kind") == "ch_sql" else h
             for h in history if isinstance(h, dict)]
    if any(a is not b for a, b in zip(named, history)):
        shown = {o["technique"] for o in attack_chains.ground_techniques(
            [], alert, _seen_values(alert, named, given, own=True))["observed"]}
        for o in got["observed"]:
            o["what"] += "" if o["technique"] in shown else case_rows.UNKNOWN_LINE
    if got["observed"]:
        report["observed_techniques"] = got["observed"]
    if got["unverified"]:
        report["unverified_techniques"] = got["unverified"]
        log.warning("[vera] %d ATT&CK technique(s) the model named are declared by no detection on "
                    "this case and match no retrieved row — shown as NOT corroborated: %s",
                    len(got["unverified"]), [str(t) for t in got["unverified"]])
    log.info("[vera] ATT&CK observed=%s from %d value(s) scanned",
             [o["technique"] for o in got["observed"]], len(values))
    return report


def _settle_context(out: dict, report: dict) -> dict:
    """What the report says of the rows of other entities: how many were read as context, and its timeline
    without the entries that open with one of them, which are kept apart (`timeline_context`). A machine or an
    account this case does not hold was printed as its earliest observed activity."""
    rep = {k: v for k, v in (report or {}).items() if k not in ("timeline_context", "context_rows")}
    steps = [e for e in out.get("evidence") or [] if isinstance(e, dict) and e.get("kind") == "ch_sql"]
    context: list = []
    if isinstance(rep.get("timeline"), list):
        rep["timeline"], context = case_rows.own_timeline(
            rep["timeline"], case_rows.held(out.get("entity_table")), steps, _reads)
        rep.update({"timeline_context": context} if context else {})
    said = case_rows.said(steps) + (f" {len(context)} timeline entr(y/ies) that open with one of them are listed in "
                                    f"VERA's note, not in the case's timeline." if context else "")
    return {**rep, "context_rows": said.strip()} if said else rep


_ROUTER_DOWN = "router-unavailable"


def _no_report() -> dict:
    """The report of a run that hit the iteration cap without the model concluding. Marked, not just
    worded: its summary is non-empty, and read as prose it closed every phase on the case."""
    return {"summary": f"NO REPORT — VERA reached its {MAX_ITER}-iteration limit without the model "
                       f"concluding. The queries it ran are on the evidence note; nothing below "
                       f"was established.",
            "rationale": "the run ended on the iteration cap, not on a conclusion",
            "no_conclusion": iris_enrich.ITERATION_CAP}


def _concluded(report: dict) -> bool:
    """Did this deep dive reach a conclusion that a `[Investigate …]` phase can be closed on?

    ONE owner, because the answer is claimed on two surfaces — the text written onto each task and
    the case note — and they must not be able to disagree. It asks what the analyst-facing note
    actually carries: `_render_md` prints `_n/a_` for a blank summary or rationale and `_none_` for
    absent IOCs, so a report with none of these fields renders as a page of placeholders under a
    heading that says an investigation happened.
    """
    if report.get("no_conclusion") or report.get("rationale") == _ROUTER_DOWN:
        return False
    return any(str(report.get(k) or "").strip()
               for k in ("summary", "rationale", "root_cause", "impact", "recommendations"))


def _ran_rows(r: dict) -> str:
    """What one query on the refutation record returned, as the note states it: its rows, or why
    there are none — a refusal or an error returned nothing, and a 0 beside it reads as a query that
    ran and matched nothing. The fields `iris_enrich._ran_error` reads on the same entry."""
    if r.get("error_kind") == ENTITY_NOT_IN_CASE:
        return f"REFUSED, not run ({ENTITY_NOT_IN_CASE})"
    if r.get("error") or r.get("error_kind"):
        why = " ".join(str(r.get("error") or r.get("error_kind")).split())
        return f"error: {why}"
    return f"{int(r.get('rows') or 0)} row(s)"


def _refutation_md(ref: dict) -> str:
    """The `Refutation test` section — the four lines `measure-agent-quality` reads, code-written.

    The query is FENCED, not inline. A refutation query names the value that would show the
    hypothesis false, and the survived case is exactly the one where that value is in no row — so
    inline it would read to the groundedness scan as an indicator asserted with no evidence. A fence
    is how this platform quotes material rather than asserting it; the scan drops fenced blocks.
    A multi-line statement keeps its lines, and a fence inside the query is broken so it cannot
    close this one early and pull the Rows and Outcome lines into the quote."""
    q = str(ref.get("query") or "")
    claim = iris_enrich.inline(ref.get("claim"))
    lines = [hypotheses.REFUTATION_SECTION, "", f"**Hypothesis:** {ref.get('hypothesis')} — {claim}  "]
    ran = ref.get("ran") or []
    failed = sum(1 for r in ran if r.get("error") or r.get("error_kind"))
    tagged = bool(q or ref.get("kind"))
    if tagged:
        lines += [f"**Query:** `{ref.get('kind') or 'query'}` as VERA ran it:", "```text",
                  q.replace("```", "'''"), "```"]
        lines.append("**Rows:** none — " + ("the query was refused and not run"
                                            if ref.get("error_kind") == ENTITY_NOT_IN_CASE
                                            else "the query failed") + "  "
                     if ref.get("error") or ref.get("error_kind")
                     else f"**Rows:** {int(ref.get('rows') or 0)}"
                          + (f" of this case, beside {ref['context']} of other entities or of none, read as context"
                             if ref.get("context") else "") + "  ")
        if isinstance(ref.get("independent"), int) and not ref.get("error"):
            lines.append(f"**Rows that are not the events that raised the alert:** {ref['independent']} "
                         f"of {int(ref.get('rows') or 0)}  ")
    else:
        lines.append("**Query:** _no query was tagged as the test_" + (
            f" — the {len(ran)} {'attempted' if failed else 'that ran'} are listed below  "
            if ran else "; no query ran  "))
    if ref.get("error"):
        lines.append(f"**Query error:** {iris_enrich.inline(ref['error'])}  ")
    lines.append(f"{hypotheses.OUTCOME_MARK} {ref.get('outcome')}")
    if ran and not tagged:
        head = (f"**Queries attempted ({len(ran)}), none tagged as the test — {failed} refused or "
                f"failed and returned nothing:**" if failed else
                f"**Queries that ran ({len(ran)}), none tagged as the test:**")
        lines += ["", head, "```text"]
        lines += [f"[{r.get('kind')}{' · platform' if r.get('by') == 'platform' else ''} · "
                  f"{_ran_rows(r)}] "
                  + " ".join(str(r.get("query") or "").split()).replace("```", "'''") for r in ran]
        lines.append("```")
    if ref.get("why"):
        lines += ["", f"**Why:** {iris_enrich.inline(ref['why'])}"]
    return "\n" + "\n".join(lines) + "\n"


def _failed_questions_md(block: list, not_taken: int = 0) -> str:
    """The `Questions the triage could not answer` section — code-written from the settled block.

    Everything that names a value is FENCED, for the refutation section's reason: the question, the
    statement TORA handed back and VERA's query name what was ASKED about, and the groundedness scan
    must not read those as indicators the report asserts."""
    lines = ["", "## Questions the triage could not answer", ""]
    for r in block:
        how = (f"`{r.get('kind')}`, {int(r.get('rows') or 0)} row(s)" if r.get("status") == FQ_ANSWERED
               else f"`{r.get('kind')}` did not run as written (refused or failed — why below)"
               if r.get("status") == FQ_FAILED
               else "no step of VERA's answered it")
        body = [f"question: {r.get('question')}",
                f"handed back as {r.get('why_code') or 'no reason code'}: {r.get('statement') or '(none)'}"]
        if r.get("foreign"):
            body.append(f"not in this case: {', '.join(map(str, r['foreign']))}")
        if r.get("query"):
            body.append(f"VERA ran: {r['query']}")
        if r.get("error"):
            body.append(f"why: {iris_enrich.inline(r['error'])}")
        lines += [f"**{r.get('id')}** — {r.get('status')} — {how}  ", "```text",
                  "\n".join(body).replace("```", "'''"), "```"]
    if not_taken:
        lines.append(f"_{not_taken} question(s) were sent beyond the {MAX_FAILED_QUESTIONS} put to "
                     f"the model; they were not attempted._")
    return "\n".join(lines) + "\n"


def _render_md(report: dict, tenant_id: str) -> str:
    ref = report.get("refutation")
    ref_md = _refutation_md(ref) if isinstance(ref, dict) and ref else ""
    fqs = report.get("failed_questions")
    fqs_not_taken = int(report.get("failed_questions_not_taken") or 0)
    fq_md = (_failed_questions_md(fqs, fqs_not_taken)
             if isinstance(fqs, list) and (fqs or fqs_not_taken) else "")
    iocs = "\n".join(
        f"- `{i.get('type','ioc')}`: `{i.get('value','')}`"
        for i in (report.get("iocs") or []) if isinstance(i, dict)
    ) or "_none_"
    unc = [i for i in report.get("uncorroborated_iocs") or [] if isinstance(i, dict)]
    held: dict = {}
    for w in report.get("withheld_values") or []:
        if isinstance(w, dict):
            held.setdefault((w.get("kind"), w.get("value")), []).append(str(w.get("field")))
    unc_md = ("\n## Asserted but NOT corroborated\n\n"
              "_The model named these; they appear in **no row of this case that a query returned** and are not in "
              "the triggering alert. Withheld from the case IOC tab, and written unverified where the "
              "report names them. Treat as leads to check, never as findings._\n\n" +
              "\n".join([f"- `{i.get('type','ioc')}`: `{i.get('value','')}`" for i in unc]
                        + [f"- `{k}`: `{v}` — named in {', '.join(dict.fromkeys(f))}"
                           for (k, v), f in held.items()]) + "\n") if unc or held else ""
    gap = report.get("evidence_gap")
    gap_md = f"\n> ⚠️ **{gap}**\n" if gap else ""
    mitre = report.get("mitre") or {}
    obs_md = "".join(
        f"- Observed in the alert or a row VERA retrieved: `{o.get('technique')}` — {o.get('what')}: "
        f"`{iris_enrich.inline(o.get('line')).replace('`', chr(39))}`\n"
        for o in (report.get("observed_techniques") or []) if isinstance(o, dict))
    unt = report.get("unverified_techniques") or []
    unt_md = ("## ATT&CK suggested but NOT corroborated\n\n"
              "_The model named these; no detection on this case declares them and no row it "
              "retrieved matches a pattern for them. They are not claimed — leads to check, never "
              "findings._\n\n" +
              "\n".join(f"- `{str(t).replace('`', chr(39))}`" for t in unt) + "\n\n") if unt else ""
    recommendations = report.get("recommendations") or []
    rec_md = ("\n".join(f"- {item}" for item in recommendations)
              if isinstance(recommendations, list) else str(recommendations)) or "_n/a_"
    return (
        f"# VERA Investigation\n\n"
        f"**Tenant:** `{tenant_id}`  \n"
        f"**Verdict:** {hypotheses.verdict_said(report)}\n"
        f"{gap_md}\n"
        f"## Summary\n{report.get('summary','_n/a_')}\n\n"
        f"## Timeline\n" +
        "\n".join(f"- {t}" for t in (report.get('timeline') or [])) + "\n"
        + "".join(f"- _Opens with another entity, read as context:_ {t}\n" for t in report.get("timeline_context") or []) + "\n"
        f"## IOCs\n{iocs}\n"
        f"{unc_md}\n"
        f"## MITRE ATT&CK\n"
        f"- Tactics: {', '.join(mitre.get('tactics') or []) or '_none_'}\n"
        f"- Techniques: {', '.join(mitre.get('techniques') or []) or '_none_'}\n"
        f"{obs_md}\n"
        f"{unt_md}"
        f"## Rationale\n{report.get('rationale') or '_n/a_'}\n"
        f"{ref_md}{fq_md}\n"
        f"{hypotheses.matrix_md(report)}"
        f"## Root cause\n{report.get('root_cause') or '_n/a_'}\n\n"
        f"## Impact\n{report.get('impact') or '_n/a_'}\n\n"
        f"## Recommendations\n{rec_md}\n"
        + "\n## Report provenance\n" + iris_enrich._build_footer_md()
    )


@app.get("/health")
async def health():
    from agents import content
    breakers = breaker_status()
    healthy = breakers["local"] != "open" or breakers["fallback"] != "open"
    return {
        "status":   "ok" if healthy else "degraded",
        "role":     "VERA",
        "breakers": breakers,
        "content":  content.status(),
    }


FEEDBACK_URL = os.getenv("FEEDBACK_URL", "http://feedback-collector.aletheia.svc.cluster.local:8080")


def _retrieval_block(history: list, alert: dict) -> str:
    """What the verdict RESTS ON, rendered onto the trigger task.

    The task carried the verdict and the iteration count, which says an investigation ran but not
    whether it found anything. Case #88 closed with `FP` on four queries that all returned nothing —
    on the task that read as a completed deep dive, and the one fact that would have exposed it
    (every retrieval empty) was only visible by opening a separate note and counting.
    """
    rows = [h for h in history if isinstance(h, dict) and h.get("kind") in QUERY_KINDS]
    if not rows:
        return ("\n\n---\n**Retrieval: NONE.** No query was run, so this verdict restates the alert "
                "rather than testing it. Re-open this task.")
    def n_rows(h) -> int:
        n, err = _tool_rows(h.get("data"))
        return -1 if err else n
    counts = [n_rows(h) for h in rows]
    got = sum(1 for c in counts if c > 0)
    failed = sum(1 for c in counts if c < 0)
    floor_got = sum(1 for h, c in zip(rows, counts) if c > 0 and h.get("by") == "platform")
    w0, w1 = _incident_window(alert)
    out = ["", "---", f"**Retrieval:** {len(rows)} quer(y/ies) · **{got} returned rows**"
                      + (f" ({floor_got} by the platform's evidence floor)" if floor_got else "")
                      + f" · {sum(1 for c in counts if c == 0)} empty"
                      + (f" · {failed} FAILED" if failed else "")]
    if w0:
        out.append(f"- Window searched: `{w0}` → `{w1}` UTC (anchored on the earliest detection)")
    filed = {h[k]["name"] for h in history if isinstance(h, dict) for k in ("evidence_file", "context_file")
             if isinstance(h.get(k), dict)}
    if filed:
        out.append(f"- Every row they returned is on the **Evidences** tab, in {len(filed)} evidence "
                   f"file(s)")
    floors = sum(1 for h in rows if h.get("by") == "platform")
    for h, c in list(zip(rows, counts))[:8]:
        mark = "✗ FAILED" if c < 0 else (f"{c} row(s)" if c else "0 rows")
        who = " · **run by the platform, not the model**" if h.get("by") == "platform" else ""
        out.append(f"- `{h.get('kind')}` — {mark} — `{iris_enrich.inline(h.get('query'))}`{who}")
    if len(rows) > 8:
        out.append(f"- _…{len(rows) - 8} further quer(y/ies) not listed here; all of them are in the "
                   f"evidence notes for this case._")
    if floors and floors == len(rows):
        out.append("")
        out.append("⚠ **Every query above was run by the platform's evidence floor, not by VERA.** "
                   "The model concluded without querying anything itself; the rows were retrieved "
                   "for it afterwards. Judge the report as reasoning over handed-over data, not as "
                   "an investigation the agent conducted.")
    if got == 0:
        out.append("")
        label, words = _telemetry_reading(_entity_counts([h for h, c in zip(rows, counts) if c == 0]))
        out.append(f"{'ℹ' if label.startswith('Event absent') else '⚠'} **{label}.** Every query above that answered "
                   f"matched 0 rows; {words}" + ("" if words.endswith(".") else ".") + " Absence of logs is not "
                   "evidence of benign activity. An empty result from a malformed query is indistinguishable from a "
                   "quiet host: the queries and the window are printed above.")
    out.append("")
    out.append("**Not satisfied?** The queries are copy-paste ready. To have the deep dive run again, add a "
               f"task titled `{task_kind.redo_hint('vera')}` with this task's id, or reopen this task once the "
               "case is complete: a new task carries this brief, and this answer stays. A comment is not read.")
    return "\n".join(out)


def _step_rows(step: dict) -> list:
    """The rows one retrieval returned, as dicts, once each: the page with every group's sample rows, the lake's rows by their columns, a baseline's nodes and edges,
    and where a decoded indicator appears elsewhere. `[]` for a step that failed, and for
    `check_url`, which scores a URL and retrieves nothing."""
    d = step.get("data") if isinstance(step, dict) else None
    if not isinstance(d, dict) or d.get("error"):
        return []
    rows = [*(d.get("hits") or []),
            *row_profile.rows_as_dicts(d.get("rows") or [], d.get("columns")),
            *(d.get("nodes") or []), *(d.get("edges") or []),
            *(r for s in d.get("spread") or [] if isinstance(s, dict) for r in s.get("rows") or [])]
    for block in (d.get("neighbourhood"),):
        for groups in (block.values() if isinstance(block, dict) else ()):
            rows += [r for g in (groups if isinstance(groups, list) else ()) if isinstance(g, dict)
                     for r in g.get("samples") or []]
    out, held = [], set()
    for r in rows:
        key = json.dumps(r, sort_keys=True, default=str) if isinstance(r, dict) and r else ""
        if key and key not in held:
            held.add(key)
            out.append(r)
    return out


def _context_rows(step: dict) -> list:
    """The rows of other entities one retrieval returned (`case_rows`), as dicts."""
    block = (step.get("data") or {}).get(case_rows.OTHERS) if isinstance(step.get("data"), dict) else None
    return row_profile.rows_as_dicts(block["rows"], block.get("columns")) if block else []


def _store_rows(case_id, steps: list) -> None:
    """The evidence note quotes each
    retrieval's first rows while the IOC grounding read every one, so an indicator grounded on a
    later row had no source on the case. Rows of other entities go to a file of their own
    (`context_file`): a report reads the evidence file back as what it rests on. Never raises: a file
    must not fail the deep dive."""
    lost = 0
    for h, key, rows in [(h, *kept) for h in steps for kept in (
            ("evidence_file", _step_rows(h)), ("context_file", _context_rows(h)))]:
        if not rows:
            continue
        q, d = str(h.get("query") or ""), h.get("data") or {}
        context = key == "context_file"
        total = d.get("total") if d.get("total") is not None else d.get("total_at_least")
        page = len(d.get("hits") or case_rows.returned(d))
        try:
            ef = iris_enrich.store_evidence_file(
                case_id, f"vera {'context ' if context else ''}{h.get('kind')} {q}", rows,
                description=(f"VERA retrieval — {h.get('kind')}"
                             + (", run by the platform" if h.get("by") == "platform" else "")
                             + f". Query: {q}\n"
                             + (f"The rows it returned that name none of this case's entities: context, not "
                                f"evidence of this case: {len(rows)}" if context else
                                f"Every row it returned to VERA, with each group's sample rows: {len(rows)}")
                             + (f" — the store matched {'at least ' if d.get('truncated') else ''}"
                                f"{total}, so NOT the whole result"
                                if isinstance(total, int) and total > page > 0 else "") + ".\n"))
        except Exception as e:                                    # noqa: BLE001
            ef = {"error": repr(e)}
        if isinstance(ef, dict) and ef.get("name"):
            h[key] = ef
        else:
            lost += len(rows)
    if lost:
        log.warning("[vera] case=%s: %d retrieved row(s) NOT stored as evidence files — the "
                    "evidence note quotes each retrieval's first rows only", case_id, lost)


def _submit_proposed_detection(final: dict, tenant_id: str, case_id) -> None:
    """VERA found a detection gap → queue a proposed rule for HUMAN approval (inert until approved).
    Best-effort: a proposal that never reaches the collector must not fail the investigation."""
    pd = final.get("proposed_detection")
    if not isinstance(pd, dict) or not pd.get("title"):
        return
    pd = {**pd, "proposed_by": "vera", "provenance": {"case_id": case_id}}
    body = json.dumps({"proposal": pd, "tenant_id": tenant_id}).encode()
    sig = detection_proposal.signature(body)
    if not sig:
        log.warning("[vera] proposed detection %r was NOT queued — this pod holds no %s, and the collector "
                    "refuses an unsigned proposal. Nothing else records it, so this detection gap is lost.",
                    pd.get("title"), detection_proposal.SECRET_ENV)
        return
    try:
        r = httpx.post(f"{FEEDBACK_URL}/propose-detection", content=body, timeout=8,
                       headers={"Content-Type": "application/json", detection_proposal.HEADER: sig})
    except httpx.HTTPError as e:
        log.warning("[vera] proposed detection %r was NOT queued — the collector could not be "
                    "reached (%r). Nothing else records it, so this detection gap is lost.",
                    pd.get("title"), e)
        return
    if why := detection_proposal.skipped(r):
        ledger.step("finding", f"proposed detection {pd.get('title')!r} not queued: {why}", proposal_skipped=why)
        log.warning("[vera] proposed detection %r NOT queued: %s", pd.get("title"), why)
        return
    if r.status_code >= 400:
        log.warning("[vera] proposed detection %r was REFUSED by the collector (HTTP %s): %s — "
                    "nothing else records it, so this detection gap is lost.",
                    pd.get("title"), r.status_code, r.text)
        return
    try:
        ok = bool((r.json() or {}).get("ok", True))
        err = (r.json() or {}).get("error")
    except Exception:                                            # noqa: BLE001
        ok, err = True, None
    if not ok:
        log.warning("[vera] proposed detection %r came back 200 but NOT queued: %s",
                    pd.get("title"), str(err))
        return
    log.info("[vera] proposed detection %r queued for human review (case=%s)",
             pd.get("title"), case_id)


def _hypotheses_sent(payload: dict) -> tuple:
    """(leading, alternative) from Kira's dispatch, each in `hypotheses.normalise` shape, or None.

    Through the contract's own normaliser, not a second reading of the same dict: an entry with no
    claim is not a hypothesis there, so it is not one here. The alternative is read only beside a
    leading hypothesis — alone it is a rival to nothing — and normalised WITH it, so an id the two
    share cannot make the gate's mark ambiguous."""
    lead = payload.get("hypothesis")
    if not hypotheses.normalise({"hypotheses": [lead]}):
        return None, None
    both = hypotheses.normalise({"hypotheses": [lead, payload.get("alternative")]})
    return both[0], (both[1] if len(both) > 1 else None)


_OWN_REFUSALS = (ENTITY_NOT_IN_CASE, UNREADABLE, NOT_SQL, entity_table.BARE_ACCOUNT)
_LESSON_PAIRS_MAX = 4


def _lesson_pairs(evidence: list) -> list:
    """Loop A's candidates from this run: each statement of the model's own that a store did not run
    as written, with the next statement of the same kind the model wrote, if the store ran that one
    as written and it returned rows — the revision. VERA only pairs them: TORA, the one writer of the
    lesson store, judges both by the rules Kira's revisions are held to, and Kira relays them, as
    VERA has no route to TORA. A statement VERA's own check refused never reached a store; the
    platform's floor and widened retry are not the model's revisions; and a refusal the model
    answered with a statement that ran and matched nothing waits for no later one."""
    def leg(h: dict) -> dict:
        d = h.get("data") if isinstance(h.get("data"), dict) else {}
        n, err = _tool_rows(d)
        return {"statement": str(h.get("query") or ""), "rows": n, "error": err or "",
                "error_kind": str(d.get("error_kind") or ""),
                "unknown_fields": [str(x) for x in d.get("unknown_fields") or []],
                "degraded": str(d.get("degraded") or "")}

    pairs, pending = [], {}
    for h in evidence or []:
        if not (isinstance(h, dict) and h.get("kind") in EVIDENCE_KINDS and h.get("by") != "platform"):
            continue
        got = leg(h)
        if got["error_kind"] in _OWN_REFUSALS:
            continue
        if got["error"] or got["unknown_fields"]:
            pending[h["kind"]] = got
        elif not got["degraded"] and h["kind"] in pending:
            first = pending.pop(h["kind"])
            if got["rows"]:
                pairs.append({"refused": first, "ran": got})
    return pairs[:_LESSON_PAIRS_MAX]


def _retrievals(evidence: list, note: str = "") -> list:
    """Each query this run recorded, as a retrieval finding in TORA's vocabulary (`hits`, `stores`,
    `degraded`, `query_rejected`, `error`), so `iris_enrich.retrieval_state` judges it — the `state`
    here is that function's — and with ONE slim row it returned: a sample, not the set.

    The answer carried the report alone, so Kira's census read the deep dive as a retrieval that
    matched nothing and §11 of the Final report had no VERA query in it. A statement VERA's own check
    refused never reached a store, and is spelled as TORA's hand-back for the same fault. `note` is
    the case note that holds the rows, "" when none was written."""
    out = []
    for h in evidence or []:
        if not (isinstance(h, dict) and h.get("kind") in QUERY_KINDS):
            continue
        d = h.get("data") if isinstance(h.get("data"), dict) else {}
        kind, stmt = str(h["kind"]), str(h.get("query") or "")
        engine = "ch"
        by = "platform" if h.get("by") == "platform" else "model"
        src = f"vera_{kind}" + ("_floor" if _is_floor(h) else "_platform" if by == "platform" else "")
        rec = {"source": "vera", "kind": kind, "by": by, "q": f"VERA deep dive — {kind}",
               "query": stmt, "qsrc": src, **({"evidence_note": note} if note else {}),
               **({"evidence_file": h["evidence_file"]} if isinstance(h.get("evidence_file"), dict) else {})}
        n, err = _tool_rows(d)
        if str(d.get("error_kind") or "") in _OWN_REFUSALS:
            rec["query_rejected"] = {"why_code": str(d["error_kind"]), "action": "rewrite",
                                     "statement": stmt, "error": err or "", "engine": engine}
        elif err:
            rec["error"] = err
        else:
            total = d.get("total")
            n = max(n, total) if isinstance(total, int) and not isinstance(total, bool) else n
            others = case_rows.others(d)
            void = iris_enrich.void_words(d)
            store = {"engine": engine, "source": src, "statement": stmt,
                     "rows": n, "why_code": "", "void": void,
                     **(_window_count(stmt, d) if kind == "ch_sql" else {})}
            rec.update(hits=n - others if others < n else n, stores=[store])
            if others:
                rec["context"] = case_rows.context_words(others, h.get("context_file"))
            if void:
                rec["degraded"] = void
            got = d.get("hits") or d.get("rows") or d.get("nodes") or []
            row = got[0] if isinstance(got, list) and got else None
            if isinstance(row, (list, tuple)) and isinstance(d.get("columns"), list):
                row = dict(zip(d["columns"], row))
            if isinstance(row, dict):
                lead = {k: row[k] for k, _ in iris_enrich._HIT_COLS if row.get(k) not in (None, "")}
                rec["rows"] = [iris_enrich._slim_for_ref(
                    {**lead, **{k: v for k, v in row.items() if k not in lead and k != "tenant_id"
                                and v not in (None, "", [], {})}}, 200)]
        rec["state"] = iris_enrich.retrieval_state(rec)
        out.append(rec)
    return out


@app.post("/investigate")
def investigate(payload: dict):
    t0 = time.monotonic()
    alert = mark_injection(payload.get("alert") or {})
    case_id = payload.get("case_id") or payload.get("iris_case_id")
    task_id = payload.get("iris_task_id")
    tenant = str(payload.get("tenant_id") or alert.get("tenant_id") or "").strip()
    ledger.set_context(case_id, "vera", "investigate", case_tenant=tenant)
    guard = guardrails.open_run(alert)
    if injection_detected(alert):
        ledger.step("finding", "prompt-injection neutralized in the alert before the deep dive",
                    injection=True, entity=alert.get("src_ip") or alert.get("hostname"))
    if guardrails.scan_failed(alert):
        ledger.step("finding", "the injection guard could not scan the alert before the deep dive",
                    injection=True, error=True, guard_failed=len(guard.alert_failed),
                    guard_fail_reason=",".join(f"{f.field}:{f.reason}" for f in guard.alert_failed))
    if not tenant:
        log.error("[vera] case=%s refused: no tenant_id on the payload or the alert", case_id)
        return {"error": "no tenant_id on the payload or the alert — the deep dive was not run against "
                         "tenant `default`", "iris_case_id": case_id}
    if case_id and task_id:
        iris_enrich.mark_task_inprogress(case_id, task_id)
    lead, alternative = _hypotheses_sent(payload)
    failed_questions, not_taken = _failed_questions_sent(payload)
    breadth, _breadth_left = _breadth_findings_sent(payload)
    state: VState = {
        "alert":        alert,
        "tenant_id":    tenant,
        "iris_case_id": case_id,
        "scope_pivot":  str(payload.get("scope_pivot") or ""),
        "focus":        str(payload.get("focus") or ""),
        "previous_attempt": str(payload.get("previous_attempt") or ""),
        "hypothesis":   lead,
        "alternative":  alternative,
        "failed_questions": failed_questions,
        "breadth_findings": breadth,
        "check_cells":  list(payload.get("check_cells") or []),
        "entity_table": ([e for e in payload.get("entity_table") or [] if isinstance(e, dict)]
                         or entity_table.build(alert)),
        "matrix_scope": dict(payload.get("matrix_scope") or {}) if isinstance(payload.get("matrix_scope"), dict) else {},
        "related_knowledge": _knowledge_sent(payload, tenant),
        "checks": str(payload.get("checks") or "") if isinstance(payload.get("checks"), str) else "",
        "deadline_at":  (time.monotonic() + _wall_budget(payload)) if _wall_budget(payload) else 0.0,
        "wall_budget_s": _wall_budget(payload),
    }
    _sent = state["related_knowledge"]
    log.info("[vera] case=%s knowledge: %s · answered breadth task(s) given: %d%s", case_id,
             f"{len(_sent.get('items') or [])} item(s), state {_sent.get('state')}" if _sent else "none sent",
             len(breadth), f" (+{_breadth_left} not put to the model)" if _breadth_left else "")
    try:
        out = GRAPH.invoke(state)
    except Exception as e:
        detail = e.detail() if isinstance(e, LLMJsonError) else None
        log.warning("[vera] investigation failed: %r%s", e, f"\n{detail}" if detail else "")
        if case_id:
            iris_enrich.record_task_error(case_id, task_id, _DEEP_DIVE, repr(e),
                                          detail=detail)
        return {"error": repr(e), "latency_ms": int((time.monotonic() - t0) * 1000)}
    final = out.get("final", {})
    final = _settle_refutation(out, final) if out.get("hypothesis") else final
    final = (_settle_failed_questions(out, final, not_taken) if out.get("failed_questions") or not_taken
             else {k: v for k, v in (final or {}).items() if k != "failed_questions"})
    final = _ground_iocs(final, out.get("evidence") or out.get("history") or [], alert,
                         _given_rows(out))
    final = _ground_techniques(final, out.get("evidence") or out.get("history") or [], alert,
                               _given_rows(out), out.get("entity_table"))
    final = _settle_context(out, final)
    final = _decide(out, final)
    gap = hypotheses.exoneration_gap(
        final, severity=iris_enrich._sev_name(alert),
        campaign=any(isinstance(m, dict) for m in alert.get("campaign_member_alerts") or []))
    if gap:
        log.warning("[vera] %s", gap)
        final = {**final, "proposed_verdict": "REVIEW",
                 "evidence_gap": f"{final['evidence_gap']} {gap}" if final.get("evidence_gap") else gap}
    if not _own_rows(out) and str((final or {}).get("proposed_verdict") or "").strip().upper() \
            in hypotheses.EXONERATING_VERDICTS:
        final = {**final, "proposed_verdict": "REVIEW"}
    final = _withhold_prose(final, _retrieved_corpus(out))
    degraded = final.get("no_conclusion") == LANE_DEFERRED
    concluded = _concluded(final)
    ledger.step("verdict",
                f"{f'DEFERRED ({LANE_DEFERRED})' if degraded else final.get('severity') or 'report'}"
                f" after {out.get('iteration', 0)} iteration(s)",
                degraded=degraded, severity=final.get("severity"),
                iterations=out.get("iteration"), endpoint=out.get("endpoint"),
                latency_ms=int((time.monotonic() - t0) * 1000))
    _submit_proposed_detection(final, state["tenant_id"], case_id)
    unconcluded: dict = {}
    if case_id:
        _iris_post_note(case_id, "VERA Investigation", _render_md(final, state["tenant_id"]))
        ev = [h for h in (out.get("evidence") or out.get("history") or [])
              if isinstance(h, dict) and h.get("kind") in RETRIEVAL_KINDS]
        iris_enrich.record_tool_evidence(case_id, "VERA", ev,
                                         note_title="VERA — Evidence & Tool Results")
        _store_rows(case_id, ev)
        if concluded:
            rows = [h for h in (out.get("evidence") or out.get("history") or [])
                    if isinstance(h, dict) and h.get("kind") in QUERY_KINDS]
            own = sum(1 for h in rows if h.get("by") != "platform")
            _evidence_line = (f"the **VERA Investigation** note and the **VERA — Evidence & Tool "
                              f"Results** note, which carry {len(rows)} quer(y/ies) ({own} written "
                              f"by the model, {len(rows) - own} by the platform's evidence floor)")
            closed = iris_enrich.mark_investigation_tasks_done(
                case_id,
                f"**Closed by ONE VERA deep dive, not phase by phase.** VERA does not work the "
                f"phases individually — it investigates the case, and the phases close on "
                f"completion.\n\nThe evidence for this phase is {_evidence_line}.\n\nIf this phase "
                f"needed work the deep dive did not cover, reopen it — a phase left Done stays Done.")
            if closed:
                iris_enrich.add_note(
                    case_id, "Investigation Scope — one deep dive",
                    f"The {closed} playbook investigation phase(s) on the Tasks tab were closed "
                    f"together by ONE VERA deep dive, not phase by phase.\n\nVERA does not work "
                    f"the phases individually — it investigates the case and the phases are closed "
                    f"on completion. The evidence for all of them is {_evidence_line}.\n\nIf a "
                    f"phase needed work the deep dive did not cover, reopen it — a phase left Done "
                    f"stays Done.")
        elif not degraded:
            _ref_why = str(((final or {}).get("refutation") or {}).get("why") or "").strip()
            _code = (final or {}).get("no_conclusion")
            _gap = str((final or {}).get("evidence_gap") or "").strip().rstrip(".")
            why = (f"{_ref_why or 'its leading hypothesis was never put at risk'} — see the "
                   f"Refutation test section of the VERA note"
                   if _code == REFUTATION_NOT_RUN
                   else _gap if _code and _gap
                   else "it returned no summary, rationale or conclusion")
            unconcluded = {"no_conclusion": str(_code or "no-conclusion"), "why": why}
            iris_enrich.add_note(
                case_id, "Investigation Scope — NO conclusion reached",
                f"VERA retrieved evidence but reached no conclusion: {why}. The phases remain OPEN, so Kira writes an "
                f"interim analysis, not a Final Report; its verdict row names the stop "
                f"(`{unconcluded['no_conclusion']}`): TP where checks code ran show the attack, else REVIEW. The bridge re-runs it only on something new (a member, a "
                "detection, an analyst's request, a changed check answer), else hands it to an analyst.")
    if case_id and task_id:
        if degraded:
            iris_enrich.record_task_error(case_id, task_id, _DEEP_DIVE,
                                          iris_enrich.inline(final.get("evidence_gap")))
            iris_enrich.summary_append(case_id, [{"kind": "deep_dive_stopped", "task": task_id,
                                                          "reason": final.get("evidence_gap")}])
        else:
            iris_enrich.record_task_result(
                case_id, task_id,
                f"**Verdict:** {hypotheses.verdict_said(final)} · "
                f"{final.get('summary') or final.get('rationale') or ''}"
                + _retrieval_block(out.get("evidence") or out.get("history") or [], alert or {}),
                evidence="VERA — Evidence & Tool Results",
                met_expectation=f"{out.get('iteration', 0)} ReAct iteration(s); full report in the "
                                f"**VERA Investigation** note",
                facts=unconcluded or None)
            iris_enrich.mark_task_done(case_id, task_id)
            _ref = final.get("refutation") if isinstance(final.get("refutation"), dict) else {}
            iris_enrich.summary_append(case_id, [{
                "kind": "deep_dive", "task": task_id, "verdict": final.get("proposed_verdict") or "REVIEW",
                "iterations": out.get("iteration", 0),
                "refutation": (f"refutation {_ref.get('outcome') or 'not established'}"
                               + (f" — {_ref['why']}" if _ref.get("why") else "")) if _ref else ""}])
    pairs = _lesson_pairs(out.get("evidence") or [])
    if pairs:
        log.info("[vera] case=%s loop A: %d revision(s) of a statement a store refused, handed back "
                 "for TORA to judge", case_id, len(pairs))
    return {"report": final, "endpoint": out.get("endpoint"),
            "iterations": out.get("iteration"),
            guardrails.FLOOR_KEY: guard.facts(),
            "missing_fields": [k for k in ("summary", "rationale", "root_cause", "impact",
                                           "recommendations")
                               if not str((final or {}).get(k) or "").strip()],
            "lesson_pairs": pairs,
            "retrievals": _retrievals(out.get("evidence") or out.get("history") or [],
                                      "VERA — Evidence & Tool Results" if case_id else ""),
            "latency_ms": int((time.monotonic() - t0) * 1000)}


if __name__ == "__main__":
    import uvicorn
    from agents import content
    content.start()
    log.info("%s", lane_banner("vera", marker="VERA_DEFER"))
    uvicorn.run(app, host="0.0.0.0", port=8080)
