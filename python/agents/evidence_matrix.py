"""A catalogue check declares, where its rows mean it, the kill-chain stage they evidence (`stage`) and the
reading they bear on (`bears: {reading, tests, fact, above}`): rows whose `fact` passes `above` support
(or refute) every reading of that side the plan ranked. Code fills that cell itself, citing the check's
task and its lines, and only on rows past the events that raised the alert (`hypotheses.
rows_beyond_the_alert`, by process, event id or time): those are what the verdict rule reads with the
plan's own tasks and VERA's test (`hypotheses.verdict`). Rows code cannot place against the
alert's own events are cells it cannot decide, Kira's to read. A tested negative, BLIND, no record of the
entity, not run, refused or failed is a blank line: listed, never counted for or against.

One bearing counts on the alert's own line too: `alone: true`, for a line no ordinary job writes (a dump of LSASS, a shell
on a socket). It is E3 support for an attack and nothing else (`problems`), and the cell says what it rests on.

A known-environment entry that matched is a benign reading of its own (`KE:<id>`), and what its
`confirm` checks found on this case's rows is the one route from tenant context to evidence: a
check that passed supports that reading, one that failed refutes it, each citing the stored rows it judged.
UNVERIFIED leaves the cell blank and a match with no result fills nothing. A pass decides nothing by itself:
the verdict rule reads the cell like any other and still needs every malicious reading eliminated, and with no
malicious reading ranked to compete, the result is Kira's to read.

Code builds the case's timeline from the alert's events and the checks' rows, and `brief` is the compact
view the synthesis reads in place of every check fact. Pure: the check catalogue, the hypotheses module, the
attack chains and the known-environment record it is handed.

A blank cell stays blank and counts for and against nothing. Its other half: it is a proposal to
collect evidence (`proposals`). For a blank cell of a reading still standing, code names what would fill it: an existing
check, run within the case's budget; the source the tenant does not collect (BLIND), or one code cannot tell collected
from not (UNKNOWN, `_source_gap`); or a question for VERA. A proposal
fills nothing: no function here that writes one writes a cell, and `settle` only reads whether the test it named filled
one, through `fill` and `hypotheses.column` like any other.
"""
from __future__ import annotations

import collections
import json
import re

from _common import event_outcome, sop_dag
from agents import (attack_chains, chain_score, checks, entity_scope, entity_table, hypotheses, known_env, mechanisms,
                    row_judgement, task_kind, source_systems)
from agents.tools import deobfuscate

READINGS = ("malicious", "benign")
WEIGHT_TIERS = {"E1": 1, "E2": 2, "E3": 4, "B1": 1, "B2": 2}
EVIDENCE_WEIGHT_TIERS = tuple(WEIGHT_TIERS.keys())
VETO_CODES = ("V0", "V1", "V2", "V3", "V4")
VERDICT_VETOES = VETO_CODES
NEGATIVE_TIERS = ("BLIND_OR_NO_LOGS", "SINGLE_NEGATIVE", "CORROBORATED_NEGATIVE", "BASELINE_CONSISTENT")
TRIGGER_ASSESSMENTS = (
    "CONFIRMED_MALICIOUS",
    "CONTAINED_OR_BLOCKED_ATTEMPT",
    "BENIGN_OPERATIONAL",
    "UNVERIFIED_TELEMETRY_GAP",
)
_POST_RESTART_STAGES = frozenset({"TA0002", "TA0003", "TA0004", "TA0011"})
BASELINE_BLIND = "baseline-blind"
_BLIND_STATES = frozenset((
    *checks._UNANSWERED,
    checks.NO_UNIT,
    checks.UNPROBED,
))
_SOURCE_ABSENT = frozenset(("blind", "no-record", checks.UNPROBED, BASELINE_BLIND))
_COMPROMISED_SELF_VANTAGES = mechanisms.SELF_SOURCES
_TAMPER_RE = re.compile(
    r"\b(?:win_eid_1102|win_eid_104|log_clearing|T1562(?:\.\d+)?|T1070(?:\.\d+)?)\b"
    r"|\b(?:auditd|falco|wazuh-agent|ossec|vector|filebeat|journald|sysmon(?:64)?)\b.{0,45}\b(?:stop(?:ped)?|disable[d]?|mask(?:ed)?|kill(?:ed)?)\b"
    r"|\b(?:stop(?:ped)?|disable[d]?|mask(?:ed)?|kill(?:ed)?)\b.{0,45}\b(?:auditd|falco|wazuh-agent|ossec|vector|filebeat|journald|sysmon(?:64)?)\b"
    r"|\bauditctl\s+-e\s*0\b|\bsysmon(?:64)?(?:\.exe)?\s+-u\b"
    r"|\bauditpol(?:\.exe)?\b.{0,60}\b(?:disable|/clear|/remove)\b"
    r"|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\b(?:Clear-EventLog|Remove-EventLog)\b"
    r"|\btruncate\s+-s\s*0\s+/var/log/"
    r"|\brm\s+-(?:rf|fr)\s+/var/log/?(?=$|[\s;|&\"'])"
    r"|\brm\s+-[rf]+\s+/var/log/(?:syslog|messages|auth\.log|secure|kern\.log|audit/audit\.log|cron|wtmp|btmp|lastlog)(?![.\w-])"
    r"|(?<![>0-9])>\s*/var/log/(?:syslog|messages|auth\.log|secure|kern\.log|audit/audit\.log|cron|wtmp|btmp|lastlog)(?![.\w-])"
    r"|(?:delete|patch|update|modif\w*|disable\w*).{0,60}(?:ValidatingWebhookConfiguration|MutatingWebhookConfiguration|AuditPolicy)"
    r"|(?:ValidatingWebhookConfiguration|MutatingWebhookConfiguration|AuditPolicy).{0,60}(?:delete|patch|update|modif\w*|disable\w*)"
    r"|(?:delete|patch|update|replace):(?:validatingwebhookconfigurations|mutatingwebhookconfigurations)",
    re.I,
)
_TRIGGER_CHECK_ID = "persistence.service_lifecycle_and_cicd_trigger"
KE_READING = "KE:"
_BEARS_KEYS = ("reading", "tests", "fact", "above", "weight_tier", "mechanism", "alone")
_TACTIC = re.compile(r"TA\d{4}")
CITED_LINES = 3
TIMELINE_SHOWN = 40
_TIMES = ("time", "first_seen", "event_time", "ts", "@timestamp", "last_seen")
_EVENT_KEYS = ("event_id", "hostname", "user_name", "src_ip", "dst_ip", "process_name")
_BLANK = {"negative": "tested negative", "blind": "BLIND", "no-record": "no record of the entity",
          "not-run": "not run", "refused": "refused", "void": "void", "failed": "failed",
          "not-rendered": "not written", task_kind.ATTEMPTS_SPENT: "attempts spent"}
CHECK, SOURCE, VERA = "check", "source", "vera"
NOT_COLLECTED, UNESTABLISHED = "BLIND", "UNKNOWN"
FILLED, ASKED, OPEN, MOOT = "filled", "asked", "open", "moot"
BLANK_CELL = "blank-cell"
_HANDED = ("void", "refused", "failed")
_ASKS_VERA = ("no-record", "not-rendered", *_HANDED)


def declarations(check: dict) -> list:
    """Each bearing a check declares its rows have: `[{stage, reading, tests, fact, above, weight_tier, mechanism, alone}]`,
    [] when it declares no reading.
    `fact` None reads the row count."""
    b = (check or {}).get("bears")
    out = []
    for x in (b if isinstance(b, list) else [b]):
        if isinstance(x, dict):
            out.append({"stage": str(check.get("stage") or ""), "reading": str(x.get("reading") or ""),
                        "tests": str(x.get("tests") or "support"), "fact": x.get("fact"), "above": x.get("above", 0),
                        "weight_tier": str(x.get("weight_tier") or ""), "mechanism": str(x.get("mechanism") or ""),
                        "alone": x.get("alone") is True})
    return out


def declaration(check: dict) -> dict:
    """A check's first bearing (`declarations`), {} when it declares none."""
    got = declarations(check)
    return got[0] if got else {}


def readings_of(check: dict) -> set:
    """The readings a check's bearings are on."""
    return {d["reading"] for d in declarations(check) if d.get("reading")}


def _b2_single_source_problem(where: str, b: dict, check: dict | None) -> str:
    if not isinstance(check, dict) or b.get("weight_tier") != "B2":
        return ""
    if b.get("reading") != "benign" or str(b.get("tests") or "support") != "support":
        return ""
    if not reads_history(check, b.get("fact")):
        return ""
    needs = {str(n) for n in (check.get("needs") or ()) if n}
    if len(needs) >= 2 and bool(needs - _COMPROMISED_SELF_VANTAGES):
        return ""
    return f"{where} single-source history/baseline check cannot declare `B2`; use `B1`"


def _bearing_tier_problems(where: str, b: dict, check: dict | None = None) -> list:
    bad: list = []
    wt = b.get("weight_tier")
    if wt in (None, "") and isinstance(check, dict) and check.get("_domain") and not where.startswith("check `fixture`"):
        bad.append(f"{where} `bears` lacks `weight_tier` (expected one of {', '.join(WEIGHT_TIERS)})")
    if wt not in (None, ""):
        if not isinstance(wt, str) or wt not in WEIGHT_TIERS:
            bad.append(f"{where} `bears` weight_tier {wt!r}, not one of {', '.join(WEIGHT_TIERS)}")
        else:
            reading = b.get("reading")
            tests = str(b.get("tests") or "support")
            if reading == "benign" and tests == "support" and not wt.startswith("B"):
                bad.append(f"{where} benign support `bears` uses `{wt}`, must use B1..B2")
            elif ((reading == "malicious" and tests == "support")
                  or (reading == "benign" and tests == "refute")) and not wt.startswith("E"):
                bad.append(f"{where} malicious/refuting `bears` uses `{wt}`, must use E1..E3")
            msg = _b2_single_source_problem(where, b, check)
            if msg:
                bad.append(msg)
    mech = b.get("mechanism")
    if "mechanism" in b and mech is not None and (not isinstance(mech, str) or not mech.strip()):
        bad.append(f"{where} `bears` mechanism {mech!r} is not a non-empty string")
    return bad


def problems(cid: str, check: dict) -> list:
    """Everything wrong with one check's `stage` and `bears`, [] when sound or undeclared."""
    where, bad = f"check `{cid}`", []
    stage = check.get("stage")
    if stage is not None and (not _TACTIC.fullmatch(str(stage)) or str(stage) not in attack_chains.TACTIC_NAMES):
        bad.append(f"{where} stage {stage!r} is not an ATT&CK tactic id the chains name")
    bs = check.get("bears")
    if bs is None:
        return bad
    if isinstance(bs, dict):
        bs = [bs]
    if not isinstance(bs, list) or not bs or not all(isinstance(b, dict) for b in bs):
        return bad + [f"{where} `bears` is not a mapping or a list of them"]
    if not stage:
        bad.append(f"{where} bears on a reading and declares no `stage`")
    facts = {rd.get("fact") for rd in check.get("reads") or [] if isinstance(rd, dict)}
    seen: set = set()
    for b in bs:
        bad += [f"{where} `bears` has unknown key `{k}`" for k in b if k not in _BEARS_KEYS]
        if b.get("reading") not in READINGS:
            bad.append(f"{where} bears on {b.get('reading')!r}, not one of {', '.join(READINGS)}")
        if str(b.get("tests") or "support") not in hypotheses.DIRECTIONS:
            bad.append(f"{where} `bears` tests {b.get('tests')!r}, not one of {', '.join(hypotheses.DIRECTIONS)}")
        if b.get("fact") is not None and b["fact"] not in facts:
            bad.append(f"{where} `bears` reads fact {b.get('fact')!r}, which none of its `reads` reads")
        if not isinstance(b.get("above", 0), (int, float)) or isinstance(b.get("above"), bool):
            bad.append(f"{where} `bears` above {b.get('above')!r}, not a number")
        if b.get("reading") == "malicious" and str(b.get("tests") or "support") == "refute" \
                and reads_history(check, b.get("fact")):
            bad.append(f"{where} refutes the malicious reading from what was seen before the window — history may "
                       f"support the benign reading, never refute a malicious one")
        bad += _bearing_tier_problems(where, b, check)
        if "alone" in b and (b["alone"] is not True or b.get("weight_tier") != "E3" or b.get("reading") != "malicious"
                             or str(b.get("tests") or "support") != "support" or reads_history(check, b.get("fact"))):
            bad.append(f"{where} `bears` alone {b['alone']!r}: only `true`, on an E3 bearing that supports the malicious "
                       f"reading and reads no history, may count the alert's own line")
        key = (b.get("reading"), str(b.get("tests") or "support"), b.get("fact"))
        if key in seen:
            bad.append(f"{where} declares the bearing {key} twice")
        seen.add(key)
    return bad


def reads_history(check: dict, fact) -> bool:
    """Whether `fact` may stand on what was seen before the incident window. A read that keeps rows `before` the window
    or counts them as `seen_before` does. In a statement that reads `{baseline}` anywhere (`countIf({baseline})`,
    `{baseline} AND NOT {window}`, `HAVING countIf({window}) = 0`, `{baseline}` alone) any row or column may carry
    history, and only a read that counts rows by a time in the window cannot: `take: new`, or `take: rows` kept
    `since` a column. The row count (`fact` None) of such a statement counts its history rows."""
    rd = next((r for r in check.get("reads") or [] if isinstance(r, dict) and r.get("fact") == fact), None)
    if rd is not None and (rd.get("before") or rd.get("take") == "seen_before"):
        return True
    sql = str(check.get("sql") or "")
    if "{baseline}" not in sql and not check.get("baseline"):
        return False
    if rd is None or not (rd.get("take") == "new" or (rd.get("take") == "rows" and rd.get("since"))):
        return True
    having = re.search(r"\bHAVING\b(.*?)(?:\bORDER\s+BY\b|\bLIMIT\b|$)", sql, re.I | re.S)
    return bool(set(rd.get("where") or {}) & _baseline_columns(sql)) or bool(having and "{baseline}" in having.group(1))


def _baseline_columns(sql: str) -> set:
    """The output columns a statement computes from `{baseline}`: `<expression with {baseline}> AS <name>`."""
    return {m.group(2) for m in re.finditer(r"([^,]*\{baseline\}[^,]*?)\s+AS\s+(\w+)", sql, re.I)}


def _size(v) -> float:
    return len(v) if isinstance(v, (list, tuple, set)) else float(v or 0)


def _rows(result: dict) -> tuple:
    """(columns, rows as dicts) of the lake rows TORA forwarded for a dispatched check; ([], []) for one
    cited from an earlier answer, whose rows are on that task."""
    got = (result.get("out") or {}).get("check_rows") if isinstance(result.get("out"), dict) else None
    cols = [str(c) for c in (got or {}).get("columns") or []]
    return cols, [x if isinstance(x, dict) else dict(zip(cols, x)) for x in (got or {}).get("rows") or []]


def _bearing_rows(check: dict, fact, rows: list, window_start, above=0) -> list:
    """The rows `fact` is read from, as `checks.facts` reads them: its read's `where`, `since`, `before` and `in`, a
    `new` read's rows first seen in the window (a `seen_before` read's, before it), a sum's rows above zero and a largest value's above the
    bearing (`above`). Every row for the row count."""
    rd = next((r for r in check.get("reads") or [] if isinstance(r, dict) and r.get("fact") == fact), None)
    if rd is None:
        return list(rows)
    names = rd.get("column")
    names = [str(n) for n in (names if isinstance(names, list) else [names] if names else [])]
    keep = [r for r in rows if all(str(r.get(k)) in {str(v) for v in vs} for k, vs in (rd.get("where") or {}).items())]
    ws = entity_scope.parse_ts(window_start)
    if rd.get("since") or rd.get("before"):
        keep = checks.in_time(keep, rd, ws) if ws is not None else []
    elif rd.get("take") in ("new", "seen_before"):
        seen = [(r, entity_scope.parse_ts(r.get(names[0] if names else ""))) for r in keep]
        keep = [r for r, t in seen if ws is not None and t is not None and (t >= ws if rd["take"] == "new" else t < ws)]
    if rd.get("in"):
        allowed = {str(i) for i in rd["in"]}
        take = rd.get("take")
        keep = [
            r for r in keep
            if any(
                str(x) in allowed
                for n in names
                for x in (
                    checks._json_at(r.get(n), rd.get("path"))
                    if take == "json"
                    else list(r.get(n)) if isinstance(r.get(n), (list, tuple)) else [r.get(n)]
                )
            )
        ]
    elif rd.get("take") in ("sum", "max") and names:
        floor = float(above or 0) if rd.get("take") == "max" else 0.0
        keep = [r for r in keep if isinstance(r.get(names[0]), (int, float)) and not isinstance(r.get(names[0]), bool)
                and r.get(names[0]) > floor]
    return keep


def _line(row: dict) -> str:
    """One row as a cited line, whole: every column it carries, in its order."""
    return " · ".join(f"{k}={json.dumps(v, default=str, ensure_ascii=False) if isinstance(v, (list, dict)) else v}"
                      for k, v in row.items() if v not in (None, "", []))


def _at(row: dict):
    for k in _TIMES:
        t = entity_scope.parse_ts(row.get(k)) if row.get(k) else None
        if t is not None:
            return t
    return None


def _order(row: dict) -> tuple:
    """Earliest first; a row with no time after every dated one, in the order it came."""
    t = _at(row)
    return (t is None, t.isoformat() if t is not None else "")


def _known_env_part(known, readings: list, alert: dict, out: dict, own: dict | None = None) -> None:
    """What each matched entry's `confirm` checks add to `fill`'s answer. A pass or a fail on rows past the alert is a cell
    of the entry's reading, and that reading joins `readings`; on the alert's own rows, or with no malicious reading to
    compete, it is `undecided`. UNVERIFIED, or a result with no stored row to cite, is `blank`."""
    competes = any(not hypotheses._benign(h.get("benign")) for h in readings)
    for m in (known.get("matched") or []) if isinstance(known, dict) else []:
        if not isinstance(m, dict) or not m.get("id"):
            continue
        rid, filled = f"{KE_READING}{m['id']}", False
        for c in m.get("checks") or []:
            if not isinstance(c, dict):
                continue
            unit = {"check": c.get("check"), "id": rid, "kind": "known environment", "entity": m["id"], "stage": "",
                    "task_id": None}
            tests = {known_env.PASS: "support", known_env.FAIL: "refute"}.get(c.get("result"))
            why = str(c.get("why") or "")
            if not tests:
                out["blank"].append(dict(unit, status=known_env.UNVERIFIED.upper(), why=why))
                continue
            rows = (list(enumerate(c["lines"])) if isinstance(c.get("lines"), list)
                    else [(ref, known_env.judged_row(alert, ref)) for ref in c.get("rows") or []])
            rows = sorted(((ref, r) for ref, r in rows if isinstance(r, dict)), key=lambda x: (x[0] == "alert", _order(x[1])))
            if not rows:
                out["blank"].append(dict(unit, status="no stored row to cite", why=why))
                continue
            others = [r for ref, r in rows if ref != "alert"]
            place = (hypotheses.place_rows({"rows": others}, alert, own=own) if others
                     else {"beyond": 0, "before": 0, "after": 0})
            beyond = place["beyond"]
            cites = {"task_id": c.get("task_id"), "lines": [_line(r) for _ref, r in rows[:CITED_LINES]],
                     "more": max(0, len(rows) - CITED_LINES), "rows": list(c.get("rows") or []),
                     "where": c.get("where") or known_env._EVENTS_FILE}
            said = f"{c.get('result')}: {why}"
            wt_kw = {"weight": WEIGHT_TIERS["B2"], "weight_tier": "B2"} if tests == "support" else {}
            cell = hypotheses.column(f"confirm check `{c.get('check')}` of known-environment entry `{m['id']}`", rid, tests,
                                     hypotheses.ANSWERED, len(rows), beyond, **wt_kw, place=place,
                                     history=c.get("check") == known_env.HISTORY)
            if not cell["decides"] or not competes:
                out["undecided"].append(dict(unit, reading="benign", tests=tests, said=said, rows=len(rows), beyond=beyond,
                                             cites=cites))
                continue
            if others and all(row.get("event_id") for row in others):
                cell["event_ids"] = sorted({str(row["event_id"]) for row in others})
            out["cells"].append(dict(cell, by="code", stage="", check=f"{known_env.KEY}.{c.get('check')}", entity=rid,
                                     said=said, cites=cites))
            filled = True
        if filled:
            out["readings"].append({"id": rid, "benign": True, "claim": f"the tenant's declared routine: {m.get('cause')}",
                                    "predicts": "its confirm checks pass on this case's rows",
                                    "refuted_if": "one of them fails on this case's rows"})


def _primary_scope(record: dict, alert: dict) -> tuple[set[str], set[str], set[str]]:
    branch_ids = {str(x.get("id") or "") for x in (record.get("entries") or []) if isinstance(x, dict) and x.get("id")}
    entries = [e for e in (entity_table.build(alert) if isinstance(alert, dict) and alert else [])
               if entity_table.named(e)]
    p_ids = {str(e["id"]) for e in entries if e.get("id")}
    p_vals = {str(e["value"]).strip().lower() for e in entries if e.get("value")}
    return branch_ids, p_ids, p_vals


def _is_primary_result(r: dict, scope_sets: tuple[set[str], set[str], set[str]]) -> bool:
    branch_ids, p_ids, p_vals = scope_sets
    rid = str(r.get("id") or "")
    if rid in branch_ids:
        return False
    if not p_ids and not p_vals:
        return True
    ent = str(r.get("entity") or "").strip().lower()
    return rid in p_ids or ent in p_vals or rid.lower() in p_vals


def _event_lines(named: list, whose: str) -> list:
    """Timeline entries for the first `CITED_LINES` dated events of `named`, `(event, the source it is shown under)`
    pairs, the rest counted as more of `whose` events."""
    dated = sorted(((e, src, _at(e)) for e, src in named if _at(e) is not None), key=lambda x: x[2])
    out = []
    for i, (e, src, t) in enumerate(dated[:CITED_LINES]):
        more = len(dated) - CITED_LINES if i == CITED_LINES - 1 and len(dated) > CITED_LINES else 0
        said = " · ".join(f"{k}={e[k]}" for k in _EVENT_KEYS if e.get(k) not in (None, ""))
        out.append({"at": t, "source": src, "stage": "", "line": said + " — the event whole is on the case"
                    + (f" (+{more} more of {whose} events there)" if more else "")})
    return out


def _once(pairs: list) -> list:
    """`(event, who)` pairs with each event kept once, under every `who` that names it: one event two member
    detections fired on is one line naming both. An event is the same by its id, or as the same record."""
    out: dict = {}
    for e, who in pairs:
        _e, names = out.setdefault(str(e.get("event_id") or "") or id(e), (e, []))
        if who not in names:
            names.append(who)
    return [(e, "member detection " + " and ".join(names)) for e, names in out.values()]


def _detection_lines(alert: dict, own: dict | None = None) -> list:
    """The timeline's entries for what the case's detections fired on, told apart (`entity_scope.alert_events`): the
    alert's own first events as `the alert`; the first events of the member detections read with it, each under its
    member and rule with why its event is no evidence past the alert (the same stage on the same entity, or a stage
    or entity that could not be read — said, never shown as the same); and the first events of the members whose
    events are evidence after the alert, each under the member and rule it came from, once."""
    got = own if own is not None else entity_scope.alert_events(alert)
    with_it = _once([(e, f"{m['named']}, read with the alert ({m['why']})") for m in got["read_with"]
                     for e in m["events"]])
    theirs_too = {id(e) for e, _who in with_it}
    own = [(e, "the alert" + (f" `{e.get('rule_id')}`" if e.get("rule_id") else "")) for e in got["events"]
           if id(e) not in theirs_too]
    theirs = _once([(e, m["named"]) for m in got["members"] for e in m["events"]])
    return (_event_lines(own, "the alert's") + _event_lines(with_it, "those detections'")
            + _event_lines(theirs, "the member detections'"))


def fill(record: dict, hyps, alert: dict, known=None) -> dict:
    """The checks' part of the matrix: `{"cells", "undecided", "positives", "blank", "timeline", "readings"}`.

    `cells`: a `hypotheses.column` per declared bearing on rows past the alert (or `alone` on its own), on each ranked reading of
    the side it declares (never one the evidence opened), with `stage`, `check`, `entity` and `cites`
    (task, lines) beside it — what the verdict rule reads. `undecided`: a declared bearing whose rows code
    cannot place against the alert's own events, Kira's to read. `positives`: every check answered with
    rows, declared or not, with its first lines. `blank`: every unit that answered nothing, by status.
    `timeline`: the alert's first events, its campaign members' (each under the member it came from) and each
    positive's first row, in time order. `known` is the case's known-environment record, and `readings` the entries'
    own readings its checks filled a cell of (`_known_env_part`), which the verdict rule reads beside the plan's."""
    rec = record if isinstance(record, dict) else {}
    readings = [h for h in hyps or [] if isinstance(h, dict) and h.get("id")
                and not str(h["id"]).startswith(hypotheses.OPENED_PREFIX)]
    start = (rec.get("window") or "").partition(checks.WINDOW_SEP)[0].strip() or None
    scope_sets = _primary_scope(rec, alert)
    out: dict = {"cells": [], "undecided": [], "positives": [], "blank": [], "timeline": [], "readings": []}
    held: list = []
    own = entity_scope.alert_events(alert if isinstance(alert, dict) else {})
    from agents import full_disk, guessed_signin
    for index, r in enumerate(full_disk.joined(guessed_signin.joined(rec.get("results") or [], start))):
        if not isinstance(r, dict) or r.get("status") == "skipped":
            continue
        check = checks.check_named(r.get("check"))
        d = declaration(check)
        task = r.get("task_id") or (r.get("answered_on") or {}).get("task_id")
        unit = {"unit_index": index, "check": r.get("check"), "id": r.get("id"), "kind": r.get("kind"), "entity": r.get("entity"),
                "stage": d.get("stage") or str(check.get("stage") or ""), "task_id": task,
                **({"answered_on": r["answered_on"]} if r.get("answered_on") else {})}
        if r.get("blind_facts"):
            unit.update(blind_facts=list(r["blind_facts"]), blind_why=str(r.get("blind_why") or ""))
        status = str(r.get("status") or "")
        if status != "answered" or not r.get("hits"):
            if status in _BLANK or status == "answered":
                out["blank"].append(dict(unit, status=_BLANK.get(status, "answered with no rows"), state=status,
                                         why=str(r.get("why") or ""), presence=r.get("presence") or {},
                                         coverage=r.get("coverage") or "UNKNOWN"))
            continue
        if status == "answered" and _baseline_blind(check, r):
            out["blank"].append(dict(unit, status=_BLANK["blind"], state=BASELINE_BLIND,
                                     why=str(r.get("blind_why") or "")))
            continue
        cols, rows = _rows(r)
        facts = {k[len(str(r.get('check'))) + 1:]: v for k, v in (r.get("facts") or {}).items()}
        rows = sorted(rows, key=_order)
        positive = dict(unit, hits=int(r.get("hits") or 0), facts=facts,
                        lines=[_line(x) for x in rows[:CITED_LINES]])
        out["positives"].append(positive)
        dated = [t for t in (_at(x) for x in rows) if t is not None]
        if dated:
            out["timeline"].append({"at": dated[0], "source": f"`{r.get('check')}` @ {r.get('id')}"
                                                              + (f" (on {task_kind.task_ref(task, r.get('check'))})"
                                                                 if task else ""),
                                    "stage": unit["stage"],
                                    "line": f"{len(rows)} row(s)" + (f", the last at {dated[-1]:%Y-%m-%d %H:%M:%S}"
                                                                     if dated[-1] != dated[0] else "")
                                    + " — its first line is under the positives"})
        primary = _is_primary_result(r, scope_sets)
        borne = []
        for d in declarations(check):
            n0 = len(out["cells"])
            bearing = _bear(d, check, r, unit, task, cols, rows, start, alert, readings, out, primary=primary, own=own)
            if bearing:
                borne.append({"decl": d, "rows": bearing, "history": reads_history(check, d.get("fact")),
                              "refs": [c["ref"] for c in out["cells"][n0:]]})
        held.append({"unit": unit, "check": check, "rows": rows, "borne": borne})
    _known_env_part(known, readings, alert, out, own)
    from agents import announced_work, backward_hunt, case_path
    earlier = backward_hunt.matrix_part(rec.get("backward"))
    out["readings"] += earlier["readings"]
    out["cells"] += earlier["cells"]
    out["timeline"] += _detection_lines(alert, own)
    out["timeline"].sort(key=lambda x: x["at"])
    extra = [h for h in out["readings"] if h["id"].startswith(f"{hypotheses.OPENED_PREFIX}-")]
    work = announced_work.read(known, held, alert, rec.get("window"))
    announced_work.settle(work, out, readings)
    ch = chain_score.score(held, alert, [*readings, *extra], out["cells"], rec.get("edges"), out["blank"], history_cut=start,
                           chain=attack_chains.chain_of_reason(alert, {}), known=known)
    out["cells"] += ch["cells"]
    linked = {b[k] for b in ch["bridges"]["verified"] for k in ("cause", "effect")}
    for c in out["cells"]:
        if (c.get("check") == _TRIGGER_CHECK_ID and c.get("weight_tier") == "E1"
                and c.get("event_ids") and set(c["event_ids"]) <= linked):
            c["chain_context"] = True
        if c["ref"] in ch["explained"]:
            c["explained"] = True
    out["scope"] = assess_scope(out, rec, hyps, alert, known)
    if extra:
        out["scope"]["new_readings"] = extra
    out["scope"]["chains"] = chain_score.summary(ch)
    out["scope"]["path"] = case_path.read(alert if isinstance(alert, dict) else {}, out, held, rec.get("edges"), readings)
    out["scope"]["work"] = work
    return out


def _exceeds_malicious_bearing(check: dict, r: dict) -> bool:
    for decl in declarations(check):
        if decl.get("reading") != "malicious" or decl.get("tests") != "support":
            continue
        fact = decl.get("fact")
        val = r.get("hits") if fact is None else (r.get("facts") or {}).get(f"{r.get('check')}.{fact}")
        if val is not None and _size(val) > float(decl.get("above") or 0):
            return True
    return False


def _baseline_blind(check: dict, r: dict) -> bool:
    """Whether every bearing of an answered unit — every fact, on a check that bears on none — is BLIND against an
    empty baseline (`checks._baseline_unseen`): its stage is blind, neither shown nor cleared."""
    blind = r.get("blind_facts") or {}
    bearing = [d for d in declarations(check) if d.get("reading")]
    return bool(blind) and (all(f"{r.get('check')}.{d.get('fact')}" in blind for d in bearing) if bearing
                            else not r.get("facts"))


def _scope_proof(got: dict, readings: list) -> dict:
    """Identify the exact result of this dispatch. Several checks or repeated attempts can
    share a stage and an entity. A witness cannot confer its status on any of them."""
    cells = [c for c in got.get("cells") or () if c.get("decides") and cites_a_line(c)]
    proof = {}
    for c in hypotheses.scope_witnesses(readings, cells):
        if c.get("check") == _TRIGGER_CHECK_ID or c.get("unit_index") is None:
            continue
        key = (c["unit_index"], c["check"], c.get("entity"), c.get("stage"))
        proof[key] = {k: c[k] for k in ("unit_index", "check", "mechanism", "weight_tier", "event_ids") if c.get(k) is not None}
    return proof


def _alert_tamper_texts(alert: dict) -> list[str]:
    if not isinstance(alert, dict):
        return []
    out: list[str] = []
    recs = [alert, *(m for m in (alert.get("campaign_member_alerts") or []) if isinstance(m, dict)),
            *entity_scope.triggering_events(alert)]
    for x in recs:
        if not isinstance(x, dict):
            continue
        for k in ("rule_id", "rule_description", "title", "alert_name", "cmd_line", "raw", "techniques", "mitre"):
            v = x.get(k)
            if v not in (None, "", [], {}):
                out.append(v if isinstance(v, str) else json.dumps(v, default=str))
    return out


def _tamper_in_result(r: dict) -> bool:
    if not isinstance(r, dict) or r.get("check") == "cloud.k8s_control_plane_baseline":
        return False
    if str(r.get("status") or "") != "answered" or not r.get("hits"):
        return False
    _cols, rows = _rows(r)
    extra = r.get("rows") or ()
    blob = " ".join([json.dumps(rows, default=str), json.dumps(extra, default=str), json.dumps(r.get("facts") or {}, default=str)])
    return bool(_TAMPER_RE.search(blob))


def _detect_tamper_veto(alert: dict, positives: list[dict], results: list | tuple = ()) -> bool:
    if any(_TAMPER_RE.search(text) for text in _alert_tamper_texts(alert)):
        return True
    if any(_tamper_in_result(r) for r in results or ()):
        return True
    for p in positives or ():
        if not isinstance(p, dict) or p.get("check") == "cloud.k8s_control_plane_baseline":
            continue
        blob = " ".join([json.dumps(p.get("lines") or [], default=str), json.dumps(p.get("facts") or {}, default=str)])
        if _TAMPER_RE.search(blob):
            return True
    return False


def _apply_tamper_to_bucket(b: dict, tamper_veto: bool) -> None:
    if not tamper_veto or not b["neg_items"]:
        return
    kept: list = []
    for cid, ns in b["neg_items"]:
        if not ns or ns <= _COMPROMISED_SELF_VANTAGES:
            b["blind_checks"].append({"check": cid, "status": "tamper-compromised-negative"})
        else:
            kept.append((cid, ns))
    b["neg_items"] = kept


def _apply_tamper_to_mech_bucket(mb: dict, tamper_veto: bool) -> None:
    if not tamper_veto or not mb["pre_neg"]:
        return
    kept: list = []
    for item in mb["pre_neg"]:
        if item["vantage"] == "self":
            mb["blind_checks"].append({"check": item["cid"], "status": "tamper-compromised-negative"})
        else:
            kept.append(item)
    mb["pre_neg"] = kept


def _witness_of(r: dict, check: dict, window_default: str) -> dict:
    p = r.get("presence") if isinstance(r.get("presence"), dict) else {}
    ent_p = p.get("entity") if isinstance(p.get("entity"), dict) else {}
    ent_recs = ent_p.get("records") if "records" in ent_p else p.get("records")
    answered = r.get("answered_on") if isinstance(r.get("answered_on"), dict) else {}
    win = str(r.get("window") or answered.get("window") or window_default or "")
    return {
        "check": str(r.get("check") or ""),
        "sources": [str(n) for n in (check.get("needs") or ()) if n],
        "observer_vantage": mechanisms.check_vantage(check),
        "entity_records": ent_recs,
        "source_records": p.get("records"),
        "window": win,
    }


def _presence_source_gap(sources_map: dict) -> bool:
    for info in sources_map.values():
        d = info if isinstance(info, dict) else {}
        if d.get("gap") or d.get("collection_gap") or d.get("records") == 0 or d.get("error") or d.get("unread"):
            return True
    return False


def _record_gap_hits(gaps: object, r: dict, needs: set[str]) -> bool:
    keys = {str(r.get("id") or ""), str(r.get("entity") or ""), *needs} - {""}
    if isinstance(gaps, (list, tuple, set)):
        return bool({str(x) for x in gaps if x} & keys)
    if isinstance(gaps, dict):
        return any(bool(gaps.get(k)) for k in keys)
    return False


def _positive_num(val: object) -> bool:
    if val is None or isinstance(val, bool):
        return False
    try:
        return float(val) > 0.0
    except (TypeError, ValueError):
        return False


def _coverage_below_one(val: object) -> bool:
    if val is None or isinstance(val, bool):
        return False
    try:
        return float(val) < 1.0
    except (TypeError, ValueError):
        return False


def _unit_has_collection_gap(r: dict, check: dict, rec: dict) -> bool:
    if r.get("collection_gap"):
        return True
    p = r.get("presence") if isinstance(r.get("presence"), dict) else {}
    if p.get("gap") or p.get("collection_gap") or p.get("gaps"):
        return True
    if _positive_num(p.get("dropped")) or _positive_num(p.get("missing_minutes")):
        return True
    if _coverage_below_one(p.get("coverage_ratio")):
        return True
    if isinstance(p.get("sources"), dict) and _presence_source_gap(p["sources"]):
        return True
    needs = {str(n) for n in (check.get("needs") or ()) if n}
    return _record_gap_hits(rec.get("collection_gaps"), r, needs)


def _merge_alias_set(out: dict[str, set[str]], keys: list[str], vals: list[str]) -> None:
    clean = {v.strip().casefold() for v in vals if isinstance(v, str) and v.strip()}
    if not clean:
        return
    for k in keys:
        if k:
            out.setdefault(k, set()).update(clean)


def _known_host_aliases(rec: dict, alert: dict) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    entries = [e for e in (rec.get("entries") or ()) if isinstance(e, dict)]
    for e in entries:
        if e.get("kind") == "host":
            names = checks.names_of(e, entries)
            _merge_alias_set(out, [str(e.get("id") or ""), str(e.get("value") or "").strip().casefold()], names)
    for r in rec.get("results") or ():
        if isinstance(r, dict) and r.get("kind") == "host":
            raw_names = list(r.get("known_names") or ()) + list(r.get("names") or ()) + [str(r.get("entity") or "")]
            _merge_alias_set(out, [str(r.get("id") or ""), str(r.get("entity") or "").strip().casefold()], raw_names)
    a = alert if isinstance(alert, dict) else {}
    host = str(a.get("hostname") or "").strip()
    if host:
        extra = [host, str(a.get("device_ip") or ""), str(a.get("host_ip") or ""),
                 str(a.get("fqdn") or ""), str(a.get("host_fqdn") or "")]
        extra += [str(x) for x in (a.get("host_aliases") or ()) if x]
        _merge_alias_set(out, [host.casefold()], extra)
    return out


def _unit_partial_entity_alias(r: dict, aliases_by_key: dict[str, set[str]]) -> bool:
    if str(r.get("kind") or "") != "host":
        return False
    eid = str(r.get("id") or "")
    ent = str(r.get("entity") or "").strip().casefold()
    known = set(aliases_by_key.get(eid) or ()) | set(aliases_by_key.get(ent) or ())
    if len(known) < 2:
        return False
    if isinstance(r.get("queried_names"), (list, tuple, set)):
        asked = {str(x).strip().casefold() for x in r["queried_names"] if str(x).strip()} & known
        return len(asked) <= 1
    stmt = str(r.get("statement") or "").casefold()
    if stmt:
        asked = {nm for nm in known if nm and nm in stmt}
        return len(asked) <= 1
    unit_names = {str(x).strip().casefold() for x in (r.get("names") or ()) if str(x).strip()} & known
    return bool(unit_names) and len(unit_names) <= 1


def _baseline_entries(got: dict, known, readings: list) -> list[dict]:
    entries: list[dict] = []
    benign_ids = {str(h["id"]) for h in readings if hypotheses._benign(h.get("benign"))}
    for m in (known.get("matched") or []) if isinstance(known, dict) else []:
        if isinstance(m, dict) and m.get("result") == known_env.PASS:
            entries.append({
                "tier": "BASELINE_CONSISTENT",
                "source": "known_env",
                "id": f"{KE_READING}{m.get('id')}",
                "cause": str(m.get("cause") or ""),
            })
    for c in got.get("cells") or []:
        hyp_id = str(c.get("hypothesis") or "")
        if (hyp_id in benign_ids or hyp_id.startswith(KE_READING)) and c.get("cell") in (hypotheses.CONSISTENT, hypotheses.SURVIVED):
            entries.append({
                "tier": "BASELINE_CONSISTENT",
                "source": str(c.get("check") or ""),
                "id": hyp_id,
                "stage": str(c.get("stage") or ""),
            })
    return entries


def _retained_triggers(alert: dict, got: dict) -> list[dict]:
    reasons = sop_dag.dual_use_lifecycle_reasons(alert if isinstance(alert, dict) else {})
    trigger_pos = [p for p in got.get("positives") or [] if p.get("check") == _TRIGGER_CHECK_ID]
    if trigger_pos and f"check:{_TRIGGER_CHECK_ID}" not in reasons:
        reasons.append(f"check:{_TRIGGER_CHECK_ID}")
    if not reasons:
        return []
    a = alert if isinstance(alert, dict) else {}
    entity = str(a.get("hostname") or entity_scope.alert_anchor(a) or "")
    rule_id = str(a.get("rule_id") or a.get("alert_type") or "")
    return [{"entity": entity, "rule_id": rule_id, "reasons": reasons}]


def _entity_post_clean(eid: str, buckets: dict) -> bool:
    for (beid, _stage), b in buckets.items():
        if beid == eid and (b["blind_checks"] or b["pos_checks"]):
            return False
    items = [(st, cid, ns) for (beid, st), b in buckets.items() if beid == eid for cid, ns in b["neg_items"]]
    exec_cids = {cid for st, cid, _ in items if st in {"TA0002", "TA0003", "TA0004"}}
    ext_cids = {cid for _st, cid, ns in items if bool(ns - _COMPROMISED_SELF_VANTAGES)}
    all_cids = {cid for _st, cid, _ in items}
    all_vantages = {v for _st, _cid, ns in items for v in ns}
    return bool(exec_cids and ext_cids and len(all_cids) >= 2 and len(all_vantages) >= 2)


def _candidate_post_entities(buckets: dict, retained: list[dict]) -> set[str]:
    all_eids = {eid for (eid, _st) in buckets if eid}
    targets = {str(t.get("entity") or "") for t in (retained or ()) if t.get("entity")}
    matched = {eid for (eid, _st), b in buckets.items() if eid and (eid in targets or str(b.get("entity") or "") in targets)}
    return matched if matched else all_eids


def _has_post_corroboration(buckets: dict, retained: list[dict], tamper_veto: bool) -> bool:
    if tamper_veto:
        return False
    cands = _candidate_post_entities(buckets, retained)
    return bool(cands) and all(_entity_post_clean(eid, buckets) for eid in cands)


def _alert_entities(alert: dict, assets_only: bool = False) -> set:
    """The alert's own entity values, case-folded: the pivots a neighbourhood asks about (`entity_scope._pivots`, one
    rule for every agent) over its record (and the case's record under a dispatch payload's `alert`) and the events
    its detection named (`event_outcome.triggering_events`). Never the bridge's lookback that stands in for an
    anomaly's or a UEBA deviation's events, nor a campaign member's: a negative on a peer the lookback named, or on
    another member's host, is no negative on this alert's entity.

    `assets_only`: the asset acted on alone — the host the record is about and a destination address inside the
    estate (`_is_asset_pivot`); never the source address nor the account, which may be the attacker's own."""
    a = alert if isinstance(alert, dict) else {}
    recs = [a] + ([a["alert"]] if isinstance(a.get("alert"), dict) else [])
    out: set = set()
    for rec in [*recs, *(e for r in recs for e in event_outcome.triggering_events(r))]:
        if isinstance(rec, dict):
            out |= {value.casefold() for f, value in entity_scope._pivots({"tenant_id": a.get("tenant_id"), **rec})
                    if not assets_only or _is_asset_pivot(f, value)}
    return out


def _is_asset_pivot(field: str, value: str) -> bool:
    """A pivot naming the asset acted on: the affected host, or a destination address of the estate's own
    (`deobfuscate.is_public_address`, its one owner: an outbound attempt's destination is the attacker's server, and
    the documentation and benchmark ranges this platform's scenarios give the outside are outside here too)."""
    return field == "hostname" or field == "dst_ip" and not deobfuscate.is_public_address(value)


def _later_stages(alert: dict, retained: list, *, past_all: bool = False) -> frozenset | None:
    """The stages that follow the alert's own: after a retained lifecycle trigger, every stage of what runs once a
    service or runner restarts (`_POST_RESTART_STAGES`); else the tactics after the alert's earliest, in the order an
    intrusion moves through them, or with `past_all` after its latest (a stage the alert itself names is its own,
    never one that followed it). None when the alert's stage is unknown: nothing can then be said to follow it."""
    if retained:
        return _POST_RESTART_STAGES
    order = {t: i for i, t in enumerate(attack_chains.TACTIC_ORDER)}
    own = [order[t] for t in attack_chains.tactics_of(alert if isinstance(alert, dict) else {}) if t in order]
    if not own:
        return None
    last = max(own) if past_all else min(own)
    return frozenset(t for t, i in order.items() if i > last)


def _names_alert_entity(value, ents: set) -> bool:
    """Whether a unit's entity is one the alert names: the same value, or the same host where one side gives its short
    name and the other its full one (`web01` is `web01.prod`; `web01.dev` is not `web01.prod`; an address is never
    cut)."""
    v = str(value or "").strip().casefold()
    if not v or v in ents:
        return bool(v)
    if re.fullmatch(r"[0-9a-f.:]+", v):
        return False
    return v.split(".", 1)[0] in ents if "." in v else any(e.split(".", 1)[0] == v for e in ents)


def _on_entity(buckets: dict, ents: set, stages) -> list:
    """The buckets of `stages` whose entity is one the alert itself names."""
    return [b for (_eid, stage), b in buckets.items() if stage in stages and _names_alert_entity(b["entity"], ents)]


def _checked_clean(b: dict) -> bool:
    """A stage a check answered negative on, with nothing positive, unexplained or blind beside it. History alone
    (`benign_only`: seen before, baseline, known-environment rows) is never a negative: it may support a benign
    reading, never clear a malicious one."""
    return bool(b["neg_items"]) and not (b["pos_checks"] or b["other_answered"] or b["blind_checks"])


def _every_stage_clean(buckets: dict, ents: set, stages) -> bool:
    """Whether every one of `stages` has, on the alert's own entity, a stage a check answered negative on
    (`_checked_clean`). A stage no check asked about is missing data, never clean; no stage at all is nothing shown."""
    return bool(stages) and all(any(_checked_clean(b) for b in _on_entity(buckets, ents, {stage})) for stage in stages)


def _every_stage_answered(buckets: dict, ents: set, stages) -> bool:
    """Whether every one of `stages` has, on the alert's own entity, a check that answered there: rows read as
    malicious, a tested negative, or rows no reading explained. The answer `_every_stage_clean` asks of a negative,
    asked of any answer: a stage no check asked about, or one only blind units or history reached, is missing data;
    an unknown stage (None) or no stage at all is nothing shown."""
    return bool(stages) and all(any(b["pos_checks"] or b["neg_items"] or b["other_answered"]
                                    for b in _on_entity(buckets, ents, {stage})) for stage in stages)


def _post_checked_clean(buckets: dict, ents: set, retained: list, tamper_veto: bool) -> bool:
    """Whether what runs once a service or runner restarts was checked clean, the one rule `never_benign_dismissal`
    reads: every post-restart stage has, on the alert's own entity, a stage a check answered negative on
    (`_every_stage_clean`; history alone never counts), and those negatives are corroborated per entity from a vantage
    outside the host with no tamper indicator (`_has_post_corroboration`). Neither half alone clears it."""
    return (bool(retained) and _every_stage_clean(buckets, ents, _POST_RESTART_STAGES)
            and _has_post_corroboration(buckets, retained, tamper_veto))


def _trigger_verdict(
    confirmed: list[dict],
    ruled_out: list[dict],
    blind_spots: list[dict],
    baseline: list[dict],
    retained: list[dict],
    alert: dict,
    buckets: dict,
    tamper_veto: bool = False,
) -> tuple[str, bool]:
    """The trigger's assessment and whether a benign dismissal is barred. Contained needs every
    event the detection itself names refused (`event_outcome.all_refused` with `own_only`: never its lookback), no
    tamper indicator, no blind unit, and a corroborated negative (`ruled_out`) on the asset the alert acted on (its
    affected host or an internal destination, `_alert_entities` with `assets_only`; never the attacker's source
    address nor the account) at a stage
    after every one the alert's rule names (after its LATEST tactic), with nothing positive at those stages: a
    negative at a stage the alert itself names says nothing happened there, never that nothing followed, and one
    vantage on the host the attacker may hold is no corroboration. Benign operational needs a baseline match, a negative check on every later stage of that entity
    (`_later_stages`: after a lifecycle trigger, every post-restart stage; a stage no check asked about is missing
    data) and the per-entity corroboration of `_has_post_corroboration`. A record with no check, or only units that
    answered nothing, is UNVERIFIED_TELEMETRY_GAP."""
    ents, assets = _alert_entities(alert), _alert_entities(alert, assets_only=True)
    later = _later_stages(alert, retained)
    past_all = _later_stages(alert, retained, past_all=True)
    later_units = _on_entity(buckets, ents, past_all) if past_all is not None else []
    post_checked_clean = _post_checked_clean(buckets, ents, retained, tamper_veto)
    never_dismiss = bool(
        retained and (confirmed or bool(blind_spots) or not post_checked_clean)
    )
    if confirmed:
        return "CONFIRMED_MALICIOUS", never_dismiss
    if never_dismiss:
        return "UNVERIFIED_TELEMETRY_GAP", True
    if (event_outcome.all_refused(alert if isinstance(alert, dict) else {}, own_only=True) and not tamper_veto
            and not blind_spots and past_all is not None and not any(b["pos_checks"] for b in later_units)
            and any(r["stage"] in past_all and _names_alert_entity(r["entity"], assets) for r in ruled_out)):
        return "CONTAINED_OR_BLOCKED_ATTEMPT", False
    if (baseline and not blind_spots and _every_stage_clean(buckets, ents, later)
            and _has_post_corroboration(buckets, retained, tamper_veto)):
        return "BENIGN_OPERATIONAL", False
    return "UNVERIFIED_TELEMETRY_GAP", False


def _any_check_answered(rec: dict) -> bool:
    """Whether any check other than the lifecycle trigger's own (the alert itself) answered on the record: a negative,
    or rows. Units that answered nothing (blind, no record, unprobed, skipped) do not count."""
    return any(isinstance(r, dict) and str(r.get("check") or "") != _TRIGGER_CHECK_ID
               and r.get("status") in checks._ANSWERED for r in rec.get("results") or [])


def _new_stage_bucket(r: dict, entity_id: str, stage: str) -> dict:
    return {
        "entity": str(r.get("entity") or entity_id),
        "id": entity_id,
        "kind": str(r.get("kind") or ""),
        "stage": stage,
        "pos_checks": [],
        "neg_items": [],
        "blind_checks": [],
        "other_answered": [],
        "benign_only": False,
    }


def _new_mech_bucket(r: dict, entity_id: str, mech: str, stage: str) -> dict:
    meta = mechanisms.MECHANISMS.get(mech) or {}
    st = stage or str(meta.get("stage") or "")
    return {
        "entity": str(r.get("entity") or entity_id),
        "id": entity_id,
        "kind": str(r.get("kind") or ""),
        "mechanism": mech,
        "mechanism_label": str(meta.get("label") or mech),
        "stage": st,
        "stage_name": attack_chains.TACTIC_NAMES.get(st, st),
        "pos_checks": [],
        "pre_neg": [],
        "blind_checks": [],
        "other_answered": [],
    }


def _ingest_scope_unit(index: int, r: dict, ctx: dict, buckets: dict, mech_buckets: dict) -> None:
    cid = str(r.get("check") or "")
    check = checks.check_named(cid)
    stage = str(declaration(check).get("stage") or check.get("stage") or "")
    mech = str(check.get("mechanism") or "")
    role = str(check.get("proof_role") or "")
    entity_id = str(r.get("id") or r.get("entity") or "")
    key = (entity_id, stage)
    b = buckets.setdefault(key, _new_stage_bucket(r, entity_id, stage))
    mb = mech_buckets.setdefault((entity_id, mech), _new_mech_bucket(r, entity_id, mech, stage)) if mech else None
    status = str(r.get("status") or "")
    if status == "negative" and (r.get("check"), r.get("id")) in ctx["bare"]:
        status = checks.UNPROBED
    if status == "answered" and _baseline_blind(check, r):
        b["blind_checks"].append({"check": cid, "status": BASELINE_BLIND})
        if mb is not None and role == "precondition":
            mb["blind_checks"].append({"check": cid, "status": BASELINE_BLIND})
        return
    if status == "negative":
        needs = frozenset(str(n) for n in (check.get("needs") or ()) if n)
        b["neg_items"].append((cid, needs))
        if mb is not None and role == "precondition":
            mb["pre_neg"].append({
                "cid": cid,
                "sources": needs,
                "vantages": mechanisms.check_vantages(check),
                "vantage": mechanisms.check_vantage(check),
                "witness": _witness_of(r, check, ctx["window"]),
                "gap": _unit_has_collection_gap(r, check, ctx["rec"]),
                "partial_alias": _unit_partial_entity_alias(r, ctx["aliases"]),
            })
        return
    if status in _BLIND_STATES:
        b["blind_checks"].append({"check": cid, "status": status})
        if mb is not None and role == "precondition":
            mb["blind_checks"].append({"check": cid, "status": status})
        return
    if status != "answered" or not r.get("hits"):
        return
    proof = ctx["proof"].get((index, cid, entity_id, stage))
    if proof and _rows(r)[1]:
        b["pos_checks"].append(cid)
        b.setdefault("witnesses", []).append(dict(proof, task_id=r.get("task_id"), answered_on=r.get("answered_on")))
        if mb is not None:
            mb["pos_checks"].append(cid)
        return
    if cid != _TRIGGER_CHECK_ID and index in ctx["candidates"]:
        ctx["pending"].append({"id": entity_id, "stage": stage, "check": cid, "unit_index": index})
        b["other_answered"].append(cid)
        if mb is not None:
            mb["other_answered"].append(cid)
        return
    is_below = index in ctx["below"]
    is_benign_hist = cid != _TRIGGER_CHECK_ID and "benign" in readings_of(check) and not _exceeds_malicious_bearing(check, r)
    if is_below or is_benign_hist:
        b["benign_only"] = True
        return
    if cid != _TRIGGER_CHECK_ID:
        b["other_answered"].append(cid)
        if mb is not None:
            mb["other_answered"].append(cid)


def _classify_mech_bucket(mb: dict, tamper_veto: bool, ruled_out: list, single_neg: list) -> None:
    _apply_tamper_to_mech_bucket(mb, tamper_veto)
    if mb["pos_checks"] or not mb["pre_neg"] or mb["other_answered"]:
        return
    neg_names = sorted(dict.fromkeys(x["cid"] for x in mb["pre_neg"]))
    src_vantages = sorted({v for x in mb["pre_neg"] for v in x["sources"]})
    obs_vantages = sorted({x["vantage"] for x in mb["pre_neg"]})
    witnesses = [x["witness"] for x in mb["pre_neg"]]
    has_multi = len(neg_names) >= 2 and mechanisms.has_corroborating_vantages([x["vantages"] for x in mb["pre_neg"]])
    has_gap = any(x["gap"] for x in mb["pre_neg"])
    has_alias = any(x["partial_alias"] for x in mb["pre_neg"])
    downgraded = "collection-gap" if has_gap else ("partial-entity-alias" if has_alias else "")
    base = {
        "entity": mb["entity"],
        "id": mb["id"],
        "kind": mb["kind"],
        "mechanism": mb["mechanism"],
        "mechanism_label": mb["mechanism_label"],
        "stage": mb["stage"],
        "stage_name": mb["stage_name"],
        "checks": neg_names,
        "vantages": src_vantages,
        "observer_vantages": obs_vantages,
        "witnesses": witnesses,
    }
    if has_multi and not mb["blind_checks"] and not downgraded:
        ruled_out.append({"tier": "CORROBORATED_NEGATIVE", **base})
        return
    if downgraded:
        base["downgraded_why"] = downgraded
    single_neg.append({"tier": "SINGLE_NEGATIVE", **base})


def _append_retained_timeline(got: dict, alert: dict, retained: list[dict]) -> None:
    if not retained:
        return
    t_alert = _at(alert if isinstance(alert, dict) else {})
    if t_alert is None:
        return
    if any(str(x.get("source") or "").startswith(("the alert", "trigger ")) for x in got.get("timeline") or []):
        return
    got.setdefault("timeline", []).append({
        "at": t_alert,
        "source": f"trigger `{retained[0].get('rule_id') or 'lifecycle'}`",
        "stage": "TA0003",
        "line": f"dual-use trigger retained on `{retained[0].get('entity')}` ({', '.join(retained[0]['reasons'])})",
    })
    got["timeline"].sort(key=lambda x: x["at"])


SCOPE_UNKNOWN = "not asked, machine UNKNOWN"


def _unscoped_accounts(rec: dict) -> list:
    """One blind spot per account the run did not ask because the case names no machine for it (the record's
    `unscoped`): nothing was read of it, so it is a gap of the scope — it holds a dismissal back whatever its
    stage, and is no cell, for or against any reading."""
    by: dict = {}
    for u in rec.get("unscoped") or ():
        by.setdefault((str(u.get("id")), str(u.get("entity"))), []).append(str(u.get("check")))
    return [{"tier": "BLIND_OR_NO_LOGS", "entity": value, "id": eid, "kind": "user", "stage": "", "stage_name": "",
             "checks": [{"check": "", "status": SCOPE_UNKNOWN}],
             "note": (f"one machine's account and the case names no machine for it: {len(dict.fromkeys(cids))} "
                      f"check(s) not asked ({', '.join(dict.fromkeys(cids))}) — name the host it was seen on")}
            for (eid, value), cids in by.items()]


def _own_stages(alert: dict) -> list:
    """The stages of the alert's own detection (`attack_chains.stages_of`); of a vendor's verdict, whose alert declares
    none, the ones the vendor's record names: Falco tags its rule `mitre_<tactic>`."""
    tags = [t for e in event_outcome.triggering_events(alert) for d in source_systems.record_docs(e)
            if isinstance(d.get("tags"), list) for t in d["tags"] if str(t).startswith("mitre_")]
    return attack_chains.stages_of(alert) or [
        c for c in attack_chains.TACTIC_ORDER if c in {attack_chains.tactic_code(t[len("mitre_"):]) for t in tags}]


def _needed_stages(readings, alert: dict) -> frozenset | None:
    """The stages this case's attack readings need the logs of: those they claim, and the own of the alert and of each
    alert a campaign joined to it. None when that is not known: one of these alerts declares no stage, no reading is an
    attack, or an attack reading claims none. The backward hunt's pair (`entry`) and a seed ask nothing of the alert, so
    neither is read here."""
    attack = [[*(h.get("stages") or ()), *(h.get("stages_dropped") or ())] for h in readings if not hypotheses._benign(h.get("benign")) and not h.get("entry")
              and not hypotheses.is_seed(h["id"])]
    a = alert if isinstance(alert, dict) else {}
    own = [_own_stages(x) for x in (a, *(a.get("campaign_member_alerts") or ())) if isinstance(x, dict)]
    return frozenset().union(*own, *attack) if attack and all(attack) and all(own) else None


def _holds_dismissal(b: dict, needed: frozenset | None) -> bool:
    """Whether what is blind in this stage of an entity holds a dismissal back: an attack reading needs the stage
    (`needed`), on whatever entity it was asked, or a check of it was not run or not answered, which is no missing log.
    A check that declares no stage is needed by no reading: the catalogue lets none bear on one (`problems`). Not
    knowing what is needed, everything is."""
    if needed is None or not b["entity"]:
        return True
    if any(c["status"] not in _SOURCE_ABSENT or not checks.check_named(c["check"]) for c in b["blind_checks"]):
        return True
    return b["stage"] in needed


def assess_scope(got: dict, record: dict, hyps, alert: dict, known=None) -> dict:
    """Classify per-(entity, mechanism) precondition coverage + per-(entity, stage) confirmed/blind scope,
    retain dual-use causal triggers, and compute the 2-axis Trigger Assessment + Blast-Radius Scope Map."""
    rec = record if isinstance(record, dict) else {}
    all_readings = [
        *(h for h in hyps or [] if isinstance(h, dict) and h.get("id")),
        *(h for h in got.get("readings") or [] if isinstance(h, dict) and h.get("id")),
    ]
    below_keys = {b.get("unit_index") for b in got.get("blank") or () if b.get("state") == "below"}
    attack = {h["id"] for h in all_readings if not hypotheses._benign(h.get("benign"))}
    candidates = {u.get("unit_index") for u in got.get("undecided") or ()
                  if u.get("reading") == "malicious" and u.get("tests") == "support"}
    candidates.update(c.get("unit_index") for c in got.get("cells") or ()
                      if c.get("hypothesis") in attack and c.get("tests") == "support" and not c.get("announced"))
    tamper_veto = _detect_tamper_veto(alert if isinstance(alert, dict) else {}, got.get("positives") or [],
                                      rec.get("results") or ())
    ctx = {
        "rec": rec,
        "window": str(rec.get("window") or ""),
        "bare": {(x.get("check"), x.get("id")) for x in checks.unprobed(rec)},
        "proof": _scope_proof(got, all_readings),
        "candidates": candidates,
        "pending": [],
        "below": below_keys,
        "aliases": _known_host_aliases(rec, alert),
    }
    buckets: dict[tuple[str, str], dict] = {}
    mech_buckets: dict[tuple[str, str], dict] = {}
    for index, r in enumerate(rec.get("results") or []):
        if isinstance(r, dict) and r.get("status") != "skipped":
            _ingest_scope_unit(index, r, ctx, buckets, mech_buckets)

    confirmed: list[dict] = []
    blind_spots: list[dict] = []
    needed = _needed_stages(all_readings, alert)
    for (_eid, stage), b in sorted(buckets.items()):
        _apply_tamper_to_bucket(b, tamper_veto)
        sname = attack_chains.TACTIC_NAMES.get(stage, stage)
        if b["pos_checks"]:
            confirmed.append({"entity": b["entity"], "id": b["id"], "kind": b["kind"],
                              "stage": stage, "stage_name": sname, "checks": sorted(dict.fromkeys(b["pos_checks"])),
                              "witnesses": b["witnesses"]})
        if b["blind_checks"]:
            blind_spots.append({"tier": "BLIND_OR_NO_LOGS", "entity": b["entity"], "id": b["id"],
                                "kind": b["kind"], "stage": stage, "stage_name": sname, "checks": b["blind_checks"],
                                "holds_dismissal": _holds_dismissal(b, needed)})

    ruled_out: list[dict] = []
    single_neg: list[dict] = []
    for _mkey, mb in sorted(mech_buckets.items()):
        _classify_mech_bucket(mb, tamper_veto, ruled_out, single_neg)

    blind_spots += _unscoped_accounts(rec)
    if not blind_spots and not _any_check_answered(rec):
        blind_spots.append({"tier": "BLIND_OR_NO_LOGS", "entity": "", "id": "", "kind": "", "stage": "",
                            "stage_name": "", "checks": [{"check": "", "status": checks.NO_UNIT}],
                            "note": "no check ran"})
    baseline = _baseline_entries(got, known, all_readings)
    retained = _retained_triggers(alert, got)
    _append_retained_timeline(got, alert, retained)
    assessment, never_dismiss = _trigger_verdict(
        confirmed, ruled_out, blind_spots, baseline, retained, alert, buckets, tamper_veto=tamper_veto
    )
    if ctx["pending"] and not confirmed:
        assessment = "UNVERIFIED_TELEMETRY_GAP"
        never_dismiss = True
    return {
        "pending_scope": ctx["pending"],
        "trigger_assessment": assessment,
        "never_benign_dismissal": never_dismiss,
        "tamper_veto": tamper_veto,
        "confirmed_scope": confirmed,
        "ruled_out_channels": ruled_out,
        "single_negative_channels": single_neg,
        "unverified_blind_spots": blind_spots,
        "baseline_consistent": baseline,
        "retained_causal_triggers": retained,
        "later_stages_answered": _every_stage_answered(buckets, _alert_entities(alert),
                                                       _later_stages(alert, retained, past_all=True)),
    }


def _image_repo(img: object) -> str:
    """Return image name/registry stripped of `:tag` or `@sha256:...` digest so normal tag bumps do not count as drift."""
    s = str(img or "").strip().lower()
    if not s:
        return ""
    if "@sha256:" in s:
        s = s.split("@sha256:", 1)[0]
    last_slash = s.rfind("/")
    colon = s.rfind(":")
    return s[:colon] if colon > last_slash else s


def _image_repos(img: object) -> set[str]:
    return {repo for part in str(img or "").split("|") if (repo := _image_repo(part))}


def _has_real_context_drift(rows: list, start) -> bool:
    """True when `deployment_context_drift` window rows introduce a new actor, new src_ip, or new image repo."""
    ws = entity_scope.parse_ts(start)
    if ws is None:
        return True
    base = [r for r in rows if (t := entity_scope.parse_ts(r.get("first_seen"))) is not None and t < ws]
    win = [r for r in rows if (t := entity_scope.parse_ts(r.get("first_seen"))) is not None and t >= ws]
    if not base or not win:
        return bool(base and win)
    base_ips = {str(r.get("src_ip") or "").strip().lower() for r in base if r.get("src_ip")}
    base_users = {str(r.get("user_key") or r.get("user_name") or "").strip().lower()
                  for r in base if r.get("user_key") or r.get("user_name")}
    base_repos = {repo for r in base for repo in _image_repos(r.get("image"))}
    for r in win:
        ip = str(r.get("src_ip") or "").strip().lower()
        usr = str(r.get("user_key") or r.get("user_name") or "").strip().lower()
        win_repos = _image_repos(r.get("image"))
        if (ip and ip not in base_ips) or (usr and usr not in base_users) or bool(win_repos - base_repos):
            return True
    return False


def _bear(d: dict, check: dict, r: dict, unit: dict, task, cols, rows, start, alert, readings, out: dict,
          *, primary: bool = True, own: dict | None = None) -> list | None:
    """One bearing `d` of an answered check's unit `r`: a cell on each ranked reading of its side from rows past the
    alert, or from the alert's own on a bearing declared `alone`, else an undecided row for Kira, else a blank below its
    bearing. Returns the rows it bore on (`chain_score` reads which side each row stands on), None when it bore on none."""
    if not d.get("reading"):
        return None
    fact = d["fact"]
    if f"{r.get('check')}.{fact}" in (r.get("blind_facts") or {}):
        out["blank"].append(dict(unit, status=_BLANK["blind"], state=BASELINE_BLIND, why=str(r.get("blind_why") or "")))
        return None
    value = r["hits"] if fact is None else (r.get("facts") or {}).get(f"{r.get('check')}.{fact}")
    said = f"{fact or 'rows'}={json.dumps(value, default=str, ensure_ascii=False)}"
    if value is None or _size(value) <= float(d["above"] or 0):
        out["blank"].append(dict(unit, status="below its bearing", state="below",
                                 why=f"{said}, not above {d['above']}"))
        return None
    if r.get("check") == "container.deployment_context_drift":
        bw = (r.get("facts") or {}).get("container.deployment_context_drift.baseline_writes")
        if (bw is not None and _size(bw) <= 0) or (rows and not _has_real_context_drift(rows, start)):
            out["blank"].append(dict(unit, status="below its bearing", state="below",
                                     why=f"{said}, routine tag bump or zero baseline_writes={json.dumps(bw, default=str)}"))
            return None
    bearing = (r.get("bearing_rows") or {}).get(f"{r.get('check')}.{fact}") or (
        _bearing_rows(check, fact, rows, start, d["above"]) if rows else [])
    witnesses = []
    place = (hypotheses.place_rows({"columns": cols, "rows": bearing}, alert, witnesses=witnesses, own=own)
             if bearing else {"beyond": None, "before": None, "after": None})
    beyond = place["beyond"]
    cited = witnesses or bearing
    cites = {"task_id": task, "lines": [_line(x) for x in cited[:CITED_LINES]],
             "more": max(0, len(cited) - CITED_LINES)}
    alone = d["alone"] and bool(bearing)
    if not beyond and not alone:
        out["undecided"].append(dict(unit, reading=d["reading"], tests=d["tests"], said=said, rows=len(bearing),
                                     beyond=beyond, cites=cites))
        return bearing
    name = attack_chains.TACTIC_NAMES.get(d["stage"], d["stage"])
    history = reads_history(check, fact)
    wt = str(d.get("weight_tier") or "")
    w_val = WEIGHT_TIERS.get(wt, 2 if d["reading"] == "malicious" else 1)
    ids = sorted({str(x["event_id"]) for x in cited}) if all(x.get("event_id") for x in cited) else []
    takers = _takers(d, readings)
    if not takers and d["reading"] == "malicious" and d["tests"] == "support" and d["stage"] and not history:
        takers = _stage_reading(d["stage"], name, unit, readings, out)
    for h in takers:
        c = hypotheses.column(f"check `{r.get('check')}` @ {r.get('id')} — {name} ({d['stage']}), {said}"
                              + (f", on {task_kind.task_ref(task, r.get('check'))}" if task else ""),
                              str(h["id"]), d["tests"], hypotheses.ANSWERED, len(bearing), beyond,
                              weight=w_val, weight_tier=wt, primary=primary, place=place, history=history, alone=alone)
        out["cells"].append(dict(c, by="code", stage=d["stage"], check=r.get("check"), entity=r.get("id"),
                                 unit_index=unit["unit_index"], mechanism=d.get("mechanism"), cites=cites, **({"event_ids": ids} if ids else {})))
    return bearing


def _takers(d: dict, readings) -> list:
    """A staged attack check belongs to the readings predicting it, then to unscoped ones.
    When all readings predict different stages the observation opens its own reading."""
    side = [h for h in readings or () if isinstance(h, dict) and _side(h) == d["reading"]]
    if d["reading"] == "benign":
        return side
    stage = str(d.get("stage") or "")
    claim = [h for h in side if stage and stage in (h.get("stages") or ())]
    bare = [h for h in side if not h.get("stages")] if stage else []
    return (claim or bare) if stage else side


def _stage_reading(stage, name, unit, readings, out):
    """Retain unexpected activity as an alternative, without crediting the planner's other causes."""
    if not any(_side(h) == "malicious" and not hypotheses.is_seed(h["id"]) for h in readings):
        return []
    hid = f"{hypotheses.OPENED_PREFIX}-{stage}"
    row = {"id": hid, "benign": False, "stages": [stage],
           "claim": f"Test whether this incident includes {name} ({stage}) outside the initial hypotheses",
           "opened_by": f"check `{unit['check']}` on {unit['id']}"}
    if not any(h["id"] == hid for h in out["readings"]):
        out["readings"].append(row)
    return [row]


def _readings_line(hyps, g: dict) -> str:
    every = [*(hyps or []), *(g.get("readings") or [])]
    return "Readings: " + ("; ".join(f"{h['id']} ({'benign' if hypotheses._benign(h.get('benign')) else 'malicious'})"
                                     f" — {hypotheses._text(h.get('claim'))}"
                                     for h in every if isinstance(h, dict) and h.get("id")) or "none ranked")


def _cell_lines(g: dict) -> list:
    cells = g.get("cells") or []
    out = [f"Cells code filled — rows past the events that raised the alert"
           f"{', or a line its check declares proof by itself' if any(c.get('alone') for c in cells) else ''} ({len(cells)}):"]
    for c in cells:
        more = len(c["cites"]["lines"]) - 1 + c["cites"]["more"]
        out.append(f"- {c['hypothesis']} {c['cell']} ← {c['ref']}: {c['rows']} row(s), "
                   + (hypotheses.alone_said(c) if c.get("alone") else f"{c['beyond']} past the alert")
                   + "".join(f"; line: `{ln}`" for ln in c["cites"]["lines"][:1])
                   + (f" (+{more} more on {c['cites'].get('where') or 'the task'})" if more > 0 else ""))
    return out + ([] if cells else ["- none"])


def _undecided_lines(g: dict) -> list:
    und = g.get("undecided") or []
    out = [f"Cells code could not decide — rows it cannot tell from the alert's own events; say which reading "
           f"each bears on, and why ({len(und)}):"]
    for u in und:
        stage = attack_chains.TACTIC_NAMES.get(u["stage"], u["stage"])
        out.append(f"- `{u['check']}` @ {u['id']} {u['kind']} `{u['entity']}`" + (f" — {stage}" if stage else "")
                   + f", declared to {u['tests']} the {u['reading']} reading: {u['said']}, {u['rows']} row(s)"
                   + (f", on {task_kind.task_ref(u['task_id'], u['check'])}" if u.get("task_id") else "")
                   + "".join(f"; line: `{ln}`" for ln in u["cites"]["lines"][:1]))
    return out + ([] if und else ["- none"])


def _blank_lines(g: dict) -> list:
    bore = {(c.get("check"), c.get("entity")) for c in g.get("cells") or []}
    blank = [b for b in g.get("blank") or [] if b.get("state") != "below" or (b["check"], b["id"]) not in bore]
    by: dict = {}
    for b in blank:
        by.setdefault(b["status"], {}).setdefault(b["check"], []).append(str(b["id"]))
    out = [f"Blank — never for or against any reading ({len(blank)}): "
           + (" · ".join(f"{st} {sum(len(v) for v in cs.values())}: "
                         + ", ".join(f"`{c}` ({', '.join(dict.fromkeys(ids))})" for c, ids in cs.items())
                         for st, cs in by.items()) or "none")]
    return out + [f"- {b['status']} · `{b['check']}` @ {b['id']} {b['kind']} `{b['entity']}` — {b['why']}" for b in blank
                  if b["status"] in ("refused", "void", "failed") and b.get("why")]


def task_of(finding, tasks) -> tuple:
    """The (task, id) a finding answers: the one it was dispatched as (its `identity`, on its `task_id`) or, for a finding
    that carries neither, the one asking its question. ({}, None) for a finding of no task. A board gives two tasks
    asking in the same words one id, and an analyst's redo asks an earlier task's statement under another."""
    f = finding if isinstance(finding, dict) else {}
    if f.get("identity"):
        return next(((t, i) for t, i in tasks or () if isinstance(t, dict) and i == f.get("task_id")
                     and task_kind.identity(t) == f["identity"]), ({}, None))
    return next(((t, i) for t, i in tasks or () if isinstance(t, dict)
                 and str(t.get("q") or "") == str(f.get("q") or "")), ({}, None))


def task_columns(findings, tasks, state_of) -> list:
    """Each task the plan tagged, as the verdict rule reads it: how it ended (`state_of`, `iris_enrich.retrieval_state`),
    and, answered, what its typed judgement read off its rows (`row_judgement.task_cell`), else blank. A task with no
    usable `bears_if` (`row_judgement.parse`, the planner's count `declared` reads) declares no bearing of its rows: its
    cell is marked `hypotheses.UNDECLARED`, a test of no reading and no blank of the one it is tagged with."""
    cols = []
    for f in findings or []:
        task, tid = task_of(f, tasks) if isinstance(f, dict) and not f.get("vera_deep_dive") else ({}, None)
        if hypotheses.tag(task):
            state = hypotheses.STATE_OF.get(state_of(f), hypotheses.BLIND)
            undeclared = row_judgement.parse(task.get(row_judgement.KEY)) is None
            cols.append(dict(row_judgement.task_cell(f"task #{tid}" if tid else f"task {f.get('q')!r}", hypotheses.tag(task),
                                                     hypotheses._text(task.get("tests")).lower(), state, f),
                             task_id=tid, evidence_file=f.get("evidence_file"), q=str(task.get("q") or ""),
                             **({hypotheses.UNDECLARED: True} if undeclared else {})))
    return cols


def seed_rows(seeds: list, findings: list, tasks, check_record, alert: dict, state_of) -> list:
    """Each seed as this case's own tests left it (`hypotheses.seeded_rows`): the tasks tagged with it and the checks that bear
    on its side, read as they are for any reading. Beside the verdict, which never reads them."""
    cols = [c for c in task_columns(findings, tasks, state_of) if hypotheses.is_seed(c.get("hypothesis"))]
    cols += [c for c in fill(check_record, seeds, alert)["cells"] if c.get("decides")
             and (c.get("cites") or {}).get("lines")]
    return hypotheses.seeded_rows(seeds, cols)


def _side(reading: dict) -> str:
    return "benign" if hypotheses._benign(reading.get("benign")) else "malicious"


def standing(readings, columns=()) -> list:
    """The readings no deciding cell eliminated (`hypotheses.eliminates`); a seed is no reading of the matrix."""
    gone = _eliminated(readings, columns)
    return [h for h in readings or () if isinstance(h, dict) and h.get("id") and not hypotheses.is_seed(h["id"])
            and h["id"] not in gone]


def _eliminated(readings, columns) -> set:
    """The ids of the readings their cells eliminate for good, by the rule `hypotheses.verdict` uses
    (`hypotheses.eliminated`): a malicious reading only by a test code ran and while no cell supports it, so the
    model's word never stops the checks still owed to an attack."""
    benign = {h.get("id"): hypotheses._benign(h.get("benign")) for h in readings or () if isinstance(h, dict)}
    cells: dict = {}
    for c in columns or ():
        if isinstance(c, dict):
            cells.setdefault(c.get("hypothesis"), []).append(c)
    return {h for h, mine in cells.items() if hypotheses.eliminated(mine, benign.get(h, False))}


def _bears_on(check: dict, reading: dict) -> bool:
    """Whether a check's rows test a reading: it declares a bearing on the reading's side, or reads a stage it claims."""
    return (_side(reading) in readings_of(check)
            or (bool(check.get("stage")) and check.get("stage") in (reading.get("stages") or ())))


def _source_observations(record) -> dict:
    """Presence in this run's probes is only a scheduling hint, never proof of coverage on an entity."""
    seen = collections.defaultdict(set)
    for r in (record or {}).get("results") or ():
        for name, probe in ((r.get("presence") or {}).get("sources") or {}).items():
            n = (probe or {}).get("records")
            seen[name].add(n > 0 if type(n) is int and n >= 0 else None)
    return seen


def _test_priority(check, pair, seen, hid=None, after=()) -> tuple:
    """Prefer a probe-backed test of exactly one contender's mechanism. No model or case label sets a weight.
    Equal priorities retain dispatch order. Leave unknown and unobserved sources in the list for verification."""
    needs = [seen.get(n) for n in check.get("needs") or ()]
    present = bool(needs) and all(v == {True} for v in needs)
    missing = bool(needs) and all(v == {False} for v in needs)
    bearings = declarations(check)
    targets = {h["id"] for d in bearings for h in _takers(d, pair)}
    relevant = bool(targets) and (hid is None or hid in targets)
    distinguishes = relevant and len(targets) == 1 and len(pair) == 2
    mechanism = bool(check.get("mechanism") or any(d.get("mechanism") for d in bearings))
    return missing, not distinguishes, not relevant, check.get("stage") not in after, not present, not mechanism


def wanted(record, readings, entries, columns=(), *, alert=None, known=None) -> list:
    """The (check, entry id) pairs nothing has asked that could fill a cell of a reading still standing: a check
    declaring a bearing on its side, on an entry the detection or a branch names. `checks.dispatch` runs them on what is
    left of its budget, and only their rows can fill anything."""
    rec = record if isinstance(record, dict) else {}
    have = {(r.get("check"), r.get("id")) for r in rec.get("results") or [] if isinstance(r, dict)}
    live = standing(readings, columns)
    sides = {_side(h) for h in live}
    pair = [h for h in live if not h.get("entry") and not h.get("seeded") and not hypotheses.is_seed(h["id"])][:2]
    catalogue = checks.catalogue()
    candidates = [(cid, e["id"]) for e in entries or () if isinstance(e, dict) and e.get("id")
                  for cid, check in catalogue.items()
                  if readings_of(check) & sides and checks.asked_of(check, e) and (cid, e["id"]) not in have]
    named = [s for r in [alert or {}, *((alert or {}).get("campaign_member_alerts") or [])] if isinstance(r, dict) for s in _own_stages(r)]
    seen, after = _source_observations(rec), attack_chains.usual_next(named)
    from agents import announced_work
    jobs = [p for p in announced_work.asks(known, entries) if p not in have]
    return jobs + sorted(candidates, key=lambda key: _test_priority(catalogue[key[0]], pair, seen, after=after))


def _next_stages(scope) -> tuple:
    """The stages that usually follow the one the case's attack reached and no line showed (`case_path`)."""
    return tuple(n["stage"] for n in ((scope or {}).get("path") or {}).get("next") or ())


def _source_gap(check: dict, unit: dict, seen: dict) -> dict:
    """What a BLIND unit's zero is a zero of, as far as code established it and no further.

    `{"gap": NOT_COLLECTED, "source"}`: a probe of the record only that source writes counted none for the tenant in the
    window (`checks.SOURCE_RECORDS`, on the unit), or the unit carries no probe because the entity graph lists no
    endpoint control on its host (`checks.host_control_only`, `checks._blind`): that host, not the tenant.
    `{"collected"}`: its kind counted none for any entity in the window, and this run's probes counted records of a
    source it reads (`_source_observations`): the source is there, and recorded none of that kind.
    `{"gap": UNESTABLISHED, "source"}` otherwise: a zero of the kind it reads, for every entity of the tenant, reads the
    same whether no source of it is collected or none recorded such an event, and nothing here tells them apart."""
    p = unit.get("presence") if isinstance(unit.get("presence"), dict) else {}
    gone = [n for n, c in (p.get("sources") or {}).items() if (c or {}).get("records") == 0 and n in checks.SOURCES]
    if gone:
        return {"gap": NOT_COLLECTED, "source": " or ".join(checks.SOURCES[n] for n in gone)}
    if not p and checks.host_control_only(check, unit.get("kind")):
        return {"gap": NOT_COLLECTED, "source": f"{checks.needs_text(check)} on {unit['kind']} `{unit['entity']}`"}
    there = [checks.SOURCES[n] for n in check.get("needs") or () if n in checks.SOURCES and True in seen.get(n, ())]
    if p.get("records") == 0 and there:
        return {"collected": " or ".join(there)}
    return {"gap": UNESTABLISHED, "source": checks.needs_text(check)}


def _no_record_ask(b: dict, check: dict, kind_read: str) -> str:
    """The question a unit with no record of its entity leaves VERA: the source holds the kind, none of it names it."""
    p = b.get("presence") if isinstance(b.get("presence"), dict) else {}
    n = p.get("records")
    held = (f"The tenant's lake holds {n} record(s) of `{kind_read}` in {p.get('window') or 'the window'} "
            f"({checks.needs_text(check)}), and none names" if type(n) is int and n > 0 else
            f"No record of `{kind_read or 'the kind its checks read'}` in the window names")
    return f"{held} {b['kind']} `{b['entity']}`: is it recorded under another name, and what do those records show?"


def _unit_proposal(b: dict, check: dict, seen: dict | None = None) -> dict:
    """What would fill the blank cell one unit left, {} for a unit that answered: a tested negative, a fact below its
    bearing and a unit stopped for no new information have nothing missing to name. A BLIND unit names its source as
    far as code established what is missing (`_source_gap`); `seen` is this run's source probes
    (`_source_observations`)."""
    state, where = b.get("state"), f"`{b['check']}` @ {b['id']} {b['kind']} `{b['entity']}`"
    cell = {"check": b["check"], "id": b["id"], "entity": b["entity"], "kind": b["kind"], "blank": b["status"]}
    kind_read = (b.get("presence") or {}).get("kind") or ""
    if state == "blind":
        gap = _source_gap(check, b, seen or {})
        window = (b.get("presence") or {}).get("window") or ""
        if "collected" not in gap:
            return dict(cell, how=SOURCE, telemetry=kind_read, **gap, **({"window": window} if window else {}))
        ask = (f"The tenant collects {gap['collected']} (this run's probes counted its records), and its lake holds no "
               f"record of `{kind_read}` for any entity in {window or 'the window'}, so none names {b['kind']} "
               f"`{b['entity']}`: is the behaviour recorded under another kind, and what do those records show?")
        return dict(cell, how=VERA, question=ask, fill=ask)
    if state == "not-run" and not str(b.get("why") or "").startswith(checks.NO_NEW_INFORMATION):
        return dict(cell, how=CHECK, handed=True, question=f"{checks.identity(b['check'], b['kind'], b['entity'])} — "
                                                           f"{check.get('question')}",
                    fill=f"run {where} within the case's budget ({b.get('why')})")
    if state == "no-record":
        ask = _no_record_ask(b, check, kind_read)
        return dict(cell, how=VERA, question=ask, fill=ask)
    if state in _ASKS_VERA:
        ask = f"{checks.identity(b['check'], b['kind'], b['entity'])} — {check.get('question')}"
        return dict(cell, how=VERA, question=ask, handed=state in _HANDED,
                    fill=f"{ask} ({b['status']})")
    return {}


def proposals(got, record, readings, columns=(), lead: str = "") -> list:
    """What would fill each blank cell of each reading still standing, one proposal a cell:
    `{hypothesis, side, how, outcome, fill?, check?, id?, entity?, source?, gap?, telemetry?, window?, question?, handed?,
    row?}`, `how` one of CHECK, SOURCE, VERA; a SOURCE one's `gap` is BLIND or UNKNOWN (`_source_gap`).

    The cells of a reading: a check bearing on it that did not answer (`_bears_on`), rows of one code could not place
    past the alert, a task tagged with it that declared a bearing (not `hypotheses.UNDECLARED`) and said nothing past
    the alert (`columns`, which also say what eliminated a reading), what `wanted` named, and, with none of its cells
    deciding, the reading's own row: its `refuted_if`, which on the leading reading (`lead`) is the refutation test VERA
    must run anyway (`handed`). Reads and writes no cell."""
    g, rec = (got if isinstance(got, dict) else {}), (record if isinstance(record, dict) else {})
    cols = [c for c in [*(columns or ()), *(g.get("cells") or ())] if isinstance(c, dict)]
    results = {(r.get("check"), r.get("id")): r for r in rec.get("results") or [] if isinstance(r, dict)}
    seen = _source_observations(rec)
    out: list = []
    for h in standing(readings, cols):
        hid, side = str(h["id"]), _side(h)
        head = {"hypothesis": hid, "side": side, "outcome": OPEN}
        named: set = set()
        for b in g.get("blank") or []:
            check = checks.check_named(b.get("check"))
            p = _unit_proposal(b, check, seen) if check and _bears_on(check, h) else {}
            if p:
                named.add((b["check"], b["id"]))
                out.append({**head, **p})
        for u in g.get("undecided") or []:
            if u.get("kind") == "known environment" or u.get("reading") != side:
                continue
            named.add((u["check"], u["id"]))
            ask = (f"Do the rows of `{u['check']}` @ {u['id']} {u['kind']} `{u['entity']}` ({u.get('said')}) reach past "
                   f"the events that raised the alert?")
            if u.get("answered_on") and not u.get("rows"):
                ask = ("Verify the cited answer's tenant, query, window and evidence digest, then recover its rows. "
                       "Keep the result UNKNOWN if they cannot be read back. " + ask)
            out.append({**head, "check": u["check"], "id": u["id"], "entity": u["entity"], "kind": u["kind"], "how": VERA,
                        "blank": "rows code cannot tell from the alert's own", "question": ask,
                        "fill": ask})
        for x in [*((rec.get("proposed") or {}).get("ran") or ()), *((rec.get("proposed") or {}).get("left") or ())]:
            pair = (x.get("check"), x.get("id"))
            if pair in named or side not in readings_of(checks.check_named(pair[0])):
                continue
            r = results.get(pair) or {}
            where = f"`{pair[0]}` @ {pair[1]}"
            out.append({**head, "check": pair[0], "id": pair[1], "entity": r.get("entity") or "", "kind": r.get("kind") or "",
                        "how": CHECK, "ran": pair in results,
                        "fill": (f"{where} ran for it and showed nothing past the alert" if pair in results
                                 else f"run {where} within the case's budget ({x.get('why')})")})
        for c in cols:
            if (c.get("hypothesis") != hid or c.get("decides") or c.get("state") == hypotheses.NEGATIVE
                    or c.get(hypotheses.UNDECLARED) or not (c.get("task_id") or c.get("q"))):
                continue
            ref = hypotheses._text(c.get("ref"))
            out.append({**head, "task_id": c.get("task_id"), "how": VERA, "blank": ref,
                        "question": f"{c.get('q') or ref}: nothing past the events that raised the alert answered it",
                        "fill": f"{ref} left nothing past the events that raised the alert",
                        "handed": c.get("state") == hypotheses.BLIND})
        if not any(c.get("decides") and c.get("hypothesis") == hid for c in cols):
            own = hid == lead
            ask = (f"{hid} ({side}) has no test past the alert. It is refuted if: "
                   f"{hypotheses._text(h.get('refuted_if')) or 'the plan states nothing: what would contradict its claim'}. "
                   f"It predicts: {hypotheses._text(h.get('predicts')) or 'the plan states nothing'}. "
                   f"Its claim: {hypotheses._text(h.get('claim'))}. Ask this case's logs for what would show it false.")
            out.append({**head, "how": VERA, "row": True, "question": ask, "handed": own,
                        "fill": "its refutation test, aimed at what the plan says would show it false" if own
                        else "what would show it false, as the plan states it"})
    after = _next_stages(g.get("scope"))
    return sorted(out, key=lambda p: (checks.check_named(p.get("check")) or {}).get("stage") not in after)


def vera_questions(props, tasks=()) -> list:
    """The proposals VERA has not been handed already, once each, a reading's own row first (`row`), as its closed list reads
    them. One on a task's blank cell carries that task's clauses (`tasks`), so her answer fills it (`row_judgement.read`)."""
    asks = [p for p in props or () if p.get("how") == VERA and p.get("question") and not p.get("handed")]
    seen = {p["question"]: p for p in sorted(asks, key=lambda p: bool(p.get("row")))}
    task = {tid: t for t, tid in tasks or ()}
    return [{"question": q, "why_code": BLANK_CELL, "statement": "", "row": bool(p.get("row")),
             **row_judgement.handed(task.get(p.get("task_id")), p.get("task_id"))}
            for q, p in sorted(seen.items(), key=lambda kv: not kv[1].get("row"))]


def settle(props, columns, asked=None) -> list:
    """Each proposal as the run's end left it (`outcome`): FILLED when a cell on its reading decides from the test it named
    — a cell `fill` or the verdict rule's columns hold, never one written here — MOOT when its reading has been eliminated
    since (`hypotheses.eliminates`), ASKED when the test ran or VERA answered and no cell decides, OPEN otherwise.
    `asked`: VERA's status per question."""
    cols = [c for c in columns or () if isinstance(c, dict) and c.get("decides")]
    gone = _eliminated([{"id": p.get("hypothesis"), "benign": p.get("side") == "benign"} for p in props or ()], cols)
    said = {hypotheses._text(q): v for q, v in (asked or {}).items()}
    out = []
    for p in props or ():
        mine = [c for c in cols if c.get("hypothesis") == p.get("hypothesis")]
        filled = (bool(mine) if p.get("row") else
                  any(c.get("task_id") == p["task_id"] for c in mine) if p.get("task_id") else
                  any(c.get("check") == p.get("check") and c.get("entity") == p.get("id") for c in mine))
        ran = p.get("ran") or said.get(hypotheses._text(p.get("question"))) == "answered"
        out.append(dict(p, outcome=FILLED if filled else MOOT if p.get("hypothesis") in gone else ASKED if ran else OPEN))
    return out


def opened_proposals(matrix) -> list:
    """A reading the evidence opened as the verdict rule read it, with no test this run that supports or eliminates
    it (`hypotheses.eliminated`): `hypotheses.opened` says what opened it, and the next run's deep dive is what would
    test it. An attack reading only set aside is still owed its test."""
    return [{"hypothesis": r["id"], "side": "benign" if r.get("benign") else "malicious", "how": VERA, "row": True,
             "outcome": OPEN, "fill": f"on the next deep dive, what would show it false; {r['opened_by']} opened it"}
            for r in matrix or () if isinstance(r, dict) and r.get("opened_by") and not r.get("score") and not r.get("eliminated")]


def proposal_counts(props) -> dict:
    """The ledger's count of what the blank cells proposed and how many the run's end found filled."""
    ps = [p for p in props or () if isinstance(p, dict)]
    by = collections.Counter(p.get("how") for p in ps)
    ends = collections.Counter(p.get("outcome") for p in ps)
    return {"proposals": len(ps), "proposals_check": by[CHECK], "proposals_source": by[SOURCE], "proposals_vera": by[VERA],
            "proposals_filled": ends[FILLED], "proposals_asked": ends[ASKED], "proposals_open": ends[OPEN],
            "proposals_moot": ends[MOOT]}


def proposal_lines(props) -> list:
    """What would still fill a blank cell, one line per reading and thing to do, cells grouped; a filled or moot one is no
    blank any more. What the synthesis, the REVIEW reason and the Final Report name, in one wording."""
    groups: dict = {}
    for p in props or ():
        if not isinstance(p, dict) or p.get("outcome") in (FILLED, MOOT):
            continue
        how = (p.get("gap") or NOT_COLLECTED) if p.get("how") == SOURCE else p.get("how")
        key = (f"{p['hypothesis']} ({p['side']})", how, p.get("source") if p.get("how") == SOURCE else p.get("fill"))
        g = groups.setdefault(key, {"fill": p.get("fill"), "cells": [], "lacks": [], "windows": []})
        if p.get("how") == SOURCE:
            g["cells"].append(f"`{p['check']}` @ {p['id']}")
            g["lacks"] += [p["telemetry"]] if p.get("telemetry") else []
            g["windows"] += [p["window"]] if p.get("window") else []
    words = {CHECK: "an existing check", VERA: "question for VERA"}
    out = []
    for (reading, how, source), g in groups.items():
        lacks = ", ".join(f"`{k}`" for k in dict.fromkeys(g["lacks"]))
        fill = (_source_said(how, source, lacks, ", ".join(dict.fromkeys(g["windows"])))
                if how in (NOT_COLLECTED, UNESTABLISHED) else g["fill"])
        out.append(f"{reading} · {words.get(how, how)}: {fill}"
                   + (f" ({', '.join(dict.fromkeys(g['cells']))})" if g["cells"] else ""))
    return out


def _source_said(gap: str, source, lacks: str = "", window: str = "") -> str:
    """A source proposal in words, saying no more than code established (`_source_gap`): BLIND names the source not
    collected, UNKNOWN says that a zero of the kind the check reads does not tell which."""
    if gap == UNESTABLISHED:
        return (f"not established whether the tenant collects {source}"
                + (f": its lake holds no record of {lacks} for any entity in {window or 'the window'}" if lacks else "")
                + " — a source not collected and one that recorded none of that kind read the same")
    return f"the tenant does not collect {source}" + (f": its lake holds no record of {lacks}" if lacks else "")


def _proposal_part(props) -> list:
    ps = [p for p in props or () if isinstance(p, dict)]
    if not ps:
        return []
    c = proposal_counts(ps)
    lines = proposal_lines(ps)
    return [f"What would fill the blank cells of the readings still standing — {c['proposals']} proposal(s): "
            f"{c['proposals_check']} an existing check, {c['proposals_source']} a source not collected or not "
            f"established as collected, "
            f"{c['proposals_vera']} a question for VERA; {c['proposals_filled']} filled by a test this run. A proposal "
            f"fills nothing and counts for no reading:"] + [f"- {ln}" for ln in lines]


BLANKS_NAMED = "; its blank cells, and what would fill each — "


def names_its_blanks(decided: dict, props) -> dict:
    """`decided` (`hypotheses.verdict`) with a REVIEW's reason naming its blank cells and what would fill each, in short: the
    questions and the telemetry whole are on the Final Report's list. Read after the decision, and only the reason's words
    change: no field the verdict rests on."""
    named: dict = {}
    for p in props or ():
        if isinstance(p, dict) and p.get("outcome") not in (FILLED, MOOT):
            gap = p.get("gap") or NOT_COLLECTED
            how = (f"{gap}, {_source_said(gap, p.get('source'))}" if p.get("how") == SOURCE
                   else "run" if p.get("how") == CHECK else "ask VERA")
            named.setdefault((f"{p.get('hypothesis')} ({p.get('side')})", how), []).append(
                f"`{p['check']}` @ {p.get('id')}" if p.get("check") else str(p.get("blank") or "what would show it false"))
    if not isinstance(decided, dict) or decided.get("verdict") != hypotheses.REVIEW or not named:
        return decided
    return dict(decided, reason=f"{decided.get('reason')}{BLANKS_NAMED}" + "; ".join(
        f"{reading} {how}: {', '.join(dict.fromkeys(cells))}" for (reading, how), cells in named.items()))


def _review_pair(rule, readings) -> list:
    plan = {r["id"]: r for r in readings or () if isinstance(r, dict) and r.get("id")}
    rows = [r for r in rule.get("matrix") or plan.values() if isinstance(r, dict) and r.get("id")
            and not r.get("eliminated") and not r.get("entry") and not r.get("seeded")
            and not hypotheses.is_seed(r["id"])]
    rows.sort(key=lambda r: (r["id"] != rule.get("winner"), bool(r.get("refuted")),
                             -(r.get("effective_score") or 0)))
    return [{**plan.get(r["id"], {}), **r} for r in rows[:2]]


def _next_probe(pair, props, record) -> dict:
    """Only a pending check, a specific unanswered VERA question, or a source gap for a contender."""
    ids = {r["id"] for r in pair}
    seen = _source_observations(record)
    choices = []
    for p in props or ():
        if not isinstance(p, dict) or p.get("outcome") != OPEN or p.get("hypothesis") not in ids:
            continue
        if p.get("ran") or not p.get("check") or (p.get("handed") and p.get("how") == VERA):
            continue
        check = checks.check_named(p["check"]) or {}
        rank = _test_priority(check, pair, seen, p["hypothesis"], _next_stages((record or {}).get("scope")))
        missing, _, unrelated, *_ = rank
        if unrelated or (missing and p.get("how") != SOURCE):
            continue
        choices.append(((p.get("how") == SOURCE, *rank), p))
    return min(choices, key=lambda item: item[0])[1] if choices else {}


def review_followup(rule, props, readings, record) -> dict:
    """One handoff after the final vetoes. It creates no task and never alters the evidence or verdict."""
    if not isinstance(rule, dict) or rule.get("verdict") != hypotheses.REVIEW:
        return {}
    pair = _review_pair(rule, readings)
    p = _next_probe(pair, props, record if isinstance(record, dict) else {})
    cid, entry = p.get("check") or "", p.get("id") or ""
    check = checks.check_named(cid) if cid else {}
    source = p.get("source") or (checks.needs_text(check) if (check or {}).get("needs") else "UNKNOWN")
    owner = "SOC analyst"
    when = "on the next relevant event or at shift handover, whichever comes first"
    if p.get("how") == SOURCE:
        owner = "SOC analyst with the telemetry owner"
        when = "when coverage is verified, escalate any remaining gap at shift handover"
        ask = "Verify collection for the entity and window before interpreting any absence."
    elif p:
        ask = p.get("question") or check.get("question") or p.get("fill") or "Verify the check's evidence."
    else:
        ask = "Identify a distinct event and its source that would separate the alternatives."
        tests = [f"{r['id']} if {r['refuted_if']}" for r in pair if r.get("refuted_if")]
        if tests:
            ask += " Proposed refutation conditions to verify — " + " / ".join(tests)
    rows = [{"id": h["id"], "claim": h.get("claim") or "UNKNOWN", "refuted_if": h.get("refuted_if") or "UNKNOWN"}
            for h in pair]
    alternatives = " vs ".join(f"{r['id']} ({r['claim']})" for r in rows) or "UNKNOWN"
    if len(rows) < 2:
        ask = "Reopen competing explanations before choosing a test. " + ask
    target = f"Check {cid} @ {entry}. " if cid else ""
    summary = (f"Pending review — {alternatives}. {target}Source to verify — {source}. {ask} "
               f"Owner — {owner}. Reassess {when}.")
    return {"readings": rows, "check": cid, "entry": entry, "source": source, "owner": owner, "when": when,
            "question": ask, "summary": summary}


def _witness_text(w: dict) -> str:
    srcs = "+".join(w.get("sources") or ()) or "none"
    vantage = w.get("observer_vantage") or "self"
    ent_n = w.get("entity_records")
    src_n = w.get("source_records")
    win = w.get("window") or "none"
    return (f"{w.get('check')}: sources={srcs} ({vantage}), "
            f"entity_records={ent_n}, source_records={src_n}, window={win}")


def _scope_lines(g: dict) -> list:
    sc = g.get("scope") if isinstance(g.get("scope"), dict) else {}
    if not sc:
        return []
    out = [
        f"SCOPE & BLAST-RADIUS MAP (code, 2-axis): trigger_assessment={sc.get('trigger_assessment')} · "
        f"confirmed_stages={len(sc.get('confirmed_scope') or [])} · "
        f"pending_observations={len(sc.get('pending_scope') or [])} · "
        f"corroborated_ruled_out={len(sc.get('ruled_out_channels') or [])} · "
        f"single_negatives={len(sc.get('single_negative_channels') or [])} · "
        f"blind_spots={len(sc.get('unverified_blind_spots') or [])} "
        f"({len(hypotheses._gaps_that_hold(sc))} of what was not read hold a dismissal back) · "
        f"retained_triggers={len(sc.get('retained_causal_triggers') or [])}"
    ]
    chains = sc.get("chains") or {}
    if chains.get("why"):
        out.append(chains["why"])
    for gap in (chains.get("business") or {}).get("blind") or []:
        out.append(f"Unobserved segment — {gap}")
    for edge in (chains.get("bridges") or {}).get("verified") or []:
        out.append(f"{edge['claim']}. Linked impact {edge['impact']}.")
        out.extend(edge["lines"])
    from agents import announced_work, case_path
    out += case_path.lines(sc.get("path")) + announced_work.lines(sc.get("work") or {}, chains)
    for r in sc.get("ruled_out_channels") or []:
        mech = r.get("mechanism") or r.get("stage")
        obs = ", ".join(r.get("observer_vantages") or ())
        wtxt = "; ".join(_witness_text(w) for w in (r.get("witnesses") or ()) if isinstance(w, dict))
        out.append(
            f"- CORROBORATED_NEGATIVE `{mech}` [{r['stage']} {r['stage_name']}] on `{r['entity']}`: "
            f"observer vantages [{obs}] across sources [{', '.join(r['vantages'])}] via "
            f"{', '.join(f'`{c}`' for c in r['checks'])} all returned 0 matching rows"
            + (f" · witnesses: [{wtxt}]" if wtxt else "")
            + " (narrows this mechanism; never clears positive or BLIND mechanisms)"
        )
    for t in sc.get("retained_causal_triggers") or []:
        out.append(
            f"- RETAINED CAUSAL TRIGGER on `{t.get('entity') or '?'}` (`{t.get('rule_id') or '?'}`): "
            f"{', '.join(t.get('reasons') or [])} — keep in causal timeline; "
            f"{'blocks BENIGN/FP dismissal while downstream activity or telemetry gaps remain' if sc.get('never_benign_dismissal') else 'verified clean post-restart'}"
        )
    return out


def brief(got: dict, record: dict, hyps, props=()) -> list:
    """The checks as the synthesis reads them, one line per item: the readings, the cells code filled, the
    cells it could not decide, the positives with no declared reading, the blank list by status and what would fill
    those of a reading still standing (`props`), the 2-axis scope map, the timeline, then the branches, the scan urgency, the binaries that
    stand out and the causal edges as the check engine decided them. With no check run, only what the known environment's
    checks found; [] with neither."""
    rec = record if isinstance(record, dict) else {}
    g = got if isinstance(got, dict) else {}
    if not rec.get("rounds"):
        has_triggers = bool((g.get("scope") or {}).get("retained_causal_triggers"))
        if not (g.get("cells") or g.get("undecided") or g.get("blank") or has_triggers):
            return []
        return ["**EVIDENCE MATRIX — no playbook check ran; the known environment's checks as code read them.**",
                _readings_line(hyps, g), *_cell_lines(g), *_undecided_lines(g), *_blank_lines(g),
                *_proposal_part(props), *_scope_lines(g)]
    out = [f"**EVIDENCE MATRIX — the playbook checks as code read them: {checks._dispatched(rec)} check task(s) on "
           f"`{' + '.join(rec.get('playbooks') or []) or '—'}`"
           + (f", `{' + '.join(rec['opened'])}` opened by a branch" if rec.get("opened") else "")
           + (f", `{' + '.join(rec['held'])}` held open on a fact no source writes" if rec.get("held") else "")
           + f" · window {rec.get('window') or 'none'}.** Each line names its check, the entry it ran on and its "
             f"task; the rows are on that task's evidence file.", checks._budget_line(rec)]
    out += [_readings_line(hyps, g), *_cell_lines(g), *_undecided_lines(g)]
    loose = [p for p in g.get("positives") or [] if not readings_of(checks.check_named(p["check"]))]
    out.append(f"Positives no reading is declared for — what they show is yours to say, and a further reading "
               f"if they open one ({len(loose)}):")
    out += [f"- `{p['check']}` @ {p['id']} {p['kind']} `{p['entity']}`"
            + (f" ({attack_chains.TACTIC_NAMES.get(p['stage'], p['stage'])})" if p.get("stage") else "")
            + f" — {p['hits']} row(s): " + " · ".join(f"{k}={json.dumps(v, default=str, ensure_ascii=False)}"
                                                      for k, v in p["facts"].items())
            + (f" (on {task_kind.task_ref(p['task_id'], p['check'])})" if p.get("task_id") else "")
            + "".join(f"; line: `{ln}`" for ln in p["lines"][:1]) for p in loose] or ["- none"]
    out += _blank_lines(g)
    out += _proposal_part(props)
    out += _scope_lines(g)
    tl = g.get("timeline") or []
    out.append(f"TIMELINE (code, {len(tl)} entr(y/ies) in time order"
               + (f", the first {TIMELINE_SHOWN} shown, the rest on the tasks" if len(tl) > TIMELINE_SHOWN else "") + "):")
    out += [f"- {x['at'].strftime('%Y-%m-%d %H:%M:%S')} {x['source']}"
            + (f" [{x['stage']}]" if x.get("stage") else "") + f" — {x['line']}" for x in tl[:TIMELINE_SHOWN]] or ["- none"]
    decisions = [d for d in rec.get("decisions") or [] if isinstance(d, dict)]
    opened = [d for d in decisions if d.get("open") and not d.get("already_open")]
    running = [d for d in decisions if d.get("open") and d.get("already_open")]
    by_kira = [d for d in decisions if not d.get("open") and d.get("decided_by") == "kira"]
    unseen = [d for d in decisions if not d.get("open") and d.get("not_checked")]
    shut = [d for d in decisions if not d.get("open") and d.get("decided_by") != "kira" and not d.get("not_checked")]
    if decisions:
        out += ["Branches:"] + [_branch_line(d) for d in opened]
        for words, group in (("open already when its rule passed", running),
                             ("kept closed by Kira, its fact unread — the reasons are on the Triage note", by_kira),
                             ("not checked, no record could show their fact: not evidence either way", unseen),
                             ("closed by code, their facts read at or below the rule", shut)):
            if group:
                out.append(f"- {words} ({len(group)}): " + ", ".join(
                    f"`{d.get('open_playbook')}` on `{d.get('rule') or d.get('from')}`" for d in group))
    for u in rec.get("urgency") or []:
        out.append(f"Scan urgency of {u['id']} `{u['entity']}` (code): **{u.get('urgency')}** — {u.get('rule')}. "
                   f"{u.get('recommend')}")
    telling = [t for t in rec.get("tools") or [] if checks._telling(t)]
    if telling:
        out += ["Binaries that stand out:"] + [checks._tool_line(t) for t in telling]
    from agents import causal_edges
    out += [ln for ln in causal_edges.brief_lines(rec.get("edges")) if str(ln).strip()]
    from agents import backward_hunt
    out += [ln for ln in backward_hunt.brief_lines(rec.get("backward")) if str(ln).strip()]
    out += [ln for ln in checks._silent_lines(rec) if str(ln).strip()]
    return out


def cites_a_line(cell) -> bool:
    """Whether a cell code filled cites a stored log line of this case, the check's task and the row whole, and names no
    item of the knowledge store: the one thing that may decide."""
    cites = cell.get("cites") if isinstance(cell, dict) else None
    return (isinstance(cites, dict) and bool(cites.get("lines")) and bool(cell.get("check"))
            and not hypotheses.rests_on_knowledge(cell))


def _branch_line(d: dict) -> str:
    """One branch that opened, or that Kira decided, as `checks._decision_line` writes it, with what was not
    read counted by status instead of listed entry by entry: the entries are in the blank list."""
    unread = collections.Counter(str(u).split(": ", 1)[-1].split(" — ", 1)[0].strip() for u in d.get("unread") or [])
    return checks._decision_line(dict(d, unread=[])) + (
        " · unread: " + ", ".join(f"{st} {n}" for st, n in unread.items()) if unread else "")


def counts(got: dict) -> dict:
    """The matrix's part in numbers, for the ledger and the note: cells filled, cells left to Kira, positives,
    blank units, corroborated ruled-out channels, and retained causal triggers."""
    g = got if isinstance(got, dict) else {}
    sc = g.get("scope") if isinstance(g.get("scope"), dict) else {}
    return {"matrix_cells": len(g.get("cells") or []), "matrix_undecided": len(g.get("undecided") or []),
            "matrix_ke_cells": sum(str(c.get("check")).startswith(f"{known_env.KEY}.") for c in g.get("cells") or []),
            "matrix_ke_own_rows": sum(u.get("kind") == "known environment" for u in g.get("undecided") or []),
            "matrix_positives": len(g.get("positives") or []), "matrix_blank": len(g.get("blank") or []),
            "matrix_timeline": len(g.get("timeline") or []),
            "matrix_ruled_out_channels": len(sc.get("ruled_out_channels") or []),
            "matrix_retained_triggers": len(sc.get("retained_causal_triggers") or [])}
