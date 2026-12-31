"""What an incident's Final Report concludes, read by code from what the case stored.

Owner: make clear what happened on the system, find the root cause and remediate it so it does not recur. Four
readings over the alert's events, the check answers the store keeps (`task_results`) and the findings' rows:

  * the kill chain across every member, ordered by event time, each stage with its lines and what they mean, and the
    stages not seen with what was asked of them;
  * the root cause: the initial-access stage (vector, vulnerability or exposed credential) with its cited lines, or
    `NOT_ESTABLISHED_MARK` and what is missing. Never silent;
  * the investigation's free text, each sentence held to the stored lines: cited, or marked `UNCITED_MARK`;
  * the eradication list, one item per value an answered check names, each with its check and line, and every
    recommendation cited to an item or to the root cause, or marked.

A check's rows do not outlive its run: a later run cites the store's answer, which held facts and no line. `keep` is
what TORA stores beside the facts of the checks these readings cite. Pure: nothing here writes or executes.
"""
from __future__ import annotations

import json
import logging
import re

from _common import attack_tactics, whole
from agents import (announced_work, attack_chains, case_path, checks, entity_scope, evidence_matrix, playbooks, recorded,
                    response_actions, task_kind)
from agents import report_guard

TP_PROGRESSIONS = attack_tactics.TP_PROGRESSIONS
SCOPE_ROWS_SHOWN = 25
_ATTEMPT_STAGES = frozenset({"TA0043", "TA0042", "TA0001"})

KEPT = "kept_rows"
ESTABLISHED, NOT_ESTABLISHED, NOT_AN_INCIDENT = "established", "not established", "not an incident"
ESTABLISHED_MARK = "Root cause established"
NOT_ESTABLISHED_MARK = "root cause not established"
NOT_SEEN_MARK = "Not seen"
NOT_AN_INCIDENT_MARK = "the verdict is FP, so this is not an incident"
log = logging.getLogger("incident-report")
UNCITED_MARK = "⚠ uncited"
MISSING_HEAD = "**Still missing:**"
CANDIDATE_MARK = "Candidate way in"
ENTRY = "TA0001"
_NAMED_STAGES = [t for t in attack_chains.TACTIC_ORDER if t not in ("TA0043", "TA0042")]
_SHOWN = evidence_matrix.CITED_LINES

_VECTORS = {
    "web": "exploit of a public-facing application (T1190)",
    "edge": "exploit of an internet-facing appliance (T1190)",
    "account": "a valid account: an exposed or stolen credential (T1078)",
    "remote": "an external remote service (T1133)",
    "phish": "phishing (T1566)",
    "supply_chain": "a supply-chain compromise (T1195)",
}
_TECHNIQUE_VECTOR = {"T1190": "web", "T1078": "account", "T1133": "remote", "T1566": "phish", "T1195": "supply_chain"}
DETECTION_VECTOR = {
    "webserver_exploited_to_shell": "web", "SERVICE_SPAWNS_SHELL": "web", "webapp_injection_attempts": "web",
    "web_server_error_burst": "web", "web_error_then_worker_activity": "web",
    "WAF_BLOCK_THEN_DECEPTION_ENGAGEMENT": "web",
    "waf_coraza_crowdsec_block_burst": "web",
    "edge_appliance_exploitation": "edge",
    "VPN_IMPOSSIBLE_TRAVEL": "account", "impossible_travel": "account", "dormant_account_burst": "account",
    "svc_account_misuse": "account", "UNMANAGED_DEVICE_ACCESS": "account",
    "CREDENTIAL_HOST_SWEEP_THEN_SUCCESS": "account",
    "DISTRIBUTED_BRUTE_FORCE_SUCCESS": "account",
    "MFA_FATIGUE_THEN_SUCCESS": "account",
    "kube_untrusted_registry_deploy": "supply_chain",
}
EFFECT_DETECTIONS = frozenset({"webserver_exploited_to_shell", "SERVICE_SPAWNS_SHELL"})
ENTRY_CHECKS = {
    "public_service.injection_requests": {"fact": "answered", "vector": "web"},
    "public_service.waf_verdicts": {"fact": "allowed", "vector": "web"},
    "public_service.appliance_admin": {"fact": "changes", "vector": "edge"},
    "cloud.console_signins": {"fact": "without_mfa", "vector": "account"},
    "email.link_visits": {"fact": "hosts", "vector": "phish"},
}
ITEMS = {
    "web_attack.webroot_writes": {"fact": "files", "columns": ("file_path",), "kind": "page under the web root",
                                  "do": "capture it, then remove it, and look for the others it wrote",
                                  "command": "path"},
    "web_attack.server_modules": {"fact": "modules", "columns": ("module",), "kind": "module in the web worker",
                                  "do": "dump the worker's memory, remove the module, then recycle the worker",
                                  "new_since": "first_seen"},
    "persistence.local_accounts": {"fact": "accounts", "columns": ("target_user", "what"), "kind": "planted account",
                                   "do": "confirm it is no sanctioned change, disable it, then remove it",
                                   "command": "account"},
    "endpoint.persistence": {"fact": "artefacts", "columns": ("artefact",),
                             "kind": "way back in (service, task, autostart or startup file)",
                             "do": "export it, then remove it"},
    "endpoint.remote_tools": {"fact": "tools", "columns": ("process_name",), "kind": "remote tool",
                              "do": "end its sessions and uninstall it, unless IT declares it",
                              "new_since": "first_seen", "command": "process"},
    "web_attack.config_secrets": {"fact": "touched", "columns": ("touched",), "kind": "secret read",
                                  "do": "rotate every key and credential it holds: a patch does not end its use"},
}
_IDENTITY = re.compile(r"check:(\S+) @ ([A-Za-z_]+):(.*)$")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_ATTACK_ID = re.compile(r"(?:T\d{4}(?:\.\d{3})?|TA\d{4})", re.I)
_DATE_LIKE = re.compile(r"\d[\d:./-]*[TZ]?\d*[:\d.]*Z?")
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_ACCOUNT = re.compile(r"[\w.-]+\\[\w.$-]+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
_STRIP = "`'\"“”‘’.,;:!?()[]{}<>*"
_NOT_VALUES = {"e.g", "i.e", "and/or", "n/a", "etc", "vs", "tp/fp"}
_NAMING_FIELDS = {"src_ip", "dst_ip", "user_name", "actor_user", "target_user", "account", "hostname", "process_name",
                  "parent_process_name", "process_path", "file_path", "url_path", "domain", "fqdn", "file_hash",
                  "artefact", "module", "touched", "what", "command", "cmd_line"}
_ACCOUNT_FIELDS = ("target_user", "user_name", "actor_user", "account")
_NOT_ANSWERED = {"negative": "answered no rows", "answered": "answered, no row of them shows this stage",
                 "blind": "BLIND", "no-record": "no record of the entity", "not-run": "not run", "void": "not run as written",
                 "refused": "refused by the store", "failed": "failed", "not-rendered": "not written",
                 task_kind.ATTEMPTS_SPENT: "attempts spent"}


def _bears(check: dict) -> dict:
    """What a catalogue check's rows must pass for one to cite a stage or an item, {} when none of them does."""
    cid = str(check.get("id") or "")
    if cid in ITEMS:
        return {"fact": ITEMS[cid]["fact"], "above": 0}
    if cid in ENTRY_CHECKS:
        return {"fact": ENTRY_CHECKS[cid]["fact"], "above": 0}
    d = next((x for x in evidence_matrix.declarations(check)
              if x.get("reading") == "malicious" and x.get("tests") == "support"), {})
    return {"fact": d["fact"], "above": d["above"]} if d else {}


def _item_value(spec: dict, row: dict) -> str:
    return next((str(row[c]) for c in spec["columns"] if row.get(c) not in (None, "", [])), "")


def _kept_items(spec: dict, rows: list, start) -> dict | None:
    """One whole row per value of an item check, in time order; `older` counts the rows first seen before the window of
    a check that also reads the baseline: on the host before this incident, so nothing this list removes."""
    ws = entity_scope.parse_ts(start) if spec.get("new_since") else None
    kept, older, seen = [], 0, set()
    for r in sorted(rows, key=evidence_matrix._order):
        t = entity_scope.parse_ts(r.get(spec["new_since"])) if ws is not None else None
        if ws is not None and (t is None or t < ws):
            older += 1
            continue
        v = _item_value(spec, r).lower()
        if v and v not in seen:
            seen.add(v)
            kept.append(r)
    return {"rows": kept, "more": 0, **({"older": older} if older else {})} if kept or older else None


def keep(check: dict, check_rows, facts: dict | None, window_start=None) -> dict | None:
    """What the store keeps of one answered check beside its facts: `{"rows", "more"[, "older"]}`, each row whole. An
    item check's one row per value; any other check these readings cite, its first bearing rows and how many more.
    None for a check they do not cite, or rows below what it bears on. A value is never cut: a row is kept or counted."""
    cid = str((check or {}).get("id") or "")
    got = check_rows if isinstance(check_rows, dict) else {}
    cols = [str(c) for c in got.get("columns") or []]
    rows = [r if isinstance(r, dict) else dict(zip(cols, r)) for r in got.get("rows") or []]
    b = _bears(check) if cid and rows else {}
    if not b:
        return None
    if cid in ITEMS:
        return _kept_items(ITEMS[cid], rows, window_start)
    value = len(rows) if b["fact"] is None else (facts or {}).get(f"{cid}.{b['fact']}")
    if value is None or evidence_matrix._size(value) <= float(b["above"] or 0):
        return None
    bearing = sorted(evidence_matrix._bearing_rows(check, b["fact"], rows, window_start, b["above"]),
                     key=evidence_matrix._order)
    return {"rows": bearing[:_SHOWN], "more": max(0, len(bearing) - _SHOWN)} if bearing else None


def _json_of(text) -> dict:
    try:
        got = json.loads(text) if isinstance(text, str) and text else {}
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def answers(census) -> list:
    """Each check answered with rows in the store's census rows: `{check, kind, entity, case_id, task_id, window, facts,
    rows, more, older}`; `rows` the whole rows kept, [] for an answer written before they were."""
    out = []
    for r in census or []:
        m = _IDENTITY.match(str((r or {}).get("task_identity") or "")) if isinstance(r, dict) else None
        if not m or r.get("failed") or not int(r.get("rows") or 0):
            continue
        facts = _json_of(r.get("facts_json"))
        kept = facts.pop(KEPT, None)
        kept = kept if isinstance(kept, dict) else {}
        out.append({"check": m.group(1), "kind": m.group(2), "entity": m.group(3), "case_id": r.get("case_id"),
                    "task_id": r.get("task_id"), "cited_from": r.get("cited_from"),
                    "window": str(r.get("check_window") or ""), "facts": facts,
                    "rows": [x for x in kept.get("rows") or [] if isinstance(x, dict)],
                    "more": int(kept.get("more") or 0), "older": int(kept.get("older") or 0)})
    return out


def items(ans) -> list:
    """The eradication list: one item per value and host an answered check names, earliest first, with the check and
    the line it rests on, or no line on an answer stored before lines were kept. A value two checks name is one item."""
    order = list(ITEMS)
    out, at = [], {}
    for a in sorted((x for x in ans or [] if x["check"] in ITEMS), key=lambda x: order.index(x["check"])):
        spec = ITEMS[a["check"]]
        told = a["facts"].get(f"{a['check']}.{spec['fact']}") or []
        for row in a["rows"] or ([{spec["columns"][0]: v} for v in told] if not a["older"] else []):
            value = _item_value(spec, row)
            key = (value.lower(), str(a["entity"]).lower())
            if not value:
                continue
            if key in at:
                at[key]["also"].append(a["check"])
                continue
            at[key] = {"kind": spec["kind"], "do": spec["do"], "value": value, "check": a["check"], "fact": spec["fact"],
                       "host": str(a["entity"]), "line": evidence_matrix._line(row) if a["rows"] else "",
                       "at": _at(row), "cited_from": a["cited_from"], "task_id": a["task_id"], "also": [],
                       "command": spec.get("command") or ""}
            out.append(at[key])
    out.sort(key=lambda i: (i["at"] is None, i["at"].isoformat() if i["at"] is not None else ""))
    return [dict(i, id=f"E{n}") for n, i in enumerate(out, 1)]


def _plain_line(e: dict) -> str:
    return evidence_matrix._line({k: v for k, v in e.items() if k != "raw"})


def _at(row: dict):
    """When a row happened: a record may say `timestamp` where a lake row says `time`."""
    return evidence_matrix._at(row) or (entity_scope.parse_ts(row.get("timestamp")) if row.get("timestamp") else None)


def _when(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") + "Z" if dt is not None else ""


def _code(v) -> str:
    return "`" + " ".join(str(v).split()).replace("`", "'") + "`"


def _stage_of(check_id: str) -> str:
    return str(checks.check_named(check_id).get("stage") or "") if check_id else ""


def _check_lines(ans: list) -> dict:
    """{stage: [line]} of the rows kept from each answer that cites a stage."""
    out: dict = {}
    for a in ans:
        stage, entry = _stage_of(a["check"]), checks.check_named(a["check"])
        if not stage or not _bears(entry):
            continue
        said = " ".join(str(entry.get("supports") or "").split())
        lines = [{"at": _at(row), "text": evidence_matrix._line(row), "row": row, "check": a["check"],
                  "entity": a["entity"], "means": f"`{a['check']}` on `{a['entity']}`: {said}", "more": 0}
                 for row in a["rows"]]
        if lines:
            lines[-1]["more"] = a["more"]
            out.setdefault(stage, []).extend(lines)
    return out


def _sorted_lines(lines: list) -> list:
    return sorted(lines, key=lambda x: (x["at"] is None, x["at"].isoformat() if x["at"] is not None else ""))


def kill_chain(alert: dict, report: dict, ans: list, event_line, older=()) -> dict:
    """`{"stages": [...], "not_seen": [...], "claimed": [...], "label"}`, the stages in the order the events happened
    across every member: each `{tactic, name, at, lines, detections}`, a line `{at, text, row, means}`. `older`: the lines
    the backward hunt matched (`backward_hunt.entry_lines`), which begin the first stage however old they are."""
    chain = attack_chains.chain_of_reason(alert, report)
    stages: dict = {}
    for s in chain["stages"]:
        lines = [{"at": _at(e), "text": event_line(e), "row": e,
                  "means": f"{', '.join(_code(d) for d in s['detections']) or 'a detection'} declare(s) this stage, on "
                           f"the event it fired on or its entities' events"} for e in s["events"]]
        lines += [{"at": None, "text": str(o.get("line") or ""), "row": o,
                   "means": f"the line shows {o.get('technique')} {o.get('what')}, which serves {s['name']}"}
                  for o in s["observed"]]
        stages[s["tactic"]] = {"tactic": s["tactic"], "name": s["name"], "lines": lines,
                               "detections": list(s["detections"]), "observed": list(s["observed"])}
    for tactic, lines in _check_lines(ans).items():
        st = stages.setdefault(tactic, {"tactic": tactic, "name": attack_chains.TACTIC_NAMES.get(tactic, tactic),
                                        "lines": [], "detections": [], "observed": []})
        st["lines"] += lines
    for ln in older or ():
        st = stages.setdefault(ENTRY, {"tactic": ENTRY, "name": attack_chains.TACTIC_NAMES[ENTRY], "lines": [], "detections": [],
                                       "observed": []})
        st["lines"].append(ln)
    order = {t: i for i, t in enumerate(attack_chains.TACTIC_ORDER)}
    for st in stages.values():
        st["lines"] = _sorted_lines(st["lines"])
        st["at"] = next((x["at"] for x in st["lines"] if x["at"] is not None), None)
    ordered = sorted(stages.values(), key=lambda s: (s["at"] is None, s["at"].isoformat() if s["at"] is not None else "",
                                                     order.get(s["tactic"], len(order))))
    when = {n["tactic"]: n["when"] for n in chain["not_seen"]}
    return {"stages": ordered, "claimed": chain["claimed"], "label": chain["chain"],
            "not_seen": [{"tactic": t, "name": attack_chains.TACTIC_NAMES.get(t, t), "when": when.get(t, "")}
                         for t in _NAMED_STAGES if t not in stages]}


def _asked_words(tally: dict) -> str:
    """What a stage's checks answered: how many took each status, each named, a blind one with what it needs."""
    parts = []
    for status, by in (tally or {}).items():
        names = ", ".join(f"`{c}`" + (f" ({why})" if why and status == "blind" else "") for c, why in by.items())
        parts.append(f"{_NOT_ANSWERED.get(status, status)}: {names}")
    return "; ".join(parts)


def _tally(checks_census) -> dict:
    c = checks_census if isinstance(checks_census, dict) else {}
    return c.get("stages") if isinstance(c.get("stages"), dict) else {}


def _distinct(values) -> list:
    return list(dict.fromkeys(str(v) for v in values if v not in (None, "", [], "-")))


def _entry_values(lines: list, records: list) -> dict:
    """What the cited lines of the way in name: `cves`, `sources`, `accounts`, `paths`, `hosts`, each value whole. A CVE
    may be named by the detection that declares the stage as well as by the line."""
    rows = [x["row"] for x in lines if isinstance(x.get("row"), dict)]
    said = [v for r in rows for v in recorded.observed_values(r)]
    said += [str(r.get(k)) for r in records for k in ("rule_id", "rule_name", "rule_description", "tags") if r.get(k)]
    return {"cves": _distinct(c.upper() for t in said for c in _CVE.findall(t)),
            "sources": _distinct(r.get("src_ip") for r in rows),
            "accounts": _distinct(r.get(k) for r in rows for k in _ACCOUNT_FIELDS),
            "paths": _distinct(r.get("url_path") for r in rows), "hosts": _distinct(r.get("hostname") for r in rows)}


def _entry_vectors(entry: dict, alert: dict) -> list:
    """The vector codes the stage's detections, its checks and its recorded techniques name, in that order."""
    codes = [DETECTION_VECTOR.get(d) for d in entry.get("detections") or []]
    codes += [(ENTRY_CHECKS.get(x.get("check")) or {}).get("vector") or x.get("vector") for x in entry.get("lines") or []]
    techniques = [str(o.get("technique") or "") for o in entry.get("observed") or []]
    for rec in [alert] + [m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]:
        if ENTRY in attack_chains.tactics_of(rec):
            techniques += playbooks.alert_techniques(rec)
    codes += [_TECHNIQUE_VECTOR.get(t.split(".", 1)[0].upper()) for t in techniques]
    return [c for c in dict.fromkeys(codes) if c]


def _missing(entry: dict | None, stages: list, vectors: list, verdict: str, concluded: bool, later: list,
             claimed: list, ans: list, checks_census) -> list:
    """What would establish the way in: never empty when it is not established."""
    c = checks_census if isinstance(checks_census, dict) else {}
    lines = (entry or {}).get("lines") or []
    out = []
    if not lines:
        if any(x.get("tactic") == ENTRY for x in claimed):
            out.append("The investigation claims Initial Access (TA0001) and no collected line shows it.")
        elif entry:
            out.append(f"{', '.join(_code(d) for d in entry['detections']) or 'A detection'} declare(s) Initial Access "
                       f"(TA0001), and no collected line on the case cites it.")
        else:
            out.append("No detection on the case declares Initial Access (TA0001), and no row of its checks shows a way "
                       "in that worked.")
        asked = _asked_words(_tally(c).get(ENTRY))
        out.append(f"What the initial-access checks answered — {asked}." if asked else
                   f"The playbook checks did not run on this run: {c.get('error') or c.get('note')}."
                   if c.get("error") or c.get("note") else "No initial-access check ran on this case.")
        first = next((s for s in stages if s["lines"]), None)
        if first:
            window = next((a["window"] for a in ans if a.get("window")), "")
            out.append(f"The earliest stage seen is {first['name']} ({first['tactic']})"
                       + (f" at {_code(_when(first['at']))}" if first["at"] is not None else "")
                       + ": the way in is before it" + (f", and the checks read {_code(window)}" if window else "") + ".")
        return out
    if not vectors:
        out.append("No detection or check on the case says which vector the cited lines are.")
    if not concluded:
        out.append("The investigation reached no conclusion, so the lines above are a candidate, not a finding.")
    elif verdict != "TP" and not later:
        out.append(f"The verdict is {verdict or 'none'} and no later stage rests on a line: these lines show an attempt "
                   f"at Initial Access, and nothing yet shows it worked.")
    return out


def root_cause(alert: dict, report: dict, chain: dict, ans: list, concluded: bool, checks_census=None) -> dict:
    """The initial-access stage as code reads it. ESTABLISHED: it rests on stored lines, a vector names them, the
    investigation concluded, and either the verdict is TP or a later stage rests on lines (a line at this stage alone
    is an attempt). NOT_AN_INCIDENT on an FP. Otherwise NOT_ESTABLISHED with what is `missing`."""
    stages = chain["stages"]
    entry = next((s for s in stages if s["tactic"] == ENTRY), None)
    lines = (entry or {}).get("lines") or []
    verdict = str((report or {}).get("proposed_verdict") or (report or {}).get("verdict") or "").strip().upper()
    entered = (entry or {}).get("at")
    later = [s for s in stages if s["tactic"] in _NAMED_STAGES and s["tactic"] != ENTRY and s["lines"]
             and not (entered is not None and s["at"] is not None and s["at"] < entered)]
    vectors = _entry_vectors(entry, alert) if entry else []
    records = [r for r in [alert] + list(alert.get("campaign_member_alerts") or [])
               if isinstance(r, dict) and ENTRY in attack_chains.tactics_of(r)]
    out = {"tactic": ENTRY, "name": attack_chains.TACTIC_NAMES[ENTRY], "at": (entry or {}).get("at"), "lines": lines,
           "vectors": vectors, "verdict": verdict, "missing": [], **_entry_values(lines, records)}
    if verdict == "FP":
        return dict(out, state=NOT_AN_INCIDENT)
    if lines and vectors and concluded and (verdict == "TP" or later):
        return dict(out, state=ESTABLISHED)
    return dict(out, state=NOT_ESTABLISHED,
                missing=_missing(entry, stages, vectors, verdict, concluded, later, chain["claimed"], ans, checks_census))


def _values_of(row) -> tuple:
    """(what a source recorded in the row as one lowered text, the lowered values that name a thing, with a path's or
    an account's last part)."""
    own = {k: v for k, v in row.items() if k not in ("campaign_member_alerts", "contributing_events", "hunt_match")} \
        if isinstance(row, dict) else {}
    fields = recorded.observed_fields(own)
    names: set = set()
    for field, value in fields:
        v = str(value).strip().lower()
        if field in _NAMING_FIELDS and len(v) >= 3:
            names.add(v)
            names.add(re.split(r"[\\/]", v)[-1])
    return " ".join(str(v) for _f, v in fields).lower(), {n for n in names if len(n) >= 3}


def _named(**ids) -> dict:
    return {k: v for k, v in ids.items() if v not in (None, "", 0, [])}


def _finding_source(f: dict) -> dict:
    file = f.get("evidence_file") if isinstance(f.get("evidence_file"), dict) else {}
    return _named(by="finding", question=f.get("q"), check=f.get("check"), task_id=f.get("on_task"),
                  file_id=file.get("id"), file=file.get("name"))


def stored_lines(alert: dict, ans: list, findings, event_line) -> list:
    """Every line a claim may cite, earliest first: each record and event of the case, each row kept of its checks, each
    row its findings retrieved. Each `{at, text, hay, names, from}`, the same line once; `hay` is what its records hold,
    which can be more than `text` prints (`_on_line`); `from` is every place it was collected (`by`: `detection`, `check`,
    `finding`) with the ids that place has, and none is made up."""
    rows: list = []
    for rec in [alert] + [m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]:
        src = _named(by="detection", rule_id=rec.get("rule_id"), case_id=rec.get("cid"))
        rows.append(("event", rec, src))
        rows += [("event", e, src) for e in rec.get("contributing_events") or [] if isinstance(e, dict)]
        rows += [("event", e, src) for e in entity_scope.triggering_events(rec) if isinstance(e, dict) and e is not rec]
    for a in ans:
        src = _named(by="check", check=a["check"], entity=a["entity"], window=a["window"], task_id=a["task_id"],
                     case_id=a["cited_from"])
        rows += [("row", r, src) for r in a["rows"]]
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        got = f.get("check_rows") if isinstance(f.get("check_rows"), dict) else {}
        cols = [str(c) for c in got.get("columns") or []]
        src = _finding_source(f)
        rows += [("row", r if isinstance(r, dict) else dict(zip(cols, r)), src) for r in got.get("rows") or []]
        rows += [("row", r, src) for r in f.get("rows") or [] if isinstance(r, dict)]
    seen: dict = {}
    for how, r, src in rows:
        text = event_line(r) if how == "event" else evidence_matrix._line(r)
        if not text:
            continue
        hay, names = _values_of(r)
        ln = seen.setdefault(text, {"at": _at(r), "text": text, "hay": {}, "names": set(), "from": []})
        ln["hay"][hay] = None
        ln["names"] |= names
        src = {**src, **_named(event_id=r.get("event_id"), event_ids=r.get("event_ids"))}
        if src not in seen[text]["from"]:
            seen[text]["from"].append(src)
    return _sorted_lines([{**ln, "hay": "\n".join(ln["hay"])} for ln in seen.values()])


def _specific(tok: str) -> bool:
    """A token that names a value a log can hold: a digit or a path, address or account mark in it; not an ATT&CK id, a
    date or a bare number, which no claim is cited by."""
    t = tok.lower()
    if len(t) < 3 or t in _NOT_VALUES or _ATTACK_ID.fullmatch(tok) or t.isdigit():
        return False
    if _DATE_LIKE.fullmatch(t) and not _IPV4.fullmatch(t):
        return False
    return bool(re.search(r"[\d._\\/@$:]", t))


def _tokens(sentence: str) -> list:
    """The words of a sentence as a reader would quote them: a back-quoted value whole, others split on space."""
    quoted = re.findall(r"`([^`\n]+)`", sentence)
    rest = re.sub(r"`[^`\n]+`", " ", sentence)
    return _distinct(t for t in quoted + [w.strip(_STRIP) for w in rest.split()] if t.strip(_STRIP))


def _held(hay: str, tok: str) -> bool:
    return re.search(r"(?<![\w.-])" + re.escape(tok.lower()) + r"(?![\w-])", hay) is not None


def _on_line(ln: dict, tok: str) -> bool:
    """Whether a value a line's record holds is in the text the report prints of it."""
    return _held(ln["text"].lower(), tok.replace("`", "'"))


def _in_record(toks: list) -> str:
    return f"{', '.join(_code(t) for t in toks)} in its record, not on the line"


def _pivots(alert: dict) -> set:
    """The case's own host and tenant: naming them says what a sentence is about, and cites no line."""
    return {str(v).strip().lower() for v in (alert.get("hostname"), alert.get("entity_value"), alert.get("tenant_id"))
            if v not in (None, "")}


class _Refs:
    """`[L<n>]` of each line a section cites, the same line one number, and which are printed yet."""

    def __init__(self):
        self.number: dict = {}
        self.printed: set = set()

    def of(self, text: str) -> str:
        return self.number.setdefault(text, f"L{len(self.number) + 1}")

    def line(self, text: str) -> str:
        """`[L1] the line whole` the first time, `[L1]` after it."""
        ref = self.of(text)
        if text in self.printed:
            return f"[{ref}]"
        self.printed.add(text)
        return f"[{ref}] {text}"


def _cite_sentence(sentence: str, lines: list, pivots: set, refs: _Refs) -> tuple:
    """(the sentence with its citation or its mark, the `L<n>` of the stored line that cites it or "", the specific values
    no line holds, the values only its record holds, the values printed on that line). A token the case's own host alone holds
    cites nothing."""
    toks = [t for t in _tokens(sentence) if t.lower() not in pivots]
    specific = [t for t in toks if _specific(t)]
    best, best_held, best_rank = None, [], (0, 0)
    for ln in lines:
        held = [t for t in toks if t.lower() in ln["names"] or (t in specific and _held(ln["hay"], t))]
        rank = (len(held), sum(_on_line(ln, t) for t in held))
        if rank > best_rank:
            best, best_held, best_rank = ln, held, rank
    if best is None:
        return f"{sentence} {UNCITED_MARK}: no line this report read holds what it names", "", specific, [], []
    unheld = [t for t in specific if not any(_held(ln["hay"], t) for ln in lines)]
    tail = f"; ⚠ no line this report read holds {', '.join(_code(t) for t in unheld)}" if unheld else ""
    hidden = [t for t in best_held if not _on_line(best, t)]
    printed = [t for t in best_held if t not in hidden]
    says = [", ".join(_code(t) for t in printed), _in_record(hidden) if hidden else ""]
    ref = refs.of(best["text"])
    return f"{sentence} [{ref} holds {'; and '.join(x for x in says if x)}{tail}]", ref, unheld, hidden, printed


def cited_line(text, lines: list, refs: _Refs, pivot=lambda tok: False) -> str:
    """The collected line free text rests on, as this report cites it (`_Refs.line`): one it names by an `[L<n>]` the
    report gives, else the stored line that holds most of the specific values it quotes (`_specific`) but a `pivot` —
    the case's own host, which names what the text is about and cites no line, and the values only that line's record
    holds; "" when it names none and no stored line holds what it quotes."""
    given = {v: t for t, v in refs.number.items()}
    named = next((given[f"L{n}"] for n in re.findall(r"\[L(\d+)\]", str(text or "")) if f"L{n}" in given), None)
    if named is not None:
        return refs.line(named)
    toks = [t for t in _tokens(str(text or "")) if _specific(t) and not pivot(t)]
    proof = [t for t in toks if not _ACCOUNT.fullmatch(t)]
    held = [(sum(_held(ln["hay"], t) for t in proof), sum(_held(ln["hay"], t) for t in toks),
             sum(_on_line(ln, t) for t in toks), i) for i, ln in enumerate(lines or [])]
    best = max(held, default=(0, 0, 0, 0))
    if not best[0]:
        return ""
    ln = lines[best[-1]]
    hidden = [t for t in toks if _held(ln["hay"], t) and not _on_line(ln, t)]
    return refs.line(ln["text"]) + (f" ({_in_record(hidden)})" if hidden else "")


def mark_claim(text, lines: list, pivots: set, refs: _Refs) -> dict:
    """The investigation's free text, each sentence held to the stored lines: `{"marked", "sentences", "uncited",
    "cited", "said"}`; `cited` the lines its citations rest on, `said` each sentence that claims something with the line
    that cites it. Nothing is deleted: a suppressed claim is one nobody can review."""
    said = [s.strip() for s in _SENTENCE.split(str(text or "").strip()) if s.strip()]
    done, uncited, held = [], 0, []
    for s in said:
        if report_guard.is_guard_phrase(s):
            done.append(s)
            continue
        marked, ref, unheld, hidden, printed = _cite_sentence(s, lines, pivots, refs)
        done.append(marked)
        uncited += not ref
        held.append({"text": s, "line": ref, "unheld": unheld, "not_printed": hidden, "on_line": printed})
    cited = [ln["text"] for ln in lines if ln["text"] in refs.number]
    return {"marked": " ".join(done), "sentences": len(said), "uncited": uncited, "cited": cited, "said": held}


def _item_marks(rec: str, found: list) -> list:
    low = rec.lower()
    out = []
    for i in found:
        value = i["value"].lower()
        tail = re.split(r"[\\/]", value)[-1]
        if re.search(rf"(?<![\w-]){re.escape(i['id'])}(?![\w-])", rec, re.I) or _held(low, value) \
                or (len(tail) >= 3 and _held(low, tail)):
            out.append(i["id"])
    return out


def _rc_named(rec: str, rc: dict) -> bool:
    """Whether a recommendation names the established way in: a value of its lines, or the stage by name."""
    if rc.get("state") != ESTABLISHED:
        return False
    low = rec.lower()
    if "initial access" in low or "root cause" in low or re.search(r"\bRC\b", rec):
        return True
    return any(_held(low, str(v).lower()) for k in ("cves", "sources", "accounts", "paths") for v in rc.get(k) or [])


def mark_recommendations(recs, found: list, rc: dict) -> dict:
    """Each recommendation with what cites it: `[E1, E3]`, `[RC]`, or `UNCITED_MARK`. `{"marked", "uncited", "said"}`."""
    recs = [recs] if isinstance(recs, str) else [r for r in recs or [] if r]
    out, uncited, said = [], 0, []
    for r in recs:
        text = r if isinstance(r, str) else json.dumps(r, ensure_ascii=False, default=str)
        cites = _item_marks(text, found) + (["RC"] if _rc_named(text, rc) else [])
        said.append({"text": text, "cites": cites})
        if cites:
            out.append(f"{text} [{', '.join(cites)}]")
            continue
        uncited += 1
        out.append(f"{text} {UNCITED_MARK}: it names no item of the eradication list and not the root cause")
    return {"marked": out, "uncited": uncited, "said": said}


def _listed(values, shown: int = 5) -> str:
    vals = list(values or [])
    more = len(vals) - shown
    return ", ".join(_code(v) for v in vals[:shown]) + (f" and {more} more on the lines" if more > 0 else "")


def closing_steps(rc: dict) -> list:
    """What closes the way in, from what its cited lines name, `[RC]`: nothing for a root cause not established."""
    if rc.get("state") != ESTABLISHED:
        return []
    hosts, srcs, cves = _listed(rc.get("hosts")), _listed(rc.get("sources")), _listed(rc.get("cves"))
    block = f"; block {srcs}" if srcs else ""
    on = f" on {hosts}" if hosts else ""
    behind = f" behind {_listed(rc.get('paths'))}" if rc.get("paths") else ""
    steps = {
        "web": f"Close the way in{on}: patch {cves or 'the application that answered'}{behind}{block}",
        "edge": f"Patch the appliance{on}{f' for {cves}' if cves else ''}, and review its admin accounts and "
                f"configuration changes{block}",
        "account": f"Reset {_listed(rc.get('accounts')) or 'the account on the cited lines'}, revoke its sessions and "
                   f"tokens, and find where the credential was exposed{block}",
        "remote": f"Close or restrict the remote service{on}, and require a second factor on it{block}",
        "phish": f"Purge the message and block what it links to; reset the accounts on {hosts or 'the machines that reached it'}",
    }
    return [f"{steps.get(v, 'Close ' + _VECTORS.get(v, v))} [RC]" for v in rc.get("vectors") or []]


def _guard_report(rep: dict, concluded: bool) -> dict:
    verdict = str(rep.get("proposed_verdict") or rep.get("verdict") or "").strip().upper()
    guard_verdict = verdict or ("REVIEW" if (not concluded or rep.get("no_conclusion")) else "")
    return report_guard.enforce_verdict_prose_consistency(guard_verdict, rep) if guard_verdict else dict(rep)


def read(alert: dict, report: dict, census=None, findings=None, checks_census=None, event_line=None,
         concluded: bool = True) -> dict:
    """The whole reading the report renders: `{"chain", "root_cause", "items", "claim", "recommendations", "refs",
    "item_checks", "lines", "evidence_files", "root_cause_fallback", "guarded_report", "report_guard_rewrites",
    "scope", "tp_progression", "is_campaign"}`.
    `report` is read, never changed; `claim["marked"]` and `recommendations["marked"]` are what the report prints in
    place of the model's text."""
    a = alert if isinstance(alert, dict) else {}
    rep = _guard_report(report if isinstance(report, dict) else {}, concluded)
    c = checks_census if isinstance(checks_census, dict) else {}
    line_of = event_line or _plain_line
    ans = answers(census)
    from agents import backward_hunt
    older = backward_hunt.entry_lines(c.get("backward"))
    chain = kill_chain(a, rep, ans, line_of, older)
    rc = root_cause(a, rep, chain, ans, concluded, checks_census)
    found = items(ans)
    refs = _Refs()
    for ln in rc["lines"][:_SHOWN]:
        refs.of(ln["text"])
    for st in chain["stages"]:
        for ln in st["lines"][:_SHOWN]:
            refs.of(ln["text"])
    lines = stored_lines(a, ans, [*(findings or []), {"q": "backward hunt", "rows": [x["row"] for x in older]}], line_of)
    claim = mark_claim(rep.get("root_cause"), lines, _pivots(a), refs)
    recs = mark_recommendations(rep.get("recommendations") or rep.get("lessons") or [], found, rc)
    ev_files = report_guard.collect_evidence_file_refs(
        findings or [], rep.get("evidence") or rep.get("vera_findings"))
    rc_fallback = report_guard.render_cited_root_cause_fallback(a, findings or [])
    sc = c.get("scope") if isinstance(c.get("scope"), dict) else {}
    rule = rep.get("verdict_rule") if isinstance(rep.get("verdict_rule"), dict) else {}
    verdict = str(rep.get("verdict") or rep.get("proposed_verdict") or "").strip().upper()
    tp_prog = compute_tp_progression(a, sc, chain, verdict=verdict) if verdict == "TP" else ""
    is_camp = bool(a.get("campaign") is True or str(a.get("alert_type") or "").upper() == "CAMPAIGN"
                   or a.get("campaign_member_alerts"))
    return {"chain": chain, "root_cause": rc, "items": found, "claim": claim, "recommendations": recs, "refs": refs,
            "lines": lines, "evidence_files": ev_files, "root_cause_fallback": rc_fallback,
            "guarded_report": rep, "report_guard_rewrites": list(rep.get("_report_guard_rewrites") or []),
            "tally": _tally(checks_census), "item_checks": {x["check"] for x in ans if x["check"] in ITEMS},
            "checks_note": str(c.get("error") or c.get("note") or ""), "backward": c.get("backward"),
            "scope": sc, "tp_progression": tp_prog, "is_campaign": is_camp, "alert": a,
            "review_followup": rule.get("review_followup") if verdict == "REVIEW" else None,
            "proposals": rule.get("proposals")}


def unread(report: dict, why) -> dict:
    """The reading of a case whose stored lines code could not read: a root cause not established, and why; the free text
    and the recommendations marked, since nothing cites them. A fault costs this reading, never the report."""
    raw_rep = report if isinstance(report, dict) else {}
    rep = _guard_report(raw_rep, bool(raw_rep.get("proposed_verdict") or raw_rep.get("verdict")))
    rc = {"tactic": ENTRY, "name": attack_chains.TACTIC_NAMES[ENTRY], "at": None, "lines": [], "vectors": [],
          "verdict": "", "state": NOT_ESTABLISHED, "missing": [f"Code could not read this case's stored lines: {why}."]}
    refs = _Refs()
    return {"chain": {"stages": [], "not_seen": [], "claimed": [], "label": ""}, "root_cause": rc, "items": [], "refs": refs,
            "lines": [], "unread": str(why), "evidence_files": [], "root_cause_fallback": "", "guarded_report": rep,
            "report_guard_rewrites": list(rep.get("_report_guard_rewrites") or []),
            "claim": mark_claim(rep.get("root_cause"), [], set(), refs), "tally": {}, "item_checks": set(), "checks_note": "",
            "scope": {}, "tp_progression": "", "is_campaign": False, "alert": {},
            "recommendations": mark_recommendations(rep.get("recommendations") or rep.get("lessons") or [], [], rc)}


def provenance(view: dict) -> dict:
    """`_provenance`, or `{"error"}`: a fault here costs the stored provenance, never the conclusion."""
    try:
        return _provenance(view)
    except Exception as e:                                        # noqa: BLE001
        log.warning("[report] the provenance of this conclusion could not be built: %r", e)
        return {"error": f"{type(e).__name__}: {e}"}


def _provenance(view: dict) -> dict:
    """What each claim of a rendered report rests on, as the store keeps it beside the conclusion, so a reader follows a
    claim to its line without parsing the document. Call it after the document is rendered: rendering numbers lines too.
    `lines`: each `[L<n>]` the document gives, whole, with every place it was collected (`stored_lines`' `from`; [] when
    no stored line is that text). `root_cause`, `stages`: the lines each prints and how many `more` the case holds;
    `claims`: the investigation's sentences, `not_printed` the values the line's record holds and its text does not show,
    for a reader to open the record; `items`, `recommendations`: §14's. {} for a view that was never read."""
    if not view:
        return {}
    number, stored = view["refs"].number, {ln["text"]: ln for ln in view["lines"]}

    def shown(lines: list) -> dict:
        return {"lines": [number[ln["text"]] for ln in lines[:_SHOWN]],
                "more": max(0, len(lines) - _SHOWN) + sum(int(ln.get("more") or 0) for ln in lines)}

    rc = view["root_cause"]
    return {**({"error": view["unread"]} if view.get("unread") else {}),
            "lines": [{"ref": ref, "text": text, "at": _when((stored.get(text) or {}).get("at")),
                       "from": (stored.get(text) or {}).get("from") or []} for text, ref in number.items()],
            "root_cause": {"state": rc["state"], "vectors": rc["vectors"], "missing": rc["missing"], **shown(rc["lines"])},
            "stages": [{"tactic": s["tactic"], "detections": s["detections"], **shown(s["lines"])}
                       for s in view["chain"]["stages"]],
            "claims": view["claim"]["said"], "recommendations": view["recommendations"]["said"],
            "items": [{**{k: i[k] for k in ("id", "kind", "value", "host", "check", "line")},
                       **_named(task_id=i["task_id"], case_id=i["cited_from"])} for i in view["items"]]}


def _head_md(rc: dict, refs: _Refs) -> list:
    if rc["state"] == ESTABLISHED:
        out = [f"**{ESTABLISHED_MARK}:** {rc['name']} ({rc['tactic']})"
               + (f", first seen {_code(_when(rc['at']))}" if rc.get("at") is not None else "") + ".",
               "- **Vector:** " + "; ".join(_VECTORS.get(v, v) for v in rc["vectors"])]
    elif rc["state"] == NOT_AN_INCIDENT:
        out = [f"**{NOT_ESTABLISHED_MARK}** — {NOT_AN_INCIDENT_MARK}: no way in is claimed."]
    else:
        out = [f"**{NOT_ESTABLISHED_MARK}.**"]
        if rc["vectors"]:
            out.append(f"- **{CANDIDATE_MARK}:** " + "; ".join(_VECTORS.get(v, v) for v in rc["vectors"]))
    named = (("Vulnerability", rc.get("cves")), ("Exposed credential", rc.get("accounts") if "account" in rc["vectors"] else []),
             ("Source", rc.get("sources")), ("Path", rc.get("paths")))
    if rc["state"] != NOT_AN_INCIDENT:
        out += [f"- **{label}:** {_listed(vals)}" for label, vals in named if vals]
    if rc["lines"]:
        said = "Cited log lines" if rc["state"] == ESTABLISHED else "Lines at this stage, not yet a finding"
        out.append(f"- **{said}:**")
        out += [f"  - {refs.line(ln['text'])}" for ln in rc["lines"][:_SHOWN]]
        more = len(rc["lines"]) - _SHOWN + sum(int(ln.get("more") or 0) for ln in rc["lines"])
        if more > 0:
            out.append(f"  - (+{more} more of this stage, on the case's evidence files)")
    if rc["missing"]:
        out += [MISSING_HEAD] + [f"- {m}" for m in rc["missing"]]
    return out


def _stage_md(n: int, st: dict, refs: _Refs) -> str:
    when = f"{_code(_when(st['at']))} " if st["at"] is not None else "(no event time) "
    head = f"{n}. {when}**{st['name']} ({st['tactic']})**"
    if not st["lines"]:
        return (f"{head} — declared by {', '.join(_code(d) for d in st['detections']) or 'a detection'}; "
                f"**no collected line cites it**, so it is asserted, not shown.")
    shown = st["lines"][:_SHOWN]
    means = list(dict.fromkeys(ln["means"] for ln in shown))
    more = len(st["lines"]) - len(shown) + sum(int(ln.get("more") or 0) for ln in st["lines"])
    return (f"{head} — " + "; ".join(refs.line(ln["text"]) for ln in shown)
            + (f" (+{more} more, on the case's evidence files)" if more > 0 else "") + " → " + "; ".join(means) + ".")


def _not_seen_md(chain: dict, tally: dict, note: str) -> list:
    rows, unasked = [], []
    for n in chain["not_seen"]:
        asked = _asked_words(tally.get(n["tactic"]))
        said = f" — on chain _{chain['label']}_ it {n['when']}" if n.get("when") else ""
        if asked or said:
            rows.append(f"- {n['name']} ({n['tactic']}): {asked or 'no check of this stage ran on this case'}{said}")
        else:
            unasked.append(f"{n['name']} ({n['tactic']})")
    if unasked:
        rows.append(f"- No check of these stages ran on this case: {', '.join(unasked)}")
    out = ["**Stages not seen** (not seen is not absent: BLIND and not run say nothing either way)"
           + (f" — the playbook checks did not run: {note}" if note else "") + ":"] + rows if rows else []
    if chain["claimed"]:
        out.append("**Claimed by the investigation, no collected line shows it:** "
                   + ", ".join(f"{c['name']} ({c['tactic']})" for c in chain["claimed"]) + ".")
    return out


def _proposals_md(props) -> list:
    """What would fill each blank cell of a reading still standing, in the wording the REVIEW reason uses; a filled one is
    no blank, and is only counted."""
    lines = evidence_matrix.proposal_lines(props)
    if not lines:
        return []
    filled = evidence_matrix.proposal_counts(props)["proposals_filled"]
    return ["", f"**{NOT_SEEN_MARK}** — what would fill each blank cell of a reading still standing. A proposal fills nothing, and a "
                f"blank cell counts for and against nothing" + (f"; {filled} other(s) were filled by a test this run" if filled else "") + ":"
            ] + [f"- {ln}" for ln in lines]


def evidence_files_md(view: dict) -> str:
    """Distinct `evidence_file` names/ids collected on this case, for G2 citation visibility."""
    refs = view.get("evidence_files") or [] if isinstance(view, dict) else []
    if not refs:
        return ""
    return "**Evidence files:** " + ", ".join(_code(r) for r in refs)


def root_cause_md(view: dict) -> str:
    """§8's mandatory head: the root cause or what is missing, intact triggering/check event citations,
    evidence-file citations, then the kill chain by event time, the stages not seen, and what would
    fill the blank cells of the readings still standing."""
    refs, rc, chain = view["refs"], view["root_cause"], view["chain"]
    from agents import backward_hunt
    out = _head_md(rc, refs)
    followup = view.get("review_followup")
    if isinstance(followup, dict) and followup.get("summary"):
        out += ["", "### Next discriminating test", str(followup["summary"])]
    fallback = str(view.get("root_cause_fallback") or "").strip()
    if fallback and rc.get("state") != NOT_AN_INCIDENT:
        out += ["", "**Cited triggering & positive evidence (intact IDs):**", fallback]
    ev_line = evidence_files_md(view)
    if ev_line:
        out += ["", ev_line]
    dwell = backward_hunt.dwell_md(view.get("backward"), refs)
    out += ([""] + dwell if dwell else []) + ["", "### Kill chain by event time, across every member"]
    out += [_stage_md(i, st, refs) for i, st in enumerate(chain["stages"], 1)] or [
        "_No detection on this case declares a stage and no stored line shows one, so the chain is UNESTABLISHED, not "
        "empty._"]
    return "\n".join(out + [""] + _not_seen_md(chain, view["tally"], view["checks_note"]) + _proposals_md(view.get("proposals")))


def claim_lines_md(view: dict) -> str:
    """The lines the investigation's sentences cite that the section has not printed yet, each whole."""
    claim, refs = view["claim"], view["refs"]
    return "\n".join(f"- {refs.line(t)}" for t in claim["cited"] if t not in refs.printed)


def claim_md(view: dict) -> str:
    """The investigation's root-cause text with each sentence's citation, and the lines it cites."""
    if not view["claim"]["sentences"]:
        return ""
    lines = claim_lines_md(view)
    return "### What the investigation wrote, each sentence checked against the stored lines\n" \
        + view["claim"]["marked"] + (f"\n\n{lines}" if lines else "")


def _item_md(i: dict) -> str:
    where = f"on {_code(i['host'])}" + (f" (answered on case #{i['cited_from']})" if i.get("cited_from") else "")
    line = f"line: {_code(i['line'])}" if i["line"] else (
        f"the store kept no line for this answer; its rows are on {task_kind.task_ref(i['task_id'], i['check'])}")
    also = f" (also `{'`, `'.join(dict.fromkeys(i['also']))}`)" if i["also"] else ""
    return f"**{i['id']} · {i['kind']}** {_code(i['value'])} {where}: {i['do']}. Check `{i['check']}`{also}; {line}."


def eradication_md(view: dict) -> str:
    """§14.3: every item with its check and line, its commands where its value is one a command may carry, and which
    item checks gave none."""
    found, tally = view["items"], view["tally"]
    head = ("**Nothing here is executed.** Each item is an analyst's decision, from an answered check, on the log line "
            "it rests on.")
    parts = [head] if found else []
    for i in found:
        parts.append(f"- {_item_md(i)}")
        cmd = response_actions.item_md(i)
        if cmd:
            parts.append(cmd)
    words = []
    for cid in ITEMS:
        if cid in view["item_checks"]:
            continue
        said = next((_NOT_ANSWERED.get(st, st) for st, by in (tally.get(_stage_of(cid)) or {}).items() if cid in by),
                    "did not run on this case")
        words.append(f"`{cid}`: {said}")
    tail = "The checks that would name an item and named none — " + "; ".join(words) + "." if words else ""
    return "\n\n".join(p for p in parts + ([tail] if tail else []) if p) or "_No item._"


def task_items_md(found: list) -> str:
    """The items on an eradication task, each with its check, its line and its commands."""
    if not found:
        return ""
    body = []
    for i in found:
        body.append(f"- {_item_md(i)}")
        cmd = response_actions.item_md(i)
        if cmd:
            body.append(cmd)
    return ("**Found on this case, from the checks' answers** — each with its check and its log line. The platform "
            "executes none of them.\n\n" + "\n\n".join(body))


def opened(record: dict | None) -> list:
    """The playbooks a run opened on the case, each once and in the order it opened: `{playbook, why}`, `why` "" for one
    the detection declares."""
    r = record if isinstance(record, dict) else {}
    why: dict = {}
    for d in r.get("decisions") or []:
        if isinstance(d, dict) and d.get("open") and d.get("open_playbook"):
            why.setdefault(str(d["open_playbook"]), str(d.get("why") or d.get("declared") or ""))
    names = dict.fromkeys(str(p) for p in [*(r.get("playbooks") or []), *(r.get("opened") or [])] if p)
    return [{"playbook": p, "why": why.get(p, "")} for p in names]


APPROVERS = ("soc_analyst_l2", "soc_analyst_l3", "ciso")


def _stricter(held: dict, other: dict) -> None:
    """`held`, with what `other` asks beyond it: two playbooks that declare one action disagree on what approving it
    risks, and which opened first says nothing about which is right. A role or a radius no list holds ranks highest."""
    def top(values, order) -> int:
        return max((order.index(v) if v in order else len(order) for v in values), default=-1)
    if top(other.get("approver_role") or [], APPROVERS) > top(held.get("approver_role") or [], APPROVERS):
        held["approver_role"] = list(other["approver_role"])
    if top([other.get("blast_radius")], playbooks.BLAST_RADII) > top([held.get("blast_radius")], playbooks.BLAST_RADII):
        held.update(blast_radius=other.get("blast_radius"), service_impact=other.get("service_impact") or "")
    held["requires_approval"] = bool(held.get("requires_approval", True) or other.get("requires_approval", True))
    held["reversible"] = bool(held.get("reversible", True) and other.get("reversible", True))
    held["auto_execute"] = bool(held.get("auto_execute") and other.get("auto_execute"))
    held["precautions"] = list(dict.fromkeys([*(held.get("precautions") or []), *(other.get("precautions") or [])]))
    held.update({k: True for k in ("notify_legal_if_pii", "notify_dlp") if other.get(k)})


def response_specs(opened_playbooks) -> list:
    """The response tasks of these playbooks, once each by action id, in the first playbook's words and with the
    strictest approval, widest blast radius and every precaution of those that declare it (`_stricter`). Each
    `{**spec, playbook, why, checks, declared_by}`, `checks` the union of theirs."""
    by: dict = {}
    for o in opened_playbooks or []:
        name = str(o.get("playbook") or "") if isinstance(o, dict) else str(o or "")
        why = str(o.get("why") or "") if isinstance(o, dict) else ""
        pb = playbooks.playbook_named(name)
        for spec in map(playbooks.response_task, pb.get("response_tasks") or []):
            held = by.setdefault(spec.get("id") or spec["title"],
                                 dict(spec, playbook=name, why=why, checks=[], declared_by=[]))
            _stricter(held, spec)
            held["declared_by"] += [name] if name not in held["declared_by"] else []
            held["checks"] += [c for c in pb.get("checks") or [] if c not in held["checks"]]
    return list(by.values())


def items_for(spec: dict, found: list) -> list:
    """The items an eradication task covers: those its playbooks' checks named, or every item for a task whose playbook
    names no check. Any other phase, none."""
    if response_actions.phase_of(spec.get("title") or "") != "eradication":
        return []
    mine = [i for i in found if i["check"] in (spec.get("checks") or [])]
    return mine or (found if not spec.get("checks") else [])


def _has_containment_evidence(alert: dict, scope: dict) -> bool:
    if scope.get("containment_confirmed") is True or scope.get("containment_verified") is True:
        return True
    return bool(alert.get("containment_confirmed") is True or alert.get("containment_verified") is True)


def _progression_witness(scope: dict) -> tuple:
    """A directed chain of three distinct events, each with a line on the case."""
    chains = scope.get("chains")
    bridges = chains.get("bridges") if isinstance(chains, dict) else None
    if not isinstance(bridges, dict):
        return "", []
    spread = bridges.get("spread")
    if isinstance(spread, dict) and _three_events(spread.get("events"), spread.get("lines")):
        return "spread", spread["lines"]
    verified = bridges.get("verified")
    for r in verified if isinstance(verified, list) else []:
        if not isinstance(r, dict):
            continue
        events = (r.get("cause"), r.get("effect"), r.get("impact_event"))
        if r.get("impact") == "succeeded" and _three_events(events, r.get("lines") or []):
            return "succeeded_unisolated", r["lines"]
    return "", []


def _three_events(events, lines) -> bool:
    return (isinstance(events, (tuple, list)) and len(events) == 3 and isinstance(lines, list) and len(lines) == 3
            and all(isinstance(x, str) and x.strip() for x in [*events, *lines]) and len(set(events)) == 3)


def compute_tp_progression(alert: dict | None, scope: dict | None, chain: dict | None = None,
                           verdict: str = "") -> str:
    """The five existing ChatOps codes. Absence of a code means UNKNOWN."""
    if verdict and verdict.strip().upper() != "TP":
        return ""
    sc = scope if isinstance(scope, dict) else {}
    a = alert if isinstance(alert, dict) else {}
    progress, _ = _progression_witness(sc)
    if progress:
        if (progress != "spread" and _has_containment_evidence(a, sc) and not sc.get("unverified_blind_spots")
                and not ((sc.get("chains") or {}).get("business") or {}).get("blind")):
            return "contained"
        return progress
    if sc.get("trigger_assessment") == "CONTAINED_OR_BLOCKED_ATTEMPT":
        return "blocked"
    cited_stages = {str(s.get("tactic") or "") for s in ((chain or {}).get("stages") or ())
                    if isinstance(s, dict) and s.get("lines")}
    if sc and not sc.get("confirmed_scope") and cited_stages and cited_stages <= _ATTEMPT_STAGES:
        return "attempted"
    return ""


def _table_cell(value: object) -> str:
    """Render a Markdown table cell whole without cutting any value; neutralise newlines and pipes."""
    if value in (None, ""):
        return "None"
    text = " ".join(str(value).splitlines()).strip()
    return text.replace("|", "\\|") if text else "None"


def _confirmed_entry_text(item: dict) -> str:
    ent = item.get("entity") or item.get("id") or "case"
    st = item.get("stage") or ""
    sname = item.get("stage_name") or attack_chains.TACTIC_NAMES.get(st, st)
    cids = ", ".join(f"`{c}`" for c in (item.get("checks") or ()))
    return f"`{ent}` · {st} ({sname})" + (f" via {cids}" if cids else "")


def _ruled_out_entry_text(item: dict) -> str:
    ent = item.get("entity") or item.get("id") or "case"
    mech = item.get("mechanism") or item.get("stage") or "unknown"
    st = item.get("stage") or ""
    cids = ", ".join(f"`{c}`" for c in (item.get("checks") or ()))
    wtxt = "; ".join(evidence_matrix._witness_text(w) for w in (item.get("witnesses") or ()) if isinstance(w, dict))
    return f"`{ent}` · `{mech}` [{st}] via {cids}" + (f" — witnesses: {wtxt}" if wtxt else "")


def _blind_entry_text(item: dict) -> str:
    ent = item.get("entity") or item.get("id") or "case"
    st = item.get("stage") or ""
    parts: list[str] = []
    need_set: list[str] = []
    for c in item.get("checks") or ():
        cid = str((c or {}).get("check") or "")
        st_code = str((c or {}).get("status") or "blind")
        parts.append(f"`{cid}` ({st_code})" if cid else st_code)
        chk = checks.check_named(cid) if cid else {}
        for n in chk.get("needs") or ():
            label = f"`{n}` ({checks.SOURCES.get(n, n)})"
            if label not in need_set:
                need_set.append(label)
    note = str(item.get("note") or "")
    head = f"`{ent}` · {st}" if ent != "case" or st else (note or "unprobed scope")
    enable = "enable " + "; ".join(need_set) if need_set else (note or "run playbook presence probes")
    return f"{head}: {', '.join(parts)} — {enable}"


def _campaign_scope_rows(alert: dict, scope: dict) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for item in scope.get("confirmed_scope") or ():
        row = (str(item.get("kind") or "entity"), str(item.get("entity") or ""), str(item.get("stage") or ""),
               "CONFIRMED: " + ", ".join(item.get("checks") or ()))
        if row not in seen and row[1]:
            seen.add(row)
            rows.append(row)
    for item in scope.get("ruled_out_channels") or ():
        row = (str(item.get("kind") or "entity"), str(item.get("entity") or ""), str(item.get("stage") or ""),
               f"RULED_OUT `{item.get('mechanism')}`: " + ", ".join(item.get("checks") or ()))
        if row not in seen and row[1]:
            seen.add(row)
            rows.append(row)
    for item in scope.get("unverified_blind_spots") or ():
        cids = ", ".join(str((c or {}).get("check") or (c or {}).get("status") or "") for c in (item.get("checks") or ()))
        row = (str(item.get("kind") or "entity"), str(item.get("entity") or ""), str(item.get("stage") or ""),
               f"BLIND: {cids}")
        if row not in seen and row[1]:
            seen.add(row)
            rows.append(row)
    for m in alert.get("campaign_member_alerts") or ():
        if not isinstance(m, dict):
            continue
        tactics = ", ".join(attack_chains.tactics_of(m)) or "unstaged"
        rid = str(m.get("rule_id") or m.get("alert_type") or "member")
        for kind, field in (("host", "hostname"), ("account", "user_name")):
            val = str(m.get(field) or "").strip()
            row = (kind, val, tactics, f"MEMBER_DETECTION: `{rid}`")
            if val and row not in seen:
                seen.add(row)
                rows.append(row)
    return rows


def campaign_scope_md(alert: dict, scope: dict) -> str:
    """Render campaign scope table grouped by host/account and ATT&CK stage without truncating values."""
    rows = _campaign_scope_rows(alert if isinstance(alert, dict) else {}, scope if isinstance(scope, dict) else {})
    if not rows:
        return ""
    kept, dropped = whole.capped(rows, SCOPE_ROWS_SHOWN)
    lines = [
        "### Campaign Scope by Host, Account & Stage",
        "",
        "| Kind | Entity (host / account) | Stage | Scope & Evidence |",
        "|---|---|---|---|",
    ]
    for kind, ent, st, ev in kept:
        lines.append(f"| {_table_cell(kind)} | {_table_cell(ent)} | {_table_cell(st)} | {_table_cell(ev)} |")
    if dropped:
        lines.append("")
        lines.append(f"_({dropped} whole campaign scope row(s) omitted; full member records are on `campaign-members` "
                     f"and the `[TORA]` check tasks' evidence files.)_")
    return "\n".join(lines)


def path_md(view: dict, sc: dict) -> str:
    """How far the case got and what of the job was seen, in the matrix's own words. A stage only a recorded line shows is
    named apart: code ties it to no detection."""
    path, out = sc.get("path"), []
    if path is not None:
        shown = {*path.get("own", ()), *path.get("members", ()), *(s["stage"] for s in path.get("seen", ()))}
        also = [f"- A recorded line shows `{o.get('technique')}` {o.get('what')}, {st['name']}, which code ties to no detection: "
                f"`{o.get('line')}`" for st in (view.get("chain") or {}).get("stages") or [] if st["tactic"] not in shown
                for o in st.get("observed") or []]
        out += ["### How Far It Got", *case_path.lines(path), *also]
    job = announced_work.lines(sc.get("work") or {}, sc.get("chains") or {})
    return "\n\n".join(p for p in ("\n".join(out), "\n".join(["### The Job", *job]) if job else "") if p)


def scope_md(view: dict | None) -> str:
    """Render SC-5 3-column Scope & Blast-Radius table, TP progression, and campaign entity-stage table."""
    v = view if isinstance(view, dict) else {}
    sc = v.get("scope") if isinstance(v.get("scope"), dict) else {}
    prog = str(v.get("tp_progression") or "")
    is_camp = bool(v.get("is_campaign"))
    alert = v.get("alert") if isinstance(v.get("alert"), dict) else {}
    report = v.get("guarded_report") or {}
    out: list[str] = []
    if prog in TP_PROGRESSIONS:
        out.append(f"**TP progression (code):** **{TP_PROGRESSIONS[prog]}**")
        _, lines = _progression_witness(sc)
        out.extend(f"- `{line}`" for line in lines)
    elif str(report.get("verdict") or report.get("proposed_verdict") or "").strip().upper() == "TP":
        out.append("**TP progression (code):** **UNKNOWN**. Verify the outcome on the target and its link to the attack.")
    out.append(path_md(v, sc))
    if sc:
        conf = [_confirmed_entry_text(x) for x in (sc.get("confirmed_scope") or ()) if isinstance(x, dict)]
        ro = [_ruled_out_entry_text(x) for x in (sc.get("ruled_out_channels") or ()) if isinstance(x, dict)]
        blind = [_blind_entry_text(x) for x in (sc.get("unverified_blind_spots") or ()) if isinstance(x, dict)]
        total = max(len(conf), len(ro), len(blind), 1)
        triples = [
            (conf[i] if i < len(conf) else "None",
             ro[i] if i < len(ro) else "None",
             blind[i] if i < len(blind) else "None")
            for i in range(total)
        ]
        kept, dropped = whole.capped(triples, SCOPE_ROWS_SHOWN)
        tbl = [
            "### Blast-Radius Scope Map (Code)",
            "",
            "| Confirmed | Ruled out & witness counts | Blind spots & missing log sources |",
            "|---|---|---|",
        ]
        for c_txt, r_txt, b_txt in kept:
            tbl.append(f"| {_table_cell(c_txt)} | {_table_cell(r_txt)} | {_table_cell(b_txt)} |")
        out.append("\n".join(tbl))
        if dropped:
            out.append(f"_({dropped} whole scope row(s) omitted; full check answers and witness counts are on the case "
                       f"verdict checklist and `[TORA]` task evidence files.)_")
    if is_camp:
        camp_tbl = campaign_scope_md(alert, sc)
        if camp_tbl:
            out.append(camp_tbl)
    return "\n\n".join(p for p in out if p)
