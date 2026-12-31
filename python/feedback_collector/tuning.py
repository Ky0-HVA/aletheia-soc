"""Tuning proposals from the FP ledger. The machine proposes; a person decides
and commits. Nothing here changes a rule, a mute or a known-environment entry.

EVIDENCE is the ledger's analyst labels: they alone make a detection a candidate (`_CANDIDATES`). A simulator label
is the sweep's truth, every simulated detection TP, its benign controls too, and would dilute a rule's FP rate by how
often the simulator fired it. An AI label never makes a proposal, and a TP from any source, the AI's and the
simulator's included, blocks one. Each row is judged on the alert the platform recorded when it opened the
case (`case_record`, `case_members`), never on the case's text. A row whose alert cannot be read is UNREAD, never
a pass: an unread TP blocks every condition.

DRY RUN. An exception is run over the detection's ledger rows for 30 and 90 days: it drops no TP, and nothing a
person did not judge FP or BENIGN (FT4: or the entry did not pass).

ONE WRITER of `soc.tuning_proposals`, one current row per proposal. Each week a tenant's open proposals are
presented in ONE case of kind `tuning` (`[TUNING]` in its name), one task each. Closing the task Done approves,
Canceled rejects, On hold defers; the next run records it. A person then commits the change.
"""
from __future__ import annotations

import collections
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import time

import yaml

from agents import known_env, task_kind
from feedback_collector import case_outcomes, case_sweep
from _common import decision_stamp
from _common.metrics import counter

log = logging.getLogger("aletheia.feedback.tuning")

TABLE = "soc.tuning_proposals"
COLUMNS = ("tenant_id", "proposal_id", "step", "pillar", "rule_id", "hunt_name", "scope_json", "condition_json",
           "state", "state_reason", "basis_json", "dry_run_json", "tp_dropped", "evidence_json", "draft_yaml",
           "iris_case_id", "iris_task_id", "decided_by", "generated_at", "presented_at", "decided_at", "version")
KIND = "tuning"
TITLE = "[Tuning]"
RULE = "aletheia-tuning"
PROPOSED, PRESENTED, APPROVED, REJECTED, DEFERRED, REFUSED, GONE = (
    "proposed", "presented", "approved", "rejected", "deferred", "refused", "task-gone")
STATES = (PROPOSED, PRESENTED, APPROVED, REJECTED, DEFERRED, REFUSED, GONE)
_BY_STATUS = {task_kind.DONE: APPROVED, task_kind.CANCELED: REJECTED, task_kind.ON_HOLD: DEFERRED,
              task_kind.TODO: PRESENTED, task_kind.IN_PROGRESS: PRESENTED}

FP_RATE_MIN = float(os.getenv("TUNING_FP_RATE_MIN", "0.5"))
FP_MIN = int(os.getenv("TUNING_FP_MIN", "10"))
CLOSED_MIN = int(os.getenv("TUNING_CLOSED_MIN", "20"))
SHARE_MIN = float(os.getenv("TUNING_SHARE_MIN", "0.5"))
UNJUDGED_MAX = int(os.getenv("TUNING_UNJUDGED_MAX", "0"))
KE_PASSES_MIN = int(os.getenv("TUNING_KE_PASSES_MIN", "20"))
KE3_CASES_MIN = int(os.getenv("TUNING_KE3_CASES_MIN", "5"))
KE3_ANALYSTS_MIN = int(os.getenv("TUNING_KE3_ANALYSTS_MIN", "2"))
READS_MAX = int(os.getenv("TUNING_IRIS_READS_MAX", "500"))
PRESENT = os.getenv("TUNING_PRESENT", "case")
WINDOW, LONG = 30, 90

NOT_ATTACK = ("FP", "BENIGN")
FT3_FIELDS = ("cmd_line", "process_path", "domain", "actor_user", "src_subnet", "host_group", "parent_process")
KE3_FIELDS = ("hash", "process_path", "host", "actor_user", "target_user", "domain", "dst_subnet", "src_subnet",
              "host_group", "parent_process")
_READ = tuple(sorted({c for cols in known_env.MATCH.values() for c in cols} | {"cmd_line"}))
_PASSED = "_ke_passed"
_CAMPAIGN = "_campaign"
_WHERE = {"hunt": "hunts/<hunt>.yaml", "sigma": "the rule under sigma/",
          "cep": "flink-jobs/src/main/resources/cep-rules.yaml (detections/registry.yaml names it)"}
GATES = (
    "make check-hunt-fixtures",
    "make check-fp-fixtures",
)

_RUNS = counter("feedback_tuning_runs_total", "Tuning proposal runs", ["result"])
for _r in ("ok", "error"):
    _RUNS.labels(_r).inc(0)

_FACTS: dict = {}
_CLOSERS: dict = {}

_CANDIDATES = (
    "SELECT tenant_id, pillar, rule_id, hunt_name, sum(tp) AS n_tp, sum(fp) AS n_fp, sum(benign) AS n_benign, "
    "sum(closed) AS n_closed, round(n_fp / nullIf(n_tp + n_fp, 0), 3) AS rate "
    f"FROM soc.detection_fp_rate(days = {WINDOW}) WHERE label_source = 'analyst' "
    "GROUP BY tenant_id, pillar, rule_id, hunt_name "
    "HAVING rate >= {fp_rate:Float64} AND n_fp >= {fp:UInt32} AND n_closed >= {closed:UInt32} "
    "ORDER BY tenant_id, n_fp DESC")
_KE3_SCOPES = (
    "SELECT tenant_id, pillar, rule_id, hunt_name, uniqExact(case_id) AS cases FROM soc.case_outcomes FINAL "
    "WHERE label_source = 'analyst' AND label IN ('FP', 'BENIGN') AND pillar != 'campaign' "
    f"AND opened_at >= now() - toIntervalDay({WINDOW}) "
    "GROUP BY tenant_id, pillar, rule_id, hunt_name HAVING cases >= {cases:UInt32}")
_TENANTS = ("SELECT DISTINCT tenant_id FROM soc.case_outcomes FINAL "
            f"WHERE opened_at >= now() - toIntervalDay({WINDOW})")
_ROWS = ("SELECT case_id, alert_id, label, label_source, "
         f"opened_at >= now() - toIntervalDay({WINDOW}) AS recent FROM soc.case_outcomes FINAL "
         "WHERE tenant_id = {tenant:String} AND pillar != 'campaign' AND <field> = {name:String}<rule_only> "
         f"AND opened_at >= now() - toIntervalDay({LONG})")
_HELD = f"SELECT {', '.join(COLUMNS)} FROM {TABLE} FINAL"
_SCOPE_FIELD = {"rules": "rule_id", "hunts": "hunt_name", "alert_types": "alert_type"}



def facts(alert) -> dict:
    """The closed-list columns one recorded alert carries, and the known-environment entries that passed on it."""
    a = alert if isinstance(alert, dict) else {}
    out = {c: a[c] for c in _READ if a.get(c) not in (None, "", [], {})}
    ke = a.get(known_env.KEY)
    out[_PASSED] = sorted({str(m.get("id")) for m in (ke.get("matched") or []) if isinstance(m, dict)
                           and m.get("result") == known_env.PASS}) if known_env.is_record(ke) else []
    return out


def _subnet(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{addr}/{24 if addr.version == 4 else 64}", strict=False))


def values(key: str, f: dict, groups: dict) -> list:
    """The values `key` can be declared as for one alert: host groups holding its host, the /24 (/64) of an
    address, a host, hash or domain in lower case (they compare without case), anything else as written."""
    if key == "cmd_line":
        v = f.get("cmd_line")
        return [v] if isinstance(v, str) and v.strip() else []
    seen = []
    for col in known_env.MATCH[key]:
        v = f.get(col)
        seen += [str(x) for x in (v if isinstance(v, list) else [v]) if isinstance(x, (str, int)) and str(x).strip()]
    if key == "host_group":
        return sorted({g for g, hosts in (groups or {}).items() for h in hosts or [] for v in seen
                       if str(h).casefold() == v.casefold()})
    if key in ("src_subnet", "dst_subnet"):
        return sorted({s for s in map(_subnet, seen) if s})
    if key in ("host", "hash", "domain"):
        seen = [v.casefold() for v in seen]
    return list(dict.fromkeys(seen))


def holds(cond: dict, f: dict, groups: dict) -> bool:
    """Every field of `cond` holds on one alert's facts, compared as the known-environment catalogue compares."""
    if "cmd_line" in cond and f.get("cmd_line") != cond["cmd_line"]:
        return False
    rest = {k: v for k, v in cond.items() if k != "cmd_line"}
    return known_env.matches({"match": rest}, f, groups or {})[0] if rest else True



def dry_run(rows: list, cond: dict, groups: dict, entry: str = "") -> dict:
    """The exception `cond` over a detection's ledger rows, 30 and 90 days: what it would drop, by label. `entry`
    (FT4) counts a drop the entry passed as judged."""
    out = {}
    for name, recent in (("30d", True), ("90d", False)):
        d = {"rows": 0, "dropped": 0, "fp": 0, "benign": 0, "ke_passed": 0, "tp": 0, "unjudged": 0, "unread": 0,
             "tp_unread": 0, "unread_unjudged": 0, "cases": []}
        for r in rows:
            if recent and not r["recent"]:
                continue
            d["rows"] += 1
            if r["facts"] is None:
                d["unread"] += 1
                d["tp_unread"] += r["label"] == "TP"
                d["unread_unjudged"] += r["label"] != "TP" and not _judged_benign(r)
                continue
            if not holds(cond, r["facts"], groups):
                continue
            d["dropped"] += 1
            d["cases"].append(r["case_id"])
            if r["label"] == "TP":
                d["tp"] += 1
            elif _judged_benign(r):
                d[r["label"].lower()] += 1
            elif entry and entry in r["facts"][_PASSED]:
                d["ke_passed"] += 1
            else:
                d["unjudged"] += 1
        d["cases"] = sorted(set(d["cases"]))
        out[name] = d
    return out


def _judged_benign(r: dict) -> bool:
    return r["source"] == "analyst" and r["label"] in NOT_ATTACK


def verdict(dry: dict) -> str:
    """Why the dry run refuses the exception, "" when it passes."""
    for name, d in dry.items():
        if d["tp"]:
            return f"it would drop {d['tp']} TP detection(s) in {name}"
        if d["tp_unread"]:
            return f"{d['tp_unread']} TP detection(s) in {name} could not be read, so the exception cannot be shown to spare them"
        if d["unjudged"] + d["unread_unjudged"] > UNJUDGED_MAX:
            return (f"it would drop {d['unjudged']} detection(s) in {name} nobody judged FP or BENIGN, and "
                    f"{d['unread_unjudged']} unread ones may be among its drops (at most {UNJUDGED_MAX})")
    if not dry["30d"]["dropped"]:
        return "it drops nothing in 30 days"
    return ""



def _pid(tenant: str, step: str, scope: dict, cond: dict) -> str:
    text = json.dumps([tenant, step, scope, cond], sort_keys=True, ensure_ascii=False)
    return f"{step.lower()}-{hashlib.sha256(text.encode('utf-8')).hexdigest()[:16]}"


def _proposal(tenant: str, step: str, det: dict, scope: dict, cond: dict, basis: dict, dry: dict | None,
              evidence, why: str, draft: str = "") -> dict:
    return {"tenant_id": tenant, "proposal_id": _pid(tenant, step, scope, cond), "step": step,
            "pillar": det.get("pillar", ""), "rule_id": det.get("rule_id", ""), "hunt_name": det.get("hunt_name", ""),
            "scope": scope, "condition": cond, "state": REFUSED if why else PROPOSED, "state_reason": why,
            "basis": basis, "dry_run": dry or {}, "evidence": sorted(set(evidence)), "draft_yaml": draft,
            "iris_case_id": 0, "iris_task_id": 0, "decided_by": "", "presented_at": None, "decided_at": None}


def _scope(det: dict) -> dict:
    return {"hunts": [det["hunt_name"]]} if det.get("hunt_name") else {"rules": [det["rule_id"]]}


def ft3(tenant: str, det: dict, rows: list, groups: dict) -> tuple:
    """(proposal or None, why none). `det` is the candidate's ledger counts; `rows` its 90 days of rows."""
    recent = [r for r in rows if r["recent"]]
    fp = [r for r in recent if _judged_benign(r)]
    tp = [r for r in recent if r["label"] == "TP"]
    if not any(r["facts"] is not None for r in fp):
        return None, f"none of its {len(fp)} FP/BENIGN detection(s) in 30 days could be read"
    if any(r["facts"] is None for r in tp):
        return None, f"{sum(r['facts'] is None for r in tp)} of its TP detections could not be read"
    best = None
    for rank, key in enumerate(FT3_FIELDS):
        shared = collections.Counter(v for r in fp if r["facts"] is not None
                                     for v in set(values(key, r["facts"], groups)))
        for value, n in shared.items():
            cond = {key: value}
            if any(holds(cond, r["facts"], groups) for r in tp):
                continue
            score = (n / len(fp), -rank)
            if n / len(fp) >= SHARE_MIN and (best is None or score > best[0]):
                best = (score, cond, n)
    if best is None:
        return None, (f"no value of {', '.join(FT3_FIELDS)} is shared by {SHARE_MIN:.0%} of its {len(fp)} FP/BENIGN "
                      f"detection(s) and carried by none of its {len(tp)} TP")
    (_share, _rank), cond, n = best
    cond = common(cond, [r for r in fp if r["facts"] is not None and holds(cond, r["facts"], groups)],
                  FT3_FIELDS, groups)
    dry = dry_run(rows, cond, groups)
    basis = {k: det.get(k) for k in ("n_tp", "n_fp", "n_benign", "n_closed", "rate")}
    basis.update(fp_sample=len(fp), tp_sample=len(tp), shared_by=n, fields=sorted(cond))
    evidence = [r["case_id"] for r in fp if r["facts"] is not None and holds(cond, r["facts"], groups)]
    return _proposal(tenant, "FT3", det, _scope(det), cond, basis, dry, evidence, verdict(dry)), ""


def ft4(tenant: str, entry: dict, scope: dict, rows: list, groups: dict) -> tuple:
    """(proposal or None, why none) for one active entry on one detection of its scope."""
    eid = str(entry["id"])
    passes = [r for r in rows if r["recent"] and r["facts"] and eid in r["facts"][_PASSED]]
    if len(passes) < KE_PASSES_MIN:
        return None, f"entry {eid} passed {len(passes)} time(s) in 30 days, under {KE_PASSES_MIN}"
    overturned = [r for r in rows if r["facts"] and eid in r["facts"][_PASSED] and r["label"] == "TP"]
    cond = dict(entry.get("match") or {})
    dry = dry_run(rows, cond, groups, entry=eid)
    why = (f"{len(overturned)} detection(s) the entry passed were labelled TP" if overturned else verdict(dry))
    name = next(iter(scope.values()))[0]
    det = {"pillar": "hunt" if "hunts" in scope else "", "rule_id": "" if "hunts" in scope else name,
           "hunt_name": name if "hunts" in scope else ""}
    basis = {"entry": eid, "cause": str(entry.get("cause") or ""), "passes_30d": len(passes),
             "overturned": len(overturned)}
    return _proposal(tenant, "FT4", det, scope, cond, basis, dry, [r["case_id"] for r in passes], why), ""


def ke3(tenant: str, det: dict, rows: list, groups: dict, closer, declared: list) -> tuple:
    """(proposals, why none). `closer(case_id)` names the analyst who closed a case, "" when it cannot."""
    recent = [r for r in rows if r["recent"]]
    fp = [r for r in recent if _judged_benign(r) and r["facts"] is not None]
    tp = [r for r in recent if r["label"] == "TP"]
    if any(r["facts"] is None for r in tp):
        return [], f"{sum(r['facts'] is None for r in tp)} of its TP detections could not be read"
    scope = _scope(det)
    found: dict = {}
    for key in KE3_FIELDS:
        for value in sorted({v for r in fp for v in values(key, r["facts"], groups)}):
            if any(holds({key: value}, r["facts"], groups) for r in tp):
                continue
            mine = [r for r in fp if holds({key: value}, r["facts"], groups)]
            cases = frozenset(r["case_id"] for r in mine)
            if len(cases) >= KE3_CASES_MIN and cases not in found and not _declared(mine, scope, declared, groups):
                found[cases] = common({key: value}, mine, KE3_FIELDS, groups)
    out = []
    for cases, cond in found.items():
        analysts = sorted({a for a in (closer(c) for c in sorted(cases)) if a})
        why = ("" if len(analysts) >= KE3_ANALYSTS_MIN else
               f"{len(cases)} case(s) closed by {len(analysts)} identified analyst(s), under {KE3_ANALYSTS_MIN}")
        basis = {"cases": len(cases), "analysts": analysts, "tp_sample": len(tp), "fp_sample": len(fp)}
        p = _proposal(tenant, "KE3", det, scope, cond, basis, None, cases, why)
        p["draft_yaml"] = yaml.safe_dump([draft(p)], sort_keys=False, allow_unicode=True, width=10 ** 6)
        out.append(p)
    return out, "" if out else f"no value is shared by {KE3_CASES_MIN} FP/BENIGN case(s) and carried by no TP"


def common(cond: dict, rows: list, fields, groups: dict) -> dict:
    """`cond` with every other field's value that all of `rows` carry: the same detections, a narrower
    condition. A field holding two values on all of them (a host in two groups) is left out."""
    out = dict(cond)
    for key in fields:
        if key not in out and rows:
            shared = set.intersection(*(set(values(key, r["facts"], groups)) for r in rows))
            if len(shared) == 1:
                out[key] = shared.pop()
    return out


def _declared(rows: list, scope: dict, declared: list, groups: dict) -> bool:
    """An active entry of the detection's scope already matches every one of these detections."""
    return any(any(set(v) & set((e.get("scope") or {}).get(k) or []) for k, v in scope.items())
               and all(known_env.matches(e, r["facts"], groups)[0] for r in rows) for e in declared)


def draft(p: dict) -> dict:
    review = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=90)).isoformat()
    return {"id": p["proposal_id"], "tenant": p["tenant_id"], "state": "proposed", "scope": p["scope"],
            "match": p["condition"], "cause": "", "confirm": [], "owner": "", "approved_by": "",
            "review_by": review, "evidence": p["evidence"]}



class _Reads:
    """The recorded alerts behind ledger rows, read through iris-mcp once per case per process, at most
    READS_MAX calls a run. A row past the budget, or whose record cannot be read, is unread."""

    def __init__(self, iris, budget: int = READS_MAX):
        self.iris, self.left, self.not_read, self.unreadable = iris, budget, 0, 0
        self.again: set = set()

    def facts(self, case_id: int, alert_id: str):
        if not case_id:
            return None
        held = _FACTS.get(case_id)
        if held is None or (alert_id not in held and held.get(_CAMPAIGN) and case_id not in self.again):
            if self.left <= 0:
                self.not_read += 1
                return None
            self.again.add(case_id)
            got = self._read(case_id)
            if got is None:
                return None
            _FACTS[case_id] = held = got
        return held.get(alert_id)

    def _read(self, cid: int):
        self.left -= 1
        rec = self.iris.case_record(cid)
        if not isinstance(rec, dict) or rec.get("error"):
            if isinstance(rec, dict) and rec.get("absent"):
                return {}
            self.unreadable += 1
            return None
        if rec.get("kind") != "campaign":
            a = rec.get("alert") if isinstance(rec.get("alert"), dict) else {}
            return {_ident(a) or f"case-{cid}": facts(a)}
        self.left -= 1
        held, after = {_CAMPAIGN: True}, ""
        while True:
            got = self.iris.case_members(cid, after=after) if after else self.iris.case_members(cid)
            if not isinstance(got, dict) or got.get("error"):
                self.unreadable += 1
                return None
            held.update({_ident(m["alert"]): facts(m["alert"]) for m in got.get("rows") or []
                         if isinstance(m, dict) and isinstance(m.get("alert"), dict) and _ident(m["alert"])})
            after = str(got.get("next") or "")
            if not after:
                return held

    def closer(self, cid: int) -> str:
        """Who closed the case, from its modification history; "" when it does not say, or names the platform."""
        if cid not in _CLOSERS:
            if self.left <= 0:
                self.not_read += 1
                return ""
            self.left -= 1
            _CLOSERS[cid] = case_sweep.closer_of(self.iris.get_case(cid))
        return _CLOSERS[cid]


def _ident(a: dict) -> str:
    return str(a.get("event_id") or a.get("alert_id") or a.get("finding_id") or "").strip()


def _rows(ch, reads: _Reads, tenant: str, scope: dict) -> list:
    (key, names), = scope.items()
    field = _SCOPE_FIELD[key]
    sql = _ROWS.replace("<field>", field).replace("<rule_only>", " AND hunt_name = ''" if field == "rule_id" else "")
    got = ch.query(sql, parameters={"tenant": tenant, "name": names[0]})
    out = []
    for cid, aid, label, source, recent in got.result_rows:
        out.append({"case_id": int(cid), "alert_id": str(aid), "label": str(label), "source": str(source),
                    "recent": bool(recent), "facts": reads.facts(int(cid), str(aid))})
    return out


def _named(got) -> list:
    return [dict(zip(got.column_names, r)) for r in got.result_rows]



def _ts(t: dt.datetime | None):
    return t.strftime("%Y-%m-%d %H:%M:%S") if isinstance(t, dt.datetime) else (str(t) if t else None)


def _row(p: dict, now: dt.datetime) -> dict:
    dry = p.get("dry_run") or {}
    return {"tenant_id": p["tenant_id"], "proposal_id": p["proposal_id"], "step": p["step"],
            "pillar": p.get("pillar", ""), "rule_id": p.get("rule_id", ""), "hunt_name": p.get("hunt_name", ""),
            "scope_json": json.dumps(p["scope"], sort_keys=True, ensure_ascii=False),
            "condition_json": json.dumps(p["condition"], sort_keys=True, ensure_ascii=False),
            "state": p["state"], "state_reason": p.get("state_reason", ""),
            "basis_json": json.dumps(p.get("basis") or {}, sort_keys=True, ensure_ascii=False, default=str),
            "dry_run_json": json.dumps(dry, sort_keys=True, ensure_ascii=False),
            "tp_dropped": max([int(d.get("tp") or 0) for d in dry.values()] or [0]),
            "evidence_json": json.dumps(p.get("evidence") or [], ensure_ascii=False),
            "draft_yaml": p.get("draft_yaml", ""), "iris_case_id": int(p.get("iris_case_id") or 0),
            "iris_task_id": int(p.get("iris_task_id") or 0), "decided_by": p.get("decided_by", ""),
            "generated_at": _ts(p.get("generated_at")) or _ts(now), "presented_at": _ts(p.get("presented_at")),
            "decided_at": _ts(p.get("decided_at")), "version": time.time_ns() // 1_000_000}


def _from_row(r: dict) -> dict:
    load = lambda k, d: json.loads(r.get(k) or d)                                     # noqa: E731
    return {"tenant_id": r["tenant_id"], "proposal_id": r["proposal_id"], "step": r["step"],
            "pillar": r.get("pillar", ""), "rule_id": r.get("rule_id", ""), "hunt_name": r.get("hunt_name", ""),
            "scope": load("scope_json", "{}"), "condition": load("condition_json", "{}"), "state": r["state"],
            "state_reason": r.get("state_reason", ""), "basis": load("basis_json", "{}"),
            "dry_run": load("dry_run_json", "{}"), "evidence": load("evidence_json", "[]"),
            "draft_yaml": r.get("draft_yaml", ""), "iris_case_id": int(r.get("iris_case_id") or 0),
            "iris_task_id": int(r.get("iris_task_id") or 0), "decided_by": r.get("decided_by", ""),
            "generated_at": r.get("generated_at"), "presented_at": r.get("presented_at"),
            "decided_at": r.get("decided_at")}


def _same(a: dict, b: dict) -> bool:
    """Nothing a person reads changed: a KE3 draft's review date moving with the day is no change."""
    keys = ("state", "state_reason", "condition", "basis", "dry_run", "evidence")
    return all(json.dumps(a.get(k), sort_keys=True, default=str) == json.dumps(b.get(k), sort_keys=True, default=str)
               for k in keys)


def write(ch, proposals: list, now: dt.datetime) -> int:
    if not proposals:
        return 0
    body = "\n".join(json.dumps(_row(p, now), separators=(",", ":"), ensure_ascii=False) for p in proposals)
    ch.command(f"INSERT INTO {TABLE} ({', '.join(COLUMNS)}) FORMAT JSONEachRow", data=body)
    return len(proposals)



def week(now: dt.datetime) -> str:
    y, w, _d = now.isocalendar()
    return f"{y}-W{w:02d}"


def _cond_text(cond: dict) -> str:
    return " AND ".join(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in sorted(cond.items()))


def _detection(p: dict) -> str:
    return f"hunt `{p['hunt_name']}`" if p.get("hunt_name") else f"rule `{p['rule_id']}`"


def task_title(p: dict) -> str:
    """Unique per proposal, so presenting it again finds its task (`create_task` reuses a same-titled one)."""
    return task_kind.title(TITLE, f"{p['step']} {p['proposal_id']} — {_detection(p).replace('`', '')}")


def task_md(p: dict) -> str:
    """The task an analyst decides: the condition, the numbers, the cases behind it, and what to do."""
    lines = [f"**{p['step']} proposal `{p['proposal_id']}`** for {_detection(p)} (tenant `{p['tenant_id']}`).", ""]
    if p["step"] == "KE3":
        lines += ["**Proposed known-environment entry** — a draft; `state: proposed` is refused by the catalogue "
                  "until you write its `cause`, its `confirm` checks, `owner` and `approved_by`, and set it `active`:",
                  "", "```yaml", p["draft_yaml"].rstrip(), "```", "",
                  f"**Basis:** {p['basis'].get('cases')} case(s) closed FP/BENIGN by analysts "
                  f"{', '.join(p['basis'].get('analysts') or []) or '—'}; no TP of this detection carries it "
                  f"({p['basis'].get('tp_sample')} TP in 30 days)."]
    else:
        lines += [f"**Exception:** drop the detection when `{_cond_text(p['condition'])}` (values compared as the "
                  "known-environment catalogue compares them).", "",
                  "**Basis:** " + ", ".join(f"{k} {json.dumps(v, ensure_ascii=False)}" for k, v in
                                           sorted(p["basis"].items())), "",
                  "**Dry run over the FP ledger** (each detection judged on the alert the platform recorded):", "",
                  "| window | rows | dropped | FP | BENIGN | passed by the entry | TP | unjudged | unread (TP) |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for name, d in sorted(p["dry_run"].items()):
            lines.append(f"| {name} | {d['rows']} | {d['dropped']} | {d['fp']} | {d['benign']} | {d['ke_passed']} | "
                         f"{d['tp']} | {d['unjudged']} | {d['unread']} ({d['tp_unread']}) |")
        lines += ["", "**Before committing, run the coverage gates — what each detection must catch is still caught, and "
                  "no benign corpus matches:** "
                  + " · ".join(f"`{g}`" for g in GATES) + ".", "",
                  f"**Where:** {_WHERE.get(p.get('pillar'), 'detections/registry.yaml names the source of this detection')}."]
    lines += ["", "**Cases behind it:** " + (", ".join(f"#{c}" for c in p["evidence"]) or "—"), "",
              "**Decide:** close this task **Done** to approve, **Canceled** to reject, **On hold** to defer. The "
              "platform records the decision and changes nothing: a person commits the change."]
    return "\n".join(lines)


def _case_alert(tenant: str, wk: str, now: dt.datetime) -> dict:
    return {"tenant_id": tenant, "alert_id": f"tuning:{tenant}:{wk}", "rule_id": RULE, "alert_type": "TUNING",
            "title": f"Tuning proposals — {wk}", "severity_id": 1, "source": "feedback-collector",
            "time": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "message": "Tuning proposals from the FP ledger, one task each, for an analyst to approve or reject"}


def present(iris, tenant: str, todo: list, now: dt.datetime) -> dict:
    """Open (or find) the tenant's `[TUNING]` case of this week and add one task per proposal in `todo`.
    `{"case_id", "presented": [...], "failed": n}` or `{"error"}`; a closed case of this week leaves them for the
    next. The case is this process's one grouping decision: it is opened only while iris-mcp, which writes it,
    reports this collector's own build (`decision_stamp.writer_heard`); otherwise the proposals wait for a later
    pass."""
    wk = week(now)
    wait = decision_stamp.writer_heard("iris-mcp", iris.case_state_ready())
    if wait:
        log.warning("[tuning] no [TUNING] case is opened: %s", wait)
        return {"error": f"the [TUNING] case was not opened: {wait}"}
    got = iris.open_case(f"[{tenant}] [TUNING] Tuning proposals — {wk}", tenant, _case_alert(tenant, wk, now), None,
                         KIND, decided=decision_stamp.stamp("tuning.case_opened"))
    if not isinstance(got, dict) or got.get("error") or not got.get("case_id"):
        return {"error": f"the [TUNING] case was not opened: {got.get('error') if isinstance(got, dict) else got}"}
    cid = int(got["case_id"])
    detail = iris.get_case(cid)
    if isinstance(detail, dict) and (detail.get("case_close_date") or detail.get("close_date")):
        return {"case_id": cid, "presented": [], "failed": 0,
                "closed": f"this week's [TUNING] case #{cid} is closed — its proposals wait for next week's"}
    done, failed = [], 0
    for p in todo:
        tid = iris.create_task(cid, task_title(p), description=task_md(p))
        if isinstance(tid, int) and not isinstance(tid, bool) and tid > 0:
            done.append(dict(p, state=PRESENTED, iris_case_id=cid, iris_task_id=tid, presented_at=now))
        else:
            failed += 1
    return {"case_id": cid, "presented": done, "failed": failed}


def decisions(iris, held: list, now: dt.datetime) -> list:
    """The proposals whose task the analyst moved, with their new state."""
    out, boards = [], {}
    for p in held:
        if not (p["iris_case_id"] and p["iris_task_id"]) or p["state"] in (PROPOSED, REFUSED, GONE):
            continue
        cid = p["iris_case_id"]
        if cid not in boards:
            got = iris.case_tasks_or_error(cid)
            boards[cid] = None if not isinstance(got, dict) or got.get("error") else got.get("rows") or []
        board = boards[cid]
        if board is None:
            continue
        row = next((t for t in board if str(t.get("id") or t.get("task_id")) == str(p["iris_task_id"])), None)
        state = GONE if row is None else _BY_STATUS.get(int(row.get("task_status_id") or 0), p["state"])
        if state == p["state"]:
            continue
        who = ""
        if state in (APPROVED, REJECTED, DEFERRED):
            got = iris.task_requester(cid, p["iris_task_id"])
            who = str(got.get("update_login") or "") if isinstance(got, dict) and not got.get("error") else ""
        out.append(dict(p, state=state, decided_by=who,
                        decided_at=now if state in (APPROVED, REJECTED) else None,
                        state_reason="the task is no longer on the case's board" if state == GONE else p["state_reason"]))
    return out



def run(now: dt.datetime | None = None, present_cases: bool | None = None, ch=None, iris=None) -> dict:
    """Read decisions, generate FT3/FT4/KE3, record, and present the open proposals. Never raises."""
    now = now or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    present_cases = (PRESENT == "case") if present_cases is None else present_cases
    if ch is None and not case_outcomes.configured():
        _RUNS.labels("error").inc()
        log.warning("[tuning] no proposal is made: %s", case_outcomes.UNCONFIGURED)
        return {"error": case_outcomes.UNCONFIGURED}
    try:
        if iris is None:
            from agents import iris_enrich as iris
        ch = ch or case_outcomes._client()
        out = _run(ch, iris, now, present_cases)
    except Exception as e:                                         # noqa: BLE001 — said, and run again tomorrow
        _RUNS.labels("error").inc()
        log.warning("[tuning] run failed: %r", e)
        return {"error": repr(e)}
    _RUNS.labels("ok").inc()
    log.info("[tuning] %s", json.dumps(out, default=str, ensure_ascii=False))
    return out


def _run(ch, iris, now: dt.datetime, present_cases: bool) -> dict:
    held = {p["proposal_id"]: p for p in (_from_row(r) for r in _named(ch.query(_HELD)))}
    moved = decisions(iris, list(held.values()), now)
    for p in moved:
        held[p["proposal_id"]] = p
    reads = _Reads(iris)
    out = {"decided": dict(collections.Counter(p["state"] for p in moved)),
           "ft3": {"candidates": 0, "none": []}, "ft4": {"none": []}, "ke3": {"scopes": 0, "none": []}}
    made: list = []
    envs: dict = {}

    def env(tenant):
        if tenant not in envs:
            envs[tenant] = known_env.entries(tenant) if known_env.TENANT.fullmatch(tenant) else \
                {"active": [], "groups": {}, "problems": [f"`{tenant}` is not a tenant name"]}
        return envs[tenant]

    for det in _named(ch.query(_CANDIDATES, parameters={"fp_rate": FP_RATE_MIN, "fp": FP_MIN, "closed": CLOSED_MIN})):
        out["ft3"]["candidates"] += 1
        t = det["tenant_id"]
        p, why = ft3(t, det, _rows(ch, reads, t, _scope(det)), env(t)["groups"])
        if p:
            made.append(p)
        else:
            out["ft3"]["none"].append({"tenant": t, **_scope(det), "why": why})
    for (t,) in ch.query(_TENANTS).result_rows:
        for e in env(t)["active"]:
            for key, names in (e.get("scope") or {}).items():
                for name in names:
                    scope = {key: [name]}
                    p, why = ft4(t, e, scope, _rows(ch, reads, t, scope), env(t)["groups"])
                    if p:
                        made.append(p)
                    elif why:
                        out["ft4"]["none"].append({"tenant": t, "entry": e["id"], **scope, "why": why})
    for det in _named(ch.query(_KE3_SCOPES, parameters={"cases": KE3_CASES_MIN})):
        out["ke3"]["scopes"] += 1
        t = det["tenant_id"]
        got, why = ke3(t, det, _rows(ch, reads, t, _scope(det)), env(t)["groups"], reads.closer, env(t)["active"])
        made += got
        if why:
            out["ke3"]["none"].append({"tenant": t, **_scope(det), "why": why})
    fresh = []
    for p in made:
        was = held.get(p["proposal_id"])
        if was and was["state"] not in (PROPOSED, REFUSED):
            continue
        if was and _same(was, p):
            continue
        p["generated_at"] = now
        fresh.append(p)
        held[p["proposal_id"]] = p
    out["written"] = write(ch, moved + fresh, now)
    out["proposals"] = dict(collections.Counter(f"{p['step']}:{p['state']}" for p in held.values()))
    out["reads"] = {"left": reads.left, "not_read": reads.not_read, "unreadable": reads.unreadable}
    if present_cases:
        out["present"] = _present_all(ch, iris, held, now)
    return out


def _present_all(ch, iris, held: dict, now: dt.datetime) -> dict:
    said = {}
    for tenant in sorted({p["tenant_id"] for p in held.values() if p["state"] == PROPOSED}):
        todo = [p for p in held.values() if p["tenant_id"] == tenant and p["state"] == PROPOSED]
        got = present(iris, tenant, sorted(todo, key=lambda p: p["proposal_id"]), now)
        if got.get("error"):
            log.warning("[tuning] tenant %s: %d proposal(s) stay unpresented — %s", tenant, len(todo), got["error"])
        write(ch, got.get("presented") or [], now)
        said[tenant] = {**{k: v for k, v in got.items() if k != "presented"},
                        "presented": len(got.get("presented") or []), "waiting": len(todo) - len(got.get("presented") or [])}
    return said
