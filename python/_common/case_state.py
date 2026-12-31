"""The case state store (design §2.3): DB `soc_state` on the running ClickHouse, on its PVC.

Read and written only here, and only inside iris-mcp: as `state_writer` (every table but
`case_decisions`) and `decision_writer` (`case_decisions` only), two identities no other pod holds
(k8s/04b-clickhouse 01-state.sh creates them). Bridge, Kira, the collector and the measurement scripts
reach the store through the iris-mcp tools of `iris_enrich` (`open_case`, `record_member`,
`conclude_case`, `case_record`, …), routed like every tool in `iris_enrich._IRIS_TOOLS`. The case's
alert, its members, the AI verdict, the attempts and the task census live here (design G5); the case
Summary only shows them.

A build reads and writes the columns it knows (`TABLES`), by name: no read is `SELECT *`, so a column a later build
adds to a table never reaches a row this build writes back and never stops its write. A row this build writes
again under its key (`again`) carries those columns and no other: on the tables that keep a row's last version
(`_VERSIONED`), a column a later build added then holds its default on that row.

Every row keeps five rules:
  * a grouping decision (`decision_stamp`) names the policy revision, the rule and the build that took it, made
    where it was decided; a row of none carries no stamp;
  * the tenant leads every key, and every read but `tenant_of` is scoped by it;
  * a row about a case carries the case's `iris_epoch`, and every read names the epoch it knows, so a
    case id IRIS issues again after a wipe of IRIS alone never meets the old rows;
  * `version` and `at` are the server's clock (column defaults) and `author_role` is the writing tool's,
    so none of them comes from a row;
  * a value goes whole: a key the table does not have is refused, never dropped.

ClickHouse answering 202 (its select slots are full) or 241 (its memory is) is tried again three times
within two seconds (design §2.5). Then, and on any other failure, `StateUnavailable`: the caller says so
and waits — it never reads the failure as an empty answer.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import logging
import os
import random
import re
import threading
import time

import httpx

from _common import attack_tactics, decision_stamp, grouping_policy, secret_env, tenants

log = logging.getLogger("aletheia.case_state")

DB = "soc_state"
CASE_SYSTEM = "iris"
ALERT_SYSTEM = "iris_alert"
CH_HOST = os.getenv("CLICKHOUSE_HOST", "clickhouse.aletheia.svc.cluster.local")
CH_PORT = int(os.getenv("CLICKHOUSE_HTTP_PORT", "8123"))
IDENTITIES = {"state": ("state_writer", "CH_STATE_WRITER_PASSWORD", "state-writer-password"),
              "decision": ("decision_writer", "CH_DECISION_WRITER_PASSWORD", "decision-writer-password")}
SLOTS = {"state": 4, "decision": 1}
RETRY_CODES = ("202", "241")
ABSENT_CODES = ("60", "81")
ABSENT = "ClickHouse creates the store's tables when it starts: kubectl -n aletheia rollout restart deploy/clickhouse"
BACKOFF_S = (0.25, 0.5, 1.0)
READY_TTL_S = 5.0
WATCH_S = float(os.getenv("CASE_STATE_WATCH_S", "60"))
TIMEOUT = httpx.Timeout(6.0, connect=2.0)
PUT_MAX_S = (len(BACKOFF_S) + 1) * TIMEOUT.read + sum(BACKOFF_S)
SERVER_OWNED = ("version", "at", "author_role")

ALERT_WITHOUT_CASE = ("received", "creating", "unmapped", "folded", "duplicate", "triaged_fp", "filed", "dropped_non_alert",
                      "dropped_stale", "dropped_no_tenant", "dropped_self_monitor", "unreadable")

TABLES = {
    "case_alert": ("state", ("platform",), (
        "tenant_id", "case_system", "alert_key", "case_id", "iris_epoch", "state", "kind", "alert_id",
        "rule_id", "pivot", "severity_at_create", "sim_run_id", "triage_state", "triage_verdict",
        "triage_confidence", "triage_rationale", "triage_insufficient", "alert_json", "alert_sha256",
        "received_at", "attempts", "next_attempt_at", "last_error", "retry_json",
        *decision_stamp.columns_of("case_alert"))),
    "case_members": ("state", ("platform",), (
        "tenant_id", "case_system", "umbrella_case_id", "iris_epoch", "member_key", "role", "state",
        "member_case_id", "member_iris_epoch", "fold_basis", "provenance", "rule_id", "entity", "severity",
        "event_time", "member_alert_json", "moved_tasks", "merged_answers", "copied_notes", "dropped_answers",
        "copied_files", "failed", "unreadable", *decision_stamp.columns_of("case_members"))),
    "case_transitions": ("state", ("platform",), (
        "tenant_id", "case_system", "case_id", "iris_epoch", "transition_id", "state", "dispatch_id",
        "queue_pos", "close_reason", "source_request", "snapshot_json", "band", "score", "reasons",
        *decision_stamp.columns_of("case_transitions"))),
    "case_verdicts": ("state", ("kira",), (
        "tenant_id", "case_system", "case_id", "iris_epoch", "run_id", "dispatch_id", "trigger",
        "ai_proposed_verdict", "ai_final_verdict", "ai_final_by", "ai_final_conclusion", "result_key",
        "report_md", "report_sha256", "summary_line", "checks_json")),
    "case_requests": ("state", ("platform",), (
        "tenant_id", "case_system", "case_id", "iris_epoch", "anchor_task_id", "generation", "source",
        "target_agent", "action", "args", "requester_login", "attribution", "reason_len", "reason_sha",
        "state", "reason_code", "runs", "dispatch_id", "queue_pos", "anchor_case_id")),
    "task_results": ("state", ("tora", "vera"), (
        "tenant_id", "case_system", "case_id", "iris_epoch", "task_id", "run_id", "agent", "rows",
        "rows_platform", "failed", "handed_back", "handed_back_why", "tested_negative", "task_identity",
        "facts_json", "check_window")),
    "case_decisions": ("decision", ("platform",), (
        "tenant_id", "case_system", "case_id", "iris_epoch", "record_id", "action", "decision", "analyst",
        "rationale", "receipt")),
    "case_links": ("state", ("platform",), (
        "tenant_id", "case_system", "case_id", "iris_epoch", "link_id", "linked_case_id", "linked_iris_epoch",
        "entity_kind", "entity", "actor", "reason", "window_s", "event_time", "linked_event_time", "impact",
        *decision_stamp.columns_of("case_links"))),
}


_VERSIONED = ("case_alert", "case_members")


def _row(table: str) -> str:
    """The columns a read of a whole row of `table` names: the ones this build knows, the writing tool's and the
    server's clock. Never `*`: a column a later build added is not read, so it is never written back."""
    return ", ".join((*TABLES[table][2], "author_role", "version" if table in _VERSIONED else "at"))


def again(table: str, row: dict, changes: dict) -> dict:
    """A row a read gave, as its writer puts it again with `changes`: the columns this build knows and no decision
    column (`decision_stamp.columns_of`: the stamp, and the content bundle's hash where the table holds one). What
    the decision that wrote it before left is never kept: the writer's own stamp comes in `changes`, or the row
    check refuses the row (`Unstamped`), and the content hash is the new decision's or empty."""
    was = decision_stamp.columns_of(table)
    return {**{c: v for c, v in row.items() if c in TABLES[table][2] and c not in was}, **changes}


class StateUnavailable(Exception):
    """The store did not answer: unconfigured, unreachable, or refused. `detail` is ClickHouse's own
    text, whole; `absent` when the refusal is a table or the database it does not have (ABSENT)."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail
        self.absent = code in tuple(f"code {c}" for c in ABSENT_CODES)


def digest(value) -> str:
    """sha256 of `value` as canonical JSON (sorted keys, no spaces), so one alert digests the same in
    every process: the `sha:` form of `member_key`, `alert_key` for an alert with no id, `*_sha256`."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()



def put(table: str, rows: list, *, role: str) -> int:
    """INSERT `rows` into soc_state.`table` as the identity that owns it; the number written.

    `role` is the writing tool's (a constant of the tool until G7, its listener's after) and becomes
    each row's `author_role`. A row naming `author_role`, `version` or `at`, or a column the table does
    not have, is refused whole with the others in its call: nothing is written. `case_requests` is
    written through `record_request` only."""
    if table not in TABLES:
        raise ValueError(f"soc_state has no table {table!r}")
    identity, writers, columns = TABLES[table]
    if role not in writers:
        raise ValueError(f"role {role!r} may not write soc_state.{table} (only {', '.join(writers)})")
    rows = list(rows or [])
    for r in rows:
        _check_row(table, columns, r)
    if not rows:
        return 0
    cols = [c for c in columns if any(c in r for r in rows)] + ["author_role"]
    body = "\n".join(json.dumps({**{c: r[c] for c in cols if c in r}, "author_role": role},
                                ensure_ascii=False, separators=(",", ":"), default=str) for r in rows)
    _send(f"INSERT INTO {DB}.{table} ({', '.join(cols)}) FORMAT JSONEachRow", identity=identity,
          body=body)
    return len(rows)


def _check_row(table: str, columns: tuple, row) -> None:
    if not isinstance(row, dict):
        raise ValueError(f"soc_state.{table}: a row is a dict, not {type(row).__name__}")
    unknown = sorted(set(row) - set(columns))
    if unknown:
        raise ValueError(f"soc_state.{table} takes no {unknown} from a row"
                         + (" — version, at and author_role are the server's and the writing tool's"
                            if set(unknown) & set(SERVER_OWNED) else ""))
    if not isinstance(row.get("tenant_id"), str) or not row["tenant_id"].strip():
        raise ValueError(f"soc_state.{table}: every row names its tenant")
    key = "umbrella_case_id" if table == "case_members" else "case_id"
    cid = row.get(key, 0)
    if not isinstance(cid, int) or isinstance(cid, bool) or cid < 0:
        raise ValueError(f"soc_state.{table}: {key} is a case id, not {cid!r}")
    if cid == 0 and not (table == "case_alert" and row.get("state") in ALERT_WITHOUT_CASE):
        raise ValueError(f"soc_state.{table}: a row names its case ({key}); only a case_alert row whose "
                         f"alert has no case of its own ({', '.join(ALERT_WITHOUT_CASE)}) has none")
    if cid and not str(row.get("iris_epoch") or "").strip():
        raise ValueError(f"soc_state.{table}: case {cid} has no iris_epoch — a case id IRIS issues again "
                         f"would meet this row")
    if table in decision_stamp.STAMPED_TABLES or (table == "case_transitions"
                                                  and row.get("state") in decision_stamp.GROUPING_TRANSITIONS):
        bad = decision_stamp.unwritable(row)
        if bad:
            raise decision_stamp.refused(f"soc_state.{table}: a grouping decision names its policy, rule and build "
                                         f"(decision_stamp.stamp, where it is decided): {'; '.join(bad)}")
    elif table == "case_transitions" and any(row.get(k) for k in decision_stamp.STAMP):
        raise ValueError(f"soc_state.{table}: a {row.get('state')!r} row records no grouping decision and carries "
                         f"no stamp")
    if table in decision_stamp.BUNDLE_TABLES and decision_stamp.bundle_problem(row):
        raise ValueError(f"soc_state.{table}: {decision_stamp.bundle_problem(row)}")



_TENANT_OF = ("SELECT DISTINCT tenant_id FROM soc_state.case_alert FINAL "
              "WHERE case_system = {system:String} AND case_id = {case_id:UInt64} "
              "AND iris_epoch = {epoch:String} AND state = 'open'")
_ALERT = ("SELECT " + _row("case_alert") + " FROM soc_state.case_alert FINAL "
          "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
          "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} AND state = 'open' "
          "ORDER BY version DESC LIMIT 1")
_MEMBER_SUMMARY = ("SELECT last_role AS role, last_state AS state, mark, count() AS n, countIf(mcid > 0) AS with_case, "
                   "max(sev) AS severity, groupUniqArrayIf(mcid, mcid > 0) AS member_cases, "
                   "groupUniqArrayArray(tech) AS techniques "
                   "FROM (SELECT argMax(role, version) AS last_role, argMax(state, version) AS last_state, "
                   "argMax(provenance, version) AS mark, argMax(member_case_id, version) AS mcid, "
                   "argMax(severity, version) AS sev, "
                   "argMax(JSONExtract(member_alert_json, 'mitre_techniques', 'Array(String)'), version) AS tech "
                   "FROM soc_state.case_members "
                   "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                   "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} AND role != 'duplicate' "
                   "GROUP BY member_key) GROUP BY role, state, mark ORDER BY role, state, mark")
_LIVE_FIRST = ("SELECT member_key, toUnixTimestamp64Micro(max(version)) AS at_us FROM soc_state.case_members "
               "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
               "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} AND role != 'duplicate' "
               "GROUP BY member_key HAVING argMax(role, version) IN ('founding', 'merged', 'absorbed') "
               "AND argMax(state, version) IN ('moving', 'moved') ORDER BY at_us, member_key LIMIT {limit:UInt32}")
_LIVE_LATEST = ("SELECT member_key, toUnixTimestamp64Micro(max(version)) AS at_us FROM soc_state.case_members "
                "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} AND role != 'duplicate' "
                "GROUP BY member_key HAVING argMax(role, version) IN ('founding', 'merged', 'absorbed') "
                "AND argMax(state, version) IN ('moving', 'moved') "
                "ORDER BY at_us DESC, member_key DESC LIMIT {limit:UInt32}")
_MEMBER_PAGE_KEYS = ("SELECT member_key, toUnixTimestamp64Micro(max(version)) AS at_us FROM soc_state.case_members "
                     "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                     "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                     "AND role != 'duplicate' GROUP BY member_key "
                     "HAVING (at_us, member_key) > ({after_us:Int64}, {after_key:String}) "
                     "ORDER BY at_us, member_key LIMIT {limit:UInt32}")
_MEMBER_COUNT = ("SELECT uniqExact(member_key) AS n FROM soc_state.case_members "
                 "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                 "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} AND role != 'duplicate'")
_MEMBERS_BY_KEY = ("SELECT " + _row("case_members") + ", toUnixTimestamp64Micro(version) AS version_us "
                   "FROM soc_state.case_members "
                   "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                   "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                   "AND has({keys:Array(String)}, member_key) ORDER BY member_key, version DESC LIMIT 1 BY member_key")
_FOLDED = ("SELECT member_key, argMax(role, version) AS last_role, argMax(state, version) AS last_state, "
           "argMax(member_case_id, version) AS mcid, argMax(member_iris_epoch, version) AS mepoch, "
           "toUnixTimestamp64Micro(max(version)) AS joined_us "
           "FROM soc_state.case_members WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
           "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
           "AND role IN ('founding', 'merged', 'unfolded', 'split') "
           "GROUP BY member_key HAVING last_role IN ('founding', 'merged') ORDER BY max(version), member_key")
_OTHER = ("SELECT member_key, toUnixTimestamp64Micro(min(version)) AS joined_us FROM soc_state.case_members "
          "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
          "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
          "AND role = 'absorbed' AND reason_code IN ('dedup.other_command', 'absorb.other_action', 'score.folded') "
          "GROUP BY member_key ORDER BY joined_us")
_CONTAINER = ("SELECT transition_id, snapshot_json, toUnixTimestamp64Milli(at) AS at_ms FROM soc_state.case_transitions "
              "WHERE tenant_id = {tenant:String} AND case_system = {system:String} AND case_id = {case_id:UInt64} "
              "AND iris_epoch = {epoch:String} AND state = 'container' ORDER BY at LIMIT 1")
_MEMBER_KEY_PAGE = ("SELECT " + _row("case_members") + ", toUnixTimestamp64Micro(version) AS version_us "
                    "FROM soc_state.case_members "
                    "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                    "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                    "AND role != 'duplicate' AND member_key > {after_key:String} "
                    "ORDER BY member_key, version DESC LIMIT 1 BY member_key LIMIT {limit:UInt32}")
_DUPLICATE_KEY_PAGE = ("SELECT " + _row("case_members") + ", toUnixTimestamp64Micro(version) AS version_us "
                       "FROM soc_state.case_members "
                       "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                       "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                       "AND role = 'duplicate' AND member_key > {after_key:String} "
                       "ORDER BY member_key, version DESC LIMIT 1 BY member_key LIMIT {limit:UInt32}")
_DUPLICATE_COUNTS = ("SELECT mark AS provenance, engine, sum(events) AS n "
                     "FROM (SELECT argMax(provenance, version) AS mark, "
                     "argMax(greatest(1, JSONExtractUInt(member_alert_json, 'repeat', 'new')), version) AS events, "
                     "argMax(JSONExtractString(member_alert_json, 'detection_engine'), version) AS engine "
                     "FROM soc_state.case_members "
                     "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                     "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                     "AND role = 'duplicate' GROUP BY member_key) "
                     "GROUP BY provenance, engine ORDER BY provenance, engine")
_DECISIONS = ("SELECT record_id, action, decision, analyst, rationale, receipt, at "
              "FROM soc_state.case_decisions "
              "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
              "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
              "ORDER BY at, record_id LIMIT 1 BY record_id")
_VERDICT = ("SELECT " + _row("case_verdicts") + " FROM soc_state.case_verdicts "
            "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
            "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
            "ORDER BY at DESC LIMIT 1")
_RETRIES_WAITING = ("SELECT tenant_id, alert_key, rule_id, attempts, received_at, next_attempt_at, "
                     "dateDiff('second', received_at, now64(3)) AS waiting_s, last_error FROM soc_state.case_alert FINAL "
                     "WHERE case_system = {system:String} AND state = 'creating' AND retry_json != '' "
                     "AND has({tenants:Array(String)}, tenant_id) ORDER BY received_at LIMIT {limit:UInt32}")
_RETRIES_HELD = ("SELECT count() AS held, max(dateDiff('second', received_at, now64(3))) AS oldest_s "
                 "FROM soc_state.case_alert FINAL WHERE case_system = {system:String} AND state = 'creating' "
                 "AND retry_json != ''")
_RETRIES_DUE = ("SELECT " + _row("case_alert") + " FROM soc_state.case_alert FINAL "
                 "WHERE case_system = {system:String} AND state = 'creating' AND retry_json != '' "
                 "AND next_attempt_at <= now64(3) ORDER BY next_attempt_at LIMIT {limit:UInt32}")
_BY_KEY = ("SELECT " + _row("case_alert") + " FROM soc_state.case_alert FINAL "
           "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
           "AND alert_key = {key:String} ORDER BY version DESC LIMIT 1")
_MEMBER = ("SELECT " + _row("case_members") + " FROM soc_state.case_members FINAL "
           "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
           "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
           "AND member_key = {key:String} LIMIT 1")
_UMBRELLA_OF = ("SELECT umbrella_case_id, iris_epoch FROM soc_state.case_members FINAL "
                "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                "AND member_case_id = {case_id:UInt64} AND member_iris_epoch = {epoch:String} "
                "AND role IN ('founding', 'merged') AND state = 'moved' "
                "ORDER BY version DESC LIMIT 1")
_TRANSITIONS = ("SELECT " + _row("case_transitions") + " FROM soc_state.case_transitions "
                "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                "ORDER BY at, transition_id LIMIT 1 BY transition_id")
_TASK_RESULTS = ("SELECT " + _row("task_results") + " FROM soc_state.task_results "
                 "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                 "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                 "ORDER BY at DESC LIMIT 1 BY task_id")


def tenant_of(case_id: int, iris_epoch: str) -> str | None:
    """The tenant an open case belongs to, or None when the store has no such case. The one read with no
    tenant. Two tenants on one (case, epoch) decide nothing: None, said in the log."""
    found = sorted({r.get("tenant_id") for r in _select(_TENANT_OF, case_id=int(case_id), epoch=iris_epoch)})
    if len(found) > 1:
        log.warning("CASE_STATE case=%s epoch=%s is held by %d tenants %s — no tenant decided",
                    case_id, iris_epoch, len(found), found)
        return None
    return found[0] if found else None


def alert(tenant_id: str, case_id: int, iris_epoch: str) -> dict | None:
    """The case's `case_alert` row (alert JSON whole in `alert_json`), or None."""
    rows = _select(_ALERT, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)
    return rows[0] if rows else None


LIVE_ROLES = ("founding", "merged", "absorbed")
LIVE_STATES = ("moving", "moved")
MEMBERS_PAGE = int(os.getenv("CASE_MEMBERS_PAGE", "200"))


def member_summary(tenant_id: str, umbrella_case_id: int, iris_epoch: str) -> dict:
    """What every member of an umbrella adds up to, summed by the server: `live` (founding, merged and absorbed
    members, moving or moved), `rows` (every member, each once), `by_role` (live), `with_case` (live members that
    are IRIS cases; the rest are detections absorbed without one), `member_cases` (those cases' ids, ascending),
    `absorbed_by_marker` (live absorbed members per run marker), `severity` (the worst live member's) and
    `techniques` (every live member's, sorted). A case's duplicates are `duplicate_counts`."""
    out = {"live": 0, "rows": 0, "by_role": {}, "with_case": 0, "member_cases": [], "absorbed_by_marker": {},
           "severity": 0, "techniques": []}
    cases, techniques = set(), set()
    for r in _select(_MEMBER_SUMMARY, tenant=tenant_id, case_id=int(umbrella_case_id), epoch=iris_epoch):
        n, role = int(r.get("n") or 0), str(r.get("role") or "")
        out["rows"] += n
        if role not in LIVE_ROLES or r.get("state") not in LIVE_STATES:
            continue
        out["live"] += n
        out["by_role"][role] = out["by_role"].get(role, 0) + n
        out["with_case"] += int(r.get("with_case") or 0)
        out["severity"] = max(out["severity"], int(r.get("severity") or 0))
        cases.update(int(c) for c in r.get("member_cases") or [] if int(c or 0))
        techniques.update(str(t) for t in r.get("techniques") or [] if t)
        if role == "absorbed" and r.get("mark"):
            out["absorbed_by_marker"][r["mark"]] = out["absorbed_by_marker"].get(r["mark"], 0) + n
    out["member_cases"], out["techniques"] = sorted(cases), sorted(techniques)
    return out


def _strings(values) -> str:
    """Strings as an Array(String) query parameter, each quoted with its quote and backslash escaped."""
    return "[" + ",".join("'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'" for v in values) + "]"


def _rows_by_key(tenant_id: str, case_id: int, iris_epoch: str, keys: list) -> list:
    """The member rows of these keys, each whole at its latest version, oldest first."""
    if not keys:
        return []
    rows = _select(_MEMBERS_BY_KEY, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch, keys=_strings(keys))
    return sorted(rows, key=lambda r: (int(r.get("version_us") or 0), str(r.get("member_key") or "")))


def member_edges(tenant_id: str, umbrella_case_id: int, iris_epoch: str, first: int, latest: int) -> list:
    """The `first` oldest and `latest` newest live members of an umbrella, each row whole at its latest version,
    oldest first: every live member when it has no more than `first + latest`."""
    scope = {"tenant": tenant_id, "case_id": int(umbrella_case_id), "epoch": iris_epoch}
    keys = [r["member_key"] for sql, n in ((_LIVE_FIRST, first), (_LIVE_LATEST, latest)) if int(n) > 0
            for r in _select(sql, limit=int(n), **scope)]
    return _rows_by_key(tenant_id, umbrella_case_id, iris_epoch, sorted(set(keys)))


def _cursor(after: str) -> tuple:
    """`<µs>|<member key>` — where the last page ended — as `(µs, key)`; `(0, "")` before the first."""
    if not after:
        return 0, ""
    us, sep, key = str(after).partition("|")
    if not sep or not us.isdigit():
        raise ValueError(f"not a member page cursor: {after!r}")
    return int(us), key


def _page(keys_sql: str, tenant_id: str, case_id: int, iris_epoch: str, after: str, limit: int) -> dict:
    us, key = _cursor(after)
    n = max(1, min(int(limit or MEMBERS_PAGE), MEMBERS_PAGE))
    page = _select(keys_sql, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch, after_us=us, after_key=key,
                   limit=n)
    last = max(((int(r.get("at_us") or 0), str(r.get("member_key") or "")) for r in page), default=None)
    return {"rows": _rows_by_key(tenant_id, case_id, iris_epoch, [r["member_key"] for r in page]),
            "next": f"{last[0]}|{last[1]}" if last and len(page) >= n else ""}


def member_page(tenant_id: str, umbrella_case_id: int, iris_epoch: str, after: str = "",
                limit: int = MEMBERS_PAGE) -> dict:
    """`{"rows", "next"}`: up to `limit` (at most MEMBERS_PAGE) member rows of an umbrella — founding, merged,
    absorbed, unfolded — after the cursor `after`, in the order written, each whole at its latest version; `next`
    the cursor of the page after, "" after the last. A member written again after its page was read comes again
    in a later page."""
    return _page(_MEMBER_PAGE_KEYS, tenant_id, umbrella_case_id, iris_epoch, after, limit)


def member_count(tenant_id: str, umbrella_case_id: int, iris_epoch: str) -> int:
    """How many members an umbrella holds, every role, each once."""
    rows = _select(_MEMBER_COUNT, tenant=tenant_id, case_id=int(umbrella_case_id), epoch=iris_epoch)
    return int((rows[0] if rows else {}).get("n") or 0)


def folded(tenant_id: str, umbrella_case_id: int, iris_epoch: str) -> list:
    """`[{"member_key", "role", "state", "member_case_id", "member_iris_epoch", "joined_us"}]`: each case folded into an
    umbrella (founding or merged at its latest row, whatever its state), oldest first; `joined_us` when its latest row
    was written, by the server's clock."""
    return [{"member_key": r.get("member_key"), "role": r.get("last_role"), "state": r.get("last_state"),
             "member_case_id": int(r.get("mcid") or 0), "member_iris_epoch": str(r.get("mepoch") or ""),
             "joined_us": int(r.get("joined_us") or 0)}
            for r in _select(_FOLDED, tenant=tenant_id, case_id=int(umbrella_case_id), epoch=iris_epoch)]


def other_us(tenant_id: str, case_id: int, iris_epoch: str) -> list:
    """When each alert on an action its case had not seen joined it, by the server's clock in µs, oldest first."""
    return [int(r.get("joined_us") or 0) for r in _select(_OTHER, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)]


def folded_rows(tenant_id: str, umbrella_case_id: int, iris_epoch: str) -> list:
    """The member row of each case folded into an incident (`folded`), whole at its latest version, oldest first."""
    keys = [r["member_key"] for r in folded(tenant_id, umbrella_case_id, iris_epoch) if r.get("member_key")]
    return _rows_by_key(tenant_id, umbrella_case_id, iris_epoch, keys)


def container(tenant_id: str, case_id: int, iris_epoch: str) -> dict | None:
    """`{"transition_id", "snapshot_json", "at_ms"}` of the transition that made a case an incident's container,
    or None when it holds that role by no transition."""
    rows = _select(_CONTAINER, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)
    return rows[0] if rows else None


def every_row(tenant_id: str, case_id: int, iris_epoch: str, duplicates: bool = False) -> list:
    """Every member row of an umbrella — with `duplicates`, every duplicate folded into a case — each whole at its
    latest version, in the order written: read MEMBERS_PAGE keys at a time, so no one query holds them all."""
    sql, out, after = (_DUPLICATE_KEY_PAGE if duplicates else _MEMBER_KEY_PAGE), [], ""
    while True:
        page = _select(sql, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch, after_key=after,
                       limit=MEMBERS_PAGE)
        out += page
        if len(page) < MEMBERS_PAGE:
            return sorted(out, key=lambda r: (int(r.get("version_us") or 0), str(r.get("member_key") or "")))
        nxt = str(page[-1].get("member_key") or "")
        if nxt <= after:
            raise StateUnavailable("unordered", f"a page of soc_state.case_members ended at {nxt!r}, "
                                                f"not past {after!r}")
        after = nxt


def duplicate_counts(tenant_id: str, case_id: int, iris_epoch: str) -> dict:
    """`{"total", "by_marker", "by_engine"}` of a case's duplicates, summed by the server: every one, per run
    marker (`provenance`; a duplicate that declares none is in `total` only) and per detection engine."""
    out: dict = {"total": 0, "by_marker": {}, "by_engine": {}}
    for r in _select(_DUPLICATE_COUNTS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch):
        n = int(r.get("n") or 0)
        out["total"] += n
        for col, key in (("provenance", "by_marker"), ("engine", "by_engine")):
            if r.get(col):
                out[key][r[col]] = out[key].get(r[col], 0) + n
    return out


def decisions(tenant_id: str, case_id: int, iris_epoch: str) -> list:
    """Every containment decision recorded on a case, oldest first, each record id once."""
    return _select(_DECISIONS, identity="decision", tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)


def in_force(rows: list) -> dict:
    """Action → the decision in force on it: the latest recorded (`rows` oldest first)."""
    out: dict = {}
    for r in rows or []:
        out[str(r.get("action") or "")] = r
    return out


def decision_record(rows: list, action: str, decision: str, analyst: str, rationale: str, content: str) -> tuple:
    """`(record id, the row it is)` of a decision on `action` whose content digest is `content`, from the case's
    decisions oldest first. The same decision as the one in force on that action is a resubmission: its own
    row. Otherwise a new record — `content`, or `<content>-<n>` when the same decision was made on that
    action before, so approve, reject, approve again is three records and the last is in force."""
    mine = [r for r in rows or [] if str(r.get("action") or "") == action]
    same = [r for r in mine if (r.get("decision"), r.get("analyst"), r.get("rationale")) == (decision, analyst,
                                                                                             rationale)]
    if mine and same and mine[-1] is same[-1]:
        return str(mine[-1].get("record_id") or ""), mine[-1]
    return (content if not same else f"{content}-{len(same) + 1}"), None


def verdict(tenant_id: str, case_id: int, iris_epoch: str) -> dict | None:
    """The case's latest `case_verdicts` row, or None."""
    rows = _select(_VERDICT, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)
    return rows[0] if rows else None


_VERDICTS = ("SELECT run_id, dispatch_id, trigger, ai_final_verdict, ai_final_conclusion, result_key "
             "FROM soc_state.case_verdicts "
             "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
             "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} ORDER BY at")


def verdicts(tenant_id: str, case_id: int, iris_epoch: str) -> list:
    """Every conclusion of a case, oldest first, without its report: which run ended how."""
    return _select(_VERDICTS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)


_PORTAL_PAGE = ("SELECT tenant_id, case_id, iris_epoch, state, alert_key, "
                "ifNull(toUnixTimestamp64Milli(received_at), -1) AS received_ms, hex(SHA256(alert_key)) AS tie "
                "FROM soc_state.case_alert FINAL WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                "AND if({cases:UInt8}, state = 'open', kind != 'manual') "
                "AND (received_ms, tie) < ({before_ms:Int64}, {before_key:String}) "
                "ORDER BY received_ms DESC, tie DESC LIMIT {limit:UInt32}")
_PORTAL_MEMBERS = ("SELECT member_key, count() OVER () AS total FROM soc_state.case_members FINAL "
                   "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                   "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
                   "AND role IN ('founding', 'merged', 'absorbed', 'duplicate') AND state IN ('moving', 'moved') "
                   "ORDER BY version DESC, member_key LIMIT {limit:UInt32}")
_PORTAL_RUN = ("SELECT checks_json FROM soc_state.case_verdicts "
               "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
               "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} "
               "AND run_id = {run:String} ORDER BY at DESC LIMIT 1")


def portal_page(tenant_id: str, cases: bool, before_ms: int, before_key: str, limit: int) -> list:
    """Candidate identities, latest arrivals first, including older rows with no arrival last."""
    return _select(_PORTAL_PAGE, tenant=tenant_id, cases=int(cases), before_ms=before_ms,
                   before_key=before_key, limit=limit)


def portal_members(tenant_id: str, case_id: int, iris_epoch: str) -> tuple:
    """One bounded page including duplicates. Count keys before loading any member's whole alert."""
    page = _select(_PORTAL_MEMBERS, tenant=tenant_id, case_id=case_id, epoch=iris_epoch, limit=MEMBERS_PAGE)
    rows = _rows_by_key(tenant_id, case_id, iris_epoch, [r["member_key"] for r in page])
    if ({r["member_key"] for r in rows} != {r["member_key"] for r in page}
            or any(r["role"] not in (*LIVE_ROLES, "duplicate") or r["state"] not in LIVE_STATES for r in rows)):
        raise RuntimeError("membership changed during group read")
    return rows, int(page[0]["total"]) if page else 0


def portal_run(tenant_id: str, case_id: int, iris_epoch: str, run_id: str) -> dict | None:
    """Read the provenance of the requested report, even after another run has concluded."""
    rows = _select(_PORTAL_RUN, tenant=tenant_id, case_id=case_id, epoch=iris_epoch, run=run_id)
    return rows[0] if rows else None


def alert_by_key(tenant_id: str, alert_key: str, system: str = CASE_SYSTEM) -> dict | None:
    """The `case_alert` row of an alert, whatever its state, or None when no case (with `ALERT_SYSTEM`, no
    IRIS Alert) was asked for it."""
    rows = _select(_BY_KEY, tenant=tenant_id, key=alert_key, system=system)
    return rows[0] if rows else None


def retries_due(limit: int = 20) -> list:
    """The `case_alert` rows held for a retry whose next try is due, oldest due first."""
    return _select(_RETRIES_DUE, limit=int(limit))


def member(tenant_id: str, umbrella_case_id: int, iris_epoch: str, member_key: str) -> dict | None:
    """One member row of an umbrella, at its latest version, or None."""
    rows = _select(_MEMBER, tenant=tenant_id, case_id=int(umbrella_case_id), epoch=iris_epoch,
                   key=member_key)
    return rows[0] if rows else None


def umbrella_of(tenant_id: str, case_id: int, iris_epoch: str) -> dict | None:
    """`{"umbrella_case_id", "iris_epoch"}` of the umbrella a case's work moved to, or None."""
    rows = _select(_UMBRELLA_OF, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)
    return rows[0] if rows else None


def transitions(tenant_id: str, case_id: int, iris_epoch: str, system: str = CASE_SYSTEM) -> list:
    """Every lifecycle transition of a case (with `ALERT_SYSTEM`, of a filed IRIS Alert), oldest first, each
    transition id once."""
    return _select(_TRANSITIONS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch, system=system)


def task_results(tenant_id: str, case_id: int, iris_epoch: str) -> list:
    """The latest census row of each task of a case."""
    return _select(_TASK_RESULTS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)


_LINKS = ("SELECT " + _row("case_links") + " FROM soc_state.case_links "
          "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
          "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) ORDER BY at, link_id")


def links(tenant_id: str, keys: list) -> list:
    """The link rows of the cases named `<case id>|<epoch>`, each (case, link id) once, oldest first, as first recorded
    with the weight on impact its latest row gives (a link is weighed again as either side grows)."""
    named = sorted({str(k) for k in keys or [] if _EPOCH_FIT.fullmatch(str(k))})
    if not named:
        return []
    out: dict = {}
    for r in _select(_LINKS, tenant=tenant_id, keys="[" + ",".join(f"'{k}'" for k in named) + "]"):
        out.setdefault((r.get("case_id"), r.get("link_id")), r)["impact"] = r.get("impact")
    return list(out.values())


_HOST_OF = ("lower(if(JSONHas({j}, 'host_identity'), JSONExtractString({j}, 'host_identity', 'key'), "
            "multiIf(JSONExtractString({j}, 'hostname') != '', JSONExtractString({j}, 'hostname'), "
            "lower(JSONExtractString({j}, 'entity_kind')) IN ('host', 'hostname'), "
            "JSONExtractString({j}, 'entity_value'), JSONExtractString({j}, 'address_binding', 'hostname'))))")
_HOST_KEY_OF = "if(match({h}, '^[0-9.]+$'), {h}, splitByChar('.', {h})[1])"
_ACTOR_OF = ("multiIf(" + ", ".join(f"JSONExtractString({{j}}, '{f}') != '', "
                                    f"concat('{f} ', JSONExtractString({{j}}, '{f}'))"
                                    for f in ("user_key", "user_name", "src_ip", "session_id")) + ", '')")
HOST_CASE_FIELDS = ("alert_type", "rule_id", "rule_name", "user_key", "user_key_basis", "user_name", "src_ip",
                    "session_id", "entity_kind", "entity_value")
HOST_CASE_RAW = ("time", "event_time", "ts", "time_is_discovery", "mitre_tactics", "event_id", "detection_pillar", "steps")
HOST_SCAN_MAX = int(os.getenv("CASE_STATE_HOST_SCAN_MAX", "1000"))
HOST_EVENT_REFS = {
    "raw_pillar": "JSONExtractRaw({j}, 'aletheia', 'detection_pillar')",
    "ev_raw_id": "JSONExtractRaw({j}, '_raw', 'event_id')", "ev_raw_time": "JSONExtractRaw({j}, '_raw', 'time')",
    "ev_hunt_ids": "JSONExtractRaw({j}, 'hunt_match', 'event_ids')",
    "ev_hunt_first": "JSONExtractRaw({j}, 'hunt_match', 'first_seen')",
    "ev_hunt_last": "JSONExtractRaw({j}, 'hunt_match', 'last_seen')",
    "ev_matched": "arrayMap(x -> (JSONExtractRaw(x, 'event_id'), JSONExtractRaw(x, 'time')), "
                  "JSONExtractArrayRaw({j}, 'matched_events'))"}
_HOST_CASES = ("SELECT case_id, iris_epoch, argMax(kind, version) AS a_kind, "
               "argMax(" + _HOST_OF.format(j="alert_json") + ", version) AS a_host, "
               + "".join(f"argMax({x.format(j='alert_json')}, version) AS {k}, " for k, x in HOST_EVENT_REFS.items())
               + "".join(f"argMax(JSONExtractString(alert_json, '{f}'), version) AS f_{f}, " for f in HOST_CASE_FIELDS)
               + ", ".join(f"argMax(JSONExtractRaw(alert_json, '{f}'), version) AS raw_{f}" for f in HOST_CASE_RAW)
               + " FROM soc_state.case_alert WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
               "AND state = 'open' AND case_id > 0 AND (has({hosts:Array(String)}, "
               + _HOST_KEY_OF.format(h=_HOST_OF.format(j="alert_json"))
               + ") OR has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch))) "
               "GROUP BY case_id, iris_epoch ORDER BY case_id DESC LIMIT {limit:UInt32}")
_HOST_ABSORBED = ("SELECT umbrella_case_id, iris_epoch, a_rule, a_host, count() AS n, "
                  "toUnixTimestamp64Milli(min(a_et)) AS first_ms, toUnixTimestamp64Milli(max(a_et)) AS last_ms, "
                  "countIf(a_actor = '') AS no_actor, uniqExactIf(a_actor, a_actor != '') AS actors_n, "
                  "groupUniqArrayIf(5)(a_actor, a_actor != '') AS actors, groupUniqArrayArray(a_tactics) AS tactics "
                  "FROM (SELECT umbrella_case_id, iris_epoch, member_key, argMax(state, version) AS a_state, "
                  "argMax(rule_id, version) AS a_rule, argMax(event_time, version) AS a_et, "
                  "argMax(" + _HOST_OF.format(j="member_alert_json") + ", version) AS a_host, "
                  "argMax(" + _ACTOR_OF.format(j="member_alert_json") + ", version) AS a_actor, "
                  "argMax(JSONExtract(member_alert_json, 'mitre_tactics', 'Array(String)'), version) AS a_tactics "
                  "FROM soc_state.case_members WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                  "AND role = 'absorbed' AND toUnixTimestamp64Milli(event_time) >= {since_ms:Int64} "
                  "AND toUnixTimestamp64Milli(event_time) <= {until_ms:Int64} "
                  "AND has({hosts:Array(String)}, " + _HOST_KEY_OF.format(h=_HOST_OF.format(j="member_alert_json"))
                  + ") "
                  "GROUP BY umbrella_case_id, iris_epoch, member_key HAVING a_state IN ('moving', 'moved')) "
                  "GROUP BY umbrella_case_id, iris_epoch, a_rule, a_host "
                  "ORDER BY first_ms, umbrella_case_id, a_rule LIMIT {limit:UInt32}")
_MEMBER_HOSTS = ("SELECT a_host, count() AS n, toUnixTimestamp64Milli(min(a_et)) AS first_ms, "
                 "toUnixTimestamp64Milli(max(a_et)) AS last_ms, groupUniqArray(a_rule) AS rules "
                 "FROM (SELECT member_key, argMax(role, version) AS a_role, argMax(state, version) AS a_state, "
                 "argMax(event_time, version) AS a_et, argMax(rule_id, version) AS a_rule, "
                 "argMax(" + _HOST_OF.format(j="member_alert_json") + ", version) AS a_host "
                 "FROM soc_state.case_members WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                 "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} AND role != 'duplicate' "
                 "GROUP BY member_key HAVING a_role IN ('founding', 'merged', 'absorbed') "
                 "AND a_state IN ('moving', 'moved')) GROUP BY a_host ORDER BY n DESC, a_host")


def host_cases(tenant_id: str, hosts: list, keys: list = (), limit: int = HOST_SCAN_MAX) -> list:
    """The open-record cases of a tenant whose alert is on a host of these keys (`hosts`, `host_key.key_of`: its
    stamped `host_identity`, else as `_HOST_OF` reads an alert written before it), and the cases named
    `<case id>|<epoch>` in `keys`, at most `limit`, the newest case id first: `a_kind`, `a_host`, `f_<field>` of
    HOST_CASE_FIELDS and `raw_<field>` of HOST_CASE_RAW as JSON text ("" when the alert has none), and HOST_EVENT_REFS
    (`host_event_refs` reads them)."""
    named = sorted({str(k) for k in keys or [] if _EPOCH_FIT.fullmatch(str(k))})
    if not hosts and not named:
        return []
    return _select(_HOST_CASES, tenant=tenant_id, hosts=_strings(sorted(set(hosts or []))),
                   keys=_strings(named), limit=int(limit))


def _json_text(text):
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else None
    except ValueError:
        return None


def host_event_refs(row: dict) -> dict:
    """A `host_cases` row's alert as far as it names the events its detection fired on: the fields
    `entity_scope.triggering_events` and `causal_edges._alert_times` read, and no event's `raw`."""
    r = row if isinstance(row, dict) else {}
    a = {k: v for k, v in ((f, _json_text(r.get(f"raw_{f}"))) for f in ("event_id", "detection_pillar", "steps",
                                                                        "time", "event_time", "ts", "time_is_discovery"))
         if v is not None}
    if r.get("raw_pillar") and "detection_pillar" not in a:
        a["aletheia"] = {"detection_pillar": _json_text(r["raw_pillar"])}
    if _json_text(r.get("ev_raw_id")) is not None:
        a["_raw"] = {"event_id": _json_text(r.get("ev_raw_id")), "time": _json_text(r.get("ev_raw_time"))}
    hunt = {k: _json_text(r.get(f"ev_hunt_{f}")) for k, f in (("event_ids", "ids"), ("first_seen", "first"),
                                                              ("last_seen", "last"))}
    if hunt["event_ids"]:
        a["hunt_match"] = hunt
    a["matched_events"] = [{"event_id": _json_text(i), "time": _json_text(t)} for i, t in r.get("ev_matched") or []]
    return a


def host_absorbed(tenant_id: str, hosts: list, since_ms: int, until_ms: int, limit: int = HOST_SCAN_MAX) -> list:
    """The detections umbrellas of a tenant absorbed on a host of these keys (`hosts`, as `host_cases`) with an event
    time in
    [`since_ms`, `until_ms`], summed per umbrella, detection (`a_rule`) and host: how many, the first and last event
    time (ms), how many named no actor, how many distinct actors and up to five of them whole, and their declared
    tactics. Oldest first, at most `limit` groups."""
    if not hosts:
        return []
    return _select(_HOST_ABSORBED, tenant=tenant_id, hosts=_strings(sorted(set(hosts))), since_ms=int(since_ms),
                   until_ms=int(until_ms), limit=int(limit))


def member_hosts(tenant_id: str, umbrella_case_id: int, iris_epoch: str) -> list:
    """The hosts an umbrella's live members are on (`a_host`, "" for a member naming none), most members first,
    each with its member count, first and last event time (ms) and detections."""
    return _select(_MEMBER_HOSTS, tenant=tenant_id, case_id=int(umbrella_case_id), epoch=iris_epoch)


OWN_ASK = "forecast"
REQUEST_SOURCES = ("addressed_task", "grammar", "reopen", "assigned_case", "tag", OWN_ASK)
REQUEST_STATES = ("pending", "exhausted", "dispatched", "served", "unserved", "superseded")
REQUEST_WAITING = ("pending", "exhausted")
REQUEST_ENDED = ("served", "unserved", "superseded")
REQUEST_TARGETS = ("kira", "tora", "vera")
INFRA = "infra"
REQUEST_DAY_S = 24 * 3600
_REQUESTS = ("SELECT " + _row("case_requests") + ", toUnixTimestamp64Milli(at) AS at_ms "
             "FROM soc_state.case_requests "
             "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
             "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String} ORDER BY at")


def record_request(rows: list) -> int:
    """The one writer of `case_requests`: each row a state of one request, checked before anything is sent."""
    for r in rows or []:
        if not isinstance(r, dict):
            raise ValueError("soc_state.case_requests: a row is a dict")
        if r.get("state") not in REQUEST_STATES or r.get("source") not in REQUEST_SOURCES \
                or r.get("target_agent") not in REQUEST_TARGETS:
            raise ValueError(f"soc_state.case_requests: state {r.get('state')!r} / source {r.get('source')!r} / "
                             f"target {r.get('target_agent')!r} is not a request's")
    return put("case_requests", rows, role="platform")


def request_id(row: dict) -> str:
    """`<anchor task>:<generation>` — one request of a case."""
    return f"{int(row.get('anchor_task_id') or 0)}:{int(row.get('generation') or 0)}"


def latest_requests(rows: list) -> list:
    """Each request of a case at its latest state, in the order first recorded, with `received_ms` (its first
    row's time), `received_pos` (where it stands in the queue: the newest case open then) and `dispatches`
    (the run ids that took it)."""
    out: dict = {}
    for r in rows or []:
        rid = request_id(r)
        first = out.get(rid)
        e = dict(r, request_id=rid)
        e["received_ms"] = first["received_ms"] if first else int(r.get("at_ms") or 0)
        e["received_pos"] = first["received_pos"] if first else int(r.get("queue_pos") or 0)
        e["dispatches"] = (first["dispatches"] if first else []) + (
            [str(r["dispatch_id"])] if r.get("state") == "dispatched" and r.get("dispatch_id") else [])
        out[rid] = e
    return list(out.values())


def requests_of(tenant_id: str, case_id: int, iris_epoch: str) -> dict:
    """`{"latest", "rows"}`: a case's requests, each at its latest state, and every row they were written in."""
    rows = _select(_REQUESTS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch)
    return {"latest": latest_requests(rows), "rows": rows}


def request_runs(rows: list, transitions: list, now: float) -> int:
    """The request runs that took a case's requests in the day before `now` — the dispatches of its
    request rows but the platform's own — less those the infrastructure failed (`reason_code` `infra`): the quota
    counts what Kira really received."""
    since = (now - REQUEST_DAY_S) * 1000
    at = {str(t.get("dispatch_id") or ""): int(t.get("at_ms") or 0) for t in transitions or []
          if t.get("state") == "dispatched" and t.get("source_request")}
    infra = {str(r.get("dispatch_id") or "") for r in rows or [] if r.get("reason_code") == INFRA}
    took = {str(r.get("dispatch_id") or "") for r in rows or [] if r.get("state") == "dispatched"
            and r.get("source") != OWN_ASK}
    return sum(1 for d in took if d and d not in infra and at.get(d, int(now * 1000)) >= since)



RANK = {"P1": 0, "P2": 1, "P3": 2}
_EPOCH_FIT = re.compile(r"[^'\\\t\n]+")
_QUEUE_ALERTS = ("SELECT tenant_id, case_id, iris_epoch, kind, JSONExtractRaw(alert_json, 'priority') AS record, "
                 "toUnixTimestamp64Milli(version) AS row_ms FROM soc_state.case_alert FINAL "
                 "WHERE case_system = {system:String} AND state = 'open' "
                 "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch))")
_QUEUE_TRANSITIONS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, dispatch_id, queue_pos, band, "
                      "score, reasons, snapshot_json, source_request, toUnixTimestamp64Milli(at) AS at_ms "
                      "FROM soc_state.case_transitions WHERE case_system = {system:String} "
                      "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
                      "ORDER BY at, transition_id LIMIT 1 BY tenant_id, case_id, iris_epoch, transition_id")
_QUEUE_REQUESTS = ("SELECT tenant_id, case_id, iris_epoch, anchor_task_id, generation, source, target_agent, action, "
                   "args, requester_login, attribution, state, reason_code, runs, dispatch_id, queue_pos, anchor_case_id, "
                   "toUnixTimestamp64Milli(at) AS at_ms FROM soc_state.case_requests "
                   "WHERE case_system = {system:String} "
                   "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) ORDER BY at")
COMPLETED_SNAPSHOT = "completed_snapshot"
AGING = "aging"
LINK_GROUP = "link_group"
GROUP_EVIDENCE, GROUP_CAPACITY, GROUP_TARGET = "evidence", "capacity", "target"


def queue_rows(keys: list) -> dict:
    """`{"alerts", "transitions", "requests"}` of the cases named `<case id>|<epoch>`: each one's open alert row
    (kind, the priority record it opened with, the row's time), every transition, oldest first, each id once,
    and every row of its analysts' requests."""
    if not keys:
        return {"alerts": [], "transitions": [], "requests": []}
    arr = "[" + ",".join(f"'{k}'" for k in keys) + "]"
    return {"alerts": _select(_QUEUE_ALERTS, keys=arr), "transitions": _select(_QUEUE_TRANSITIONS, keys=arr),
            "requests": _select(_QUEUE_REQUESTS, keys=arr)}


def age(band: str, waited_s: float) -> str:
    pol = grouping_policy.current()
    if band == "P3":
        if waited_s < pol.age_p3_s:
            return "P3"
        band, waited_s = "P2", waited_s - pol.age_p3_s
    if band == "P2" and waited_s >= pol.age_p2_s:
        return "P1"
    return band


def queue_key(e: dict) -> tuple:
    """A case an analyst asked
    for (design G9) is P1 and stands behind every case open when the ask was received — FIFO by receipt — or,
    when a run for it failed, behind every case open when that run was dispatched. An incident's container
    (`container`) stands where an umbrella did. An incident a case left its link group on stands just before that case
    (`before`, `queue`)."""
    if e.get("before"):
        return tuple(e["before"])
    rank = RANK.get(e.get("band"), RANK["P3"])
    aged = int(bool(e.get("aged")))
    if e.get("requested"):
        return (rank, 0, 1, max(int(e.get("request_pos") or 0), int(e["case_id"])) + 0.5, int(e["case_id"]))
    if e.get("attempts"):
        return (rank, aged, 1, max(int(e.get("queue_pos") or 0), int(e["case_id"])) + 0.5, int(e["case_id"]))
    return (rank, aged, int(not (e.get("container") or e.get("kind") == "campaign")), int(e["case_id"]))


def _obj(text) -> dict:
    try:
        got = json.loads(text) if isinstance(text, str) and text else {}
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def copy_left(rows: list, whole: bool = False) -> dict | None:
    """What the IOC, Asset and Timeline copy of a conclusion has not copied yet, from a case's
    transitions oldest first: the latest `copy` row's record while it says the copy is not done, with its
    `transition_id` — and, `whole`, the report's items the next copy writes. None when nothing is left."""
    last = next((r for r in reversed(rows or []) if r.get("state") == "copy"), None)
    snap = _obj((last or {}).get("snapshot_json"))
    if not last or snap.get("done"):
        return None
    return dict({k: v for k, v in snap.items() if whole or k != "report"},
                transition_id=str(last.get("transition_id") or ""))


NOT_COMPLETED, INPUTS_UNRECORDED = "not_completed", "inputs_unrecorded"
NEW_INFORMATION, NO_NEW_INFORMATION, ATTEMPT_CAP = "new_information", "no_new_information", "attempt_cap"
RUN_INPUTS = ("members", "members_at_us", "requests", "units", "checks")
_RUN_MEMBERS = ("SELECT uniqExact(member_key) AS n, toUnixTimestamp64Micro(max(version)) AS at_us "
                "FROM soc_state.case_members WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                "AND umbrella_case_id = {case_id:UInt64} AND iris_epoch = {epoch:String}")
_RUN_REQUESTS = ("SELECT uniqExact(anchor_task_id, generation) AS n FROM soc_state.case_requests "
                 "WHERE tenant_id = {tenant:String} AND case_system = {system:String} "
                 "AND case_id = {case_id:UInt64} AND iris_epoch = {epoch:String}")


def _unit_status(r: dict) -> list:
    """One check unit's answer as a run's inputs count it: its status and its hits."""
    status = ("failed" if r.get("failed") else "returned" if r.get("handed_back") else
              "negative" if r.get("tested_negative") else "answered" if int(r.get("rows") or 0) else "empty")
    return [str(r.get("task_identity") or r.get("task_id") or ""), status, int(r.get("rows") or 0),
            int(r.get("rows_platform") or 0)]


def run_inputs(tenant_id: str, case_id: int, iris_epoch: str, units: list) -> dict:
    """What a run of a case is given, as the store holds it now: its members and detections (`case_members`, how many
    and the latest row's time), its analysts' requests, and the status and hits of each check unit (`units`, its
    `task_results` rows). Raises `StateUnavailable` when the store does not answer."""
    m = (_select(_RUN_MEMBERS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch) or [{}])[0]
    q = (_select(_RUN_REQUESTS, tenant=tenant_id, case_id=int(case_id), epoch=iris_epoch) or [{}])[0]
    said = sorted(_unit_status(r) for r in units or [] if isinstance(r, dict))
    return {"members": int(m.get("n") or 0), "members_at_us": int(m.get("at_us") or 0),
            "requests": int(q.get("n") or 0), "units": len(said), "checks": digest(said)}


def rerun(rows: list, now: dict | None) -> dict:
    """Whether a case's last automatic run is followed by another, from its transitions oldest first
    and `now`, what it is given now (`run_inputs`). `{"rerun", "reason", "run", "new", "same_as"}`:
      • no automatic run yet, or none left an `interim` row → it runs (`not_completed`): a run that failed or stopped
        before its conclusion — lane, timeout, a tool or the store — is retried as before, within the cap; so is one
        whose `interim` says the platform stopped it (`stopped`: VERA's reasoning lane never answered), which another
        run on the same inputs can still conclude;
      • an `interim` row with no inputs recorded, or no `now` → it runs (`inputs_unrecorded`), as before;
      • anything in RUN_INPUTS differs, or a member of the link group it leads (`group`, playbook §3.8) is not one the
        run read → it runs (`new_information`), `new` saying what;
      • otherwise `no_new_information`: another run would repeat `run`, and `same_as` names the earlier runs that
        ended the same way given the same."""
    sent = [r for r in rows or [] if r.get("state") == "dispatched" and not r.get("source_request")]
    last = str(sent[-1].get("dispatch_id") or "") if sent else ""
    ended = {str(r.get("dispatch_id") or ""): dict(_obj(r.get("snapshot_json")),
                                                   run=str(r.get("transition_id") or "").split(":", 1)[-1])
             for r in rows or [] if r.get("state") == "interim"}
    mine = ended.get(last) if last else None
    out = {"rerun": True, "reason": NOT_COMPLETED, "run": (mine or {}).get("run") or "", "new": [], "same_as": []}
    if mine is None or mine.get("stopped"):
        return out
    was = mine.get("inputs")
    if not isinstance(was, dict) or not isinstance(now, dict):
        return dict(out, reason=INPUTS_UNRECORDED)
    new = [f"{k} {was.get(k)} → {now.get(k)}" for k in RUN_INPUTS if was.get(k) != now.get(k)]
    unread = sorted(set(now.get("group") or []) - set(was.get("group") or []))
    if unread:
        new.append(f"link group members no run read: {', '.join(f'#{c}' for c in unread)}")
    if new:
        return dict(out, reason=NEW_INFORMATION, new=new)
    same = [s["run"] for d, s in ended.items() if d != last and s.get("inputs") == was and not s.get("stopped")
            and (s.get("verdict"), s.get("conclusion")) == (mine.get("verdict"), mine.get("conclusion"))]
    return dict(out, rerun=False, reason=NO_NEW_INFORMATION, same_as=same)


def gave_up(row: dict | None) -> dict:
    """An `exhausted` row's record: `{"open": [agent task ids], "reason", …}`. One written before its reason was kept
    holds the bare list of task ids, and was the attempt cap's."""
    try:
        got = json.loads((row or {}).get("snapshot_json") or "[]")
    except ValueError:
        got = []
    got = {"open": got} if isinstance(got, list) else got if isinstance(got, dict) else {}
    return dict(got, open=[int(t) for t in got.get("open") or [] if str(t).isdigit()],
                reason=str(got.get("reason") or ATTEMPT_CAP))


def ages_of(rec: dict, rows: list) -> bool:
    """Whether a case ages while it waits: its latest `aging` transition (rows oldest first) when it says, else the
    priority record it opened with."""
    said = next((_obj(r.get("snapshot_json")) for r in reversed(rows or []) if r.get("state") == AGING), {})
    return said["ages"] if isinstance(said.get("ages"), bool) else (rec or {}).get("ages") is not False


def group_of(rows: list, container: bool = False) -> dict:
    """A case's place in a link group from its transitions, oldest first (`LINK_GROUP`): `{"leader": <case id>,
    "reported": <the leader's run whose conclusion the case carries>, "after": <the incident it left its group on>}`,
    the leader 0 when it is in none, when it left one, or when it holds an incident of its own (`container`): what was
    folded into it is its own to investigate."""
    said = next((_obj(r.get("snapshot_json")) for r in reversed(rows or []) if r.get("state") == LINK_GROUP), {})
    leader, after = (x if isinstance(x, int) and not isinstance(x, bool) and x > 0 else 0
                     for x in (said.get("leader"), said.get("after")))
    return {"leader": 0 if container else leader, "reported": str(said.get("leader_dispatch") or ""), "after": after}


def group_kind(rows: list) -> str:
    """Why a case left its link group, or that its leader has evidence of its own, from its transitions, oldest first:
    the latest `LINK_GROUP` one's `kind` (`GROUP_EVIDENCE`, `GROUP_CAPACITY`, `GROUP_TARGET`), "" when it says none."""
    said = next((_obj(r.get("snapshot_json")) for r in reversed(rows or []) if r.get("state") == LINK_GROUP), {})
    return str(said.get("kind") or "")


def _placed(e: dict, scored: str, score: int, reasons: list, ranked_by: str, now: float) -> dict:
    """`e` in band `scored`, aged by its wait, with its key."""
    waited = max(0.0, now - e["admitted_at"])
    band = age(scored, waited) if e.get("ages", True) else scored
    e.update(scored=scored, score=int(score), reasons=list(reasons), ranked_by=ranked_by, band=band,
             aged=band != scored, waited_s=int(waited))
    e["key"] = list(queue_key(e))
    return e


def _left_by(run: dict, rows: list, state: str) -> dict | None:
    """The latest `state` row (rows oldest first) the run dispatched as `run` left, as its snapshot; None without one."""
    return next((_obj(r.get("snapshot_json")) for r in reversed(rows) if r.get("state") == state
                 and run and r.get("dispatch_id") == run.get("dispatch_id")), None)


def _entry(row: dict, rows: list, now: float, reqs: list = (), quota: int = 3) -> dict:
    """One open case in the queue, from its alert row, its transitions (oldest first) and its analysts'
    request rows (oldest first). The automatic attempts are the dispatches no request asked for; a request
    run costs the case's request quota of the day (`quota`), never its automatic budget, so a case past its
    attempt cap still takes a request."""
    rec = _obj(row.get("record"))
    at = rec.get("at")
    recorded_at = isinstance(at, (int, float)) and not isinstance(at, bool) and at > 0
    sent = [r for r in rows if r.get("state") == "dispatched" and not r.get("source_request")]
    last = sent[-1] if sent else {}
    stopped = [r for r in rows if r.get("state") == "exhausted"]
    said = gave_up(stopped[-1]) if stopped else {}
    first = next((r for r in rows if r.get("state") == "dispatched"), None)
    every = [r for r in rows if r.get("state") == "dispatched"]
    ended = str(next((r.get("dispatch_id") for r in reversed(rows) if r.get("state") == "concluded"), "") or "")
    from_ = next((r for r in reversed(every) if ended and str(r.get("dispatch_id") or "") == ended), None)
    snap = next((r for r in rows if r.get("state") == COMPLETED_SNAPSHOT), None)
    lc = life(rows)
    latest = latest_requests(reqs)
    waiting = [r for r in latest if r.get("state") in REQUEST_WAITING]
    runs = request_runs(reqs, rows, now)
    theirs = [r for r in waiting if r.get("source") != OWN_ASK]
    asked = [r for r in rows if r.get("state") == "dispatched" and r.get("source_request")]
    e = {"case_id": int(row["case_id"]), "tenant_id": str(row.get("tenant_id") or ""),
         "lifecycle": lc["state"], "close_reason": lc["close_reason"], "superseded_by": lc["superseded_by"],
         "concluded": lc["concluded"], "concluded_any": lc["concluded_any"],
         "iris_epoch": str(row.get("iris_epoch") or ""), "kind": str(row.get("kind") or ""),
         "container": lc["container"] or str(row.get("kind") or "") == "campaign",
         "admitted_at": float(at) if recorded_at else float(row.get("row_ms") or 0) / 1000,
         "since": "recorded at open" if recorded_at else "the store's record of the case",
         "ages": ages_of(rec, rows),
         **{f"group_{k}": v for k, v in group_of(rows, bool(lc["container"])).items()},
         "attempts": len(sent), "dispatch_id": lc["dispatch_id"],
         "auto_dispatch_id": str(last.get("dispatch_id") or ""),
         "queue_pos": int(last.get("queue_pos") or 0), "exhausted": bool(stopped),
         "exhausted_tasks": said.get("open") or [], "exhausted_reason": said.get("reason") or "",
         "exhausted_record": said if stopped else {},
         "last_dispatch_ms": int(every[-1].get("at_ms") or 0) if every else 0,
         "concluded_from_ms": int(from_.get("at_ms") or 0) if from_ else 0,
         "requeued": bool(last) and any(r.get("transition_id") == f"requeued:{last.get('dispatch_id')}"
                                        for r in rows),
         "interim": _left_by(last, rows, "interim"), "unconcluded": _left_by(last, rows, UNCONCLUDED),
         "copy_left": copy_left(rows),
         "first_dispatched": ({"band": first.get("band") or "", "score": int(first.get("score") or 0),
                               "at": float(first.get("at_ms") or 0) / 1000} if first else None),
         "snapshot": _obj(snap.get("snapshot_json")) if snap else None,
         "requests": [{k: r.get(k) for k in ("request_id", "anchor_task_id", "anchor_case_id", "generation", "source",
                                            "target_agent", "action", "args", "requester_login", "attribution",
                                            "state", "reason_code", "dispatch_id", "received_ms")} for r in latest],
         "requests_waiting": len(theirs), "request_runs_day": runs, "request_quota": int(quota),
         "requested": bool(waiting) and (not theirs or runs < int(quota))}
    if e["requested"] and theirs:
        since = min(int(r.get("received_ms") or 0) for r in waiting)
        failed = [r for r in asked if int(r.get("at_ms") or 0) >= since]
        e["request_pos"] = max([min(int(r.get("received_pos") or 0) for r in waiting)]
                               + [int(r.get("queue_pos") or 0) for r in failed[-1:]])
        return _placed(e, "P1", 0, ["analyst_request"], "analyst request", now)
    ranked = [r for r in rows if r.get("state") == "ranked" and r.get("band") in RANK]
    if ranked:
        r = ranked[-1]
        return _placed(e, r["band"], r.get("score") or 0, r.get("reasons") or [], "recomputed", now)
    if rec.get("band") in RANK:
        return _placed(e, rec["band"], rec.get("score") or 0, [str(x) for x in rec.get("reasons") or []],
                       "at open", now)
    return _placed(e, "P3", 0, ["no band recorded yet: it stands in P3 until one is"], "unranked", now)


def _rank_rows(entries: dict, ranks: list, now: float) -> list:
    """The `ranked` transitions of `ranks` that change a case's band or score."""
    out = []
    for r in ranks or []:
        if not isinstance(r, dict) or r.get("band") not in RANK:
            continue
        try:
            cid, score = int(r.get("case_id") or 0), int(r.get("score"))
        except (TypeError, ValueError):
            continue
        e = entries.get(cid)
        if e is None or e.get("requested") or (r["band"], score) == (e["scored"], e["score"]):
            continue
        out.append({"tenant_id": e["tenant_id"], "case_id": cid, "iris_epoch": e["iris_epoch"],
                    "transition_id": f"ranked:{int(now * 1000)}:{r['band']}:{score}", "state": "ranked",
                    "band": r["band"], "score": score, "reasons": [str(x) for x in r.get("reasons") or []]})
    return out


def queue(cases: list, ranks: list | None = None, now: float | None = None, request_quota: int = 3) -> dict:
    """Kira's queue — the one order every reader gets: the bridge's sweep and its gate for a case just opened,
    `make agent-status`, sim-trace.

    `cases` are open cases as `{"case_id", "iris_epoch"}`. Each stands in the band of its latest `ranked`
    transition, else the one it opened with, aged by its wait since admission, and is ordered by `queue_key`;
    a case with an analyst's request waiting and request runs left today (`request_quota`) stands in P1.
    `ranks` (`{"case_id", "band", "score", "reasons"}`) are bands the bridge recomputed with the ClickHouse
    signals: those that change a case are written as `ranked` transitions and used at once; a write the store
    refuses leaves the stored bands, said in `rank_error`. `absent` are the cases the store holds no open
    record of under that epoch."""
    now = time.time() if now is None else float(now)
    named = {}
    for c in cases or []:
        cid = int(c.get("case_id") or 0) if isinstance(c, dict) else 0
        epoch = str(c.get("iris_epoch") or "") if isinstance(c, dict) else ""
        if cid > 0 and _EPOCH_FIT.fullmatch(epoch):
            named[f"{cid}|{epoch}"] = (cid, epoch)
    got = queue_rows(sorted(named))
    alerts, trans, reqs = {}, {}, {}
    for r in got.get("alerts") or []:
        alerts.setdefault((int(r.get("case_id") or 0), str(r.get("iris_epoch") or "")), []).append(r)
    for key, src in ((trans, "transitions"), (reqs, "requests")):
        for r in got.get(src) or []:
            key.setdefault((int(r.get("case_id") or 0), str(r.get("iris_epoch") or ""),
                            str(r.get("tenant_id") or "")), []).append(r)
    entries: dict = {}
    for cid, epoch in named.values():
        held = alerts.get((cid, epoch)) or []
        tenants = sorted({str(r.get("tenant_id") or "") for r in held})
        if len(tenants) > 1:
            log.warning("CASE_STATE case=%s epoch=%s is held by %d tenants %s — left out of the queue",
                        cid, epoch, len(tenants), tenants)
        if len(tenants) == 1:
            entries[cid] = _entry(held[-1], trans.get((cid, epoch, tenants[0])) or [], now,
                                  reqs.get((cid, epoch, tenants[0])) or [], request_quota)
    absent = sorted({int(c.get("case_id") or 0) for c in cases or [] if isinstance(c, dict)} - {0} - set(entries))
    written, refused = 0, ""
    new = _rank_rows(entries, ranks, now)
    if new:
        try:
            written = put("case_transitions", new, role="platform")
        except (StateUnavailable, ValueError) as e:
            refused = str(e)
            log.warning("CASE_STATE the queue's %d recomputed band(s) were NOT recorded (%s) — the stored "
                        "bands order it", len(new), refused)
        else:
            for n in new:
                _placed(entries[n["case_id"]], n["band"], n["score"], n["reasons"], "recomputed", now)
    for e in entries.values():
        lead = entries.get(int(e.get("group_leader") or 0))
        if lead is not None and RANK[e["band"]] < RANK[lead["band"]]:
            lead.update(band=e["band"], aged=bool(e.get("aged")),
                        reasons=lead["reasons"] + [f"its link group's member #{e['case_id']} stands in {e['band']}"])
            lead["key"] = list(queue_key(lead))
    for e in entries.values():
        inc = entries.get(int(e.get("group_after") or 0))
        if inc is not None and inc["key"] > e["key"]:
            inc.update(band=e["band"] if RANK[e["band"]] < RANK[inc["band"]] else inc["band"],
                       before=e["key"][:-1] + [e["key"][-1] - 0.5],
                       reasons=inc["reasons"] + [f"case #{e['case_id']} left its link group on it and runs after it"])
            inc["key"] = list(queue_key(inc))
    order = sorted(entries.values(), key=queue_key)
    return {"order": order, "absent": absent, "written": written, "rank_error": refused,
            "aging": {"P3": grouping_policy.current().age_p3_s, "P2": grouping_policy.current().age_p2_s},
            "at": int(now)}



SUPERSEDED = "SUPERSEDED_BY_CAMPAIGN"
ANALYST = "ANALYST"
LIFECYCLE = ("superseded", "closed", "reopened", "deleted")
ENDED = ("closed", "deleted")
CONTAINER = "container"
TAG_COMMAND, TAG_GONE, ANALYST_JOINED = "tag_command", "tag_gone", "analyst_joined"
_LIFE_STATES = ("('dispatched', 'concluded', 'superseded', 'closed', 'reopened', 'deleted', 'container', "
                f"'{ANALYST_JOINED}')")
_LIFECYCLE_ALERTS = ("SELECT tenant_id, case_id, iris_epoch, kind FROM soc_state.case_alert FINAL "
                     "WHERE case_system = {system:String} AND state = 'open' "
                     "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch))")
_LIFECYCLE_TRANSITIONS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, dispatch_id, close_reason, "
                          "snapshot_json FROM soc_state.case_transitions WHERE case_system = {system:String} "
                          f"AND state IN {_LIFE_STATES} "
                          "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
                          "ORDER BY at, transition_id LIMIT 1 BY tenant_id, case_id, iris_epoch, transition_id")
_LIFECYCLE_MEMBERS = ("SELECT tenant_id, umbrella_case_id, iris_epoch, member_key, member_case_id, member_iris_epoch, "
                      "argMax(role, version) AS last_role, argMax(state, version) AS last_state "
                      "FROM soc_state.case_members WHERE case_system = {system:String} "
                      "AND role IN ('founding', 'merged', 'unfolded', 'split') "
                      "AND has({keys:Array(String)}, concat(toString(member_case_id), '|', member_iris_epoch)) "
                      "GROUP BY tenant_id, umbrella_case_id, iris_epoch, member_key, member_case_id, member_iris_epoch "
                      "ORDER BY max(version), member_key")


def life(rows: list) -> dict:
    """A case's lifecycle from its transitions, oldest first: `state` (open until a LIFECYCLE row), the reason
    its latest close carries, the campaign a `superseded` row names and that fold's cause code, how many of each
    lifecycle row it has, whether its latest dispatch concluded — a `concluded` row of that dispatch, or one written
    after it — the reason of the close a `reopened` undid and who reopened it (`platform` for a split, else
    `analyst`), whether it is an incident's container, and whether an analyst's merge joined it and no reopen has
    ended that."""
    out = {"state": "open", "close_reason": "", "superseded_by": 0, "fold_cause": "", "concluded": False,
           "concluded_any": False, "dispatch_id": "", "reopened_from": "", "reopened_by": "", "container": False,
           "analyst_joined": False, **{f"{s}_n": 0 for s in LIFECYCLE}}
    done: set = set()
    for r in rows or []:
        st = r.get("state")
        if st == "dispatched":
            out["dispatch_id"] = str(r.get("dispatch_id") or "")
            out["concluded"] = bool(out["dispatch_id"]) and out["dispatch_id"] in done
        elif st == "concluded":
            out["concluded"] = out["concluded_any"] = True
            done.add(str(r.get("dispatch_id") or ""))
        elif st == CONTAINER:
            out["container"] = True
        elif st == ANALYST_JOINED:
            out["analyst_joined"] = True
        elif st in LIFECYCLE:
            out["reopened_by"] = ("platform" if _obj(r.get("snapshot_json")).get("by") == "platform" else "analyst") \
                if st == "reopened" else ""
            if st == "reopened":
                out["reopened_from"] = out["close_reason"]
                out["analyst_joined"] = False
            out["state"] = st
            out[f"{st}_n"] += 1
            out["close_reason"] = str(r.get("close_reason") or out["close_reason"]) if st in ("superseded", "closed") \
                else ""
            if st == "superseded":
                out["superseded_by"] = int(_obj(r.get("snapshot_json")).get("umbrella") or 0)
                out["fold_cause"] = str(_obj(r.get("snapshot_json")).get("cause") or "")
    return out


_QUEUE_DECISIONS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, "
                  "JSONExtractString(snapshot_json, 'run_id') AS run_id, "
                  "JSONExtractString(snapshot_json, 'decision') AS decision, "
                  "JSONExtractBool(snapshot_json, 'accepted') AS accepted, "
                  "JSONExtractInt(snapshot_json, 'target', 'incident_case_id') AS target, "
                  "if(state = 'fold_proposal' AND JSONExtractString(snapshot_json, 'decision') = 'MERGE', "
                  "JSONExtractString(snapshot_json, 'why'), '') AS why, "
                  "if(state IN ('split_proposal', 'return_owed', 'tag_command'), snapshot_json, '') AS split_json "
                  "FROM soc_state.case_transitions WHERE case_system = {system:String} "
                  "AND state IN ('fold_proposal', 'split_proposal', 'return_owed', 'applied', 'tag_command', 'tag_gone') "
                  "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
                  "ORDER BY at, transition_id LIMIT 1 BY tenant_id, case_id, iris_epoch, transition_id")
APPLIED = "applied"
UNCONCLUDED = "unconcluded"


def pending_decisions(keys: list) -> list:
    """The decisions recorded on the cases named `<case id>|<epoch>` that no `applied` row answers yet, oldest first:
    `{"tenant_id", "case_id", "iris_epoch", "transition_id", "kind", "run_id", "target", "why", "groups"}` — `kind`
    `merge` for each MERGE code accepted in a case's latest proposal run (`target` the incident proposed), `split`
    for its latest split proposal (`groups` what it splits), `return` for each split's work this case is still owed
    (`target` the incident that holds it, `groups` the one return to finish), `tag_merge` for each analyst's `merge:` tag
    still on the case (`target` the case it names, `groups` the command as the sweep recorded it)."""
    named = sorted({str(k) for k in keys or [] if _EPOCH_FIT.fullmatch(str(k))})
    if not named:
        return []
    by: dict = {}
    for r in _select(_QUEUE_DECISIONS, keys="[" + ",".join(f"'{k}'" for k in named) + "]"):
        by.setdefault((str(r.get("tenant_id") or ""), int(r.get("case_id") or 0), str(r.get("iris_epoch") or "")),
                      []).append(r)
    out = []
    for (tenant, cid, epoch), rows in by.items():
        done = {str(r.get("transition_id") or "")[len(APPLIED) + 1:] for r in rows if r.get("state") == APPLIED}
        gone = {str(r.get("transition_id") or "") for r in rows if r.get("state") == TAG_GONE}
        props = [r for r in rows if r.get("state") == "fold_proposal"]
        run = str(props[-1].get("run_id") or "") if props else ""
        base = {"tenant_id": tenant, "case_id": cid, "iris_epoch": epoch}
        out += [dict(base, transition_id=str(r["transition_id"]), kind="merge", run_id=run,
                     target=int(r.get("target") or 0), why=str(r.get("why") or ""), groups=[])
                for r in props if str(r.get("run_id") or "") == run and r.get("decision") == "MERGE"
                and r.get("accepted") and int(r.get("target") or 0) and str(r["transition_id"]) not in done]
        for r in rows:
            snap = _obj(r.get("split_json")) if r.get("state") == "return_owed" else {}
            if snap and str(r["transition_id"]) not in done:
                out.append(dict(base, transition_id=str(r["transition_id"]), kind="return", run_id="",
                                target=int(snap.get("container") or 0), why="", groups=[snap]))
            snap = _obj(r.get("split_json")) if r.get("state") == TAG_COMMAND else {}
            if snap.get("kind") == "merge" and not snap.get("refused") and str(r["transition_id"]) not in done \
                    and f"{TAG_GONE}:{str(r['transition_id'])[len(TAG_COMMAND) + 1:]}" not in gone:
                out.append(dict(base, transition_id=str(r["transition_id"]), kind="tag_merge", run_id="",
                                target=int(snap.get("target") or 0), why="", groups=[snap]))
        splits = [r for r in rows if r.get("state") == "split_proposal"]
        if splits and str(splits[-1]["transition_id"]) not in done:
            snap = _obj(splits[-1].get("split_json"))
            if snap.get("split"):
                out.append(dict(base, transition_id=str(splits[-1]["transition_id"]), kind="split",
                                run_id=str(snap.get("run_id") or ""), target=0, why="",
                                groups=[g for g in snap["split"] if isinstance(g, dict)]))
    return out


_TAG_COMMANDS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, snapshot_json "
                 "FROM soc_state.case_transitions WHERE case_system = {system:String} "
                 "AND state IN ('tag_command', 'tag_gone') "
                 "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
                 "ORDER BY at, transition_id LIMIT 1 BY tenant_id, case_id, iris_epoch, transition_id")


def tag_commands(keys: list) -> list:
    """The analysts' tag commands and removals recorded on the cases named `<case id>|<epoch>`, oldest first: what makes a
    tag processed once (`feedback_collector.case_sweep`)."""
    named = sorted({str(k) for k in keys or [] if _EPOCH_FIT.fullmatch(str(k))})
    return _select(_TAG_COMMANDS, keys="[" + ",".join(f"'{k}'" for k in named) + "]") if named else []


def lifecycle_rows(keys: list) -> dict:
    """`{"alerts", "transitions", "members"}` of the cases named `<case id>|<epoch>`: each one's open alert row,
    its lifecycle and dispatch transitions oldest first, and the member rows that fold it into a campaign."""
    if not keys:
        return {"alerts": [], "transitions": [], "members": []}
    arr = "[" + ",".join(f"'{k}'" for k in keys) + "]"
    return {"alerts": _select(_LIFECYCLE_ALERTS, keys=arr), "transitions": _select(_LIFECYCLE_TRANSITIONS, keys=arr),
            "members": [dict({k: v for k, v in r.items() if k not in ("last_role", "last_state")},
                             role=r.get("last_role"), state=r.get("last_state"))
                        for r in _select(_LIFECYCLE_MEMBERS, keys=arr)]}


def _observed(e: dict, seen: dict) -> list:
    """The transitions what IRIS shows of a recorded case adds to its lifecycle (`seen`: `closed`, `gone`)."""
    st, n = e["state"], e["counts"]
    row = {"tenant_id": e["tenant_id"], "case_id": e["case_id"], "iris_epoch": e["iris_epoch"]}
    if seen.get("gone"):
        return [] if st == "deleted" else [dict(row, transition_id=f"deleted:{n['deleted_n'] + 1}", state="deleted")]
    if seen.get("closed") is True and st not in ENDED:
        why = e["close_reason"] if st == "superseded" and e["close_reason"] else ANALYST
        return [dict(row, transition_id=f"closed:{n['closed_n'] + 1}", state="closed", close_reason=why)]
    if seen.get("closed") is False and st == "closed":
        return [dict(row, transition_id=f"reopened:{n['reopened_n'] + 1}", state="reopened")]
    return []


def lifecycle(cases: list, observe: bool = False, decided: dict | None = None) -> dict:
    """Each case's lifecycle as the store holds it — what the bridge's absorb and fold, the HITL sweep and
    the measurement tools ask (design G6).

    `cases` are `{"case_id", "iris_epoch", "closed", "gone"}`: `closed` what IRIS shows (None: not said),
    `gone` a case its list no longer carries. `ever_in`: the umbrellas it was ever moved to. A case the store holds no record of was never
    closed by the platform, whose one close needs the record: closed, it is the analyst's. `decided`: the
    stamp of that unfold (`decision_stamp`), made by the caller."""
    named = {}
    for c in cases or []:
        cid = int(c.get("case_id") or 0) if isinstance(c, dict) else 0
        epoch = str(c.get("iris_epoch") or "") if isinstance(c, dict) else ""
        if cid > 0 and _EPOCH_FIT.fullmatch(epoch):
            named[f"{cid}|{epoch}"] = c
    got = lifecycle_rows(sorted(named))
    alerts, trans, members = {}, {}, {}
    for r in got.get("alerts") or []:
        alerts.setdefault(f"{int(r.get('case_id') or 0)}|{r.get('iris_epoch') or ''}", []).append(r)
    for r in got.get("transitions") or []:
        trans.setdefault((f"{int(r.get('case_id') or 0)}|{r.get('iris_epoch') or ''}", str(r.get("tenant_id") or "")),
                         []).append(r)
    for r in got.get("members") or []:
        members.setdefault((f"{int(r.get('member_case_id') or 0)}|{r.get('member_iris_epoch') or ''}",
                            str(r.get("tenant_id") or "")), []).append(r)
    out, writes = [], []
    for key, c in named.items():
        cid, epoch = key.split("|", 1)
        closed = c.get("closed") if isinstance(c.get("closed"), bool) else None
        tenants = sorted({str(r.get("tenant_id") or "") for r in alerts.get(key) or []})
        if len(tenants) != 1:
            if len(tenants) > 1:
                log.warning("CASE_STATE case=%s epoch=%s is held by %d tenants %s — no lifecycle decided",
                            cid, epoch, len(tenants), tenants)
            out.append({"case_id": int(cid), "iris_epoch": epoch, "recorded": False, "closed": closed,
                        "state": "closed" if closed else "open", "close_reason": ANALYST if closed else ""})
            continue
        t = tenants[0]
        lc = life(trans.get((key, t)) or [])
        moved = [m for m in members.get((key, t)) or [] if m.get("state") == "moved"]
        fold = moved[-1] if moved else {}
        e = {"case_id": int(cid), "tenant_id": t, "iris_epoch": epoch, "kind": str(alerts[key][-1].get("kind") or ""),
             "recorded": True, "closed": closed, "state": lc["state"], "close_reason": lc["close_reason"],
             "superseded_by": lc["superseded_by"], "fold_cause": lc["fold_cause"], "concluded": lc["concluded"],
             "concluded_any": lc["concluded_any"], "dispatch_id": lc["dispatch_id"],
             "member_role": str(fold.get("role") or ""),
             "container": lc["container"] or str(alerts[key][-1].get("kind") or "") == "campaign",
             "reopened_by": lc["reopened_by"], "analyst_joined": lc["analyst_joined"],
             "umbrella": int(fold["umbrella_case_id"]) if fold.get("role") in ("founding", "merged") else None,
             "ever_in": sorted({int(m["umbrella_case_id"]) for m in moved}),
             "reopened_from": lc["reopened_from"], "counts": {k: v for k, v in lc.items() if k.endswith("_n")},
             "fold": fold}
        writes += [(e, n) for n in (_observed(e, c) if observe else [])]
        out.append(e)
    written, refused = 0, ""
    if writes:
        try:
            written = put("case_transitions", [n for _e, n in writes], role="platform")
        except (StateUnavailable, ValueError) as err:
            refused = str(err)
            log.warning("CASE_STATE %d lifecycle transition(s) IRIS shows were NOT recorded (%s)", len(writes), refused)
        else:
            for e, n in writes:
                if n["state"] == "reopened":
                    e["reopened_from"] = e["close_reason"]
                e["state"], e["close_reason"] = n["state"], str(n.get("close_reason") or "")
    unfold = [e for e in out if observe and e.get("state") == "reopened" and e.get("reopened_from") == SUPERSEDED
              and e.get("umbrella") and e.get("reopened_by") != "platform"]
    unfolded = []
    if unfold:
        try:
            whole = [member(e["tenant_id"], e["fold"]["umbrella_case_id"], e["fold"]["iris_epoch"],
                            e["fold"]["member_key"]) for e in unfold]
            if None in whole:
                raise ValueError("a fold to unfold could not be read whole — its row is rewritten only whole")
            put("case_members", [again("case_members", w, {"role": "unfolded", **decision_stamp.columns(decided)})
                                 for w in whole], role="platform")
        except decision_stamp.Unstamped:
            raise
        except (StateUnavailable, ValueError) as err:
            refused = refused or str(err)
            log.warning("CASE_STATE %d reopened child(ren) NOT unfolded from their campaign (%s): asked again next "
                        "time", len(unfold), err)
        else:
            for e in unfold:
                unfolded.append({"case_id": e["case_id"], "umbrella": e["umbrella"]})
                e["member_role"], e["umbrella"] = "unfolded", None
    for e in out:
        e.pop("counts", None)
        e.pop("fold", None)
    return {"cases": out, "written": written, "unfolded": unfolded, "write_error": refused}


CHAT_LIMIT = 200
_CHAT_RULE_NAME = "if(kind = 'campaign', '', JSONExtractString(alert_json, 'rule_name'))"
_CHAT_PIVOT_KIND = "if(kind = 'campaign', JSONExtractString(alert_json, 'entity_kind'), '')"
_CHAT_COLUMNS = ("tenant_id, case_id, iris_epoch, kind, if(kind = 'campaign', NULL, rule_id) AS rule_id, "
                 "nullIf(" + _CHAT_RULE_NAME + ", '') AS rule_name, "
                 "nullIf(" + _CHAT_PIVOT_KIND + ", '') AS campaign_kind, "
                 "JSONExtract(alert_json, 'mitre_techniques', 'Array(String)') AS mitre_techniques, "
                 "JSONExtractString(alert_json, 'priority', 'band') AS band, "
                 "toUnixTimestamp64Milli(version) AS at_ms")
_CHAT_ALERT_STATES = ("SELECT tenant_id, state, retry_json != '' AS held, count() AS alerts, "
                      "quantileIf(0.5)(dateDiff('second', received_at, version), state = 'open') AS to_case_p50_s, "
                      "quantileIf(0.9)(dateDiff('second', received_at, version), state = 'open') AS to_case_p90_s "
                      "FROM soc_state.case_alert FINAL WHERE case_system = {system:String} "
                      "AND has({tenants:Array(String)}, tenant_id) AND received_at > fromUnixTimestamp64Milli({since:Int64}) "
                      "GROUP BY tenant_id, state, held ORDER BY tenant_id, state")
_CHAT_OPENED = ("SELECT " + _CHAT_COLUMNS + " FROM soc_state.case_alert WHERE case_system = {system:String} "
                "AND state = 'open' AND has({tenants:Array(String)}, tenant_id) "
                "AND version > fromUnixTimestamp64Milli({since:Int64}) ORDER BY version LIMIT {limit:UInt32}")
_CHAT_GAVE_UP = ("SELECT tenant_id, case_id, iris_epoch, transition_id, snapshot_json, "
                 "toUnixTimestamp64Milli(at) AS at_ms "
                 "FROM soc_state.case_transitions WHERE case_system = {system:String} AND state = 'exhausted' "
                 "AND has({tenants:Array(String)}, tenant_id) AND at > fromUnixTimestamp64Milli({since:Int64}) "
                 "ORDER BY at LIMIT {limit:UInt32}")
_CHAT_RUNS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, dispatch_id, source_request, snapshot_json, "
              "toUnixTimestamp64Milli(at) AS at_ms FROM soc_state.case_transitions "
              "WHERE case_system = {system:String} AND state IN ('dispatched', 'interim') "
              "AND has({tenants:Array(String)}, tenant_id) "
              "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
              "ORDER BY at, transition_id LIMIT 1 BY tenant_id, case_id, iris_epoch, transition_id")
_CHAT_JOINED = ("SELECT tenant_id, umbrella_case_id AS case_id, iris_epoch, member_case_id, member_key, "
                "toUnixTimestamp64Milli(version) AS at_ms FROM soc_state.case_members "
                "WHERE case_system = {system:String} AND ((role IN ('merged', 'absorbed') AND state = 'moved') "
                "OR (role = 'founding' AND state IN ('moving', 'moved'))) "
                "AND has({tenants:Array(String)}, tenant_id) AND version > fromUnixTimestamp64Milli({since:Int64}) "
                "ORDER BY version LIMIT {limit:UInt32}")
_CHAT_CASE = ("SELECT " + _CHAT_COLUMNS + " FROM soc_state.case_alert FINAL WHERE case_system = {system:String} "
              "AND state = 'open' AND has({tenants:Array(String)}, tenant_id) AND case_id = {case_id:UInt64} "
              "AND iris_epoch = {epoch:String} ORDER BY version DESC LIMIT 1")
_CHAT_OPEN = ("SELECT tenant_id, case_id, iris_epoch FROM soc_state.case_alert FINAL "
              "WHERE case_system = {system:String} AND state = 'open' AND has({tenants:Array(String)}, tenant_id) "
              "AND (tenant_id, case_id, iris_epoch) NOT IN (SELECT tenant_id, case_id, iris_epoch "
              "FROM soc_state.case_transitions WHERE case_system = {system:String} "
              "AND has({tenants:Array(String)}, tenant_id) AND state IN ('superseded', 'closed', 'reopened', 'deleted') "
              "GROUP BY tenant_id, case_id, iris_epoch "
              "HAVING argMax(state, (at, transition_id)) IN ('superseded', 'closed', 'deleted'))")


_CHAT_FORMED = ("SELECT tenant_id, case_id, iris_epoch, toUnixTimestamp64Milli(at) AS at_ms "
                "FROM soc_state.case_transitions WHERE case_system = {system:String} AND state = 'container' "
                "AND has({tenants:Array(String)}, tenant_id) AND at > fromUnixTimestamp64Milli({since:Int64}) "
                "ORDER BY at LIMIT {limit:UInt32}")


_CHAT_FOLDS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, "
               "JSONExtractUInt(snapshot_json, 'umbrella') AS umbrella, "
               "JSONExtractString(snapshot_json, 'cause') AS cause, "
               "JSONExtractUInt(snapshot_json, 'members') AS members, "
               "JSONExtractString(snapshot_json, 'by') AS reopened_by, "
               "JSONExtractUInt(snapshot_json, 'split_from') AS split_from, "
               "JSONExtract(snapshot_json, 'cases', 'Array(UInt64)') AS cases, "
               "JSONExtractUInt(snapshot_json, 'case') AS proposed_by, toUnixTimestamp64Milli(at) AS at_ms "
               "FROM soc_state.case_transitions WHERE case_system = {system:String} "
               "AND state IN ('superseded', 'reopened', 'reopen_proposed') AND has({tenants:Array(String)}, tenant_id) "
               "AND at > fromUnixTimestamp64Milli({since:Int64}) ORDER BY at LIMIT {limit:UInt32}")


def _tenant_array(names: list) -> str:
    named = sorted({t for t in names or [] if tenants.valid(t)})
    if not named:
        raise ValueError("no tenant named: the chat reads are scoped by the tenants they are asked for")
    return "[" + ",".join(f"'{t}'" for t in named) + "]"


def alert_states(names: list, since_ms: int) -> list:
    """The alert table of these tenants since `since_ms`: per tenant, state and whether it is held for
    a retry, how many alerts, and for those that opened a case the median and p90 seconds from arrival to case."""
    return _select(_CHAT_ALERT_STATES, tenants=_tenant_array(names), since=int(since_ms))


def alerts_waiting(names: list, limit: int = CHAT_LIMIT) -> list:
    """The alerts of these tenants held for an IRIS retry, oldest first, with their tries and last error."""
    return _select(_RETRIES_WAITING, tenants=_tenant_array(names), limit=int(limit))


def alerts_held() -> dict:
    """`{"held", "oldest_s"}` over every tenant: how many alerts wait for an IRIS retry, and the oldest's wait."""
    rows = _select(_RETRIES_HELD)
    return rows[0] if rows else {}


_GRADE_ALERTS = ("SELECT tenant_id, case_system, alert_key, case_id, iris_epoch, state, kind, rule_id, sim_run_id, "
                 "alert_json, toString(received_at) AS received_at, toString(version) AS at, triage_state, "
                 "triage_verdict, triage_confidence, triage_rationale, policy_rev, reason_code, code_version "
                 "FROM soc_state.case_alert FINAL WHERE tenant_id = {tenant:String} "
                 "AND case_alert.received_at >= fromUnixTimestamp64Milli({since:Int64}) "
                 "AND case_alert.received_at <= fromUnixTimestamp64Milli({until:Int64}) "
                 "ORDER BY case_alert.received_at LIMIT {limit:UInt32}")


def alerts_received(tenant: str, since_ms: int, until_ms: int, limit: int) -> list:
    """The alerts of `tenant` received between `since_ms` and `until_ms`, oldest first, at most `limit`."""
    if not tenants.valid(tenant):
        raise ValueError(f"not a tenant id: {tenant!r}")
    return _select(_GRADE_ALERTS, tenant=tenant, since=int(since_ms), until=int(until_ms), limit=int(limit))


def opened_since(names: list, since_ms: int, limit: int = CHAT_LIMIT) -> list:
    """Every `open` row of a case of these tenants written after `since_ms`, oldest first. A row written again
    (an umbrella's lookback) comes again: the reader keeps what it has said."""
    return _select(_CHAT_OPENED, tenants=_tenant_array(names), since=int(since_ms), limit=int(limit))


def gave_up_since(names: list, since_ms: int, limit: int = CHAT_LIMIT) -> list:
    """The `exhausted` transitions of these tenants' cases after `since_ms`, oldest first."""
    return _select(_CHAT_GAVE_UP, tenants=_tenant_array(names), since=int(since_ms), limit=int(limit))


def runs_of(names: list, keys: list) -> dict:
    """`{(tenant, case id, epoch): [row, …]}`: the `dispatched` and `interim` transitions, oldest first, of the cases
    named `{"case_id", "iris_epoch"}` that these tenants hold."""
    named = sorted({f"{int(k.get('case_id') or 0)}|{k.get('iris_epoch')}" for k in keys or [] if isinstance(k, dict)
                    and int(k.get("case_id") or 0) > 0 and _EPOCH_FIT.fullmatch(str(k.get("iris_epoch") or ""))})
    out: dict = {}
    if not named:
        return out
    for r in _select(_CHAT_RUNS, tenants=_tenant_array(names), keys="[" + ",".join(f"'{k}'" for k in named) + "]"):
        if str(r.get("tenant_id")) in names:
            out.setdefault((str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"])), []).append(r)
    return out


def formed_since(names: list, since_ms: int, limit: int = CHAT_LIMIT) -> list:
    """The cases of these tenants that became an incident's container after `since_ms`, oldest first."""
    return _select(_CHAT_FORMED, tenants=_tenant_array(names), since=int(since_ms), limit=int(limit))


def joined_since(names: list, since_ms: int, limit: int = CHAT_LIMIT) -> list:
    """The members umbrellas of these tenants took in (merged or absorbed, done moving; founding, live) after
    `since_ms`, oldest first. A row written again comes again: the reader keeps what it has said."""
    return _select(_CHAT_JOINED, tenants=_tenant_array(names), since=int(since_ms), limit=int(limit))


def folds_since(names: list, since_ms: int, limit: int = CHAT_LIMIT) -> list:
    """The merges, reopens and reopen proposals of these tenants' cases after `since_ms`, oldest first."""
    return _select(_CHAT_FOLDS, tenants=_tenant_array(names), since=int(since_ms), limit=int(limit))


def case_row(case_id: int, iris_epoch: str, names: list) -> dict | None:
    """The chat's view of one case of these tenants, or None — the same for a case another tenant holds."""
    rows = _select(_CHAT_CASE, tenants=_tenant_array(names), case_id=int(case_id), epoch=iris_epoch)
    return rows[0] if rows else None


def open_cases(names: list) -> list:
    """`[{"tenant_id", "case_id", "iris_epoch"}]` of these tenants' cases the store holds open."""
    return _select(_CHAT_OPEN, tenants=_tenant_array(names))


SLA_CLOCKS = ("ai", "analyst")
SLA_DEFAULT = "P1=1h,P2=4h,P3=24h"
SLA_ENDS = ("superseded", "closed", "deleted")
_SLA_PART = re.compile(r"\s*(P[1-4])\s*=\s*(\d{1,6})\s*([smh])\s*")
_SLA_UNIT = {"s": 1, "m": 60, "h": 3600}


def sla_limits(text: str) -> dict:
    """`{band: seconds}` from `P1=1h,P2=4h,P3=24h` (units s, m, h); ValueError for anything else."""
    out = {}
    for part in str(text).split(","):
        m = _SLA_PART.fullmatch(part)
        if not m or m.group(1) in out or not int(m.group(2)):
            raise ValueError(f"not `<band>=<n><s|m|h>`: {part.strip()!r}")
        out[m.group(1)] = int(m.group(2)) * _SLA_UNIT[m.group(3)]
    return out


def _sla_env(name: str) -> dict:
    try:
        return sla_limits(os.getenv(name, "").strip() or SLA_DEFAULT)
    except ValueError as e:
        log.warning("CASE_STATE %s %s — %s holds", name, e, SLA_DEFAULT)
        return sla_limits(SLA_DEFAULT)


SLA_S = {"ai": _sla_env("SLA_AI_LIMITS"), "analyst": _sla_env("SLA_ANALYST_LIMITS")}

_CHAT_CLOCKED = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, toUnixTimestamp64Milli(at) AS at_ms "
                 "FROM soc_state.case_transitions WHERE case_system = {system:String} "
                 "AND state IN ('concluded', 'superseded', 'closed', 'deleted') "
                 "AND has({tenants:Array(String)}, tenant_id) AND at > fromUnixTimestamp64Milli({since:Int64}) "
                 "ORDER BY at LIMIT {limit:UInt32}")
_CHAT_SLA_OPENED = ("SELECT tenant_id, case_id, iris_epoch, min(toUnixTimestamp64Milli(version)) AS open_ms, "
                    "argMax(JSONExtractString(alert_json, 'priority', 'band'), version) AS band, "
                    "any(kind) AS case_kind, nullIf(argMax(" + _CHAT_RULE_NAME + ", version), '') AS rule_name, "
                    "nullIf(argMax(" + _CHAT_PIVOT_KIND + ", version), '') AS campaign_kind "
                    "FROM soc_state.case_alert WHERE case_system = {system:String} AND state = 'open' "
                    "AND has({tenants:Array(String)}, tenant_id) "
                    "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
                    "GROUP BY tenant_id, case_id, iris_epoch")
_CHAT_SLA_TRANSITIONS = ("SELECT tenant_id, case_id, iris_epoch, transition_id, state, band, "
                         "toUnixTimestamp64Milli(at) AS at_ms FROM soc_state.case_transitions "
                         "WHERE case_system = {system:String} "
                         "AND state IN ('ranked', 'concluded', 'exhausted', 'superseded', 'closed', 'reopened', "
                         "'deleted') "
                         "AND has({tenants:Array(String)}, tenant_id) "
                         "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch)) "
                         "ORDER BY at, transition_id LIMIT 1 BY tenant_id, case_id, iris_epoch, transition_id")


_CHAT_VERDICTS = ("SELECT tenant_id, case_id, iris_epoch, run_id, ai_final_verdict AS verdict, "
                  "ai_final_conclusion AS conclusion, JSONExtractRaw(checks_json, 'outcome') AS outcome "
                  "FROM soc_state.case_verdicts WHERE case_system = {system:String} "
                  "AND has({tenants:Array(String)}, tenant_id) "
                  "AND has({keys:Array(String)}, concat(toString(case_id), '|', iris_epoch, '|', run_id)) "
                  "ORDER BY at DESC LIMIT 1 BY tenant_id, case_id, iris_epoch, run_id")
_RUN_FIT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def outcome_tp_progression(outcome: object) -> str:
    """Extract a `tp_progression` code that `attack_tactics.TP_PROGRESSIONS` names, or "" for any other."""
    obj = outcome
    if isinstance(outcome, str) and outcome.strip():
        try:
            obj = json.loads(outcome)
        except ValueError:
            obj = {}
    if not isinstance(obj, dict):
        return ""
    verdict = str(obj.get("verdict") or "").strip().upper()
    if verdict and verdict != "TP":
        return ""
    code = str(obj.get("tp_progression") or "").strip()
    return code if code in attack_tactics.TP_PROGRESSIONS else ""


def verdicts_of(names: list, keys: list) -> dict:
    """`{(tenant, case id, epoch, run): {"verdict", "conclusion", "outcome"}}` of the conclusions named
    `{"case_id", "iris_epoch", "run_id"}` that these tenants hold — `outcome` the JSON text of what the chat says of it
    (`iris_enrich.report_outcome`), "" for a conclusion stored before it was kept."""
    named = sorted({f"{int(k.get('case_id') or 0)}|{k.get('iris_epoch')}|{k.get('run_id')}" for k in keys or []
                    if isinstance(k, dict) and int(k.get("case_id") or 0) > 0
                    and _EPOCH_FIT.fullmatch(str(k.get("iris_epoch") or ""))
                    and _RUN_FIT.fullmatch(str(k.get("run_id") or ""))})
    if not named:
        return {}
    rows = _select(_CHAT_VERDICTS, tenants=_tenant_array(names), keys="[" + ",".join(f"'{k}'" for k in named) + "]")
    return {(str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"]), str(r["run_id"])): r for r in rows
            if str(r.get("tenant_id")) in names}


def clocked_since(names: list, since_ms: int, limit: int = CHAT_LIMIT) -> list:
    """The `concluded`, `superseded`, `closed` and `deleted` transitions of these tenants' cases after `since_ms`,
    oldest first: a Final Report to announce, a clock that stopped."""
    return _select(_CHAT_CLOCKED, tenants=_tenant_array(names), since=int(since_ms), limit=int(limit))


def _bands(open_ms: int, band: str, rows: list) -> list:
    """`[(from ms, band)]`: the band the case opened with (P3 with none, as in the queue), then each re-rank."""
    return [(int(open_ms), band if band in RANK else "P3")] + [
        (int(r.get("at_ms") or 0), r["band"]) for r in rows if r.get("state") == "ranked" and r.get("band") in RANK]


def band_at(bands: list, at_ms: int) -> str:
    """The band in force at `at_ms`."""
    return ([b for t, b in bands if t <= at_ms] or [bands[0][1]])[-1]


def _due(bands: list, limits: dict, start: int, until: int):
    """`(band, limit s, due ms)` of a clock that ran from `start` to `until`: of the bands held meanwhile, the one
    that falls due first — from the start, or from its re-rank when that came later. None when none has a limit."""
    best = None
    for i, (t, b) in enumerate(bands):
        if t > until or (i + 1 < len(bands) and bands[i + 1][0] <= start) or b not in limits:
            continue
        due = max(start + limits[b] * 1000, t)
        if best is None or due < best[2]:
            best = (b, limits[b], due)
    return best


_HANDED = {"concluded": "report", "exhausted": "exhausted"}


def clocks(open_ms: int, band: str, rows: list, now_ms: int, limits: dict | None = None) -> dict:
    """A case's two SLA clocks from its first `open` row's time, the band it opened with and its transitions, oldest
    first: `{"band" (now), "bands", "clocks": [{"clock", "start_ms", "started_by", "end_ms", "ended_by", "band",
    "limit_s", "due_ms", "breached"}]}` — `end_ms` None while it runs; `limit_s` None, never breached, when no
    band it held has a limit. The AI's clock ends, and the analyst's starts, at the first `concluded` or
    `exhausted` (`report` or `exhausted`); the analyst's is absent until one of them or a reopen starts it."""
    limits = SLA_S if limits is None else limits
    bands = _bands(open_ms, band, rows)
    ai = {"clock": "ai", "start_ms": int(open_ms), "started_by": "open", "end_ms": None, "ended_by": ""}
    an, live = None, True
    for r in rows:
        st, at = r.get("state"), int(r.get("at_ms") or 0)
        if st in _HANDED:
            if ai["end_ms"] is None:
                ai.update(end_ms=at, ended_by=_HANDED[st])
            if an is None and live:
                an = {"clock": "analyst", "start_ms": at, "started_by": _HANDED[st], "end_ms": None, "ended_by": ""}
        elif st in SLA_ENDS:
            live = False
            for c in (ai, an):
                if c is not None and c["end_ms"] is None:
                    c.update(end_ms=at, ended_by=st)
        elif st == "reopened":
            live = True
            an = {"clock": "analyst", "start_ms": at, "started_by": "reopen", "end_ms": None, "ended_by": ""}
    out = []
    for c in (ai, an):
        if c is None:
            continue
        until = int(now_ms) if c["end_ms"] is None else c["end_ms"]
        b, limit, due = _due(bands, limits.get(c["clock"]) or {}, c["start_ms"], until) \
            or (band_at(bands, until), None, None)
        out.append(dict(c, band=b, limit_s=limit, due_ms=due,
                        breached=due is not None and (until >= due if c["end_ms"] is None else until > due)))
    return {"band": band_at(bands, int(now_ms)), "bands": bands, "clocks": out}


def sla_cases(names: list, keys: list, now_ms: int) -> list:
    """The cases named `{"case_id", "iris_epoch"}` that these tenants hold, each `{"tenant_id", "case_id",
    "iris_epoch", "open_ms", "reported", "reports", "kind", "rule_name", "campaign_kind"}` with its `clocks` —
    `reported` the id of its first `concluded`, the one Final Report the bot announces, `reports` each `concluded` as
    `(ms, transition id)`, oldest first; the name the chat gives it as `_CHAT_COLUMNS`
    reads it (None when there is none); a case the store holds no open row of for them is left out."""
    named = sorted({f"{int(k.get('case_id') or 0)}|{k.get('iris_epoch')}" for k in keys or [] if isinstance(k, dict)
                    and int(k.get("case_id") or 0) > 0 and _EPOCH_FIT.fullmatch(str(k.get("iris_epoch") or ""))})
    if not named:
        return []
    t, arr = _tenant_array(names), "[" + ",".join(f"'{k}'" for k in named) + "]"
    trans: dict = {}
    for r in _select(_CHAT_SLA_TRANSITIONS, tenants=t, keys=arr):
        trans.setdefault((str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"])), []).append(r)
    out = []
    for r in _select(_CHAT_SLA_OPENED, tenants=t, keys=arr):
        key = (str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"]))
        if key[0] not in names:
            continue
        rows = trans.get(key) or []
        first = next((x for x in rows if x.get("state") == "concluded"), None)
        out.append({"tenant_id": key[0], "case_id": key[1], "iris_epoch": key[2], "open_ms": int(r["open_ms"]),
                    "reported": str(first.get("transition_id") or "") if first else "",
                    "reports": [(int(x.get("at_ms") or 0), str(x.get("transition_id") or "")) for x in rows
                                if x.get("state") == "concluded"],
                    "kind": r.get("case_kind"), "rule_name": r.get("rule_name"),
                    "campaign_kind": r.get("campaign_kind"),
                    **clocks(int(r["open_ms"]), str(r.get("band") or ""), rows, now_ms)})
    return out


def sla_events(cases: list, since_ms: int, now_ms: int) -> list:
    """What the clocks of `sla_cases` did after `since_ms` and by `now_ms`: `breached` when one passed its limit, at
    that time, and `cleared` when a breached one stopped, at the stop — each once per clock run (`transition_id`)."""
    out = []
    for c in cases:
        for k in c.get("clocks") or []:
            if not k["breached"]:
                continue
            base = {"event": "sla", "tenant_id": c["tenant_id"], "case_id": c["case_id"], "iris_epoch": c["iris_epoch"],
                    "clock": k["clock"], "started_by": k["started_by"], "band": k["band"], "limit_s": k["limit_s"]}
            for change, at in (("breached", k["due_ms"]), ("cleared", k["end_ms"])):
                if at is not None and since_ms < at <= now_ms:
                    out.append(dict(base, change=change, at_ms=at, elapsed_s=(at - k["start_ms"]) // 1000,
                                    transition_id=f"sla:{k['clock']}:{change}:{k['start_ms']}",
                                    **({"ended_by": k["ended_by"]} if change == "cleared" else {})))
    return out


_PORTAL_READER = ContextVar("portal_reader", default=False)
_PORTAL_DEADLINE: ContextVar[float | None] = ContextVar("portal_deadline", default=None)
_HTTP_TIMEOUT: ContextVar[httpx.Timeout | None] = ContextVar("case_state_http_timeout", default=None)
_PORTAL_VIEW_TARGETS = (
    ("FROM soc_state.case_alert FINAL ", "FROM soc_state.portal_lab_case_alert_final "),
    ("FROM soc_state.case_alert ", "FROM soc_state.portal_lab_case_alert "),
    ("FROM soc_state.case_members FINAL ", "FROM soc_state.portal_lab_case_members_final "),
    ("FROM soc_state.case_members ", "FROM soc_state.portal_lab_case_members "),
    ("FROM soc_state.case_verdicts ", "FROM soc_state.portal_lab_case_verdicts "),
    ("FROM soc_state.case_transitions ", "FROM soc_state.portal_lab_case_transitions "),
    ("FROM soc_state.case_links ", "FROM soc_state.portal_lab_case_links "),
)
_PORTAL_AUDIT_WRITE_TIMEOUT = httpx.Timeout(2.0, connect=1.0)


def _to_portal_view(sql: str) -> str:
    out = sql
    for raw, view in _PORTAL_VIEW_TARGETS:
        out = out.replace(raw, view)
    return out


_PORTAL_SQL = {
    sql + " FORMAT JSONEachRow": _to_portal_view(sql) + " FORMAT JSONEachRow"
    for sql in (
        _TENANT_OF, _ALERT, _MEMBER_SUMMARY, _LIVE_FIRST, _LIVE_LATEST, _MEMBERS_BY_KEY,
        _CONTAINER, _VERDICT, _VERDICTS, _PORTAL_PAGE, _PORTAL_MEMBERS, _PORTAL_RUN,
        _BY_KEY, _MEMBER, _UMBRELLA_OF, _TRANSITIONS, _LINKS, _CHAT_SLA_OPENED,
        _CHAT_SLA_TRANSITIONS,
    )
}


@contextmanager
def portal_reader(deadline: float | None = None):
    """Reuse case projections under a SELECT-only lab-scoped account for one Portal read."""
    token = _PORTAL_READER.set(True)
    limit_token = _PORTAL_DEADLINE.set(deadline)
    try:
        yield
    finally:
        _PORTAL_DEADLINE.reset(limit_token)
        _PORTAL_READER.reset(token)


def _select(sql: str, identity: str = "state", **params) -> list:
    text = _send(sql + " FORMAT JSONEachRow", identity=identity, params={"system": CASE_SYSTEM, **params})
    return [json.loads(line) for line in text.splitlines() if line.strip()]



_LOCK = threading.Lock()
_READY = {"at": None, "ready": None, "reason": ""}
READY_TABLES = (*decision_stamp.STAMPED_TABLES, "case_transitions")


def ready_probe(table: str) -> str:
    """The statement that asks whether `table` takes a decision row, writing none: by every decision column a row of
    it may carry (`decision_stamp.columns_of`, the list `TABLES` takes), the content bundle's hash among them where
    the table holds one."""
    cols = ("tenant_id", *decision_stamp.columns_of(table))
    return f"INSERT INTO {DB}.{table} ({', '.join(cols)}) SELECT {', '.join(repr('') for _ in cols)} WHERE 0"


def status() -> dict:
    """`{"ready", "reason"}`: whether state_writer reaches soc_state and may INSERT a stamped decision there. Asked
    of the server at most every five seconds; a change is logged once as `CASE_STATE ready=1|0`."""
    with _LOCK:
        if _READY["at"] is not None and time.monotonic() - _READY["at"] < READY_TTL_S:
            return {"ready": _READY["ready"], "reason": _READY["reason"]}
    try:
        for table in READY_TABLES:
            _send(ready_probe(table))
        ready, reason = True, "state_writer may insert stamped decisions into soc_state"
    except StateUnavailable as e:
        ready, reason = False, str(e)
    with _LOCK:
        changed = ready != _READY["ready"]
        _READY.update(at=time.monotonic(), ready=ready, reason=reason)
    if changed:
        (log.info if ready else log.warning)("CASE_STATE ready=%d reason=%s", int(ready), reason)
    return {"ready": ready, "reason": reason}


def ready() -> bool:
    return bool(status()["ready"])


def start() -> threading.Thread:
    """Ask from iris-mcp's start and every WATCH_S, so a change is in the log before any caller asks."""
    def _run():
        while True:
            try:
                status()
            except Exception:                                  # noqa: BLE001 — logged, asked again
                log.exception("CASE_STATE readiness check failed")
            time.sleep(WATCH_S)
    t = threading.Thread(target=_run, name="case-state-watch", daemon=True)
    t.start()
    return t



_CLIENT: list = []


class _Admission:
    """At most `slots` holders at once, admitted first come, first served."""

    def __init__(self, slots: int):
        self._cv = threading.Condition()
        self._slots, self._next, self._serving, self._held = max(1, slots), 0, 0, 0

    def __enter__(self):
        with self._cv:
            ticket, self._next = self._next, self._next + 1
            self._cv.wait_for(lambda: ticket == self._serving and self._held < self._slots)
            self._serving, self._held = self._serving + 1, self._held + 1
            self._cv.notify_all()

    def __exit__(self, *_exc):
        with self._cv:
            self._held -= 1
            self._cv.notify_all()


_ADMIT = {identity: _Admission(n) for identity, n in SLOTS.items()}
_PORTAL_ADMIT = threading.BoundedSemaphore(max(1, int(os.getenv("CH_PORTAL_READER_SLOTS", "4"))))
_CODE = re.compile(r"Code:\s*(\d+)")


def _escaped(value) -> str:
    """A query parameter is parsed in ClickHouse's escaped (TSV) format."""
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


def _http(query: dict, body: str | None, user: str, password: str) -> httpx.Response:
    """One POST to ClickHouse's HTTP interface. The password travels in a header, never in the URL."""
    with _LOCK:
        if not _CLIENT:
            _CLIENT.append(httpx.Client(base_url=f"http://{CH_HOST}:{CH_PORT}", timeout=TIMEOUT))
    timeout = _HTTP_TIMEOUT.get()
    kw = {"timeout": timeout} if timeout is not None else {}
    return _CLIENT[0].post("/", params=query, content=(body or "").encode("utf-8"),
                           headers={"X-ClickHouse-User": user, "X-ClickHouse-Key": password}, **kw)


def _portal_resolve(sql: str, body: str | None) -> str:
    mapped = _PORTAL_SQL.get(sql) if body is None else None
    if not mapped:
        raise StateUnavailable("refused", "Portal reads only")
    return mapped


def _portal_timeout() -> httpx.Timeout | None:
    deadline = _PORTAL_DEADLINE.get()
    if deadline is None:
        return None
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise StateUnavailable("timeout", "portal read budget exceeded")
    return httpx.Timeout(min(TIMEOUT.read, rem), connect=min(TIMEOUT.connect, rem))


def _portal_http(query: dict, body: str | None, user: str, password: str) -> httpx.Response:
    timeout = _portal_timeout()
    tok = _HTTP_TIMEOUT.set(timeout) if timeout is not None else None
    try:
        return _http(query, body, user, password)
    finally:
        if tok is not None:
            _HTTP_TIMEOUT.reset(tok)


@contextmanager
def _portal_slot():
    deadline = _PORTAL_DEADLINE.get()
    timeout = None if deadline is None else max(0, deadline - time.monotonic())
    if not _PORTAL_ADMIT.acquire(timeout=timeout):
        raise StateUnavailable("timeout", "portal read admission timed out")
    try:
        yield
    finally:
        _PORTAL_ADMIT.release()


def _send_once(admit: _Admission, query: dict, body: str | None, user: str, password: str, portal: bool):
    try:
        with _portal_slot() if portal else admit:
            return _portal_http(query, body, user, password) if portal else _http(query, body, user, password)
    except httpx.HTTPError as e:
        raise StateUnavailable("unreachable", repr(e)) from e


def _sleep_retry(attempt: int, portal: bool) -> None:
    delay = BACKOFF_S[attempt] * random.uniform(0.75, 1.0)
    if portal:
        deadline = _PORTAL_DEADLINE.get()
        if deadline is not None and time.monotonic() + delay >= deadline:
            raise StateUnavailable("timeout", "portal read budget exceeded")
    time.sleep(delay)


def _send(sql: str, *, identity: str = "state", params: dict | None = None, body: str | None = None) -> str:
    portal = _PORTAL_READER.get()
    if portal:
        sql = _portal_resolve(sql, body)
        user, env, key = "portal_reader", "CH_PORTAL_READER_PASSWORD", "portal-reader-password"
        admit = None
    else:
        user, env, key = IDENTITIES[identity]
        admit = _ADMIT[identity]
    password = secret_env.declared(env)
    if not password:
        raise StateUnavailable("unconfigured", f"{env} is unset or a template placeholder, so {user} "
                                               f"cannot sign in — declare clickhouse-service-credentials.{key}")
    query = {"query": sql, "date_time_input_format": "best_effort",
             "output_format_json_quote_64bit_integers": "0"}
    query.update({f"param_{k}": _escaped(v) for k, v in (params or {}).items()})
    for attempt in range(len(BACKOFF_S) + 1):
        r = _send_once(admit, query, body, user, password, portal)
        if r.status_code == 200:
            return r.text
        m = _CODE.search(r.text or "")
        code = r.headers.get("X-ClickHouse-Exception-Code") or (m.group(1) if m else "")
        if code in RETRY_CODES and attempt < len(BACKOFF_S):
            _sleep_retry(attempt, portal)
            continue
        raise StateUnavailable(f"code {code or r.status_code}", r.text)


def portal_access(*, entries=None, cursor=None, limit=50, include_unscoped=False):
    """Separate SELECT/INSERT-only account. No fallback to a case writer on a missing grant."""
    password = secret_env.declared("CH_PORTAL_AUDIT_PASSWORD")
    if not password:
        raise StateUnavailable("unconfigured", "portal audit")
    if entries is not None:
        query = {"query": "INSERT INTO soc_state.portal_access (kind, tenant_id, payload) FORMAT JSONEachRow"}
        body = "\n".join(json.dumps({"kind": row["kind"], "tenant_id": row.get("tenant_id", ""),
                                     "payload": json.dumps(row)}) for row in entries)
        timeout = _PORTAL_AUDIT_WRITE_TIMEOUT
    else:
        sql = ("SELECT toString(toUnixTimestamp64Micro(at)) AS tick, toString(id) AS uuid, "
               "formatDateTime(at,'%Y-%m-%dT%H:%i:%SZ','UTC') AS received, payload "
               "FROM soc_state.portal_access WHERE (tenant_id = {tenant:String} OR "
               "(tenant_id = '' AND (kind = 'gap' OR (kind = 'no_tenant' AND {all_roles:UInt8})))) "
               "AND (at,id) < (fromUnixTimestamp64Micro({tick:Int64}),toUUID({id:String})) "
               "ORDER BY at DESC,id DESC LIMIT {size:UInt32} FORMAT JSONEachRow")
        tick, uid = cursor or ("7258118400000000", "00000000-0000-0000-0000-000000000000")
        query = {"query": sql, "param_tick": tick, "param_id": uid, "param_size": limit + 1,
                 "param_tenant": "lab", "param_all_roles": int(include_unscoped)}
        body, timeout = None, TIMEOUT
    tok = _HTTP_TIMEOUT.set(timeout)
    try:
        response = _http(query, body, "portal_audit", password)
    except httpx.HTTPError as e:
        raise StateUnavailable("unreachable", repr(e)) from e
    finally:
        _HTTP_TIMEOUT.reset(tok)
    if response.status_code != 200:
        raise StateUnavailable("portal_access", "audit store unavailable")
    if entries is None:
        return [json.loads(line) for line in response.text.splitlines() if line.strip()]
