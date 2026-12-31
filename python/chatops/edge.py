"""The one edge between the platform and a chat.

Every message is built here, by `render`, from an allowlist of fields per kind of message (`SPEC`). A field
not on the list is left out; a value that fails its field's check is left out whole, never cut;
and the message says how many were left out, with the case's IRIS link. Every word of a message is a constant
of this module or a value that passed its check, so no hostname, account, address, log line, case title or
text a model wrote reaches a chat. A case is named by its detection's name, an umbrella by the kind of entity
it pivots on (`_title`). `Message` is the only thing `telegram.Bot.send` takes, and only `render`
and `join` make one.

Who hears and who is answered is decided here too: `Chats`, each allowed chat with its tenants and the
Telegram users whose commands it answers. Anyone else gets nothing.
"""
from __future__ import annotations

import json
import re
from typing import NamedTuple

from _common import attack_tactics, tenants

TELEGRAM_MAX = 4096
BANDS = ("P1", "P2", "P3", "P4")
KINDS = ("detection", "hunt", "campaign", "manual", "tuning")
LIFECYCLE = ("open", "superseded", "closed", "reopened", "deleted")
AGENTS = ("kira", "tora", "vera")
GAVE_UP_REASONS = {"attempt_cap": "it used every automatic attempt",
                   "no_new_information": "its last run ended without a conclusion and nothing is new since, so "
                                         "another run would repeat it"}
RUN_CAUSES = {"reasoning-lane-deferred": ("VERA's deep dive", "its reasoning model did not answer in time"),
              "refutation-not-run": ("VERA's deep dive", "it did not run the test that could refute its hypothesis"),
              "iteration-limit": ("VERA's deep dive", "it used every step without concluding"),
              "no-own-retrieval": ("VERA's deep dive", "it concluded without a query of its own, so its conclusion "
                                                       "does not count"),
              "repeated-tool-call": ("VERA's deep dive", "it kept asking for a query it had already run, so the "
                                                         "platform stopped it"),
              "empty-report": ("VERA's deep dive", "it returned an empty report"),
              "no-conclusion": ("VERA's deep dive", "it reached no conclusion"),
              "no-report": ("VERA's deep dive", "no report came back to Kira"),
              "silent-checks": ("Kira's playbook checks", "some were left without a status"),
              "tasks-open": ("Kira's run", "agent tasks were left open"),
              "no-interim": ("Kira's run", "it ended before writing its analysis: it failed or was stopped (the "
                                           "Kira — Orchestration Error note says which)")}
VERDICT_WORDS = {"TP": ("ATTACK", "ATTACK — true positive"),
                 "FP": ("false positive", "FALSE POSITIVE — benign activity"),
                 "REVIEW": ("inconclusive", "INCONCLUSIVE — the evidence neither confirms nor refutes an attack")}
TP_PROGRESSIONS = attack_tactics.TP_PROGRESSIONS
ENDED = ("reported", "no-conclusion", "not-investigated")
VERDICT_NEXT = {"FP": "An analyst confirms it from the Final Report and closes the case in IRIS",
                "REVIEW": "An analyst decides from the Final Report in IRIS: the evidence leaves it open"}
ACT_NOW = {
    "TA0043": "block the scanning source at the perimeter and watch its targets for a first access",
    "TA0042": "block the infrastructure it prepared (addresses, domains) at the perimeter",
    "TA0001": "close the way in: block the source, reset the account it used and check the exposed service",
    "TA0002": "isolate the host and stop what it ran; keep the evidence before any reboot",
    "TA0003": "isolate the host and remove what it installed to come back (service, task, run key, account)",
    "TA0004": "isolate the host and reset the account it elevated to",
    "TA0005": "isolate the host: its own logs and security controls may no longer be trusted",
    "TA0006": "contain the host and reset every account whose credentials it held; revoke their sessions",
    "TA0007": "contain the host before it moves on: discovery comes before lateral movement",
    "TA0008": "isolate the source and every host it reached; disable the account it moved with",
    "TA0009": "isolate the host and block its outbound traffic before the data leaves",
    "TA0011": "block the command-and-control destination at the egress and isolate the host",
    "TA0010": "isolate now, block the destination at the egress and escalate: data may have left",
    "TA0040": "isolate now and escalate to incident response: damage is under way; protect the backups",
}
ACT_UNSTAGED = "contain the affected host and account, then establish from the Final Report how far it got"
ONGOING_S = 3600
CHECK_FAMILIES = {"ai_agent": "AI-agent", "backward_hunt": "backward-hunt", "causal_edge": "causal-edge",
                  "cloud": "cloud", "container": "container", "credential_access": "credential-access",
                  "discovery_scan": "discovery-and-scan", "email": "email", "endpoint": "endpoint",
                  "host_role": "host-role", "identity": "identity", "lateral_movement": "lateral-movement",
                  "named_value": "named-value", "network": "network", "persistence": "persistence",
                  "public_service": "public-service", "remote_access": "remote-access", "tool": "tool",
                  "web_attack": "web-attack"}
CHECK_GAPS = {"blind": "with no data source", "no-record": "with no record of the entity in their source",
              "failed": "whose query failed", "void": "the store did not run as written",
              "refused": "the store refused", "not-run": "not run within the case's budget",
              "not-rendered": "no query could be written for", "attempts-spent": "that used every attempt"}
SOURCES_NEEDED = {"on_host": "an endpoint control on the host (Sysmon, Wazuh, an EDR, auditd)",
                  "network": "connection records naming the host (firewall, IDS)",
                  "domain_controller": "the domain controllers' Security log", "idp": "the identity provider's log",
                  "vpn": "the VPN's sign-ins", "m365": "the Microsoft 365 audit log",
                  "targets": "the logon records of the machines it reached",
                  "web": "the service's access log or its WAF/CDN", "app_log": "the web application's own log",
                  "agent_ledger": "the platform agents' ledger", "cloud_audit": "the cloud or cluster audit log",
                  "saas_audit": "the SaaS suite's audit log", "mail_flow": "the mail platform's message trace",
                  "file_reads": "file-read auditing on the host", "image_loads": "image-load events (Sysmon 7)",
                  "runtime": "a container runtime sensor (Falco)", "pod_log": "the pods' own logs"}
HANDED_BACK = {"no-query": "no query came with the task", "engine-refused": "the store refused the query",
               "unknown-field": "the query named a field the store does not have",
               "ill-typed": "the query compared a field with a value of the wrong type",
               "entity-not-in-case": "the query named an entity the case does not hold",
               "unreadable": "the query could not be read to check what it names",
               "no-window": "the alert gives no time window to search", "unavailable": "the store did not answer",
               "backpressure": "the store was too busy to answer"}
OPEN_KINDS = (("open_investigate", "investigation phase"), ("open_vera", "VERA deep dive"), ("open_tora", "TORA task"))
ENVELOPE = ("iris_epoch", "transition_id", "at_ms")
VERDICTS = ("COMPLETE", "HANDOFF", "STRANDED", "STALLED", "PARTIAL", "RUNNING", "UNEXPLAINED", "NOT-STARTED",
            "FOLDED")
CLOCKS = {"ai": "SLA-AI", "analyst": "SLA-Analyst"}
_STARTED = {"open": "the case opened", "report": "the Final Report", "exhausted": "Kira gave up",
            "reopen": "the case was reopened"}
_ENDED = {"report": "Final Report written", "exhausted": "Kira gave up, handed to an analyst", "closed": "Closed",
          "superseded": "Merged into its incident's container", "deleted": "Deleted in IRIS"}
CAMPAIGN_KINDS = {"hostname": "a shared host", "user_name": "a shared account name", "user_key": "a shared account",
                  "src_ip": "a shared source address", "dst_ip": "a shared destination address"}
CAUSES = {"same_actor": "the same actor", "shared_entity": "a shared entity", "same_host": "the same machine",
          "causal_edge": "a causal edge code verified", "entity_graph": "linked through the entity graph",
          "analyst_tag": "an analyst's tag", "swarm": "one swarm of refused attempts",
          "outbreak": "one outbreak: a machine another exploited"}
SPLIT_CAUSES = {"no_edge_actor": "no causal edge to the rest of the incident, and a different actor",
                "no_edge_gap": "no causal edge to the rest of the incident, and far apart in time",
                "no_edge_actor_gap": "no causal edge to the rest of the incident, a different actor, and far apart "
                                     "in time"}
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
LABEL_MAX = 120
_IDENTITY = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}|@|://|[\\/=]"
                       r"|[a-z0-9-]+(?:\.[a-z0-9-]+){2,}|campaign\s*:", re.I)
_IRIS_BASE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d{1,5})?")
CONDITIONS = {
    "iris_mcp_unreachable": "iris-mcp does not answer the bot",
    "store_not_ready": "the case state store is not ready",
    "bridge_unreachable": "the correlation bridge does not answer",
    "sweep_stale": "the bridge's queue sweep has stopped",
    "kira_lanes_open": "Kira cannot plan: both of its LLM lanes refuse calls",
    "kira_unreachable": "the bridge cannot read Kira's state",
    "dispatch_held": "Kira's dispatch is held: an agent's IRIS account is not ready",
    "alerts_held": "alerts have waited more than an hour for their case: IRIS did not open it, or the bridge failed on them",
    "alerts_refused": "the bridge receives messages it cannot work (no tenant, no rule or not readable): each is kept whole in "
                      "the alert table and opens no case",
    "flink_down": "Flink does not run every job the platform submits: the lake sink, CEP, ThreatScore or UEBA stopped",
    "ingest_lag": "a consumer group of soc-events or of the alerts falls behind and does not catch up",
    "recent_stale": "events keep arriving but the recent-events table takes none: agents and the evidence lookback miss them",
    "lag_unread": "the bridge cannot read the consumer groups' offsets from Kafka: ingest lag is not watched",
    "recent_unread": "the bridge cannot read the recent-events table: whether it takes events is not watched",
    "data_path_unread": "the bridge's data-path read has stopped: Flink, ingest lag and the recent-events table are not watched",
    "hunts_stopped": "the hunts do not run: hunt-engine does not answer, or no hunt has read a tenant for two hours",
    "log_source_silent": "a log source or an always-on machine stopped sending: every rule that reads it is blind",
    "host_storage_failing": "a machine reports a full disk or failing storage",
    "faults_unread": "the bridge cannot read the operational faults: a log source that stops is not watched",
}
HELP = ("Read-only commands:\n"
        "/status — the platform and the agents, and your tenants' open cases\n"
        "/queue — your tenants' open cases by priority band\n"
        "/cases — your tenants' open cases, one a line: band, detection, where the agents are with it\n"
        "/case <id> — one case: band, detection, ATT&CK, Kira's state, its IRIS link\n"
        "/alerts — your tenants' alerts of the last 24 h: how many arrived, what became of them, how many wait for IRIS\n"
        "/progress — your tenants' open cases: not started by an agent, in progress, Final Report waiting for "
        "an analyst, handed to an analyst after Kira gave up, past SLA\n"
        "/help — this list\n"
        "Details stay in IRIS; nothing here changes a case.")
BOT_COMMANDS = (
    ("status", "Platform health, agents and open cases"),
    ("queue", "Open cases by priority band (P1-P3)"),
    ("cases", "List open cases sorted by priority"),
    ("progress", "Agent progress, Final Reports and SLA clocks"),
    ("case", "Inspect one case by IRIS id (/case <id>)"),
    ("alerts", "24 h alert funnel and IRIS open latency"),
    ("help", "Show all read-only ChatOps commands"),
)
_BAND_ICON = {"P1": "🔴", "P2": "🟠", "P3": "🟡", "P4": "⚪"}
_VERDICT_ICON = {"TP": "🚨", "FP": "✅", "REVIEW": "🟡"}


def _count(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _case_id(v) -> bool:
    return _count(v) and v > 0


def _flag(v) -> bool:
    return isinstance(v, bool)


def _one_of(*allowed):
    return lambda v: isinstance(v, str) and v in allowed


def _label(v) -> bool:
    return isinstance(v, str) and 0 < len(v) <= LABEL_MAX and v.isprintable() and not _IDENTITY.search(v)


def _techniques(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(t, str) and TECHNIQUE.fullmatch(t) for t in v)


def _case_list(v) -> bool:
    return isinstance(v, list) and bool(v) and all(_case_id(c) for c in v)


def _tenant_list(v) -> bool:
    return isinstance(v, list) and bool(v) and all(tenants.valid(t) for t in v)


def _tactics(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(t, str) and t in attack_tactics.TACTICS for t in v)


def _stage_or_none(v) -> bool:
    return v == "" or (isinstance(v, str) and v in attack_tactics.TACTICS)


class Items(NamedTuple):
    """A field that is a list of small records of codes: a record is shown only when it holds exactly the keys of
    `spec` and each passes its check; any other is left out whole, and counted."""
    spec: dict

    def keep(self, v) -> tuple:
        """`(records shown, records left out)`."""
        if not isinstance(v, list):
            return [], 1
        out = [r for r in v if isinstance(r, dict) and set(r) == set(self.spec)
               and all(self.spec[k](x) for k, x in r.items())]
        return out, len(v) - len(out)


class Rows(NamedTuple):
    """A field that is a list of rows, one per case: a row is shown only with a case id that passes, and with only
    the keys of `spec` whose values pass theirs."""
    spec: dict

    def keep(self, v) -> tuple:
        """`(rows shown, values left out)`."""
        if not isinstance(v, list):
            return [], 1
        out, left = [], 0
        for r in v:
            if not isinstance(r, dict) or not _case_id(r.get("case_id")):
                left += 1
                continue
            row = {k: x for k, x in r.items() if k in self.spec and self.spec[k](x)}
            left += len(r) - len(row)
            if "rule_name" in r and "rule_name" not in row:
                row["name_withheld"] = True
            out.append(row)
        return out, left


_CASE = {"tenant_id": tenants.valid, "case_id": _case_id}
_NAME = {"kind": _one_of(*KINDS), "rule_name": _label, "campaign_kind": _one_of(*CAMPAIGN_KINDS)}
_ROW = {"case_id": _case_id, "band": _one_of(*BANDS), **_NAME}
_PROGRESS = {"tenant_id": tenants.valid, "open": _count, "not_started": Rows(_ROW),
             "in_progress": Rows({**_ROW, "verdict": _one_of(*VERDICTS), "done": _count, "open": _count}),
             "complete": Rows(_ROW), "handoff": Rows({**_ROW, "open": _count}),
             "past_sla": Rows({**_ROW, "clock": _one_of(*CLOCKS), "over_s": _count, "limit_s": _count}),
             "unreadable": Rows(_ROW), "not_read": Rows(_ROW), "read_cap": _count, "running_unknown": _flag}
_QUEUE = {"tenant_id": tenants.valid, "open": _count, "P1": _count, "P2": _count, "P3": _count,
          "P1_oldest_s": _count, "P2_oldest_s": _count, "P3_oldest_s": _count, "aged_in": _count,
          "campaigns": _count, "gave_up": _count, "requests_waiting": _count}
_DATA_PATH = {"jm": _one_of("ok", "unreachable"), "flink_running": _count, "flink_expected": _count,
              "lag_max": _count, "recent_age_s": _count, "hunts_age_s": _count,
              "log_source_silent": _count, "host_storage_failing": _count}
_OUTCOME = {"ai_verdict": _one_of(*VERDICT_WORDS), "ended": _one_of(*ENDED), "stop": _one_of(*RUN_CAUSES),
            "tactics": _tactics, "next_tactics": _tactics, "tp_progression": _one_of(*TP_PROGRESSIONS),
            "evidence_age_s": _count}
_GAVE_UP = {"agent": _one_of(*AGENTS), "attempts": _count, "reason": _one_of(*GAVE_UP_REASONS),
            "cause": _one_of(*RUN_CAUSES), "open": _count, "open_investigate": _count, "open_tora": _count,
            "open_vera": _count, "silent": _count, "draft_verdict": _one_of("TP", "FP"),
            "gaps": Items({"stage": _stage_or_none, "family": _one_of(*CHECK_FAMILIES), "status": _one_of(*CHECK_GAPS),
                           "n": _case_id}),
            "needs": Items({"source": _one_of(*SOURCES_NEEDED), "n": _case_id}),
            "handed_back": Items({"code": _one_of(*HANDED_BACK), "n": _case_id}),
            "tactics": _tactics, "evidence_age_s": _count}
SPEC = {
    "case_opened": {**_CASE, "band": _one_of(*BANDS), "rule_name": _label, "rule_id": _label,
                    "mitre_techniques": _techniques},
    "campaign_opened": {**_CASE, **_NAME, "band": _one_of(*BANDS), "members": _count, "member_cases": _case_list,
                        "member_alerts": _count, "mitre_techniques": _techniques},
    "campaign_grew": {**_CASE, **_NAME, "member_cases": _case_list, "member_alerts": _count},
    "agent_gave_up": {**_CASE, **_NAME, **_GAVE_UP},
    "case": {**_CASE, **_NAME, "band": _one_of(*BANDS), "aged": _flag, "waited_s": _count,
             "lifecycle": _one_of(*LIFECYCLE), "rule_id": _label, "mitre_techniques": _techniques, "members": _count,
             "member_cases": _case_list, "member_alerts": _count, "attempts": _count, "gave_up": _flag,
             "concluded": _flag, "requests_waiting": _count},
    "no_case": {"case_id": _case_id},
    "queue": _QUEUE,
    "alerts": {"tenant_id": tenants.valid, "received": _count, "open": _count, "folded": _count,
               "duplicate": _count, "triaged_fp": _count, "filed": _count, "dropped": _count,
               "unmapped": _count, "unreadable": _count, "unsettled": _count, "retrying": _count,
               "retry_oldest_s": _count, "to_case_p50_s": _count, "to_case_p90_s": _count},
    "status": {k: _QUEUE[k] for k in ("tenant_id", "open", "gave_up", "requests_waiting")},
    "platform": {"store": _one_of("ready", "not ready", "unknown"), "iris_mcp": _one_of("ok", "unreachable"),
                 "bridge": _one_of("ok", "unreachable"), "sweep_age_s": _count, "kira_running": _count,
                 "kira_lanes": _one_of("ok", "open", "unknown"), "dispatch": _one_of("ok", "held", "unknown"),
                 "waiting": _count, "waiting_P1": _count, "waiting_P2": _count, "waiting_P3": _count,
                 **_DATA_PATH},
    "alarm": {"condition": _one_of(*CONDITIONS), "change": _one_of("raised", "cleared"), "for_s": _count,
              **_DATA_PATH},
    "started": {"tenant_ids": _tenant_list, "platform": _flag},
    "unavailable": {"source": _one_of("store", "iris_mcp", "iris")},
    "help": {},
    "progress": _PROGRESS,
    "cases": _PROGRESS,
    "report_ready": {**_CASE, **_NAME, "band": _one_of(*BANDS), "took_s": _count, **_OUTCOME},
    "case_merged": {**_CASE, **_NAME, "merged": Rows({"case_id": _case_id, **_NAME, "cause": _one_of(*CAUSES),
                                                      "members": _count})},
    "incident_split": {**_CASE, **_NAME, "container": _case_id, "cases": _case_list, "cause": _one_of(*SPLIT_CAUSES)},
    "case_reopened": {**_CASE, **_NAME, "by": _one_of("analyst"), "left": _case_id},
    "reopen_proposed": {**_CASE, **_NAME, "proposed_by": _case_id},
    "sla": {**_CASE, **_NAME, "band": _one_of(*BANDS), "clock": _one_of(*CLOCKS),
            "change": _one_of("breached", "cleared"), "started_by": _one_of(*_STARTED), "ended_by": _one_of(*_ENDED),
            "limit_s": _count, "elapsed_s": _count, **_OUTCOME},
    "wait": {"wait_s": _count},
}


def _u16(s: str) -> int:
    """Length of `s` in UTF-16 code units, as Telegram MessageEntity offsets count them."""
    return len(s.encode("utf-16-le")) // 2


class _Frag(NamedTuple):
    text: str
    entities: tuple = ()


def _has_text(x) -> bool:
    return bool(x.text if isinstance(x, _Frag) else x)


def _ent(kind: str, text, **extra) -> _Frag:
    s = "" if text is None else str(text)
    return _Frag(s, ({"type": kind, "offset": 0, "length": _u16(s), **extra},)) if s else _Frag("")


def _b(text) -> _Frag:
    return _ent("bold", text)


def _i(text) -> _Frag:
    return _ent("italic", text)


def _c(text) -> _Frag:
    return _ent("code", text)


def _link(label, url: str) -> _Frag:
    return _ent("text_link", label, url=url)


def _cat(*items) -> _Frag:
    parts, ents, pos = [], [], 0
    for item in items:
        t, es = (item.text, item.entities) if isinstance(item, _Frag) else ("" if item is None else str(item), ())
        if not t:
            continue
        parts.append(t)
        for e in es:
            ents.append({**e, "offset": e["offset"] + pos})
        pos += _u16(t)
    ents.sort(key=lambda e: (e["offset"], -e["length"]))
    return _Frag("".join(parts), tuple(ents))


def _j(sep: str, items) -> _Frag:
    kept = [x for x in items if _has_text(x)]
    if not kept:
        return _Frag("")
    seq = [kept[0]]
    for x in kept[1:]:
        seq.extend((sep, x))
    return _cat(*seq)


def _block(lines: list, quote: bool = False, expandable: bool = False) -> _Frag:
    kept = [x for x in lines if _has_text(x)]
    if not kept:
        return _Frag("")
    joined = _j("\n", kept)
    if not quote:
        return joined
    kind = "expandable_blockquote" if expandable else "blockquote"
    ents = [{"type": kind, "offset": 0, "length": _u16(joined.text)}, *joined.entities]
    ents.sort(key=lambda e: (e["offset"], -e["length"]))
    return _Frag(joined.text, tuple(ents))


def _slice_entities(entities: tuple, start: int, end: int) -> list:
    out = []
    for e in entities:
        s = max(start, e["offset"])
        t = min(end, e["offset"] + e["length"])
        if t > s:
            out.append({**e, "offset": s - start, "length": t - s})
    out.sort(key=lambda e: (e["offset"], -e["length"]))
    return out


class Message(str):
    """Text + UTF-16 `MessageEntity` tuples that `render` built. Split for Telegram at line ends, never inside a line."""

    def __new__(cls, text: str, entities: tuple = ()):
        obj = super().__new__(cls, text)
        obj.entities = tuple(entities)
        return obj

    def rich_parts(self) -> list:
        """`[(part_text, entities_for_part), ...]`, each chunk <= TELEGRAM_MAX UTF-16 code units."""
        spans, cur, p_start, pos = [], None, 0, 0
        for line in self.split("\n"):
            lu = _u16(line)
            if cur is not None and _u16(cur) + 1 + lu > TELEGRAM_MAX:
                trimmed = cur.rstrip("\n")
                if trimmed:
                    spans.append((trimmed, p_start, p_start + _u16(trimmed)))
                cur = line if line else None
                p_start = pos
            elif cur is not None:
                cur = f"{cur}\n{line}"
            elif line:
                cur, p_start = line, pos
            pos += lu + 1
        trimmed = cur.rstrip("\n") if cur else ""
        if trimmed:
            spans.append((trimmed, p_start, p_start + _u16(trimmed)))
        return [(text, _slice_entities(self.entities, a, b)) for text, a, b in spans]

    def parts(self) -> list:
        return [text for text, _ents in self.rich_parts()]


def iris_base(url: str) -> str:
    """The analysts' IRIS address as configured, or "" when it is not a bare http(s) origin."""
    u = str(url or "").strip().rstrip("/")
    return u if _IRIS_BASE.fullmatch(u) else ""


def _min(seconds: int) -> int:
    return seconds // 60


def _dur(seconds: int) -> str:
    h, m = divmod(seconds // 60, 60)
    return f"{h} h" + (f" {m} min" if m else "") if h else f"{m} min"


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _footer(shown: dict, omitted: int, iris: str) -> _Frag:
    cid = shown.get("case_id")
    link = f"{iris}/case?cid={cid}" if iris and cid else ""
    left = _i(_plural(omitted, "field") + " not shown") if omitted else _Frag("")
    if link:
        return _cat(left, " — ", _i("open in IRIS:"), " ", _link(link, link)) if left.text \
            else _cat(_i("IRIS:"), " ", _link(link, link))
    if cid:
        return _cat(left, " — ", _i(f"open case #{cid} in IRIS")) if left.text else _i(f"Open case #{cid} in IRIS")
    return left


def _attack(shown: dict) -> list:
    """One line a technique: its id, its name and where it sits on the kill chain — every tactic it serves, each
    with its stage of the matrix's 14 (`_common.attack_tactics`). An id the table has no row for is shown bare."""
    out = []
    for t in shown.get("mitre_techniques") or []:
        name = attack_tactics.name_of(t)
        stages = ", ".join(f"{attack_tactics.TACTICS[c]} (stage {attack_tactics.stage_of(c)}/"
                           f"{len(attack_tactics.TACTICS)})" for c in attack_tactics.tactics_of(t))
        out.append(_cat("• ", _c(t), f" {name}" if name else "", f" — {stages}" if stages else ""))
    return [_b("ATT&CK · kill chain:"), _block(out, quote=True, expandable=len(out) > 6)] if out else []


def _member_lines(shown: dict) -> list:
    """The IRIS cases an umbrella folded in, ten to a line, so a long list moves to the next message whole."""
    ids = [f"#{c}" for c in shown.get("member_cases") or []]
    lines = [_cat(_b(f"Merged IRIS cases ({len(ids)}):") if i == 0 else "", " " if i == 0 else "",
                  _j(", ", [_c(cid) for cid in ids[i:i + 10]])) for i in range(0, len(ids), 10)]
    out = [_block(lines, quote=True, expandable=len(lines) > 3)] if lines else []
    n = shown.get("member_alerts")
    if n:
        out.append(_i(f"{_plural(n, 'detection')} taken in without an IRIS case of {'its' if n == 1 else 'their'} own"))
    return out


def _title(s: dict, campaign: bool = False) -> str:
    """What a chat calls a case: its detection's name; an incident `Incident` and its container's detection, an
    umbrella opened before containers `Campaign` on the kind of entity it pivots on (never the entity, never the
    IRIS title); a name the edge refused is said to be not shown, never cut."""
    own = s["rule_name"] if "rule_name" in s else "detection name not shown" if s.get("name_withheld") else ""
    if campaign or s.get("kind") == "campaign" or "campaign_kind" in s:
        on = CAMPAIGN_KINDS.get(s.get("campaign_kind"))
        return f"Campaign on {on}" if on else "Incident" + (f": {own}" if own else "")
    return own


def _title_frag(s: dict, campaign: bool = False, bold_own: bool = False) -> _Frag:
    own = s["rule_name"] if "rule_name" in s else "detection name not shown" if s.get("name_withheld") else ""
    own_f = _b(own) if (bold_own and "rule_name" in s) else (_i(own) if s.get("name_withheld") else _Frag(own))
    if campaign or s.get("kind") == "campaign" or "campaign_kind" in s:
        on = CAMPAIGN_KINDS.get(s.get("campaign_kind"))
        return _b(f"Campaign on {on}") if on else (_cat(_b("Incident:"), " ", own_f) if own else _b("Incident"))
    return own_f


def _named(s: dict, campaign: bool = False) -> _Frag:
    """The line of a push that names its case: `#id · tenant · name`."""
    cid = _c(f"#{s['case_id']}") if "case_id" in s else _Frag("A case")
    tenant = _c(s["tenant_id"]) if s.get("tenant_id") else _Frag("")
    return _j(" · ", [cid, tenant, _title_frag(s, campaign, bold_own=True)])


def _ref(r: dict) -> _Frag:
    return _cat(_c(f"#{r['case_id']}"), _cat(" ", _c(r["band"])) if "band" in r else "")


def _tasks(r: dict) -> str:
    n = [f"{r[k]} {k}" for k in ("done", "open") if k in r]
    return "agent tasks " + ", ".join(n) if n else ""


def _late(r: dict) -> str:
    return " ".join((CLOCKS.get(r.get("clock"), "SLA"), f"{_dur(r['over_s'])} over" if "over_s" in r else "past",
                     f"its {_dur(r['limit_s'])} limit" if "limit_s" in r else "its limit"))


def _gave_up(r: dict) -> str:
    return f"{_plural(r['open'], 'agent task')} open" if "open" in r else ""


def _listed(label: str, rows: list, state=lambda r: "") -> list:
    """`rows` under `label`, one case a line — `#id band · name · state` — so a long list moves to the next
    message whole."""
    if not rows:
        return []
    items = [_j(" · ", [_ref(r), _title_frag(r), state(r)]) for r in rows]
    return [_b(f"{label} ({len(rows)}):"), _block(items, quote=True, expandable=len(items) > 6)]


def _progress(s: dict) -> list:
    out = [_cat("📊 ", _b("Progress · "), _c(s.get("tenant_id", "a tenant")), _b(f": {s.get('open', '?')} open"))]
    out += _listed("Not started by an agent", s.get("not_started") or [])
    out += _listed("In progress", s.get("in_progress") or [],
                   lambda r: _j(" · ", [_c(r["verdict"]) if r.get("verdict") else "", _tasks(r)]))
    out += _listed("Final Report ready, waiting for an analyst", s.get("complete") or [])
    out += _listed("Kira gave up, waiting for an analyst", s.get("handoff") or [], _gave_up)
    out += _listed("Past SLA", s.get("past_sla") or [], _late)
    unread = s.get("not_read") or []
    if unread:
        cap = f" ({s['read_cap']} read per ask, the strictest band and the oldest first)" if "read_cap" in s else ""
        out.append(_i(f"{_plural(len(unread), 'more open case')} not read from IRIS{cap} — /cases lists them, "
                      f"IRIS has their state"))
    out += _listed("IRIS did not serve", s.get("unreadable") or [])
    if s.get("running_unknown"):
        out.append(_i("The bridge did not answer: a case Kira works now may read PARTIAL"))
    return out


def _in_progress(r: dict) -> _Frag:
    how = _j(", ", [_c(r["verdict"]) if r.get("verdict") else "", _tasks(r)])
    return _cat("in progress (", how, ")") if how.text else _Frag("in progress")


_STATES = (("not_started", lambda r: "not started"), ("in_progress", _in_progress),
           ("complete", lambda r: "Final Report ready"),
           ("handoff", lambda r: "Kira gave up" + (f" ({_gave_up(r)})" if "open" in r else "")),
           ("unreadable", lambda r: "IRIS did not serve it"), ("not_read", lambda r: "state not read"))


def _cases(s: dict) -> list:
    """/cases: a tenant's open cases, one a line — `#id · band · name · state`, and any SLA it is past — the
    strictest band first."""
    late: dict = {}
    for r in s.get("past_sla") or []:
        late.setdefault(r["case_id"], []).append(r)
    rows = [(r, state(r)) for key, state in _STATES for r in s.get(key) or []]
    listed = {r["case_id"] for r, _ in rows}
    for r in s.get("past_sla") or []:
        if r["case_id"] not in listed:
            listed.add(r["case_id"])
            rows.append((r, ""))
    out = [_cat("🗂️ ", _b("Cases · "), _c(s.get("tenant_id", "a tenant")), _b(f": {s.get('open', '?')} open"))]
    items = [_j(" · ", [_c(f"#{r['case_id']}"), _c(r["band"]) if "band" in r else "", _title_frag(r), state,
                        *[_late(k) for k in late.get(r["case_id"], [])]])
             for r, state in sorted(rows, key=lambda x: (BANDS.index(x[0]["band"]) if x[0].get("band") in BANDS
                                                         else len(BANDS), x[0]["case_id"]))]
    if items:
        out.append(_block(items, quote=True, expandable=len(items) > 8))
    unread = s.get("not_read") or []
    if unread:
        cap = f" ({s['read_cap']} read per ask, the strictest band and the oldest first)" if "read_cap" in s else ""
        out.append(_i(f"{_plural(len(unread), 'case')} not read from IRIS this time{cap} — IRIS has their state"))
    if s.get("running_unknown"):
        out.append(_i("The bridge did not answer: a case Kira works now may read PARTIAL"))
    return out


def _sla(s: dict) -> list:
    changed = s.get("change", "changed")
    icon = "✅" if changed == "cleared" else "⏱️"
    head = _cat(icon, " ", _b(CLOCKS.get(s.get("clock"), "SLA") + f" {changed}"),
                _cat(" ", _c(s["band"])) if "band" in s else "")
    since = _STARTED.get(s.get("started_by"), "it started")
    took = f" {_dur(s['elapsed_s'])} after {since}" if "elapsed_s" in s else ""
    limit = f" (limit {_dur(s['limit_s'])})" if "limit_s" in s else ""
    if s.get("change") == "cleared":
        what = _ENDED.get(s.get("ended_by"), "Stopped")
    else:
        what = "No Final Report" if s.get("clock") == "ai" else "No analyst has closed it"
    said = _outcome(s, "Final Report") if s.get("change") == "breached" else _outcome(s, "Final Report")[:1]
    return [head, _named(s), _Frag(what + took + limit), *said]


def _stage(code: str) -> str:
    return f"{attack_tactics.TACTICS[code]} (stage {attack_tactics.stage_of(code)} of {len(attack_tactics.TACTICS)})"


def _furthest(tactics: list) -> str:
    return attack_tactics.furthest(tactics)


def _ago_tail(s: dict) -> str:
    age = s["evidence_age_s"]
    return f" {_dur(age)} ago" + (" — it may still be going on" if age < ONGOING_S else "")


def _ago(s: dict) -> _Frag:
    """How long ago the newest evidence happened, and whether it may still be going on."""
    return _cat(_b("Newest evidence:"), _ago_tail(s)) if "evidence_age_s" in s else _Frag("")


def _outcome(s: dict, label: str = "Verdict") -> list:
    """What a Final Report concluded (`_OUTCOME`), its verdict line first: an ATTACK with the furthest kill-chain stage
    its evidence reaches, the stages, what its chain says may come next, how old its newest evidence is, and what to do
    first (`ACT_NOW`, guidance, never an action taken); a false positive with what an analyst does; an inconclusive one
    with why it did not settle and, if it is an attack, the stage its evidence reaches."""
    v, tactics = s.get("ai_verdict"), s.get("tactics") or []
    if v not in VERDICT_WORDS:
        return [_cat(_b("Verdict:"), " none — the agents produced nothing to conclude from")] \
            if s.get("ended") == "not-investigated" else []
    out = [_cat(_b(f"{label}:"), f" {VERDICT_WORDS[v][1]} {_VERDICT_ICON.get(v, '📋')}")]
    if "stop" in s and v == "REVIEW":
        out.append(_cat(_b("Why not settled:"), " " + " — ".join(RUN_CAUSES[s["stop"]])))
    top = _furthest(tactics)
    if v == "TP":
        prog = f" — {TP_PROGRESSIONS[s['tp_progression']]}" if "tp_progression" in s else ""
        out.append(_cat(_b("How far it got:"), " ", (_stage(top) if top else
                        "not established — no kill-chain stage is evidenced on the case") + prog))
        if len(tactics) > 1:
            out.append(_cat(_b("Stages with evidence:"), " " + " → ".join(attack_tactics.TACTICS[t] for t in tactics)))
        if s.get("next_tactics"):
            out.append(_cat(_b("Next on its chain:"), " " + ", ".join(attack_tactics.TACTICS[t]
                                                                     for t in s["next_tactics"])))
        out.append(_ago(s))
        act = _cat("👉 ", _b("Act now"), " (guidance; the platform took no action): ", ACT_NOW.get(top, ACT_UNSTAGED))
        out.append(_block([act], quote=True))
    elif v == "REVIEW":
        out.extend([_cat("If it is an attack, the case's evidence reaches ", _b(_stage(top))) if top else "", _ago(s)])
    return [x for x in out if _has_text(x)]


GAPS_MAX = 5


def _gaps(s: dict) -> list:
    """What the last run's checklist left unanswered, one line a kill-chain stage and playbook, in
    kill-chain order; past GAPS_MAX, actionable execution failures lead and the remaining groups roll
    up onto one summary line by status so a missing telemetry source never floods the chat."""
    by: dict = {}
    for g in s.get("gaps") or []:
        by.setdefault((g["stage"], g["family"]), []).append(g)
    order = sorted(by, key=lambda k: (attack_tactics.stage_of(k[0]) or len(attack_tactics.TACTICS) + 1, k[1]))
    if len(order) > GAPS_MAX:
        order = sorted(order, key=lambda k: (
            all(g["status"] in ("blind", "no-record") for g in by[k]),
            attack_tactics.stage_of(k[0]) or len(attack_tactics.TACTICS) + 1, k[1]))
    shown, rest = order[:GAPS_MAX], order[GAPS_MAX:]
    lines = [_cat(_b("Not answered"), " · ",
                  ", ".join(x for x in (_stage(st) if st else "", f"{CHECK_FAMILIES[f]} checks") if x),
                  ": ", ", ".join(f"{g['n']} {CHECK_GAPS[g['status']]}" for g in by[(st, f)]))
             for st, f in shown]
    if rest:
        totals: dict = {}
        for k in rest:
            for g in by[k]:
                totals[g["status"]] = totals.get(g["status"], 0) + g["n"]
        summary = ", ".join(f"{totals[st]} {CHECK_GAPS[st]}" for st in CHECK_GAPS if totals.get(st))
        lines.append(_cat(_b("Not answered"), f" · plus {_plural(len(rest), 'more stage/playbook group')}: "
                                             f"{summary} (full checklist in IRIS)"))
    return lines


def _gave_up_lines(s: dict) -> list:
    """Why Kira gave up and where its last run stopped (`_GAVE_UP`): which agent and step, what was left open and
    unanswered, the data sources missing, what was handed back, how its run leaned, and where the case's evidence
    reaches — then who takes it, and where."""
    who = s.get("agent", "the agent").capitalize()
    tried = f" after {_plural(s['attempts'], 'automatic attempt')}" if "attempts" in s else ""
    why = f": {GAVE_UP_REASONS[s['reason']]}" if "reason" in s else ""
    left = " · ".join(_plural(s[k], one) for k, one in OPEN_KINDS if s.get(k))
    needs = " · ".join(f"{SOURCES_NEEDED[n['source']]} — {_plural(n['n'], 'check')}" for n in s.get("needs") or [])
    back = " · ".join(f"{h['n']} × {HANDED_BACK[h['code']]}" for h in s.get("handed_back") or [])
    top = _furthest(s.get("tactics") or [])
    reach = _cat("The case's evidence reaches ", _b(_stage(top)),
                 _cat("; ", _b("newest evidence:"), _ago_tail(s)) if "evidence_age_s" in s else "") if top else _Frag("")
    diag = [x for x in [
        *_gaps(s), _cat(_b("No data source:"), f" {needs}") if needs else "",
        _cat(_b("Handed back:"), f" {back}") if back else "",
        _i(f"{_plural(s['silent'], 'playbook check')} left without a status") if s.get("silent") else "",
    ] if _has_text(x)]
    note = ("An analyst takes the case from here: its open tasks"
            + (" are in IRIS" if s.get("cause") == "no-interim" else " and the Kira — Interim Analysis note are in IRIS"))
    return [_cat(_b(f"{who} gave up{tried}"), why),
            _cat(_b("Stopped at:"), " " + " — ".join(RUN_CAUSES[s["cause"]])) if "cause" in s else "",
            _cat(_b("Its last run leaned to:"), f" {VERDICT_WORDS[s['draft_verdict']][1]} (not concluded)")
            if "draft_verdict" in s else "",
            _cat(_b("Left open:"), f" {left}") if left else
            (_Frag(f"{_plural(s['open'], 'agent task')} open") if s.get("open") else ""),
            _block(diag, quote=True, expandable=len(diag) >= 4), reach if top else _ago(s), _i(note)]


def _data_path(s: dict) -> list:
    """The data path's counts, one phrase each: Flink's jobs, the furthest consumer group, the newest stored event, the
    hunts' last good read, the operational faults."""
    flink = "Flink: the JobManager does not answer" if s.get("jm") == "unreachable" else \
        f"Flink: {s['flink_running']} of {s['flink_expected']} jobs running" \
        if "flink_running" in s and "flink_expected" in s else ""
    return [x for x in (flink, f"the furthest consumer group {s['lag_max']:,} events behind" if "lag_max" in s else "",
                        f"the newest event in the recent-events table arrived {_dur(s['recent_age_s'])} ago"
                        if "recent_age_s" in s else "",
                        f"the hunts last read a tenant {_dur(s['hunts_age_s'])} ago" if "hunts_age_s" in s else "",
                        f"silent: {_plural(s['log_source_silent'], 'log source or machine', 'log sources or machines')}"
                        if s.get("log_source_silent") else "",
                        f"failing storage: {_plural(s['host_storage_failing'], 'machine')}"
                        if s.get("host_storage_failing") else "") if x]


def _detection(shown: dict) -> _Frag:
    items = []
    if "rule_name" in shown:
        items.append(shown["rule_name"])
    if "rule_id" in shown:
        items.append(_cat("rule ", _c(shown["rule_id"])))
    return _cat(_b("Detection:"), " ", _j(" · ", items)) if items else _title_frag(shown, bold_own=True)


def _bands(shown: dict, oldest: bool) -> _Frag:
    out = []
    for b in ("P1", "P2", "P3"):
        if b in shown:
            age = shown.get(f"{b}_oldest_s")
            tail = f" (oldest {_min(age)} min)" if oldest and shown[b] and age else ""
            out.append(_cat(_c(b), f" {shown[b]}{tail}"))
    return _j(" · ", out)


def _case_lines(s: dict, cid: str, tenant: _Frag) -> list:
    head = _j(" · ", [_cat("🔎 ", _b("Case "), _c(cid)), tenant, s.get("kind", "")])
    band = _j(" · ", [_cat(_c(s["band"]), " (aged into it)" if s.get("aged") else "") if "band" in s else "",
                      f"waiting {_min(s['waited_s'])} min" if s.get("waited_s") else "", s.get("lifecycle", "")])
    kira = _j(" · ", [f"Kira: {_plural(s['attempts'], 'attempt')}" if "attempts" in s else "",
                      "gave up" if s.get("gave_up") else "", "concluded" if s.get("concluded") else "",
                      f"{_plural(s['requests_waiting'], 'analyst request')} waiting" if s.get("requests_waiting") else ""])
    members = f"{_plural(s['members'], 'member')}" if "members" in s else ""
    return [head, band, _detection(s), *_attack(s), members, *_member_lines(s), kira]


def _ops_lines(kind: str, s: dict) -> list:
    if kind == "queue":
        extra = " · ".join(x for x in (
            f"{s['aged_in']} aged into their band" if s.get("aged_in") else "",
            _plural(s["campaigns"], "campaign") if s.get("campaigns") else "",
            f"Kira gave up on {s['gave_up']}" if s.get("gave_up") else "",
            f"{s['requests_waiting']} with an analyst request" if s.get("requests_waiting") else "") if x)
        return [_cat("📥 ", _c(s.get("tenant_id", "A tenant")), _b(f": {s.get('open', '?')} open")),
                _bands(s, True), extra]
    if kind == "alerts":
        made = " · ".join(x for x in (
            f"{s['open']} opened a case" if s.get("open") else "",
            f"{s['folded']} folded into an incident" if s.get("folded") else "",
            f"{_plural(s['duplicate'], 'duplicate')}" if s.get("duplicate") else "",
            f"{s['triaged_fp']} judged false positive by TORA" if s.get("triaged_fp") else "",
            f"{s['filed']} filed as IRIS Alerts" if s.get("filed") else "",
            f"{s['dropped']} stopped by a gate" if s.get("dropped") else "",
            f"{s['unmapped']} wait for an IRIS customer" if s.get("unmapped") else "",
            f"{s['unreadable']} unreadable" if s.get("unreadable") else "",
            f"{s['unsettled']} not settled yet" if s.get("unsettled") else "") if x)
        wait = (f"{s['retrying']} wait for IRIS to open their case"
                + (f", the oldest for {_min(s['retry_oldest_s'])} min" if "retry_oldest_s" in s else "")) \
            if s.get("retrying") else ""
        took = (_cat(_b("Arrival to case:"),
                     f" median {_min(s['to_case_p50_s'])} min, p90 {_min(s['to_case_p90_s'])} min")
                if "to_case_p50_s" in s and "to_case_p90_s" in s else "")
        return [_cat("📡 ", _c(s.get("tenant_id", "A tenant")),
                     _b(f": {_plural(s.get('received', 0), 'alert')} in the last 24 h")),
                _block([made, wait], quote=True), took]
    if kind == "status":
        return [_cat("📥 ", _j(" · ", [
            _cat(_c(s.get("tenant_id", "A tenant")), _b(f": {s.get('open', '?')} open")),
            f"Kira gave up on {s['gave_up']}" if s.get("gave_up") else "",
            f"{s['requests_waiting']} with an analyst request" if s.get("requests_waiting") else ""]))]
    sweep = f" (last sweep {s['sweep_age_s']} s ago)" if "sweep_age_s" in s else ""
    waiting = (_cat(_b("Waiting for Kira:"), f" {s['waiting']} (",
                    _j(" · ", [_cat(_c(b), f" {s['waiting_' + b]}")
                               for b in ("P1", "P2", "P3") if f"waiting_{b}" in s]), ")")
               if "waiting" in s else "")
    dp = " · ".join(_data_path(s))
    return [_cat("🖥️ ", _b("Platform")),
            _cat(_j(" · ", [_cat(f"{label}: ", _c(s[k]))
                            for k, label in (("store", "case store"), ("iris_mcp", "iris-mcp"),
                                             ("bridge", "bridge")) if k in s]), sweep),
            _j(" · ", [f"Kira: {s['kira_running']} running" if "kira_running" in s else "",
                       _cat("LLM lanes ", _c(s["kira_lanes"])) if "kira_lanes" in s else "",
                       _cat("dispatch ", _c(s["dispatch"])) if "dispatch" in s else ""]),
            waiting, _block([_cat(_b("Data path:"), f" {dp}")], quote=True) if dp else ""]


def _help_lines() -> list:
    parts = HELP.split("\n")
    out = [_cat("📖 ", _b(parts[0]))]
    for line in parts[1:-1]:
        cmd, sep, desc = line.partition(" — ")
        head, sp, arg = cmd.partition(" ")
        out.append(_cat(head, sp, _c(arg) if arg else "", sep, desc))
    out.append(_i(parts[-1]))
    return out


def _lines(kind: str, s: dict) -> list:
    tenant = _c(s["tenant_id"]) if "tenant_id" in s else _Frag("")
    cid = f"#{s['case_id']}" if "case_id" in s else "A case"
    if kind == "case_opened":
        band = s.get("band")
        head = _cat(_BAND_ICON.get(band, "🔔"), " ", _b("New case"),
                    _cat(" ", _c(band)) if band else "", _cat(" · ", tenant) if tenant.text else "")
        return [head, _j(" · ", [_c(cid) if "case_id" in s else cid, _detection(s)]), *_attack(s)]
    if kind == "campaign_opened":
        band = s.get("band")
        head = _cat(_BAND_ICON.get(band, "🔔"), " ", _b("New incident"), _cat(" ", _c(band)) if band else "")
        return [head, _cat(_named(s, True), f" · {_plural(s['members'], 'member')}" if "members" in s else ""),
                *_member_lines(s), *_attack(s)]
    if kind == "campaign_grew":
        return [_cat("📎 ", _b("Incident folded in more")), _named(s, True), *_member_lines(s)]
    if kind == "agent_gave_up":
        return [_cat("⚠️ ", _b("Agent stopped")), _named(s), *_gave_up_lines(s)]
    if kind == "case":
        return _case_lines(s, cid, tenant)
    if kind in ("progress", "cases"):
        return _progress(s) if kind == "progress" else _cases(s)
    if kind == "report_ready":
        took = f" {_dur(s['took_s'])} after the case opened" if "took_s" in s else ""
        v = s.get("ai_verdict")
        head = _cat(_VERDICT_ICON.get(v, "📋"), " ", _b("Final Report ready"),
                    _cat(" ", _c(s["band"])) if "band" in s else "",
                    _b(f" · {VERDICT_WORDS[v][0]}") if v in VERDICT_WORDS else "")
        verdict_note = "" if v in VERDICT_WORDS else "; the verdict is in the Final Report in IRIS"
        return [head, _named(s), _Frag(f"Kira concluded{took}{verdict_note}"), *_outcome(s),
                _block([VERDICT_NEXT[v]], quote=True) if v in VERDICT_NEXT else ""]
    if kind == "sla":
        return _sla(s)
    if kind == "case_merged":
        rows = s.get("merged") or []
        theirs = "its" if len(rows) == 1 else "their"
        items = [_j(" · ", [_c(f"#{r['case_id']}"), _title_frag(r), CAUSES.get(r.get("cause"), ""),
                            f"with {_plural(r['members'], 'case')} of its own incident"
                            if r.get("members") else ""]) for r in rows]
        return [_cat("🔗 ", _b("Cases merged into an incident")), _named(s, True),
                _cat(f"{_plural(len(rows), 'case')} closed as Merged into ",
                     _c(cid) if "case_id" in s else cid, f", which holds {theirs} work:"),
                _block(items, quote=True, expandable=len(items) > 5)]
    if kind == "incident_split":
        others = _j(", ", [_c(f"#{c}") for c in s.get("cases") or []])
        src = _cat(", out of incident ", _c(f"#{s['container']}")) if "container" in s else ""
        with_c = _cat(", with ", others) if others.text else ""
        return [_cat("✂️ ", _b("Incident split")), _named(s), _cat("Reopened as an incident of its own", src, with_c),
                _cat(_b("Why:"), f" {SPLIT_CAUSES[s['cause']]}") if "cause" in s else "",
                _i("Its work came back to it with each task's result and status; Kira investigates it on its own, "
                   "or an analyst closes it.")]
    if kind == "case_reopened":
        who = "An analyst reopened it" if s.get("by") == "analyst" else "It was reopened"
        left = _cat("; it left incident ", _c(f"#{s['left']}")) if "left" in s else ""
        return [_cat("🔄 ", _b("Case reopened")), _named(s), _cat(who, left)]
    if kind == "reopen_proposed":
        late = _cat("Case ", _c(f"#{s['proposed_by']}")) if "proposed_by" in s else "A case"
        return [_cat("💡 ", _b("Reopen proposed")), _named(s),
                _cat(late, " opened on its host after this incident closed; reopen it in IRIS if that case belongs to it.")]
    if kind == "wait":
        return [f"⏳ /progress or /cases was asked in this chat a moment ago; both read IRIS case by case, so ask "
                f"again in {s.get('wait_s', 60)} s."]
    if kind == "no_case":
        return [_cat("ℹ️ No case ", _c(cid) if "case_id" in s else cid, " among your tenants.")]
    if kind in ("queue", "alerts", "status", "platform"):
        return _ops_lines(kind, s)
    if kind == "alarm":
        what = CONDITIONS.get(s.get("condition"), "a platform condition")
        took = f" ({'for' if s.get('change') == 'raised' else 'after'} {_min(s['for_s'])} min)" \
            if s.get("for_s") else ""
        head = _cat(_b("Cleared:"), " ✅ ", what, took) if s.get("change") == "cleared" \
            else _cat("🚨 ", _b("Platform alert:"), " ", what, took)
        detail = " · ".join(_data_path(s))
        return [head, _block([detail[:1].upper() + detail[1:]], quote=True) if detail else ""]
    if kind == "started":
        names = _j(", ", [_c(t) for t in s.get("tenant_ids") or []])
        return [_cat("🟢 ", _b("Aletheia notifications are on"), " for ", names if names.text else "no tenant", ".",
                     " Platform alerts included." if s.get("platform") else ""),
                "Commands: /status /queue /cases /progress /case <id> /alerts /help"]
    if kind == "unavailable":
        return ["⏳ " + {"store": "The case state store", "iris": "IRIS"}.get(s.get("source"), "iris-mcp")
                + " did not answer; ask again shortly."]
    return _help_lines()


def render(kind: str, fields: dict, iris: str = "") -> Message:
    """THE EDGE: the message of `kind` from `fields`, showing only what `SPEC[kind]` allows and passes its
    check, and saying how many fields were left out. `iris` is the analysts' IRIS address (`iris_base`)."""
    spec = SPEC.get(kind)
    if spec is None:
        raise ValueError(f"no message kind {kind!r}")
    shown, omitted = {}, 0
    for k, v in (fields or {}).items():
        if (k == "event" and v == kind) or k in ENVELOPE or v is None:
            continue
        check = spec.get(k)
        if isinstance(check, (Rows, Items)):
            rows, left = check.keep(v)
            omitted += left
            if rows:
                shown[k] = rows
        elif check is not None and check(v):
            shown[k] = v
        else:
            omitted += 1
            if k == "rule_name" and check is not None:
                shown["name_withheld"] = True
    lines = [x for x in _lines(kind, shown) if _has_text(x)]
    if kind == "status" and omitted:
        lines.append(_i(f"{_plural(omitted, 'more field')} in /queue"))
    elif kind not in ("help", "started", "unavailable", "wait"):
        foot = _footer(shown, omitted, iris_base(iris))
        if foot.text:
            lines.append(foot)
    frag = _j("\n", lines)
    return Message(frag.text, frag.entities)


def join(messages: list) -> Message:
    """Several rendered messages as one, a blank line between them."""
    if not all(isinstance(m, Message) for m in messages):
        raise TypeError("join takes what render built, nothing else")
    frag = _j("\n\n", [_Frag(str(m), m.entities) for m in messages if m])
    return Message(frag.text, frag.entities)



class Chat(NamedTuple):
    chat_id: int
    tenants: tuple
    users: frozenset


def parse_chats(raw: str) -> tuple:
    """`({chat id: Chat}, [problem])` from the declaration in the Secret, one JSON object:
    `{"<chat id>": {"tenants": ["lab", …], "users": [<Telegram user id>, …]}}`. An entry that is not exactly
    that is left out and named by its position, never by its value."""
    try:
        got = json.loads(raw) if str(raw or "").strip() else {}
    except ValueError:
        return {}, ["the chat declaration is not JSON"]
    if not isinstance(got, dict):
        return {}, ["the chat declaration is not a JSON object"]
    chats, problems = {}, []
    for i, (key, entry) in enumerate(got.items(), 1):
        cid = int(key) if re.fullmatch(r"-?\d{1,20}", str(key)) else None
        ts = entry.get("tenants") if isinstance(entry, dict) else None
        us = entry.get("users") if isinstance(entry, dict) else None
        if cid is None or not cid or not _tenant_list(ts) or not isinstance(us, list) \
                or not all(_case_id(u) for u in us) or set(entry) - {"tenants", "users"}:
            problems.append(f"chat entry {i}: wants a chat id, a list of tenants and a list of user ids")
            continue
        chats[cid] = Chat(cid, tuple(sorted(set(ts))), frozenset(us))
    return chats, problems


def allowed(update: dict, chats: dict):
    """`(Chat, user id, text)` of a command from an allowed user in an allowed chat; None for anything else —
    another chat, another user, a bot, an edit, a channel post, a message that is not a command."""
    msg = update.get("message") if isinstance(update, dict) else None
    if not isinstance(msg, dict):
        return None
    cid = msg["chat"].get("id") if isinstance(msg.get("chat"), dict) else None
    sender = msg.get("from") if isinstance(msg.get("from"), dict) else {}
    uid = sender.get("id")
    chat = chats.get(cid) if isinstance(cid, int) and not isinstance(cid, bool) else None
    if chat is None or not _case_id(uid) or uid not in chat.users or sender.get("is_bot") is not False:
        return None
    text = msg.get("text")
    return (chat, uid, text) if isinstance(text, str) and text.startswith("/") else None


def command(text: str, bot_name: str = "") -> tuple:
    """`(name, argument)` of `/name[@bot] [argument]`; `(None, None)` when it is addressed to another bot."""
    head, _, rest = str(text).strip().partition(" ")
    name, _, to = head[1:].partition("@")
    if to and bot_name and to.lower() != bot_name.lower():
        return None, None
    return name.lower(), rest.strip() or None


def chats_for(tenant_id: str, chats: dict) -> list:
    """The chats that hold `tenant_id`, in id order."""
    return sorted(c.chat_id for c in chats.values() if tenant_id in c.tenants)
