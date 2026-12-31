"""The FP ledger: every case's outcome per detection, in ClickHouse beside the events it judged.

IRIS stays the system of record — the analyst marks the case there.

RE-DERIVED, NEVER ACCUMULATED. The table is on ClickHouse's PVC and survives a restart, but a wiped
PVC (a lab rebuild) empties it. Every row is rebuilt from IRIS: the sweep writes the rows of every
case it reads, and ReplacingMergeTree keeps the newest `version` of each (tenant, case, detection) —
writing a row again replaces it, it never counts twice.

The label a row is measured by, strongest first:
  simulator  the detection carries the simulator's marker: an injected attack, TP by construction;
  analyst    the analyst's verdict on the closed case;
  ai         the verdict the investigation's final Summary states, after the platform's evidence gate;
  platform   the platform closed the case with no verdict reached — closed, and judged by nobody.
A detection none of these labels has no row: a case with no marker is not thereby a false positive.
"""
from __future__ import annotations

import datetime as dt
import email.utils
import json
import logging
import os
import time

from _common import secret_env, utc
from _common.metrics import counter

log = logging.getLogger("aletheia.feedback.outcomes")

CH_HOST = os.getenv("CLICKHOUSE_HOST", "clickhouse.aletheia.svc.cluster.local")
CH_PORT = int(os.getenv("CLICKHOUSE_HTTP_PORT", "8123"))
CH_USER = os.getenv("CH_OUTCOME_WRITER_USER", "outcome_writer")
CH_PASSWORD = secret_env.declared("CH_OUTCOME_WRITER_PASSWORD")
TIMEOUT_S = int(os.getenv("CH_OUTCOME_TIMEOUT_S", "30"))
TABLE = "soc.case_outcomes"
UNCONFIGURED = ("CH_OUTCOME_WRITER_PASSWORD is unset or a template placeholder, so soc.case_outcomes "
                "receives nothing — declare clickhouse-service-credentials.outcome-writer-password")

COLUMNS = ("tenant_id", "case_id", "alert_id", "pillar", "rule_id", "alert_type", "hunt_name",
           "severity", "hostname", "user_name", "src_ip", "dst_ip", "ai_proposed_verdict",
           "ai_final_verdict", "ai_final_by", "ai_final_conclusion", "ai_label", "analyst_verdict",
           "label", "label_source", "sim_run_id", "sim_scenario", "priority_band", "opened_at", "closed_at",
           "version")

_ANALYST_LABEL = {"TP_CONFIRMED": "TP", "TP_LATER": "TP", "FP_DISMISSED": "FP",
                  "BENIGN_ENV": "BENIGN", "NEEDS_HUNT": "UNDECIDED"}
_AI_LABEL = {"TP": "TP", "FP": "FP", "BENIGN": "BENIGN", "REVIEW": "UNDECIDED"}

_PILLAR_DECLARED = {"base_rule": "sigma", "sigma": "sigma", "sigma_realtime": "sigma", "vendor_verdict": "vendor", "anomaly": "ad",
                    "threat_intel": "ti", "cep": "cep", "threat_score": "threat_score", "ueba": "ueba",
                    "hunt": "hunt"}
_PILLAR_TYPE = {"sigma": "sigma", "VENDOR_ALERT": "vendor", "AD_ANOMALY": "ad", "TI_IOC_MATCH": "ti",
                "THREAT_SCORE_CROSSED": "threat_score", "UEBA_ANOMALY": "ueba"}
_PILLAR_RULE = (("SIGMA_REALTIME_", "sigma"), ("cep-", "cep"), ("vendor-verdict:", "vendor"), ("anomaly:", "ad"), ("ioc-match:", "ti"),
                ("threat_score>=", "threat_score"), ("ueba:", "ueba"))

_ROWS = counter("feedback_outcome_rows_total", "FP ledger rows sent to soc.case_outcomes", ["result"])
for _r in ("ok", "error"):
    _ROWS.labels(_r).inc(0)

STATE = {"started": None}
GATE_VERSION = 1


def gate_write(report: dict) -> dict:
    """TORA's triage verdict on one alert (`POST /tora-verdict`) as its ledger row, when its pre-case gate turned the
    alert away (FT2). `{"ok": …}` as `write` answers; `refused` when the report names no tenant or alert.

    Nothing else records those alerts: no case carries them, so the ledger saw only what reached a case, a noisy
    realtime rule looked precise, and a simulated attack the gate dropped was a miss no one could count. One row each,
    `case_id` 0, band P4. A row carrying a simulator marker takes the simulator's TP label over the AI's, which is what
    makes the gate's misses countable (`soc.ai_agreement`: truth TP, AI FP). An ESCALATE opens a case, and the case's
    own row is that detection's, so it writes nothing here. Written once, when TORA reports, at `GATE_VERSION`: every
    row the sweep writes for the same key (the analyst's verdict on a filed alert, `case_sweep._alerts`, case 0) carries
    a wall-clock version and so replaces it, and a TORA re-triage after the analyst judged never displaces that verdict."""
    if str(report.get("ai_verdict") or "").strip().upper() == "ESCALATE":
        return {"ok": True, "written": 0, "skipped": "ESCALATE: the case it opens carries this detection's row"}
    got = _gate_row(report)
    if got is None:
        return {"ok": False, "refused": "the verdict names no tenant_id or alert_id: no ledger row can be keyed"}
    return write([got])


def _gate_row(d: dict) -> dict | None:
    """One gate drop as a ledger row, or None when it names no tenant or alert."""
    tenant, alert = str(d.get("tenant_id") or "").strip(), str(d.get("alert_id") or "").strip()
    if not (tenant and alert):
        return None
    said = str(d.get("ai_verdict") or "").strip().upper()
    ai = _AI_LABEL.get(said, "FP")
    sim = _joined(d.get("sim_run_id"))
    source, label = ("simulator", "TP") if sim else ("ai", ai)
    return {
        "tenant_id": tenant, "case_id": 0, "alert_id": alert, "pillar": pillar_of(d, {}),
        "rule_id": str(d.get("rule_id") or ""), "alert_type": str(d.get("alert_type") or ""), "hunt_name": "",
        "severity": _severity(d.get("severity_id")),
        **{k: _joined(d.get(k)) for k in ("hostname", "user_name", "src_ip", "dst_ip")},
        "ai_proposed_verdict": said, "ai_final_verdict": said, "ai_final_by": "tora", "ai_final_conclusion": "",
        "ai_label": ai, "analyst_verdict": "", "label": label, "label_source": source,
        "sim_run_id": sim, "sim_scenario": _joined(d.get("sim_scenario")), "priority_band": "P4",
        "opened_at": _ts(d.get("ts")), "closed_at": None, "version": GATE_VERSION,
    }


def configured() -> bool:
    return bool(CH_PASSWORD)


def pillar_of(case: dict, own: dict) -> str:
    """sigma | vendor | cep | threat_score | ad | ti | ueba | hunt — or `campaign` for an umbrella's
    own row, whose rule is no detection's, and `unknown` when nothing the alert kept names one. An incident's
    container is a detection of its own: its row is its pillar's."""
    src = own or case
    rule = str(case.get("rule_id") or "")
    kind = str(src.get("alert_type") or "")
    if kind == "CAMPAIGN" or rule.startswith("CAMPAIGN:"):
        return "campaign"
    if src.get("hunt_name") or str(src.get("source") or "").lower() == "hunt-engine":
        return "hunt"
    al = src.get("aletheia") if isinstance(src.get("aletheia"), dict) else {}
    declared = str(src.get("detection_pillar") or al.get("detection_pillar") or "").lower()
    if declared in _PILLAR_DECLARED:
        return _PILLAR_DECLARED[declared]
    if kind in _PILLAR_TYPE:
        return _PILLAR_TYPE[kind]
    return next((p for prefix, p in _PILLAR_RULE if rule.startswith(prefix)), "unknown")


def _joined(v) -> str:
    """A provenance value as one string: a case whose events came from two injections declares both."""
    vals = v if isinstance(v, (list, tuple, set)) else [v]
    return ",".join(sorted({str(x).strip() for x in vals if str(x or "").strip()}))


def _ts(v) -> str | None:
    """An IRIS date as ClickHouse `DateTime('UTC')` text, or None when there is none to read. The case
    list writes `MM/DD/YYYY`, the detail endpoint ISO, and a Flask JSON date is RFC 822."""
    s = str(v or "").strip()
    if not s:
        return None
    try:
        t = dt.datetime.strptime(s, "%m/%d/%Y").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        t = utc.parse(s)
    if t is None:
        try:
            t = email.utils.parsedate_to_datetime(s)
        except (TypeError, ValueError):
            return None
        t = t.replace(tzinfo=dt.timezone.utc) if t.tzinfo is None else t.astimezone(dt.timezone.utc)
    return t.strftime("%Y-%m-%d %H:%M:%S")


def _severity(v) -> int:
    try:
        return min(max(int(v), 0), 255)
    except (TypeError, ValueError):
        return 0


def row(payload: dict, verdict_tag: str = "", platform_close: str = "") -> dict | None:
    """The ledger row for one learning payload (`case_sweep.build_payload`, one per detection), or
    None when it names no tenant or case, or nothing labels it.

    `verdict_tag` is the analyst's; `platform_close` the reason the platform closed the case. The
    detection's own fields come from `case["detection"]` — a campaign member's own marker, pillar and
    entities, never the umbrella's — and from the case itself for a payload that carries none."""
    case = payload.get("case") if isinstance(payload, dict) else None
    if not isinstance(case, dict):
        return None
    tenant = str(case.get("tenant_id") or "").strip()
    cid = payload.get("iris_case_id") or case.get("iris_case_id")
    if not tenant or not str(cid).isdigit():
        return None
    own = case.get("detection") if isinstance(case.get("detection"), dict) else {}
    src = own or case
    ai_final = str(case.get("ai_final_verdict") or "").strip().upper()
    ai = _AI_LABEL.get(ai_final, "UNDECIDED") if ai_final else "NONE"
    tag = str(verdict_tag or "").strip().upper()
    sim = _joined(src.get("sim_run_id"))
    if sim:
        source, label = "simulator", "TP"
    elif tag in _ANALYST_LABEL:
        source, label = "analyst", _ANALYST_LABEL[tag]
    elif ai_final:
        source, label = "ai", ai
    elif platform_close:
        source, label = "platform", "UNDECIDED"
    else:
        return None
    pillar = pillar_of(case, own)
    rule = str(case.get("rule_id") or "")
    return {
        "tenant_id": tenant,
        "case_id": int(cid),
        "alert_id": str(case.get("alert_id") or "") or f"case-{int(cid)}",
        "pillar": pillar,
        "rule_id": rule,
        "alert_type": str(src.get("alert_type") or ""),
        "hunt_name": str(src.get("hunt_name") or (rule if pillar == "hunt" else "")),
        "severity": _severity(src.get("severity_id")),
        **{k: str(src.get(k) or "") for k in ("hostname", "user_name", "src_ip", "dst_ip")},
        "ai_proposed_verdict": str(case.get("ai_proposed_verdict") or "").strip().upper(),
        "ai_final_verdict": ai_final,
        "ai_final_by": str(case.get("ai_final_by") or ""),
        "ai_final_conclusion": str(case.get("ai_final_conclusion") or ""),
        "ai_label": ai,
        "analyst_verdict": tag if tag in _ANALYST_LABEL else "",
        "label": label,
        "label_source": source,
        "sim_run_id": sim,
        "sim_scenario": _joined(src.get("sim_scenario")),
        "priority_band": str(src.get("priority_band") or ""),
        "opened_at": _ts(src.get("opened_at")),
        "closed_at": _ts(case.get("analyst_closed_at")),
        "version": time.time_ns() // 1_000_000,
    }


def _client():
    """Imported here: the collector's tests and the deploy gates import this module where
    `clickhouse_connect` is not installed."""
    import clickhouse_connect
    from _common.ch_backpressure import Backpressured
    return Backpressured(clickhouse_connect.get_client(
        host=CH_HOST, port=CH_PORT, username=CH_USER, password=CH_PASSWORD,
        connect_timeout=10, send_receive_timeout=TIMEOUT_S))


def server_started() -> int | None:
    """When the ClickHouse server started, in epoch seconds, or None when it could not be reached.

    Asked of the server rather than read off the table: an empty table cannot be told from one the
    close sinks refilled a moment before the sweep looked."""
    if not configured():
        return None
    try:
        c = _client()
        try:
            return int(c.command("SELECT toUnixTimestamp(now()) - uptime()"))
        finally:
            c.close()
    except Exception as e:                                       # noqa: BLE001 — said, and asked again
        log.warning("[outcomes] ClickHouse could not be reached: %r", e)
        return None


def write(rows: list) -> dict:
    """Insert `rows` in one statement. `{"ok": True, "written": n}`, or `{"ok": False, "err": …}`
    without raising — the close's sink and the sweep both retry by writing the row again."""
    rows = [r for r in rows if r]
    if not rows:
        return {"ok": True, "written": 0}
    if not configured():
        return {"ok": False, "err": UNCONFIGURED}
    body ="\n".join(json.dumps({k: r.get(k) for k in COLUMNS}, separators=(",", ":")) for r in rows)
    try:
        c = _client()
        try:
            c.command(f"INSERT INTO {TABLE} ({', '.join(COLUMNS)}) FORMAT JSONEachRow", data=body)
        finally:
            c.close()
    except Exception as e:                                       # noqa: BLE001 — reported to the caller
        _ROWS.labels("error").inc(len(rows))
        log.warning("[outcomes] %d row(s) NOT written to %s: %r — the next sweep writes them again",
                    len(rows), TABLE, e)
        return {"ok": False, "err": repr(e)}
    _ROWS.labels("ok").inc(len(rows))
    return {"ok": True, "written": len(rows)}
