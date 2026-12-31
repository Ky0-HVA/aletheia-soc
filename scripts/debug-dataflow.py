#!/usr/bin/env python3
"""Hop-by-hop data-flow debugger for Aletheia SOC (`make debug-dataflow`).

Where a log stopped, read without changing anything:
  1. Intake (vector-intake): events received by the customer listeners, accepted or refused by the registry
  2. Normalizer (vector-gateway): events received, OCSF events out, unparsed (no vendor parser) and DLQ
  3. Bus (Redpanda): every consumer group Stable, with its lag; topic high watermarks
  4. Stores: the recent-events table soc.events_recent (vector-sink's), events in the window and the newest arrival
     per tenant, against the lake soc.events_all; both read with ClickHouse's own client, UNKNOWN when it cannot be read
  5. Detections: the four Flink jobs RUNNING, hunt-engine Ready, and per CEP chain the events it dropped as late since the
     job started: any makes the hop BLIND, since a chain that raised nothing may have been handed nothing
  6. Bridge: paused now (build wait, or the store pausing it between two reads), alerts received per topic

Vector's counters are summed over every replica and run since each pod started. A store or pod that could not be
read is UNMEASURED, never 0 or healthy. Where to look first: a source sends and nothing lands for its tenant →
`make intake-status` (the intake's refusals, per reason); otherwise this; then `make debug-all > debug.txt`.

  --consumers   hop 3 alone (make verify-deploy runs it): every consumer group Stable
  --check       offline self-test of the diagnosis rules and of the component ids read from the Vector configs

Exit: 0 the report was printed (whatever it found); with --strict 1 BROKEN or DEGRADED, 2 UNMEASURED; 2 a usage error
or a failed --check.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_reader as R  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
TENANT_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,62}$")
LAKE_GRACE_S = 120
PAUSE_GAP_S = 5
BUS_LAG_WARN = int(os.getenv("DEBUG_BUS_LAG_WARN") or "1000")
FLINK_CHECKPOINT_STALE_S = int(os.getenv("DEBUG_FLINK_CHECKPOINT_STALE_S") or "300")
FLINK_EXPECTED = {
    "OCSFIcebergSinkJob": "insert-into_aletheia.soc.events",
    "ThreatHuntingCEPJob": "ThreatHuntingCEPJob",
    "ThreatScoreJob": "ThreatScoreJob",
    "BehaviorProfileJob": "BehaviorProfileJob",
}
FLINK_GROUP_JOB = {
    "flink-iceberg-sink-ceph": "OCSFIcebergSinkJob",
    "flink-cep-hunter": "ThreatHuntingCEPJob",
    "flink-threat-score": "ThreatScoreJob",
    "flink-ueba": "BehaviorProfileJob",
}
HW_TOPICS = ("soc-events", "soc-old-events", "soc-dlq", "soc-unparsed", "soc-cep-alerts", "soc-sigma-alerts",
             "soc-hunt-alerts", "soc-ueba-signals")
COMPONENTS = {
    "vector-intake": {
        "configmap": "k8s/03-pipeline/vector-intake-configmap.yaml",
        "received": ("customer_webhook", "collector_s3", "syslog_tcp", "syslog_tls", "syslog_udp"),
        "accepted": (("verdict", "accepted"),),
        "refused": (("verdict", "refused"),),
        "forwarded": ("normalizer",),
    },
    "vector-gateway": {
        "configmap": "k8s/03-pipeline/vector-gateway-configmap.yaml",
        "received": ("intake", "historical_webhook"),
        "ocsf_out": ("redpanda_events", "redpanda_old_events"),
        "unparsed": (("vendor_router", "_unmatched"),),
        "dlq": ("redpanda_dlq",),
    },
    "vector-sink": {
        "configmap": "k8s/03-pipeline/vector-sink-configmap.yaml",
        "received": ("kafka_in",),
        "indexed": ("hot_store",),
    },
}


def _port_forward_get(target: str, remote_port: int, path: str, timeout: int = 8) -> tuple[int, str]:
    """Read an HTTP endpoint over an ephemeral loopback port-forward: (status, body), (0, "") when unreachable."""
    local_port = R.free_port()
    proc = subprocess.Popen([*R.KUBE, "-n", R.NS, "port-forward", target, f"{local_port}:{remote_port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + min(timeout, 6)
    try:
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{local_port}{path}", timeout=2) as resp:
                    return int(resp.status), resp.read().decode("utf-8", "replace")
            except (urllib.error.URLError, OSError):
                time.sleep(0.25)
        return 0, ""
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


_PROM = re.compile(r"^(vector_component_(?:received_events|sent_events|discarded_events|errors)_total)\{([^}]*)\}\s+(\S+)")


def _label(labels: str, key: str) -> str:
    m = re.search(rf'(?:^|,){re.escape(key)}="([^"]*)"', labels)
    return m.group(1) if m else ""


def parse_vector_metrics(raw: str, app: str) -> dict[str, float]:
    """One pod's counters by meaning, read by component_id: internal_metrics sources and the prometheus_exporter sink
    are never counted, and a route's `_unmatched` counts as unparsed only on the vendor router."""
    spec = COMPONENTS[app]
    out = {k: 0.0 for k in spec if k != "configmap"}
    out["discarded_unintentional"] = 0.0
    out["errors"] = 0.0
    if app == "vector-sink":
        out["store_received"] = 0.0
    for line in raw.splitlines():
        m = _PROM.match(line.strip())
        if not m:
            continue
        metric, labels, val = m.groups()
        try:
            v = float(val)
        except ValueError:
            continue
        _count(out, spec, metric, _label(labels, "component_id"), _label(labels, "output"), labels, v)
    return out


def _count(out: dict, spec: dict, metric: str, cid: str, port: str, labels: str, v: float) -> None:
    if cid in ("vector_metrics", "vector_exporter") or \
            _label(labels, "component_type") in ("internal_metrics", "prometheus_exporter"):
        return
    if metric.endswith("errors_total"):
        out["errors"] += v
        return
    if metric.endswith("discarded_events_total"):
        out["discarded_unintentional"] += v if _label(labels, "intentional") != "true" else 0.0
        return
    if "store_received" in out and metric.endswith("received_events_total") and cid == "hot_store":
        out["store_received"] += v
    want = "received_events_total" if metric.endswith("received_events_total") else "sent_events_total"
    for key, ids in spec.items():
        if key == "configmap" or (key == "received") != (want == "received_events_total"):
            continue
        if any((i == cid and not port) if isinstance(i, str) else i == (cid, port) for i in ids):
            out[key] += v


def _merge_sink_log_findings(total: dict[str, float]) -> dict:
    """Recover sink drops/errors/colliding field names from pod logs if exporter counters expired."""
    rc, log_out, _ = R.kube(["logs", "-l", "app=vector-sink", "--prefix", "--tail=4000"])
    if rc != 0 or not log_out:
        return {}
    info = R.parse_sink_logs(log_out)
    total["discarded_unintentional"] = max(total["discarded_unintentional"], float(info["effective_dropped"]))
    total["errors"] = max(total["errors"], float(info["errors"]))
    extra: dict = {}
    if info["rejected_fields"]:
        extra["rejected_fields"] = list(info["rejected_fields"])
    if info["suppressed"]:
        extra["log_suppressed"] = info["suppressed"]
    return extra


def _pods(app: str) -> tuple[list[str], str]:
    rc, out, err = R.kube(["get", "pods", "-l", f"app={app}", "-o", "jsonpath={.items[*].metadata.name}"])
    if rc != 0:
        return [], R.first_line(err) or f"kubectl exited {rc}"
    return out.split(), ""


def vector_counters(app: str) -> dict:
    """Every replica's counters summed; UNMEASURED naming the pods that could not be read."""
    pods, err = _pods(app)
    if not pods:
        return {"status": "UNMEASURED", "error": err or f"no pod with app={app}"}
    total: dict[str, float] = {}
    unread = []
    for pod in pods:
        code, body = _port_forward_get(f"pod/{pod}", 9598, "/metrics")
        if code != 200 or not body:
            unread.append(pod)
            continue
        for k, v in parse_vector_metrics(body, app).items():
            total[k] = total.get(k, 0.0) + v
    if unread:
        return {"status": "UNMEASURED", "error": f"metrics unread on {len(unread)} of {len(pods)} pod(s): "
                                                 f"{', '.join(unread)}", "pods": len(pods)}
    extra = _merge_sink_log_findings(total) if app == "vector-sink" else {}
    return {"status": "OK", "pods": len(pods), "counters": total, **extra}


def _deploy_status(name: str) -> dict:
    rc, out, err = R.kube(["get", "deploy", name, "-o", "json"])
    if rc != 0:
        return {"status": "UNMEASURED", "error": R.first_line(err) or f"kubectl exited {rc}"}
    try:
        doc = json.loads(out)
    except ValueError as exc:
        return {"status": "UNMEASURED", "error": str(exc)}
    want = int((doc.get("spec") or {}).get("replicas") or 0)
    ready = int((doc.get("status") or {}).get("readyReplicas") or 0)
    return {"status": "OK" if ready >= want and ready > 0 else "FAIL", "ready": ready, "desired": want}


def _sql_lit(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def lake_where(tenant: str, host: str, pattern: str, minutes: int) -> str:
    clauses = [f"ingest_ts >= now() - INTERVAL {int(minutes)} MINUTE"]
    if tenant:
        clauses.append(f"tenant_id = '{_sql_lit(tenant)}'")
    if host:
        h = _sql_lit(host)
        clauses.append(f"(hostname = '{h}' OR src_ip = '{h}' OR device_ip = '{h}')")
    if pattern:
        p = _sql_lit(pattern)
        clauses.append(f"(rule_id ILIKE '%{p}%' OR raw ILIKE '%{p}%')")
    return " AND ".join(clauses)


def query_lake(tenant: str, host: str, pattern: str, minutes: int) -> dict:
    sql = (f"SELECT count() AS total, toString(max(ingest_ts)) AS latest_ingest FROM soc.events_all "
           f"WHERE {lake_where(tenant, host, pattern, minutes)} FORMAT JSONEachRow")
    rows, why = R.ch_query(sql)
    if rows is None or not rows:
        return {"status": "UNMEASURED", "error": why or "the lake answered no row"}
    return {"status": "OK", "total": int(rows[0].get("total") or 0)}


def query_recent(tenant: str, host: str, pattern: str, minutes: int) -> dict:
    """The recent-events table over the window, with each tenant's newest arrival; UNMEASURED when ClickHouse did not
    answer, never 0."""
    sql = (f"SELECT count() AS total, countIf(ingest_ts >= now64(6, 'UTC') - INTERVAL {LAKE_GRACE_S} SECOND) AS in_grace "
           f"FROM soc.events_recent WHERE {lake_where(tenant, host, pattern, minutes)} FORMAT JSONEachRow")
    rows, why = R.ch_query(sql)
    if rows is None or not rows:
        return {"status": "UNMEASURED", "error": why or "soc.events_recent answered no row"}
    arrivals, why = R.ch_query(R.recent_arrivals_sql(tenant, minutes) + " FORMAT JSONEachRow")
    if arrivals is None:
        return {"status": "UNMEASURED", "error": why}
    return {"status": "OK", "total": int(rows[0].get("total") or 0), "in_grace": int(rows[0].get("in_grace") or 0),
            "arrivals": arrivals, "minutes": minutes}


def parse_group_list(out: str) -> dict[str, str]:
    """`rpk group list`: {group: state}."""
    groups = {}
    for ln in out.splitlines():
        cols = ln.split()
        if len(cols) >= 3 and cols[1] != "GROUP":
            groups[cols[1]] = cols[2]
    return groups


def parse_total_lag(out: str) -> int | None:
    m = re.search(r"^TOTAL-LAG\s+(\d+)", out, re.M)
    return int(m.group(1)) if m else None


def query_redpanda(allow_empty: set) -> dict:
    rc, out, err = R.kube(["exec", "redpanda-0", "-c", "redpanda", "--", "rpk", "group", "list"])
    if rc != 0:
        return {"status": "UNMEASURED", "error": R.first_line(err) or f"rpk exited {rc}"}
    groups = parse_group_list(out)
    lag = {}
    for g in sorted(groups):
        lrc, lout, _ = R.kube(["exec", "redpanda-0", "-c", "redpanda", "--", "rpk", "group", "describe", g])
        lag[g] = parse_total_lag(lout) if lrc == 0 else None
    hw = {}
    for topic in HW_TOPICS:
        trc, tout, _ = R.kube(["exec", "redpanda-0", "-c", "redpanda", "--", "rpk", "topic", "describe", topic, "-p"])
        hw[topic] = sum_high_watermarks(tout) if trc == 0 else None
    return {"status": "OK", "groups": groups, "lag": lag, "high_watermarks": hw, "allow_empty": sorted(allow_empty)}


def sum_high_watermarks(rpk_out: str) -> int:
    total = 0
    for ln in rpk_out.splitlines():
        cols = ln.split()
        if len(cols) >= 2 and cols[0].isdigit() and cols[-1].isdigit():
            total += int(cols[-1])
    return total


def _iso_from_ms(ts_ms: int | float | None) -> str:
    if not ts_ms or float(ts_ms) <= 0:
        return ""
    return datetime.fromtimestamp(float(ts_ms) / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _eval_flink_checkpoint(cp_doc: dict | None, start_ms: int | float | None, now_ms: float) -> dict:
    if cp_doc is None:
        return {"status": "UNMEASURED", "healthy": None, "reason": "checkpoints endpoint unread"}
    counts = cp_doc.get("counts") or {}
    completed = int(counts.get("completed") or 0)
    latest = cp_doc.get("latest") or {}
    last_ok = latest.get("completed") or {}
    last_fail = latest.get("failed") or {}
    ack_ms = float(last_ok.get("latest_ack_timestamp") or last_ok.get("trigger_timestamp") or 0)
    fail_ms = float(last_fail.get("failure_timestamp") or last_fail.get("trigger_timestamp") or 0)
    if fail_ms > ack_ms:
        return {"status": "WARN", "healthy": False, "reason": f"latest checkpoint failed at {_iso_from_ms(fail_ms)}"}
    if completed == 0:
        up_s = (now_ms - float(start_ms)) / 1000.0 if start_ms else 0.0
        if up_s > FLINK_CHECKPOINT_STALE_S:
            return {"status": "WARN", "healthy": False, "reason": f"0 completed checkpoints in {up_s:.0f}s"}
        return {"status": "OK", "healthy": True, "reason": f"warming up ({up_s:.0f}s)"}
    age_s = max(0.0, (now_ms - ack_ms) / 1000.0) if ack_ms else 0.0
    if ack_ms and age_s > FLINK_CHECKPOINT_STALE_S:
        return {"status": "WARN", "healthy": False,
                "reason": f"last checkpoint {age_s:.0f}s ago (> {FLINK_CHECKPOINT_STALE_S}s)"}
    return {"status": "OK", "healthy": True, "age_s": round(age_s, 1)}


def _job_entry(job: dict, checkpoints: dict | None, now_ms: float) -> dict:
    info: dict = {"jid": job.get("jid"), "state": job.get("state"), "start_time": _iso_from_ms(job.get("start-time"))}
    if checkpoints is not None and job.get("state") == "RUNNING":
        info["checkpoint"] = _eval_flink_checkpoint(checkpoints.get(str(job.get("jid") or "")),
                                                    job.get("start-time"), now_ms)
    return info


def parse_flink_overview(jobs: list, checkpoints: dict | None = None, now_ms: float | None = None) -> dict:
    """Summarize expected Flink jobs: running state, start time, and checkpoint health when read."""
    now = now_ms if now_ms is not None else time.time() * 1000.0
    by_name: dict[str, dict] = {}
    for j in jobs:
        name = str(j.get("name") or "")
        if name and (name not in by_name or j.get("state") == "RUNNING"):
            by_name[name] = j
    missing = []
    jobs_info: dict = {}
    for label, expected_name in FLINK_EXPECTED.items():
        job = by_name.get(expected_name)
        if not job or job.get("state") != "RUNNING":
            missing.append(label)
        if job:
            jobs_info[label] = _job_entry(job, checkpoints, now)
    return {"status": "OK" if not missing else "FAIL", "missing": missing, "jobs": jobs_info}


LATE_METRIC = "numLateRecordsDropped"
READ_METRIC = "numRecordsIn"
REST_GET = "curl -sf --max-time 15 '{u}' 2>/dev/null || wget -qO- -T 15 '{u}' 2>/dev/null"


def _rest(kube, jm: str, urls: dict) -> tuple:
    """({key: the JSON list its URL answered}, why some are missing) over one exec in the JobManager."""
    script = "; ".join(f"echo '@@M {k}'; " + REST_GET.format(u=u) + "; echo" for k, u in urls.items())
    rc, out, err = kube(["exec", jm, "--", "sh", "-c", script or "true"], timeout=max(120, 16 * len(urls)))
    res = {}
    for part in out.split("@@M ")[1:]:
        key, _, body = part.partition("\n")
        try:
            res[key.strip()] = json.loads(body)
        except ValueError:
            continue
    return res, (f" (exec rc {rc}: {(err or '').strip()})" if rc else "")


def cep_late(kube, jm: str, jid: str, vertices: list) -> dict:
    """{"ops": {vertex id: {"name", "n", "read"}} | None, "partial": bool, "restarts": int | None, "why": str} of the CEP job.

    CepOperator drops an event whose time is at or behind its watermark — the job declares no late
    side output — and counts it in `numLateRecordsDropped`. A rule's operator gets only what its
    pre-filter passes, so each counts its own late events, `n` of the `read` its vertex took in. The REST id is
    `<operator name>.numLateRecordsDropped` and the name is the job's to choose, so the suffix is matched; the API
    sums it over the subtasks. `numRestarts` rides along: a restarted task starts its counters again from 0."""
    base = f"http://localhost:8081/jobs/{jid}"
    names = {v["id"]: v.get("name") or v["id"] for v in vertices if v.get("id")}
    if not names:
        return {"ops": None, "partial": True, "restarts": None, "why": f"jobs/{jid} named no vertex — its detail was not read"}
    listed, cut = _rest(kube, jm, {"@restarts": f"{base}/metrics?get=numRestarts",
                                   **{v: f"{base}/vertices/{v}/subtasks/metrics" for v in names}})
    ids = {v: [str(m["id"]) for m in listed[v] if isinstance(m, dict)
               and str(m.get("id") or "").rsplit(".", 1)[-1] == LATE_METRIC]
           for v in names if isinstance(listed.get(v), list)}
    why = [f"{len(names) - len(ids)} of {len(names)} vertices did not list their metrics{cut}"] if len(ids) < len(names) else []
    counts = {v for v in ids if any(m.get("id") == READ_METRIC for m in listed[v] if isinstance(m, dict))}
    ids = {v: i for v, i in ids.items() if i}
    sums, cut = _rest(kube, jm, {v: f"{base}/vertices/{v}/subtasks/metrics?get="
                                 + ",".join(urllib.parse.quote(i, safe="") for i in [*ii, *[READ_METRIC] * (v in counts)]) + "&agg=sum"
                                 for v, ii in ids.items()}) if ids else ({}, "")
    ops = {}
    for v, ii in ids.items():
        vals = {m.get("id"): m.get("sum") for m in sums.get(v) or [] if isinstance(m, dict)}
        if all(isinstance(vals.get(i), (int, float)) for i in ii):
            read = vals.get(READ_METRIC)
            ops[v] = {"name": names[v], "n": int(sum(vals[i] for i in ii)), "read": None if read is None else int(read)}
    if len(ops) < len(ids):
        why.append(f"{len(ids) - len(ops)} operator(s) list {LATE_METRIC} and returned no sum{cut}")
    if not ids and not why:
        why.append(f"no operator of the CEP job lists {LATE_METRIC} — no CepOperator runs, or the REST "
                   f"metric fetcher has not reported yet")
    partial = bool(why)
    restarts = next((m.get("value") for m in listed.get("@restarts") or []
                     if isinstance(m, dict) and m.get("id") == "numRestarts"), None)
    try:
        restarts = int(float(restarts))
    except (TypeError, ValueError):
        restarts = None
        why.append("numRestarts not read")
    return {"ops": ops or None, "partial": partial, "restarts": restarts, "why": "; ".join(why)}


def query_cep_late(flink: dict) -> dict:
    """`cep_late` of the CEP job `query_flink` found."""
    job = (flink.get("jobs") or {}).get("ThreatHuntingCEPJob") or {}
    if job.get("state") != "RUNNING":
        return {"ops": None, "why": "the CEP job is not RUNNING"}
    _code, body = _port_forward_get(f"pod/{flink['pod']}", 8081, f"/jobs/{job['jid']}")
    try:
        vertices = json.loads(body).get("vertices") or []
    except ValueError:
        return {"ops": None, "why": f"jobs/{job['jid']} was not read"}
    return cep_late(R.kube, flink["pod"], job["jid"], vertices)


def query_flink() -> dict:
    rc, out, err = R.kube(["get", "pods", "-l", "app=flink,component=jobmanager", "-o",
                           "jsonpath={.items[0].metadata.name}"])
    pod = out.strip()
    if rc != 0 or not pod:
        return {"status": "UNMEASURED", "error": R.first_line(err) or "no Flink JobManager pod"}
    code, body = _port_forward_get(f"pod/{pod}", 8081, "/jobs/overview")
    if code != 200 or not body:
        return {"status": "UNMEASURED", "error": f"JobManager REST HTTP {code or 'unreachable'}"}
    try:
        jobs = json.loads(body).get("jobs") or []
    except ValueError as exc:
        return {"status": "UNMEASURED", "error": str(exc)}
    expected_names = set(FLINK_EXPECTED.values())
    checkpoints: dict[str, dict | None] = {}
    for j in jobs:
        if j.get("state") == "RUNNING" and j.get("name") in expected_names and j.get("jid"):
            jid = str(j["jid"])
            ccode, cbody = _port_forward_get(f"pod/{pod}", 8081, f"/jobs/{jid}/checkpoints")
            try:
                checkpoints[jid] = json.loads(cbody) if ccode == 200 and cbody else None
            except ValueError:
                checkpoints[jid] = None
    return dict(parse_flink_overview(jobs, checkpoints=checkpoints), pod=pod)


def _bridge_health() -> dict | None:
    code, body = _port_forward_get("deploy/cep-iris-bridge", 8080, "/health")
    if code != 200 or not body:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def query_bridge() -> dict:
    """Two reads PAUSE_GAP_S apart: `state_paused` counts every pause since start, so only its growth is a pause."""
    dep = _deploy_status("cep-iris-bridge")
    if dep["status"] != "OK":
        return dep
    first = _bridge_health()
    time.sleep(PAUSE_GAP_S)
    second = _bridge_health()
    if first is None or second is None:
        return {"status": "UNMEASURED", "error": "bridge /health unreadable"}
    return {"status": "OK", "health": second,
            "paused_delta": int(second.get("state_paused") or 0) - int(first.get("state_paused") or 0)}


def diagnose_hops(obs: dict) -> dict:
    """Classify hops 1-6 and name the first broken or unread one."""
    hops: list[dict] = []

    def record(num: int, name: str, status: str, detail: str, fix: str = "") -> None:
        hops.append({"hop": num, "name": name, "status": status, "detail": detail, "fix": fix})

    eval_intake(record, obs.get("intake") or {})
    eval_gateway(record, obs.get("gateway") or {})
    eval_bus(record, obs.get("redpanda") or {}, obs.get("flink") or {})
    eval_storage(record, obs.get("recent") or {}, obs.get("clickhouse") or {}, obs.get("sink") or {},
                 obs.get("gateway") or {}, obs.get("redpanda") or {})
    eval_detections(record, obs.get("flink") or {}, obs.get("hunt_engine") or {},
                    obs.get("redpanda") or {}, obs.get("bridge") or {})
    eval_bridge(record, obs.get("bridge") or {})
    statuses = {h["status"] for h in hops}
    verdict = ("BROKEN" if "FAIL" in statuses else "UNMEASURED" if "UNMEASURED" in statuses
               else "DEGRADED" if statuses & {"WARN", "BLIND"} else "HEALTHY")
    first = next((h for h in hops if h["status"] in ("FAIL", "UNMEASURED")), None)
    return {"verdict": verdict, "first_broken": first, "hops": hops}


def _ns(cmd: str) -> str:
    return cmd.replace("{NS}", R.NS)


def eval_intake(record, intake: dict) -> None:
    name = "Intake"
    if intake.get("deploy_status") == "FAIL":
        record(1, name, "FAIL", "vector-intake is not Ready", _ns("kubectl -n {NS} logs -l app=vector-intake --tail=80 --prefix"))
        return
    if intake.get("status") == "UNMEASURED":
        record(1, name, "UNMEASURED", str(intake.get("error")), _ns("kubectl -n {NS} get pods -l app=vector-intake"))
        return
    c = intake.get("counters") or {}
    rx, acc, ref, disc = (c.get(k, 0) for k in ("received", "accepted", "refused", "discarded_unintentional"))
    detail = f"since pod start, {intake.get('pods')} pod(s): received={rx:.0f}, accepted={acc:.0f}, refused={ref:.0f}"
    if disc > 0:
        record(1, name, "FAIL", f"{detail}, unintended discards={disc:.0f}", "make logs-vector-gw")
    elif rx == 0:
        record(1, name, "WARN", f"{detail}: nothing reached a customer listener (sender target, firewall, certificate name)",
               "make intake-tls-check")
    elif acc == 0 and ref > 0:
        record(1, name, "FAIL", f"{detail}: every event was refused", "make intake-status")
    elif ref > 0:
        record(1, name, "WARN", f"{detail}: some sources are refused", "make intake-status")
    else:
        record(1, name, "OK", detail)


def eval_gateway(record, gw: dict) -> None:
    name = "Normalizer"
    if gw.get("deploy_status") == "FAIL":
        record(2, name, "FAIL", "vector-gateway is not Ready", _ns("kubectl -n {NS} logs -l app=vector-gateway --tail=80 --prefix"))
        return
    if gw.get("status") == "UNMEASURED":
        record(2, name, "UNMEASURED", str(gw.get("error")), "make logs-vector-gw")
        return
    c = gw.get("counters") or {}
    rx, out, unp, dlq, disc = (c.get(k, 0) for k in ("received", "ocsf_out", "unparsed", "dlq", "discarded_unintentional"))
    detail = f"since pod start, {gw.get('pods')} pod(s): received={rx:.0f}, ocsf_out={out:.0f}, unparsed={unp:.0f}, dlq={dlq:.0f}"
    if disc > 0:
        record(2, name, "FAIL", f"{detail}, unintended discards={disc:.0f}", "make logs-vector-gw")
    elif rx > 0 and out == 0 and unp > 0:
        record(2, name, "FAIL", f"{detail}: no event matched a vendor parser", "make logs-unparsed")
    elif rx > 0 and out == 0 and dlq > 0:
        record(2, name, "FAIL", f"{detail}: every event failed its parser", "make logs-dlq")
    elif unp > 0 or dlq > 0:
        record(2, name, "WARN", f"{detail}: some events were not normalised", "make normalisation-health")
    else:
        record(2, name, "OK", detail)


def _flink_empty_verdict(group: str, lag_val: int | None, flink: dict | None) -> tuple[str, str]:
    """Judge an Empty `flink-*` group (KafkaSource assignPartitions) via job state, checkpoints, and lag."""
    if flink is None:
        return "fail", f"{group} Empty (Flink state not read)"
    if flink.get("status") == "UNMEASURED":
        return "unmeasured", f"{group} Empty while Flink {flink.get('error') or 'UNMEASURED'}"
    label = FLINK_GROUP_JOB.get(group, group)
    job = (flink.get("jobs") or {}).get(label)
    if label in (flink.get("missing") or []) or (job is not None and job.get("state") != "RUNNING"):
        state = (job or {}).get("state") or "missing"
        return "fail", f"{group} Empty and {label} {state}"
    cp = (job or {}).get("checkpoint")
    if cp is not None:
        if cp.get("status") == "UNMEASURED":
            return "unmeasured", f"{group}: {label} {cp.get('reason')}"
        if cp.get("status") != "OK":
            return "warn", f"{group}: {label} {cp.get('reason')}"
    if lag_val is None:
        return "unmeasured", f"{group} lag UNMEASURED"
    if lag_val > BUS_LAG_WARN:
        return "warn", f"{group} committed lag={lag_val} (> {BUS_LAG_WARN})"
    return "ok", f"{group} Empty ({label} RUNNING)"


def _classify_bus_groups(groups: dict, allow: set, lag: dict, flink: dict | None) -> tuple[list, list, list, list]:
    dead, unm, warns, flink_ok = [], [], [], []
    for g in sorted(groups):
        st = groups[g]
        lg = lag.get(g)
        if st != "Stable" and g not in allow:
            if g.startswith("flink-") and st == "Empty":
                kind, msg = _flink_empty_verdict(g, lg, flink)
                {"fail": dead, "unmeasured": unm, "warn": warns, "ok": flink_ok}[kind].append(msg)
            else:
                dead.append(f"{g} {st}")
            continue
        if lg is None:
            unm.append(f"{g} lag UNMEASURED")
        elif lg > BUS_LAG_WARN:
            warns.append(f"{g} lag={lg} (> {BUS_LAG_WARN})")
    return dead, unm, warns, flink_ok


def eval_bus(record, bus: dict, flink: dict | None = None) -> None:
    name = "Bus"
    if bus.get("status") == "UNMEASURED":
        record(3, name, "UNMEASURED", str(bus.get("error")), _ns("kubectl -n {NS} get pods -l app.kubernetes.io/name=redpanda"))
        return
    groups = bus.get("groups") or {}
    allow = set(bus.get("allow_empty") or [])
    lag = bus.get("lag") or {}
    hw = bus.get("high_watermarks") or {}
    if not groups:
        record(3, name, "FAIL", "no consumer group exists: nothing has ever read this broker (right after a fresh "
               "bring-up the Flink jobs are not submitted yet)", "make deploy-flink-jobs")
        return
    dead, unm, warns, flink_ok = _classify_bus_groups(groups, allow, lag, flink)
    lags = ", ".join(f"{g}={'UNMEASURED' if lag.get(g) is None else lag[g]}" for g in sorted(groups))
    if dead:
        record(3, name, "FAIL", f"{len(dead)} of {len(groups)} consumer group(s) unhealthy: "
               + ", ".join(dead) + f" (lag: {lags})",
               _ns("kubectl -n {NS} logs deploy/vector-sink --since=5m | grep -i 'SASL authentication failed'; a SASL "
                   "drift is repaired by make deploy-streaming (it writes the broker password from the Secret), then "
                   "restart the consumers; if a Flink job stopped, run make deploy-flink-jobs"))
        return
    if hw.get("soc-events") is None:
        unm.append("soc-events high watermark UNMEASURED")
    if unm:
        record(3, name, "UNMEASURED", f"{'; '.join(unm)} (lag: {lags})",
               _ns("kubectl -n {NS} exec pod/redpanda-0 -c redpanda -- rpk group list"))
        return
    if warns:
        record(3, name, "WARN", f"{'; '.join(warns)} (lag: {lags})", "make debug-all")
        return
    flink_note = f"; {len(flink_ok)} Flink group(s) Empty with job RUNNING" if flink_ok else ""
    record(3, name, "OK", f"{len(groups)} group(s) healthy{flink_note}; lag: {lags}; soc-events hw={hw.get('soc-events')}, "
           f"soc-unparsed hw={hw.get('soc-unparsed')}, soc-dlq hw={hw.get('soc-dlq')}, "
           f"soc-ueba-signals hw={hw.get('soc-ueba-signals')}")


def _sink_loss_detail(disc: float, sink_err: float, fields: list, rx_gap: float = 0) -> str:
    parts = [f"vector-sink dropped {disc:.0f} event(s), errors={sink_err:.0f} since pod start"]
    if rx_gap > 0:
        parts.append(f"received-sent gap={rx_gap:.0f}")
    if fields:
        parts.append(f"rejected fields: {', '.join(fields)}")
    return "; ".join(parts)


def eval_storage(record, hot: dict, ch_res: dict, sink: dict, gw: dict, bus: dict) -> None:
    name = "Stores"
    hot_unread, lake_unread = hot.get("status") == "UNMEASURED", ch_res.get("status") == "UNMEASURED"
    if hot_unread or lake_unread:
        parts = [f"soc.events_recent UNKNOWN: {hot.get('error')}" if hot_unread else
                 f"recent table={int(hot.get('total') or 0)}; "
                 f"{R.recent_arrivals_line(hot.get('arrivals') or [], hot.get('minutes'))}"]
        parts += [f"the lake UNKNOWN: {ch_res.get('error')}"] if lake_unread else [f"lake={int(ch_res.get('total') or 0)}"]
        record(4, name, "UNMEASURED", f"a store could not be read: {'; '.join(parts)}", "make status")
        return
    hot_n, ch_n = int(hot.get("total") or 0), int(ch_res.get("total") or 0)
    counters = sink.get("counters") or {}
    disc = counters.get("discarded_unintentional", 0)
    sink_err = counters.get("errors", 0)
    rx_gap = max(0.0, (counters.get("store_received") or 0) - (counters.get("indexed") or 0))
    fields = sink.get("rejected_fields") or []
    sink_unread = sink.get("status") == "UNMEASURED"
    both = f"recent table={hot_n}, lake={ch_n}; {R.recent_arrivals_line(hot.get('arrivals') or [], hot.get('minutes'))}"
    if hot_n > 0 and ch_n == 0 and (hot.get("in_grace") or 0) > 0:
        record(4, name, "WARN", f"{both}: the newest events are younger than {LAKE_GRACE_S}s, "
               "the lake commits on the Flink checkpoint", "make debug-dataflow (again in two minutes)")
        return
    if hot_n > 0 and ch_n == 0:
        record(4, name, "FAIL", f"{both}: the Flink Iceberg sink is not committing", "make logs-flink")
        return
    if ch_n > 0 and hot_n == 0:
        why = (f"vector-sink metrics UNMEASURED: {sink.get('error')}"
               if sink_unread and disc == 0 and sink_err == 0
               else _sink_loss_detail(disc, sink_err, fields, rx_gap))
        record(4, name, "FAIL", f"{both}: nothing reached soc.events_recent ({why})", "make logs-vector-sink")
        return
    if hot_n == 0 and ch_n == 0:
        _both_empty(record, gw, bus, disc, sink_err, fields, rx_gap)
        return
    if disc > 0 or sink_err > 0:
        record(4, name, "WARN", f"{both}; {_sink_loss_detail(disc, sink_err, fields, rx_gap)}", "make logs-vector-sink")
        return
    if sink_unread:
        record(4, name, "OK", f"{both}; note: vector-sink metrics UNMEASURED ({sink.get('error')})")
        return
    record(4, name, "OK", both)


def _both_empty(record, gw: dict, bus: dict, disc: float, sink_err: float = 0,
                fields: list | None = None, rx_gap: float = 0) -> None:
    out = (gw.get("counters") or {}).get("ocsf_out", 0)
    hw = (bus.get("high_watermarks") or {}).get("soc-events")
    if disc > 0 or sink_err > 0:
        record(4, "Stores", "FAIL",
               f"0 in both stores, {_sink_loss_detail(disc, sink_err, fields or [], rx_gap)}", "make logs-vector-sink")
    elif not out:
        record(4, "Stores", "WARN", "0 matching events in the window: the normalizer sent nothing on", "make intake-status")
    else:
        record(4, "Stores", "FAIL", f"0 matching events in the window although the normalizer sent {out:.0f} "
               f"(soc-events hw={hw})", "make logs-vector-sink; make logs-flink")


def _ueba_note(flink: dict, bus: dict | None = None, bridge: dict | None = None) -> str:
    """Report UEBA warm-up state (`UEBA cold since <time>`) when BehaviorProfileJob has emitted 0 signals."""
    bp = (flink.get("jobs") or {}).get("BehaviorProfileJob") or {}
    if bp.get("state") != "RUNNING":
        return ""
    hw = (bus or {}).get("high_watermarks") or {}
    ueba_hw = hw.get("soc-ueba-signals")
    bridge_rx = ((bridge or {}).get("health") or {}).get("received_by_topic") or {}
    if ueba_hw == 0 or (ueba_hw is None and bridge_rx.get("soc-ueba-signals") == 0):
        since = bp.get("start_time") or "unknown start"
        return f"UEBA cold since {since} (soc-ueba-signals=0; baseline needs 3 observed days / 20 history / 50 system events)"
    if ueba_hw is not None and ueba_hw > 0:
        return f"UEBA warm (soc-ueba-signals hw={ueba_hw})"
    return ""


def _faults_note(bridge: dict | None) -> str:
    """The operational faults the hunts still report (`hunts/operations/`), as the bridge counts them; "" for none."""
    read = (((bridge or {}).get("health") or {}).get("data_path") or {}).get("faults") or {}
    if read.get("error"):
        return f"operational faults UNREAD ({read['error']})"
    n = ", ".join(f"{d}={c}" for d, c in sorted((read.get("open") or {}).items()) if c)
    return f"operational faults open: {n} (soc.hunt_leads, source 'operations', names each)" if n else ""


def late_chains(flink: dict) -> list[str]:
    """`<chain> dropped n of m`, the chains that dropped the largest share first."""
    ops = [o for o in ((flink.get("cep_late") or {}).get("ops") or {}).values() if o["n"]]
    ops.sort(key=lambda o: (-o["n"] / (o["read"] or o["n"]), o["name"]))
    return [f"{o['name'].removeprefix('cep-')} dropped {o['n']} of {'UNKNOWN' if o['read'] is None else o['read']}" for o in ops]


def _late_drops(flink: dict) -> tuple[str, str]:
    """(status, what it means): the CEP drops an event that trails the newest one it has read by more than its window, and
    raises nothing for it, so its silence reads as clean only when it dropped none."""
    late = flink.get("cep_late") or {}
    ops, blind = late.get("ops") or {}, late_chains(flink)
    since = ((flink.get("jobs") or {}).get("ThreatHuntingCEPJob") or {}).get("start_time") or "its start"
    if blind:
        all_of = sum(1 for o in ops.values() if o["n"] and o["n"] == o["read"])
        return "BLIND", (f"CEP BLIND: {len(blind)} of {len(ops)} chains dropped {sum(o['n'] for o in ops.values())} event(s) that "
                         f"arrived too late since {since}, {all_of} of them every event they were handed, so a chain that "
                         f"raised nothing is not clean")
    if not ops or late.get("partial"):
        return "UNMEASURED", f"events the CEP dropped as late UNKNOWN ({late.get('why') or 'not read'}), so its silence is not clean"
    return "OK", f"{len(ops)} CEP chains dropped no late event since {since}"


def eval_detections(record, flink: dict, hunt: dict,
                    bus: dict | None = None, bridge: dict | None = None) -> None:
    name = "Detections"
    if flink.get("status") == "UNMEASURED":
        record(5, name, "UNMEASURED", str(flink.get("error")), "make flink-jobs")
        return
    if flink.get("missing"):
        record(5, name, "FAIL", f"Flink jobs not RUNNING: {', '.join(flink['missing'])}", "make deploy-flink-jobs")
        return
    if hunt.get("status") == "UNMEASURED":
        record(5, name, "UNMEASURED", "hunt-engine could not be read", _ns("kubectl -n {NS} get deploy hunt-engine"))
        return
    if hunt.get("status") == "FAIL":
        record(5, name, "FAIL", "hunt-engine is not Ready", _ns("kubectl -n {NS} logs deploy/hunt-engine --tail=60"))
        return
    ueba = _ueba_note(flink, bus, bridge)
    faults = _faults_note(bridge)
    tail = "".join(f"; {x}" for x in (ueba, faults) if x)
    status, late = _late_drops(flink)
    status = "WARN" if faults and status == "OK" else status
    record(5, name, status, f"Flink 4/4 RUNNING, hunt-engine Ready; {late}{tail}",
           "compare `ingest_ts` with `time` in soc.events_recent: which source delivers late?" if status == "BLIND" else "make flink-jobs")


def eval_bridge(record, bridge: dict) -> None:
    name = "Bridge"
    if bridge.get("status") in ("UNMEASURED", "FAIL"):
        record(6, name, bridge["status"], str(bridge.get("error") or "cep-iris-bridge is not Ready"),
               _ns("kubectl -n {NS} logs deploy/cep-iris-bridge --tail=60"))
        return
    h = bridge.get("health") or {}
    by_topic = ", ".join(f"{t}={n}" for t, n in sorted((h.get("received_by_topic") or {}).items()))
    unmapped = ", ".join(f"{t}={n}" for t, n in sorted((h.get("unmapped_tenant") or {}).items())) or "none"
    if h.get("build_wait") or (bridge.get("paused_delta") or 0) > 0:
        record(6, name, "FAIL", f"paused now (build_wait={h.get('build_wait') or 'none'}, store pauses in "
               f"{PAUSE_GAP_S}s={bridge.get('paused_delta')})", "make bridge-resync")
        return
    record(6, name, "OK", f"received per topic: {by_topic}; escalated={h.get('escalated', 0)}, "
           f"deduped={h.get('deduped', 0)}; held for a tenant with no IRIS customer: {unmapped}")


def collect(tenant: str, host: str, pattern: str, minutes: int, allow_empty: set) -> dict:
    intake = vector_counters("vector-intake")
    intake["deploy_status"] = _deploy_status("vector-intake")["status"]
    gw = vector_counters("vector-gateway")
    gw["deploy_status"] = _deploy_status("vector-gateway")["status"]
    flink = query_flink()
    return {
        "scope": {"tenant": tenant or "ALL", "host": host or "*", "pattern": pattern or "*", "minutes": minutes},
        "intake": intake, "gateway": gw, "sink": vector_counters("vector-sink"),
        "redpanda": query_redpanda(allow_empty),
        "recent": query_recent(tenant, host, pattern, minutes),
        "clickhouse": query_lake(tenant, host, pattern, minutes),
        "flink": dict(flink, cep_late=query_cep_late(flink)),
        "hunt_engine": _deploy_status("hunt-engine"),
        "bridge": query_bridge(),
    }



_SELF_METRICS = "\n".join([
    'vector_component_received_events_total{component_id="customer_webhook",component_kind="source"} 7',
    'vector_component_received_events_total{component_id="vector_metrics",component_kind="source"} 900',
    'vector_component_received_events_total{component_id="tenant_registry_feed",component_kind="source"} 40',
    'vector_component_sent_events_total{component_id="verdict",component_kind="transform",output="accepted"} 5',
    'vector_component_sent_events_total{component_id="verdict",component_kind="transform",output="refused"} 2',
    'vector_component_sent_events_total{component_id="vector_exporter",component_kind="sink"} 800',
    'vector_component_sent_events_total{component_id="normalizer",component_kind="sink"} 5',
])
_SELF_GATEWAY = "\n".join([
    'vector_component_received_events_total{component_id="intake",component_kind="source"} 10',
    'vector_component_sent_events_total{component_id="event_age",component_kind="transform",output="_unmatched"} 10',
    'vector_component_sent_events_total{component_id="redpanda_events",component_kind="sink"} 10',
    'vector_component_sent_events_total{component_id="vendor_router",component_kind="transform",output="_unmatched"} 0',
])


def _component_ids(rel: str) -> set:
    """Every component id declared in one shipped Vector ConfigMap, with each route's outputs as `id.route`."""
    import yaml
    ids = set()
    for doc in yaml.safe_load_all((REPO / rel).read_text(encoding="utf-8")):
        for text in ((doc or {}).get("data") or {}).values() if isinstance(doc, dict) else ():
            cfg = yaml.safe_load(text) if isinstance(text, str) and "sources:" in text else None
            ids |= _ids_of(cfg) if isinstance(cfg, dict) else set()
    return ids


def _ids_of(cfg: dict) -> set:
    ids = set()
    for section in ("sources", "transforms", "sinks"):
        for cid, c in (cfg.get(section) or {}).items():
            ids.add(cid)
            if (c or {}).get("type") == "route":
                ids |= {f"{cid}.{r}" for r in (c.get("route") or {})} | {f"{cid}._unmatched"}
    return ids


def component_problems() -> list[str]:
    bad = []
    for app, spec in COMPONENTS.items():
        have = _component_ids(spec["configmap"])
        for key, ids in spec.items():
            if key == "configmap":
                continue
            for i in ids:
                name = i if isinstance(i, str) else f"{i[0]}.{i[1]}"
                if name not in have:
                    bad.append(f"{app}: counter {key} reads component {name}, which {spec['configmap']} does not declare")
    return bad


def _self_obs() -> dict:
    ok_c = {"received": 100, "accepted": 100, "refused": 0, "forwarded": 100, "discarded_unintentional": 0}
    gw_c = {"received": 100, "ocsf_out": 100, "unparsed": 0, "dlq": 0, "discarded_unintentional": 0}
    return {
        "intake": {"deploy_status": "OK", "status": "OK", "pods": 2, "counters": ok_c},
        "gateway": {"deploy_status": "OK", "status": "OK", "pods": 2, "counters": gw_c},
        "sink": {"status": "OK", "counters": {"discarded_unintentional": 0}},
        "redpanda": {"status": "OK", "groups": {"vector-sink": "Stable"}, "lag": {"vector-sink": 0},
                     "high_watermarks": {"soc-events": 100}},
        "recent": {"status": "OK", "total": 100, "in_grace": 0, "minutes": 60,
                   "arrivals": [{"tenant_id": "lab", "newest": "2026-12-14 09:00:00.000000", "age_s": 12, "in_window": 100}]},
        "clickhouse": {"status": "OK", "total": 100},
        "flink": {"status": "OK", "missing": [], "cep_late": {"ops": {"v1": {"name": "cep-A", "n": 0, "read": 9}}, "why": ""}},
        "hunt_engine": {"status": "OK"},
        "bridge": {"status": "OK", "paused_delta": 0, "health": {"build_wait": None, "state_paused": 3}},
    }


def _with(obs: dict, key: str, **over) -> dict:
    out = json.loads(json.dumps(obs))
    if "counters" in over:
        out[key]["counters"].update(over.pop("counters"))
    out[key].update(over)
    return out


def _self_cases() -> list:
    b = _self_obs()
    return [
        ("healthy", b, "HEALTHY", None),
        ("store unread", _with(b, "clickhouse", status="UNMEASURED", error="down"), "UNMEASURED", 4),
        ("one replica unread", _with(b, "intake", status="UNMEASURED", error="1 of 2"), "UNMEASURED", 1),
        ("every event refused", _with(b, "intake", counters={"accepted": 0, "refused": 5}), "BROKEN", 1),
        ("some refused", _with(b, "intake", counters={"refused": 3}), "DEGRADED", None),
        ("no vendor parser", _with(b, "gateway", counters={"ocsf_out": 0, "unparsed": 5}), "BROKEN", 2),
        ("group Empty", _with(b, "redpanda", groups={"vector-sink": "Empty"}), "BROKEN", 3),
        ("group Empty, allowed", _with(b, "redpanda", groups={"vector-sink": "Empty"}, allow_empty=["vector-sink"]),
         "HEALTHY", None),
        ("no group at all", _with(b, "redpanda", groups={}), "BROKEN", 3),
        ("sink drop", _with(_with(b, "recent", total=0, arrivals=[]), "clickhouse", total=10), "BROKEN", 4),
        ("recent table unread", _with(b, "recent", status="UNMEASURED", error="Code: 60. Unknown table"), "UNMEASURED", 4),
        ("partial sink drop", _with(b, "sink", counters={"discarded_unintentional": 50}), "DEGRADED", None),
        ("partial sink errors", _with(b, "sink", counters={"errors": 2}), "DEGRADED", None),
        ("sink unread with both stores up", _with(b, "sink", status="UNMEASURED", error="port-forward refused"),
         "HEALTHY", None),
        ("lake stall", _with(b, "clickhouse", total=0), "BROKEN", 4),
        ("lake within grace", _with(_with(b, "clickhouse", total=0), "recent", in_grace=4), "DEGRADED", None),
        ("flink job missing", _with(b, "flink", status="FAIL", missing=["OCSFIcebergSinkJob"]), "BROKEN", 5),
        ("the CEP dropped late events", _with(b, "flink", cep_late={"ops": {"v1": {"name": "cep-A", "n": 9, "read": 9}}}), "DEGRADED", None),
        ("the CEP's late drops unread", _with(b, "flink", cep_late={"ops": None, "why": "exec refused"}), "UNMEASURED", 5),
        ("some chains' late drops unread", _with(b, "flink", cep_late={
            "ops": {"v1": {"name": "cep-A", "n": 0, "read": 9}}, "partial": True, "why": "1 of 2"}), "UNMEASURED", 5),
        ("bridge waits on a build", _with(b, "bridge", health={"build_wait": "iris-mcp on another build"}), "BROKEN", 6),
        ("bridge paused once, long ago", _with(b, "bridge", paused_delta=0, health={"state_paused": 9}), "HEALTHY", None),
        ("bridge pausing now", _with(b, "bridge", paused_delta=2), "BROKEN", 6),
        ("flink Empty while RUNNING", _with(
            _with(b, "redpanda", groups={"vector-sink": "Stable", "flink-cep-hunter": "Empty"},
                  lag={"vector-sink": 0, "flink-cep-hunter": 67}),
            "flink", jobs={"ThreatHuntingCEPJob": {
                "jid": "j1", "state": "RUNNING", "start_time": "2026-11-29T09:27:35Z",
                "checkpoint": {"status": "OK", "healthy": True, "age_s": 12.0},
            }}), "HEALTHY", None),
        ("flink Empty while job missing", _with(
            _with(b, "redpanda", groups={"vector-sink": "Stable", "flink-cep-hunter": "Empty"},
                  lag={"vector-sink": 0, "flink-cep-hunter": 67}),
            "flink", status="FAIL", missing=["ThreatHuntingCEPJob"]), "BROKEN", 3),
        ("flink Empty while checkpoint failed", _with(
            _with(b, "redpanda", groups={"vector-sink": "Stable", "flink-cep-hunter": "Empty"},
                  lag={"vector-sink": 0, "flink-cep-hunter": 67}),
            "flink", jobs={"ThreatHuntingCEPJob": {
                "jid": "j1", "state": "RUNNING", "start_time": "2026-11-29T09:27:35Z",
                "checkpoint": {"status": "WARN", "healthy": False, "reason": "latest checkpoint failed"},
            }}), "DEGRADED", None),
        ("flink Empty while Flink UNMEASURED", _with(
            _with(b, "redpanda", groups={"vector-sink": "Stable", "flink-cep-hunter": "Empty"},
                  lag={"vector-sink": 0, "flink-cep-hunter": 67}),
            "flink", status="UNMEASURED", error="JobManager unreachable"), "UNMEASURED", 3),
        ("lag UNMEASURED", _with(b, "redpanda", lag={"vector-sink": None}), "UNMEASURED", 3),
        ("soc-events watermark UNMEASURED", _with(b, "redpanda", high_watermarks={"soc-events": None}), "UNMEASURED", 3),
        ("bus lag above threshold", _with(b, "redpanda", lag={"vector-sink": BUS_LAG_WARN + 50}), "DEGRADED", None),
        ("flink lag above threshold", _with(
            _with(b, "redpanda", groups={"vector-sink": "Stable", "flink-ueba": "Empty"},
                  lag={"vector-sink": 0, "flink-ueba": BUS_LAG_WARN + 1}),
            "flink", jobs={"BehaviorProfileJob": {"jid": "j4", "state": "RUNNING", "start_time": "2026-11-29T09:28:03Z"}}),
         "DEGRADED", None),
    ]


def _recent_problems(base: dict) -> list[str]:
    """The recent-events read: its SQL names the table and the window, and hop 4 says what arrived and when."""
    bad = []
    sql = R.recent_arrivals_sql("o'x", 15)
    if "FROM soc.events_recent" not in sql or "tenant_id = 'o\\'x'" not in sql or "INTERVAL 15 MINUTE" not in sql:
        bad.append(f"the arrivals query does not read soc.events_recent per tenant over the window: {sql}")
    ok = diagnose_hops(base)["hops"][3]["detail"]
    if "lab 2026-12-14 09:00:00.000000 (12s ago, 100 in the last 60m)" not in ok:
        bad.append(f"hop 4 does not report the newest arrival per tenant: {ok}")
    empty = diagnose_hops(_with(base, "recent", arrivals=[]))["hops"][3]["detail"]
    if "holds no row" not in empty:
        bad.append(f"hop 4 does not say the recent table holds nothing: {empty}")
    unread = diagnose_hops(_with(base, "recent", status="UNMEASURED", error="timed out after 20s"))["hops"][3]
    if unread["status"] != "UNMEASURED" or "soc.events_recent UNKNOWN" not in unread["detail"]:
        bad.append(f"an unread recent table is not UNKNOWN: {unread}")
    lake = diagnose_hops(_with(base, "clickhouse", status="UNMEASURED", error="timed out after 60s"))["hops"][3]
    if lake["status"] != "UNMEASURED" or "the lake UNKNOWN" not in lake["detail"] or "recent table=100" not in lake["detail"] \
            or "12s ago" not in lake["detail"]:
        bad.append(f"an unread lake drops the recent table's own reading: {lake}")
    return bad


_SELF_SINK_METRICS = "\n".join([
    'vector_component_received_events_total{component_id="kafka_in",component_kind="source"} 20234',
    'vector_component_received_events_total{component_id="hot_store",component_kind="sink"} 20476',
    'vector_component_sent_events_total{component_id="hot_store",component_kind="sink"} 17556',
    'vector_component_discarded_events_total{component_id="hot_store",component_kind="sink",intentional="false"} 959',
    'vector_component_errors_total{component_id="hot_store",component_kind="sink",error_type="request_failed",stage="sending"} 2',
])
_SELF_SINK_LOG = (
    '2026-12-01T11:24:57.74Z ERROR sink{component_id=opensearch}: vector::sinks::elasticsearch::service: '
    'Response contained errors. error_code="http_response_200" response=Response { status: 200, '
    'body: b"{\\"errors\\":true,\\"items\\":[{\\"index\\":{\\"status\\":400,\\"error\\":{\\"type\\":'
    '\\"mapper_parsing_exception\\",\\"reason\\":\\"Could not dynamically add mapping for field '
    '[app.kubernetes.io/component]. Existing mapping for [requestObject.metadata.labels.app] must be '
    'of type object but found [text].\\"}}}]}" }\n'
    '2026-12-01T11:24:57.76Z ERROR sink{component_id=opensearch}: vector_common::internal_event::'
    'component_events_dropped: Events dropped intentional=false count=995 reason="Service call failed."\n'
)


def _sink_check_problems(base: dict) -> list[str]:
    bad: list[str] = []
    sk = parse_vector_metrics(_SELF_SINK_METRICS, "vector-sink")
    if (sk["indexed"], sk["discarded_unintentional"], sk["errors"], sk["store_received"]) != (17556, 959, 2, 20476):
        bad.append(f"sink metrics parsed wrongly: {sk}")
    partial = diagnose_hops(_with(base, "sink", counters={"discarded_unintentional": 959, "errors": 2},
                                  rejected_fields=["app.kubernetes.io/component", "requestObject.metadata.labels.app"]))
    hop4 = partial["hops"][3]
    if hop4["status"] != "WARN" or "since pod start" not in hop4["detail"] or "959" not in hop4["detail"] or \
            "app.kubernetes.io/component" not in hop4["detail"] or hop4["fix"] != "make logs-vector-sink":
        bad.append(f"eval_storage hid partial sink drops: {hop4}")
    unread_hop4 = diagnose_hops(_with(base, "sink", status="UNMEASURED", error="port-forward refused"))["hops"][3]
    if unread_hop4["status"] != "OK" or "UNMEASURED" not in unread_hop4["detail"]:
        bad.append(f"eval_storage mishandled unread sink: {unread_hop4}")
    info = R.parse_sink_logs(_SELF_SINK_LOG)
    if info["effective_dropped"] != 995 or info["errors"] < 1 or \
            "app.kubernetes.io/component" not in info["rejected_fields"] or \
            "requestObject.metadata.labels.app" not in info["rejected_fields"]:
        bad.append(f"sink log parser missed fields/drops: {info}")
    return bad


def _bus_flink_check_problems(base: dict) -> list[str]:
    bad: list[str] = []
    now_ms = 1795948100000.0
    jobs = [
        {"jid": "j0", "name": "BehaviorProfileJob", "start-time": 1795944483442, "state": "RUNNING"},
        {"jid": "j1", "name": "ThreatScoreJob", "start-time": 1795944469945, "state": "RUNNING"},
        {"jid": "j2", "name": "ThreatHuntingCEPJob", "start-time": 1795944455941, "state": "RUNNING"},
        {"jid": "j3", "name": "insert-into_aletheia.soc.events", "start-time": 1795944441522, "state": "RUNNING"},
    ]
    cps = {j["jid"]: {"counts": {"completed": 10, "failed": 0},
                      "latest": {"completed": {"latest_ack_timestamp": now_ms - 15000}}} for j in jobs}
    flink = parse_flink_overview(jobs, checkpoints=cps, now_ms=now_ms)
    groups = {
        "cep-iris-bridge": "Stable", "cep-iris-bridge-ueba": "Stable",
        "flink-cep-hunter": "Empty", "flink-iceberg-sink-ceph": "Empty",
        "flink-threat-score": "Empty", "flink-ueba": "Empty",
        "vector-sink-clickhouse": "Stable",
    }
    lag = {"cep-iris-bridge": 0, "cep-iris-bridge-ueba": 0, "flink-cep-hunter": 67,
           "flink-iceberg-sink-ceph": 80, "flink-threat-score": 0, "flink-ueba": 56,
           "vector-sink-clickhouse": 34}
    snap = _with(_with(base, "flink", **flink), "redpanda", groups=groups, lag=lag,
                 high_watermarks={"soc-events": 20133, "soc-unparsed": 0, "soc-dlq": 0, "soc-ueba-signals": 0})
    diag = diagnose_hops(snap)
    if diag["verdict"] != "HEALTHY" or diag["hops"][2]["status"] != "OK":
        bad.append(f"running Flink Empty snapshot should be HEALTHY/OK: {diag['hops'][2]}")
    if "UEBA cold since 2026-11-29T09:28:03Z" not in diag["hops"][4]["detail"]:
        bad.append(f"Hop 5 missing UEBA cold since timestamp: {diag['hops'][4]}")
    stale = _eval_flink_checkpoint({"counts": {"completed": 3},
                                    "latest": {"completed": {"latest_ack_timestamp": now_ms - 900000}}}, 0, now_ms)
    failed = _eval_flink_checkpoint({"counts": {"completed": 3, "failed": 1},
                                     "latest": {"completed": {"latest_ack_timestamp": 100},
                                                "failed": {"failure_timestamp": 200}}}, 0, now_ms)
    if stale["status"] != "WARN" or failed["status"] != "WARN":
        bad.append(f"checkpoint health failed to catch stale/failed: stale={stale}, failed={failed}")
    return bad


def run_self_check() -> int:
    bad = component_problems()
    got = parse_vector_metrics(_SELF_METRICS, "vector-intake")
    if (got["received"], got["accepted"], got["refused"], got["forwarded"]) != (7, 5, 2, 5):
        bad.append(f"intake counters read wrongly (internal_metrics, the registry feed or the exporter counted?): {got}")
    gw = parse_vector_metrics(_SELF_GATEWAY, "vector-gateway")
    if gw["unparsed"] != 0 or gw["ocsf_out"] != 10:
        bad.append(f"the normalizer's event_age._unmatched (normal traffic) was counted as unparsed: {gw}")
    if parse_group_list("BROKER GROUP STATE\n0 vector-sink Stable\n0 flink-cep Empty\n") != \
            {"vector-sink": "Stable", "flink-cep": "Empty"}:
        bad.append("rpk group list is not read as group → state")
    if parse_total_lag("GROUP x\nSTATE Stable\nTOTAL-LAG 42\n") != 42 or parse_total_lag("nothing") is not None:
        bad.append("rpk group describe's TOTAL-LAG is not read, or a missing one reads as a number")
    bad += _recent_problems(_self_obs())
    bad += _sink_check_problems(_self_obs())
    bad += _bus_flink_check_problems(_self_obs())
    for label, obs, want, hop in _self_cases():
        res = diagnose_hops(obs)
        got_hop = (res["first_broken"] or {}).get("hop")
        if res["verdict"] != want or got_hop != hop:
            bad.append(f"{label}: verdict {res['verdict']} at hop {got_hop}, want {want} at hop {hop}")
    for b in bad:
        print(f"  ✗ debug-dataflow self-check: {b}")
    if bad:
        return 2
    print(f"  ✓ debug-dataflow self-check OK ({len(_self_cases())} diagnoses, the counters by component id, and every "
          f"component id read exists in the shipped Vector configs)")
    return 0


def print_report(obs: dict, diag: dict) -> None:
    sc = obs["scope"]
    print(f"═══ DATA-FLOW · tenant={sc['tenant']} host={sc['host']} pattern={sc['pattern']} window={sc['minutes']}m ═══")
    for h in diag["hops"]:
        print(f"  Hop {h['hop']} [{h['status']:10s}] {h['name']:10s} — {h['detail']}")
        if h["status"] == "BLIND":
            print("".join(f"          {c}\n" for c in late_chains(obs["flink"])), end="")
    print(f"\nVerdict: {diag['verdict']}")
    fb = diag.get("first_broken")
    if fb:
        print(f"First broken or unread hop: {fb['hop']} ({fb['name']}) — {fb['detail']}")
        if fb.get("fix"):
            print(f"Next: {fb['fix']}")
    print("A source sends and nothing lands for its tenant: make intake-status. The full dump: make debug-all > debug.txt")


def consumers_only(allow_empty: set) -> int:
    hops: list[dict] = []
    eval_bus(lambda *a: hops.append({"status": a[2], "detail": a[3], "fix": a[4] if len(a) > 4 else ""}),
             query_redpanda(allow_empty), query_flink())
    h = hops[0]
    print(f"  [{h['status']}] {h['detail']}")
    if h["fix"] and h["status"] != "OK":
        print(f"  next: {h['fix']}")
    return {"OK": 0, "FAIL": 1, "WARN": 1}.get(h["status"], 2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Hop-by-hop data-flow debugger for Aletheia SOC")
    ap.add_argument("--tenant", default=os.getenv("TENANT", "").strip())
    ap.add_argument("--host", default=os.getenv("HOST", "").strip())
    ap.add_argument("--pattern", default=os.getenv("PATTERN", "").strip())
    ap.add_argument("--minutes", type=int, default=int(os.getenv("MINUTES") or "60"))
    ap.add_argument("--allow-empty", default=os.getenv("ALLOW_EMPTY", ""),
                    help="consumer groups idle on purpose, comma-separated")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--consumers", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        return run_self_check()
    allow = {g.strip() for g in args.allow_empty.split(",") if g.strip()}
    if args.consumers:
        return consumers_only(allow)
    if args.tenant and not TENANT_RE.fullmatch(args.tenant):
        print(f"  ✗ invalid TENANT={args.tenant!r}", file=sys.stderr)
        return 2
    if not 1 <= args.minutes <= 10080:
        print(f"  ✗ MINUTES={args.minutes} must be between 1 and 10080", file=sys.stderr)
        return 2
    obs = collect(args.tenant, args.host, args.pattern, args.minutes, allow)
    diag = diagnose_hops(obs)
    if args.json:
        print(json.dumps({"scope": obs["scope"], "diagnosis": diag, "cep_late": obs["flink"]["cep_late"]}, indent=2))
    else:
        print_report(obs, diag)
    if not args.strict:
        return 0
    return {"HEALTHY": 0, "UNMEASURED": 2}.get(diag["verdict"], 1)


if __name__ == "__main__":
    sys.exit(main())
