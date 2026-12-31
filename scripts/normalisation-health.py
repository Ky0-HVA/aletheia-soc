#!/usr/bin/env python3
"""Normalisation health and detection coverage, read from the running platform.

    make normalisation-health [TENANT=<t>] [DAYS=7] [RUN=<marker>] [OUT=<file>] [JSON=1] [STRICT=1]
    make debug-all prints it as §16c.

The repository's normalisation contract check holds each mapper to it on the simulator's records, offline. This reads what
the lab holds. Per tenant and control (`source_systems.NORMALISATION`, the control named by `device_vendor` and
`device_product`):
  * events, the last one received, the share of events filling each column the contract declares a source for, and any
    column filled where the contract says the source cannot carry it;
  * soc-unparsed and soc-dlq records (a record names its tenant, its vendor and what the gateway wrote about it);
  * lake rows minus rows of the recent-events table (ClickHouse soc.events_recent, vector-sink's; 7 days by arrival)
    over one arrival window with identical whole-second bounds: above 0 the table is short (a refused batch, a lake row
    a redeploy wrote twice), below 0 the lake is short. The table is counted by its merge key, so a replayed record
    not yet merged counts once. The reading keeps the names `index` (the
    reader) and `lake_minus_index` (per control) that other tools read. Beside it,
    the sink's own counters, whose DISCARDED is whole batches since the pod started: an upper bound, and no tenant or
    control;
  * the recent-events table's newest arrival per tenant and its rows of the last FRESH_MIN minutes (default 15,
    NORMALISATION_FRESH_MIN): whether events are arriving now, which the window above (ending SETTLE_S ago) cannot say;
  * a control of the contract with no event in the window is NAMED, with the last day soc.source_coverage saw it.

The coverage matrix is each detection against the tenant's rows. What a detection reads comes from its own definition:
a hunt's SQL (its class_uid and rule_id literals OR-ed, wider than an AND of the two; else the raw fields and columns
its WHERE names; a rollup table it reads), a CEP rule's steps. The anomaly detectors and the pre-packaged Sigma log
types ran in OpenSearch and are n/a, by name. A cell reads
  ok          rows of what it reads, and each column it selects on is filled on some of them;
  partial     rows, and a column it selects on is never filled on them (named);
  blind       rows, and every column it selects on is never filled: nothing can match;
  missing     no row: the source is not collected, or that kind of record did not occur in the window;
  n/a         out of the hunt's declared tenants, or a composite of other detections;
  not wired   parsed and deliberately not wired (`status: deprecated`);
  UNMEASURED  the read failed, or its definition did not say what it reads.

Unreadable is UNMEASURED with its reason, never 0. No tenant declares which sources it owns, so a silent control and a
missing detection are stated, not judged; `blind` is. Counts, vendor names and detection ids only: no log value.

Scope. By default every tenant's rows that ARRIVED in the last DAYS days (every source) up to SETTLE_S
ago, so a row on its way to one store is not read as lost. RUN= narrows to rows whose raw holds that marker token
(the smoke test's run id, for one).

Exit. 0 a completed read, whatever its verdict (CLEAN, GAPS, UNMEASURED); STRICT=1 makes GAPS 1 and UNMEASURED 4. 2 a
refused argument. --check is the offline gate: 1 when a detection does not say what it reads.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "python"))
sys.path.insert(0, str(REPO / "scripts"))
import agent_reader as R  # noqa: E402

from _common.lake_schema import EVENT_COLUMNS                                    # noqa: E402
from agents import source_systems as SS                                          # noqa: E402
from _common import run_marker as X                                             # noqa: E402

NS = os.getenv("NS") or "aletheia"
KUBECTL = shlex.split(os.getenv("KUBECTL") or "kubectl")
LATEST = REPO / ".aletheia-out" / "normalisation" / "latest.json"
READ_S = int(os.getenv("NORMALISATION_READ_S") or 300)
SETTLE_S = 600
FRESH_MIN = int(os.getenv("NORMALISATION_FRESH_MIN") or 15)
DAYS = 7
HUNTS = REPO / "hunts"
REGISTRY = REPO / "detections" / "registry.yaml"
CEP_RULES = REPO / "flink-jobs" / "src" / "main" / "resources" / "cep-rules.yaml"
TENANT_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,62}$")
_LABEL = re.compile(r"^[A-Za-z0-9_.:/-]{1,48}$")
_NOT_A_SOURCE = frozenset({"tenant_id", "org_id", "event_id", "time", "category_uid", "class_uid", "activity_id",
                           "severity_id", "rule_id", "rule_description", "raw", "metadata", "ingest_ts"})
_COLUMNS = frozenset(EVENT_COLUMNS) - _NOT_A_SOURCE
_ENTITY_COLUMNS = frozenset({"hostname", "user_name", "user_key", "user_key_basis", "src_ip", "dst_ip", "device_ip",
                             "device_name", "actor_user", "target_user", "src_hostname", "dst_hostname"})
_SHORT = {"hostname": "host", "device_name": "devname", "device_ip": "devip", "actor_uid": "actor", "target_uid": "target",
          "session_id": "sess", "session_issuer": "issuer", "logon_type": "logon", "user_key": "ukey"}
_STORE_DAY = {"soc.network_pairs_daily": "day", "soc.entity_nodes": "last_seen", "soc.ip_bindings": "day"}
_GONE = {"anomaly": "its anomaly detector ran in OpenSearch, which was removed: nothing runs it",
         "sigma": "its pre-packaged Sigma log type ran in OpenSearch Security Analytics, which was removed"}
UEBA_CLASSES = (3002, 2004, 1007)
CELLS = {"ok": "ok", "partial": "part", "blind": "BLIND", "missing": "MISS", "n/a": "n/a", "not wired": "off",
         "UNMEASURED": "UNM"}


class Unread(Exception):
    """A source that did not answer. The message says why, and the reading says UNMEASURED."""


def _cause(text: str) -> str:
    """The line of ClickHouse's or kubectl's answer that names the fault; the statement it echoes stays out."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    code = next((ln for ln in lines if re.search(r"\bCode: \d+", ln)), None)
    return re.split(r"\.?\s*(?:In scope|While processing)\b", re.sub(r"\s*\(version [^)]*\)", "",
                                                                      code or (lines[-1] if lines else "no output")))[0]


def kube(args: list, stdin: str | None = None, clock: int = READ_S) -> tuple:
    try:
        r = subprocess.run(KUBECTL + ["-n", NS, *args], input=stdin, capture_output=True, text=True, timeout=clock)
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {clock}s"
    except OSError as e:
        return 127, "", f"{type(e).__name__}: {e}"


def ch(sql: str) -> list:
    """Rows of one statement, sent on stdin: a coverage statement is long for an argv entry."""
    rc, out, err = kube(["exec", "-i", "deploy/clickhouse", "--", "clickhouse-client", "--multiquery"],
                        stdin=sql + " FORMAT JSONEachRow")
    if rc:
        raise Unread(f"clickhouse-client rc {rc}: {_cause(err or out)}")
    rows = []
    for line in out.splitlines():
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                raise Unread("an unparseable ClickHouse row") from None
    return rows


def _realtime_rules() -> dict:
    """{registry id: compiled rule} of the rules raised in real time (`scripts/sigma_predicate.py`)."""
    sys.path.insert(0, str(REPO / "scripts"))
    import sigma_predicate
    return sigma_predicate.realtime_rules()


def _rule_fields(node) -> set:
    """The lake columns a compiled Sigma predicate reads (`computer` is the host's name)."""
    if isinstance(node, dict):
        if "field" in node:
            return {"hostname" if node["field"] == "computer" else node["field"]}
        return set().union(*(_rule_fields(v) for v in node.values()))
    if isinstance(node, list):
        return set().union(*(_rule_fields(v) for v in node)) if node else set()
    return set()


def _filled(col: str) -> str:
    return f"ifNull(toString({col}), '') NOT IN ('', '0', '[]')"


def _quote(v) -> str:
    return "'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'"


_STRING = re.compile(r"'(?:[^'\\]|\\.|'')*'")
_RULE_FORMS = (r"\brule_id\s*=\s*'(?:[^'\\]|\\.|'')*'", r"\brule_id\s+I?LIKE\s*'(?:[^'\\]|\\.|'')*'",
               r"\brule_id\s+IN\s*\([^)]*\)", r"\bmatch\(\s*rule_id\s*,\s*'(?:[^'\\]|\\.|'')*'\s*\)",
               r"\bstartsWith\(\s*rule_id\s*,\s*'(?:[^'\\]|\\.|'')*'\s*\)")
_RAW_NAMED = re.compile(r"JSONExtractString\(\s*raw\s*,\s*'aletheia'\s*,\s*'(?:vendor|product)'\s*\)\s*"
                        r"(?:=\s*'[^']*'|IN\s*\([^)]*\))")
_RAW_KEY = re.compile(r"JSONExtractString\(\s*raw\s*,\s*('[^']+'(?:\s*,\s*'[^']+')*)\s*\)")
_WHERE = re.compile(r"\bWHERE\b(.*?)(?=\bGROUP\s+BY\b|\bHAVING\b|\bORDER\s+BY\b|\bLIMIT\b|\bUNION\b|\bSETTINGS\b|\Z)",
                    re.S | re.I)


def _code(sql: str) -> str:
    """The SQL without its comments: `--` inside a string (a command-line flag) is no comment."""
    return re.sub(r"'(?:[^'\\]|\\.|'')*'|--[^\n]*", lambda m: m.group(0) if m.group(0)[0] == "'" else "", sql or "")


def hunt_source(sql: str) -> dict:
    """{steps, stores} of a hunt's SQL: `stores` the rollup tables it reads, `steps` one [{clauses, columns}] when it
    reads the lake as well. A hunt may select on an alias of its SELECT list, so every column it names counts, but for
    an entity column, which most hunts only report: that counts where a WHERE names it."""
    code = _code(sql)
    bare = re.sub(r"\{\{.*?\}\}", " ", _STRING.sub("''", code))
    tables = set(re.findall(r"\bsoc\.[a-z_]+", bare))
    stores = sorted(tables - {"soc.events_all"})
    if stores and "soc.events_all" not in tables:
        return {"stores": stores, "steps": []}
    classes = sorted({int(n) for m in re.finditer(r"\bclass_uid\s*(?:=\s*|IN\s*\(\s*)([0-9][0-9,\s]*)", code, re.I)
                      for n in re.findall(r"\d+", m.group(1))})
    clauses = [f"class_uid IN ({', '.join(map(str, classes))})"] if classes else []
    for form in _RULE_FORMS:
        clauses += [m.group(0) for m in re.finditer(form, code, re.I)
                    if not re.search(r"\bNOT\s*\(?\s*$", code[:m.start()], re.I)]
    clauses += [m.group(0) for m in _RAW_NAMED.finditer(code)]
    named = set(re.findall(r"\b[a-z_]+\b", bare))
    in_where = set(re.findall(r"\b[a-z_]+\b", " ".join(_WHERE.findall(bare))))
    columns = sorted(_COLUMNS & ((named - _ENTITY_COLUMNS) | in_where))
    if not clauses:
        clauses = [_filled(c) for c in columns]
        clauses += [f"JSONHas(raw, {k})" for k in dict.fromkeys(m.group(1) for m in _RAW_KEY.finditer(code))
                    if not k.startswith("'aletheia'")]
    return {"stores": stores, "steps": [{"clauses": clauses, "columns": columns}] if clauses else []}


_CEP_FIELD_ALIASES = {"target_endpoint": ("dst_ip", "dst_hostname", "hostname")}


def _expand_cep_field(name) -> list[str]:
    f = str(name or "").strip()
    return list(_CEP_FIELD_ALIASES.get(f, (f,))) if f else []


def _cep_step(where) -> tuple:
    """(SQL or "", columns) of one CEP `where`: the conditions that select a kind of record are the source, what a
    condition asks of a value (`field_in`) only needs its column filled."""
    if not isinstance(where, dict):
        return "", []
    parts, cols = [], []
    for k, v in where.items():
        if k in ("all_of", "any_of"):
            subs = [_cep_step(x) for x in v or []]
            inner = [s for s, _c in subs if s]
            cols += [c for _s, cs in subs for c in cs]
            if inner:
                parts.append("(" + (" AND " if k == "all_of" else " OR ").join(inner) + ")")
        elif k == "rule_id_prefix":
            parts.append(f"startsWith(rule_id, {_quote(v)})")
        elif k == "rule_id_equals":
            parts.append(f"rule_id = {_quote(v)}")
        elif k == "class_uid_equals":
            parts.append(f"class_uid = {int(v)}")
        elif k == "severity_id_gte":
            parts.append(f"severity_id >= {int(v)}")
        elif k == "raw_equals" and isinstance(v, dict):
            path = ", ".join(_quote(p) for p in str(v.get("path") or "").split("."))
            parts.append(f"JSONExtractString(raw, {path}) = {_quote(v.get('value'))}")
        elif k == "field_not_empty":
            cols.extend(_expand_cep_field(v))
        elif k == "field_not_in_prior":
            if isinstance(v, dict):
                cols.extend(_expand_cep_field(v.get("field")))
                cols.extend(_expand_cep_field(v.get("prior_field")))
            else:
                cols.extend(_expand_cep_field(v))
        elif isinstance(v, dict) and v.get("field"):
            cols.extend(_expand_cep_field(v["field"]))
            cols.extend(_expand_cep_field(v.get("prior_field")))
        elif k in ("user_name_equals", "user_name_in"):
            cols.append("user_name")
    return " AND ".join(parts), list(dict.fromkeys(c for c in cols if c in _COLUMNS))


def detections() -> list:
    """Every detection: {id, engine, wired, tenants, steps, stores, not_applicable, unread}. `tenants` is None for all;
    `unread` says why its definition does not tell what it reads."""
    out = []
    for f in sorted(HUNTS.rglob("*.yaml")):
        if f.name.startswith("_"):
            continue
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        src = hunt_source(str(doc.get("sql") or ""))
        tenants = [str(t) for t in doc.get("tenants") or ["all"]]
        out.append({"id": str(doc.get("name") or f.stem), "engine": "hunt", "wired": True,
                    "tenants": None if "all" in tenants else tenants, **src, "not_applicable": "",
                    "unread": "" if src["steps"] or src["stores"] else "its SQL names no class, rule, column or table"})
    cep = {r.get("name"): r for r in (yaml.safe_load(CEP_RULES.read_text(encoding="utf-8")) or {}).get("rules") or []}
    for d in (yaml.safe_load(REGISTRY.read_text(encoding="utf-8")) or {}).get("detections") or []:
        did, engine = str(d.get("id")), str(d.get("engine"))
        row = {"id": did, "engine": engine, "wired": d.get("status") != "deprecated", "tenants": None, "steps": [],
               "stores": [], "not_applicable": "", "unread": ""}
        if engine == "cep":
            steps = []
            for s in (cep.get(did) or {}).get("steps") or []:
                clause, cols = _cep_step(s.get("where"))
                steps.append({"clauses": [clause] if clause else [_filled(c) for c in cols], "columns": cols})
            row["steps"] = [s for s in steps if s["clauses"]]
            row["unread"] = "" if row["steps"] else "no such rule in cep-rules.yaml, or its steps select nothing"
        elif engine in _GONE:
            row["not_applicable"] = _GONE[engine]
        elif engine == "ueba":
            row["steps"] = [{"clauses": [f"class_uid IN ({', '.join(map(str, UEBA_CLASSES))})"], "columns": []}]
        elif engine == "sigma_realtime":
            rule = _realtime_rules().get(did)
            if rule is None:
                row["unread"] = "no rule of sigma/rules is raised as this detection (sigma-compile `realtime`)"
            else:
                gate = rule.get("gate") or {}
                clauses = [f"{k} IN ({', '.join(_quote(v) if k == 'rule_id' else str(int(v)) for v in gate[k])})"
                           for k in ("class_uid", "activity_id", "rule_id") if gate.get(k)]
                if gate.get("rule_id_prefix"):
                    clauses.append(f"startsWith(rule_id, {_quote(gate['rule_id_prefix'])})")
                cols = sorted(_rule_fields(rule.get("match")))
                row["steps"] = [{"clauses": [" AND ".join(clauses + [_filled(c) for c in cols])], "columns": cols}]
        elif engine == "threat_score":
            row["not_applicable"] = "a composite of other detections' scores: no log source of its own"
        else:
            row["unread"] = f"no rule says what engine `{engine}` reads"
        out.append(row)
    return out


def _stamp(t: dt.datetime) -> str:
    """Whole seconds in UTC: every store of one reading is counted over the same bounds."""
    return (t.astimezone(dt.timezone.utc) if t.tzinfo else t).strftime("%Y-%m-%d %H:%M:%S")


def arrival_where(since: dt.datetime, until: dt.datetime, tenant: str, run: str) -> str:
    where = f"WHERE ingest_ts >= toDateTime64('{_stamp(since)}', 3, 'UTC') AND ingest_ts < toDateTime64('{_stamp(until)}', 3, 'UTC')"
    if tenant:
        where += f" AND tenant_id = {_quote(tenant)}"
    if run:
        where += X.ch_predicate(run)
    return where


def scope_of(tenant: str, days: int, run: str, now: dt.datetime) -> dict:
    until = now - dt.timedelta(seconds=SETTLE_S)
    since = (X.run_started_at(run) if run else None) or now - dt.timedelta(days=days)
    what = f"marker {run}" if run else f"tenant {tenant}" if tenant else "UNSCOPED: every tenant"
    return {"tenant": tenant, "run": run, "since": since.isoformat(), "until": until.isoformat(),
            "where": arrival_where(since, until, tenant, run),
            "label": f"{what}, rows that arrived {_stamp(since)} → {_stamp(until)} UTC"}


def _control(vendor: str, product: str) -> str:
    return SS._own_vendor({"aletheia": {"vendor": vendor, "product": product}})


def read_lake(scope: dict) -> list:
    fills = ", ".join(f"countIf({_filled(c)}) AS f_{c}" for c in SS.NORMALISED_FIELDS)
    return ch(f"SELECT tenant_id, ifNull(toString(device_vendor), '') AS vendor, "
              f"ifNull(toString(device_product), '') AS product, count() AS n, toString(max(ingest_ts)) AS last, "
              f"countIf(time IS NOT NULL AND ingest_ts IS NOT NULL AND time = ingest_ts) AS f_time_fallback, {fills} "
              f"FROM soc.events_all {scope['where']} GROUP BY tenant_id, vendor, product")


def read_last_days(scope: dict) -> dict:
    """{tenant: {control: last day}} from the year-long rollup: a control silent in the window may have spoken before."""
    where = f"WHERE tenant_id = {_quote(scope['tenant'])}" if scope["tenant"] else ""
    out: dict = {}
    for r in ch(f"SELECT tenant_id, vendor, toString(max(day)) AS last FROM soc.source_coverage {where} GROUP BY tenant_id, vendor"):
        vendor, _, product = str(r.get("vendor") or "").partition("/")
        c = _control(vendor, product)
        if c:
            at = out.setdefault(str(r.get("tenant_id")), {})
            at[c] = max(at.get(c, ""), str(r.get("last") or ""))
    return out


def read_topic(name: str, scope: dict) -> dict:
    """{tenant: {"by": {control or hint: n}, "reasons": {what the gateway wrote: n}}} and "cut" when the read stopped
    early, so each count is a floor. No value leaves this function but the gateway's own labels."""
    a = int(dt.datetime.fromisoformat(scope["since"]).timestamp() * 1000)
    b = int(dt.datetime.fromisoformat(scope["until"]).timestamp() * 1000)
    script = (f'T=""; command -v timeout >/dev/null 2>&1 && T="timeout {READ_S}"; '
              f"$T rpk topic consume {name} -o @{a}:{b} -f '%v\\n'; echo \"@@E $?\"")
    out: dict = {}
    end = None
    try:
        p = subprocess.Popen(KUBECTL + ["-n", NS, "exec", "pod/redpanda-0", "-c", "redpanda", "--", "sh", "-c", script],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    except OSError as e:
        raise Unread(f"{type(e).__name__}: {e}") from None
    guard = threading.Timer(READ_S + 30, p.kill)
    guard.start()
    try:
        for line in p.stdout:
            if line.startswith("@@E "):
                end = line.split()[1]
                continue
            if scope["run"] and scope["run"] not in line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                d = {}
            tenant = str(d.get("tenant_id") or "_unparsed")
            if scope["tenant"] and tenant not in (scope["tenant"], "_unparsed"):
                continue
            al = d.get("aletheia") if isinstance(d.get("aletheia"), dict) else {}
            if name == "soc-unparsed":
                hint, why = str(d.get("unparsed_hint") or "?"), str(d.get("unparsed_reason") or "?")
                label = hint if hint in SS.NORMALISATION else _control(hint, str(al.get("product") or "")) or hint
            else:
                hint, why = str(d.get("dlq_vendor") or "?"), str(d.get("dlq_reason") or "?")
                label = _control(hint, str(al.get("product") or "")) or hint
            at = out.setdefault(tenant, {"by": Counter(), "reasons": Counter()})
            at["by"][label if _LABEL.match(label) else "<other>"] += 1
            at["reasons"][why if _LABEL.match(why) else "<other>"] += 1
        rc = p.wait()
    finally:
        guard.cancel()
    if end is None and not out:
        raise Unread(f"rpk topic consume {name} did not finish (rc {rc})")
    if end not in ("0", None) and not out:
        raise Unread(f"rpk topic consume {name} rc {end}")
    return {"tenants": {t: {"by": dict(v["by"]), "reasons": dict(v["reasons"])} for t, v in out.items()},
            "cut": "" if end == "0" else f"the read of {name} ended with rc {end or 'none'}: each count is a floor"}


_METRIC = re.compile(r'^vector_component_(received_events|sent_events|discarded_events|errors)_total\{(.*?)\}\s+([0-9.eE+-]+)')


def _label_val(labels: str, key: str) -> str:
    m = re.search(rf'(?:^|,){re.escape(key)}="([^"]*)"', labels)
    return m.group(1) if m else ""


def _parse_sink_metrics(text: str) -> dict | None:
    tally = Counter()
    for line in text.splitlines():
        m = _METRIC.match(line)
        if not m:
            continue
        name, labels, raw_v = m.groups()
        cid = _label_val(labels, "component_id")
        if name in ("received_events", "sent_events") and cid != "hot_store":
            continue
        if name in ("discarded_events", "errors") and cid not in ("hot_store", ""):
            continue
        if _label_val(labels, "component_type") in ("internal_metrics", "prometheus_exporter"):
            continue
        if name == "discarded_events" and _label_val(labels, "intentional") == "true":
            continue
        tally[name] += int(float(raw_v))
    if not tally and "vector_component" not in text:
        return None
    return {"received": tally["received_events"], "sent": tally["sent_events"],
            "discarded": tally["discarded_events"], "errors": tally["errors"]}


def _sink_metrics(pod: str) -> str:
    """The exporter's text from one vector-sink pod: its image has no shell, so through a port-forward."""
    p = subprocess.Popen(KUBECTL + ["-n", NS, "port-forward", pod, ":9598"], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    guard = threading.Timer(30, p.kill)
    guard.start()
    try:
        port = None
        for line in p.stdout:
            m = re.search(r"127\.0\.0\.1:(\d+)", line)
            if m:
                port = m.group(1)
                break
        if port is None:
            raise Unread(f"{pod}: the port-forward opened no port")
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=15) as r:
            return r.read().decode("utf-8", "replace")
    except (OSError, urllib.error.URLError) as e:
        raise Unread(f"{pod}: the exporter did not answer ({type(e).__name__})") from None
    finally:
        guard.cancel()
        p.kill()
        p.wait()


def read_sink() -> dict:
    """The sink's own counters since each pod started, for what writes soc.events_recent (`hot_store`)."""
    rc, out, err = kube(["get", "pods", "-l", "app=vector-sink", "-o", "json"], clock=60)
    if rc:
        raise Unread(f"kubectl get pods rc {rc}: {_cause(err or out)}")
    try:
        items = json.loads(out).get("items") or []
    except ValueError:
        raise Unread("kubectl get pods: not JSON") from None
    if not items:
        raise Unread("no vector-sink pod")
    res = {"pods": [], "received": 0, "sent": 0, "discarded": 0, "errors": 0, "unread": []}
    for it in items:
        name = str((it.get("metadata") or {}).get("name"))
        since = next((str((((c.get("state") or {}).get("running") or {}).get("startedAt")))
                      for c in (it.get("status") or {}).get("containerStatuses") or [] if c.get("name") == "vector"), "?")
        try:
            text = _sink_metrics(f"pod/{name}")
        except (Unread, OSError) as e:
            res["unread"].append(str(e))
            continue
        parsed = _parse_sink_metrics(text)
        if parsed is None:
            res["unread"].append(f"{name}: the exporter answered with no component counter")
            continue
        row = {"pod": name, "since": since, **parsed}
        res["pods"].append(row)
        for k in ("received", "sent", "discarded", "errors"):
            res[k] += row[k]
    if not res["pods"]:
        raise Unread("; ".join(res["unread"]) or "no sink pod read")
    sinces = [p["since"] for p in res["pods"] if p["since"] and p["since"] != "?"]
    lrc, lout, _ = kube(["logs", "-l", "app=vector-sink", "--prefix", "--tail=4000"], clock=30)
    log_info = R.parse_sink_logs(lout, since=min(sinces) if sinces else "") if lrc == 0 and lout else None
    if log_info:
        res["discarded"] = max(res["discarded"], log_info["effective_dropped"])
        res["errors"] = max(res["errors"], log_info["errors"])
        res["log_suppressed"] = log_info["suppressed"]
        res["rejected_fields"] = list(log_info["rejected_fields"])
        res["rejected_field_counts"] = log_info["rejected_fields"]
    res["unaccounted"] = max(0, res["received"] - res["sent"])
    return res


def read_index(scope: dict) -> dict:
    """{tenant: {control: rows}} of the recent-events table over the lake's own WHERE, so both stores are counted over
    identical bounds (the range smoke test passes ISO `since`/`until` and no `where`: the same whole-second bounds are built).
    Rows are counted by the table's merge key (tenant_id, ingest_ts, sink_id), so a replayed record that has not
    merged yet counts once, as it will after the merge."""
    where = scope.get("where") or arrival_where(dt.datetime.fromisoformat(scope["since"]),
                                                dt.datetime.fromisoformat(scope["until"]), scope["tenant"], scope["run"])
    out: dict = {}
    for r in ch("SELECT tenant_id, ifNull(toString(device_vendor), '') AS vendor, ifNull(toString(device_product), '') "
                f"AS product, uniqExact(ingest_ts, sink_id) AS n FROM soc.events_recent {where} "
                "GROUP BY tenant_id, vendor, product"):
        at = out.setdefault(str(r.get("tenant_id")), Counter())
        at[_control(str(r.get("vendor") or ""), str(r.get("product") or "")) or "?"] += int(r.get("n") or 0)
    return {t: dict(v) for t, v in out.items()}


def read_arrivals(tenant: str) -> list:
    """Per tenant, the recent-events table's newest arrival and its rows of the last FRESH_MIN minutes."""
    return ch(R.recent_arrivals_sql(tenant, FRESH_MIN))


def coverage_statement(dets: list, where: str) -> tuple:
    """(SQL, {predicate: alias}): one scan per tenant, each distinct predicate once."""
    aliases: dict = {}
    selects = []
    for d in dets:
        if not d["wired"]:
            continue
        for s in d["steps"]:
            pred = " OR ".join(f"({c})" for c in s["clauses"])
            s["pred"] = pred
            if pred not in aliases:
                a = f"s{len(aliases)}"
                aliases[pred] = {"alias": a, "columns": {}}
                selects += [f"countIf({pred}) AS {a}", f"toString(maxIf(ingest_ts, {pred})) AS {a}_l"]
            at = aliases[pred]
            for c in s["columns"]:
                if c not in at["columns"]:
                    at["columns"][c] = f"{at['alias']}_{c}"
                    selects.append(f"countIf(({pred}) AND {_filled(c)}) AS {at['columns'][c]}")
    return (f"SELECT tenant_id, {', '.join(selects)} FROM soc.events_all {where} GROUP BY tenant_id" if selects else ""), aliases


def read_stores(dets: list, scope: dict) -> dict:
    """{table: {tenant: rows}} of the rollups hunts read, or {table: why} when a table did not answer."""
    out: dict = {}
    since = scope["since"][:10]
    for table in sorted({t for d in dets for t in d["stores"]}):
        conds = ([f"{_STORE_DAY[table]} >= toDate('{since}')"] if table in _STORE_DAY else []) + (
            [f"tenant_id = {_quote(scope['tenant'])}"] if scope["tenant"] else [])
        try:
            rows = ch(f"SELECT tenant_id, count() AS n FROM {table} " + ("WHERE " + " AND ".join(conds) + " " if conds else "")
                      + "GROUP BY tenant_id")
            out[table] = {str(r.get("tenant_id")): int(r.get("n") or 0) for r in rows}
        except Unread as e:
            out[table] = str(e)
    return out


def _cell(d: dict, tenant: str, row: dict | None, aliases: dict, stores: dict, cov_unread: str) -> dict:
    """One detection on one tenant."""
    if not d["wired"]:
        return {"status": "not wired"}
    if d["not_applicable"]:
        return {"status": "n/a", "why": d["not_applicable"]}
    if d["tenants"] is not None and tenant not in d["tenants"]:
        return {"status": "n/a", "why": f"the hunt declares tenants {d['tenants']}"}
    if d["unread"]:
        return {"status": "UNMEASURED", "why": d["unread"]}
    for table in d["stores"]:
        held = stores.get(table)
        if isinstance(held, str):
            return {"status": "UNMEASURED", "why": held}
        if not (held or {}).get(tenant):
            return {"status": "missing", "needs": table}
    if not d["steps"]:
        return {"status": "ok"}
    if cov_unread:
        return {"status": "UNMEASURED", "why": cov_unread}
    row = row or {}
    last, empty, of, no_rows = "", [], 0, []
    for s in d["steps"]:
        at = aliases[s["pred"]]
        if not int(row.get(at["alias"]) or 0):
            no_rows.append(s["pred"])
            continue
        last = max(last, str(row.get(f"{at['alias']}_l") or ""))
        of += len(s["columns"])
        empty += [c for c in s["columns"] if not int(row.get(at["columns"][c]) or 0)]
    if no_rows:
        return {"status": "missing", "needs": " ; ".join(no_rows)}
    if empty and len(empty) == of:
        return {"status": "blind", "empty_columns": sorted(set(empty)), "last": last}
    if empty:
        return {"status": "partial", "empty_columns": sorted(set(empty)), "last": last}
    return {"status": "ok", "last": last}


def _read(what: dict, name: str, fn, *args):
    t0 = time.time()
    try:
        got = fn(*args)
        what[name] = {"status": "READ", "why": "", "seconds": round(time.time() - t0, 1)}
        return got
    except Unread as e:
        what[name] = {"status": "UNMEASURED", "why": str(e)}
        return None


def take_reading(tenant: str, days: int, run: str, dets: list | None = None) -> dict:
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    scope = scope_of(tenant, days, run, now)
    readers: dict = {}
    dets = detections() if dets is None else dets
    lake = _read(readers, "lake", read_lake, scope)
    last_days = _read(readers, "soc.source_coverage", read_last_days, scope)
    unparsed = _read(readers, "soc-unparsed", read_topic, "soc-unparsed", scope)
    dlq = _read(readers, "soc-dlq", read_topic, "soc-dlq", scope)
    sink = _read(readers, "vector-sink", read_sink)
    index = _read(readers, "index", read_index, scope)
    arrivals = _read(readers, "arrivals", read_arrivals, tenant)
    sql, aliases = coverage_statement(dets, scope["where"])
    cov_rows = _read(readers, "coverage", ch, sql) if sql else []
    stores = read_stores(dets, scope)
    held_back = sorted({v for v in stores.values() if isinstance(v, str)})
    readers["rollups"] = {"status": "UNMEASURED" if held_back else "READ", "why": "; ".join(held_back)}
    for name, got in (("soc-unparsed", unparsed), ("soc-dlq", dlq)):
        if got and got.get("cut"):
            readers[name]["cut"] = got["cut"]
    r = {"format": 1, "read_at": now.isoformat(), "scope": {k: scope[k] for k in ("tenant", "run", "since", "until", "label")},
         "readers": readers, "sink": sink, "arrivals": arrivals, "fresh_minutes": FRESH_MIN, "tenants": {}}
    by_tenant: dict = {}
    if lake is not None:
        for row in lake:
            t = str(row.get("tenant_id"))
            c = _control(str(row.get("vendor") or ""), str(row.get("product") or "")) or "?"
            a = by_tenant.setdefault(t, {}).setdefault(c, {"events": 0, "time_fallback": 0, "last": "", "fill": Counter()})
            a["events"] += int(row.get("n") or 0)
            a["time_fallback"] += int(row.get("f_time_fallback") or 0)
            a["last"] = max(a["last"], str(row.get("last") or ""))
            for col in SS.NORMALISED_FIELDS:
                a["fill"][col] += int(row.get(f"f_{col}") or 0)
    names = set(by_tenant) | {str(x.get("tenant_id")) for x in cov_rows or []} | set(index or {}) | ({tenant} if tenant else set())
    names |= {t for src in (unparsed, dlq) for t in (src or {}).get("tenants", {}) if t != "_unparsed"}
    cov_by = {str(x.get("tenant_id")): x for x in cov_rows or []}
    cov_unread = "" if cov_rows is not None else readers["coverage"]["why"]
    for t in sorted(names):
        r["tenants"][t] = _tenant_reading(t, by_tenant.get(t) or {}, lake is not None, last_days, unparsed, dlq, index,
                                          {d["id"]: _cell(d, t, cov_by.get(t), aliases, stores, cov_unread) for d in dets})
    r["no_tenant"] = {src: (got.get("tenants", {}).get("_unparsed") or {}).get("by", {})
                      for src, got in (("soc-unparsed", unparsed or {}), ("soc-dlq", dlq or {}))}
    r["detections"] = [{"id": d["id"], "engine": d["engine"], "reads": _reads(d)} for d in dets]
    r["verdict"], r["gaps"] = _verdict(r)
    r["report"] = render(r)
    return r


def _tenant_reading(t, controls, lake_read, last_days, unparsed, dlq, index, cells) -> dict:
    un_t, dl_t = ((src or {}).get("tenants", {}).get(t) or {"by": {}, "reasons": {}} for src in (unparsed, dlq))
    idx = None if index is None or not lake_read else index.get(t) or {}
    rows, filled, of, never, stray, total_events, total_fb = {}, 0, 0, [], [], 0, 0
    for c, a in sorted(controls.items()):
        contract = SS.NORMALISATION.get(c)
        fb = int(a.get("time_fallback") or 0)
        total_events += a["events"]
        total_fb += fb
        row = {"events": a["events"], "time_fallback": fb, "last": a["last"], "fill": {}, "stray": {},
               "contracted": contract is not None,
               "lake_minus_index": None if idx is None else a["events"] - idx.get(c, 0)}
        for col in SS.NORMALISED_FIELDS:
            n = a["fill"][col]
            spec = (contract or {}).get(col)
            if isinstance(spec, tuple):
                row["fill"][col] = n
                filled += n
                of += a["events"]
                if not n:
                    never.append(f"{c}.{col}")
            elif isinstance(spec, str) and n:
                row["stray"][col] = n
                stray.append(f"{c}.{col}")
        rows[c] = row
    for c, n in (idx or {}).items():
        if c not in rows:
            rows[c] = {"events": 0, "time_fallback": 0, "last": "", "fill": {}, "stray": {},
                       "contracted": c in SS.NORMALISATION, "lake_minus_index": -n}
    known = None if last_days is None else (last_days.get(t) or {})
    silent = {c: (None if known is None else known.get(c, "")) for c in sorted(set(SS.NORMALISATION) - set(controls))} if lake_read else {}
    tally = Counter(v["status"] for v in cells.values())
    fb_pct = round(100.0 * total_fb / total_events, 1) if total_events else 0.0
    return {"controls": rows, "silent": silent, "total_events": total_events,
            "time_fallback_events": total_fb, "time_fallback_pct": fb_pct,
            "required_filled": filled, "required_of": of, "never_filled": never, "stray": stray,
            "unparsed": None if unparsed is None else {"total": sum(un_t["by"].values()), **un_t},
            "dlq": None if dlq is None else {"total": sum(dl_t["by"].values()), **dl_t},
            "coverage": cells, "coverage_counts": dict(tally)}


def _verdict(r: dict) -> tuple:
    """(CLEAN | GAPS | UNMEASURED, [what stands]). A silent control and a `missing` detection are stated and do not set
    it: no tenant declares what it owns, and an alarm that is always on is read by no one."""
    gaps = []
    unread = sorted(k for k, v in r["readers"].items() if v["status"] != "READ")
    for t, v in r["tenants"].items():
        n = f"{t}: "
        if v["never_filled"]:
            gaps.append(n + f"{len(v['never_filled'])} required column(s) never filled")
        if v["stray"]:
            gaps.append(n + f"{len(v['stray'])} column(s) filled against the contract")
        if (v["unparsed"] or {}).get("total"):
            gaps.append(n + f"{v['unparsed']['total']} soc-unparsed record(s)")
        if (v["dlq"] or {}).get("total"):
            gaps.append(n + f"{v['dlq']['total']} soc-dlq record(s)")
        off = sum(abs(c["lake_minus_index"] or 0) for c in v["controls"].values())
        if off:
            gaps.append(n + f"lake and the recent-events table differ by {off} row(s)")
        if v["coverage_counts"].get("blind"):
            gaps.append(n + f"{v['coverage_counts']['blind']} detection(s) blind on their columns")
    s = r["sink"] or {}
    if s.get("discarded"):
        fields = f" ({', '.join(s.get('rejected_fields') or [])})" if s.get("rejected_fields") else ""
        gaps.append(f"sink discarded {s['discarded']} event(s) since start{fields}")
    if s.get("errors"):
        gaps.append(f"sink logged {s['errors']} error(s) since start")
    return ("UNMEASURED" if unread else "GAPS" if gaps else "CLEAN"), gaps


def _n(v) -> str:
    return "UNM" if v is None else str(v)


def _reads(d: dict) -> str:
    """What a detection reads, as the matrix prints it."""
    if d["not_applicable"]:
        return d["not_applicable"]
    if d["unread"]:
        return d["unread"]
    parts = list(d["stores"])
    for s in d["steps"]:
        text = " | ".join(re.sub(r"\s+", " ", re.sub(r"ifNull\(toString\((\w+)\), ''\) NOT IN \('', '0', '\[\]'\)", r"\1 filled", c))
                          for c in s["clauses"])
        parts.append(text + (f" · selects on {', '.join(s['columns'])}" if s["columns"] else ""))
    return " ; ".join(parts)


def _silent_line(silent: dict) -> str:
    said = [f"{c} (last {w})" for c, w in silent.items() if w]
    unread = [c for c, w in silent.items() if w is None]
    never = [c for c, w in silent.items() if w == ""]
    return "; ".join(x for x in (", ".join(said), f"last day UNMEASURED: {', '.join(unread)}" if unread else "",
                                 f"never in soc.source_coverage: {', '.join(never)}" if never else "") if x)


def _format_sink_line(s: dict) -> str:
    extras = []
    if s.get("log_suppressed"):
        extras.append(f"+{s['log_suppressed']} suppressed log batch(es)")
    gap = s.get("unaccounted") or 0
    if gap > 0 and (s.get("discarded") or s.get("errors") or gap > 1000):
        extras.append(f"received-sent gap {gap}")
    if s.get("rejected_fields"):
        extras.append("rejected fields: " + ", ".join(s["rejected_fields"]))
    note = "; " + "; ".join(extras) if extras else ""
    pods = "".join(f" · {p['pod']} since {p['since']}" for p in s.get("pods") or [])
    unread = f" · UNMEASURED on: {'; '.join(s['unread'])}" if s.get("unread") else ""
    return (f"  sink (soc-events → soc.events_recent, all tenants, each pod since it started): sent {s['sent']} · DISCARDED "
            f"{s['discarded']} (whole batches, an upper bound{note}) · errors {s['errors']}{pods}{unread}")


def render(r: dict) -> list:
    L = [f"  scope: {r['scope']['label']}"]
    unread = {k: v for k, v in r["readers"].items() if v["status"] != "READ"}
    L += [f"  ⚠ {k} UNMEASURED, not 0 — {v['why']}" for k, v in unread.items()]
    L += [f"  ⚠ {k}: {v['cut']}" for k, v in r["readers"].items() if v.get("cut")]
    cols = SS.NORMALISED_FIELDS
    lake_read = "lake" not in unread
    if not r["tenants"]:
        L.append("  no tenant has a row in this scope" if lake_read else "  no tenant could be read")
    for t, v in r["tenants"].items():
        L.append("")
        fb_n = int(v.get("time_fallback_events") or 0)
        fb_tot = int(v.get("total_events") or 0)
        fb_note = f", time fallback {100.0 * fb_n / fb_tot:.1f}% ({fb_n}/{fb_tot})" if fb_tot else ""
        if not lake_read:
            L.append(f"  ── tenant {t}: the lake was not read, so its columns are UNMEASURED")
        elif v["required_of"]:
            L.append(f"  ── tenant {t}: {len(v['controls'])} control(s), required columns "
                     f"{100 * v['required_filled'] / v['required_of']:.0f}% filled{fb_note}")
        else:
            L.append(f"  ── tenant {t}: no event of a contracted control{fb_note}")
        if v["controls"]:
            L.append("  " + f"{'control':22s}{'events':>10s}  {'last received':21s}{'unpars':>7s}{'dlq':>6s}{'lake-rec':>9s}  "
                     + "".join(f"{_SHORT[c]:>8s}" for c in cols))
        for c, a in sorted(v["controls"].items(), key=lambda kv: -kv[1]["events"]):
            cells = []
            for col in cols:
                if col in a["stray"]:
                    cells.append(f"!{100 * a['stray'][col] // max(a['events'], 1)}%")
                elif col in a["fill"]:
                    cells.append(f"{100 * a['fill'][col] // max(a['events'], 1)}%")
                else:
                    cells.append("·")
            unp, dl = ((v[k]["by"].get(c, 0) if v[k] is not None else None) for k in ("unparsed", "dlq"))
            L.append("  " + f"{c if a['contracted'] else c + ' (no contract)':22s}{a['events']:>10d}  {a['last'][:19]:21s}"
                     f"{_n(unp):>7s}{_n(dl):>6s}{_n(a['lake_minus_index']):>9s}  " + "".join(f"{x:>8s}" for x in cells))
        for k in ("unparsed", "dlq"):
            if v[k] is not None and v[k]["total"]:
                rest = {c: n for c, n in v[k]["by"].items() if c not in v["controls"]}
                L.append(f"    soc-{k} {v[k]['total']}, by what the gateway wrote: "
                         + " · ".join(f"{w} {n}" for w, n in sorted(v[k]["reasons"].items()))
                         + ("; with no row in the lake: " + " · ".join(f"{c} {n}" for c, n in sorted(rest.items())) if rest else ""))
        if v["never_filled"]:
            L.append(f"    required, never filled: {', '.join(v['never_filled'])}")
        if v["stray"]:
            L.append(f"    filled against the contract: {', '.join(v['stray'])}")
        if v["silent"]:
            L.append(f"    no event in the window: {_silent_line(v['silent'])}")
        fb_parts = [f"{c} {a['time_fallback']}/{a['events']} ({100.0 * a['time_fallback'] / max(a['events'], 1):.1f}%)"
                    for c, a in sorted(v["controls"].items()) if int(a.get("time_fallback") or 0) > 0]
        if fb_parts:
            L.append(f"    time fell back to ingest_ts: {' · '.join(fb_parts)}")
    if r["tenants"] and any(v["controls"] for v in r["tenants"].values()):
        L.append("    · not required by the contract · !n% filled against it · UNM not read · lake-rec above 0 soc.events_recent is short")
    for src, by in (r.get("no_tenant") or {}).items():
        if by:
            L.append(f"  {src} records naming no tenant: " + " · ".join(f"{c} {n}" for c, n in sorted(by.items())))
    s = r["sink"]
    if s:
        L += ["", _format_sink_line(s)]
    L.append("  recent-events table: " + (f"UNKNOWN, ClickHouse did not answer ({unread['arrivals']['why']})"
                                         if "arrivals" in unread else
                                         R.recent_arrivals_line(r.get("arrivals") or [], r.get("fresh_minutes"))))
    if r["tenants"]:
        names = list(r["tenants"])
        wide = max([len(x) for x in names] + [5]) + 2
        L += ["", "  coverage: each detection on each tenant's rows (MISS: no row of what it reads · BLIND: rows, its columns never "
                  "filled · part: some never filled · off: not wired)",
              "  " + f"{'detection':36s}{'engine':13s}" + "".join(f"{n:>{wide}s}" for n in names) + "  reads"]
        for d in r["detections"]:
            L.append("  " + f"{d['id']:36s}{d['engine']:13s}" + "".join(
                f"{CELLS[r['tenants'][n]['coverage'][d['id']]['status']]:>{wide}s}" for n in names) + f"  {d['reads']}")
        order = ("ok", "partial", "blind", "missing", "n/a", "not wired", "UNMEASURED")
        for t, v in r["tenants"].items():
            L.append(f"  {t}: " + " · ".join(f"{k} {v['coverage_counts'][k]}" for k in order if v["coverage_counts"].get(k)))
            L += [f"    {c['status']} {d}: never filled {', '.join(c['empty_columns'])}" for d, c in v["coverage"].items()
                  if c["status"] in ("partial", "blind")]
    L += ["", f"  verdict: {r['verdict']}" + (" — " + "; ".join(r["gaps"]) if r["gaps"] else "")
          + (f" (unread: {', '.join(sorted(unread))})" if unread else "")]
    return L


def save(r: dict, path: Path) -> str:
    """Write the reading; one whose lake read failed leaves a complete earlier one in place. "" or why it was not kept."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and r["readers"]["lake"]["status"] != "READ":
            held = json.loads(path.read_text(encoding="utf-8"))
            if (held.get("readers") or {}).get("lake", {}).get("status") == "READ":
                return f"the lake did not answer: {path} keeps the reading of {held.get('read_at')}"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(r, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
        tmp.replace(path)
        return ""
    except (OSError, ValueError) as e:
        return f"could not save {path}: {e}"


def check() -> int:
    """Offline: each detection must say what it reads, and the contract's columns must be lake columns."""
    dets = detections()
    bad = [f"{d['id']} ({d['engine']}): {d['unread']}" for d in dets if d["unread"]]
    wired = [d for d in dets if d["wired"] and not d["not_applicable"]]
    print(f"[normalisation-health] {len(dets)} detection(s), {len(wired)} wired with a source of their own: "
          f"{sum(1 for d in wired if d['stores'])} on a rollup, {sum(1 for d in wired if d['steps'])} on lake rows")
    missing = sorted(set(SS.NORMALISED_FIELDS) - set(EVENT_COLUMNS))
    if missing:
        bad.append(f"contract columns the lake does not have: {', '.join(missing)}")
    bad += _sink_self_check_problems()
    for b in bad:
        print(f"  ✗ {b}")
    return 1 if bad else 0


def _sink_self_check_problems() -> list[str]:
    bad: list[str] = []
    prom = "\n".join([
        'vector_component_received_events_total{component_id="hot_store"} 20476',
        'vector_component_sent_events_total{component_id="hot_store"} 17556',
        'vector_component_discarded_events_total{component_id="hot_store",intentional="false"} 959',
        'vector_component_errors_total{component_id="hot_store",error_type="request_failed",stage="sending"} 2',
    ])
    m = _parse_sink_metrics(prom)
    if m != {"received": 20476, "sent": 17556, "discarded": 959, "errors": 2}:
        bad.append(f"sink metrics parsed wrongly: {m}")
    log_sample = (
        '2026-12-01T11:24:57.75Z ERROR sink{component_id=opensearch}: vector::sinks::elasticsearch::service: '
        'Response contained errors. error_code="http_response_200" response=Response { status: 200, '
        'body: b"{\\"errors\\":true,\\"items\\":[{\\"index\\":{\\"status\\":400,\\"error\\":{\\"type\\":'
        '\\"mapper_parsing_exception\\",\\"reason\\":\\"Could not dynamically add mapping for field '
        '[app.kubernetes.io/component]. Existing mapping for [requestObject.metadata.labels.app] must be '
        'of type object but found [text].\\"}}}]}" }\n'
        '2026-12-01T11:24:57.76Z ERROR sink{component_id=opensearch}: vector_common::internal_event::'
        'component_events_dropped: Events dropped intentional=false count=995 reason="Service call failed."\n'
    )
    info = R.parse_sink_logs(log_sample)
    if info["effective_dropped"] != 995 or not info["errors"] or \
            "app.kubernetes.io/component" not in info["rejected_fields"] or \
            "requestObject.metadata.labels.app" not in info["rejected_fields"]:
        bad.append(f"sink log parser missed drops/fields: {info}")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--tenant", default="", help="one tenant (default: every tenant with a row)")
    ap.add_argument("--days", type=int, default=DAYS, help="the arrival window in days, without --run")
    ap.add_argument("--run", default="", help="a marker token: rows whose raw holds it")
    ap.add_argument("--out", default="", help=f"where to keep the reading (default {LATEST})")
    ap.add_argument("--json", action="store_true", help="print the reading as JSON")
    ap.add_argument("--strict", action="store_true", help="exit 1 on GAPS and 4 on UNMEASURED")
    ap.add_argument("--check", action="store_true", help="offline: every detection says what it reads")
    a = ap.parse_args()
    if a.check:
        return check()
    if a.tenant and not TENANT_RE.match(a.tenant):
        print(f"  ✗ --tenant {a.tenant!r} is not a tenant id: lower-case letters, digits, _ and -", file=sys.stderr)
        return 2
    if a.days < 1:
        print(f"  ✗ --days {a.days}: give a whole number of days, 1 or more", file=sys.stderr)
        return 2
    if a.run and not X.valid_run_id(a.run):
        print(f"  ✗ --run {a.run!r} is not a marker token: letters, digits, _ and -", file=sys.stderr)
        return 2
    r = take_reading(a.tenant, a.days, a.run)
    why = save(r, Path(a.out) if a.out else LATEST)
    print(json.dumps(r, indent=1, ensure_ascii=False, default=str) if a.json else "\n".join(r["report"]))
    if why:
        print(f"  ⚠ {why}", file=sys.stderr)
    return {"GAPS": 1, "UNMEASURED": 4}.get(r["verdict"], 0) if a.strict else 0


if __name__ == "__main__":
    sys.exit(main())
