"""How the operator's read-only tools (debug-dataflow, smoke-test) read the cluster: kubectl, a loopback port for a
port-forward, and ClickHouse, either as the agents' own reader account or by the server's own client.

The lake is read as `agent_reader_<tenant>` through soc.agent_events_all, whose rows the account's pinned tenant
decides. A password goes from the Secret to the store on stdin (into clickhouse-client's environment), never on a
command line and never to the terminal. A read that fails returns its error, never a zero.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime
import json
import os
import re
import shlex
import socket
import subprocess
import sys

NS = os.getenv("NS") or "aletheia"
KUBE = shlex.split(os.getenv("KUBE") or os.getenv("KUBECTL") or "kubectl")
TIMEOUT_S = int(os.getenv("DEBUG_TIMEOUT_S") or "10")
CH_SECRET = "clickhouse-agent-reader-credentials"


def run(cmd: list[str], stdin_text: str | None = None, timeout: int = TIMEOUT_S) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except OSError as exc:
        return 127, "", f"{type(exc).__name__}: {exc}"


def kube(args: list[str], stdin_text: str | None = None, timeout: int = TIMEOUT_S) -> tuple[int, str, str]:
    return run([*KUBE, "-n", NS, *args], stdin_text=stdin_text, timeout=timeout)


def free_port() -> int:
    """An unused loopback TCP port for a temporary port-forward."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def first_line(text: str) -> str:
    return next((ln.strip() for ln in (text or "").splitlines() if ln.strip()), "")


def secret_value(name: str, key: str) -> tuple[str | None, str]:
    """(value, "") or (None, why). The value is returned to the caller only, never printed."""
    jkey = key.replace(".", "\\.")
    rc, out, err = kube(["get", "secret", name, "-o", f"jsonpath={{.data.{jkey}}}"])
    if rc != 0:
        return None, first_line(err) or f"kubectl exited {rc}"
    if not out.strip():
        return None, f"secret/{name} holds no key {key}"
    try:
        return base64.b64decode(out.strip()).decode("utf-8"), ""
    except (ValueError, UnicodeDecodeError) as exc:
        return None, f"secret/{name} key {key} does not decode: {type(exc).__name__}"


def ch_agent_query(tenant: str, sql: str, timeout: int = 20) -> tuple[list[dict] | None, str]:
    """Rows of a JSONEachRow query run in deploy/clickhouse as `agent_reader_<tenant>`, or (None, why)."""
    pw, why = secret_value(CH_SECRET, f"{tenant}-password")
    if not pw:
        return None, f"no lake reader for tenant {tenant}: {why}"
    script = 'IFS= read -r P; CLICKHOUSE_PASSWORD="$P" exec clickhouse-client --user "$0" -q "$1"'
    rc, out, err = kube(["exec", "-i", "deploy/clickhouse", "--", "sh", "-c", script, f"agent_reader_{tenant}", sql],
                        stdin_text=pw + "\n", timeout=timeout)
    if rc != 0:
        return None, first_line(err) or f"clickhouse-client exited {rc}"
    return _json_rows(out)


def ch_query(sql: str, timeout: int = 20) -> tuple[list[dict] | None, str]:
    """Rows of a JSONEachRow query run in deploy/clickhouse by its own client, as make intake-status reads the lake."""
    rc, out, err = kube(["exec", "-i", "deploy/clickhouse", "--", "clickhouse-client", "--query", sql], timeout=timeout)
    if rc != 0:
        return None, first_line(err) or f"clickhouse-client exited {rc}"
    return _json_rows(out)


def recent_arrivals_sql(tenant: str, minutes: int) -> str:
    """Per tenant, from the recent-events table vector-sink writes: its newest arrival, that arrival's age in seconds
    by the server's clock, and the rows that arrived in the last `minutes`. No FORMAT clause: each caller runs it
    through its own ClickHouse reader. No row back means the table holds no row of the scope (7 days by arrival)."""
    where = ("WHERE tenant_id = '" + tenant.replace("\\", "\\\\").replace("'", "\\'") + "'") if tenant else ""
    return ("SELECT tenant_id, toString(max(ingest_ts)) AS newest, "
            "dateDiff('second', max(ingest_ts), now64(6, 'UTC')) AS age_s, "
            f"countIf(ingest_ts >= now64(6, 'UTC') - INTERVAL {int(minutes)} MINUTE) AS in_window "
            f"FROM soc.events_recent {where} GROUP BY tenant_id ORDER BY tenant_id")


def recent_arrivals_line(rows: list[dict], minutes: int) -> str:
    """The arrivals as one line, every tenant named."""
    if not rows:
        return "soc.events_recent holds no row of this scope (7 days by arrival)"
    return "newest arrival per tenant: " + "; ".join(
        f"{r.get('tenant_id')} {r.get('newest')} ({r.get('age_s')}s ago, {r.get('in_window')} in the last {minutes}m)"
        for r in rows)


def _json_rows(out: str) -> tuple[list[dict] | None, str]:
    rows = []
    for ln in out.splitlines():
        if not ln.strip():
            continue
        try:
            rows.append(json.loads(ln))
        except ValueError:
            return None, f"the lake answered a line that is not JSON: {ln.strip()}"
    return rows, ""


_MAPPING_FIELD_PATTERNS = (
    re.compile(r"Could not dynamically add mapping for field \[([^\]\n]+)\]"),
    re.compile(r"Existing mapping for \[([^\]\n]+)\]"),
    re.compile(r"object mapping for \[([^\]\n]+)\]"),
    re.compile(r"failed to parse(?: date)? field \[([^\]\n]+)\]"),
    re.compile(r"mapper \[([^\]\n]+)\] cannot be changed"),
    re.compile(r"field name cannot contain only the character \[([^\]\n]+)\]"),
    re.compile(r"object field starting or ending with a \[([^\]\n]+)\]"),
)
_LOG_TS_RE = re.compile(r"^(?:\[pod/[^\]]+\]\s*)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\b")
_EVENTS_DROPPED_RE = re.compile(r"Events dropped\b[^\n]*?\bcount=(\d+)")
_BULK_FAIL_STATUS_RE = re.compile(r'\\?"status\\?":(?:4\d\d|5\d\d)\b')
_SINK_ERROR_NEEDLES = (
    "Not retriable; dropping",
    "Service call failed",
    "Healthcheck failed",
    "mapper_parsing_exception",
)


def _parse_iso_ts(raw: str) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _line_in_window(line: str, cutoff: datetime | None) -> bool:
    if cutoff is None:
        return True
    m = _LOG_TS_RE.match(line.lstrip())
    if not m:
        return True
    ts = _parse_iso_ts(m.group(1))
    return ts is None or ts >= cutoff


def rejected_mapping_fields(text: str) -> dict[str, int]:
    """Count OpenSearch/Elasticsearch mapping-conflict field names in sink logs or bulk error bodies."""
    counts: dict[str, int] = {}
    for pat in _MAPPING_FIELD_PATTERNS:
        for match in pat.finditer(text):
            field = match.group(1)
            counts[field] = counts.get(field, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _tally_sink_line(line: str, acc: dict) -> None:
    if "Events dropped" in line:
        if "intentional=true" not in line:
            m = _EVENTS_DROPPED_RE.search(line)
            if m:
                acc["dropped"] += int(m.group(1))
        if "is being suppressed" in line:
            acc["suppressed"] += 1
    if "Response contained errors" in line:
        bulk_fails = len(_BULK_FAIL_STATUS_RE.findall(line))
        acc["errors"] += max(1, bulk_fails)
        acc["bulk_error_items"] += bulk_fails
    elif any(needle in line for needle in _SINK_ERROR_NEEDLES):
        acc["errors"] += 1


def parse_sink_logs(text: str, since: str = "") -> dict:
    """Summarize dropped counts, errors, and colliding field names from vector-sink logs."""
    cutoff = _parse_iso_ts(since)
    acc = {"dropped": 0, "suppressed": 0, "errors": 0, "bulk_error_items": 0}
    kept = [ln for ln in text.splitlines() if _line_in_window(ln, cutoff)]
    for line in kept:
        _tally_sink_line(line, acc)
    fields = rejected_mapping_fields("\n".join(kept))
    if fields and acc["errors"] == 0:
        acc["errors"] = 1
    acc["effective_dropped"] = max(acc["dropped"], acc["bulk_error_items"])
    acc["rejected_fields"] = fields
    return acc


def format_sink_log_warning(info: dict, rx_gap: int = 0) -> str:
    """One concise warning line when sink logs or an unaccounted rx-tx gap show loss."""
    eff, errs, fields = info["effective_dropped"], info["errors"], list(info["rejected_fields"])
    if not eff and not errs and not fields and rx_gap <= 1000:
        return ""
    parts = [f"logs dropped={eff}"] if eff else []
    if info["suppressed"]:
        parts.append(f"+{info['suppressed']} suppressed batch(es)")
    if errs:
        parts.append(f"log_errors={errs}")
    if rx_gap > 0:
        parts.append(f"sink received-sent gap={rx_gap}")
    if fields:
        parts.append(f"rejected fields: {', '.join(fields)}")
    return "; ".join(parts)


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Shared cluster readout helpers")
    ap.add_argument("--sink-log-summary", action="store_true", help="Parse vector-sink logs on stdin to JSON")
    ap.add_argument("--sink-log-warning", action="store_true", help="Emit concise sink warning text when loss seen")
    ap.add_argument("--since", default="", help="Optional ISO-8601 UTC lower bound for timestamped log lines")
    ap.add_argument("--rx-gap", type=int, default=0, help="Optional sink received-sent shortfall")
    args = ap.parse_args(argv)
    if args.sink_log_summary or args.sink_log_warning:
        info = parse_sink_logs(sys.stdin.read(), since=args.since)
        if args.sink_log_warning:
            msg = format_sink_log_warning(info, rx_gap=args.rx_gap)
            if msg:
                print(msg)
        else:
            print(json.dumps(info))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(_main())
