#!/usr/bin/env python3
"""Validate every hunt's SQL against the LIVE lake schema, via EXPLAIN (no data scanned).

Nothing else checked this. `check-fp-fixtures` tests matching LOGIC against fixtures and
`check-detection-metadata` tests the YAML metadata — the SQL itself was only ever exercised by a real
sweep, so a hunt referencing a column that does not exist reported "0 findings", or an error in a log
nobody read, instead of failing a gate. Eight hunts shipped that way: three referenced `process_name`
/ `cmd_line`, which are not lake columns (the lake has 17 and the process name lives in `raw` or the
head of `rule_description`), and five ran an array function on a Nullable input, which ClickHouse
refuses outright.

EXPLAIN resolves identifiers and types without reading data, so this is cheap enough for every deploy.
Needs a running cluster — it is a DEPLOY gate, not an offline one.

Usage:  python3 scripts/check-hunt-sql.py [-v]
Exit:   0 every hunt resolves · 1 one does not · 2 ClickHouse could not be asked
"""
from __future__ import annotations

import glob
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
NS = "aletheia"


def render(doc: dict) -> str:
    """The runner's substitutions, with a tenant that matches nothing — EXPLAIN never reads rows.

    MUST mirror `hunt_engine/runner.render_sql`. It did not: the runner expands the business-hours
    tokens `{{ local_hour }}` / `{{ local_dow }}` and this gate did not, so the two hunts that use
    them (`off_hours_priv_use`, `kube_rbac_drift`) were reported BROKEN by the gate while running
    fine in production — a gate that cries wolf gets ignored, which is worse than no gate. The
    leftover-token check in main() now fails loudly on any future token drift instead."""
    sql = doc.get("sql") or ""
    sql = sql.replace("{{ tenant_id }}", "__schema_probe__")
    sql = sql.replace("{{ window }}", "time > now() - INTERVAL 1 DAY")
    sql = sql.replace("{{ lookback_days }}", str(doc.get("lookback_days", 7)))
    sql = sql.replace("{{ local_hour }}", "toHour(toTimeZone(time, 'UTC'))")
    sql = sql.replace("{{ local_dow }}", "toDayOfWeek(toTimeZone(time, 'UTC'))")
    sql = sql.replace("{{ provenance }}",
                      "arrayFilter(x -> x != '', groupUniqArray(coalesce(JSONExtractString(raw, 'sim_run_id'), ''))) AS sim_run_id, "
                      "arrayFilter(x -> x != '', groupUniqArray(coalesce(JSONExtractString(raw, 'sim_scenario'), ''))) AS sim_scenario, "
                      "arrayFilter(x -> x != '', groupUniqArray(102)(coalesce(event_id, ''))) AS event_ids")
    return re.sub(r";\s*$", "", sql.strip())


def _cause(out: str, rc: int) -> str:
    """The line that says WHAT went wrong.

    ClickHouse prints `Received exception from server (version X):` first and the actual
    `Code: NN. DB::Exception: …` after it, so taking line [0] reported the envelope and threw the
    diagnosis away — every failure read as the same four words. Same defect class as reporting
    kubectl's trailing `command terminated with exit code 1`: the informative line is neither
    reliably first nor reliably last, so it has to be RECOGNISED."""
    lines = [ln.strip() for ln in (out or "").strip().splitlines() if ln.strip()]
    for ln in lines:
        if "DB::Exception" in ln or re.match(r"^Code:\s*\d+", ln):
            return ln[:400]
    return (lines[-1][:400] if lines else f"exit {rc}")


def explain(sql: str) -> tuple[bool, str]:
    """Two stages, because they catch different failures.

    EXPLAIN resolves names and types. It does NOT build the processor pipeline, so a query whose
    columns resolve but whose BLOCKS do not wire up — ClickHouse code 10, "Not found column
    materialize(raw) in block", which a predicate over a SELECT-list alias reading `raw` produces —
    passes EXPLAIN and then dies on every real run. A hunt that reports 0 findings because it
    errored is indistinguishable from a clean estate, which is the whole reason this gate exists,
    so the gate has to reach the stage where that error lives.

    UNVERIFIED against a live cluster at the time of writing: whether EXPLAIN PIPELINE reproduces
    that specific code 10 is a hypothesis. It is cheap (no data scanned) and the next run settles
    it — if `anomalous_parent_child` now fails here, the stage was worth adding; if it still passes
    while erroring live, this stage is not the answer either and the SQL must be executed."""
    for stage, prefix in (("EXPLAIN", "EXPLAIN "), ("EXPLAIN PIPELINE", "EXPLAIN PIPELINE ")):
        r = subprocess.run(
            ["kubectl", "-n", NS, "exec", "-i", "deploy/clickhouse", "-c", "clickhouse", "--",
             "clickhouse-client", "--multiquery"],
            input=prefix + sql, capture_output=True, text=True)
        if r.returncode != 0:
            out = r.stderr or r.stdout
            if not re.search(r"DB::Exception|^Code:\s*\d+", out or "", re.M):
                raise Unreachable(_cause(out, r.returncode))
            return False, f"[{stage}] " + _cause(out, r.returncode)
    return True, ""


class Unreachable(Exception):
    """ClickHouse could not be asked at all."""


def main() -> int:
    verbose = "-v" in sys.argv
    files = [f for f in sorted(glob.glob(str(REPO / "hunts" / "**" / "*.yaml"), recursive=True))
             if not f.endswith("_schema.yaml")]
    if not files:
        print("no hunts found — wrong directory?", file=sys.stderr)
        return 2

    failed: list[tuple[str, str]] = []
    for f in files:
        doc = yaml.safe_load(Path(f).read_text()) or {}
        name = doc.get("name") or Path(f).stem
        sql = render(doc)
        leftover = sorted(set(re.findall(r"\{\{[^}]*\}\}", sql)))
        if leftover:
            failed.append((name, f"unsubstituted template token(s) {leftover} — teach render() "
                                 f"(mirror hunt_engine/runner.render_sql) or fix the hunt"))
            continue
        try:
            ok, err = explain(sql)
        except Unreachable as e:
            print(f"  ✗ could not run EXPLAIN in deploy/clickhouse (namespace {NS}): {e}")
            print("    A fault of this check, not a verdict on any hunt — is the cluster up and kubectl pointed at it?")
            return 2
        if ok:
            if verbose:
                print(f"  ✓ {name}")
        else:
            failed.append((name, err))

    for name, err in failed:
        print(f"  ✗ {name:38s} {err}")
    if failed:
        print(f"\n  {len(failed)}/{len(files)} hunt queries do NOT resolve against the live schema.")
        print("  A hunt whose SQL cannot run reports 0 findings — indistinguishable from a clean estate.")
        return 1
    print(f"  ✅ all {len(files)} hunt queries resolve against the live lake schema")
    return 0


if __name__ == "__main__":
    sys.exit(main())
