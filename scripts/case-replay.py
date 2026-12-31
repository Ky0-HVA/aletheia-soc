#!/usr/bin/env python3
"""Replay what the AI did on one case — in order, and say whether the trail is WHOLE.

The ledger already records every step; nothing could read it back as a run. An analyst deciding
whether to trust automated work needs the steps in order, and needs to know none is missing, because
a step lost between the agent and the lake looks exactly like a step the agent never took — and both
look like an agent that simply did less. That is the difference between a log and evidence.

Two questions, and the second is the one no counter can answer:

  WHAT HAPPENED   every ledger record for the case, grouped by run and ordered by `ledger_seq`, with
                  the agent, the node, the kind and the detail, whole. A record the writer divided
                  into parts (a field over its bound) is rejoined first (`rejoin`).
  IS IT WHOLE     `ledger_seq` numbers each run from 1, so a gap is a record that did not arrive.
                  `ledger_prev` carries the previous record's hash, so a link that does not resolve
                  is a record CHANGED or removed after the fact. Both are reported per run.

Detection, not prevention: the agent computes its own hashes, so an agent that wanted to forge a
clean chain could. What this catches is the realistic failure — loss in the pipeline, and edits made
downstream of the writer. Preventing forgery needs a key the agent does not hold, which is a
different and much larger design.

RUNNING IT

    make case-replay CASE=42            # inside the cluster, reads the lake through the bridge pod
    python3 scripts/case-replay.py --selftest   # offline: proves the verifier detects each defect

Exit codes are distinct on purpose, because "no records" is not "intact":
    0  the trail is whole
    3  gaps or broken links — reported per run
    4  UNMEASURED: no ledger records for that case (a reason to look at the collector), or some
       ledger rows whose `raw` is not a JSON record, so a gap cannot be told from an unread row
    2  the query itself failed
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import textwrap

CASE = os.getenv("CASE", "").strip()
HOURS = os.getenv("HOURS", "").strip() or "168"
if not HOURS.isdigit():
    print(f"  HOURS={HOURS!r} is not a whole number of hours — e.g. HOURS=336 for two weeks")
    raise SystemExit(64)
HOURS = int(HOURS)
RED, GRN, YEL, DIM, OFF = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"
DETAIL_COL, DETAIL_WIDTH = 47, 73


def record_hash(rec: dict) -> str:
    """The verifier's OWN copy of the writer's hash. Deliberately not imported from `agents.ledger`.

    Found by running it: this tool executes inside a pod, and the first version imported
    `record_hash` from the ledger module in that pod's image. Against a pod one image behind it died
    with an ImportError on a case whose 17 records it had already fetched — so the trail could not be
    verified precisely when a version skew makes verification most worth doing. A verifier that
    depends on the thing it verifies is not independent of it.

    Duplication is the cost, and it is paid for: `check-case-replay` asserts the two implementations
    agree on the same record, so a change to one that is not made to the other fails the build.

    PROJECTION: the hash covers only the fields named in `ledger_keys`. A ledger record travels
    stdout → collector → gateway VRL → the lake, and the pipeline ADDS fields on the way
    (`aletheia.vendor`, `tenant_id`, `time`, `class_uid`, `ingest_ts`). Hashing those alongside the
    agent's own made the verifier disagree with the writer on EVERY record — 20 of 20 on a real
    case, which is a broken check rather than an integrity report, and one added field is enough to
    cause it. A record with no `ledger_keys` predates the projection and is reported UNVERIFIABLE,
    never altered: an old record is not a tampered one.
    """
    body = {k: v for k, v in rec.items() if k != "ledger_hash"}
    keys = str(rec.get("ledger_keys") or "")
    if keys:
        want = set(keys.split(",")) | {"ledger_keys"}
        body = {k: v for k, v in body.items() if k in want}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), default=str,
                   ensure_ascii=False).encode()).hexdigest()[:32]



_NUMERIC = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")


def _retypes(v):
    """(candidate, how) for every way `v` could have been written differently. Widest first."""
    out = []
    if isinstance(v, bool):
        return [(int(v), "a boolean arrived as a number"),
                (str(v).lower(), "a boolean arrived as a string")]
    if isinstance(v, (int, float)):
        if isinstance(v, float) and v.is_integer():
            out.append((int(v), "an integer arrived as a float"))
        if isinstance(v, int):
            out.append((float(v), "a float arrived as an integer"))
            if v in (0, 1):
                out.append((bool(v), "a boolean arrived as a number"))
        for t in dict.fromkeys((str(v), repr(v))):
            out.append((t, "a numeric string arrived as a number"))
        if isinstance(v, float):
            import math
            for toward in (math.inf, -math.inf) if math.isfinite(v) else ():
                x = math.nextafter(v, toward)
                while float(f"{x:.16g}") == v:
                    out.append((x, "a float lost its 17th significant digit in the store — the "
                                   "record predates the ledger rounding its floats to fit"))
                    x = math.nextafter(x, toward)
        return out
    if isinstance(v, str):
        t = v.strip()
        if t and t not in ("-", "+", ".") and _NUMERIC.fullmatch(t):
            try:
                f = float(t)
            except ValueError:
                return out
            if f.is_integer() and "." not in t and "e" not in t.lower():
                out.append((int(f), "a number arrived as a numeric string"))
            out.append((f, "a float arrived as a numeric string"))
        if v == "":
            out.append((None, "a null arrived as an empty string"))
        return out
    if v is None:
        return [("", "an empty string arrived as a null")]
    return out


def diff_hint(row: dict) -> str:
    """Why this record's hash does not match — named, not merely asserted.

    `record altered after it was written` is the correct verdict and a useless instruction: it says
    the stored record differs from the one that was hashed, and nothing about WHERE. Measured on a
    live case, `query` and `tool` steps failed while `llm_call` steps on the same run passed, which
    is a shape, not tampering — and no amount of re-reading the verdict names it.

    So report the shape. `ledger_keys` is the writer's own list of what it hashed: a key named there
    and missing from the row did not survive storage (a null dropped on index, a field the pipeline
    renamed), while a key present but unnamed was added afterwards and is already excluded. Both are
    facts the next run can act on; "altered" is not.
    """
    named = {k for k in str(row.get("ledger_keys") or "").split(",") if k}
    if not named:
        return ""
    present = set(row) - {"ledger_hash"}
    missing = sorted(named - present)
    if missing:
        return (f" — `ledger_keys` names {len(missing)} field(s) the stored record does not carry: "
                f"{', '.join(missing)}. They were hashed at write time and are gone by read "
                f"time, so this is STORAGE, not an edit.")
    want = str(row.get("ledger_hash") or "")
    for k in sorted(named):
        for cand, how in _retypes(row.get(k)):
            probe = dict(row)
            probe[k] = cand
            if record_hash(probe) == want:
                return (f" — the hash matches again once `{k}` is read back as {cand!r}: {how}, "
                        f"so this is STORAGE, not an edit. Nothing was tampered with; the "
                        f"trail cannot prove that while the pipeline changes what it stores.")
    return (" — every named field is present and no retype or lost float digit this check knows "
            "reproduces the original hash, so a value CHANGED rather than being stored "
            "differently. Compare the record in the lake against the agent's stdout for this seq.")


_PART_KEYS = ("ledger_part", "ledger_parts", "ledger_split")


def _n(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def rejoin(records: list) -> tuple:
    """`(records, incomplete)`: every record the writer divided into parts (`ledger_part` k of
    `ledger_parts` N) rejoined into the one it wrote — each field named in `ledger_split` is its
    pieces joined in part order — and `(run, seq, missing, N)` per record whose parts did not all
    arrive. A rejoined record carries no part fields, so it hashes as written; one missing a part is
    rejoined from what arrived and listed, never passed off as whole."""
    whole, groups = [], {}
    for r in records:
        if _n(r.get("ledger_parts")) <= 1:
            whole.append(r)
            continue
        run = str(r.get("ledger_run") or "")
        key = (run, _n(r.get("ledger_seq"))) if run else \
            ("", 0, str(r.get("ts")), str(r.get("agent")), str(r.get("node")))
        groups.setdefault(key, []).append(r)
    incomplete = []
    for key, parts in groups.items():
        n = max(_n(p.get("ledger_parts")) for p in parts)
        by: dict = {}
        for p in parts:
            by.setdefault(_n(p.get("ledger_part")), p)
        head = dict(by.get(1) or by[min(by)])
        for f in {f for p in parts for f in str(p.get("ledger_split") or "").split(",") if f}:
            head[f] = "".join("" if by[k].get(f) is None else str(by[k][f])
                              for k in sorted(by) if f in by[k])
        for f in _PART_KEYS:
            head.pop(f, None)
        missing = [k for k in range(1, n + 1) if k not in by]
        if missing:
            incomplete.append((key[0], key[1], missing, n))
        whole.append(head)
    return whole, incomplete


def verify(records: list) -> dict:
    """Group ledger records into runs and report, per run, what is missing or altered.

    A record written as parts is rejoined first (`rejoin`); one whose parts did not all arrive is
    reported broken with the parts that are missing.

    Records without `ledger_run` are pre-chain (written before a run id existed, or by a path that
    never set context). They are shown but not verified, and counted separately rather than folded
    into either verdict — an unverifiable record must not read as a verified one.
    """
    divided = len({(str(r.get("ledger_run") or ""), _n(r.get("ledger_seq")), str(r.get("ts")))
                   for r in records if _n(r.get("ledger_parts")) > 1})
    records, incomplete = rejoin(records)
    partial = {(run, seq): (missing, n) for run, seq, missing, n in incomplete}
    runs: dict = {}
    unchained = []
    for r in records:
        run = str(r.get("ledger_run") or "")
        (runs.setdefault(run, []) if run else unchained).append(r)

    report = {"runs": {}, "unchained": unchained, "ok": True, "rejoined": divided,
              "incomplete_unchained": [(m, n) for run, _, m, n in incomplete if not run]}
    for run, rows in runs.items():
        rows.sort(key=lambda x: int(x.get("ledger_seq") or 0))
        seqs = [int(x.get("ledger_seq") or 0) for x in rows]
        gaps = [n for n in range(1, max(seqs, default=0) + 1) if n not in seqs]

        broken, unverifiable, prev_hash = [], [], ""
        for row in rows:
            want = record_hash(row)
            got = str(row.get("ledger_hash") or "")
            if (run, int(row.get("ledger_seq") or 0)) in partial:
                missing, n = partial[(run, int(row.get("ledger_seq") or 0))]
                broken.append((int(row.get("ledger_seq") or 0),
                               f"written in {n} parts and part(s) {', '.join(map(str, missing))} "
                               f"never arrived — the record cannot be rejoined whole. Start at the "
                               f"collector, not the agent."))
            elif got and not str(row.get("ledger_keys") or ""):
                unverifiable.append(int(row.get("ledger_seq") or 0))
            elif got and want != got:
                broken.append((int(row.get("ledger_seq") or 0),
                               "record altered after it was written" + diff_hint(row)))
            elif str(row.get("ledger_prev") or "") != prev_hash:
                broken.append((int(row.get("ledger_seq") or 0), "link does not resolve to the record before it"))
            prev_hash = got or want

        report["runs"][run] = {"rows": rows, "gaps": gaps, "broken": broken,
                               "unverifiable": unverifiable}
        if gaps or broken:
            report["ok"] = False
    return report


def parse_ledger_rows(raw_rows: list) -> tuple:
    """(records, unreadable): each lake row's `raw` parsed back into the ledger record.

    A row whose `raw` is not a JSON object is COUNTED, never dropped quietly: the record it held was
    read and could not be checked, so a gap it leaves in a run is UNMEASURED, not loss or tamper.
    """
    records, unreadable = [], 0
    for row in raw_rows or []:
        text = row[0] if isinstance(row, (list, tuple)) else (row or {}).get("raw", "")
        try:
            rec = json.loads(text)
        except (TypeError, ValueError):
            rec = None
        if isinstance(rec, dict):
            records.append(rec)
        else:
            unreadable += 1
    return records, unreadable


def wrapped(text) -> str:
    """`text` whole, its lines wrapped at `DETAIL_WIDTH` and continued under the detail column."""
    lines = [w for ln in str(text).splitlines()
             for w in (textwrap.wrap(ln, DETAIL_WIDTH, break_long_words=False, break_on_hyphens=False)
                       or [""])]
    return ("\n" + " " * DETAIL_COL).join(lines)


def render(report: dict) -> None:
    for run, info in sorted(report["runs"].items()):
        rows, gaps, broken = info["rows"], info["gaps"], info["broken"]
        agents = sorted({str(r.get("agent") or "?") for r in rows})
        print(f"\n  run {run}  ·  {len(rows)} step(s)  ·  {', '.join(agents)}")
        print(f"  {DIM}{'seq':>4}  {'agent':<10} {'node':<16} {'kind':<10} detail{OFF}")
        for r in rows:
            print(f"  {int(r.get('ledger_seq') or 0):>4}  {str(r.get('agent') or ''):<10} "
                  f"{str(r.get('node') or ''):<16} {str(r.get('kind') or ''):<10} "
                  f"{wrapped(r.get('detail') or r.get('model') or '')}")
        if gaps:
            print(f"  {RED}✗{OFF} missing step(s): {', '.join(map(str, gaps))} — written by the agent, "
                  "never stored. Start at the collector, not the agent.")
        for seq, why in broken:
            print(f"  {RED}✗{OFF} step {seq}: {why}")
        if not gaps and not broken:
            print(f"  {GRN}✅{OFF} chain intact — every step this run wrote is present and unaltered")

    if report.get("rejoined"):
        print(f"\n  {DIM}{report['rejoined']} record(s) were written in parts (a field over "
              f"8191 characters) and are shown rejoined whole{OFF}")
    for missing, n in report.get("incomplete_unchained") or ():
        print(f"  {YEL}—{OFF} a record with no run id was written in {n} parts and part(s) "
              f"{', '.join(map(str, missing))} never arrived")
    if report["unchained"]:
        print(f"\n  {YEL}—{OFF} {len(report['unchained'])} record(s) carry no run id, so they cannot be "
              "verified.\n     They are shown above only if they belong to a run; a record written "
              "before\n     set_context has nothing to chain onto.")


def selftest() -> int:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
    from agents import ledger

    def make_run(n: int) -> list:
        """A real run, produced by the real writer: set_context then n steps, captured off stdout.

        The case id is deliberately non-numeric — the shape triage uses before a case exists. It is
        also the only shape that keeps this offline: `step()` mirrors a numeric case to the IRIS
        Timeline, so a numeric id here would make the self-test reach for the network and hang.
        """
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ledger.set_context("alert-4242", "tora", "triage")
            for i in range(n):
                ledger.step("query", f"step {i}")
        return [json.loads(ln[len(ledger.LEDGER_MARKER):])
                for ln in buf.getvalue().splitlines() if ln.startswith(ledger.LEDGER_MARKER)]

    checks: list = []

    rows = make_run(4)
    checks.append(("an intact run verifies", verify(rows)["ok"] is True))

    PIPELINE_ADDS = {"aletheia": {"vendor": "audit_llm"}, "tenant_id": "sys", "class_uid": 6003,
                     "time": "2026-08-17T13:03:15.889Z", "ingest_ts": "2026-08-17T13:03:16.101Z"}
    as_stored = [dict(r, **PIPELINE_ADDS) for r in json.loads(json.dumps(rows))]
    checks.append(("a run still verifies AFTER the pipeline adds its own fields",
                   verify(as_stored)["ok"] is True))
    tampered = json.loads(json.dumps(as_stored))
    tampered[1]["detail"] = "rewritten in the lake"
    checks.append(("...and an edit made IN the lake is still caught",
                   verify(tampered)["ok"] is False))
    shrunk = json.loads(json.dumps(as_stored))
    shrunk[1]["ledger_keys"] = ",".join(
        k for k in shrunk[1]["ledger_keys"].split(",") if k != "detail")
    del shrunk[1]["detail"]
    checks.append(("...and dropping a field by editing ledger_keys does not pass",
                   verify(shrunk)["ok"] is False))
    legacy_row = dict(PIPELINE_ADDS, ts=1.0, ledger_run="legacy", ledger_seq=1, ledger_prev="",
                      kind="query", detail="written before ledger_keys existed",
                      ledger_hash="0" * 32)
    lrep = verify([legacy_row])["runs"]["legacy"]
    checks.append(("a record from an older image is UNVERIFIABLE, not altered",
                   lrep["unverifiable"] == [1] and not lrep["broken"]))
    checks.append(("the writer numbers from 1 with no gaps",
                   [r["ledger_seq"] for r in rows] == [1, 2, 3, 4]))

    dropped = [r for r in rows if r["ledger_seq"] != 3]
    rep = verify(dropped)
    checks.append(("a LOST step is reported as a gap",
                   rep["ok"] is False and 3 in list(rep["runs"].values())[0]["gaps"]))

    edited = json.loads(json.dumps(rows))
    edited[2]["detail"] = "step 2 — rewritten after the fact"
    rep = verify(edited)
    checks.append(("an ALTERED step is reported",
                   rep["ok"] is False and any("altered" in w for _, w in list(rep["runs"].values())[0]["broken"])))

    forged = json.loads(json.dumps(rows))
    forged[2]["detail"] = "step 2 — rewritten, with its own hash recomputed"
    forged[2]["ledger_hash"] = ledger.record_hash(forged[2])
    rep = verify(forged)
    checks.append(("a partial forgery — record rewritten AND rehashed — fails on the next step's link",
                   rep["ok"] is False and any("link" in w for _, w in list(rep["runs"].values())[0]["broken"])))

    two = make_run(3) + make_run(3)
    checks.append(("two interleaved runs each verify on their own", verify(two)["ok"] is True))

    rep = verify([{"kind": "query", "detail": "pre-chain"}])
    checks.append(("a record with no run id is unverifiable, not verified",
                   rep["ok"] is True and len(rep["unchained"]) == 1 and not rep["runs"]))

    import contextlib
    import io
    big = {"detail": "row " * (ledger.PART_FIELD_MAX // 2), "query": "q" * (ledger.PART_FIELD_MAX * 2 + 7)}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ledger.set_context("alert-4243", "vera", "investigate")
        ledger.step("query", "before")
        ledger.step("query", big["detail"], query=big["query"], hits=2)
        ledger.step("query", "after")
    split_run = [json.loads(ln[len(ledger.LEDGER_MARKER):])
                 for ln in buf.getvalue().splitlines() if ln.startswith(ledger.LEDGER_MARKER)]
    parts = [r for r in split_run if r.get("ledger_parts")]
    checks.append(("a record over the field bound is written as parts, each field within it",
                   len(parts) == 3 and all(len(str(v)) <= ledger.PART_FIELD_MAX
                                           for p in parts for k, v in p.items() if k != "ledger_keys")))
    whole, _ = rejoin([dict(r, **PIPELINE_ADDS) for r in split_run])
    joined = next((r for r in whole if r.get("ledger_seq") == 2), {})
    checks.append(("...the parts rejoin into the record as written, and the run verifies",
                   joined.get("detail") == big["detail"] and joined.get("query") == big["query"]
                   and verify([dict(r, **PIPELINE_ADDS) for r in split_run])["ok"] is True))
    lost = [r for r in split_run if r.get("ledger_part") != 2]
    rep = verify(lost)
    checks.append(("...and a part that never arrived is reported, not passed off as whole",
                   rep["ok"] is False and any("part(s) 2" in w for _, w in
                                              list(rep["runs"].values())[0]["broken"])))
    edited_part = json.loads(json.dumps(split_run))
    edited_part[2]["query"] = "Q" + edited_part[2]["query"][1:]
    checks.append(("...and a piece edited in the lake fails the whole record's hash",
                   verify(edited_part)["ok"] is False))

    checks.append(("the verifier's hash agrees with the writer's",
                   record_hash(rows[0]) == ledger.record_hash(rows[0])))

    legacy = [{"ts": 1.0, "case_id": 735, "agent": "tora", "kind": "query", "detail": "pre-chain"}]
    try:
        rep = verify(legacy)
        ok = rep["ok"] is True and len(rep["unchained"]) == 1
    except Exception:                                             # noqa: BLE001
        ok = False
    checks.append(("records from an older image report as unverifiable instead of raising", ok))

    lake = [[json.dumps(r)] for r in rows[:2]] + [["{not json"], [None], ['"a string"']]
    got, unread = parse_ledger_rows(lake)
    checks.append(("a ledger row that does not parse is counted as unreadable, not dropped",
                   len(got) == 2 and unread == 3))

    checks.append(("a report with records but no verifiable run is not `ok`-and-done",
                   verify(legacy)["runs"] == {} and len(verify(legacy)["unchained"]) == 1))

    print()
    for name, ok in checks:
        print(f"  {GRN + '✅' + OFF if ok else RED + '✗' + OFF} {name}")
    bad = [n for n, ok in checks if not ok]
    print(f"\n  {RED + '✗' + OFF if bad else GRN + '✅' + OFF} case-replay self-test: "
          f"{len(checks) - len(bad)}/{len(checks)} — the verifier detects loss, alteration and a broken link\n")
    return 1 if bad else 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    if not CASE:
        print("  CASE=<iris case id> is required.  Use:  make case-replay CASE=163")
        return 64

    if not CASE.isdigit():
        print(f"  CASE={CASE!r} is not an IRIS case id (digits).  Use:  make case-replay CASE=163")
        return 64
    from agents.tools.query_clickhouse import query_clickhouse
    res = query_clickhouse.func(
        sql=(f"SELECT raw FROM {{events}} WHERE rule_id LIKE 'audit-llm-%' "
             f"AND time >= now() - INTERVAL {HOURS} HOUR "
             f"AND JSONExtractRaw(raw, 'case_id') IN ('{CASE}', '\"{CASE}\"') ORDER BY time"),
        tenant_id="sys", limit=1000)
    if not isinstance(res, dict) or res.get("error"):
        print(f"  ledger query failed: {(res or {}).get('error', res)!r}")
        return 2
    if res.get("truncated"):
        print(f"  {YEL}—{OFF} more than 1000 ledger records in {HOURS}h: the replay below is not the whole case. "
              f"UNMEASURED — narrow the window with HOURS=<n>.")
        return 4
    rows, unreadable = parse_ledger_rows(res.get("rows"))

    print(f"\n  case {CASE} — {len(rows)} ledger record(s) in the last {HOURS}h")
    if unreadable:
        print(f"  {YEL}—{OFF} UNMEASURED: {unreadable} ledger row(s) in the lake for this case are not a JSON "
              f"record in `raw`, so they could not be checked. A gap or broken link below may be one of them "
              f"and is NOT read as loss or tamper.")
    if not rows and unreadable:
        print()
        return 4
    if not rows:
        print(f"  {YEL}—{OFF} nothing to replay. UNMEASURED, not a clean run — in the order worth checking:")
        print(f"     1. NO SUCH CASE. `make agent-status` lists the open ones; {CASE} may not be among them.")
        print(f"     2. OUT OF WINDOW. This looked back {HOURS}h — an older case needs HOURS=<n>.")
        print("     3. The agents worked it and the records never reached the lake. Only then is it the")
        print("        collector: `kubectl -n aletheia logs ds/vector-agent --since=10m | grep ALETHEIA_LEDGER`.\n")
        return 4

    report = verify(rows)
    render(report)
    print()
    if unreadable:
        print(f"  {YEL}—{OFF} UNMEASURED: {unreadable} unreadable ledger row(s); the verdict above covers only "
              f"the {len(rows)} record(s) that parsed, so the trail is neither whole nor broken.\n")
        return 4
    if not report["ok"]:
        return 3
    if not report["runs"]:
        print(f"  {YEL}—{OFF} UNMEASURED: {len(rows)} record(s), none carrying a chain. The writing pod")
        print("     predates the ledger chain — rebuild and redeploy the agent image, then replay a")
        print("     case worked AFTER that.\n")
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
