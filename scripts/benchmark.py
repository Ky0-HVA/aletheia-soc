#!/usr/bin/env python3
"""What this host's hardware gives: cases the agents conclude an hour, and events a second the pipeline keeps up with.

  make benchmark-cases [HOURS=24] [SEND=<rounds>] [WAIT=7200]
      Reads the agents' ledger of the last HOURS (168 at most) and writes nothing: every investigation's first and last
      record, and the tokens of the cases' model calls. Cases an hour are counted over the time at least one case was
      being worked, so a quiet night does not lower them; `in work at once` says whether the agents were kept busy.
      SEND=<n> first sends n rounds of the incident test's scenarios (log events only, test tenant lab) and waits for
      them, for a host that has no cases yet.

  make benchmark-eps [RATES="500 1000 2000 4000"] [HOLD=300]
      Sends harmless events of made-up hosts (names eps-<run>-NNNNN, one event a second each) through the intake over
      HTTPS, as test tenant lab: first a trial of 750 events, which must raise no alert, then HOLD seconds (200 at
      least) at each rate, up to the first rate that fails. A rate PASSES when the intake took at least 95% of it and
      answered every request, the recent-events table and the lake hold exactly what it took, neither that table's
      writer nor any Flink job was falling behind, and it raised no alert.
      THE ROWS STAY: 7 days in the recent-events table, and in the lake, whose vault keeps them for its lock period
      (365 days). The default run sends up to 2.25 million. Alerts of real traffic wait behind the load while it runs.

Exit 0: measured. 1: benchmark-eps, and not even the first rate passed. 2: refused, unreadable, or nothing to measure."""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import importlib.util
import itertools
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_reader as R  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BATCH, SENDERS = 250, 16
ANSWER_S = 180
SINK_BEHIND_S = 15
FLINK_BEHIND_S = 5
NOISE = 5000
LAST_S = 30
FRESH_S = 15
MIN_HOLD_S, TRIAL_S = 200, 60
STORED_WITHIN_S = 300
SILENT_S = 1200


def _module(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


smoke = _module("smoke_test", "smoke-test.py")


def rows_of(sql: str, timeout: int = 90) -> list[dict]:
    rows, why = R.ch_query(sql + " FORMAT JSONEachRow", timeout=timeout)
    if rows is None:
        raise smoke.Refused(f"ClickHouse could not be read: {why}")
    return rows


def host_line() -> str:
    """The hardware and the AI layout the figures belong to."""
    rc, out, _ = R.run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"])
    gpus = " + ".join(ln.strip() for ln in out.splitlines() if ln.strip()) if rc == 0 else "GPU unknown (no nvidia-smi)"
    info = Path("/proc/cpuinfo")
    names = [ln.split(":", 1)[1].strip() for ln in info.read_text().splitlines() if ln.startswith("model name")] if info.is_file() else []
    return f"{gpus} · {names[0] if names else 'CPU unknown'}, {os.cpu_count()} threads · AI_LAYOUT={smoke.site_value('AI_LAYOUT') or 'single'}"



def investigations(since: str) -> list[dict]:
    """{case, a, b, done} of every investigation that ended since `since` or is still in work (b = 0): one run of Kira,
    first to last record of its ledger, as `docs/kpi.md, not in this release` times it, VERA's work inside. Its last records are the decided
    hypotheses, which say whether the conclusion was stored (`done`). A run that stopped short used the GPU as well, and
    a case can be investigated more than once. A conclusion without any hypothesis writes no such record and is not counted.
    A model call's `ts` is its start, any other record's its writing."""
    text, num = "JSONExtractString(raw, '{}')".format, "JSONExtractFloat(raw, '{}')".format
    found = rows_of(f"SELECT {text('ledger_run')} AS run, any(toInt64OrZero({text('case_id')})) AS case, min({num('ts')}) AS a, "
                    f"max({num('ts')} + if({text('kind')} = 'llm_call', {num('latency_ms')} / 1000, 0)) AS b, "
                    f"countIf({text('kind')} = 'hypothesis') > 0 OR b < toUnixTimestamp(now()) - {SILENT_S} AS ended, "
                    f"countIf({text('kind')} = 'hypothesis' AND {text('concluded')} = 'True') > 0 AS done "
                    "FROM soc.events_recent WHERE tenant_id = 'sys' AND device_product = 'aletheia-agents' "
                    f"AND ingest_ts >= {since} - INTERVAL 1 DAY AND {text('agent')} = 'kira' AND run != '' "
                    f"GROUP BY run HAVING case > 0 AND b >= toFloat64({since})")
    return [{"case": int(r["case"]), "a": float(r["a"]), "b": float(r["b"]) if int(r["ended"]) else 0.0,
             "done": bool(int(r["done"]))} for r in found]


def worked_seconds(spans: list[dict]) -> float:
    """The time at least one of these investigations was in work."""
    total = until = 0.0
    for s in sorted(spans, key=lambda s: s["a"]):
        total += max(0.0, s["b"] - max(s["a"], until))
        until = max(until, s["b"])
    return total


def model_calls(since: str, cases_done: set[int]) -> list[dict]:
    """Per model: its completed calls, the tokens it wrote and the time they took, and the tokens of these cases."""
    num, mine = "JSONExtractFloat(raw, '{}')".format, "toInt64OrZero(JSONExtractString(raw, 'case_id')) IN ({})".format(
        ", ".join(map(str, sorted(cases_done))))
    return rows_of(f"SELECT JSONExtractString(raw, 'model') AS model, count() AS calls, sum({num('completion_tokens')}) AS tout, "
                   f"sum({num('latency_ms')}) / 1000 AS secs, sumIf({num('prompt_tokens')}, {mine}) AS case_in, "
                   f"sumIf({num('completion_tokens')}, {mine}) AS case_out FROM soc.events_recent WHERE tenant_id = 'sys' "
                   f"AND device_product = 'aletheia-agents' AND ingest_ts >= {since} "
                   "AND JSONExtractString(raw, 'kind') = 'llm_call' AND JSONExtractString(raw, 'status') = 'ok' "
                   "GROUP BY model HAVING tout > 0 ORDER BY tout DESC")


def send_rounds(rounds: int, wait: int) -> None:
    """`rounds` of the incident test's scenarios, then the wait until the agents have worked them."""
    incident = _module("incident_test", "incident-test.py")
    start = time.time()
    with tempfile.TemporaryDirectory(prefix="aletheia-bench-") as tmp:
        cfg = smoke.configure(setup_args(), Path(tmp))
        for _ in range(rounds):
            incident.send(cfg, incident.catalog())
    print(f"  waiting until no case is in work, at most {wait // 60} min; Ctrl-C stops the wait, not the work", flush=True)
    quiet = 0
    while time.time() < start + wait and quiet < 10:
        time.sleep(60)
        spans = investigations(f"toDateTime64({int(start)}, 6, 'UTC')")
        open_now = sum(1 for s in spans if not s["b"])
        ended = sum(1 for s in spans if s["b"])
        quiet = quiet + 1 if ended and not open_now else 0
        print(f"  {dt.datetime.now():%H:%M} ended {ended} · in work {open_now}", flush=True)


def cases(a) -> int:
    if not 1 <= a.hours <= 168:
        raise smoke.Refused("HOURS must be 1 to 168: the model calls are kept 7 days")
    if a.send < 0 or a.send and a.wait < 600:
        raise smoke.Refused("SEND is a number of rounds, WAIT 600 seconds or more")
    since = f"now64(6, 'UTC') - INTERVAL {a.hours} HOUR"
    if a.send:
        since = f"toDateTime64({int(time.time())}, 6, 'UTC')"
        send_rounds(a.send, a.wait)
    spans = [s for s in investigations(since) if s["b"] > s["a"]]
    done = {s["case"] for s in spans if s["done"]}
    print(f"\n═══ CASES ═══\n  {host_line()}")
    if not done:
        print("  UNMEASURED: no investigation concluded in this time; SEND=10 sends some")
        return 2
    took, hours = sorted(s["b"] - s["a"] for s in spans), worked_seconds(spans) / 3600
    print(f"  cases an hour      {len(done) / hours:.1f}   ({len(done)} cases in {hours:.1f} h of work, {len(spans)} investigations)")
    print(f"  in work at once    {sum(took) / 3600 / hours:.1f}   (near the agents' limit: the figure above is the host's ceiling)")
    print(f"  minutes each took  {took[len(took) // 2] / 60:.1f} median · {took[min(len(took) - 1, int(len(took) * .9))] / 60:.1f} p90")
    calls = model_calls(f"toDateTime64({int(min(s['a'] for s in spans))}, 6, 'UTC')", done)
    for c in calls:
        print(f"  {c['model']:<32s} {float(c['tout']) / max(float(c['secs']), 1e-9):6.0f} tokens/s written, per call · {c['calls']} calls")
    read, wrote = (sum(float(c[k] or 0) for c in calls) / len(done) for k in ("case_in", "case_out"))
    print(f"  tokens a case      {f'{read:,.0f} read · {wrote:,.0f} written' if read else 'UNMEASURED: no model call of these cases was read'}")
    return 0



def setup_args() -> argparse.Namespace:
    return argparse.Namespace(setup=True, tenant="", token_file="", via="intake", intake_url="", ca_file="",
                              author="", approver="none: benchmark", confirm=False)


def batch(run: str, n: int, rate: int) -> tuple[str, bytes]:
    """(vendor, body) of the n-th batch: one of three harmless kinds of event. A higher rate is more hosts, not busier
    ones: each sends one event a second, for 30 new processes of one host in 20 s are an alert (RAPID_PROCESS_SPAWN_BURST).
    No address here is on `offline-ioc-list`."""
    now = dt.datetime.now(dt.timezone.utc)
    iso, epoch, out = now.strftime("%Y-%m-%dT%H:%M:%S.000Z"), int(now.timestamp()), []
    for i in range(n * BATCH, (n + 1) * BATCH):
        host, uid = f"eps-{run}-{i % (rate + 1):05d}", f"eps-{run}-e{i}"
        out.append((
            {"event_simpleName": "ProcessRollup2", "id": uid, "timestamp": iso, "ProcessStartTime": f"{epoch}.000",
             "ComputerName": host, "UserName": f"{host}$", "aid": host, "LogonId": "999",
             "ImageFileName": "C:\\Program Files\\Inventory\\agent.exe", "ParentBaseFileName": "services.exe",
             "CommandLine": '"C:\\Program Files\\Inventory\\agent.exe" --report', "RawProcessId": 4000 + i % 30000,
             "TargetProcessId": str(i), "ParentProcessId": "700"},
            {"id": uid, "timestamp": iso, "host": host, "appname": "systemd",
             "message": "Finished logrotate.service - Rotate log files."},
            {"id": uid, "timestamp": iso, "host": host, "message":
             f'date={now:%Y-%m-%d} time={now:%H:%M:%S} devname="{host}" devid="FGT0001" eventtime={epoch}000000000 '
             f'tz="+0000" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" '
             f'srcip=198.51.100.{i % 250 + 1} srcport={20000 + i % 40000} srcintf="lan" dstip=203.0.113.200 dstport=443 '
             f'dstintf="wan" proto=6 action="close" policyid=1 service="HTTPS" duration=12 sentbyte=1840 rcvdbyte=5320'},
        )[n % 3])
    return ("crowdstrike", "os_linux", "fortinet")[n % 3], "".join(json.dumps(e) + "\n" for e in out).encode()


class Load:
    """Batches at one rate for `hold` seconds, each due at its own instant, over SENDERS connections."""

    def __init__(self, cfg: dict, run: str, first: int, rate: int, hold: int):
        self.cfg, self.run, self.first, self.rate, self.hold = cfg, run, first, rate, hold
        self.todo, self.lock, self.taken, self.refused, self.unanswered, self.start = itertools.count(), threading.Lock(), 0, {}, 0, 0.0

    def _post(self, conn: http.client.HTTPSConnection, n: int) -> None:
        vendor, body = batch(self.run, self.first + n, self.rate)
        try:
            conn.request("POST", urllib.parse.urlsplit(self.cfg["url"]).path, body, {
                "Content-Type": "application/x-ndjson", "Authorization": f"Bearer {self.cfg['token']}", "X-Aletheia-Vendor": vendor})
            answer = conn.getresponse()
            answer.read()
            status = answer.status
        except (OSError, http.client.HTTPException):
            conn.close()
            status = 0
        with self.lock:
            self.taken += BATCH if 200 <= status < 300 else 0
            self.unanswered += not status
            if status >= 300:
                self.refused[status] = self.refused.get(status, 0) + 1

    def _sender(self) -> None:
        at = urllib.parse.urlsplit(self.cfg["url"])
        conn = http.client.HTTPSConnection(at.hostname, at.port, timeout=ANSWER_S,
                                           context=ssl.create_default_context(cafile=self.cfg["ca"]))
        for n in self.todo:
            due = self.start + n * BATCH / self.rate
            if max(due, time.monotonic()) >= self.start + self.hold:
                break
            time.sleep(max(0.0, due - time.monotonic()))
            self._post(conn, n)
        conn.close()

    def go(self) -> float:
        """The rate the intake took, in events a second."""
        self.start = time.monotonic()
        threads = [threading.Thread(target=self._sender, daemon=True) for _ in range(SENDERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return self.taken / max(self.hold, time.monotonic() - self.start)


def stored(table: str, run: str, since: float) -> int:
    """This run's events in `table`. A batch vector-sink wrote twice is one until the table merges it (`sink_id`)."""
    what = "uniqExact(sink_id)" if table == "soc.events_recent" else "count()"
    after = f">= toDateTime64({int(since) - 60}, 6, 'UTC')"
    return int(rows_of(f"SELECT {what} AS n FROM {table} WHERE tenant_id = 'lab' AND startsWith(hostname, 'eps-{run}-') "
                       f"AND ingest_ts {after} AND time {after}")[0]["n"])


def flink(path: str):
    """One answer of the JobManager's REST interface, None when it gives none."""
    rc, out, _ = R.kube(["exec", "flink-jobmanager-0", "--", "curl", "-sf", f"localhost:8081{path}"], timeout=20)
    try:
        return json.loads(out) if rc == 0 else None
    except ValueError:
        return None


def source_path(jid: str) -> str:
    """Where the two counts of a job's Kafka source are read, records waiting and records read; "" when it has none."""
    for v in (flink(f"/jobs/{jid}") or {}).get("vertices", []):
        at = f"/jobs/{jid}/vertices/{v['id']}/subtasks/metrics"
        if ids := [m["id"] for m in flink(at) or [] if m["id"].endswith(".pendingRecords")]:
            both = ids[0], ids[0].replace("pendingRecords", "numRecordsIn")
            return f"{at}?get={','.join(urllib.parse.quote(i, safe='') for i in both)}"
    return ""


def flink_sources(expected: list[str]) -> dict[str, str]:
    """{job: its `source_path`}; refused when one of these jobs is not running or gives no count."""
    jobs = {j["name"]: j["jid"] for j in (flink("/jobs/overview") or {}).get("jobs", []) if j.get("state") == "RUNNING"}
    found = {name: source_path(jobs[name]) for name in expected if name in jobs}
    if missing := [name for name in expected if not found.get(name)]:
        raise smoke.Refused(f"not running, or Flink gives no count of its records: {', '.join(missing)}")
    return found


def counts(sources: dict[str, str], what: str) -> dict[str, int]:
    """{job: this count}, the jobs read at the same moment; a job that gave no answer is left out."""
    with ThreadPoolExecutor(len(sources)) as pool:
        answers = dict(zip(sources, pool.map(flink, sources.values())))
    return {name: int(float(m["sum"])) for name, got in answers.items() for m in got or [] if m["id"].endswith("." + what)}


def least_waiting(sources: dict[str, str], load: Load, ended: threading.Event) -> dict[str, int]:
    """Each job's smallest count of waiting records over the last LAST_S of the load: a pause is over by then, and what a
    job cannot keep up with has grown since the load began. A read that failed is tried again, and a job's first answer
    never counts: it may be from before the load."""
    least: dict[str, int] = {}
    answered: set[str] = set()
    ended.wait(load.hold - LAST_S - FRESH_S)
    while not ended.wait(3):
        asked, now = time.monotonic(), counts(sources, "pendingRecords")
        if asked >= load.start + load.hold - LAST_S and time.monotonic() < load.start + load.hold:
            least.update({name: min(n, least.get(name, n)) for name, n in now.items() if name in answered})
        answered |= now.keys()
    return least


def read_so_far(sources: dict[str, str]) -> dict[str, int]:
    """{job: events read until now}: the second answer of all, FRESH_S after the first. Refused, before a load is sent, when
    a job gives none."""
    got: dict[str, int] = {}
    for pause in (0, FRESH_S):
        time.sleep(pause)
        got = smoke._poll(lambda: counts(sources, "numRecordsIn"), lambda x: len(x) == len(sources), time.monotonic() + 30)
        if uncounted := [name for name in sources if name not in got]:
            raise smoke.Refused(f"the records of {', '.join(uncounted)} could not be counted: no load was sent at this rate")
    return got


def unread(sources: dict[str, str], start: dict[str, int], taken: int) -> dict[str, int | None]:
    """{job: events read since `start`} of each job that has not read `taken`, None for one that gives no count. One that
    stands still can keep an old count of waiting records; what it has read since cannot be wrong."""
    now = counts(sources, "numRecordsIn")
    return {name: now[name] - n if name in now else None for name, n in start.items() if now.get(name, n) - n < taken}


def alerts_of(run: str, began: dt.datetime) -> int:
    alerts, why = smoke.bridge_alerts("lab", began)
    if why:
        raise smoke.Refused(f"whether the load raised alerts could not be read: {why}")
    return sum(1 for x in alerts if f"eps-{run}-" in json.dumps(x, default=str))


def stage(cfg: dict, sources: dict[str, str], run: str, first: int, rate: int, hold: int, before: int,
          began: dt.datetime) -> tuple[list[str], int]:
    """(what failed at this rate, the events the intake took), the events sent before it being `before`."""
    start, load, ended = read_so_far(sources), Load(cfg, run, first, rate, hold), threading.Event()
    load.start = time.monotonic()
    with ThreadPoolExecutor(1) as pool:
        watch = pool.submit(least_waiting, sources, load, ended)
        try:
            got = load.go()
        finally:
            ended.set()
        last, want, bad = time.monotonic(), before + load.taken, []
        behind, least = want - stored("soc.events_recent", run, began.timestamp()), watch.result()
    if uncounted := [name for name in sources if name not in least]:
        raise smoke.Refused(f"at {rate}/s the waiting records of {', '.join(uncounted)} could not be counted")
    if got < 0.95 * rate:
        bad.append(f"the intake took {got:,.0f}/s")
    if load.refused or load.unanswered:
        bad.append(f"requests refused {load.refused or 0}, never answered {load.unanswered}: their events may or may not be stored")
    if behind > rate * SINK_BEHIND_S:
        bad.append(f"vector-sink was {behind:,} events behind")
    bad += [f"{name} had at least {n:,} events waiting" for name, n in least.items() if n > rate * FLINK_BEHIND_S + NOISE]
    for table in ("soc.events_recent", "soc.events_all"):
        n = smoke._poll(lambda t=table: stored(t, run, began.timestamp()), lambda x: x >= want,
                        time.monotonic() + STORED_WITHIN_S, every=10.0)
        if n != want:
            bad.append(f"{table} holds {n:,} of {want:,} after {STORED_WITHIN_S} s")
    short = smoke._poll(lambda: unread(sources, start, load.taken), lambda x: not x, time.monotonic() + 60, every=10.0)
    if uncounted := [name for name, n in short.items() if n is None]:
        raise smoke.Refused(f"at {rate}/s what {', '.join(uncounted)} read could not be counted")
    bad += [f"{name} read only {n:,} of {load.taken:,}" for name, n in short.items()]
    if raised := alerts_of(run, began):
        bad.append(f"the load raised {raised} alert(s), and it must raise none")
    print(f"  {rate:>6,}/s  {'PASS' if not bad else 'FAIL'}  took {got:,.0f}/s · stores read "
          f"{time.monotonic() - last:.0f} s after the last event" + "".join(f"\n{'':>10s}{b}" for b in bad), flush=True)
    return bad, load.taken


def eps(a) -> int:
    words = a.rates.replace(",", " ").split()
    if not words or not all(w.isdigit() and int(w) >= BATCH for w in words) or a.hold < MIN_HOLD_S:
        raise smoke.Refused(f"RATES are whole numbers of {BATCH} or more, HOLD is {MIN_HOLD_S} seconds or more")
    rates, run, best = sorted(map(int, words)), uuid.uuid4().hex[:8], 0
    sources = flink_sources(list(_module("debug_dataflow", "debug-dataflow.py").FLINK_EXPECTED.values()))
    began = dt.datetime.now(dt.timezone.utc)
    with tempfile.TemporaryDirectory(prefix="aletheia-bench-") as tmp:
        cfg = smoke.configure(setup_args(), Path(tmp))
        print(f"\n═══ EVENTS A SECOND ═══\n  {host_line()}\n  run {run}: {a.hold} s at each of {rates}, at most "
              f"{sum(rates) * a.hold:,} events, one a second of each host, batches of {BATCH} over {SENDERS} connections", flush=True)
        trial = Load(cfg, run, 0, BATCH, 3)
        trial.go()
        if trial.taken != 3 * BATCH:
            raise smoke.Refused(f"the intake took {trial.taken} of {3 * BATCH} trial events (refused {trial.refused or 0}, never "
                                f"answered {trial.unanswered}): no load was sent")
        time.sleep(TRIAL_S)
        if raised := alerts_of(run, began):
            raise smoke.Refused(f"{trial.taken} trial events raised {raised} alert(s) here: no load was sent")
        sent, first = trial.taken, 3
        for rate in rates:
            bad, taken = stage(cfg, sources, run, first, rate, a.hold, sent, began)
            sent, first = sent + taken, first + rate * a.hold // BATCH + 1
            if bad:
                break
            best = rate
    print(f"\n  kept up with       {f'{best:,} events/s for {a.hold} s' if best else 'none of these rates'}")
    print(f"  events sent        {sent:,}")
    return 0 if best else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    c = sub.add_parser("cases")
    c.add_argument("--hours", type=int, default=24)
    c.add_argument("--send", type=int, default=0)
    c.add_argument("--wait", type=int, default=7200)
    e = sub.add_parser("eps")
    e.add_argument("--rates", default="500 1000 2000 4000")
    e.add_argument("--hold", type=int, default=300)
    a = ap.parse_args()
    try:
        return cases(a) if a.what == "cases" else eps(a)
    except (smoke.Refused, subprocess.SubprocessError) as exc:
        print(f"  ✗ {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
