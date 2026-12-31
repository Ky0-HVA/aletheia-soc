#!/usr/bin/env python3
"""Can this deployment work an incident: two attacks and one harmless piece of work, from the log to the conclusion.

usage: make incident-test [ONLY=id,id] [WAIT=seconds] · make incident-test LIST=1 · make check-incident-test

Sends the scenarios of scripts/incident-tests.yaml through the intake as test tenant lab (log events only: nothing runs
on a host), then reads the platform's own books until every case is concluded or WAIT is over. Each scenario ends as
PASS, FAIL, or UNMEASURED when a book could not be read or the agents were not done. Exit 0 when all pass, 1 when one
failed, 2 when one could not be told or nothing was sent."""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import sys
import tempfile
import time
import uuid
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_reader as R  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
CATALOG = REPO / "scripts" / "incident-tests.yaml"
PEOPLE = ("j.moreau", "l.haddad", "s.okafor", "m.lindqvist", "r.castillo", "n.petrov", "a.fischer", "t.nakamura")
THRESHOLD = 70
PRICE = {"low": 4, "medium": 8, "high": 15, "critical": 25}
PASS, FAIL, UNMEASURED = "PASS", "FAIL", "UNMEASURED"

_spec = importlib.util.spec_from_file_location("smoke_test", REPO / "scripts" / "smoke-test.py")
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)


def catalog(only: str = "") -> list[dict]:
    found = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))["scenarios"]
    wanted = {x.strip() for x in only.split(",") if x.strip()}
    if wanted - {s["id"] for s in found}:
        raise smoke.Refused(f"ONLY names no scenario {sorted(wanted - {s['id'] for s in found})}: make incident-test LIST=1")
    return [s for s in found if not wanted or s["id"] in wanted]


def render(scenario: dict, run: str, end: dt.datetime) -> tuple[str, list[dict]]:
    """(the machine, its events), the last one at `end`. The names follow from the run, so they are new each time."""
    n = int(run[:8], 16)
    names = {"N": f"{n % 9000 + 1000}", "USER": PEOPLE[n % len(PEOPLE)]}
    host, user = smoke._subst(scenario["host"], names), smoke._subst(scenario["user"], names)
    last, out = scenario["steps"][-1]["at"], []
    for i, step in enumerate(scenario["steps"]):
        at = end - dt.timedelta(seconds=last - step["at"])
        event = {"event_simpleName": "ProcessRollup2", "id": f"{run}-{scenario['id']}-{i}",
                 "timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "ProcessStartTime": f"{int(at.timestamp())}.000",
                 "ComputerName": host, "UserName": user, "aid": uuid.uuid5(uuid.NAMESPACE_DNS, host).hex,
                 "LogonId": str(n % 10 ** 6), "ImageFileName": "C:" + step["image"], "CommandLine": step["cmd"],
                 "ParentBaseFileName": step["parent"], "RawProcessId": 4000 + 8 * i,
                 "TargetProcessId": str(n % 10 ** 6 + 8 * i), "ParentProcessId": str(n % 10 ** 6 - 8)}
        out.append({"tech": scenario["id"], "vendor": "crowdstrike", "event": event})
    return host, out



def problems(scenario: dict, rows: list[dict], sent: int, rules: list[dict], matches) -> list[str]:
    """What the scenario does not do that the catalog says, from its events as the gateway maps them."""
    if len(rows) != sent:
        return [f"{scenario['id']}: the gateway emitted {len(rows)} rows of {sent} events"]
    hit = [r for r in rules if any(matches(r, row) for row in rows)]
    raised = {r["realtime"] for r in hit if r.get("realtime")}
    score = sum(PRICE[r["level"]] for r in hit)
    if scenario["want"] == "TP" and scenario["alert"] not in raised:
        return [f"{scenario['id']}: raises {sorted(raised) or 'no alert'}, not {scenario['alert']}"]
    if scenario["want"] == "none" and (raised or score >= THRESHOLD):
        return [f"{scenario['id']}: harmless work raises {sorted(raised)} and scores {score} of {THRESHOLD}"]
    return []


def check() -> int:
    import gateway_vrl
    import sigma_predicate
    kind, how = gateway_vrl.runner()
    if kind is None:
        print(f"  ⚠ the incident scenarios are UNMEASURED (no vector binary and no docker): {how}")
        return 2
    rules, transforms, bad = sigma_predicate.compiled_rules()[0], gateway_vrl.gateway_transforms(), []
    for s in catalog():
        _host, events = render(s, "0123456789ab", gateway_vrl.NOW)
        got = gateway_vrl.map_events([e["event"] for e in events], "crowdstrike", transforms)
        bad += [f"{s['id']}: {got['error']}"] if got.get("error") else \
            problems(s, got.get("rows") or [], len(events), rules, sigma_predicate.matches)
    print("\n".join(f"  ✗ {b}" for b in bad) or f"  ✓ incident scenarios OK ({len(catalog())}, through {how}): each attack "
          "raises the alert it names, the harmless work none")
    return int(bool(bad))



def concluded(tenant: str, since: dt.datetime) -> tuple[dict | None, str]:
    """({case id: what its first report concluded}, "") since the run started, or (None, why it could not be read)."""
    code = ("import json; from agents import iris_enrich as ie; "
            f"print(json.dumps(ie.chat_events({int(since.timestamp() * 1000)}, [{tenant!r}]), default=str))")
    rc, out, err = R.kube(["exec", "deploy/iris-mcp", "--", "python", "-c", code], timeout=60)
    try:
        doc = json.loads(out.strip().splitlines()[-1]) if rc == 0 else {"error": R.first_line(err) or f"exit {rc}"}
    except (ValueError, IndexError):
        doc = {"error": "iris-mcp answered no JSON"}
    if doc.get("error"):
        return None, str(doc["error"])
    return {int(e["case_id"]): e for e in doc.get("events") or [] if e.get("event") == "report_ready"}, ""


def judge(scenario: dict, alerts: list[dict], reports: dict, done: bool) -> tuple[str, str]:
    """(PASS, FAIL, UNMEASURED or "" while it may still change, what was seen) of one scenario."""
    cases = sorted({int(a["case_id"]) for a in alerts if int(a.get("case_id") or 0) > 0})
    ended = {c: str(reports[c].get("ai_verdict") or "no verdict") for c in cases if c in reports}
    seen = f"{len(alerts)} alert(s); " + (", ".join(f"case {c}: {ended.get(c, 'not concluded')}" for c in cases) or "no case")
    if ended:
        seen += f"; the first report after {min(int(reports[c].get('took_s') or 0) for c in ended) // 60} min"
    if scenario["want"] == "none":
        if "TP" in ended.values():
            return FAIL, seen
        settled = all(c in ended for c in cases) and done
        return (PASS if settled else UNMEASURED if done else ""), seen
    if "TP" in ended.values():
        return PASS, seen
    if cases and len(ended) == len(cases):
        return FAIL, seen
    return ("" if not done else UNMEASURED if cases else FAIL), seen


def send(cfg: dict, scenarios: list[dict]) -> dict:
    """{scenario id: its machine}, every event sent; Refused when the intake did not take one."""
    run, hosts = uuid.uuid4().hex[:12], {}
    for s in scenarios:
        hosts[s["id"]], events = render(s, run, dt.datetime.now(dt.timezone.utc))
        state, detail = smoke.send_intake(cfg, events)
        if state != smoke.OK:
            raise smoke.Refused(f"the intake did not take {s['id']}: {detail}")
        print(f"  sent {s['id']:<16s} {len(events)} events of {hosts[s['id']]}: {s['name']}", flush=True)
    return hosts


def follow(tenant: str, scenarios: list[dict], hosts: dict, since: dt.datetime, wait: int) -> dict:
    """{scenario id: (state, what was seen)}, printed as it changes, until all are told or `wait` seconds are over."""
    told, end = {}, time.monotonic() + wait
    while True:
        done = time.monotonic() >= end
        alerts, why = smoke.bridge_alerts(tenant, since)
        reports, why2 = concluded(tenant, since)
        for s in sorted(scenarios, key=lambda x: x["want"] == "none"):
            mine = [a for a in alerts or [] if hosts[s["id"]].lower() in json.dumps(a, default=str).lower()]
            attacks = [told[x["id"]][0] for x in scenarios if x["want"] == "TP"] if s["want"] == "none" else []
            late = done or (bool(attacks) and all(attacks))
            now = (UNMEASURED if done else "", why or why2) if alerts is None or reports is None else judge(s, mine, reports, late)
            now = ("", now[1]) if now[0] == UNMEASURED and not done else now
            if now != told.get(s["id"]):
                print(f"  {dt.datetime.now():%H:%M:%S} {s['id']:<16s} {now[0] or '…':<11s} {now[1]}", flush=True)
            told[s["id"]] = now
        if done or all(state for state, _seen in told.values()):
            return told
        time.sleep(20)


def main() -> int:
    ap = argparse.ArgumentParser(description="Two attacks and one harmless piece of work, from the log to the conclusion")
    ap.add_argument("--only", default="")
    ap.add_argument("--wait", type=int, default=3600)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        return check()
    try:
        scenarios = catalog(a.only)
        if a.list:
            print("\n".join(f"  {s['id']:<16s} must end as {'a TP case' if s['want'] == 'TP' else 'no TP case'}: {s['name']}" for s in scenarios))
            return 0
        with tempfile.TemporaryDirectory(prefix="aletheia-incident-") as tmp:
            args = argparse.Namespace(setup=True, tenant="", token_file="", via="intake", intake_url="", ca_file="",
                                      author="", approver="none: incident test", confirm=False)
            cfg, since = smoke.configure(args, Path(tmp)), dt.datetime.now(dt.timezone.utc)
            hosts = send(cfg, scenarios)
    except smoke.Refused as exc:
        print(f"  ✗ {exc}", file=sys.stderr)
        return 2
    print(f"  waiting for the cases and what the agents conclude, at most {a.wait // 60} min; Ctrl-C stops the wait, not the work")
    told = follow(args.tenant, scenarios, hosts, since, a.wait)
    states = [state for state, _seen in told.values()]
    print("\n═══ INCIDENT TEST ═══")
    for s in scenarios:
        print(f"  {told[s['id']][0]:<11s} {s['id']:<16s} {told[s['id']][1]}")
    print("  Look: make status · make agent-status · make case-replay CASE=<id> · DFIR-IRIS (make port-forward)")
    return 1 if FAIL in states else 2 if UNMEASURED in states else 0


if __name__ == "__main__":
    sys.exit(main())
