#!/usr/bin/env bash
set -uo pipefail
KUBE="${KUBE:-kubectl}"
$KUBE -n "${NS}" exec -i deploy/cep-iris-bridge -- env TENANT="${TENANT}" DAYS="${DAYS:-1}" python - <<'PY'
import json
import os
import sys
import time
from agents import iris_enrich as ie

names = [t.strip() for t in os.environ["TENANT"].split(",") if t.strip()]
days = float(os.environ.get("DAYS") or 1)
got = ie.alert_stats(names, days)
if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("tenants"), list):
    print(f"  ✗ UNMEASURED: the alert table did not answer: {got.get('error') if isinstance(got, dict) else got!r}")
    sys.exit(2)
cols = ("received", "open", "folded", "duplicate", "triaged_fp", "filed", "dropped", "unmapped", "unreadable",
        "unsettled", "retrying")
print(f"== Alert table — the last {days:g} day(s), tenants {', '.join(names)} ==")
print(f"  {'tenant':16s} " + " ".join(f"{c:>10s}" for c in cols) + f" {'p50→case':>9s} {'p90→case':>9s}")
seen = set()
for t in got["tenants"]:
    seen.add(t.get("tenant_id"))
    took = [f"{t[q] // 60}m{t[q] % 60:02d}s" if q in t else "-" for q in ("to_case_p50_s", "to_case_p90_s")]
    print(f"  {str(t.get('tenant_id')):16s} " + " ".join(f"{t.get(c, 0):>10d}" for c in cols)
          + f" {took[0]:>9s} {took[1]:>9s}")
for n in names:
    if n not in seen:
        print(f"  {n:16s} no alert received in the window")

now_ms = int(time.time() * 1000)
since_ms = int((time.time() - min(days, float(ie.ALERTS_RECEIVED_MAX_DAYS)) * 86400.0) * 1000)
print(f"\n== EV-4 Per-rule alert volume & non-attack denominators (last {min(days, float(ie.ALERTS_RECEIVED_MAX_DAYS)):g} day(s)) ==")
for n in names:
    rec = ie.alerts_received(n, since_ms, now_ms)
    if not isinstance(rec, dict) or rec.get("error") or not isinstance(rec.get("rows"), list):
        err = rec.get("error") if isinstance(rec, dict) else rec
        print(f"  [rule] {n}: UNMEASURED — alerts_received failed ({err})")
        continue
    rows = rec["rows"]
    if not rows:
        print(f"  [rule] {n}: 0 alerts in window (denominator 0 — UNMEASURED precision)")
        continue
    by_rule = {}
    for r in rows:
        rid = str(r.get("rule_id") or "unknown")
        b = by_rule.setdefault(rid, {"received": 0, "non_attack": 0, "open": 0, "folded": 0,
                                     "duplicate": 0, "triaged_fp": 0, "filed": 0, "dropped": 0})
        b["received"] += 1
        st = str(r.get("state") or "")
        st = "dropped" if st.startswith("dropped") else st
        if st in b:
            b[st] += 1
        sim_run = str(r.get("sim_run_id") or "").strip()
        prov = {}
        raw_j = r.get("alert_json")
        if not sim_run and isinstance(raw_j, str) and raw_j.strip():
            try:
                prov = ie.event_provenance(json.loads(raw_j))
            except Exception:
                prov = {}
        if not sim_run and not prov.get("sim_run_id") and not prov.get("sim_scenario"):
            b["non_attack"] += 1
    print(f"  [rule] {'tenant':12s} {'rule_id':36s} {'received':>8s} {'non_atk':>8s} {'open':>6s} {'folded':>6s} {'dup':>6s} {'tora_fp':>7s} {'filed':>6s} {'drop':>6s}")
    for rid, b in sorted(by_rule.items(), key=lambda kv: (-kv[1]["received"], kv[0])):
        print(f"  [rule] {n:12s} {rid:36s} {b['received']:8d} {b['non_attack']:8d} {b['open']:6d} "
              f"{b['folded']:6d} {b['duplicate']:6d} {b['triaged_fp']:7d} {b['filed']:6d} {b['dropped']:6d}")
    if rec.get("more"):
        print(f"  [rule] {n}: page cap ({ie.ALERTS_RECEIVED_PAGE}) reached — counts above are a lower bound")

waiting = got.get("waiting") or []
print(f"\n== Held for a retry, oldest first: {len(waiting)} ==")
for w in waiting:
    print(f"  {w.get('tenant_id')}  {w.get('alert_key')}  rule={w.get('rule_id')}  tries={w.get('attempts')}  "
          f"waiting={int(w.get('waiting_s') or 0) // 60} min  next={w.get('next_attempt_at')}")
    print(f"      last error: {w.get('last_error')}")
PY
