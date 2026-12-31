"""Read-only case-cohort snapshots. No scheduler, dispatch or estimated drain time.

Compare files locally: python3 python/agents/queue_snapshot.py t0.json t30.json.
The epoch is operator-declared: change it after restoring/resetting the IRIS store.
"""
from __future__ import annotations

import json
import math
import sys
from collections import Counter

from agents import case_progress

PENDING = {"PENDING", "STARTED_OR_STALLED"}


def case_sample(case, board, note_listing, done_status=4, close_reason=""):
    cid = case.get("case_id") or case.get("id")
    out = {"case_id": cid, "state": "UNKNOWN"}
    rows = board.get("rows") if isinstance(board, dict) else None
    notes = note_listing.get("notes") if isinstance(note_listing, dict) else None
    if (not isinstance(rows, list) or board.get("error") or not isinstance(notes, list)
            or note_listing.get("error") or any(not isinstance(n, dict) or not n.get("title") for n in notes)
            or any(not isinstance(t, dict) or t.get("task_status_id") is None
                   or not t.get("task_title") for t in rows)):
        return dict(out, why="task board or note listing unreadable")
    customer = case.get("case_customer") or case.get("client_id")
    opened = case.get("case_open_date") or case.get("open_date")
    if not customer or not opened or not any(k in case for k in ("case_close_date", "close_date")):
        return dict(out, why="case owner/open/close metadata incomplete")
    out["identity"] = [customer, opened, case.get("case_uuid") or case.get("case_soc_id") or ""]
    out["customer_id"] = customer
    out["closed"] = bool(case.get("case_close_date") or case.get("close_date"))
    r = case_progress.verdict({str(n.get("title") or "") for n in notes}, rows, done_status)
    out.update(agent_open=len(r["open"]), agent_done=r["done"], close_reason=close_reason)
    if out["closed"]:
        state = "SUPERSEDED" if close_reason == "SUPERSEDED_BY_CAMPAIGN" else "CLOSED"
        return dict(out, state=state)
    return dict(out, state={"COMPLETE": "COMPLETE", "HANDOFF": "HANDOFF",
                            "NOT-STARTED": "PENDING"}.get(r["verdict"], "STARTED_OR_STALLED"))


def compare(before, after):
    """Pair the original cohort; exits due to merge/closure are not completions."""
    for snap in (before, after):
        if snap.get("schema") != 1 or not snap.get("epoch") or not isinstance(snap.get("cases"), list):
            raise ValueError("not a case snapshot with a declared epoch")
        start, end = snap.get("started_at"), snap.get("finished_at")
        if (not isinstance(start, (int, float)) or not isinstance(end, (int, float))
                or not math.isfinite(start) or not math.isfinite(end) or start > end):
            raise ValueError("invalid snapshot window")
    if before["epoch"] != after["epoch"]:
        raise ValueError("IRIS epochs differ; cohorts cannot be paired")
    if after["started_at"] < before["finished_at"]:
        raise ValueError("snapshot windows overlap or are out of order")
    old = {str(c["case_id"]): c for c in before["cases"]}
    new = {str(c["case_id"]): c for c in after["cases"]}
    if len(old) != len(before["cases"]) or len(new) != len(after["cases"]):
        raise ValueError("duplicate case ids in snapshot")
    changes = {k: [] for k in ("completed", "handoff", "superseded", "closed", "reopened", "unknown")}
    paired = []
    for cid, a in old.items():
        b = new.get(cid)
        if (not b or not a.get("identity") or a["identity"] != b.get("identity")
                or "UNKNOWN" in (a["state"], b["state"])):
            changes["unknown"].append(cid)
            continue
        paired.append(cid)
        if (a["closed"] and not b["closed"]) or (a["state"] not in PENDING and b["state"] in PENDING):
            changes["reopened"].append(cid)
        if a["state"] != b["state"]:
            key = {"COMPLETE": "completed", "HANDOFF": "handoff", "SUPERSEDED": "superseded", "CLOSED": "closed"}.get(b["state"])
            if key and not (key == "completed" and a["closed"]):
                changes[key].append(cid)
    pending_before = sum(old[c]["state"] in PENDING for c in paired)
    pending_after = sum(new[c]["state"] in PENDING for c in paired)
    return {"status": "PARTIAL" if changes["unknown"] or not before.get("complete") or not after.get("complete") else "MEASURED",
            "epoch": before["epoch"], "cohort": len(old), "paired": len(paired),
            "new_case_ids": sorted(set(new) - set(old), key=int),
            "paired_pending_before": pending_before, "paired_pending_after": pending_after,
            "paired_pending_delta": pending_after - pending_before,
            "states_after": dict(Counter(new[c]["state"] for c in paired)),
            "transitions": changes,
            "bridge_restarted": before.get("bridge_started") != after.get("bridge_started")
                                if before.get("bridge_started") and after.get("bridge_started") else None,
            "in_flight": "UNMEASURED — case artifacts do not prove a worker is active",
            "drain_time": "UNMEASURED — two observations do not establish a stable service rate"}


def _load(path: str) -> dict:
    try:
        with open(path) as f:
            return json.load(f)
    except OSError as e:
        raise SystemExit(f"UNMEASURED: cannot read {path}: {e.strerror}") from None
    except ValueError as e:
        raise SystemExit(f"UNMEASURED: {path} is not JSON ({e}) — "
                         f"write snapshots with `make agent-stats SNAPSHOT=1 EPOCH=<label> > <file>.json`") from None


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: queue_snapshot.py BEFORE.json AFTER.json")
    before, after = _load(sys.argv[1]), _load(sys.argv[2])
    try:
        result = compare(before, after)
    except (KeyError, TypeError, AttributeError) as e:
        print(f"UNMEASURED: {sys.argv[1]} / {sys.argv[2]} are not two agent-stats snapshots of one "
              f"cohort ({type(e).__name__}: {e}) — write them with `make agent-stats SNAPSHOT=1 EPOCH=<label> > <file>.json`",
              file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["status"] == "MEASURED" else 4)
