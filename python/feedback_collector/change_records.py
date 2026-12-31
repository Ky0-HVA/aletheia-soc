"""`make change-record`: add, list, close and confirm a tenant's change records, in the one pod that holds the knowledge
store's role. Exit 0 done · 2 refused, nothing written · 3 the store could not be asked."""
from __future__ import annotations

import argparse
import sys

from pydantic import ValidationError

from _common import knowledge, sop_dag
from agents import chain_score, change_records, task_kind

LISTS = ("accounts", "hosts", "namespaces", "workloads", "actions")
TEXTS = ("id", "person", "from", "to", "author", "approver", "reason", "case")
COMMANDS = ("steps", "others")


def _split(value: str) -> list:
    return [p.strip() for p in value.split(",") if p.strip()]


def _commands(value: str) -> list:
    return [line.strip() for line in value.splitlines() if line.strip()]


def add(a) -> int:
    rec = change_records.ChangeRecord(
        change_id=a["id"], person=a["person"], starts_at=a["from"], ends_at=a["to"], reason=a["reason"],
        declared_by=a["author"], approved_by=a["approver"], steps=_commands(a["steps"]), **{k: _split(a[k]) for k in LISTS})
    got = knowledge.add_change(a["tenant"], rec.model_dump())
    print(f"change record {rec.change_id} of tenant {a['tenant']} is stored, `{rec.attestation}`: the names are as typed, "
          f"nothing proves them. It covers events from {max(rec.starts_at, got['created_at']).isoformat()} to "
          f"{rec.ends_at.isoformat()}: work done before the record was written is not announced work")
    exact = [x for x in rec.actions if x.split(":", 1)[0] not in sop_dag.LIFECYCLE_KINDS]
    if exact:
        print(f"  compared with an event's rule_id, letter for letter: {', '.join(exact)}. The kinds are "
              f"{', '.join(sop_dag.LIFECYCLE_KINDS)}")
    print(f"  {len(rec.steps)} step(s), each a whole command line the log must hold in this order: "
          + ("once the work is done, a second person confirms the case it raised (DO=confirm)" if rec.steps
             else "without them it supports a benign reading and can end no case"))
    return 0


def listing(a) -> int:
    rows = knowledge.changes(a["tenant"])
    print(f"{len(rows)} change record(s) of tenant {a['tenant']}, newest window first")
    for r in rows:
        ended = f" · closed {r['closed_at']} by {r['closed_by']}" if r["closed_at"] else ""
        print(f"  {r['change_id']} · {r['starts_at']} → {r['ends_at']}{ended} · {r['attestation']}\n"
              f"    {r['person']} as {', '.join(r['accounts'])} · "
              + " · ".join(f"{k} {', '.join(r[k])}" for k in LISTS[1:] if r[k])
              + f"\n    declared by {r['declared_by']} at {r['created_at']}, approved by {r['approved_by']}"
              + (f" · {r['reason']}" if r["reason"] else "")
              + "".join(f"\n    step {i}: {s}" for i, s in enumerate(r["steps"], 1))
              + (f"\n    the run of case {r['confirmed_case']} confirmed by {r['confirmed_by']} at {r['confirmed_at']}"
                 if r["confirmed_by"] else "") + "".join(f"\n    the host's own: {o}" for o in r["confirmed_others"]))
    return 0


def close(a) -> int:
    if not a["author"].strip():
        raise knowledge.Refused("name who closes it: AUTHOR=")
    got = knowledge.close_change(a["tenant"], a["id"], a["author"])
    print(f"change record {got['change_id']} of tenant {a['tenant']} is closed: it covers nothing from now on")
    return 0


def confirm(a) -> int:
    """A second person's word, given with the one who did the work, that the run a case holds is the announced one. Refused
    for a record that lists no step: there is nothing to compare the run with."""
    if not a["case"].strip() or not a["author"].strip():
        raise knowledge.Refused("name the case and who confirms its run: CASE= AUTHOR=")
    row = next((r for r in knowledge.changes(a["tenant"]) if r["change_id"] == a["id"].strip()), None)
    if row is None:
        raise knowledge.NotFound(f"tenant {a['tenant']} holds no change record {a['id']}")
    if not row["steps"]:
        raise knowledge.Refused(f"change record {row['change_id']} lists no step, so no run can be compared with it")
    rec = change_records.ChangeRecord(**{**row, "confirmed_case": a["case"].strip().lstrip("#"), "confirmed_by": a["author"],
                                         "confirmed_others": _commands(a["others"])})
    got = knowledge.confirm_change(a["tenant"], rec.model_dump())
    print(f"the run of change record {rec.change_id} in case {rec.confirmed_case} of tenant {a['tenant']} is confirmed by "
          f"{rec.confirmed_by} at {got['confirmed_at'].isoformat()}: the name is as typed, nothing proves it"
          + (f". It takes the place of {row['confirmed_by']}'s word on case {row['confirmed_case']}" if row["confirmed_by"] else ""))
    print(f"  {len(rec.confirmed_others)} command line(s) of other accounts named as the host's own")
    print(f"  Kira reads it on the case's next run (a task titled `{task_kind.ASK_KIRA}` on the case). It counts only when given "
          f"more than {chain_score.GAP.seconds // 60} minutes after the last step, and the case ends FP only when the log holds "
          f"every step and nothing beside them")
    return 0


DO = {"add": add, "list": listing, "close": close, "confirm": confirm}


def main(argv: list) -> int:
    p = argparse.ArgumentParser(prog="change-record")
    p.add_argument("do", choices=DO)
    for flag in ("tenant", *TEXTS, *LISTS, *COMMANDS):
        p.add_argument(f"--{flag}", default="")
    a = vars(p.parse_args(argv))
    try:
        return DO[a["do"]](a)
    except ValidationError as e:
        print(f"✗ refused, nothing written: {change_records.why_refused(e)}")
    except (knowledge.Refused, knowledge.NotATenant) as e:
        print(f"✗ refused, nothing written: {e}")
    except knowledge.KnowledgeError as e:
        print(f"✗ fault, the store could not be asked: {e}")
        return 3
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
