#!/usr/bin/env python3
"""Print ONE case as DFIR-IRIS holds it: the Summary tab, what a campaign umbrella merged, and the
notes the agents wrote — so the judgement no check can make has something to be made from.

`measure-agent-quality` grades whether every value in a report is REAL. Whether the conclusion
FOLLOWS from the evidence is the other half, and it needs a human reading one case end to end. That
was possible only through the IRIS web UI, which means it did not happen during a terminal session —
so the axis stayed MANUAL in the sense of "nobody did it" rather than "a person decided".

For a campaign umbrella it also prints the merge basis and every member, because "are these the same
incident" is the question the Summary is answering and the members are the answer's inputs.

Reads only. Runs inside the bridge, like every other target that reads IRIS.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "python"))

FALLBACK_TITLES: tuple = ()


def _rule(title: str) -> None:
    print(f"\n{'═' * 78}\n{title}\n{'═' * 78}")


_GROUPS = (
    ("WHAT THE PLANNER WAS GIVEN", ("Kira — Triage",)),
    ("WHAT WAS CONCLUDED", ("Kira — Findings", "VERA Investigation", "Attack Campaign Report",
                            "Final Incident Report", "Kira — Interim")),
    ("HOW THIS CASE CAME TO EXIST", ("Campaign — merged", "Related Cases", "Investigation Scope",
                                     "Enrichment —")),
    ("EVIDENCE — the rows every conclusion above rests on", ()),
)


def _group_of(title: str) -> int:
    for i, (_, prefixes) in enumerate(_GROUPS):
        if any(title.startswith(p) for p in prefixes):
            return i
    return len(_GROUPS) - 1


def _owner(title: str) -> str:
    """Which tier owns this task. The board mixes three, and they answer different questions."""
    from agents import task_kind
    for test, who in ((task_kind.is_response, "analyst"), (task_kind.is_tora, "TORA"),
                      (task_kind.is_vera, "VERA"), (task_kind.is_phase, "phases")):
        if test(title):
            return who
    return "other"


def main() -> int:
    cid = os.getenv("CASE") or (sys.argv[1] if len(sys.argv) > 1 else "")
    if not str(cid).isdigit():
        print("  ⛔ CASE is required: make case-summary CASE=163")
        return 2
    cid = int(cid)
    from agents import iris_enrich, task_kind

    try:
        full = iris_enrich.get_case(cid) or {}
    except Exception as e:                                  # noqa: BLE001
        print(f"  ✗ could not read case {cid}: {e!r} — UNMEASURED, not an empty case")
        return 2
    if not full:
        print(f"  ✗ case {cid} returned nothing. Either it does not exist, or the read failed — "
              f"those are different, and this cannot tell them apart from here.")
        return 2

    summary = str(full.get("case_description") or "")
    name = str(full.get("case_name") or "")
    _rule(f"CASE #{cid} — {name}")
    _opened, _closed = iris_enrich.case_dates(full)
    print(f"  opened {_opened or '—'} · closed {_closed or 'no (open)'}")

    rec = iris_enrich.case_record(cid)
    alert = rec.get("alert") if isinstance(rec, dict) and isinstance(rec.get("alert"), dict) else {}
    if not alert:
        print(f"  record  none read — {(rec or {}).get('error') if isinstance(rec, dict) else rec}")
    else:
        print(f"  record  tenant {rec.get('tenant_id')} · kind {rec.get('kind')} · AI verdict "
              f"{((rec.get('verdict') or {}).get('ai_final_verdict')) or '—'}")
    if isinstance(rec, dict) and (rec.get("role") == "container" or rec.get("kind") == "campaign"):
        members, after = [], ""
        while True:
            got = iris_enrich.case_members(cid, after=after) if after else iris_enrich.case_members(cid)
            if not isinstance(got, dict) or got.get("error"):
                print(f"  members  not all read — {(got or {}).get('error') if isinstance(got, dict) else got}")
                break
            members += [dict(r.get("alert") or {}, cid=r.get("member_case_id") or None)
                        for r in got.get("rows") or [] if isinstance(r, dict)]
            after = str(got.get("next") or "")
            if not after:
                break
        kind, val = str(alert.get("entity_kind") or ""), str(alert.get("entity_value") or "")
        reason = str(alert.get("campaign_reason") or "").strip() or "same-entity burst"
        _rule("WHAT THIS UMBRELLA MERGED")
        print(f"  pivot   {kind}={val}" if kind and val
              else "  pivot   none — correlated through the entity graph, not a shared value")
        print(f"  basis   {reason}")
        print(f"  members {len(members)} detection(s), {sum(1 for m in members if m.get('cid'))} case(s)")
        if members:
            print(f"\n  {'CASE':<7}{'SEV':<10}{'SHARES PIVOT':<14}{'DETECTION':<34}ENTITIES")
            for m in members:
                ent = " ".join(f"{k}={m[k]}" for k in ("hostname", "user_name", "src_ip", "dst_ip")
                               if m.get(k)) or "—"
                shares = ("—" if not (kind and val)
                          else ("yes" if str(m.get(kind) or "") == val else "NO"))
                print(f"  #{str(m.get('cid', '?')):<6}{str(m.get('severity_id') or '—'):<9} {shares:<13} "
                      f"{str(m.get('rule_id') or '—'):<33} {ent}")
            if kind and not alert.get("campaign_reason"):
                off = [m for m in members if str(m.get(kind) or "") != val]
                if off:
                    print(f"\n  ✗ {len(off)} member(s) do NOT carry {kind}={val}, and this umbrella "
                          f"states no cross-entity basis — read those rows first.")

    _rule("SUMMARY TAB (what an analyst opening this case sees first)")
    print(summary or "  (empty — nothing has written the Summary yet)")

    _rule("TASKS (what was delegated, and what came back)")
    try:
        tasks = iris_enrich.list_case_tasks(cid) or []
    except Exception as e:                                  # noqa: BLE001
        tasks = []
        print(f"  ✗ could not read the Tasks tab: {e!r} — UNMEASURED, not an empty board")
    if tasks:
        _by = {}
        for t in tasks:
            _by.setdefault(_owner(str(t.get("task_title") or "")), []).append(t)
        for _grp in ("TORA", "VERA", "phases", "other", "analyst"):
            _rows = _by.get(_grp) or []
            if not _rows:
                continue
            _done = sum(1 for t in _rows if str(t.get("task_status", "")).lower() == "done")
            _note = " (yours by design)" if _grp == "analyst" else ""
            print(f"\n  {_grp.upper()} — {_done}/{len(_rows)} done{_note}")
            if _grp == "phases" and len(_rows) > 8:
                _open = [t for t in _rows if str(t.get("task_status", "")).lower() != "done"]
                print(f"    {len(_rows)} playbook phase(s); the open ones follow")
                _names = [iris_enrich._task_title(t.get("task_title")).lower() for t in _rows]
                if len(_names) != len(set(_names)):
                    print(f"    ✗ {len(_names) - len(set(_names))} phase(s) on the board twice — a duplicate task")
                for t in _open:
                    print(f"    OPEN  {t.get('task_title') or ''}")
                continue
            for t in sorted(_rows, key=lambda x: str(x.get("task_status", ""))):
                has = "yes" if iris_enrich._RESULT_MARK.strip() in str(t.get("task_description") or "") \
                      else "—"
                print(f"    {str(t.get('task_status') or '?'):<9} {has:<7} {t.get('task_title') or ''}")
        done = [t for t in tasks if str(t.get("task_status", "")).lower() == "done"]
        blank = [t for t in done
                 if iris_enrich._RESULT_MARK.strip() not in str(t.get("task_description") or "")
                 and (task_kind.is_tora(t.get("task_title")) or task_kind.is_vera(t.get("task_title")))]
        if blank:
            print(f"\n  ⚠ {len(blank)} agent task(s) are Done carrying no recorded result — either "
                  f"they closed before this was wired, or the write was rejected.")
    elif not tasks:
        print("  (no tasks on this case)")

    _rule("NOTES")
    listed = {}
    try:
        listed = iris_enrich.list_case_notes(cid) or {}
    except Exception as e:                                  # noqa: BLE001
        listed = {"error": repr(e)}
    if listed.get("error"):
        print(f"  ⚠ note listing failed ({listed['error']}) — falling back to KNOWN titles only, "
              f"so anything the agents titled at run time (TORA's per-question notes) is missing.")
        titles = list(FALLBACK_TITLES) or list(iris_enrich.AGENT_NOTE_TITLES)
        rows = [{"id": None, "title": t} for t in titles]
    else:
        rows = listed.get("notes") or []
        if not rows:
            print(f"  (the listing returned no notes · tried: {listed.get('tried')})")
    bodies: list = []
    for n in rows:
        t = str(n.get("title") or "")
        try:
            body = (iris_enrich.read_note(cid, n["id"]) if n.get("id")
                    else iris_enrich.get_note_body(cid, t)) or ""
        except Exception:                                   # noqa: BLE001
            body = ""
        if body.strip():
            bodies.append((t, body))

    first: dict = {}
    dupes: dict = {}
    for t, body in bodies:
        key = hash(body.strip())
        if key in first:
            dupes.setdefault(first[key], []).append(t)
        else:
            first[key] = t
    if dupes:
        print("\n  ⚠ IDENTICAL EVIDENCE — these notes carry byte-for-byte the same body, which means "
              "the\n    tasks behind them retrieved the same rows. Printed once, named here:")
        for keep, same in dupes.items():
            print(f"      {keep}\n        = {' · '.join(same)}")
        print("    Same rows under different questions is a RETRIEVAL result, not four answers: "
              "look at\n    whether each task's own query survived, in `Kira — Findings & Synthesis`.")

    _shown: set = set()
    for gi, (label, _) in enumerate(_GROUPS):
        _in_group = [(t, b) for t, b in bodies
                     if _group_of(t) == gi and t not in _shown
                     and not any(t in v for v in dupes.values())]
        if not _in_group:
            continue
        print(f"\n{'─' * 78}\n  {label}\n{'─' * 78}")
        for t, body in _in_group:
            _shown.add(t)
            print(f"\n──── {t} ({len(body)} chars) " + "─" * max(0, 50 - len(t)))
            print(body)
    print(f"\n{'═' * 78}")
    print("  Read it for the judgement: whether each conclusion follows from the indicators the agents "
          "wrote\n  down, and whether those are in the case's own evidence.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
