#!/usr/bin/env python3
"""Per-hunt fixtures — each hunt carries the one event it must fire on and the near-misses it must not.

`check-fp-fixtures` already runs a SHARED benign corpus past every single-event hunt. That catches
the hunt broad enough to match ordinary traffic, and it cannot catch anything narrower, because the
near-miss that would break one hunt is specific to that hunt: a non-replication 4662 for `ad_dcsync`,
`vssadmin list shadows` for the ransomware hunt, an OAuth consent to `openid profile` for the grant
hunt. A generic corpus has no room for twenty-one different near-misses and no reason to hold them.

So the fixtures live WITH the hunt, in its own YAML, and this checks two things per hunt:

  positive   the attack shape the hypothesis describes MUST match. This is what fails when a WHERE
             clause is edited into something that matches nothing — the failure this repo keeps
             finding, and the one a clean environment is indistinguishable from.
  negative   the near-misses MUST NOT match. Each says WHY in the fixture, so a future reader knows
             which discrimination it is protecting rather than guessing from a payload.

WHAT THIS IS NOT. The positive is written from the hypothesis by a person, so it cannot be evidence
the hunt detects a real attack — it would match whatever the SQL happens to say. It is a CHANGE
detector: the pair proves the predicate still discriminates between the attack shape and its nearest
benign neighbour. Evidence about real telemetry comes from the simulator's expected trace, which runs each
scenario's events through the real gateway VRL and names the hunts predicted to fire on what comes
out, and from the sweep tracer, which sets that beside what fired in the lab. Two different bars; do
not quote one as the other.

SCOPE, and why it is not every hunt. A hunt is eligible when one row could produce a finding AND
`hunt_predicate` models at least one discriminating predicate for it. Multi-event hunts cannot fire
on a single row by construction, and a hunt whose only gate is an aggregate (`dormant_account_burst`)
has nothing on one row to discriminate WITH — a fixture for either would pass no matter what the
hunt said, which is not a check. Both are reported as skipped, with the reason. Two shapes are read
all the same: a hunt multi-event only by a row count (`count() AS n` … `HAVING n >= N`), whose
positive states `repeat: N` — N such rows of one finding — and a hunt whose outer filter is SELECT-list
signals (`WHERE worker_spawn OR webshell_write`), read signal by signal (`hunt_predicate.Signals`). A sequence
of such signals (`windowFunnel`) states each later step's row under the positive's `then`, and every one must match.

A hypothesis with more than one attack shape (two vendors, two kinds of actor) states the others under `also`, and
each must match. A near-miss a hunt leaves out because of OTHER rows of its window has no fixture: one row cannot show it.

Missing fixtures are UNMEASURED, never a pass: the count is printed and gated by a floor, so
coverage can only be lowered deliberately.

Usage:
    check-hunt-fixtures.py              # gate: fail on disagreement, and on coverage below the floor
    FIXTURES_MIN_HUNTS=20 make check-hunt-fixtures
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import hunt_predicate as HP        # noqa: E402

HUNTS = REPO / "hunts"
RED, GRN, YEL, OFF = "\033[31m", "\033[32m", "\033[33m", "\033[0m"


def _production_shape(ev: dict) -> dict:
    """`raw` is a String column holding JSON. A fixture written as a dict tests a shape the gateway
    never writes, and every hunt reading a `raw` field would then match nothing here — a green run
    that proves the opposite of what it claims."""
    return dict(ev, raw=json.dumps(ev["raw"])) if isinstance(ev.get("raw"), dict) else dict(ev)


def rows_needed(sql: str) -> int:
    """N when the hunt is multi-event only by a row count — every HAVING condition `n >= N` on a
    `count() AS n` — so N rows of one shape and one group make its finding; 0 for any other hunt."""
    s = HP.strip_comments(sql)
    if HP.min_having(s) <= 1 or re.search(r"\bIN\s*\(\s*SELECT\b|\bWITH\b", s, re.I) or "base AS" in s \
            or HP._baseline_anti_join(s):
        return 0
    having = re.search(r"\bHAVING\b(.*?)(\bORDER\s+BY\b|\bLIMIT\b|$)", s, re.I | re.S).group(1)
    for cond in re.split(r"\bAND\b", having, flags=re.I):
        m = re.fullmatch(r"\s*(\w+)\s*>=\s*\d+\s*", cond)
        if not m or not re.search(rf"\bcount\(\s*\)\s+AS\s+{m.group(1)}\b", s, re.I):
            return 0
    return HP.min_having(s)


def matcher(sql: str):
    """What a fixture row is matched with: the hunt's signals when it filters on SELECT-list aliases,
    else its WHERE (`hunt_predicate.compile_sql`)."""
    return HP.compile_hunt(sql)


def eligibility(sql: str) -> str | None:
    """None when the hunt can be fixture-checked; otherwise the reason it cannot."""
    if (HP.is_multi_event(sql) or HP.min_having(sql) > 1) and not rows_needed(sql) and not HP.sequence_steps(sql):
        return "multi-event — one row cannot produce a finding"
    compiled = HP.compile_sql(sql)
    if not sum(len(g.preds) for g in compiled.groups):
        return "no discriminating predicate on a single row — gated by an aggregate"
    if compiled.full_scan and HP.compile_signals(sql) is None:
        return "signals are SELECT-list aliases — the model flattens every branch into one OR"
    return None


def main() -> int:
    floor = int(os.getenv("FIXTURES_MIN_HUNTS", "20"))
    failures: list[str] = []
    covered, missing, skipped = [], [], []

    for path in sorted(HUNTS.rglob("*.yaml")):
        if path.name.startswith("_"):
            continue
        doc = yaml.safe_load(path.read_text()) or {}
        name, sql = doc.get("name", path.stem), doc.get("sql", "")

        why_not = eligibility(sql)
        if why_not:
            skipped.append((name, why_not))
            continue

        fx = doc.get("fixtures") or {}
        pos, negs = fx.get("positive"), fx.get("negative") or []
        if not pos or not negs:
            missing.append(name)
            continue

        compiled = matcher(sql)
        covered.append(name)

        for shape in (pos, *(fx.get("also") or [])):
            if not compiled.match(_production_shape(shape["event"])).fires:
                failures.append(
                    f"{name}: the POSITIVE fixture does not match — the hunt would not fire on the very\n"
                    f"    shape its hypothesis describes ({shape.get('why', 'no reason recorded')}).\n"
                    f"    Either the WHERE clause stopped matching the attack, or the fixture is wrong.")
        steps = HP.sequence_steps(sql)
        if steps:
            then = pos.get("then") or []
            if len(then) < len(steps[1]) - 1:
                failures.append(f"{name}: a sequence of {len(steps[1])} steps needs a row of each under the POSITIVE's `then`")
            for row in then:
                if not compiled.match(_production_shape(row)).fires:
                    failures.append(f"{name}: a later step of the POSITIVE fixture does not match: {row}")
        need, repeat = rows_needed(sql), pos.get("repeat", 1)
        if need and (not isinstance(repeat, int) or isinstance(repeat, bool) or repeat < need):
            failures.append(
                f"{name}: the hunt needs {need} rows of one finding (`HAVING … >= {need}`) and the POSITIVE\n"
                f"    fixture states `repeat: {repeat}` — say how many such rows the attack shape is.")

        for neg in negs:
            v = compiled.match(_production_shape(neg["event"]))
            if v.fires:
                failures.append(
                    f"{name}: a NEGATIVE fixture MATCHED — the hunt is broader than its hypothesis.\n"
                    f"    near-miss: {neg.get('why', 'no reason recorded')}\n"
                    f"    matched on: {', '.join(v.reasons) or '(no reason reported)'}")

    print(f"\n  hunts with fixtures : {len(covered)}")
    print(f"  hunts without       : {len(missing)}  {'· '.join(missing) if missing else ''}")
    print(f"  not applicable      : {len(skipped)}")
    for n, r in skipped:
        print(f"      {n:36s} {r}")
    print()

    if failures:
        for f in failures:
            print(f"  {RED}✗{OFF} {f}")
        print(f"\n  {RED}✗{OFF} {len(failures)} fixture disagreement(s)\n")
        return 1

    if len(covered) < floor:
        print(f"  {RED}✗{OFF} {len(covered)} hunt(s) carry fixtures, floor is {floor}. A hunt that")
        print("    lost its fixtures is unmeasured, which is not the same as passing. Add them back,")
        print("    or lower FIXTURES_MIN_HUNTS deliberately and say why.\n")
        return 1

    print(f"  {GRN}✅{OFF} {len(covered)} hunt(s): the attack shape fires and every near-miss does not")
    if missing:
        print(f"  {YEL}—{OFF} {len(missing)} eligible hunt(s) still UNMEASURED (floor {floor} met)")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
