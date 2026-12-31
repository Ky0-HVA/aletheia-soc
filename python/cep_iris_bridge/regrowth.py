"""Whether an incident's container grew after the Kira run that read it, from what the case state store holds.

Two facts decide it, both stamped by the store's own clock (`now64(6)` on the one ClickHouse that holds `soc_state`):
when each case folded into the container last had its member row written (`case_state.folded`, `joined_us`), and when
the container's runs were dispatched (its entry in Kira's queue, `case_state.queue`: `last_dispatch_ms`, its latest
run; `concluded_from_ms`, the run whose conclusion is the latest stored). The bridge holds neither, so a restart
forgets no fold. A dispatch whose `dispatched` row the store does not hold (a refused write, a restart between the
send and that row, a conclusion that names no run) reads as the start of the case: every member counts as joined
after it, so the doubt costs a run or a named case, never a member left out. A member is a case folded in (founding
or merged, its row `moving` or `moved`), never the container itself; a fold that failed is no member. Pure: no I/O.

An alert on an action its case had not seen, absorbed with no case of its own, counts too (`other_us`), but not at once:
a session types thirty commands, and a run for the first of them would leave none of the case's three for the last. It
asks for a run once nothing new has joined for one dedup window, or once the first unread one has waited the life of a
dedup record (`grouping_policy`: `dedup_bucket_s`, `dedup_ttl_s`), so one run reads what came together.

Not seen here: a fold whose row lands after Kira's run read the case and before the bridge wrote that run's
`dispatched` row (the row is written once the send returns), and an absorbed alert on an action the case had seen.
"""
from __future__ import annotations

import time

from _common import grouping_policy

LIVE = ("moving", "moved")


def _at(value) -> int | None:
    """A stored time as an int above 0, else None: absent, zero, a bool or no number is no time."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return int(value)


def joined(folded, own: int) -> list | None:
    """`[(case id, µs)]` of the cases folded into container `own`, from `case_state.folded`; None when that is no list
    or a member's row carries no time (a store read from before `joined_us`): UNKNOWN, never "none joined"."""
    if not isinstance(folded, list):
        return None
    out = []
    for r in folded:
        cid = int(r.get("member_case_id") or 0) if isinstance(r, dict) else 0
        if not cid or cid == int(own) or r.get("state") not in LIVE:
            continue
        at = _at(r.get("joined_us"))
        if at is None:
            return None
        out.append((cid, at))
    return out


def _settled(times: list, now_s: float) -> bool:
    """Whether alerts that joined at `times` (µs) have waited long enough for one run to read them together."""
    pol = grouping_policy.current()
    return bool(times) and (now_s - max(times) / 1e6 >= pol.dedup_bucket_s or now_s - min(times) / 1e6 >= pol.dedup_ttl_s)


def growth(entry, members, own: int, now_s: float | None = None) -> dict:
    """`{"grew", "uncovered", "actions", "unknown"}` of incident container `own` from its queue entry and its record's
    `members` (`folded`, the cases folded into it; `other_us`, when each alert on an action it had not seen joined it):
      • `grew`: a case joined at or after its latest run's dispatch, or such alerts did and have settled, and a run of
        it concluded: it runs once more, so its report covers what joined;
      • `uncovered`: the cases folded in at or after the dispatch of the run whose conclusion is the latest stored,
        ascending: what that conclusion does not cover; `actions`: how many of those alerts it does not cover, the
        ones no run was dispatched since and that have not settled left out: more may still join them;
      • `unknown`: why the store's answer cannot tell ("" when it can); then the others are None: an
        entry or a member row read without its times (a store build from before them).
    The dispatch time is the store's in milliseconds and a join's in microseconds: a fold in the same millisecond as a
    dispatch counts as after it. A dispatch time of 0 (no such row stored) is the start of the case. A container no
    run concluded has no conclusion to leave a member out of."""
    e = entry if isinstance(entry, dict) else {}
    if not e.get("concluded_any"):
        return {"grew": False, "uncovered": [], "actions": 0, "unknown": ""}
    box = members if isinstance(members, dict) else {}
    rows = joined(box.get("folded"), own)
    why = ("its queue entry carries no dispatch times" if not {"last_dispatch_ms", "concluded_from_ms"} <= set(e)
           else "the cases folded into it are not listed with the time each joined" if rows is None else "")
    if why:
        return {"grew": None, "uncovered": None, "actions": None, "unknown": why}
    last, run = _at(e["last_dispatch_ms"]) or 0, _at(e["concluded_from_ms"]) or 0
    other = [at for at in map(_at, box.get("other_us") or []) if at and at >= run * 1000]
    fresh = [at for at in other if at >= last * 1000]
    settled = _settled(fresh, time.time() if now_s is None else now_s)
    return {"grew": settled or any(at >= last * 1000 for _, at in rows),
            "uncovered": sorted({c for c, at in rows if at >= run * 1000}),
            "actions": len(other) - (0 if settled else len(fresh)), "unknown": ""}


def statement(uncovered: list, actions: int = 0) -> str:
    """What the case says its stored conclusion does not cover: the cases, every id, and how many alerts on actions the
    case had not seen. "" when it covers everything."""
    ids = ", ".join(f"#{int(c)}" for c in uncovered)
    what = [f"{len(uncovered)} case(s): {ids}"] * bool(uncovered) + [
        f"at least {int(actions)} alert(s), each on an action this case had not seen (the **Campaign — members** note "
        f"names them)"] * bool(actions)
    return "" if not what else (
        f"**Joined this incident after Kira's run whose conclusion is stored was dispatched: {'; '.join(what)}. The "
        f"stored conclusion does not cover them.** No automatic run follows; the Final Incident Report and its verdict "
        f"were made without them.")


def restate(left: list, actions: int, said, stored) -> bool:
    """Whether the hand-over note of an incident already handed to an analyst is rewritten: the uncovered cases `left`
    differ from what the note last said, or the uncovered `actions` doubled since (a noisy rule adds one a minute).
    What it said is `said`, what this process wrote (None when it wrote nothing), else the hand-over record `stored`
    (written only with a note that was written)."""
    record = stored if isinstance(stored, dict) else {}
    last = said if said is not None else (record.get("uncovered") or [], int(record.get("actions") or 0))
    return (bool(left) and list(left) != list(last[0])) or actions >= max(1, 2 * last[1])
