"""What an analyst asks through a tag, because IRIS has no button for it.

`merge:#A` on a case folds it into incident A. `redo:<check id>` on the case, or on a playbook's `[TORA] [checks …]` task,
runs that check again. The HITL sweep reads the tags and records each command once (`feedback_collector.case_sweep`); the
bridge's one fold path acts on a merge, and Kira on a redo through the analysts' requests.

Who set a tag cannot be learned: IRIS keeps a case id and a tag id, and its history says who changed the case, not what
(read in iris-web v2.4.29). So a command names no one: `unverified` is what is recorded, with the logins IRIS
shows as what they are, and `no_person` refuses a case tag whose case no person touched, since an alert merge or a template
adds tags too. Pure: the tags and the logins are the caller's.
"""
from __future__ import annotations

import re

MERGE, REDO, BAD = "merge", "redo", "bad"
_MERGE = re.compile(r"merge\s*:\s*#?\s*(\d+)", re.I)
_MERGE_HEAD = re.compile(r"merge\s*:", re.I)
_REDO_HEAD = re.compile(r"redo\s*:\s*(.*)", re.I)
_CHECK_ID = re.compile(r"[a-z][a-z0-9_]*\.[a-z0-9_]+")
NO_AUTHOR = "unverified: IRIS records no author for a tag"


def titles(value) -> list:
    """The tag names of a record: IRIS's comma-joined string (`case_tags`, `task_tags`) or the filter route's
    `[{"tag_title", "id"}]`, each once in order."""
    parts = value if isinstance(value, list) else str(value or "").split(",")
    return list(dict.fromkeys(s for s in (str(p.get("tag_title") if isinstance(p, dict) else p).strip()
                                          for p in parts) if s))


def read(tag) -> dict | None:
    """One tag as a command, or None for any other tag. `tag` is its one spelling, the command's key: `merge:12` and
    `MERGE: #12` are one command. `{"kind": BAD, "why"}` for a tag that starts as one and cannot be read."""
    text = " ".join(str(tag or "").split())
    m = _MERGE.fullmatch(text)
    if m:
        return {"kind": MERGE, "target": int(m.group(1)), "tag": f"merge:#{int(m.group(1))}"}
    if _MERGE_HEAD.match(text):
        return {"kind": BAD, "tag": text, "why": "a merge names a case number: `merge:#123`"}
    m = _REDO_HEAD.fullmatch(text)
    if not m:
        return None
    check = m.group(1).strip().lower()
    if not _CHECK_ID.fullmatch(check):
        return {"kind": BAD, "tag": text, "why": "a redo names one check id: `redo:<playbook>.<check>`"}
    return {"kind": REDO, "check": check, "tag": f"redo:{check}"}


def commands(value) -> list:
    """Every command among a record's tags, each once."""
    seen: dict = {}
    for t in titles(value):
        c = read(t)
        if c:
            seen.setdefault(c["tag"], c)
    return list(seen.values())


def said_by(logins=(), task_login: str = "") -> str:
    """What is recorded of who asked: never an identity, the logins IRIS shows said as what they are."""
    bits = [NO_AUTHOR]
    if logins:
        bits.append(f"its history names {', '.join(logins)} as having changed this case, not who set the tag")
    if task_login:
        bits.append(f"the task was last updated by {task_login}, not necessarily who set the tag")
    return "; ".join(bits)


def on_a_cycle(edges) -> set:
    """The `(from, to)` pairs of `edges` that lie on a cycle: a pair whose `to` reaches its `from` by the others. A case
    tagged toward an incident itself tagged back names no incident to hold them, so each is refused."""
    out: dict = {}
    for a, b in edges:
        out.setdefault(a, set()).add(b)

    def reaches(start, goal) -> bool:
        seen, todo = set(), [start]
        while todo:
            n = todo.pop()
            if n == goal:
                return True
            if n not in seen:
                seen.add(n)
                todo += out.get(n, ())
        return False
    return {(a, b) for a, b in edges if reaches(b, a)}
