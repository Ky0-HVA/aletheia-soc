"""What a row on a case's task board is, and whose — the one classifier of task titles (design G1, G3, G9,
G10), and the one place their vocabulary is written: no other module compares a title with `[TORA]`,
`[VERA]`, `[Investigate`, `[Response` or `@agent`. Also which question an agent task asks
(`identity`), the one key the planner, the store and the fold compare work by.

A task this platform made carries the `aletheia` tag (only `iris_enrich.create_task` writes it; G0 A6
measured every platform task tagged). A task an analyst made carries none, and is theirs: it is a request
when it is addressed to an agent — assigned to Kira, or titled `@kira …`, `@tora redo <id>`, `@vera redo
<id>` — and still To do or In progress. Pure: the board, the agent accounts' uids and the snapshot are
the caller's, read from IRIS and the store."""
from __future__ import annotations

import hashlib
import re
import unicodedata

TORA = "[TORA]"
VERA = "[VERA]"
PHASE = "[Investigate]"
RESPONSE = "[Response]"
PLATFORM_TAG = "aletheia"
AGENTS = ("kira", "tora", "vera")
TODO, IN_PROGRESS, ON_HOLD, DONE, CANCELED = 1, 2, 3, 4, 5
_OPEN_NAMES = ("to do", "to-do", "todo", "in progress")

ASK_KIRA = "@kira replan"
_ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
_ADDRESSED = re.compile(r"@(kira|tora|vera)\b\s*(.*)", re.I | re.S)
_REDO = re.compile(r"redo\s+#?(\d+)\s*$", re.I)
CONTAINMENT = ("isolate", "contain", "block", "quarantine", "disable", "kill", "reset", "revoke", "wipe",
               "shutdown", "lock")


def normal(title) -> str:
    """A title as the classifier reads it: NFKC, zero-width characters out, outer space trimmed."""
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", str(title or ""))).strip()


def title(prefix: str, text) -> str:
    """`<prefix> <text>`: a platform task's title, for every writer."""
    return f"{prefix} {str(text or '').strip()}".rstrip()


def phase_title(name) -> str:
    """The task title of the playbook phase called `name`, for every seeder."""
    return title(PHASE, str(name or "").strip() or "phase")


_NUMBERED_PHASE = re.compile("^" + re.escape(PHASE[:-1]) + r" \d+\]")


def unnumbered(title_) -> str:
    """`title_` as a task is titled now: a phase still carrying its old number (`[Investigate 2] …`) is that
    phase."""
    return _NUMBERED_PHASE.sub(PHASE, str(title_ or "").strip())


def after_prefix(title_) -> str:
    """A title without its `[…]` kind prefix."""
    return re.sub(r"^\[[^\]]*\]\s*", "", normal(title_))


PICERL = ("Preparation", "Identification", "Containment", "Eradication", "Recovery", "Lessons Learned")
_STAGE_OF = {
    "Exposure + entry point": "Preparation",
    "Entity Graph": "Identification", "What fired": "Identification", "Entity history": "Identification",
    "Corroboration": "Identification", "Process ancestry": "Identification",
    "Session reconstruction": "Identification", "Sign-in history": "Identification",
    "Flow profile": "Identification", "Beaconing / periodicity": "Identification", "DNS": "Identification",
    "Reputation": "Identification", "Call trail": "Identification", "Sender reputation": "Identification",
    "Payload analysis": "Identification", "User interaction": "Identification",
    "Execution proof — did code actually run": "Identification",
    "Attacker orientation — what they looked at first": "Identification",
    "After the alert": "Containment", "Lateral movement": "Containment", "Post-auth activity": "Containment",
    "Blast radius": "Containment", "Port / service fan-out": "Containment", "Message scope": "Containment",
    "Post-click blast radius": "Containment", "Privilege escalation": "Containment",
    "Credential access": "Containment", "Discovery + lateral movement": "Containment",
    "Escape to the node": "Containment",
    "Adjacent component abuse — the reason the web box mattered": "Containment",
    "Persistence check": "Eradication", "Authenticator changes": "Eradication", "Grant provenance": "Eradication",
    "Persistence in the plane": "Eradication", "Payload on disk — webshell or dropped tool": "Eradication",
    "Account creation + manipulation": "Eradication", "Persistence — the way back in": "Eradication",
    "Resource impact": "Recovery", "Collection, staging + exfiltration": "Recovery",
    "Synthesis": "Lessons Learned", "Defence evasion, anti-forensics + synthesis": "Lessons Learned",
}


def picerl_stage(phase_name) -> str:
    """The PICERL stage a category playbook's phase lands on, on an umbrella."""
    name = " ".join(str(phase_name or "").split())
    return name if name in PICERL else _STAGE_OF.get(name, "Identification")


def umbrella_phase(title_) -> str:
    """The umbrella's phase title a member's phase task (`[Investigate] <name>`, numbered or not) lands on."""
    return phase_title(picerl_stage(after_prefix(unnumbered(title_))))


_RESPONSE_STAGE = {
    "preserve": "Preservation", "preservation": "Preservation",
    "contain": "Containment", "containment": "Containment",
    "eradicate": "Eradication", "eradication": "Eradication",
    "verify": "Verification", "verification": "Verification",
    "recover": "Recovery", "recovery": "Recovery",
    "notify": "Notification", "notification": "Notification",
    "lessons learned": "Lessons Learned",
}


def umbrella_response(title_) -> str:
    """The umbrella's `[Response]` task a member's lands on (`Contain: isolate the host` → `[Response] Containment`);
    a title whose verb names no stage stays as it is."""
    stage = _RESPONSE_STAGE.get(after_prefix(title_).split(":", 1)[0].strip().lower())
    return title(RESPONSE, stage) if stage else normal(title_)


def statement_print(query, sql) -> str:
    """The fingerprint of a task's statements, as Kira's brief carries it under `**Statement as planned:**`.
    Whitespace is folded first: IRIS may hand a description back with `\\r\\n`, and a statement laid out
    differently asks the same thing."""
    folded = "\n".join(" ".join(str(s or "").split()) for s in (query, sql))
    return hashlib.sha256(folded.encode("utf-8")).hexdigest()[:16]


def identity(task) -> str:
    """Which question an agent task asks, whatever its words: `check:<check> @ <kind>:<value>`
    for a check unit (`checks.identity`), `stmt:<fingerprint>` for a task carrying a statement, `q:<digest>` of
    the question folded for case, space and end punctuation for one carrying none; "" for nothing. One identity
    on a case, or on any member of its umbrella, is one piece of work."""
    t = task if isinstance(task, dict) else {"q": str(task or "")}
    if t.get("check") and t.get("identity"):
        return f"check:{t['identity']}"
    if t.get("query") or t.get("sql"):
        return f"stmt:{statement_print(t.get('query'), t.get('sql'))}"
    q = " ".join(str(t.get("q") or "").lower().split()).rstrip("?.").strip()
    return f"q:{hashlib.sha256(q.encode('utf-8')).hexdigest()[:16]}" if q else ""


ATTEMPTS_SPENT, SPENT_OUT = "attempts-spent", "attempts_spent"


def attempt_key(task) -> str:
    """Which task a failed attempt is charged to: a check unit by its check and entry, any other by its question,
    its title's words, whatever statement a revision or the next plan wrote for it."""
    t = task if isinstance(task, dict) else {"q": str(task or "")}
    return identity(t) if t.get("check") and t.get("identity") else identity({"q": t.get("q")})


CHECKS_HEAD = TORA + " [checks "
UNIT_BASE = 1 << 62
UNIT_TASK_HEAD = TORA + " [check "


def is_unit_task(title_) -> bool:
    return normal(title_).startswith(UNIT_TASK_HEAD) and checks_domain(title_) is None


def checks_title(domain) -> str:
    """The task a playbook's check units are recorded on, by the playbook (`domain`) the checks are written in."""
    return f"{CHECKS_HEAD}{str(domain or '').strip() or 'checks'}] playbook checks, run by code"


def checks_domain(title_) -> str | None:
    """The playbook a check units' task (`checks_title`) is of; None for any other title."""
    m = re.match(re.escape(CHECKS_HEAD) + r"([a-z_]+)\]", normal(title_))
    return m.group(1) if m else None


def unit_key(ident) -> int:
    """The store's key of one check unit's answer, from the question it asks (`identity`): the same on every case,
    so a fold carries it and a later run of the same question replaces it."""
    return UNIT_BASE + int(hashlib.sha256(str(ident or "").encode("utf-8")).hexdigest()[:15], 16)


def is_unit_key(task_id) -> bool:
    return str(task_id or "").isdigit() and int(task_id) >= UNIT_BASE


def unit_domain(ident) -> str:
    """The playbook a check unit (`check:<domain>.<check> @ …`, or its check id, or a fact of it) is written in, ""
    for any other."""
    m = re.match(r"(?:check:)?([a-z_]+)\.[a-z0-9_]+(?:[ .]|$)", str(ident or ""))
    return m.group(1) if m else ""


def task_ref(task_id, of="") -> str:
    """How a reader names the task an answer is on: `task #N`, or, for a check unit, its playbook's checks task —
    the playbook `of` names, or the one of the unit's identity, check id or fact it is (`unit_domain`)."""
    if is_unit_key(task_id):
        of = str(of or "")
        return f"the `{CHECKS_HEAD}{unit_domain(of) or (of if re.fullmatch(r'[a-z_]+', of) else '…')}]` task"
    return f"task #{task_id}"


def redo_title(agent: str, task_id, login: str) -> str:
    """The new task a redo opens (design G10): the old one keeps its answer."""
    return f"{TORA if agent == 'tora' else VERA} redo of #{int(task_id)} (requested by {login or 'an analyst'})"


REDO_CHECK = "redo-check"
_COMMAND_TAG = re.compile(r"(?:merge|redo)\s*:", re.I)


def carried_tags(value) -> str:
    """A task's tags as a copy of it carries them: a command was asked of the task it is on, and acting on it again where a
    fold or a split copied the task would be a second command nobody gave."""
    return ",".join(t for t in (x.strip() for x in str(value or "").split(",")) if t and not _COMMAND_TAG.match(t))


def unit_check(ident) -> str:
    """The check id of a check unit's identity (`check:<domain>.<check> @ …`), "" for any other."""
    m = re.match(r"(?:check:)?([a-z_]+\.[a-z0-9_]+)(?: |$)", str(ident or ""))
    return m.group(1) if m else ""


def redo_checks_title(domain, reason="a tag asked") -> str:
    """The task an analyst's redo of a playbook's checks is recorded on, beside the `checks_title` task that keeps the earlier
    answers (design G10)."""
    return f"{TORA} redo of the {str(domain or '').strip() or 'checks'} playbook's checks ({reason})"


def redo_hint(agent: str, task_id="<id>") -> str:
    """How an analyst asks for one task again, as guidance on a case says it."""
    return f"@{agent} redo {task_id}"


def is_platform(t) -> bool:
    """A task this platform created and still this case's work: it carries the `aletheia` tag, and not the tag of a
    task returned to the case a split reopened (`returned`). A task typed into the IRIS UI carries none, whatever its
    title says."""
    return isinstance(t, dict) and PLATFORM_TAG in str(t.get("task_tags", "")).lower() and not returned(t)


RETURNED_TAG = "returned"


def returned(t) -> bool:
    return isinstance(t, dict) and RETURNED_TAG in {x.strip() for x in str(t.get("task_tags", "")).lower().split(",")}


def is_tora(title_) -> bool:
    return normal(title_).startswith(TORA)


def is_vera(title_) -> bool:
    return normal(title_).startswith(VERA)


def is_phase(title_) -> bool:
    """A playbook phase, numbered (`[Investigate 2] …`) or not."""
    return normal(title_).startswith(PHASE[:-1])


def is_response(title_) -> bool:
    """A `[Response]` task — the analyst's by design, numbered or not."""
    return normal(title_).startswith(RESPONSE[:-1])


def is_agent_work(title_) -> bool:
    """A TORA or VERA task, or a phase VERA owns: the work a run is complete without only when it is Done."""
    return is_tora(title_) or is_vera(title_) or is_phase(title_)


def owner_role(title_) -> str | None:
    """The agent account a task with this title is assigned to (design G3): `[TORA]` → tora; `[VERA]`
    and the `[Investigate]` phases → vera; anything else — `[Response]`, an analyst's own — nobody."""
    if is_tora(title_):
        return "tora"
    if is_vera(title_) or is_phase(title_):
        return "vera"
    return None


def agent_work_done(tasks, done_status) -> bool:
    """Every task but the analyst's `[Response]` ones is Done. `[Response]` tasks are NOT a completion
    gate."""
    for t in tasks:
        if is_response(t.get("task_title")):
            continue
        if t.get("task_status_id") != done_status:
            return False
    return True


def is_open(t) -> bool:
    """To do or In progress — the statuses a request is asked in (U13: the Add-task modal's default is
    not known, so both)."""
    if not isinstance(t, dict):
        return False
    sid = t.get("task_status_id")
    if sid in (TODO, IN_PROGRESS):
        return True
    return sid is None and str(t.get("task_status", "")).strip().lower() in _OPEN_NAMES


def assignee_ids(t) -> list:
    """Assignee uids on a board row, across the shapes IRIS 2.4.x returns."""
    a = t.get("task_assignees") if isinstance(t, dict) else None
    if isinstance(a, list) and a:
        ids = [x.get("id") or x.get("user_id") for x in a if isinstance(x, dict) and (x.get("id") or x.get("user_id"))]
        return ids or [x for x in a if isinstance(x, int)]
    aid = t.get("task_assignees_id") if isinstance(t, dict) else None
    return [x for x in aid if x] if isinstance(aid, list) else []


def is_self_request(title_) -> bool:
    """A title that would read as a request — what `create_task` refuses to write."""
    return bool(_ADDRESSED.match(normal(title_)))


def request(t, uids: dict | None = None) -> dict | None:
    """What an analyst's task asks, or None when it asks nothing of an agent (design G9).

    `{"source", "target", "action", "args"}`: `source` is `grammar` for a title `@agent …` and
    `addressed_task` for a task assigned to Kira; `action` `replan` (Kira plans again, the analyst's words as
    the reason), `redo` (`args` the task id), `containment` (never run), `unknown-arg` (`@tora`/`@vera` take
    only `redo <id>`) or `not-a-request` (an old-style `[TORA] …`/`[VERA] …` task, or one assigned to tora or
    vera: the answer says how to ask). `uids` are the agent accounts' (`{"kira": uid, …}`)."""
    if not isinstance(t, dict) or is_platform(t) or not is_open(t):
        return None
    uids = uids or {}
    head = normal(t.get("task_title"))
    who = set(assignee_ids(t))
    m = _ADDRESSED.match(head)
    if m:
        target, rest = m.group(1).lower(), " ".join(m.group(2).split())
        if target == "kira":
            return {"source": "grammar", "target": "kira", **_kira_ask(rest)}
        redo = _REDO.fullmatch(rest)
        if redo:
            return {"source": "grammar", "target": target, "action": "redo", "args": redo.group(1)}
        return {"source": "grammar", "target": target, "action": "unknown-arg", "args": rest}
    if uids.get("kira") and uids["kira"] in who:
        return {"source": "addressed_task", "target": "kira", **_kira_ask(head)}
    to_agent = next((a for a in ("tora", "vera") if uids.get(a) and uids[a] in who), None)
    if is_tora(head) or is_vera(head) or to_agent:
        return {"source": "addressed_task", "target": to_agent or ("tora" if is_tora(head) else "vera"),
                "action": "not-a-request", "args": ""}
    return None


def _kira_ask(text: str) -> dict:
    first = text.split()[0].lower().strip(".,:;!") if text.split() else ""
    if first in CONTAINMENT:
        return {"action": "containment", "args": text}
    if first == "replan":
        text = text[len(first):].strip()
    return {"action": "replan", "args": text}


def generation(t) -> int:
    """Which ask a request task holds: its title and description, digested. An analyst who edits the task
    asks again; a status change — an IRIS modal Save sends the status back as it was (U15) — does not."""
    t = t if isinstance(t, dict) else {}
    text = normal(t.get("task_title")) + "\n" + str(t.get("task_description") or "")
    return int(hashlib.sha256(text.encode("utf-8")).hexdigest()[:8], 16)


def snapshot(board) -> dict:
    """The board as a case's first COMPLETE leaves it (design G10): each platform agent task's status and
    the account that last updated it, by task id."""
    out = {}
    for t in board or []:
        tid = t.get("id") or t.get("task_id") if isinstance(t, dict) else None
        if tid and is_platform(t) and is_agent_work(t.get("task_title")):
            out[str(int(tid))] = {"status": t.get("task_status_id"), "updated_by": t.get("task_userid_update")}
    return {"tasks": out}


def reopened(board, snap) -> list:
    """The platform `[TORA]`/`[VERA]`/`[Investigate]` tasks the snapshot holds Done and the board shows To do or
    In progress again — the one reopen detector (design G10). On hold is the platform's own answer to a request
    it could not serve, never an analyst's reopen. Each row carries `snapshot_updated_by` for the attribution."""
    held = (snap or {}).get("tasks") if isinstance(snap, dict) else None
    if not isinstance(held, dict):
        return []
    out = []
    for t in board or []:
        tid = t.get("id") or t.get("task_id") if isinstance(t, dict) else None
        was = held.get(str(int(tid))) if tid else None
        if was and was.get("status") == DONE and is_open(t) and is_platform(t) and is_agent_work(t.get("task_title")):
            out.append(dict(t, snapshot_updated_by=was.get("updated_by")))
    return out
