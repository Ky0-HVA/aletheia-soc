"""Which policy, which rule and which build took a grouping decision (PL-M2).

Every row the case state store keeps about where an alert went (`case_alert`), what an incident holds
(`case_members`), what two cases share (`case_links`) and the transitions that change which cases share a case or a
run (`GROUPING_TRANSITIONS`) carries three values, made where the decision is taken and handed to the writer:
  * `policy_rev`: `grouping_policy.rev` of the policy in force (content alone decides it);
  * `reason_code`: the rule that decided, one key of REASON_CODES, each made at one place in the code;
  * `code_version`: the build, `/app/CODE_SHA` in an image, the digest `scripts/code-sha.py` gives in the tree. It
    names the content of the .py files under python/ and nothing else: two images that differ only in a playbook
    YAML or in a resolved dependency share one.
The store refuses a decision row without all three (`problems`) or made by another build than the one writing it
(`unwritable`), raised as `Unstamped` by `case_state._check_row`; a row written before PL-M2 holds none of them and
reads as such (`of`), never as the default policy.

A process that writes decisions resolves its build once, at its start (`start`), and does not serve without one
(`NoBuild`). Every stamp that could not be made (`StampFailed`) and every write the store refused for its stamp is
counted in the process (`failures`): the bridge's consumer pauses on the count, so no alert's offset moves past it.

One build writes decisions. The process that writes the rows (iris-mcp) refuses a decision whose `code_version` is
not the build it resolved at its own start (`unwritable`): that is what holds it. A process whose rows another
process writes (the bridge and the collector) hears that writer's build with the store's readiness (`writer_heard`)
and makes no stamp while it is not its own, or while none was heard (`writer_awaited`): that is what shows it, as
one `ONE_BUILD_WAIT` line each time the reason changes and as `build_wait` on /health.

`build_wait` is one text: "" while the writer reports this process's build (or the process awaits no writer), else
one line that says why no decision is made here, with both builds when the writer names one.

`bundle_rev` holds a content bundle's hash exactly as `agents.content` names it (`names_content`, the one rule both
modules use).
"""
from __future__ import annotations

import importlib.util
import logging
import os
import re
import threading
from pathlib import Path

from _common import grouping_policy

STAMP = ("policy_rev", "reason_code", "code_version")
STAMPED_TABLES = ("case_alert", "case_members", "case_links")
GROUPING_TRANSITIONS = ("link_group", "kept_apart", "apart_lifted", "container", "superseded")
BUNDLE_REV = "bundle_rev"
BUNDLE_TABLES = ("case_alert", "case_members")
_REV = re.compile(r"sha256:[0-9a-f]{64}")
CONTENT_HASH = re.compile(r"[0-9a-f]{64}")
UNSTAMPED = "written before PL-M2: no policy revision, rule or build was recorded"
NO_BUILD = "unstamped"

log = logging.getLogger("aletheia.decision_stamp")

REASON_CODES = {
    "alert.received": ("§3.1 step 0", "recorded on arrival, before any decision"),
    "alert.dropped_stale": ("§3.1 step 1", "older than case_max_age_days: no case"),
    "alert.dropped_self_monitor": ("§3.1 step 1", "the platform's own score crossing with no attack signal: no case"),
    "alert.opened": ("§3.1 step 8", "no earlier step took it: a case of its own"),
    "alert.retry_held": ("§3.1 step 8", "IRIS opened no case: held for a retry"),
    "alert.unfinished": ("§3.1 step 0", "the bridge's handler raised on it: held for a retry"),
    "alert.refused": ("§3.1 step 0", "no alert: no rule, no tenant or not readable — kept whole, no case"),
    "retry.held_again": ("§3.1 step 8", "a retry IRIS refused, or the handler raised on, again: held for the next"),
    "retry.unreadable": ("§3.1 step 8", "a held alert whose retry record cannot be read"),
    "ke.filed_p4": ("§3.1 step 6, KE2", "a known-environment P4 pass: an IRIS Alert, no case"),
    "tora.filed_fp": ("§3.1 step 6", "TORA's FP: an IRIS Alert, no case"),
    "tuning.case_opened": ("§3.1 step 6", "the collector's weekly tuning case"),
    "analyst.manual_case": ("design G6, G9", "an analyst's own case recorded for its first request"),
    "dedup.duplicate": ("§3.3", "a repeat of the window's case's signature, entity and actors"),
    "dedup.duplicate_own_actors": ("§3.3 D1, D3, G5", "a repeat of the case opened under its own actors' key"),
    "dedup.same_event": ("§3.3 D4", "an event an open case's detection fired on, detected again — or one hunt's "
                                    "same row read again by its next or its retro run: a duplicate on it"),
    "score.repeat": ("§3.3", "a score crossing every event of which an open case holds: a duplicate on it"),
    "score.folded": ("§3.3", "a score crossing that shares an event with an open case, one person in "
                                               "the two, and brings events the case had not seen: a member"),
    "dedup.other_command": ("§3.1a", "a repeat by signature, entity and window, on an action its case had not seen: a member"),
    "absorb.actor_marker": ("§3.1 step 5, §3.2", "absorbed on an actor value's incident marker, no case"),
    "absorb.other_action": ("§3.1 step 5, §3.1a", "absorbed on an actor value's marker, on an action its incident had "
                                                "not seen"),
    "absorb.swarm": ("§3.5", "absorbed into its swarm, every action refused, no case"),
    "fold.actor_track": ("§3.2, §3.4", "its actor track already has an incident"),
    "fold.actor_marker": ("§3.4", "an actor value's incident marker, one incident (G4)"),
    "fold.burst": ("§3.4", "an actor value on campaign_threshold cases forms an incident"),
    "fold.chain": ("§3.4 C1", "the cases of its actor track make an attack chain"),
    "fold.chain_join": ("§3.4 C1", "already part of an incident's component, adding a stage to its shape"),
    "fold.swarm_join": ("§3.5", "a refused case joins its open swarm"),
    "fold.swarm_form": ("§3.5", "swarm_min_cases refused cases of one signature form a swarm"),
    "fold.outbreak": ("§3.6 O1, G7", "an accepted exploit edge from a machine already in the incident"),
    "fold.causal_edge": ("§4.2 K3", "a causal edge code verified on a conclusion"),
    "fold.finish_close": ("§3.2 G8", "the sweep finishes a fold's close from its recorded row"),
    "analyst.merge_tag": ("§4.3", "an analyst's merge tag"),
    "analyst.reopen_unfold": ("§4.3", "an analyst reopened a folded case: it leaves the incident"),
    "split.k4": ("§4.2 K4", "a conclusion's split moves cases to an incident of their own"),
    "dedup.miss_link": ("§3.3", "a dedup rule failed (D1, D2, D3, G5): linked to the window's case"),
    "dedup.same_event_link": ("§3.3 D4", "it shares an event with an open case and a D4 rule failed (an event of "
                                         "its own, G4: more than one open case holds its events — linked to all, "
                                         "D1, H2, D3, G5, an id that names no one event, another row of the "
                                         "hunt): linked"),
    "score.link": ("§3.3", "a score crossing opened its own case beside an open case that holds its "
                                             "scored entity, or an event it summed beside another person's: linked"),
    "escape.dedup": ("§3.3 D3, §3.5", "escaped the window's swarm: linked"),
    "escape.fold": ("§3.5", "escaped the swarm it would fold into: linked"),
    "escape.swarm_target": ("§3.5 S1", "its target is not the swarm's: linked"),
    "actor.declined_link": ("§3.2 G3-G6", "an actor fold a guard refused: linked"),
    "host.same_host_link": ("§3.7", "one of the campaign_link_max nearest incidents on its host: linked"),
    "host.impact_link": ("§3.7", "past the nearest, an incident with impact on its host: linked as a case opens"),
    "host.sweep_link": ("§3.7", "an incident with impact linked by the sweep to every incident on its machines"),
    "path.same_value_link": ("§3.7", "another case on the same host or destination value in the window: linked"),
    "machine.link": ("§3.8", "a link group member's target machine: linked"),
    "outbreak.link": ("§3.6", "an outbreak step a guard refused: linked"),
    "group.sibling_link": ("§3.8", "two patterns of one shared source reached one machine"),
    "group.join_link": ("§3.8", "a shared source's link group: the member's link to its leader"),
    "worm.join_link": ("§3.6", "a worm's victims' group: the member's link to its leader"),
    "reopen.proposal_link": ("§4.3", "a reopened case proposed back to the incident it left"),
    "split.link": ("§4.2 K4", "a split case linked to the incident it left"),
    "link.reweigh": ("decision 13b", "an incident grew: a link's weight on impact read again"),
    "link.reweigh_group": ("decision 15b", "a link group member's links weighed again as the group's"),
    "group.join": ("§3.6, §3.8", "a case waits on its link group leader's run"),
    "group.leave_target": ("§3.8", "a member's target holds an incident that may affect impact"),
    "group.leave_evidence": ("§3.8", "a member has evidence of its own"),
    "group.leave_leader": ("§3.8", "its leader was folded or ended without reading it"),
    "group.own": ("§3.8", "a group's case has evidence of its own"),
    "group.report": ("§3.8", "the members a leader's run read"),
    "apart.analyst_reopen": ("§3.2 G5", "an analyst reopened a folded case: kept apart"),
    "apart.carried": ("§3.2 G5", "a fold carries the incidents its case was kept apart from"),
    "apart.split": ("§4.2 K4", "a split keeps the two incidents apart"),
    "apart.lifted_causal": ("§4.2 K3", "a verified causal edge lifts kept apart"),
    "apart.lifted_tag": ("§4.3", "an analyst's merge tag lifts kept apart"),
}


class Unstamped(ValueError):
    """A grouping decision row without its policy revision, rule or build: the store refuses it."""


class NoBuild(RuntimeError):
    """This process has no build to name: it writes no decision and does not start serving."""


class StampFailed(RuntimeError):
    """A decision's stamp could not be made: the decision is not written, and its alert waits."""


def _owner_digest() -> str:
    """The digest a build of this tree stamps (`scripts/code-sha.py`, the one owner), "" when not in a tree."""
    owner = Path(__file__).resolve().parents[2] / "scripts" / "code-sha.py"
    if not owner.is_file():
        return ""
    spec = importlib.util.spec_from_file_location("_code_sha_owner", owner)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)                                  # type: ignore[union-attr]
    return mod.code_sha()


def names_build(value) -> bool:
    """Whether `value` names a build: a short text that is neither empty nor the Dockerfile's NO_BUILD."""
    return isinstance(value, str) and bool(value.strip()) and value.strip() != NO_BUILD and len(value) <= 128


def names_content(value) -> bool:
    """Whether `value` names a content bundle: its hash as `agents.content` computes it, which is also the bundle
    file's name, the pointer's value and /health's `hash` (`CONTENT_HASH`)."""
    return isinstance(value, str) and CONTENT_HASH.fullmatch(value) is not None


def stamped_build() -> str:
    """The build stamped into this image (`/app/CODE_SHA`, `CODE_SHA_PATH`), "" when none is readable or the file
    names none (`names_build`)."""
    try:
        got = Path(os.getenv("CODE_SHA_PATH", "/app/CODE_SHA")).read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return got if names_build(got) else ""


_BUILD: list = []
_FAILED = {"n": 0, "last": ""}
_WRITER = {"why": "", "means": ""}
_LOCK = threading.Lock()


def code_version() -> str:
    """The build deciding in this process, resolved once: the image's stamp, else the digest of the tree it runs
    from; `NoBuild` when neither names one, so no decision is written without one."""
    with _LOCK:
        if _BUILD:
            return _BUILD[0]
    got = stamped_build() or _owner_digest()
    if not names_build(got):
        raise NoBuild(f"no build stamp: {os.getenv('CODE_SHA_PATH', '/app/CODE_SHA')} is unreadable, empty or "
                      f"{NO_BUILD!r} (an image built without --build-arg CODE_SHA) and no scripts/code-sha.py sits "
                      f"beside the code")
    with _LOCK:
        if not _BUILD:
            _BUILD.append(got)
        return _BUILD[0]


def start(process: str) -> str:
    """Resolve this process's build at its start, the one time it is read: the build, said in the log; `NoBuild`
    after one `NO_BUILD_STAMP` line when there is none, and the caller starts nothing."""
    try:
        got = code_version()
    except NoBuild as e:
        log.critical("NO_BUILD_STAMP %s does not start: %s. Rebuild with `make build-agents` (it passes "
                     "--build-arg CODE_SHA) and load the image", process, e)
        raise
    log.info("BUILD_STAMP %s code_version=%s policy_rev=%s", process, got, grouping_policy.rev(grouping_policy.current()))
    return got


def failed(why: str) -> None:
    """Count one decision whose stamp was not made or not taken (`failures`)."""
    with _LOCK:
        _FAILED["n"] += 1
        _FAILED["last"] = str(why)


def failures() -> tuple:
    """(how many stamps this process could not make or had refused, the last one's reason): a reader that sees the
    count move decides nothing further until it is looked at (the bridge's consumer pauses)."""
    with _LOCK:
        return _FAILED["n"], _FAILED["last"]


def columns_of(table: str) -> tuple:
    """The decision columns soc_state.`table` holds, in the store's order: the stamp, then the content bundle's hash
    where the table carries one; () for a table that records no grouping decision. The one list `case_state.TABLES`
    (what a row may carry) and `case_state.ready_probe` (what the store is asked for) both take."""
    if table not in (*STAMPED_TABLES, "case_transitions"):
        return ()
    return (*STAMP, *((BUNDLE_REV,) if table in BUNDLE_TABLES else ()))


def writer_awaited(writer: str, means: str) -> str:
    """This process's rows are written by `writer`, whose build has not been heard yet: no stamp until it is.
    `means`: what waits here meanwhile, said in each `ONE_BUILD_WAIT` line."""
    with _LOCK:
        _WRITER["means"] = str(means)
    return _writer(writer, f"{writer} has reported no build yet and this process runs build {code_version()}: one "
                           f"build writes decisions")


def writer_heard(writer: str, readiness) -> str:
    """Hear `writer`'s answer to the store's readiness, which carries the build it resolved at its start
    (`code_version`). "" when that is this process's own; else why no decision is made here until it is: another
    build, or none (an older writer names none; one that takes no stamp would store a decision without it).
    An answer that is no readiness (the call failed) says nothing: what was heard before stands."""
    if not (isinstance(readiness, dict) and "ready" in readiness):
        with _LOCK:
            return _WRITER["why"]
    build, mine = readiness.get("code_version"), code_version()
    if build == mine:
        return _writer(writer, "")
    theirs = f"runs build {build}" if names_build(build) else "reports no build (an older one names none)"
    return _writer(writer, f"{writer} {theirs} and this process runs build {mine}: one build writes decisions")


def _writer(writer: str, why: str) -> str:
    """Keep why the writer cannot write this process's decisions, and say each change once."""
    with _LOCK:
        changed, _WRITER["why"] = why != _WRITER["why"], why
        means = _WRITER["means"]
    if changed and why:
        log.warning("ONE_BUILD_WAIT %s. Until %s reports this build: %s", why, writer, means)
    elif changed:
        log.info("ONE_BUILD_OK %s reports this process's build %s: decisions are made again", writer, code_version())
    return why


def build_wait() -> str:
    """/health's `build_wait`, one shape in every process that shows it: "" while the process that writes this
    one's rows reports this process's build (or none is awaited), else the one line `writer_awaited` or
    `writer_heard` kept: why no decision is made here, with both builds when the writer names one."""
    with _LOCK:
        return _WRITER["why"]


def cannot() -> str:
    """Why this process can make no stamp now, "" when it can; nothing is counted."""
    with _LOCK:
        if _WRITER["why"]:
            return _WRITER["why"]
    try:
        grouping_policy.rev(grouping_policy.current())
        code_version()
        return ""
    except Exception as e:                                        # noqa: BLE001
        return repr(e)


def refused(why: str) -> Unstamped:
    """The `Unstamped` a store raises for a decision row without its stamp, counted (`failures`)."""
    failed(why)
    return Unstamped(why)


def stamp(code: str) -> dict:
    """The three values of a decision taken now by rule `code`, under the policy in force; `StampFailed`, counted
    (`failures`), for a code REASON_CODES does not list, a policy with no revision, a process with no build or a
    writer that does not run this process's build (`writer_heard`)."""
    try:
        if code not in REASON_CODES:
            raise ValueError(f"{code!r} is no reason code of decision_stamp.REASON_CODES")
        with _LOCK:
            waits = _WRITER["why"]
        if waits:
            raise RuntimeError(waits)
        return {"policy_rev": grouping_policy.rev(grouping_policy.current()), "reason_code": code,
                "code_version": code_version()}
    except Exception as e:                                        # noqa: BLE001: whatever it was, no stamp was made
        failed(f"no stamp for {code!r}: {e!r}")
        raise StampFailed(f"no decision stamp for {code!r}: {e}") from e


def columns(decided) -> dict:
    """The three values `decided` carries, each "" where it has none: what a writer puts on its row, whole."""
    d = decided if isinstance(decided, dict) else {}
    return {k: d.get(k) if isinstance(d.get(k), str) else "" for k in STAMP}


def problems(row: dict) -> list:
    """Why `row`'s stamp is not one (`stamp`'s three values), [] when it is."""
    out = []
    rev, code, build = (row.get(k) for k in STAMP)
    if not (isinstance(rev, str) and _REV.fullmatch(rev)):
        out.append(f"policy_rev {rev!r} is not a grouping_policy.rev")
    if code not in REASON_CODES:
        out.append(f"reason_code {code!r} is none of decision_stamp.REASON_CODES")
    if not names_build(build):
        out.append(f"code_version {build!r} names no build")
    return out


def unwritable(row: dict) -> list:
    """Why this process does not write `row`'s decision, [] when it does: its stamp is one (`problems`) and its
    `code_version` is the build this process resolved at its start. One build writes decisions: a stamp made by
    another build is refused where the row is written, whichever process sent it, and so is every stamp while this
    process has no build to compare it with."""
    bad = problems(row)
    if bad:
        return bad
    try:
        mine = code_version()
    except NoBuild as e:
        return [f"code_version {row.get('code_version')!r} cannot be compared: this writer has no build ({e})"]
    return [] if row.get("code_version") == mine else [
        f"code_version {row.get('code_version')!r} is not this writer's build {mine!r}: one build writes decisions"]


def bundle_problem(row: dict) -> str:
    """Why `row`'s `bundle_rev` is not one: empty until CB-6 writes it, else a content hash (`names_content`)."""
    v = row.get(BUNDLE_REV, "")
    return "" if v in ("", None) or names_content(v) else \
        f"bundle_rev {v!r} is neither empty nor a content hash (64 hex, as agents.content names a bundle)"


def of(row: dict) -> dict | None:
    """A stored row's stamp, or None for a row written before PL-M2 (`UNSTAMPED`): told apart, never read as the
    policy in force now."""
    got = {k: str((row or {}).get(k) or "") for k in STAMP}
    return got if any(got.values()) else None
