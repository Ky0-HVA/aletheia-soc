"""Which actions a case has been told of, so an alert on another one is a member its agents read and no repeat (playbook
3.1a). Kept beside the case in the cache: a forgotten record costs one member row and one run, never a hidden alert."""
from __future__ import annotations

import hashlib

from _common import cache, decision_stamp, grouping_policy
from agents import fired_on


def _digests(alert: dict) -> set:
    """What the alert fired on (`agents/fired_on`); empty when it names nothing."""
    return {hashlib.sha256(x.encode()).hexdigest()[:16] for x in fired_on.actions(alert)}


def _told(alert: dict) -> set:
    """What a case is told of: the actions the alert names, its rule when it names none."""
    rule = alert.get("rule_id") or alert.get("alert_type") or ""
    return _digests(alert) or {hashlib.sha256(f"names no action: {rule}".encode()).hexdigest()[:16]}


def _key(cid: int) -> str:
    return cache.cache_key("case:fired", int(cid))


def unseen(cid: int, alert: dict, leader: int = 0, held: bool = False) -> bool:
    """Whether the alert fired on something case #cid was not told of (`told`), nor the `leader` of its link group, whose
    run is the one that reads it (3.8): a worm runs the same five commands on every victim, and that is one run. False
    when it names nothing: what it fired on is UNKNOWN then, and its row says so (`said`). `held`: the case holds every
    event the alert names (D4), so nothing is new, unless it is a flood's summary: each carries the flood's first event."""
    if held and not fired_on.flood(alert):
        return False
    if fired_on.unnamed(alert):
        return True
    known = cache.smembers(_key(cid)) | (cache.smembers(_key(leader)) if leader else set())
    return bool(_digests(alert) - known)


def absorbed(cid: int, alert: dict) -> dict:
    """The stamp an alert incident #cid absorbs is recorded with: on an action it had not seen, the incident runs once
    more after a conclusion (`regrowth`, playbook 3.1a). An alert that names none is one the first time its rule does so
    here: an actor joined it and no signature, so nothing says a run has read what it saw. A repeat of the case's own
    signature that names none corroborates it instead (`unseen`)."""
    other = unseen(cid, alert) or bool(_told(alert) - cache.smembers(_key(cid)))
    return decision_stamp.stamp("absorb.other_action") if other else decision_stamp.stamp("absorb.actor_marker")


def told(cid: int, alert: dict) -> None:
    """Record it, once case #cid holds the alert and never before: an alert whose row the store refused is delivered
    again, and is still new then."""
    for one in _told(alert):
        cache.sadd(_key(cid), one, grouping_policy.current().campaign_chain_ttl_s)


def joined(cid: int, member: int) -> None:
    """Case #member folded into #cid: what it was told of, #cid holds now."""
    for one in cache.smembers(_key(member)):
        cache.sadd(_key(cid), one, grouping_policy.current().campaign_chain_ttl_s)


def said(alert: dict) -> str:
    """What the basis of a duplicate's row adds: that nothing says whether it fired on the same thing."""
    return "" if _digests(alert) else " · what it fired on is UNKNOWN: it names no action"
