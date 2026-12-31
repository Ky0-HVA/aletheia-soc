"""A message the bridge did not finish (playbook §3.1 step 0): its Kafka offset moves once a row of the alert table holds it.

  * The handler raised. The alert waits in its `creating` row for the retry pass, as one IRIS opened no case for: 30 s,
    doubling to 15 min, never given up. A poisoned alert costs one run per wait and stands in front of nobody, and a build
    that no longer fails on it finishes it. One whose outcome the store already holds (its case opened, a later step
    raised) keeps that row: written back to `creating`, it would open a second case.
  * No alert at all: not a JSON object, no rule, no tenant. A row in its end state, the message whole, under the tenant it
    names or `_dlq`, the name the platform files refused data under (`tenant_registry.store.RESERVED_TENANTS`), never a
    customer's.

A value no store can write is made writable as the message is read (`read`), so a row the store does not take says the store
is away, never that the alert is at fault. An answer that is not None is why no row could be written: the consumer waits
with the message and has it delivered again.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import math
import re
import time

from _common import decision_stamp, tenants
from agents import iris_enrich, mcp_client

log = logging.getLogger("aletheia.cep_iris_bridge")

REFUSED_TENANT = "_dlq"
NO_ALERT = ("dropped_non_alert", "dropped_no_tenant")
STATE = {"held": 0, "after_outcome": 0, "refused": 0, "refused_at": 0.0}
_HALF = re.compile("[\ud800-\udfff]")


def _number(text: str):
    return n if math.isfinite(n := float(text)) else text


def _too_deep(got) -> bool:
    """Nested past what a call to the store can carry. The gateway reads no record past 128 levels, so none is a log's."""
    level = [got]
    for _ in range(200):
        level = [v for x in level if isinstance(x, (dict, list)) for v in (x.values() if isinstance(x, dict) else x)]
        if not level:
            return False
    return True


def read(raw) -> dict:
    """The message as an alert, {} when it is no JSON object or one too deep to pass on (kept whole, as text). Half a
    character is written as its escape and a number past every float as its text: nothing is left out, and one value no
    store can write costs no alert."""
    try:
        got = json.loads(raw, parse_float=_number, parse_constant=str)
        text = json.dumps(got, ensure_ascii=False)
        got = json.loads(_HALF.sub(lambda m: f"\\\\u{ord(m[0]):04x}", text)) if _HALF.search(text) else got
    except (ValueError, TypeError, RecursionError):
        return {}
    return got if isinstance(got, dict) and not _too_deep(got) else {}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


def _not_taken(got) -> str:
    return str(got.get("error") or got) if isinstance(got, dict) else f"the store answered {got!r}"


def hold(tenant: str, alert: dict, kind: str, *, topic: str, error: str, decided: dict, row: dict | None = None,
         verdict=None, known=None) -> str:
    """Keep an alert whose run raised until the retry pass runs it again (`row`: the held row that pass ran it from). ""
    once the store holds it, or its outcome already; else why it does not."""
    with mcp_client.waits_its_turn():
        now = iris_enrich.receive_alert(tenant, alert, kind, _now(), decided=decided)
        if not isinstance(now, dict) or not now.get("received"):
            return _not_taken(now)
        key = iris_enrich.alert_key(alert)
        if now.get("state") not in ("received", "creating"):
            STATE["after_outcome"] += 1
            log.error("[bridge] alert %s is recorded as %s and the handler raised after: %s — its links, note or dispatch "
                      "may be missing", key, now.get("state"), error)
            return ""
        first = {"alert_key": key, "received_at": str(now.get("received_at") or "")}
        alert = dict(alert, **first)
        got = iris_enrich.hold_for_retry(tenant, alert, verdict, kind, received=alert, topic=topic, known=known,
                                         error=error, prev=row or first, decided=decided)
    if not isinstance(got, dict) or not got.get("held"):
        return _not_taken(got)
    STATE["held"] += 1
    log.error("[bridge] alert %s NOT finished: %s — held for its retry, attempt %s, next at %s", key, error,
              got["attempts"], got["next_attempt_at"])
    return ""


def refused(msg, alert: dict, outcome: str) -> str | None:
    """Keep a message that is no alert (`outcome` in NO_ALERT), whole, in a row of that state. None when a row holds it,
    or for any other outcome: the handler wrote its row."""
    if outcome not in NO_ALERT:
        return None
    raw, state = msg.value() or b"", outcome if alert else "unreadable"
    named = str(alert.get("tenant_id") or "").strip()
    tenant = named if tenants.valid(named) else REFUSED_TENANT
    key = f"sha:{hashlib.sha256(raw).hexdigest()}"
    at = f"{msg.topic()}[{msg.partition()}]@{msg.offset()}"
    row = {"tenant_id": tenant, "alert_key": key, "rule_id": str(alert.get("rule_id") or alert.get("alert_type") or ""),
           "refused": state, "kafka": at, "message": raw.decode("utf-8", "backslashreplace")}
    decided = decision_stamp.stamp("alert.refused")
    with mcp_client.waits_its_turn():
        got = iris_enrich.receive_alert(tenant, row, "detection", _now(), decided=decided)
        if not isinstance(got, dict) or not got.get("received"):
            return _not_taken(got)
        left = iris_enrich.settle_alert(tenant, key, state, decided=decided)
    if isinstance(left, dict) and left.get("error"):
        return _not_taken(left)
    STATE.update(refused=STATE["refused"] + 1, refused_at=time.time())
    log.error("[bridge] message %s is no alert the bridge can work (%s): kept whole as %s of tenant %s, no case opened", at,
              state, key, tenant)
    return None


def kept(msg, alert: dict, kind: str, error: Exception) -> str | None:
    """Keep, as it arrived, the alert the handler raised on; `alert` is what it was given, with the key it gave it."""
    given = dict(read(msg.value()), alert_key=alert.get("alert_key") or "")
    try:
        return hold(str(given.get("tenant_id") or "").strip(), given, kind, topic=msg.topic() or "", error=repr(error),
                    decided=decision_stamp.stamp("alert.unfinished")) or None
    except Exception as e:                    # noqa: BLE001 — the consumer waits with it, nothing is lost
        return repr(e)
