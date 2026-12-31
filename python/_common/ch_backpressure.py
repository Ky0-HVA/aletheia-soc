"""A full ClickHouse is not a failed query — one owner for that distinction.

ClickHouse code 202 (TOO_MANY_SIMULTANEOUS_QUERIES) means the server's
`max_concurrent_select_queries` slots are all taken right now. It says "not now", not "your query
is wrong", and the two callers that reach ClickHouse read it as the second:

  * the hunt engine recorded it in its run record as a hunt ERROR, so `debug-all` §18,
    the dashboard and verify-attack-sim's Hunt pillar all reported hunts that could not run —
    a dozen of them per sweep, because sixteen hunts share one cron expression and APScheduler
    ran ten at once against a ceiling of four;
  * the agent path reported it as `engine-refused`, which `agent-stats` prints as "the query
    never ran — planner prompt/grammar", blaming Kira for a query the server never looked at.

Both clients wrap themselves in `Backpressured` so the distinction is made once, here.
"""
from __future__ import annotations

import logging
import os
import random
import time

log = logging.getLogger("aletheia.ch.backpressure")

_TOKENS = ("TOO_MANY_SIMULTANEOUS_QUERIES", "code: 202")
RETRIES = int(os.getenv("CH_BACKPRESSURE_RETRIES", "4"))
BACKOFF_S = float(os.getenv("CH_BACKPRESSURE_BACKOFF_S", "1.5"))


def is_backpressure(exc: BaseException) -> bool:
    """Only a full-slot refusal. A wrong query, a missing table and a dead server still fail."""
    if getattr(exc, "code", None) == 202:
        return True
    text = str(exc)
    return any(token in text for token in _TOKENS)


_JITTER_MAX = 1.5


def longest_backoff(retries: int | None = None) -> float:
    """The most `retries` waits (RETRIES when None) can add to one call: what a caller's clock must leave room for."""
    return BACKOFF_S * (2 ** (RETRIES if retries is None else retries) - 1) * _JITTER_MAX


def retry(call, label: str, *args, **kwargs):
    """Run `call`, waiting out backpressure. Anything else raises on the first attempt."""
    return _retry(RETRIES, call, label, *args, **kwargs)


def _retry(retries, call, label: str, *args, **kwargs):
    retries = RETRIES if retries is None else retries
    for attempt in range(retries + 1):
        try:
            return call(*args, **kwargs)
        except Exception as exc:
            if attempt >= retries or not is_backpressure(exc):
                raise
            delay = BACKOFF_S * (2 ** attempt) * (0.5 + random.random())
            log.warning("[ch] %s refused — the server's select slots are full (attempt %d of %d); "
                        "waiting %.1fs. This is backpressure, not a broken query: %s",
                        label, attempt + 1, retries, delay, str(exc))
            time.sleep(delay)


class Backpressured:
    """A ClickHouse client whose SELECTs wait out a full server instead of failing their caller.

    A proxy rather than a patched instance: `clickhouse_connect`'s client may define `__slots__`,
    and a `setattr` that silently did not take would leave the retry declared and absent. Anything
    not named here forwards untouched, so a call site using a method this does not wrap still works.
    """

    def __init__(self, inner, retries: int | None = None):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_retries", retries)

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __enter__(self):
        self._inner.__enter__()
        return self

    def __exit__(self, *exc):
        return self._inner.__exit__(*exc)

    def query(self, *args, **kwargs):
        return _retry(self._retries, self._inner.query, "query", *args, **kwargs)

    def command(self, *args, **kwargs):
        return _retry(self._retries, self._inner.command, "command", *args, **kwargs)
