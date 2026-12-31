"""Shared cache + entity-index helper (Redis-primary, in-process fallback).

Two uses: (a) memoize duplicate LLM micro-tasks / enrichments (save GPU + API),
and (b) maintain a small entity→case index the bridge uses for campaign
correlation. Redis is primary when reachable — shared across pods and durable
across restarts.

When Redis is unreachable (or `redis` isn't installed) the helper degrades to a
THREAD-SAFE, TTL'd, size-bounded IN-PROCESS store instead of a silent no-op.
Every service here runs single-replica on a single node, so the in-process store
keeps correctness features working without Redis — campaign correlation (the
entity index), feedback idempotency, the sigma volume-cap — and still memoizes
within the pod. Cross-pod sharing is the only thing that strictly needs Redis.
A no-op fallback would be worse than no cache: a Redis hiccup then silently disables
campaign correlation → `campaigns:0` with no diagnostic.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time

log = logging.getLogger("aletheia.cache")

_REDIS = None
_TRIED = False

_LOCK = threading.Lock()
_MEM_KV: dict = {}
_MEM_SETS: dict = {}
_MEM_MAX = int(os.getenv("CACHE_MEM_MAX_KEYS", "50000"))


_RETRY_S = int(os.getenv("CACHE_REDIS_RETRY_S", "60"))
_RETRY_AT = 0.0


def _demote(e: Exception) -> None:
    """A live Redis call failed: fall back to the in-process store, and SAY so.

    Every accessor used to swallow the error at DEBUG and return its "nothing" value — `None`, `0`,
    an empty set. Two things were wrong with that. The first is that a Redis which dies mid-run
    silently stopped every memoisation and dedup index in the platform with nothing above DEBUG to
    show it. The second is worse: `sadd` returns 0 for "this member already existed", so an error
    returning 0 told the dedup tier that a brand-new entity had been seen before — not a missing
    answer but a WRONG one, in the direction that suppresses a case.

    So a failure demotes to the documented fallback path instead of inventing an answer, at WARNING,
    and the connection is re-probed after `CACHE_REDIS_RETRY_S`.
    """
    global _REDIS, _TRIED, _RETRY_AT
    log.warning("[cache] redis call failed (%r) — falling back to the in-process store for %ds; "
                "cross-pod state (dedup index, agent memo) is per-pod until it recovers", e, _RETRY_S)
    _REDIS, _TRIED = None, True
    _RETRY_AT = time.monotonic() + _RETRY_S


def _client():
    global _REDIS, _TRIED
    if _TRIED and _RETRY_AT and time.monotonic() >= _RETRY_AT:
        _TRIED = False
    if _TRIED:
        return _REDIS
    _TRIED = True
    url = os.getenv("CACHE_REDIS_URL", "")
    if not url:
        log.info("[cache] no CACHE_REDIS_URL — using in-process fallback store")
        return None
    try:
        import redis  # type: ignore
        _REDIS = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2,
                                      decode_responses=True)
        _REDIS.ping()
        log.info("[cache] redis connected: %s", url)
    except Exception as e:
        log.warning("[cache] redis unavailable (%r) — using in-process fallback store", e)
        _REDIS = None
    return _REDIS


def backend() -> str:
    """'redis' when the shared cache is live, else 'in-process' (fallback). Exposed
    on /health so `campaigns:0` is disambiguable (in-process still correlates on a
    single replica; a stuck 'redis' backend with 0 campaigns means no clusters)."""
    return "redis" if _client() is not None else "in-process"


def cache_key(*parts) -> str:
    raw = "|".join(str(p) for p in parts)
    return "aletheia:" + hashlib.sha256(raw.encode()).hexdigest()[:32]


def _mem_bound_locked() -> None:
    """Coarse memory cap (caller holds _LOCK); per-key TTL expiry is lazy on read.
    Same pattern as the bridge's UEBA cache — clear wholesale past the bound."""
    if len(_MEM_KV) > _MEM_MAX:
        _MEM_KV.clear()
    if len(_MEM_SETS) > _MEM_MAX:
        _MEM_SETS.clear()


def get_json(key: str):
    c = _client()
    if c is not None:
        try:
            v = c.get(key)
            return json.loads(v) if v else None
        except Exception as e:
            _demote(e)
    now = time.time()
    with _LOCK:
        hit = _MEM_KV.get(key)
        if not hit or hit[1] <= now:
            _MEM_KV.pop(key, None)
            return None
        return json.loads(hit[0])


def set_json(key: str, value, ttl_s: int = 900) -> None:
    c = _client()
    if c is not None:
        try:
            c.set(key, json.dumps(value, default=str), ex=ttl_s)
            return
        except Exception as e:
            _demote(e)
    now = time.time()
    with _LOCK:
        _mem_bound_locked()
        _MEM_KV[key] = (json.dumps(value, default=str), now + ttl_s)


def sadd(key: str, member: str, ttl_s: int = 86400) -> int:
    """Add to a set (entity→case index). Returns 1 if new, 0 if it already existed."""
    c = _client()
    if c is not None:
        try:
            added = c.sadd(key, member)
            c.expire(key, ttl_s)
            return int(added)
        except Exception as e:
            _demote(e)
    now = time.time()
    with _LOCK:
        _mem_bound_locked()
        hit = _MEM_SETS.get(key)
        s = hit[0] if (hit and hit[1] > now) else set()
        new = member not in s
        s.add(member)
        _MEM_SETS[key] = (s, now + ttl_s)
        return 1 if new else 0


def sadd_longest(key: str, member: str, ttl_s: int = 86400) -> int:
    """`sadd` whose expiry a later, shorter `ttl_s` never cuts: a set that lists records of different lives (a dedup
    claim lives an hour, a hunt finding's its lookback) lives as long as the longest of them."""
    c = _client()
    if c is not None:
        try:
            added = c.sadd(key, member)
            left = c.ttl(key)
            if not (isinstance(left, int) and left >= ttl_s):
                c.expire(key, ttl_s)
            return int(added)
        except Exception as e:
            _demote(e)
    now = time.time()
    with _LOCK:
        _mem_bound_locked()
        hit = _MEM_SETS.get(key)
        alive = bool(hit and hit[1] > now)
        s = hit[0] if alive else set()
        new = member not in s
        s.add(member)
        _MEM_SETS[key] = (s, max(hit[1] if alive else 0.0, now + ttl_s))
        return 1 if new else 0


def smembers(key: str) -> set[str]:
    c = _client()
    if c is not None:
        try:
            return set(c.smembers(key))
        except Exception as e:
            _demote(e)
    now = time.time()
    with _LOCK:
        hit = _MEM_SETS.get(key)
        if not hit or hit[1] <= now:
            _MEM_SETS.pop(key, None)
            return set()
        return set(hit[0])
