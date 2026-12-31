"""The bridge's UEBA promotion cache entry merge: `(tenant, entity) -> (deviation, expiry, reasons)`.

Its one writer is the `soc-ueba-signals` consumer thread and its reader is `_ueba_promote` on the handler
thread, so every merge takes one lock; the cache is soft state rebuilt from the topic, cleared past a cap.
"""
from __future__ import annotations

import threading
import time
from typing import Optional

_CACHE_MAX = 100_000
_CACHE_LOCK = threading.Lock()


def merge(cache: dict, tenant: str, key: str, score: int, expiry: float, reasons,
          now: Optional[float] = None) -> tuple:
    """Merge `(score, expiry, reasons)` into `cache[(tenant, key)]` under the lock: max score, max expiry, reasons
    unioned in order; an entry already expired is replaced, not merged."""
    ts = time.time() if now is None else float(now)
    new_reasons = [reasons] if isinstance(reasons, str) else [str(r) for r in (reasons or []) if r]
    with _CACHE_LOCK:
        if len(cache) > _CACHE_MAX:
            cache.clear()
        existing = cache.get((tenant, key))
        if isinstance(existing, (tuple, list)) and len(existing) >= 2 and float(existing[1]) > ts:
            prev_reasons = list(existing[2]) if len(existing) > 2 and isinstance(existing[2], (list, tuple)) else []
            merged = (
                max(int(existing[0]), int(score)),
                max(float(existing[1]), float(expiry)),
                list(dict.fromkeys([*prev_reasons, *new_reasons])),
            )
        else:
            merged = (int(score), float(expiry), list(dict.fromkeys(new_reasons)))
        cache[(tenant, key)] = merged
        return merged
