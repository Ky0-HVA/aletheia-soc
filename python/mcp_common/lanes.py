"""Each synchronous MCP tool runs off the event loop, in one of two lanes, and what each call cost is counted.

FastMCP calls a plain `def` tool on the event-loop thread, so a server runs one tool at a time and every listener
it serves waits behind it. A tool whose registry entry says it only reads (`_read_only`, `iris_enrich._IRIS_TOOLS`)
runs in the read lane, up to `MCP_READ_LANE` at once: 3, so the read lane and the write lane together stay within
the 4 queries the case store's ClickHouse account may run at once (`case_state.SLOTS`, which also queues them). Every other tool runs in the one write lane the process
shares, one at a time, as before: the IRIS writes check then create (notes, folders, tasks, cases) with no lock
of their own, and the event loop was that lock. The lane is held by the worker thread itself (`_GATES`), not by
the awaiting task: a call whose caller was cancelled still runs to its end in its thread and holds its lane until
then, so no write starts beside it. The anyio limiters only bound how many threads each lane starts.

Every `MCP_CALL_REPORT_S` seconds one log line per (listener, lane, tool) gives the calls, the seconds they waited
for their lane, the seconds they ran, and the longest wait plus run."""
from __future__ import annotations

import functools
import inspect
import logging
import os
import threading
import time

log = logging.getLogger("aletheia.mcp_common")

READ, WRITE = "read", "write"
READ_LANE = max(1, int(os.getenv("MCP_READ_LANE", "3")))
REPORT_S = float(os.getenv("MCP_CALL_REPORT_S", "60"))

_LIMITERS: dict = {}
_GATES = {READ: threading.BoundedSemaphore(READ_LANE), WRITE: threading.Lock()}
_STATS: dict = {}
_STATS_LOCK = threading.Lock()
_REPORTED = [time.monotonic()]


def _limiter(lane: str):
    """The lane's limiter, made on first use inside the running event loop (anyio binds it there)."""
    import anyio
    if lane not in _LIMITERS:
        _LIMITERS[lane] = anyio.CapacityLimiter(READ_LANE if lane == READ else 1)
    return _LIMITERS[lane]


def _timed(began: list, lane: str, fn, args, kwargs):
    """`fn(*args, **kwargs)` in a worker thread once its lane admits it, noting when it started."""
    with _GATES[lane]:
        began.append(time.monotonic())
        return fn(*args, **kwargs)


def _record(key: tuple, waited: float, ran: float) -> None:
    """Count one call under `key` = (listener, lane, tool); every `REPORT_S` log what was counted and start again."""
    with _STATS_LOCK:
        calls, wait_s, run_s, worst = _STATS.get(key, (0, 0.0, 0.0, 0.0))
        _STATS[key] = (calls + 1, wait_s + waited, run_s + ran, max(worst, waited + ran))
        now = time.monotonic()
        if now - _REPORTED[0] < REPORT_S:
            return
        rows = sorted(_STATS.items(), key=lambda kv: -kv[1][2])
        _STATS.clear()
        _REPORTED[0] = now
    for (where, lane, tool), (n, w, r, m) in rows:
        log.info("[mcp] calls %s lane=%s tool=%s n=%d wait_s=%.1f run_s=%.1f max_s=%.1f", where, lane, tool, n, w, r, m)


def off_loop(fn, where: str):
    """`fn` as an async tool FastMCP awaits: run in a worker thread under its lane's limiter. `functools.wraps`
    keeps `__wrapped__`, so FastMCP still reads the tool's own signature and docstring. An async tool is
    returned as it is."""
    if inspect.iscoroutinefunction(fn):
        return fn
    lane = READ if getattr(fn, "_read_only", False) else WRITE
    key = (where, lane, getattr(fn, "__name__", "?"))

    @functools.wraps(fn)
    async def call(*args, **kwargs):
        import anyio
        asked, began = time.monotonic(), []
        try:
            return await anyio.to_thread.run_sync(functools.partial(_timed, began, lane, fn, args, kwargs),
                                                  limiter=_limiter(lane))
        finally:
            ended = time.monotonic()
            started = began[0] if began else ended
            _record(key, started - asked, ended - started)
    return call
