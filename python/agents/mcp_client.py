"""MCP client hub + `@remote_tool` dispatch — the transport layer for the tool migration.

`remote_tool(server)` makes a function DUAL-ROLE with zero call-site / body changes:
  * on the MCP SERVER pod (its `<SERVER>_TRANSPORT` unset/inproc) → runs the real body,
    and is exactly what the server registers as the tool.
  * on an AGENT pod (`<SERVER>_TRANSPORT=mcp`) → delegates to `call(server, fn.__name__, kwargs)`.
So the SAME module serves both roles — `iris_enrich`, `agents/tools/*`, etc. are untouched
except for one decorator line per public function.

`shadow` mode runs the body AND (for read-only tools) the remote, logs any diff, returns the
LOCAL result — a safe verification gate before cutover. Write tools in shadow behave as inproc
(no double side-effect).

Sync bridge: ONE daemon-thread event loop reused across calls (no `asyncio.run` per call).
One streamable-http session per server, one call at a time on it; servers never wait on each other,
and a call past its timeout is cancelled on the loop. Fail-safe: any transport error → {"error": …},
never raised into the agent graph. MCP output is untrusted and is NOT scanned here: the injection guard
runs at the prompt boundary (`llm_router.route_chat`) and scans what the model reads, tool output included.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import contextvars
import functools
import inspect
import json
import logging
import os
import threading

from mcp_common import MAX_REQUEST_BYTES

log = logging.getLogger("aletheia.mcp_client")

_ENDPOINTS = {
    "iris":      os.getenv("IRIS_MCP_URL",      "http://iris-mcp.aletheia.svc.cluster.local:8080/mcp"),
    "soc-data":  os.getenv("SOC_DATA_MCP_URL",  "http://soc-data-mcp.aletheia.svc.cluster.local:8080/mcp"),
    "ti-enrich": os.getenv("TI_ENRICH_MCP_URL", "http://ti-enrich-mcp.aletheia.svc.cluster.local:8080/mcp"),
    "phishing":  os.getenv("PHISHING_MCP_URL",  "http://phishing-mcp.aletheia.svc.cluster.local:8080/mcp"),
}
_ENV = {"iris": "IRIS_TRANSPORT", "soc-data": "SOC_DATA_TRANSPORT"}
_CALL_TIMEOUT_S = float(os.getenv("MCP_CALL_TIMEOUT_S", "30"))


def transport(server: str) -> str:
    """inproc (default) | mcp | shadow — per server, else the global TOOLS_TRANSPORT."""
    return os.getenv(_ENV.get(server, ""), os.getenv("TOOLS_TRANSPORT", "inproc")).strip().lower()


_loop: asyncio.AbstractEventLoop | None = None
_loop_lock = threading.Lock()


def _get_loop() -> asyncio.AbstractEventLoop:
    global _loop
    with _loop_lock:
        if _loop is None or _loop.is_closed():
            _loop = asyncio.new_event_loop()
            threading.Thread(target=_loop.run_forever, daemon=True, name="mcp-loop").start()
    return _loop


_sessions: dict = {}
_sess_lock: "dict | None" = None
_POOL = {"soc-data": max(1, int(os.getenv("MCP_SOC_DATA_SESSIONS", "3")))}


def _slot(server: str, i: int) -> str:
    """Session `i` of `server`; the first keeps the server's own name."""
    return server if i == 0 else f"{server}#{i}"
_queued: dict = {}
_queued_lock = threading.Lock()
_WAITS_ITS_TURN: contextvars.ContextVar = contextvars.ContextVar("mcp_waits_its_turn", default=False)


def _hold(work: float) -> float:
    """The longest one call keeps its server's session: two attempts (a retry is work), each a
    session open and the work."""
    return 2 * (_CALL_TIMEOUT_S + work)


@contextlib.contextmanager
def waits_its_turn():
    """Calls made inside wait for the session as long as the calls AHEAD of them may hold it.

    A call gives up the session queue after its own clock, and that clock says how long its own work
    takes, not how much work is queued before it: behind two bulk reads a case create was dropped
    unsent, and the detection with it. A caller whose call nobody will ask again makes it here. Its
    wait is then every call ahead, each for as long as it may hold the session, so it is answered
    "not sent" only by a session that has outlived its own bounds."""
    token = _WAITS_ITS_TURN.set(True)
    try:
        yield
    finally:
        _WAITS_ITS_TURN.reset(token)


async def _open(server: str, url: str):
    from contextlib import AsyncExitStack
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client
    stack = AsyncExitStack()
    try:
        read, write, _ = await stack.enter_async_context(streamablehttp_client(url))
        session = await stack.enter_async_context(ClientSession(read, write))
        await session.initialize()
        return session, stack
    except BaseException:
        await stack.aclose()
        raise


_OPEN_CLOCK_SERVERS = frozenset({"phishing"})


async def _open_slot(key: str, server: str, url: str, clock: float) -> dict | None:
    if key in _sessions:
        return None
    if server not in _OPEN_CLOCK_SERVERS:
        _sessions[key] = await _open(server, url)
        return None
    try:
        _sessions[key] = await asyncio.wait_for(_open(server, url), clock)
        return None
    except asyncio.TimeoutError as e:
        log.warning("[mcp] %s open/initialize ran past its %.0fs clock", server, clock)
        return {"error": f"mcp_open_timeout: {e!r} after {clock:.0f}s — session did not initialize",
                "error_kind": "mcp_timeout"}


async def _close(key: str) -> None:
    entry = _sessions.pop(key, None)
    if not entry:
        return
    try:
        await entry[1].aclose()
    except Exception as e:                                    # noqa: BLE001 — teardown must not raise
        log.debug("[mcp] closing %s session: %r", key, e)


async def _acall(server: str, tool: str, args: dict, clock: float | None = None,
                 queue: float | None = None, size: int = 0):
    """One call on the server's session, its clock started when the call HOLDS the session.

    The session takes one call at a time. Counted from the moment of asking, a caller behind a bulk
    read (up to its 120 s clock) would spend its own clock in that queue, be sent near its end, and
    be abandoned while the server ran it — for a create, an orphan case and a detection logged as
    lost. So the wait for the session (`queue`: the call's own clock, or the calls ahead of one that
    waits its turn) and the work (`clock`) are bounded separately. A call that gives up waiting for
    the session has sent nothing; a call that runs out of work time was sent and may have run, so it
    is never sent again. The session is kept across the one retry on a fresh session: a call takes
    its turn once, and what it may hold is `_hold`."""
    global _sess_lock
    clock = clock or _CALL_TIMEOUT_S
    queue = queue or clock
    url = _ENDPOINTS.get(server)
    if not url:
        return {"error": f"unknown MCP server {server!r}"}
    if _sess_lock is None:
        _sess_lock = {}
    n = _POOL.get(server, 1)
    for k in (_slot(server, i) for i in range(n)):
        if k not in _sess_lock:
            _sess_lock[k] = asyncio.Lock()
    gate = None
    if n > 1:
        if ("gate", server) not in _sess_lock:
            _sess_lock[("gate", server)] = asyncio.Semaphore(n)
        gate = _sess_lock[("gate", server)]
    try:
        if gate is None:
            key = server
            await asyncio.wait_for(_sess_lock[key].acquire(), queue)
        else:
            await asyncio.wait_for(gate.acquire(), queue)
            free = [k for k in (_slot(server, i) for i in range(n)) if not _sess_lock[k].locked()]
            if not free:
                gate.release()
                return {"error": f"mcp_session_busy: no free {server} session after admission; the "
                                 f"call was not sent", "error_kind": "mcp_unavailable"}
            key = free[0]
            await _sess_lock[key].acquire()
        lock = _sess_lock[key]
    except asyncio.TimeoutError:
        log.warning("[mcp] %s.%s waited %.0fs for the %s session and was NOT sent", server, tool,
                    queue, server)
        return {"error": f"mcp_session_busy: waited {queue:.0f}s for the {server} session; "
                         f"the call was not sent", "error_kind": "mcp_unavailable"}
    last = None
    try:
        for attempt in (1, 2):
            try:
                err = await _open_slot(key, server, url, clock)
                if err is not None:
                    return err
                session = _sessions[key][0]
                res = await asyncio.wait_for(session.call_tool(tool, args), clock)
                break
            except asyncio.TimeoutError as e:
                log.warning("[mcp] %s.%s ran past its %.0fs clock with a request of %d bytes — the server may have "
                            "finished it", server, tool, clock, size)
                return {"error": f"mcp_call_timeout: {e!r} after {clock:.0f}s, a request of {size:,} bytes — sent, "
                                 f"and the server may have run it", "error_kind": "mcp_timeout"}
            except Exception as e:                            # noqa: BLE001 — any transport fault
                last = e
                await _close(key)
                if attempt == 1:
                    log.debug("[mcp] %s/%s failed on a reused session (%r) — retrying once fresh",
                              server, tool, e)
        else:
            return {"error": f"mcp_call_failed: {last!r}", "error_kind": "mcp_unavailable"}
    finally:
        lock.release()
        if gate is not None:
            gate.release()
    if getattr(res, "isError", False):
        why = " ".join(t for t in (getattr(b, "text", None)
                                   for b in (getattr(res, "content", None) or [])) if t)
        log.warning("[mcp] %s.%s returned a tool error: %s", server, tool, why or "(no text)")
        return {"error": f"tool_error: {why}"}
    return _parse_tool_result(res)


def _parse_tool_result(res):
    """Decode a FastMCP CallToolResult into the tool's real Python return value.

    FastMCP returns BOTH a `structuredContent` wrapper AND one-or-more `content` text blocks.
    The tricky part is LIST returns: FastMCP emits ONE content block PER ITEM, so reading a
    single text block truncates the list to its first element — that made `list_open_cases()`
    come back as a single case dict ("got a dict, not a list"); reading only the first block is
    the trap. Only `structuredContent` preserves list-ness (a
    1-element list is indistinguishable from a scalar once it's per-item content blocks), so
    prefer it: FastMCP wraps a non-object return as `{"result": <value>}` (list stays a list,
    scalar stays a scalar) and passes an object/dict return through as the object itself.
    """
    structured = getattr(res, "structuredContent", None)
    if isinstance(structured, dict) and "result" in structured:
        return structured["result"]
    blocks = [t for t in (getattr(b, "text", None)
                          for b in (getattr(res, "content", None) or [])) if t]
    if len(blocks) > 1:
        out = []
        for t in blocks:
            try:
                out.append(json.loads(t))
            except json.JSONDecodeError:
                out.append(t)
        return out
    if blocks:
        try:
            return json.loads(blocks[0])
        except json.JSONDecodeError:
            return {"raw": blocks[0]}
    if isinstance(structured, dict):
        return structured
    return {}


def _request_bytes(args: dict) -> int:
    """The bytes a call's arguments take on the wire, as the SDK writes them; its envelope adds a few hundred."""
    return len(json.dumps(args, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8", "replace"))


def longest_wait(timeout: float | None = None, queue: float | None = None) -> float:
    """How long `call` may block for a tool whose clock is `timeout`: the wait for the session, then
    what the call itself may hold it for (`_hold`). `queue` is that wait for a call that waits its
    turn; any other gives up the session after its own clock, and is allowed two of them so the
    bound on the loop always ends first. A caller that gives up sooner abandons a call the server may
    still be running."""
    work = timeout or _CALL_TIMEOUT_S
    return (queue or 2 * work) + _hold(work)


def call(server: str, tool: str, args: dict | None = None, *, timeout: float | None = None):
    """Blocking MCP call → parsed result (dict/scalar) or {"error": …}. Never raises.

    `timeout` is the clock for the WORK, started once the call holds the session; the wait for the
    session is bounded on its own, by the same number or — inside `waits_its_turn` — by the calls
    queued ahead. The wait here is `longest_wait`, and exists only for what those bounds cannot see
    (a session open that never answers).

    A request the server would refuse for its size is not sent (`mcp_too_large`): refused over an open session it
    is never answered, so the caller would wait out the clock and read that the server may have run it."""
    size = _request_bytes(args or {})
    if size > MAX_REQUEST_BYTES - 1024:
        log.error("[mcp] %s.%s NOT sent: a request of %d bytes, over the %d a server takes", server, tool, size,
                  MAX_REQUEST_BYTES)
        return {"error": f"mcp_too_large: a request of {size:,} bytes, over the {MAX_REQUEST_BYTES:,} a server "
                         f"takes; the call was not sent", "error_kind": "mcp_too_large"}
    work = timeout or _CALL_TIMEOUT_S
    waits, hold = longest_wait(work), _hold(work)
    fut = queued = None
    try:
        with _queued_lock:
            ahead = _queued.setdefault(server, [])
            queue = None
            if _WAITS_ITS_TURN.get():
                queue = sum(ahead) + _CALL_TIMEOUT_S
                waits = longest_wait(work, queue)
            fut = asyncio.run_coroutine_threadsafe(_acall(server, tool, args or {}, work, queue, size),
                                                   _get_loop())
            ahead.append(hold)
            queued = ahead
        out = fut.result(waits)
    except Exception as e:
        if fut is not None:
            fut.cancel()
        log.warning("[mcp] call %s.%s FAILED after %.0fs: %r", server, tool, waits, e)
        timed_out = isinstance(e, (TimeoutError, concurrent.futures.TimeoutError))
        return {"error": repr(e), "error_kind": "mcp_timeout" if timed_out else "mcp_unavailable"}
    finally:
        if queued is not None:
            with _queued_lock:
                queued.remove(hold)
    return out


def _norm(x) -> str:
    try:
        return json.dumps(x, sort_keys=True, default=str)
    except Exception:
        return repr(x)


def _returns_rows(fn) -> bool:
    """Does this tool DECLARE that it returns a row list? Read off the annotation, not the name."""
    ann = getattr(fn, "__annotations__", {}).get("return")
    return ann is list or (isinstance(ann, str) and ann.strip().startswith("list"))


def _as_rows(out, server: str, tool: str) -> list:
    """A `list_*` read's result, back to the LIST of dict rows its contract promises.

    The transport loses list-ness at the boundary, and its own comments say how: the server
    serialises a list ONE BLOCK PER ITEM, `len(blocks) > 1` is read as a list, and a single block is
    read as "a dict/scalar return". So a one-element list arrives as the bare element and an empty
    one as `{}`. Measured on the live cluster with the same call from both sides:

        iris-mcp (inproc)        184 -> ['dict']   203 -> []   186 -> []
        cep-iris-bridge (mcp)    184 -> dict       203 -> dict 186 -> dict

    Every `list_*` tool is affected, not the one that crashed: a case with exactly ONE task returns a
    dict from `list_case_tasks`, and `for t in <dict>` then iterates its string KEYS.

    Coerced HERE because this is where the contract is known — the transport cannot tell a
    one-item list from a dict, and the caller should not have to. Anything reshaped is NAMED:
    returning fewer rows than the server sent, silently, is the failure this platform keeps finding.
    """
    if out is None:
        return []
    if isinstance(out, list):
        rows = [r for r in out if isinstance(r, dict)]
        if len(rows) != len(out):
            log.warning("[mcp] %s.%s: %d of %d item(s) were not rows — dropped",
                        server, tool, len(out) - len(rows), len(out))
        return rows
    if isinstance(out, dict):
        if not out:
            return []
        if "error" in out:
            log.warning("[mcp] %s.%s returned an error envelope: %s", server, tool, out)
            return []
        return [out]
    log.warning("[mcp] %s.%s returned %s, which is not a row list — treated as empty",
                server, tool, type(out).__name__)
    return []


def remote_tool(server: str, *, read_only: bool = False, timeout: float | None = None):
    """Dual-role decorator (see module docstring). `read_only=True` lets shadow mode compare
    local vs remote safely (no double side-effect for write tools).

    `timeout` exists because one clock cannot serve every tool. Most calls are a single HTTP round
    trip; a few read the WHOLE case corpus, and their cost grows with the estate — `/manage/cases/list`
    returns every case with its description, which iris-mcp parses and sanitises before the slim that
    throws the descriptions away. At 194 cases that crossed the shared 30 s cap, and the bridge's
    reconcile sweep stopped dispatching. Sizing those few against their real work is the honest
    reading of the same mismatch; it does not remove the growth, which needs the list itself to stop
    carrying what every caller drops.
    """
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            mode = transport(server)
            if mode == "inproc":
                return fn(*args, **kwargs)
            try:
                bound = inspect.signature(fn).bind(*args, **kwargs)
                bound.apply_defaults()
                payload = dict(bound.arguments)
            except TypeError:
                payload = {"args": list(args), "kwargs": kwargs}
            if mode == "shadow":
                local = fn(*args, **kwargs)
                if read_only:
                    remote = call(server, fn.__name__, payload)
                    if _norm(remote) != _norm(local):
                        log.warning("[mcp] SHADOW DIFF %s.%s local≠remote (local=%s remote=%s)",
                                    server, fn.__name__, _norm(local)[:200], _norm(remote)[:200])
                    else:
                        log.info("[mcp] shadow OK %s.%s", server, fn.__name__)
                return local
            out = call(server, fn.__name__, payload, timeout=timeout)
            return _as_rows(out, server, fn.__name__) if read_only and _returns_rows(fn) else out
        wrapper._impl = fn
        wrapper._mcp_server = server
        wrapper._read_only = read_only
        return wrapper
    return deco
