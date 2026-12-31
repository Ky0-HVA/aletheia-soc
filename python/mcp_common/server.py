"""FastMCP server factory shared by every Aletheia MCP tool server.

Registers a list of functions as MCP tools (schema derived from their type hints — the
`@remote_tool` wrappers preserve `__wrapped__`, so FastMCP sees the real signature) and runs
the selected transport. On the SERVER pod each tool's `<SERVER>_TRANSPORT` is unset → the
`@remote_tool` wrapper runs the real body (it does NOT re-dispatch to itself).

The `mcp` import is deferred to run-time so tool modules stay importable (and unit-testable)
in environments without the SDK.
"""
from __future__ import annotations

import logging
import os

from mcp_common import MAX_REQUEST_BYTES, lanes

log = logging.getLogger("aletheia.mcp_common")


def _logging() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")


def make_server(name: str, tools: list, port: int | None = None, in_lanes: bool = False):
    """A FastMCP server of `tools`. With `in_lanes` each synchronous tool runs off the event loop in its lane
    (`lanes.off_loop`), so a slow call never stops the listeners from answering another; without it FastMCP
    runs it on the loop, one call at a time across the process."""
    from mcp.server.fastmcp import FastMCP
    port = int(port or os.getenv("MCP_PORT", "8080"))
    server = FastMCP(name, host=os.getenv("MCP_HOST", "0.0.0.0"), port=port)
    if hasattr(server.settings, "max_request_body_size"):
        server.settings.max_request_body_size = MAX_REQUEST_BYTES
    for fn in tools:
        server.tool()(lanes.off_loop(fn, f"port={port}") if in_lanes else fn)
    return server


def run_server(name: str, tools: list) -> None:
    _logging()
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    log.info("[mcp] serving %s (%d tools: %s) transport=%s",
             name, len(tools), ",".join(getattr(f, "__name__", "?") for f in tools), transport)
    make_server(name, tools).run(transport=transport)


def serve_together(name: str, servers: list) -> None:
    """Run several streamable-http servers — `[(label, tools, server)]`, each on its own port — in ONE anyio
    task group. The first to stop, for whatever reason, cancels the group and the process ends: a pod never
    serves some of its listeners."""
    import anyio
    _logging()
    union = {getattr(f, "__name__", "?") for _l, tools, _s in servers for f in tools}
    for label, tools, _s in servers:
        log.info("[mcp] serving %s %s (%d tools: %s) transport=streamable-http", name, label, len(tools),
                 ",".join(getattr(f, "__name__", "?") for f in tools))
    log.info("[mcp] %s: %d listener(s), %d distinct tool(s) across them", name, len(servers), len(union))

    async def _one(group, label: str, server) -> None:
        try:
            await server.run_streamable_http_async()
        finally:
            log.warning("[mcp] %s %s stopped — the process ends with it", name, label)
            group.cancel_scope.cancel()

    async def _all() -> None:
        async with anyio.create_task_group() as group:
            for label, _tools, server in servers:
                group.start_soon(_one, group, label, server)

    anyio.run(_all)
