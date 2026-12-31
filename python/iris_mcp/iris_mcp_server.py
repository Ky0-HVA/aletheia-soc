"""iris-mcp — the DFIR-IRIS case operations (agents/iris_enrich) as MCP tools, on four listeners, one per role
(design G7, G8), and the ones that only read:

    platform :8080  the bridge, the feedback collector and the lab scripts, as the account `aletheia`
    kira     :8081    tora :8082    vera :8083
    chat     :8084  the Telegram bot: `iris_enrich.CHAT_TOOLS` only, all reads, as the platform
    replay   :8085  `iris_enrich.REPLAY_TOOLS` only, all reads, as the platform; no Service or ingress admits it
                    here, a lab's replay gate run brings its own

A listener serves only its role's tools (`iris_enrich.IRIS_MCP_TOOLS`) and runs each call as its role
(`iris_enrich.acting_as`) — the one place a call's role is set; the role picks the key `_headers` sends. The
listeners run in ONE anyio task group, so a listener that stops ends the process. Runs from the shared agents image
with `MCP_TRANSPORT=streamable-http`; IRIS_TRANSPORT is forced inproc here, so each tool runs its real body
against dfir-iris:8000. Owns the IRIS admin key (the account bootstrap only), the role keys (`identity`, in
memory only) and the case state store's ClickHouse identities (`_common.case_state`).

    kubectl -n aletheia exec deploy/iris-mcp -- env | grep -i transport   # must NOT be 'mcp'
"""
import asyncio
import functools
import logging
import os
import sys

sys.path.insert(0, "/app")

os.environ["IRIS_TRANSPORT"] = "inproc"

from _common import case_state, decision_stamp  # noqa: E402
from agents import content, iris_enrich  # noqa: E402  (import installs IRIS_MCP_TOOLS)
from iris_mcp import identity           # noqa: E402
from mcp_common.server import make_server, serve_together  # noqa: E402

NAME = "aletheia-iris"
LISTENERS = (("platform", 8080), ("kira", 8081), ("tora", 8082), ("vera", 8083))
CHAT_PORT = 8084
REPLAY_PORT = 8085


def _served_as(role: str, tool):
    """`tool` as the listener of `role` serves it: every call runs as that role's account."""
    @functools.wraps(tool)
    def serve(*args, **kwargs):
        with iris_enrich.acting_as(role):
            return tool(*args, **kwargs)
    return serve


def listeners() -> list:
    """`[(role, port, [tools])]` — each role's tools from the registry, each served as that role; then the chat
    port's and the replay port's, the platform's reads named in `iris_enrich.CHAT_TOOLS` and `REPLAY_TOOLS`, served
    as the platform."""
    def reads(names):
        return [_served_as("platform", t) for t in iris_enrich.IRIS_MCP_TOOLS["platform"]
                if t.__name__ in names and getattr(t, "_read_only", False)]
    return [(role, port, [_served_as(role, t) for t in iris_enrich.IRIS_MCP_TOOLS[role]])
            for role, port in LISTENERS] + [("chat", CHAT_PORT, reads(iris_enrich.CHAT_TOOLS)),
                                            ("replay", REPLAY_PORT, reads(iris_enrich.REPLAY_TOOLS))]


async def readiness() -> dict:
    """What the pod's readiness rests on: the ports of this server that accept no connection, and the state of the
    platform account's key."""
    dead = []
    for port in [p for _role, p in LISTENERS] + [CHAT_PORT, REPLAY_PORT]:
        try:
            _reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 2)
            writer.close()
        except (OSError, asyncio.TimeoutError):
            dead.append(port)
    return {"dead": dead, "platform": identity.identity_state()["roles"]["platform"]["state"]}


def _identity_route(server) -> None:
    """GET /ready on the platform listener: 200 when every listener accepts and the platform account holds a ready key,
    503 with `readiness()` otherwise; GET /identity: `identity.identity_state()`; GET /content: the content bundle in
    force (`content.status()`)."""
    from starlette.responses import JSONResponse

    @server.custom_route("/ready", methods=["GET"])
    async def _ready(_request):
        state = await readiness()
        return JSONResponse(state, status_code=200 if state == {"dead": [], "platform": "ready"} else 503)

    @server.custom_route("/identity", methods=["GET"])
    async def _identity(_request):
        return JSONResponse(identity.identity_state())

    @server.custom_route("/content", methods=["GET"])
    async def _content(_request):
        return JSONResponse(content.status())


def main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    decision_stamp.start(NAME)
    content.start()
    identity.start()
    case_state.start()
    servers = []
    for role, port, tools in listeners():
        server = make_server(NAME, tools, port=port, in_lanes=True)
        if role == "platform":
            _identity_route(server)
        servers.append((f"role={role} port={port}", tools, server))
    serve_together(NAME, servers)


if __name__ == "__main__":
    main()
