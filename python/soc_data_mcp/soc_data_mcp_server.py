"""soc-data-mcp — read-only ClickHouse queries as MCP tools.

Wraps `agents.tools.query_clickhouse` and `entity_context`. Holds each tenant's `agent_reader_<tenant>`
ClickHouse credentials for the AGENT tier (the agent pods hold none). The tenant sanitize +
non-bypassable `AND tenant_id` predicate run HERE, server-side, and the account pins the tenant
in the `soc.agent_*` views — moving the tools behind MCP does NOT relax tenant isolation.

SCOPE — this fronts the agent tier, not the whole platform. The hunt data plane does
not and cannot come through here: a hunt sweeps EVERY tenant, so the tenant-pinned
`soc.agent_events_*` views are the wrong shape for it, and `hunt_engine/refresh.py` WRITES six
derived rollups while these tools are read-only. It carries its own least-privilege identities
(`hunt_reader` / `hunt_writer`, plus `ch_auditor` for the query-log shipper) instead. Read
"owns the credentials" as "no pod holds one" and you get the bug where all three
of those connected as the passwordless `default`.

`.func` is the raw callable behind LangChain's `@tool`; on this pod SOC_DATA_TRANSPORT=inproc so
the in-body dispatch falls through and the real query runs.
"""
import os
import sys

sys.path.insert(0, "/app")
os.environ["SOC_DATA_TRANSPORT"] = "inproc"

from agents.tools.query_clickhouse import query_clickhouse  # noqa: E402
from agents.tools.soc_context import entity_context        # noqa: E402
from mcp_common.server import run_server                     # noqa: E402


def main() -> None:
    run_server("aletheia-soc-data",
               [query_clickhouse.func, entity_context.func])


if __name__ == "__main__":
    main()
