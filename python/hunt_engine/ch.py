"""ClickHouse connection for the hunt data plane — one place that decides identity.

The hunt engine is not an agent. It sweeps EVERY tenant by design, so the tenant-pinned
`soc.agent_events_*` views cannot serve it and `agent_reader` (read-only, one tenant per
connection) is the wrong identity. It gets its own pair instead, split by workload:

    hunt_reader  → hunt-engine Deployment       SELECT, and INSERT on its own output (soc.hunt_leads)
    hunt_writer  → entity-graph-refresh CronJob SELECT + INSERT on the derived rollups

Neither is `default`, which carries DEFAULT_ACCESS_MANAGEMENT and can grant itself anything.
The username defaults to the read-only identity: a workload that forgets to declare itself
gets less access, not more.
"""
from __future__ import annotations

import os

import clickhouse_connect

from _common.ch_backpressure import Backpressured

CH_HOST = os.getenv("CLICKHOUSE_HOST", "clickhouse.aletheia.svc.cluster.local")
CH_PORT = int(os.getenv("CLICKHOUSE_HTTP_PORT", "8123"))
CH_USER = os.getenv("CLICKHOUSE_USER", "hunt_reader")
CH_PASS = os.getenv("CLICKHOUSE_PASSWORD", "")


def client(**kwargs):
    """A credentialled ClickHouse client. Extra kwargs (timeouts, query_limit) pass through."""
    return Backpressured(clickhouse_connect.get_client(
        host=CH_HOST, port=CH_PORT, username=CH_USER, password=CH_PASS, **kwargs))
