"""The data path the platform's detections ride on, read for the Telegram bot's platform conditions:
how many of the Flink jobs flink-job-submitter starts are RUNNING, how far each consumer group the platform depends on
is behind, when soc-events last grew, when the newest event reached the recent-events table (`soc.events_recent`,
which agents and the evidence lookback read), whether hunt-engine still hunts, and how many operational faults its hunts
still see (`hunts/operations/`: a log source that stopped, a full disk). Facts only, on the bridge's /health as `data_path`; `chatops.app.Health` decides what is a condition. A read that fails says which one failed and
nothing more: its exception's class, never its text, which can name a host.
"""
from __future__ import annotations

import logging
import os
import time

import httpx

log = logging.getLogger("aletheia.bridge.data_path")

READ_S = 60
TIMEOUT_S = 10
FLINK_URL = os.getenv("FLINK_REST_URL", "http://flink-jobmanager.aletheia.svc.cluster.local:8081")
EVENTS_TOPIC = "soc-events"
RECENT_VIEW = "soc.bridge_recent_newest"
HUNT_URL = os.getenv("HUNT_ENGINE_URL", "http://hunt-engine.aletheia.svc.cluster.local:8080")
FAULTS_VIEW = "soc.bridge_operational_faults"
GROUPS = ("flink-iceberg-sink-ceph", "flink-cep-hunter", "flink-threat-score", "flink-ueba", "vector-sink-clickhouse",
          "cep-iris-bridge")


def _names(var: str) -> list:
    return [n.strip() for n in os.getenv(var, "").split(",") if n.strip()]


def expected_jobs() -> tuple:
    """The jobs flink-job-submitter starts, by the name each runs as (FLINK_JOBS)."""
    return tuple(_names("FLINK_JOBS"))


def flink() -> dict:
    """`expected` and how many of them have a RUNNING instance; `error` when the JobManager did not answer."""
    want = expected_jobs()
    try:
        r = httpx.get(f"{FLINK_URL}/jobs/overview", timeout=TIMEOUT_S)
        r.raise_for_status()
        running = {j.get("name") for j in r.json()["jobs"] if isinstance(j, dict) and j.get("state") == "RUNNING"}
    except Exception as e:                                        # noqa: BLE001 — not answering is the answer
        return {"expected": len(want), "error": type(e).__name__}
    return {"expected": len(want), "running": sum(1 for n in want if n in running)}


def recent() -> dict:
    """`newest`: the arrival (`ingest_ts`, epoch s) of the newest event the recent-events table took in the last day,
    None when it took none; `error` when it was not read (no bridge_reader password, its slot held, the query failed)."""
    from cep_iris_bridge import priority
    try:
        rows = priority.query(f"SELECT toUnixTimestamp64Milli(newest) FROM {RECENT_VIEW}", timeout_s=TIMEOUT_S)
        v = rows[0][0] if rows else None
    except Exception as e:                                        # noqa: BLE001 — unread, said as unread
        return {"error": type(e).__name__}
    return {"newest": float(v) / 1000 if v else None}


def hunts() -> dict:
    """`loaded`, `running` (its scheduler) and `ok_at`: when a hunt last read a tenant without an error, or when the
    engine started if none has yet (epoch s); `operations`: the same for each operational hunt; `error` when hunt-engine
    did not answer."""
    try:
        r = httpx.get(f"{HUNT_URL}/health", timeout=TIMEOUT_S)
        r.raise_for_status()
        h = r.json()
        return {"loaded": int(h["hunts_loaded"]), "running": h["scheduler_running"] is True,
                "ok_at": float(h.get("ok_at") or h["started"]),
                "operations": {str(k): float(v) for k, v in (h.get("operations") or {}).items()}}
    except Exception as e:                                        # noqa: BLE001 — not answering is the answer
        return {"error": type(e).__name__}


def faults() -> dict:
    """`open`: `{detector: faults}` the operational hunts still report; `error` when it was not read."""
    from cep_iris_bridge import priority
    try:
        rows = priority.query(f"SELECT detector, faults FROM {FAULTS_VIEW}", timeout_s=TIMEOUT_S)
    except Exception as e:                                        # noqa: BLE001 — unread, said as unread
        return {"error": type(e).__name__}
    return {"open": {str(d): int(n) for d, n in rows}}


def lags(admin) -> tuple:
    """`({group: events behind on the partitions it committed, or None when it committed none}, soc-events' end
    offsets summed)`, read through a Kafka AdminClient. Raises when Kafka does not answer."""
    from confluent_kafka import ConsumerGroupTopicPartitions, TopicPartition
    from confluent_kafka.admin import OffsetSpec
    committed = {}
    listed = {g.group_id for g in admin.list_consumer_groups(request_timeout=TIMEOUT_S).result(timeout=TIMEOUT_S).valid}
    for g in GROUPS:
        if g not in listed:
            committed[g] = []
            continue
        got = admin.list_consumer_group_offsets([ConsumerGroupTopicPartitions(g)],
                                                request_timeout=TIMEOUT_S)[g].result(timeout=TIMEOUT_S)
        committed[g] = [(tp.topic, tp.partition, tp.offset) for tp in got.topic_partitions or []
                        if tp.error is None and tp.offset >= 0]
    meta = admin.list_topics(topic=EVENTS_TOPIC, timeout=TIMEOUT_S).topics.get(EVENTS_TOPIC)
    if meta is None or meta.error is not None or not meta.partitions:
        raise LookupError(f"{EVENTS_TOPIC} has no partitions")
    parts = {(t, p) for rows in committed.values() for t, p, _o in rows} | {(EVENTS_TOPIC, p) for p in meta.partitions}
    asked = admin.list_offsets({TopicPartition(t, p): OffsetSpec.latest() for t, p in sorted(parts)},
                               request_timeout=TIMEOUT_S)
    end = {(tp.topic, tp.partition): f.result(timeout=TIMEOUT_S).offset for tp, f in asked.items()}
    return ({g: sum(max(0, end[(t, p)] - o) for t, p, o in rows) if rows else None for g, rows in committed.items()},
            sum(o for (t, _p), o in end.items() if t == EVENTS_TOPIC))


class Watch:
    """One reader of the data path, kept across reads: each group's lag at the read before, and when soc-events last
    grew."""

    def __init__(self, kafka_conf: dict, admin_factory=None):
        self.kafka_conf, self.admin_factory, self.admin = kafka_conf, admin_factory, None
        self.lag_before: dict = {}
        self.topic_end = None
        self.grew_at = None

    def _admin(self):
        if self.admin is None:
            if self.admin_factory is None:
                from confluent_kafka.admin import AdminClient
                self.admin_factory = AdminClient
            self.admin = self.admin_factory(self.kafka_conf)
        return self.admin

    def read(self, now: float) -> dict:
        out = {"at": now, "flink": flink(), "recent": recent(), "hunts": hunts(), "faults": faults()}
        try:
            by_group, end = lags(self._admin())
        except Exception as e:                                    # noqa: BLE001 — unread, said as unread
            self.admin = None
            out["lag"] = {"error": type(e).__name__}
            return out
        if self.topic_end is not None and end > self.topic_end:
            self.grew_at = now
        self.topic_end = end
        out["lag"] = {"groups": {g: {"lag": n, "before": self.lag_before.get(g)} for g, n in by_group.items()},
                      "topic_end": end, "topic_grew_at": self.grew_at}
        self.lag_before = {g: n for g, n in by_group.items() if n is not None}
        return out


def loop(state: dict, kafka_conf: dict) -> None:
    """Every READ_S, `state["data_path"]` replaced whole by a fresh read; a read that raises leaves the last one, whose
    age the bot reads."""
    watch = Watch({k: v for k, v in kafka_conf.items() if k not in ("group.id", "auto.offset.reset")})
    while True:
        try:
            state["data_path"] = watch.read(time.time())
        except Exception as e:                                    # noqa: BLE001 — logged, read again
            log.warning("[data-path] read failed (%s)", type(e).__name__)
        time.sleep(READ_S)
