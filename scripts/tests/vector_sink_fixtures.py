#!/usr/bin/env python3
"""Generate Vector-native fixtures from the shipped sink ConfigMap; no Kafka/ClickHouse connections.

Output is consumed by `vector test` in vector-validate. Tests inject Kafka metadata at transform
inputs: broker ingestion, offset commits, crash recovery and insert retries need integration tests.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
SINK_DAY = 'assert!(starts_with(string!(.ingest_ts), format_timestamp!(now(), "%Y-%m-%d")))'


def fixtures():
    cm = yaml.safe_load((ROOT / "k8s/03-pipeline/vector-sink-configmap.yaml").read_text())
    config = yaml.safe_load(cm["data"]["vector.yaml"])
    config["data_dir"] = "/tmp/aletheia-vector-fixtures"
    config["tests"] = []
    for topic, at, row_time, arrived, kept in (
        ("soc-old-events", "2026-09-14T12:00:00Z", "2026-09-14 12:00:00.000000", "2026-11-02T23:59:59.123456789Z",
         'assert_eq!(.ingest_ts, "2026-11-02 23:59:59.123456")'),
        ("soc-old-events", "2025-09-14T12:00:00Z", "2025-09-14 12:00:00.000000", None, SINK_DAY),
        ("soc-old-events", "2024-09-14T12:00:00Z", "2024-09-14 12:00:00.000000", "not a time", SINK_DAY),
        ("soc-events", "2026-09-14T12:00:00Z", "2026-09-14 12:00:00.000000", "2026-09-14T12:00:03Z",
         'assert_eq!(.ingest_ts, "2026-09-14 12:00:03.000000")'),
        ("soc-events", "2099-01-01T12:00:00Z", "2099-01-01 12:00:00.000000", "2026-12-01T00:00:00Z",
         'assert_eq!(.ingest_ts, "2026-12-01 00:00:00.000000")'),
    ):
        for tenant, offset in (("tenant-a", 1), ("tenant-a", 2), ("tenant-b", 1)):
            record = {"tenant_id": tenant, "event_id": "same-vendor-session",
                      "__kafka_topic": topic, "__kafka_partition": 0, "__kafka_offset": offset,
                      "time": at, **({"ingest_ts": arrived} if arrived else {})}
            raw_id = json.dumps(["validation", tenant, topic, 0, offset], separators=(",", ":"))
            expected = hashlib.sha256(raw_id.encode()).hexdigest()
            for delivery in ("first", "retry"):
                config["tests"].append({"name": f"{topic}-{at[:4]}-{tenant}-{offset}-{delivery}",
                    "inputs": [{"insert_at": "hot_row", "type": "log", "log_fields": copy.deepcopy(record)}],
                    "outputs": [{"extract_from": "hot_row", "conditions": [{"type": "vrl", "source":
                        f'assert_eq!(.sink_id, "{expected}")\n'
                        f'assert_eq!(.tenant_id, "{tenant}")\n'
                        f'assert_eq!(.time, "{row_time}")\n'
                        f'{kept}'}]}]})
    return config


if __name__ == "__main__":
    yaml.safe_dump(fixtures(), sys.stdout, sort_keys=False)
