#!/usr/bin/env python3
"""Count, per S3 source, the events on one of the normalizer's side topics (`make s3-source-status`).

  s3-source-counts.py <topic> < one JSON record per line (rpk topic consume <topic> -f '%v\\n')

An event of an S3 source carries the intake's decision with listener `s3-pull`; its tenant and source are read
from that decision, which the normalizer seals onto every event, so a record on soc-dlq (filed under `_dlq`) is
counted under the source it came from. Lines that are not a JSON object are counted and said, never skipped in
silence. Prints one line per tenant/source with the count and the newest record's time.

exit 0 a completed count
"""
from __future__ import annotations

import json
import sys

LISTENER = "s3-pull"
STAMP = ("unparsed_ts", "dlq_ts", "ingest_ts", "timestamp")


def count(lines) -> tuple:
    """({(tenant, source): [count, newest stamp]}, records read, lines that are not a JSON object)."""
    by, read, odd = {}, 0, 0
    for line in lines:
        if not line.strip():
            continue
        read += 1
        try:
            doc = json.loads(line)
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            odd += 1
            continue
        intake = (doc.get("aletheia") or {}).get("intake") if isinstance(doc.get("aletheia"), dict) else None
        if not isinstance(intake, dict) or intake.get("listener") != LISTENER:
            continue
        key = (str(intake.get("tenant_id")), str(intake.get("source_id")))
        stamp = next((str(doc[k]) for k in STAMP if doc.get(k)), "")
        row = by.setdefault(key, [0, ""])
        row[0] += 1
        row[1] = max(row[1], stamp)
    return by, read, odd


def main(argv: list) -> int:
    topic = argv[1] if len(argv) > 1 else "topic"
    by, read, odd = count(sys.stdin)
    print(f"{topic}: {read} record(s) read, {sum(v[0] for v in by.values())} of S3 sources"
          + (f", {odd} line(s) that are not a JSON object" if odd else ""))
    for (tenant, source), (n, newest) in sorted(by.items()):
        print(f"  {tenant}/{source}: {n} event(s), newest {newest or 'undated'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
