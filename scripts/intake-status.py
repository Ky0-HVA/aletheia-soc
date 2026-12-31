#!/usr/bin/env python3
"""Which sources send wrongly, since when, why and how many (`make intake-status`).

  intake-status.py sql <hours>          the lake query of the intake's refusal counts, printed for clickhouse-client
  intake-status.py refusals <hours>     < its JSONEachRow answer: refused events per reason, source and address
  intake-status.py old-sql <hours>      the lake query of the events that arrived dated more than the normalizer's
                                          threshold before their arrival, printed for clickhouse-client
  intake-status.py old <hours>          < its JSONEachRow answer: those events per tenant, vendor and product
  intake-status.py failures <topic>     < one JSON record per line of soc-dlq or soc-unparsed: events of accepted
                                          sources the normalizer could not parse or dropped, per tenant and source

Refusals come from the intake's own counts (`sys`, rule k8s-pod-vector-intake, signal kind
`refusal_count`), which count every refused event before any bound stores or drops it; their age is the lake's.
Old-dated events are read from the lake, which holds both soc-events and soc-old-events: every event whose `time`
is more than OLD_EVENT_AFTER_S behind its `ingest_ts`, the normalizer's route `event_age` (a gate holds the two
equal), as the lake dates it; the route sent to soc-old-events only those whose `time` it read as RFC 3339 with a zone. Failures are counted from the topics themselves, which hold every such event: an event the intake accepted carries
its decision, sealed by the normalizer, so a record filed under `_dlq` or `_unparsed` is counted under its source.
A line that is not a JSON object is counted and said, never skipped in silence.

exit 0 a completed count · 2 a usage error
"""
from __future__ import annotations

import json
import sys

RULE = "k8s-pod-vector-intake"
KIND = "refusal_count"
STAMP = ("unparsed_ts", "dlq_ts", "ingest_ts", "timestamp")
SIG = "'aletheia', 'intake', 'signal'"
OLD_EVENT_AFTER_S = 259200


def sql(hours: int) -> str:
    """The lake query: one row per reason, channel, credential, tenant, source and address over `hours`."""
    return (f"SELECT JSONExtractString(raw, {SIG}, 'reason') AS reason, "
            f"JSONExtractString(raw, {SIG}, 'listener') AS listener, "
            f"JSONExtractString(raw, {SIG}, 'transport') AS transport, "
            f"JSONExtractString(raw, {SIG}, 'tenant') AS tenant, JSONExtractString(raw, {SIG}, 'source') AS source, "
            f"JSONExtractString(raw, {SIG}, 'credential_id') AS credential_id, "
            f"if(JSONExtractBool(raw, {SIG}, 'single_peer'), JSONExtractString(raw, {SIG}, 'peer'), "
            f"concat('several, first ', JSONExtractString(raw, {SIG}, 'peer'))) AS peer, "
            f"sum(JSONExtractInt(raw, {SIG}, 'count')) AS events, "
            f"max(JSONExtractInt(raw, {SIG}, 'distinct_keys')) AS max_distinct_keys_at_once, "
            f"min(JSONExtractInt(raw, {SIG}, 'first_at')) AS first_at, "
            f"max(JSONExtractInt(raw, {SIG}, 'last_at')) AS last_at, count() AS lines "
            f"FROM soc.events_all WHERE tenant_id = 'sys' AND rule_id = '{RULE}' "
            f"AND JSONExtractString(raw, {SIG}, 'kind') = '{KIND}' "
            f"AND ingest_ts > now() - INTERVAL {int(hours)} HOUR "
            f"GROUP BY reason, listener, transport, tenant, source, credential_id, peer "
            f"ORDER BY events DESC FORMAT JSONEachRow")


def old_sql(hours: int) -> str:
    """The lake query: one row per tenant, vendor and product of the events that arrived within `hours` dated more
    than OLD_EVENT_AFTER_S before their arrival, in whole seconds as the route counts them."""
    return (f"SELECT tenant_id, device_vendor, device_product, count() AS events, min(time) AS oldest, "
            f"max(time) AS newest FROM soc.events_all WHERE ingest_ts > now() - INTERVAL {int(hours)} HOUR "
            f"AND dateDiff('second', time, ingest_ts) > {OLD_EVENT_AFTER_S} "
            f"GROUP BY tenant_id, device_vendor, device_product ORDER BY events DESC FORMAT JSONEachRow")


def _iso(epoch) -> str:
    import datetime
    try:
        return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return "undated"


def refusals(lines, hours: int) -> list:
    """The report's lines for the lake's answer."""
    rows, odd = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            row = None
        if not isinstance(row, dict):
            odd += 1
            continue
        rows.append(row)
    total = sum(int(r.get("events") or 0) for r in rows)
    out = [f"refused at the intake in the last {hours} h: {total} event(s) in {len(rows)} group(s)"
           + (f", {odd} line(s) that are not a JSON object" if odd else "")]
    for r in rows:
        who = (f"{r.get('tenant')}/{r.get('source')} credential {r.get('credential_id')}"
               if r.get("credential_id") else "no known credential")
        keys = int(r.get("max_distinct_keys_at_once") or 0)
        out.append(f"  {r.get('reason')}: {r.get('events')} event(s) from {r.get('peer')} on {r.get('listener')}/"
                   f"{r.get('transport')} | {who} | since {_iso(r.get('first_at'))}, last {_iso(r.get('last_at'))}"
                   f" | {r.get('lines')} count line(s)" + (f" | up to {keys} unknown key(s) in one count period" if keys else ""))
    return out


def old(lines, hours: int) -> list:
    """The report's lines for the lake's answer to `old_sql`."""
    rows, odd = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            row = None
        if not isinstance(row, dict):
            odd += 1
            continue
        rows.append(row)
    total = sum(int(r.get("events") or 0) for r in rows)
    out = [f"old-dated events, arrived in the last {hours} h dated more than {OLD_EVENT_AFTER_S} s before their "
           f"arrival by the lake's own reading of `time`: {total} event(s) in {len(rows)} group(s)"
           + (f", {odd} line(s) that are not a JSON object" if odd else "")]
    for r in rows:
        out.append(f"  {r.get('tenant_id')} {r.get('device_vendor')}/{r.get('device_product')}: {r.get('events')} "
                   f"event(s), dated {r.get('oldest')} to {r.get('newest')}")
    return out


def failures(lines, topic: str) -> list:
    """The report's lines for one side topic: events the intake accepted, per tenant, source and reason."""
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
        if not isinstance(intake, dict) or intake.get("decision") != "accept":
            continue
        why = str(doc.get("dlq_reason") or doc.get("unparsed_reason") or "unknown")
        key = (str(intake.get("tenant_id")), str(intake.get("source_id")), str(intake.get("listener")), why)
        stamp = next((str(doc[k]) for k in STAMP if doc.get(k)), "")
        row = by.setdefault(key, [0, "", ""])
        row[0] += 1
        row[1] = min(row[1], stamp) if row[1] else stamp
        row[2] = max(row[2], stamp)
    out = [f"{topic}: {read} record(s) read, {sum(v[0] for v in by.values())} of accepted sources"
           + (f", {odd} line(s) that are not a JSON object" if odd else "")]
    for (tenant, source, listener, why), (n, first, last) in sorted(by.items(), key=lambda kv: -kv[1][0]):
        out.append(f"  {tenant}/{source} ({listener}): {n} event(s), {why}, first {first or 'undated'}, "
                   f"last {last or 'undated'}")
    return out


def main(argv: list) -> int:
    if len(argv) != 3 or argv[1] not in ("sql", "refusals", "old-sql", "old", "failures"):
        print(__doc__.strip().splitlines()[2])
        return 2
    if argv[1] in ("sql", "refusals", "old-sql", "old") and not argv[2].isdigit():
        print(f"HOURS must be a whole number; got {argv[2]!r}")
        return 2
    if argv[1] == "sql":
        print(sql(int(argv[2])))
    elif argv[1] == "refusals":
        print("\n".join(refusals(sys.stdin, int(argv[2]))))
    elif argv[1] == "old-sql":
        print(old_sql(int(argv[2])))
    elif argv[1] == "old":
        print("\n".join(old(sys.stdin, int(argv[2]))))
    else:
        print("\n".join(failures(sys.stdin, argv[2])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
