"""entity-graph-refresh — re-derive the augmentation tables and the threat-hunting store.

Run by the entity-graph-refresh CronJob (*/30 min), in three passes:
  1. the entity graph and process rollups: one INSERT..SELECT each over the last 14 days of
     soc.events_all, across ALL tenants (tables are tenant-keyed); ReplacingMergeTree + updated_at
     DEFAULT now() means each run supersedes the prior snapshot, aged-out entities drop at TTL;
  2. the store's daily rollups: every tenant-day that took rows since the last run,
     recomputed whole;
  3. network_flows and entity_risk, from the store alone.
"""
from __future__ import annotations

import logging
import os
import sys
import time

from agents import source_systems
from hunt_engine import ch

log = logging.getLogger("aletheia.hunt.refresh")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")

WINDOW  = int(os.getenv("REFRESH_WINDOW_DAYS", "14"))
CH_CONNECT_RETRIES = int(os.getenv("CH_CONNECT_RETRIES", "6"))
CH_CONNECT_DELAY_S = int(os.getenv("CH_CONNECT_DELAY_S", "10"))

_RFC1918 = ("isIPAddressInRange(src_ip,'10.0.0.0/8') OR isIPAddressInRange(src_ip,'172.16.0.0/12') "
            "OR isIPAddressInRange(src_ip,'192.168.0.0/16')")
_RFC1918_DST = _RFC1918.replace("src_ip", "dst_ip")


def _seen_by_a_sensor() -> str:
    """SQL over `v`/`p` (the row's stored vendor/product): true when its `hostname` names the appliance
    that watched the traffic rather than a host at either end of it.

    `source_systems` owns that decision, keyed by the gateway's routing name; a lake row carries the
    name the mapper STORED (Suricata as oisf/suricata), which `_STORED_AS` maps back the way
    `_own_vendor` does. Built from both, so a control reclassified there is reclassified here."""
    sensors, stored = source_systems._SENSOR_VENDORS, source_systems._STORED_AS
    terms = ["v IN (" + ", ".join(f"'{s}'" for s in sorted(sensors - set(stored))) + ")"]
    for maker, products in sorted(stored.items()):
        named = sorted(k for k in products if k != "*")
        terms += [f"(v = '{maker}' AND p = '{k}')" for k in named if products[k] in sensors]
        if products.get("*") in sensors:
            other = (" AND p NOT IN (" + ", ".join(f"'{k}'" for k in named) + ")") if named else ""
            terms.append(f"(v = '{maker}'{other})")
    return " OR ".join(terms)



STATEMENTS = [
    ("entity_nodes", f"""
        INSERT INTO soc.entity_nodes (tenant_id, entity_type, entity_id, first_seen, last_seen, event_count)
        -- first_seen is the EARLIEST ever stored, not the earliest in this window: the table keeps the
        -- newest version of a row, so writing the window's min made a monthly binary new every month.
        -- A row with no stored version joins as the epoch default, which is never the earlier one.
        SELECT n.tenant_id, n.entity_type, n.entity_id,
               if(e.first_seen = toDateTime(0), n.first_seen, least(n.first_seen, e.first_seen)),
               n.last_seen, n.event_count
        FROM (
        SELECT tenant_id, entity_type, entity_id, toDateTime(min(time)) AS first_seen,
               toDateTime(max(time)) AS last_seen, count() AS event_count
        FROM (
          SELECT tenant_id, 'user' AS entity_type, ifNull(user_key, user_name) AS entity_id, time FROM soc.events_all
            WHERE time > now() - INTERVAL {WINDOW} DAY AND entity_id != ''
          UNION ALL
          SELECT tenant_id, 'host', hostname, time FROM soc.events_all
            WHERE time > now() - INTERVAL {WINDOW} DAY AND hostname != ''
          UNION ALL
          SELECT tenant_id, 'ip', src_ip, time FROM soc.events_all
            WHERE time > now() - INTERVAL {WINDOW} DAY AND src_ip != ''
          UNION ALL
          -- The "have I ever seen this before" entities. entity_nodes already carried first_seen
          -- per entity; it simply had no rows for the things an anomaly question asks about, so
          -- every never-seen-before hunt had to build its own anti-join over the raw events.
          -- Scoped per HOST for process/parent-child: a binary that is ordinary on a build server
          -- is not ordinary on a domain controller, and a fleet-wide baseline hides exactly that.
          -- Launches only: on a file write, DLL load or connection process_name is the ACTOR, and
          -- counting those turned a dropper's one launch plus ten writes into a familiar binary.
          SELECT tenant_id, 'process', concat(hostname, '|', process_name), time FROM soc.events_all
            WHERE time > now() - INTERVAL {WINDOW} DAY AND class_uid = 1007
              AND process_name != '' AND hostname != ''
          UNION ALL
          SELECT tenant_id, 'parent_child',
                 concat(hostname, '|', parent_process_name, '>', process_name), time
            FROM soc.events_all
            WHERE time > now() - INTERVAL {WINDOW} DAY
              AND process_name != '' AND parent_process_name != '' AND hostname != ''
          UNION ALL
          SELECT tenant_id, 'module', concat(hostname, '|', image_loaded), time FROM soc.events_all
            WHERE time > now() - INTERVAL {WINDOW} DAY AND image_loaded != '' AND hostname != ''
        ) GROUP BY tenant_id, entity_type, entity_id
        ) AS n
        LEFT JOIN (
          SELECT tenant_id, entity_type, entity_id, min(first_seen) AS first_seen
          FROM soc.entity_nodes GROUP BY tenant_id, entity_type, entity_id
        ) AS e USING (tenant_id, entity_type, entity_id)
    """),
    ("entity_edges/login", f"""
        INSERT INTO soc.entity_edges
          (tenant_id, edge_type, src_type, src_id, dst_type, dst_id, first_seen, last_seen, event_count)
        SELECT tenant_id, 'login', 'user', ifNull(user_key, user_name) AS person, 'host', hostname, min(time), max(time), count()
        FROM soc.events_all
        -- A login edge is a SUCCESSFUL logon, named one way by every source at the gateway. Class 3002
        -- missed Windows and Wazuh (2004) entirely and counted failed attempts as reaching a host.
        WHERE time > now() - INTERVAL {WINDOW} DAY AND rule_id LIKE 'auth-success%'
          AND person != '' AND hostname != ''
        GROUP BY tenant_id, person, hostname
    """),
    ("entity_edges/network", f"""
        INSERT INTO soc.entity_edges
          (tenant_id, edge_type, src_type, src_id, dst_type, dst_id, first_seen, last_seen, event_count)
        SELECT tenant_id, 'network', src_type, src_id, 'ip', dst_ip, min(time), max(time), count()
        FROM (
          SELECT tenant_id, dst_ip, time,
                 JSONExtractString(raw, 'aletheia', 'vendor') AS v,
                 JSONExtractString(raw, 'aletheia', 'product') AS p,
                 ({_seen_by_a_sensor()}) AS by_sensor,
                 if(by_sensor, 'ip', 'host') AS src_type,
                 if(by_sensor, src_ip, hostname) AS src_id
          FROM soc.events_all
          WHERE time > now() - INTERVAL {WINDOW} DAY AND class_uid = 4001 AND dst_ip != ''
        )
        WHERE src_id != ''
        GROUP BY tenant_id, src_type, src_id, dst_ip
    """),
    ("process_events", f"""
        INSERT INTO soc.process_events
          (tenant_id, hostname, session_id, pid, ppid, process_name, cmd_line, user_name,
           max_severity, rule_id, first_seen, last_seen, event_count)
        SELECT tenant_id, hostname,
               JSONExtractString(raw,'session_id')   AS session_id,
               JSONExtractString(raw,'process_pid')  AS pid,
               JSONExtractString(raw,'parent_pid')   AS ppid,
               JSONExtractString(raw,'process_name') AS process_name,
               any(JSONExtractString(raw,'cmd_line')) AS cmd_line,
               any(user_name) AS user_name,
               toUInt8(max(severity_id)) AS max_severity,
               any(rule_id) AS rule_id,
               min(time) AS first_seen, max(time) AS last_seen, count() AS event_count
        FROM soc.events_all
        WHERE time > now() - INTERVAL {WINDOW} DAY
          AND class_uid = 1007
          AND JSONExtractString(raw,'process_pid') != ''
        GROUP BY tenant_id, hostname, session_id, pid, ppid, process_name
    """),
]

ROLLUP_MARGIN_HOURS = int(os.getenv("ROLLUP_MARGIN_HOURS", "6"))
ROLLUP_STATEMENT_SECONDS = int(os.getenv("ROLLUP_STATEMENT_SECONDS", "900"))
STORE_DAYS = 365
PAIRS_DAYS = 90
_DAY = "tenant_id = {t:String} AND time >= {d:Date} AND time < {d:Date} + 1"
_ADDR = "if(isIPv4String({x}), {x}, '0.0.0.0')"
_IN = "isIPAddressInRange(" + _ADDR + ", '{net}')"


def _in_any(*nets: str) -> str:
    return "(" + " OR ".join(_IN.replace("{net}", n) for n in nets) + ")"


_PRIVATE = "(isIPv4String({x}) AND " + _in_any("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") + ")"
_NOT_EXTERNAL = ("(NOT isIPv4String({x}) OR {x} = '0.0.0.0' OR " +
                 _in_any("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                         "100.64.0.0/10", "224.0.0.0/3") + ")")
_ENTITIES = f"""
  SELECT tenant_id, 'user' AS entity_type, ifNull(user_key, user_name) AS entity_id, rule_id, severity_id, time, event_id
    FROM soc.events_all WHERE {_DAY} AND entity_id != '' AND severity_id >= 3
  UNION ALL
  SELECT tenant_id, 'host', hostname, rule_id, severity_id, time, event_id
    FROM soc.events_all WHERE {_DAY} AND hostname != '' AND severity_id >= 3
  UNION ALL
  SELECT tenant_id, 'ip', src_ip, rule_id, severity_id, time, event_id
    FROM soc.events_all WHERE {_DAY} AND src_ip != '' AND severity_id >= 3"""
_CMD_FP = (r"replaceRegexpAll(replaceRegexpAll(replaceRegexpAll(replaceRegexpAll(lower(ifNull(cmd_line, '')), "
           r"'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '<guid>'), "
           r"'\\b(?:0x)?[0-9a-f]*[0-9][0-9a-f]*\\b', '<n>'), "
           r"'\\\\users\\\\[^\\\\]+', '\\\\users\\\\<u>'), '/home/[^/]+', '/home/<u>')")


def _split(col: str, kind: str, fold: bool = True) -> str:
    """The space-separated typed observables of `col` as (kind, value) pairs."""
    v = "lower(x)" if fold else "x"
    return f"arrayMap(x -> ('{kind}', {v}), splitByChar(' ', ifNull({col}, '')))"


def _daily_statements() -> list:
    """(name, SQL, keep_days) for one tenant-day, parameters `t` and `d`."""
    ext = lambda x: "NOT " + _NOT_EXTERNAL.format(x=x)                                   # noqa: E731
    private = lambda x: _PRIVATE.format(x=x)                                              # noqa: E731
    return [
        ("hunt_leads/event", f"""
            INSERT INTO soc.hunt_leads (tenant_id, source, detector, entity_type, entity_id, lead_key,
              first_seen, last_seen, severity_id, hits, tactics, techniques, event_ids, detail, mode)
            SELECT tenant_id, 'event', ifNull(rule_id, '') AS detector, entity_type, entity_id,
                   concat(toString({{d:Date}}), '|', toString(sev)), toDateTime(min(time)), toDateTime(max(time)),
                   toUInt8(severity_id) AS sev, count(), [], [], groupArray(5)(event_id), '', ''
            FROM ({_ENTITIES})
            GROUP BY tenant_id, detector, entity_type, entity_id, sev
        """, STORE_DAYS),
        ("value_sightings", f"""
            INSERT INTO soc.value_sightings (tenant_id, value_type, value, entity_type, entity_id, day,
              first_seen, last_seen, hits, event_ids)
            SELECT tenant_id, tupleElement(obs, 1) AS value_type, tupleElement(obs, 2) AS value, entity_type,
                   entity_id, {{d:Date}}, toDateTime(min(time)), toDateTime(max(time)), count(),
                   groupArray(3)(event_id)
            FROM (
              SELECT tenant_id, time, event_id,
                     JSONExtractString(raw, 'aletheia', 'vendor') AS v,
                     JSONExtractString(raw, 'aletheia', 'product') AS p,
                     ({_seen_by_a_sensor()}) AS by_sensor,
                     ifNull(src_ip, '') AS s, ifNull(dst_ip, '') AS dd,
                     if(by_sensor, 'ip', 'host') AS entity_type,
                     if(by_sensor, if({private('s')} OR NOT {private('dd')}, s, dd), ifNull(hostname, '')) AS entity_id,
                     arrayJoin(arrayFilter(x -> tupleElement(x, 2) != '' AND tupleElement(x, 2) != entity_id,
                       arrayConcat(
                         [('hash', lower(ifNull(file_hash, ''))), ('hash', lower(ifNull(process_hash, ''))),
                          ('domain', lower(ifNull(dns_query, ''))),
                          ('original_file_name', lower(ifNull(original_file_name, ''))),
                          ('user_agent', ifNull(http_user_agent, '')),
                          ('cmd_fp', {_CMD_FP}),
                          ('ip_external', if({ext('s')}, s, '')), ('ip_external', if({ext('dd')}, dd, ''))],
                         {_split('obs_hash', 'hash')}, {_split('obs_hostname', 'domain')},
                         {_split('obs_url', 'url', fold=False)}, {_split('obs_email', 'email')},
                         arrayMap(x -> ('ip_external', if({ext('x')}, x, '')), splitByChar(' ', ifNull(obs_ip, '')))
                       ))) AS obs
              FROM soc.events_all WHERE {_DAY}
            )
            WHERE entity_id != ''
            GROUP BY tenant_id, value_type, value, entity_type, entity_id
        """, STORE_DAYS),
        ("ip_bindings", f"""
            INSERT INTO soc.ip_bindings (tenant_id, ip, device_key, day, first_seen, last_seen, hits)
            SELECT tenant_id, ifNull(device_ip, '') AS ip, ifNull(hostname, '') AS device_key, {{d:Date}},
                   toDateTime(min(time)), toDateTime(max(time)), count()
            FROM soc.events_all WHERE {_DAY} AND ip != '' AND device_key != ''
            GROUP BY tenant_id, ip, device_key
        """, STORE_DAYS),
        ("source_coverage", f"""
            INSERT INTO soc.source_coverage (tenant_id, entity_type, entity_id, day, kind, vendor, events)
            SELECT tenant_id, tupleElement(e, 1) AS entity_type, tupleElement(e, 2) AS entity_id, {{d:Date}},
                   ifNull(toString(class_uid), '') AS kind,
                   concat(ifNull(device_vendor, ''), '/', ifNull(device_product, '')) AS vendor, count()
            FROM soc.events_all
            ARRAY JOIN arrayFilter(x -> tupleElement(x, 2) != '',
                                   [('host', ifNull(hostname, '')), ('ip', ifNull(src_ip, ''))]) AS e
            WHERE {_DAY}
            GROUP BY tenant_id, entity_type, entity_id, kind, vendor
        """, STORE_DAYS),
        ("network_pairs_daily", f"""
            INSERT INTO soc.network_pairs_daily (tenant_id, src_ip, dst_ip, dst_port, day, connections,
              bytes_out, bytes_in, first_seen, last_seen, seconds, iv_median, iv_mad, bo_cv)
            SELECT tenant_id, src_ip, dst_ip, port, {{d:Date}}, n, bo, bi, fs, ls, length(ts),
                   if(empty(gaps), 0, arrayReduce('median', gaps)) AS med,
                   if(empty(gaps), 0, arrayReduce('median', arrayMap(g -> abs(g - med), gaps))), cv
            FROM (
              -- The distinct seconds it connected, in order, and the gaps between them; how evenly sized
              -- what it sent was, over the records that carry a byte count.
              SELECT tenant_id, src_ip, dst_ip, toUInt32(greatest(ifNull(dst_port, 0), 0)) AS port, count() AS n,
                     sum(toUInt64(greatest(ifNull(bytes_out, 0), 0))) AS bo,
                     sum(toUInt64(greatest(ifNull(bytes_in, 0), 0))) AS bi,
                     if(countIf(ifNull(bytes_out, 0) > 0) >= 2,
                        stddevPopIf(toFloat64(bytes_out), ifNull(bytes_out, 0) > 0)
                          / avgIf(toFloat64(bytes_out), ifNull(bytes_out, 0) > 0), -1) AS cv,
                     toDateTime(min(time)) AS fs, toDateTime(max(time)) AS ls,
                     arraySort(groupUniqArray(toUInt32(toUnixTimestamp(time)))) AS ts,
                     arrayPopFront(arrayDifference(ts)) AS gaps
              FROM soc.events_all
              WHERE {_DAY} AND isIPv4String(src_ip) AND isIPv4String(dst_ip)
              GROUP BY tenant_id, src_ip, dst_ip, port
            )
        """, PAIRS_DAYS),
    ]


LOCAL_STATEMENTS = [
    ("network_flows", f"""
        INSERT INTO soc.network_flows
          (tenant_id, src_ip, dst_ip, direction, event_count, first_seen, last_seen)
        SELECT n.tenant_id, n.src_ip, n.dst_ip, n.direction, n.event_count,
               if(e.first_seen = toDateTime(0), n.first_seen, least(n.first_seen, e.first_seen)), n.last_seen
        FROM (
          SELECT tenant_id, src_ip, dst_ip,
            multiIf({_PRIVATE.format(x='src_ip')} AND {_PRIVATE.format(x='dst_ip')}, 'internal',
                    {_PRIVATE.format(x='src_ip')}, 'outbound',
                    {_PRIVATE.format(x='dst_ip')}, 'inbound',
                    'external') AS direction,
            sum(connections) AS event_count, min(first_seen) AS first_seen, max(last_seen) AS last_seen
          FROM soc.network_pairs_daily FINAL
          WHERE day > today() - {WINDOW}
          GROUP BY tenant_id, src_ip, dst_ip
        ) AS n
        LEFT JOIN (
          SELECT tenant_id, src_ip, dst_ip, min(first_seen) AS first_seen
          FROM soc.network_flows GROUP BY tenant_id, src_ip, dst_ip
        ) AS e USING (tenant_id, src_ip, dst_ip)
    """),
    ("entity_risk", f"""
        INSERT INTO soc.entity_risk (tenant_id, entity_type, entity_id, risk_score, distinct_rules, event_count)
        SELECT tenant_id, entity_type, entity_id,
               toUInt8(least(100, round(sum(toFloat64(hits) * (toFloat64(severity_id) - 2) * exp(-dateDiff('day', last_seen, now()) / 7.0)))))
                 AS risk_score,
               uniqExact(detector) AS distinct_rules, sum(hits) AS event_count
        FROM soc.hunt_leads FINAL
        WHERE entity_type IN ('user', 'host', 'ip') AND entity_id != '' AND severity_id >= 3
          AND last_seen > now() - INTERVAL {WINDOW} DAY
        GROUP BY tenant_id, entity_type, entity_id
    """),
]


def _connect():
    """Connect to ClickHouse, retrying a bounded number of times so a scheduled run that
    fires during a CH rollout rides out the restart instead of failing the Job. Returns the
    client, or None if CH is still unreachable after all attempts (a genuine outage)."""
    last = None
    for attempt in range(1, CH_CONNECT_RETRIES + 1):
        try:
            return ch.client(connect_timeout=10, send_receive_timeout=300)
        except Exception as e:
            last = e
            if attempt < CH_CONNECT_RETRIES:
                log.warning("[refresh] ClickHouse %s:%s not ready (%d/%d) — %r; retry in %ds",
                            ch.CH_HOST, ch.CH_PORT, attempt, CH_CONNECT_RETRIES, e, CH_CONNECT_DELAY_S)
                time.sleep(CH_CONNECT_DELAY_S)
    log.error("[refresh] cannot reach ClickHouse %s:%s after %d attempts — %r",
              ch.CH_HOST, ch.CH_PORT, CH_CONNECT_RETRIES, last)
    return None


def _touched_days(client) -> tuple:
    """(the ingest time this run reads up to, {tenant: [day, …]}) for the days that took rows since the
    watermark less ROLLUP_MARGIN_HOURS, or every day of the store's year when there is no watermark yet."""
    upto = client.query("SELECT now()").result_rows[0][0]
    hwm = client.query("SELECT argMax(ingest_hwm, updated_at) FROM soc.rollup_watermark "
                       "WHERE name = 'daily'").result_rows
    since = hwm[0][0] if hwm and hwm[0][0] and hwm[0][0].year > 1970 else None
    where, params = ("1", {}) if since is None else (
        f"ingest_ts > {{since:DateTime}} - INTERVAL {ROLLUP_MARGIN_HOURS} HOUR AND ingest_ts <= {{upto:DateTime}}",
        {"since": since, "upto": upto})
    rows = client.query(f"SELECT tenant_id, toDate(time) AS d FROM soc.events_all WHERE {where} "
                        f"AND time > now() - INTERVAL {STORE_DAYS} DAY GROUP BY tenant_id, d ORDER BY tenant_id, d",
                        parameters=params).result_rows
    days: dict = {}
    for tenant, day in rows:
        if tenant:
            days.setdefault(tenant, []).append(day)
    log.info("[refresh] day pass: %s → %d tenant-day(s) %s", f"rows ingested since {since} less "
             f"{ROLLUP_MARGIN_HOURS}h" if since else "no watermark, the store's whole year",
             sum(map(len, days.values())), {t: f"{d[0]}…{d[-1]}" for t, d in days.items()})
    return upto, days


def _day_pass(client) -> tuple:
    """Recompute each touched tenant-day of every store rollup; (statements run, failed). The watermark
    moves on even when a day failed: the same day fails the same way on the next run, and a repeat of
    every day since would grow each run. A failed day is named here, and is recomputed when it next
    takes a row."""
    try:
        upto, days = _touched_days(client)
    except Exception as e:                                               # noqa: BLE001
        log.error("[refresh] day pass NOT run — the touched days could not be read: %r", e)
        return 1, 1
    today = upto.date()
    ran = failed = 0
    lost: list = []
    for tenant, tdays in days.items():
        for day in tdays:
            for name, sql, keep in _daily_statements():
                if (today - day).days >= keep:
                    continue
                ran += 1
                try:
                    client.command(sql, parameters={"t": tenant, "d": day},
                                   settings={"max_execution_time": ROLLUP_STATEMENT_SECONDS})
                except Exception as e:                                   # noqa: BLE001
                    failed += 1
                    lost.append(f"{name} {tenant} {day}")
                    log.error("[refresh] %s %s %s FAILED: %r", name, tenant, day, e)
    try:
        client.command("INSERT INTO soc.rollup_watermark (name, ingest_hwm) VALUES ('daily', {u:DateTime})",
                       parameters={"u": upto})
    except Exception as e:                                               # noqa: BLE001
        failed += 1
        log.error("[refresh] watermark NOT moved to %s — the next run recomputes these days again: %r", upto, e)
    log.info("[refresh] day pass done — %d/%d statements ok, watermark %s%s", ran - failed, ran, upto,
             f"; NOT recomputed: {lost}" if lost else "")
    return max(ran, 1), failed


def main() -> int:
    client = _connect()
    if client is None:
        return 1

    failed = 0
    for name, sql in STATEMENTS:
        try:
            client.command(sql)
            log.info("[refresh] %s OK", name)
        except Exception as e:
            failed += 1
            log.error("[refresh] %s FAILED: %r", name, e)
    day_ran, day_failed = _day_pass(client)
    for name, sql in LOCAL_STATEMENTS:
        try:
            client.command(sql)
            log.info("[refresh] %s OK", name)
        except Exception as e:
            failed += 1
            log.error("[refresh] %s FAILED: %r", name, e)
    total = len(STATEMENTS) + len(LOCAL_STATEMENTS) + day_ran
    failed += day_failed
    log.info("[refresh] done — %d/%d statements ok", total - failed, total)
    if failed and failed == total:
        log.error("[refresh] EVERY statement failed — reporting failure so the CronJob does not "
                  "read as Completed. First cause is in the FAILED lines above (a missing grant on "
                  "soc_lake behind soc.events_all looks exactly like this).")
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
