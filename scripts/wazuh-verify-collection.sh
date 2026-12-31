#!/usr/bin/env bash
set -uo pipefail

NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

HOSTQ="${HOST:-*}"
case "$HOSTQ" in *[!A-Za-z0-9._*-]*) echo "  ✗ HOST=$HOSTQ holds a character no hostname has"; exit 2 ;; esac
case "$HOSTQ" in *'*'*) ;; *) HOSTQ="*${HOSTQ}*" ;; esac

SINCE_CLAUSE=""
if [ -n "${SINCE:-}" ]; then
  case "$SINCE" in
    *[0-9]m) SINCE_CLAUSE=" AND ingest_ts >= now() - INTERVAL ${SINCE%m} MINUTE" ;;
    *[0-9]h) SINCE_CLAUSE=" AND ingest_ts >= now() - INTERVAL ${SINCE%h} HOUR" ;;
    *[0-9]d) SINCE_CLAUSE=" AND ingest_ts >= now() - INTERVAL ${SINCE%d} DAY" ;;
    *) echo "  ✗ SINCE=$SINCE is not <n>m, <n>h or <n>d"; exit 2 ;;
  esac
  case "${SINCE%?}" in ''|*[!0-9]*) echo "  ✗ SINCE=$SINCE is not <n>m, <n>h or <n>d"; exit 2 ;; esac
fi

WHERE="hostname ILIKE '${HOSTQ//\*/%}' AND JSONExtractString(raw, 'aletheia', 'vendor') = 'wazuh'${SINCE_CLAUSE}"
if [ -n "${FIXTURE:-}" ]; then
  body=$(cat "$FIXTURE")
else
  body=$($KUBE -n "$NS" exec deploy/clickhouse -- clickhouse-client -q "
    SELECT tenant_id, JSONExtractString(raw, 'data', 'win', 'system', 'channel') AS channel,
           toString(toDate(time)) AS day, count() AS n,
           toString(min(time), 'UTC') AS lo, toString(max(time), 'UTC') AS hi
    FROM soc.events_all WHERE $WHERE GROUP BY tenant_id, channel, day FORMAT JSONEachRow" 2>/dev/null) \
    || { echo "  ✗ the lake read failed — a fault of this check, not a verdict"; exit 2; }
fi

if [ -z "${LAKE:-}" ]; then
  LAKE=$($KUBE -n "$NS" exec deploy/clickhouse -- clickhouse-client -q "
    SELECT count(), min(time), max(time), min(ingest_ts), max(ingest_ts), uniqExact(toDate(time))
    FROM soc.events_all WHERE hostname ILIKE '${HOSTQ//\*/%}'
    FORMAT TSV" 2>/dev/null | head -1)
fi

BODY="$body" HOSTQ="$HOSTQ" LAKE="${LAKE:-}" PYTHONPATH="$REPO/python${PYTHONPATH:+:$PYTHONPATH}" \
  python3 <<'PYEOF'
import os, sys, json
from _common import utc

FRESH  = int(os.getenv("FRESH_MIN", "30"))
# 0 = report holes without failing on them. A hole is not loss on its own: a 4104-only channel is
# legitimately empty for days. The per-channel COUNT against the endpoint is what settles it, so a
# threshold here is opt-in rather than a guess baked into the tool.
MAX_GAP = int(os.getenv("MAX_GAP_DAYS", "0"))
EXP_O  = os.getenv("EXPECT_OLDEST", "").strip()
EXP_N  = os.getenv("EXPECT_COUNT", "").strip()
# `or`, not getenv's default: the Makefile passes CHANNELS= unconditionally, so the variable EXISTS
# and is EMPTY, and getenv returns "" rather than the default. WANT then came out [], every
# per-channel check was skipped, and the run reported a pass while reach was out by ten months —
# with the reason printed as a warning directly above the passing verdict.
WANT   = [c.strip() for c in (os.getenv("CHANNELS") or
          "Microsoft-Windows-Sysmon/Operational,Security,"
          "Microsoft-Windows-PowerShell/Operational").split(",") if c.strip()]

try:
    rows = [json.loads(ln) for ln in os.environ["BODY"].splitlines() if ln.strip()]
except Exception as e:
    print("  ✗ a lake row is not JSON (%s) — a fault of this check, not a verdict" % e); raise SystemExit(2)

def _fold(rows):
    """The rows as one total, per-tenant counts, and per channel its count, span and event days."""
    total, tenants, chans, lo_all, hi_all = 0, {}, {}, None, None
    for r in rows:
        n = int(r.get("n") or 0)
        total += n
        tenants[r.get("tenant_id")] = tenants.get(r.get("tenant_id"), 0) + n
        lo_all = min(x for x in (lo_all, r.get("lo")) if x) if (lo_all or r.get("lo")) else None
        hi_all = max(x for x in (hi_all, r.get("hi")) if x) if (hi_all or r.get("hi")) else None
        if not r.get("channel"):
            continue
        c = chans.setdefault(r["channel"], {"key": r["channel"], "doc_count": 0, "lo": None, "hi": None, "days": []})
        c["doc_count"] += n
        c["lo"] = min(x for x in (c["lo"], r.get("lo")) if x) if (c["lo"] or r.get("lo")) else None
        c["hi"] = max(x for x in (c["hi"], r.get("hi")) if x) if (c["hi"] or r.get("hi")) else None
        c["days"].append(r.get("day"))
    buckets = sorted(chans.values(), key=lambda c: -c["doc_count"])
    return total, tenants, buckets, {"min_as_string": lo_all, "max_as_string": hi_all}

fails, warns = [], []
total, tenants, buckets, overall = _fold(rows)

print("  host filter        : %s" % os.getenv("HOSTQ"))
print("  rows               : %d" % total)
if not total:
    # A zero here is the single most misread result in this platform: it looks like a clean estate
    # and it is almost always a collection that never started. Never a pass.
    print("  ✗ no wazuh documents for this host — UNMEASURABLE, not a pass")
    # A window makes zero ambiguous: nothing ever arrived, or nothing arrived IN THIS WINDOW. The
    # tool cannot tell from inside the window, and the difference is a broken agent versus a healthy
    # one that is simply between scheduled scans — so it says which run answers that.
    _since = os.getenv("SINCE", "").strip()
    if _since:
        print("     SINCE=%s was set, so this cannot separate 'never arrived' from 'not in the last "
              "%s' — re-run with no SINCE to see whether anything has EVER arrived for this host."
              % (_since, _since))
    raise SystemExit(4)

# ONE host belongs to exactly ONE tenant. More than one means rows lost their agent label on the
# way in and fell to `default` — silently, and per-tenant hunts then never see them. Measured live:
# 8071 of 10308 rows for a single host sat in `default`, including the entire replayed history,
# while every pod read healthy and the channel table above looked complete.
WANT_TENANT = os.getenv("EXPECT_TENANT", "").strip()
if len(tenants) > 1:
    fails.append("host is split across %d tenants %r — a host has one tenant, so the others lost "
                 "their agent label; per-tenant hunts see only their own slice"
                 % (len(tenants), tenants))
elif tenants:
    only = list(tenants)[0]
    print("  tenant             : %s (%d)" % (only, tenants[only]))
    # A host sitting ENTIRELY in one tenant passed the split check even when that tenant was
    # `default` — one bucket is one bucket. But `default` is where a Wazuh row lands when its agent
    # label did not resolve, so for this vendor it is the failure state, not a tenant.
    if WANT_TENANT and only != WANT_TENANT:
        fails.append("every row is under tenant %r, expected %r — the agent label is not resolving, "
                     "and per-tenant hunts on %r will never see this host"
                     % (only, WANT_TENANT, WANT_TENANT))
    elif not WANT_TENANT and only == "default":
        warns.append("every row is under `default`, which is where a Wazuh row lands when its agent "
                     "label does not resolve — pass EXPECT_TENANT=<tenant> to make this a failure")

chan_total = sum(b["doc_count"] for b in buckets)
ALL_DEFAULT   = bool(tenants) and len(tenants) == 1 and list(tenants)[0] == "default"
NO_EVENTCHAN  = total > 0 and chan_total == 0
if chan_total < total:
    print("  without a Channel  : %d  (SCA/rootcheck/syscheck and every non-eventchannel row)"
          % (total - chan_total))

now  = utc.now()

def per_channel(raw):
    """Endpoint numbers are PER CHANNEL — Get-WinEvent -ListLog prints one row each, and each channel
    has its own bookmark and its own retention. Checking them against an aggregate is what let a
    shallow read pass: one channel reaching 2025 satisfied an overall min() while the channel that
    mattered had only two days. `chan=value,chan=value`, or a bare value applied to every expected
    channel."""
    raw = (raw or "").strip()
    if not raw:        return {}
    if "=" not in raw: return {c: raw for c in WANT}
    out = {}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out

want_oldest, want_count = per_channel(EXP_O), per_channel(EXP_N)
# A check the operator ASKED FOR that did not run is UNMEASURABLE, never a pass. This was a warning,
# printed one line above a passing verdict, on a run whose reach was wrong by ten months.
unmeasured = sorted({k for k in list(want_oldest) + list(want_count) if k not in WANT})
if not WANT:
    unmeasured.append("CHANNELS resolved to an EMPTY list — nothing was checked at all")

def longest_gap(days):
    """Missing-day COUNT cannot tell a chatty channel's quiet weekends from one hole in the middle."""
    worst = 0
    for a, b in zip(days, days[1:]):
        worst = max(worst, (b - a).days - 1)
    return worst

print()
print("  %-42s %8s  %-10s %-10s %5s %5s" % ("CHANNEL", "DOCS", "OLDEST", "NEWEST", "DAYS", "HOLE"))
seen = {}
for b in buckets:
    name  = b["key"]; seen[name] = b
    lo, hi = utc.parse(b["lo"]), utc.parse(b["hi"])
    days   = sorted(utc.parse(x).date() for x in b["days"] if utc.parse(x))
    total_days = ((hi.date() - lo.date()).days + 1) if (lo and hi) else 0
    hole = longest_gap(days)
    print("  %-42s %8d  %-10s %-10s %5d %5d" % (
        name[:42], b["doc_count"],
        lo.date().isoformat() if lo else "?", hi.date().isoformat() if hi else "?",
        total_days, hole))
    seen[name] = {"b": b, "lo": lo, "hi": hi, "hole": hole}

print()
# ── one cause, not one per channel ───────────────────────────────────────────
# The tenant label and the channel list BOTH come from the group's agent.conf. An agent that is in no
# Aletheia group — enrolled without `-G`, so Wazuh puts it in `default` — runs only its built-in
# modules (SCA, rootcheck, syscheck), which is exactly "every row without a Channel", and carries no
# label, which is exactly "every row under default". Measured live: 773 documents, all `default`, all
# non-eventchannel, and three channels each reporting NOTHING — five lines for one fix, and the reader
# has to correlate them. This script holds all three facts; it should say so itself.
GROUPLESS = ALL_DEFAULT and NO_EVENTCHAN and all(w not in seen for w in WANT) and bool(WANT)
if GROUPLESS:
    fails.append(
        "this host is in no POPULATED group, and that ONE fault explains every line above: all %d rows "
        "under `default` (no `<labels>` reached it) and none from any channel (no `<localfile>` "
        "reached it either) — both come from the group's agent.conf. Two ways in: enrolled with no "
        "`-G`, so Wazuh used its own `default` group; or enrolled into a group that EXISTS but was "
        "never populated, which enrols and syncs perfectly and collects nothing. `agent_groups -S` "
        "reports SYNCHRONIZED either way, because it is — with a config that says nothing. Check "
        "which groups carry `aletheia.tenant_id` in their agent.conf, then: `sudo /var/ossec/bin/"
        "agent_groups -a -i <id> -g <tenant> -q` on the host manager. The `-q` is not optional where there is "
        "no TTY: without it agent_groups prompts and dies `EOF when reading a line`. "
        "No endpoint work and no history lost — nothing was "
        "ever subscribed, so nothing is bookmarked." % total)
for want in WANT:
    # An expected channel that produced nothing is a FAILURE, not an absent row: a channel the agent
    # never subscribed to and a channel with no matching events look identical from here.
    if GROUPLESS:
        break            # already named, once
    if want not in seen:
        fails.append("channel %r produced NOTHING. Two causes this cannot separate, and the "
                     "endpoint settles it: `Get-WinEvent -ListLog '%s' | Select RecordCount` — a "
                     "count of 0 means the channel is EMPTY AT SOURCE and collection is correct "
                     "(for PowerShell that usually means script-block logging is off), while a "
                     "non-zero count means the agent is not shipping it. Scope this run with "
                     "CHANNELS= once you know which." % (want, want))
        continue
    st, short = seen[want], want.replace("Microsoft-Windows-", "")[:26]
    gap_days = 0
    if want in want_oldest:
        w = want_oldest[want]
        want_o = utc.parse(w)
        if not (want_o and st["lo"]):
            unmeasured.append("EXPECT_OLDEST for %r is unparseable (%r) — the check did not run"
                              % (want, w))
        elif st["lo"].date() > want_o.date():
            gap_days = (st["lo"].date() - want_o.date()).days
            fails.append("%s reaches only %s but the endpoint still holds %s — %d day(s) never "
                         "collected. NO agent-side setting closes this: logcollector bookmarks a "
                         "channel the first time it opens it and never reads behind that point "
                         "(`only-future-events` covers a STOPPED agent, not a first subscription). "
                         "Backfill it: scripts/endpoint-history-export.ps1 -Since <day> -Feed on the "
                         "endpoint, which replays the history through the agent it already has"
                         % (short, st["lo"].date(), want_o.date(), gap_days))
        else:
            print("  REACH %-24s %s <= endpoint oldest %s  OK" % (short, st["lo"].date(),
                                                                  want_o.date()))
    if want in want_count:
        try:
            n = int(want_count[want]); got = st["b"]["doc_count"]
            ratio = (got / n * 100) if n else 0.0
            if gap_days:
                # The ratio is not a loss measure once REACH has failed. `n` counts the channel's
                # WHOLE history, and everything before the agent's first subscription was never
                # readable by it — so a low percentage here says the same thing the REACH line
                # already said, in a way that reads as pipeline loss and sends the reader to
                # debug vector, Kafka and the sink. Report it once, at the hop that owns it.
                unmeasured.append("EXPECT_COUNT for %r cannot be read as loss: %d of the "
                                  "endpoint's %d records predate this channel's first collected "
                                  "event by %d day(s), so the denominator counts records no agent "
                                  "run could reach. To measure the PIPELINE instead, set "
                                  "EXPECT_COUNT to the endpoint's count since %s: `Get-WinEvent "
                                  "-FilterHashtable @{LogName='%s';StartTime=[datetime]'%s'} | "
                                  "Measure-Object`"
                                  % (want, n - got, n, gap_days, utc.fmt(st["lo"]), want,
                                     utc.fmt(st["lo"], "%Y-%m-%dT%H:%M:%SZ")))
            elif ratio < 95:
                fails.append("%s has %d of the endpoint's %d records = %.1f%% — events were lost "
                             "between the channel and the lake%s"
                             % (short, got, n, ratio,
                                "" if want in want_oldest else
                                " (or predate the agent — add EXPECT_OLDEST to separate the two)"))
            else:
                print("  COUNT %-24s %d of %d = %.1f%%  OK" % (short, got, n, ratio))
        except ValueError:
            unmeasured.append("EXPECT_COUNT for %r is not a number (%r) — the check did not run"
                              % (want, want_count[want]))
    if MAX_GAP and st["hole"] > MAX_GAP:
        fails.append("%s has a %d-day hole in the middle of its span (MAX_GAP_DAYS=%d)"
                     % (short, st["hole"], MAX_GAP))
    elif st["hole"] > 0:
        warns.append("%s has a %d-day hole — quiet period, or loss; the count check settles it"
                     % (short, st["hole"]))

lo_all = utc.parse((overall or {}).get("min_as_string"))
hi_all = utc.parse((overall or {}).get("max_as_string"))
if lo_all and hi_all:
    print("  overall span       : %s  ->  %s" % (lo_all.isoformat(timespec="seconds"),
                                                 hi_all.isoformat(timespec="seconds")))

# THE LAKE — the store that actually answers "did Wazuh collect it". Printed as two clocks side by
# side because that pair, not a document count, is what distinguishes the three outcomes: a history
# replay (old `time`, fresh `ingest_ts`), a live-only stream (both recent), and nothing at all.
lake_raw = os.getenv("LAKE", "").strip()
if not lake_raw:
    unmeasured.append("the lake's two clocks were not readable from here — the history verdict did not run")
else:
    f = lake_raw.split("\t")
    if len(f) < 6:
        unmeasured.append("lake row was not the 6 columns expected (%r) — the check did not run"
                          % lake_raw[:120])
    else:
        n_l, t_lo, t_hi, i_lo, i_hi, days = f[0], f[1], f[2], f[3], f[4], f[5]
        print()
        print("  LAKE (soc.events_all) — the store history persists in")
        print("    documents        : %s across %s distinct event day(s)" % (n_l, days))
        print("    event time       : %s  ->  %s" % (utc.fmt(t_lo) or t_lo, utc.fmt(t_hi) or t_hi))
        print("    arrival          : %s  ->  %s" % (utc.fmt(i_lo) or i_lo, utc.fmt(i_hi) or i_hi))
        # utc.parse: None instead of raising, and the lake's zone-less values read as the UTC the
        # platform stores.
        ev_lo, arr_lo = utc.parse(t_lo), utc.parse(i_lo)
        if n_l.isdigit() and int(n_l) == 0:
            fails.append("the lake holds NOTHING for this host — the rows above did not persist, "
                         "and history cannot be hunted")
        elif not (ev_lo and arr_lo):
            unmeasured.append("lake timestamps did not parse (%r / %r) — the two-clock verdict "
                              "did not run" % (t_lo, i_lo))
        else:
            back_d = (arr_lo - ev_lo).days
            if back_d >= 2:
                print("    VERDICT          : history collected — the oldest event predates its own "
                      "arrival by %d day(s), which only a replay produces" % back_d)
            else:
                print("    VERDICT          : live stream only — every event arrived within a day "
                      "of happening, so no pre-agent history is in the lake yet")

# LIVE — a finished catch-up that then stopped looks identical to a healthy one on count and span.
# The verdict is on the newest event from ANY channel, because that is what proves the agent is
# still talking; a single channel going quiet is a warning, since 4104 can be idle for hours while
# Sysmon is fine.
if hi_all:
    age_min = (now - hi_all).total_seconds() / 60.0
    if age_min > FRESH and GROUPLESS:
        # Not an independent fault. With no <localfile> the agent's ONLY output is SCA, rootcheck and
        # syscheck, which run once at startup and then roughly every 12h — so a burst at enrolment
        # followed by silence is what an unpopulated group looks like, not a broken link. Measured:
        # 773 rows spanning 09:35-09:43, then nothing for 52 min. Reporting it as a second FAIL sends
        # the reader looking for a network problem that is not there.
        print("  LIVE               : newest event %.0f min old — EXPECTED while the group is empty "
              "(startup scans only, next in ~12h). Not counted." % age_min)
    elif age_min > FRESH:
        fails.append("newest event is %.0f min old (> %d) — history may have landed but the live "
                     "stream is not arriving" % (age_min, FRESH))
    else:
        print("  LIVE               : newest event %.1f min old  OK" % age_min)
        for want in WANT:
            st = seen.get(want)
            if st and st["hi"] and (now - st["hi"]).total_seconds() > 86400:
                warns.append("%s has sent nothing for %.1f days while other channels are live"
                             % (want.replace("Microsoft-Windows-", "")[:26],
                                (now - st["hi"]).total_seconds() / 86400))

print()
for w in warns: print("  ! %s" % w)
for f in fails: print("  FAIL %s" % f)
for u in unmeasured:
    print("  UNMEASURED %s" % u)
if fails:
    raise SystemExit(3)
if unmeasured:
    # Ordered after FAIL on purpose: a real failure is more actionable than a skipped check, but a
    # skipped check must still never leave here as exit 0.
    print("  verdict            : a requested check did not run — UNMEASURABLE, not a pass")
    raise SystemExit(4)
print("  verdict            : history and live stream both present for this host")
PYEOF
rc=$?
case $rc in
  0) ;;
  3) echo "  ✗ collection is INCOMPLETE — see FAIL lines above" ;;
  4) echo "  ⚠ unmeasurable — this is not a pass" ;;
  2) ;;
  *) echo "  ✗ the checker itself failed (exit $rc)"; rc=2 ;;
esac
exit $rc
