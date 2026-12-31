#!/usr/bin/env sh
# Replay a Linux or macOS endpoint's EXISTING log history through the wazuh-agent it already has.
#
# A text <localfile> is opened at END-OF-FILE, so every line already on disk when the agent started
# is invisible to it. A file the agent has NEVER seen is opened at end-of-file too — logcollector.c
# w_set_to_last_line_read() has no status entry for it and calls w_set_to_pos(lf, 0, SEEK_END). What
# makes the replay work is the ORDER: the sink is created EMPTY (end-of-file == offset 0), declared
# as a <localfile>, and fed only after logcollector has logged that it took it. Write the history
# first and declare it afterwards and the whole replay is skipped in silence. It then ships:
#
#   endpoint -> wazuh-manager -> archives.json -> archive-shipper -> gateway /historical
#
# Nothing on the endpoint talks to the gateway. Every sink line BEGINS with an ISO-8601 timestamp,
# because that is the only thing the gateway's ocsf_wazuh mapper can read a non-Windows event's own
# clock from — without it the record lands on the manager's clock, dated today.
#
# NEWEST WINDOW FIRST for journald: the range is walked in chunks from the most recent backwards,
# so the history most likely to be needed lands first and an interrupted run keeps the useful part.
# Inside a window journalctl is already ascending, which is what the watermark requires — see the
# comment in the feed section.
#
#   ./endpoint-history-export.sh --since 2025-10-01                     # plan only
#   ./endpoint-history-export.sh --since 2025-10-01 --feed
#   ./endpoint-history-export.sh --since 2024-01-01 --chunk-days 3 --feed
#   ./endpoint-history-export.sh --path /var/log/nginx --feed
#   ./endpoint-history-export.sh --cleanup
set -eu

SINCE=$(date -u -d '1 year ago' '+%Y-%m-%d' 2>/dev/null || date -u -v-1y '+%Y-%m-%d')
UNTIL=$(date -u '+%Y-%m-%d')
CHUNK_DAYS=7
SCAN_PATH=""
SINK_DIR=/var/ossec/aletheia-replay
EPS=400
FEED=0
CLEANUP=0

case "$(uname -s)" in
  Darwin) CONF=/Library/Ossec/etc/ossec.conf; CTL=/Library/Ossec/bin/wazuh-control
          ALOG=/Library/Ossec/logs/ossec.log; SINK_DIR=/Library/Ossec/aletheia-replay ;;
  Linux)  CONF=/var/ossec/etc/ossec.conf;     CTL=/var/ossec/bin/wazuh-control
          ALOG=/var/ossec/logs/ossec.log ;;
  *) echo "unsupported OS: $(uname -s)" >&2; exit 2 ;;
esac

while [ $# -gt 0 ]; do
  case "$1" in
    --since) SINCE=$2; shift 2 ;;
    --until) UNTIL=$2; shift 2 ;;
    --chunk-days)   CHUNK_DAYS=$2; shift 2 ;;
    --path)  SCAN_PATH=$2; shift 2 ;;
    --eps)   EPS=$2; shift 2 ;;
    --feed)    FEED=1; shift ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

to_epoch() { date -u -d "$1 00:00:00" '+%s' 2>/dev/null || date -u -j -f '%Y-%m-%d %H:%M:%S' "$1 00:00:00" '+%s'; }
fmt_day()  { date -u -d "@$1" '+%Y-%m-%d' 2>/dev/null || date -u -r "$1" '+%Y-%m-%d'; }
SINCE_E=$(to_epoch "$SINCE"); UNTIL_E=$(to_epoch "$UNTIL")
[ "$UNTIL_E" -gt "$SINCE_E" ] || { echo "--until ($UNTIL) must be after --since ($SINCE)" >&2; exit 2; }

if [ "$CLEANUP" = 1 ]; then
  if grep -q aletheia-replay "$CONF" 2>/dev/null; then
    awk '/<localfile>/ { blk = $0; inb = 1; next }
         inb { blk = blk "\n" $0; if (/<\/localfile>/) { inb = 0
                 if (blk !~ /aletheia-replay/) print blk } ; next }
         { print }' "$CONF" > "$CONF.new" && mv "$CONF.new" "$CONF"
    echo "  removed replay <localfile> block(s)"
  fi
  rm -rf "$SINK_DIR"
  "$CTL" restart >/dev/null
  echo "  sink directory removed, agent restarted"
  exit 0
fi

PLAN=$(mktemp)
trap 'rm -f "$PLAN" "$PLAN.tmp"' EXIT
if [ -n "$SCAN_PATH" ]; then
  [ -d "$SCAN_PATH" ] || { echo "no such directory: $SCAN_PATH" >&2; exit 2; }
  printf '\n  %-56s %10s\n' "FILE" "LINES"
  find "$SCAN_PATH" -type f | sort > "$PLAN.tmp"
  while IFS= read -r f; do
    case "$f" in *.gz) n=$(gzip -dc "$f" | wc -l) ;; *) n=$(wc -l < "$f") ;; esac
    n=$(printf '%s' "$n" | tr -d ' ')
    printf '  %-56s %10s\n' "$(printf '%s' "$f" | tail -c 56)" "$n"
    printf 'file\t%s\t%s\n' "$(basename "$f" | tr -c 'A-Za-z0-9._-' '_')" "$f" >> "$PLAN"
  done < "$PLAN.tmp"
elif command -v journalctl >/dev/null 2>&1 && journalctl -n1 >/dev/null 2>&1; then
  test -d /var/log/journal || echo "  ! journal is VOLATILE — history did not survive the last reboot"
  n=$(journalctl --since "@$SINCE_E" --until "@$UNTIL_E" -o cat --no-pager 2>/dev/null | wc -l | tr -d ' ')
  printf '\n  %-56s %10s\n' "SOURCE" "LINES"
  printf '  %-56s %10s\n' "journald $SINCE -> $UNTIL" "$n"
  printf 'journald\tjournald\t%s\n' "$SINCE" >> "$PLAN"
else
  echo "  no journald and no --path: nothing to replay." >&2
  echo "  A yearless syslog line cannot be dated safely — pass --path and let the mapper see the" >&2
  echo "  file's own timestamps, or use the journal." >&2
  exit 2
fi
[ -s "$PLAN" ] || { echo; echo "  nothing to replay"; exit 0; }
if [ "$FEED" != 1 ]; then
  echo
  echo "  plan only. Re-run with --feed to create the sinks and replay."
  exit 0
fi

mkdir -p "$SINK_DIR"
blocks=""
while IFS="$(printf '\t')" read -r kind name src; do
  : > "$SINK_DIR/$name.log"
  blocks="$blocks  <localfile>
    <location>$SINK_DIR/$name.log</location>
    <log_format>syslog</log_format>
  </localfile>
"
done < "$PLAN"
if ! grep -q aletheia-replay "$CONF"; then
  printf '%s' "$blocks" > "$SINK_DIR/.blocks"
  awk -v f="$SINK_DIR/.blocks" '
    /<\/ossec_config>/ && !done { while ((getline l < f) > 0) print l; done = 1 }
    { print }' "$CONF" > "$CONF.new" && mv "$CONF.new" "$CONF"
  rm -f "$SINK_DIR/.blocks"
  echo
  echo "  added replay <localfile> block(s)"
fi
"$CTL" restart >/dev/null
sleep 8

took=$(grep aletheia-replay "$ALOG" 2>/dev/null | tail -3 || true)
[ -n "$took" ] || { echo "logcollector logged no aletheia-replay sink — inspect $ALOG" >&2; exit 1; }
printf '  %s\n' "$took"

grand=0
while IFS="$(printf '\t')" read -r kind name src; do
  sink="$SINK_DIR/$name.log"
  n=0
  if [ "$kind" = journald ]; then
    wend=$UNTIL_E
    while [ "$wend" -gt "$SINCE_E" ]; do
      wstart=$(( wend - CHUNK_DAYS * 86400 ))
      [ "$wstart" -lt "$SINCE_E" ] && wstart=$SINCE_E
      journalctl --utc --since "@$wstart" --until "@$wend" -o short-iso-precise --no-pager 2>/dev/null \
        | sed 's/^\([0-9-]*\)T\([0-9:.]*\)+0000 /\1T\2Z /' \
        | awk -v eps="$EPS" -v sink="$sink" '
            NF { print >> sink; c++; if (c % eps == 0) { close(sink); system("sleep 1") } }
            END { print c + 0 }' > "$SINK_DIR/.n"
      c=$(cat "$SINK_DIR/.n"); rm -f "$SINK_DIR/.n"
      if [ "$c" -gt 0 ]; then
        printf '    %s .. %s %8s\n' "$(fmt_day "$wstart")" "$(fmt_day "$wend")" "$c"
      fi
      n=$(( n + c ))
      wend=$wstart
    done
  else
    case "$src" in *.gz) gzip -dc "$src" ;; *) cat "$src" ;; esac \
      | awk -v eps="$EPS" -v sink="$sink" '
            NF { print >> sink; c++; if (c % eps == 0) { close(sink); system("sleep 1") } }
            END { print c + 0 }' > "$SINK_DIR/.n"
    n=$(cat "$SINK_DIR/.n"); rm -f "$SINK_DIR/.n"
  fi
  grand=$((grand + n))
  printf '  %-56s %10s  fed\n' "$src" "$n"
done < "$PLAN"

echo
echo "  $grand line(s) written into $SINK_DIR at ~$EPS eps"
echo "  Newest window first; each window ascending. History reaches the lake;"
echo "  CEP/ThreatScore/UEBA do not take backfill — read it with: make hunt-retro"
echo "  Confirm from the cluster, then re-run this script with --cleanup:"
echo "    make wazuh-verify-collection HOST=\$(hostname)"
