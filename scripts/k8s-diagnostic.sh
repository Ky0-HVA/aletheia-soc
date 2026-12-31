#!/usr/bin/env bash
set -uo pipefail

NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"
T="${DIAG_TIMEOUT:-5}"           # per-exec/curl budget (seconds)
K="$KUBE -n $NS"
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

section() { printf '\n\033[1;36m═══ %s ═══\033[0m\n' "$*"; }
sub()     { printf '\n\033[1;33m── %s\033[0m\n' "$*"; }
run()     { echo "\$ $*"; eval "$@" 2>&1 || echo "  (section failed — continuing)"; }
podcurl() { $K exec "$1" -- sh -c "curl -sf --max-time $T '$2' 2>/dev/null || wget -qO- -T $T '$2' 2>/dev/null" 2>/dev/null; }

echo "Aletheia diagnostic — ns=$NS  $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '')"

section "0. DATA-FLOW VERDICT (make debug-dataflow)"
NS="$NS" KUBE="$KUBE" python3 -B "$SELF_DIR/debug-dataflow.py" || echo "  (debug-dataflow could not run — continuing)"

section "1. NODES"
run "$KUBE get nodes -o wide"
run "$KUBE describe nodes | grep -A6 'Conditions:' | head -40"

section "2. PODS"
run "$K get pods -o wide"
sub "not Running/Ready + restarts"
$K get pods --no-headers 2>/dev/null | awk '$3!="Running" && $3!="Completed" || $4+0>0 {print "  ⚠ "$0}' || true
$K get pods -o go-template='{{range .items}}{{$p := .metadata.name}}{{range .status.containerStatuses}}{{if .restartCount}}{{$p}} {{.name}} {{.restartCount}} {{with .lastState.terminated}}{{.reason}}{{end}}
{{end}}{{end}}{{end}}' 2>/dev/null \
  | awk 'NF{printf "     %-38s %-14s restarts=%-4s %s\n", $1, $2, $3, ($4==""?"(reason not retained)":"← "$4)}' || true
$K get pods --no-headers 2>/dev/null \
  | awk '$3!="Running" && $3!="Completed" {print $1}' | head -4 \
  | while read -r pod; do
      ctrs=$($K get pod "$pod" -o jsonpath='{range .status.containerStatuses[?(@.ready==false)]}{.name}{" "}{end}' 2>/dev/null || true)
      [ -z "${ctrs// /}" ] && ctrs=$($K get pod "$pod" -o jsonpath='{range .spec.containers[*]}{.name}{" "}{end}' 2>/dev/null || true)
      for c in $ctrs; do
        out=$($K logs "$pod" -c "$c" --previous --tail=20 2>/dev/null || true)
        src="previous attempt"
        if [ -z "${out// /}" ]; then
          out=$($K logs "$pod" -c "$c" --tail=20 2>/dev/null || true); src="current attempt"
        fi
        if [ -n "${out// /}" ]; then
          echo "     ── $pod/$c — last 20 lines ($src) ──"
          printf '%s\n' "$out" | sed 's/^/       /'
        else
          echo "     ── $pod/$c — NO log on either attempt: it died before writing one, or the"
          echo "        container never started (an init container ahead of it, or an image pull)."
        fi
      done
    done

section "3. WARNING EVENTS (last 30)"
run "$K get events --field-selector type=Warning --sort-by=.lastTimestamp | tail -30"

section "4. ROLLOUTS"
for kind in deploy sts; do
  for r in $($K get $kind -o name 2>/dev/null); do
    want=$($K get "$r" -o jsonpath='{.spec.replicas}' 2>/dev/null); want=${want:-?}
    have=$($K get "$r" -o jsonpath='{.status.readyReplicas}' 2>/dev/null); have=${have:-0}
    if [ "$want" = "0" ]; then
      printf '  %-45s ⚠ SCALED TO ZERO — no pod exists; "rolled out" below means nothing\n' "$r"
      continue
    fi
    printf '  %-38s %s/%s ' "$r" "$have" "$want"
    $K rollout status "$r" --timeout=3s 2>&1 | tail -1 || true
  done
done
zeroed=$(for kind in deploy sts; do
           for r in $($K get $kind -o name 2>/dev/null); do
             [ "$($K get "$r" -o jsonpath='{.spec.replicas}' 2>/dev/null)" = "0" ] && echo "$r"
           done
         done)
if [ -n "$zeroed" ]; then
  echo
  echo "  ⚠ workloads at replicas=0 — intentional only if you put them there:"
  echo "$zeroed" | sed 's/^/      /'
  echo "      Restore:  $K scale <name> --replicas=1"
fi

section "5. PVCs"
run "$K get pvc"
PENDING="$($K get pvc -o jsonpath='{range .items[?(@.status.phase=="Pending")]}{.metadata.name}{" "}{end}' 2>/dev/null)"
if [ -n "${PENDING// /}" ]; then
  $K get deploy,statefulset,daemonset,job,cronjob,pod -o json 2>/dev/null | python3 -c '
import json, sys

pending = sys.argv[1:]
# A LISTING THAT DID NOT PARSE IS NOT AN EMPTY NAMESPACE. This collapsed both into `items = []`,
# so an RBAC refusal, a timeout or a truncated response printed "NOTHING references it — nothing
# will ever mount it" about every Pending PVC: the diagnostic asserting an absence it never observed,
# which is the defect this whole section was rewritten to remove.
try:
    items, readable = json.load(sys.stdin).get("items", []), True
except Exception as e:
    items, readable, why = [], False, "%s: %s" % (type(e).__name__, e)

# claimName in any pod template, plus the names a StatefulSet DERIVES from its volumeClaimTemplates.
owners: dict = {}
pods_of: dict = {}
for o in items:
    kind = o.get("kind", "")
    spec = o.get("spec", {}) or {}
    name = o.get("metadata", {}).get("name", "?")
    ref  = "%s/%s" % (kind.lower(), name)
    if kind == "Pod":
        ctl = ([r for r in o.get("metadata", {}).get("ownerReferences", []) or []] or [{}])[0]
        pods_of.setdefault(ctl.get("name", name), []).append(o.get("status", {}).get("phase", "?"))
    pod = spec.get("template", {}).get("spec", {}) \
          or spec.get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec", {}) \
          or (spec if kind == "Pod" else {})
    for v in pod.get("volumes", []) or []:
        c = (v.get("persistentVolumeClaim") or {}).get("claimName")
        if c:
            owners.setdefault(c, []).append((ref, spec.get("suspend", False), name))
    for t in spec.get("volumeClaimTemplates", []) or []:
        base = t.get("metadata", {}).get("name")
        for i in range(int(spec.get("replicas", 1) or 1)):
            owners.setdefault("%s-%s-%d" % (base, name, i), []).append((ref, False, name))

if not readable:
    for pvc in pending:
        print("  ⚠ %s Pending — and WHY is UNKNOWN: the workload listing could not be read (%s), so "
              "nothing here can say which workload claims it." % (pvc, why))
        print("     kubectl -n aletheia get deploy,statefulset,daemonset,job,cronjob,pod -o json | head")
    raise SystemExit

for pvc in pending:
    claims = owners.get(pvc, [])
    if not claims:
        print("  ⚠ %s Pending and NOTHING in this namespace references it, by claimName or by a "
              "volumeClaimTemplate — nothing will ever mount it: %s describe pvc %s"
              % (pvc, "kubectl -n aletheia", pvc))
        continue
    susp = [c for c in claims if c[1] in (True, "true", "True")]
    if susp and len(susp) == len(claims):
        print("  ℹ %s Pending — its only consumer is %s, which is SUSPENDED (opt-in)."
              % (pvc, susp[0][0]))
        print("     No disk is allocated; it binds by itself on the first run.")
        continue
    live = [c for c in claims if c[1] not in (True, "true", "True")]
    who = ", ".join(sorted({c[0] for c in live}))
    # A PENDING POD IS A POD. Counting only phase=Running made "no pod was ever created" the verdict
    # for an owner whose pod exists and is stuck scheduling — a different fault with a different
    # place to look, reported as the one that had already been diagnosed.
    phases = [ph for c in live for ph in pods_of.get(c[2], [])]
    if any(ph == "Running" for ph in phases):
        print("  ⚠ %s Pending while %s has a Running pod — that pod is not mounting it: "
              "kubectl -n aletheia describe pvc %s" % (pvc, who, pvc))
    elif phases:
        print("  ⚠ %s Pending and %s has a pod that is NOT Running (%s) — WaitForFirstConsumer binds "
              "on a pod being SCHEDULED, so look at that pod, not at the PVC."
              % (pvc, who, ", ".join(sorted(set(phases)))))
    else:
        print("  ⚠ %s Pending and %s has no pod at all — WaitForFirstConsumer cannot bind without "
              "one, so the PVC is the symptom. The controller events are in §3 above."
              % (pvc, who))
' $PENDING
fi

section "5b. OBJECT STORE"
ROOK_NS="${ROOK_NS:-rook-ceph}"
R="$KUBE -n $ROOK_NS"
object_store_section() {
  local out rc app f
  out=$($KUBE get namespace "$ROOK_NS" -o name 2>&1); rc=$?
  if [ $rc -ne 0 ]; then
    case "$out" in
      *NotFound*) echo "  ✗ namespace $ROOK_NS does not exist: the object store is not deployed (make deploy-ceph)" ;;
      *) echo "  ✗ namespace $ROOK_NS could not be read, so nothing of Ceph was: $(printf '%s' "$out" | head -1)" ;;
    esac
    return
  fi

  sub "CephCluster — phase, health, raw fill"
  run "$R get cephcluster"
  if out=$($R get cephcluster rook-ceph -o json 2>/dev/null); then
    printf '%s' "$out" | python3 -c '
import json, sys
c = (json.load(sys.stdin).get("status") or {}).get("ceph") or {}
for k, v in sorted((c.get("details") or {}).items()):
    print("  %s %s: %s" % (v.get("severity", ""), k, v.get("message", "")))
cap = c.get("capacity") or {}
total, used = cap.get("bytesTotal") or 0, cap.get("bytesUsed") or 0
if total:
    print("  raw: %.1f of %.1f GiB used (%.1f%%), %.1f GiB free, as of %s; one OSD, so this is its fill"
          % (used / 2**30, total / 2**30, 100.0 * used / total, (cap.get("bytesAvailable") or 0) / 2**30,
             cap.get("lastUpdated") or "?"))
else:
    print("  raw: the CephCluster status carries no capacity (the mgr reports it once the OSD is up)")
' || echo "  (the CephCluster status could not be parsed)"
  else
    echo "  ✗ cephcluster/rook-ceph: $($R get cephcluster rook-ceph -o name 2>&1 | head -1)"
  fi

  sub "pods — mon, mgr, OSD, RGW, operator; restarts and how the last attempt ended"
  run "$R get pods -o wide"
  if out=$($R get pods -L app --no-headers 2>/dev/null); then
    printf '%s\n' "$out" | awk 'NF && $3!="Running" && $3!="Completed" {print "  ⚠ "$0}'
    for app in rook-ceph-operator rook-ceph-mon rook-ceph-mgr rook-ceph-osd rook-ceph-rgw; do
      printf '%s\n' "$out" | awk -v a="$app" '$NF==a && $3=="Running" {f=1} END {exit !f}' \
        || echo "  ✗ no Running pod of $app"
    done
  else
    echo "  ✗ the pods of $ROOK_NS could not be listed"
  fi
  out=$($R get pods -o go-template='{{range .items}}{{$p := .metadata.name}}{{range .status.containerStatuses}}{{if .restartCount}}{{$p}} {{.name}} {{.restartCount}} {{with .lastState.terminated}}{{.reason}} {{.exitCode}} {{.finishedAt}}{{end}}
{{end}}{{end}}{{end}}' 2>/dev/null)
  if [ -n "${out// /}" ]; then
    printf '%s\n' "$out" | awk 'NF {printf "     %-40s %-22s restarts=%-4s %s\n", $1, $2, $3,
                                    (NF < 6 ? "(how it ended is not retained)" : "← " $4 " exit=" $5 " at " $6)}'
    echo "     The ended attempt's log: $R logs <pod> -c <container> --previous --tail=40"
  else
    echo "  no container in $ROOK_NS has restarted"
  fi

  sub "CSI — the ClientProfile CRD the operator watches, and no CSI DaemonSet (an object store only)"
  if out=$($KUBE get crd -o name 2>/dev/null); then
    f=$(printf '%s\n' "$out" | grep -E '/clientprofiles\.' | head -1)
    if [ -n "$f" ]; then echo "  ✓ ${f#*/}"
    else echo "  ✗ no ClientProfile CRD: the operator exits on a cache-sync timeout without it (rook-values.yaml, csi.installCsiOperator)"; fi
  else
    echo "  (the CRDs could not be listed)"
  fi
  if out=$($R get daemonset -o name 2>/dev/null); then
    if [ -z "$out" ]; then echo "  ✓ no DaemonSet in $ROOK_NS: no CSI driver runs"
    else echo "  ⚠ DaemonSet(s) in $ROOK_NS, where an object store needs none: $(printf '%s' "$out" | tr '\n' ' ')"; fi
  else
    echo "  (the DaemonSets of $ROOK_NS could not be listed)"
  fi

  sub "object store soc and its users"
  run "$R get cephobjectstore,cephobjectstoreuser"
  $R get cephobjectstoreuser -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.phase}{"\n"}{end}' 2>/dev/null \
    | awk 'NF && $2!="Ready" {print "  ⚠ user " $1 ": " (NF < 2 ? "no phase yet" : $2) ", not Ready"}'

  sub "RGW — the Service's endpoints, and an anonymous request through it"
  run "$R get endpointslices -l kubernetes.io/service-name=rook-ceph-rgw-soc"
  $R exec deploy/rook-ceph-operator -- python3 -c '
import sys, urllib.error, urllib.request
url = sys.argv[1]
try:
    code = urllib.request.urlopen(url, timeout=5).status
except urllib.error.HTTPError as e:
    code = e.code
except Exception as e:
    print("  ✗ %s did not answer the operator pod: %s" % (url, e))
    raise SystemExit
print("  %s %s answered HTTP %s to the operator pod (anonymous: any S3 reply below 500 means it serves)"
      % ("✓" if code < 500 else "⚠", url, code))
' "$($K get configmap aletheia-object-store -o jsonpath='{.data.S3_ENDPOINT}' 2>/dev/null)/" 2>/dev/null \
    || echo "  (no exec into deploy/rook-ceph-operator: reachability not tested)"

  sub "ceph status · df · buckets"
  if $R get deploy rook-ceph-tools -o name >/dev/null 2>&1; then
    run "$R exec deploy/rook-ceph-tools -- ceph status"
    run "$R exec deploy/rook-ceph-tools -- ceph df"
    run "$R exec deploy/rook-ceph-tools -- ceph osd df"
    $R exec deploy/rook-ceph-tools -- radosgw-admin bucket stats --rgw-realm=soc --rgw-zonegroup=soc --rgw-zone=soc 2>/dev/null \
      | python3 -c '
import json, sys
try:
    rows = json.load(sys.stdin)
except Exception:
    print("  (radosgw-admin bucket stats returned nothing readable)")
    raise SystemExit
for b in sorted(rows, key=lambda b: b.get("bucket", "")):
    u = (b.get("usage") or {}).get("rgw.main") or {}
    print("  %-24s objects=%-10s %.1f MiB" % (b.get("bucket", "?"), u.get("num_objects", 0), (u.get("size") or 0) / 2**20))
print("  %d bucket(s)" % len(rows))
'
  else
    echo "  this deploy has no rook-ceph-tools toolbox: ceph status, ceph df and the objects per bucket are not read."
    echo "  Health and raw fill above are the CephCluster's report. The buckets, as the last ceph-bucket-init run left them:"
    out=$($K logs job/ceph-bucket-init --tail=30 2>/dev/null | grep '^\[ceph-bucket-init\]')
    if [ -n "$out" ]; then printf '%s\n' "$out" | sed 's/^/    /'
    else echo "    (job/ceph-bucket-init has no log: it is kept 24 h after it finishes; make deploy-ceph runs it again)"; fi
  fi

  sub "OSD — its device, and the file behind it on this machine"
  $R get deploy -l app=rook-ceph-osd -o json 2>/dev/null | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin).get("items", [])
except Exception:
    print("  (the OSD Deployments could not be read)")
    raise SystemExit
if not items:
    print("  ✗ no OSD Deployment: the OSD was never prepared (job rook-ceph-osd-prepare-*)")
for d in items:
    pod = d["spec"]["template"]["spec"]
    env = {e["name"]: e["value"] for c in pod.get("initContainers", []) + pod.get("containers", [])
           for e in c.get("env", []) if e.get("value")}
    named = ["%s=%s" % (k, env[k]) for k in ("ROOK_BLOCK_PATH", "ROOK_LV_PATH", "ROOK_CV_MODE") if k in env]
    print("  %s: %s" % (d["metadata"]["name"], " ".join(named) or "its Deployment names no device"))
'
  f=$(bash "$SELF_DIR/site-env.sh" CEPH_OSD_FILE 2>/dev/null)
  echo "  on $(hostname 2>/dev/null || echo 'this machine'), the lab host only when debug-all runs there:"
  ls -lhL /dev/aletheia-ceph/osd0 2>&1 | sed 's/^/    /'
  if [ -n "$f" ]; then
    ls -lh "$f" 2>&1 | sed 's/^/    /' && df -h "$f" 2>&1 | sed 's/^/    /'
  fi
}
object_store_section

section "6. REDPANDA topics + consumer-group lag"
RP=$($K get pods -l app.kubernetes.io/name=redpanda -o name 2>/dev/null | head -1)
if [ -n "${RP:-}" ]; then
  run "$K exec $RP -- rpk topic list 2>/dev/null"
  rpfree=$($K exec "$RP" -c redpanda -- df -Pk /var/lib/redpanda/data 2>/dev/null | awk 'NR == 2 {print int($4 / 1048576)}')
  if [ -z "$rpfree" ]; then echo "  disk under the broker UNMEASURED — df could not run in $RP"
  else
    echo "  disk under the broker: ${rpfree} GiB free · alert below 120 GiB · producers REFUSED below 100 GiB (ingest stops)"
    if [ "$rpfree" -lt 100 ]; then echo "  ✗ below the broker's floor: no event is accepted until disk is freed"
    elif [ "$rpfree" -lt 120 ]; then echo "  ⚠ in the broker's alert band: ingest stops at 100 GiB free"; fi
  fi
  sub "consumer group lag (lag 0 = agents IDLE, not stuck)"
  for g in $($K exec "$RP" -- rpk group list 2>/dev/null | awk 'NR>1{print $2}'); do
    $K exec "$RP" -- rpk group describe "$g" 2>/dev/null | awk '
      /^GROUP|^TOTAL-LAG/ { print; next }
      $2 == "PARTITION"   { hdr = $0; next }
      $6 ~ /^[0-9]+$/ { if ($6 > 0) { if (!shown++) print hdr; print; behind += $6 } else caught++; next }
      $2 ~ /^[0-9]+$/ { idle++ }
      END {
        if (behind) printf "  ↑ %d partition(s) BEHIND by %d event(s)", shown, behind
        else        printf "  all assigned partitions caught up"
        printf " · %d at lag 0 · %d never consumed (no data)\n", caught+0, idle+0
      }' || true
  done
else echo "  (no redpanda pod)"; fi

section "7. FLINK jobs (expect: OCSFIcebergSink, CEP, ThreatScore, BehaviorProfile)"
JM=$($K get pods -l app=flink,component=jobmanager -o name 2>/dev/null | head -1)
[ -z "${JM:-}" ] && JM=$($K get pods -l app=flink -o name 2>/dev/null | head -1)
if [ -n "${JM:-}" ]; then
  FLINK_JOBS=$(podcurl "$JM" "http://localhost:8081/jobs/overview")
  echo "$FLINK_JOBS"
  have_jobs=0
  case "$FLINK_JOBS" in *'"jobs"'*) have_jobs=1 ;; esac
  if [ "$have_jobs" = 0 ]; then
    ready=$($K get "$JM" -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || true)
    why=$($K get "$JM" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}{.status.containerStatuses[0].lastState.terminated.reason}' 2>/dev/null || true)
    echo "  ⚠ the jobmanager returned no job list — this says NOTHING about the jobs themselves,"
    echo "    so none is graded below."
    if [ "$ready" = "true" ]; then
      echo "    The pod IS Ready, so the REST API is the thing that did not answer:"
      echo "      $K exec $JM -- curl -s localhost:8081/jobs/overview"
    else
      echo "    The JobManager pod is NOT Ready${why:+ ($why)}. There is no cluster to hold a job and"
      echo "    nothing was ever submitted to one — the submitter log is NOT where this starts."
      echo "    Its crash log is in §2 above; if it was truncated:"
      echo "      $K logs $JM --previous --tail=60"
    fi
  else
  sink_ok=0
  for pair in OCSFIcebergSinkJob=insert-into_aletheia.soc.events ThreatHuntingCEPJob=ThreatHuntingCEPJob \
              ThreatScoreJob=ThreatScoreJob BehaviorProfileJob=BehaviorProfileJob; do
    want=${pair%%=*}; runs_as=${pair#*=}
    sts=$(echo "$FLINK_JOBS" | tr '{' '\n' | grep "\"name\":\"$runs_as\"" | grep -o '"state":"[A-Z]*"' | cut -d'"' -f4 | sort -u | tr '\n' ' ')
    label=$want; [ "$runs_as" != "$want" ] && label="$want (runs as $runs_as)"
    case " $sts " in
      *" RUNNING "*) echo "  ✓ $label RUNNING"; [ "$want" = OCSFIcebergSinkJob ] && sink_ok=1 ;;
      "  ")          echo "  ✗ $label — NOT SUBMITTED (no job by that name)" ;;
      *)             echo "  ✗ $label — no instance RUNNING (states seen: ${sts% })" ;;
    esac
  done
  case "$sink_ok" in
    1) ;;
    *) echo "     ↑ OCSFIcebergSinkJob is the ONLY writer to the Iceberg lake. Without it"
       echo "       soc.events never grows, and every ClickHouse read path — the hunts, TORA/VERA"
       echo "       evidence, the entity graph — reads an empty or unresolvable table."
       echo "       Cause is at SUBMIT time, client-side:  $K logs job/flink-job-submitter --tail=100" ;;
  esac
  fi
else echo "  (no flink jobmanager pod)"; fi

section "8b. SILENT-RULE MONITOR (detections with no FP-ledger row yet)"
CHQ_POD=$($K get pods -l app=clickhouse -o name 2>/dev/null | head -1)
if [ -n "${CHQ_POD:-}" ]; then
  if SEEN=$($K exec "$CHQ_POD" -c clickhouse -- clickhouse-client -q "SELECT rule_id, alert_type, label_source, count() AS n FROM soc.case_outcomes FINAL GROUP BY rule_id, alert_type, label_source ORDER BY n DESC LIMIT 50 FORMAT PrettyCompactMonoBlock" 2>&1); then
    if [ -n "$SEEN" ]; then echo "  ledger rows by rule_id + alert_type:"; echo "$SEEN" | sed 's/^/  /'
    else
      echo "  soc.case_outcomes holds NO row yet: no case has closed and no TORA gate drop was recorded."
      echo "  Every rule reads as silent because none can be scored yet. Check §10 for tora-agent and"
      echo "  feedback-collector errors first: a /tora-verdict answered 503 produces exactly this line."
    fi
  else
    echo "  UNREAD: soc.case_outcomes could not be read — NOT a zero:"; echo "$SEEN" | sed 's/^/     /'
  fi
  echo "  (compare against: python3 scripts/check-detection-metadata.py --list)"
else echo "  UNREAD: no clickhouse pod — the FP ledger could not be read"; fi

section "9. AGENT / SERVICE health (Ready = readiness probe passing)"
LANES="${OLLAMA_LANES:-$(sed -nE 's/^  labels: \{ app: (ollama-[a-z0-9-]+), component: llm-[a-z0-9-]+[,} ].*$/\1/p' \
  "$(dirname "$0")/../k8s/06-ai/layouts/$(bash "$(dirname "$0")/site-env.sh" AI_LAYOUT)"/*.yaml 2>/dev/null | sort -u)}"
for app in tora-agent vera-agent kira-agent cep-iris-bridge hunt-engine feedback-collector $LANES; do
  P=$($K get pods -l app=$app -o name 2>/dev/null | head -1)
  printf '  %-20s ' "$app"
  if [ -n "${P:-}" ]; then
    R=$($K get "$P" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
    case "$R" in True) echo "Ready ✓";; False) echo "NOT READY ✗";; *) echo "unknown";; esac
  elif [[ "$app" == ollama-* ]]; then
    echo "✗ NO POD — LLM calls to this lane fail with connection refused"
  else
    echo "✗ NO POD — $app is not running"
  fi
done

section "10. RECENT ERRORS (agents + bridge + MCP)"
ERR_RE='error|exception|traceback|failed|refus|\b(401|403|500)\b'
for app in tora-agent vera-agent kira-agent cep-iris-bridge feedback-collector \
           iris-mcp soc-data-mcp ti-enrich-mcp; do
  sub "$app"
  P=$($K get pods -l app=$app -o name 2>/dev/null | head -1)
  if [ -z "${P:-}" ]; then
    echo "  ⚠ no pod for app=$app (not deployed or scaled to 0)"
    continue
  fi
  raw=$($K logs -l app=$app --tail=200 --prefix 2>&1); rc=$?
  if [ $rc -ne 0 ]; then
    echo "  ✗ COULD NOT READ this log (kubectl rc=$rc) — NOT the same as clean:"
    printf '%s\n' "$raw" | tail -2 | sed 's/^/      /'
  elif [ -z "$raw" ]; then
    echo "  ⚠ no log line at all — the selector matched no pod, or the pod has written nothing."
    echo "    Also not clean: $K -n $NS get pods -l app=$app"
  else
    hits=$(printf '%s\n' "$raw" | grep -vE '"error": *false' | grep -iE "$ERR_RE" | tail -8 || true)
    if [ -n "$hits" ]; then echo "$hits"; else echo "  (clean — 200 most recent lines carry no error)"; fi
  fi
done

section "11. DFIR-IRIS"
IRIS=$($K get pods -l app=dfir-iris -o name 2>/dev/null | head -1)
if [ -n "${IRIS:-}" ]; then
  ds=$($K exec "$IRIS" -c iris -- du -sh /home/iris/server_data 2>/dev/null | cut -f1)
  echo "  evidence files (server_data, backed up weekly, deleted by hand): ${ds:-UNREAD — du could not run in the iris container}"
  echo "  track_activity hits (agent IS working → look at IRIS, not the agent):"
  if ta_log=$($K logs "$IRIS" --tail=300 2>&1); then
    ta_n=$(printf '%s\n' "$ta_log" | grep -c track_activity || true)
    if [ "${ta_n:-0}" -gt 0 ]; then
      echo "  $ta_n"
    else
      echo "  0 — the log WAS readable and carries no track_activity in its last 300 lines."
      echo "     That is the decisive signal: the agents are not reaching IRIS. Next: make agent-status"
    fi
  else
    echo "  ⚠ the dfir-iris log could NOT be read, so this test did not run — UNMEASURED, not 0."
    echo "     A 0 here would be the decisive 'the agents are not working' signal, and it would be"
    echo "     wrong. kubectl said:"
    printf '%s\n' "$ta_log" | tail -3 | sed 's/^/       /'
  fi
else echo "  (no dfir-iris pod)"; fi

section "12. NETWORK POLICIES"
run "$K get networkpolicy"

section "14. MCP TOOL TIER"
run "$K get pods -l component=mcp-tool -o wide"
echo "  agent transport (mcp = delegating to a server; inproc = local):"
for app in tora-agent vera-agent kira-agent cep-iris-bridge; do
  p=$($K get pods -l app="$app" -o name 2>/dev/null | head -1)
  [ -n "$p" ] && echo "    $app: $($K exec "$p" -- env 2>/dev/null | grep -E '(IRIS|SOC_DATA|TI|TOOLS)_TRANSPORT=' | paste -sd' ' - || echo '(inproc)')"
done
echo "  server transport (MUST be inproc — a server on 'mcp' self-delegates forever):"
for app in iris-mcp soc-data-mcp ti-enrich-mcp; do
  p=$($K get pods -l app="$app" -o name 2>/dev/null | head -1)
  [ -n "$p" ] && echo "    $app: $($K exec "$p" -- env 2>/dev/null | grep -E '(IRIS|SOC_DATA|TI|TOOLS)_TRANSPORT=' | paste -sd' ' - || echo '(inproc)')"
done
echo "  recent MCP client errors / shadow diffs:"
for app in tora-agent vera-agent kira-agent cep-iris-bridge; do
  p=$($K get pods -l app="$app" -o name 2>/dev/null | head -1)
  [ -n "$p" ] && $K logs "$p" --tail=300 2>/dev/null | grep -iE "\[mcp\].*(failed|error)|SHADOW DIFF" | tail -3
done
echo "  online TI providers (ti-enrich-mcp — key configured? + errors in its last 500 log lines; keys never printed):"
p=$($K get pods -l app=ti-enrich-mcp -o name 2>/dev/null | head -1)
if [ -n "$p" ]; then
  tilog=$($K logs "$p" --tail=500 2>/dev/null || true)
  for pair in vt:VT_API_KEY otx:OTX_API_KEY shodan:SHODAN_API_KEY; do
    prov=${pair%%:*}; env=${pair#*:}
    set_=$($K exec "$p" -- sh -c "[ -n \"\$$env\" ] && echo configured || echo NOT-configured" 2>/dev/null || echo unknown)
    errs=$(printf '%s\n' "$tilog" | grep -c "\[ti\] $prov HTTP" || true)
    last=$(printf '%s\n' "$tilog" | grep "\[ti\] $prov HTTP" | tail -1 | sed -E 's/.*\[ti\] [a-z]+ (HTTP [0-9]+ — [^;]*).*/\1/')
    printf '    %-7s %-15s errors=%s%s\n' "$prov" "$set_" "$errs" "${last:+  last: $last}"
  done
else
  echo "    (no ti-enrich-mcp pod — the TI tier's state is unknown)"
fi

section "15. CREDENTIAL LEAK SCAN"
if [ -f "$SELF_DIR/scan-log-leaks.sh" ]; then
  NS="$NS" KUBE="$KUBE" bash "$SELF_DIR/scan-log-leaks.sh" || true
else
  echo "  (scripts/scan-log-leaks.sh not found)"
fi
echo "  Coverage limit: this sees only the pod logs that exist RIGHT NOW. Secrets passed as program"
echo "  ARGUMENTS (the flink submit's --kafka-pass / --catalog-token) live in a short-lived submitter"
echo "  pod, so a clean result here does not clear them — that one is still open in the manifests."

section "16. PIPELINE DROPS (intake + gateway + sink)"
for d in vector-intake vector-gateway vector-sink; do
  sub "$d"
  out=$($K logs -l "app=$d" --prefix --tail=2000 2>/dev/null \
        | grep -iE 'not retriable|events_dropped|Response contained errors|rejected|abort' \
        | tail -6)
  if [ -n "$out" ]; then
    printf '%s\n' "$out" | sed 's/^/  /'
  else
    echo "  (no drop/reject lines in the last 2000 — the pipeline is not silently discarding)"
  fi
done
sub "TENANT LOSS — rows filed under \`default\` because their agent label did not resolve"
TL_POD=$($K get pods -l app=clickhouse -o name 2>/dev/null | head -1)
if [ -n "${TL_POD:-}" ]; then
  tlrow=$($K exec "$TL_POD" -c clickhouse -- clickhouse-client -q "SELECT countIf(JSONExtractBool(raw, 'aletheia', 'tenant_unresolved')) AS t, countIf(JSONExtractBool(raw, 'aletheia', 'tenant_unresolved') AND ingest_ts > now() - INTERVAL 15 MINUTE) AS n FROM soc.events_recent FORMAT TSV" 2>/dev/null)
  tl=$(printf '%s' "$tlrow" | awk -F'\t' 'NF==2{print $1}')
  tlnow=$(printf '%s' "$tlrow" | awk -F'\t' 'NF==2{print $2}')
  if [ -z "${tl:-}" ]; then
    echo "  ⚠ the count query returned nothing — UNMEASURED, not a pass (table missing? ClickHouse unreachable?)"
  elif [ "${tlnow:-0}" -gt 0 ]; then
    echo "  ⚠ ACTIVE — $tlnow row(s) in the last 15m (of $tl in 7 days) lost their tenant and are in \`default\`."
    echo "     Which host:  make wazuh-verify-collection HOST=<h> SINCE=15m EXPECT_TENANT=<t>"
  elif [ "$tl" -gt 0 ]; then
    echo "  $tl in 7 days, 0 in the last 15m — the loss STOPPED; those rows stay in \`default\` and stay"
    echo "     invisible to per-tenant hunts. Historical, not a live fault."
  else
    echo "  0 in 7 days — every row resolved a tenant (0 is the only healthy value here)"
  fi
else
  echo "  (clickhouse pod not found — UNMEASURED, not a pass)"
fi

sub "DLQ + unparsed depth (a parse failure lands here)"
for t in soc-dlq soc-unparsed; do
  hw=$($K exec pod/redpanda-0 -c redpanda -- rpk topic describe "$t" -p 2>/dev/null \
       | awk '/^ *[0-9]/{s+=$NF} END{print s+0}')
  printf '  %-14s high-watermark %s\n' "$t" "${hw:-?}"
done

section "16b. VECTOR COUNTERS (intake + gateway + node agents + sink: received / sent / discarded / errors)"
vecmetrics() {   # $1 = pod/<name>; prints "# via <how>" and the exporter text, or nothing
  local out log pid port="" i
  out=$($K exec "$1" -c vector -- timeout "$T" bash -c \
        'exec 3<>/dev/tcp/127.0.0.1/9598 && printf "GET /metrics HTTP/1.0\r\n\r\n" >&3 && cat <&3' 2>/dev/null)
  if [ -n "$out" ]; then
    echo "# via kubectl exec (bash /dev/tcp)"
    printf '%s\n' "$out" | tr -d '\r' | awk 'b{print} !b && /^$/{b=1}'
    return 0
  fi
  log=$(mktemp 2>/dev/null) || return 0
  $K port-forward "$1" :9598 >"$log" 2>&1 &
  pid=$!
  for i in $(seq 1 20); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) .*/\1/p' "$log" | head -1)
    [ -n "$port" ] && break
    sleep 0.25
  done
  if [ -n "$port" ]; then
    out=$(curl -sf --max-time "$T" "http://127.0.0.1:$port/metrics" 2>/dev/null)
    [ -n "$out" ] && { echo "# via kubectl port-forward"; printf '%s\n' "$out"; }
  fi
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$log"
  return 0
}
VEC_AWK='
function lab(s, k,   t) {
  t = "," s
  if (!match(t, "," k "=\"[^\"]*\"")) return ""
  return substr(t, RSTART + length(k) + 3, RLENGTH - length(k) - 4)
}
/^vector_(component_(received_events|sent_events|discarded_events|errors)_total|events_discarded_total)\{/ {
  o = index($0, "{"); c = index($0, "} ")
  if (!c) next
  name = substr($0, 1, o - 1); labels = substr($0, o + 1, c - o - 1)
  split(substr($0, c + 2), v, " "); n = v[1] + 0
  ty_v = lab(labels, "component_type"); kd_v = lab(labels, "component_kind")
  id = lab(labels, "component_id")
  if (id == "") {
    if ((name == "vector_component_discarded_events_total" || name == "vector_component_errors_total") &&
        ty_v != "internal_metrics" && ty_v != "prometheus_exporter") id = "(unattributed)"
    else next
  }
  ty[id] = (ty_v != "") ? ty_v : "-"
  kd[id] = kd_v
  if (name == "vector_component_received_events_total") rx[id] += n
  else if (name == "vector_component_sent_events_total") {
    out = lab(labels, "output")
    if (out == "dropped" || out == "_unmatched") rr[id] += n; else tx[id] += n
  } else if (name == "vector_component_discarded_events_total") {
    if (lab(labels, "intentional") == "true") di[id] += n; else dn[id] += n
  } else if (name == "vector_component_errors_total") {
    er[id] += n
    ec = lab(labels, "error_code")
    if (n > 0) ex[id "  error_type=" lab(labels, "error_type") (ec == "" ? "" : "  error_code=" ec) "  stage=" lab(labels, "stage")] += n
    if (ec == "reading_line_from_file") ll[id] += n
  } else if (n > 0) th[id "  key=" lab(labels, "key")] += n
}
END {
  for (id in ty) {
    ord = (kd[id] == "source") ? 1 : (kd[id] == "transform") ? 2 : 3
    printf "R\t%d %s\t%s\t%s\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\n", ord, id, id, ty[id], rx[id], tx[id], rr[id], di[id], dn[id], er[id]
    if (dn[id] > 0) printf "W\t%s: %.0f event(s) discarded NOT intentionally — lost, not filtered\n", id, dn[id]
    if (er[id] > 0) printf "W\t%s: %.0f component error(s) — check pod logs / §16\n", id, er[id]
    big = (ty[id] == "file" || ty[id] == "kubernetes_logs") ? di[id] : 0
    if (ll[id] > big) big = ll[id]
    if (big > 0) printf "W\t%s: %.0f line(s) over max_line_bytes discarded whole (Vector counts it as intentional)\n", id, big
  }
  if (rx["hot_store"] > tx["hot_store"]) printf "G\t%.0f\n", rx["hot_store"] - tx["hot_store"]
  for (k in ex) printf "E\t%s  %.0f\n", k, ex[k]
  for (k in th) printf "T\t%s  %.0f\n", k, th[k]
}'
vecpods="$($K get pods -l app=vector-intake -o name 2>/dev/null) $($K get pods -l app=vector-gateway -o name 2>/dev/null) $($K get pods -l app=vector-agent -o name 2>/dev/null) $($K get pods -l app=vector-sink -o name 2>/dev/null)"
[ -z "${vecpods// /}" ] && echo "  ⚠ no vector-intake, vector-gateway, vector-agent or vector-sink pod found — UNMEASURED, not a pass"
for p in $vecpods; do
  since=$($K get "$p" -o jsonpath='{.status.containerStatuses[?(@.name=="vector")].state.running.startedAt}' 2>/dev/null)
  txt=$(vecmetrics "$p")
  via=$(printf '%s\n' "$txt" | sed -n '1s/^# //p')
  sub "${p#pod/}  (counters since ${since:-?}; ${via:-not read})"
  if [ -z "$txt" ]; then
    echo "  ⚠ exporter not read — UNMEASURED, not a pass. A pod started before its config had"
    echo "    vector_exporter does not run one: compare the pod age with the ConfigMap change."
    continue
  fi
  rows=$(printf '%s\n' "$txt" | awk "$VEC_AWK")
  if ! grep -q '^R' <<<"$rows"; then
    echo "  ⚠ the exporter answered with no component counter in it — UNMEASURED, not a pass"
    continue
  fi
  printf '  %-24s %-16s %12s %12s %12s %16s %12s %10s\n' component type received sent \
    "to-DLQ/unp" "discarded(int)" "DISCARDED" errors
  printf '%s\n' "$rows" | grep '^R' | sort -t "$(printf '\t')" -k2,2 \
    | awk -F'\t' '{printf "  %-24s %-16s %12s %12s %12s %16s %12s %10s\n", $3, $4, $5, $6, $7, $8, $9, $10}'
  printf '%s\n' "$rows" | sort | awk -F'\t' '$1=="T"{print "  throttled (intentional, per key): " $2}'
  printf '%s\n' "$rows" | sort | awk -F'\t' '$1=="E"{print "  errors: " $2}'
  sink_log_warn=""
  case "$p" in pod/vector-sink-*)
    rx_gap=$(printf '%s\n' "$rows" | awk -F'\t' '$1=="G"{print $2; exit}')
    sink_log_warn=$($K logs "$p" --tail=4000 2>/dev/null \
      | python3 -B "$SELF_DIR/agent_reader.py" --sink-log-warning --rx-gap "${rx_gap:-0}" ${since:+--since "$since"} 2>/dev/null || true)
    ;;
  esac
  if grep -q '^W' <<<"$rows" || [ -n "$sink_log_warn" ]; then
    printf '%s\n' "$rows" | sort | awk -F'\t' -v p="${p#pod/}" '$1=="W"{print "  ⚠ WARNING " p " " $2}'
    [ -n "$sink_log_warn" ] && echo "  ⚠ WARNING ${p#pod/} sink log: $sink_log_warn"
    case "$p" in pod/vector-sink-*)
      echo "    the sink's DISCARDED is every event of a batch the store refused: an upper bound."
      echo "    Compare the lake vs the recent table or find the broken hop with: make debug-dataflow" ;;
    esac
  else
    echo "  no unintended discard and no line over max_line_bytes on this pod"
  fi
done

sub "Falco: events in its log against rows stored (tenant sys, last 6 days, the last 2 minutes left out)"
falco_log() {   # stdin: Falco's log; "events first last host" of the events in the window, then the calls it dropped
  python3 -B -c '
import datetime as d, json, re, sys
now, seen, dropped = d.datetime.now(d.timezone.utc), {}, 0
low, high = ((now - w).strftime("%Y-%m-%dT%H:%M:%S") for w in (d.timedelta(days=6), d.timedelta(minutes=2)))
for ln in sys.stdin:
    m = re.search(r"syscall event drop\. (\d+) system calls dropped", ln)
    dropped += int(m[1]) if m and not ln.startswith("{") else 0
    try:
        e = json.loads(ln)
        seen.update({e["output"]: (e["time"], e["hostname"])} if low < e["time"] < high else {})
    except (ValueError, KeyError, TypeError):
        pass
t = sorted(seen.values())
print(len(t), *((t[0][0][:19], t[-1][0][:19], t[0][1]) if t else ("-", "-", "-")), dropped)'
}
falcopods=$($K get pods -l app=falco -o name 2>/dev/null)
[ -z "$falcopods" ] && echo "  ⚠ no Falco pod found — UNMEASURED: nothing watches system calls on this cluster"
for p in $falcopods; do
  if ! flog=$($K logs "$p" -c falco 2>/dev/null) || [ -z "$flog" ]; then
    echo "  ⚠ ${p#pod/}: its log could not be read — UNMEASURED, not a pass"; continue
  fi
  read -r wrote first last fhost fdrop <<<"$(falco_log <<<"$flog")"
  [ "${fdrop:-0}" != 0 ] && echo "  ⚠ ${p#pod/}: $fdrop system call(s) dropped before any rule read them — what they did is UNMEASURED"
  if [ "${wrote:-0}" = 0 ]; then echo "  ${p#pod/}: no event in the window"; continue; fi
  stored=$($K exec deploy/clickhouse -c clickhouse -- clickhouse-client -q "SELECT uniqExact(rule_description) FROM soc.events_recent WHERE tenant_id = 'sys' AND hostname = '$fhost' AND JSONExtractString(raw, 'aletheia', 'vendor') = 'falco' AND toStartOfSecond(time) BETWEEN parseDateTimeBestEffort('$first', 'UTC') AND parseDateTimeBestEffort('$last', 'UTC')" 2>/dev/null)
  if ! [[ "$stored" =~ ^[0-9]+$ ]]; then
    echo "  ⚠ ${p#pod/}: wrote $wrote event(s); the store could not be counted — UNMEASURED, not a pass"
  elif [ "$stored" -lt "$wrote" ]; then
    echo "  ⚠ WARNING ${p#pod/}: $((wrote - stored)) of $wrote event(s) from $first have no row — the sensor's record is UNMEASURED there, not quiet"
  else
    echo "  ${p#pod/}: $wrote event(s) from $first, all stored"
  fi
done

section "16c. NORMALISATION HEALTH + DETECTION COVERAGE (make normalisation-health)"
KUBECTL="$KUBE" NS="$NS" python3 -B "$SELF_DIR/normalisation-health.py" 2>&1 \
  || echo "  ⚠ normalisation-health did not run (rc $?) — UNMEASURED, not a pass"

section "16d. INTAKE TLS (server certificate: CA, names, days left; make intake-tls-check)"
KUBE="$KUBE" NS="$NS" bash "$SELF_DIR/intake-tls.sh" check \
  || echo "  ⚠ the intake's certificate needs the action named above (rc $?)"

section "17. BOOTSTRAP JOBS (cold-boot log survival)"
for j in ceph-bucket-init iceberg-init redpanda-topic-init flink-job-submitter; do
  raw=$($K get job "$j" -o jsonpath='{.status.succeeded}|{.status.failed}' 2>/dev/null)
  if [ -z "$raw" ]; then
    echo "  ⚠ $j — no Job object (reaped past its TTL, or this phase never ran)"
    continue
  fi
  ok=${raw%%|*}; bad=${raw##*|}
  printf '  %-30s succeeded=%s failed=%s%s\n' "$j" "${ok:-0}" "${bad:-0}" \
         "$([ "${bad:-0}" != 0 ] && echo '   ← retried or still failing')"
  tail_out=$($K logs "job/$j" --all-containers --tail=4 2>/dev/null)
  if [ -n "$tail_out" ]; then
    printf '%s\n' "$tail_out" | sed 's/^/      /'
  else
    echo "      (Job exists but its pod is gone — log unavailable)"
  fi
done

sub "any OTHER Job that has FAILED (backups · compaction · janitor · anything scheduled)"
BOOT_JOBS=" ceph-bucket-init iceberg-init redpanda-topic-init flink-job-submitter soc-backups-init "
FAILED_ANY=0
for j in $($K get jobs -o jsonpath='{range .items[?(@.status.failed)]}{.metadata.name}{"\n"}{end}' 2>/dev/null); do
  case "$BOOT_JOBS" in *" ${j%%-[0-9]*} "*) continue ;; esac   # a CronJob's child is <name>-<epoch>
  case "$BOOT_JOBS" in *" $j "*) continue ;; esac              # already reported above
  bad=$($K get job "$j" -o jsonpath='{.status.failed}' 2>/dev/null)
  [ "${bad:-0}" = 0 ] && continue
  FAILED_ANY=1
  printf '  ✗ %-34s failed=%s\n' "$j" "$bad"
  $K logs "job/$j" --tail=12 --all-containers 2>/dev/null | sed 's/^/      /' \
    || echo "      (no log — the pod is gone; the Job object outlives it)"
done
[ "$FAILED_ANY" = 0 ] && echo "  (none — every non-bootstrap Job in the namespace is clean)"

sub "clickhouse init (runs at EVERY container start, against the clickhouse-data PVC)"
CH_POD=$($K get pods -l app=clickhouse -o name 2>/dev/null | head -1)
if [ -z "${CH_POD:-}" ]; then
  echo "  ⚠ no clickhouse pod running — init marker not checked"
else
  CH_INIT="$($K logs "$CH_POD" -c clickhouse --tail=-1 2>/dev/null | grep -c 'ALL INIT SCRIPTS COMPLETE')"
  if [ "${CH_INIT:-0}" -gt 0 ]; then
    echo "  init completed ✓"
  else
    echo "  ⚠ no '[ch-init] ALL INIT SCRIPTS COMPLETE' marker in this container's log — init stopped early"
    echo "     (the entrypoint exited; Kubernetes retries it) or the log rotated. The last script that ran:"
    echo "     $K logs $CH_POD -c clickhouse --previous | grep -E 'initdb.d|FATAL|ACCESS_DENIED'"
  fi
  $K logs "$CH_POD" -c clickhouse --tail=-1 2>/dev/null \
    | grep -E 'FATAL|\[lake\] skipped|dropped:' | tail -8 | sed 's/^/  /' || true
fi

section "18. HUNT RUNS (soc.hunt_runs — last 10 of the newest 20, errors first)"
if [ -z "${CH_POD:-}" ]; then
  echo "  UNREAD: no clickhouse pod — the hunt-run record could not be read"
elif HR=$($K exec "$CH_POD" -c clickhouse -- clickhouse-client -q "SELECT status, mode, hunt_name, tenant_id, findings, error FROM (SELECT * FROM soc.hunt_runs ORDER BY ts DESC LIMIT 20) ORDER BY status = 'error' DESC, ts DESC LIMIT 10 FORMAT JSONEachRow" 2>&1); then
  if [ -z "$HR" ]; then
    echo "  (soc.hunt_runs is readable and empty — no hunt run recorded yet)"
  else
    echo "$HR" | python3 -c '
import json, sys
for line in sys.stdin:
    s = json.loads(line)
    print("  %-6s %-5s %-34s tenant=%-8s findings=%s" % (s["status"], s["mode"], s["hunt_name"], s["tenant_id"], s["findings"]))
    if s.get("error"):
        print("         error: %s" % s["error"])
' || echo "  (could not parse the hunt-run rows)"
  fi
else
  echo "  ⚠ UNREAD: the hunt-run query itself failed — not the same as 'no runs':"
  echo "$HR" | sed 's/^/     /'
fi
echo "  A retro sweep reporting tenants_run=0 for EVERY hunt means it reached no tenant at all —"
echo "  retro windows on ingest_ts, so check soc.events_all has rows with a recent ingest_ts."

section "19. AGENT TIER — case completion + throughput"
CASES_DIAG="${DIAG_CASES:-10}"
if [ -f "$SELF_DIR/agent-status.sh" ]; then
  NS="$NS" KUBE="$KUBE" CASES="$CASES_DIAG" bash "$SELF_DIR/agent-status.sh" || true
else
  echo "  (scripts/agent-status.sh not found)"
fi
if [ -f "$SELF_DIR/agent-stats.sh" ]; then
  NS="$NS" KUBE="$KUBE" bash "$SELF_DIR/agent-stats.sh" || true
else
  echo "  (scripts/agent-stats.sh not found)"
fi
echo "  Both read IRIS through the bridge pod. Blank or erroring here while §11 shows IRIS up means"
echo "  the BRIDGE cannot reach it — which is the same fault as cases never being created."

sub "precedent memory (Qdrant) — the only agent capability nothing else measures"
$K exec -i deploy/feedback-collector -- python -c '
import os, httpx
u = os.getenv("QDRANT_URL", "http://qdrant.aletheia.svc.cluster.local:6333")
try:
    cols = httpx.get(f"{u}/collections", timeout=5).json()["result"]["collections"]
except Exception as e:
    print(f"  (unreachable: {e!r})"); raise SystemExit(0)
mem = [c["name"] for c in cols if c["name"].startswith("tora_memory_")]
if not mem:
    print("  NO tora_memory_* collection — TORA has no precedent store at all; recall returns"); 
    print("  nothing on every case and no other measurement in this repo would say so.")
    raise SystemExit(0)
for name in sorted(mem):
    try:
        n = httpx.get(f"{u}/collections/{name}", timeout=5).json()["result"]["points_count"]
    except Exception as e:
        print(f"  {name}: (read failed: {e!r})"); continue
    verdict = "EMPTY — recall returns nothing" if not n else "ok"
    print(f"  {name:28s} points={n:<8} {verdict}")
' 2>/dev/null || echo "  (skipped — is feedback-collector Running?)"

section "DONE"
echo "Tip: no flow at a hop = the culprit. Redpanda lag 0 (§6) = idle, not stuck.
     Pods Ready (§9) with NOT-STARTED cases (§19) = the queue, not the agents.
     This dump shows STATE for a human to judge; §0 is the hop-by-hop verdict (make debug-dataflow)."
echo '     MCP (§14): a tool returning {"error"} → check the server pod + its backend-ingress netpol.'
