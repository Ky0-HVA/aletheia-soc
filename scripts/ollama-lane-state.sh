#!/usr/bin/env bash
set -uo pipefail

NS="${1:?namespace}"; DEPLOY="${2:?deployment}"; TIMEOUT="${3:-600s}"; KUBE="${KUBECTL:-kubectl}"

egress=$($KUBE -n "$NS" --request-timeout=15s get networkpolicy -l "aletheia.io/model-egress=open,aletheia.io/model-egress-lane=$DEPLOY" \
           -o jsonpath='{range .items[*]}{.metadata.annotations.aletheia\.io/opened-at}{" "}{end}' 2>/dev/null </dev/null)
[ -n "$egress" ] && echo "  ⚠ model egress switch is OPEN for $DEPLOY since ${egress% } — close: make model-egress-close"

if $KUBE -n "$NS" rollout status "deploy/$DEPLOY" --timeout="$TIMEOUT" >/dev/null 2>&1; then
  models=$($KUBE -n "$NS" exec "deploy/$DEPLOY" -c ollama -- ollama list 2>/dev/null \
           | awk 'NR>1{print $1}' | tr '\n' ' ')
  if [ -z "$models" ]; then
    bmodel=$($KUBE -n "$NS" get deploy "$DEPLOY" \
               -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="BASALT_MODEL_FILE")].value}' 2>/dev/null)
    [ -n "$bmodel" ] && models="${bmodel} (basalt)"
  fi
  echo "  ✅ $DEPLOY Ready — pulled: ${models:-（list unavailable）}"
  exit 0
fi

podjson=$($KUBE -n "$NS" get pod -l "app=$DEPLOY" -o json 2>&1) || {
  echo "  ✗ $DEPLOY: the API server could not be read — $podjson"; exit 2; }
CLASSIFY=$(cat <<'PY'
import json, sys
BAD = {"CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerError",
       "CreateContainerConfigError", "RunContainerError"}
items = json.loads(sys.stdin.read() or "{}").get("items") or []
if not items:
    print("failed||no pod exists for this deployment"); raise SystemExit
pod = items[0]; st = pod.get("status") or {}
sched = next((c for c in st.get("conditions") or [] if c.get("type") == "PodScheduled"), {})
if sched.get("status") == "False":
    print(f"failed||Pending, not scheduled: {sched.get('reason')} {str(sched.get('message') or '')[:160]}")
    raise SystemExit
def judge(cs, where):
    s, last = cs.get("state") or {}, (cs.get("lastState") or {}).get("terminated") or {}
    wait = (s.get("waiting") or {}).get("reason")
    if wait in BAD or (last.get("exitCode") and "running" not in s):
        return "failed", f"{where} {cs.get('name')}: {wait or 'exited'} (last exit {last.get('exitCode')})"
    if "running" in s:
        return "running", ""
    if wait in ("ContainerCreating", "PodInitializing"):
        return "starting", ""
    return None, ""
for cs in st.get("initContainerStatuses") or []:
    verdict, why = judge(cs, "init")
    if verdict == "failed":
        print(f"init|{cs.get('name')}={((cs.get('state') or {}).get('waiting') or {}).get('reason') or ''}/"
              f"{((cs.get('lastState') or {}).get('terminated') or {}).get('exitCode') or ''}/"
              f"{cs.get('restartCount')}|{why}")
        raise SystemExit
    if verdict == "running":
        print("pulling||" if cs.get("name") == "pull-model" else f"starting||init {cs.get('name')} running")
        raise SystemExit
    if verdict == "starting":
        print(f"starting||init {cs.get('name')} being created"); raise SystemExit
for cs in st.get("containerStatuses") or []:
    verdict, why = judge(cs, "container")
    if verdict == "failed":
        print(f"failed||{why}"); raise SystemExit
    if verdict in ("running", "starting"):
        print(f"starting||container {cs.get('name')} {verdict}, not Ready yet"); raise SystemExit
seen = "; ".join(f"{c.get('name')} {next(iter(c.get('state') or {}), '?')} "
                f"{((c.get('state') or {}).get('waiting') or {}).get('reason') or ''}".strip()
                for c in (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or []))
print(f"failed||no sign of progress (phase {st.get('phase')}{'; ' + seen if seen else ''})")
PY
)
IFS='|' read -r verdict state detail <<<"$(printf '%s' "$podjson" | python3 -c "$CLASSIFY")"
pod=$($KUBE -n "$NS" get pod -l "app=$DEPLOY" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
case "$verdict" in
  pulling)
    echo "  ⚠ $DEPLOY not Ready yet — its pull-model init is running (starting ollama, checking the store)."
    echo "      watch: kubectl -n $NS logs deploy/$DEPLOY -c pull-model -f"
    exit 0 ;;
  starting)
    echo "  ⚠ $DEPLOY not Ready yet — ${detail}."
    exit 0 ;;
  failed)
    echo "  ✗ $DEPLOY FAILED to start, and waiting cannot fix it: ${detail:-unknown}"
    echo "      READ IT: kubectl -n $NS describe pod ${pod:-<none>}"
    exit 2 ;;
esac
case "$verdict" in
  init)
    want=$($KUBE -n "$NS" get deploy "$DEPLOY" \
             -o jsonpath='{.spec.template.spec.initContainers[0].env[?(@.name=="OLLAMA_MODEL")].value}' 2>/dev/null)
    emb=$($KUBE -n "$NS" get deploy "$DEPLOY" \
             -o jsonpath='{.spec.template.spec.initContainers[0].env[?(@.name=="EMBED_MODEL")].value}' 2>/dev/null)
    bmodel=$($KUBE -n "$NS" get deploy "$DEPLOY" \
               -o jsonpath='{.spec.template.spec.initContainers[0].env[?(@.name=="BASALT_MODEL_FILE")].value}' 2>/dev/null)
    code=$(printf '%s' "$state" | sed -n 's|.*=[^/]*/\([0-9]*\)/.*|\1|p')
    reason=$($KUBE -n "$NS" get pod "$pod" \
               -o jsonpath='{range .status.initContainerStatuses[*]}{.lastState.terminated.reason}{end}' 2>/dev/null)
    echo "  ✗ $DEPLOY FAILED to start, and waiting cannot fix it."
    echo "      init status : $state"
    echo "      last exit   : ${code:-?}${reason:+  (${reason})}"
    echo "      declared    : ${want:-${bmodel:-?}} ${emb:-}"
    pull_cmd="make ollama-pull"; [ -n "$bmodel" ] && pull_cmd="make basalt-pull"
    case "${code:-}" in
      1)
        echo "      Exit 1 is the init's OWN refusal: a declared model is absent from the store, so"
        echo "      the lane will not report Ready rather than pull mid-request and time out on"
        echo "      every call. FIX:"
        echo "        ${pull_cmd} && kubectl -n $NS rollout restart deploy/$DEPLOY" ;;
      "")
        echo "      No exit code readable — read the init's own output before assuming a cause." ;;
      *)
        echo "      Exit ${code} is NOT the init's model check (that exits 1). A code of 128, or"
        echo "      128+signal, is the container failing to start — on this lane the usual causes are"
        echo "      the pinned GPU (NVIDIA_VISIBLE_DEVICES names a UUID; if that card is absent or"
        echo "      renumbered the runtime cannot create the container) or the hostPath mount. A"
        echo "      model pull will not change it, so this does NOT tell you to run one." ;;
    esac
    echo "      COST either way: this is an LLM lane. With no lane the router raises"
    echo "      RouterUnavailable, Kira stalls at the PLAN step, and NO case is investigated —"
    echo "      TORA and VERA are never dispatched."
    echo "      READ IT, do not infer it:"
    echo "        kubectl -n $NS logs deploy/$DEPLOY -c pull-model --previous --tail=40"
    echo "        kubectl -n $NS describe pod $pod | sed -n '/Init Containers/,/^Conditions/p'"
    exit 2 ;;
esac

echo "  ✗ $DEPLOY: unclassified state ${state} — read: kubectl -n $NS describe pod ${pod:-<none>}"
exit 2
