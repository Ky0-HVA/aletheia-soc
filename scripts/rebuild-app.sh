#!/usr/bin/env bash
set -euo pipefail
app=${1:-}; k="${KUBE:-kubectl} -n ${NS:-aletheia}"; make="${MAKE:-make} --no-print-directory"; wait="--timeout=${WAIT:-300}s"
state() { $k get deploy,sts,ds -o jsonpath='{range .items[*]}{.kind}/{.metadata.name} {.metadata.generation}{"\n"}{end}' | tr 'A-Z' 'a-z' | sort; }
before=$(state); names=$(cut -d' ' -f1 <<<"$before")
work=$(grep -E "^[a-z]+/${app:-:}\$" <<<"$names") || { echo "  ✗ APP='$app' is no workload here. One of:"; sed 's/^[a-z]*\//      /' <<<"$names" | sort; exit 2; }
file=$(grep -lE "^(  name: $app|metadata: *\{ *name: $app[ ,}].*)\$" k8s/0[3-8]*/*.yaml k8s/06-ai/layouts/*/*.yaml | head -1 || true)
case "$file" in
  k8s/08-*/cep-iris-bridge*) layer="bridge-resync" ;;
  k8s/03-*) layer="deploy-pipeline -o deploy-streaming" ;;
  k8s/04b-*) layer="deploy-search -o deploy-pipeline" ;;
  k8s/05-*) layer="deploy-flink -o deploy-search" ;;
  k8s/06-*) layer="ai-apply" ;;
  k8s/07-*) layer="deploy-feedback -o deploy-ai" ;;
  k8s/08-*) layer="deploy-hunts -o deploy-feedback" ;;
  *) layer="" ;;
esac
build() {
  $k get "$work" -o jsonpath='{.spec.template.spec.containers[*].image} {.spec.template.spec.initContainers[*].image}' | grep -q 'aletheia-soc/' || return 0
  echo "[rebuild] $app runs an image built here: build it and hand it to k3s"
  $make build-agents load-images
}
apply() {
  [ -n "$layer" ] || { echo "[rebuild] $app is only restarted: make up applies the manifests of its layer"; return 0; }
  echo "[rebuild] its manifests: make $layer"; $make $layer
}
restart() {
  case "$app" in
    iris-mcp|cep-iris-bridge) for w in iris-mcp cep-iris-bridge; do $k rollout restart "deploy/$w" && $k rollout status "deploy/$w" "$wait" || return 1; done; $make bridge-resync ;;
    *) $k rollout restart "$work" && $k rollout status "$work" "$wait" ;;
  esac
}
rc=0; { build && apply && restart; } || rc=1
others=$(comm -13 <(echo "$before") <(state) | cut -d' ' -f1 | grep -vx "$work" | paste -sd' ' - || true)
[ -z "$others" ] || echo "[rebuild] also changed or restarted: $others"
[ "$rc" = 1 ] || { echo "  ✓ $app is ready"; exit 0; }
echo "  ✗ $app was not brought back: the step above stopped. Its pods, last events and last lines:"
$k get pods | grep -E "^(NAME|$app)" || true
$k get events --sort-by=.lastTimestamp | grep "$app" | tail -8 || true
for p in $($k get pods -o name | grep -E "^pod/$app(-|\$)" || true); do echo "── $p"; $k logs "$p" --all-containers --tail=15 2>&1 || true; done
exit 1
