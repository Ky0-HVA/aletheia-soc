#!/usr/bin/env bash
set -uo pipefail

CTR="k3s ctr -n k8s.io images pull"

IMAGES=(
  docker.io/library/busybox:1.37
  docker.io/curlimages/curl:8.23.0
  docker.io/library/nginx:1.30.7-alpine
  docker.io/library/postgres:17.12-alpine
  docker.io/library/postgres:17.12-alpine
  docker.redpanda.com/redpandadata/redpanda:v26.2.7
  docker.io/timberio/vector:0.58.0-distroless-libc
  docker.io/timberio/vector:0.58.0-debian
  docker.io/clickhouse/clickhouse-server:26.8.40.7
  docker.io/library/flink:2.2.1-java17
  docker.io/ollama/ollama:0.40.16
  docker.io/qdrant/qdrant:v1.19.2
  docker.io/library/redis:7.4.12-alpine
  docker.io/falcosecurity/falco:0.45.2
  docker.io/amazon/aws-cli:2.41.1
  docker.io/4km3/dnsmasq:2.90-r3
  nvcr.io/nvidia/k8s-device-plugin:v0.20.2
)

IMAGES+=(
  quay.io/ceph/ceph:v20.2.5
  docker.io/rook/ceph:v1.21.2
  quay.io/cephcsi/ceph-csi-operator:v1.1.0
)

BUILD_BASES=(
  python:3.11.18-slim
  ghcr.io/dfir-iris/iriswebapp_app:v2.4.29
  apache/iceberg-rest-fixture:1.10.1
  alpine/k8s:1.34.13
  falcosecurity/falco-driver-loader:0.45.2
  maven:3.9.11-eclipse-temurin-17
  nvidia/cuda:13.0.2-devel-ubuntu24.04
  nvidia/cuda:13.0.2-runtime-ubuntu24.04
)

needed_bases() {
  if [ -n "${DOCKER_BASES:-}" ]; then printf '%s\n' $DOCKER_BASES; return; fi
  local img layout=${AI_LAYOUT:-$(bash "$(dirname "$0")/site-env.sh" AI_LAYOUT 2>/dev/null || echo single)}
  for img in "${BUILD_BASES[@]}"; do
    case $img in
      nvidia/cuda:*) [ "$layout" = dual-basalt ] || [ "${PREPULL_ALL:-0}" = 1 ] || continue ;;
      maven:*) ! bash "$(dirname "$0")/flink-jar.sh" --host-maven || [ "${PREPULL_ALL:-0}" = 1 ] || continue ;;
    esac
    echo "$img"
  done
}
if [ "${1:-}" = "--bases" ]; then needed_bases; exit 0; fi
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }

have_ctr() {
  local out
  out=$(k3s ctr -n k8s.io images check "name==$1" 2>/dev/null) || return 1
  grep -qw complete <<<"$out"
}
have_docker() { docker image inspect "$1" >/dev/null 2>&1; }

if command -v k3s >/dev/null 2>&1; then
  bash "$(dirname "$0")/kubelet-disk-room.sh"
  case $? in
    0) ;;
    1) echo "⏹ nothing pulled — the kubelet would delete it again"; exit 1 ;;
    *) echo "⏹ nothing pulled — the kubelet's disk floor could not be read"; exit 1 ;;
  esac
fi

fail=()
kept=0
for img in "${IMAGES[@]}"; do
  if [ "${PREPULL_REFRESH:-}" != 1 ] && have_ctr "$img"; then echo "── present $img"; kept=$((kept + 1)); continue; fi
  echo "── pulling $img"
  ok=0
  for attempt in 1 2 3; do
    if $CTR "$img"; then ok=1; break; fi
    echo "   retry $attempt/3…"; sleep 5
  done
  [ "$ok" -eq 1 ] || fail+=("$img")
done

if command -v docker >/dev/null 2>&1; then
  for img in $(needed_bases); do
    if [ "${PREPULL_REFRESH:-}" != 1 ] && have_docker "$img"; then echo "── present $img (docker store)"; kept=$((kept + 1)); continue; fi
    echo "── pulling $img (docker store — 'docker build' cannot read containerd)"
    ok=0
    for attempt in 1 2 3; do
      if docker pull "$img"; then ok=1; break; fi
      echo "   retry $attempt/3…"; sleep 5
    done
    [ "$ok" -eq 1 ] || fail+=("$img (docker store)")
  done
else
  echo "⚠ docker is not on this host, so the ${#BUILD_BASES[@]} build base(s) were NOT seeded."
  echo "  That is fine on a node that only RUNS images. On the node that builds them,"
  echo "  \`make build-agents\` will fail at \`FROM\` with no egress."
fi

echo
if [ "${#fail[@]}" -eq 0 ]; then
  echo "✅ all ${#IMAGES[@]} images present in k3s containerd (k8s.io); $kept were there already and not pulled"
else
  echo "❌ failed after retries (${#fail[@]}):"
  printf '   %s\n' "${fail[@]}"
  echo "   (check network / registry reachability, then re-run — it is idempotent)"
fi

cat <<'EOF'

──────────────────────────────────────────────────────────────────────────────
OLLAMA MODELS — GB-scale, NOT containerd, and never downloaded by a pod: the lanes
have no public egress. Their init container only checks the store and refuses to
start a lane whose model is absent, which the verify-deploy gate then reports.

Both pods mount ONE model store from a hostPath (NOT a PVC → survives teardown-all).
Fill it once, with VISIBLE progress, in ONE command (`make up` runs it itself while a
declared model is absent):

  make ollama-pull     # → /var/lib/aletheia/ollama-models

Kira's backup lane exists only where k8s/00-base/site.env declares LLM_BACKUP_URL, and it
serves from its own host's store: `make ollama-pull` names the models that host needs,
`make ollama-status` checks it serves them.
EOF
[ "${#fail[@]}" -eq 0 ]
