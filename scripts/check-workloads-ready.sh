#!/usr/bin/env bash
set -uo pipefail

NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"
K8S_DIR="${K8S_DIR:-k8s}"
PER="${WORKLOAD_READY_TIMEOUT:-120s}"
AI_LAYOUT="${AI_LAYOUT:-$(bash "$(dirname "$0")/site-env.sh" AI_LAYOUT)}"

WORKLOADS=$(python3 - "$K8S_DIR" "$NS" "$AI_LAYOUT" <<'PY'
import glob, re, sys, yaml
KINDS = {"Deployment": "deploy", "StatefulSet": "sts", "DaemonSet": "ds"}
default_ns = sys.argv[2]
out = set()
for f in sorted(glob.glob(f"{sys.argv[1]}/**/*.yaml", recursive=True)):
    layout = re.search(r"/06-ai/layouts/([^/]+)/", f)
    if layout and layout.group(1) != sys.argv[3]:
        continue
    try:
        docs = list(yaml.safe_load_all(open(f)))
    except Exception:
        continue
    for d in docs:
        if isinstance(d, dict) and d.get("kind") in KINDS:
            md = d.get("metadata") or {}
            name = md.get("name")
            if name:
                # The manifest's own namespace, not the deploy's. A workload the deploy applies into
                # kube-system is still the deploy's to answer for.
                out.add(f'{md.get("namespace") or default_ns} {KINDS[d["kind"]]}/{name}')
print("\n".join(sorted(out)))
PY
)

if [ -z "${WORKLOADS//[[:space:]]/}" ]; then
  echo "  ⛔ no Deployment/StatefulSet/DaemonSet found in $K8S_DIR/ — this check has no subject," >&2
  echo "     which is NOT a pass. Wrong directory, or the manifests moved." >&2
  exit 2
fi

n=0; bad=0; absent=0
while read -r ns w; do
  [ -n "${w:-}" ] || continue
  if ! $KUBE -n "$ns" get "$w" >/dev/null 2>&1; then
    echo "  ⚠ $ns/$w is in $K8S_DIR/ and has NO live object — never applied, or deleted"
    absent=$((absent+1)); continue
  fi
  n=$((n+1))
  if ! out=$($KUBE -n "$ns" rollout status "$w" --timeout="$PER" 2>&1); then
    echo "  ✗ $ns/$w did not become Ready within $PER"
    printf '%s\n' "$out" | tail -2 | sed 's/^/      /'
    bad=$((bad+1))
  fi
done <<< "$WORKLOADS"

if [ "$n" -eq 0 ]; then
  echo "  ⛔ compared NOTHING — every workload in $K8S_DIR/ is absent from the cluster." >&2
  echo "     Wrong context, or nothing is deployed. Not a pass." >&2
  exit 2
fi
if [ "$bad" -gt 0 ] || [ "$absent" -gt 0 ]; then
  echo "  ✗ verify-deploy FAILED — $bad of $n workload(s) not Ready, $absent never applied."
  exit 1
fi
echo "✅ verify-deploy passed — all $n workload(s) in $K8S_DIR/ are Ready (derived, not a typed list)."
