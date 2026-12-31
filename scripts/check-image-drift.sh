#!/usr/bin/env bash
set -uo pipefail

NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"
K8S_DIR="${K8S_DIR:-k8s}"
PREFIX="aletheia-soc/"
AI_LAYOUT="${AI_LAYOUT:-$(bash "$(dirname "$0")/site-env.sh" AI_LAYOUT)}"

RED=$'\033[31m'; YEL=$'\033[33m'; GRN=$'\033[32m'; OFF=$'\033[0m'
[ -t 1 ] || { RED=""; YEL=""; GRN=""; OFF=""; }

FINDINGS=0
CHECKED_WORKLOADS=0
CHECKED_PODS=0

command -v "$KUBE" >/dev/null || { echo "check-image-drift: $KUBE not found" >&2; exit 2; }
$KUBE get ns "$NS" >/dev/null 2>&1 || { echo "check-image-drift: namespace $NS unreachable" >&2; exit 2; }

echo "[images] namespace=$NS — comparing the cluster against $K8S_DIR/ and the local image store…"

_DRIFT_PY=$(cat <<'PY'
import glob, json, os, re, subprocess, sys

K8S_DIR, PREFIX, NS, KUBE, LAYOUT = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
KINDS = {"Deployment": "deploy", "StatefulSet": "sts", "DaemonSet": "ds",
         "Job": "job", "CronJob": "cronjob"}


def pod_spec(doc):
    """The PodSpec inside a workload, whichever kind it is. One definition, used for the manifest
    document and for the live object, so the two can never walk different shapes."""
    spec = doc.get("spec") or {}
    if doc.get("kind") == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    return ((spec.get("template") or {}).get("spec")) or {}


def pod_images(doc):
    """Every image a workload's pod runs — main AND init containers."""
    pod = pod_spec(doc)
    out = []
    for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
        img = str(c.get("image") or "")
        if img and "$" not in img:            # a templated ref is not a pin
            out.append(img)
    return out


# EVERY image, not just ours. Check B filtered on `aletheia-soc/` — so the half of the platform that
# is vendor software (Falco, Flink, Redpanda, ClickHouse, Wazuh, the Iceberg catalog) was
# outside the only check comparing the repo against the cluster. 2026-09-07: the DaemonSet pinned
# falco 0.44.1, the host's DKMS built that release's driver, and the pod ran an older Falco whose
# libscap wants an API-8 driver — 138 crash-loops over eleven hours, while a gate held the
# DaemonSet's pin against the DKMS script's pin, repo against repo, and passed.
declared = {}                                  # (kindshort, name) -> [images]
for f in sorted(glob.glob(f"{K8S_DIR}/**/*.yaml", recursive=True)):
    layout = re.search(r"/06-ai/layouts/([^/]+)/", f)
    if layout and layout.group(1) != LAYOUT:
        continue
    try:
        docs = list(__import__("yaml").safe_load_all(open(f)))
    except Exception:
        continue
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") not in KINDS:
            continue
        name = (d.get("metadata") or {}).get("name")
        imgs = pod_images(d)
        if name and imgs:
            declared.setdefault((KINDS[d["kind"]], name), []).extend(imgs)

checked = 0
for (kind, name), want in sorted(declared.items()):
    try:
        live_raw = subprocess.run([KUBE, "-n", NS, "get", f"{kind}/{name}", "-o", "json"],
                                  capture_output=True, text=True, timeout=30)
    except Exception:
        continue
    if live_raw.returncode != 0 or not live_raw.stdout.strip():
        continue                               # not deployed — Jobs/CronJobs may legitimately be absent
    try:
        live = pod_images(json.loads(live_raw.stdout))
    except Exception:
        continue
    checked += 1
    missing = [i for i in dict.fromkeys(want) if i not in live]
    if missing:
        print("DRIFT\t%s\t%s\t%s\t%s\t%s" % (
            kind, name, ",".join(missing), ",".join(live),
            "vendor" if any(not m.startswith(PREFIX) for m in missing) else "ours"))
print("CHECKED\t%d" % checked)
PY
)

while IFS=$'\t' read -r tag a b c d e; do
  case "$tag" in
    CHECKED) CHECKED_WORKLOADS="$a" ;;
    DRIFT)
      printf '  %sUNAPPLIED%s  %-13s %-28s manifest names %s\n' "$YEL" "$OFF" "$a" "$b" "$c"
      printf '               and no live container runs it. Live: %s\n' "$d"
      [ "${e:-}" = "vendor" ] && printf '               a VENDOR pin: re-apply the manifest, then confirm the pod'"'"'s image changed.\n'
      FINDINGS=$((FINDINGS+1)) ;;
  esac
done < <(python3 -c "$_DRIFT_PY" "$K8S_DIR" "$PREFIX" "$NS" "$KUBE" "$AI_LAYOUT")

save_config_digest() {
  docker save "$1" 2>/dev/null | tar -xO manifest.json 2>/dev/null \
    | sed -n 's/.*"Config":"\(blobs\/sha256\/\)\{0,1\}\([0-9a-f]\{64\}\)\(\.json\)\{0,1\}".*/\2/p' \
    | head -1
}

if command -v docker >/dev/null 2>&1; then
  RUNNING="$($KUBE -n "$NS" get pods --field-selector=status.phase=Running \
      -o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{$p := .metadata.name}}{{range .status.containerStatuses}}{{$p}} {{.image}} {{.imageID}}{{"\n"}}{{end}}{{range .status.initContainerStatuses}}{{$p}} {{.image}} {{.imageID}}{{"\n"}}{{end}}{{end}}{{end}}' 2>/dev/null)"
  for ref in $(printf '%s\n' "$RUNNING" | awk '{print $2}' | grep -F "$PREFIX" | sed 's|^docker.io/||' | sort -u); do
    docker image inspect "$ref" >/dev/null 2>&1 || continue   # not built here — nothing to compare
    cfg="$(save_config_digest "$ref")"
    if [ -z "$cfg" ]; then
      printf '  %s?%s          %-44s could not read its save-format config digest — skipped\n' "$YEL" "$OFF" "$ref"
      continue
    fi
    stale_pods="$(printf '%s\n' "$RUNNING" \
        | awk -v r="$ref" -v d="$cfg" '($2==r || $2=="docker.io/"r) && index($3,d)==0 {print $1}')"
    n="$(printf '%s' "$stale_pods" | grep -c . || true)"
    CHECKED_PODS=$((CHECKED_PODS+1))
    [ "$n" -eq 0 ] && continue
    printf '  %sSTALE%s      %-44s %s running pod(s) on an older build\n' "$RED" "$OFF" "$ref" "$n"
    printf '               e.g. %s\n' "$(printf '%s' "$stale_pods" | head -3 | tr '\n' ' ')"
    printf '               `make refresh-images` imports the local build and restarts them\n'
    printf '               (a StatefulSet is NOT auto-restarted there — it names the command)\n'
    FINDINGS=$((FINDINGS+1))
  done
else
  echo "  (docker not on this host — skipping the stale-build check; run this on the k3s node)"
fi

if [ "$CHECKED_WORKLOADS" -eq 0 ] && [ "$CHECKED_PODS" -eq 0 ]; then
  echo "  ⛔ compared nothing — no workload in $K8S_DIR/ matched a live object. Wrong namespace or wrong dir?" >&2
  exit 2
fi
if [ "$CHECKED_WORKLOADS" -eq 0 ]; then
  echo "  ⛔ check B compared NOTHING: no manifest image ref was extracted from $K8S_DIR/, so an" >&2
  echo "     unapplied manifest cannot have been detected. This is a fault in this script or in" >&2
  echo "     $K8S_DIR/, not a clean cluster." >&2
  exit 2
fi
if [ "$CHECKED_PODS" -eq 0 ] && command -v docker >/dev/null 2>&1; then
  echo "  ⛔ check A compared NOTHING: docker is present and no running pod image could be matched" >&2
  echo "     against a local build, so a STALE build cannot have been detected." >&2
  exit 2
fi

echo
if [ "$FINDINGS" -eq 0 ]; then
  printf '%s✓%s images match the repo — %d workload image ref(s) and %d running image digest(s) compared.\n' \
         "$GRN" "$OFF" "$CHECKED_WORKLOADS" "$CHECKED_PODS"
  printf '  IMAGES ONLY — a stale ConfigMap, securityContext or volumeMount looks identical here.\n'
  printf '  For the whole spec: kubectl diff -f k8s/\n'
  exit 0
fi
printf '%s✗%s %d drift finding(s) — compared %d workload image ref(s) and %d running image digest(s).\n' \
       "$RED" "$OFF" "$FINDINGS" "$CHECKED_WORKLOADS" "$CHECKED_PODS"
printf '  A drifted pod looks perfectly healthy; that is the whole point of this check.\n'
exit 1
