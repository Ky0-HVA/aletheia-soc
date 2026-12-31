#!/usr/bin/env bash
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
floor=$(bash "$here/site-env.sh" KUBELET_DISK_FREE_MIN) || exit 2
reclaim=$(bash "$here/site-env.sh" KUBELET_DISK_RECLAIM) || exit 2
for v in "$floor" "$reclaim"; do
  [[ "$v" =~ ^[0-9]+(Ki|Mi|Gi|Ti)$ ]] || { echo "  ✗ KUBELET_DISK_FREE_MIN/KUBELET_DISK_RECLAIM must read like 50Gi, not '$v'"; exit 2; }
done
need=$(( $(numfmt --from=iec-i "$floor") + $(numfmt --from=iec-i "$reclaim") ))
h() { numfmt --to=iec-i --suffix=B "$1"; }

data_dir=$(awk -F': *' '/^data-dir:/{print $2; exit}' /etc/rancher/k3s/config.yaml 2>/dev/null \
           | sed 's/[[:space:]]*#.*//' | tr -d "\"'")
existing() { local p=$1; while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done; echo "$p"; }

rc=0
for dir in "${data_dir:-/var/lib/rancher/k3s}" /var/lib/kubelet; do
  at=$(existing "$dir")
  free=$(df -B1 --output=avail "$at" 2>/dev/null | tail -1 | tr -d ' ')
  [[ "$free" =~ ^[0-9]+$ ]] || { echo "  ✗ free space of $at could not be read"; exit 2; }
  if [ "$free" -ge "$need" ]; then
    echo "  ✓ $dir: $(h "$free") free — the kubelet deletes images only below $floor"
  else
    echo "  ✗ $dir: $(h "$free") free, under the kubelet's floor $floor plus one clean-up ($reclaim): an image"
    echo "      pulled now is deleted before anything uses it. Free space on that filesystem, or lower"
    echo "      KUBELET_DISK_FREE_MIN in the site file and re-run sudo make setup-host."
    rc=1
  fi
done
exit $rc
