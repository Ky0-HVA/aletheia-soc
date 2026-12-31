#!/usr/bin/env bash
set -uo pipefail
NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"

MIN_LEN="${MIN_LEN:-8}"

echo "[scan] namespace=$NS — reading secret values (never printed)…"
NAMES=(); VALUES=()   # assigned: `declare -a` alone leaves them unset, and `set -u` then stops at ${#VALUES[@]}
while read -r sname; do
  [ -z "$sname" ] && continue
  while read -r k; do
    [ -z "$k" ] && continue
    v=$($KUBE -n "$NS" get secret "$sname" -o jsonpath="{.data.$k}" 2>/dev/null | base64 -d 2>/dev/null)
    case "$k" in username|*-user|user) continue ;; esac      # identities are not secrets
    [ "${#v}" -lt "$MIN_LEN" ] && continue
    NAMES+=("$sname/$k"); VALUES+=("$v")
  done < <($KUBE -n "$NS" get secret "$sname" -o go-template='{{range $k,$v := .data}}{{$k}}{{"\n"}}{{end}}' 2>/dev/null)
done < <($KUBE -n "$NS" get secrets -o custom-columns=:metadata.name --no-headers 2>/dev/null | grep -v '^$')

echo "[scan] ${#VALUES[@]} secret value(s) in scope; scanning every container log…"
FOUND=0
SCANNED=0
TMPLOG=$(mktemp)
trap 'rm -f "$TMPLOG"' EXIT
while read -r pod; do
  [ -z "$pod" ] && continue
  while read -r c; do
    [ -z "$c" ] && continue
    : > "$TMPLOG"
    $KUBE -n "$NS" logs "$pod" -c "$c" --tail=-1 > "$TMPLOG" 2>/dev/null || continue
    [ -s "$TMPLOG" ] || continue
    SCANNED=$((SCANNED+1))
    for i in "${!VALUES[@]}"; do
      if printf '%s\n' "${VALUES[$i]}" | grep -qFf - "$TMPLOG"; then
        n=$(printf '%s\n' "${VALUES[$i]}" | grep -cFf - "$TMPLOG")
        echo "  ⛔ LEAK  pod/$pod  container=$c  secret=${NAMES[$i]}  occurrences=$n"
        FOUND=$((FOUND+1))
      fi
    done
  done < <($KUBE -n "$NS" get pod "$pod" -o jsonpath='{range .spec.containers[*]}{.name}{"\n"}{end}' 2>/dev/null)
done < <($KUBE -n "$NS" get pods -o custom-columns=:metadata.name --no-headers 2>/dev/null | grep -v '^$')

echo
if [ "$SCANNED" -eq 0 ]; then
  echo "[scan] FAILED — read 0 container logs. Not a clean result: nothing was scanned."
  exit 2
fi
if [ "${#VALUES[@]}" -eq 0 ]; then
  echo "[scan] FAILED — 0 secret values in scope (can this context read secrets in $NS?)."
  exit 2
fi
if [ "$FOUND" -eq 0 ]; then
  echo "[scan] scanned $SCANNED container log(s) against ${#VALUES[@]} secret value(s)"
  echo "[scan] no pod log contains a live secret value ✓"
else
  echo "[scan] $FOUND leak(s) across $SCANNED container log(s). A value in a pod log is readable by anyone with \`kubectl logs\`,"
  echo "       which is usually a wider group than those who can read the Secret itself."
  exit 1
fi
