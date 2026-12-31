#!/usr/bin/env bash
set -uo pipefail

KUBE="${KUBECTL:-kubectl}"; NS="${NS:-aletheia}"
LANES="ollama-local ollama-heavy"
LABEL="aletheia.io/model-egress"
k() { $KUBE -n "$NS" --request-timeout=15s "$@"; }   # stdin stays the pipe for apply; nothing here prompts
refuse() { echo "  ✗ model-egress: $*"; exit 2; }

command -v "${KUBE%% *}" >/dev/null 2>&1 || refuse "kubectl not found (KUBECTL=${KUBE}): the switch state is UNKNOWN, nothing changed"

open_list() {
  k get networkpolicy -l "${LABEL}=open" -o \
    jsonpath='{range .items[*]}{.metadata.labels.aletheia\.io/model-egress-lane}{"\t"}{.metadata.annotations.aletheia\.io/opened-at}{"\n"}{end}'
}

render() {  # $1 lane, $2 opened-at (UTC)
  cat <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: model-egress-$1
  namespace: ${NS}
  labels: { ${LABEL}: open, ${LABEL}-lane: $1 }
  annotations: { aletheia.io/opened-at: "$2" }
spec:
  podSelector: { matchLabels: { app: $1 } }
  policyTypes: [Egress]
  egress:
  - to:
    - ipBlock: { cidr: 0.0.0.0/0, except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10] }
    ports: [{ protocol: TCP, port: 443 }]
EOF
}

case "${1:-}" in
  open)
    lane="${2:-}"
    case "$lane" in ollama-local|ollama-heavy) ;;
      *) refuse "name exactly one lane: LANE=ollama-local or LANE=ollama-heavy (got '${lane}')" ;; esac
    open_list >/dev/null 2>&1 || refuse "the cluster cannot be read (namespace ${NS}): nothing opened"
    layout=n/a
    if [ "$lane" = ollama-heavy ]; then
      layout=$(k get deploy ollama-heavy -o jsonpath='{.metadata.labels.aletheia\.io/ai-layout}' 2>/dev/null)
      [ -n "$layout" ] || layout=UNKNOWN
      if [ "$layout" = dual-basalt ]; then
        echo "  ⚠ layout dual-basalt: ollama-heavy runs the third-party Basalt engine, which sees customer log lines; this gives it a public route."
      elif [ "$layout" = UNKNOWN ]; then
        echo "  ⚠ the AI layout of ollama-heavy is UNKNOWN (deployment or its label unreadable); opening anyway."
      fi
    fi
    out=$(render "$lane" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | k apply -f - 2>&1) \
      || refuse "kubectl apply failed: ${out}"
    echo "  ✅ model egress OPEN for ${lane}: TCP 443 to public addresses (policy model-egress-${lane})."
    if [ "$layout" != dual-basalt ] && [ "$layout" != UNKNOWN ]; then
      echo "      download, e.g.: kubectl -n ${NS} exec deploy/${lane} -- ollama pull <small-model>"
    fi
    echo "      close it after: make model-egress-close" ;;
  close)
    out=$(k delete networkpolicy -l "${LABEL}=open" --ignore-not-found 2>&1) \
      || refuse "the cluster cannot be read, the switch state is UNKNOWN: ${out}"
    echo "  ✅ model egress CLOSED: no switch policy remains${out:+ (${out//$'\n'/; })}." ;;
  status)
    if ! rows=$(open_list 2>/dev/null); then
      for lane in $LANES; do echo "  ? ${lane}: model egress UNKNOWN (the cluster cannot be read)"; done
      exit 2
    fi
    for lane in $LANES; do
      since=$(printf '%s\n' "$rows" | awk -F'\t' -v l="$lane" '$1==l{print $2; exit}')
      if printf '%s\n' "$rows" | awk -F'\t' -v l="$lane" '$1==l{f=1} END{exit !f}'; then
        echo "  ⚠ ${lane}: model egress OPEN since ${since:-unknown time} — close: make model-egress-close"
      else
        echo "  ${lane}: model egress closed"
      fi
    done ;;
  *) refuse "usage: model-egress.sh open <ollama-local|ollama-heavy> | close | status" ;;
esac
exit 0
