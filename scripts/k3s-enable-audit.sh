#!/usr/bin/env bash
set -euo pipefail
UNIT=/etc/systemd/system/k3s.service
POLICY=/var/lib/rancher/k3s/server/audit-policy.yaml
LOGDIR=/var/log/kubernetes
REPO_POLICY="$(cd "$(dirname "$0")/.." && pwd)/config/k3s-audit-policy.yaml"

[ "$(id -u)" -eq 0 ] || { echo "must run as root (sudo make k3s-enable-audit)"; exit 1; }
[ -f "$UNIT" ] || { echo "no $UNIT — is k3s installed via the official script?"; exit 1; }
[ -f "$REPO_POLICY" ] || { echo "policy not found: $REPO_POLICY"; exit 1; }

CONF=/etc/rancher/k3s/config.yaml
CONF_POLICY=""
[ -f "$CONF" ] && CONF_POLICY=$(sed -n "s/.*audit-policy-file=\([^\"' ]*\).*/\1/p" "$CONF" | head -1)
if [ -n "$CONF_POLICY" ]; then
  echo "[audit] enabled in $CONF — refreshing $CONF_POLICY only"
  install -D -m 0600 "$REPO_POLICY" "$CONF_POLICY"
  systemctl restart k3s
  echo "[audit] policy refreshed + k3s restarted ✓"
  exit 0
fi
if grep -q "audit-log-path" "$UNIT"; then
  echo "[audit] already enabled in $UNIT — refreshing the policy file only"
  install -D -m 0600 "$REPO_POLICY" "$POLICY"
  systemctl restart k3s
  echo "[audit] policy refreshed + k3s restarted ✓"
  exit 0
fi

echo "[audit] installing policy → $POLICY"
install -D -m 0600 "$REPO_POLICY" "$POLICY"
install -d -m 0755 "$LOGDIR"

BAK="$UNIT.bak-$(date +%s)"
cp -a "$UNIT" "$BAK"
echo "[audit] backup: $BAK"

python3 - "$UNIT" "$POLICY" "$LOGDIR" <<'PY'
import re, sys
unit, policy, logdir = sys.argv[1], sys.argv[2], sys.argv[3]
t = open(unit).read()
flags = "".join(f"        '--kube-apiserver-arg={a}' \\\n" for a in (
    f"audit-policy-file={policy}",
    f"audit-log-path={logdir}/audit.log",
    "audit-log-maxage=7", "audit-log-maxbackup=5", "audit-log-maxsize=100"))
new, n = re.subn(r"(?m)^(\s*)(['\"]?)server\2\s*\\\n", lambda m: m.group(0) + flags, t, count=1)
if n != 1:
    sys.exit("could not find the `server \\` line in the unit — refusing to guess; edit it by hand")
open(unit, "w").write(new)
print(f"[audit] patched {unit}")
PY

systemctl daemon-reload
systemctl restart k3s
echo "[audit] k3s restarted. Confirm with:"
echo "  sudo ls -l $LOGDIR/audit.log && sudo tail -1 $LOGDIR/audit.log"
echo "  revert:  sudo cp -a $BAK $UNIT && sudo systemctl daemon-reload && sudo systemctl restart k3s"
