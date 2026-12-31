#!/usr/bin/env bash
# Aletheia SOC v0.1 — undo setup-host-net.sh.
#
# Flags:
#   --full       DESTRUCTIVE — undo everything setup-host-net.sh did:
#                stop + uninstall k3s (wipes etcd/TLS), remove the k3s-mgmt
#                dummy iface, remove Ceph's OSD volume and /var/lib/rook, and revert
#                Docker's default-address-pools when setup wrote them. Previews the live host state +
#                requires typing the hostname BEFORE any change (FORCE=1 skips).
#   --ceph-only  DESTRUCTIVE — remove only Ceph's host parts (OSD unit, LV aletheia-ceph,
#                loop device, OSD file, /var/lib/rook); `make ceph-reset` removes Ceph from
#                Kubernetes first. Same preview + hostname confirmation (FORCE=1 skips).
#   --list       With --full or --ceph-only: print that preview and stop, changing nothing. What the
#                confirmation of `make teardown-all` and `make ceph-reset` shows of this host.
# The host's firewall, installed packages and anything setup did not create are left alone.
#

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
step()  { echo -e "\n\033[0;34m══ $* ══\033[0m"; }
ok()    { echo -e "  ${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "  ${YELLOW}[WARN]${NC}  $*"; }
die()   { echo -e "  ${RED}[ERR]${NC}   $*"; exit 1; }

[[ $EUID -ne 0 ]] && die "Run with sudo/root"

MODE=""; LIST=""
for arg in "$@"; do
  case $arg in
    --full)      MODE="full" ;;
    --ceph-only) MODE="ceph" ;;
    --list)      LIST=1 ;;
    -h|--help)   sed -n '2,/^$/p' "$0" | grep -vE 'lab-only:|# release:'; exit 0 ;;
  esac
done
[[ -z "$MODE" ]] && die "Specify --full or --ceph-only"

OLLAMA_STORE="${OLLAMA_STORE:-/var/lib/aletheia}"   # in-cluster ollama model store (hostPath)
REPO="$(realpath "$(dirname "${BASH_SOURCE[0]}")/../..")"
CEPH_UNIT=/etc/systemd/system/aletheia-ceph-osd.service
CEPH_VG=aletheia-ceph
DOCKER_JSON=/etc/docker/daemon.json


docker_pools_undo() {
  python3 - "$DOCKER_JSON" "$REPO/infrastructure/scripts" <<'PY'
import glob, ipaddress, json, os, sys
path, here = sys.argv[1], sys.argv[2]
sys.path.insert(0, here)
from docker_pools import KEY, POOL_SIZE
from host_net_plan import cidrs, read_defines


def say(line):
    print(line)
    sys.exit(0)


try:
    cur = json.load(open(path, encoding="utf-8"))
except FileNotFoundError:
    say("absent")
except (OSError, ValueError) as e:
    say(f"manual {path} is not readable JSON ({e})")
if not isinstance(cur, dict) or KEY not in cur:
    say("absent")
try:
    dock = read_defines(open(os.path.join(here, "..", "network", "nftables.conf"), encoding="utf-8").read())
    ours = [{"base": str(ipaddress.ip_network(c)), "size": POOL_SIZE} for c in cidrs(dock["ALETHEIA_DOCK_NET"])]
except (OSError, KeyError, ValueError) as e:
    say(f"manual the address plan is not readable ({type(e).__name__}: {e})")
if cur[KEY] != ours:
    say(f"manual its {KEY} is not the one docker_pools.py writes")
rest = {k: v for k, v in cur.items() if k != KEY}
baks = sorted(glob.glob(glob.escape(os.path.realpath(path)) + ".bak-*"))
if not baks:
    say("remove-file" if not rest else f"manual no docker_pools.py backup of {path}")
try:
    same = json.load(open(baks[-1], encoding="utf-8")) == rest
except (OSError, ValueError):
    same = False
say(f"restore {baks[-1]}" if same else f"manual newest backup {baks[-1]} differs beyond {KEY}")
PY
}

if [[ "$MODE" == "full" || "$MODE" == "ceph" ]]; then
  echo ""
  if [[ "$MODE" == "ceph" ]]; then
  echo -e "${RED}--ceph-only is IRREVERSIBLE — it removes Ceph's data on this host.${NC}"
  else
  echo -e "${RED}--full is IRREVERSIBLE — it undoes everything setup-host made.${NC}"
  echo "  Current host state that will be removed:"
  if command -v k3s &>/dev/null || [[ -f /usr/local/bin/k3s-uninstall.sh ]]; then
    echo "    • k3s: INSTALLED  → stop + uninstall (WIPES etcd/TLS + ALL cluster state & PVC data)"
  else
    echo "    • k3s: not found"
  fi
  ip link show k3s-mgmt &>/dev/null 2>&1 \
    && echo "    • k3s-mgmt iface ($(ip -4 -o addr show k3s-mgmt 2>/dev/null | awk '{print $4}')): present → removed" \
    || echo "    • k3s-mgmt iface: absent"
  read -r pools_act pools_why < <(docker_pools_undo 2>/dev/null || true) || true
  case "${pools_act:-manual}" in
    absent)      echo "    • Docker default-address-pools: not set in $DOCKER_JSON" ;;
    restore)     echo "    • Docker default-address-pools (host-prereqs.sh): set → $DOCKER_JSON restored from $pools_why (Docker restart left to you)" ;;
    remove-file) echo "    • Docker default-address-pools (host-prereqs.sh): set → $DOCKER_JSON removed, docker_pools.py created it (Docker restart left to you)" ;;
    *)           echo "    • Docker default-address-pools: KEPT (${pools_why:-not measured}); by hand: delete the \"default-address-pools\" key from $DOCKER_JSON, then sudo systemctl restart docker" ;;
  esac
  { [[ -f /etc/sysctl.d/99-aletheia-lab.conf ]] || [[ -f /etc/modules-load.d/k3s.conf ]]; } \
    && echo "    • sysctl.d/99-aletheia-lab.conf + modules-load.d/k3s.conf: present → removed" \
    || echo "    • sysctl + modules-load drop-ins: absent"
  { [[ -d "$OLLAMA_STORE/ollama-local" ]] || [[ -d "$OLLAMA_STORE/ollama-heavy" ]]; } \
    && echo "    • ollama lane key directories ($OLLAMA_STORE/ollama-{local,heavy}, $(du -shc "$OLLAMA_STORE"/ollama-local "$OLLAMA_STORE"/ollama-heavy 2>/dev/null | tail -1 | cut -f1)): present → removed (shared $OLLAMA_STORE/ollama-models preserved unless PURGE_OLLAMA_MODELS=1)" \
    || echo "    • ollama lane key directories ($OLLAMA_STORE/ollama-{local,heavy}): absent"
  if [[ "${PURGE_OLLAMA_MODELS:-0}" == "1" && -d "$OLLAMA_STORE/ollama-models" ]]; then
    echo "    • ollama shared model weights ($OLLAMA_STORE/ollama-models, $(du -sh "$OLLAMA_STORE/ollama-models" 2>/dev/null | cut -f1)): present → removed (PURGE_OLLAMA_MODELS=1)"
  fi
  fi
  CEPH_OSD_FILE=$(bash "$REPO/scripts/site-env.sh" CEPH_OSD_FILE) || die "CEPH_OSD_FILE could not be read from the site file"
  CEPH_OSD_FILE=${CEPH_OSD_FILE:-/var/lib/aletheia/ceph/osd0.img}
  [[ "$CEPH_OSD_FILE" = /* ]] || die "CEPH_OSD_FILE must be an absolute path: $CEPH_OSD_FILE"
  CEPH_LOOPS=$( { [[ -f "$CEPH_OSD_FILE" ]] && losetup -j "$CEPH_OSD_FILE" | cut -d: -f1 | tr '\n' ' '; } 2>/dev/null || true)
  ceph=()
  [[ -f "$CEPH_UNIT" ]] && ceph+=("unit aletheia-ceph-osd.service: present → stopped, disabled, removed")
  vgs "$CEPH_VG" &>/dev/null && ceph+=("LVM volume group $CEPH_VG (LV osd0): present → deactivated + removed")
  [[ -n "$CEPH_LOOPS" ]] && ceph+=("loop device(s) ${CEPH_LOOPS% } on the OSD file: attached → detached")
  [[ -f "$CEPH_OSD_FILE" ]] && ceph+=("OSD file $CEPH_OSD_FILE ($(du -h "$CEPH_OSD_FILE" 2>/dev/null | cut -f1 || true)): present → removed,
        with every object Ceph holds, soc-vault included")
  [[ -d /var/lib/rook ]] && ceph+=("/var/lib/rook (Ceph's mon store and config): present → removed")
  if [[ ${#ceph[@]} -gt 0 ]]; then
    printf '    • Ceph %s\n' "${ceph[@]}"
  else
    echo "    • Ceph OSD volume and /var/lib/rook: absent"
  fi
  if [[ "$MODE" == "ceph" ]]; then
  echo -e "  ${GREEN}KEEPS:${NC} k3s and everything else on this host."
  else
  echo -e "  ${GREEN}KEEPS:${NC} installed packages, anything outside setup-host's scope."
  fi
  echo ""
  [[ -z "$LIST" ]] || exit 0
  if [[ "${FORCE:-}" != "1" ]]; then
    HN="$(hostname)"
    read -r -p "Type this host's name '$HN' to confirm PERMANENT teardown (Ctrl-C aborts): " CONFIRM
    [[ "$CONFIRM" == "$HN" ]] || die "Aborted — nothing removed."
  fi
fi

if [[ "$MODE" != "ceph" ]]; then
step "Uninstalling k3s"
if [[ -f /usr/local/bin/k3s-uninstall.sh ]]; then
  /usr/local/bin/k3s-uninstall.sh 2>/dev/null || true
  ok "k3s-uninstall.sh done"
else
  systemctl disable --now k3s 2>/dev/null || true
  ok "k3s service disabled (uninstall script not found — binary/state may remain)"
fi

fi
step "Removing Ceph's host parts (OSD volume, /var/lib/rook)"
remove_ceph() {
  if pgrep -x 'ceph-(osd|mon|mgr)|radosgw' >/dev/null; then
    warn "a Ceph daemon (ceph-osd, -mon, -mgr or radosgw) still runs: Ceph's host parts KEPT; stop it, rerun"
    return 1
  fi
  if [[ -f "$CEPH_UNIT" ]]; then
    systemctl disable --now aletheia-ceph-osd.service >/dev/null 2>&1 || true
    rm -f "$CEPH_UNIT" && systemctl daemon-reload
    ok "unit aletheia-ceph-osd.service stopped, disabled, removed"
  fi
  if vgs "$CEPH_VG" &>/dev/null; then
    vgchange -an "$CEPH_VG" >/dev/null && vgremove -f "$CEPH_VG" >/dev/null || {
      warn "volume group $CEPH_VG could not be removed — the OSD file and /var/lib/rook KEPT (lvs $CEPH_VG)"; return 1; }
    ok "volume group $CEPH_VG removed"
  fi
  bash "$REPO/infrastructure/scripts/ceph-osd-volume.sh" --clear-stale || {
    warn "the device mapper still maps $CEPH_VG — the OSD file and /var/lib/rook KEPT (dmsetup ls)"; return 1; }
  local d
  for d in $(losetup -j "$CEPH_OSD_FILE" 2>/dev/null | cut -d: -f1); do
    losetup -d "$d" || { warn "loop device $d could not be detached — the OSD file and /var/lib/rook KEPT"; return 1; }
    ok "loop device $d detached"
  done
  if [[ -f "$CEPH_OSD_FILE" ]]; then
    rm -f "$CEPH_OSD_FILE"
    rmdir "$(dirname "$CEPH_OSD_FILE")" 2>/dev/null || true   # only if now empty
    ok "OSD file $CEPH_OSD_FILE removed"
  fi
  if [[ -d /var/lib/rook ]]; then
    rm -rf /var/lib/rook
    ok "/var/lib/rook removed"
  fi
  ok "no Ceph host part left"
}
CEPH_LEFT=0; remove_ceph || CEPH_LEFT=1
if [[ "$MODE" == "ceph" ]]; then
  [[ $CEPH_LEFT == 0 ]] || die "Ceph's host parts were kept (above) — setup-host would find the old OSD"
  echo ""
  ok "Ceph-only teardown complete — sudo make setup-host recreates the OSD at CEPH_OSD_SIZE."
  exit 0
fi

step "Removing k3s-mgmt dummy interface"
rm -f /etc/systemd/network/20-k3s-mgmt.netdev /etc/systemd/network/20-k3s-mgmt.network
networkctl reload 2>/dev/null || systemctl restart systemd-networkd 2>/dev/null || true
sed -i '/aletheia\.local/d' /etc/hosts
ok "k3s-mgmt removed"


step "Removing sysctl + modules-load drop-ins (setup-host-net.sh artifacts)"
rm -f /etc/sysctl.d/99-aletheia-lab.conf /etc/modules-load.d/k3s.conf
sysctl --system >/dev/null 2>&1 || true
ok "sysctl.d/99-aletheia-lab.conf + modules-load.d/k3s.conf removed (tunables revert on reload/reboot)"

step "Reverting Docker default-address-pools (host-prereqs.sh)"
read -r pools_act pools_why < <(docker_pools_undo 2>/dev/null || true) || true
case "${pools_act:-manual}" in
  absent)      ok "default-address-pools not set in $DOCKER_JSON" ;;
  restore)     cp -p "$pools_why" "$(realpath "$DOCKER_JSON")" \
                 && ok "$DOCKER_JSON restored from $pools_why; applies at the next: sudo systemctl restart docker" \
                 || warn "$DOCKER_JSON could not be restored from $pools_why" ;;
  remove-file) rm -f "$DOCKER_JSON" \
                 && ok "$DOCKER_JSON removed (docker_pools.py created it); applies at the next: sudo systemctl restart docker" ;;
  *)           warn "default-address-pools KEPT (${pools_why:-not measured}); by hand: delete the \"default-address-pools\" key from $DOCKER_JSON, then sudo systemctl restart docker" ;;
esac

step "Removing per-lane ollama key state (shared model store preserved by default)"
if [[ -d "$OLLAMA_STORE/ollama-local" || -d "$OLLAMA_STORE/ollama-heavy" ]]; then
  du -shc "$OLLAMA_STORE"/ollama-local "$OLLAMA_STORE"/ollama-heavy 2>/dev/null | tail -1 | sed 's/^/    freeing /' || true
  rm -rf "$OLLAMA_STORE/ollama-local" "$OLLAMA_STORE/ollama-heavy"
  ok "ollama lane key state removed from $OLLAMA_STORE"
else
  ok "no per-lane ollama key state under $OLLAMA_STORE"
fi
if [[ "${PURGE_OLLAMA_MODELS:-0}" == "1" && -d "$OLLAMA_STORE/ollama-models" ]]; then
  rm -rf "$OLLAMA_STORE/ollama-models"
  ok "shared model weights removed from $OLLAMA_STORE/ollama-models (PURGE_OLLAMA_MODELS=1)"
elif [[ -d "$OLLAMA_STORE/ollama-models" ]]; then
  ok "shared model weights preserved in $OLLAMA_STORE/ollama-models (set PURGE_OLLAMA_MODELS=1 to delete)"
fi
rmdir "$OLLAMA_STORE" 2>/dev/null || true   # only if now empty

echo ""
ok "Full teardown complete. Re-provision with: sudo make setup-host"
