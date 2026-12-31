#!/usr/bin/env bash
# Aletheia SOC v0.1 — host setup for Arch Linux and Ubuntu (detected from /etc/os-release).
#
# Provisions the host so `make deploy-all` in the project root will
# successfully bring up the full Aletheia SOC stack:
#
#   0. Prerequisites, per distribution: base packages, Docker, the NVIDIA open driver
#      (reboot after a first install), nvidia-container-toolkit, DKMS + kernel headers, Helm
#   1. Pre-flight checks (commands, GPU, hostname, Docker subnet conflict)
#   2. Kernel modules (br_netfilter, overlay, nf_conntrack)
#   3. sysctl (ip_forward, bridge-nf-call, rp_filter, nf_conntrack_max,
#              kernel panic settings for protect-kernel-defaults)
#   4. k3s-mgmt dummy interface (K3S_MGMT_ADDR) — stable control-plane IP  (HOST_K3S_MGMT=1)
#   7. k3s install + config (audit-policy, hardening, secrets-encryption)
#   8. GPU runtime (NVIDIA toolkit + containerd template) — auto-skip
#                  if nvidia-smi absent
#  8b. Falco kernel driver (kmod, built by DKMS) — the Falco DaemonSet
#                  CrashLoops without it. NOT eBPF: this kernel's verifier
#                  rejects Falco's modern_ebpf probe. Non-fatal.
#
# The optional parts (HOST_*) are read from the site file (scripts/site-env.sh; all 0 in site.env.example).
#
# Flags:
#   (none)       Base setup (modules + sysctl + k3s), plus the optional parts the site file turns on.
#   --fix-net    Recover after a NIC swap / IP change: re-assert the stable
#                k3s-mgmt IP (K3S_MGMT_ADDR, where the site file turns it on), restart k3s
#                (flannel/kube-proxy/CoreDNS re-bind) + reschedule pods stranded by
#                the blip. No etcd wipe, no driver change.
#   --prereqs    Step 0 only: install what the platform needs, change no network setting
#
# Exit 3: a new NVIDIA driver was installed; reboot, then run it again.
# Idempotent: re-runnable on a partially-deployed host.

set -euo pipefail

LOG="/tmp/aletheia-setup-$(date +%F_%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
REBOOT_PENDING=false
FILLED=""   # this run's own temporary folder, never one the caller's environment names: the trap removes it as root
trap '_rc=$?; rm -rf "$FILLED"; echo "[LOG] Full log: $LOG"
if [[ $_rc -eq 3 ]] && ! $REBOOT_PENDING; then
  echo "  [ERR]   a command failed with its own exit status 3 — not a reboot request; the output above names it"; exit 1
fi' EXIT

if [[ -n "${ALETHEIA_OPERATOR:-}" && "${ALETHEIA_OPERATOR}" != "root" ]]; then
  SUDO_USER="$ALETHEIA_OPERATOR"
elif _real_user=$(logname 2>/dev/null) && [[ -n "$_real_user" && "$_real_user" != "root" ]]; then
  SUDO_USER="$_real_user"
fi
export SUDO_USER

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; NC='\033[0m'
step()  { echo -e "\n${BLUE}══ $* ══${NC}"; }
ok()    { echo -e "  ${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "  ${YELLOW}[WARN]${NC}  $*"; }
info()  { echo -e "  ${BLUE}[INFO]${NC}  $*"; }
die()   { echo -e "  ${RED}[ERR]${NC}   $*"; exit 1; }
WARNINGS=()

[[ $EUID -ne 0 ]] && die "Run with sudo/root"

RESET_ETCD=false; FIX_NET=false; PREREQS_ONLY=false
for arg in "$@"; do
  case $arg in
    --fix-net)  FIX_NET=true ;;
    --reset)    RESET_ETCD=true ;;
    --prereqs)  PREREQS_ONLY=true ;;
    -h|--help)
      sed -n '2,/^# Idempotent/p' "$0" | grep -vE 'lab-only:|# release:'; exit 0 ;;
  esac
done
if $PREREQS_ONLY && { $FIX_NET || $RESET_ETCD; }; then
  die "--prereqs cannot be combined with --fix-net or --reset"
fi

. "$(dirname "${BASH_SOURCE[0]}")/../../hardening/os/host-os.sh"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(realpath "$SCRIPT_DIR/../..")"
NET_DIR="$REPO/infrastructure/network"
NFT_SRC="$NET_DIR/nftables.conf"
K3S_VERSION="v1.34.13+k3s1"
K3S_CFG_REF="$REPO/infrastructure/k3s-config.yaml"
K3S_OVERRIDE_REF="$REPO/infrastructure/k3s-override.conf"
AUDIT_SRC="$REPO/config/k3s-audit-policy.yaml"   # single source of truth; bootstrap-arch.sh + k3s-enable-audit.sh use the same file
METRICS_CFG_REF="$REPO/infrastructure/metrics-server-config.yaml"
CONTAINERD_TMPL_SRC="$REPO/infrastructure/k3s-containerd-config.toml.tmpl"

host_part() {
  local v
  v=$(bash "$REPO/scripts/site-env.sh" "$1") || { echo "  [ERR] $1 could not be read from the site file" >&2; return 1; }
  case "$v" in
    1)    echo true ;;
    0|"") echo false ;;
    *)    echo "  [ERR] $1 in the site file must be 0 or 1" >&2; return 1 ;;
  esac
}
K3S_MGMT=$(host_part HOST_K3S_MGMT)
if ! $PREREQS_ONLY || $FIX_NET; then
K3S_MGMT_ADDR=$(bash "$REPO/scripts/site-env.sh" --k3s-mgmt-addr) || die "K3S_MGMT_ADDR of the site file cannot be used (see above)"
K3S_MGMT_NET="${K3S_MGMT_ADDR%.*}.0/24"
FILLED=$(mktemp -d)
for _f in "$NET_DIR"/* "$K3S_CFG_REF" "$K3S_OVERRIDE_REF"; do
  sed -e "s|__K3S_MGMT_ADDR__|$K3S_MGMT_ADDR|g" -e "s|__K3S_MGMT_NET__|$K3S_MGMT_NET|g" "$_f" > "$FILLED/${_f##*/}"
done
NET_DIR=$FILLED; NFT_SRC="$FILLED/${NFT_SRC##*/}"
K3S_CFG_REF="$FILLED/${K3S_CFG_REF##*/}"; K3S_OVERRIDE_REF="$FILLED/${K3S_OVERRIDE_REF##*/}"
fi
DNS_CACHE=$(host_part HOST_DNS_CACHE)
info "optional parts: k3s-mgmt=$K3S_MGMT dns-cache=$DNS_CACHE"
INHERITED=$(bash "$REPO/scripts/site-env.sh" --inherited) || die "the site file could not be read"
[[ -z "$INHERITED" ]] || warn "not declared in ${SITE_ENV:-k8s/00-base/site.env}, so site.env.example's value is used: $(echo $INHERITED). Declare a key there to choose it."
render_host_parts() {
  local f=$1 part on
  for part in HOST_K3S_MGMT:$K3S_MGMT; do
    on=${part#*:}; part=${part%%:*}
    if $on; then
      sed -i "/^# host:$part \(begin\|end\)\$/d" "$f"
    else
      sed -i "/^# host:$part begin\$/,/^# host:$part end\$/d; /host:$part\$/d" "$f"
    fi
  done
}
K3S_BOUND=$( (shopt -s nullglob; for _cf in /etc/rancher/k3s/config.yaml /etc/rancher/k3s/config.yaml.d/*.yaml; do [ -f "$_cf" ] && sed -nE 's/^[[:space:]]*node-ip:[[:space:]]*["'\'']?([0-9.]+)["'\'']?([[:space:]]*(#.*)?$)/\1/p' "$_cf" 2>/dev/null; done) | tail -n 1 || true )
if $PREREQS_ONLY; then
  :
elif [[ -z "$K3S_BOUND" ]] && $K3S_MGMT && [[ -d /var/lib/rancher/k3s/server/db/etcd ]]; then
  die "this host's k3s was installed without k3s-mgmt and HOST_K3S_MGMT=1 would move its node IP — set HOST_K3S_MGMT=0, or remove k3s first (make teardown-host-full)"
elif [[ -n "$K3S_BOUND" ]] && ! { $K3S_MGMT && [[ "$K3S_BOUND" == "$K3S_MGMT_ADDR" ]]; }; then
  die "this host's k3s binds $K3S_BOUND (k3s-mgmt) and the site file says HOST_K3S_MGMT=$($K3S_MGMT && echo 1 || echo 0), K3S_MGMT_ADDR=$K3S_MGMT_ADDR — set HOST_K3S_MGMT=1 and K3S_MGMT_ADDR=$K3S_BOUND, or remove k3s first (make teardown-host-full)"
fi

stale_kernel() {
  local root=${MODULES_ROOT:-/usr/lib/modules} running
  running=$(uname -r)
  [[ -d "$root/$running/kernel" ]] \
    || echo "the running kernel $running has no modules under $root (a package upgrade replaced it): sudo reboot, then run this again"
}


setup_mgmt_iface() {
  systemctl enable --now systemd-networkd &>/dev/null
  cp -f "$NET_DIR/20-k3s-mgmt.netdev"  /etc/systemd/network/
  cp -f "$NET_DIR/20-k3s-mgmt.network" /etc/systemd/network/
  chmod 644 /etc/systemd/network/20-k3s-mgmt.{netdev,network}
  networkctl reload 2>/dev/null || systemctl restart systemd-networkd

  for _ in $(seq 1 20); do
    ip addr show k3s-mgmt 2>/dev/null | grep -qF "inet $K3S_MGMT_ADDR/" && break
    sleep 0.5
  done
  ip addr show k3s-mgmt 2>/dev/null | grep -qF "inet $K3S_MGMT_ADDR/" \
    && ok "k3s-mgmt: $K3S_MGMT_ADDR/24" \
    || die "k3s-mgmt IP not ready — journalctl -u systemd-networkd -n 30"

  sed -i '/aletheia\.local/d' /etc/hosts
  echo "$K3S_MGMT_ADDR    iris.aletheia.local soc.aletheia.local" >> /etc/hosts
  info "Local DNS entries added ($K3S_MGMT_ADDR -> iris/soc.aletheia.local)"
}

check_address_plan() {
  local overlap_rc overlap_out line
  overlap_rc=0
  overlap_out=$(python3 "$SCRIPT_DIR/host_net_plan.py" "$NFT_SRC" 2>&1) || overlap_rc=$?
  while IFS= read -r line; do
    case $line in
      OK:*)   ok "address plan: ${line#OK: }" ;;
      INFO:*) info "${line#INFO: }" ;;
      *)      warn "$line" ;;
    esac
  done <<< "$overlap_out"
  if $K3S_MGMT || [[ ${NFTABLES:-false} == true ]]; then
    if [[ $overlap_rc -gt 1 ]] || grep -qE '^UNKNOWN: (interface addresses|Docker address pools)' <<< "$overlap_out"; then
      die "cannot verify the management network against this host"
    fi
    if grep -q '^OVERLAP:.*k3s node/API range' <<< "$overlap_out"; then
      die "the k3s-mgmt network $K3S_MGMT_NET overlaps another network (see above)"
    fi
  fi
  [[ $overlap_rc -eq 0 ]] || warn "address-plan check exit $overlap_rc (1 overlap, 2 nothing measured) — lines above"
}

if $FIX_NET; then
  check_address_plan
  step "fix-net — recover after a NIC/IP change: re-assert $K3S_MGMT_ADDR + restart k3s"
  for cmd in ip sed awk systemctl; do command -v $cmd &>/dev/null || die "$cmd not found"; done

  stale=$(stale_kernel)
  [[ -z "$stale" ]] || warn "$stale"

  for mod in br_netfilter overlay nf_conntrack veth; do
    lsmod | grep -q "^${mod} " || modprobe "$mod" 2>/dev/null || true
  done
  [[ -f /etc/sysctl.d/99-aletheia-lab.conf ]] && sysctl --system >/dev/null 2>&1 || true
  ok "kernel modules + sysctl re-asserted"

  if $K3S_MGMT; then setup_mgmt_iface; fi

  WAN_NOW=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}' || true)
  info "Current WAN iface: ${WAN_NOW:-none}"


  if systemctl is-enabled k3s &>/dev/null || systemctl is-active k3s &>/dev/null; then
    info "Restarting k3s (etcd preserved)..."
    systemctl restart k3s && ok "k3s restarted" \
      || warn "k3s restart returned non-zero — journalctl -u k3s -n 30"
  else
    warn "k3s not installed/enabled — run the full setup first: sudo make setup-host"
  fi

  export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
  if command -v kubectl &>/dev/null; then
    info "Waiting for node Ready (max 90s)..."
    for _ in $(seq 1 18); do kubectl get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 5; done
    info "Waiting for CoreDNS Ready (max 120s)..."
    kubectl wait --for=condition=Ready pods -l k8s-app=kube-dns -n kube-system --timeout=120s 2>/dev/null \
      && ok "CoreDNS Ready" \
      || warn "CoreDNS not Ready in 120s — kubectl -n kube-system get pods -l k8s-app=kube-dns"

    STRANDED=$(kubectl -n aletheia get pods --no-headers 2>/dev/null \
                | awk '$3=="Unknown"||$3=="NodeLost"{print $1}')
    if [[ -n "$STRANDED" ]]; then
      warn "Deleting stranded pod(s) so controllers reschedule:"
      echo "$STRANDED" | sed 's/^/    /'
      echo "$STRANDED" | xargs -r kubectl -n aletheia delete pod --wait=false 2>/dev/null || true
    else
      ok "No stranded (Unknown/NodeLost) pods in the aletheia namespace"
    fi
  else
    warn "kubectl not found — skipped node/CoreDNS/pod checks"
  fi

  echo ""
  echo "Interfaces:"
  for iface in k3s-mgmt cni0 "${WAN_NOW:-}"; do
    [[ -z "$iface" ]] && continue
    ip addr show "$iface" &>/dev/null 2>&1 && \
      printf "  ${GREEN}[UP]${NC}   %-18s %s\n" "$iface" \
        "$(ip -4 addr show "$iface" 2>/dev/null | awk '/inet /{print $2; exit}')"
  done
  ok "fix-net done. Confirm: kubectl -n aletheia get endpoints clickhouse  (should show an IP), then: make deploy-all"
  exit 0
fi

step "0. Prerequisites for ${PRETTY_NAME:-$OS_FAMILY}"
rc=0
bash "$SCRIPT_DIR/host-prereqs.sh" || rc=$?
if [[ $rc -eq 3 ]]; then
  warn "The NVIDIA driver was just installed — reboot, check nvidia-smi, then re-run this script"
  REBOOT_PENDING=true
  exit 3
fi
[[ $rc -eq 0 ]] || die "prerequisites failed (exit $rc) — the output above says where"
if $PREREQS_ONLY; then
  ok "prerequisites done (--prereqs: no network or k3s setting was changed)"
  exit 0
fi

step "1. Pre-flight checks"

stale=$(stale_kernel)
[[ -z "$stale" ]] || die "$stale; no network or k3s setting was changed"

for cmd in ip systemctl curl; do
  command -v $cmd &>/dev/null || die "$cmd not found ($(install_hint iproute2 curl))"
done

HAS_GPU=false
if command -v nvidia-smi &>/dev/null && nvidia-smi -L 2>/dev/null | grep -q '^GPU'; then
  HAS_GPU=true
  ok "NVIDIA GPU detected: $(nvidia-smi -L | head -1)"
else
  info "No NVIDIA GPU detected — ollama-local pod will not schedule"
fi

if command -v hostnamectl &>/dev/null; then
  SYSTEM_HOSTNAME=$(hostnamectl status --static 2>/dev/null)
  [[ -z "$SYSTEM_HOSTNAME" ]] && SYSTEM_HOSTNAME=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo "localhost")
else
  SYSTEM_HOSTNAME=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null | tr -d '[:space:]')
fi
[[ -z "$SYSTEM_HOSTNAME" ]] && die "Cannot determine hostname"
ok "Hostname: $SYSTEM_HOSTNAME"

check_address_plan

[[ -f "$K3S_CFG_REF" ]] || WARNINGS+=("Missing $K3S_CFG_REF")

ok "Pre-flight done"

step "2. Kernel modules (br_netfilter, overlay, nf_conntrack, veth)"

for mod in br_netfilter overlay nf_conntrack veth; do
  if ! lsmod | grep -q "^${mod} "; then
    modprobe "$mod" 2>/dev/null && ok "modprobe $mod" \
      || WARNINGS+=("modprobe $mod failed")
  else
    ok "$mod loaded"
  fi
done

cat > /etc/modules-load.d/k3s.conf << 'EOF'
# K3s prerequisites — Aletheia SOC v0.1
br_netfilter
overlay
nf_conntrack
veth
EOF
chmod 644 /etc/modules-load.d/k3s.conf
ok "modules-load.d/k3s.conf persistent"

step "3. sysctl (ip_forward + bridge-nf-call + nf_conntrack_max)"

cat > /etc/sysctl.d/99-aletheia-lab.conf << 'EOF'
# Aletheia SOC v0.1 — kernel tunables.
# IP forwarding
net.ipv4.ip_forward = 1
# Bridge netfilter (required after loading br_netfilter)
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
# Disable strict rp_filter (host-gw flannel uses asymmetric routing)
net.ipv4.conf.all.rp_filter     = 0
net.ipv4.conf.default.rp_filter = 0
# Conntrack max for high-volume log ingestion (Vector Gateway + Wazuh agents)
net.netfilter.nf_conntrack_max = 262144
# Kernel panic settings (required for kubelet protect-kernel-defaults=true)
kernel.panic            = 10
kernel.panic_on_oops    = 1
vm.overcommit_memory    = 1
EOF
sysctl --system > /dev/null 2>&1
ok "99-aletheia-lab.conf applied"

if $K3S_MGMT; then
step "4. k3s-mgmt dummy interface ($K3S_MGMT_ADDR)"
setup_mgmt_iface
fi


step "6b. Ceph OSD volume (a file on /, the object store's only disk)"
bash "$SCRIPT_DIR/ceph-osd-volume.sh" "$(bash "$REPO/scripts/site-env.sh" CEPH_OSD_FILE)" \
  "$(bash "$REPO/scripts/site-env.sh" CEPH_OSD_SIZE)"

if $DNS_CACHE; then
  step "6c. DNS cache (unbound, for the host and its pods)"
  bash "$SCRIPT_DIR/host-dns-cache.sh" $($K3S_MGMT && echo "$K3S_MGMT_ADDR")
fi

step "7. k3s install + config (hardened, secrets-encryption ON)"

if ! command -v k3s &>/dev/null; then
  info "k3s not present — installing latest stable"
  curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_SKIP_START=true sh -
  ok "k3s installed (not started)"
elif [[ "${ALETHEIA_K3S_UPGRADE:-0}" == "1" ]]; then
  CUR=$(k3s --version 2>/dev/null | awk '/k3s version/ {print $3}')
  info "ALETHEIA_K3S_UPGRADE=1 — upgrading k3s (current: $CUR)"
  curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_SKIP_START=true sh -
  NEW=$(k3s --version 2>/dev/null | awk '/k3s version/ {print $3}')
  ok "k3s upgraded $CUR → $NEW"
else
  ok "k3s already installed ($(k3s --version 2>/dev/null | awk '/k3s version/ {print $3}'))"
fi

info "Cleaning legacy k3s state from prior setup-host runs..."
[[ -f /var/lib/rancher/k3s/agent/etc/containerd/config.toml.tmpl ]] && {
  mv -f /var/lib/rancher/k3s/agent/etc/containerd/config.toml.tmpl \
        "/var/lib/rancher/k3s/agent/etc/containerd/config.toml.tmpl.bak.$(date +%F_%H%M%S)" 2>/dev/null || true
}
rm -f /var/lib/rancher/k3s/agent/etc/containerd/config.toml 2>/dev/null || true
[[ -f /var/lib/rancher/k3s/agent/containerd/containerd.log ]] && {
  : > /var/lib/rancher/k3s/agent/containerd/containerd.log 2>/dev/null || true
}
ok "Stale state cleaned"

systemctl disable --now firewalld 2>/dev/null || true
mkdir -p /etc/rancher/k3s

mkdir -p /var/log/k3s
chmod 750 /var/log/k3s
ok "Created /var/log/k3s/ for audit log"

if [[ -f "$AUDIT_SRC" ]]; then
  cp -f "$AUDIT_SRC" /etc/rancher/k3s/audit-policy.yaml
  chmod 640 /etc/rancher/k3s/audit-policy.yaml
  ok "audit-policy.yaml deployed"
else
  warn "Missing $AUDIT_SRC — creating minimal policy"
  cat > /etc/rancher/k3s/audit-policy.yaml << 'AUDITEOF'
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
# WHO touched a secret/configmap, never WHAT — Metadata only.
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets", "configmaps"]
# Drop read chatter + k8s Events (bulk volume, no security signal).
- level: None
  verbs: ["get", "list", "watch"]
- level: None
  resources:
  - group: ""
    resources: ["events"]
- level: Metadata
AUDITEOF
  chmod 640 /etc/rancher/k3s/audit-policy.yaml
  WARNINGS+=("Using minimal audit-policy.yaml fallback")
fi

K3S_CFG_BEFORE=$(sha256sum /etc/rancher/k3s/config.yaml 2>/dev/null | cut -d" " -f1 || true)
cp -f "$K3S_CFG_REF" /etc/rancher/k3s/config.yaml
sed -i "s/__SYSTEM_HOSTNAME__/${SYSTEM_HOSTNAME}/g" /etc/rancher/k3s/config.yaml
render_host_parts /etc/rancher/k3s/config.yaml
NODEPORTS=""
if $K3S_MGMT; then NODEPORTS+=",$K3S_MGMT_ADDR/32"; fi
if [[ -n "$NODEPORTS" ]]; then
  sed -i "s|__NODEPORT_ADDRESSES__|${NODEPORTS#,}|" /etc/rancher/k3s/config.yaml
else
  sed -i '/__NODEPORT_ADDRESSES__/d' /etc/rancher/k3s/config.yaml
fi

RESOLV_CONF="/etc/resolv.conf"
if [[ -f "/run/systemd/resolve/resolv.conf" ]]; then
  RESOLV_CONF="/run/systemd/resolve/resolv.conf"
elif $DNS_CACHE && $K3S_MGMT && [[ -f /etc/aletheia/k3s-resolv.conf ]]; then
  RESOLV_CONF="/etc/aletheia/k3s-resolv.conf"     # host-dns-cache.sh: CoreDNS asks the cache on the mgmt IP
fi
sed -i "s|__RESOLV_CONF__|$RESOLV_CONF|g" /etc/rancher/k3s/config.yaml

KUBELET_DISK_FREE_MIN=$(bash "$REPO/scripts/site-env.sh" KUBELET_DISK_FREE_MIN) || die "KUBELET_DISK_FREE_MIN could not be read from the site file"
KUBELET_DISK_RECLAIM=$(bash "$REPO/scripts/site-env.sh" KUBELET_DISK_RECLAIM) || die "KUBELET_DISK_RECLAIM could not be read from the site file"
for _v in "$KUBELET_DISK_FREE_MIN" "$KUBELET_DISK_RECLAIM"; do
  [[ "$_v" =~ ^[0-9]+(Ki|Mi|Gi|Ti)$ ]] || die "KUBELET_DISK_FREE_MIN/KUBELET_DISK_RECLAIM must read like 50Gi, not '$_v'"
done
bash "$REPO/scripts/kubelet-disk-room.sh" \
  || die "this host has less free disk than KUBELET_DISK_FREE_MIN + KUBELET_DISK_RECLAIM: lower them in the site file"
sed -i -e "s|__KUBELET_DISK_FREE_MIN__|$KUBELET_DISK_FREE_MIN|g" -e "s|__KUBELET_DISK_RECLAIM__|$KUBELET_DISK_RECLAIM|g" \
  /etc/rancher/k3s/config.yaml

if ! $HAS_GPU; then
  sed -i '/nvidia\.com\/gpu=true/d' /etc/rancher/k3s/config.yaml
fi

getent group k3s &>/dev/null || groupadd --system k3s
chown root:k3s /etc/rancher/k3s/config.yaml
chmod 640 /etc/rancher/k3s/config.yaml

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  usermod -aG k3s "${SUDO_USER}"
  ok "Added '${SUDO_USER}' to group k3s (log out and in once: until then kubectl warns that it cannot read its config, and works)"
fi

ok "k3s config deployed (mode=640, group=k3s, resolv: $RESOLV_CONF, secrets-encryption=true, disk floor: $KUBELET_DISK_FREE_MIN free)"
K3S_CFG_CHANGED=false
[[ "$(sha256sum /etc/rancher/k3s/config.yaml | cut -d" " -f1)" != "$K3S_CFG_BEFORE" ]] && K3S_CFG_CHANGED=true

mkdir -p /etc/systemd/system/k3s.service.d
cp -f "$K3S_OVERRIDE_REF" /etc/systemd/system/k3s.service.d/override.conf
render_host_parts /etc/systemd/system/k3s.service.d/override.conf
chmod 644 /etc/systemd/system/k3s.service.d/override.conf
systemctl daemon-reload
ok "k3s systemd override configured"

if $HAS_GPU; then
  step "7b. NVIDIA GPU runtime for k3s"

  if command -v nvidia-ctk &>/dev/null; then
    ok "nvidia-container-toolkit present"
  else
    WARNINGS+=("nvidia-container-toolkit is missing (step 0 could not install it) — k3s will have no GPU runtime")
  fi

  systemctl enable --now nvidia-persistenced 2>/dev/null \
    && ok "nvidia-persistenced enabled" \
    || WARNINGS+=("nvidia-persistenced enable failed (non-fatal)")

  K3S_CONTAINERD_TMPL=/var/lib/rancher/k3s/agent/etc/containerd/config.toml.tmpl

  K3S_VER=$(k3s --version 2>/dev/null | awk '/k3s version/ {print $3}' | sed 's/^v//; s/+.*//')
  K3S_MAJ=$(echo "$K3S_VER" | cut -d. -f1)
  K3S_MIN=$(echo "$K3S_VER" | cut -d. -f2)
  info "Detected k3s version: ${K3S_VER:-unknown}"

  if [[ -f "$K3S_CONTAINERD_TMPL" ]]; then
    mv -f "$K3S_CONTAINERD_TMPL" \
          "${K3S_CONTAINERD_TMPL}.bak.$(date +%F_%H%M%S)" 2>/dev/null || true
    ok "Rotated previous containerd template"
  fi
  if [[ -f /var/lib/rancher/k3s/agent/containerd/containerd.log ]]; then
    : > /var/lib/rancher/k3s/agent/containerd/containerd.log 2>/dev/null || true
    ok "Truncated containerd.log (stale errors from previous runs)"
  fi

  if [[ -n "$K3S_MAJ" && -n "$K3S_MIN" ]] \
       && { [[ "$K3S_MAJ" -gt 1 ]] \
         || [[ "$K3S_MAJ" -eq 1 && "$K3S_MIN" -ge 32 ]]; }; then
    info "k3s ≥ 1.32 auto-configures nvidia runtime — NOT shipping custom template"
    info "  (k3s detects /usr/bin/nvidia-container-runtime{,.cdi} and"
    info "   injects [plugins…nvidia] / [plugins…nvidia-cdi] into base config)"
    ok  "Custom containerd template skipped (k3s handles NVIDIA natively)"
  elif [[ -f "$CONTAINERD_TMPL_SRC" ]]; then
    if grep -q 'io.containerd.grpc.v1.cri' "$CONTAINERD_TMPL_SRC"; then
      warn "Template uses v1 plugin path (io.containerd.grpc.v1.cri)."
      warn "  Valid for k3s ≤ 1.31 only. Detected k3s $K3S_VER."
    fi
    mkdir -p "$(dirname "$K3S_CONTAINERD_TMPL")"
    cp -f "$CONTAINERD_TMPL_SRC" "$K3S_CONTAINERD_TMPL"
    chmod 644 "$K3S_CONTAINERD_TMPL"
    ok "k3s containerd template installed (legacy k3s 1.30-1.31 mode)"
  else
    WARNINGS+=("Missing $CONTAINERD_TMPL_SRC — k3s will not have GPU runtime")
  fi
fi

k3s_stop_and_wipe() {
  info "Stopping k3s and wiping server state (etcd + TLS)..."
  if [[ -f /usr/local/bin/k3s-killall.sh ]]; then
    /usr/local/bin/k3s-killall.sh 2>/dev/null || true
    ok "k3s-killall.sh done"
  else
    systemctl stop k3s 2>/dev/null || true
    for _iface in cni0 flannel.1; do
      ip link show "$_iface" &>/dev/null && {
        ip link set    "$_iface" down 2>/dev/null || true
        ip link delete "$_iface"      2>/dev/null || true
      }
    done
  fi
  rm -rf /var/lib/rancher/k3s/server/db/    2>/dev/null || true
  rm -rf /var/lib/rancher/k3s/server/tls/   2>/dev/null || true
  rm -rf /var/lib/cni/                       2>/dev/null || true
  rm -rf /var/lib/rancher/k3s/agent/etc/cni/ 2>/dev/null || true
  rm -rf /run/flannel/                       2>/dev/null || true
  ok "k3s server state wiped (db + tls + cni)"
}

K3S_MANIFESTS_DIR="/var/lib/rancher/k3s/server/manifests"
mkdir -p "$K3S_MANIFESTS_DIR"
if [[ -f "$METRICS_CFG_REF" ]]; then
  cp -f "$METRICS_CFG_REF" "$K3S_MANIFESTS_DIR/metrics-server-config.yaml"
  chmod 600 "$K3S_MANIFESTS_DIR/metrics-server-config.yaml"
  ok "metrics-server HelmChartConfig deployed"
fi

systemctl enable k3s &>/dev/null
if [[ "$RESET_ETCD" == "true" ]]; then
  warn "--reset passed: wiping k3s etcd + TLS state"
  k3s_stop_and_wipe
elif systemctl is-active k3s &>/dev/null; then
  info "k3s already running — preserving etcd (use --reset to rebuild)"
  if $K3S_CFG_CHANGED; then
    systemctl restart k3s && ok "k3s restarted: its config changed (containers keep running)" \
      || warn "k3s restart returned non-zero — journalctl -u k3s -n 30"
  fi
elif [[ -d /var/lib/rancher/k3s/server/db ]]; then
  info "Found existing etcd at server/db/ — preserving (use --reset to wipe)"
fi

_k3s_dump_failure() {
  echo "    ── journalctl -u k3s -n 20 ──"
  journalctl -u k3s -n 20 --no-pager 2>&1 | sed 's/^/    /' || true
  if [[ -f /var/lib/rancher/k3s/agent/containerd/containerd.log ]]; then
    echo ""
    echo "    ── containerd.log -n 20 ──"
    tail -n 20 /var/lib/rancher/k3s/agent/containerd/containerd.log 2>&1 | sed 's/^/    /' || true
  fi
  echo ""
  echo "    Common causes:"
  echo "      • Containerd config.toml.tmpl uses obsolete plugin path"
  echo "        (k3s ≥ 1.32 needs io.containerd.cri.v1.runtime, not"
  echo "        io.containerd.grpc.v1.cri).  See CHANGELOG."
  echo "      • Missing kernel module (br_netfilter / overlay / nf_conntrack)."
  echo "      • SELinux / AppArmor blocking containerd state dir writes."
}

if systemctl start k3s; then
  sleep 5
  if systemctl is-active k3s &>/dev/null; then
    ok "k3s started (etcd fresh)"
  else
    warn "k3s started but is NOT active after 5s"
    _k3s_dump_failure
    WARNINGS+=("k3s start unstable — see journal + containerd.log tail above")
  fi
else
  warn "k3s start command FAILED"
  _k3s_dump_failure
  WARNINGS+=("k3s start failed — see journal + containerd.log tail above")
fi

info "Waiting for k3s containerd socket (max 30s)..."
for _ in $(seq 1 30); do
  [[ -S /run/k3s/containerd/containerd.sock ]] && break
  sleep 1
done
if [[ -S /run/k3s/containerd/containerd.sock ]]; then
  ok "containerd socket present (load-images will work)"
else
  WARNINGS+=("containerd socket NOT present after 30s — make load-images will fail; run \`make status\`")
fi

K3S_YAML="/etc/rancher/k3s/k3s.yaml"
info "Waiting for k3s kubeconfig (max 30s)..."
for _ in $(seq 1 30); do
  [[ -f "$K3S_YAML" ]] && break
  sleep 1
done

if [[ -f "$K3S_YAML" ]]; then
  chown root:k3s "$K3S_YAML"; chmod 640 "$K3S_YAML"
  ok "k3s.yaml permissions set (root:k3s 640)"

  setup_kubeconfig() {
    local home_dir="$1" user="$2"
    mkdir -p "${home_dir}/.kube"
    [[ -f "${home_dir}/.kube/config" && ! -L "${home_dir}/.kube/config" ]] && \
      cp -n "${home_dir}/.kube/config" "${home_dir}/.kube/config.bak.$(date +%F)" 2>/dev/null || true
    cp "$K3S_YAML" "${home_dir}/.kube/config"
    chmod 600 "${home_dir}/.kube/config"
    chown -R "${user}:${user}" "${home_dir}/.kube"
  }

  setup_kubeconfig "$HOME" "root"
  ok "KUBECONFIG copied for root"

  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    USER_HOME=$(eval echo "~${SUDO_USER}")
    setup_kubeconfig "${USER_HOME}" "${SUDO_USER}"
    ok "KUBECONFIG copied for ${SUDO_USER}"

    SHELL_PROFILE="${USER_HOME}/.bashrc"
    [[ -f "${USER_HOME}/.zshrc" ]] && SHELL_PROFILE="${USER_HOME}/.zshrc"
    if ! grep -q 'KUBECONFIG.*k3s' "${SHELL_PROFILE}" 2>/dev/null; then
      {
        echo ""
        echo "# k3s kubeconfig (added by aletheia setup-host-net.sh)"
        echo 'export KUBECONFIG=${HOME}/.kube/config'
      } >> "${SHELL_PROFILE}"
      ok "Added KUBECONFIG export to ${SHELL_PROFILE}"
    fi
  fi
else
  WARNINGS+=("k3s.yaml not created after 30s — re-run after k3s stabilizes")
fi

step "8. Waiting for k3s core pods (coredns + local-path + metrics-server)"

export KUBECONFIG=/etc/rancher/k3s/k3s.yaml

if systemctl is-active k3s &>/dev/null && command -v kubectl &>/dev/null; then
  info "Waiting for node Ready (max 90s)..."
  for _ in $(seq 1 18); do
    kubectl get nodes 2>/dev/null | grep -q ' Ready' && break
    sleep 5
  done

  for spec in 'CoreDNS:k8s-app=kube-dns:120' \
              'local-path-provisioner:app=local-path-provisioner:120' \
              'metrics-server:k8s-app=metrics-server:60'; do
    name="${spec%%:*}"
    rest="${spec#*:}"
    selector="${rest%%:*}"
    timeout="${rest##*:}"

    info "Waiting for ${name} pod to appear (max 60s)..."
    appeared=false
    for _ in $(seq 1 30); do
      count=$(kubectl -n kube-system get pods -l "$selector" \
                --no-headers 2>/dev/null | wc -l)
      [[ "$count" -gt 0 ]] && { appeared=true; break; }
      sleep 2
    done
    if ! $appeared; then
      WARNINGS+=("${name} pod did not appear within 60s — Helm controller may be stuck")
      continue
    fi

    info "Waiting for ${name} Ready (max ${timeout}s)..."
    if kubectl wait --for=condition=Ready pods -l "$selector" -n kube-system \
                --timeout=${timeout}s 2>/dev/null; then
      ok "${name} Ready"
    else
      WARNINGS+=("${name} not Ready within ${timeout}s — check kubectl -n kube-system get pods -l $selector")
    fi
  done
  ok "k3s core pods checked"

  info "Checking RBAC bootstrap..."
  RBAC_OK=true
  for _cr in "system:basic-user" "system:discovery" \
             "system:public-info-viewer" "local-path-provisioner-role"; do
    kubectl get clusterrole "$_cr" &>/dev/null 2>&1 || {
      warn "ClusterRole '$_cr' missing — stale etcd state"; RBAC_OK=false
    }
  done

  if ! $RBAC_OK; then
    warn "RBAC bootstrap failed — wiping etcd + restarting k3s..."
    k3s_stop_and_wipe
    systemctl start k3s && sleep 10
    for _ in $(seq 1 18); do
      kubectl get nodes 2>/dev/null | grep -q ' Ready' && break
      sleep 5
    done
    kubectl wait --for=condition=Ready pods -l k8s-app=kube-dns \
            -n kube-system --timeout=120s 2>/dev/null \
      && ok "CoreDNS Ready (after RBAC heal)"
  else
    ok "RBAC bootstrap OK"
  fi
else
  warn "k3s not active — skipping core pod check"
fi

step "8b. Falco kernel driver (kmod via DKMS)"
set +e
FALCO_DKMS="$REPO/scripts/falco-install-kmod-dkms.sh"
if [[ ! -f "$FALCO_DKMS" ]]; then
  WARNINGS+=("$FALCO_DKMS missing — Falco DaemonSet will CrashLoop until 'sudo make falco-driver' runs")
else
  for pkg in dkms "$(kernel_headers_pkg)"; do
    pkg_has "$pkg" || {
      info "Installing $pkg (required to build the Falco kmod)..."
      pkg_get "$pkg" || WARNINGS+=("$pkg install failed — Falco kmod cannot be built")
    }
  done
  if ! command -v docker &>/dev/null; then
    WARNINGS+=("docker not found — the Falco driver source is extracted from the falco image; run 'sudo make falco-driver' once docker is available")
  elif bash "$FALCO_DKMS"; then
    ok "Falco kmod built + loaded (/dev/falco0 present)"
  else
    WARNINGS+=("Falco kmod build failed — see /var/lib/dkms/falco/*/build/make.log, then 'sudo make falco-driver'")
  fi
fi
set -e


echo ""
echo "Interfaces:"
for iface in k3s-mgmt cni0 docker0; do
  if ip addr show "$iface" &>/dev/null 2>&1; then
    IP=$(ip -4 addr show "$iface" 2>/dev/null | awk '/inet /{print $2; exit}')
    printf "  ${GREEN}[UP]${NC}   %-18s %s\n" "$iface" "${IP:-—}"
  fi
done

echo ""
echo "K3s core pods:"
if command -v kubectl &>/dev/null && [[ -f /etc/rancher/k3s/k3s.yaml ]]; then
  kubectl get pods -n kube-system \
    -l 'k8s-app in (kube-dns,metrics-server)' \
    --no-headers 2>/dev/null | awk '{printf "  %-40s %s\n", $1, $4}' || true
  kubectl get pods -n kube-system \
    -l app=local-path-provisioner \
    --no-headers 2>/dev/null | awk '{printf "  %-40s %s\n", $1, $4}' || true
fi


echo ""
if [[ ${#WARNINGS[@]} -eq 0 ]]; then
  echo -e "${GREEN}Host setup complete!${NC}"
  echo "  Next: cd $REPO && make deploy-all"
  exit 0
fi

echo -e "${YELLOW}Setup done with ${#WARNINGS[@]} warnings:${NC}"
for w in "${WARNINGS[@]}"; do echo -e "  ${YELLOW}- $w${NC}"; done

CRITICAL_WARNINGS=0
for w in "${WARNINGS[@]}"; do
  case "$w" in
    *"k3s start"*|*"k3s start failed"*|*"k3s start unstable"*|\
    *"containerd socket"*|*"CoreDNS not Ready"*|*"k3s-mgmt"*|\
    *"RBAC bootstrap"*|*"ClusterRole "*)
      CRITICAL_WARNINGS=$((CRITICAL_WARNINGS+1)) ;;
  esac
done

if [[ $CRITICAL_WARNINGS -gt 0 ]]; then
  echo ""
  echo -e "  ${RED}$CRITICAL_WARNINGS critical warning(s) — host is NOT ready for deploy-all.${NC}"
  echo "  Diagnose with:  make status  (then make debug-all > debug.txt)"
  echo "  Common recovery:  sudo systemctl status k3s  ||  sudo make setup-host"
  exit 1
fi
