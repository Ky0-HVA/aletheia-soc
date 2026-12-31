#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  case $arg in
    -h|--help)
           echo "usage: sudo $0"
      echo "Installs Docker, the NVIDIA open driver, nvidia-container-toolkit, DKMS + kernel headers and Helm"
      echo "for each distribution in hardening/os/distro/. Exit 3: a driver was installed — reboot, then run it again."
      exit 0 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "  [ERR]   run with sudo"; exit 1; }
if [[ -n "${ALETHEIA_OPERATOR:-}" && "${ALETHEIA_OPERATOR}" != "root" ]]; then
  SUDO_USER="$ALETHEIA_OPERATOR"
elif _u=$(logname 2>/dev/null) && [[ -n "$_u" && "$_u" != "root" ]]; then
  SUDO_USER="$_u"
fi
. "$(dirname "${BASH_SOURCE[0]}")/../../hardening/os/host-os.sh"

echo "══ Prerequisites for ${PRETTY_NAME:-$OS_FAMILY} ══"
REBOOT_NEEDED=false
trap '_rc=$?; if [[ $_rc -eq 3 ]] && ! $REBOOT_NEEDED; then
  echo "  [ERR]   a command failed with its own exit status 3 — not a reboot request; the output above names it"; exit 1
fi' EXIT
pkg_get $(base_packages)
ok "base packages"

docker_preflight
if ! command -v docker &>/dev/null; then
  install_docker
fi
pools_rc=0
pools_out=$(python3 "$(dirname "${BASH_SOURCE[0]}")/docker_pools.py" 2>&1) || pools_rc=$?
if [[ $pools_rc -eq 0 ]]; then ok "$pools_out"; else warn "$pools_out"; fi
systemctl enable --now docker &>/dev/null || warn "docker.service did not start — image builds will fail"
if [[ -n "${SUDO_USER:-}" ]] && ! id -nG "$SUDO_USER" | grep -qw docker; then
  usermod -aG docker "$SUDO_USER" && info "$SUDO_USER joined the docker group — log out and back in for it to apply"
fi
ok "Docker $(docker --version 2>/dev/null | awk '{print $3}' | tr -d ,)"

if lspci 2>/dev/null | grep -qi 'nvidia'; then
  if ! nvidia-smi -L &>/dev/null; then
    install_nvidia_driver
    REBOOT_NEEDED=true
    if command -v mokutil &>/dev/null && mokutil --sb-state 2>/dev/null | grep -qi enabled; then
      warn "Secure Boot is ON: enrol the MOK key when the next boot asks, or the NVIDIA and Falco modules will not load"
    fi
  else
    ok "NVIDIA driver $(nvidia-smi --query-gpu=driver_version --format=csv,noheader | head -1): $(nvidia-smi -L | sed 's/ (UUID.*//' | paste -sd ';' -)"
  fi
  if ! command -v nvidia-ctk &>/dev/null; then
    install_nvidia_toolkit
  fi
  ok "nvidia-container-toolkit $(nvidia-ctk --version 2>/dev/null | head -1 | awk '{print $NF}')"
else
  info "no NVIDIA GPU on the PCI bus — the AI tier will not schedule"
fi

pkg_get dkms "$(kernel_headers_pkg)" \
  || warn "dkms or $(kernel_headers_pkg) could not be installed — the Falco module cannot be built"
if ! command -v helm &>/dev/null; then
  install_helm
fi
ok "helm $(helm version --short 2>/dev/null)"
selinux_prepare

if $REBOOT_NEEDED; then
  warn "The NVIDIA driver was just installed — reboot, check nvidia-smi, then run this again"
  exit 3
fi
ok "prerequisites done"
