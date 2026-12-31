UBUNTU_CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
APT_UPDATED=false

distro_check_version() {
  case "${VERSION_ID:-}" in
    2[4-9].*) ;;
    22.04) warn "Ubuntu 22.04: an RTX 50-series card needs a newer kernel and driver than it ships — 24.04 LTS is recommended" ;;
    *)     warn "Ubuntu ${VERSION_ID:-?} is untested — 24.04 LTS is recommended" ;;
  esac
}
pkg_has() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
pkg_get() {
  $APT_UPDATED || { apt-get update -qq; APT_UPDATED=true; }
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
}
kernel_headers_pkg() { echo "linux-headers-$(uname -r)"; }
install_hint() { echo "apt-get install $*"; }
base_packages() { echo curl git ca-certificates gnupg python3-yaml python3-cryptography python3-pydantic openssl iproute2 nftables logrotate lvm2 pciutils make; }

apt_repo() {
  local name=$1 key=$2 line=$3
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL "$key" | gpg --dearmor --yes -o "/etc/apt/keyrings/$name.gpg"
  chmod a+r "/etc/apt/keyrings/$name.gpg"
  echo "$line" > "/etc/apt/sources.list.d/$name.list"
  APT_UPDATED=false
}

docker_preflight() {
  if command -v snap &>/dev/null && snap list docker &>/dev/null; then
    die "Docker is installed as a snap, which cannot mount host directories under /var/lib — run: snap remove docker, then re-run"
  fi
}
install_docker() {
  apt_repo docker https://download.docker.com/linux/ubuntu/gpg \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $UBUNTU_CODENAME stable"
  pkg_get docker-ce docker-ce-cli containerd.io docker-buildx-plugin
}
install_nvidia_driver() {
  local drv
  pkg_get ubuntu-drivers-common
  drv=$(ubuntu-drivers list 2>/dev/null | grep -oE 'nvidia-driver-[0-9]+-open' | sort -t- -k3,3n -u | tail -1 || true)
  [[ -n "$drv" ]] || die "ubuntu-drivers offers no open NVIDIA driver for this GPU — add ppa:graphics-drivers/ppa (570-open or newer) and re-run"
  [[ "$(echo "$drv" | cut -d- -f3)" -ge 570 ]] || warn "$drv is older than 570 — an RTX 50-series card will not initialise with it"
  pkg_get "$drv"
}
install_nvidia_toolkit() {
  apt_repo nvidia-container-toolkit https://nvidia.github.io/libnvidia-container/gpgkey \
    "deb [signed-by=/etc/apt/keyrings/nvidia-container-toolkit.gpg] https://nvidia.github.io/libnvidia-container/stable/deb/$(dpkg --print-architecture) /"
  pkg_get nvidia-container-toolkit
}
install_helm() { curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash; }
libvirt_packages() { echo qemu-kvm libvirt-daemon-system virtinst; }
build_packages() { echo build-essential cmake autoconf automake libtool; }
install_suricata() { pkg_get suricata; }
suricata_hint() { install_hint suricata; }
selinux_prepare() { :; }        # AppArmor needs nothing from the platform

sshd_unit() { echo ssh.service; }
apparmor_packages() { echo apparmor apparmor-utils; }
qemu_confinement() { echo svirt; }
pkg_system_current() { :; }     # apt resolves an install against the installed system: no partial-upgrade state
pending_updates() {
  local out
  out=$(LC_ALL=C apt list --upgradable 2>/dev/null) || { echo "apt list --upgradable failed"; return 2; }
  awk -F'[ /]' '/\[upgradable from: / {sub(/\]$/, "", $NF); print $1, $NF, "->", $3}' <<<"$out"
}
