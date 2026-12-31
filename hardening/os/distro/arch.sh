
_arch_kernel_pkg() { pacman -Qoq "/usr/lib/modules/$(uname -r)/vmlinuz" 2>/dev/null || true; }

distro_check_version() { :; }   # a rolling release has no version to warn about
pkg_has() { pacman -Q "$1" &>/dev/null; }
pkg_get() { pacman -S --needed --noconfirm "$@"; }
kernel_headers_pkg() { local k; k=$(_arch_kernel_pkg); echo "${k:-linux}-headers"; }
install_hint() { echo "pacman -S $*"; }
base_packages() { echo curl git ca-certificates gnupg python-yaml python-cryptography python-pydantic openssl iproute2 nftables logrotate lvm2 pciutils pacman-contrib make; }

docker_preflight() { :; }
install_docker() { pkg_get docker docker-buildx; }
install_nvidia_driver() {
  case "$(_arch_kernel_pkg)" in
    linux)     pkg_get nvidia-open nvidia-utils ;;
    linux-lts) pkg_get nvidia-open-lts nvidia-utils ;;
    *)         pkg_get nvidia-open-dkms nvidia-utils "$(kernel_headers_pkg)" ;;
  esac
}
install_nvidia_toolkit() { pkg_get nvidia-container-toolkit; }
install_helm() { pkg_get helm; }
libvirt_packages() { echo libvirt qemu-base dnsmasq virt-install; }
build_packages() { echo base-devel cmake; }
install_suricata() { :; }       # AUR only: setup-host warns with suricata_hint and skips the IDS
suricata_hint() { echo "AUR: suricata"; }
selinux_prepare() { :; }        # no SELinux by default

sshd_unit() { echo sshd.service; }
apparmor_packages() { echo apparmor; }
qemu_confinement() { echo static-profile; }
pkg_system_current() {
  local pending rc=0
  pending=$(pacman -Qu 2>/dev/null || true)
  command -v checkupdates >/dev/null 2>&1 || { echo "no checkupdates (package pacman-contrib): pacman -S pacman-contrib, then run this again"; return 1; }
  checkupdates >/dev/null 2>&1 || rc=$?
  ((rc == 2)) && [[ -z "$pending" ]] && return 0
  echo "the system is not fully up to date (checkupdates rc=$rc, pacman -Qu: $(grep -c . <<<"$pending") lines);" \
       "installing one package now is a partial upgrade. Owner, in a maintenance window with the VMs off:" \
       "pacman -Syu (reboot if the kernel changed), then run this again"
  return 1
}
pending_updates() {
  local out rc=0
  command -v checkupdates >/dev/null 2>&1 || { echo "no checkupdates (package pacman-contrib)"; return 2; }
  out=$(timeout 90 checkupdates 2>/dev/null) || rc=$?
  case $rc in 0) printf '%s\n' "$out" ;; 2) ;; *) echo "checkupdates failed (rc=$rc)"; return 2 ;; esac
}
