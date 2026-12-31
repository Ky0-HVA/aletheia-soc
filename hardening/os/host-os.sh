export PYTHONDONTWRITEBYTECODE=1
declare -F ok   >/dev/null || ok()   { echo "  [OK]    $*"; }
declare -F warn >/dev/null || warn() { echo "  [WARN]  $*"; }
declare -F info >/dev/null || info() { echo "  [INFO]  $*"; }
declare -F die  >/dev/null || die()  { echo "  [ERR]   $*"; exit 1; }

DISTRO_CONTRACT=(distro_check_version pkg_has pkg_get kernel_headers_pkg install_hint base_packages
                 docker_preflight install_docker install_nvidia_driver install_nvidia_toolkit install_helm
                 libvirt_packages install_suricata suricata_hint selinux_prepare
                 sshd_unit apparmor_packages qemu_confinement pkg_system_current pending_updates build_packages)

[[ -r /etc/os-release ]] || die "/etc/os-release is missing — cannot tell the distribution"
. /etc/os-release
DISTRO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/distro"
OS_FAMILY=""
for _w in ${ID:-} ${ID_LIKE:-}; do
  [[ "$_w" =~ ^[a-z0-9_]+$ && -f "$DISTRO_DIR/$_w.sh" ]] && { OS_FAMILY=$_w; break; }
done
[[ -n "$OS_FAMILY" ]] || die "unsupported distribution: ${PRETTY_NAME:-unknown} (supported: $(cd "$DISTRO_DIR" && ls -- *.sh | sed 's/\.sh$//' | paste -sd' ' -))"
. "$DISTRO_DIR/$OS_FAMILY.sh"
for _f in "${DISTRO_CONTRACT[@]}"; do
  declare -F "$_f" >/dev/null || die "distro/$OS_FAMILY.sh does not define $_f — a distribution file defines all of DISTRO_CONTRACT (host-os.sh)"
done
distro_check_version
