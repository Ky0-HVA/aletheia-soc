#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_RULES_SRC="${SCRIPT_DIR}/50-aletheia.rules"
HIGH_VOL_RULES_SRC="${SCRIPT_DIR}/90-aletheia-high-volume.rules.example"
FALCO_CONF_SRC="${SCRIPT_DIR}/falco.yaml"
FALCO_RULES_SRC="${SCRIPT_DIR}/aletheia_linux_rules.yaml"
FALCO_LOGROTATE_SRC="${SCRIPT_DIR}/aletheia-falco.logrotate"

MANAGER=""
GROUP=""
EVENT_PORT="1514"
AUTHD_PORT="1515"
PASSWORD_FILE=""
AGENT_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || uname -n)"
AGENT_NAME="${AGENT_NAME%%.*}"
WAZUH_PKG=""
WAZUH_SHA256=""
WAZUH_VERSION="4.14.7-1"
FALCO_PKG=""
FALCO_SHA256=""
SHA256_MANIFEST=""
FALCO_DRIVER="modern_ebpf"
ENABLE_HIGH_VOLUME=0
SKIP_AUDITD=0
SKIP_FALCO=0
SKIP_WAZUH=0
OFFLINE=0
VERIFY_ONLY=0
DRY_RUN=0
STRICT="${STRICT:-0}"
ROOT_PREFIX="${ALETHEIA_TEST_ROOT:-}"
OS_NAME="${ALETHEIA_TEST_UNAME_S:-$(uname -s)}"
EFFECTIVE_EUID="${ALETHEIA_TEST_EUID:-${EUID}}"
ENROL_WAIT_S="${ALETHEIA_ENROL_WAIT_S:-8}"
TMP_WORK_DIR=""
KEY_BAK_FILE=""
KEY_TARGET_FILE=""

usage() {
  cat <<'EOF'
Usage: sudo ./setup-linux-logging.sh [options]

One-command Linux telemetry setup for Aletheia SOC:
  1. Enables persistent journald + auditd ATT&CK rules (50-aletheia.rules)
  2. Installs & configures Host Falco (modern_ebpf or kmod) writing JSON to /var/log/falco/events.json + logrotate
  3. Optionally installs & enrols Wazuh agent cleanly via authd.pass (no password on argv)

Options:
  --manager <host>         Wazuh Manager hostname or IP (optional; enables Wazuh install/enrol)
  --group <tenant>         Wazuh agent group / tenant ID (required with --manager)
  --event-port <port>      Wazuh events port (default: 1514)
  --authd-port <port>      Wazuh authd registration port (default: 1515)
  --password-file <path>   File containing Wazuh registration password
  --agent-name <name>      Override Wazuh agent name (default: short hostname)
  --wazuh-pkg <path>       Offline/local wazuh-agent .deb or .rpm package
  --wazuh-sha256 <hex>     Expected 64-hex SHA-256 checksum for Wazuh package
  --falco-pkg <path>       Offline/local falco .deb or .rpm package
  --falco-sha256 <hex>     Expected 64-hex SHA-256 checksum for local Falco package
  --sha256-manifest <path> Checksum manifest (sha256sum format) for downloaded/offline packages
  --falco-driver <driver>  modern_ebpf | kmod (default: modern_ebpf)
  --enable-high-volume     Also install opt-in 90-aletheia-high-volume.rules (jump/bastion hosts)
  --skip-auditd            Skip auditd and journald persistence setup
  --skip-falco             Skip Host Falco setup
  --skip-wazuh             Skip Wazuh agent installation even if --manager is set
  --offline                Refuse internet package downloads; require local packages when missing
  --verify                 Verify auditd, journald, Falco, and Wazuh health without changes
  --dry-run                Print planned actions without changing system state
  -h, --help               Show this help

Examples:
  sudo ./setup-linux-logging.sh --manager 192.0.2.10 --group acme --password-file ./reg.pass
  sudo ./setup-linux-logging.sh --skip-wazuh
  ./setup-linux-logging.sh --manager 192.0.2.10 --group acme --password-file ./reg.pass --dry-run
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manager)
      MANAGER="${2:-}"
      shift 2
      ;;
    --group)
      GROUP="${2:-}"
      shift 2
      ;;
    --event-port)
      EVENT_PORT="${2:-}"
      shift 2
      ;;
    --authd-port)
      AUTHD_PORT="${2:-}"
      shift 2
      ;;
    --password-file)
      PASSWORD_FILE="${2:-}"
      shift 2
      ;;
    --agent-name)
      AGENT_NAME="${2:-}"
      shift 2
      ;;
    --wazuh-pkg)
      WAZUH_PKG="${2:-}"
      shift 2
      ;;
    --wazuh-sha256)
      WAZUH_SHA256="${2:-}"
      shift 2
      ;;
    --falco-pkg)
      FALCO_PKG="${2:-}"
      shift 2
      ;;
    --falco-sha256)
      FALCO_SHA256="${2:-}"
      shift 2
      ;;
    --sha256-manifest)
      SHA256_MANIFEST="${2:-}"
      shift 2
      ;;
    --strict)
      STRICT=1
      shift
      ;;
    --falco-driver)
      FALCO_DRIVER="${2:-}"
      shift 2
      ;;
    --enable-high-volume)
      ENABLE_HIGH_VOLUME=1
      shift
      ;;
    --skip-auditd)
      SKIP_AUDITD=1
      shift
      ;;
    --skip-falco)
      SKIP_FALCO=1
      shift
      ;;
    --skip-wazuh)
      SKIP_WAZUH=1
      shift
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "${FALCO_DRIVER}" in
  modern_ebpf|kmod) ;;
  *)
    echo "Invalid --falco-driver '${FALCO_DRIVER}' (must be modern_ebpf or kmod)" >&2
    exit 2
    ;;
esac

if ! [[ "${EVENT_PORT}" =~ ^[0-9]+$ ]] || [[ "${EVENT_PORT}" -lt 1 || "${EVENT_PORT}" -gt 65535 ]]; then
  echo "Invalid --event-port '${EVENT_PORT}'" >&2
  exit 2
fi
if ! [[ "${AUTHD_PORT}" =~ ^[0-9]+$ ]] || [[ "${AUTHD_PORT}" -lt 1 || "${AUTHD_PORT}" -gt 65535 ]]; then
  echo "Invalid --authd-port '${AUTHD_PORT}'" >&2
  exit 2
fi
if [[ -z "${AGENT_NAME}" ]] || ! [[ "${AGENT_NAME}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
  echo "Invalid --agent-name '${AGENT_NAME}'" >&2
  exit 2
fi
if [[ -n "${MANAGER}" ]] && ! [[ "${MANAGER}" =~ ^[a-zA-Z0-9._:-]+$ ]]; then
  echo "Invalid --manager '${MANAGER}'" >&2
  exit 2
fi
if [[ -n "${GROUP}" ]] && ! [[ "${GROUP}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
  echo "Invalid --group '${GROUP}'" >&2
  exit 2
fi
if [[ -n "${WAZUH_SHA256}" ]] && ! [[ "${WAZUH_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Invalid --wazuh-sha256 '${WAZUH_SHA256}' (expected 64 hex chars)" >&2
  exit 2
fi
if [[ -n "${FALCO_SHA256}" ]] && ! [[ "${FALCO_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Invalid --falco-sha256 '${FALCO_SHA256}' (expected 64 hex chars)" >&2
  exit 2
fi
if [[ -n "${SHA256_MANIFEST}" && ! -f "${SHA256_MANIFEST}" ]]; then
  echo "SHA-256 manifest not found: ${SHA256_MANIFEST}" >&2
  exit 2
fi

if [[ "${VERIFY_ONLY}" -eq 0 && -n "${MANAGER}" && "${SKIP_WAZUH}" -eq 0 && -z "${GROUP}" ]]; then
  echo "Error: --group <tenant> is required when --manager is set." >&2
  exit 2
fi

for req in "${AUDIT_RULES_SRC}" "${FALCO_CONF_SRC}" "${FALCO_RULES_SRC}" "${FALCO_LOGROTATE_SRC}"; do
  if [[ ! -f "${req}" ]]; then
    echo "Missing baseline file: ${req}" >&2
    exit 2
  fi
done
if [[ "${ENABLE_HIGH_VOLUME}" -eq 1 && ! -f "${HIGH_VOL_RULES_SRC}" ]]; then
  echo "Missing high-volume baseline file: ${HIGH_VOL_RULES_SRC}" >&2
  exit 2
fi

cleanup_on_exit() {
  if [[ -n "${KEY_BAK_FILE:-}" && -f "${KEY_BAK_FILE}" && -n "${KEY_TARGET_FILE:-}" && ! -s "${KEY_TARGET_FILE}" ]]; then
    mkdir -p "$(dirname "${KEY_TARGET_FILE}")" || true
    cp -a "${KEY_BAK_FILE}" "${KEY_TARGET_FILE}" || true
  fi
  if [[ -n "${KEY_BAK_FILE:-}" && -f "${KEY_BAK_FILE}" ]]; then
    rm -f "${KEY_BAK_FILE}" || true
  fi
  if [[ -n "${TMP_WORK_DIR:-}" && -d "${TMP_WORK_DIR}" ]]; then
    rm -rf "${TMP_WORK_DIR}" || true
  fi
}

trap cleanup_on_exit EXIT

ensure_tmp_dir() {
  if [[ -z "${TMP_WORK_DIR}" || ! -d "${TMP_WORK_DIR}" ]]; then
    TMP_WORK_DIR="$(mktemp -d)"
  fi
}

chown_if_root() {
  if [[ "${EUID}" -eq 0 ]]; then
    chown "$@"
  fi
}

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

require_linux_live() {
  if [[ "${DRY_RUN}" -eq 0 && "${OS_NAME}" != "Linux" ]]; then
    echo "This command must run on Linux (detected: ${OS_NAME})." >&2
    exit 2
  fi
}

require_root_live() {
  if [[ "${DRY_RUN}" -eq 0 && "${EFFECTIVE_EUID}" -ne 0 ]]; then
    echo "Please run as root (sudo) to configure Linux logging baselines." >&2
    exit 2
  fi
}

detect_pkg_family() {
  if command -v apt-get >/dev/null 2>&1 || command -v dpkg >/dev/null 2>&1; then
    echo "deb"
    return 0
  fi
  if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 || command -v rpm >/dev/null 2>&1; then
    echo "rpm"
    return 0
  fi
  echo "unknown"
}

find_replay_script() {
  local cand
  for cand in \
    "${SCRIPT_DIR}/endpoint-history-export.sh" \
    "${SCRIPT_DIR}/../../../scripts/endpoint-history-export.sh"; do
    if [[ -f "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print tolower($1)}'
  else
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${file}"
  fi
}

lookup_manifest_sha256() {
  local manifest="$1" target_name="$2"
  awk -v want="${target_name}" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      h = tolower($1)
      f = $2
      sub(/^\*/, "", f)
      n = split(f, parts, "/")
      if (parts[n] == want) { print h; exit }
    }
  ' "${manifest}"
}

verify_pkg_checksum() {
  local pkg_file="$1" expected="$2" default_name="$3"
  local actual="" bname manifest_hash=""
  bname="$(basename "${pkg_file}")"

  if [[ -z "${expected}" && -n "${SHA256_MANIFEST}" ]]; then
    expected="$(lookup_manifest_sha256 "${SHA256_MANIFEST}" "${bname}")"
    if [[ -z "${expected}" && "${bname}" != "${default_name}" ]]; then
      expected="$(lookup_manifest_sha256 "${SHA256_MANIFEST}" "${default_name}")"
    fi
    if [[ -z "${expected}" ]]; then
      echo "Artifact '${bname}' not found in SHA-256 manifest ${SHA256_MANIFEST}" >&2
      exit 2
    fi
  fi

  if [[ -z "${expected}" && -f "${pkg_file}.sha256" ]]; then
    expected="$(awk '{print tolower($1); exit}' "${pkg_file}.sha256")"
  elif [[ -z "${expected}" && -f "${SCRIPT_DIR}/SHA256SUMS" ]]; then
    manifest_hash="$(lookup_manifest_sha256 "${SCRIPT_DIR}/SHA256SUMS" "${bname}")"
    if [[ -z "${manifest_hash}" && "${bname}" != "${default_name}" ]]; then
      manifest_hash="$(lookup_manifest_sha256 "${SCRIPT_DIR}/SHA256SUMS" "${default_name}")"
    fi
    expected="${manifest_hash}"
  fi

  if [[ -n "${expected}" ]]; then
    expected="$(printf '%s' "${expected}" | tr '[:upper:]' '[:lower:]')"
    if ! [[ "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
      echo "Invalid expected SHA-256 '${expected}' for ${pkg_file}" >&2
      exit 2
    fi
    actual="$(compute_sha256 "${pkg_file}")"
    if [[ "${actual}" != "${expected}" ]]; then
      echo "SHA-256 mismatch for ${pkg_file}: expected ${expected}, got ${actual}" >&2
      exit 1
    fi
    echo "[OK] SHA-256 verified: ${bname} (${actual})"
  else
    echo "[WARN] No SHA-256 checksum or manifest provided for ${bname}; relying on transport/package trust" >&2
    if [[ "${STRICT}" -eq 1 ]]; then
      echo "STRICT=1 requires --wazuh-sha256/--falco-sha256, --sha256-manifest, or ${pkg_file}.sha256" >&2
      exit 2
    fi
  fi
}

wazuh_installed_match() {
  local fam="$1" installed=""
  if [[ "${fam}" == "rpm" ]]; then
    if command -v rpm >/dev/null 2>&1; then
      installed="$(rpm -q --qf '%{VERSION}-%{RELEASE}' wazuh-agent 2>/dev/null || true)"
      [[ "${installed}" == "${WAZUH_VERSION}" ]]
      return $?
    fi
  elif [[ "${fam}" == "deb" ]]; then
    if command -v dpkg-query >/dev/null 2>&1; then
      installed="$(dpkg-query -W -f='${Status}\t${Version}\n' wazuh-agent 2>/dev/null || true)"
      [[ "${installed}" == "install ok installed"$'\t'"${WAZUH_VERSION}" ]]
      return $?
    fi
  fi
  return 1
}

read_password_to_file() {
  local dst="$1"
  local secret=""
  if [[ -n "${PASSWORD_FILE}" ]]; then
    if [[ ! -f "${PASSWORD_FILE}" ]]; then
      echo "Password file not found: ${PASSWORD_FILE}" >&2
      exit 2
    fi
    secret="$(tr -d '\r\n' < "${PASSWORD_FILE}")"
  elif [[ -t 0 ]]; then
    read -r -s -p "Wazuh registration password: " secret
    echo ""
  else
    echo "Pass --password-file <path> in non-interactive mode." >&2
    exit 2
  fi
  if [[ -z "${secret}" ]]; then
    echo "Registration password cannot be empty." >&2
    exit 2
  fi
  install -d -m 0750 "$(dirname "${dst}")"
  install -m 0640 /dev/null "${dst}"
  printf '%s' "${secret}" > "${dst}"
  secret=""
  if getent group wazuh >/dev/null 2>&1; then
    chown_if_root root:wazuh "${dst}"
  fi
}

verify_linux() {
  require_linux_live
  local failures=0
  local journal_dir="${ROOT_PREFIX}/var/log/journal"
  local audit_rule="${ROOT_PREFIX}/etc/audit/rules.d/50-aletheia.rules"
  local falco_dir="${ROOT_PREFIX}/etc/falco"
  local ossec_dir="${ROOT_PREFIX}/var/ossec"

  if [[ "${SKIP_AUDITD}" -eq 0 ]]; then
    if [[ -d "${journal_dir}" ]]; then
      echo "[OK] Persistent journald directory ${journal_dir} exists"
    else
      echo "[FAIL] ${journal_dir} missing (journald history may be volatile)"
      failures=$((failures + 1))
    fi

    if [[ -f "${audit_rule}" ]]; then
      echo "[OK] ${audit_rule} installed"
    else
      echo "[FAIL] ${audit_rule} missing"
      failures=$((failures + 1))
    fi

    if command -v auditctl >/dev/null 2>&1 && auditctl -l 2>/dev/null | grep -qE -- '-k (soc_|module-load)'; then
      echo "[OK] auditctl shows loaded Aletheia syscall keys"
    else
      echo "[FAIL] auditctl missing or Aletheia audit keys not loaded"
      failures=$((failures + 1))
    fi
  fi

  if [[ "${SKIP_FALCO}" -eq 0 ]]; then
    if [[ -f "${falco_dir}/falco.yaml" && -f "${falco_dir}/aletheia_linux_rules.yaml" ]]; then
      echo "[OK] Falco baseline config and rules installed in ${falco_dir}"
    else
      echo "[FAIL] Missing ${falco_dir}/falco.yaml or ${falco_dir}/aletheia_linux_rules.yaml"
      failures=$((failures + 1))
    fi

    if systemctl is-active --quiet falco-modern-bpf || systemctl is-active --quiet falco-kmod || systemctl is-active --quiet falco; then
      echo "[OK] Falco systemd service is active"
    else
      echo "[FAIL] No active Falco systemd service found"
      failures=$((failures + 1))
    fi
  fi

  if [[ "${SKIP_WAZUH}" -eq 0 ]] && [[ -f "${ossec_dir}/etc/ossec.conf" || -n "${MANAGER}" ]]; then
    if systemctl is-active --quiet wazuh-agent; then
      echo "[OK] wazuh-agent service is active"
    else
      echo "[FAIL] wazuh-agent service is not active"
      failures=$((failures + 1))
    fi
    if [[ -s "${ossec_dir}/etc/client.keys" ]]; then
      echo "[OK] ${ossec_dir}/etc/client.keys populated"
    else
      echo "[FAIL] ${ossec_dir}/etc/client.keys empty or missing"
      failures=$((failures + 1))
    fi
    if [[ -f "${ossec_dir}/etc/shared/merged.mg" ]] && grep -q "tenant_id" "${ossec_dir}/etc/shared/merged.mg"; then
      echo "[OK] tenant_id present in ${ossec_dir}/etc/shared/merged.mg"
    else
      echo "[FAIL] tenant_id missing in ${ossec_dir}/etc/shared/merged.mg"
      failures=$((failures + 1))
    fi
  fi

  [[ "${failures}" -eq 0 ]] || exit 1
  echo "[OK] Linux telemetry baseline verification passed."
}

setup_auditd() {
  local journal_dir="${ROOT_PREFIX}/var/log/journal"
  local audit_dir="${ROOT_PREFIX}/etc/audit/rules.d"
  run_cmd mkdir -p "${journal_dir}"
  if command -v systemd-tmpfiles >/dev/null 2>&1 || [[ "${DRY_RUN}" -eq 1 ]]; then
    run_cmd systemd-tmpfiles --create --prefix "${journal_dir}"
  fi

  if [[ "${DRY_RUN}" -eq 1 ]] || ! command -v auditctl >/dev/null 2>&1; then
    local fam
    fam="$(detect_pkg_family)"
    if [[ "${OFFLINE}" -eq 1 && "${DRY_RUN}" -eq 0 ]]; then
      echo "Error: auditctl missing and --offline is set. Install auditd/audit before re-running." >&2
      exit 2
    fi
    if [[ "${fam}" == "deb" ]]; then
      run_cmd apt-get update
      run_cmd apt-get install -y auditd audispd-plugins
    elif [[ "${fam}" == "rpm" ]]; then
      if command -v dnf >/dev/null 2>&1; then
        run_cmd dnf install -y audit
      else
        run_cmd yum install -y audit
      fi
    elif [[ "${DRY_RUN}" -eq 0 ]]; then
      echo "Unsupported Linux package manager for automatic auditd install." >&2
      exit 2
    fi
  fi

  run_cmd install -d -m 0750 "${audit_dir}"
  run_cmd install -m 0640 "${AUDIT_RULES_SRC}" "${audit_dir}/50-aletheia.rules"
  if [[ "${ENABLE_HIGH_VOLUME}" -eq 1 ]]; then
    run_cmd install -m 0640 "${HIGH_VOL_RULES_SRC}" "${audit_dir}/90-aletheia-high-volume.rules"
  fi

  run_cmd systemctl enable --now auditd
  if command -v augenrules >/dev/null 2>&1 || [[ "${DRY_RUN}" -eq 1 ]]; then
    run_cmd augenrules --load
  else
    run_cmd auditctl -R "${audit_dir}/50-aletheia.rules"
  fi
}

install_falco_online_deb() {
  local tmp_asc
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] Download Falco GPG key with curl -fsSL -o, dearmor into /usr/share/keyrings/falco-archive-keyring.gpg, add apt source, and apt-get install -y falco"
    return 0
  fi
  ensure_tmp_dir
  tmp_asc="${TMP_WORK_DIR}/falcosecurity-packages.asc"
  curl -fsSL -o "${tmp_asc}" https://falco.org/repo/falcosecurity-packages.asc
  mkdir -p "${ROOT_PREFIX}/usr/share/keyrings" "${ROOT_PREFIX}/etc/apt/sources.list.d"
  gpg --dearmor --yes -o "${ROOT_PREFIX}/usr/share/keyrings/falco-archive-keyring.gpg" "${tmp_asc}"
  rm -f "${tmp_asc}"
  cat <<'EOF' > "${ROOT_PREFIX}/etc/apt/sources.list.d/falcosecurity.list"
deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main
EOF
  apt-get update
  DEBIAN_FRONTEND=noninteractive FALCO_FRONTEND=noninteractive apt-get install -y falco
}

install_falco_online_rpm() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] Import Falco GPG key, write /etc/yum.repos.d/falcosecurity.repo, and install falco"
    return 0
  fi
  rpm --import https://falco.org/repo/falcosecurity-packages.asc
  mkdir -p "${ROOT_PREFIX}/etc/yum.repos.d"
  cat <<'EOF' > "${ROOT_PREFIX}/etc/yum.repos.d/falcosecurity.repo"
[falcosecurity]
name=Falco Security
baseurl=https://download.falco.org/packages/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=https://falco.org/repo/falcosecurity-packages.asc
EOF
  if command -v dnf >/dev/null 2>&1; then
    FALCO_FRONTEND=noninteractive dnf install -y falco
  else
    FALCO_FRONTEND=noninteractive yum install -y falco
  fi
}

setup_falco() {
  if [[ "${FALCO_DRIVER}" == "modern_ebpf" && "${DRY_RUN}" -eq 0 && ! -e "${ROOT_PREFIX}/sys/kernel/btf/vmlinux" ]]; then
    echo "[WARN] /sys/kernel/btf/vmlinux not found; consider passing --falco-driver kmod on older kernels." >&2
  fi

  local fam
  fam="$(detect_pkg_family)"

  if [[ "${DRY_RUN}" -eq 1 ]] || ! command -v falco >/dev/null 2>&1; then
    if [[ -n "${FALCO_PKG}" ]]; then
      if [[ "${DRY_RUN}" -eq 0 && ! -f "${FALCO_PKG}" ]]; then
        echo "Falco package not found: ${FALCO_PKG}" >&2
        exit 2
      fi
      if [[ "${DRY_RUN}" -eq 0 ]]; then
        verify_pkg_checksum "${FALCO_PKG}" "${FALCO_SHA256}" "$(basename "${FALCO_PKG}")"
      fi
      if [[ "${FALCO_PKG}" == *.deb ]] || [[ "${FALCO_PKG}" != *.rpm && "${fam}" == "deb" ]]; then
        run_cmd dpkg -i "${FALCO_PKG}"
      else
        run_cmd rpm -Uvh "${FALCO_PKG}"
      fi
    else
      if [[ "${OFFLINE}" -eq 1 && "${DRY_RUN}" -eq 0 ]]; then
        echo "Error: falco binary missing and --offline set without --falco-pkg <path>." >&2
        exit 2
      fi
      if [[ "${fam}" == "deb" ]]; then
        install_falco_online_deb
      elif [[ "${fam}" == "rpm" ]]; then
        install_falco_online_rpm
      elif [[ "${DRY_RUN}" -eq 0 ]]; then
        echo "Unsupported Linux package manager for automatic Falco install." >&2
        exit 2
      fi
    fi
  fi

  local falco_dir="${ROOT_PREFIX}/etc/falco"
  local logrotate_dir="${ROOT_PREFIX}/etc/logrotate.d"
  local falco_log_dir="${ROOT_PREFIX}/var/log/falco"
  local bak_dir="${ROOT_PREFIX}/var/backups/aletheia"
  run_cmd install -d -m 0750 "${falco_dir}" "${logrotate_dir}"

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -f "${falco_dir}/falco.yaml" ]]; then
      echo "[DRY-RUN] Back up existing ${falco_dir}/falco.yaml -> ${bak_dir}/falco.yaml.<ts>"
    fi
  elif [[ -f "${falco_dir}/falco.yaml" ]]; then
    local falco_bak="${bak_dir}/falco.yaml.$(date +%s)"
    mkdir -p "${bak_dir}"
    cp -a "${falco_dir}/falco.yaml" "${falco_bak}"
    echo "[OK] Backed up existing ${falco_dir}/falco.yaml -> ${falco_bak}"
  fi

  if [[ "${FALCO_DRIVER}" == "kmod" ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[DRY-RUN] Install ${FALCO_CONF_SRC} with engine.kind=kmod -> ${falco_dir}/falco.yaml"
    else
      local tmp_falco
      ensure_tmp_dir
      tmp_falco="${TMP_WORK_DIR}/falco.yaml.kmod"
      sed 's/^[[:space:]]*kind:[[:space:]]*modern_ebpf[[:space:]]*$/  kind: kmod/' "${FALCO_CONF_SRC}" > "${tmp_falco}"
      if ! grep -qE '^[[:space:]]*kind:[[:space:]]*kmod[[:space:]]*$' "${tmp_falco}"; then
        echo "Failed to switch Falco engine.kind to kmod in ${FALCO_CONF_SRC}" >&2
        exit 1
      fi
      install -m 0640 "${tmp_falco}" "${falco_dir}/falco.yaml"
    fi
  else
    run_cmd install -m 0640 "${FALCO_CONF_SRC}" "${falco_dir}/falco.yaml"
  fi
  run_cmd install -m 0640 "${FALCO_RULES_SRC}" "${falco_dir}/aletheia_linux_rules.yaml"
  run_cmd install -m 0644 "${FALCO_LOGROTATE_SRC}" "${logrotate_dir}/aletheia-falco"
  run_cmd install -d -m 0750 "${falco_log_dir}"

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] systemctl daemon-reload && systemctl enable --now falco-${FALCO_DRIVER/modern_ebpf/modern-bpf} (or falco)"
  else
    systemctl daemon-reload
    if [[ "${FALCO_DRIVER}" == "kmod" ]] && systemctl list-unit-files | grep -q '^falco-kmod\.service'; then
      systemctl enable --now falco-kmod
      systemctl restart falco-kmod
    elif systemctl list-unit-files | grep -q '^falco-modern-bpf\.service'; then
      systemctl enable --now falco-modern-bpf
      systemctl restart falco-modern-bpf
    elif systemctl list-unit-files | grep -q '^falco\.service'; then
      systemctl enable --now falco
      systemctl restart falco
    else
      echo "Falco installed, but no Falco systemd unit was found." >&2
      exit 1
    fi
  fi
}

setup_wazuh() {
  local fam arch pkg_name pkg_url pkg_file
  fam="$(detect_pkg_family)"
  arch="$(uname -m)"

  if [[ "${fam}" == "deb" ]]; then
    if [[ "${arch}" == "aarch64" || "${arch}" == "arm64" ]]; then
      pkg_name="wazuh-agent_${WAZUH_VERSION}_arm64.deb"
    else
      pkg_name="wazuh-agent_${WAZUH_VERSION}_amd64.deb"
    fi
    pkg_url="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/${pkg_name}"
  else
    if [[ "${arch}" == "aarch64" || "${arch}" == "arm64" ]]; then
      pkg_name="wazuh-agent-${WAZUH_VERSION}.aarch64.rpm"
    else
      pkg_name="wazuh-agent-${WAZUH_VERSION}.x86_64.rpm"
    fi
    pkg_url="https://packages.wazuh.com/4.x/yum/${pkg_name}"
  fi

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${PASSWORD_FILE}" && ! -f "${PASSWORD_FILE}" ]]; then
      echo "Password file not found: ${PASSWORD_FILE}" >&2
      exit 2
    fi
    if [[ "${OFFLINE}" -eq 1 && -z "${WAZUH_PKG}" ]]; then
      echo "Error: --offline set without --wazuh-pkg <path>." >&2
      exit 2
    fi
    echo "[DRY-RUN] Install/enrol Wazuh agent (pkg=${WAZUH_PKG:-$pkg_url}) Manager=${MANAGER}:${EVENT_PORT} Authd=${AUTHD_PORT} Group=${GROUP} AgentName=${AGENT_NAME}"
    echo "[DRY-RUN] Write /var/ossec/etc/authd.pass (0640), install endpoint-history-export.sh into active-response/bin, enable wazuh-agent, and verify tenant_id"
    return 0
  fi

  if [[ -n "${WAZUH_PKG}" && ! -f "${WAZUH_PKG}" ]]; then
    echo "Wazuh package not found: ${WAZUH_PKG}" >&2
    exit 2
  fi

  local ossec_dir="${ROOT_PREFIX}/var/ossec"
  local key_file="${ossec_dir}/etc/client.keys"
  KEY_TARGET_FILE="${key_file}"
  if [[ -s "${key_file}" ]]; then
    ensure_tmp_dir
    KEY_BAK_FILE="${TMP_WORK_DIR}/client.keys.bak"
    cp -a "${key_file}" "${KEY_BAK_FILE}"
    chmod 0600 "${KEY_BAK_FILE}"
  fi

  if wazuh_installed_match "${fam}" && [[ -f "${ossec_dir}/etc/ossec.conf" ]]; then
    echo "[OK] wazuh-agent ${WAZUH_VERSION} already installed; skipping package download and install"
  else
    if [[ -n "${WAZUH_PKG}" ]]; then
      pkg_file="${WAZUH_PKG}"
    else
      if [[ "${OFFLINE}" -eq 1 ]]; then
        echo "Error: --offline set without --wazuh-pkg <path>." >&2
        exit 2
      fi
      ensure_tmp_dir
      pkg_file="${TMP_WORK_DIR}/${pkg_name}"
      echo "[*] Downloading ${pkg_url}"
      curl -fsSL -o "${pkg_file}" "${pkg_url}"
    fi

    verify_pkg_checksum "${pkg_file}" "${WAZUH_SHA256}" "${pkg_name}"

    if [[ "${pkg_file}" == *.deb ]] || [[ "${pkg_file}" != *.rpm && "${fam}" == "deb" ]]; then
      WAZUH_MANAGER="${MANAGER}" \
      WAZUH_MANAGER_PORT="${EVENT_PORT}" \
      WAZUH_REGISTRATION_SERVER="${MANAGER}" \
      WAZUH_REGISTRATION_PORT="${AUTHD_PORT}" \
      WAZUH_AGENT_GROUP="${GROUP}" \
      WAZUH_AGENT_NAME="${AGENT_NAME}" \
        dpkg -i "${pkg_file}"
    else
      WAZUH_MANAGER="${MANAGER}" \
      WAZUH_MANAGER_PORT="${EVENT_PORT}" \
      WAZUH_REGISTRATION_SERVER="${MANAGER}" \
      WAZUH_REGISTRATION_PORT="${AUTHD_PORT}" \
      WAZUH_AGENT_GROUP="${GROUP}" \
      WAZUH_AGENT_NAME="${AGENT_NAME}" \
        rpm -Uvh "${pkg_file}"
    fi
  fi

  if [[ ! -s "${key_file}" ]]; then
    read_password_to_file "${ossec_dir}/etc/authd.pass"
  fi

  if replay_src="$(find_replay_script)"; then
    install -d -m 0750 "${ossec_dir}/active-response/bin"
    install -m 0750 "${replay_src}" "${ossec_dir}/active-response/bin/endpoint-history-export.sh"
  fi

  systemctl daemon-reload
  systemctl enable --now wazuh-agent
  systemctl restart wazuh-agent
  sleep "${ENROL_WAIT_S}"

  if [[ ! -s "${key_file}" ]]; then
    if [[ -n "${KEY_BAK_FILE}" && -f "${KEY_BAK_FILE}" ]]; then
      mkdir -p "$(dirname "${key_file}")"
      cp -a "${KEY_BAK_FILE}" "${key_file}"
    fi
    echo "Wazuh enrolment failed: ${key_file} is empty. Check ${ossec_dir}/logs/ossec.log" >&2
    exit 1
  fi
  if [[ -n "${KEY_BAK_FILE}" && -f "${KEY_BAK_FILE}" ]]; then
    rm -f "${KEY_BAK_FILE}"
    KEY_BAK_FILE=""
  fi

  if [[ -f "${ossec_dir}/etc/shared/merged.mg" ]] && ! grep -q "tenant_id" "${ossec_dir}/etc/shared/merged.mg"; then
    echo "Group '${GROUP}' missing tenant_id in ${ossec_dir}/etc/shared/merged.mg" >&2
    exit 1
  fi
}

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  verify_linux
  exit 0
fi

require_linux_live
require_root_live

if [[ "${SKIP_AUDITD}" -eq 0 ]]; then
  setup_auditd
fi

if [[ "${SKIP_FALCO}" -eq 0 ]]; then
  setup_falco
fi

if [[ -n "${MANAGER}" && "${SKIP_WAZUH}" -eq 0 ]]; then
  setup_wazuh
fi

echo "[OK] Linux automated logging setup finished (FalcoDriver=${FALCO_DRIVER}, DryRun=${DRY_RUN})."
echo "Verify on cluster: make debug-dataflow HOST=${AGENT_NAME} && make wazuh-verify-collection HOST=${AGENT_NAME} EXPECT_TENANT=<tenant>"
