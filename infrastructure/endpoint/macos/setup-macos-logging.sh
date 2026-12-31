#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ULS_SCRIPT="${SCRIPT_DIR}/configure-macos-uls.sh"

TIER="2"
SKIP_ULS=0
RESET_MODE=0
MANAGER=""
GROUP=""
EVENT_PORT="1514"
AUTHD_PORT="1515"
PASSWORD_FILE=""
AGENT_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || uname -n)"
AGENT_NAME="${AGENT_NAME%%.*}"
WAZUH_PKG=""
WAZUH_SHA256=""
SHA256_MANIFEST=""
WAZUH_VERSION="4.14.7-1"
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
Usage: sudo ./setup-macos-logging.sh [options]

One-command macOS telemetry setup for Aletheia SOC:
  1. Applies ULS subsystem persistence + NDJSON LaunchDaemon + newsyslog via configure-macos-uls.sh
  2. Optionally installs & enrols Wazuh agent, ensures aletheia.tenant_id label, and places replay helper

Options:
  --tier 1|2|3             macOS ULS telemetry tier (default: 2)
  --skip-uls               Skip ULS configuration & LaunchDaemon setup
  --reset                  Reset ULS subsystem overrides via configure-macos-uls.sh --reset
  --manager <host>         Wazuh Manager hostname or IP (optional; enables Wazuh install/enrol)
  --group <tenant>         Wazuh agent group / tenant ID (required with --manager)
  --event-port <port>      Wazuh events port (default: 1514)
  --authd-port <port>      Wazuh authd registration port (default: 1515)
  --password-file <path>   File containing Wazuh registration password (never passed on argv)
  --agent-name <name>      Override Wazuh agent name (default: short hostname)
  --wazuh-pkg <path>       Offline/local wazuh-agent .pkg path
  --wazuh-sha256 <hex>     Expected 64-hex SHA-256 checksum for the Wazuh .pkg
  --sha256-manifest <path> Checksum manifest (sha256sum format) for downloaded/offline packages
  --skip-wazuh             Skip Wazuh agent installation even if --manager is set
  --offline                Refuse internet downloads; require --wazuh-pkg when enrolling
  --verify                 Verify ULS persistence, LaunchDaemon, and Wazuh health
  --dry-run                Print planned actions without changing system state
  -h, --help               Show this help

Examples:
  sudo ./setup-macos-logging.sh --manager 192.0.2.10 --group acme --password-file ./reg.pass
  sudo ./setup-macos-logging.sh --tier 2 --skip-wazuh
  ./setup-macos-logging.sh --manager 192.0.2.10 --group acme --password-file ./reg.pass --dry-run
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      TIER="${2:-}"
      shift 2
      ;;
    --skip-uls)
      SKIP_ULS=1
      shift
      ;;
    --reset)
      RESET_MODE=1
      shift
      ;;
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
    --sha256-manifest)
      SHA256_MANIFEST="${2:-}"
      shift 2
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

case "${TIER}" in
  1|2|3) ;;
  *)
    echo "Invalid --tier '${TIER}' (expected 1, 2, or 3)" >&2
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
if [[ -n "${SHA256_MANIFEST}" && ! -f "${SHA256_MANIFEST}" ]]; then
  echo "SHA-256 manifest not found: ${SHA256_MANIFEST}" >&2
  exit 2
fi

if [[ "${VERIFY_ONLY}" -eq 0 && "${RESET_MODE}" -eq 0 && -n "${MANAGER}" && "${SKIP_WAZUH}" -eq 0 && -z "${GROUP}" ]]; then
  echo "Error: --group <tenant> is required when --manager is set." >&2
  exit 2
fi

if [[ ! -x "${ULS_SCRIPT}" ]]; then
  echo "Required helper missing or not executable: ${ULS_SCRIPT}" >&2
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

require_macos_live() {
  if [[ "${DRY_RUN}" -eq 0 && "${OS_NAME}" != "Darwin" ]]; then
    echo "This command must run on macOS (detected: ${OS_NAME})." >&2
    exit 2
  fi
}

require_root_live() {
  if [[ "${DRY_RUN}" -eq 0 && "${EFFECTIVE_EUID}" -ne 0 ]]; then
    echo "Please run as root (sudo) to install packages or modify macOS logging." >&2
    exit 2
  fi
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
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print tolower($1)}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print tolower($1)}'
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

verify_pkg_integrity() {
  local pkg_file="$1" expected="$2" default_name="$3" is_online="$4"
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
  elif [[ "${is_online}" -eq 1 ]] && command -v pkgutil >/dev/null 2>&1; then
    if ! pkgutil --check-signature "${pkg_file}" >/dev/null 2>&1; then
      echo "macOS package signature check failed for downloaded ${pkg_file} (pass --wazuh-sha256 or --sha256-manifest)" >&2
      exit 1
    fi
    echo "[OK] pkgutil signature verified for ${bname}"
  else
    echo "[WARN] No SHA-256 checksum or manifest provided for ${bname}; relying on transport/local trust" >&2
    if [[ "${STRICT}" -eq 1 ]]; then
      echo "STRICT=1 requires --wazuh-sha256, --sha256-manifest, or ${pkg_file}.sha256" >&2
      exit 2
    fi
  fi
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
  if dscl . -read /Groups/wazuh >/dev/null 2>&1; then
    chown_if_root root:wazuh "${dst}"
  fi
}

ensure_tenant_label() {
  local conf="$1"
  local tenant="$2"
  python3 - "${conf}" "${tenant}" <<'PY'
import re, sys
from pathlib import Path
from xml.sax.saxutils import escape

conf_path = Path(sys.argv[1])
tenant = sys.argv[2]
conf_path.parent.mkdir(parents=True, exist_ok=True)
text = conf_path.read_text(encoding="utf-8") if conf_path.exists() else "<ossec_config>\n</ossec_config>\n"
if re.search(r'<label\s+key=["\']aletheia\.tenant_id["\']>', text):
    print(f"[OK] aletheia.tenant_id label already present in {conf_path}")
    sys.exit(0)

safe_tenant = escape(tenant, {'"': "&quot;", "'": "&apos;"})
block = f"\n<ossec_config>\n  <labels><label key=\"aletheia.tenant_id\">{safe_tenant}</label></labels>\n</ossec_config>\n"
conf_path.write_text(text.rstrip() + block, encoding="utf-8")
print(f"[OK] Appended aletheia.tenant_id={tenant} label to {conf_path}")
PY
}

verify_wazuh_macos() {
  local ossec_dir="${ROOT_PREFIX}/Library/Ossec"
  local conf="${ossec_dir}/etc/ossec.conf"
  local keys="${ossec_dir}/etc/client.keys"
  local merged="${ossec_dir}/etc/shared/merged.mg"
  local wazuh_ctl="${ossec_dir}/bin/wazuh-control"
  local failures=0

  if [[ ! -f "${conf}" ]]; then
    if [[ -n "${MANAGER}" ]]; then
      echo "[FAIL] Wazuh agent not installed (${conf} missing)"
      return 1
    fi
    echo "[INFO] Wazuh agent not installed on host; skipping Wazuh checks."
    return 0
  fi

  if [[ -x "${wazuh_ctl}" ]] && "${wazuh_ctl}" status 2>/dev/null | grep -q "is running"; then
    echo "[OK] wazuh-agent is running"
  else
    echo "[FAIL] wazuh-agent service is not running"
    failures=$((failures + 1))
  fi

  if [[ -s "${keys}" ]]; then
    echo "[OK] ${keys} populated"
  else
    echo "[FAIL] ${keys} empty or missing"
    failures=$((failures + 1))
  fi

  if [[ -f "${merged}" ]] && grep -q "tenant_id" "${merged}"; then
    echo "[OK] tenant_id present in ${merged}"
  else
    echo "[FAIL] tenant_id missing from ${merged}"
    failures=$((failures + 1))
  fi
  return "${failures}"
}

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  require_macos_live
  failures=0
  if [[ "${SKIP_ULS}" -eq 0 ]]; then
    if ! "${ULS_SCRIPT}" --tier "${TIER}" --verify; then
      failures=$((failures + 1))
    fi
  fi
  if [[ "${SKIP_WAZUH}" -eq 0 ]]; then
    if ! verify_wazuh_macos; then
      failures=$((failures + 1))
    fi
  fi
  [[ "${failures}" -eq 0 ]] || exit 1
  echo "[OK] macOS automated logging verification passed."
  exit 0
fi

if [[ "${RESET_MODE}" -eq 1 ]]; then
  require_macos_live
  require_root_live
  uls_args=(--tier "${TIER}" --reset)
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    uls_args+=(--dry-run)
  fi
  "${ULS_SCRIPT}" "${uls_args[@]}"
  exit 0
fi

require_macos_live
require_root_live

if [[ "${SKIP_ULS}" -eq 0 ]]; then
  uls_args=(--tier "${TIER}" --install-daemon)
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    uls_args+=(--dry-run)
  fi
  "${ULS_SCRIPT}" "${uls_args[@]}"
fi

if [[ -n "${MANAGER}" && "${SKIP_WAZUH}" -eq 0 ]]; then
  arch="$(uname -m)"
  if [[ "${arch}" == "arm64" ]]; then
    pkg_name="wazuh-agent-${WAZUH_VERSION}.arm64.pkg"
  else
    pkg_name="wazuh-agent-${WAZUH_VERSION}.intel64.pkg"
  fi
  pkg_url="https://packages.wazuh.com/4.x/macos/${pkg_name}"

  is_online_pkg=0
  if [[ -n "${WAZUH_PKG}" ]]; then
    if [[ "${DRY_RUN}" -eq 0 && ! -f "${WAZUH_PKG}" ]]; then
      echo "Wazuh package not found: ${WAZUH_PKG}" >&2
      exit 2
    fi
    pkg_file="${WAZUH_PKG}"
  else
    if [[ "${OFFLINE}" -eq 1 ]]; then
      echo "Error: --offline set without --wazuh-pkg <path>." >&2
      exit 2
    fi
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      pkg_file="/tmp/${pkg_name}"
      echo "[DRY-RUN] curl -fsSL -o ${pkg_file} ${pkg_url}"
    else
      ensure_tmp_dir
      pkg_file="${TMP_WORK_DIR}/${pkg_name}"
      echo "[*] Downloading ${pkg_url}"
      curl -fsSL -o "${pkg_file}" "${pkg_url}"
      is_online_pkg=1
    fi
  fi

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${PASSWORD_FILE}" && ! -f "${PASSWORD_FILE}" ]]; then
      echo "Password file not found: ${PASSWORD_FILE}" >&2
      exit 2
    fi
    echo "[DRY-RUN] Verify SHA-256 / signature for ${pkg_file}"
    echo "[DRY-RUN] WAZUH_MANAGER=${MANAGER} WAZUH_MANAGER_PORT=${EVENT_PORT} WAZUH_REGISTRATION_SERVER=${MANAGER} WAZUH_REGISTRATION_PORT=${AUTHD_PORT} WAZUH_AGENT_GROUP=${GROUP} WAZUH_AGENT_NAME=${AGENT_NAME} installer -pkg ${pkg_file} -target /"
    echo "[DRY-RUN] Write /Library/Ossec/etc/authd.pass (0640), ensure aletheia.tenant_id label=${GROUP}, install active-response replay script, and start wazuh-control"
  else
    verify_pkg_integrity "${pkg_file}" "${WAZUH_SHA256}" "${pkg_name}" "${is_online_pkg}"
    ossec_dir="${ROOT_PREFIX}/Library/Ossec"
    key_file="${ossec_dir}/etc/client.keys"
    KEY_TARGET_FILE="${key_file}"
    if [[ -s "${key_file}" ]]; then
      ensure_tmp_dir
      KEY_BAK_FILE="${TMP_WORK_DIR}/client.keys.bak"
      cp -a "${key_file}" "${KEY_BAK_FILE}"
      chmod 0600 "${KEY_BAK_FILE}"
    fi

    WAZUH_MANAGER="${MANAGER}" \
    WAZUH_MANAGER_PORT="${EVENT_PORT}" \
    WAZUH_REGISTRATION_SERVER="${MANAGER}" \
    WAZUH_REGISTRATION_PORT="${AUTHD_PORT}" \
    WAZUH_AGENT_GROUP="${GROUP}" \
    WAZUH_AGENT_NAME="${AGENT_NAME}" \
      installer -pkg "${pkg_file}" -target "${ROOT_PREFIX:-/}"

    if [[ ! -s "${key_file}" ]]; then
      read_password_to_file "${ossec_dir}/etc/authd.pass"
    else
      echo "[OK] Existing ${key_file} preserved"
    fi

    ensure_tenant_label "${ossec_dir}/etc/ossec.conf" "${GROUP}"

    if replay_src="$(find_replay_script)"; then
      mkdir -p "${ossec_dir}/active-response/bin"
      install -m 0750 "${replay_src}" "${ossec_dir}/active-response/bin/endpoint-history-export.sh"
    fi

    "${ossec_dir}/bin/wazuh-control" restart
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
      echo "Group '${GROUP}' appears empty or unpopulated in ${ossec_dir}/etc/shared/merged.mg" >&2
      exit 1
    fi
  fi
fi

echo "[OK] macOS automated logging setup finished (Tier=${TIER}, DryRun=${DRY_RUN})."
echo "Verify on cluster: make debug-dataflow HOST=${AGENT_NAME} && make wazuh-verify-collection HOST=<host> EXPECT_TENANT=<tenant>"
