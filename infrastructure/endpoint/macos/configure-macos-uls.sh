#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_PREFIX="${ALETHEIA_TEST_ROOT:-}"
OS_NAME="${ALETHEIA_TEST_UNAME_S:-$(uname -s)}"
EFFECTIVE_EUID="${ALETHEIA_TEST_EUID:-${EUID}}"
PLIST_SRC="${SCRIPT_DIR}/com.aletheia.uls-stream.plist"
NEWSYSLOG_SRC="${SCRIPT_DIR}/aletheia-uls.newsyslog.conf"
PLIST_DST="${ROOT_PREFIX}/Library/LaunchDaemons/com.aletheia.uls-stream.plist"
NEWSYSLOG_DST="${ROOT_PREFIX}/etc/newsyslog.d/aletheia-uls.conf"
DAEMON_LABEL="com.aletheia.uls-stream"
LOG_DIR="${ROOT_PREFIX}/var/log/aletheia"
NDJSON_LOG="${ROOT_PREFIX}/var/log/aletheia/uls.ndjson"
ERR_LOG="${ROOT_PREFIX}/var/log/aletheia/uls-stream.err"
PID_FILE="${ROOT_PREFIX}/var/run/aletheia-uls.pid"
VERIFY_POLL_S="${ALETHEIA_VERIFY_POLL_S:-1}"
STRICT="${STRICT:-0}"

TIER="2"
INSTALL_DAEMON=0
VERIFY_ONLY=0
RESET_MODE=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: sudo ./configure-macos-uls.sh [options]
  --tier 1|2|3       Subsystem logging depth to persist (default: 2)
  --install-daemon   Install LaunchDaemon (/Library/LaunchDaemons) & newsyslog rotation
  --verify           Check log config --status and LaunchDaemon health without changes
  --reset            Reset configured ULS subsystems back to Apple defaults
  --dry-run          Print commands without modifying system state
  -h, --help         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      TIER="${2:-}"
      shift 2
      ;;
    --install-daemon)
      INSTALL_DAEMON=1
      shift
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    --reset)
      RESET_MODE=1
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
    echo "Invalid --tier '${TIER}' (must be 1, 2, or 3)" >&2
    exit 2
    ;;
esac

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

require_macos() {
  if [[ "${OS_NAME}" != "Darwin" ]]; then
    echo "This script must run on macOS (detected: ${OS_NAME})." >&2
    exit 2
  fi
}

require_root_for_write() {
  if [[ "${DRY_RUN}" -eq 0 && "${EFFECTIVE_EUID}" -ne 0 ]]; then
    echo "Please run as root (sudo) to modify system ULS config or LaunchDaemons." >&2
    exit 2
  fi
}

chown_if_root() {
  if [[ "${EUID}" -eq 0 ]]; then
    chown "$@"
  fi
}

macos_major_version() {
  local ver
  ver="$(sw_vers -productVersion 2>/dev/null || echo "0")"
  echo "${ver%%.*}"
}

TIER1_PAIRS=(
  "com.apple.security:debug"
  "com.apple.TCC:debug"
  "com.apple.opendirectory:info"
  "com.apple.xpc:info"
  "com.apple.backgroundtaskmanagement:info"
  "com.apple.network:info"
)

TIER2_PAIRS=(
  "com.apple.gk:debug"
  "com.apple.ManagedClient:info"
  "com.apple.systemextensions:info"
)

TIER3_PAIRS=(
  "com.apple.coreduet:debug"
)

selected_pairs() {
  local p
  for p in "${TIER1_PAIRS[@]}"; do echo "${p}"; done
  if [[ "${TIER}" -ge 2 ]]; then
    for p in "${TIER2_PAIRS[@]}"; do echo "${p}"; done
  fi
  if [[ "${TIER}" -ge 3 ]]; then
    for p in "${TIER3_PAIRS[@]}"; do echo "${p}"; done
  fi
}

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  require_macos
  major="$(macos_major_version)"
  failures=0
  while IFS=: read -r subsys expected_lvl; do
    if [[ "${subsys}" == "com.apple.backgroundtaskmanagement" && "${major}" -lt 13 ]]; then
      echo "[SKIP] ${subsys} (macOS 13+ Ventura required; host is ${major}.x)"
      continue
    fi
    status_out="$(log config --status --subsystem "${subsys}" 2>&1 || true)"
    if echo "${status_out}" | grep -qiE "DEFAULT Level: ${expected_lvl}.*persist" || echo "${status_out}" | grep -qi "${expected_lvl}"; then
      echo "[OK] ${subsys} (${expected_lvl})"
    else
      echo "[FAIL] ${subsys} missing expected level '${expected_lvl}': ${status_out}"
      failures=$((failures + 1))
    fi
  done < <(selected_pairs)

  if [[ -f "${PLIST_DST}" ]]; then
    launchctl_rc=0
    launchctl_out="$(launchctl print "system/${DAEMON_LABEL}" 2>&1)" || launchctl_rc=$?
    if [[ "${launchctl_rc}" -ne 0 ]]; then
      echo "[FAIL] LaunchDaemon ${PLIST_DST} exists but is not loaded"
      failures=$((failures + 1))
    elif echo "${launchctl_out}" | grep -qE 'last exit code = [1-9][0-9]*|state = spawn scheduled|invalid predicate'; then
      echo "[FAIL] uls: BLIND — LaunchDaemon system/${DAEMON_LABEL} crash-looping (non-zero exit or spawn scheduled)"
      failures=$((failures + 1))
    else
      echo "[OK] LaunchDaemon system/${DAEMON_LABEL} loaded"
    fi

    if [[ -s "${ERR_LOG}" ]]; then
      if grep -qiE 'invalid predicate|no such field|Cannot run|usage:|Permission denied|Operation not permitted|failed|error:' "${ERR_LOG}"; then
        echo "[FAIL] uls: BLIND — ${ERR_LOG} reports daemon error: $(tail -n 1 "${ERR_LOG}")"
        failures=$((failures + 1))
      elif [[ "${VERIFY_POLL_S}" -gt 0 ]]; then
        err_sz1="$(wc -c < "${ERR_LOG}" | tr -d ' ')"
        sleep "${VERIFY_POLL_S}"
        err_sz2="$(wc -c < "${ERR_LOG}" | tr -d ' ')"
        if [[ "${err_sz2}" -gt "${err_sz1}" ]]; then
          echo "[FAIL] uls: BLIND — ${ERR_LOG} is growing (daemon crash-looping)"
          failures=$((failures + 1))
        fi
      fi
    fi

    if [[ -s "${NDJSON_LOG}" ]]; then
      echo "[OK] ${NDJSON_LOG} present and non-empty"
    else
      echo "[FAIL] uls: BLIND — ${NDJSON_LOG} missing or empty (no ULS events streamed)"
      failures=$((failures + 1))
    fi
  else
    echo "[WARN] LaunchDaemon not installed at ${PLIST_DST} (run with --install-daemon)"
    if [[ -s "${NDJSON_LOG}" ]]; then
      echo "[OK] ${NDJSON_LOG} present and non-empty"
    else
      echo "[WARN] uls: BLIND — ${NDJSON_LOG} missing or empty (LaunchDaemon not installed)"
      if [[ "${STRICT}" -eq 1 ]]; then
        failures=$((failures + 1))
      fi
    fi
  fi

  [[ "${failures}" -eq 0 ]] || exit 1
  exit 0
fi

if [[ "${DRY_RUN}" -eq 0 ]]; then
  require_macos
  require_root_for_write
  major="$(macos_major_version)"
else
  major="14"
fi

if [[ "${RESET_MODE}" -eq 1 ]]; then
  while IFS=: read -r subsys _; do
    run_cmd log config --reset --subsystem "${subsys}"
  done < <(selected_pairs)
  if [[ -f "${PLIST_DST}" || "${DRY_RUN}" -eq 1 ]]; then
    run_cmd launchctl bootout "system/${DAEMON_LABEL}" || true
    run_cmd rm -f "${PID_FILE}" || true
  fi
  echo "[OK] Reset ULS subsystem overrides and stopped ${DAEMON_LABEL} (DryRun=${DRY_RUN})."
  exit 0
fi

while IFS=: read -r subsys lvl; do
  if [[ "${subsys}" == "com.apple.backgroundtaskmanagement" && "${major}" -lt 13 ]]; then
    echo "[WARN] Skipping com.apple.backgroundtaskmanagement on macOS ${major}.x (requires Ventura 13.0+)"
    continue
  fi
  run_cmd log config --mode "level:${lvl},persist:${lvl}" --subsystem "${subsys}"
done < <(selected_pairs)

if [[ "${INSTALL_DAEMON}" -eq 1 ]]; then
  if [[ ! -f "${PLIST_SRC}" || ! -f "${NEWSYSLOG_SRC}" ]]; then
    echo "Missing plist or newsyslog template in ${SCRIPT_DIR}" >&2
    exit 2
  fi
  run_cmd mkdir -p "${LOG_DIR}" "$(dirname "${NEWSYSLOG_DST}")" "$(dirname "${PLIST_DST}")" "$(dirname "${PID_FILE}")"
  run_cmd chmod 0750 "${LOG_DIR}"
  if [[ "${DRY_RUN}" -eq 0 && -s "${ERR_LOG}" ]]; then
    mv -f "${ERR_LOG}" "${ERR_LOG}.prev"
  fi
  run_cmd install -m 0644 "${NEWSYSLOG_SRC}" "${NEWSYSLOG_DST}"
  run_cmd install -m 0644 "${PLIST_SRC}" "${PLIST_DST}"
  run_cmd chown_if_root root:wheel "${PLIST_DST}"
  if [[ "${TIER}" -ge 3 ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[DRY-RUN] Enable Tier 3 predicates (com.apple.icloud, com.apple.cloudkit, com.apple.coreduet) in ${PLIST_DST}"
    else
      python3 - "${PLIST_DST}" <<'PY'
import plistlib, sys
from pathlib import Path
p = Path(sys.argv[1])
doc = plistlib.loads(p.read_bytes())
args = doc["ProgramArguments"]
old = ")))' >> /var/log/aletheia/uls.ndjson"
extra = ')) OR subsystem BEGINSWITH "com.apple.icloud" OR subsystem BEGINSWITH "com.apple.cloudkit" OR subsystem == "com.apple.coreduet")' + "'" + " >> /var/log/aletheia/uls.ndjson"
if old in args[-1] and "com.apple.icloud" not in args[-1]:
    args[-1] = args[-1].replace(old, extra, 1)
    p.write_bytes(plistlib.dumps(doc))
PY
    fi
  fi
  run_cmd launchctl bootout "system/${DAEMON_LABEL}" || true
  run_cmd launchctl bootstrap system "${PLIST_DST}"
fi

echo "[OK] Configured macOS ULS baseline Tier ${TIER} (InstallDaemon=${INSTALL_DAEMON}, DryRun=${DRY_RUN})."
