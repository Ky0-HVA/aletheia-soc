#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_POLICY="${SCRIPT_DIR}/audit-policy.yaml"
FALCO_VALUES="${SCRIPT_DIR}/falco-values.yaml"
VECTOR_MANIFEST="${SCRIPT_DIR}/vector-collector.yaml"

INTAKE_HOST=""
INTAKE_PORT="30443"
TOKEN_FILE=""
CA_FILE=""
NAMESPACE="aletheia-telemetry"
KUBECONFIG_PATH=""
KUBE_CONTEXT=""
FALCO_CHART="falcosecurity/falco"
PINNED_FALCO_MAJOR="9"
FALCO_CHART_VERSION="9.2.2"
FALCO_CHART_SHA256=""
FALCO_DRIVER="modern_ebpf"
ENABLE_APISERVER_AUDIT=0
SKIP_FALCO=0
SKIP_VECTOR=0
NO_WAIT=0
WAIT_TIMEOUT="180s"
OFFLINE=0
VERIFY_ONLY=0
UNINSTALL_MODE=0
DRY_RUN=0
STRICT="${STRICT:-0}"
ROOT_PREFIX="${ALETHEIA_TEST_ROOT:-}"
EFFECTIVE_EUID="${ALETHEIA_TEST_EUID:-${EUID}}"

usage() {
  cat <<'EOF'
Usage: ./setup-k8s-logging.sh [options]

One-command automated telemetry deployment for customer Kubernetes clusters:
  1. Optionally enables kube-apiserver audit policy (local k3s or kubeadm control-plane host)
  2. Creates/updates Secret `aletheia-intake` from --token-file and --ca-file via stdin (no secret on argv)
  3. Deploys Falco Helm release (modern_ebpf or kmod) with Aletheia runtime rules
  4. Deploys Vector Collector DaemonSet shipping k8s_audit, falco, k8s_pod, and node logs to :30443/ingest

Options:
  --intake-host <host>        Aletheia external intake hostname/SNI (required for Vector deploy)
  --intake-port <port>        Aletheia intake NodePort/LB port (default: 30443)
  --token-file <path>         File containing tenant Bearer token altk_... (required for Vector deploy)
  --ca-file <path>            Path to Aletheia intake CA certificate PEM (required for Vector deploy)
  --namespace <ns>            Target namespace (default: aletheia-telemetry)
  --kubeconfig <path>         Explicit kubeconfig file path
  --context <ctx>             Explicit kubectl/helm context name
  --falco-chart <ref|tgz>     Helm chart ref or local .tgz archive (default: falcosecurity/falco)
  --falco-chart-version <ver> Pinned Falco Helm chart version (default: 9.2.2; major 9 required)
  --falco-chart-sha256 <hex>  Expected 64-hex SHA-256 checksum for local --falco-chart .tgz
  --falco-driver <driver>     modern_ebpf | kmod (default: modern_ebpf)
  --enable-apiserver-audit    Configure local k3s or kubeadm control-plane kube-apiserver audit flags (self-managed only; managed EKS/GKE/AKS must export audit via provider)
  --skip-falco                Skip Falco Helm deployment
  --skip-vector               Skip Secret creation and Vector DaemonSet deployment
  --no-wait                   Do not wait for DaemonSet rollouts
  --wait-timeout <dur>        Rollout wait timeout (default: 180s)
  --offline                   Air-gap mode: skip `helm repo update` and require local --falco-chart .tgz
  --verify                    Verify Secret keys, DaemonSets, and k8s_audit visibility (STRICT=1 fails if k8s_audit is BLIND)
  --strict                    Fail non-zero if k8s_audit is BLIND (equivalent to STRICT=1)
  --uninstall                 Remove Vector Collector and Falco release in target namespace
  --dry-run                   Validate templates/inputs and print planned commands without applying
  -h, --help                  Show this help

Examples:
  ./setup-k8s-logging.sh --intake-host intake.soc.example --token-file ./acme.token --ca-file ./aletheia-intake-ca.crt
  ./setup-k8s-logging.sh --offline --falco-chart ./falco-9.2.2.tgz --intake-host intake.soc.example --token-file ./acme.token --ca-file ./aletheia-intake-ca.crt
  ./setup-k8s-logging.sh --verify
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --intake-host)
      INTAKE_HOST="${2:-}"
      shift 2
      ;;
    --intake-port)
      INTAKE_PORT="${2:-}"
      shift 2
      ;;
    --token-file)
      TOKEN_FILE="${2:-}"
      shift 2
      ;;
    --ca-file)
      CA_FILE="${2:-}"
      shift 2
      ;;
    --namespace)
      NAMESPACE="${2:-}"
      shift 2
      ;;
    --kubeconfig)
      KUBECONFIG_PATH="${2:-}"
      shift 2
      ;;
    --context)
      KUBE_CONTEXT="${2:-}"
      shift 2
      ;;
    --falco-chart)
      FALCO_CHART="${2:-}"
      shift 2
      ;;
    --falco-chart-version)
      FALCO_CHART_VERSION="${2:-}"
      shift 2
      ;;
    --falco-chart-sha256)
      FALCO_CHART_SHA256="${2:-}"
      shift 2
      ;;
    --falco-driver)
      FALCO_DRIVER="${2:-}"
      shift 2
      ;;
    --strict)
      STRICT=1
      shift
      ;;
    --enable-apiserver-audit)
      ENABLE_APISERVER_AUDIT=1
      shift
      ;;
    --skip-falco)
      SKIP_FALCO=1
      shift
      ;;
    --skip-vector)
      SKIP_VECTOR=1
      shift
      ;;
    --no-wait)
      NO_WAIT=1
      shift
      ;;
    --wait-timeout)
      WAIT_TIMEOUT="${2:-}"
      shift 2
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    --uninstall)
      UNINSTALL_MODE=1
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

if ! [[ "${INTAKE_PORT}" =~ ^[0-9]+$ ]] || [[ "${INTAKE_PORT}" -lt 1 || "${INTAKE_PORT}" -gt 65535 ]]; then
  echo "Invalid --intake-port '${INTAKE_PORT}'" >&2
  exit 2
fi

if [[ -z "${NAMESPACE}" ]] || ! [[ "${NAMESPACE}" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || [[ "${#NAMESPACE}" -gt 63 ]]; then
  echo "Invalid --namespace '${NAMESPACE}' (expected RFC-1123 label, <= 63 chars)" >&2
  exit 2
fi
if ! [[ "${FALCO_CHART_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid --falco-chart-version '${FALCO_CHART_VERSION}' (expected MAJOR.MINOR.PATCH)" >&2
  exit 2
fi
if [[ "${FALCO_CHART_VERSION%%.*}" != "${PINNED_FALCO_MAJOR}" ]]; then
  echo "Refused --falco-chart-version '${FALCO_CHART_VERSION}': major version must be ${PINNED_FALCO_MAJOR} (compatible with falco-values.yaml)" >&2
  exit 2
fi
if [[ -n "${FALCO_CHART_SHA256}" ]] && ! [[ "${FALCO_CHART_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Invalid --falco-chart-sha256 '${FALCO_CHART_SHA256}' (expected 64 hex chars)" >&2
  exit 2
fi

for req_file in "${AUDIT_POLICY}" "${FALCO_VALUES}" "${VECTOR_MANIFEST}"; do
  if [[ ! -f "${req_file}" ]]; then
    echo "Missing Kubernetes baseline file: ${req_file}" >&2
    exit 2
  fi
done

KCTL_ARGS=()
HELM_ARGS=()
if [[ -n "${KUBECONFIG_PATH}" ]]; then
  KCTL_ARGS+=(--kubeconfig "${KUBECONFIG_PATH}")
  HELM_ARGS+=(--kubeconfig "${KUBECONFIG_PATH}")
fi
if [[ -n "${KUBE_CONTEXT}" ]]; then
  KCTL_ARGS+=(--context "${KUBE_CONTEXT}")
  HELM_ARGS+=(--kube-context "${KUBE_CONTEXT}")
fi

kctl() {
  kubectl ${KCTL_ARGS[@]+"${KCTL_ARGS[@]}"} "$@"
}

helm_cmd() {
  helm ${HELM_ARGS[@]+"${HELM_ARGS[@]}"} "$@"
}

require_cmd() {
  local bin="$1"
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "Required tool not found on PATH: ${bin}" >&2
    exit 2
  fi
}

validate_inputs_for_vector() {
  if [[ -z "${INTAKE_HOST}" || -z "${TOKEN_FILE}" || -z "${CA_FILE}" ]]; then
    echo "Error: --intake-host, --token-file, and --ca-file are required unless --skip-vector is set." >&2
    exit 2
  fi
  if ! [[ "${INTAKE_HOST}" =~ ^[a-zA-Z0-9._:-]+$ ]]; then
    echo "Invalid --intake-host '${INTAKE_HOST}' (pass hostname or IP without URL scheme or path)" >&2
    exit 2
  fi
  if [[ ! -f "${TOKEN_FILE}" ]]; then
    echo "Token file not found: ${TOKEN_FILE}" >&2
    exit 2
  fi
  if [[ ! -f "${CA_FILE}" ]]; then
    echo "CA certificate file not found: ${CA_FILE}" >&2
    exit 2
  fi
  if [[ -z "$(tr -d '[:space:]' < "${TOKEN_FILE}")" ]]; then
    echo "Token file is empty: ${TOKEN_FILE}" >&2
    exit 2
  fi
}

wait_apiserver_readyz() {
  local bak_dir="$1"
  local timeout_s="${ALETHEIA_READYZ_TIMEOUT_S:-90}"
  local poll_s="${ALETHEIA_READYZ_POLL_S:-2}"
  local start_ts now_ts
  start_ts="$(date +%s)"
  while true; do
    if kctl get --raw /readyz >/dev/null 2>&1; then
      echo "[OK] kube-apiserver /readyz is ready"
      return 0
    fi
    now_ts="$(date +%s)"
    if [ $((now_ts - start_ts)) -ge "${timeout_s}" ]; then
      echo "[FAIL] kube-apiserver /readyz failed to become ready within ${timeout_s}s; inspect backups in ${bak_dir}" >&2
      return 1
    fi
    if [[ "${poll_s}" -gt 0 ]]; then
      sleep "${poll_s}"
    fi
  done
}

configure_local_apiserver_audit() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] Configure local k3s or kubeadm kube-apiserver audit policy from ${AUDIT_POLICY}"
    return 0
  fi
  if [[ "${EFFECTIVE_EUID}" -ne 0 ]]; then
    echo "Error: --enable-apiserver-audit must run as root on the control-plane host." >&2
    exit 2
  fi

  local k3s_cfg="${ROOT_PREFIX}/etc/rancher/k3s/config.yaml"
  local k3s_svc="${ROOT_PREFIX}/etc/systemd/system/k3s.service"
  local bak_dir="${ROOT_PREFIX}/var/backups/aletheia"

  if [[ -f "${k3s_cfg}" ]] || [[ -f "${k3s_svc}" ]]; then
    local policy_arg="/var/lib/rancher/k3s/server/audit-policy.yaml"
    local log_arg="/var/log/k3s/audit.log"
    local existing_policy="" existing_log="" f=""
    for f in "${k3s_cfg}" "${k3s_svc}"; do
      if [[ -f "${f}" ]]; then
        if [[ -z "${existing_policy}" ]]; then
          existing_policy="$(sed -n 's/.*audit-policy-file=\([^"'"'"' ]*\).*/\1/p' "${f}" | head -n 1 || true)"
        fi
        if [[ -z "${existing_log}" ]]; then
          existing_log="$(sed -n 's/.*audit-log-path=\([^"'"'"' ]*\).*/\1/p' "${f}" | head -n 1 || true)"
        fi
      fi
    done
    if [[ -n "${existing_policy}" ]]; then
      policy_arg="${existing_policy}"
    fi
    if [[ -n "${existing_log}" && "${existing_log}" != "/var/log/k3s/audit.log" && "${existing_log}" != "/var/log/kubernetes/audit/audit.log" ]]; then
      echo "[WARN] Existing k3s audit-log-path '${existing_log}' differs from Vector audit globs (/var/log/k3s/audit*.log, /var/log/kubernetes/audit/audit*.log)." >&2
    fi

    local policy_dst="${ROOT_PREFIX}${policy_arg}"
    local log_dir="${ROOT_PREFIX}/var/log/k3s"
    local changed=0
    mkdir -p "$(dirname "${policy_dst}")" "${log_dir}"
    if [[ ! -f "${policy_dst}" ]] || ! cmp -s "${AUDIT_POLICY}" "${policy_dst}"; then
      if [[ -f "${policy_dst}" ]]; then
        mkdir -p "${bak_dir}"
        local policy_bak="${bak_dir}/audit-policy.yaml.$(date +%s).bak"
        cp -a "${policy_dst}" "${policy_bak}"
        echo "[OK] Backed up existing ${policy_dst} -> ${policy_bak}"
      fi
      install -m 0600 "${AUDIT_POLICY}" "${policy_dst}"
      changed=1
    fi

    if [[ -f "${k3s_svc}" ]] && ! grep -q "audit-policy-file" "${k3s_svc}" && ! grep -q "audit-policy-file" "${k3s_cfg}" 2>/dev/null; then
      mkdir -p "${bak_dir}"
      cp -a "${k3s_svc}" "${bak_dir}/k3s.service.$(date +%s).bak"
      python3 - "${k3s_svc}" "${policy_arg}" "${log_arg}" <<'PY'
import re, sys
from pathlib import Path
unit = Path(sys.argv[1])
policy, log_path = sys.argv[2], sys.argv[3]
text = unit.read_text(encoding="utf-8")
flags = "".join(f"        '--kube-apiserver-arg={a}' \\\n" for a in (
    f"audit-policy-file={policy}",
    f"audit-log-path={log_path}",
    "audit-log-maxage=7",
    "audit-log-maxbackup=5",
    "audit-log-maxsize=100",
))
updated, count = re.subn(r"(?m)^(\s*)(['\"]?)server\2\s*\\\n", lambda m: m.group(0) + flags, text, count=1)
if count != 1:
    sys.exit("Could not locate `server \\` line in k3s.service; configure audit flags manually.")
unit.write_text(updated, encoding="utf-8")
PY
      systemctl daemon-reload
      changed=1
    elif [[ -f "${k3s_cfg}" ]] && [[ ! -f "${k3s_svc}" ]] && ! grep -q "audit-policy-file" "${k3s_cfg}"; then
      mkdir -p "${bak_dir}"
      cp -a "${k3s_cfg}" "${bak_dir}/k3s-config.yaml.$(date +%s).bak"
      python3 - "${k3s_cfg}" "${policy_arg}" "${log_arg}" "${bak_dir}" <<'PY'
import errno, os, sys, tempfile, yaml
from pathlib import Path

cfg_path = Path(sys.argv[1])
policy, log_path, bak_dir = sys.argv[2], sys.argv[3], Path(sys.argv[4])
raw = cfg_path.read_text(encoding="utf-8")
doc = yaml.safe_load(raw) if raw.strip() else {}
if doc is None:
    doc = {}
if not isinstance(doc, dict):
    sys.exit("Invalid k3s config.yaml: top-level YAML mapping expected.")

args = doc.get("kube-apiserver-arg") or []
if isinstance(args, str):
    args = [args]
args = [str(x) for x in args if not str(x).startswith((
    "audit-policy-file=",
    "audit-log-path=",
    "audit-log-maxage=",
    "audit-log-maxbackup=",
    "audit-log-maxsize=",
))]
args.extend([
    f"audit-policy-file={policy}",
    f"audit-log-path={log_path}",
    "audit-log-maxage=7",
    "audit-log-maxbackup=5",
    "audit-log-maxsize=100",
])
doc["kube-apiserver-arg"] = args

tmp = tempfile.NamedTemporaryFile("w", dir=str(bak_dir), delete=False, encoding="utf-8")
try:
    yaml.safe_dump(doc, tmp, sort_keys=False)
    tmp.close()
    os.chmod(tmp.name, 0o600)
    try:
        os.replace(tmp.name, cfg_path)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        same_fs = tempfile.NamedTemporaryFile("w", dir=str(cfg_path.parent), delete=False, encoding="utf-8")
        same_fs.write(Path(tmp.name).read_text(encoding="utf-8"))
        same_fs.close()
        os.chmod(same_fs.name, 0o600)
        os.replace(same_fs.name, cfg_path)
        os.unlink(tmp.name)
except Exception:
    if os.path.exists(tmp.name):
        os.unlink(tmp.name)
    raise
PY
      changed=1
    fi

    if [[ "${changed}" -eq 1 ]]; then
      systemctl restart k3s
      wait_apiserver_readyz "${bak_dir}"
      echo "[OK] Configured k3s kube-apiserver audit logging -> ${log_dir}/audit.log"
    else
      echo "[OK] k3s kube-apiserver audit policy and flags unchanged; skipping restart"
    fi
    return 0
  fi

  local apiserver_manifest="${ROOT_PREFIX}/etc/kubernetes/manifests/kube-apiserver.yaml"
  if [[ -f "${apiserver_manifest}" ]]; then
    local policy_arg="/etc/kubernetes/audit/audit-policy.yaml"
    local log_arg_dir="/var/log/kubernetes/audit"
    local policy_dst="${ROOT_PREFIX}${policy_arg}"
    local log_dir="${ROOT_PREFIX}${log_arg_dir}"
    local changed=0 manifest_status=""
    mkdir -p "$(dirname "${policy_dst}")" "${log_dir}" "${bak_dir}"
    if [[ ! -f "${policy_dst}" ]] || ! cmp -s "${AUDIT_POLICY}" "${policy_dst}"; then
      if [[ -f "${policy_dst}" ]]; then
        local policy_bak="${bak_dir}/audit-policy.yaml.$(date +%s).bak"
        cp -a "${policy_dst}" "${policy_bak}"
        echo "[OK] Backed up existing ${policy_dst} -> ${policy_bak}"
      fi
      install -m 0600 "${AUDIT_POLICY}" "${policy_dst}"
      changed=1
    fi

    manifest_status="$(python3 - "${apiserver_manifest}" "${policy_arg}" "${log_arg_dir}" "${bak_dir}" <<'PY'
import copy, errno, os, shutil, sys, tempfile, time, yaml
from pathlib import Path

manifest_path = Path(sys.argv[1])
policy_path, log_dir, bak_dir = sys.argv[2], sys.argv[3], Path(sys.argv[4])
doc = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
if not isinstance(doc, dict):
    sys.exit("Invalid kube-apiserver manifest: expected YAML mapping.")
spec = doc.get("spec")
if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list) or not spec["containers"] or not isinstance(spec["containers"][0], dict):
    sys.exit("Invalid kube-apiserver manifest: spec.containers is missing or empty.")

orig = copy.deepcopy(doc)
c = spec["containers"][0]
cmds = list(c.get("command") or [])

wanted = {
    "--audit-policy-file=": f"--audit-policy-file={policy_path}",
    "--audit-log-path=": f"--audit-log-path={log_dir}/audit.log",
    "--audit-log-maxage=": "--audit-log-maxage=7",
    "--audit-log-maxbackup=": "--audit-log-maxbackup=5",
    "--audit-log-maxsize=": "--audit-log-maxsize=100",
}
for prefix, full in wanted.items():
    cmds = [x for x in cmds if not str(x).startswith(prefix)]
    cmds.append(full)
c["command"] = cmds

mounts = [m for m in (c.get("volumeMounts") or []) if m.get("name") not in ("aletheia-audit-policy", "aletheia-audit-log")]
mounts.append({"name": "aletheia-audit-policy", "mountPath": policy_path, "readOnly": True})
mounts.append({"name": "aletheia-audit-log", "mountPath": log_dir})
c["volumeMounts"] = mounts

vols = [v for v in (spec.get("volumes") or []) if v.get("name") not in ("aletheia-audit-policy", "aletheia-audit-log")]
vols.append({"name": "aletheia-audit-policy", "hostPath": {"path": policy_path, "type": "File"}})
vols.append({"name": "aletheia-audit-log", "hostPath": {"path": log_dir, "type": "DirectoryOrCreate"}})
spec["volumes"] = vols

if doc == orig:
    print("UNCHANGED")
    sys.exit(0)

bak_file = bak_dir / f"kube-apiserver.yaml.{int(time.time())}.bak"
shutil.copy2(manifest_path, bak_file)

tmp = tempfile.NamedTemporaryFile("w", dir=str(bak_dir), delete=False, encoding="utf-8")
try:
    yaml.safe_dump(doc, tmp, sort_keys=False)
    tmp.close()
    os.chmod(tmp.name, 0o600)
    try:
        os.replace(tmp.name, manifest_path)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        stage_dir = manifest_path.parent.parent
        same_fs = tempfile.NamedTemporaryFile("w", dir=str(stage_dir), prefix=".aletheia-apiserver-", delete=False, encoding="utf-8")
        same_fs.write(Path(tmp.name).read_text(encoding="utf-8"))
        same_fs.close()
        os.chmod(same_fs.name, 0o600)
        os.replace(same_fs.name, manifest_path)
        os.unlink(tmp.name)
except Exception:
    if os.path.exists(tmp.name):
        os.unlink(tmp.name)
    raise
print("CHANGED")
PY
    )"
    if [[ "${manifest_status}" == "CHANGED" ]]; then
      changed=1
    fi
    if [[ "${changed}" -eq 1 ]]; then
      wait_apiserver_readyz "${bak_dir}"
      echo "[OK] Configured kubeadm kube-apiserver static pod audit logging (backup saved in ${bak_dir})"
    else
      echo "[OK] kubeadm kube-apiserver audit policy and manifest unchanged"
    fi
    return 0
  fi

  echo "Error: neither k3s nor ${apiserver_manifest} detected on this host." >&2
  exit 2
}

apply_intake_secret() {
  python3 - "${NAMESPACE}" "${INTAKE_HOST}" "${TOKEN_FILE}" "${CA_FILE}" <<'PY' | kctl apply -f -
import json, sys
from pathlib import Path

ns, host, token_file, ca_file = sys.argv[1:5]
secret = {
    "apiVersion": "v1",
    "kind": "Secret",
    "metadata": {"name": "aletheia-intake", "namespace": ns},
    "type": "Opaque",
    "stringData": {
        "intake-host": host.strip(),
        "token": Path(token_file).read_text(encoding="utf-8").strip(),
        "ca.crt": Path(ca_file).read_text(encoding="utf-8"),
    },
}
print(json.dumps(secret))
PY
}

render_vector_manifests() {
  python3 - "${VECTOR_MANIFEST}" "${NAMESPACE}" "${INTAKE_PORT}" <<'PY'
import sys, yaml
from pathlib import Path

src, target_ns, intake_port = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
docs = [d for d in yaml.safe_load_all(src.read_text(encoding="utf-8")) if isinstance(d, dict)]
out = []
for doc in docs:
    kind = doc.get("kind")
    meta = doc.setdefault("metadata", {})
    if kind == "Namespace":
        meta["name"] = target_ns
    else:
        if "namespace" in meta:
            meta["namespace"] = target_ns
        if kind == "ClusterRoleBinding":
            for subj in doc.get("subjects") or []:
                if isinstance(subj, dict):
                    subj["namespace"] = target_ns
        if kind == "ConfigMap":
            vcfg = yaml.safe_load(doc["data"]["vector.yaml"])
            vcfg["sources"]["pods"].pop("extra_namespace_label_selector", None)
            vcfg["sources"]["pods"]["extra_label_selector"] = "app!=aletheia-vector"
            vcfg["sinks"]["intake"]["uri"] = f"https://${{INTAKE_HOST}}:{intake_port}/ingest"
            doc["data"]["vector.yaml"] = yaml.safe_dump(vcfg, sort_keys=False)
    out.append(doc)
print(yaml.safe_dump_all(out, sort_keys=False))
PY
}

check_k8s_audit_visibility() {
  local pod="" found="" pods=""
  pods="$(kctl -n "${NAMESPACE}" get pods -l app=aletheia-vector -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)"
  while IFS= read -r pod; do
    [[ -n "${pod}" ]] || continue
    found="$(kctl -n "${NAMESPACE}" exec "${pod}" -- sh -c 'for p in /var/log/kubernetes/audit/audit.log /var/log/kubernetes/audit/audit-*.log /var/log/k3s/audit.log /var/log/k3s/audit-*.log; do [ -e "$p" ] && echo "$p" && exit 0; done; exit 1' </dev/null 2>/dev/null || true)"
    if [[ -n "${found}" ]]; then
      echo "[OK] k8s_audit: audit log visible on node via pod/${pod} (${found})"
      return 0
    fi
  done <<< "${pods}"

  echo "[WARN] k8s_audit: BLIND — no audit log found on any node (checked /var/log/kubernetes/audit/audit*.log and /var/log/k3s/audit*.log). Managed clusters (EKS/GKE/AKS) require the provider's audit export."
  if [[ "${STRICT}" -eq 1 ]]; then
    return 1
  fi
  return 0
}

verify_falco_chart() {
  local chart_ver="" expected_sha="" actual_sha=""
  if [[ -e "${FALCO_CHART}" ]]; then
    if [[ -f "${FALCO_CHART}" ]]; then
      expected_sha="${FALCO_CHART_SHA256}"
      if [[ -z "${expected_sha}" && -f "${FALCO_CHART}.sha256" ]]; then
        expected_sha="$(awk '{print tolower($1); exit}' "${FALCO_CHART}.sha256")"
      fi
      if [[ -n "${expected_sha}" ]]; then
        expected_sha="$(printf '%s' "${expected_sha}" | tr '[:upper:]' '[:lower:]')"
        if ! [[ "${expected_sha}" =~ ^[0-9a-f]{64}$ ]]; then
          echo "Invalid Falco chart SHA-256 '${expected_sha}'" >&2
          exit 2
        fi
        actual_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${FALCO_CHART}")"
        if [[ "${actual_sha}" != "${expected_sha}" ]]; then
          echo "Falco chart SHA-256 mismatch for ${FALCO_CHART}: expected ${expected_sha}, got ${actual_sha}" >&2
          exit 1
        fi
        echo "[OK] Falco chart SHA-256 verified: ${FALCO_CHART}"
      elif [[ "${STRICT}" -eq 1 ]]; then
        echo "STRICT=1 requires --falco-chart-sha256 or ${FALCO_CHART}.sha256 for local chart archive" >&2
        exit 2
      fi
    fi

    chart_ver="$(python3 - "${FALCO_CHART}" <<'PY'
import sys, tarfile, yaml
from pathlib import Path
p = Path(sys.argv[1])
doc = None
if p.is_dir() and (p / "Chart.yaml").is_file():
    doc = yaml.safe_load((p / "Chart.yaml").read_text(encoding="utf-8"))
elif p.is_file():
    try:
        with tarfile.open(p, "r:*") as tf:
            for m in tf.getmembers():
                if m.name == "Chart.yaml" or m.name.endswith("/Chart.yaml"):
                    doc = yaml.safe_load(tf.extractfile(m).read().decode("utf-8"))
                    break
    except Exception:
        doc = None
if isinstance(doc, dict) and doc.get("version") is not None:
    print(str(doc["version"]).strip())
PY
    )"
    if [[ -z "${chart_ver}" ]] && command -v helm >/dev/null 2>&1; then
      chart_ver="$(helm_cmd show chart "${FALCO_CHART}" 2>/dev/null | sed -n 's/^version:[[:space:]]*//p' | head -n 1 | tr -d "\"'" || true)"
    fi
    if [[ -n "${chart_ver}" ]] && [[ "${chart_ver%%.*}" != "${PINNED_FALCO_MAJOR}" ]]; then
      echo "Refused Falco chart '${FALCO_CHART}' (version=${chart_ver}): major version must be ${PINNED_FALCO_MAJOR}" >&2
      exit 2
    fi
  elif [[ "${FALCO_CHART}" == *.tgz || "${FALCO_CHART}" == *.tar.gz || "${FALCO_CHART}" == /* || "${FALCO_CHART}" == ./* ]]; then
    echo "Local Falco chart archive/directory not found: ${FALCO_CHART}" >&2
    exit 2
  fi
}

verify_k8s_logging() {
  require_cmd kubectl
  local failures=0

  if ! kctl get ns "${NAMESPACE}" >/dev/null 2>&1; then
    echo "[FAIL] Namespace ${NAMESPACE} not found"
    return 1
  fi

  if [[ "${SKIP_VECTOR}" -eq 0 ]]; then
    if ! kctl -n "${NAMESPACE}" get secret aletheia-intake >/dev/null 2>&1; then
      echo "[FAIL] Secret aletheia-intake missing in ${NAMESPACE}"
      failures=$((failures + 1))
    else
      if kctl -n "${NAMESPACE}" get secret aletheia-intake -o json | python3 -c '
import json, sys
doc = json.load(sys.stdin)
data = doc.get("data") or {}
need = {"intake-host", "token", "ca.crt"}
missing = sorted(need - set(data))
empty = sorted(k for k in need if k in data and not str(data[k]).strip())
if missing or empty:
    print(f"[FAIL] Secret aletheia-intake missing={missing} empty={empty}")
    sys.exit(1)
'; then
        echo "[OK] Secret aletheia-intake holds required keys (intake-host, token, ca.crt)"
      else
        failures=$((failures + 1))
      fi
    fi

    if kctl -n "${NAMESPACE}" get ds vector >/dev/null 2>&1; then
      local desired=0 ready=0
      read -r desired ready < <(kctl -n "${NAMESPACE}" get ds vector -o jsonpath='{.status.desiredNumberScheduled} {.status.numberReady}') || true
      if [[ "${desired:-0}" =~ ^[0-9]+$ && "${ready:-0}" =~ ^[0-9]+$ && "${desired:-0}" -gt 0 && "${ready:-0}" -eq "${desired:-0}" ]]; then
        echo "[OK] DaemonSet vector ready (${ready}/${desired})"
      else
        echo "[FAIL] DaemonSet vector not ready (${ready:-0}/${desired:-0})"
        failures=$((failures + 1))
      fi
    else
      echo "[FAIL] DaemonSet vector missing in ${NAMESPACE}"
      failures=$((failures + 1))
    fi

    if ! check_k8s_audit_visibility; then
      failures=$((failures + 1))
    fi
  fi

  if [[ "${SKIP_FALCO}" -eq 0 ]]; then
    if kctl -n "${NAMESPACE}" get ds falco >/dev/null 2>&1; then
      local f_desired=0 f_ready=0
      read -r f_desired f_ready < <(kctl -n "${NAMESPACE}" get ds falco -o jsonpath='{.status.desiredNumberScheduled} {.status.numberReady}') || true
      if [[ "${f_desired:-0}" =~ ^[0-9]+$ && "${f_ready:-0}" =~ ^[0-9]+$ && "${f_desired:-0}" -gt 0 && "${f_ready:-0}" -eq "${f_desired:-0}" ]]; then
        echo "[OK] DaemonSet falco ready (${f_ready}/${f_desired})"
      else
        echo "[FAIL] DaemonSet falco not ready (${f_ready:-0}/${f_desired:-0})"
        failures=$((failures + 1))
      fi
    else
      echo "[FAIL] DaemonSet falco missing in ${NAMESPACE}"
      failures=$((failures + 1))
    fi
  fi

  [[ "${failures}" -eq 0 ]] || exit 1
  echo "[OK] Kubernetes telemetry verification passed in namespace '${NAMESPACE}'."
}

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  verify_k8s_logging
  exit 0
fi

if [[ "${UNINSTALL_MODE}" -eq 1 ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] kubectl -n ${NAMESPACE} delete daemonset/vector configmap/vector-config serviceaccount/vector secret/aletheia-intake --ignore-not-found"
    echo "[DRY-RUN] kubectl delete clusterrole/aletheia-telemetry-vector clusterrolebinding/aletheia-telemetry-vector --ignore-not-found"
    echo "[DRY-RUN] helm -n ${NAMESPACE} uninstall falco"
    exit 0
  fi
  require_cmd kubectl
  kctl -n "${NAMESPACE}" delete daemonset/vector configmap/vector-config serviceaccount/vector secret/aletheia-intake --ignore-not-found
  kctl delete clusterrole/aletheia-telemetry-vector clusterrolebinding/aletheia-telemetry-vector --ignore-not-found
  if command -v helm >/dev/null 2>&1; then
    helm_cmd -n "${NAMESPACE}" uninstall falco || true
  fi
  echo "[OK] Uninstalled Aletheia telemetry collectors from namespace '${NAMESPACE}'."
  exit 0
fi

if [[ "${SKIP_VECTOR}" -eq 0 ]]; then
  validate_inputs_for_vector
fi

if [[ "${ENABLE_APISERVER_AUDIT}" -eq 1 ]]; then
  configure_local_apiserver_audit
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  render_vector_manifests >/dev/null
  echo "[DRY-RUN] Validated YAML templates (${VECTOR_MANIFEST}, ${FALCO_VALUES}, ${AUDIT_POLICY})"
  if [[ "${SKIP_VECTOR}" -eq 0 ]]; then
    echo "[DRY-RUN] Ensure namespace ${NAMESPACE} and apply Secret aletheia-intake for https://${INTAKE_HOST}:${INTAKE_PORT}/ingest via stdin (token file: ${TOKEN_FILE}, ca file: ${CA_FILE})"
    echo "[DRY-RUN] Apply rendered vector-collector manifests into namespace ${NAMESPACE}"
  fi
  if [[ "${SKIP_FALCO}" -eq 0 ]]; then
    if [[ -e "${FALCO_CHART}" ]]; then
      echo "[DRY-RUN] helm upgrade --install falco ${FALCO_CHART} -n ${NAMESPACE} --create-namespace -f ${FALCO_VALUES} --set driver.kind=${FALCO_DRIVER}"
    else
      echo "[DRY-RUN] helm upgrade --install falco ${FALCO_CHART} --version ${FALCO_CHART_VERSION} -n ${NAMESPACE} --create-namespace -f ${FALCO_VALUES} --set driver.kind=${FALCO_DRIVER}"
    fi
  fi
  exit 0
fi

require_cmd kubectl
if [[ "${SKIP_FALCO}" -eq 0 ]]; then
  require_cmd helm
  if [[ "${OFFLINE}" -eq 1 && "${FALCO_CHART}" == "falcosecurity/falco" ]]; then
    echo "Error: --offline requires --falco-chart pointing to a local .tgz chart archive or directory." >&2
    exit 2
  fi
  verify_falco_chart
fi

kctl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kctl apply -f -

if [[ "${SKIP_FALCO}" -eq 0 ]]; then
  if [[ -e "${FALCO_CHART}" ]]; then
    helm_cmd upgrade --install falco "${FALCO_CHART}" \
      -n "${NAMESPACE}" --create-namespace \
      -f "${FALCO_VALUES}" \
      --set "driver.kind=${FALCO_DRIVER}"
  else
    if [[ "${OFFLINE}" -eq 0 && "${FALCO_CHART}" == "falcosecurity/falco" ]]; then
      helm_cmd repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null 2>&1 || true
      helm_cmd repo update falcosecurity
    fi
    helm_cmd upgrade --install falco "${FALCO_CHART}" \
      --version "${FALCO_CHART_VERSION}" \
      -n "${NAMESPACE}" --create-namespace \
      -f "${FALCO_VALUES}" \
      --set "driver.kind=${FALCO_DRIVER}"
  fi
fi

if [[ "${SKIP_VECTOR}" -eq 0 ]]; then
  apply_intake_secret
  render_vector_manifests | kctl apply -f -
fi

if [[ "${NO_WAIT}" -eq 0 ]]; then
  if [[ "${SKIP_FALCO}" -eq 0 ]]; then
    kctl -n "${NAMESPACE}" rollout status daemonset/falco --timeout="${WAIT_TIMEOUT}"
  fi
  if [[ "${SKIP_VECTOR}" -eq 0 ]]; then
    kctl -n "${NAMESPACE}" rollout status daemonset/vector --timeout="${WAIT_TIMEOUT}"
  fi
fi

if [[ "${SKIP_VECTOR}" -eq 0 ]]; then
  check_k8s_audit_visibility
fi

echo "[OK] Kubernetes automated logging setup complete in namespace '${NAMESPACE}'."
echo "Verify on Aletheia cluster: make intake-status && make normalisation-health && make debug-dataflow TENANT=<tenant>"
