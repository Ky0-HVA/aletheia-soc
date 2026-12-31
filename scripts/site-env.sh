#!/usr/bin/env bash
set -uo pipefail
key=${1:?usage: site-env.sh KEY | --inherited | --k3s-mgmt-addr | --llm-backup | --llm-backup-probe [manifest]}
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

declared() {
  local f=$1 decl
  [ -e "$f" ] || return 2
  { [ -f "$f" ] && [ -r "$f" ]; } || { echo "  ✗ $f cannot be read, so $key is unknown" >&2; return 1; }
  decl=$(grep -v '^[[:space:]]*#' "$f" | grep -w -- "$key") || return 2
  case "$decl" in
    *$'\n'*)   echo "  ✗ $f declares $key more than once" >&2; return 1 ;;
    "$key"=*)  decl=${decl%$'\r'}; printf '%s\n' "${decl#"$key"=}" ;;
    *)         echo "  ✗ $f names $key in a line that is not $key=<value>" >&2; return 1 ;;
  esac
}

resolve_key() {
  local want=$1 out rc
  key=$want
  out=$(declared "${SITE_ENV:-$repo/k8s/00-base/site.env}")
  rc=$?
  if [ "$rc" -eq 2 ]; then
    out=$(declared "$repo/k8s/00-base/site.env.example")
    rc=$?
  fi
  [ "$rc" -eq 1 ] && return 1
  [ "$rc" -eq 0 ] && printf '%s' "$out"
  return 0
}

run_llm_backup() {
  local mode=$1 manifest=${2:-$repo/k8s/06-ai/kira-agent-deployment.yaml} url_val cidr_val
  url_val=$(resolve_key LLM_BACKUP_URL) || return 1
  cidr_val=$(resolve_key LLM_BACKUP_EGRESS_CIDR) || return 1
  URL_VAL="$url_val" CIDR_VAL="$cidr_val" SITE_FILE="${SITE_ENV:-k8s/00-base/site.env}" \
    PROBE_MODE="$mode" KIRA_MANIFEST="$manifest" python3 - <<'PY'
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

site_file = os.environ["SITE_FILE"]
url_val = os.environ.get("URL_VAL", "").strip()
cidr_val = os.environ.get("CIDR_VAL", "").strip()
mode = os.environ.get("PROBE_MODE", "parse")
manifest_path = os.environ.get("KIRA_MANIFEST", "")

CGNAT = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_RESOLVER = ipaddress.ip_address("100.100.100.100")


def tailscale_peers():
    override = os.environ.get("ALETHEIA_TAILSCALE_STATUS_JSON")
    doc = None
    if override is not None:
        if not override.strip():
            return None
        try:
            with open(override, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            return None
    else:
        ts = shutil.which("tailscale")
        if not ts:
            return None
        try:
            res = subprocess.run([ts, "status", "--json"], capture_output=True, text=True,
                                 timeout=3, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        if res.returncode != 0:
            return None
        try:
            doc = json.loads(res.stdout or "{}")
        except ValueError:
            return None
    if not isinstance(doc, dict) or doc.get("BackendState") != "Running":
        return None
    peers = []
    for is_self, entry in [(False, p) for p in (doc.get("Peer") or {}).values()] + [(True, doc.get("Self"))]:
        if not isinstance(entry, dict):
            continue
        ips = []
        for raw in entry.get("TailscaleIPs") or ():
            try:
                ip = ipaddress.ip_address(str(raw).strip())
            except ValueError:
                continue
            if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT and ip != TAILSCALE_RESOLVER:
                ips.append(str(ip))
        if not ips:
            continue
        hostname = str(entry.get("HostName") or "").strip()
        dns = str(entry.get("DNSName") or "").strip().rstrip(".")
        dns_short = dns.split(".")[0] if dns else ""
        label = dns_short or hostname or ips[0]
        peers.append({
            "self": is_self,
            "os": str(entry.get("OS") or "").strip().lower(),
            "hostname": hostname,
            "dns": dns,
            "dns_short": dns_short,
            "label": label,
            "online": bool(entry.get("Online", True)),
            "ips": ips,
        })
    return peers


def resolve_backup():
    if not url_val:
        if cidr_val:
            return None, f"  ✗ {site_file} declares LLM_BACKUP_EGRESS_CIDR with no LLM_BACKUP_URL"
        return {"lane": "none", "host": "", "port": "", "cidr": "", "peer": ""}, None

    m = re.match(r"^http://([A-Za-z0-9.-]+):([1-9][0-9]{0,4})/?$", url_val)
    if not m or int(m.group(2)) > 65535:
        return None, f"  ✗ LLM_BACKUP_URL in {site_file} is not http://<ipv4-or-hostname>:<port>"

    host, port = m.group(1), m.group(2)
    port_num = int(port)
    ip_obj = None
    try:
        cand = ipaddress.ip_address(host)
        if isinstance(cand, ipaddress.IPv4Address):
            ip_obj = cand
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if cidr_val:
            return None, (f"  ✗ LLM_BACKUP_EGRESS_CIDR in {site_file} is for a hostname lane "
                          "— an address lane's egress is the address itself")
        peer_label = ""
        if ip_obj in CGNAT and ip_obj != TAILSCALE_RESOLVER:
            peers = tailscale_peers()
            if peers is not None:
                matched = next((p for p in peers if host in p["ips"]), None)
                if matched:
                    peer_label = matched["label"]
                else:
                    macs = [p for p in peers if not p["self"] and p["os"] == "macos"]
                    if len(macs) == 1:
                        hint = (f"current macOS Tailscale peer is {macs[0]['label']} ({macs[0]['ips'][0]}); "
                                f"prefer http://tailscale-macos:{port} so macOS IP changes do not break it")
                    elif macs:
                        names = ", ".join(f"{p['label']} ({p['ips'][0]})" for p in macs)
                        hint = f"current macOS Tailscale peers: {names}; declare http://<peer-hostname>:{port}"
                    else:
                        names = ", ".join(p["label"] for p in peers if not p["self"]) or "none"
                        hint = f"active Tailscale peers: {names}"
                    return None, (f"  ✗ LLM_BACKUP_URL in {site_file} names a stale Tailscale IPv4 not in "
                                  f"tailscale status — {hint}")
        return {"lane": "address", "host": host, "port": port, "cidr": "", "peer": peer_label}, None

    if re.match(r"^[0-9.]+$", host):
        return None, (f"  ✗ LLM_BACKUP_URL in {site_file}: {host} is not a valid IPv4, "
                      "and a hostname must use port 11434 (an ExternalName cannot map ports)")

    if cidr_val:
        if port_num != 11434:
            return None, (f"  ✗ LLM_BACKUP_URL in {site_file}: {host} is not a valid IPv4, "
                          "and a hostname must use port 11434 (an ExternalName cannot map ports)")
        cm = re.match(r"^([0-9.]+)/([0-9]{1,2})$", cidr_val)
        cidr_ok = False
        if cm:
            try:
                ipaddress.IPv4Address(cm.group(1))
                cidr_ok = int(cm.group(2)) <= 32
            except ValueError:
                cidr_ok = False
        if not cidr_ok:
            return None, (f"  ✗ LLM_BACKUP_URL in {site_file} names a host, and a NetworkPolicy matches addresses: "
                          f"declare LLM_BACKUP_EGRESS_CIDR=<ipv4>/<prefix> for the range {host} resolves into")
        return {"lane": "name", "host": host, "port": "11434", "cidr": cidr_val, "peer": ""}, None

    key = host.lower().rstrip(".")
    peers = tailscale_peers()
    if key in ("tailscale-macos", "tailscale"):
        if peers is None:
            return None, f"  ✗ LLM_BACKUP_URL in {site_file} selects {host}, and tailscale status is not running on this host"
        remote = [p for p in peers if not p["self"]]
        cands = [p for p in remote if p["os"] == "macos"]
        if key == "tailscale" and not cands:
            cands = remote
        if len(cands) > 1:
            online = [p for p in cands if p["online"]]
            if len(online) == 1:
                cands = online
        if len(cands) == 1:
            p = cands[0]
            return {"lane": "address", "host": p["ips"][0], "port": port, "cidr": "", "peer": p["label"]}, None
        names = ", ".join(p["label"] for p in cands) or "none"
        return None, (f"  ✗ LLM_BACKUP_URL in {site_file}: {host} matched {len(cands)} Tailscale peer(s) ({names}) "
                      f"— declare http://<peer-hostname>:{port}")

    if peers is not None:
        matches = [p for p in peers if not p["self"] and key in {
            s.lower().rstrip(".") for s in (p["hostname"], p["dns"], p["dns_short"]) if s
        }]
        if len(matches) == 1:
            p = matches[0]
            return {"lane": "address", "host": p["ips"][0], "port": port, "cidr": "", "peer": p["label"]}, None
        if len(matches) > 1:
            names = ", ".join(p["label"] for p in matches)
            return None, f"  ✗ LLM_BACKUP_URL in {site_file}: {host} matched multiple Tailscale peers ({names})"

    if port_num != 11434:
        return None, (f"  ✗ LLM_BACKUP_URL in {site_file}: {host} is not a valid IPv4, "
                      "and a hostname must use port 11434 (an ExternalName cannot map ports)")
    return None, (f"  ✗ LLM_BACKUP_URL in {site_file} names a host, and a NetworkPolicy matches addresses: "
                  f"declare LLM_BACKUP_EGRESS_CIDR=<ipv4>/<prefix> for the range {host} resolves into")


def manifest_models(path):
    if not path or not os.path.isfile(path):
        return []
    seen = []
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    for _k, val in re.findall(r'name:\s*(REASONING|FALLBACK)_MODEL\s*,\s*value:\s*"([^"]+)"', text):
        if val and val not in seen:
            seen.append(val)
    return seen


parsed, err = resolve_backup()
if err:
    print(err)
    raise SystemExit(1)

if mode == "parse":
    for k in ("lane", "host", "port", "cidr", "peer"):
        print(f"{k}={shlex.quote(parsed[k])}")
    raise SystemExit(0)

if parsed["lane"] == "none":
    raise SystemExit(0)

peer_note = f" (tailscale peer {parsed['peer']})" if parsed["peer"] else ""
target = f"http://{parsed['host']}:{parsed['port']}/api/tags"
try:
    with urllib.request.urlopen(target, timeout=4) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
    print(f"  ⚠ host-direct probe to {parsed['host']}:{parsed['port']}{peer_note}: "
          f"unreachable right now ({type(exc).__name__}) — wake the peer or ensure Ollama listens on 0.0.0.0:{parsed['port']}")
    raise SystemExit(3)

served = [str(m.get("name") or "") for m in (data.get("models") or ()) if isinstance(m, dict) and m.get("name")]
want = manifest_models(manifest_path)
missing = [w for w in want if not any(s == w or s.replace(":latest", "") == w for s in served)]
listed = ", ".join(served) or "(no model pulled)"
if missing:
    print(f"  ✓ host-direct probe to {parsed['host']}:{parsed['port']}{peer_note}: reachable · {listed}")
    for w in missing:
        print(f"  ⚠ MODEL MISSING on {parsed['host']}:{parsed['port']}{peer_note}: Kira asks for \"{w}\" "
              f"(pull on that host: ollama pull {w})")
else:
    print(f"  ✓ host-direct probe to {parsed['host']}:{parsed['port']}{peer_note}: reachable · {listed}")
PY
}

if [ "$key" = --inherited ]; then
  grep -oE '^[A-Z][A-Z0-9_]*=.*' "$repo/k8s/00-base/site.env.example" | while IFS= read -r line; do
    key=${line%%=*}
    declared "${SITE_ENV:-$repo/k8s/00-base/site.env}" >/dev/null
    case $? in 2) printf '%s\n' "$line" ;; 1) exit 1 ;; esac
  done
  exit
fi

if [ "$key" = --k3s-mgmt-addr ]; then
  out=$(resolve_key K3S_MGMT_ADDR) || exit 1
  out=${out#"${out%%[! $'\t\r']*}"}
  out=${out%"${out##*[! $'\t\r']}"}
  octet='([1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])'
  if [[ "$out" =~ ^10\.10\.99\.$octet$ ]]; then
    printf '%s\n' "$out"
    exit 0
  fi
  echo "  ✗ K3S_MGMT_ADDR must be a host address inside 10.10.99.0/24 (10.10.99.1..254 — the range protected by PLATFORM_NETWORKS / NO_SENDER / containment veto), not '$out'" >&2
  exit 1
fi

if [ "$key" = --llm-backup ]; then
  run_llm_backup parse
  exit $?
fi

if [ "$key" = --llm-backup-probe ]; then
  run_llm_backup probe "${2:-}"
  exit $?
fi

declared "${SITE_ENV:-$repo/k8s/00-base/site.env}"; rc=$?
[ "$rc" -eq 2 ] && { declared "$repo/k8s/00-base/site.env.example"; rc=$?; }
[ "$rc" -eq 2 ] && exit 0
exit "$rc"
