#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../hardening/os/host-os.sh"
POD_ADDR=${1:-}
STATE=/etc/aletheia
UPSTREAMS="$STATE/dns-upstreams"
CONF=/etc/unbound/unbound.conf
K3S_RESOLV="$STATE/k3s-resolv.conf"
mkdir -p "$STATE"

if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  ok "systemd-resolved runs here and caches already — no unbound"
  exit 0
fi
[[ ! -L /etc/resolv.conf ]] || die "/etc/resolv.conf is a symlink ($(readlink /etc/resolv.conf)) managed by another service — point that service at a cache instead"

if [[ ! -s "$UPSTREAMS" ]]; then
  awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 != "::1" {print $2}' /etc/resolv.conf | head -3 > "$UPSTREAMS"
fi
[[ -s "$UPSTREAMS" ]] || die "no upstream resolver in /etc/resolv.conf or $UPSTREAMS — write one per line in $UPSTREAMS"

pkg_has unbound || pkg_get unbound

[[ -f "$CONF" && ! -f "$CONF.aletheia-pre.bak" ]] && cp -f "$CONF" "$CONF.aletheia-pre.bak"
{
  echo "# Written by aletheia setup-host (infrastructure/scripts/host-dns-cache.sh); re-run it rather than edit."
  echo "server:"
  echo "  interface: 127.0.0.1"
  [[ -n "$POD_ADDR" ]] && echo "  interface: $POD_ADDR"
  [[ -n "$POD_ADDR" ]] && echo "  ip-freebind: yes"
  echo "  access-control: 127.0.0.0/8 allow"
  [[ -n "$POD_ADDR" ]] && echo "  access-control: 10.42.0.0/16 allow"
  echo "  do-ip6: no"
  echo "  chroot: \"\""
  echo "  module-config: \"iterator\""
  echo "  hide-identity: yes"
  echo "  hide-version: yes"
  echo "  prefetch: yes"
  echo "  serve-expired: yes"
  echo "  serve-expired-ttl: 86400"
  echo "  serve-expired-client-timeout: 1800"
  echo "  msg-cache-size: 32m"
  echo "  rrset-cache-size: 64m"
  echo "forward-zone:"
  echo "  name: \".\""
  while read -r up; do echo "  forward-addr: $up"; done < "$UPSTREAMS"
} > "$CONF.new"
unbound-checkconf "$CONF.new" >/dev/null || die "unbound rejected the generated config ($CONF.new) — nothing changed"
mv -f "$CONF.new" "$CONF"
systemctl enable unbound >/dev/null 2>&1 || true
systemctl restart unbound || die "unbound did not start — journalctl -u unbound; /etc/resolv.conf is unchanged"

if ! grep -q "host-dns-cache.sh" /etc/resolv.conf; then
  cp -f /etc/resolv.conf /etc/resolv.conf.aletheia-pre-dns.bak
  search=$(grep -E '^(search|domain)\b' /etc/resolv.conf || true)
  {
    echo "# Written by aletheia setup-host (host-dns-cache.sh): the local cache, then the upstreams it forwards to."
    echo "nameserver 127.0.0.1"
    head -2 "$UPSTREAMS" | sed 's/^/nameserver /'
    [[ -n "$search" ]] && echo "$search"
    echo "options timeout:2 attempts:2"
  } > /etc/resolv.conf.new
  mv -f /etc/resolv.conf.new /etc/resolv.conf
fi
if ! getent hosts ghcr.io >/dev/null; then
  cp -f /etc/resolv.conf.aletheia-pre-dns.bak /etc/resolv.conf
  die "the cache does not answer (getent hosts ghcr.io) — /etc/resolv.conf restored; journalctl -u unbound"
fi

if [[ -n "$POD_ADDR" ]]; then
  printf '# Written by aletheia setup-host (host-dns-cache.sh): the kubelet hands this to CoreDNS.\nnameserver %s\n' \
    "$POD_ADDR" > "$K3S_RESOLV"
fi
ok "DNS cache: unbound on 127.0.0.1${POD_ADDR:+ and $POD_ADDR}, forwarding to $(paste -sd' ' "$UPSTREAMS")"
