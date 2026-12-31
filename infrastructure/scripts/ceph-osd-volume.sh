#!/usr/bin/env bash
set -euo pipefail
VG=aletheia-ceph
LV=osd0
UNIT=/etc/systemd/system/aletheia-ceph-osd.service
ok()  { printf '  [OK]   %s\n' "$*"; }
die() { printf '  [ERR]  %s\n' "$*" >&2; exit 1; }

clear_stale() {
  local dm=${VG//-/--} maps n
  command -v dmsetup >/dev/null || die "dmsetup not found (package lvm2 or device-mapper)"
  maps=$(dmsetup ls) || die "dmsetup ls failed — cannot tell a stale /dev/$VG from a live one"
  if awk '{print $1}' <<<"$maps" | grep -q "^$dm-"; then
    return 1
  fi
  for n in /dev/mapper/"$dm"-*; do
    [[ -e "$n" || -L "$n" ]] || continue
    rm -f "$n"
    ok "stale $n removed (no device-mapper table behind it)"
  done
  if [[ -e "/dev/$VG" || -L "/dev/$VG" ]]; then
    rm -rf "/dev/$VG"
    ok "stale /dev/$VG removed"
  fi
}

if [[ "${1:-}" == "--clear-stale" ]]; then
  clear_stale || die "the device mapper still maps $VG (dmsetup ls; lvs $VG) — nothing removed"
  exit 0
fi
FILE="${1:?usage: $0 <file> <size>}"
SIZE="${2:?usage: $0 <file> <size>}"

for c in losetup fallocate numfmt pvcreate vgcreate lvcreate vgchange; do
  command -v "$c" >/dev/null || die "$c not found (packages util-linux, coreutils, lvm2)"
done
[[ "$FILE" = /* ]] || die "CEPH_OSD_FILE must be an absolute path: $FILE"
need=$(numfmt --from=iec "$SIZE") || die "CEPH_OSD_SIZE is not a size: $SIZE"

if [[ ! -f "$FILE" ]]; then
  mkdir -p "$(dirname "$FILE")"
  avail=$(df --output=avail -B1 "$(dirname "$FILE")" | tail -1)
  (( avail > need + 20 * 1024**3 )) || die "$(dirname "$FILE") has $(numfmt --to=iec "$avail") free; $SIZE plus 20G is needed"
  fallocate -l "$SIZE" "$FILE"
  chmod 600 "$FILE"
  ok "allocated $FILE ($SIZE)"
fi

dev=$(losetup -j "$FILE" | cut -d: -f1 | head -1)
if [[ -z "$dev" ]]; then
  dev=$(losetup --find --show --direct-io=on "$FILE")
  ok "attached $FILE as $dev"
fi
if ! vgs "$VG" >/dev/null 2>&1; then
  clear_stale || die "LVM holds no volume group $VG, yet the device mapper maps one (dmsetup ls; lvs -a) — nothing created"
  pvcreate -y "$dev" >/dev/null
  vgcreate "$VG" "$dev" >/dev/null
  lvcreate -y -W y -l 100%FREE -n "$LV" "$VG" >/dev/null
  ok "volume group $VG with LV $LV on $dev"
fi
vgchange -ay "$VG" >/dev/null

cat > "$UNIT" <<EOF
[Unit]
Description=Aletheia Ceph OSD volume ($FILE as LVM $VG/$LV)
After=local-fs.target systemd-udevd.service
Before=k3s.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'losetup -j "$FILE" | grep -q . || losetup --find --direct-io=on "$FILE"; vgchange -ay $VG'
ExecStop=/bin/sh -c 'vgchange -an $VG; for d in \$\$(losetup -j "$FILE" | cut -d: -f1); do losetup -d "\$\$d"; done'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable aletheia-ceph-osd.service >/dev/null 2>&1
[[ -b "/dev/$VG/$LV" ]] || die "/dev/$VG/$LV is not a block device after activation — lvs $VG; losetup -j $FILE"
ok "Ceph OSD device /dev/$VG/$LV ($SIZE), attached again at boot by aletheia-ceph-osd.service"
