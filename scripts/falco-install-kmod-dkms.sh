#!/usr/bin/env bash
set -euo pipefail

FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco-driver-loader:0.45.2}"
DRIVER_NAME="falco"
KVER="$(uname -r)"

log() { printf '[falco-dkms] %s\n' "$*"; }
die() { printf '[falco-dkms] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run with sudo (needs dkms + insmod)."
command -v dkms   >/dev/null || die "dkms not installed — run: sudo infrastructure/scripts/host-prereqs.sh"
command -v docker >/dev/null || die "docker not found — needed to extract the driver source from ${FALCO_IMAGE}."
[ -f "/usr/lib/modules/${KVER}/build/Makefile" ] || [ -f "/lib/modules/${KVER}/build/Makefile" ] \
  || die "no kernel build tree for ${KVER} — install the headers of the running kernel (host-prereqs.sh does)."

if [ -z "${DRIVER_VERSION:-}" ]; then
  DRIVER_VERSION="$(docker run --rm --entrypoint sh "${FALCO_IMAGE}" -c \
      "ls -d /usr/src/${DRIVER_NAME}-*+driver 2>/dev/null | head -1" \
      | sed "s|.*/${DRIVER_NAME}-||" | tr -d '\r\n')"
  [ -n "${DRIVER_VERSION}" ] \
    || die "no /usr/src/${DRIVER_NAME}-*+driver in ${FALCO_IMAGE} — the image layout changed; pass DRIVER_VERSION= explicitly."
  log "driver ${DRIVER_VERSION} (read from ${FALCO_IMAGE}, not from this script)"
fi
SRC_DIR="/usr/src/${DRIVER_NAME}-${DRIVER_VERSION}"

if [ ! -f "${SRC_DIR}/dkms.conf" ]; then
  log "extracting driver source ${DRIVER_VERSION} from ${FALCO_IMAGE} -> ${SRC_DIR}"
  cid="$(docker create "${FALCO_IMAGE}")" || die "cannot create container from ${FALCO_IMAGE}"
  trap 'docker rm -f "${cid}" >/dev/null 2>&1 || true' EXIT
  rm -rf "${SRC_DIR}"
  docker cp "${cid}:/usr/src/${DRIVER_NAME}-${DRIVER_VERSION}" "${SRC_DIR}" \
    || die "driver source not found in image at /usr/src/${DRIVER_NAME}-${DRIVER_VERSION}"
  docker rm -f "${cid}" >/dev/null 2>&1 || true
  trap - EXIT
else
  log "driver source already present at ${SRC_DIR}"
fi

if ! grep -q '^MAKE\[0\]=' "${SRC_DIR}/dkms.conf"; then
  log "adding MAKE[0] (KERNELDIR) to dkms.conf — the feature probes cannot run without it"
  cat >> "${SRC_DIR}/dkms.conf" <<'DKMS'
MAKE[0]="make KERNELDIR=/lib/modules/${kernelver}/build"
CLEAN="make clean KERNELDIR=/lib/modules/${kernelver}/build"
DKMS
fi

if ! grep -q "${DRIVER_VERSION}" <<<"$(dkms status -m "${DRIVER_NAME}" -v "${DRIVER_VERSION}")"; then
  log "dkms add ${DRIVER_NAME}/${DRIVER_VERSION}"
  dkms add -m "${DRIVER_NAME}" -v "${DRIVER_VERSION}"
fi

if ! dkms status -m "${DRIVER_NAME}" -v "${DRIVER_VERSION}" -k "${KVER}" | grep -q installed; then
  log "dkms install ${DRIVER_NAME}/${DRIVER_VERSION} for ${KVER} (gcc $(gcc -dumpversion 2>/dev/null || echo '?'))"
  if ! dkms install -m "${DRIVER_NAME}" -v "${DRIVER_VERSION}" -k "${KVER}" --force; then
    die "dkms build failed — see /var/lib/dkms/${DRIVER_NAME}/${DRIVER_VERSION}/build/make.log.
       If it names class_create/access_ok/devnode, the feature probes did not run: check that
       MAKE[0] with KERNELDIR is present in ${SRC_DIR}/dkms.conf."
  fi
else
  log "module already built+installed for ${KVER}"
fi

want_src="$(modinfo -F srcversion "${DRIVER_NAME}" 2>/dev/null || true)"
live_src="$(cat "/sys/module/${DRIVER_NAME}/srcversion" 2>/dev/null || true)"
[ -n "${want_src}" ] \
  || die "modinfo cannot read srcversion for ${DRIVER_NAME} — the module is not where depmod looks.
       Run 'depmod -a' and retry. Until then nothing here can compare what is loaded against what
       was installed, and this script must not report success on a comparison it did not make."

if [ -z "${live_src}" ]; then
  log "modprobe ${DRIVER_NAME} (nothing resident)"
  modprobe "${DRIVER_NAME}" || die "modprobe ${DRIVER_NAME} failed — see: dmesg | grep -i falco"
elif [ "${live_src}" != "${want_src}" ]; then
  log "a DIFFERENT ${DRIVER_NAME} build is resident (${live_src} loaded vs ${want_src} on disk) — reloading"
  if ! modprobe -r "${DRIVER_NAME}" 2>/dev/null; then
    die "the resident ${DRIVER_NAME} is a different build from the one installed, and it cannot be
       unloaded because something holds its device open — almost always the Falco DaemonSet itself.
       Deleting its pod is not enough: the DaemonSet starts another at once, which opens the device
       again. Remove the DaemonSet, wait for its pod to go, re-run this script, then re-apply it
       (make up, or make namespaces):
           kubectl -n aletheia delete daemonset falco
           kubectl -n aletheia wait --for=delete pod -l app=falco --timeout=180s
           sudo make falco-driver
       Not continuing: applying a DaemonSet over a mismatched driver is the 8-restart crash loop
       this check exists to end, and it reports as a Falco that simply will not start."
  fi
  modprobe "${DRIVER_NAME}" || die "reload of ${DRIVER_NAME} failed — see: dmesg | grep -i falco"
else
  log "the resident ${DRIVER_NAME} is already the build on disk (${live_src})"
fi
live_src="$(cat "/sys/module/${DRIVER_NAME}/srcversion" 2>/dev/null || true)"
echo "falco" > /etc/modules-load.d/falco.conf

[ "${live_src}" = "${want_src}" ] \
  || die "after loading, the resident ${DRIVER_NAME} is STILL a different build (${live_src:-none} vs
       ${want_src}). The userspace will refuse it with an API-version error. dmesg | grep -i falco"
if ! ls /dev/falco0 >/dev/null 2>&1; then
  die "module loaded but /dev/falco0 missing — the DaemonSet cannot open the driver. Check: dmesg | grep -i falco"
fi
log "OK — ${DRIVER_NAME} ${DRIVER_VERSION} is the resident build (srcversion ${want_src}), $(ls /dev/falco* 2>/dev/null | wc -l) device node(s) present."

others="$(dkms status -m "${DRIVER_NAME}" 2>/dev/null | sed -n "s|^${DRIVER_NAME}[/,] *\([^,]*\).*|\1|p" \
          | sort -u | grep -vxF "${DRIVER_VERSION}" || true)"
if [ -n "${others}" ]; then
  log "note: this host also carries ${DRIVER_NAME} $(echo ${others} | tr '\n' ' ')— unused by falco ${FALCO_IMAGE##*:}."
  log "      They cost nothing while the check above holds, and each is one 'dkms remove' away:"
  for v in ${others}; do log "          dkms remove -m ${DRIVER_NAME} -v ${v} --all"; done
fi
