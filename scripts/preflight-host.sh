#!/usr/bin/env bash
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
NS="${NS:-aletheia}"
OLLAMA_STORE="${OLLAMA_STORE:-/var/lib/aletheia}"
MISSING=()
BLOCKED=()

say() { printf '%s\n' "$*"; }

ONLY="${1:-}"

IS_K3S_HOST=0
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files k3s.service >/dev/null 2>&1; then
  IS_K3S_HOST=1
  k3s_state=$(systemctl is-active k3s 2>/dev/null || true)
  if [ "$k3s_state" != "active" ]; then
    say "  ✗ k3s is not running (systemd: ${k3s_state:-unknown})."
    say "      teardown-all keeps k3s and \`up\` does not start it, so everything after the build —"
    say "      load-images, deploy, every kubectl — would fail against a socket that is not there."
    say "      Why it stopped is in its own journal; read it before restarting it:"
    say "        sudo journalctl -u k3s -n 60 --no-pager"
    say "        journalctl -k --since '-2h' | grep -iE 'oom|killed process'"
    MISSING+=("sudo systemctl start k3s   # then: kubectl get nodes")
  elif sudo -n true 2>/dev/null; then
    if sudo -n k3s ctr version >/dev/null 2>&1; then
      say "  ✓ k3s is running and its containerd answers"
    else
      say "  ✗ k3s reports active, but its containerd socket does not answer."
      say "      The service is up and the runtime is not — usually the first seconds after a start,"
      say "      or a containerd that crashed under k3s. Wait, then check it directly:"
      say "        sudo k3s ctr version"
      MISSING+=("sudo k3s ctr version   # must answer before load-images can import anything")
    fi
  else
    say "  ⚠ k3s reports active; its containerd socket needs sudo, which is not cached here."
    BLOCKED+=("k3s containerd socket — run \`sudo -v\` and re-check (make up caches it for you)")
  fi
else
  say "  ⚠ no k3s systemd unit found — cannot tell whether k3s is running."
  BLOCKED+=("k3s service state — this host does not run k3s under systemd, so check it by hand")
fi

if [ "$ONLY" = "--k3s-only" ]; then
  if [ ${#MISSING[@]} -eq 0 ] && [ ${#BLOCKED[@]} -eq 0 ]; then
    exit 0
  fi
  say ""
  say "  ⏹ k3s is not ready, so the import below would fail against a socket that is not there."
  for m in ${MISSING[@]+"${MISSING[@]}"}; do say "     $m"; done
  for b in ${BLOCKED[@]+"${BLOCKED[@]}"}; do say "     (could not check) $b"; done
  say ""
  say "     If this passed at the start of \`make up\` and fails now, k3s died DURING the build —"
  say "     read why before restarting it, because a restart erases the evidence:"
  say "        sudo journalctl -u k3s -n 60 --no-pager"
  say "        journalctl -k --since '-2h' | grep -iE 'oom|killed process'"
  exit 2
fi

AI_LAYOUT="${AI_LAYOUT:-$(SITE_ENV="${SITE_ENV:-$REPO/k8s/00-base/site.env}" bash "$REPO/scripts/site-env.sh" AI_LAYOUT)}"

LAYOUT_DIR="$REPO/k8s/06-ai/layouts/$AI_LAYOUT"
absent=()
absent_bases() {   # the build bases this host needs and docker does not hold
  local b
  absent=()
  for b in $(AI_LAYOUT="$AI_LAYOUT" bash "$REPO/scripts/prepull-images.sh" --bases); do
    docker image inspect "$b" >/dev/null 2>&1 || absent+=("$b")
  done
}
models=$(grep -hoE '\{ *name: *(OLLAMA_MODEL|EMBED_MODEL|TRIAGE_MODEL), *value: *"[^"]+"' \
           "$LAYOUT_DIR"/*.yaml 2>/dev/null | sed 's/.*value: *"//;s/"$//' | sort -u)
absent_models() {   # the layout's models the host store does not hold; status 1: the store could not be read
  local m name tag dir="$OLLAMA_STORE/ollama-models/manifests" find_cmd=(find)
  absent=()
  if [ -d "$dir" ] && [ ! -r "$dir" ]; then
    sudo -n test -r "$dir" 2>/dev/null || return 1
    find_cmd=(sudo -n find)
  elif [ ! -d "$OLLAMA_STORE/ollama-models" ] && sudo -n test -d "$dir" 2>/dev/null; then
    find_cmd=(sudo -n find)
  fi
  for m in $models; do
    name="${m%%:*}"; tag="${m##*:}"; [ "$tag" = "$m" ] && tag=latest
    "${find_cmd[@]}" "$dir" -path "*/${name}/${tag}" -print -quit 2>/dev/null | grep -q . || absent+=("$m")
  done
}
IMAGES_SIZE="about 8 GB of container images on a fresh host"
MODELS_SIZE="about 15 GB of models, and 3.4 GB for the Ollama image that pulls them"
mark="✗"; [ "$ONLY" != "--up" ] || mark="↓"
to_download() {   # what is absent: a stop with its command, or under --up a download make up makes later
  if [ "$ONLY" = "--up" ]; then say "      make up downloads this itself before it builds: $2"; else MISSING+=("$1"); fi
}

if [ "$ONLY" = "--fetch" ]; then
  MK=${MAKE:-make}
  absent_bases
  if [ ${#absent[@]} -gt 0 ]; then
    say "[up] downloading $IMAGES_SIZE; one already here is skipped"
    "$MK" -C "$REPO" --no-print-directory prepull-images \
      || say "  ⚠ an image named above was not pulled: k3s pulls it again when its pod starts"
    absent_bases
    [ ${#absent[@]} -eq 0 ] || { say "  ✗ still absent, and the build needs them: ${absent[*]}. Run make up again."; exit 2; }
  fi
  if absent_models && [ ${#absent[@]} -gt 0 ]; then
    say "[up] downloading $MODELS_SIZE"
    "$MK" -C "$REPO" --no-print-directory ollama-pull || exit 2
    if absent_models && [ ${#absent[@]} -gt 0 ]; then
      say "  ✗ still absent, and no lane starts without them: ${absent[*]}. Run make up again."; exit 2
    fi
  fi
  exit 0
fi

if command -v docker >/dev/null 2>&1 && ! docker info >/dev/null 2>&1; then
  say "  ✗ docker is installed but does not answer $(id -un): $(docker info 2>&1 | grep -iE 'permission|cannot connect' | head -1)"
  MISSING+=("log out and back in (the docker group host-prereqs.sh gave you applies then), or start docker: sudo systemctl start docker")
elif command -v docker >/dev/null 2>&1; then
  absent_bases
  if [ ${#absent[@]} -gt 0 ]; then
    say "  $mark ${#absent[@]} build base(s) not in the docker store: ${absent[*]}"
    say "      \`docker build\` resolves FROM against the docker daemon, which the containerd"
    say "      pre-pull never touches. build-agents will fail at FROM on a host with no egress."
    to_download "make prepull-images" "$IMAGES_SIZE"
  else
    say "  ✓ build bases present in the docker store"
  fi
else
  say "  ℹ docker absent — skipping the build-base check (this host does not build images)"
fi

ds="$REPO/k8s/00-base/falco-daemonset.yaml"
img=$(grep -oE 'image: *falcosecurity/falco[a-z-]*:[0-9]+\.[0-9]+\.[0-9]+' "$ds" 2>/dev/null \
      | head -1 | sed 's/.*://')
if [ -f "$ds" ] && [ -z "$img" ]; then
  say "  ! falco kmod — THIS CHECK IS BROKEN, not the host: $ds exists and no falco image version"
  say "      could be read from it. The pin moved and this script did not follow. Fix the script;"
  say "      until then the kmod is unverified."
  BLOCKED+=("the Falco kmod version (this script cannot read the DaemonSet's image)")
elif command -v dkms >/dev/null 2>&1 && command -v docker >/dev/null 2>&1 && [ -n "$img" ]; then
  want=$(docker run --rm --entrypoint sh "falcosecurity/falco:${img}" \
           -c 'ls -d /usr/src/falco-*+driver 2>/dev/null | head -1' 2>/dev/null \
         | sed 's|.*/falco-||' | tr -d '\r\n')
  installed=$(dkms status -m falco 2>/dev/null | sed -n 's|^falco[/,] *\([^,]*\).*|\1|p' | sort -u)
  have=$(printf '%s' "$installed" | tr '\n' ' ' | sed 's/ *$//')
  if [ -z "$want" ]; then
    say "  ? falco kmod — UNCHECKED: falcosecurity/falco:${img} is not in the docker store, so the"
    say "      driver version it carries cannot be read yet. Not a blocker either way — the deploy"
    say "      builds the module when it applies the DaemonSet."
  elif printf '%s\n' "$installed" | grep -qxF "$want"; then
    say "  ✓ falco kmod ${want} is installed (host carries: ${have}) — matches the ${img} userspace"
  else
    say "  ~ falco ${img} needs kmod '${want}'; the host carries '${have:-none}'"
    say "      Not a blocker: \`make up\` rebuilds it while applying k8s/00-base/, which is the"
    say "      manifest that installs the DaemonSet. Expect a DKMS compile there (minutes)."
    say "      To do it separately first: sudo make falco-driver"
  fi
else
  say "  ℹ dkms or docker absent — the falco driver check does not apply to this host"
fi

LANES=$(sed -nE 's/^  labels: \{ app: (ollama-[a-z0-9-]+), component: llm-[a-z0-9-]+[,} ].*$/\1/p' \
          "$LAYOUT_DIR"/*.yaml 2>/dev/null | sort -u)

if command -v nvidia-smi >/dev/null 2>&1; then
  present=$(nvidia-smi -L 2>/dev/null | grep -oE 'GPU-[0-9a-f-]+' | sort -u)
  ghosts=""; pinned_by=""
  for lane in $LANES; do
    key=$(printf '%s_GPU' "$lane" | tr 'a-z-' 'A-Z_')
    for u in $(SITE_ENV="${SITE_ENV:-$REPO/k8s/00-base/site.env}" bash "$REPO/scripts/site-env.sh" "$key" | grep -oE 'GPU-[0-9a-f-]+'); do
      printf '%s\n' "$present" | grep -qxF "$u" || { ghosts="$ghosts $u"; pinned_by="$pinned_by $key"; }
    done
  done
  if [ -n "$ghosts" ]; then
    onbus=$(lspci 2>/dev/null | grep -icE '(vga|3d)[a-z ]*controller.*nvidia')
    seen=$(printf '%s\n' "$present" | grep -c '^GPU-')
    say "  ! pinned GPU UUID(s) not enumerated right now:$ghosts"
    say "      nvidia-smi lists $seen card(s); lspci shows $onbus NVIDIA display controller(s)"
    say "      pinned by:$pinned_by (site file, AI_LAYOUT=$AI_LAYOUT)"
    if [ "$onbus" -gt "$seen" ] 2>/dev/null; then
      say "      The BUS has more NVIDIA cards than the driver is enumerating, so this reads as a"
      say "      DRIVER state, not a wrong pin — a module reload or an in-progress driver update."
      say "      Do NOT change the pin. Check: nvidia-smi -L · dmesg | grep -i nvrm ·"
      say "      modprobe -r nvidia_uvm nvidia_drm nvidia_modeset nvidia && modprobe nvidia"
      say "      A pod pinned to it crash-loops on exit 128 until the card is back, then recovers."
    else
      say "      The bus agrees with the driver, so the card really is absent and the pin is stale."
      say "      Either move the lane to a UUID \`nvidia-smi -L\` lists — with that card's VRAM"
      say "      budget, which follows the lane — or retire the lane on this host."
    fi
    say "      NOT blocking: a crash-loop recovers on its own once the card is enumerated, and"
    say "      stopping the deploy over a transient driver state would be this check causing the"
    say "      outage it exists to report."
  else
    say "  ✓ every pinned GPU UUID is present on this host"
  fi
else
  say "  ℹ nvidia-smi absent — skipping the GPU pin check (not a GPU node)"
fi

if [ -z "$models" ]; then
  BLOCKED+=("the lanes' declared models could not be read from k8s/06-ai/layouts/${AI_LAYOUT:-?}/")
  say "  ⏹ could not read the declared models of AI_LAYOUT='$AI_LAYOUT' — model check not run"
elif [ "$IS_K3S_HOST" = 1 ] || [ -d "$OLLAMA_STORE/ollama-models" ]; then
  if ! absent_models; then
    BLOCKED+=("shared model store $OLLAMA_STORE/ollama-models/manifests (run \`sudo -v\` or check permissions)")
    say "  ⚠ $OLLAMA_STORE/ollama-models/manifests exists but is unreadable without sudo — run \`sudo -v\` then re-run \`make preflight-host\`"
  elif [ ${#absent[@]} -gt 0 ]; then
    say "  $mark ${#absent[@]} declared model(s) not in $OLLAMA_STORE/ollama-models: ${absent[*]}"
    say "      The lane's init refuses to report Ready without its model, the router loses that"
    say "      lane, and Kira stalls at the plan step on every case."
    to_download "make ollama-pull" "$MODELS_SIZE"
  else
    say "  ✓ every declared model is in shared host store $OLLAMA_STORE/ollama-models (kept across teardown-all)"
  fi
else
  say "  ℹ no k3s unit and no $OLLAMA_STORE/ollama-models — not the deploy host, model check skipped"
fi

bmodels=$(grep -hoE '\{ *name: *BASALT_MODEL_FILE, *value: *"[^"]+"' \
            "$LAYOUT_DIR"/*.yaml 2>/dev/null | sed 's/.*value: *"//;s/"$//' | sort -u)
if [ -n "$bmodels" ]; then
  if [ "$IS_K3S_HOST" = 1 ] || [ -d "$OLLAMA_STORE/basalt-models" ]; then
    babsent=()
    for bm in $bmodels; do
      p="$OLLAMA_STORE/basalt-models/$bm"
      { [ -s "$p" ] || sudo -n test -s "$p" 2>/dev/null; } || babsent+=("$bm")
    done
    if [ ${#babsent[@]} -gt 0 ]; then
      say "  ✗ basalt model pack missing in $OLLAMA_STORE/basalt-models: ${babsent[*]}"
      MISSING+=("make basalt-pull")
    else
      say "  ✓ basalt model pack present in $OLLAMA_STORE/basalt-models (kept across teardown-all)"
    fi
  else
    say "  ℹ no k3s unit and no $OLLAMA_STORE/basalt-models — basalt model check skipped"
  fi
fi

if [ "$IS_K3S_HOST" = 1 ] || [ -n "${SITE_ENV:-}" ] || [ -f "$REPO/k8s/00-base/site.env" ]; then
  probe_out=$(SITE_ENV="${SITE_ENV:-$REPO/k8s/00-base/site.env}" \
    bash "$REPO/scripts/site-env.sh" --llm-backup-probe "$REPO/k8s/06-ai/kira-agent-deployment.yaml" 2>&1)
  probe_rc=$?
  if [ "$probe_rc" -eq 0 ]; then
    [ -z "$probe_out" ] || say "$probe_out"
  elif [ "$probe_rc" -eq 3 ]; then
    say "$probe_out"
  else
    say "$probe_out"
    MISSING+=("update LLM_BACKUP_URL in k8s/00-base/site.env (e.g. LLM_BACKUP_URL=http://tailscale-macos:11434 so macOS Tailscale IP changes resolve automatically)")
  fi
fi

if [ "$IS_K3S_HOST" = 1 ]; then
  overlap_out=$(python3 "$REPO/infrastructure/scripts/host_net_plan.py" 2>&1)
  overlap_rc=$?
  while IFS= read -r line; do
    case $line in
      OK:*)      say "  ✓ ${line#OK: }" ;;
      OVERLAP:*) say "  ✗ ${line#OVERLAP: }" ;;
      UNKNOWN:*) say "  ? UNCHECKED: ${line#UNKNOWN: }" ;;
      PARTIAL:*) say "  ? ${line#PARTIAL: }" ;;
      INFO:*)    say "  ℹ ${line#INFO: }" ;;
      *)         say "      $line" ;;
    esac
  done <<< "$overlap_out"
  case $overlap_rc in
    0) ;;
    1) MISSING+=("move each network marked ✗ above off the address plan (infrastructure/network/nftables.conf defines)") ;;
    *) BLOCKED+=("address-plan overlap — the plan or every range source could not be read (lines above)") ;;
  esac
fi

if [ "$IS_K3S_HOST" = 1 ]; then
  bash "$REPO/scripts/kubelet-disk-room.sh"
  case $? in
    0) ;;
    1) MISSING+=("free space where k3s keeps its images (or lower KUBELET_DISK_FREE_MIN, then sudo make setup-host)") ;;
    *) BLOCKED+=("disk floor — KUBELET_DISK_FREE_MIN/KUBELET_DISK_RECLAIM or the free space could not be read") ;;
  esac
fi

if [ "$IS_K3S_HOST" = 1 ]; then
  python3 "$REPO/scripts/cpu-fit.py" "$AI_LAYOUT"
  case $? in
    0) ;;
    1) MISSING+=("a node with more CPU threads (make scan shows what each layout needs); the largest requests are listed above") ;;
    *) BLOCKED+=("CPU fit — the node or k8s/ could not be read") ;;
  esac
fi


echo
if [ ${#MISSING[@]} -eq 0 ] && [ ${#BLOCKED[@]} -eq 0 ]; then
  say "✅ host prerequisites met — \`make up\` has what it needs"
  exit 0
fi
if [ ${#MISSING[@]} -eq 0 ]; then
  say "⏹ nothing is missing, but ${#BLOCKED[@]} check(s) could not run:"
  printf '     %s\n' "${BLOCKED[@]}"
  say "   Re-run \`make preflight-host\` once those are resolvable."
  exit 2
fi
say "⏹ ${#MISSING[@]} host prerequisite(s) missing. Run, in this order, then re-run \`make up\`:"
printf '     %s\n' "${MISSING[@]}"
if [ ${#BLOCKED[@]} -gt 0 ]; then
  say ""
  say "   AND ${#BLOCKED[@]} further check(s) could not run yet, so this may not be the last stop:"
  printf '     · %s\n' "${BLOCKED[@]}"
  say "   Expect \`make up\` to stop again once they become checkable. That is the check working,"
  say "   not a loop."
fi
say ""
say "   These are HOST state, not cluster state: \`teardown-all\` keeps them and \`up\` does not"
say "   create them. Set SKIP_HOST_PREFLIGHT=1 to proceed anyway."
exit 2
