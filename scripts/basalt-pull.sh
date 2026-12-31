#!/usr/bin/env bash
set -euo pipefail

UP_MODE=0
if [ "${1:-}" = "--up" ]; then
  UP_MODE=1
fi

STORE_ROOT="${OLLAMA_STORE:-/var/lib/aletheia}"
STORE="$STORE_ROOT/basalt-models"
REPO="${BASALT_HF_REPO:-jesdga/Qwen4-35B-A3B-Basalt}"
FILE="${BASALT_MODEL_FILE:-Qwen4-35B-A3B-NVFP4.basalt}"
REV="${BASALT_HF_REVISION:-main}"
EXPECTED_SHA="${BASALT_SHA256:-09bc931b1a7b8e2544fcc2b9d8c567f72e778fd4b4cbad0d7c21f7a74e3d07c0}"
URL="https://huggingface.co/${REPO}/resolve/${REV}/${FILE}?download=true"
MIN_BYTES="${BASALT_MIN_BYTES:-1073741824}"
MANIFEST_STORE=/var/lib/aletheia

warn_or_fail() {
  if [ "$UP_MODE" -eq 1 ]; then
    echo "  ⚠ [up] $1 — preflight will report it"
    exit 0
  fi
  echo "  ✗ $1" >&2
  exit 1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    return 1
  fi
}

if [ "$UP_MODE" -eq 1 ]; then
  REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
  SITE_FILE="${SITE_ENV:-$REPO_DIR/k8s/00-base/site.env}"
  layout="${AI_LAYOUT_OVERRIDE:-}"
  if [ -z "$layout" ] && ! layout=$(SITE_ENV="$SITE_FILE" bash "$REPO_DIR/scripts/site-env.sh" AI_LAYOUT); then
    warn_or_fail "AI_LAYOUT UNKNOWN: $SITE_FILE could not be read, nothing pulled for Basalt"
  fi

  if [ "$layout" = "dual" ] && command -v nvidia-smi >/dev/null 2>&1; then
    heavy_gpu=$(SITE_ENV="$SITE_FILE" bash "$REPO_DIR/scripts/site-env.sh" OLLAMA_HEAVY_GPU 2>/dev/null || true)
    gpu_caps=$(nvidia-smi --query-gpu=uuid,compute_cap --format=csv,noheader 2>/dev/null || true)
    capable=0
    if [ "$heavy_gpu" = "all" ] && printf '%s\n' "$gpu_caps" | grep -qE ',[[:space:]]*12\.[0-9]+'; then
      capable=1
    else
      for u in $(printf '%s\n' "$heavy_gpu" | grep -oE 'GPU-[0-9a-f-]+' || true); do
        if printf '%s\n' "$gpu_caps" | grep -F "$u" | grep -qE ',[[:space:]]*12\.[0-9]+'; then
          capable=1
        fi
      done
    fi
    if [ "$capable" -eq 1 ]; then
      echo "[up] ℹ the heavy GPU has compute capability 12.x and could run AI_LAYOUT=dual-basalt; to opt in, set AI_LAYOUT=dual-basalt in $SITE_FILE (make up then pulls two CUDA build images and a 34.4 GB model pack). Nothing changed."
    fi
  fi

  if [ "$layout" != "dual-basalt" ]; then
    exit 0
  fi

  if [ "${SKIP_BASALT_BASES:-0}" != "1" ] && command -v docker >/dev/null 2>&1; then
    for base in nvidia/cuda:13.0.2-devel-ubuntu24.04 nvidia/cuda:13.0.2-runtime-ubuntu24.04; do
      if ! docker image inspect "$base" >/dev/null 2>&1; then
        echo "[up] pulling Basalt build base $base (docker store)"
        ok=0
        for attempt in 1 2 3; do
          if docker pull "$base"; then
            ok=1
            break
          fi
          [ "$attempt" -lt 3 ] && sleep 2
        done
        if [ "$ok" -ne 1 ]; then
          echo "  ⚠ [up] could not pull $base — preflight will report it"
        fi
      fi
    done
  fi

  if [ "${SKIP_BASALT_PULL:-0}" = "1" ]; then
    exit 0
  fi
fi

if [ "$STORE_ROOT" != "$MANIFEST_STORE" ]; then
  echo "  ⚠ OLLAMA_STORE=$STORE_ROOT, but k8s/06-ai/layouts/dual-basalt/ollama-heavy.yaml mounts the fixed hostPath $MANIFEST_STORE/basalt-models: the pod will not see a pack written to $STORE"
fi

own="$(id -u):$(id -g)"
if [ ! -d "$STORE" ]; then
  if ! mkdir -p "$STORE" 2>/dev/null; then
    if ! { sudo -n mkdir -p "$STORE" && sudo -n chown "$own" "$STORE"; } 2>/dev/null; then
      warn_or_fail "could not create $STORE without a password; run: sudo mkdir -p '$STORE' && sudo chown $own '$STORE'"
    fi
  fi
elif [ ! -w "$STORE" ]; then
  if ! sudo -n chown "$own" "$STORE" 2>/dev/null; then
    warn_or_fail "$STORE is not writable and sudo needs a password; run: sudo chown $own '$STORE'"
  fi
fi

DEST="$STORE/$FILE"
PART="$DEST.part"
SIDECAR="$DEST.sha256"

if [ "${FORCE:-0}" != "1" ] && [ -f "$DEST" ]; then
  recorded=""
  [ -f "$SIDECAR" ] && read -r recorded _ < "$SIDECAR" || true
  if [ "$recorded" = "$EXPECTED_SHA" ]; then
    echo "  ✅ already present and verified: $DEST (sha256 $EXPECTED_SHA)"
    exit 0
  fi
  echo "[basalt-pull] verifying the present $DEST against sha256 $EXPECTED_SHA (minutes for a large pack)"
  have=$(sha256_of "$DEST") || warn_or_fail "no sha256sum or shasum on this host: $DEST is UNVERIFIED"
  if [ "$have" = "$EXPECTED_SHA" ]; then
    printf '%s  %s\n' "$EXPECTED_SHA" "$FILE" > "$SIDECAR" 2>/dev/null \
      || echo "  ⚠ could not record $SIDECAR: the next run hashes $DEST again"
    echo "  ✅ already present and verified: $DEST (sha256 recorded in $SIDECAR)"
    exit 0
  fi
  mv -f "$DEST" "$DEST.sha256-mismatch" 2>/dev/null \
    || warn_or_fail "$DEST does not match the pinned hash (expected $EXPECTED_SHA, got $have) and could not be moved aside: remove it by hand"
  rm -f "$SIDECAR"
  warn_or_fail "$DEST does not match the pinned hash (expected $EXPECTED_SHA, got $have); moved aside to $DEST.sha256-mismatch. If upstream changed the file on purpose, re-pin BASALT_SHA256 (and BASALT_HF_REVISION) after checking it, then re-run make basalt-pull"
fi

command -v curl >/dev/null 2>&1 || warn_or_fail "curl not found"
echo "[basalt-pull] → $DEST"
echo "  source: $URL"

CURL_ARGS=(-fL --progress-bar -C - -o "$PART")
if [ -n "${HF_TOKEN:-}" ]; then
  CURL_ARGS+=(-H "Authorization: Bearer ${HF_TOKEN}")
fi

if ! curl "${CURL_ARGS[@]}" "$URL"; then
  warn_or_fail "download failed from $URL (the partial file $PART is kept; re-run to resume)"
fi

part_size=$(wc -c < "$PART" | tr -d '[:space:]')
if [ "${part_size:-0}" -lt "$MIN_BYTES" ]; then
  warn_or_fail "downloaded file too small (${part_size:-0} bytes < ${MIN_BYTES}); check URL or HF_TOKEN"
fi

echo "[basalt-pull] verifying sha256 of $PART (minutes for a large pack)"
have=$(sha256_of "$PART") || warn_or_fail "no sha256sum or shasum on this host: $PART is UNVERIFIED and was not installed"
if [ "$have" != "$EXPECTED_SHA" ]; then
  warn_or_fail "sha256 mismatch for $PART (expected $EXPECTED_SHA, got $have); kept as .part, not installed. If upstream changed the file on purpose, re-pin BASALT_SHA256 (and BASALT_HF_REVISION) after checking it; to download again from zero: rm '$PART'"
fi

mv -f "$PART" "$DEST" || warn_or_fail "could not rename $PART to $DEST"
printf '%s  %s\n' "$EXPECTED_SHA" "$FILE" > "$SIDECAR" 2>/dev/null \
  || echo "  ⚠ could not record $SIDECAR: the next run hashes $DEST again"
echo "  ✅ saved $DEST (${part_size} bytes, sha256 verified; survives teardown-all)"
