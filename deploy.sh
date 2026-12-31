#!/usr/bin/env bash
# Aletheia SOC v0.1: installs with `make up`, the same installer as the source repository.
#   ./deploy.sh              make up
#   ./deploy.sh <target>...  make <target>...   (make help lists them)
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
[ $# -gt 0 ] || set -- up
exec make "$@"
