#!/usr/bin/env bash
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE=$(grep -oE '^ *maven:[0-9][^ ]*' "$REPO/scripts/prepull-images.sh" | tr -d ' ')

host_maven() {
  local java
  java=$(mvn -v 2>/dev/null | sed -n 's/^Java version: \([0-9]*\).*/\1/p') || return 1
  [ "${java:-0}" -ge 17 ]
}

if [ "${1:-}" = "--host-maven" ]; then host_maven; exit; fi
cd "$REPO/flink-jobs"
if host_maven; then exec mvn -B clean package -DskipTests; fi
echo "[build-flink-jobs] no Maven on Java 17 or later here: building in $IMAGE (the libraries it downloads stay in ~/.m2)"
mkdir -p "$HOME/.m2" target
exec docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/build" -v "$HOME/.m2:/var/maven/.m2" -w /build \
  -e MAVEN_CONFIG=/var/maven/.m2 "$IMAGE" mvn -Duser.home=/var/maven -B clean package -DskipTests
