#!/usr/bin/env bash
# Builds with a pinned, checksum-verified Gradle 9.6.1 (downloaded once to $OKCF_GRADLE_DIST, default
# ~/okcf-gradle-dist). Handy when Gradle is not installed. CI uses gradle/actions/setup-gradle instead.
# Usage: tools/build.sh <gradle args...>
set -euo pipefail
cd "$(dirname "$0")/.."
. tools/env.sh
GV=9.6.1
SHA=9c0f7faeeb306cb14e4279a3e084ca6b596894089a0638e68a07c945a32c9e14   # services.gradle.org gradle-9.6.1-bin.zip.sha256
DIST="${OKCF_GRADLE_DIST:-$HOME/okcf-gradle-dist}"
if [ ! -x "$DIST/gradle-$GV/bin/gradle" ]; then
  mkdir -p "$DIST"
  for i in 1 2 3 4 5; do
    curl -fsSL --retry 5 --retry-delay 5 -o "$DIST/g.zip" "https://services.gradle.org/distributions/gradle-$GV-bin.zip" && break
    sleep $((i * 10))
  done
  echo "$SHA  $DIST/g.zip" | sha256sum -c -
  (cd "$DIST" && unzip -q g.zip && rm g.zip)
fi
exec "$DIST/gradle-$GV/bin/gradle" --no-daemon "$@"
