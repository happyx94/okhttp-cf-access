#!/usr/bin/env bash
# Runs the Gradle wrapper with the optional local toolchain from tools/env.sh.
# Usage: tools/build.sh <gradle args...>
set -euo pipefail
cd "$(dirname "$0")/.."
. tools/env.sh
exec ./gradlew --no-daemon "$@"
