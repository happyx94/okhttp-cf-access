# Optional local toolchain setup, sourced by tools/build.sh. Point OKCF_TOOLCHAIN at a directory containing
# jdk/<jdk-17>/ and android-sdk/ (or set JAVA_HOME / ANDROID_HOME yourself). CI does not use this file.
T="${OKCF_TOOLCHAIN:-}"
if [ -z "${JAVA_HOME:-}" ] && [ -n "$T" ]; then
  for j in "$T"/jdk/*/; do [ -x "$j/bin/java" ] && JAVA_HOME="${j%/}" && break; done
fi
if [ -n "${JAVA_HOME:-}" ]; then
  export JAVA_HOME
  export PATH="$JAVA_HOME/bin:$PATH"
fi
if [ -z "${ANDROID_HOME:-}" ] && [ -n "$T" ] && [ -d "$T/android-sdk" ]; then
  export ANDROID_HOME="$T/android-sdk"
fi
[ -n "${ANDROID_HOME:-}" ] && export ANDROID_SDK_ROOT="$ANDROID_HOME"
