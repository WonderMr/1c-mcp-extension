#!/usr/bin/env bash
# Build the toolkit's native components for Linux or macOS and copy them to <out>/<Component>/<platform file>,
# the layout generator/gen_extension.py --components expects.
#
# Usage: scripts/build_components.sh <out dir> <platform file name>
#   Linux (run inside a manylinux2014 container): linux-x86_64.so, linux-i386.so, linux-ARM64.so
#   macOS: macos-x86_64.dylib (universal x86_64 + arm64: the 1C client on Apple Silicon is x86_64 under Rosetta)
# ScreenCapture is built here for macOS only: it has no Linux implementation (patches/ScreenCapture-macos.patch).
set -euo pipefail

OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
PLATFORM_FILE="$2"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPONENTS="MCPHttpTransport ToonConverter QueryLineageAnalyzer RegexHelper SyntaxHelpReader"

case "$PLATFORM_FILE" in
  macos-*)
    COMPONENTS="$COMPONENTS ScreenCapture"
    EXTRA=(-DCMAKE_OSX_ARCHITECTURES="x86_64;arm64" -DCMAKE_OSX_DEPLOYMENT_TARGET=10.15)
    SUFFIX=dylib
    JOBS="$(sysctl -n hw.ncpu)"
    ;;
  linux-*)
    EXTRA=()
    SUFFIX=so
    JOBS="$(nproc)"
    ;;
  *) echo "unknown platform file $PLATFORM_FILE" >&2; exit 2 ;;
esac

for COMPONENT in $COMPONENTS; do
  SRC="$ROOT/toolkit/native_components/$COMPONENT"
  BUILD="$(mktemp -d)"
  echo "=== $COMPONENT -> $PLATFORM_FILE"
  # ${EXTRA[@]+...}: bash 4.2 (CentOS 7 in manylinux2014) treats an empty array as unbound under set -u
  cmake -S "$SRC" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release ${EXTRA[@]+"${EXTRA[@]}"}
  cmake --build "$BUILD" -j"$JOBS"
  LIB="$(find "$BUILD" -maxdepth 2 -type f \( -name "$COMPONENT.$SUFFIX" -o -name "lib$COMPONENT.$SUFFIX" \) | head -n 1)"
  [ -n "$LIB" ] || { echo "no $COMPONENT.$SUFFIX in $BUILD" >&2; exit 1; }

  # 1C loads a component only if it exports the four Native API entry points
  if [ "$SUFFIX" = dylib ]; then
    SYMBOLS="$(nm -gU "$LIB")"
    lipo -archs "$LIB" | grep -q x86_64 || { echo "$COMPONENT: no x86_64 slice" >&2; exit 1; }
    lipo -archs "$LIB" | grep -q arm64 || { echo "$COMPONENT: no arm64 slice" >&2; exit 1; }
  else
    SYMBOLS="$(nm -D --defined-only "$LIB")"
  fi
  COUNT="$(echo "$SYMBOLS" | grep -cE 'GetClassNames|GetClassObject|DestroyObject|SetPlatformCapabilities' || true)"
  [ "$COUNT" -ge 4 ] || { echo "$COMPONENT: Native API exports missing ($COUNT/4)" >&2; exit 1; }

  mkdir -p "$OUT/$COMPONENT"
  cp "$LIB" "$OUT/$COMPONENT/$PLATFORM_FILE"
  if [ "$SUFFIX" = dylib ]; then
    # Ad-hoc signature: an unsigned library is rejected by the hardened runtime
    codesign --force --sign - "$OUT/$COMPONENT/$PLATFORM_FILE"
  fi
  rm -rf "$BUILD"
done
ls -lR "$OUT"
