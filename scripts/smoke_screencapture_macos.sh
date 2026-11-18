#!/usr/bin/env bash
# Smoke test of the macOS ScreenCapture component (tests/macos): builds a small host that loads the dylib through
# the 1C Native API, shows a window of its own and captures it. The x86_64 slice runs under Rosetta, as the 1C
# client does on Apple Silicon, the arm64 slice natively. PNG snapshots go to <out dir>/<arch>.
#
# Usage: scripts/smoke_screencapture_macos.sh <ScreenCapture dylib> <out dir>
set -euo pipefail

LIB="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
OUT="$(mkdir -p "$2" && cd "$2" && pwd)"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$(mktemp -d)"

clang++ -std=c++17 -fobjc-arc -arch x86_64 -arch arm64 -mmacosx-version-min=11.0 \
  -I "$ROOT/toolkit/native_components/ScreenCapture/include" \
  "$ROOT/tests/macos/screencapture_smoke.cpp" "$ROOT/tests/macos/smoke_window.mm" \
  -framework Cocoa -o "$BUILD/smoke"

if ! arch -x86_64 /usr/bin/true 2>/dev/null; then
  sudo softwareupdate --install-rosetta --agree-to-license
fi
STATUS=0
for ARCH in x86_64 arm64; do
  echo "=== $ARCH"
  arch "-$ARCH" "$BUILD/smoke" "$LIB" "$OUT/$ARCH" || STATUS=1
done
rm -rf "$BUILD"
exit "$STATUS"
