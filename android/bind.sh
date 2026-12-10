#!/bin/sh
# gomobile bind for the Android app shell (M13, I5-B1).
#
# Route A (SPK-2, B0, coordinator ruling 2026-12-09): Go 1.26,
# x/mobile @latest, NO -androidapi flag (default API 21 from the
# NDK, minSdk 21). Do not add -androidapi: it was the route-B
# workaround for golang/go#83044 and is obsolete on route A.
#
# Run from the repository root on the build machine (xc-pc-linux):
#   ./android/bind.sh
# Output: android/app/libs/nexusgo.aar (not committed; .gitignore).
# Requires: ANDROID_HOME set (xc: $HOME/android-sdk), NDK r29,
# JDK 17, and the Go toolchain from go.mod (1.26.12, auto).
set -eu
cd "$(dirname "$0")/.."

: "${ANDROID_HOME:=$HOME/android-sdk}"
export ANDROID_HOME
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"

if [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "bind: NDK not found at $ANDROID_NDK_HOME" >&2
  exit 1
fi
go version
mkdir -p android/app/libs
# `go tool` resolves gomobile through the tool directive in go.mod
# (pinned version, no `go install` of an unpinned @latest).
#
# Module proxy: xc/NU cannot reach proxy.golang.org (direct egress
# times out) but can reach goproxy.cn — the established GOPROXY for
# these machines. If the default proxy is unreachable, switch.
if ! curl -fsS --max-time 8 -o /dev/null https://proxy.golang.org/ 2>/dev/null; then
  export GOPROXY="https://goproxy.cn,direct"
fi
# `gomobile init` unconditionally `go install .../gobind@latest`
# (network) and wipes $GOPATH/pkg/gomobile. It only needs to run
# once per machine — B0 already ran it on xc — so skip it when the
# directory exists.
GOMOBILE_DIR="$(go env GOPATH)/pkg/gomobile"
if [ ! -d "$GOMOBILE_DIR" ]; then
  go tool gomobile init
fi
go tool gomobile bind \
  -target=android \
  -o android/app/libs/nexusgo.aar \
  ./mobile
ls -l android/app/libs/nexusgo.aar
