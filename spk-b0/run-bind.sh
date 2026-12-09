#!/bin/bash
# SPK-2 B0: bind matrix re-run for one route (fixed top-level mobilebind).
# Usage: run-bind.sh <A|B>
set -u
ROUTE="${1:?usage: run-bind.sh <A|B>}"
BASE=/home/appen/spk2-b0
DIR="$BASE/route$ROUTE"
LOG="$BASE/logs/bind-route$ROUTE.log"
exec > >(tee -a "$LOG") 2>&1
echo "===== bind route $ROUTE start $(date -u +%FT%TZ) ====="
export PATH=/home/appen/.local/go/bin:$HOME/go/bin:$BASE/bin-$ROUTE:$PATH
export GOPROXY=https://goproxy.cn,direct
export TMPDIR=$BASE/tmp
export ANDROID_HOME=/home/appen/android-sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/29.0.14206865
cd "$DIR" || exit 1
go version
grep -E '^go |x/mobile' go.mod
echo "--- bind WITHOUT -androidapi ---"
rm -f mobilebind-noflag.aar
"$BASE/bin-$ROUTE/gomobile" bind -target=android -o mobilebind-noflag.aar ./mobilebind
echo "bind-noflag-exit=$?"
ls -l mobilebind-noflag.aar 2>/dev/null || echo "noflag: NO AAR"
echo "--- bind WITH -androidapi=24 ---"
rm -f mobilebind-api24.aar
"$BASE/bin-$ROUTE/gomobile" bind -target=android -androidapi=24 -o mobilebind-api24.aar ./mobilebind
echo "bind-api24-exit=$?"
ls -l mobilebind-api24.aar 2>/dev/null || echo "api24: NO AAR"
echo "--- AAR verify (api24 artifact; noflag too if present) ---"
for f in mobilebind-api24.aar mobilebind-noflag.aar; do
  if [ -f "$f" ]; then
    echo "== $f"; unzip -l "$f"
    rm -rf "$BASE/aar-check-$ROUTE-${f%.aar}" && mkdir -p "$BASE/aar-check-$ROUTE-${f%.aar}"
    (cd "$BASE/aar-check-$ROUTE-${f%.aar}" && unzip -o -q "$DIR/$f" && ls -l jni/*/libgojni.so)
    (cd "$BASE/aar-check-$ROUTE-${f%.aar}" && unzip -o -q classes.jar -d classes && find classes -name '*.class' | sort)
    (cd "$BASE/aar-check-$ROUTE-${f%.aar}/classes" && for c in $(find . -name '*.class' | grep -v '\$' | sed 's|^\./||;s|/|.|g;s|\.class$||'); do echo "--- javap $c"; javap -classpath . "$c"; done)
    "$ANDROID_HOME/build-tools/35.0.0/aapt2" dump xmltree "$f" --file AndroidManifest.xml 2>/dev/null | grep -i -A1 -B1 "minSdk\|targetSdk" || echo "aapt2 minSdk check: UNAVAILABLE"
  fi
done
echo "--- quick gates with fixed adapter ---"
go build ./...; echo "build-exit=$?"
go test -count=10 ./mobilebind/ 2>&1 | tail -2; echo "count10-exit=$?"
echo "===== bind route $ROUTE done $(date -u +%FT%TZ) ====="
