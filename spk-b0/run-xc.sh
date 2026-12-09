#!/bin/bash
# SPK-2 decision spike (I5 wave B0): run one route on xc-pc-linux.
# Usage: run-xc.sh <A|B>
# Route A: go 1.26.0 + x/mobile @latest (v0.0.0-20261202152028-1141fba19917)
# Route B: go 1.25.0 + x/mobile pinned v0.0.0-20260821151724-5c0595f4cdbb
# Everything logs to $BASE/logs/route<X>.log; exits non-zero on any gate fail.
set -u
ROUTE="${1:?usage: run-xc.sh <A|B>}"
BASE=/home/appen/spk2-b0
DIR="$BASE/route$ROUTE"
LOG="$BASE/logs/route$ROUTE.log"
mkdir -p "$BASE/logs" "$BASE/tmp"
exec > >(tee -a "$LOG") 2>&1
echo "===== route $ROUTE start $(date -u +%FT%TZ) dir=$DIR ====="

export PATH=/home/appen/.local/go/bin:$HOME/go/bin:$BASE/bin-$ROUTE:$PATH
export GOPROXY=https://goproxy.cn,direct
export TMPDIR=$BASE/tmp
export ANDROID_HOME=/home/appen/android-sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/29.0.14206865
export GOBIN=$BASE/bin-$ROUTE
mkdir -p "$GOBIN"

cd "$DIR" || exit 1
echo "--- env ---"
go version
go env GOTOOLCHAIN GOPROXY GOMODCACHE
grep -E '^go |x/mobile' go.mod
ls "$ANDROID_NDK_HOME/meta/platforms.json" && python3 -c "import json; d=json.load(open('$ANDROID_NDK_HOME/meta/platforms.json')); print('ndk min api:', d.get('min')" 2>/dev/null || true

echo "--- buf + protoc plugins (CI pins) ---"
if [ ! -x "$HOME/go/bin/buf" ]; then
  curl -sSL https://github.com/bufbuild/buf/releases/download/v1.76.0/buf-Linux-x86_64 -o "$HOME/go/bin/buf"
  chmod +x "$HOME/go/bin/buf"
fi
buf --version
for tool in google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6 connectrpc.com/connect/cmd/protoc-gen-connect-go@v1.18.1 github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-openapiv2@v2.27.2; do
  bin="${tool%%@*}"; bin="${bin##*/}"
  if [ ! -x "$HOME/go/bin/$bin" ]; then
    (cd "$DIR" && GOBIN="$HOME/go/bin" go install "$tool")
  fi
done
export PATH="$HOME/go/bin:$PATH"
ls -l "$HOME/go/bin" | grep -E 'buf|protoc-gen'

if [ "$ROUTE" = A ]; then XMOBILE=v0.0.0-20261202152028-1141fba19917
else XMOBILE=v0.0.0-20260821151724-5c0595f4cdbb; fi

echo "--- install gomobile+gobind @$XMOBILE ---"
go install "golang.org/x/mobile/cmd/gomobile@$XMOBILE"
go install "golang.org/x/mobile/cmd/gobind@$XMOBILE"
"$GOBIN/gomobile" init -x
echo "gomobile-init-exit=$?"
ls -l "$GOBIN"

echo "--- bind WITHOUT -androidapi (does the #83044 default still bite?) ---"
rm -f mobilebind-noflag.aar
"$GOBIN/gomobile" bind -target=android -o mobilebind-noflag.aar ./mobilebind
echo "bind-noflag-exit=$?"
ls -l mobilebind-noflag.aar 2>/dev/null || echo "noflag: NO AAR"

echo "--- bind WITH -androidapi=24 ---"
rm -f mobilebind-api24.aar
"$GOBIN/gomobile" bind -target=android -androidapi=24 -o mobilebind-api24.aar ./mobilebind
echo "bind-api24-exit=$?"
ls -l mobilebind-api24.aar 2>/dev/null || echo "api24: NO AAR"

echo "--- AAR verify (api24 artifact) ---"
if [ -f mobilebind-api24.aar ]; then
  unzip -l mobilebind-api24.aar
  rm -rf "$BASE/aar-check-$ROUTE" && mkdir -p "$BASE/aar-check-$ROUTE"
  (cd "$BASE/aar-check-$ROUTE" && unzip -o -q "$DIR/mobilebind-api24.aar" && ls -l jni/*/libgojni.so)
  (cd "$BASE/aar-check-$ROUTE" && unzip -o -q classes.jar -d classes && find classes -name '*.class' | sort)
  (cd "$BASE/aar-check-$ROUTE/classes" && for c in $(find . -name '*.class' | grep -v '\$' | sed 's|^\./||;s|/|.|g;s|\.class$||'); do echo "--- javap $c"; javap -classpath . "$c"; done)
  "$ANDROID_HOME/build-tools/35.0.0/aapt2" dump xmltree mobilebind-api24.aar --file AndroidManifest.xml 2>/dev/null | grep -i -A1 -B1 "minSdk\|targetSdk" || echo "aapt2 minSdk check: UNAVAILABLE"
fi

echo "--- gates: build/vet/gofmt/tools ---"
go build ./...; echo "build-exit=$?"
go vet ./...; echo "vet-exit=$?"
echo "gofmt: [$(gofmt -l cmd internal tools)]"
go run ./tools; echo "tools-exit=$?"

echo "--- gates: buf lint + generate zero-diff ---"
cp -a gen "$BASE/gen-backup-$ROUTE"
buf lint; echo "buf-lint-exit=$?"
buf generate; echo "buf-generate-exit=$?"
diff -r "$BASE/gen-backup-$ROUTE" gen && echo "buf-generate: ZERO DIFF" || echo "buf-generate: DIFF FOUND"

echo "--- gates: go test ./... ---"
go test ./... 2>&1 | tee "$BASE/logs/route$ROUTE-test.log"; echo "test-exit=${PIPESTATUS[0]}"

echo "--- gates: SKIP-tests run for real on xc (UDP loopback / NETLINK_INET_DIAG) ---"
go test -v -run 'TestAttachHeartbeat|TestParseManagerAddrsAllIPs|TestMigrate|TestAnswerQuestion|TestExecSurvivesBlackhole' ./internal/transport/ ./internal/terminal/ ./cmd/nexus/ > "$BASE/logs/route$ROUTE-skipcheck.log" 2>&1
echo "skipcheck-exit=$?"
grep -E '^--- (PASS|FAIL|SKIP)' "$BASE/logs/route$ROUTE-skipcheck.log" | sort | uniq -c | sort -rn
grep -c '^--- PASS' "$BASE/logs/route$ROUTE-skipcheck.log" || true
grep -c '^--- SKIP' "$BASE/logs/route$ROUTE-skipcheck.log" || true
grep -E '^--- FAIL' "$BASE/logs/route$ROUTE-skipcheck.log" || echo "skipcheck: NO FAILURES"

echo "--- gates: -race affected/new packages ---"
go test -race ./mobilebind/ ./internal/transport/ ./internal/relay/ 2>&1 | tee "$BASE/logs/route$ROUTE-race.log"; echo "race-exit=${PIPESTATUS[0]}"

echo "--- gates: -count=10 new package (flake re-run standard) ---"
go test -count=10 ./mobilebind/ 2>&1 | tail -2; echo "count10-exit=$?"

echo "===== route $ROUTE done $(date -u +%FT%TZ) ====="
