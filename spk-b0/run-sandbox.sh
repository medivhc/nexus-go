#!/bin/bash
# Sandbox gates for SPK-2 decision spike, one route per invocation.
# Usage: run-sandbox.sh <A|B>
set -u
ROUTE="${1:?usage: run-sandbox.sh <A|B>}"
DIR="$HOME/workspace/nexus-go-spk2-route$ROUTE"
BASE="$HOME/workspace/nexus-go-fixI5b0/spk-b0"
LOG="$BASE/sandbox-route$ROUTE.log"
exec > >(tee -a "$LOG") 2>&1
echo "===== sandbox route $ROUTE start $(date -u +%FT%TZ) ====="
export PATH=/home/hatch/.local/go/bin:$HOME/go/bin:$PATH
export GOPROXY=https://goproxy.cn,direct
export TMPDIR=$HOME/workspace/.tmp-gotest
cd "$DIR" || exit 1
go version
go build ./...; echo "build-exit=$?"
go vet ./...; echo "vet-exit=$?"
echo "gofmt: [$(gofmt -l cmd internal tools)]"
go run ./tools; echo "tools-exit=$?"
buf lint; echo "buf-lint-exit=$?"
buf generate; echo "buf-generate-exit=$?"
diff -r gen "$HOME/workspace/nexus-go-fixI5b0/gen" && echo "buf-generate: ZERO DIFF vs baseline" || echo "buf-generate: DIFF vs baseline"
go test ./... 2>&1 | tee "$BASE/sandbox-route$ROUTE-test.log"; echo "test-exit=${PIPESTATUS[0]}"
go test -race ./mobilebind/; echo "race-mobilebind-exit=$?"
go test -count=10 ./mobilebind/; echo "count10-exit=$?"
echo "===== sandbox route $ROUTE done $(date -u +%FT%TZ) ====="
