#!/bin/bash
# SPK-2 B0 fix-up: -race + -count=10 for ./mobilebind/ with correct paths
# and unmasked exit codes. Usage: run-sandbox-fixup.sh <A|B>
set -u
ROUTE="${1:?usage: run-sandbox-fixup.sh <A|B>}"
DIR="$HOME/workspace/nexus-go-spk2-route$ROUTE"
BASE="$HOME/workspace/nexus-go-fixI5b0/spk-b0"
LOG="$BASE/sandbox-route$ROUTE-fixup.log"
exec > >(tee -a "$LOG") 2>&1
echo "===== sandbox fixup route $ROUTE start $(date -u +%FT%TZ) ====="
export PATH=/home/hatch/.local/go/bin:$HOME/go/bin:$PATH
export GOPROXY=https://goproxy.cn,direct
export TMPDIR=$HOME/workspace/.tmp-gotest
cd "$DIR" || exit 1
go version
go test -race ./mobilebind/; echo "race-mobilebind-exit=$?"
go test -count=10 ./mobilebind/; echo "count10-exit=$?"
echo "===== sandbox fixup route $ROUTE done $(date -u +%FT%TZ) ====="
