#!/bin/sh
# Regenerate the TypeScript Connect client from the frozen proto contract.
# Run from anywhere: `npm run codegen` (from web/) or `sh web/scripts/codegen.sh`.
# Requires: buf on PATH (repo CI pins buf v1.76.0) and `npm ci` first, so
# protoc-gen-es / protoc-gen-connect-es are in web/node_modules/.bin.
# Output: web/src/gen (committed). The Go codegen template (buf.gen.yaml)
# is intentionally untouched: CI runs plain `buf generate` for gen/ only,
# and must not depend on node_modules being present.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="$ROOT/web/node_modules/.bin:$PATH"
cd "$ROOT"
buf generate --template buf.gen.web.yaml
echo "codegen ok: web/src/gen"
