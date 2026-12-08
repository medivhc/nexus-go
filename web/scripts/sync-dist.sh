#!/bin/sh
# Copy the built console (web/dist/) into internal/console/dist/, the
# directory go:embed reads (embed patterns cannot reach outside the
# package directory, so a verbatim copy is required).
# Run after every `npm run build`: `sh web/scripts/sync-dist.sh`.
# internal/console/dist/ is committed; never edit it by hand.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
rm -rf "$ROOT/internal/console/dist"
cp -r "$ROOT/web/dist" "$ROOT/internal/console/dist"
echo "synced web/dist -> internal/console/dist"
