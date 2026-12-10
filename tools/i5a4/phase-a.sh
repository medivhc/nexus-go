#!/bin/bash
# phase-a.sh — M-1 trigger reproduction on the RUNNING binary:
# a single `vault put` on xc, then 5 minutes of 10s sampling.
# On the pre-fix binary this is the echo-storm reproduction (H2a); on
# the fixed binary it is the control (no storm expected: change-gate +
# backoff bound the push).
# Usage: ./phase-a.sh <csv-out> [secret-name] [secret-value]
# (network must already be up; see setup-network.sh)
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh
OUT="${1:?usage: phase-a.sh <csv-out> [secret-name] [secret-value]}"
SECRET="${2:-a4-echo-probe}"
VALUE="${3:-A4-ECHO-PROBE-1}"
echo "ts,node,tag,refused,accept_failed,vault_push_failed,timeout,log_lines,doctor" > "$OUT"
sample_all() {
    for n in rk xc nu; do ./sample.sh "$n" "$1" >> "$OUT"; done
    tail -3 "$OUT"
}
echo "== baseline (before put)"
sample_all baseline
echo "== T0: single vault put on xc (secret $SECRET): $(date '+%Y-%m-%d %H:%M:%S %Z')"
T0="$(date +%s)"
$XC_SSH "printf '$VALUE' | NEXUS_HOME=/tmp/nexus-i5a4-xc /home/appen/nexus-i5a4 vault put $SECRET 2>&1"
echo "put returned at +$(( $(date +%s) - T0 ))s"
for i in $(seq 1 30); do
    sleep 10
    echo "== +$(( $(date +%s) - T0 ))s"
    sample_all "t+$(( $(date +%s) - T0 ))s"
done
echo "== done. CSV: $OUT"
echo "== xc vault file mtime (last echo store, if any):"
$XC_SSH "ls -la --time-style=full-iso /tmp/nexus-i5a4-xc/vault/$SECRET.enc 2>/dev/null"
