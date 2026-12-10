#!/bin/bash
# soak.sh — long soak probe on the RUNNING i5d2 network: every 60s,
# sample all three nodes + run one cross-node `nexus run` + record mesh
# health (easytier peer RTT/loss is sampled on the sandbox side via the
# mesh CLI; SSH reachability to each node is the data-plane probe).
# Usage: ./soak.sh <minutes> <csv-out> [vault-put-every-N-minutes]
# Runs in the foreground; launch with nohup for a background soak.
# NOTE: the optional periodic vault put is OFF by default (0 = never):
# on the pre-fix binary a put starts the echo storm by design — only
# enable it on the fixed binary, where the change-gate + backoff bound it.
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh
MINUTES="${1:?usage: soak.sh <minutes> <csv-out> [vault-put-every-N-min]}"
OUT="$2"; PUT_EVERY="${3:-0}"
echo "ts,node,tag,refused,accept_failed,vault_push_failed,timeout,log_lines,doctor" > "$OUT"
END=$(( $(date +%s) + MINUTES * 60 ))
I=0
while [ "$(date +%s)" -lt "$END" ]; do
    I=$((I+1))
    for n in rk xc nu; do ./sample.sh "$n" "soak-$I" >> "$OUT" 2>/dev/null; done
    # one cross-node run per round (xc -> NU-SH-1217): the canary dial.
    # (Device name is the machine hostname from `nexus devices`, not nu-d2.)
    R="$(./burst-run.sh xc NU-SH-1217 1 30 2>/dev/null | grep RESULT || echo 'RESULT missing')"
    echo "$(date '+%Y-%m-%d %H:%M:%S %Z'),soak,$I,$R" | tee -a "$OUT.soak-runs"
    # mesh data-plane probe: real SSH login to each node (cheap, decisive).
    for n in rk xc nu; do
        case "$n" in
          rk) S="$RK_SSH";; xc) S="$XC_SSH";; nu) S="$NU_SSH";;
        esac
        # shellcheck disable=SC2086
        if $S true 2>/dev/null; then echo "$(date '+%H:%M:%S'),mesh-ssh,$n,ok" >> "$OUT.mesh"; else echo "$(date '+%H:%M:%S'),mesh-ssh,$n,FAIL" >> "$OUT.mesh"; fi
    done
    if [ "$PUT_EVERY" != 0 ] && [ $(( I % PUT_EVERY )) = 0 ]; then
        $XC_SSH "printf 'A4-SOAK-$I' | NEXUS_HOME=/tmp/nexus-i5d2-xc /home/appen/nexus-i5d2 vault put a4-soak-probe 2>&1 | head -2"
        echo "$(date '+%H:%M:%S'),soak-put,$I,done" >> "$OUT.soak-runs"
    fi
    sleep 60
done
echo "soak done: $OUT"
