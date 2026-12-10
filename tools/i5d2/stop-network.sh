#!/bin/bash
# stop-network.sh — stop all three i5d2 daemons by PID (never by pattern
# matching our own shell: the pgrep pattern uses the [d]aemon trick).
# Usage: ./stop-network.sh
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh

stop_one() {
    # $1=ssh-cmd $2=state
    # shellcheck disable=SC2086
    $1 "P=\$(pgrep -f 'nexus-i5d2 [d]aemon --listen :$PORT'); if [ -n \"\$P\" ]; then kill \$P; echo \"killed \$P\"; else echo 'not running'; fi"
}
echo -n "rk: "; stop_one "$RK_SSH" /tmp/nexus-i5d2-rk
echo -n "xc: "; stop_one "$XC_SSH" /tmp/nexus-i5d2-xc
echo -n "nu: "; stop_one "$NU_SSH" /tmp/nexus-i5d2-nu
sleep 2
echo "--- still running? (empty = clean)"
$RK_SSH "pgrep -af 'nexus-i5d2 [d]aemon' || true"
$XC_SSH "pgrep -af 'nexus-i5d2 [d]aemon' || true"
$NU_SSH "pgrep -af 'nexus-i5d2 [d]aemon' || true"
