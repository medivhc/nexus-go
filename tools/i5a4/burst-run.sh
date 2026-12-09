#!/bin/bash
# burst-run.sh — drive N parallel `nexus run` dials from one node to a
# peer and count outcomes by class. Measures the accept-queue saturation
# threshold of the RUNNING binary (fixed or pre-fix): each run is one
# fresh QUIC dial round (parallel fan-out to all of the peer's
# addresses), so N concurrent runs ≈ N inbound handshakes at the target.
# Usage: ./burst-run.sh <from-node> <to-peer-name> <N> [timeout-secs]
# Example: ./burst-run.sh xc nu-a4 40 30
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh
FROM="${1:?usage: burst-run.sh <from> <to-peer> <N> [timeout]}"
TO="$2"; N="$3"; TIMEOUT="${4:-30}"
case "$FROM" in
  rk) SSH="$RK_SSH"; HOME_DIR=/root; STATE=/tmp/nexus-i5a4-rk;;
  xc) SSH="$XC_SSH"; HOME_DIR=/home/appen; STATE=/tmp/nexus-i5a4-xc;;
  nu) SSH="$NU_SSH"; HOME_DIR=/home/xiangcui; STATE=/tmp/nexus-i5a4-nu;;
  *) echo "unknown node $FROM"; exit 1;;
esac
echo "burst: $N parallel 'nexus run $TO true' from $FROM (timeout ${TIMEOUT}s) at $(date '+%H:%M:%S')"
# shellcheck disable=SC2086
$SSH "rm -rf /tmp/i5a4-burst && mkdir -p /tmp/i5a4-burst
for i in \$(seq 1 $N); do
  ( NEXUS_HOME=$STATE timeout $TIMEOUT $HOME_DIR/nexus-i5a4 run $TO -- true > /tmp/i5a4-burst/\$i.out 2> /tmp/i5a4-burst/\$i.err; echo \$? > /tmp/i5a4-burst/\$i.code ) &
done
wait
OK=0; REFUSED=0; TIMEOUTN=0; OTHER=0
for i in \$(seq 1 $N); do
  C=\$(cat /tmp/i5a4-burst/\$i.code)
  if [ \"\$C\" = 0 ]; then OK=\$((OK+1));
  elif grep -q CONNECTION_REFUSED /tmp/i5a4-burst/\$i.err /tmp/i5a4-burst/\$i.out 2>/dev/null; then REFUSED=\$((REFUSED+1));
  elif grep -qi 'timeout\|deadline exceeded' /tmp/i5a4-burst/\$i.err /tmp/i5a4-burst/\$i.out 2>/dev/null; then TIMEOUTN=\$((TIMEOUTN+1));
  else OTHER=\$((OTHER+1)); fi
done
echo \"RESULT N=$N ok=\$OK refused=\$REFUSED timeout=\$TIMEOUTN other=\$OTHER\""
