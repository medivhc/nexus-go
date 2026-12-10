#!/bin/bash
# sample.sh — one CSV sample line for a node: timestamp + daemon.log
# failure counters (cumulative since daemon start) + doctor summary.
# Usage: ./sample.sh <rk|xc|nu> [tag]
# Output: ts,node,tag,refused,accept_failed,vault_push_failed,timeout,log_lines,doctor
# NOTE: counters use VAR=$(grep -c ...); VAR=${VAR:-0} — never
# `grep -c ... || echo 0`, which prints the 0 twice (AGENTS.md rule).
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh
N="${1:?usage: sample.sh <rk|xc|nu> [tag]}"
TAG="${2:-}"
case "$N" in
  rk) SSH="$RK_SSH"; HOME_DIR=/root; STATE=/tmp/nexus-i5d2-rk;;
  xc) SSH="$XC_SSH"; HOME_DIR=/home/appen; STATE=/tmp/nexus-i5d2-xc;;
  nu) SSH="$NU_SSH"; HOME_DIR=/home/xiangcui; STATE=/tmp/nexus-i5d2-nu;;
  *) echo "unknown node $N"; exit 1;;
esac
# shellcheck disable=SC2086
$SSH "cd $STATE 2>/dev/null || exit 1
R=\$(grep -c CONNECTION_REFUSED daemon.log 2>/dev/null); R=\${R:-0}
A=\$(grep -c 'accept failed' daemon.log 2>/dev/null); A=\${A:-0}
V=\$(grep -c 'vault: push secret to peers failed' daemon.log 2>/dev/null); V=\${V:-0}
T=\$(grep -c 'no recent network activity' daemon.log 2>/dev/null); T=\${T:-0}
L=\$(wc -l < daemon.log 2>/dev/null); L=\${L:-0}
D=\$(NEXUS_HOME=$STATE timeout 20 $HOME_DIR/nexus-i5d2 doctor 2>&1 | grep -oE '[0-9]+ passed, [0-9]+ warning, [0-9]+ failed' | head -1)
echo \"\$(date '+%Y-%m-%d %H:%M:%S %Z'),$N,$TAG,\$R,\$A,\$V,\$T,\$L,\$D\""
