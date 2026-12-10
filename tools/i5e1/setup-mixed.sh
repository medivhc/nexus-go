#!/bin/bash
# setup-mixed.sh — build the i5e1 network with MIXED versions:
# rk + xc run the NEW (fix-i5-e1) binary, NU runs the OLD (c34289d)
# binary. Same ports/state dirs as setup-network.sh; wipes state and
# rebuilds from scratch. Never touches any other network.
# Usage: ./setup-mixed.sh
# Requires: NEW binary already deployed (rk:/root/nexus-i5e1,
# xc:/media/appen/data/nexus-i5e1), OLD binary already deployed
# (nu:/home/xiangcui/nexus-i5e1-old), all sha-verified beforehand.
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh

./stop-network.sh >/dev/null 2>&1 || true

echo "== wipe state dirs"
$RK_SSH "rm -rf /tmp/nexus-i5e1-rk && mkdir -p /tmp/nexus-i5e1-rk"
$XC_SSH "rm -rf /tmp/nexus-i5e1-xc && mkdir -p /tmp/nexus-i5e1-xc"
$NU_SSH "rm -rf /tmp/nexus-i5e1-nu && mkdir -p /tmp/nexus-i5e1-nu"

echo "== rk: init rk-e1 (NEW binary)"
INIT_OUT="$($RK_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-rk /root/nexus-i5e1 init rk-e1 --listen :'$PORT' 2>&1')"
echo "$INIT_OUT"
CODE="$(echo "$INIT_OUT" | grep -oE '[0-9A-Z]{6}-[0-9A-Z]{6}' | head -1)"
[ -n "$CODE" ] || { echo "FATAL: no invite code from init"; exit 1; }

start_daemon() {
    # $1=ssh-cmd $2=binary-path $3=state $4=sock $5=http $6=internal
    # shellcheck disable=SC2086
    $1 "NEXUS_HOME=$3 setsid nohup $2 daemon --listen :$PORT --socks-port $4 --http-port $5 --internal-port $6 < /dev/null >> $3/daemon.log 2>&1 & disown; sleep 2; pgrep -f 'nexus-i5e1.* [d]aemon --listen :$PORT' | head -1"
}
echo "== start RK daemon FIRST (NEW)"
echo "rk pid: $(start_daemon "$RK_SSH" /root/nexus-i5e1 /tmp/nexus-i5e1-rk 11300 18300 18303)"
for i in $(seq 1 15); do
    sleep 2
    if $RK_SSH "grep -q 'listening on \\[::\\]:$PORT' /tmp/nexus-i5e1-rk/daemon.log 2>/dev/null"; then
        echo "rk daemon listening on :$PORT"
        break
    fi
    [ "$i" = 15 ] && { echo "FATAL: rk daemon never listened"; $RK_SSH 'tail -5 /tmp/nexus-i5e1-rk/daemon.log'; exit 1; }
done

echo "== xc: join via 10.144.144.1:15462 (NEW binary)"
$XC_SSH "NEXUS_HOME=/tmp/nexus-i5e1-xc /media/appen/data/nexus-i5e1 join '$CODE' --via 10.144.144.1:15462 --listen :$PORT 2>&1" || { echo "FATAL: xc join failed"; exit 1; }
echo "== nu: join (fresh code from rk, OLD binary)"
CODE2="$($RK_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-rk /root/nexus-i5e1 invite 2>&1' | grep -oE '[0-9A-Z]{6}-[0-9A-Z]{6}' | head -1)"
[ -n "$CODE2" ] || { echo "FATAL: no second invite code"; exit 1; }
$NU_SSH "NEXUS_HOME=/tmp/nexus-i5e1-nu /home/xiangcui/nexus-i5e1-old join '$CODE2' --via 10.144.144.1:15462 --listen :$PORT 2>&1" || { echo "FATAL: nu join failed"; exit 1; }

echo "== start xc (NEW) / nu (OLD) daemons"
echo "xc pid: $(start_daemon "$XC_SSH" /media/appen/data/nexus-i5e1 /tmp/nexus-i5e1-xc 11301 18302 18304)"
echo "nu pid: $(start_daemon "$NU_SSH" /home/xiangcui/nexus-i5e1-old /tmp/nexus-i5e1-nu 11302 18304 18306)"

echo "== wait for convergence (3 devices, all ONLINE=yes, on all nodes)"
online_count() {
    # shellcheck disable=SC2086
    $1 "NEXUS_HOME=$2 timeout 15 $3 devices 2>&1" | grep -cE '[[:space:]]yes[[:space:]]' || true
}
daemon_alive() {
    # shellcheck disable=SC2086
    $1 "pgrep -f 'nexus-i5e1.* [d]aemon --listen :$PORT' >/dev/null && echo 1 || echo 0"
}
for i in $(seq 1 30); do
    sleep 2
    ROK="$(online_count "$RK_SSH" /tmp/nexus-i5e1-rk /root/nexus-i5e1)"
    XOK="$(online_count "$XC_SSH" /tmp/nexus-i5e1-xc /media/appen/data/nexus-i5e1)"
    NOK="$(online_count "$NU_SSH" /tmp/nexus-i5e1-nu /home/xiangcui/nexus-i5e1-old)"
    RAL="$(daemon_alive "$RK_SSH")"
    XAL="$(daemon_alive "$XC_SSH")"
    NAL="$(daemon_alive "$NU_SSH")"
    echo "try $i: rk=$ROK/$RAL xc=$XOK/$XAL nu=$NOK/$NAL"
    if [ "$ROK" = 3 ] && [ "$XOK" = 3 ] && [ "$NOK" = 3 ] && [ "$RAL" = 1 ] && [ "$XAL" = 1 ] && [ "$NAL" = 1 ]; then
        echo "CONVERGED: 3 devices online on all nodes, all daemons alive (rk+xc NEW, nu OLD)"
        exit 0
    fi
done
echo "WARN: roster did not converge to 3 online within 60s"
exit 1
