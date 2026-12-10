#!/bin/bash
# setup-network.sh — deploy one binary to all three nodes, build the
# isolated i5e1 network (manager rk-e1, joiners xc-e1 + nu-e1), start
# daemons on :15462, wait for roster convergence.
# Usage: ./setup-network.sh <local-binary-path>
# Stops any running i5e1 daemons first, wipes the state dirs, rebuilds
# from scratch. Never touches the I4 network (:15441).
#
# Order matters: the manager daemon must be LISTENING before the joins
# (join dials the manager over QUIC); the joiners' daemons start after
# their joins. Deploy is verified by sha (rsync failures fail fast).
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh

BIN="${1:?usage: setup-network.sh <local-binary-path>}"
[ -f "$BIN" ] || { echo "no such file: $BIN"; exit 1; }
SHA="$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "binary: $BIN sha=$SHA"

./stop-network.sh >/dev/null 2>&1 || true

deploy() {
    # $1=node $2=rsync-dest $3=rsh-opt-or-empty — retry 3x, verify sha.
    local n="$1" dest="$2" rsh="$3"
    local i ok=""
    for i in 1 2 3; do
        if [ -n "$rsh" ]; then
            rsync -av --rsh="$rsh" "$BIN" "$dest" >/dev/null 2>&1 && { ok=1; break; }
        else
            rsync -av "$BIN" "$dest" >/dev/null 2>&1 && { ok=1; break; }
        fi
        echo "$n deploy attempt $i failed; retrying in 5s"
        sleep 5
    done
    [ -n "$ok" ] || { echo "FATAL: rsync to $n failed 3x"; exit 1; }
}
verify_sha() {
    # $1=node $2=ssh-cmd $3=remote-path
    local got
    # shellcheck disable=SC2086
    got="$($2 "sha256sum $3 2>/dev/null | cut -d' ' -f1")"
    echo "$1 sha: $got"
    [ "$got" = "$SHA" ] || { echo "FATAL: $1 binary sha mismatch (want $SHA)"; exit 1; }
}
echo "== deploy binary (rsync, static build; sha verified after)"
$RK_SSH "mkdir -p /tmp/nexus-i5e1-rk"
deploy rk root@127.0.0.1:/root/nexus-i5e1 "$RK_RSH"
verify_sha rk "$RK_SSH" /root/nexus-i5e1
$XC_SSH "mkdir -p /tmp/nexus-i5e1-xc"
deploy xc xc-pc-linux-direct:/media/appen/data/nexus-i5e1 ""
verify_sha xc "$XC_SSH" /media/appen/data/nexus-i5e1
$NU_SSH "mkdir -p /tmp/nexus-i5e1-nu"
deploy nu nu-sh-1217:/home/xiangcui/nexus-i5e1 ""
verify_sha nu "$NU_SSH" /home/xiangcui/nexus-i5e1

echo "== wipe state dirs"
$RK_SSH "rm -rf /tmp/nexus-i5e1-rk && mkdir -p /tmp/nexus-i5e1-rk"
$XC_SSH "rm -rf /tmp/nexus-i5e1-xc && mkdir -p /tmp/nexus-i5e1-xc"
$NU_SSH "rm -rf /tmp/nexus-i5e1-nu && mkdir -p /tmp/nexus-i5e1-nu"

echo "== rk: init rk-e1"
# I5-D2 item 3b: record the intended listen port at init/join time
# (--listen), so the roster never advertises the :4433 default during
# the join -> daemon-start window (a dial in that window used to hit
# whatever unrelated process holds :4433 and fail with a certificate
# mismatch instead of a clean failure).
INIT_OUT="$($RK_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-rk /root/nexus-i5e1 init rk-e1 --listen :'$PORT' 2>&1')"
echo "$INIT_OUT"
CODE="$(echo "$INIT_OUT" | grep -oE '[0-9A-Z]{6}-[0-9A-Z]{6}' | head -1)"
[ -n "$CODE" ] || { echo "FATAL: no invite code from init"; exit 1; }
echo "manager code: $CODE"

echo "== start RK daemon FIRST (joins dial it over QUIC :15462)"
start_daemon() {
    # $1=ssh-cmd $2=home $3=state $4=sock $5=http $6=internal
    # shellcheck disable=SC2086
    $1 "NEXUS_HOME=$3 setsid nohup $2/nexus-i5e1 daemon --listen :$PORT --socks-port $4 --http-port $5 --internal-port $6 < /dev/null >> $3/daemon.log 2>&1 & disown; sleep 2; pgrep -f 'nexus-i5e1 [d]aemon --listen :$PORT' | head -1"
}
echo "rk pid: $(start_daemon "$RK_SSH" /root /tmp/nexus-i5e1-rk 11300 18300 18303)"
for i in $(seq 1 15); do
    sleep 2
    if $RK_SSH "grep -q 'listening on \[::\]:$PORT' /tmp/nexus-i5e1-rk/daemon.log 2>/dev/null"; then
        echo "rk daemon listening on :$PORT"
        break
    fi
    [ "$i" = 15 ] && { echo "FATAL: rk daemon never listened"; $RK_SSH 'tail -5 /tmp/nexus-i5e1-rk/daemon.log'; exit 1; }
done

echo "== xc: join via 10.144.144.1:15462"
$XC_SSH "NEXUS_HOME=/tmp/nexus-i5e1-xc /media/appen/data/nexus-i5e1 join '$CODE' --via 10.144.144.1:15462 --listen :$PORT 2>&1" || { echo "FATAL: xc join failed"; exit 1; }
echo "== nu: join (fresh code from rk)"
CODE2="$($RK_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-rk /root/nexus-i5e1 invite 2>&1' | grep -oE '[0-9A-Z]{6}-[0-9A-Z]{6}' | head -1)"
[ -n "$CODE2" ] || { echo "FATAL: no second invite code"; exit 1; }
echo "second code: $CODE2"
$NU_SSH "NEXUS_HOME=/tmp/nexus-i5e1-nu /home/xiangcui/nexus-i5e1 join '$CODE2' --via 10.144.144.1:15462 --listen :$PORT 2>&1" || { echo "FATAL: nu join failed"; exit 1; }

echo "== start xc/nu daemons"
echo "xc pid: $(start_daemon "$XC_SSH" /media/appen/data /tmp/nexus-i5e1-xc 11301 18302 18304)"
echo "nu pid: $(start_daemon "$NU_SSH" /home/xiangcui /tmp/nexus-i5e1-nu 11302 18304 18306)"

echo "== wait for convergence (3 devices, all ONLINE=yes, on all nodes)"
# `nexus devices` rows show ONLINE as yes/no; count rows with " yes ".
online_count() {
    # $1=ssh-cmd $2=state $3=binary
    # shellcheck disable=SC2086
    $1 "NEXUS_HOME=$2 timeout 15 $3 devices 2>&1" | grep -cE '[[:space:]]yes[[:space:]]' || true
}
daemon_alive() {
    # $1=ssh-cmd — the convergence check must also prove the daemon
    # process is alive: `devices` reads the local roster, which can
    # look converged on stale data while the daemon never started
    # (live-test catch 2026-12-09: NU passed the roster check with
    # no daemon running).
    # shellcheck disable=SC2086
    $1 "pgrep -f 'nexus-i5e1 [d]aemon --listen :$PORT' >/dev/null && echo 1 || echo 0"
}
for i in $(seq 1 30); do
    sleep 2
    ROK="$(online_count "$RK_SSH" /tmp/nexus-i5e1-rk /root/nexus-i5e1)"
    XOK="$(online_count "$XC_SSH" /tmp/nexus-i5e1-xc /media/appen/data/nexus-i5e1)"
    NOK="$(online_count "$NU_SSH" /tmp/nexus-i5e1-nu /home/xiangcui/nexus-i5e1)"
    RAL="$(daemon_alive "$RK_SSH")"
    XAL="$(daemon_alive "$XC_SSH")"
    NAL="$(daemon_alive "$NU_SSH")"
    echo "try $i: rk=$ROK/$RAL xc=$XOK/$XAL nu=$NOK/$NAL"
    if [ "$ROK" = 3 ] && [ "$XOK" = 3 ] && [ "$NOK" = 3 ] && [ "$RAL" = 1 ] && [ "$XAL" = 1 ] && [ "$NAL" = 1 ]; then
        echo "CONVERGED: 3 devices online on all nodes, all daemons alive"
        exit 0
    fi
done
echo "WARN: roster did not converge to 3 online within 60s"
$RK_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-rk /root/nexus-i5e1 devices 2>&1'
$XC_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-xc /media/appen/data/nexus-i5e1 devices 2>&1'
$NU_SSH 'NEXUS_HOME=/tmp/nexus-i5e1-nu /home/xiangcui/nexus-i5e1 devices 2>&1'
exit 1
