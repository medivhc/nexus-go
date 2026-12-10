#!/bin/bash
# restart-network.sh — stop + start all three i5d2 daemons WITHOUT wiping
# state (roster/vault preserved). Used to verify "daemon restart recovers"
# on the isolated network.
# Usage: ./restart-network.sh
set -u
cd "$(dirname "$0")" || exit 1
. ./env.sh

./stop-network.sh
sleep 2
start_daemon() {
    # $1=ssh-cmd $2=home $3=state $4=sock $5=http $6=internal
    # shellcheck disable=SC2086
    $1 "NEXUS_HOME=$3 setsid nohup $2/nexus-i5d2 daemon --listen :$PORT --socks-port $4 --http-port $5 --internal-port $6 < /dev/null >> $3/daemon.log 2>&1 & disown; sleep 2; pgrep -f 'nexus-i5d2 [d]aemon --listen :$PORT' | head -1"
}
echo "rk pid: $(start_daemon "$RK_SSH" /root /tmp/nexus-i5d2-rk 11290 18290 18293)"
echo "xc pid: $(start_daemon "$XC_SSH" /home/appen /tmp/nexus-i5d2-xc 11291 18292 18294)"
echo "nu pid: $(start_daemon "$NU_SSH" /home/xiangcui /tmp/nexus-i5d2-nu 11292 18294 18295)"
sleep 10
for n in rk xc nu; do ./sample.sh "$n" restarted; done
