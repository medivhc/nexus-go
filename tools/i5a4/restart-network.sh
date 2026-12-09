#!/bin/bash
# restart-network.sh — stop + start all three i5a4 daemons WITHOUT wiping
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
    $1 "NEXUS_HOME=$3 setsid nohup $2/nexus-i5a4 daemon --listen :$PORT --socks-port $4 --http-port $5 --internal-port $6 < /dev/null >> $3/daemon.log 2>&1 & disown; sleep 2; pgrep -f 'nexus-i5a4 [d]aemon --listen :$PORT' | head -1"
}
echo "rk pid: $(start_daemon "$RK_SSH" /root /tmp/nexus-i5a4-rk 11190 18190 18193)"
echo "xc pid: $(start_daemon "$XC_SSH" /home/appen /tmp/nexus-i5a4-xc 11191 18192 18194)"
echo "nu pid: $(start_daemon "$NU_SSH" /home/xiangcui /tmp/nexus-i5a4-nu 11192 18194 18195)"
sleep 10
for n in rk xc nu; do ./sample.sh "$n" restarted; done
