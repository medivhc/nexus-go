# I5-D2 investigation harness — M-1 QUIC degradation trigger localization.
#
# Isolated 3-node network (port 15452, fresh state dirs, fresh roster)
# so experiments never touch the I4 production network (port 15441).
#
# Nodes (same machines as I4, different port + state dir):
#   rk-d2  racknerd  mesh 10.144.144.1  (manager)  state /tmp/nexus-i5d2-rk
#   xc-d2  xc-pc-linux mesh 10.144.144.4           state /tmp/nexus-i5d2-xc
#   nu-d2  NU-SH-1217 mesh 10.144.144.66           state /tmp/nexus-i5d2-nu
# Binary on every node: ~/nexus-i5d2  (deployed with rsync, static build)
# Ports: QUIC :15452; socks 1129x; http 1829x; internal 1829x.
#
# Usage:
#   ./setup-network.sh <local-binary>   # deploy + init + join + start daemons
#   ./stop-network.sh                   # stop all three daemons (by PID)
#   ./sample.sh <node>                  # one CSV sample line: failure counters
#   ./phase-a.sh                        # echo-storm reproduction (pre-fix binary)
#   ./burst-run.sh <from-node> <to-peer-name> <N> [timeout]
#                                       # N parallel `nexus run` dials, outcome counts
#   ./soak.sh <minutes>                 # backgroundable soak probe loop
#
# Cleanup when done: ./stop-network.sh; rm -rf the /tmp/nexus-i5d2-* dirs
# on the three nodes; remove ~/nexus-i5d2* binaries. The I4 network is
# never touched by any script here.

# --- node access (source this file: `. "$(dirname "$0")/env.sh"`) ---
XC_SSH="ssh -o ConnectTimeout=15 xc-pc-linux-direct"
NU_SSH="ssh -o ConnectTimeout=15 nu-sh-1217"
RK_SSH="ssh -i /home/hatch/.ssh/id_ed25519 -o ConnectTimeout=20 -p 12224 root@127.0.0.1"
# rsync remote-shell (no host — rsync appends it): same options as RK_SSH.
RK_RSH="ssh -i /home/hatch/.ssh/id_ed25519 -o ConnectTimeout=20 -p 12224"

PORT=15452
# per-node: "ssh-cmd|user|home|state|sockport|httpport|internalport|short"
NODES="
rk|$RK_SSH|root|/root|/tmp/nexus-i5d2-rk|11290|18290|18293
xc|$XC_SSH|appen|/home/appen|/tmp/nexus-i5d2-xc|11291|18292|18294
nu|$NU_SSH|xiangcui|/home/xiangcui|/tmp/nexus-i5d2-nu|11292|18294|18295
"

# node_field <short> <field#>: 1=ssh 2=user 3=home 4=state 5=sock 6=http 7=internal
node_field() {
    echo "$NODES" | awk -F'|' -v n="$1" -v f="$2" '$1==n {print $f}'
}
node_ssh() { node_field "$1" 2; }
