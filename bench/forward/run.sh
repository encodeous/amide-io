#!/bin/bash
# End-to-end benchmark: iperf3 TCP from namespace a to b through two forwarders
# (TUN <-> UDP), each pinned to its CPUs with GOMAXPROCS set to PROCS.
#
#   sudo ./run.sh [forward flags...]     e.g. sudo ./run.sh -rxcopy
#
# Environment: DURATION (default 10), STREAMS (default 1), PROCS (GOMAXPROCS,
# default 1), CPU_A/CPU_B (forwarders' CPU lists, default 2/4),
# CPU_CLIENT/CPU_SERVER (iperf3, default 10/12).
set -euo pipefail
cd "$(dirname "$0")"

DURATION=${DURATION:-10}
STREAMS=${STREAMS:-1}
PROCS=${PROCS:-1} # GOMAXPROCS of each forwarder
CPU_A=${CPU_A:-2}
CPU_B=${CPU_B:-4}
CPU_CLIENT=${CPU_CLIENT:-10}
CPU_SERVER=${CPU_SERVER:-12}
BIN=${BIN:-./forward}
OUT=$(mktemp -d)

ns() { local n=$1; shift; ip netns exec "nyx-f$n" "$@"; }

delns() {
	ip netns del nyx-fa 2>/dev/null || true
	ip netns del nyx-fb 2>/dev/null || true
}
cleanup() {
	# processes in a deleted namespace keep running, so stop them first
	[ -n "${PID_SERVER:-}" ] && kill "$PID_SERVER" 2>/dev/null || true
	[ -n "${PID_A:-}" ] && kill "$PID_A" 2>/dev/null || true
	[ -n "${PID_B:-}" ] && kill "$PID_B" 2>/dev/null || true
	delns
	rm -rf "$OUT"
}
trap cleanup EXIT
delns

for n in a b; do
	ip netns add "nyx-f$n"
	ns $n ip link set lo up
done
ip link add nyx-fab netns nyx-fa type veth peer name nyx-fba netns nyx-fb
ns a ip addr add 10.235.0.1/24 dev nyx-fab
ns b ip addr add 10.235.0.2/24 dev nyx-fba
ns a ip link set nyx-fab up
ns b ip link set nyx-fba up

ip netns exec nyx-fa env GOMAXPROCS="$PROCS" taskset -c "$CPU_A" "$BIN" -tun af0 -peer 10.235.0.2:51900 "$@" &
PID_A=$!
ip netns exec nyx-fb env GOMAXPROCS="$PROCS" taskset -c "$CPU_B" "$BIN" -tun bf0 -peer 10.235.0.1:51900 "$@" &
PID_B=$!
for i in $(seq 50); do
	ns a ip link show af0 >/dev/null 2>&1 && ns b ip link show bf0 >/dev/null 2>&1 && break
	sleep 0.1
done
ns a ip addr add 10.236.0.1/24 dev af0
ns b ip addr add 10.236.0.2/24 dev bf0
ns a ip link set af0 up
ns b ip link set bf0 up
ns a ping -c 1 -W 2 10.236.0.2 >/dev/null

cpu() { awk '{print $14 + $15}' "/proc/$1/stat"; } # utime + stime, in ticks
ns b taskset -c "$CPU_SERVER" iperf3 -s -1 -B 10.236.0.2 >/dev/null 2>&1 &
PID_SERVER=$!
sleep 0.3
a0=$(cpu "$PID_A"); b0=$(cpu "$PID_B")
ns a taskset -c "$CPU_CLIENT" iperf3 -c 10.236.0.2 -t "$DURATION" -P "$STREAMS" -J >"$OUT/iperf.json"
a1=$(cpu "$PID_A"); b1=$(cpu "$PID_B")
hz=$(getconf CLK_TCK)

python3 - "$OUT/iperf.json" "$DURATION" "$(((a1 - a0)))" "$(((b1 - b0)))" "$hz" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))["end"]
dur, ta, tb, hz = float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
print(f"{r['sum_received']['bits_per_second'] / 1e9:.2f} Gbit/s, "
      f"retransmits {r['sum_sent'].get('retransmits', 0)}, "
      f"forwarder cpu a {ta / hz / dur:.0%} b {tb / hz / dur:.0%}")
EOF
