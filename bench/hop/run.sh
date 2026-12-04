#!/bin/bash
# TUN-to-TUN benchmark, in tun-rs's topology: one process forwards between two
# TUN devices, one in each of two network namespaces, and iperf3 measures TCP
# throughput from one namespace to the other through it.
#
#   sudo ./run.sh [hop flags...]     e.g. sudo ./run.sh -lanes 2
#
# Environment: DURATION (default 10), STREAMS (default 1), PROCS (GOMAXPROCS,
# default 2), CPU (the forwarder's CPU list, default 2,4), CPU_CLIENT and
# CPU_SERVER (iperf3, default 10 and 12).
set -euo pipefail
cd "$(dirname "$0")"

DURATION=${DURATION:-10}
STREAMS=${STREAMS:-1}
PROCS=${PROCS:-2}
CPU=${CPU:-2,4}
CPU_CLIENT=${CPU_CLIENT:-10}
CPU_SERVER=${CPU_SERVER:-12}
BIN=${BIN:-./hop}
OUT=$(mktemp -d)

ns() { local n=$1; shift; ip netns exec "nyx-h$n" "$@"; }

delns() {
	ip netns del nyx-ha 2>/dev/null || true
	ip netns del nyx-hb 2>/dev/null || true
}
cleanup() {
	# processes in a deleted namespace keep running, so stop them first
	[ -n "${PID_SERVER:-}" ] && kill "$PID_SERVER" 2>/dev/null || true
	[ -n "${PID_HOP:-}" ] && kill "$PID_HOP" 2>/dev/null || true
	delns
	rm -rf "$OUT"
}
trap cleanup EXIT
delns

for n in a b; do
	ip netns add "nyx-h$n"
	ns $n ip link set lo up
done

# both devices are created in a, then the second moves to b
ip netns exec nyx-ha env GOMAXPROCS="$PROCS" taskset -c "$CPU" "$BIN" -a hop0 -b hop1 "$@" &
PID_HOP=$!
for i in $(seq 50); do
	ns a ip link show hop1 >/dev/null 2>&1 && break
	sleep 0.1
done
sleep 0.5 # let the forwarder finish configuring the devices
ns a ip link set hop1 netns nyx-hb
ns a ip addr replace 10.238.0.1/24 dev hop0
ns b ip addr replace 10.238.1.1/24 dev hop1
ns a ip link set hop0 up
ns b ip link set hop1 up
ns a ip route add 10.238.1.0/24 dev hop0
ns b ip route add 10.238.0.0/24 dev hop1
ns a ping -c 1 -W 2 10.238.1.1 >/dev/null

cpu() { awk '{print $14 + $15}' "/proc/$1/stat"; } # utime + stime, in ticks
ns b taskset -c "$CPU_SERVER" iperf3 -s -1 -B 10.238.1.1 >/dev/null 2>&1 &
PID_SERVER=$!
sleep 0.3
c0=$(cpu "$PID_HOP")
ns a taskset -c "$CPU_CLIENT" iperf3 -c 10.238.1.1 -t "$DURATION" -P "$STREAMS" -J >"$OUT/iperf.json"
c1=$(cpu "$PID_HOP")
hz=$(getconf CLK_TCK)

python3 - "$OUT/iperf.json" "$DURATION" "$((c1 - c0))" "$hz" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))["end"]
dur, t, hz = float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
print(f"{r['sum_received']['bits_per_second'] / 1e9:.2f} Gbit/s, "
      f"retransmits {r['sum_sent'].get('retransmits', 0)}, "
      f"forwarder cpu {t / hz / dur:.0%}")
EOF
