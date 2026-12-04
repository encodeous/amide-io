#!/bin/bash
# UDP relay benchmark: gen (namespace a) -> relay (b) -> sink (c), over veth,
# with no TUN. Prints the median per-second rate of each over the run.
#
#   sudo ./run.sh
#
# Environment: LANES (per program, default 1), DURATION (default 10), SIZE
# (datagram bytes, default 1400), CPU_GEN/CPU_RELAY/CPU_SINK (CPU lists,
# default 0/1/2), RELAY_BIN (the relay's program, default BIN). Each program
# runs with GOMAXPROCS=LANES.
set -euo pipefail
cd "$(dirname "$0")"

LANES=${LANES:-1}
DURATION=${DURATION:-10}
SIZE=${SIZE:-1400}
CPU_GEN=${CPU_GEN:-0}
CPU_RELAY=${CPU_RELAY:-1}
CPU_SINK=${CPU_SINK:-2}
BIN=${BIN:-./relay}
RELAY_BIN=${RELAY_BIN:-$BIN}
OUT=$(mktemp -d)
PIDS=()

ns() { local n=$1; shift; ip netns exec "nyx-r$n" "$@"; }
delns() { for n in a b c; do ip netns del "nyx-r$n" 2>/dev/null || true; done; }
cleanup() {
	# processes in a deleted namespace keep running, so stop them first
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	delns
	rm -rf "$OUT"
}
trap cleanup EXIT
delns

for n in a b c; do
	ip netns add "nyx-r$n"
	ns $n ip link set lo up
done
ip link add nyx-rab netns nyx-ra type veth peer name nyx-rba netns nyx-rb
ip link add nyx-rbc netns nyx-rb type veth peer name nyx-rcb netns nyx-rc
ns a ip addr add 10.237.1.1/24 dev nyx-rab
ns b ip addr add 10.237.1.2/24 dev nyx-rba
ns b ip addr add 10.237.2.2/24 dev nyx-rbc
ns c ip addr add 10.237.2.3/24 dev nyx-rcb
ns a ip link set nyx-rab up
ns b ip link set nyx-rba up
ns b ip link set nyx-rbc up
ns c ip link set nyx-rcb up

start() { # namespace cpus mode args...
	local n=$1 cpus=$2 mode=$3 bin=$BIN
	shift 3
	[ "$mode" = relay ] && bin=$RELAY_BIN
	ip netns exec "nyx-r$n" env GOMAXPROCS="$LANES" taskset -c "$cpus" "$bin" -mode "$mode" -lanes "$LANES" "$@" >"$OUT/$mode.log" 2>&1 &
	PIDS+=($!)
}
start c "$CPU_SINK" sink -port 52000 -size "$SIZE"
start b "$CPU_RELAY" relay -port 52000 -to 10.237.2.3:52000 -size "$SIZE"
sleep 0.5
start a "$CPU_GEN" gen -port 52000 -to 10.237.1.2:52000 -size "$SIZE"
sleep "$DURATION"

python3 - "$OUT" <<'EOF'
import re, statistics, sys
for mode in ("gen", "relay", "sink"):
    rates = [(float(g), float(p)) for g, p in re.findall(r"([\d.]+) Gbit/s ([\d.]+) Mpps", open(f"{sys.argv[1]}/{mode}.log").read())]
    rates = rates[2:]  # skip warm-up
    if rates:
        print(f"{mode:5s} {statistics.median(r[0] for r in rates):6.2f} Gbit/s {statistics.median(r[1] for r in rates):6.2f} Mpps")
    else:
        print(f"{mode:5s} no data: " + open(f"{sys.argv[1]}/{mode}.log").read()[:200])
EOF
