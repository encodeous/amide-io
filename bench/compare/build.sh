#!/bin/bash
# Builds compare and tun-rs's programs into bin, with a program for each
# implementation and benchmark that takes only the benchmark's flags, for its
# run.sh:
#
#   bin/{wg,std}-{hop,forward,relay}   compare, for wireguard-go and Go's std
#   bin/tunrs-{hop,forward}            tun-rs
#
#   ./build.sh && sudo env BIN=$PWD/bin/wg-hop ../hop/run.sh
#
# Building tun-rs's programs needs cargo; without it, they are left out.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p bin
GOWORK=off go build -o bin/compare .
for impl in wg std; do
	for bench in hop forward relay; do
		printf '#!/bin/sh\nexec "$(dirname "$0")/compare" %s -impl %s "$@"\n' "$bench" "$impl" >"bin/$impl-$bench"
		chmod +x "bin/$impl-$bench"
	done
done
if command -v cargo >/dev/null; then
	(cd tunrs && cargo build --release --quiet)
	target=${CARGO_TARGET_DIR:-tunrs/target}
	cp "$target/release/hop" bin/tunrs-hop
	cp "$target/release/forward" bin/tunrs-forward
else
	echo "cargo not found: tun-rs's programs not built" >&2
fi
ls bin
