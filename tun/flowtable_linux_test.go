package tun

import (
	"encoding/binary"
	"testing"
)

// TestFlowTable checks that every flow is found again after the index grows,
// past 65536 flows, that keys with the same hash stay apart, and that a reset
// table is empty and reusable.
func TestFlowTable(t *testing.T) {
	const collide = 200 // the first keys all get this hash, to collide
	hash := func(i int, k tcpFlowKey) uint64 {
		if i < collide {
			return 0x1234 << 40
		}
		return k.hash()
	}
	keys := func(n int) []tcpFlowKey {
		var ks []tcpFlowKey
		for i := range n {
			var k tcpFlowKey
			k.isV6 = true
			binary.BigEndian.PutUint32(k.srcAddr[4:], uint32(i))
			k.srcPort, k.dstPort, k.rxAck = uint16(i), uint16(i>>16), uint32(i)
			ks = append(ks, k)
		}
		return ks
	}
	table := newTCPGROTable()
	for round, n := range []int{1000, 70000, 1001} {
		ks := keys(n)
		for i, k := range ks {
			if table.find(k, hash(i, k)) != nil {
				t.Fatalf("round %d: key %d found before it was added", round, i)
			}
			f := table.add(k, hash(i, k))
			f.items = append(f.items, tcpGROItem{key: k, sentSeq: uint32(i)})
		}
		for i, k := range ks {
			f := table.find(k, hash(i, k))
			if f == nil || f.key != k || len(f.items) != 1 || f.items[0].sentSeq != uint32(i) {
				t.Fatalf("round %d: key %d: got %+v", round, i, f)
			}
		}
		if len(table.flows) != len(ks) {
			t.Fatalf("round %d: %d flows, want %d", round, len(table.flows), len(ks))
		}
		table.reset()
		for i, s := range table.index {
			if s != 0 {
				t.Fatalf("round %d: slot %d still used after reset", round, i)
			}
		}
	}
}

// Flows whose IPv6 addresses differ only in bytes 4 to 7, as distinct /64s
// with the same interface identifier do, do not collide.
func TestFlowHashAddresses(t *testing.T) {
	table := newTCPGROTable()
	for i := range 128 {
		var k tcpFlowKey
		k.isV6 = true
		binary.BigEndian.PutUint32(k.srcAddr[4:], uint32(i))
		table.add(k, k.hash())
	}
	probes := 0
	for _, f := range table.flows {
		home := f.hash >> table.shift
		probes += int((uint64(f.slot) - home) & uint64(len(table.index)-1))
	}
	if probes > 64 {
		t.Fatalf("128 flows took %d probes past their home slots", probes)
	}
}
