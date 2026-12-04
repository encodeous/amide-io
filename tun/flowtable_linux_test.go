package tun

import (
	"encoding/binary"
	"testing"
)

// TestFlowTable checks that every flow is found again after the index grows,
// that keys with the same hash stay apart, and that a reset table is empty and
// reusable.
func TestFlowTable(t *testing.T) {
	keys := func(n int) []tcpFlowKey {
		var ks []tcpFlowKey
		for i := range n {
			var k tcpFlowKey
			k.isV6 = true
			if i%2 == 0 {
				// the hash ignores bytes 4 to 7 of an address, so these keys
				// all collide
				binary.BigEndian.PutUint32(k.srcAddr[4:], uint32(i))
			} else {
				k.srcPort, k.dstPort, k.rxAck = uint16(i), uint16(i>>16), uint32(i)
			}
			ks = append(ks, k)
		}
		return ks
	}
	table := newTCPGROTable()
	for round := range 3 {
		ks := keys(1000 + round)
		for i, k := range ks {
			if table.find(k, k.hash()) != nil {
				t.Fatalf("round %d: key %d found before it was added", round, i)
			}
			f := table.add(k, k.hash())
			f.items = append(f.items, tcpGROItem{key: k, bufsIndex: uint16(i)})
		}
		for i, k := range ks {
			f := table.find(k, k.hash())
			if f == nil || f.key != k || len(f.items) != 1 || f.items[0].bufsIndex != uint16(i) {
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
