package tun

import (
	"encoding/binary"
	"math/bits"
)

// A flowTable maps the flows of one write to the packets coalescing in each.
// A write holds few flows, so rather than a map, which would hash every key in
// full, the flows are kept in a slice, found through an open-addressing index
// that a cheap hash of each key points into. Both are reused from write to
// write, so that a table allocates only as it grows.
type flowTable[K comparable, I any] struct {
	flows []flow[K, I]
	index []uint16 // 1 + the index of a flow, or 0 for an empty slot
	shift uint     // 64 - log2(len(index))
}

// A flow is the key of a flow and its packets.
type flow[K comparable, I any] struct {
	key   K
	hash  uint64
	slot  uint16 // its slot in index
	items []I
}

// minFlowSlots is the size of a new table's index: room for a full batch of
// flows at half load.
const minFlowSlots = 256

func newFlowTable[K comparable, I any]() flowTable[K, I] {
	return flowTable[K, I]{index: make([]uint16, minFlowSlots), shift: 64 - 8}
}

// find returns the flow of key, whose hash is h, or nil.
func (t *flowTable[K, I]) find(key K, h uint64) *flow[K, I] {
	mask := uint64(len(t.index) - 1)
	for s := h >> t.shift; ; s = (s + 1) & mask {
		i := t.index[s]
		if i == 0 {
			return nil
		}
		if f := &t.flows[i-1]; f.key == key {
			return f
		}
	}
}

// add adds a flow for key, whose hash is h, which must not be in t yet.
func (t *flowTable[K, I]) add(key K, h uint64) *flow[K, I] {
	if 2*(len(t.flows)+1) > len(t.index) {
		t.grow()
	}
	mask := uint64(len(t.index) - 1)
	s := h >> t.shift
	for t.index[s] != 0 {
		s = (s + 1) & mask
	}
	n := len(t.flows)
	if n < cap(t.flows) {
		t.flows = t.flows[:n+1] // reuse the flow's items
	} else {
		t.flows = append(t.flows, flow[K, I]{})
	}
	f := &t.flows[n]
	f.key, f.hash, f.slot, f.items = key, h, uint16(s), f.items[:0]
	t.index[s] = uint16(n + 1)
	return f
}

// grow doubles the index, placing the flows again.
func (t *flowTable[K, I]) grow() {
	t.index = make([]uint16, 2*len(t.index))
	t.shift--
	mask := uint64(len(t.index) - 1)
	for n := range t.flows {
		f := &t.flows[n]
		s := f.hash >> t.shift
		for t.index[s] != 0 {
			s = (s + 1) & mask
		}
		f.slot = uint16(s)
		t.index[s] = uint16(n + 1)
	}
}

// reset empties the table, keeping its memory.
func (t *flowTable[K, I]) reset() {
	for n := range t.flows {
		t.index[t.flows[n].slot] = 0
	}
	t.flows = t.flows[:0]
}

// hashFlow mixes the fields that tell flows apart into the high bits of a
// hash: the ports, a word of each address that differs between hosts (the
// whole of an IPv4 address, the low half of an IPv6 one), and extra.
func hashFlow(srcAddr, dstAddr *[16]byte, srcPort, dstPort uint16, extra uint32) uint64 {
	x := uint64(srcPort)<<48 | uint64(dstPort)<<32 | uint64(extra)
	x ^= uint64(binary.LittleEndian.Uint32(srcAddr[0:]))<<32 | uint64(binary.LittleEndian.Uint32(dstAddr[0:]))
	x ^= bits.RotateLeft64(binary.LittleEndian.Uint64(srcAddr[8:]), 17) ^ binary.LittleEndian.Uint64(dstAddr[8:])
	x *= 0x9e3779b97f4a7c15
	return x ^ x>>29
}

func (k tcpFlowKey) hash() uint64 {
	return hashFlow(&k.srcAddr, &k.dstAddr, k.srcPort, k.dstPort, k.rxAck)
}

func (k udpFlowKey) hash() uint64 {
	return hashFlow(&k.srcAddr, &k.dstAddr, k.srcPort, k.dstPort, 0)
}
