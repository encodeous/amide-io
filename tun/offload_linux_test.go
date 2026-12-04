package tun

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// A UDP segment whose checksum computes to 0 is written with 0xffff, as 0
// means no checksum, which IPv6 does not allow.
func TestSplitUDPChecksumNotZero(t *testing.T) {
	const seg = 100
	src, dst := make([]byte, 16), make([]byte, 16)
	src[15], dst[15] = 1, 2
	pkt := make([]byte, 40+8+2*seg)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:], uint16(len(pkt)-40))
	pkt[6], pkt[7] = unix.IPPROTO_UDP, 64
	copy(pkt[8:], src)
	copy(pkt[24:], dst)
	binary.BigEndian.PutUint16(pkt[40:], 1000)
	binary.BigEndian.PutUint16(pkt[42:], 2000)
	hdr := virtioNetHdr{
		flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
		gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
		hdrLen:     48,
		gsoSize:    seg,
		csumStart:  40,
		csumOffset: 6,
	}
	outs := [][]byte{make([]byte, 48+seg), make([]byte, 48+seg)}
	sizes := make([]int, 2)
	mangled := 0
	// vary two bytes of the first segment's payload through every value, so
	// that one of them makes its checksum compute to 0
	for v := range 1 << 16 {
		binary.BigEndian.PutUint16(pkt[48:], uint16(v))
		if _, err := gsoSplit(pkt, hdr, outs, sizes, 0, true); err != nil {
			t.Fatal(err)
		}
		out := outs[0][:sizes[0]]
		csum := binary.BigEndian.Uint16(out[46:])
		if csum == 0 {
			t.Fatalf("payload %#04x: UDP checksum written as 0", v)
		}
		if !checksumValid(out, 40, unix.IPPROTO_UDP, true) {
			t.Fatalf("payload %#04x: segment checksum %#04x does not verify", v, csum)
		}
		if csum == 0xffff {
			mangled++
		}
	}
	if mangled == 0 {
		t.Fatal("no payload made a checksum of 0xffff, so the case was not tested")
	}
}
