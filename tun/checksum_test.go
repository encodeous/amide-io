package tun

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
)

// protoTCP is the IP protocol number of TCP.
const protoTCP = 6

func checksumRef(b []byte, initial uint16) uint16 {
	ac := uint64(initial)

	for len(b) >= 2 {
		ac += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		ac += uint64(b[0]) << 8
	}

	for (ac >> 16) > 0 {
		ac = (ac >> 16) + (ac & 0xffff)
	}
	return uint16(ac)
}

func pseudoHeaderChecksumRefNoFold(protocol uint8, srcAddr, dstAddr []byte, totalLen uint16) uint16 {
	sum := checksumRef(srcAddr, 0)
	sum = checksumRef(dstAddr, sum)
	sum = checksumRef([]byte{0, protocol}, sum)
	tmp := make([]byte, 2)
	binary.BigEndian.PutUint16(tmp, totalLen)
	return checksumRef(tmp, sum)
}

func TestChecksum(t *testing.T) {
	for length := 0; length <= 9001; length++ {
		buf := make([]byte, length)
		rng := rand.New(rand.NewSource(1))
		rng.Read(buf)
		csum := checksum(buf, 0x1234)
		csumRef := checksumRef(buf, 0x1234)
		if csum != csumRef {
			t.Error("Expected checksum", csumRef, "got", csum)
		}
	}
}

func TestPseudoHeaderChecksum(t *testing.T) {
	for _, addrLen := range []int{4, 16} {
		for length := 0; length <= 9001; length++ {
			srcAddr := make([]byte, addrLen)
			dstAddr := make([]byte, addrLen)
			buf := make([]byte, length)
			rng := rand.New(rand.NewSource(1))
			rng.Read(srcAddr)
			rng.Read(dstAddr)
			rng.Read(buf)
			phSum := pseudoHeaderChecksumNoFold(protoTCP, srcAddr, dstAddr, uint16(length))
			csum := checksum(buf, phSum)
			phSumRef := pseudoHeaderChecksumRefNoFold(protoTCP, srcAddr, dstAddr, uint16(length))
			csumRef := checksumRef(buf, phSumRef)
			if csum != csumRef {
				t.Error("Expected checksumRef", csumRef, "got", csum)
			}
		}
	}
}

func BenchmarkChecksum(b *testing.B) {
	lengths := []int{
		64,
		128,
		256,
		512,
		1024,
		1500,
		2048,
		4096,
		8192,
		9000,
		9001,
	}

	for _, length := range lengths {
		b.Run(fmt.Sprintf("%d", length), func(b *testing.B) {
			buf := make([]byte, length)
			rng := rand.New(rand.NewSource(1))
			rng.Read(buf)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				checksum(buf, 0)
			}
		})
	}
}

// TestChecksumVector checks the vector routine against the reference at every
// length up to past 64 KiB, at every alignment, and with the most carries.
func TestChecksumVector(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	random := make([]byte, 1<<16+300)
	rng.Read(random)
	ones := make([]byte, len(random))
	for i := range ones {
		ones[i] = 0xff
	}
	lengths := []int{0, 1, 127, 128, 255, 256, 257, 383, 384, 1400, 1500, 4095, 9001, 1<<16 - 1, 1 << 16}
	for l := 200; l < 700; l++ {
		lengths = append(lengths, l)
	}
	for _, data := range [][]byte{random, ones} {
		for _, length := range lengths {
			for off := range 8 {
				buf := data[off : off+length]
				if got, want := checksum(buf, 0xfedc), checksumRef(buf, 0xfedc); got != want {
					t.Fatalf("length %d offset %d: checksum %#04x, want %#04x", length, off, got, want)
				}
			}
		}
	}
}

// BenchmarkPacketChecksums measures the checksums of one TCP segment of a
// 1500-byte packet: its IPv4 header, its pseudo-header, and the whole check
// as checksumValid does it.
func BenchmarkPacketChecksums(b *testing.B) {
	pkt := make([]byte, 1500)
	rand.New(rand.NewSource(3)).Read(pkt)
	src, dst := pkt[12:16], pkt[16:20]
	b.Run("ipv4header", func(b *testing.B) {
		for range b.N {
			checksum(pkt[:20], 0)
		}
	})
	b.Run("pseudoheader", func(b *testing.B) {
		for range b.N {
			pseudoHeaderChecksumNoFold(protoTCP, src, dst, 1480)
		}
	})
	b.Run("segment", func(b *testing.B) {
		for range b.N {
			checksum(pkt[20:], pseudoHeaderChecksumNoFold(protoTCP, src, dst, 1480))
		}
	})
}
