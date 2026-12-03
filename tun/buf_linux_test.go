package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/encodeous/amide-io/conn"
	"github.com/encodeous/amide-io/mem"
	"golang.org/x/sys/unix"
)

var (
	testSrc = []byte{10, 0, 0, 1}
	testDst = []byte{10, 0, 0, 2}
)

// tcp4 builds an IPv4 TCP packet with ACK set, with valid checksums.
func tcp4(seq uint32, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	ip, tcp := pkt[:20], pkt[20:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(pkt)))
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // don't fragment
	ip[8] = 64
	ip[9] = unix.IPPROTO_TCP
	copy(ip[12:], testSrc)
	copy(ip[16:], testDst)
	binary.BigEndian.PutUint16(ip[10:], ^checksum(ip, 0))

	binary.BigEndian.PutUint16(tcp[0:], 1000)
	binary.BigEndian.PutUint16(tcp[2:], 2000)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12] = 5 << 4
	tcp[13] = 0x10 // ACK
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	copy(tcp[20:], payload)
	psum := pseudoHeaderChecksumNoFold(unix.IPPROTO_TCP, testSrc, testDst, uint16(len(tcp)))
	binary.BigEndian.PutUint16(tcp[16:], ^checksum(tcp, psum))
	return pkt
}

func newTestPool(t testing.TB) *mem.Pool {
	t.Helper()
	p, err := mem.NewPool(mem.PoolConfig{Headroom: 16, Tailroom: 32, Classes: []mem.Class{
		{Size: 2048, Count: 256},
		{Size: 1<<16 + 64, Count: 4},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return p
}

// tsoFrame builds a virtio TSO frame of a TCP packet with the given payload,
// to be split into segments of mss bytes.
func tsoFrame(t *testing.T, payload []byte, mss int) []byte {
	t.Helper()
	pkt := tcp4(100, payload)
	in := make([]byte, virtioNetHdrLen+len(pkt))
	hdr := virtioNetHdr{
		flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
		gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV4,
		hdrLen:     40,
		gsoSize:    uint16(mss),
		csumStart:  20,
		csumOffset: 16,
	}
	if err := hdr.encode(in); err != nil {
		t.Fatal(err)
	}
	copy(in[virtioNetHdrLen:], pkt)
	return in
}

func newReadTun() *NativeTun {
	return &NativeTun{readSlices: make([][]byte, conn.IdealBatchSize), readSizes: make([]int, conn.IdealBatchSize)}
}

// A TSO read from the kernel is split into one buffer per segment, each a
// complete packet.
func TestReadSplitsTSOIntoBufs(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun := newReadTun()

	const mss, segs = 1000, 3
	payload := bytes.Repeat([]byte("0123456789"), mss*segs/10)
	in := tsoFrame(t, payload[:mss*segs-300], mss) // short last segment

	bufs := make([]mem.Buf, conn.IdealBatchSize)
	n, err := tun.handleVirtioRead(in, c, bufs)
	if err != nil || n != segs {
		t.Fatalf("read: %d, %v", n, err)
	}
	for i := range n {
		seg := bufs[i].Packet()
		wantLen := 40 + mss
		if i == segs-1 {
			wantLen = 40 + mss - 300
		}
		if len(seg) != wantLen || int(binary.BigEndian.Uint16(seg[2:])) != wantLen {
			t.Errorf("segment %d: len %d, ip total len %d, want %d", i, len(seg), binary.BigEndian.Uint16(seg[2:]), wantLen)
		}
		if seq := binary.BigEndian.Uint32(seg[24:]); seq != 100+uint32(i*mss) {
			t.Errorf("segment %d: seq %d", i, seq)
		}
		if !checksumValid(seg, 20, unix.IPPROTO_TCP, false) {
			t.Errorf("segment %d: bad checksum", i)
		}
		if !bytes.Equal(seg[40:], payload[i*mss:i*mss+wantLen-40]) {
			t.Errorf("segment %d: wrong payload", i)
		}
		c.Put(bufs[i])
	}
}

// More segments than the scratch arrays were made for are still split, given
// enough buffers.
func TestReadSplitsBeyondBatchSize(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun := newReadTun()
	const mss, segs = 100, conn.IdealBatchSize + 22
	in := tsoFrame(t, bytes.Repeat([]byte{7}, mss*segs), mss)
	bufs := make([]mem.Buf, segs)
	n, err := tun.handleVirtioRead(in, c, bufs)
	if err != nil || n != segs {
		t.Fatalf("read: %d, %v", n, err)
	}
	for i := range n {
		c.Put(bufs[i])
	}
}

// A read that does not fit, or runs the pool dry, returns no buffers and
// leaks none (the pool's Close checks).
func TestReadErrorsReleaseBuffers(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun := newReadTun()

	in := tsoFrame(t, bytes.Repeat([]byte{1}, 100*10), 100)
	n, err := tun.handleVirtioRead(in, c, make([]mem.Buf, 4))
	if !errors.Is(err, ErrTooManySegments) || n != 0 {
		t.Fatalf("too many segments: %d, %v", n, err)
	}

	// hold all but 3 small buffers, so the split runs out partway
	var held []mem.Buf
	for {
		b, ok := c.Get(100)
		if !ok {
			break
		}
		held = append(held, b)
	}
	for _, b := range held[:3] {
		c.Put(b)
	}
	held = held[3:]
	c.Release()
	n, err = tun.handleVirtioRead(in, c, make([]mem.Buf, conn.IdealBatchSize))
	if !errors.Is(err, mem.ErrNoBuffer) || n != 0 {
		t.Fatalf("pool exhausted: %d, %v", n, err)
	}
	for _, b := range held {
		c.Put(b)
	}
}

// newWriteTun returns a NativeTun writing to one end of a SOCK_SEQPACKET pair,
// which keeps the boundaries of writes, and the other end.
func newWriteTun(t *testing.T) (*NativeTun, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.SetNonblock(fds[0], true); err != nil {
		t.Fatal(err)
	}
	w, r := os.NewFile(uintptr(fds[0]), "tun"), os.NewFile(uintptr(fds[1]), "reader")
	t.Cleanup(func() { w.Close(); r.Close() })
	return &NativeTun{
		tunFile:     w,
		vnetHdr:     true,
		tcpGROTable: newTCPGROTable(),
		udpGROTable: newUDPGROTable(),
		toWrite:     make([]int, 0, conn.IdealBatchSize),
		writeSlices: make([][]byte, 0, conn.IdealBatchSize),
	}, r
}

// readWrites returns the next n writes made to the device.
func readWrites(t *testing.T, r *os.File, n int) [][]byte {
	t.Helper()
	var out [][]byte
	for range n {
		b := make([]byte, 1<<17)
		m, err := r.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b[:m])
	}
	return out
}

// checkCoalesced checks that w is one TCPv4 GSO packet of payloads, in order.
func checkCoalesced(t *testing.T, w []byte, mss int, payloads ...[]byte) {
	t.Helper()
	var hdr virtioNetHdr
	if err := hdr.decode(w); err != nil {
		t.Fatal(err)
	}
	if hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_TCPV4 || int(hdr.gsoSize) != mss {
		t.Fatalf("gso type %d size %d: not coalesced", hdr.gsoType, hdr.gsoSize)
	}
	pkt := w[virtioNetHdrLen:]
	want := bytes.Join(payloads, nil)
	if len(pkt) != 40+len(want) || int(binary.BigEndian.Uint16(pkt[2:])) != len(pkt) {
		t.Fatalf("packet of %d bytes, ip total len %d, want %d", len(pkt), binary.BigEndian.Uint16(pkt[2:]), 40+len(want))
	}
	if !bytes.Equal(pkt[40:], want) {
		t.Fatal("coalesced payload out of order or corrupt")
	}
}

// Segments that share a block with no room around them, as a GRO read's
// splits do, are coalesced into one write, and the other segments' bytes are
// left alone.
func TestWriteCoalescesSplits(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun, r := newWriteTun(t)

	const mss = 1000
	var payloads [][]byte
	big, _ := c.GetLarge()
	block := big.Bytes()
	var bufs []mem.Buf
	at := 0
	for i := range 3 {
		payload := bytes.Repeat([]byte{byte('a' + i)}, mss)
		payloads = append(payloads, payload)
		n := copy(block[at:], tcp4(100+uint32(i*mss), payload))
		bufs = append(bufs, big.Split(at, n))
		at += n
	}
	c.Put(big)
	before := append([]byte(nil), block[1040:at]...) // the second and third segments

	if n, err := tun.Write(bufs); err != nil || n != len(bufs) {
		t.Fatalf("write: %d, %v", n, err)
	}
	checkCoalesced(t, readWrites(t, r, 1)[0], mss, payloads...)
	if !bytes.Equal(block[1040:at], before) {
		t.Fatal("coalescing changed the bytes of a later segment")
	}
	for _, b := range bufs {
		c.Put(b)
	}
}

// A segment that precedes the one already queued is prepended.
func TestWriteCoalescesPrepend(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun, r := newWriteTun(t)

	const mss = 500
	first, second := bytes.Repeat([]byte{1}, mss), bytes.Repeat([]byte{2}, mss)
	b1, _ := c.Copy(tcp4(100+mss, second))
	b0, _ := c.Copy(tcp4(100, first))
	if _, err := tun.Write([]mem.Buf{b1, b0}); err != nil {
		t.Fatal(err)
	}
	checkCoalesced(t, readWrites(t, r, 1)[0], mss, first, second)
	c.Put(b0)
	c.Put(b1)
}

// A coalesced packet holds at most groMaxSegments segments.
func TestWriteLimitsSegments(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun, r := newWriteTun(t)

	const mss, count = 100, groMaxSegments + 6
	var bufs []mem.Buf
	var payloads [][]byte
	for i := range count {
		payload := bytes.Repeat([]byte{byte(i)}, mss)
		payloads = append(payloads, payload)
		b, _ := c.Copy(tcp4(uint32(i*mss), payload))
		bufs = append(bufs, b)
	}
	if n, err := tun.Write(bufs); err != nil || n != count {
		t.Fatalf("write: %d, %v", n, err)
	}
	w := readWrites(t, r, 2)
	checkCoalesced(t, w[0], mss, payloads[:groMaxSegments]...)
	checkCoalesced(t, w[1], mss, payloads[groMaxSegments:]...)
	for _, b := range bufs {
		c.Put(b)
	}
}

// A write after Close returns os.ErrClosed, which write loops stop on.
func TestWriteAfterCloseIsErrClosed(t *testing.T) {
	p := newTestPool(t)
	c := p.NewCache(8)
	defer c.Release()
	tun, _ := newWriteTun(t)
	b, _ := c.Copy(tcp4(100, []byte("payload")))
	defer c.Put(b)
	if _, err := tun.Write([]mem.Buf{b}); err != nil {
		t.Fatal(err)
	}
	tun.Close()
	if _, err := tun.Write([]mem.Buf{b}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close: %v, want os.ErrClosed", err)
	}
}
