package conn

import (
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/encodeous/amide-io/mem"
)

func openLoopback(t *testing.T) (*StdNetBind, []ReceiveFunc, uint16) {
	t.Helper()
	bind := NewStdNetBind().(*StdNetBind)
	fns, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bind.Close() })
	return bind, fns, port
}

// sendCoalesced sends GSO writes of segs datagrams of size bytes to port,
// numbering the datagrams in their first byte. A same-host GSO write reaches a
// GRO socket as one read.
func sendCoalesced(t *testing.T, port uint16, writes, segs, size int) {
	t.Helper()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	oob := make([]byte, 0, gsoControlSize)
	setGSOSize(&oob, uint16(size))
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	for w := range writes {
		payload := make([]byte, segs*size)
		for i := range segs {
			payload[i*size] = byte(w*segs + i)
		}
		if _, _, err := sender.WriteMsgUDP(payload, oob, dst); err != nil {
			t.Skipf("kernel refuses %d segments: %v", segs, err)
		}
	}
}

// receiveN receives until it has want datagrams, checking their numbers.
func receiveN(t *testing.T, fn ReceiveFunc, c *mem.PoolCache, batch, want, size int) {
	t.Helper()
	bufs := make([]mem.Buf, batch)
	eps := make([]Endpoint, batch)
	for got := 0; got < want; {
		n, err := fn(c, bufs, eps)
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			if bufs[i].Len() != size || bufs[i].Packet()[0] != byte(got) {
				t.Fatalf("datagram %d: len %d, numbered %d", got, bufs[i].Len(), bufs[i].Packet()[0])
			}
			c.Put(bufs[i])
			got++
		}
	}
}

// Two coalesced reads of the most the kernel coalesces from the network fill
// one call's buffers exactly.
func TestReceiveTwoFullReads(t *testing.T) {
	bind, fns, port := openLoopback(t)
	if !bind.ipv4RxOffload {
		t.Skip("no UDP GRO")
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sendCoalesced(t, port, 2, udpGROMaxDatagrams, 100)
	receiveN(t, fns[0], c, bind.BatchSize(), 2*udpGROMaxDatagrams, 100)
}

// A same-host sender can coalesce more than the network would; datagrams that
// do not fit are dropped, without an error or a leak (the pool's Close checks).
func TestReceiveOverflowDrops(t *testing.T) {
	bind, fns, port := openLoopback(t)
	if !bind.ipv4RxOffload {
		t.Skip("no UDP GRO")
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sendCoalesced(t, port, 2, 128, 100)
	receiveN(t, fns[0], c, bind.BatchSize(), bind.BatchSize(), 100)
}

// An IPv6 send after an IPv4 send reaches its address: the pooled UDPAddr
// once kept the IPv4 send's 4-byte length and sent to a corrupted address.
func TestSendIPv6AfterIPv4(t *testing.T) {
	bind, fns, port := openLoopback(t)
	if len(fns) < 2 {
		t.Skip("no IPv6")
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	ep4, _ := bind.ParseEndpoint(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	ep6, _ := bind.ParseEndpoint(net.JoinHostPort("::1", strconv.Itoa(int(port))))

	// a send to another IPv6 address leaves its bytes in the pooled UDPAddr;
	// it fails, having no route, which does not matter here
	other6, _ := bind.ParseEndpoint(net.JoinHostPort("2001:db8::1:2:3", strconv.Itoa(int(port))))
	out, _ := c.Copy([]byte("dgram"))
	defer c.Put(out)
	// alternate, so the pool is likely to hand the same UDPAddr back
	for range 4 {
		_ = bind.Send([]mem.Buf{out}, other6)
		if err := bind.Send([]mem.Buf{out}, ep4); err != nil {
			t.Fatal(err)
		}
		if err := bind.Send([]mem.Buf{out}, ep6); err != nil {
			t.Fatal(err)
		}
	}
	bufs := make([]mem.Buf, bind.BatchSize())
	eps := make([]Endpoint, bind.BatchSize())
	done := make(chan int)
	go func() {
		got := 0
		for got < 4 {
			n, err := fns[1](c, bufs, eps)
			if err != nil {
				break
			}
			for i := range n {
				if eps[i].DstIP() != netip.IPv6Loopback() {
					t.Errorf("v6 datagram from %v", eps[i].DstIP())
				}
				c.Put(bufs[i])
			}
			got += n
		}
		done <- got
	}()
	select {
	case got := <-done:
		if got != 4 {
			t.Fatalf("received %d of 4 IPv6 datagrams", got)
		}
	case <-time.After(2 * time.Second):
		bind.Close()
		<-done
		t.Fatal("IPv6 datagrams never arrived")
	}
}

// Datagrams that arrive one per read are copied into small buffers, so
// holding many of them does not exhaust the pool's few large blocks.
func TestSmallReadsDoNotHoldLargeBlocks(t *testing.T) {
	bind, fns, port := openLoopback(t)
	p := newPool(t) // 8 large blocks
	c := p.NewCache(1)
	defer c.Release()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	const count = 20
	for range count {
		if _, err := sender.WriteToUDP(make([]byte, 100), dst); err != nil {
			t.Fatal(err)
		}
	}
	bufs := make([]mem.Buf, bind.BatchSize())
	eps := make([]Endpoint, bind.BatchSize())
	var held []mem.Buf
	defer func() {
		for _, b := range held {
			c.Put(b)
		}
	}()
	for len(held) < count {
		n, err := fns[0](c, bufs, eps)
		if err != nil {
			t.Fatalf("after holding %d datagrams: %v", len(held), err)
		}
		for _, b := range bufs[:n] {
			if b.Cap() > 4096 {
				t.Errorf("a %d-byte datagram holds a %d-byte buffer", b.Len(), b.Cap())
			}
		}
		held = append(held, bufs[:n]...)
	}
}
