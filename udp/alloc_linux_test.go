//go:build !amide_debug

// The debug build of mem records a call stack for every allocation, so these
// tests only hold without it.

package udp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/encodeous/amide-io/mem"
)

// Receiving allocates nothing once the socket has warmed up: no endpoint, no
// address, no batch per read.
func TestReceiveDoesNotAllocate(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[v6], func(t *testing.T) { testReceiveDoesNotAllocate(t, v6) })
	}
}

func testReceiveDoesNotAllocate(t *testing.T, v6 bool) {
	sock, fns, port := openLoopback(t)
	fn, network, ip := fns[0], "udp4", netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if v6 {
		if fns[1] == nil {
			t.Skip("no IPv6")
		}
		fn, network, ip = fns[1], "udp6", netip.IPv6Loopback()
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sender, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	dst := netip.AddrPortFrom(ip, port)
	payload := make([]byte, 100)
	bufs := make([]mem.Buf, sock.BatchSize())
	eps := make([]Endpoint, sock.BatchSize())
	roundTrip := func() {
		if _, err := sender.WriteToUDPAddrPort(payload, dst); err != nil {
			t.Fatal(err)
		}
		for got := 0; got < 1; {
			n, err := fn(c, bufs, eps)
			if err != nil {
				t.Fatal(err)
			}
			for i := range n {
				c.Put(bufs[i])
			}
			got += n
		}
	}
	roundTrip() // warm up: the first read prepares the receiver
	if allocs := testing.AllocsPerRun(200, roundTrip); allocs != 0 {
		t.Fatalf("%v allocations per datagram received", allocs)
	}
}
