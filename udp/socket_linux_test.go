package udp

import (
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/encodeous/amide-io/mem"
)

func openLoopback(t *testing.T) (*socket, [2]ReceiveFunc, uint16) {
	t.Helper()
	sock := newSocket().(*socket)
	v4, v6, port, err := sock.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	return sock, [2]ReceiveFunc{v4, v6}, port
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
	sock, fns, port := openLoopback(t)
	if !sock.ipv4RxOffload {
		t.Skip("no UDP GRO")
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sendCoalesced(t, port, 2, udpGROMaxDatagrams, 100)
	receiveN(t, fns[0], c, sock.BatchSize(), 2*udpGROMaxDatagrams, 100)
}

// A same-host sender can coalesce more than the network would; datagrams that
// do not fit are dropped, without an error or a leak (the pool's Close checks).
func TestReceiveOverflowDrops(t *testing.T) {
	sock, fns, port := openLoopback(t)
	if !sock.ipv4RxOffload {
		t.Skip("no UDP GRO")
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sendCoalesced(t, port, 2, 128, 100)
	receiveN(t, fns[0], c, sock.BatchSize(), sock.BatchSize(), 100)
}

// An IPv6 send after an IPv4 send reaches its address: the pooled UDPAddr
// once kept the IPv4 send's 4-byte length and sent to a corrupted address.
func TestSendIPv6AfterIPv4(t *testing.T) {
	sock, fns, port := openLoopback(t)
	if fns[1] == nil {
		t.Skip("no IPv6")
	}
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	ep4, _ := sock.ParseEndpoint(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	ep6, _ := sock.ParseEndpoint(net.JoinHostPort("::1", strconv.Itoa(int(port))))

	// a send to another IPv6 address leaves its bytes in the pooled UDPAddr;
	// it fails, having no route, which does not matter here
	other6, _ := sock.ParseEndpoint(net.JoinHostPort("2001:db8::1:2:3", strconv.Itoa(int(port))))
	out, _ := c.Copy([]byte("dgram"))
	defer c.Put(out)
	// alternate, so the pool is likely to hand the same UDPAddr back
	for range 4 {
		_ = sock.Send([]mem.Buf{out}, other6)
		if err := sock.Send([]mem.Buf{out}, ep4); err != nil {
			t.Fatal(err)
		}
		if err := sock.Send([]mem.Buf{out}, ep6); err != nil {
			t.Fatal(err)
		}
	}
	bufs := make([]mem.Buf, sock.BatchSize())
	eps := make([]Endpoint, sock.BatchSize())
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
		sock.Close()
		<-done
		t.Fatal("IPv6 datagrams never arrived")
	}
}

// Datagrams that arrive one per read are copied into small buffers, so
// holding many of them does not exhaust the pool's few large blocks.
func TestSmallReadsDoNotHoldLargeBlocks(t *testing.T) {
	sock, fns, port := openLoopback(t)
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
	bufs := make([]mem.Buf, sock.BatchSize())
	eps := make([]Endpoint, sock.BatchSize())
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

// receiveOne sends one datagram from sender to port and receives it,
// returning its endpoint.
func receiveOne(t *testing.T, fn ReceiveFunc, c *mem.PoolCache, sender *net.UDPConn, port uint16) Endpoint {
	t.Helper()
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	if _, err := sender.WriteToUDPAddrPort([]byte("ping"), dst); err != nil {
		t.Fatal(err)
	}
	bufs := make([]mem.Buf, IdealBatchSize)
	eps := make([]Endpoint, IdealBatchSize)
	for {
		n, err := fn(c, bufs, eps)
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			c.Put(bufs[i])
		}
		if n > 0 {
			return eps[n-1]
		}
	}
}

// An endpoint held by a peer, as wireguard-go holds the endpoint of the last
// packet, is reused for the sender's next packets until the peer clears its
// source; the next packet then brings a new endpoint with the source learned
// again.
func TestHeldEndpointRelearnsSourceAfterClear(t *testing.T) {
	_, fns, port := openLoopback(t)
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	held := receiveOne(t, fns[0], c, sender, port)
	if !held.SrcIP().IsValid() {
		t.Skip("no sticky source on this system")
	}
	if next := receiveOne(t, fns[0], c, sender, port); next != held {
		t.Fatal("the same sender's next packet did not reuse its endpoint")
	}
	held.ClearSrc()
	next := receiveOne(t, fns[0], c, sender, port)
	if next == held {
		t.Fatal("a cleared endpoint was handed out again")
	}
	if !next.SrcIP().IsValid() {
		t.Fatal("the endpoint after a clear has no source")
	}
	if held.SrcIP().IsValid() {
		t.Fatal("the held endpoint's source came back")
	}
	if again := receiveOne(t, fns[0], c, sender, port); again != next {
		t.Fatal("the new endpoint is not reused")
	}
}

// A peer holding endpoints and clearing their source on one goroutine, while
// packets are received on another, as wireguard-go does: run with -race.
func TestHeldEndpointsAcrossGoroutines(t *testing.T) {
	sock, fns, port := openLoopback(t)
	p := newPool(t)
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	var (
		mu       sync.Mutex // like a peer's endpoint lock
		endpoint Endpoint
	)
	const packets = 500
	done := make(chan struct{})
	go func() {
		defer close(done)
		c := p.NewCache(16)
		defer c.Release()
		for range packets {
			ep := receiveOne(t, fns[0], c, sender, port)
			mu.Lock()
			endpoint = ep
			mu.Unlock()
		}
	}()
	c := p.NewCache(16)
	defer c.Release()
	reply, _ := c.Copy([]byte("pong"))
	defer c.Put(reply)
	for {
		select {
		case <-done:
			return
		default:
		}
		mu.Lock()
		ep := endpoint
		if ep != nil {
			ep.ClearSrc()
		}
		mu.Unlock()
		if ep != nil {
			if err := sock.Send([]mem.Buf{reply}, ep); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// IPv6 senders with a scope get the name of their interface as their zone, as
// the net package gives it, without allocating for a peer's later packets.
func TestSenderZoneIsInterfaceName(t *testing.T) {
	lo, err := net.InterfaceByIndex(1)
	if err != nil {
		t.Skip("no interface 1")
	}
	var m mmsgState
	sa := unix.RawSockaddrInet6{Family: unix.AF_INET6, Scope_id: 1}
	sa.Addr = netip.MustParseAddr("fe80::1").As16()
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:], 51820)
	got := m.addrPort(&sa)
	if want := netip.MustParseAddrPort("[fe80::1%" + lo.Name + "]:51820"); got != want {
		t.Fatalf("sender %v, want %v", got, want)
	}
	if allocs := testing.AllocsPerRun(100, func() { m.addrPort(&sa) }); allocs != 0 {
		t.Errorf("%v allocations per sender with a scope", allocs)
	}
	if got := m.addrPort(&unix.RawSockaddrInet6{Family: unix.AF_UNIX}); got.IsValid() {
		t.Errorf("a sender of another family decoded as %v", got)
	}
}

// Holders of one endpoint may clear its source while others send to it,
// without synchronizing with each other: run with -race.
func TestEndpointClearWhileSending(t *testing.T) {
	sock, fns, port := openLoopback(t)
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	a := receiveOne(t, fns[0], c, sender, port)
	b := receiveOne(t, fns[0], c, sender, port)
	if a != b {
		t.Fatal("expected one shared endpoint")
	}
	reply, _ := c.Copy([]byte("pong"))
	defer c.Put(reply)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 200 {
			if err := sock.Send([]mem.Buf{reply}, b); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	// let the sender use the source first; nothing orders the clear after
	// it, so the race detector sees any write the clear makes to it
	time.Sleep(2 * time.Millisecond)
	go func() {
		defer wg.Done()
		for range 100 {
			a.ClearSrc()
		}
	}()
	wg.Wait()
	if b.SrcIP().IsValid() {
		t.Error("a cleared endpoint still has a source")
	}
}

// foreignEndpoint is an Endpoint of some other Socket.
type foreignEndpoint struct{ Endpoint }

// Send refuses endpoints that are not its own, rather than panicking.
func TestSendRejectsForeignEndpoints(t *testing.T) {
	sock, _, _ := openLoopback(t)
	p := newPool(t)
	c := p.NewCache(4)
	defer c.Release()
	b, _ := c.Copy([]byte("x"))
	defer c.Put(b)
	for _, ep := range []Endpoint{foreignEndpoint{}, &addr{}} {
		if err := sock.Send([]mem.Buf{b}, ep); !errors.Is(err, ErrWrongEndpointType) {
			t.Errorf("Send to %T: %v, want ErrWrongEndpointType", ep, err)
		}
	}
}
