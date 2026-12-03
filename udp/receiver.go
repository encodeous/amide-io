package udp

import (
	"bytes"
	"net"
	"net/netip"
	"runtime"

	"github.com/encodeous/amide-io/mem"
)

// A receiver is the state of one ReceiveFunc. It is reused from call to call,
// so that receiving allocates nothing in the steady state, and is used by one
// goroutine at a time.
type receiver struct {
	conn      *net.UDPConn
	rxOffload bool
	b         *batch
	rx        []mem.Buf        // buffers read into
	addrs     []netip.AddrPort // sender of each message read
	mmsg      mmsgState        // platform state for reading

	// The endpoint returned for the last sender, reused while the sender and
	// the local address it reached stay the same, and until a holder clears
	// its source. lastAddr and lastSrc are private copies: holders may use
	// the endpoint on other goroutines.
	scratch  addr
	last     *addr
	lastAddr netip.AddrPort
	lastSrc  []byte
}

func newReceiver(conn *net.UDPConn, rxOffload bool) *receiver {
	return &receiver{
		conn:      conn,
		rxOffload: rxOffload,
		b:         newBatch(),
		rx:        make([]mem.Buf, IdealBatchSize),
		addrs:     make([]netip.AddrPort, IdealBatchSize),
	}
}

// endpoint returns the endpoint of a message from ap whose control messages
// are control.
func (r *receiver) endpoint(ap netip.AddrPort, control []byte) Endpoint {
	r.scratch.AddrPort = ap
	getSrcFromControl(control, &r.scratch)
	if r.last != nil && !r.last.cleared.Load() && ap == r.lastAddr && bytes.Equal(r.scratch.src, r.lastSrc) {
		return r.last
	}
	r.last = &addr{AddrPort: ap, src: bytes.Clone(r.scratch.src)}
	r.lastAddr = ap
	r.lastSrc = append(r.lastSrc[:0], r.scratch.src...)
	return r.last
}

// receiveIPv4 and receiveIPv6 are receive, named for ReceiveFunc.PrettyName.
func (r *receiver) receiveIPv4(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (int, error) {
	return r.receive(c, bufs, eps)
}

func (r *receiver) receiveIPv6(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (int, error) {
	return r.receive(c, bufs, eps)
}

func (r *receiver) receive(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (n int, err error) {
	b := r.b
	linux := runtime.GOOS == "linux" || runtime.GOOS == "android"

	// With rxOffload, every read is a large buffer holding up to
	// udpGROMaxDatagrams coalesced datagrams, and there are as many reads as
	// fill bufs. Otherwise every read is one datagram, moved to a buffer its
	// size afterwards; at most nonGROReads large buffers are held while
	// waiting.
	reads := 1
	if linux {
		if r.rxOffload {
			reads = max(1, len(bufs)/udpGROMaxDatagrams)
		} else {
			reads = min(len(bufs), nonGROReads)
		}
	}
	reads = min(reads, len(b.msgs))
	got := 0
	for ; got < reads; got++ {
		rb, ok := c.GetLarge()
		if !ok {
			break
		}
		if rb.Tailroom() < maxGROReadSize {
			c.Put(rb)
			releaseBufs(c, r.rx[:got])
			return 0, errGROPool
		}
		r.rx[got] = rb
		b.msgs[got].Buffers[0] = rb.Bytes()[rb.Headroom():]
		b.msgs[got].OOB = b.msgs[got].OOB[:cap(b.msgs[got].OOB)]
	}
	defer releaseBufs(c, r.rx[:got])
	if got == 0 {
		return 0, mem.ErrNoBuffer
	}

	numMsgs, err := r.read(b.msgs[:got])
	if err != nil {
		return 0, err
	}
	// A datagram that cannot be delivered (no buffer for it, or no room left
	// in bufs) is dropped, as the network would; the rest are still returned.
	for i := range numMsgs {
		msg := &b.msgs[i]
		if msg.N == 0 || n == len(bufs) {
			continue
		}
		ep := r.endpoint(r.addrs[i], msg.OOB[:msg.NN])
		if !r.rxOffload {
			pkt := r.rx[i]
			pkt.SetLen(msg.N)
			r.rx[i] = mem.Buf{}
			if fit, ok := c.Fit(pkt); ok {
				bufs[n], eps[n] = fit, ep
				n++
			}
			continue
		}
		gsoSize, err := getGSOSize(msg.OOB[:msg.NN])
		if err != nil {
			continue
		}
		if msg.N < groSplitMinRead {
			n = copyCoalesced(c, r.rx[i], msg.N, gsoSize, ep, bufs, eps, n)
		} else {
			n, _ = splitCoalesced(r.rx[i], msg.N, gsoSize, ep, bufs, eps, n)
		}
	}
	return n, nil
}
