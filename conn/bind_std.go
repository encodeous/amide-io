/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"syscall"

	"github.com/encodeous/amide-io/mem"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var (
	_ Bind = (*StdNetBind)(nil)
)

// StdNetBind implements Bind for all platforms. While Windows has its own Bind
// (see bind_windows.go), it may fall back to StdNetBind.
// TODO: Remove usage of ipv{4,6}.PacketConn when net.UDPConn has comparable
// methods for sending and receiving multiple datagrams per-syscall. See the
// proposal in https://github.com/golang/go/issues/45886#issuecomment-1218301564.
type StdNetBind struct {
	mu            sync.Mutex // protects all fields except as specified
	ipv4          *net.UDPConn
	ipv6          *net.UDPConn
	ipv4PC        *ipv4.PacketConn // will be nil on non-Linux
	ipv6PC        *ipv6.PacketConn // will be nil on non-Linux
	ipv4TxOffload bool
	ipv4RxOffload bool
	ipv6TxOffload bool
	ipv6RxOffload bool

	// these two fields are not guarded by mu
	udpAddrPool sync.Pool
	batchPool   sync.Pool

	blackhole4 bool
	blackhole6 bool
}

func NewStdNetBind() Bind {
	return &StdNetBind{
		udpAddrPool: sync.Pool{
			New: func() any {
				return &net.UDPAddr{
					IP: make([]byte, 16),
				}
			},
		},

		batchPool: sync.Pool{
			New: func() any { return newBatch() },
		},
	}
}

type StdNetEndpoint struct {
	// AddrPort is the endpoint destination.
	netip.AddrPort
	// src is the current sticky source address and interface index, if
	// supported. Typically this is a PKTINFO structure from/for control
	// messages, see unix.PKTINFO for an example.
	src []byte
}

var (
	_ Bind     = (*StdNetBind)(nil)
	_ Endpoint = &StdNetEndpoint{}
)

func (*StdNetBind) ParseEndpoint(s string) (Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &StdNetEndpoint{
		AddrPort: e,
	}, nil
}

func (e *StdNetEndpoint) ClearSrc() {
	if e.src != nil {
		// Truncate src, no need to reallocate.
		e.src = e.src[:0]
	}
}

func (e *StdNetEndpoint) DstIP() netip.Addr {
	return e.AddrPort.Addr()
}

// See control_default,linux, etc for implementations of SrcIP and SrcIfidx.

func (e *StdNetEndpoint) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}

func (e *StdNetEndpoint) DstToString() string {
	return e.AddrPort.String()
}

func listenNet(network string, port int) (*net.UDPConn, int, error) {
	conn, err := listenConfig().ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}

	// Retrieve port.
	laddr := conn.LocalAddr()
	uaddr, err := net.ResolveUDPAddr(
		laddr.Network(),
		laddr.String(),
	)
	if err != nil {
		return nil, 0, err
	}
	return conn.(*net.UDPConn), uaddr.Port, nil
}

func (s *StdNetBind) Open(uport uint16) ([]ReceiveFunc, uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var err error
	var tries int

	if s.ipv4 != nil || s.ipv6 != nil {
		return nil, 0, ErrBindAlreadyOpen
	}

	// Attempt to open ipv4 and ipv6 listeners on the same port.
	// If uport is 0, we can retry on failure.
again:
	port := int(uport)
	var v4conn, v6conn *net.UDPConn
	var v4pc *ipv4.PacketConn
	var v6pc *ipv6.PacketConn

	v4conn, port, err = listenNet("udp4", port)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}

	// Listen on the same port as we're using for ipv4.
	v6conn, port, err = listenNet("udp6", port)
	if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 100 {
		v4conn.Close()
		tries++
		goto again
	}
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		v4conn.Close()
		return nil, 0, err
	}
	var fns []ReceiveFunc
	if v4conn != nil {
		s.ipv4TxOffload, s.ipv4RxOffload = supportsUDPOffload(v4conn)
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			v4pc = ipv4.NewPacketConn(v4conn)
			s.ipv4PC = v4pc
		}
		fns = append(fns, s.makeReceiveIPv4(v4pc, v4conn, s.ipv4RxOffload))
		s.ipv4 = v4conn
	}
	if v6conn != nil {
		s.ipv6TxOffload, s.ipv6RxOffload = supportsUDPOffload(v6conn)
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			v6pc = ipv6.NewPacketConn(v6conn)
			s.ipv6PC = v6pc
		}
		fns = append(fns, s.makeReceiveIPv6(v6pc, v6conn, s.ipv6RxOffload))
		s.ipv6 = v6conn
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}

	return fns, uint16(port), nil
}

// A batch is the state of one receive or send call.
type batch struct {
	// ipv6.Message and ipv4.Message are interchangeable as they are both
	// aliases for x/net/internal/socket.Message.
	msgs []ipv6.Message
	rx   []mem.Buf // buffers read into
	pkts [][]byte  // packets being sent
	used int       // number of msgs to reset
}

func newBatch() *batch {
	b := &batch{
		msgs: make([]ipv6.Message, IdealBatchSize),
		rx:   make([]mem.Buf, IdealBatchSize),
		pkts: make([][]byte, 0, IdealBatchSize),
	}
	for i := range b.msgs {
		// a coalesced send gathers up to udpSegmentMaxDatagrams packets
		b.msgs[i].Buffers = make(net.Buffers, 1, udpSegmentMaxDatagrams)
		b.msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize)
	}
	return b
}

// putBatch resets the messages the batch used, and only those: resetting
// every message costs more than a small read or write.
func (s *StdNetBind) putBatch(b *batch) {
	for i := range b.msgs[:b.used] {
		m := &b.msgs[i]
		clear(m.Buffers)
		*m = ipv6.Message{Buffers: m.Buffers[:1], OOB: m.OOB[:0]}
	}
	b.used = 0
	clear(b.pkts)
	b.pkts = b.pkts[:0]
	s.batchPool.Put(b)
}

func (s *StdNetBind) getBatch() *batch {
	return s.batchPool.Get().(*batch)
}

// maxGROReadSize is the largest read of coalesced datagrams. A smaller buffer
// would truncate it.
const maxGROReadSize = 1<<16 - 1

var errGROPool = errors.New("conn: the pool's largest buffer cannot hold a coalesced read")

var (
	// If compilation fails here these are no longer the same underlying type.
	_ ipv6.Message = ipv4.Message{}
)

type batchReader interface {
	ReadBatch([]ipv6.Message, int) (int, error)
}

type batchWriter interface {
	WriteBatch([]ipv6.Message, int) (int, error)
}

func (s *StdNetBind) receiveIP(
	br batchReader,
	conn *net.UDPConn,
	rxOffload bool,
	c *mem.PoolCache,
	bufs []mem.Buf,
	eps []Endpoint,
) (n int, err error) {
	b := s.getBatch()
	defer s.putBatch(b)
	linux := runtime.GOOS == "linux" || runtime.GOOS == "android"

	// With rxOffload, every read is a large buffer holding up to
	// udpGROMaxDatagrams coalesced datagrams, and there are as many reads as
	// fill bufs. Otherwise every read is one datagram, moved to a buffer its
	// size afterwards; at most nonGROReads large buffers are held while
	// waiting.
	reads := 1
	if linux {
		if rxOffload {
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
			releaseBufs(c, b.rx[:got])
			return 0, errGROPool
		}
		b.rx[got] = rb
		b.msgs[got].Buffers[0] = rb.Bytes()[rb.Headroom():]
		b.msgs[got].OOB = b.msgs[got].OOB[:cap(b.msgs[got].OOB)]
		b.used = got + 1
	}
	defer releaseBufs(c, b.rx[:got])
	if got == 0 {
		return 0, mem.ErrNoBuffer
	}

	var numMsgs int
	if linux {
		numMsgs, err = br.ReadBatch(b.msgs[:got], 0)
		if err != nil {
			return 0, err
		}
	} else {
		msg := &b.msgs[0]
		msg.N, msg.NN, _, msg.Addr, err = conn.ReadMsgUDP(msg.Buffers[0], msg.OOB)
		if err != nil {
			return 0, err
		}
		numMsgs = 1
	}
	// A datagram that cannot be delivered (no buffer for it, or no room left
	// in bufs) is dropped, as the network would; the rest are still returned.
	for i := range numMsgs {
		msg := &b.msgs[i]
		if msg.N == 0 || n == len(bufs) {
			continue
		}
		addrPort := msg.Addr.(*net.UDPAddr).AddrPort()
		ep := &StdNetEndpoint{AddrPort: addrPort} // TODO: remove allocation
		getSrcFromControl(msg.OOB[:msg.NN], ep)
		if !rxOffload {
			pkt := b.rx[i]
			pkt.SetLen(msg.N)
			b.rx[i] = mem.Buf{}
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
			n = copyCoalesced(c, b.rx[i], msg.N, gsoSize, ep, bufs, eps, n)
		} else {
			n, _ = splitCoalesced(b.rx[i], msg.N, gsoSize, ep, bufs, eps, n)
		}
	}
	return n, nil
}

var errSplitOverflow = errors.New("splitting coalesced packet resulted in overflow")

// splitCoalesced appends the datagrams of a read of size bytes in rb,
// coalesced with segment size gsoSize, to bufs[n:] as buffers sharing rb's
// block, and returns the new number of buffers. The datagrams share one
// endpoint, ep. If bufs fills up, the remaining datagrams are dropped and
// errSplitOverflow returned.
func splitCoalesced(rb mem.Buf, size, gsoSize int, ep Endpoint, bufs []mem.Buf, eps []Endpoint, n int) (int, error) {
	if gsoSize <= 0 {
		gsoSize = size
	}
	for start := 0; start < size; start += gsoSize {
		if n == len(bufs) {
			return n, errSplitOverflow
		}
		bufs[n] = rb.Split(rb.Headroom()+start, min(gsoSize, size-start))
		eps[n] = ep
		n++
	}
	return n, nil
}

// groSplitMinRead is the smallest coalesced read whose datagrams are returned
// as splits of the read's large buffer. The datagrams of a smaller read are
// copied into buffers their size, so that the large buffer is free again at
// once: a large buffer held by splits is then always at least a quarter used,
// and at most this many bytes are copied per read.
const groSplitMinRead = 16 << 10

// copyCoalesced is like splitCoalesced, but copies each datagram into a buffer
// from c. A datagram without a buffer is dropped.
func copyCoalesced(c *mem.PoolCache, rb mem.Buf, size, gsoSize int, ep Endpoint, bufs []mem.Buf, eps []Endpoint, n int) int {
	if gsoSize <= 0 {
		gsoSize = size
	}
	data := rb.Bytes()[rb.Headroom():]
	for start := 0; start < size && n < len(bufs); start += gsoSize {
		if b, ok := c.Copy(data[start:min(start+gsoSize, size)]); ok {
			bufs[n], eps[n] = b, ep
			n++
		}
	}
	return n
}

// releaseBufs returns the valid buffers of bufs to c, and clears bufs.
func releaseBufs(c *mem.PoolCache, bufs []mem.Buf) {
	for i := range bufs {
		if bufs[i].Valid() {
			c.Put(bufs[i])
		}
		bufs[i] = mem.Buf{}
	}
}

func (s *StdNetBind) makeReceiveIPv4(pc *ipv4.PacketConn, conn *net.UDPConn, rxOffload bool) ReceiveFunc {
	return func(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (n int, err error) {
		return s.receiveIP(pc, conn, rxOffload, c, bufs, eps)
	}
}

func (s *StdNetBind) makeReceiveIPv6(pc *ipv6.PacketConn, conn *net.UDPConn, rxOffload bool) ReceiveFunc {
	return func(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (n int, err error) {
		return s.receiveIP(pc, conn, rxOffload, c, bufs, eps)
	}
}

// TODO: When all Binds handle IdealBatchSize, remove this dynamic function and
// rename the IdealBatchSize constant to BatchSize.
func (s *StdNetBind) BatchSize() int {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		return IdealBatchSize
	}
	return 1
}

func (s *StdNetBind) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var err1, err2 error
	if s.ipv4 != nil {
		err1 = s.ipv4.Close()
		s.ipv4 = nil
		s.ipv4PC = nil
	}
	if s.ipv6 != nil {
		err2 = s.ipv6.Close()
		s.ipv6 = nil
		s.ipv6PC = nil
	}
	s.blackhole4 = false
	s.blackhole6 = false
	s.ipv4TxOffload = false
	s.ipv4RxOffload = false
	s.ipv6TxOffload = false
	s.ipv6RxOffload = false
	if err1 != nil {
		return err1
	}
	return err2
}

type ErrUDPGSODisabled struct {
	onLaddr  string
	RetryErr error
}

func (e ErrUDPGSODisabled) Error() string {
	return fmt.Sprintf("disabled UDP GSO on %s, NIC(s) may not support checksum offload", e.onLaddr)
}

func (e ErrUDPGSODisabled) Unwrap() error {
	return e.RetryErr
}

func (s *StdNetBind) Send(bufs []mem.Buf, endpoint Endpoint) error {
	if len(bufs) > IdealBatchSize {
		return fmt.Errorf("conn: %d packets exceed the batch size %d", len(bufs), IdealBatchSize)
	}
	s.mu.Lock()
	blackhole := s.blackhole4
	conn := s.ipv4
	offload := s.ipv4TxOffload
	br := batchWriter(s.ipv4PC)
	is6 := false
	if endpoint.DstIP().Is6() {
		blackhole = s.blackhole6
		conn = s.ipv6
		br = s.ipv6PC
		is6 = true
		offload = s.ipv6TxOffload
	}
	s.mu.Unlock()

	if blackhole {
		return nil
	}
	if conn == nil {
		return syscall.EAFNOSUPPORT
	}

	b := s.getBatch()
	defer s.putBatch(b)
	msgs := &b.msgs
	for i := range bufs {
		b.pkts = append(b.pkts, bufs[i].Packet())
	}
	pkts := b.pkts
	ua := s.udpAddrPool.Get().(*net.UDPAddr)
	defer s.udpAddrPool.Put(ua)
	// ua.IP has capacity 16, but may have length 4 from an IPv4 send
	if is6 {
		as16 := endpoint.DstIP().As16()
		ua.IP = ua.IP[:16]
		copy(ua.IP, as16[:])
	} else {
		as4 := endpoint.DstIP().As4()
		ua.IP = ua.IP[:4]
		copy(ua.IP, as4[:])
	}
	ua.Port = int(endpoint.(*StdNetEndpoint).Port())
	var (
		retried bool
		err     error
	)
retry:
	if offload {
		n := coalesceMessages(ua, endpoint.(*StdNetEndpoint), pkts, *msgs, setGSOSize)
		b.used = max(b.used, n)
		err = s.send(conn, br, (*msgs)[:n])
		if err != nil && offload && errShouldDisableUDPGSO(err) {
			offload = false
			s.mu.Lock()
			if is6 {
				s.ipv6TxOffload = false
			} else {
				s.ipv4TxOffload = false
			}
			s.mu.Unlock()
			retried = true
			goto retry
		}
	} else {
		b.used = max(b.used, len(pkts))
		for i := range pkts {
			(*msgs)[i].Addr = ua
			(*msgs)[i].Buffers = append((*msgs)[i].Buffers[:0], pkts[i])
			setSrcControl(&(*msgs)[i].OOB, endpoint.(*StdNetEndpoint))
		}
		err = s.send(conn, br, (*msgs)[:len(pkts)])
	}
	if retried {
		return ErrUDPGSODisabled{onLaddr: conn.LocalAddr().String(), RetryErr: err}
	}
	return err
}

func (s *StdNetBind) send(conn *net.UDPConn, pc batchWriter, msgs []ipv6.Message) error {
	var (
		n     int
		err   error
		start int
	)
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		for {
			n, err = pc.WriteBatch(msgs[start:], 0)
			if err != nil || n == len(msgs[start:]) {
				break
			}
			start += n
		}
	} else {
		for _, msg := range msgs {
			_, _, err = conn.WriteMsgUDP(msg.Buffers[0], msg.OOB, msg.Addr.(*net.UDPAddr))
			if err != nil {
				break
			}
		}
	}
	return err
}

const (
	// Exceeding these values results in EMSGSIZE. They account for layer3 and
	// layer4 headers. IPv6 does not need to account for itself as the payload
	// length field is self excluding.
	maxIPv4PayloadLen = 1<<16 - 1 - 20 - 8
	maxIPv6PayloadLen = 1<<16 - 1 - 8

	// This is a hard limit imposed by the kernel on sends.
	udpSegmentMaxDatagrams = 64

	// udpGROMaxDatagrams is the most datagrams the kernel coalesces into one
	// read from the network (UDP_GRO_CNT_MAX). A sender on the same host can
	// exceed it, with a GSO write of up to UDP_MAX_SEGMENTS (128) datagrams
	// that arrives unsegmented; datagrams that then do not fit in bufs are
	// dropped, as they would be if the socket's buffer were full.
	udpGROMaxDatagrams = 64

	// nonGROReads is the most datagrams read at a time without rx offload,
	// each into a large buffer.
	nonGROReads = 16
)

type setGSOFunc func(control *[]byte, gsoSize uint16)

// coalesceMessages coalesces bufs into msgs for UDP GSO, gathering the packets
// of a message as its buffers rather than copying them together, and returns
// the number of messages.
func coalesceMessages(addr *net.UDPAddr, ep *StdNetEndpoint, bufs [][]byte, msgs []ipv6.Message, setGSO setGSOFunc) int {
	var (
		base     = -1 // index of msg we are currently coalescing into
		baseLen  int  // length of msgs[base]
		gsoSize  int  // segmentation size of msgs[base]
		dgramCnt int  // number of dgrams coalesced into msgs[base]
		endBatch bool // tracking flag to start a new batch on next iteration of bufs
	)
	maxPayloadLen := maxIPv4PayloadLen
	if ep.DstIP().Is6() {
		maxPayloadLen = maxIPv6PayloadLen
	}
	for i, buf := range bufs {
		if i > 0 {
			msgLen := len(buf)
			if msgLen+baseLen <= maxPayloadLen &&
				msgLen <= gsoSize &&
				dgramCnt < udpSegmentMaxDatagrams &&
				!endBatch {
				msgs[base].Buffers = append(msgs[base].Buffers, buf)
				baseLen += msgLen
				if i == len(bufs)-1 {
					setGSO(&msgs[base].OOB, uint16(gsoSize))
				}
				dgramCnt++
				if msgLen < gsoSize {
					// A smaller than gsoSize packet on the tail is legal, but
					// it must end the batch.
					endBatch = true
				}
				continue
			}
		}
		if dgramCnt > 1 {
			setGSO(&msgs[base].OOB, uint16(gsoSize))
		}
		// Reset prior to incrementing base since we are preparing to start a
		// new potential batch.
		endBatch = false
		base++
		gsoSize = len(buf)
		setSrcControl(&msgs[base].OOB, ep)
		msgs[base].Buffers = append(msgs[base].Buffers[:0], buf)
		msgs[base].Addr = addr
		baseLen = len(buf)
		dgramCnt = 1
	}
	return base + 1
}
