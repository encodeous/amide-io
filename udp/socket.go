/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package udp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/encodeous/amide-io/mem"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var (
	_ Socket = (*socket)(nil)
)

// socket implements Socket for all platforms. While Windows has its own Socket
// (see socket_windows.go), it may fall back to socket.
// TODO: Remove usage of ipv{4,6}.PacketConn when net.UDPConn has comparable
// methods for sending and receiving multiple datagrams per-syscall. See the
// proposal in https://github.com/golang/go/issues/45886#issuecomment-1218301564.
type socket struct {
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

func newSocket() Socket {
	return &socket{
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

// An addr is a peer's address, also containing the local address its packets
// arrive at, so that replies are sent from that address. It is the Endpoint
// used on all platforms except Windows.
//
// Its source is never changed once the addr is handed out, as several holders
// may share it: ClearSrc only marks it cleared, and a cleared addr has no
// source.
type addr struct {
	// AddrPort is the endpoint destination.
	netip.AddrPort
	// src is the current sticky source address and interface index, if
	// supported. Typically this is a PKTINFO structure from/for control
	// messages, see unix.PKTINFO for an example.
	src []byte
	// cleared is set by ClearSrc. A receiver reuses the addr of the last
	// sender for its next packets, but not once its source was cleared: the
	// next packet then brings a new addr, with the source learned again.
	cleared atomic.Bool
}

// source returns the sticky source of e, or nil once it was cleared.
func (e *addr) source() []byte {
	if e.cleared.Load() {
		return nil
	}
	return e.src
}

var (
	_ Socket   = (*socket)(nil)
	_ Endpoint = &addr{}
)

func (*socket) ParseEndpoint(s string) (Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &addr{
		AddrPort: e,
	}, nil
}

// ClearSrc forgets the source of e, for every holder of e.
func (e *addr) ClearSrc() {
	e.cleared.Store(true)
}

func (e *addr) DstIP() netip.Addr {
	return e.AddrPort.Addr()
}

// See control_default,linux, etc for implementations of SrcIP and SrcIfidx.

func (e *addr) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}

func (e *addr) DstToString() string {
	return e.AddrPort.String()
}

func (e *addr) DstIPPort() netip.AddrPort {
	return e.AddrPort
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

func (s *socket) Open(uport uint16) (v4, v6 ReceiveFunc, actualPort uint16, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var tries int

	if s.ipv4 != nil || s.ipv6 != nil {
		return nil, nil, 0, ErrAlreadyOpen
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
		return nil, nil, 0, err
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
		return nil, nil, 0, err
	}
	if v4conn != nil {
		s.ipv4TxOffload, s.ipv4RxOffload = supportsUDPOffload(v4conn)
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			v4pc = ipv4.NewPacketConn(v4conn)
			s.ipv4PC = v4pc
		}
		v4 = newReceiver(v4conn, s.ipv4RxOffload).receiveIPv4
		s.ipv4 = v4conn
	}
	if v6conn != nil {
		s.ipv6TxOffload, s.ipv6RxOffload = supportsUDPOffload(v6conn)
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			v6pc = ipv6.NewPacketConn(v6conn)
			s.ipv6PC = v6pc
		}
		v6 = newReceiver(v6conn, s.ipv6RxOffload).receiveIPv6
		s.ipv6 = v6conn
	}
	if v4 == nil && v6 == nil {
		return nil, nil, 0, syscall.EAFNOSUPPORT
	}

	return v4, v6, uint16(port), nil
}

// A batch is the state of one receive or send call.
type batch struct {
	// ipv6.Message and ipv4.Message are interchangeable as they are both
	// aliases for x/net/internal/socket.Message.
	msgs []ipv6.Message
	pkts [][]byte // packets being sent
	used int      // number of msgs to reset
}

func newBatch() *batch {
	b := &batch{
		msgs: make([]ipv6.Message, IdealBatchSize),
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
func (s *socket) putBatch(b *batch) {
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

func (s *socket) getBatch() *batch {
	return s.batchPool.Get().(*batch)
}

// maxGROReadSize is the largest read of coalesced datagrams. A smaller buffer
// would truncate it.
const maxGROReadSize = 1<<16 - 1

var errGROPool = errors.New("udp: the pool's largest buffer cannot hold a coalesced read")

var (
	// If compilation fails here these are no longer the same underlying type.
	_ ipv6.Message = ipv4.Message{}
)

type batchWriter interface {
	WriteBatch([]ipv6.Message, int) (int, error)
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

// TODO: When all Sockets handle IdealBatchSize, remove this dynamic function and
// rename the IdealBatchSize constant to BatchSize.
func (s *socket) BatchSize() int {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		return IdealBatchSize
	}
	return 1
}

func (s *socket) Close() error {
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

func (s *socket) Send(bufs []mem.Buf, endpoint Endpoint) error {
	if len(bufs) > IdealBatchSize {
		return fmt.Errorf("udp: %d packets exceed the batch size %d", len(bufs), IdealBatchSize)
	}
	ep, ok := endpoint.(*addr)
	if !ok || !ep.AddrPort.Addr().IsValid() {
		return ErrWrongEndpointType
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
	ua.Port = int(ep.Port())
	var (
		retried bool
		err     error
	)
retry:
	if offload {
		n := coalesceMessages(ua, ep, pkts, *msgs, setGSOSize)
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
			// setSrcControl may leave OOB alone (on Android), so a GSO
			// option from a failed coalesced send must not remain
			(*msgs)[i].OOB = (*msgs)[i].OOB[:0]
			(*msgs)[i].Addr = ua
			(*msgs)[i].Buffers = append((*msgs)[i].Buffers[:0], pkts[i])
			setSrcControl(&(*msgs)[i].OOB, ep)
		}
		err = s.send(conn, br, (*msgs)[:len(pkts)])
	}
	if retried {
		return ErrUDPGSODisabled{onLaddr: conn.LocalAddr().String(), RetryErr: err}
	}
	return err
}

func (s *socket) send(conn *net.UDPConn, pc batchWriter, msgs []ipv6.Message) error {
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
func coalesceMessages(addr *net.UDPAddr, ep *addr, bufs [][]byte, msgs []ipv6.Message, setGSO setGSOFunc) int {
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
