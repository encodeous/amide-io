/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package udp

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/udp/winrio"
)

const (
	packetsPerRing = 1024
	bytesPerPacket = 2048 - 32
	receiveSpins   = 15
)

type ringPacket struct {
	addr rioAddr
	data [bytesPerPacket]byte
}

type ringBuffer struct {
	packets    uintptr
	head, tail uint32
	id         winrio.BufferId
	iocp       windows.Handle
	isFull     bool
	cq         winrio.Cq
	mu         sync.Mutex
	overlapped windows.Overlapped
}

func (rb *ringBuffer) Push() *ringPacket {
	for rb.isFull {
		panic("ring is full")
	}
	ret := (*ringPacket)(unsafe.Pointer(rb.packets + (uintptr(rb.tail%packetsPerRing) * unsafe.Sizeof(ringPacket{}))))
	rb.tail += 1
	if rb.tail%packetsPerRing == rb.head%packetsPerRing {
		rb.isFull = true
	}
	return ret
}

func (rb *ringBuffer) Return(count uint32) {
	if rb.head%packetsPerRing == rb.tail%packetsPerRing && !rb.isFull {
		return
	}
	rb.head += count
	rb.isFull = false
}

type rioFamily struct {
	sock      windows.Handle
	rx, tx    ringBuffer
	rq        winrio.Rq
	mu        sync.Mutex
	blackhole bool
}

// rioSocket uses Windows registered I/O for fast ring buffered networking.
type rioSocket struct {
	v4, v6 rioFamily
	mu     sync.RWMutex
	isOpen atomic.Uint32 // 0, 1, or 2
}

// NewSocket returns a Socket for this platform: on Windows, one using
// Registered I/O (RIO).
func NewSocket() Socket { return newRIOSocket() }

func newRIOSocket() Socket {
	if !winrio.Initialize() {
		return newSocket()
	}
	return new(rioSocket)
}

type rioAddr struct {
	family uint16
	data   [30]byte
}

var (
	_ Socket   = (*rioSocket)(nil)
	_ Endpoint = (*rioAddr)(nil)
)

func (*rioSocket) ParseEndpoint(s string) (Endpoint, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	host16, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return nil, err
	}
	port16, err := windows.UTF16PtrFromString(port)
	if err != nil {
		return nil, err
	}
	hints := windows.AddrinfoW{
		Flags:    windows.AI_NUMERICHOST,
		Family:   windows.AF_UNSPEC,
		Socktype: windows.SOCK_DGRAM,
		Protocol: windows.IPPROTO_UDP,
	}
	var addrinfo *windows.AddrinfoW
	err = windows.GetAddrInfoW(host16, port16, &hints, &addrinfo)
	if err != nil {
		return nil, err
	}
	defer windows.FreeAddrInfoW(addrinfo)
	if (addrinfo.Family != windows.AF_INET && addrinfo.Family != windows.AF_INET6) || addrinfo.Addrlen > unsafe.Sizeof(rioAddr{}) {
		return nil, windows.ERROR_INVALID_ADDRESS
	}
	var dst [unsafe.Sizeof(rioAddr{})]byte
	copy(dst[:], unsafe.Slice((*byte)(unsafe.Pointer(addrinfo.Addr)), addrinfo.Addrlen))
	return (*rioAddr)(unsafe.Pointer(&dst[0])), nil
}

func (*rioAddr) ClearSrc() {}

func (e *rioAddr) DstIP() netip.Addr {
	switch e.family {
	case windows.AF_INET:
		return netip.AddrFrom4(*(*[4]byte)(e.data[2:6]))
	case windows.AF_INET6:
		return netip.AddrFrom16(*(*[16]byte)(e.data[6:22]))
	}
	return netip.Addr{}
}

func (e *rioAddr) DstIPPort() netip.AddrPort {
	return netip.AddrPortFrom(e.DstIP(), binary.BigEndian.Uint16(e.data[0:2]))
}

func (e *rioAddr) SrcIfidx() int32 { return 0 } // not supported

func (e *rioAddr) SrcIP() netip.Addr {
	return netip.Addr{} // not supported
}

func (e *rioAddr) DstToBytes() []byte {
	switch e.family {
	case windows.AF_INET:
		b := make([]byte, 0, 6)
		b = append(b, e.data[2:6]...)
		b = append(b, e.data[1], e.data[0])
		return b
	case windows.AF_INET6:
		b := make([]byte, 0, 18)
		b = append(b, e.data[6:22]...)
		b = append(b, e.data[1], e.data[0])
		return b
	}
	return nil
}

func (e *rioAddr) DstToString() string {
	switch e.family {
	case windows.AF_INET:
		return netip.AddrPortFrom(netip.AddrFrom4(*(*[4]byte)(e.data[2:6])), binary.BigEndian.Uint16(e.data[0:2])).String()
	case windows.AF_INET6:
		var zone string
		if scope := *(*uint32)(unsafe.Pointer(&e.data[22])); scope > 0 {
			zone = strconv.FormatUint(uint64(scope), 10)
		}
		return netip.AddrPortFrom(netip.AddrFrom16(*(*[16]byte)(e.data[6:22])).WithZone(zone), binary.BigEndian.Uint16(e.data[0:2])).String()
	}
	return ""
}

func (e *rioAddr) SrcToString() string {
	return ""
}

func (ring *ringBuffer) CloseAndZero() {
	if ring.cq != 0 {
		winrio.CloseCompletionQueue(ring.cq)
		ring.cq = 0
	}
	if ring.iocp != 0 {
		windows.CloseHandle(ring.iocp)
		ring.iocp = 0
	}
	if ring.id != 0 {
		winrio.DeregisterBuffer(ring.id)
		ring.id = 0
	}
	if ring.packets != 0 {
		windows.VirtualFree(ring.packets, 0, windows.MEM_RELEASE)
		ring.packets = 0
	}
	ring.head = 0
	ring.tail = 0
	ring.isFull = false
}

func (rs *rioFamily) CloseAndZero() {
	rs.rx.CloseAndZero()
	rs.tx.CloseAndZero()
	if rs.sock != 0 {
		windows.CloseHandle(rs.sock)
		rs.sock = 0
	}
	rs.blackhole = false
}

func (rs *rioSocket) closeAndZero() {
	rs.isOpen.Store(0)
	rs.v4.CloseAndZero()
	rs.v6.CloseAndZero()
}

func (ring *ringBuffer) Open() error {
	var err error
	packetsLen := unsafe.Sizeof(ringPacket{}) * packetsPerRing
	ring.packets, err = windows.VirtualAlloc(0, packetsLen, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return err
	}
	ring.id, err = winrio.RegisterPointer(unsafe.Pointer(ring.packets), uint32(packetsLen))
	if err != nil {
		return err
	}
	ring.iocp, err = windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 0)
	if err != nil {
		return err
	}
	ring.cq, err = winrio.CreateIOCPCompletionQueue(packetsPerRing, ring.iocp, 0, &ring.overlapped)
	if err != nil {
		return err
	}
	return nil
}

func (rs *rioFamily) Open(family int32, sa windows.Sockaddr) (windows.Sockaddr, error) {
	var err error
	rs.sock, err = winrio.Socket(family, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	err = rs.rx.Open()
	if err != nil {
		return nil, err
	}
	err = rs.tx.Open()
	if err != nil {
		return nil, err
	}
	rs.rq, err = winrio.CreateRequestQueue(rs.sock, packetsPerRing, 1, packetsPerRing, 1, rs.rx.cq, rs.tx.cq, 0)
	if err != nil {
		return nil, err
	}
	err = windows.Bind(rs.sock, sa)
	if err != nil {
		return nil, err
	}
	sa, err = windows.Getsockname(rs.sock)
	if err != nil {
		return nil, err
	}
	return sa, nil
}

func (rs *rioSocket) Open(port uint16) (v4, v6 ReceiveFunc, selectedPort uint16, err error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	defer func() {
		if err != nil {
			rs.closeAndZero()
		}
	}()
	if rs.isOpen.Load() != 0 {
		return nil, nil, 0, ErrAlreadyOpen
	}
	var sa windows.Sockaddr
	sa, err = rs.v4.Open(windows.AF_INET, &windows.SockaddrInet4{Port: int(port)})
	if err != nil {
		return nil, nil, 0, err
	}
	sa, err = rs.v6.Open(windows.AF_INET6, &windows.SockaddrInet6{Port: sa.(*windows.SockaddrInet4).Port})
	if err != nil {
		return nil, nil, 0, err
	}
	selectedPort = uint16(sa.(*windows.SockaddrInet6).Port)
	for i := 0; i < packetsPerRing; i++ {
		err = rs.v4.InsertReceiveRequest()
		if err != nil {
			return nil, nil, 0, err
		}
		err = rs.v6.InsertReceiveRequest()
		if err != nil {
			return nil, nil, 0, err
		}
	}
	rs.isOpen.Store(1)
	return rs.receiveIPv4, rs.receiveIPv6, selectedPort, err
}

func (rs *rioSocket) Close() error {
	rs.mu.RLock()
	if rs.isOpen.Load() != 1 {
		rs.mu.RUnlock()
		return nil
	}
	rs.isOpen.Store(2)
	windows.PostQueuedCompletionStatus(rs.v4.rx.iocp, 0, 0, nil)
	windows.PostQueuedCompletionStatus(rs.v4.tx.iocp, 0, 0, nil)
	windows.PostQueuedCompletionStatus(rs.v6.rx.iocp, 0, 0, nil)
	windows.PostQueuedCompletionStatus(rs.v6.tx.iocp, 0, 0, nil)
	rs.mu.RUnlock()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.closeAndZero()
	return nil
}

// TODO: When all Sockets handle IdealBatchSize, remove this dynamic function and
// rename the IdealBatchSize constant to BatchSize.
func (rs *rioSocket) BatchSize() int {
	// TODO: implement batching in and out of the ring
	return 1
}

func (rs *rioSocket) SetMark(mark uint32) error {
	return nil
}

func (rs *rioFamily) InsertReceiveRequest() error {
	packet := rs.rx.Push()
	dataBuffer := &winrio.Buffer{
		Id:     rs.rx.id,
		Offset: uint32(uintptr(unsafe.Pointer(&packet.data[0])) - rs.rx.packets),
		Length: uint32(len(packet.data)),
	}
	addressBuffer := &winrio.Buffer{
		Id:     rs.rx.id,
		Offset: uint32(uintptr(unsafe.Pointer(&packet.addr)) - rs.rx.packets),
		Length: uint32(unsafe.Sizeof(packet.addr)),
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return winrio.ReceiveEx(rs.rq, dataBuffer, 1, nil, addressBuffer, nil, nil, 0, uintptr(unsafe.Pointer(packet)))
}

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

// Receive receives one datagram, copying it out of the ring into a buffer from
// c of its own size.
func (rs *rioFamily) Receive(c *mem.PoolCache, isOpen *atomic.Uint32) (mem.Buf, Endpoint, error) {
	if isOpen.Load() != 1 {
		return mem.Buf{}, nil, net.ErrClosed
	}
	rs.rx.mu.Lock()
	defer rs.rx.mu.Unlock()

	var err error
	var count uint32
	var results [1]winrio.Result
retry:
	count = 0
	for tries := 0; count == 0 && tries < receiveSpins; tries++ {
		if tries > 0 {
			if isOpen.Load() != 1 {
				return mem.Buf{}, nil, net.ErrClosed
			}
			procyield(1)
		}
		count = winrio.DequeueCompletion(rs.rx.cq, results[:])
	}
	if count == 0 {
		err = winrio.Notify(rs.rx.cq)
		if err != nil {
			return mem.Buf{}, nil, err
		}
		var bytes uint32
		var key uintptr
		var overlapped *windows.Overlapped
		err = windows.GetQueuedCompletionStatus(rs.rx.iocp, &bytes, &key, &overlapped, windows.INFINITE)
		if err != nil {
			return mem.Buf{}, nil, err
		}
		if isOpen.Load() != 1 {
			return mem.Buf{}, nil, net.ErrClosed
		}
		count = winrio.DequeueCompletion(rs.rx.cq, results[:])
		if count == 0 {
			return mem.Buf{}, nil, io.ErrNoProgress
		}
	}
	// copy the datagram out of its slot before the slot is posted again, as
	// a new datagram may fill it at once
	packet := (*ringPacket)(unsafe.Pointer(uintptr(results[0].RequestContext)))
	status, size := results[0].Status, results[0].BytesTransferred
	ep := packet.addr
	var b mem.Buf
	copied := true
	if status == 0 && size > 0 {
		b, copied = c.Copy(packet.data[:size])
	}
	rs.rx.Return(1)
	err = rs.InsertReceiveRequest()
	if err != nil {
		if b.Valid() {
			c.Put(b)
		}
		return mem.Buf{}, nil, err
	}
	// We limit the MTU well below the 65k max for practicality, but this means a remote host can still send us
	// huge packets. Just try again when this happens. The infinite loop this could cause is still limited to
	// attacker bandwidth, just like the rest of the receive path.
	if windows.Errno(status) == windows.WSAEMSGSIZE {
		if isOpen.Load() != 1 {
			return mem.Buf{}, nil, net.ErrClosed
		}
		goto retry
	}
	if status != 0 {
		return mem.Buf{}, nil, windows.Errno(status)
	}
	if size == 0 {
		return mem.Buf{}, &ep, nil
	}
	if !copied {
		return mem.Buf{}, nil, mem.ErrNoBuffer
	}
	return b, &ep, nil
}

func (rs *rioSocket) receiveIPv4(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (int, error) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.v4.receiveBuf(c, bufs, eps, &rs.isOpen)
}

func (rs *rioSocket) receiveIPv6(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (int, error) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.v6.receiveBuf(c, bufs, eps, &rs.isOpen)
}

// receiveBuf receives one datagram into a buffer from c.
func (rs *rioFamily) receiveBuf(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint, isOpen *atomic.Uint32) (int, error) {
	b, ep, err := rs.Receive(c, isOpen)
	if err != nil || !b.Valid() {
		return 0, err
	}
	bufs[0], eps[0] = b, ep
	return 1, nil
}

func (rs *rioFamily) Send(buf []byte, nend *rioAddr, isOpen *atomic.Uint32) error {
	if isOpen.Load() != 1 {
		return net.ErrClosed
	}
	if len(buf) > bytesPerPacket {
		return io.ErrShortBuffer
	}
	rs.tx.mu.Lock()
	defer rs.tx.mu.Unlock()
	var results [packetsPerRing]winrio.Result
	count := winrio.DequeueCompletion(rs.tx.cq, results[:])
	if count == 0 && rs.tx.isFull {
		err := winrio.Notify(rs.tx.cq)
		if err != nil {
			return err
		}
		var bytes uint32
		var key uintptr
		var overlapped *windows.Overlapped
		err = windows.GetQueuedCompletionStatus(rs.tx.iocp, &bytes, &key, &overlapped, windows.INFINITE)
		if err != nil {
			return err
		}
		if isOpen.Load() != 1 {
			return net.ErrClosed
		}
		count = winrio.DequeueCompletion(rs.tx.cq, results[:])
		if count == 0 {
			return io.ErrNoProgress
		}
	}
	if count > 0 {
		rs.tx.Return(count)
	}
	packet := rs.tx.Push()
	packet.addr = *nend
	copy(packet.data[:], buf)
	dataBuffer := &winrio.Buffer{
		Id:     rs.tx.id,
		Offset: uint32(uintptr(unsafe.Pointer(&packet.data[0])) - rs.tx.packets),
		Length: uint32(len(buf)),
	}
	addressBuffer := &winrio.Buffer{
		Id:     rs.tx.id,
		Offset: uint32(uintptr(unsafe.Pointer(&packet.addr)) - rs.tx.packets),
		Length: uint32(unsafe.Sizeof(packet.addr)),
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return winrio.SendEx(rs.rq, dataBuffer, 1, nil, addressBuffer, nil, nil, 0, 0)
}

func (rs *rioSocket) Send(bufs []mem.Buf, endpoint Endpoint) error {
	nend, ok := endpoint.(*rioAddr)
	if !ok {
		return ErrWrongEndpointType
	}
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	for i := range bufs {
		buf := bufs[i].Packet()
		switch nend.family {
		case windows.AF_INET:
			if rs.v4.blackhole {
				continue
			}
			if err := rs.v4.Send(buf, nend, &rs.isOpen); err != nil {
				return err
			}
		case windows.AF_INET6:
			if rs.v6.blackhole {
				continue
			}
			if err := rs.v6.Send(buf, nend, &rs.isOpen); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *socket) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sysconn, err := s.ipv4.SyscallConn()
	if err != nil {
		return err
	}
	err2 := sysconn.Control(func(fd uintptr) {
		err = bindSocketToInterface4(windows.Handle(fd), interfaceIndex)
	})
	if err2 != nil {
		return err2
	}
	if err != nil {
		return err
	}
	s.blackhole4 = blackhole
	return nil
}

func (s *socket) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sysconn, err := s.ipv6.SyscallConn()
	if err != nil {
		return err
	}
	err2 := sysconn.Control(func(fd uintptr) {
		err = bindSocketToInterface6(windows.Handle(fd), interfaceIndex)
	})
	if err2 != nil {
		return err2
	}
	if err != nil {
		return err
	}
	s.blackhole6 = blackhole
	return nil
}

func (rs *rioSocket) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if rs.isOpen.Load() != 1 {
		return net.ErrClosed
	}
	err := bindSocketToInterface4(rs.v4.sock, interfaceIndex)
	if err != nil {
		return err
	}
	rs.v4.blackhole = blackhole
	return nil
}

func (rs *rioSocket) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if rs.isOpen.Load() != 1 {
		return net.ErrClosed
	}
	err := bindSocketToInterface6(rs.v6.sock, interfaceIndex)
	if err != nil {
		return err
	}
	rs.v6.blackhole = blackhole
	return nil
}

func bindSocketToInterface4(handle windows.Handle, interfaceIndex uint32) error {
	const IP_UNICAST_IF = 31
	/* MSDN says for IPv4 this needs to be in net byte order, so that it's like an IP address with leading zeros. */
	var bytes [4]byte
	binary.BigEndian.PutUint32(bytes[:], interfaceIndex)
	interfaceIndex = *(*uint32)(unsafe.Pointer(&bytes[0]))
	err := windows.SetsockoptInt(handle, windows.IPPROTO_IP, IP_UNICAST_IF, int(interfaceIndex))
	if err != nil {
		return err
	}
	return nil
}

func bindSocketToInterface6(handle windows.Handle, interfaceIndex uint32) error {
	const IPV6_UNICAST_IF = 31
	return windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, IPV6_UNICAST_IF, int(interfaceIndex))
}
