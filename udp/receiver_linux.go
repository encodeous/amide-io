package udp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// mmsgState is the state of recvmmsg for a receiver: the kernel's message
// headers and the sender addresses, prepared once and reused.
type mmsgState struct {
	raw   syscall.RawConn
	hdrs  []unix.Mmsghdr
	iovs  []unix.Iovec
	names []unix.RawSockaddrInet6
	fn    func(fd uintptr) bool
	count int
	n     int
	errno syscall.Errno

	// The zone of the last IPv6 scope seen: the name of its interface.
	zoneScope uint32
	zone      string
}

// read reads up to len(msgs) datagrams with one recvmmsg into the first
// buffer and the control buffer of each message, and stores each sender in
// r.addrs. Unlike the reads of golang.org/x/net, it allocates nothing.
func (r *receiver) read(msgs []ipv6.Message) (int, error) {
	m := &r.mmsg
	if m.raw == nil {
		raw, err := r.conn.SyscallConn()
		if err != nil {
			return 0, err
		}
		m.raw = raw
		m.hdrs = make([]unix.Mmsghdr, len(r.b.msgs))
		m.iovs = make([]unix.Iovec, len(r.b.msgs))
		m.names = make([]unix.RawSockaddrInet6, len(r.b.msgs))
		m.fn = func(fd uintptr) bool {
			n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&m.hdrs[0])), uintptr(m.count), unix.MSG_DONTWAIT, 0, 0)
			m.n, m.errno = int(n), errno
			return errno != unix.EAGAIN
		}
	}
	m.count = len(msgs)
	for i := range msgs {
		buf, oob := msgs[i].Buffers[0], msgs[i].OOB
		m.iovs[i] = unix.Iovec{Base: &buf[0]}
		m.iovs[i].SetLen(len(buf))
		h := &m.hdrs[i]
		h.Len = 0
		h.Hdr = unix.Msghdr{
			Name:    (*byte)(unsafe.Pointer(&m.names[i])),
			Namelen: unix.SizeofSockaddrInet6,
			Iov:     &m.iovs[i],
		}
		h.Hdr.SetIovlen(1)
		if len(oob) > 0 {
			h.Hdr.Control = &oob[0]
			h.Hdr.SetControllen(len(oob))
		}
	}
	if err := m.raw.Read(m.fn); err != nil {
		return 0, err
	}
	if m.errno != 0 {
		return 0, &net.OpError{Op: "read", Net: "udp", Source: r.conn.LocalAddr(), Err: os.NewSyscallError("recvmmsg", m.errno)}
	}
	for i := range m.n {
		h := &m.hdrs[i]
		msgs[i].N = int(h.Len)
		msgs[i].NN = int(h.Hdr.Controllen)
		msgs[i].Flags = int(h.Hdr.Flags)
		r.addrs[i] = m.addrPort(&m.names[i])
		if !r.addrs[i].IsValid() {
			msgs[i].N = 0 // not an IP sender: dropped
		}
	}
	return m.n, nil
}

// addrPort returns the address in sa, which holds a sockaddr_in or a
// sockaddr_in6, or an invalid AddrPort for any other family. An IPv6 address
// with a scope gets the name of its interface as its zone, as the net package
// gives it.
func (m *mmsgState) addrPort(sa *unix.RawSockaddrInet6) netip.AddrPort {
	switch sa.Family {
	case unix.AF_INET:
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa4.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), port)
	case unix.AF_INET6:
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
		ip := netip.AddrFrom16(sa.Addr)
		if sa.Scope_id != 0 {
			ip = ip.WithZone(m.zoneOf(sa.Scope_id))
		}
		return netip.AddrPortFrom(ip, port)
	}
	return netip.AddrPort{}
}

// zoneOf returns the zone of an IPv6 scope: the name of its interface, or its
// number if it has none. The last one is cached, so that a peer's packets
// allocate nothing; an interface renamed since keeps its old name here until
// another scope is seen.
func (m *mmsgState) zoneOf(scope uint32) string {
	if scope != m.zoneScope || m.zone == "" {
		m.zoneScope, m.zone = scope, strconv.FormatUint(uint64(scope), 10)
		if ifi, err := net.InterfaceByIndex(int(scope)); err == nil {
			m.zone = ifi.Name
		}
	}
	return m.zone
}
