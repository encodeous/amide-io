package routeimpl

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type backend struct{ file *os.File }

// BindDarwin borrows the utun file for the life of the TUN.
func BindDarwin(file *os.File) *Interface {
	return &Interface{backend{file: file}}
}

func (b backend) name() (string, error) {
	const (
		sysprotoControl = 2
		utunOptIfName   = 2
	)
	conn, err := b.file.SyscallConn()
	if err != nil {
		return "", err
	}
	var name string
	var sockErr error
	if err := conn.Control(func(fd uintptr) {
		name, sockErr = unix.GetsockoptString(int(fd), sysprotoControl, utunOptIfName)
	}); err != nil {
		return "", err
	}
	if sockErr != nil {
		return "", os.NewSyscallError("UTUN_OPT_IFNAME", sockErr)
	}
	return name, nil
}

func (b backend) link() (*net.Interface, error) {
	name, err := b.name()
	if err != nil {
		return nil, err
	}
	return net.InterfaceByName(name)
}

func (b backend) setUp() error {
	name, err := b.name()
	if err != nil {
		return err
	}
	req := darwinFlagsReq{Name: darwinName(name)}
	return darwinDatagram(unix.AF_INET, func(fd int) error {
		if err := darwinIoctl(fd, unix.SIOCGIFFLAGS, unsafe.Pointer(&req)); err != nil {
			return err
		}
		if req.Flags&unix.IFF_UP != 0 {
			return nil
		}
		req.Flags |= unix.IFF_UP
		return darwinIoctl(fd, unix.SIOCSIFFLAGS, unsafe.Pointer(&req))
	})
}

func (b backend) addresses() ([]Address, error) {
	link, err := b.link()
	if err != nil {
		return nil, err
	}
	msgs, err := darwinRIB(route.RIBTypeInterface, link.Index)
	if err != nil {
		return nil, err
	}
	var addrs []Address
	for _, msg := range msgs {
		row, ok := msg.(*route.InterfaceAddrMessage)
		if !ok || row.Index != link.Index {
			continue
		}
		ip := darwinIP(row.Addrs[unix.RTAX_IFA])
		if !ip.IsValid() {
			continue
		}
		bits := darwinPrefixBits(ip, row.Addrs[unix.RTAX_NETMASK])
		if bits < 0 {
			continue
		}
		addr := Address{IP: ip, PrefixLen: bits}
		if link.Flags&net.FlagPointToPoint != 0 {
			addr.Peer = darwinIP(row.Addrs[unix.RTAX_BRD])
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

func (b backend) routes() ([]Route, error) {
	link, err := b.link()
	if err != nil {
		return nil, err
	}
	return darwinRoutes(link.Index)
}

func Routes() ([]Route, error) { return darwinRoutes(0) }

func darwinRoutes(index int) ([]Route, error) {
	msgs, err := darwinRIB(route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make(map[int]string, len(links))
	for _, link := range links {
		names[link.Index] = link.Name
	}

	var routes []Route
	for _, msg := range msgs {
		row, ok := msg.(*route.RouteMessage)
		const excluded = unix.RTF_LLINFO | unix.RTF_MULTICAST | unix.RTF_BROADCAST | unix.RTF_BLACKHOLE | unix.RTF_REJECT
		if !ok || row.Flags&excluded != 0 {
			continue
		}
		out := darwinRouteIndex(row)
		if index != 0 && index != out {
			continue
		}
		name := names[out]
		dst := darwinRouteDestination(row)
		if name == "" || !dst.IsValid() || dst.Addr().IsMulticast() {
			continue
		}
		r := Route{Destination: dst, InterfaceName: name}
		if row.Flags&unix.RTF_GATEWAY != 0 {
			r.Gateway = darwinIP(row.Addrs[unix.RTAX_GATEWAY])
		}
		routes = append(routes, r)
	}
	return routes, nil
}

func darwinRouteIndex(row *route.RouteMessage) int {
	if row.Index != 0 {
		return row.Index
	}
	for _, slot := range [...]int{unix.RTAX_IFP, unix.RTAX_GATEWAY} {
		if link, ok := row.Addrs[slot].(*route.LinkAddr); ok && link.Index != 0 {
			return link.Index
		}
	}
	return 0
}

func darwinRouteDestination(row *route.RouteMessage) netip.Prefix {
	ip := darwinIP(row.Addrs[unix.RTAX_DST]).WithZone("")
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	if row.Flags&unix.RTF_HOST != 0 {
		return netip.PrefixFrom(ip, ip.BitLen())
	}
	return netip.PrefixFrom(ip, darwinPrefixBits(ip, row.Addrs[unix.RTAX_NETMASK])).Masked()
}

func darwinRIB(kind route.RIBType, arg int) ([]route.Message, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, kind, arg)
	if err != nil {
		return nil, err
	}
	return route.ParseRIB(kind, rib)
}

func darwinIP(addr route.Addr) netip.Addr {
	switch addr := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(addr.IP)
	case *route.Inet6Addr:
		ip := netip.AddrFrom16(addr.IP)
		if addr.ZoneID != 0 {
			ip = ip.WithZone(strconv.Itoa(addr.ZoneID))
		}
		return ip
	default:
		return netip.Addr{}
	}
}

func darwinPrefixBits(ip netip.Addr, mask route.Addr) int {
	if mask == nil {
		if ip.IsUnspecified() {
			return 0
		}
		return ip.BitLen()
	}
	maskIP := darwinIP(mask)
	bits, width := net.IPMask(maskIP.AsSlice()).Size()
	if width != ip.BitLen() {
		return -1
	}
	return bits
}

func (b backend) changeRoute(dst netip.Prefix, add bool) error {
	link, err := b.link()
	if err != nil {
		return err
	}

	op := unix.RTM_DELETE
	if add {
		op = unix.RTM_ADD
	} else if err := darwinCheckOnLinkRoute(link, dst); err != nil {
		return err
	}
	msg := route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    op,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
		Index:   link.Index,
		ID:      uintptr(os.Getpid()),
		Seq:     1,
		Addrs:   make([]route.Addr, unix.RTAX_NETMASK+1),
	}
	msg.Addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: link.Index, Name: link.Name, Addr: link.HardwareAddr}
	ip := dst.Addr()
	mask := net.CIDRMask(dst.Bits(), ip.BitLen())
	if dst.IsSingleIP() {
		msg.Flags |= unix.RTF_HOST
	}
	if ip.Is4() {
		msg.Addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: ip.As4()}
		if !dst.IsSingleIP() {
			msg.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte(mask)}
		}
	} else {
		address := &route.Inet6Addr{IP: ip.As16()}
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
			address.ZoneID = link.Index
		}
		msg.Addrs[unix.RTAX_DST] = address
		if !dst.IsSingleIP() {
			msg.Addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: [16]byte(mask)}
		}
	}
	data, err := msg.Marshal()
	if err != nil {
		return err
	}
	fd, err := darwinSocket(unix.AF_ROUTE, unix.SOCK_RAW)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	n, err := unix.Write(fd, data)
	if err != nil {
		return os.NewSyscallError("write routing socket", err)
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

// For unscoped deletes, XNU matches the destination and mask without checking
// the gateway. Verify the outgoing interface first so we do not delete a route
// that has already been replaced by another interface.
func darwinCheckOnLinkRoute(link *net.Interface, dst netip.Prefix) error {
	rows, err := darwinRIB(route.RIBTypeRoute, 0)
	if err != nil {
		return err
	}
	for _, msg := range rows {
		row, ok := msg.(*route.RouteMessage)
		const excluded = unix.RTF_IFSCOPE | unix.RTF_GATEWAY | unix.RTF_LLINFO | unix.RTF_BLACKHOLE | unix.RTF_REJECT
		if ok && row.Flags&excluded == 0 && darwinRouteIndex(row) == link.Index && darwinRouteDestination(row) == dst {
			return nil
		}
	}
	return fmt.Errorf("no on-link route to %v on %s: %w", dst, link.Name, os.ErrNotExist)
}

// Darwin encodes the argument sizes in these requests, from netinet6/in6_var.h.
const (
	darwinAddIPv6Address    = 0x8080691a // SIOCAIFADDR_IN6
	darwinDeleteIPv6Address = 0x81206919 // SIOCDIFADDR_IN6
	darwinInfiniteLifetime  = ^uint32(0)
)

type darwinFlagsReq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [14]byte
}

type darwinIfReq4 struct {
	Name    [unix.IFNAMSIZ]byte
	Address unix.RawSockaddrInet4
}

type darwinAliasReq4 struct {
	darwinIfReq4
	Destination unix.RawSockaddrInet4
	Mask        unix.RawSockaddrInet4
}

type darwinIfReq6 struct {
	Name    [unix.IFNAMSIZ]byte
	Address unix.RawSockaddrInet6
	_       [34*8 - unix.SizeofSockaddrInet6]byte // Sized for the ICMPv6 statistics union member.
}

type darwinAliasReq6 struct {
	Name              [unix.IFNAMSIZ]byte
	Address           unix.RawSockaddrInet6
	Destination       unix.RawSockaddrInet6
	Mask              unix.RawSockaddrInet6
	Flags             int32
	ExpiresAt         int64
	PreferredUntil    int64
	ValidLifetime     uint32
	PreferredLifetime uint32
}

var (
	_ [unix.SIOCGIFFLAGS >> 16 & 0x1fff]byte       = [unsafe.Sizeof(darwinFlagsReq{})]byte{}
	_ [unix.SIOCDIFADDR >> 16 & 0x1fff]byte        = [unsafe.Sizeof(darwinIfReq4{})]byte{}
	_ [unix.SIOCAIFADDR >> 16 & 0x1fff]byte        = [unsafe.Sizeof(darwinAliasReq4{})]byte{}
	_ [darwinDeleteIPv6Address >> 16 & 0x1fff]byte = [unsafe.Sizeof(darwinIfReq6{})]byte{}
	_ [darwinAddIPv6Address >> 16 & 0x1fff]byte    = [unsafe.Sizeof(darwinAliasReq6{})]byte{}
)

func (b backend) changeAddress(addr Address, add bool) error {
	name, err := b.name()
	if err != nil {
		return err
	}
	if addr.IP.Is4() {
		return darwinChangeIPv4(darwinName(name), addr, add)
	}
	return darwinChangeIPv6(darwinName(name), addr, add)
}

func darwinChangeIPv4(name [unix.IFNAMSIZ]byte, addr Address, add bool) error {
	sockaddr := func(ip [4]byte) unix.RawSockaddrInet4 {
		return unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: ip}
	}
	req := darwinIfReq4{Name: name, Address: sockaddr(addr.IP.As4())}
	if !add {
		return darwinAddressIoctl(unix.AF_INET, unix.SIOCDIFADDR, unsafe.Pointer(&req))
	}
	alias := darwinAliasReq4{darwinIfReq4: req}
	if addr.Peer.IsValid() {
		alias.Destination = sockaddr(addr.Peer.As4())
	}
	if addr.PrefixLen != DefaultPrefixLen {
		alias.Mask = sockaddr([4]byte(net.CIDRMask(addr.PrefixLen, 32)))
		alias.Mask.Family = unix.AF_UNSPEC
	}
	return darwinAddressIoctl(unix.AF_INET, unix.SIOCAIFADDR, unsafe.Pointer(&alias))
}

func darwinChangeIPv6(name [unix.IFNAMSIZ]byte, addr Address, add bool) error {
	ip, err := darwinSockaddr6(addr.IP)
	if err != nil {
		return err
	}
	if !add {
		req := darwinIfReq6{Name: name, Address: ip}
		return darwinAddressIoctl(unix.AF_INET6, darwinDeleteIPv6Address, unsafe.Pointer(&req))
	}
	bits := addr.PrefixLen
	if bits == DefaultPrefixLen {
		bits = 64 // The default IPv6 address prefix used by Darwin ifconfig.
	}
	alias := darwinAliasReq6{
		Name:              name,
		Address:           ip,
		Mask:              unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Addr: [16]byte(net.CIDRMask(bits, 128))},
		ValidLifetime:     darwinInfiniteLifetime,
		PreferredLifetime: darwinInfiniteLifetime,
	}
	if addr.Peer.IsValid() {
		alias.Destination, err = darwinSockaddr6(addr.Peer)
		if err != nil {
			return err
		}
	}
	return darwinAddressIoctl(unix.AF_INET6, darwinAddIPv6Address, unsafe.Pointer(&alias))
}

func darwinSockaddr6(ip netip.Addr) (unix.RawSockaddrInet6, error) {
	addr := unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: ip.As16()}
	zone := ip.Zone()
	if zone == "" {
		return addr, nil
	}
	if index, err := strconv.ParseUint(zone, 10, 32); err == nil {
		addr.Scope_id = uint32(index)
		return addr, nil
	}
	link, err := net.InterfaceByName(zone)
	if err != nil {
		return addr, fmt.Errorf("resolve IPv6 zone %q: %w", zone, err)
	}
	addr.Scope_id = uint32(link.Index)
	return addr, nil
}

func darwinName(name string) [unix.IFNAMSIZ]byte {
	var dst [unix.IFNAMSIZ]byte
	copy(dst[:], name)
	return dst
}

func darwinAddressIoctl(family int, request uintptr, data unsafe.Pointer) error {
	return darwinDatagram(family, func(fd int) error { return darwinIoctl(fd, request, data) })
}

func darwinDatagram(family int, fn func(fd int) error) error {
	fd, err := darwinSocket(family, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return fn(fd)
}

func darwinSocket(family, socketType int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(family, socketType, 0)
	if err != nil {
		return -1, os.NewSyscallError("socket", err)
	}
	unix.CloseOnExec(fd)
	return fd, nil
}

func darwinIoctl(fd int, request uintptr, data unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(data)); errno != 0 {
		return os.NewSyscallError("ioctl", errno)
	}
	return nil
}
