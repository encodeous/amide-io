package routeimpl

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type backend struct {
	index  int
	handle *netlink.Handle
}

// BindLinux binds the interface to an index in the current network namespace.
// The handle stays in that namespace even if later calls occur elsewhere.
func BindLinux(index int) (*Interface, error) {
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	return &Interface{backend{index: index, handle: handle}}, nil
}

// ReleaseLinux closes the netlink handle associated with a TUN.
func ReleaseLinux(i *Interface) {
	if i != nil {
		i.handle.Close()
	}
}

// LinuxTUNName gets the kernel-assigned name before the interface index is known.
func LinuxTUNName(file *os.File) (string, error) {
	req, err := unix.NewIfreq("")
	if err != nil {
		return "", err
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return "", err
	}
	var ioctlErr error
	if err := conn.Control(func(fd uintptr) {
		ioctlErr = unix.IoctlIfreq(int(fd), unix.TUNGETIFF, req)
	}); err != nil {
		return "", err
	}
	if ioctlErr != nil {
		return "", os.NewSyscallError("TUNGETIFF", ioctlErr)
	}
	return req.Name(), nil
}

func (b backend) name() (string, error) {
	link, err := b.handle.LinkByIndex(b.index)
	if err != nil {
		return "", err
	}
	return link.Attrs().Name, nil
}

func (b backend) link() netlink.Link {
	return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: b.index}}
}

func (b backend) setUp() error {
	return b.handle.LinkSetUp(b.link())
}

func (b backend) addresses() ([]Address, error) {
	rows, err := b.handle.AddrList(b.link(), netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	addrs := make([]Address, 0, len(rows))
	for _, row := range rows {
		if row.IPNet == nil {
			continue
		}
		ip := linuxIP(row.IP)
		bits, _ := row.Mask.Size()
		if !ip.IsValid() {
			continue
		}
		addr := Address{IP: ip, PrefixLen: bits}
		if row.Peer != nil {
			addr.Peer = linuxIP(row.Peer.IP)
			addr.PrefixLen, _ = row.Peer.Mask.Size()
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

func (b backend) changeAddress(addr Address, add bool) error {
	if addr.PrefixLen == DefaultPrefixLen {
		return fmt.Errorf("route: Linux requires an explicit prefix length: %w", errors.ErrUnsupported)
	}
	row := &netlink.Addr{IPNet: linuxIPNet(netip.PrefixFrom(addr.IP.WithZone(""), addr.PrefixLen))}
	if addr.IP.Is4() && addr.IP.IsLoopback() {
		row.Scope = int(netlink.SCOPE_HOST)
	}
	if addr.Peer.IsValid() {
		row.Peer = linuxIPNet(netip.PrefixFrom(addr.Peer.WithZone(""), addr.PrefixLen))
	}
	if add {
		return b.handle.AddrAdd(b.link(), row)
	}
	return b.handle.AddrDel(b.link(), row)
}

func (b backend) changeRoute(dst netip.Prefix, add bool) error {
	row := &netlink.Route{LinkIndex: b.index, Dst: linuxIPNet(dst)}
	if dst.Addr().Is4() {
		row.Scope = netlink.SCOPE_LINK
		if !add {
			row.Scope = netlink.SCOPE_NOWHERE
		}
	}
	if add {
		return b.handle.RouteAdd(row)
	}
	return b.handle.RouteDel(row)
}

func Routes() ([]Route, error) {
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	return linuxRoutes(handle, 0)
}

func (b backend) routes() ([]Route, error) {
	return linuxRoutes(b.handle, b.index)
}

func linuxRoutes(handle *netlink.Handle, index int) ([]Route, error) {
	rows, err := handle.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{
		Table: unix.RT_TABLE_UNSPEC,
		Type:  unix.RTN_UNICAST,
	}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_TYPE)
	if err != nil {
		return nil, err
	}
	links, err := handle.LinkList()
	if err != nil {
		return nil, err
	}
	names := make(map[int]string, len(links))
	for _, link := range links {
		names[link.Attrs().Index] = link.Attrs().Name
	}

	return linuxRouteSnapshot(rows, names, index), nil
}

func linuxRouteSnapshot(rows []netlink.Route, names map[int]string, index int) []Route {
	routes := make([]Route, 0, len(rows))
	for _, row := range rows {
		dst := linuxDestination(row)
		if !dst.IsValid() {
			continue
		}
		appendPath := func(out int, gateway net.IP, via netlink.Destination) {
			if out == 0 || (index != 0 && index != out) {
				return
			}
			name := names[out]
			if name == "" {
				return // The interface disappeared between the two dumps.
			}
			if next, ok := via.(*netlink.Via); ok {
				gateway = next.Addr
			}
			nextHop := linuxIP(gateway)
			if nextHop.IsUnspecified() {
				nextHop = netip.Addr{}
			}
			routes = append(routes, Route{
				Destination: dst, Gateway: nextHop,
				InterfaceName: name, Table: uint32(row.Table),
			})
		}
		if len(row.MultiPath) != 0 {
			for _, next := range row.MultiPath {
				appendPath(next.LinkIndex, next.Gw, next.Via)
			}
		} else {
			appendPath(row.LinkIndex, row.Gw, row.Via)
		}
	}
	return routes
}

func linuxDestination(row netlink.Route) netip.Prefix {
	if row.Dst != nil {
		bits, width := row.Dst.Mask.Size()
		ip := linuxIP(row.Dst.IP)
		if width == 32 {
			// netlink represents a missing IPv4 destination with net.IPv4zero.
			ip = ip.Unmap()
		}
		return netip.PrefixFrom(ip, bits).Masked()
	}
	switch row.Family {
	case unix.AF_INET:
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	case unix.AF_INET6:
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	default:
		return netip.Prefix{}
	}
}

func linuxIP(ip net.IP) netip.Addr {
	addr, _ := netip.AddrFromSlice(ip)
	return addr
}

func linuxIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
}
