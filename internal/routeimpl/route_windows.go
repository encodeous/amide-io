package routeimpl

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type backend struct{ luid winipcfg.LUID }

func BindWindows(luid uint64) *Interface {
	return &Interface{backend{luid: winipcfg.LUID(luid)}}
}

func (b backend) name() (string, error) {
	row, err := b.luid.Interface()
	if err != nil {
		return "", err
	}
	return row.Alias(), nil
}

var setIfEntry = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SetIfEntry")

func (b backend) setUp() error {
	iface, err := b.luid.Interface()
	if err != nil {
		return err
	}
	if iface.AdminStatus == winipcfg.NetIfAdminStatusUp {
		return nil
	}

	// SetIfEntry uses the original MIB_IFROW layout, whose index is the
	// same interface index that GetIfEntry2 returns for this LUID.
	row := windows.MibIfRow{Index: iface.InterfaceIndex}
	if err := windows.GetIfEntry(&row); err != nil {
		return err
	}
	row.AdminStatus = uint32(winipcfg.NetIfAdminStatusUp)
	if err := setIfEntry.Find(); err != nil {
		return err
	}
	code, _, _ := setIfEntry.Call(uintptr(unsafe.Pointer(&row)))
	if code != 0 {
		return os.NewSyscallError("SetIfEntry", windows.Errno(code))
	}
	return nil
}

func (b backend) addresses() ([]Address, error) {
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	var addrs []Address
	for _, row := range rows {
		if row.InterfaceLUID != b.luid {
			continue
		}
		if ip := row.Address.Addr(); ip.IsValid() {
			addrs = append(addrs, Address{IP: ip, PrefixLen: int(row.OnLinkPrefixLength)})
		}
	}
	return addrs, nil
}

func (b backend) changeAddress(addr Address, add bool) error {
	if addr.Peer.IsValid() {
		return fmt.Errorf("route: Windows does not assign a point-to-point peer with an address: %w", errors.ErrUnsupported)
	}
	if addr.PrefixLen == DefaultPrefixLen {
		return fmt.Errorf("route: Windows requires an explicit prefix length: %w", errors.ErrUnsupported)
	}
	prefix := netip.PrefixFrom(addr.IP, addr.PrefixLen)
	if add {
		return b.luid.AddIPAddress(prefix)
	}
	return b.luid.DeleteIPAddress(prefix)
}

func (b backend) changeRoute(dst netip.Prefix, add bool) error {
	gateway := netip.IPv6Unspecified()
	if dst.Addr().Is4() {
		gateway = netip.IPv4Unspecified()
	}
	if add {
		return b.luid.AddRoute(dst, gateway, 1)
	}
	return b.luid.DeleteRoute(dst, gateway)
}

func Routes() ([]Route, error) { return windowsRoutes(0) }

func (b backend) routes() ([]Route, error) { return windowsRoutes(b.luid) }

func windowsRoutes(luid winipcfg.LUID) ([]Route, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	links, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return nil, err
	}
	names := make(map[winipcfg.LUID]string, len(links))
	for _, link := range links {
		names[link.InterfaceLUID] = link.Alias()
	}

	var routes []Route
	for _, row := range rows {
		if luid != 0 && row.InterfaceLUID != luid {
			continue
		}
		dst := row.DestinationPrefix.Prefix().Masked()
		name := names[row.InterfaceLUID]
		if !dst.IsValid() || dst.Addr().IsMulticast() || name == "" {
			continue
		}
		gateway := row.NextHop.Addr()
		if gateway.IsUnspecified() {
			gateway = netip.Addr{}
		}
		routes = append(routes, Route{Destination: dst, Gateway: gateway, InterfaceName: name})
	}
	return routes, nil
}
