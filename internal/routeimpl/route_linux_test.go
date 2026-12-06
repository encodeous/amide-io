package routeimpl

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLinuxRouteSnapshot(t *testing.T) {
	ip := netip.MustParseAddr
	prefix := netip.MustParsePrefix
	rows := []netlink.Route{
		{
			Family: unix.AF_INET, LinkIndex: 2, Gw: ip("10.0.1.1").AsSlice(), Table: unix.RT_TABLE_MAIN,
			Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		},
		{Family: unix.AF_INET6, LinkIndex: 3, Table: unix.RT_TABLE_MAIN},
		{
			Dst:   linuxIPNet(prefix("198.51.100.0/24")),
			Table: 123,
			MultiPath: []*netlink.NexthopInfo{
				{LinkIndex: 2, Gw: ip("10.0.1.1").AsSlice()},
				{LinkIndex: 3, Via: &netlink.Via{Addr: ip("fe80::1").AsSlice(), AddrFamily: unix.AF_INET6}},
			},
		},
	}
	want := []Route{
		{Destination: prefix("0.0.0.0/0"), Gateway: ip("10.0.1.1"), InterfaceName: "lan", Table: unix.RT_TABLE_MAIN},
		{Destination: prefix("::/0"), InterfaceName: "vpn", Table: unix.RT_TABLE_MAIN},
		{Destination: prefix("198.51.100.0/24"), Gateway: ip("10.0.1.1"), InterfaceName: "lan", Table: 123},
		{Destination: prefix("198.51.100.0/24"), Gateway: ip("fe80::1"), InterfaceName: "vpn", Table: 123},
	}
	names := map[int]string{2: "lan", 3: "vpn"}
	if got := linuxRouteSnapshot(rows, names, 0); !slices.Equal(got, want) {
		t.Fatalf("global routes = %+v, want %+v", got, want)
	}
	forVPN := []Route{want[1], want[3]}
	if got := linuxRouteSnapshot(rows, names, 3); !slices.Equal(got, forVPN) {
		t.Fatalf("VPN routes = %+v, want %+v", got, forVPN)
	}
}
