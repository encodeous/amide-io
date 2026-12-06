package routeimpl

import (
	"errors"
	"fmt"
	"net/netip"
)

// DefaultPrefixLen asks the OS to supply the mask where supported.
const DefaultPrefixLen = -1

// ErrNoInterface indicates that a TUN has no system network interface.
var ErrNoInterface = errors.New("route: device has no OS interface")

// Address describes an IPv4 or IPv6 address assigned to an interface.
type Address struct {
	IP        netip.Addr
	PrefixLen int
	Peer      netip.Addr // Optional point-to-point peer.
}

// Route describes one outgoing path for an IPv4 or IPv6 route.
// Multipath entries can produce more than one Route with the same destination.
type Route struct {
	Destination   netip.Prefix
	Gateway       netip.Addr // Zero value for an on-link route.
	InterfaceName string
	Table         uint32 // Zero where the OS has no table ID.
}

// Interface controls the network interface behind a TUN. It is valid only
// while that TUN is open. Finish using the Interface before closing the TUN.
type Interface struct {
	backend
}

// Name returns the current system name or alias of the interface.
func (i *Interface) Name() (string, error) {
	return i.name()
}

// Addresses returns a snapshot of the interface's IP addresses and prefix lengths.
func (i *Interface) Addresses() ([]Address, error) {
	return i.addresses()
}

// Routes returns a snapshot of unicast routes through the interface.
func (i *Interface) Routes() ([]Route, error) {
	return i.routes()
}

// SetUp enables the interface administratively.
func (i *Interface) SetUp() error {
	return i.setUp()
}

// AddAddress assigns an IP address to the interface.
func (i *Interface) AddAddress(addr Address) error {
	if err := validateAddress(addr); err != nil {
		return err
	}
	return i.changeAddress(addr, true)
}

// DeleteAddress removes an IP address from the interface.
func (i *Interface) DeleteAddress(addr Address) error {
	if err := validateAddress(addr); err != nil {
		return err
	}
	return i.changeAddress(addr, false)
}

// AddOnLinkRoute adds a direct route through the interface.
func (i *Interface) AddOnLinkRoute(dst netip.Prefix) error {
	if err := validateDestination(dst); err != nil {
		return err
	}
	return i.changeRoute(dst.Masked(), true)
}

// DeleteOnLinkRoute removes a direct route through the interface.
func (i *Interface) DeleteOnLinkRoute(dst netip.Prefix) error {
	if err := validateDestination(dst); err != nil {
		return err
	}
	return i.changeRoute(dst.Masked(), false)
}

func validateAddress(addr Address) error {
	if !addr.IP.IsValid() || addr.IP.Is4In6() {
		return fmt.Errorf("route: invalid interface IP %v", addr.IP)
	}
	if addr.PrefixLen < DefaultPrefixLen || addr.PrefixLen > addr.IP.BitLen() {
		return fmt.Errorf("route: invalid prefix length %d for %v", addr.PrefixLen, addr.IP)
	}
	if addr.Peer.IsValid() && (addr.Peer.Is4In6() || addr.Peer.BitLen() != addr.IP.BitLen()) {
		return fmt.Errorf("route: incompatible peer %v for %v", addr.Peer, addr.IP)
	}
	return nil
}

func validateDestination(dst netip.Prefix) error {
	if !dst.IsValid() || dst.Addr().Is4In6() {
		return fmt.Errorf("route: invalid destination %v", dst)
	}
	return nil
}
