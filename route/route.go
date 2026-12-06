// Package route reads system routes and configures the network interface behind a TUN.
package route

import (
	"net/netip"

	"github.com/encodeous/amide-io/internal/routeimpl"
)

// DefaultPrefixLen asks the OS to supply the mask where supported.
const DefaultPrefixLen = routeimpl.DefaultPrefixLen

// ErrNoInterface indicates that a TUN has no system network interface.
var ErrNoInterface = routeimpl.ErrNoInterface

// Address describes an IPv4 or IPv6 address assigned to an interface.
type Address = routeimpl.Address

// Route describes one outgoing path for an IPv4 or IPv6 route.
type Route = routeimpl.Route

// Interface controls the network interface behind a TUN. Obtain it from the
// TUN's Interface method and finish using it before closing the TUN.
type Interface routeimpl.Interface

// Name returns the current system name or alias of the interface.
func (i *Interface) Name() (string, error) {
	return i.impl().Name()
}

// Addresses returns a snapshot of the interface's IP addresses and prefix lengths.
func (i *Interface) Addresses() ([]Address, error) {
	return i.impl().Addresses()
}

// Routes returns a snapshot of unicast routes through the interface.
func (i *Interface) Routes() ([]Route, error) {
	return i.impl().Routes()
}

// SetUp enables the interface administratively.
func (i *Interface) SetUp() error {
	return i.impl().SetUp()
}

// AddAddress assigns an IP address to the interface.
func (i *Interface) AddAddress(addr Address) error {
	return i.impl().AddAddress(addr)
}

// DeleteAddress removes an IP address from the interface.
func (i *Interface) DeleteAddress(addr Address) error {
	return i.impl().DeleteAddress(addr)
}

// AddOnLinkRoute adds a direct route through the interface.
func (i *Interface) AddOnLinkRoute(dst netip.Prefix) error {
	return i.impl().AddOnLinkRoute(dst)
}

// DeleteOnLinkRoute removes a direct route through the interface.
func (i *Interface) DeleteOnLinkRoute(dst netip.Prefix) error {
	return i.impl().DeleteOnLinkRoute(dst)
}

func (i *Interface) impl() *routeimpl.Interface {
	return (*routeimpl.Interface)(i)
}

// Routes returns a snapshot of IPv4 and IPv6 unicast routes through all
// interfaces in the current network context. On Linux this is the caller's
// current network namespace.
func Routes() ([]Route, error) {
	return routeimpl.Routes()
}
