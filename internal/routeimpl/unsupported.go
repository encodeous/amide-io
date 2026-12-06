//go:build !linux && !darwin && !windows

package routeimpl

import (
	"errors"
	"net/netip"
)

type backend struct{}

func Routes() ([]Route, error)                       { return nil, errors.ErrUnsupported }
func (backend) name() (string, error)                { return "", errors.ErrUnsupported }
func (backend) addresses() ([]Address, error)        { return nil, errors.ErrUnsupported }
func (backend) routes() ([]Route, error)             { return nil, errors.ErrUnsupported }
func (backend) setUp() error                         { return errors.ErrUnsupported }
func (backend) changeAddress(Address, bool) error    { return errors.ErrUnsupported }
func (backend) changeRoute(netip.Prefix, bool) error { return errors.ErrUnsupported }
