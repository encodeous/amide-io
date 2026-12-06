package tun

import (
	"os"
	"sync"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/route"
)

// DummyDevice is a Device with no network interface behind it, for running a
// userspace network without creating one. Reads wait until the device is
// closed, and writes are discarded.
type DummyDevice struct {
	name      string
	mtu       int
	closed    chan struct{}
	events    chan Event
	closeOnce sync.Once
}

var _ Device = (*DummyDevice)(nil)

// NewDummyDevice returns a DummyDevice with the given name and MTU.
func NewDummyDevice(name string, mtu int) *DummyDevice {
	return &DummyDevice{name: name, mtu: mtu, closed: make(chan struct{}), events: make(chan Event)}
}

// File returns nil: the device has no file descriptor.
func (d *DummyDevice) File() *os.File { return nil }

// Read waits until the device is closed, then returns os.ErrClosed.
func (d *DummyDevice) Read(*mem.PoolCache, []mem.Buf) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}

// Write discards bufs, which stay the caller's.
func (d *DummyDevice) Write(bufs []mem.Buf) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	default:
		return len(bufs), nil
	}
}

func (d *DummyDevice) Interface() (*route.Interface, error) {
	return nil, route.ErrNoInterface
}

func (d *DummyDevice) MTU() (int, error)     { return d.mtu, nil }
func (d *DummyDevice) Name() (string, error) { return d.name, nil }

// Events returns a channel that reports no events, and is closed by Close.
func (d *DummyDevice) Events() <-chan Event { return d.events }

func (d *DummyDevice) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		close(d.events)
	})
	return nil
}

func (d *DummyDevice) BatchSize() int { return 1 }
