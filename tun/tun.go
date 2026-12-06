/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"os"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/route"
)

type Event int

const (
	EventUp = 1 << iota
	EventDown
	EventMTUUpdate
)

type Device interface {
	// File returns the file descriptor of the device.
	File() *os.File

	// Read reads one or more packets from the Device (without any additional
	// headers) into buffers it gets from c, and stores them in bufs. On a
	// successful read it returns the number of packets read; the caller owns
	// bufs[:n] and must release them. len(bufs) must be at least BatchSize.
	Read(c *mem.PoolCache, bufs []mem.Buf) (n int, err error)

	// Write writes one or more packets to the Device (without any additional
	// headers). Every buffer must have at least WriteHeadroom bytes of
	// headroom, which the Device may use for its own header. When the Device
	// coalesces packets, it rewrites the IP and transport headers of the first
	// packet of each coalesced group in place. The buffers remain the
	// caller's. On a successful write it returns the number of packets
	// written; on an error, it may have written some of them.
	Write(bufs []mem.Buf) (int, error)

	// MTU returns the MTU of the Device.
	MTU() (int, error)

	// Name returns the current name of the Device.
	Name() (string, error)

	// Interface returns the system interface backing the device. The result
	// is valid until the device is closed. Userspace-only devices return
	// route.ErrNoInterface.
	Interface() (*route.Interface, error)

	// Events returns a channel of type Event, which is fed Device events.
	Events() <-chan Event

	// Close stops the Device and closes the Event channel.
	Close() error

	// BatchSize returns the preferred/max number of packets that can be read or
	// written in a single read/write call. BatchSize must not change over the
	// lifetime of a Device.
	BatchSize() int
}
