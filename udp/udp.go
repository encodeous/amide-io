/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package udp implements batched UDP sockets, with segmentation and receive
// offloads (GSO/GRO) on Linux.
package udp

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"

	"github.com/encodeous/amide-io/mem"
)

const (
	IdealBatchSize = 128 // maximum number of packets handled per read and write
)

// A ReceiveFunc receives packets from the network into buffers it gets from
// c, and stores them in bufs and their senders in eps. It returns the number
// of packets received, which may be 0 when every datagram read was dropped;
// the caller owns bufs[:n] and must release them; on an error, n is 0. A
// ReceiveFunc must not be called concurrently with itself. Packets received in one
// read may share a block, and an Endpoint. Packets sharing a block lie side by
// side in it, so they have no headroom or tailroom: PoolCache.Fit copies one
// into a buffer that has. len(bufs) and len(eps) must be at least the
// associated Socket.BatchSize(), and the pool's largest buffer must hold a 64
// KiB read.
type ReceiveFunc func(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (n int, err error)

// ReceiveHolds returns the most buffers that a ReceiveFunc called with n bufs
// holds at once, for a mem.Plan: the packets it returns, each in a buffer the
// size of its datagram, and besides them blocks of the pool's largest class,
// which it reads into and may return packets in.
func ReceiveHolds(n int) (packets, large int) {
	return n, max(max(1, n/udpGROMaxDatagrams), min(n, nonGROReads))
}

// A Socket listens on a port for both IPv6 and IPv4 UDP traffic.
//
// A Socket interface may also be a PeekLookAtSocketFd or BindSocketToInterface,
// depending on the platform-specific implementation.
type Socket interface {
	// Open puts the Socket into a listening state on a given port and reports the actual
	// port that it bound to. Passing zero results in a random selection.
	// v4 and v6 receive the IPv4 and IPv6 packets; one of them is nil if
	// the system does not support its address family. Each is called on its
	// own goroutine.
	Open(port uint16) (v4, v6 ReceiveFunc, actualPort uint16, err error)

	// Close closes the Socket listener.
	// The ReceiveFuncs returned by Open must return net.ErrClosed after a
	// call to Close.
	Close() error

	// SetMark sets the mark for each packet sent through this Socket.
	// This mark is passed to the kernel as the socket option SO_MARK.
	SetMark(mark uint32) error

	// Send writes the packets in bufs to address ep. The length of bufs must
	// not exceed BatchSize(). The buffers remain the caller's.
	Send(bufs []mem.Buf, ep Endpoint) error

	// ParseEndpoint creates a new endpoint from a string.
	ParseEndpoint(s string) (Endpoint, error)

	// BatchSize is the number of buffers expected to be passed to
	// the ReceiveFuncs, and the maximum expected to be passed to Send.
	BatchSize() int
}

// BindSocketToInterface is implemented by Socket objects that support being
// tied to a single network interface. Used by wireguard-windows.
type BindSocketToInterface interface {
	BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error
	BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error
}

// PeekLookAtSocketFd is implemented by Socket objects that support having their
// file descriptor peeked at. Used by wireguard-android.
type PeekLookAtSocketFd interface {
	PeekLookAtSocketFd4() (fd int, err error)
	PeekLookAtSocketFd6() (fd int, err error)
}

// An Endpoint maintains the source/destination caching for a peer.
//
//	dst: the remote address of a peer ("endpoint" in uapi terminology)
//	src: the local address from which datagrams originate going to the peer
type Endpoint interface {
	ClearSrc()                 // clears the source address
	SrcToString() string       // returns the local source address (ip:port)
	DstToString() string       // returns the destination address (ip:port)
	DstIPPort() netip.AddrPort // returns the destination address without allocating
	DstToBytes() []byte        // used for mac2 cookie calculations
	DstIP() netip.Addr
	SrcIP() netip.Addr
	SrcIfidx() int32 // index of the local interface packets arrive on, or 0
}

var (
	ErrAlreadyOpen       = errors.New("socket is already open")
	ErrWrongEndpointType = errors.New("endpoint type does not correspond with socket type")
)

func (fn ReceiveFunc) PrettyName() string {
	name := runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name()
	// 0. cheese/taco.beansIPv6.func12.func21218-fm
	name = strings.TrimSuffix(name, "-fm")
	// 1. cheese/taco.beansIPv6.func12.func21218
	if idx := strings.LastIndexByte(name, '/'); idx != -1 {
		name = name[idx+1:]
		// 2. taco.beansIPv6.func12.func21218
	}
	for {
		var idx int
		for idx = len(name) - 1; idx >= 0; idx-- {
			if name[idx] < '0' || name[idx] > '9' {
				break
			}
		}
		if idx == len(name)-1 {
			break
		}
		const dotFunc = ".func"
		if !strings.HasSuffix(name[:idx+1], dotFunc) {
			break
		}
		name = name[:idx+1-len(dotFunc)]
		// 3. taco.beansIPv6.func12
		// 4. taco.beansIPv6
	}
	if idx := strings.LastIndexByte(name, '.'); idx != -1 {
		name = name[idx+1:]
		// 5. beansIPv6
	}
	if name == "" {
		return fmt.Sprintf("%p", fn)
	}
	if strings.HasSuffix(name, "IPv4") {
		return "v4"
	}
	if strings.HasSuffix(name, "IPv6") {
		return "v6"
	}
	return name
}

// StickySockets reports whether s keeps sticky source addresses in the
// Endpoints it receives: whether it is a platform socket, rather than a test
// or custom one, on a platform that supports them. A source stays in use until
// cleared with ClearSrc, such as after the routes change.
func StickySockets(s Socket) bool {
	_, ok := s.(*socket)
	return SupportsStickySockets && ok
}
