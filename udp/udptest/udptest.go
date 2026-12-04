/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package udptest

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/udp"
)

type ChannelSocket struct {
	rx4, tx4         *chan []byte
	rx6, tx6         *chan []byte
	closeSignal      chan bool
	source4, source6 ChannelEndpoint
	target4, target6 ChannelEndpoint
}

type ChannelEndpoint uint16

var (
	_ udp.Socket   = (*ChannelSocket)(nil)
	_ udp.Endpoint = (*ChannelEndpoint)(nil)
)

func NewChannelSockets() [2]udp.Socket {
	arx4 := make(chan []byte, 8192)
	brx4 := make(chan []byte, 8192)
	arx6 := make(chan []byte, 8192)
	brx6 := make(chan []byte, 8192)
	var sockets [2]ChannelSocket
	sockets[0].rx4 = &arx4
	sockets[0].tx4 = &brx4
	sockets[1].rx4 = &brx4
	sockets[1].tx4 = &arx4
	sockets[0].rx6 = &arx6
	sockets[0].tx6 = &brx6
	sockets[1].rx6 = &brx6
	sockets[1].tx6 = &arx6
	sockets[0].target4 = ChannelEndpoint(1)
	sockets[1].target4 = ChannelEndpoint(2)
	sockets[0].target6 = ChannelEndpoint(3)
	sockets[1].target6 = ChannelEndpoint(4)
	sockets[0].source4 = sockets[1].target4
	sockets[0].source6 = sockets[1].target6
	sockets[1].source4 = sockets[0].target4
	sockets[1].source6 = sockets[0].target6
	return [2]udp.Socket{&sockets[0], &sockets[1]}
}

func (c ChannelEndpoint) ClearSrc() {}

func (c ChannelEndpoint) SrcToString() string { return "" }

func (c ChannelEndpoint) DstToString() string { return fmt.Sprintf("127.0.0.1:%d", c) }

func (c ChannelEndpoint) DstToBytes() []byte { return []byte{byte(c)} }

func (c ChannelEndpoint) DstIP() netip.Addr { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }

func (c ChannelEndpoint) DstIPPort() netip.AddrPort { return netip.AddrPortFrom(c.DstIP(), uint16(c)) }

func (c ChannelEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

func (c ChannelEndpoint) SrcIfidx() int32 { return 0 }

func (c *ChannelSocket) Open(port uint16) (v4, v6 udp.ReceiveFunc, actualPort uint16, err error) {
	c.closeSignal = make(chan bool)
	v4, v6 = c.makeReceiveFunc(*c.rx4, c.target4), c.makeReceiveFunc(*c.rx6, c.target6)
	if rand.Uint32()&1 == 0 {
		return v4, v6, uint16(c.source4), nil
	}
	return v4, v6, uint16(c.source6), nil
}

func (c *ChannelSocket) Close() error {
	if c.closeSignal != nil {
		select {
		case <-c.closeSignal:
		default:
			close(c.closeSignal)
		}
	}
	return nil
}

func (c *ChannelSocket) BatchSize() int { return 1 }

func (c *ChannelSocket) SetMark(mark uint32) error { return nil }

func (c *ChannelSocket) makeReceiveFunc(ch chan []byte, from ChannelEndpoint) udp.ReceiveFunc {
	return func(pc *mem.PoolCache, bufs []mem.Buf, eps []udp.Endpoint) (n int, err error) {
		select {
		case <-c.closeSignal:
			return 0, net.ErrClosed
		case rx := <-ch:
			if len(rx) == 0 {
				return 0, nil
			}
			b, ok := pc.Copy(rx)
			if !ok {
				return 0, mem.ErrNoBuffer
			}
			bufs[0] = b
			eps[0] = from
			return 1, nil
		}
	}
}

func (c *ChannelSocket) Send(bufs []mem.Buf, ep udp.Endpoint) error {
	for i := range bufs {
		b := bufs[i].Packet()
		select {
		case <-c.closeSignal:
			return net.ErrClosed
		default:
			bc := make([]byte, len(b))
			copy(bc, b)
			if ep.(ChannelEndpoint) == c.target4 {
				*c.tx4 <- bc
			} else if ep.(ChannelEndpoint) == c.target6 {
				*c.tx6 <- bc
			} else {
				return os.ErrInvalid
			}
		}
	}
	return nil
}

func (c *ChannelSocket) ParseEndpoint(s string) (udp.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return ChannelEndpoint(addr.Port()), nil
}
