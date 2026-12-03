// Command forward is a minimal end-to-end benchmark: it forwards packets
// between a TUN device and one UDP peer, with no encryption, using amide-io's
// tun, conn, and mem packages. Each datagram carries a 16-byte header, as a
// transport's would, added in the packet's headroom and stripped on receipt.
//
// See run.sh, which runs two forwarders in network namespaces and measures TCP
// throughput through them with iperf3.
package main

import (
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"

	"github.com/encodeous/amide-io/conn"
	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/tun"
)

// headerLen is the length of the header each datagram carries.
const headerLen = 16

func main() {
	name := flag.String("tun", "amide0", "TUN device name")
	mtu := flag.Int("mtu", 1420, "TUN MTU")
	port := flag.Int("port", 51900, "UDP port to listen on")
	peer := flag.String("peer", "", "peer address, host:port")
	rxcopy := flag.Bool("rxcopy", false, "copy received packets into large buffers before writing them to the TUN, as upstream wireguard-go's buffers are")
	flag.Parse()

	dev, err := tun.CreateTUN(*name, *mtu)
	if err != nil {
		log.Fatalf("tun: %v", err)
	}
	defer dev.Close()
	pool, err := mem.NewPool(mem.PoolConfig{Headroom: 32, Tailroom: 32, Classes: []mem.Class{
		{Size: 2048, Count: 8192},
		{Size: 1<<16 + 128, Count: 512},
	}})
	if err != nil {
		log.Fatalf("pool: %v", err)
	}
	bind := conn.NewStdNetBind()
	fns, _, err := bind.Open(uint16(*port))
	if err != nil {
		log.Fatalf("bind: %v", err)
	}
	defer bind.Close()
	ep, err := bind.ParseEndpoint(*peer)
	if err != nil {
		log.Fatalf("peer: %v", err)
	}

	go tunToUDP(dev, bind, ep, pool)
	for _, fn := range fns {
		go udpToTUN(fn, dev, pool, *rxcopy)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
}

func tunToUDP(dev tun.Device, bind conn.Bind, ep conn.Endpoint, pool *mem.Pool) {
	c := pool.NewCache(128)
	bufs := make([]mem.Buf, dev.BatchSize())
	for {
		n, err := dev.Read(c, bufs)
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("tun read: %v", err) // the packet is dropped
			continue
		}
		for i := range bufs[:n] {
			b := &bufs[i]
			b.SetPacket(b.Headroom()-headerLen, b.Len()+headerLen)
			clear(b.Packet()[:headerLen])
		}
		if err := bind.Send(bufs[:n], ep); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("send: %v", err)
		}
		for i := range bufs[:n] {
			c.Put(bufs[i])
		}
	}
}

func udpToTUN(fn conn.ReceiveFunc, dev tun.Device, pool *mem.Pool, rxcopy bool) {
	c := pool.NewCache(128)
	bufs := make([]mem.Buf, conn.IdealBatchSize)
	eps := make([]conn.Endpoint, conn.IdealBatchSize)
	out := make([]mem.Buf, 0, conn.IdealBatchSize)
	for {
		n, err := fn(c, bufs, eps)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("receive: %v", err)
			continue
		}
		out = out[:0]
		for i := range bufs[:n] {
			b := bufs[i]
			if b.Len() <= headerLen {
				c.Put(b)
				continue
			}
			b.SetPacket(b.Headroom()+headerLen, b.Len()-headerLen)
			if rxcopy {
				if big, ok := c.GetLarge(); ok {
					big.SetLen(copy(big.Bytes()[big.Headroom():], b.Packet()))
					c.Put(b)
					b = big
				}
			}
			out = append(out, b)
		}
		if len(out) > 0 {
			if _, err := dev.Write(out); err != nil {
				log.Printf("tun write: %v", err)
			}
		}
		for i := range out {
			c.Put(out[i])
		}
	}
}
