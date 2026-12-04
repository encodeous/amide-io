// Command relay benchmarks pure UDP forwarding with amide-io's udp and mem
// packages, without a TUN device: a generator sends datagrams to a relay,
// which forwards them to a sink.
//
//	relay -mode gen   -port P -to relay:Q   sends as fast as it can
//	relay -mode relay -port Q -to sink:R    forwards what it receives
//	relay -mode sink  -port R               counts what arrives
//
// With -lanes N, each runs N lanes in parallel, lane i on port+i and sending
// to the next hop's port+i, each on its own goroutines. Every second, each
// prints the rate it sent or received. UDP has no flow control, so with a
// generator faster than the relay, the sink's rate is the relay's capacity.
//
// See run.sh, which runs the three in network namespaces.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/udp"
)

// cacheBatch is the batch of each goroutine's mem.PoolCache, and genBatch the
// number of datagrams the generator sends at a time.
const (
	cacheBatch = 128
	genBatch   = 64
)

func main() {
	mode := flag.String("mode", "", "gen, relay, or sink")
	port := flag.Int("port", 52000, "UDP port to listen on; lane i uses port+i")
	to := flag.String("to", "", "next hop, host:port; lane i sends to port+i")
	lanes := flag.Int("lanes", 1, "number of parallel lanes")
	size := flag.Int("size", 1400, "datagram size: sent by gen, expected by relay and sink")
	flag.Parse()

	// size the pool for what each lane's goroutines hold at most: the
	// generator its batch, forever; each receiver its batch and read blocks
	plan := mem.NewPlan(mem.PoolConfig{Headroom: 32, Tailroom: 32, Classes: []mem.Class{
		{Size: 2048},
		{Size: 1<<16 + 128},
	}})
	receivers := 2 * *lanes // IPv4 and IPv6
	plan.Caches(*lanes+receivers, cacheBatch)
	plan.Buffers(*lanes*genBatch, *size)
	rxPackets, rxLarge := udp.ReceiveHolds(udp.IdealBatchSize)
	plan.Buffers(receivers*rxPackets, *size)
	plan.Buffers(receivers*rxLarge, 1<<16)
	pool, err := plan.NewPool()
	if err != nil {
		log.Fatalf("pool: %v", err)
	}
	var next netip.AddrPort
	if *mode != "sink" {
		if next, err = netip.ParseAddrPort(*to); err != nil {
			log.Fatalf("to: %v", err)
		}
	}

	var packets, bytes atomic.Uint64
	for i := range *lanes {
		sock := udp.NewSocket()
		v4, _, _, err := sock.Open(uint16(*port + i))
		if err != nil {
			log.Fatalf("lane %d: %v", i, err)
		}
		var ep udp.Endpoint
		if *mode != "sink" {
			hop := netip.AddrPortFrom(next.Addr(), next.Port()+uint16(i))
			if ep, err = sock.ParseEndpoint(hop.String()); err != nil {
				log.Fatalf("lane %d: %v", i, err)
			}
		}
		switch *mode {
		case "gen":
			go generate(sock, ep, pool, *size, &packets, &bytes)
		case "relay":
			go forward(v4, sock, ep, pool, &packets, &bytes)
		case "sink":
			go forward(v4, nil, nil, pool, &packets, &bytes)
		default:
			log.Fatalf("unknown mode %q", *mode)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastP, lastB, last := uint64(0), uint64(0), time.Now()
	for {
		select {
		case <-sig:
			return
		case now := <-tick.C:
			p, b := packets.Load(), bytes.Load()
			secs := now.Sub(last).Seconds()
			fmt.Printf("%s: %.2f Gbit/s %.2f Mpps\n", *mode, float64(b-lastB)*8/secs/1e9, float64(p-lastP)/secs/1e6)
			lastP, lastB, last = p, b, now
		}
	}
}

// generate sends batches of datagrams to ep as fast as the socket takes them.
func generate(sock udp.Socket, ep udp.Endpoint, pool *mem.Pool, size int, packets, bytes *atomic.Uint64) {
	c := pool.NewCache(cacheBatch)
	bufs := make([]mem.Buf, genBatch)
	for i := range bufs {
		b, ok := c.Get(size)
		if !ok {
			log.Fatal("gen: no buffer")
		}
		b.SetLen(size)
		bufs[i] = b
	}
	for {
		err := sock.Send(bufs, ep)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err == nil {
			packets.Add(uint64(len(bufs)))
			bytes.Add(uint64(len(bufs) * size))
		}
	}
}

// forward receives datagrams with fn and, if sock is not nil, sends them on
// to ep; either way it counts them and releases them.
func forward(fn udp.ReceiveFunc, sock udp.Socket, ep udp.Endpoint, pool *mem.Pool, packets, bytes *atomic.Uint64) {
	c := pool.NewCache(cacheBatch)
	bufs := make([]mem.Buf, udp.IdealBatchSize)
	eps := make([]udp.Endpoint, udp.IdealBatchSize)
	for {
		n, err := fn(c, bufs, eps)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		var size uint64
		for i := range bufs[:n] {
			size += uint64(bufs[i].Len())
		}
		delivered := n
		if sock != nil && n > 0 {
			if err := sock.Send(bufs[:n], ep); err != nil {
				delivered, size = 0, 0 // dropped
			}
		}
		packets.Add(uint64(delivered))
		bytes.Add(size)
		for i := range bufs[:n] {
			c.Put(bufs[i])
		}
	}
}
