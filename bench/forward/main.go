//go:build linux

// Command forward is a minimal end-to-end benchmark: it forwards packets
// between a TUN device and one UDP peer, with no encryption, using amide-io's
// tun, udp, and mem packages. Each datagram carries a 16-byte header, as a
// transport's would, added in the packet's headroom and stripped on receipt.
//
// With -lanes N, it forwards on N lanes in parallel: lane i pairs queue i of a
// multi-queue TUN with a UDP socket on port+i, talking to the peer's port+i.
// The kernel keeps each flow on one queue, and so on one lane.
//
// The header starts with a nonce from one counter per forwarder, as a
// WireGuard sender numbers the packets of a session, and the receiver reports
// how far out of order the nonces arrive across lanes, and how many packets a
// WireGuard replay window would have dropped.
//
// See run.sh, which runs two forwarders in network namespaces and measures TCP
// throughput through them with iperf3. It needs Linux, for multi-queue TUN
// devices.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/tun"
	"github.com/encodeous/amide-io/udp"
)

// headerLen is the length of the header each datagram carries.
const headerLen = 16

// cacheBatch is the batch of each goroutine's mem.PoolCache.
const cacheBatch = 128

// replayWindow is how far behind the newest nonce a packet may arrive before
// WireGuard rejects it as a replay (wireguard-go's window).
const replayWindow = 8128

func main() {
	name := flag.String("tun", "amide0", "TUN device name")
	mtu := flag.Int("mtu", 1420, "TUN MTU")
	port := flag.Int("port", 51900, "UDP port to listen on; lane i uses port+i")
	peer := flag.String("peer", "", "peer address, host:port; lane i sends to port+i")
	lanes := flag.Int("lanes", 1, "number of parallel lanes")
	rxcopy := flag.Bool("rxcopy", false, "copy received packets into large buffers before writing them to the TUN, as upstream wireguard-go's buffers are")
	serialize := flag.Bool("serialize", false, "number and send packets under one lock shared by all lanes, so that they leave in nonce order")
	laneCounters := flag.Bool("lanecounters", false, "give each lane its own nonce counter and replay window, sharing nothing between lanes")
	flag.Parse()

	peerAddr, err := netip.ParseAddrPort(*peer)
	if err != nil {
		log.Fatalf("peer: %v", err)
	}
	devs, err := createTUN(*name, *mtu, *lanes)
	if err != nil {
		log.Fatalf("tun: %v", err)
	}
	// size the pool for what each lane's goroutines hold at most: the TUN
	// reader its batch, until sent; each receiver its batch and read blocks,
	// until written to the TUN, with -rxcopy a large buffer per packet too
	plan := mem.NewPlan(mem.PoolConfig{Headroom: 32, Tailroom: 32, Classes: []mem.Class{
		{Size: 2048},
		{Size: 1<<16 + 128},
	}})
	receivers := 2 * *lanes // IPv4 and IPv6
	plan.Caches(*lanes+receivers, cacheBatch)
	plan.Buffers(*lanes*devs[0].BatchSize(), *mtu)
	rxPackets, rxLarge := udp.ReceiveHolds(udp.IdealBatchSize)
	plan.Buffers(receivers*rxPackets, *mtu+headerLen)
	plan.Buffers(receivers*rxLarge, 1<<16)
	if *rxcopy {
		plan.Buffers(receivers*rxPackets, 1<<16)
	}
	pool, err := plan.NewPool()
	if err != nil {
		log.Fatalf("pool: %v", err)
	}

	var sendMu *sync.Mutex // with -serialize, held to number and send
	if *serialize {
		sendMu = new(sync.Mutex)
	}
	// one counter and window shared by all lanes, or with -lanecounters one
	// per lane: lane i only ever talks to the peer's lane i
	counters := []*paddedCounter{new(paddedCounter)}
	stats := []*replayStats{new(replayStats)}
	if *laneCounters {
		for range devs[1:] {
			counters = append(counters, new(paddedCounter))
			stats = append(stats, new(replayStats))
		}
	}
	for i, dev := range devs {
		nonce, laneStats := counters[min(i, len(counters)-1)], stats[min(i, len(stats)-1)]
		sock := udp.NewSocket()
		v4, v6, _, err := sock.Open(uint16(*port + i))
		if err != nil {
			log.Fatalf("lane %d: %v", i, err)
		}
		dst := netip.AddrPortFrom(peerAddr.Addr(), peerAddr.Port()+uint16(i))
		ep, err := sock.ParseEndpoint(dst.String())
		if err != nil {
			log.Fatalf("lane %d: %v", i, err)
		}
		go tunToUDP(dev, sock, ep, pool, &nonce.Uint64, sendMu)
		for _, fn := range []udp.ReceiveFunc{v4, v6} {
			if fn != nil {
				go udpToTUN(fn, dev, pool, *rxcopy, laneStats)
			}
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	var packets, dropped, maxBehind uint64
	for _, s := range stats {
		packets += s.packets.Load()
		dropped += s.dropped.Load()
		maxBehind = max(maxBehind, s.maxBehind.Load())
	}
	fmt.Fprintf(os.Stderr, "%s: %d lanes, %d windows, received %d packets, max reorder %d, %d beyond a replay window of %d\n",
		*name, len(devs), len(stats), packets, maxBehind, dropped, replayWindow)
}

// paddedCounter is a nonce counter on a cache line of its own.
type paddedCounter struct {
	atomic.Uint64
	_ [56]byte
}

func createTUN(name string, mtu, lanes int) ([]tun.Device, error) {
	if lanes <= 1 {
		dev, err := tun.CreateTUN(name, mtu)
		return []tun.Device{dev}, err
	}
	return tun.CreateMultiQueueTUN(name, mtu, lanes)
}

func tunToUDP(dev tun.Device, sock udp.Socket, ep udp.Endpoint, pool *mem.Pool, nonce *atomic.Uint64, sendMu *sync.Mutex) {
	c := pool.NewCache(cacheBatch)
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
		if sendMu != nil {
			sendMu.Lock()
		}
		// reserve the batch's nonces at once, as a sender sharing a session's
		// counter across cores would
		next := nonce.Add(uint64(n)) - uint64(n) + 1
		for i := range bufs[:n] {
			b := &bufs[i]
			b.SetPacket(b.Headroom()-headerLen, b.Len()+headerLen)
			h := b.Packet()[:headerLen]
			clear(h)
			binary.BigEndian.PutUint64(h, next+uint64(i))
		}
		err = sock.Send(bufs[:n], ep)
		if sendMu != nil {
			sendMu.Unlock()
		}
		if err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("send: %v", err)
		}
		for i := range bufs[:n] {
			c.Put(bufs[i])
		}
	}
}

func udpToTUN(fn udp.ReceiveFunc, dev tun.Device, pool *mem.Pool, rxcopy bool, stats *replayStats) {
	c := pool.NewCache(cacheBatch)
	bufs := make([]mem.Buf, udp.IdealBatchSize)
	eps := make([]udp.Endpoint, udp.IdealBatchSize)
	out := make([]mem.Buf, 0, udp.IdealBatchSize)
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
			stats.observe(binary.BigEndian.Uint64(b.Packet()))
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

// replayStats tracks the nonces received across all lanes, as a shared replay
// window would: the newest, how far behind it packets arrive, and how many
// arrive further behind than replayWindow.
type replayStats struct {
	highest   atomic.Uint64
	maxBehind atomic.Uint64
	dropped   atomic.Uint64
	packets   atomic.Uint64
	_         [32]byte // keeps each lane's stats on cache lines of their own
}

func (s *replayStats) observe(nonce uint64) {
	s.packets.Add(1)
	for {
		h := s.highest.Load()
		if nonce > h {
			if s.highest.CompareAndSwap(h, nonce) {
				return
			}
			continue
		}
		behind := h - nonce
		for m := s.maxBehind.Load(); behind > m && !s.maxBehind.CompareAndSwap(m, behind); m = s.maxBehind.Load() {
		}
		if behind >= replayWindow {
			s.dropped.Add(1)
		}
		return
	}
}
