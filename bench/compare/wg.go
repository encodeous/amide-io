//go:build linux

package main

import (
	"errors"
	"log"
	"net"
	"os"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// wgOffset is where packets start in the buffers given to wireguard-go's tun
// package, which needs room before them for its virtio header, and in
// forward's case for the 16-byte header.
const wgOffset = headerLen

// wgBuffers returns n buffers with room for a 64 KiB packet at wgOffset, as
// wireguard-go's device allocates them.
func wgBuffers(n int) [][]byte {
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, wgOffset+65535)
	}
	return bufs
}

func wgTUN(name string, mtu int) tun.Device {
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		log.Fatalf("tun %s: %v", name, err)
	}
	return dev
}

func hopWG(a, b string, mtu int) {
	da, db := wgTUN(a, mtu), wgTUN(b, mtu)
	go wgCopy(da, db)
	go wgCopy(db, da)
}

// wgCopy writes every packet read from src to dst.
func wgCopy(src, dst tun.Device) {
	bufs := wgBuffers(src.BatchSize())
	sizes := make([]int, len(bufs))
	out := make([][]byte, len(bufs))
	for {
		n, err := src.Read(bufs, sizes, wgOffset)
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("read: %v", err)
			continue
		}
		for i := range n {
			out[i] = bufs[i][:wgOffset+sizes[i]]
		}
		if _, err := dst.Write(out[:n], wgOffset); err != nil {
			log.Printf("write: %v", err)
		}
	}
}

func wgBind(port int) (conn.Bind, []conn.ReceiveFunc) {
	bind := conn.NewDefaultBind()
	fns, _, err := bind.Open(uint16(port))
	if err != nil {
		log.Fatalf("bind: %v", err)
	}
	return bind, fns
}

func forwardWG(name string, mtu, port int, peer string) {
	dev := wgTUN(name, mtu)
	bind, fns := wgBind(port)
	ep, err := bind.ParseEndpoint(peer)
	if err != nil {
		log.Fatalf("peer: %v", err)
	}
	go func() {
		bufs := wgBuffers(dev.BatchSize())
		sizes := make([]int, len(bufs))
		out := make([][]byte, len(bufs))
		for {
			n, err := dev.Read(bufs, sizes, wgOffset)
			if errors.Is(err, os.ErrClosed) {
				return
			}
			if err != nil {
				log.Printf("tun read: %v", err)
				continue
			}
			for i := range n {
				out[i] = bufs[i][wgOffset-headerLen : wgOffset+sizes[i]]
				clear(out[i][:headerLen])
			}
			if err := bind.Send(out[:n], ep); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("send: %v", err)
			}
		}
	}()
	for _, fn := range fns {
		go func() {
			bufs := wgBuffers(bind.BatchSize())
			sizes := make([]int, len(bufs))
			eps := make([]conn.Endpoint, len(bufs))
			out := make([][]byte, len(bufs))
			for {
				n, err := fn(bufs, sizes, eps)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil {
					log.Printf("receive: %v", err)
					continue
				}
				// the packet follows the header, which leaves wgOffset bytes
				// before it for the virtio header
				k := 0
				for i := range n {
					if sizes[i] > headerLen {
						out[k] = bufs[i][:sizes[i]]
						k++
					}
				}
				if k > 0 {
					if _, err := dev.Write(out[:k], headerLen); err != nil {
						log.Printf("tun write: %v", err)
					}
				}
			}
		}()
	}
}

func relayWG(port int, to string) {
	bind, fns := wgBind(port)
	ep, err := bind.ParseEndpoint(to)
	if err != nil {
		log.Fatalf("to: %v", err)
	}
	var packets, bytes atomic.Uint64
	for _, fn := range fns {
		go func() {
			bufs := wgBuffers(bind.BatchSize())
			sizes := make([]int, len(bufs))
			eps := make([]conn.Endpoint, len(bufs))
			out := make([][]byte, len(bufs))
			for {
				n, err := fn(bufs, sizes, eps)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil || n == 0 {
					continue
				}
				total := 0
				for i := range n {
					out[i] = bufs[i][:sizes[i]]
					total += sizes[i]
				}
				if err := bind.Send(out[:n], ep); err == nil {
					packets.Add(uint64(n))
					bytes.Add(uint64(total))
				}
			}
		}()
	}
	go report(func() (uint64, uint64) { return packets.Load(), bytes.Load() })
}
