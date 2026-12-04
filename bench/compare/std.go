//go:build linux

package main

import (
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// stdTUN opens a TUN device as Go's standard library can use it: one packet
// per read and write, through Go's poller, with no offloads.
func stdTUN(name string, mtu int) *os.File {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		log.Fatalf("tun: %v", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		log.Fatalf("tun %s: %v", name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		log.Fatalf("tun %s: %v", name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		log.Fatalf("tun %s: %v", name, err)
	}
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Fatalf("tun %s: %v", name, err)
	}
	defer unix.Close(sock)
	mtuReq, _ := unix.NewIfreq(name)
	mtuReq.SetUint32(uint32(mtu))
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFMTU, mtuReq); err != nil {
		log.Fatalf("tun %s: mtu: %v", name, err)
	}
	return os.NewFile(uintptr(fd), name)
}

func hopStd(a, b string, mtu int) {
	fa, fb := stdTUN(a, mtu), stdTUN(b, mtu)
	go stdCopy(fa, fb)
	go stdCopy(fb, fa)
}

// stdCopy writes every packet read from src to dst.
func stdCopy(src, dst *os.File) {
	buf := make([]byte, 65535)
	for {
		n, err := src.Read(buf)
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("read: %v", err)
			continue
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			log.Printf("write: %v", err)
		}
	}
}

// socketBuffer is the socket buffer size amide-io and wireguard-go ask for.
const socketBuffer = 7 << 20

func stdUDP(port int) *net.UDPConn {
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if err != nil {
		log.Fatalf("udp: %v", err)
	}
	// as amide-io and wireguard-go do: forced past the system's limit when
	// privileged, asked for otherwise
	rc, err := c.SyscallConn()
	if err != nil {
		log.Fatalf("udp: %v", err)
	}
	rc.Control(func(fd uintptr) {
		for _, opt := range [][2]int{{unix.SO_RCVBUFFORCE, unix.SO_RCVBUF}, {unix.SO_SNDBUFFORCE, unix.SO_SNDBUF}} {
			if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt[0], socketBuffer) != nil {
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt[1], socketBuffer)
			}
		}
	})
	return c
}

func forwardStd(name string, mtu, port int, peer string) {
	dev := stdTUN(name, mtu)
	c := stdUDP(port)
	to, err := netip.ParseAddrPort(peer)
	if err != nil {
		log.Fatalf("peer: %v", err)
	}
	go func() {
		buf := make([]byte, headerLen+65535)
		for {
			n, err := dev.Read(buf[headerLen:])
			if errors.Is(err, os.ErrClosed) {
				return
			}
			if err != nil {
				log.Printf("tun read: %v", err)
				continue
			}
			clear(buf[:headerLen])
			if _, err := c.WriteToUDPAddrPort(buf[:headerLen+n], to); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("send: %v", err)
			}
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil || n <= headerLen {
				continue
			}
			if _, err := dev.Write(buf[headerLen:n]); err != nil {
				log.Printf("tun write: %v", err)
			}
		}
	}()
}

func relayStd(port int, to string) {
	c := stdUDP(port)
	dst, err := netip.ParseAddrPort(to)
	if err != nil {
		log.Fatalf("to: %v", err)
	}
	var packets, bytes atomic.Uint64
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue
			}
			if _, err := c.WriteToUDPAddrPort(buf[:n], dst); err == nil {
				packets.Add(1)
				bytes.Add(uint64(n))
			}
		}
	}()
	go report(func() (uint64, uint64) { return packets.Load(), bytes.Load() })
}
