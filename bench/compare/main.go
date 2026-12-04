//go:build linux

// Command compare runs amide-io's benchmarks, bench/hop, forward, and relay,
// with other implementations: wireguard-go's tun and conn packages (-impl wg),
// and Go's standard library (-impl std), which reads and writes one packet at
// a time with no offloads. tunrs holds tun-rs's.
//
//	compare hop -impl wg|std -a hop0 -b hop1 [-mtu 1500]
//	compare forward -impl wg|std -tun af0 -peer host:port [-port 51900] [-mtu 1420]
//	compare relay -impl wg|std -mode relay -port 52000 -to host:port
//
// Otherwise its flags match theirs. build.sh builds it and tun-rs's programs
// into bin, with a program for each that takes only the benchmark's flags,
// such as bin/wg-forward, so that the benchmark's run.sh can run it:
//
//	sudo env BIN=$PWD/bin/wg-forward ../forward/run.sh
//
// As bench/forward does, forward prefixes each packet with a 16-byte header,
// and relay prints its rate every second. Sockets get the 7 MiB buffers that
// amide-io and wireguard-go ask for.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// headerLen is the length of the header forward prefixes each packet with.
const headerLen = 16

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: compare hop|forward|relay -impl wg|std [flags]")
	}
	bench, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(bench, flag.ExitOnError)
	impl := fs.String("impl", "", "wg or std")
	a := fs.String("a", "hop0", "hop: first TUN device")
	b := fs.String("b", "hop1", "hop: second TUN device")
	tunName := fs.String("tun", "amide0", "forward: TUN device")
	peer := fs.String("peer", "", "forward: peer address, host:port")
	port := fs.Int("port", 51900, "UDP port to listen on")
	to := fs.String("to", "", "relay: next hop, host:port")
	mtu := fs.Int("mtu", 0, "TUN MTU (default 1500 for hop, 1420 for forward)")
	mode := fs.String("mode", "relay", "relay: only relay is supported")
	lanes := fs.Int("lanes", 1, "only 1 is supported")
	fs.Int("size", 1400, "relay: datagram size, which a relay need not know")
	fs.Parse(args)
	if *impl != "wg" && *impl != "std" {
		log.Fatalf("-impl %q: want wg or std", *impl)
	}
	if *mode != "relay" || *lanes != 1 {
		log.Fatalf("-mode %s -lanes %d: only -mode relay with one lane is supported", *mode, *lanes)
	}
	switch bench {
	case "hop":
		if *mtu == 0 {
			*mtu = 1500
		}
		if *impl == "wg" {
			hopWG(*a, *b, *mtu)
		} else {
			hopStd(*a, *b, *mtu)
		}
	case "forward":
		if *mtu == 0 {
			*mtu = 1420
		}
		if *impl == "wg" {
			forwardWG(*tunName, *mtu, *port, *peer)
		} else {
			forwardStd(*tunName, *mtu, *port, *peer)
		}
	case "relay":
		if *impl == "wg" {
			relayWG(*port, *to)
		} else {
			relayStd(*port, *to)
		}
	default:
		log.Fatalf("unknown benchmark %q", bench)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}

// report prints the relay's rate every second, from counters added to by
// count.
func report(count func() (packets, bytes uint64)) {
	lastP, lastB := count()
	last := time.Now()
	for range time.Tick(time.Second) {
		p, b := count()
		now := time.Now()
		secs := now.Sub(last).Seconds()
		fmt.Printf("relay: %.2f Gbit/s %.2f Mpps\n", float64(b-lastB)*8/secs/1e9, float64(p-lastP)/secs/1e6)
		lastP, lastB, last = p, b, now
	}
}
