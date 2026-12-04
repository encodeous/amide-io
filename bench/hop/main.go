//go:build linux

// Command hop forwards packets between two TUN devices in one process, with no
// socket in between: each packet read from one device is written to the
// other. It measures the cost of a TUN device alone, as tun-rs's benchmark
// does.
//
// Each direction is forwarded by one goroutine, or with -lanes N, by N
// goroutines, each on its own queue of multi-queue devices. -pin and -blocking
// apply TUNING.md: give each goroutine a core, and block for packets there.
//
// See run.sh, which places the two devices in two network namespaces and
// measures TCP throughput across them with iperf3. It needs Linux.
package main

import (
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/tun"
	"golang.org/x/sys/unix"
)

func main() {
	nameA := flag.String("a", "hop0", "first TUN device")
	nameB := flag.String("b", "hop1", "second TUN device")
	mtu := flag.Int("mtu", 1500, "TUN MTU")
	lanes := flag.Int("lanes", 1, "goroutines per direction, each on its own queue")
	blocking := flag.Bool("blocking", false, "wait for packets in poll(2) rather than Go's poller; see tun.NativeTun.SetBlockingReads")
	pin := flag.Bool("pin", false, "pin each forwarding goroutine to a core of its own, from the process's CPU set")
	flag.Parse()

	a := createTUN(*nameA, *mtu, *lanes, *blocking)
	b := createTUN(*nameB, *mtu, *lanes, *blocking)
	// each forwarding goroutine holds one batch of packets, until written
	plan := mem.NewPlan(mem.PoolConfig{Classes: []mem.Class{{Size: 2048}, {Size: 1 << 16}}})
	plan.Caches(2**lanes, cacheBatch)
	plan.Buffers(2**lanes*a[0].BatchSize(), *mtu)
	pool, err := plan.NewPool()
	if err != nil {
		log.Fatalf("pool: %v", err)
	}
	cpus := []int{-1} // -1: not pinned
	if *pin {
		cpus = allowedCPUs()
	}
	for i := range *lanes {
		go forward(a[i], b[i], pool, cpus[(2*i)%len(cpus)])
		go forward(b[i], a[i], pool, cpus[(2*i+1)%len(cpus)])
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}

func createTUN(name string, mtu, lanes int, blocking bool) []tun.Device {
	var devs []tun.Device
	var err error
	if lanes <= 1 {
		var dev tun.Device
		dev, err = tun.CreateTUN(name, mtu)
		devs = []tun.Device{dev}
	} else {
		devs, err = tun.CreateMultiQueueTUN(name, mtu, lanes)
	}
	if err != nil {
		log.Fatalf("tun %s: %v", name, err)
	}
	if blocking {
		for _, dev := range devs {
			if err := dev.(*tun.NativeTun).SetBlockingReads(true); err != nil {
				log.Fatalf("tun %s: %v", name, err)
			}
		}
	}
	return devs
}

// allowedCPUs returns the CPUs the process may run on.
func allowedCPUs() []int {
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		log.Fatalf("affinity: %v", err)
	}
	var cpus []int
	for cpu := range 1024 {
		if set.IsSet(cpu) {
			cpus = append(cpus, cpu)
		}
	}
	return cpus
}

// pinThread locks the calling goroutine to its thread and, unless cpu is
// negative, pins the thread to cpu.
func pinThread(cpu int) {
	if cpu < 0 {
		return
	}
	runtime.LockOSThread()
	var set unix.CPUSet
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil { // 0: this thread
		log.Fatalf("affinity: %v", err)
	}
}

// cacheBatch is the batch of each goroutine's mem.PoolCache.
const cacheBatch = 128

// forward writes every packet read from src to dst.
func forward(src, dst tun.Device, pool *mem.Pool, cpu int) {
	pinThread(cpu)
	c := pool.NewCache(cacheBatch)
	bufs := make([]mem.Buf, src.BatchSize())
	for {
		n, err := src.Read(c, bufs)
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("read: %v", err) // the packets are dropped
			continue
		}
		if _, err := dst.Write(bufs[:n]); err != nil {
			log.Printf("write: %v", err)
		}
		for i := range bufs[:n] {
			c.Put(bufs[i])
		}
	}
}
