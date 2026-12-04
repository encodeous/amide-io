package tun

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/encodeous/amide-io/mem"
)

// TestCloseWakesRead checks that Close wakes a read waiting on an idle device,
// in Go's poller or in poll(2), and that reads after Close fail at once. It
// needs to create TUN devices, so it runs only as root.
func TestCloseWakesRead(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create TUN devices")
	}
	p, err := mem.NewPool(mem.PoolConfig{Classes: []mem.Class{{Size: 2048, Count: 256}, {Size: 1 << 16, Count: 8}}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	name := fmt.Sprintf("amtest%d", os.Getpid()%10000)
	single, err := CreateTUN(name, 1420)
	if err != nil {
		t.Fatal(err)
	}
	multi, err := CreateMultiQueueTUN(name+"m", 1420, 3)
	if err != nil {
		single.Close()
		t.Fatal(err)
	}
	for i, dev := range append([]Device{single}, multi...) {
		// the poller and blocking reads, alternately
		if err := dev.(*NativeTun).SetBlockingReads(i%2 == 0); err != nil {
			t.Fatal(err)
		}
		c := p.NewCache(16)
		bufs := make([]mem.Buf, dev.BatchSize())
		done := make(chan error, 1)
		go func() {
			_, err := dev.Read(c, bufs)
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("device %d: read returned %v on an idle device", i, err)
		case <-time.After(100 * time.Millisecond):
		}
		if err := dev.Close(); err != nil {
			t.Fatalf("device %d: close: %v", i, err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, os.ErrClosed) {
				t.Fatalf("device %d: read after close: %v, want os.ErrClosed", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("device %d: close did not wake the read", i)
		}
		if _, err := dev.Read(c, bufs); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("device %d: read on a closed device: %v, want os.ErrClosed", i, err)
		}
	}
}
