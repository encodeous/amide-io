package mem

import (
	"sync"
	"testing"
)

// Comparisons with sync.Pool, the usual way to reuse packet buffers in Go.

const benchBufSize = 2048

func newBenchPool() *sync.Pool {
	return &sync.Pool{New: func() any { b := make([]byte, benchBufSize); return &b }}
}

func BenchmarkPoolParallel(b *testing.B) {
	pool := newBenchPool()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			buf := pool.Get().(*[]byte)
			(*buf)[0] = 1
			pool.Put(buf)
		}
	})
}

// crossBatch is the number of buffers a producer hands to the consumer at a
// time, as a receive loop hands a batch of packets to a sender.
const crossBatch = 64

// Buffers allocated on one goroutine and freed on another, a batch at a time:
// the shape of a packet path from a receive loop to a send loop.
func BenchmarkCacheCrossGoroutine(b *testing.B) {
	a, err := NewArena(benchBufSize, 4*crossBatch*8)
	if err != nil {
		b.Fatal(err)
	}
	batches := make(chan []Block, 4)
	empty := make(chan []Block, 8)
	for range 8 {
		empty <- make([]Block, 0, crossBatch)
	}
	done := make(chan struct{})
	go func() {
		c := a.NewCache(crossBatch)
		for batch := range batches {
			for _, blk := range batch {
				c.Free(blk)
			}
			empty <- batch[:0]
		}
		c.Release()
		close(done)
	}()
	c := a.NewCache(crossBatch)
	b.ResetTimer()
	for i := 0; i < b.N; i += crossBatch {
		batch := <-empty
		for range crossBatch {
			blk, ok := c.Alloc()
			for !ok {
				blk, ok = c.Alloc()
			}
			blk.Bytes()[0] = 1
			batch = append(batch, blk)
		}
		batches <- batch
	}
	close(batches)
	<-done
	b.StopTimer()
	c.Release()
	_ = a.Close()
}

func BenchmarkPoolCrossGoroutine(b *testing.B) {
	pool := newBenchPool()
	batches := make(chan []*[]byte, 4)
	empty := make(chan []*[]byte, 8)
	for range 8 {
		empty <- make([]*[]byte, 0, crossBatch)
	}
	done := make(chan struct{})
	go func() {
		for batch := range batches {
			for _, buf := range batch {
				pool.Put(buf)
			}
			empty <- batch[:0]
		}
		close(done)
	}()
	b.ResetTimer()
	for i := 0; i < b.N; i += crossBatch {
		batch := <-empty
		for range crossBatch {
			buf := pool.Get().(*[]byte)
			(*buf)[0] = 1
			batch = append(batch, buf)
		}
		batches <- batch
	}
	close(batches)
	<-done
}
