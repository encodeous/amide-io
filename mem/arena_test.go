package mem

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func newArena(t *testing.T, blockSize, count int) *Arena {
	t.Helper()
	a, err := NewArena(blockSize, count)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Errorf("close: %v", err)
		}
	})
	return a
}

func TestNewArenaRejectsInvalidSizes(t *testing.T) {
	const maxInt = int(^uint(0) >> 1)
	for _, c := range []struct{ size, count int }{
		{0, 1}, {1, 0}, {-1, 1}, {1, -1},
		{MaxBlockSize + 1, 1},                   // block too large
		{MaxBlockSize, maxInt/MaxBlockSize + 1}, // total size overflows
	} {
		if _, err := NewArena(c.size, c.count); !errors.Is(err, ErrInvalidSize) {
			t.Errorf("NewArena(%d, %d) = %v, want ErrInvalidSize", c.size, c.count, err)
		}
	}
}

func TestArenaRoundsBlocksToCacheLines(t *testing.T) {
	a := newArena(t, 1500, 3)
	if a.BlockSize() != 1536 {
		t.Fatalf("block size %d, want 1536", a.BlockSize())
	}
	var blocks []Block
	for range 3 {
		b, ok := a.Alloc()
		if !ok {
			t.Fatal("alloc failed")
		}
		if n := len(b.Bytes()); n != 1536 {
			t.Fatalf("block length %d", n)
		}
		blocks = append(blocks, b)
	}
	for _, b := range blocks {
		a.Free(b)
	}
}

func TestArenaHandsOutDistinctBlocksUntilEmpty(t *testing.T) {
	const count = 100
	a := newArena(t, 2048, count)
	var blocks []Block
	for i := range count {
		b, ok := a.Alloc()
		if !ok {
			t.Fatalf("alloc %d failed", i)
		}
		p := b.Bytes()
		for j := range p {
			p[j] = byte(i)
		}
		blocks = append(blocks, b)
	}
	if _, ok := a.Alloc(); ok {
		t.Fatal("alloc succeeded past the arena's size")
	}
	for i, b := range blocks {
		if !bytes.Equal(b.Bytes(), bytes.Repeat([]byte{byte(i)}, a.BlockSize())) {
			t.Fatalf("block %d was overwritten by another block", i)
		}
	}
	for _, b := range blocks {
		a.Free(b)
	}
	if a.Available() != count {
		t.Fatalf("available %d, want %d", a.Available(), count)
	}
	b, ok := a.Alloc()
	if !ok {
		t.Fatal("alloc after free failed")
	}
	a.Free(b)
}

func TestArenaDoesNotZeroBlocks(t *testing.T) {
	if debugBuild {
		t.Skip("the debug build poisons freed blocks")
	}
	a := newArena(t, 64, 1)
	b, _ := a.Alloc()
	copy(b.Bytes(), "hello")
	a.Free(b)
	b, _ = a.Alloc()
	if string(b.Bytes()[:5]) != "hello" {
		t.Fatalf("block was cleared: %q", b.Bytes()[:5])
	}
	a.Free(b)
}

func TestArenaCloseNeedsEveryBlock(t *testing.T) {
	a, err := NewArena(64, 4)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := a.Alloc()
	if err := a.Close(); !errors.Is(err, ErrBlocksInUse) {
		t.Fatalf("close with a block in use: %v", err)
	}
	b.Bytes()[0] = 1 // still mapped
	a.Free(b)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("second close: %v", err)
	}
	if _, ok := a.Alloc(); ok {
		t.Fatal("alloc after close succeeded")
	}
}

func TestFreeRejectsForeignBlocks(t *testing.T) {
	a := newArena(t, 64, 1)
	other := newArena(t, 64, 1)
	b, _ := other.Alloc()
	defer other.Free(b)
	defer func() {
		if recover() == nil {
			t.Fatal("freeing another arena's block did not panic")
		}
	}()
	a.Free(b)
}

func TestCacheMovesBlocksInBatches(t *testing.T) {
	a := newArena(t, 64, 64)
	c := a.NewCache(8)
	b, ok := c.Alloc()
	if !ok {
		t.Fatal("alloc failed")
	}
	if a.Available() != 56 || c.Held() != 7 {
		t.Fatalf("after one alloc: arena %d, cache %d", a.Available(), c.Held())
	}
	c.Free(b)
	var blocks []Block
	for range 20 {
		b, ok := a.Alloc()
		if !ok {
			t.Fatal("arena alloc failed")
		}
		blocks = append(blocks, b)
	}
	for _, b := range blocks {
		c.Free(b) // spills in batches once the cache holds 16
	}
	if c.Held() > 16 {
		t.Fatalf("cache holds %d, more than 2×batch", c.Held())
	}
	if a.Available()+c.Held() != 64 {
		t.Fatalf("blocks lost: arena %d + cache %d", a.Available(), c.Held())
	}
	c.Release()
	if a.Available() != 64 || c.Held() != 0 {
		t.Fatalf("after release: arena %d, cache %d", a.Available(), c.Held())
	}
}

func TestCachesAcrossGoroutines(t *testing.T) {
	const (
		count   = 256
		rounds  = 20000
		workers = 4
	)
	a := newArena(t, 128, count)
	ch := make(chan Block, count)
	var producers, consumers sync.WaitGroup
	for w := range workers {
		producers.Add(1)
		go func() {
			defer producers.Done()
			c := a.NewCache(16)
			defer c.Release()
			for i := 0; i < rounds; {
				b, ok := c.Alloc()
				if !ok {
					continue // all blocks are in flight; retry
				}
				// stamp the block with its producer, checked by the consumer
				p := b.Bytes()
				p[0], p[1] = byte(w), byte(i)
				ch <- b
				i++
			}
		}()
	}
	for range workers {
		consumers.Add(1)
		go func() {
			defer consumers.Done()
			c := a.NewCache(16)
			defer c.Release()
			for b := range ch {
				p := b.Bytes()
				if p[0] >= workers {
					t.Errorf("block %d has a corrupt stamp %d", b.Index(), p[0])
				}
				c.Free(b)
			}
		}()
	}
	producers.Wait()
	close(ch)
	consumers.Wait()
	if a.Available() != count {
		t.Fatalf("available %d, want %d", a.Available(), count)
	}
}

func BenchmarkCacheAllocFree(b *testing.B) {
	a, err := NewArena(2048, 1024)
	if err != nil {
		b.Fatal(err)
	}
	c := a.NewCache(64)
	b.ReportAllocs()
	for b.Loop() {
		blk, _ := c.Alloc()
		blk.Bytes()[0] = 1
		c.Free(blk)
	}
	c.Release()
	_ = a.Close()
}

func BenchmarkArenaAllocFree(b *testing.B) {
	a, err := NewArena(2048, 1024)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		blk, _ := a.Alloc()
		blk.Bytes()[0] = 1
		a.Free(blk)
	}
	_ = a.Close()
}

func BenchmarkSyncPool(b *testing.B) {
	pool := sync.Pool{New: func() any { buf := make([]byte, 2048); return &buf }}
	b.ReportAllocs()
	for b.Loop() {
		buf := pool.Get().(*[]byte)
		(*buf)[0] = 1
		pool.Put(buf)
	}
}

func BenchmarkMake(b *testing.B) {
	b.ReportAllocs()
	var sink []byte
	for b.Loop() {
		sink = make([]byte, 2048)
		sink[0] = 1
	}
	_ = sink
}

// A cache holds at most a quarter of its arena, so one goroutine's cache
// cannot starve another's, as a cache asked for 64 of 64 blocks once did.
func TestCacheCannotHoardArena(t *testing.T) {
	a := newArena(t, 64, 64)
	c1, c2 := a.NewCache(64), a.NewCache(64)
	b, ok := c1.Alloc()
	if !ok {
		t.Fatal("first cache: no block")
	}
	c1.Free(b)
	if c1.Held() > a.Blocks()/4 {
		t.Fatalf("a cache holds %d of %d blocks", c1.Held(), a.Blocks())
	}
	b2, ok := c2.Alloc()
	if !ok {
		t.Fatal("second cache starved")
	}
	c2.Free(b2)
	c1.Release()
	c2.Release()
}
