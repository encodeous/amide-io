package mem

import (
	"bytes"
	"sync"
	"testing"
)

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s did not panic", what)
		}
	}()
	f()
}

func TestViewKeepsBlockAllocated(t *testing.T) {
	a := newArena(t, 1024, 1)
	b, _ := a.Alloc()
	copy(b.Bytes(), "hello, world")
	v := b.View(7, 5)
	a.Free(b)
	if a.Available() != 0 {
		t.Fatal("block returned to the arena while a view holds it")
	}
	if string(v.Bytes()) != "world" {
		t.Fatalf("view holds %q", v.Bytes())
	}
	v.Release()
	if a.Available() != 1 {
		t.Fatal("block not returned after its last view was released")
	}
}

func TestViewIsCappedToItsRange(t *testing.T) {
	a := newArena(t, 128, 1)
	b, _ := a.Alloc()
	defer a.Free(b)
	first, second := b.View(0, 8), b.View(8, 8)
	defer first.Release()
	defer second.Release()
	copy(second.Bytes(), "neighbor")
	p := append(first.Bytes(), "overflow"...) // must not write into second
	_ = p
	if string(second.Bytes()) != "neighbor" {
		t.Fatalf("appending to a view overwrote the next view: %q", second.Bytes())
	}
}

func TestSubView(t *testing.T) {
	a := newArena(t, 64, 1)
	b, _ := a.Alloc()
	copy(b.Bytes(), "abcdefgh")
	v := b.View(2, 6)
	w := v.View(1, 3)
	a.Free(b)
	v.Release()
	if string(w.Bytes()) != "def" {
		t.Fatalf("sub-view holds %q", w.Bytes())
	}
	if a.Available() != 0 {
		t.Fatal("block returned while a sub-view holds it")
	}
	w.Release()
	if a.Available() != 1 {
		t.Fatal("block not returned")
	}
}

func TestViewChecksRange(t *testing.T) {
	a := newArena(t, 64, 1)
	b, _ := a.Alloc()
	defer a.Free(b)
	mustPanic(t, "view past the block", func() { b.View(60, 8) })
	mustPanic(t, "negative view", func() { b.View(-1, 4) })
	v := b.View(0, 16)
	defer v.Release()
	mustPanic(t, "sub-view past the view", func() { v.View(8, 9) })
}

// Releasing more references than were taken is only detected once the count
// would drop below zero.
func TestOverReleasePanics(t *testing.T) {
	a := newArena(t, 64, 2)
	b, _ := a.Alloc()
	v := b.View(0, 8)
	v.Release()
	a.Free(b)
	mustPanic(t, "releasing a view of a freed block", func() { v.Release() })
}

func TestViewOfFreedBlockPanics(t *testing.T) {
	a := newArena(t, 64, 2)
	b, _ := a.Alloc()
	a.Free(b)
	mustPanic(t, "view of a freed block", func() { b.View(0, 8) })
}

// A handle kept after its block was freed and handed to a new owner must not
// reach the new owner's memory.
func TestStaleHandlesPanicAfterReuse(t *testing.T) {
	a := newArena(t, 64, 1)
	old, _ := a.Alloc()
	v := old.View(0, 8)
	v.Release()
	a.Free(old)
	cur, _ := a.Alloc() // the same block, now owned by someone else
	if cur.Index() != old.Index() {
		t.Fatal("expected the block to be reused")
	}
	mustPanic(t, "stale Bytes", func() { old.Bytes() })
	mustPanic(t, "stale Free", func() { a.Free(old) })
	mustPanic(t, "stale View", func() { old.View(0, 8) })
	mustPanic(t, "stale view Bytes", func() { v.Bytes() })
	mustPanic(t, "stale view Release", func() { v.Release() })
	copy(cur.Bytes(), "intact") // the new owner is unaffected
	a.Free(cur)
}

func TestLeaksListsReferencedBlocks(t *testing.T) {
	a := newArena(t, 64, 4)
	c := a.NewCache(2)
	held, _ := c.Alloc() // the cache also holds a free block, which is not a leak
	v := held.View(0, 8)
	if leaks := a.Leaks(); len(leaks) != 1 || leaks[0].Index != held.Index() || leaks[0].Refs != 2 {
		t.Fatalf("leaks: %v", leaks)
	}
	c.Free(held)
	v.ReleaseTo(c)
	if leaks := a.Leaks(); len(leaks) != 0 {
		t.Fatalf("leaks after release: %v", leaks)
	}
	c.Release()
}

func TestReleaseToCache(t *testing.T) {
	a := newArena(t, 64, 8)
	c := a.NewCache(4)
	b, _ := a.Alloc()
	v := b.View(0, 8)
	a.Free(b)
	v.ReleaseTo(c)
	if c.Held() != 1 {
		t.Fatalf("cache holds %d, want the released block", c.Held())
	}
	c.Release()
}

// One GRO-style read split into views that are released concurrently returns
// the block exactly once.
func TestViewsReleasedAcrossGoroutines(t *testing.T) {
	const (
		segments = 64
		rounds   = 2000
	)
	a := newArena(t, 64*1024, 4)
	for range rounds {
		b, ok := a.Alloc()
		if !ok {
			t.Fatal("alloc failed: a block leaked")
		}
		views := make([]View, segments)
		size := a.BlockSize() / segments
		for i := range views {
			views[i] = b.View(i*size, size)
			copy(views[i].Bytes(), bytes.Repeat([]byte{byte(i)}, size))
		}
		a.Free(b)
		var wg sync.WaitGroup
		for i, v := range views {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if v.Bytes()[0] != byte(i) || v.Bytes()[size-1] != byte(i) {
					t.Errorf("view %d has the wrong contents", i)
				}
				v.Release()
			}()
		}
		wg.Wait()
		if a.Available() != a.Blocks() {
			t.Fatalf("available %d of %d after releasing every view", a.Available(), a.Blocks())
		}
	}
}

// Many goroutines allocating at once: the arena's lock against per-goroutine
// caches.
func BenchmarkParallelArena(b *testing.B) {
	a, err := NewArena(2048, 4096)
	if err != nil {
		b.Fatal(err)
	}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			blk, _ := a.Alloc()
			blk.Bytes()[0] = 1
			a.Free(blk)
		}
	})
	_ = a.Close()
}

func BenchmarkParallelCache(b *testing.B) {
	a, err := NewArena(2048, 4096)
	if err != nil {
		b.Fatal(err)
	}
	b.RunParallel(func(pb *testing.PB) {
		c := a.NewCache(64)
		for pb.Next() {
			blk, _ := c.Alloc()
			blk.Bytes()[0] = 1
			c.Free(blk)
		}
		c.Release()
	})
	_ = a.Close()
}

func BenchmarkViewRelease(b *testing.B) {
	a, err := NewArena(65536, 4)
	if err != nil {
		b.Fatal(err)
	}
	blk, _ := a.Alloc()
	b.ReportAllocs()
	for b.Loop() {
		v := blk.View(0, 1500)
		v.Bytes()[0] = 1
		v.Release()
	}
	a.Free(blk)
	_ = a.Close()
}
