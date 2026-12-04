package mem

import (
	"math/rand"
	"testing"
)

// A planned Pool never runs out while its users stay within the plan, however
// blocks move between caches: here allocated by some caches, freed into
// others or with PutBatch, in random order.
func TestPlanNeverRunsOut(t *testing.T) {
	const caches, batch, held = 5, 16, 300
	plan := NewPlan(PoolConfig{Headroom: 16, Classes: []Class{{Size: 1 << 16}, {Size: 2048}}})
	plan.Caches(caches, batch)
	plan.Buffers(held, 1400)
	plan.Buffers(4, 60000)
	p, err := plan.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var cs []*PoolCache
	for range caches {
		cs = append(cs, p.NewCache(batch))
	}
	rng := rand.New(rand.NewSource(1))
	var small, large []Buf
	for step := range 200000 {
		c := cs[rng.Intn(len(cs))]
		switch {
		case len(small) < held && rng.Intn(2) == 0:
			b, ok := c.Get(1 + rng.Intn(1400))
			if !ok {
				t.Fatalf("step %d: a small buffer was not available, with %d of %d held", step, len(small), held)
			}
			small = append(small, b)
		case len(large) < 4 && rng.Intn(8) == 0:
			b, ok := c.Get(60000)
			if !ok {
				t.Fatalf("step %d: a large buffer was not available, with %d of 4 held", step, len(large))
			}
			large = append(large, b)
		case len(small) > 0:
			// free a run of buffers, into another cache or in bulk
			n := 1 + rng.Intn(min(len(small), 32))
			run := small[len(small)-n:]
			if rng.Intn(3) == 0 {
				p.PutBatch(run)
			} else {
				for _, b := range run {
					cs[rng.Intn(len(cs))].Put(b)
				}
			}
			small = small[:len(small)-n]
			if len(large) > 0 && rng.Intn(4) == 0 {
				cs[rng.Intn(len(cs))].Put(large[len(large)-1])
				large = large[:len(large)-1]
			}
		}
	}
	p.PutBatch(small)
	p.PutBatch(large)
	for _, c := range cs {
		c.Release()
	}
}

// The worst case of a plan: every cache but one holds all the free blocks it
// can, and the users hold, allocated through the one, all the buffers they
// said they would. A planned Pool has enough for that, with one cache's blocks
// to spare.
func TestPlanWorstCase(t *testing.T) {
	const caches, batch, held = 4, 16, 100
	plan := NewPlan(PoolConfig{Classes: []Class{{Size: 2048}, {Size: 1 << 16}}})
	plan.Caches(caches, batch)
	plan.Buffers(held, 1400)
	p, err := plan.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cs := []*PoolCache{p.NewCache(batch)} // the one that allocates
	for range caches - 1 {
		c := p.NewCache(batch)
		// fill the cache with free blocks: take two batches, and free them
		var bufs []Buf
		for range 2 * batch {
			b, ok := c.Get(100)
			if !ok {
				t.Fatal("filling caches: no buffer")
			}
			bufs = append(bufs, b)
		}
		for _, b := range bufs {
			c.Put(b)
		}
		cs = append(cs, c)
	}
	var bufs []Buf
	for i := range held {
		b, ok := cs[0].Get(100)
		if !ok {
			t.Fatalf("buffer %d of %d planned was not available", i, held)
		}
		bufs = append(bufs, b)
	}
	p.PutBatch(bufs)
	for _, c := range cs {
		c.Release()
	}
}

// PutBatch returns the blocks it frees to their arenas, a block shared by
// split buffers only with the last of them, and panics on a foreign buffer.
func TestPutBatch(t *testing.T) {
	p, err := NewPool(PoolConfig{Classes: []Class{{Size: 2048, Count: 200}, {Size: 1 << 16, Count: 4}}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var bufs []Buf
	for range 150 { // more than PutBatch frees per lock
		b, _ := p.Get(100)
		bufs = append(bufs, b)
	}
	big, _ := p.Get(50000)
	half := big.Split(0, 1000)
	bufs = append(bufs, big)
	p.PutBatch(bufs)
	if got := p.Arenas()[0].Available(); got != 200 {
		t.Fatalf("small arena has %d free blocks, want 200", got)
	}
	if got := p.Arenas()[1].Available(); got != 3 {
		t.Fatalf("large arena has %d free blocks while a split is held, want 3", got)
	}
	p.PutBatch([]Buf{half})
	if got := p.Arenas()[1].Available(); got != 4 {
		t.Fatalf("large arena has %d free blocks, want 4", got)
	}

	other, err := NewPool(PoolConfig{Classes: []Class{{Size: 2048, Count: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	foreign, _ := other.Get(10)
	defer func() {
		if recover() == nil {
			t.Fatal("PutBatch accepted a buffer of another pool")
		}
	}()
	p.PutBatch([]Buf{foreign})
}

// A cache moves about as many bytes of each class per batch.
func TestClassBatch(t *testing.T) {
	p, err := NewPool(PoolConfig{Classes: []Class{{Size: 1 << 16, Count: 8}, {Size: 2048, Count: 8}}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := p.ClassBatch(0, 128); got != 128 {
		t.Errorf("smallest class: batch %d, want 128", got)
	}
	if got := p.ClassBatch(1, 128); got != 4 {
		t.Errorf("64 KiB class: batch %d, want 4", got)
	}
	if got := p.ClassBatch(1, 8); got != 1 {
		t.Errorf("64 KiB class, batch 8: %d, want 1", got)
	}
}
