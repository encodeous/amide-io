package mem

// A Cache allocates and frees blocks for one goroutine without locking. It
// moves blocks to and from its Arena in batches, so the arena's lock is taken
// once per batch rather than once per block.
//
// A Cache must not be used concurrently. Blocks may be freed into a different
// Cache of the same Arena than the one they were allocated from.
type Cache struct {
	arena *Arena
	batch int
	free  []uint32
}

// NewCache returns a Cache that moves batch blocks at a time to and from the
// arena. The cache holds at most 2*batch free blocks. batch is limited to an
// eighth of the arena, so that a cache holds at most a quarter of it and
// cannot take blocks that other caches need.
func (a *Arena) NewCache(batch int) *Cache {
	batch = max(1, min(batch, a.Blocks()/8))
	return &Cache{arena: a, batch: batch, free: make([]uint32, 0, 2*batch)}
}

// Alloc returns a free block, or false if both the cache and its arena are
// empty. The contents of the block are not cleared.
func (c *Cache) Alloc() (Block, bool) {
	if len(c.free) == 0 {
		c.free = c.arena.take(c.free, c.batch)
		if len(c.free) == 0 {
			return Block{}, false
		}
	}
	idx := c.free[len(c.free)-1]
	c.free = c.free[:len(c.free)-1]
	return c.arena.hand(idx), true
}

// Free releases the reference to b held by its owner, returning the block to
// the cache once every View of it is released as well. b must not be used
// afterwards.
func (c *Cache) Free(b Block) {
	if b.arena != c.arena {
		panic(errForeignBlock)
	}
	if c.arena.unref(b.index, b.gen) {
		c.put(b.index)
	}
}

// put takes back a block with no references left.
func (c *Cache) put(idx uint32) {
	c.arena.retire(idx)
	if len(c.free) == cap(c.free) {
		// return the older half to the arena, keeping the recently freed
		// blocks, which are more likely to be in cache
		c.arena.give(c.free[:c.batch])
		n := copy(c.free, c.free[c.batch:])
		c.free = c.free[:n]
	}
	c.free = append(c.free, idx)
}

// Release returns every free block held by the cache to its arena. The cache
// remains usable.
func (c *Cache) Release() {
	if len(c.free) != 0 {
		c.arena.give(c.free)
		c.free = c.free[:0]
	}
}

// Held returns the number of free blocks held by the cache.
func (c *Cache) Held() int { return len(c.free) }
