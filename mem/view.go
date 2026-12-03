package mem

// A View is a range of a Block that holds its own reference to the block. The
// block stays allocated until its owner frees it and every View of it is
// released, so the views of one block can be passed to different goroutines
// and released independently.
//
// Views of the same block may be adjacent. Writes must stay within a view's
// own range: Bytes is capped to the range, so appending to it reallocates
// instead of overwriting the next view.
type View struct {
	arena *Arena
	index uint32
	gen   uint32
	off   uint32
	n     uint32
}

// View returns a View of n bytes of b starting at off, taking a reference to
// the block.
func (b Block) View(off, n int) View {
	if off < 0 || n < 0 || off > b.arena.blockSize || n > b.arena.blockSize-off {
		panic("mem: view out of range")
	}
	b.arena.ref(b.index, b.gen)
	return View{arena: b.arena, index: b.index, gen: b.gen, off: uint32(off), n: uint32(n)}
}

// View returns a View of n bytes of v starting at off, taking another
// reference to the block.
func (v View) View(off, n int) View {
	if off < 0 || n < 0 || off > int(v.n) || n > int(v.n)-off {
		panic("mem: view out of range")
	}
	v.arena.ref(v.index, v.gen)
	return View{arena: v.arena, index: v.index, gen: v.gen, off: v.off + uint32(off), n: uint32(n)}
}

// Bytes returns the memory of the view.
func (v View) Bytes() []byte {
	v.arena.check(v.index, v.gen)
	start := int(v.index)*v.arena.blockSize + int(v.off)
	end := start + int(v.n)
	return v.arena.region[start:end:end]
}

// Len returns the length of the view in bytes.
func (v View) Len() int { return int(v.n) }

// Valid reports whether v refers to a block.
func (v View) Valid() bool { return v.arena != nil }

// Release releases the view's reference. If it was the last reference, the
// block returns to the arena. v must not be used afterwards.
func (v View) Release() {
	if v.arena.unref(v.index, v.gen) {
		v.arena.put(v.index)
	}
}

// ReleaseTo is like Release, but returns the block to c, which must belong to
// the same arena.
func (v View) ReleaseTo(c *Cache) {
	if c.arena != v.arena {
		panic(errForeignBlock)
	}
	if v.arena.unref(v.index, v.gen) {
		c.put(v.index)
	}
}
