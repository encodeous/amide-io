package mem

import (
	"errors"
	"fmt"
	"slices"
)

// A Class is one block size of a Pool and the number of blocks of that size.
// Size must be a multiple of 64, the alignment of blocks.
type Class struct {
	Size  int
	Count int
}

// checkClasses reports an error if a class's size is not a multiple of 64.
func checkClasses(classes []Class) error {
	for _, c := range classes {
		if c.Size <= 0 || c.Size%blockAlign != 0 {
			return fmt.Errorf("%w: class of %d bytes is not a multiple of %d", ErrInvalidSize, c.Size, blockAlign)
		}
	}
	return nil
}

// PoolConfig describes a Pool.
type PoolConfig struct {
	// Headroom and Tailroom are kept before and after the packet of every
	// buffer the pool hands out, for headers and trailers added in place.
	// Buffers split from one block have only their own windows.
	Headroom int
	Tailroom int
	// Classes are the block sizes, each backed by its own Arena.
	Classes []Class
}

// A Pool hands out packet buffers from arenas of a few block sizes. A buffer
// comes from the smallest class with room for its packet plus the headroom and
// tailroom. A Pool never grows: when a class is empty, Get fails.
//
// A Pool is safe for concurrent use. A PoolCache gives one goroutine
// lock-free access to it.
type Pool struct {
	cfg    PoolConfig
	arenas []*Arena // ascending block size
}

// NewPool reserves the arenas of cfg.
func NewPool(cfg PoolConfig) (*Pool, error) {
	if cfg.Headroom < 0 || cfg.Tailroom < 0 || len(cfg.Classes) == 0 {
		return nil, ErrInvalidSize
	}
	if err := checkClasses(cfg.Classes); err != nil {
		return nil, err
	}
	cfg.Classes = slices.Clone(cfg.Classes)
	slices.SortFunc(cfg.Classes, func(a, b Class) int { return a.Size - b.Size })
	p := &Pool{cfg: cfg}
	for _, c := range cfg.Classes {
		if c.Size <= cfg.Headroom+cfg.Tailroom {
			p.Close()
			return nil, fmt.Errorf("%w: class of %d bytes has no room for a packet", ErrInvalidSize, c.Size)
		}
		a, err := NewArena(c.Size, c.Count)
		if err != nil {
			p.Close()
			return nil, err
		}
		p.arenas = append(p.arenas, a)
	}
	return p, nil
}

// Headroom returns the headroom of buffers from the pool.
func (p *Pool) Headroom() int { return p.cfg.Headroom }

// Tailroom returns the tailroom of buffers from the pool.
func (p *Pool) Tailroom() int { return p.cfg.Tailroom }

// MaxPacketSize returns the largest packet a buffer from the pool holds.
func (p *Pool) MaxPacketSize() int {
	return p.arenas[len(p.arenas)-1].BlockSize() - p.cfg.Headroom - p.cfg.Tailroom
}

// Arenas returns the pool's arenas, ascending by block size.
func (p *Pool) Arenas() []*Arena { return p.arenas }

// class returns the index of the smallest class with room for a packet of
// size bytes, or -1.
func (p *Pool) class(size int) int {
	if size < 0 || size > p.MaxPacketSize() {
		return -1
	}
	need := p.cfg.Headroom + size + p.cfg.Tailroom
	for i, a := range p.arenas {
		if a.BlockSize() >= need {
			return i
		}
	}
	return -1
}

// Get returns an empty buffer with room for a packet of size bytes, or false
// if no class has room or the class is empty.
func (p *Pool) Get(size int) (Buf, bool) {
	c := p.class(size)
	if c < 0 {
		return Buf{}, false
	}
	b, ok := p.arenas[c].Alloc()
	if !ok {
		return Buf{}, false
	}
	return newBuf(b, p.cfg.Headroom), true
}

// GetLarge returns an empty buffer from the largest class.
func (p *Pool) GetLarge() (Buf, bool) { return p.Get(p.MaxPacketSize()) }

// Copy returns a buffer holding a copy of packet.
func (p *Pool) Copy(packet []byte) (Buf, bool) {
	b, ok := p.Get(len(packet))
	if ok {
		b.SetLen(copy(b.Bytes()[p.cfg.Headroom:], packet))
	}
	return b, ok
}

// Fit is like PoolCache.Fit, with locking: it returns a buffer holding the
// packet of b in the smallest class with room for it, releasing b. b is
// returned as it is if it already owns a whole block of that class; otherwise
// the packet is copied, so that a buffer held for long does not hold a large
// block, or a block shared with other buffers. It returns false, still
// releasing b, if no buffer is available.
func (p *Pool) Fit(b Buf) (Buf, bool) {
	i := p.class(b.Len())
	if i >= 0 && b.arena == p.arenas[i] && b.Cap() == b.arena.blockSize &&
		b.arena.refs(b.index) == 1 &&
		b.Headroom() >= p.cfg.Headroom && b.Tailroom() >= p.cfg.Tailroom {
		return b, true
	}
	out, ok := p.Copy(b.Packet())
	b.Release()
	return out, ok
}

// Close closes the pool's arenas. Every buffer must have been released.
func (p *Pool) Close() error {
	var err error
	for _, a := range p.arenas {
		if cerr := a.Close(); !errors.Is(cerr, ErrClosed) {
			err = errors.Join(err, cerr)
		}
	}
	return err
}

// A PoolCache is a Cache for each class of a Pool, for one goroutine.
type PoolCache struct {
	pool   *Pool
	caches []*Cache
}

// NewCache returns a PoolCache that moves batch blocks of the smallest class at
// a time to and from its arena, and of each larger class as many as hold about
// as many bytes: the cache holds at most 2*ClassBatch(i, batch) free blocks of
// class i.
func (p *Pool) NewCache(batch int) *PoolCache {
	c := &PoolCache{pool: p, caches: make([]*Cache, len(p.arenas))}
	for i, a := range p.arenas {
		c.caches[i] = a.NewCache(classBatch(p.cfg.Classes, i, batch))
	}
	return c
}

// ClassBatch returns the number of blocks of class i, ascending by size, that
// a PoolCache of batch moves at a time.
func (p *Pool) ClassBatch(i, batch int) int { return classBatch(p.cfg.Classes, i, batch) }

// classBatch returns the blocks of classes[i] holding about as many bytes as
// batch blocks of classes[0]. classes is sorted by size.
func classBatch(classes []Class, i, batch int) int {
	return max(1, batch*classes[0].Size/classes[i].Size)
}

// PutBatch releases bufs, returning the blocks freed to their arenas, once per
// arena rather than once per block, and holding none. It is for goroutines
// that free buffers others allocated and allocate none themselves, which a
// PoolCache would leave holding free blocks. bufs must come from p.
func (p *Pool) PutBatch(bufs []Buf) {
	// check every buffer before releasing any
	for _, b := range bufs {
		if !slices.Contains(p.arenas, b.arena) {
			panic(errForeignBlock)
		}
	}
	for _, a := range p.arenas {
		putArena(a, bufs)
	}
}

// putArena releases the buffers of bufs from a, returning the blocks freed to
// it, even if releasing one panics: on a buffer released already, say.
func putArena(a *Arena, bufs []Buf) {
	var idx [64]uint32
	n := 0
	defer func() {
		if n > 0 {
			a.give(idx[:n])
		}
	}()
	for _, b := range bufs {
		if b.arena != a || !a.unref(b.index, b.gen) {
			continue
		}
		a.retire(b.index)
		idx[n] = b.index
		if n++; n == len(idx) {
			a.give(idx[:n])
			n = 0
		}
	}
}

// Get is like Pool.Get, without locking.
func (c *PoolCache) Get(size int) (Buf, bool) {
	i := c.pool.class(size)
	if i < 0 {
		return Buf{}, false
	}
	b, ok := c.caches[i].Alloc()
	if !ok {
		return Buf{}, false
	}
	return newBuf(b, c.pool.cfg.Headroom), true
}

// GetLarge is like Pool.GetLarge, without locking.
func (c *PoolCache) GetLarge() (Buf, bool) { return c.Get(c.pool.MaxPacketSize()) }

// Copy is like Pool.Copy, without locking.
func (c *PoolCache) Copy(packet []byte) (Buf, bool) {
	b, ok := c.Get(len(packet))
	if ok {
		b.SetLen(copy(b.Bytes()[c.pool.cfg.Headroom:], packet))
	}
	return b, ok
}

// Fit returns a buffer holding the packet of b in the smallest class with room
// for it, releasing b. b is returned as it is if it already owns a whole block
// of that class; otherwise the packet is copied, so that a small packet does
// not hold a large block, or a block shared with other buffers. It returns
// false, still releasing b, if no buffer is available.
func (c *PoolCache) Fit(b Buf) (Buf, bool) {
	i := c.pool.class(b.Len())
	if i >= 0 && b.arena == c.pool.arenas[i] && b.Cap() == b.arena.blockSize &&
		b.arena.refs(b.index) == 1 &&
		b.Headroom() >= c.pool.cfg.Headroom && b.Tailroom() >= c.pool.cfg.Tailroom {
		return b, true
	}
	out, ok := c.Copy(b.Packet())
	c.Put(b)
	return out, ok
}

// Put releases b, returning its block to the cache if it was the last
// reference. b must come from the cache's pool.
func (c *PoolCache) Put(b Buf) {
	for _, cache := range c.caches {
		if cache.arena == b.arena {
			if b.arena.unref(b.index, b.gen) {
				cache.put(b.index)
			}
			return
		}
	}
	panic(errForeignBlock)
}

// Release returns the free blocks held by the cache to the pool.
func (c *PoolCache) Release() {
	for _, cache := range c.caches {
		cache.Release()
	}
}
