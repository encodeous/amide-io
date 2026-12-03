// Package mem implements packet buffer memory that is not managed by the Go
// runtime.
//
// Memory handed out by this package is not tracked by the garbage collector.
// A Block must not be used after it is freed, and Go pointers must never be
// stored in it. Using a Block or View after its block was freed panics, but a
// slice returned by Bytes cannot be checked. Build with -tags amide_debug to
// also poison freed memory.
package mem

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

var (
	ErrClosed       = errors.New("mem: arena closed")
	ErrBlocksInUse  = errors.New("mem: arena has blocks in use")
	ErrInvalidSize  = errors.New("mem: invalid arena size")
	ErrNoBuffer     = errors.New("mem: no buffer available")
	errForeignBlock = "mem: block belongs to another arena"
	errFreedBlock   = "mem: view of a freed block"
	errOverReleased = "mem: block released more times than referenced"
	errStale        = "mem: use of a freed block"
)

// blockAlign is the alignment of every block, the size of a cache line.
const blockAlign = 64

// MaxBlockSize is the largest block size of an Arena.
const MaxBlockSize = 1 << 20

// An Arena is a fixed region of memory divided into equal-size blocks. The
// region is reserved once, outside the Go heap where the platform allows, and
// is never zeroed or returned to the system until Close.
//
// An Arena is safe for concurrent use.
type Arena struct {
	region    []byte
	blockSize int
	blocks    uint32
	release   func() error

	// state of each block: its generation in the high 32 bits, incremented
	// each time the block is freed, and its references in the low 32 bits,
	// 0 while free. Keeping both in one word lets a handle check its
	// generation and change the references in one atomic step.
	state []atomic.Uint64

	mu     sync.Mutex
	free   []uint32 // stack of free block indices
	closed bool

	debug debugState
}

// NewArena reserves count blocks of at least blockSize bytes. The block size
// is rounded up to a multiple of 64 bytes, so that every block is cache-line
// aligned.
func NewArena(blockSize, count int) (*Arena, error) {
	if blockSize <= 0 || blockSize > MaxBlockSize || count <= 0 || int64(count) > 1<<31 {
		return nil, ErrInvalidSize
	}
	blockSize = (blockSize + blockAlign - 1) &^ (blockAlign - 1)
	size := blockSize * count
	if size/count != blockSize {
		return nil, ErrInvalidSize
	}
	page := os.Getpagesize()
	size = (size + page - 1) &^ (page - 1)
	region, release, err := reserve(size)
	if err != nil {
		return nil, fmt.Errorf("mem: reserve %d bytes: %w", size, err)
	}
	a := &Arena{region: region, blockSize: blockSize, blocks: uint32(count), release: release}
	a.state = make([]atomic.Uint64, count)
	a.free = make([]uint32, count)
	// low indices are handed out first, so that a lightly used arena touches
	// few pages
	for i := range a.free {
		a.free[i] = uint32(count - 1 - i)
	}
	a.debug.init(count)
	return a, nil
}

// BlockSize returns the size of every block in bytes.
func (a *Arena) BlockSize() int { return a.blockSize }

// Blocks returns the number of blocks in the arena.
func (a *Arena) Blocks() int { return int(a.blocks) }

// Available returns the number of free blocks held by the arena. Blocks held
// by a Cache are not included.
func (a *Arena) Available() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.free)
}

// Alloc returns a free block, or false if the arena is empty. The contents of
// the block are not cleared.
func (a *Arena) Alloc() (Block, bool) {
	a.mu.Lock()
	n := len(a.free)
	if n == 0 || a.closed {
		a.mu.Unlock()
		return Block{}, false
	}
	idx := a.free[n-1]
	a.free = a.free[:n-1]
	a.mu.Unlock()
	return a.hand(idx), true
}

// hand gives out a block taken from a free list, holding one reference.
func (a *Arena) hand(idx uint32) Block {
	gen := uint32(a.state[idx].Load() >> 32)
	a.state[idx].Store(uint64(gen)<<32 | 1)
	a.debug.allocated(a, idx)
	return Block{arena: a, index: idx, gen: gen}
}

// check panics if a handle of generation gen outlived its block.
func (a *Arena) check(idx, gen uint32) {
	if uint32(a.state[idx].Load()>>32) != gen {
		panic(errStale)
	}
}

// refs returns the number of references to a block.
func (a *Arena) refs(idx uint32) uint32 {
	return uint32(a.state[idx].Load())
}

// retire records that a block with no references left was freed.
func (a *Arena) retire(idx uint32) {
	a.debug.freed(a, idx)
}

// Free releases the reference to b held by its owner. The block returns to
// the arena once every View of it is released as well. b must not be used
// afterwards.
func (a *Arena) Free(b Block) {
	if b.arena != a {
		panic(errForeignBlock)
	}
	if a.unref(b.index, b.gen) {
		a.put(b.index)
	}
}

// put returns a block with no references left to the arena.
func (a *Arena) put(idx uint32) {
	a.retire(idx)
	a.mu.Lock()
	a.free = append(a.free, idx)
	a.mu.Unlock()
}

// ref takes another reference to a block, through a handle of generation gen.
func (a *Arena) ref(idx, gen uint32) {
	s := &a.state[idx]
	for {
		st := s.Load()
		switch {
		case uint32(st>>32) != gen:
			panic(errStale)
		case uint32(st) == 0:
			panic(errFreedBlock)
		case uint32(st) == 1<<32-1:
			panic("mem: too many references to a block")
		}
		if s.CompareAndSwap(st, st+1) {
			break
		}
	}
	a.debug.viewed(a, idx)
}

// unref releases a reference to a block, through a handle of generation gen,
// and reports whether it was the last. Releasing the last reference also
// increments the generation, in the same step, so that no handle to the block
// can be used once it is free.
func (a *Arena) unref(idx, gen uint32) bool {
	s := &a.state[idx]
	for {
		st := s.Load()
		if uint32(st>>32) != gen {
			panic(errStale)
		}
		refs := uint32(st)
		if refs == 0 {
			panic(errOverReleased)
		}
		next := st - 1
		if refs == 1 {
			next = uint64(gen+1) << 32
		}
		if s.CompareAndSwap(st, next) {
			return refs == 1
		}
	}
}

// take appends up to n free block indices to dst.
func (a *Arena) take(dst []uint32, n int) []uint32 {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return dst
	}
	n = min(n, len(a.free))
	dst = append(dst, a.free[len(a.free)-n:]...)
	a.free = a.free[:len(a.free)-n]
	a.mu.Unlock()
	return dst
}

// give returns free block indices to the arena.
func (a *Arena) give(idx []uint32) {
	a.mu.Lock()
	a.free = append(a.free, idx...)
	a.mu.Unlock()
}

// Close returns the region to the system. Every block, including those held by
// a Cache, must have been returned to the arena; otherwise Close returns
// ErrBlocksInUse and keeps the region, so that outstanding blocks stay valid.
// With -tags amide_debug, the error describes where the leaked blocks were
// allocated and viewed; see Leaks.
func (a *Arena) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if len(a.free) != int(a.blocks) {
		return fmt.Errorf("%w: %d of %d%s", ErrBlocksInUse, int(a.blocks)-len(a.free), a.blocks, a.leakSummary())
	}
	a.closed = true
	a.free = nil
	a.region = nil // release holds its own reference
	return a.release()
}

// A Block is one block of an Arena, held by its owner. The owner must free it
// exactly once; Views of the block keep it allocated until they are released.
type Block struct {
	arena *Arena
	index uint32
	gen   uint32
}

// Bytes returns the memory of the block, BlockSize bytes long.
func (b Block) Bytes() []byte {
	b.arena.check(b.index, b.gen)
	size := b.arena.blockSize
	off := int(b.index) * size
	return b.arena.region[off : off+size : off+size]
}

// Index returns the index of the block within its arena.
func (b Block) Index() uint32 { return b.index }

// Arena returns the arena the block belongs to, or nil for the zero Block.
func (b Block) Arena() *Arena { return b.arena }

// Valid reports whether b refers to a block.
func (b Block) Valid() bool { return b.arena != nil }
