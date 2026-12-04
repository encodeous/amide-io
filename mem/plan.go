package mem

import (
	"fmt"
	"slices"
)

// A Plan sizes the classes of a Pool from what its users hold at most: the
// free blocks in their PoolCaches, and the buffers they hold at once. A Pool
// of that size never runs out while each user stays within what it added: a
// cache that finds itself empty holds none of the free blocks, so its arena
// holds at least what the cache needs.
//
// Only goroutines that allocate need a PoolCache. Goroutines that only free
// buffers others allocated should free them with Pool.PutBatch, which holds
// nothing, rather than a PoolCache, which would hold blocks unplanned.
type Plan struct {
	cfg    PoolConfig
	counts []int
}

// NewPlan returns an empty Plan for a Pool of cfg, whose classes' Counts are
// ignored.
func NewPlan(cfg PoolConfig) *Plan {
	cfg.Classes = slices.Clone(cfg.Classes)
	slices.SortFunc(cfg.Classes, func(a, b Class) int { return a.Size - b.Size })
	return &Plan{cfg: cfg, counts: make([]int, len(cfg.Classes))}
}

// Caches adds n PoolCaches of batch, each holding at most 2*ClassBatch free
// blocks of every class.
func (p *Plan) Caches(n, batch int) {
	for i := range p.counts {
		p.counts[i] += n * 2 * classBatch(p.cfg.Classes, i, batch)
	}
}

// Buffers adds n buffers held at once, for packets of up to size bytes. As
// smaller packets take smaller classes, it adds n to every class up to the
// one for size, so that the n fit however their sizes are mixed. Buffers
// split from one block count as one. It panics if no class has room for size.
func (p *Plan) Buffers(n, size int) {
	need := p.cfg.Headroom + size + p.cfg.Tailroom
	for i, c := range p.cfg.Classes {
		p.counts[i] += n
		if c.Size >= need {
			return
		}
	}
	panic(fmt.Sprintf("mem: no class has room for a %d-byte packet", size))
}

// Large adds n blocks of the largest class held at once, as GetLarge takes
// them whatever the size of their packets; udp.ReceiveHolds reports such
// blocks.
func (p *Plan) Large(n int) {
	p.counts[len(p.counts)-1] += n
}

// Counts returns the number of blocks of each class, ascending by size.
func (p *Plan) Counts() []int { return slices.Clone(p.counts) }

// NewPool returns a Pool with the planned number of blocks in each class.
func (p *Plan) NewPool() (*Pool, error) {
	cfg := p.cfg
	cfg.Classes = slices.Clone(p.cfg.Classes)
	for i := range cfg.Classes {
		if p.counts[i] == 0 {
			return nil, fmt.Errorf("%w: no blocks planned for the class of %d bytes", ErrInvalidSize, cfg.Classes[i].Size)
		}
		cfg.Classes[i].Count = p.counts[i]
	}
	return NewPool(cfg)
}
