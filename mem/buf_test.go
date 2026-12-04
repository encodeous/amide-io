package mem

import (
	"bytes"
	"errors"
	"testing"
)

func newPool(t *testing.T) *Pool {
	t.Helper()
	p, err := NewPool(PoolConfig{Headroom: 16, Tailroom: 32, Classes: []Class{{65536, 4}, {2048, 8}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Errorf("close: %v", err)
		}
	})
	return p
}

func TestPoolPicksSmallestClass(t *testing.T) {
	p := newPool(t)
	small, _ := p.Get(1500)
	large, _ := p.Get(2048)
	if small.Cap() != 2048 || large.Cap() != 65536 {
		t.Fatalf("classes: %d and %d", small.Cap(), large.Cap())
	}
	if small.Headroom() != 16 || small.Len() != 0 || small.Tailroom() != 2048-16 {
		t.Fatalf("fresh buffer: headroom %d len %d tailroom %d", small.Headroom(), small.Len(), small.Tailroom())
	}
	if _, ok := p.Get(p.MaxPacketSize() + 1); ok {
		t.Fatal("a packet larger than every class was accepted")
	}
	small.Release()
	large.Release()
}

func TestPoolCopyAndEditInPlace(t *testing.T) {
	p := newPool(t)
	b, ok := p.Copy([]byte("packet"))
	if !ok || string(b.Packet()) != "packet" {
		t.Fatalf("copy: %q", b.Packet())
	}
	// prepend a header in the headroom
	copy(b.Bytes()[b.Headroom()-4:], "hdr:")
	b.SetPacket(b.Headroom()-4, b.Len()+4)
	if string(b.Packet()) != "hdr:packet" {
		t.Fatalf("after prepend: %q", b.Packet())
	}
	b.Release()
}

func TestSizeLimits(t *testing.T) {
	if _, err := NewArena(MaxBlockSize+1, 1); err == nil {
		t.Fatal("NewArena accepted a block larger than MaxBlockSize")
	}
	p := newPool(t)
	const maxInt = int(^uint(0) >> 1)
	for _, size := range []int{-1, p.MaxPacketSize() + 1, maxInt - 10, maxInt} {
		if b, ok := p.Get(size); ok {
			b.Release()
			t.Errorf("Get(%d) returned a %d-byte buffer", size, b.Cap())
		}
	}
	if b, ok := p.Get(p.MaxPacketSize()); !ok {
		t.Error("Get(MaxPacketSize()) failed")
	} else {
		b.Release()
	}
}

func TestPoolRunsDry(t *testing.T) {
	p := newPool(t)
	var bufs []Buf
	for {
		b, ok := p.Get(100)
		if !ok {
			break
		}
		bufs = append(bufs, b)
	}
	if len(bufs) != 8 {
		t.Fatalf("got %d buffers from an 8-block class", len(bufs))
	}
	for _, b := range bufs {
		b.Release()
	}
}

// One large receive split into datagrams, released independently, returns
// its block once.
func TestSplitSharesBlock(t *testing.T) {
	p := newPool(t)
	big, _ := p.GetLarge()
	w := big.Bytes()
	for i := range 4 {
		copy(w[i*100:], bytes.Repeat([]byte{byte('a' + i)}, 100))
	}
	parts := make([]Buf, 4)
	for i := range parts {
		parts[i] = big.Split(i*100, 100)
	}
	big.Release()
	for i, part := range parts {
		if part.Len() != 100 || part.Packet()[0] != byte('a'+i) || part.Cap() != 100 {
			t.Fatalf("part %d: len %d cap %d first %q", i, part.Len(), part.Cap(), part.Packet()[0])
		}
		// a datagram's own header can be dropped by moving the packet
		part.SetPacket(8, 92)
		if part.Headroom() != 8 {
			t.Fatalf("part %d headroom %d", i, part.Headroom())
		}
	}
	large := p.Arenas()[1]
	for i, part := range parts {
		if large.Available() != 3 {
			t.Fatalf("block returned with %d parts still held", len(parts)-i)
		}
		part.Release()
	}
	if large.Available() != 4 {
		t.Fatal("block not returned after the last part")
	}
	mustPanic(t, "split past the window", func() {
		b, _ := p.Get(10)
		defer b.Release()
		b.Split(2000, 100)
	})
}

func TestFit(t *testing.T) {
	p := newPool(t)
	c := p.NewCache(2)
	small := p.Arenas()[0]

	// a small packet in a large block moves to a small one
	big, _ := c.GetLarge()
	big.SetLen(copy(big.Bytes()[big.Headroom():], "datagram"))
	fit, ok := c.Fit(big)
	if !ok || fit.Cap() != small.BlockSize() || string(fit.Packet()) != "datagram" {
		t.Fatalf("fit: ok %v cap %d %q", ok, fit.Cap(), fit.Packet())
	}
	// a buffer that already fits is kept
	kept, _ := c.Fit(fit)
	if kept.index != fit.index || kept.Headroom() != fit.Headroom() {
		t.Fatal("a fitting buffer was copied")
	}
	// a split shares its block, so it is copied out and the block released
	big, _ = c.GetLarge()
	copy(big.Bytes(), "abcdef")
	part := big.Split(2, 3)
	big.Release()
	fit2, _ := c.Fit(part)
	if string(fit2.Packet()) != "cde" {
		t.Fatalf("fit of a split: %q", fit2.Packet())
	}
	c.Put(kept)
	c.Put(fit2)
	c.Release()
	for _, a := range p.Arenas() {
		if a.Available() != a.Blocks() {
			t.Fatalf("arena of %d-byte blocks: %d of %d free", a.BlockSize(), a.Available(), a.Blocks())
		}
	}
}

// Lengths that would overflow offset arithmetic are rejected, not wrapped into
// a window past the block.
func TestSplitRejectsOverflow(t *testing.T) {
	p := newPool(t)
	b, _ := p.Get(10)
	defer b.Release()
	const maxInt = int(^uint(0) >> 1)
	mustPanic(t, "split of MaxInt bytes", func() { b.Split(1, maxInt) })
	mustPanic(t, "split at MaxInt", func() { b.Split(maxInt, 1) })
	mustPanic(t, "packet of MaxInt bytes", func() { b.SetPacket(1, maxInt) })
	blk := Block{arena: b.arena, index: b.index, gen: b.gen}
	mustPanic(t, "view of MaxInt bytes", func() { blk.View(1, maxInt) })
}

// Fit copies a buffer that is shared, or lacks the pool's headroom, even when
// it covers a whole block of the right class.
func TestFitCopiesSharedOrCramped(t *testing.T) {
	p := newPool(t)
	c := p.NewCache(4)
	defer c.Release()

	whole, _ := c.Copy([]byte("shared"))
	other := whole.Split(0, whole.Cap()) // holds the block too
	fit, _ := c.Fit(whole)
	if fit.index == other.index {
		t.Fatal("Fit kept a buffer whose block is shared")
	}
	c.Put(fit)
	c.Put(other)

	cramped, _ := c.Get(7)
	copy(cramped.Bytes(), "cramped") // at the start of the window: no headroom
	cramped.SetPacket(0, 7)
	fit, _ = c.Fit(cramped)
	if fit.Headroom() < p.Headroom() || string(fit.Packet()) != "cramped" {
		t.Fatalf("Fit returned headroom %d, %q", fit.Headroom(), fit.Packet())
	}
	c.Put(fit)
}

func TestPoolCache(t *testing.T) {
	p := newPool(t)
	c := p.NewCache(2)
	b, ok := c.Copy([]byte("x"))
	if !ok {
		t.Fatal("cache copy failed")
	}
	part := b.Split(0, 4)
	c.Put(b)
	c.Put(part)
	c.Release()
	for _, a := range p.Arenas() {
		if a.Available() != a.Blocks() {
			t.Fatalf("arena of %d-byte blocks: %d of %d free", a.BlockSize(), a.Available(), a.Blocks())
		}
	}
	other := newPool(t)
	foreign, _ := other.Get(10)
	defer foreign.Release()
	mustPanic(t, "putting another pool's buffer", func() { c.Put(foreign) })
}

// Pool.Fit does what PoolCache.Fit does, through the arenas' locks.
func TestPoolFit(t *testing.T) {
	p := newPool(t)
	small := p.Arenas()[0]

	big, _ := p.GetLarge()
	big.SetLen(copy(big.Bytes()[big.Headroom():], "datagram"))
	fit, ok := p.Fit(big)
	if !ok || fit.Cap() != small.BlockSize() || string(fit.Packet()) != "datagram" {
		t.Fatalf("fit: ok %v cap %d %q", ok, fit.Cap(), fit.Packet())
	}
	kept, _ := p.Fit(fit)
	if kept.index != fit.index {
		t.Fatal("a fitting buffer was copied")
	}
	big, _ = p.GetLarge()
	copy(big.Bytes(), "abcdef")
	part := big.Split(2, 3)
	big.Release()
	fit2, _ := p.Fit(part)
	if string(fit2.Packet()) != "cde" {
		t.Fatalf("fit of a split: %q", fit2.Packet())
	}
	p.PutBatch([]Buf{kept, fit2})
	for _, a := range p.Arenas() {
		if a.Available() != a.Blocks() {
			t.Fatalf("arena of %d-byte blocks: %d of %d free", a.BlockSize(), a.Available(), a.Blocks())
		}
	}
}
