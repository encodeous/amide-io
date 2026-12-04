package mem

import "fmt"

// A Buf holds one packet in arena memory. It owns a window of a block, the
// bytes it may use, and the packet is a range of that window; the bytes before
// the packet are its headroom, and the bytes after it its tailroom.
//
// A Buf holds one reference to its block. A Buf from a Pool owns its whole
// block. Split creates Bufs that share a block, each with a window of its own,
// so that one large read can be handed out as many packets without copying.
//
// A Buf is a small value, but must be released exactly once.
type Buf struct {
	arena *Arena
	index uint32
	gen   uint32
	lo    uint32 // window within the block
	hi    uint32
	off   uint32 // packet within the window
	n     uint32
}

// newBuf returns a Buf over the whole of a block that was just handed out,
// taking over its owner's reference.
func newBuf(b Block, headroom int) Buf {
	return Buf{arena: b.arena, index: b.index, gen: b.gen, hi: uint32(b.arena.blockSize), off: uint32(headroom)}
}

// Valid reports whether b refers to a block.
func (b Buf) Valid() bool { return b.arena != nil }

// Bytes returns the window of the buffer: headroom, packet, and tailroom.
func (b Buf) Bytes() []byte {
	b.arena.check(b.index, b.gen)
	base := int(b.index) * b.arena.blockSize
	return b.arena.region[base+int(b.lo) : base+int(b.hi) : base+int(b.hi)]
}

// Packet returns the packet, which can be edited in place.
func (b Buf) Packet() []byte {
	w := b.Bytes()
	return w[b.off : b.off+b.n : b.off+b.n]
}

// Len returns the length of the packet.
func (b Buf) Len() int { return int(b.n) }

// Cap returns the size of the window.
func (b Buf) Cap() int { return int(b.hi - b.lo) }

// Headroom returns the number of bytes before the packet.
func (b Buf) Headroom() int { return int(b.off) }

// Tailroom returns the number of bytes after the packet.
func (b Buf) Tailroom() int { return int(b.hi-b.lo) - int(b.off+b.n) }

// SetLen sets the length of the packet, which starts at the same offset.
func (b *Buf) SetLen(n int) { b.SetPacket(int(b.off), n) }

// SetPacket sets the packet to n bytes at offset off of the window.
func (b *Buf) SetPacket(off, n int) {
	if off < 0 || n < 0 || off > b.Cap() || n > b.Cap()-off {
		panic(fmt.Sprintf("mem: packet [%d, %d) does not fit a %d-byte window", off, off+n, b.Cap()))
	}
	b.off, b.n = uint32(off), uint32(n)
}

// Split returns a Buf whose window is n bytes of b's window starting at off,
// with the whole window as its packet. It takes another reference to the
// block, so b and the new Buf are released independently.
//
// Buffers split from one block are adjacent: each may only write within its
// own window.
func (b Buf) Split(off, n int) Buf {
	if off < 0 || n < 0 || off > b.Cap() || n > b.Cap()-off {
		panic(fmt.Sprintf("mem: split [%d, %d) out of a %d-byte window", off, off+n, b.Cap()))
	}
	b.arena.ref(b.index, b.gen)
	lo := b.lo + uint32(off)
	return Buf{arena: b.arena, index: b.index, gen: b.gen, lo: lo, hi: lo + uint32(n), n: uint32(n)}
}

// Release releases the buffer's reference. If it was the last reference, the
// block returns to its arena. b must not be used afterwards.
//
// Buffers split from one block share its references, so releasing a buffer
// twice while another holds the block takes that one's reference, and is
// caught only when it is used or released in turn.
func (b Buf) Release() {
	if b.arena.unref(b.index, b.gen) {
		b.arena.put(b.index)
	}
}
