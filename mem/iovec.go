package mem

// Iovecs gathers packets into one scatter/gather list for vectored IO, such as
// writev, sendmsg, and WSASend, so that a packet can be sent from several
// buffers without copying them together: a header from one buffer, the payload
// from another.
//
// Iovecs borrows memory: it takes no references, and the buffers must stay
// valid until the IO completes. Iovecs must not be used concurrently. Reset
// it to reuse its storage.
type Iovecs struct {
	segs  [][]byte
	total int
	sys   sysIovecs
}

// Append adds the packet of b.
func (v *Iovecs) Append(b Buf) { v.AppendBytes(b.Packet()) }

// AppendBytes adds p, which may be memory of any kind.
func (v *Iovecs) AppendBytes(p []byte) {
	v.segs = append(v.segs, p)
	v.total += len(p)
}

// Count returns the number of segments.
func (v *Iovecs) Count() int { return len(v.segs) }

// Len returns the total length of the segments in bytes.
func (v *Iovecs) Len() int { return v.total }

// Slices returns the segments.
func (v *Iovecs) Slices() [][]byte { return v.segs }

// Reset removes every segment, keeping the storage.
func (v *Iovecs) Reset() {
	clear(v.segs)
	v.segs = v.segs[:0]
	v.total = 0
	v.sys.reset()
}

// CopyTo copies the segments to dst, as one contiguous packet, and returns the
// number of bytes copied.
func (v *Iovecs) CopyTo(dst []byte) int {
	n := 0
	for _, s := range v.segs {
		if n == len(dst) {
			break
		}
		n += copy(dst[n:], s)
	}
	return n
}
