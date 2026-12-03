package tun

import (
	"fmt"

	"github.com/encodeous/amide-io/mem"
)

// copyIn returns a buffer from c holding a copy of p.
func copyIn(c *mem.PoolCache, p []byte) (mem.Buf, error) {
	b, ok := c.Copy(p)
	if !ok {
		return b, mem.ErrNoBuffer
	}
	return b, nil
}

// withHeadroom returns the packet of b preceded by n bytes of its headroom,
// with the capacity of its window.
func withHeadroom(b mem.Buf, n int) ([]byte, error) {
	h := b.Headroom()
	if h < n {
		return nil, fmt.Errorf("tun: buffer has %d bytes of headroom, need %d", h, n)
	}
	return b.Bytes()[h-n : h+b.Len()], nil
}

// releaseAll releases bufs and clears them.
func releaseAll(bufs []mem.Buf) {
	for i := range bufs {
		bufs[i].Release()
		bufs[i] = mem.Buf{}
	}
}
