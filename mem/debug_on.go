//go:build amide_debug

package mem

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// debugState tracks which blocks are in use and where they were allocated and
// viewed, for leak reports, and fills freed blocks with poison, so that stale
// reads through a retained slice stand out.
type debugState struct {
	inUse []atomic.Bool

	mu    sync.Mutex
	alloc [][]uintptr   // call stack of each block's allocation
	views [][][]uintptr // call stacks of each block's most recent views
}

// poison is written over every freed block.
const poison = 0xdb

// maxViewSites is the number of view call sites kept per block.
const maxViewSites = 8

func (d *debugState) init(blocks int) {
	d.inUse = make([]atomic.Bool, blocks)
	d.alloc = make([][]uintptr, blocks)
	d.views = make([][][]uintptr, blocks)
}

func (d *debugState) allocated(a *Arena, idx uint32) {
	if d.inUse[idx].Swap(true) {
		panic(fmt.Sprintf("mem: block %d allocated twice", idx))
	}
	stack := callers()
	d.mu.Lock()
	d.alloc[idx] = stack
	d.views[idx] = d.views[idx][:0]
	d.mu.Unlock()
}

func (d *debugState) viewed(a *Arena, idx uint32) {
	stack := callers()
	d.mu.Lock()
	v := d.views[idx]
	if len(v) == maxViewSites {
		v = append(v[:0], v[1:]...)
	}
	d.views[idx] = append(v, stack)
	d.mu.Unlock()
}

func (d *debugState) freed(a *Arena, idx uint32) {
	if !d.inUse[idx].Load() {
		panic(fmt.Sprintf("mem: block %d freed twice or never allocated", idx))
	}
	size := a.blockSize
	off := int(idx) * size
	b := a.region[off : off+size]
	for i := range b {
		b[i] = poison
	}
	d.mu.Lock()
	d.alloc[idx] = nil
	d.views[idx] = d.views[idx][:0]
	d.mu.Unlock()
	d.inUse[idx].Store(false)
}

func (d *debugState) sites(idx uint32) (string, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	views := make([]string, len(d.views[idx]))
	for i, v := range d.views[idx] {
		views[i] = format(v)
	}
	return format(d.alloc[idx]), views
}

// callers returns the call stack outside this package.
func callers() []uintptr {
	pcs := make([]uintptr, 32)
	return pcs[:runtime.Callers(2, pcs)]
}

// format renders a call stack, omitting frames inside this package.
func format(pcs []uintptr) string {
	if len(pcs) == 0 {
		return ""
	}
	var b strings.Builder
	frames := runtime.CallersFrames(pcs)
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "github.com/encodeous/amide-io/mem.") || strings.Contains(f.File, "_test.go") {
			fmt.Fprintf(&b, "%s\n\t%s:%d\n", f.Function, f.File, f.Line)
		}
		if !more {
			break
		}
	}
	return b.String()
}
