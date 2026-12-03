//go:build amide_debug

package mem

import (
	"errors"
	"strings"
	"testing"
)

const debugBuild = true

func TestDebugCatchesDoubleFree(t *testing.T) {
	a := newArena(t, 64, 2)
	b, _ := a.Alloc()
	a.Free(b)
	mustPanic(t, "double free", func() { a.Free(b) })
	c := a.NewCache(1)
	b, _ = c.Alloc()
	c.Free(b)
	mustPanic(t, "double free into a cache", func() { c.Free(b) })
	c.Release()
}

func TestDebugCatchesUseAfterFree(t *testing.T) {
	a := newArena(t, 64, 1)
	b, _ := a.Alloc()
	a.Free(b)
	mustPanic(t, "use after free", func() { b.Bytes() })
}

func TestDebugCatchesViewUseAfterFree(t *testing.T) {
	a := newArena(t, 64, 1)
	b, _ := a.Alloc()
	v := b.View(0, 8)
	a.Free(b)
	v.Bytes() // the view still holds the block
	v.Release()
	mustPanic(t, "view use after free", func() { v.Bytes() })
}

// leakyHelper allocates a block and views it without releasing either.
func leakyHelper(a *Arena) {
	b, _ := a.Alloc()
	_ = b.View(0, 8)
}

func TestDebugReportsLeakSites(t *testing.T) {
	a, err := NewArena(64, 4)
	if err != nil {
		t.Fatal(err)
	}
	leakyHelper(a)
	leaks := a.Leaks()
	if len(leaks) != 1 {
		t.Fatalf("leaks: %v", leaks)
	}
	l := leaks[0]
	if l.Refs != 2 || !strings.Contains(l.Allocated, "leakyHelper") || len(l.Views) != 1 || !strings.Contains(l.Views[0], "leakyHelper") {
		t.Fatalf("leak does not point at leakyHelper:\n%s", l)
	}
	err = a.Close()
	if !errors.Is(err, ErrBlocksInUse) || !strings.Contains(err.Error(), "leakyHelper") {
		t.Fatalf("close error does not describe the leak: %v", err)
	}
}

func TestDebugPoisonsFreedBlocks(t *testing.T) {
	a := newArena(t, 64, 1)
	b, _ := a.Alloc()
	copy(b.Bytes(), "secret")
	a.Free(b)
	b, _ = a.Alloc()
	for i, v := range b.Bytes() {
		if v != poison {
			t.Fatalf("byte %d of a reused block is %#x, not poison", i, v)
		}
	}
	a.Free(b)
}
