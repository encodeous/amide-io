package mem

import (
	"fmt"
	"strings"
)

// A Leak describes a block that is still referenced.
type Leak struct {
	Index uint32 // index of the block
	Refs  uint32 // references held: the owner's and its views'

	// Allocated and Views are set in builds with -tags amide_debug: the call
	// sites that allocated the block and that created its most recent views.
	Allocated string
	Views     []string
}

func (l Leak) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "block %d held by %d reference(s)", l.Index, l.Refs)
	if l.Allocated != "" {
		fmt.Fprintf(&b, "\n  allocated at:\n%s", indent(l.Allocated, "    "))
	}
	for _, v := range l.Views {
		fmt.Fprintf(&b, "\n  viewed at:\n%s", indent(v, "    "))
	}
	return b.String()
}

// Leaks returns the blocks that are still referenced. Free blocks held by a
// Cache are not leaks.
func (a *Arena) Leaks() []Leak {
	var leaks []Leak
	for i := range a.state {
		idx := uint32(i)
		if n := a.refs(idx); n > 0 {
			allocated, views := a.debug.sites(idx)
			leaks = append(leaks, Leak{Index: idx, Refs: n, Allocated: allocated, Views: views})
		}
	}
	return leaks
}

// leakSummary describes the first few leaks for an error message.
func (a *Arena) leakSummary() string {
	const shown = 3
	leaks := a.Leaks()
	if len(leaks) == 0 || leaks[0].Allocated == "" {
		return ""
	}
	var b strings.Builder
	for i, l := range leaks[:min(len(leaks), shown)] {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(l.String())
	}
	if len(leaks) > shown {
		fmt.Fprintf(&b, "\n... and %d more", len(leaks)-shown)
	}
	return "\n" + b.String()
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}
