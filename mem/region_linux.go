//go:build linux || android

package mem

import "golang.org/x/sys/unix"

// adviseHugePages requests transparent huge pages for region, to reduce TLB
// misses. The kernel may ignore the advice.
func adviseHugePages(region []byte) {
	_ = unix.Madvise(region, unix.MADV_HUGEPAGE)
}
