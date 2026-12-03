//go:build !(linux || android || darwin || ios || freebsd || openbsd || netbsd || dragonfly || illumos || solaris || windows)

package mem

// reserve falls back to a single Go allocation on platforms that cannot map
// memory. It holds no pointers, so it is never scanned by the garbage
// collector.
func reserve(size int) ([]byte, func() error, error) {
	return make([]byte, size), func() error { return nil }, nil
}
