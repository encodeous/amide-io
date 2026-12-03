//go:build linux || android || darwin || ios || freebsd || openbsd || netbsd || dragonfly || illumos || solaris

package mem

import "golang.org/x/sys/unix"

// reserve maps size bytes of private anonymous memory.
func reserve(size int) ([]byte, func() error, error) {
	region, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil, nil, err
	}
	adviseHugePages(region)
	return region, func() error { return unix.Munmap(region) }, nil
}
