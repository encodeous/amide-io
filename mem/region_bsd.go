//go:build darwin || ios || freebsd || openbsd || netbsd || dragonfly || illumos || solaris

package mem

// adviseHugePages is a no-op; these systems promote superpages on their own.
func adviseHugePages([]byte) {}
