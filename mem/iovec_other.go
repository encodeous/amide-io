//go:build !(linux || android || darwin || ios || freebsd || openbsd || netbsd || dragonfly || windows)

package mem

type sysIovecs struct{}

func (sysIovecs) reset() {}
