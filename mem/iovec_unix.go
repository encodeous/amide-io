//go:build linux || android || darwin || ios || freebsd || openbsd || netbsd || dragonfly

package mem

import "golang.org/x/sys/unix"

type sysIovecs struct {
	iov []unix.Iovec
}

func (s *sysIovecs) reset() {
	clear(s.iov)
	s.iov = s.iov[:0]
}

// Unix returns the segments as struct iovec, for writev and sendmsg. The
// array is reused by later calls and is only valid until the next Reset.
// Empty segments are left out.
func (v *Iovecs) Unix() []unix.Iovec {
	iov := v.sys.iov[:0]
	for _, s := range v.segs {
		if len(s) == 0 {
			continue
		}
		iov = append(iov, unix.Iovec{Base: &s[0]})
		iov[len(iov)-1].SetLen(len(s))
	}
	v.sys.iov = iov
	return iov
}
