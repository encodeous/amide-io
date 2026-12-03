//go:build windows

package mem

import "golang.org/x/sys/windows"

type sysIovecs struct {
	bufs []windows.WSABuf
}

func (s *sysIovecs) reset() {
	clear(s.bufs)
	s.bufs = s.bufs[:0]
}

// Windows returns the segments as WSABUF, for WSASend and WSASendTo. The array
// is reused by later calls and is only valid until the next Reset. Empty
// segments are left out.
func (v *Iovecs) Windows() []windows.WSABuf {
	bufs := v.sys.bufs[:0]
	for _, s := range v.segs {
		if len(s) == 0 {
			continue
		}
		bufs = append(bufs, windows.WSABuf{Len: uint32(len(s)), Buf: &s[0]})
	}
	v.sys.bufs = bufs
	return bufs
}
