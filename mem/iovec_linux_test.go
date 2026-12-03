package mem

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The struct iovec array drives a real writev.
func TestIovecsWritev(t *testing.T) {
	p := newPool(t)
	hdr, _ := p.Copy([]byte("hdr:"))
	payload, _ := p.Copy([]byte("payload"))
	defer hdr.Release()
	defer payload.Release()

	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	var v Iovecs
	v.Append(hdr)
	v.AppendBytes(nil) // left out of the iovec array
	v.Append(payload)
	iov := v.Unix()
	if len(iov) != 2 {
		t.Fatalf("%d iovecs, want 2", len(iov))
	}
	n, _, errno := unix.Syscall(unix.SYS_WRITEV, uintptr(fds[1]), uintptr(unsafe.Pointer(&iov[0])), uintptr(len(iov)))
	if errno != 0 || int(n) != v.Len() {
		t.Fatalf("writev: %d, %v", n, errno)
	}
	out := make([]byte, 64)
	m, err := unix.Read(fds[0], out)
	if err != nil || string(out[:m]) != "hdr:payload" {
		t.Fatalf("read %q, %v", out[:m], err)
	}
}

func BenchmarkIovecs(b *testing.B) {
	hdr := make([]byte, 32)
	payload := make([]byte, 1400)
	var v Iovecs
	b.ReportAllocs()
	for b.Loop() {
		v.Reset()
		v.AppendBytes(hdr)
		v.AppendBytes(payload)
		_ = v.Unix()
	}
}
