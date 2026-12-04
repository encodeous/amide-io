package udp

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// UDP_GRO's segment size is an int, in the machine's byte order.
func TestGetGSOSizeReadsInt(t *testing.T) {
	control := make([]byte, unix.CmsgSpace(sizeOfGROData))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
	hdr.Level, hdr.Type = unix.SOL_UDP, unix.UDP_GRO
	hdr.SetLen(unix.CmsgLen(sizeOfGROData))
	binary.NativeEndian.PutUint32(control[unix.CmsgLen(0):], 1400)
	got, err := getGSOSize(control)
	if err != nil || got != 1400 {
		t.Fatalf("got %d, %v; want 1400", got, err)
	}
}
