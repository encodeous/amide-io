//go:build windows

package mem

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// reserve commits size bytes with VirtualAlloc.
func reserve(size int) ([]byte, func() error, error) {
	addr, err := windows.VirtualAlloc(0, uintptr(size), windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	if err != nil {
		return nil, nil, err
	}
	// the memory is not managed by Go, so the address is valid until
	// VirtualFree
	region := unsafe.Slice((*byte)(unsafe.Add(nil, addr)), size)
	return region, func() error { return windows.VirtualFree(addr, 0, windows.MEM_RELEASE) }, nil
}
