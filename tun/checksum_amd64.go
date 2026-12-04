//go:build !purego

package tun

import "golang.org/x/sys/cpu"

// sumVectorMin is the shortest buffer summed with sumAVX2: below it, the setup
// costs more than the scalar loop.
const sumVectorMin = 256

var hasAVX2 = cpu.X86.HasAVX2

//go:noescape
func sumAVX2(b []byte) uint64

// sumVector adds the longest prefix of b, of at least sumVectorMin bytes, that
// a vector routine sums to ac, returning the new sum and the rest of b.
func sumVector(b []byte, ac uint64) (uint64, []byte) {
	if !hasAVX2 {
		return ac, b
	}
	n := len(b) &^ 31
	return addFold(ac, sumAVX2(b[:n])), b[n:]
}
