//go:build !purego

package tun

// sumVectorMin is the shortest buffer summed with sumNEON: below it, the setup
// costs more than the scalar loop.
const sumVectorMin = 256

//go:noescape
func sumNEON(b []byte) uint64

// sumVector adds the longest prefix of b, of at least sumVectorMin bytes, that
// a vector routine sums to ac, returning the new sum and the rest of b.
func sumVector(b []byte, ac uint64) (uint64, []byte) {
	n := len(b) &^ 15
	return addFold(ac, sumNEON(b[:n])), b[n:]
}
