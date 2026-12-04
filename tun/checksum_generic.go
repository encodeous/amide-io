//go:build (!amd64 && !arm64) || purego

package tun

import "math"

// sumVectorMin is the shortest buffer summed with a vector routine. There is
// none here.
const sumVectorMin = math.MaxInt

// sumVector adds the longest prefix of b that a vector routine sums to ac,
// returning the new sum and the rest of b. There is no vector routine here.
func sumVector(b []byte, ac uint64) (uint64, []byte) { return ac, b }
