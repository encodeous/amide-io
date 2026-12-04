//go:build !purego

#include "textflag.h"

// UADALP Vd.2D, Vn.4S, which the Go assembler does not know: adds the pairs of
// 32-bit words of Vn to the 64-bit lanes of Vd.
#define UADALP(n, d) WORD $(0x6ea06800 | (n<<5) | d)

// func sumNEON(b []byte) uint64
//
// sumNEON returns the sum of the little-endian 32-bit words of b, whose length
// is a multiple of 16 and at least 128. UADALP adds each 16-byte vector's four
// words, in pairs, to 64-bit accumulators, so no carries are lost; eight
// accumulators keep the additions independent. The sum is congruent, modulo
// 0xffff, to the sum of b's 16-bit words.
TEXT ·sumNEON(SB), NOSPLIT, $0-32
	MOVD b_base+0(FP), R0
	MOVD b_len+8(FP), R1
	AND  $127, R1, R4
	LSR  $4, R4, R4 // 16-byte vectors after the 128-byte blocks
	LSR  $7, R1, R1

	VEOR V16.B16, V16.B16, V16.B16
	VEOR V17.B16, V17.B16, V17.B16
	VEOR V18.B16, V18.B16, V18.B16
	VEOR V19.B16, V19.B16, V19.B16
	VEOR V20.B16, V20.B16, V20.B16
	VEOR V21.B16, V21.B16, V21.B16
	VEOR V22.B16, V22.B16, V22.B16
	VEOR V23.B16, V23.B16, V23.B16

loop:
	VLD1.P 64(R0), [V0.S4, V1.S4, V2.S4, V3.S4]
	VLD1.P 64(R0), [V4.S4, V5.S4, V6.S4, V7.S4]
	UADALP(0, 16)
	UADALP(1, 17)
	UADALP(2, 18)
	UADALP(3, 19)
	UADALP(4, 20)
	UADALP(5, 21)
	UADALP(6, 22)
	UADALP(7, 23)
	SUBS   $1, R1, R1
	BNE    loop

	CBZ R4, done

tail:
	VLD1.P 16(R0), [V0.S4]
	UADALP(0, 16)
	SUBS   $1, R4, R4
	BNE    tail

done:
	VADD V17.D2, V16.D2, V16.D2
	VADD V19.D2, V18.D2, V18.D2
	VADD V21.D2, V20.D2, V20.D2
	VADD V23.D2, V22.D2, V22.D2
	VADD V18.D2, V16.D2, V16.D2
	VADD V22.D2, V20.D2, V20.D2
	VADD V20.D2, V16.D2, V16.D2
	VMOV V16.D[0], R2
	VMOV V16.D[1], R3
	ADD  R3, R2, R2
	MOVD R2, ret+24(FP)
	RET
