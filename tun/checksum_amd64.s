//go:build !purego

#include "textflag.h"

// func sumAVX2(b []byte) uint64
//
// sumAVX2 returns the sum of the little-endian 32-bit words of b, whose length
// is a multiple of 32 and at least 128. Each 64-bit lane is split into its two
// 32-bit words, which are added into 64-bit accumulators, so no carries are
// lost and the additions do not depend on each other. The sum is congruent,
// modulo 0xffff, to the sum of b's 16-bit words.
TEXT ·sumAVX2(SB), NOSPLIT, $0-32
	MOVQ b_base+0(FP), SI
	MOVQ b_len+8(FP), CX
	MOVQ CX, DX
	ANDQ $127, DX
	SHRQ $5, DX // 32-byte vectors after the 128-byte blocks
	SHRQ $7, CX

	VPXOR Y4, Y4, Y4
	VPXOR Y5, Y5, Y5
	VPXOR Y6, Y6, Y6
	VPXOR Y7, Y7, Y7

	// the low 32 bits of each 64-bit lane
	VPCMPEQQ Y15, Y15, Y15
	VPSRLQ   $32, Y15, Y15

loop:
	VMOVDQU 0(SI), Y0
	VMOVDQU 32(SI), Y1
	VMOVDQU 64(SI), Y2
	VMOVDQU 96(SI), Y3
	VPSRLQ  $32, Y0, Y8
	VPSRLQ  $32, Y1, Y9
	VPSRLQ  $32, Y2, Y10
	VPSRLQ  $32, Y3, Y11
	VPAND   Y15, Y0, Y0
	VPAND   Y15, Y1, Y1
	VPAND   Y15, Y2, Y2
	VPAND   Y15, Y3, Y3
	VPADDQ  Y0, Y4, Y4
	VPADDQ  Y8, Y5, Y5
	VPADDQ  Y1, Y6, Y6
	VPADDQ  Y9, Y7, Y7
	VPADDQ  Y2, Y4, Y4
	VPADDQ  Y10, Y5, Y5
	VPADDQ  Y3, Y6, Y6
	VPADDQ  Y11, Y7, Y7
	ADDQ    $128, SI
	DECQ    CX
	JNZ     loop

	TESTQ DX, DX
	JZ    done

tail:
	VMOVDQU 0(SI), Y0
	VPSRLQ  $32, Y0, Y8
	VPAND   Y15, Y0, Y0
	VPADDQ  Y0, Y4, Y4
	VPADDQ  Y8, Y5, Y5
	ADDQ    $32, SI
	DECQ    DX
	JNZ     tail

done:
	VPADDQ       Y5, Y4, Y4
	VPADDQ       Y7, Y6, Y6
	VPADDQ       Y6, Y4, Y4
	VEXTRACTI128 $1, Y4, X5
	VPADDQ       X5, X4, X4
	VPSHUFD      $0x4e, X4, X5
	VPADDQ       X5, X4, X4
	VMOVQ        X4, AX
	VZEROUPPER
	MOVQ         AX, ret+24(FP)
	RET
