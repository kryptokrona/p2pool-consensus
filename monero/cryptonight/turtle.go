package cryptonight

import (
	"math/bits"
	"unsafe"

	"git.gammaspectra.live/P2Pool/consensus/v5/monero/crypto/sha3"
	"git.gammaspectra.live/P2Pool/consensus/v5/types"
	"git.gammaspectra.live/P2Pool/consensus/v5/utils"
)

// CryptoNight-Turtle-Lite-v2 parameters — kryptokrona's cn_turtle_lite_slow_hash_v2,
// the XKR block v5+ proof-of-work. Mirrored from the C++ p2pool fork's
// external/src/cryptonight/xkr_pow.c, which vendors kryptokrona verbatim:
//
//	CN_TURTLE_PAGE_SIZE   = 262144   (256 KiB)
//	CN_TURTLE_SCRATCHPAD  = 262144   (256 KiB)
//	CN_TURTLE_ITERATIONS  = 131072   (1 << 17)
//	light = 1, variant = 2, prehashed = 0
//
// Relative to standard CryptoNight v2 (2 MiB scratchpad, 1<<19 iterations,
// 0x1ffff0 address mask) only three things change: the scratchpad size, the
// memory-hard iteration count, and the address mask. The AES scratchpad fill,
// the variant-2 shuffle + integer math, and the result calculation are byte-for-byte
// identical, so this is a size-parameterized copy of sum_v2_r's V2 branch.
const (
	// TurtleScratchpadSize is the CN-Turtle scratchpad size in bytes (256 KiB).
	TurtleScratchpadSize = 262144
	turtleScratchpadLen = TurtleScratchpadSize / 8 // uint64 words: 32768
	// turtleIterations is the memory-hard loop count: kryptokrona's cn_slow_hash
	// runs aes_rounds = CN_TURTLE_ITERATIONS/2 = 131072/2 = 65536 two-read steps
	// (mirrors Monero, whose ITER=0x100000 gives 1<<19 steps in the base V2 path).
	turtleIterations = 1 << 16 // 65536
	// turtleAddrMask is the byte address mask into the scratchpad. In
	// kryptokrona's cn_slow_hash, light=1 sets lightFlag=2, so the memory-hard
	// loop addresses only TOTALBLOCKS/2 blocks:
	//   state_index = ((x>>4) & (page_size/16/2 - 1)) << 4
	//              = x & ((262144/16/2 - 1) << 4) = x & 0x1fff0
	// i.e. the 256KiB scratchpad is fully initialized but only its first 128KiB
	// is ever mixed. (Not 0x3fff0 — the light flag halves the range.)
	turtleAddrMask = 0x1fff0
)

// SumTurtle computes the CryptoNight-Turtle-Lite-v2 hash of data (the XKR PoW).
// It is self-contained (its own 256 KiB scratchpad) and reuses the package's
// AES / sqrt primitives. Not intended for high throughput — correctness and
// byte-exact parity with kryptokronad / the C++ p2pool is the goal.
func SumTurtle(data []byte, prehashed bool) types.Hash {
	scratchpad := make([]uint64, turtleScratchpadLen)
	return sumCryptonightV2Sized(data, prehashed, scratchpad, turtleIterations, turtleAddrMask)
}

// sumCryptonightV2Sized is a size-parameterized CryptoNight-v2 (variant 2).
// With scratchpad=256KiB / iterations=1<<17 / mask=0x3fff0 it is CN-Turtle;
// with 2MiB / 1<<19 / 0x1ffff0 it reproduces the standard V2 path (used by the
// parity test). addrMask is a *byte* mask; >>3 converts it to a uint64 index.
func sumCryptonightV2Sized(data []byte, prehashed bool, scratchpad []uint64, iterations int, addrMask uint64) types.Hash {
	var (
		a, b, c, d, e, _a [2]uint64
		addr              uint32
		divResult         uint64
		sqrtResult        uint64

		keccakState [25]uint64
		blocks      [16]uint64
		roundKeys   [aesRounds * 4]uint32
	)

	if !prehashed {
		// CNS008 sec.3 Scratchpad Initialization
		hasher := sha3.NewLegacyKeccak256()
		_, _ = utils.WriteNoEscape(hasher, data)
		_, _ = utils.ReadNoEscape(hasher, nil)
		// #nosec G103 -- fixed length read
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&keccakState)), len(keccakState)*8), hasher.MainState()[:])
	} else {
		if len(data) < len(keccakState)*8 {
			panic("cryptonight: state length too short")
		}
		// #nosec G103 -- fixed length read
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&keccakState)), len(keccakState)*8), data)
	}

	// scratchpad init
	aes_expand_key(keccakState[:4], &roundKeys)
	copy(blocks[:], keccakState[8:24])

	for i := 0; i < len(scratchpad); i += 16 {
		aes_rounds(&blocks, &roundKeys)
		copy(scratchpad[i:i+16], blocks[:16])
	}

	// CNS008 sec.4 Memory-Hard Loop
	a[0] = keccakState[0] ^ keccakState[4]
	a[1] = keccakState[1] ^ keccakState[5]
	b[0] = keccakState[2] ^ keccakState[6]
	b[1] = keccakState[3] ^ keccakState[7]
	e[0] = keccakState[8] ^ keccakState[10]
	e[1] = keccakState[9] ^ keccakState[11]

	divResult = keccakState[12]
	sqrtResult = keccakState[13]

	for range iterations {
		addr = uint32((a[0] & addrMask) >> 3)
		aes_single_round(&c, (*[2]uint64)(scratchpad[addr:]), &a)

		_a = a

		// scratchpad is []uint64, so byte offsets ^0x10/0x20/0x30 become ^0x02/0x04/0x06
		offset0 := addr ^ 0x02
		offset1 := addr ^ 0x04
		offset2 := addr ^ 0x06

		chunk0_0 := scratchpad[offset0]
		chunk0_1 := scratchpad[offset0+1]
		chunk1_0 := scratchpad[offset1]
		chunk1_1 := scratchpad[offset1+1]
		chunk2_0 := scratchpad[offset2]
		chunk2_1 := scratchpad[offset2+1]

		scratchpad[offset0] = chunk2_0 + e[0]
		scratchpad[offset0+1] = chunk2_1 + e[1]
		scratchpad[offset2] = chunk1_0 + _a[0]
		scratchpad[offset2+1] = chunk1_1 + _a[1]
		scratchpad[offset1] = chunk0_0 + b[0]
		scratchpad[offset1+1] = chunk0_1 + b[1]

		scratchpad[addr] = b[0] ^ c[0]
		scratchpad[addr+1] = b[1] ^ c[1]

		addr = uint32((c[0] & addrMask) >> 3)
		d[0] = scratchpad[addr]
		d[1] = scratchpad[addr+1]

		// VARIANT2_PORTABLE_INTEGER_MATH
		d[0] ^= divResult ^ (sqrtResult << 32)
		divisor := (c[0]+(sqrtResult<<1))&0xffffffff | 0x80000001
		divResult = (c[1]/divisor)&0xffffffff | (c[1]%divisor)<<32
		sqrtResult = v2_sqrt(c[0] + divResult)

		// byteMul
		hi, lo := bits.Mul64(c[0], d[0])

		// shuffle again
		offset0 = addr ^ 0x02
		offset1 = addr ^ 0x04
		offset2 = addr ^ 0x06

		chunk0_0 = scratchpad[offset0]
		chunk0_1 = scratchpad[offset0+1]
		chunk1_0 = scratchpad[offset1]
		chunk1_1 = scratchpad[offset1+1]
		chunk2_0 = scratchpad[offset2]
		chunk2_1 = scratchpad[offset2+1]

		// VARIANT2_2
		chunk0_0 ^= hi
		chunk0_1 ^= lo
		hi ^= chunk1_0
		lo ^= chunk1_1

		scratchpad[offset0] = chunk2_0 + e[0]
		scratchpad[offset0+1] = chunk2_1 + e[1]
		scratchpad[offset2] = chunk1_0 + _a[0]
		scratchpad[offset2+1] = chunk1_1 + _a[1]
		scratchpad[offset1] = chunk0_0 + b[0]
		scratchpad[offset1+1] = chunk0_1 + b[1]

		// byteAdd
		a[0] += hi
		a[1] += lo

		scratchpad[addr] = a[0]
		scratchpad[addr+1] = a[1]

		e = b

		a[0] ^= d[0]
		a[1] ^= d[1]

		b = c
	}

	// CNS008 sec.5 Result Calculation
	aes_expand_key(keccakState[4:8], &roundKeys)
	prev := (*[16]uint64)(keccakState[8:])

	for i := 0; i < len(scratchpad); i += 16 {
		for j := range prev {
			scratchpad[i+j] ^= prev[j]
		}
		aes_rounds((*[16]uint64)(scratchpad[i:]), &roundKeys)
		prev = (*[16]uint64)(scratchpad[i:])
	}

	copy(keccakState[8:24], prev[:])
	// #nosec G103 -- same size cast
	sha3.KeccakF1600((*[200]byte)(unsafe.Pointer(&keccakState)))

	var sum types.Hash
	// #nosec G103 -- checked exact len
	stateBuf := unsafe.Slice((*byte)(unsafe.Pointer(&keccakState)), len(keccakState)*8)
	finalHash(uint8(keccakState[0]), stateBuf, sum[:])

	return sum
}
