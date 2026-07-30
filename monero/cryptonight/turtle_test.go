package cryptonight

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// TestSumSizedParityWithBaseV2 proves the size-parameterized copy is a faithful
// reproduction of the shipping base V2 path: at standard 2MiB / 1<<19 / 0x1ffff0
// it must produce identical hashes to (*State).Sum(V2). Any mismatch means the
// copy diverges from the reference loop (independent of turtle sizing).
func TestSumSizedParityWithBaseV2(t *testing.T) {
	inputs := [][]byte{
		[]byte(""),
		[]byte("This is a test"),
		bytes.Repeat([]byte{0x01}, 76),
	}
	for _, in := range inputs {
		want := new(State).Sum(in, V2, false)
		got := sumCryptonightV2Sized(in, false, make([]uint64, ScratchpadSize/8), 1<<19, 0x1ffff0)
		if !bytes.Equal(got[:], want[:]) {
			t.Fatalf("sized-V2 parity mismatch for %q:\n got  %x\n want %x", in, got[:], want[:])
		}
	}
}

// Golden vectors from the verified kryptokrona C reference
// (external/src/cryptonight/xkr_cn_turtle_pow, compiled -O0 to avoid the ARM
// strict-aliasing UB present at -O2). These are cn_turtle_lite_slow_hash_v2.
func TestSumTurtleGolden(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", []byte{}, "16cba4f89786b8aa785a4085f529f757296402aca4edbaefc1470bc691071ed9"},
		{"test", []byte("This is a test"), "97c23180cead2d66e4e244f7e70a04ccdca2da0faa57f2bcaa28026b0e4afa93"},
		{"blob", bytes.Repeat([]byte{0x01}, 76), "42cc00144fde5b5df24a884b70591869ea6de3814bbba5a9409b5f5d79d8709f"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := SumTurtle(c.in, false)
			want, _ := hex.DecodeString(c.want)
			if !bytes.Equal(got[:], want) {
				t.Fatalf("SumTurtle(%q):\n got  %x\n want %s", c.name, got[:], c.want)
			}
		})
	}
}
