package address

import (
	"testing"
)

// A real mainnet SEKR address used in live XKR p2pool testing (99 chars).
const realSEKRAddress = "SEKReYBdcbSGec34un6wcmG6T7BgznuAEP8YWeTZuxRY9SXtuDskYq4C4JKtU8vD8efT7fuD59YqLfw9JEtpbhmBjkTNBnQFL4d"

func TestEncodePrefixVarint(t *testing.T) {
	cases := map[uint64][]byte{
		PrefixSEKR: {0x96, 0xd6, 0x88, 0x01},
		PrefixXKR:  {0xb7, 0xe1, 0x02},
	}
	for prefix, want := range cases {
		got := encodePrefix(prefix)
		if len(got) != len(want) {
			t.Fatalf("prefix %d: len %d != %d (%x)", prefix, len(got), len(want), got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("prefix %d: %x != %x", prefix, got, want)
			}
		}
		back, n, ok := decodePrefix(got)
		if !ok || n != len(got) || back != prefix {
			t.Fatalf("roundtrip prefix %d: got %d n=%d ok=%v", prefix, back, n, ok)
		}
	}
}

func TestSEKRRoundTrip(t *testing.T) {
	a := FromBase58(realSEKRAddress)
	if a == nil {
		t.Fatal("failed to decode real SEKR address")
	}
	if a.Prefix != PrefixSEKR {
		t.Fatalf("prefix = %d, want SEKR %d", a.Prefix, PrefixSEKR)
	}
	if got := string(a.ToBase58()); got != realSEKRAddress {
		t.Fatalf("re-encode mismatch:\n got %s (%d)\nwant %s (%d)", got, len(got), realSEKRAddress, len(realSEKRAddress))
	}
	if len(realSEKRAddress) != 99 {
		t.Fatalf("expected 99-char SEKR, got %d", len(realSEKRAddress))
	}
}

func TestXKRPrefixRoundTrip(t *testing.T) {
	// Take the keys from the real SEKR address and re-encode under the Xkr
	// prefix, then decode again — proving both prefixes interoperate on the
	// same key pair.
	sekr := FromBase58(realSEKRAddress)
	if sekr == nil {
		t.Fatal("decode SEKR failed")
	}

	xkr := &Address{SpendPub: sekr.SpendPub, ViewPub: sekr.ViewPub, Prefix: PrefixXKR}
	xkrStr := string(xkr.ToBase58())
	if len(xkrStr) != 98 {
		t.Fatalf("expected 98-char Xkr address, got %d (%s)", len(xkrStr), xkrStr)
	}
	if xkrStr[:3] != "Xkr" {
		t.Fatalf("expected Xkr prefix, got %q", xkrStr[:6])
	}

	back := FromBase58(xkrStr)
	if back == nil {
		t.Fatal("decode Xkr failed")
	}
	if back.Prefix != PrefixXKR {
		t.Fatalf("decoded prefix = %d, want Xkr", back.Prefix)
	}
	if back.SpendPub != sekr.SpendPub || back.ViewPub != sekr.ViewPub {
		t.Fatal("Xkr round-trip lost keys")
	}
}

func TestRejectBadPrefix(t *testing.T) {
	// A Monero mainnet address (single-byte prefix 18) must not decode as XKR.
	const moneroAddr = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
	if a := FromBase58(moneroAddr); a != nil {
		t.Fatalf("Monero address wrongly decoded as XKR (prefix=%d)", a.Prefix)
	}
}
