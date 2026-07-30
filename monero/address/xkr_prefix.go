package address

// Kryptokrona (XKR) base58 address prefixes.
//
// Monero uses a single-byte network prefix (raw[0]) with distinct values per
// network / subaddress / integrated. Kryptokrona is a CryptoNote coin whose
// public-address prefix is a *multi-byte* varint that is the SAME on every
// network. Two prefixes are in circulation and both decode to the same keys:
//
//	SEKR = 2239254 -> varint D6 D6 88 01 (4 bytes) -> 99-char "SEKR..." address
//	Xkr  =   45239 -> varint B7 E1 02    (3 bytes) -> 98-char "Xkr..."  address
//
// The daemon accepts either on decode. SEKR is the historical default we emit
// when encoding. This mirrors the C++ p2pool fork's Wallet (src/wallet.cpp),
// which decodes both prefixes and re-encodes using the stored prefix.
const (
	PrefixSEKR    uint64 = 2239254
	PrefixXKR     uint64 = 45239
	PrefixDefault uint64 = PrefixSEKR
)

// encodePrefix writes a uint64 as a CryptoNote/Monero unsigned varint (7 bits
// per byte, little-endian, high bit = continuation). Identical algorithm to the
// one Monero uses for its single-byte prefixes, just allowed to span >1 byte.
func encodePrefix(prefix uint64) []byte {
	out := make([]byte, 0, 4)
	for prefix >= 0x80 {
		out = append(out, byte(prefix)|0x80)
		prefix >>= 7
	}
	out = append(out, byte(prefix))
	return out
}

// decodePrefix reads a CryptoNote varint from the front of raw and returns the
// value plus the number of bytes consumed. ok is false on a malformed/overlong
// varint (capped at 8 bytes, matching XKR's largest prefix comfortably).
func decodePrefix(raw []byte) (prefix uint64, n int, ok bool) {
	for i := 0; i < len(raw) && i < 8; i++ {
		b := raw[i]
		prefix |= uint64(b&0x7f) << (7 * uint(i))
		if b&0x80 == 0 {
			return prefix, i + 1, true
		}
	}
	return 0, 0, false
}

// isKnownPrefix reports whether p is one of the accepted XKR address prefixes.
func isKnownPrefix(p uint64) bool {
	return p == PrefixSEKR || p == PrefixXKR
}
