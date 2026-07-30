package address

import (
	"bytes"
	"errors"

	"git.gammaspectra.live/P2Pool/consensus/v5/monero"
	"git.gammaspectra.live/P2Pool/consensus/v5/monero/crypto"
	"git.gammaspectra.live/P2Pool/consensus/v5/monero/crypto/curve25519"
	base58 "git.gammaspectra.live/P2Pool/monero-base58"
)

type Address struct {
	SpendPub curve25519.PublicKeyBytes
	ViewPub  curve25519.PublicKeyBytes
	// TypeNetwork is retained for API compatibility with the Monero-era
	// interface (ToAddress(network uint8), BaseNetwork, ...). XKR does not use
	// per-network prefixes, so decoded addresses are canonicalized to
	// monero.MainNetwork and it no longer drives the base58 prefix.
	TypeNetwork uint8
	// Prefix is the actual XKR base58 varint prefix (PrefixSEKR / PrefixXKR).
	// Zero means "unset" and is treated as PrefixDefault (SEKR) when encoding.
	Prefix      uint64
	hasChecksum bool
	checksum    Checksum
}

// prefixOrDefault returns the address's XKR prefix, falling back to the default
// SEKR prefix when unset.
func (a *Address) prefixOrDefault() uint64 {
	if a.Prefix == 0 {
		return PrefixDefault
	}
	return a.Prefix
}

const ChecksumLength = 4

type Checksum [ChecksumLength]byte

func (a *Address) Compare(b Interface) int {
	//compare spend key

	resultSpendKey := crypto.CompareConsensusPublicKeyBytes(&a.SpendPub, b.SpendPublicKey())
	if resultSpendKey != 0 {
		return resultSpendKey
	}

	// compare view key
	return crypto.CompareConsensusPublicKeyBytes(&a.ViewPub, b.ViewPublicKey())
}

func (a *Address) SpendPublicKey() *curve25519.PublicKeyBytes {
	return &a.SpendPub
}

func (a *Address) ViewPublicKey() *curve25519.PublicKeyBytes {
	return &a.ViewPub
}

func (a *Address) ToAddress(network uint8, err ...error) *Address {
	if a.TypeNetwork != network || (len(err) > 0 && err[0] != nil) {
		return nil
	}
	return a
}

func (a *Address) BaseNetwork() uint8 {
	switch a.TypeNetwork {
	case monero.MainNetwork, monero.IntegratedMainNetwork, monero.SubAddressMainNetwork:
		return monero.MainNetwork
	case monero.TestNetwork, monero.IntegratedTestNetwork, monero.SubAddressTestNetwork:
		return monero.TestNetwork
	case monero.StageNetwork, monero.IntegratedStageNetwork, monero.SubAddressStageNetwork:
		return monero.StageNetwork
	default:
		return 0
	}
}

func (a *Address) IsSubaddress() bool {
	return a.TypeNetwork == monero.SubAddressMainNetwork || a.TypeNetwork == monero.SubAddressTestNetwork || a.TypeNetwork == monero.SubAddressStageNetwork
}

func (a *Address) ToPackedAddress() PackedAddress {
	return NewPackedAddressFromBytes(a.SpendPub, a.ViewPub)
}

// parseRaw splits a base58-decoded XKR address blob
// (prefix_varint || spend(32) || view(32) || checksum(4)) into its parts.
// Returns nil on a bad/unknown prefix or wrong length.
func parseRaw(raw []byte) (a *Address, keysEnd int) {
	prefix, n, ok := decodePrefix(raw)
	if !ok || !isKnownPrefix(prefix) {
		return nil, 0
	}
	// varint prefix + spend(32) + view(32) + checksum(4)
	keysEnd = n + curve25519.PublicKeySize*2
	if len(raw) != keysEnd+ChecksumLength {
		return nil, 0
	}
	a = &Address{
		// XKR has no per-network prefixes; canonicalize to mainnet.
		TypeNetwork: monero.MainNetwork,
		Prefix:      prefix,
	}
	copy(a.SpendPub[:], raw[n:n+curve25519.PublicKeySize])
	copy(a.ViewPub[:], raw[n+curve25519.PublicKeySize:keysEnd])
	return a, keysEnd
}

func FromBase58(address string) *Address {
	preAllocatedBuf := make([]byte, 0, 72)
	raw := base58.DecodeMoneroBase58PreAllocated(preAllocatedBuf, []byte(address))

	a, keysEnd := parseRaw(raw)
	if a == nil {
		return nil
	}

	a.checksum = checksumHash(raw[:keysEnd])
	a.hasChecksum = true

	if !bytes.Equal(a.checksum[:], raw[keysEnd:]) {
		return nil
	}

	return a
}

func FromBase58NoChecksumCheck(address []byte) *Address {
	preAllocatedBuf := make([]byte, 0, 72)
	raw := base58.DecodeMoneroBase58PreAllocated(preAllocatedBuf, address)

	a, keysEnd := parseRaw(raw)
	if a == nil {
		return nil
	}

	copy(a.checksum[:], raw[keysEnd:])
	a.hasChecksum = true

	return a
}

func checksumHash(data []byte) (sum [ChecksumLength]byte) {
	h := crypto.NewKeccak256()
	_, _ = h.Write(data)
	_, _ = h.Read(sum[:])
	return sum
}

// checksumPreimage builds the CryptoNote checksum preimage for XKR:
// prefix_varint || spend(32) || view(32). The checksum is keccak256(preimage)[:4].
func checksumPreimage(prefix uint64, spend, view *curve25519.PublicKeyBytes) []byte {
	buf := make([]byte, 0, 4+curve25519.PublicKeySize*2)
	buf = append(buf, encodePrefix(prefix)...)
	buf = append(buf, spend[:]...)
	buf = append(buf, view[:]...)
	return buf
}

func FromRawAddress(typeNetwork uint8, spend, view curve25519.PublicKeyBytes) *Address {
	// typeNetwork is ignored for the base58 prefix (XKR uses a single fixed
	// prefix on every network); we canonicalize to mainnet and default to SEKR.
	a := &Address{
		TypeNetwork: monero.MainNetwork,
		Prefix:      PrefixDefault,
		SpendPub:    spend,
		ViewPub:     view,
		hasChecksum: true,
	}
	a.checksum = checksumHash(checksumPreimage(a.Prefix, &spend, &view))
	return a
}

func (a *Address) verifyChecksum() {
	if !a.hasChecksum {
		//this race is ok
		a.checksum = checksumHash(checksumPreimage(a.prefixOrDefault(), &a.SpendPub, &a.ViewPub))
		a.hasChecksum = true
	}
}

// Valid check that points can be decoded
func (a *Address) Valid() bool {
	var spendPub, viewPub curve25519.PublicKey[curve25519.VarTimeOperations]
	if _, err := spendPub.SetBytes(a.SpendPublicKey()[:]); err != nil {
		return false
	}
	if _, err := viewPub.SetBytes(a.ViewPublicKey()[:]); err != nil {
		return false
	}
	return true
}

// ValidAndTorsionFree check that points can be decoded and that they are not torsioned or small order
func (a *Address) ValidAndTorsionFree() bool {
	var spendPub, viewPub curve25519.PublicKey[curve25519.VarTimeOperations]
	if _, err := spendPub.SetBytes(a.SpendPublicKey()[:]); err != nil || !spendPub.IsTorsionFree() {
		return false
	}
	if _, err := viewPub.SetBytes(a.ViewPublicKey()[:]); err != nil || !viewPub.IsTorsionFree() {
		return false
	}
	return true
}

func (a *Address) ToBase58() []byte {
	a.verifyChecksum()
	buf := make([]byte, 0, 99)
	return base58.EncodeMoneroBase58PreAllocated(buf, encodePrefix(a.prefixOrDefault()), a.SpendPub[:], a.ViewPub[:], a.checksum[:])
}

func (a *Address) MarshalJSON() ([]byte, error) {
	// XKR addresses are variable length (98 chars for Xkr, 99 for SEKR), so
	// build the quoted string from the encoded bytes rather than a fixed buffer.
	b58 := a.ToBase58()
	buf := make([]byte, 0, len(b58)+2)
	buf = append(buf, '"')
	buf = append(buf, b58...)
	buf = append(buf, '"')
	return buf, nil
}

func (a *Address) UnmarshalJSON(b []byte) error {
	if len(b) < 2 {
		return errors.New("unsupported length")
	}

	if addr := FromBase58NoChecksumCheck(b[1 : len(b)-1]); addr != nil {
		a.TypeNetwork = addr.TypeNetwork
		a.Prefix = addr.Prefix
		a.SpendPub = addr.SpendPub
		a.ViewPub = addr.ViewPub
		a.checksum = addr.checksum
		a.hasChecksum = addr.hasChecksum
		return nil
	} else {
		return errors.New("invalid address")
	}
}
