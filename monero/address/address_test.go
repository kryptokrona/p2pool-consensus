package address

import (
	"bytes"
	"crypto/rand"
	"testing"

	"git.gammaspectra.live/P2Pool/consensus/v5/monero"
	"git.gammaspectra.live/P2Pool/consensus/v5/monero/crypto"
	"git.gammaspectra.live/P2Pool/consensus/v5/monero/crypto/curve25519"
	"git.gammaspectra.live/P2Pool/consensus/v5/utils"
	fasthex "git.gammaspectra.live/P2Pool/go-hex"
)

var privateKey = new(curve25519.Scalar)

// addrFromHexKeys builds an Address directly from raw spend/view public keys.
// The derivation/sort crypto below is coin-agnostic, so we keep the original
// Monero test-vector keys (which FromBase58 now rejects as non-XKR prefixes)
// but source them as raw keys instead of base58 strings.
func addrFromHexKeys(spendHex, viewHex string) *Address {
	var spend, view curve25519.PublicKeyBytes
	sb, _ := fasthex.DecodeString(spendHex)
	vb, _ := fasthex.DecodeString(viewHex)
	copy(spend[:], sb)
	copy(view[:], vb)
	return FromRawAddress(monero.MainNetwork, spend, view)
}

var testAddress = addrFromHexKeys("1157f98f3be6ab641f2e6627c8879565132d893dee19684693f008ec772c6a77", "9bf2cd4d46cb1e44139e68a740d4aaebdb458d8027e632dc4f23042418cc7cd6")
var testAddress2 = addrFromHexKeys("e78d2a4bbed50cb292bffbd384aa0c8b8d4693bbf5470d9ceb199f539cd1d888", "1612429c337399ed17076ef25685c23365a37fc4cb3502aa67c26d43d28614ae")
var testAddress3 = addrFromHexKeys("9433189d2d7fa985d7a87d6873a4b9f4ef26f48dd16c104da5235d2b38732d96", "5fdf9d22c2d6e648ea597cb74a92eda11426c9e923570b1ed2618e275985f2ae")

var ephemeralPubKey, _ = fasthex.DecodeString("20efc1310db960b0e8d22c8b85b3414fcaa1ed9aab40cf757321dd6099a62d5e")

func init() {
	h, _ := fasthex.DecodeString("74b98b1e7ce5fc50d1634f8634622395ec2a19a4698a016fedd8139df374ac00")
	if _, err := privateKey.SetCanonicalBytes(h); err != nil {
		utils.Panic(err)
	}
}

func randomAddress() (addr *Address, spendKey, viewKey *curve25519.Scalar) {
	// legacy derivation
	spendKey = curve25519.RandomScalar(new(curve25519.Scalar), rand.Reader)
	viewKey = crypto.ScalarDeriveLegacy(new(curve25519.Scalar), spendKey.Bytes())

	return FromRawAddress(monero.TestNetwork, new(curve25519.VarTimePublicKey).ScalarBaseMult(spendKey).AsBytes(), new(curve25519.VarTimePublicKey).ScalarBaseMult(viewKey).AsBytes()), spendKey, viewKey
}

func TestAddress(t *testing.T) {
	spendPub, _ := new(curve25519.VarTimePublicKey).SetBytes(testAddress.SpendPublicKey()[:])
	viewPub, _ := new(curve25519.VarTimePublicKey).SetBytes(testAddress.ViewPublicKey()[:])

	derivation := GetDerivation(new(curve25519.VarTimePublicKey), viewPub, privateKey)

	sharedData := crypto.GetDerivationSharedDataForOutputIndex(new(curve25519.Scalar), derivation.AsBytes(), 37)
	ephemeralPublicKey := GetPublicKeyForSharedData(new(curve25519.VarTimePublicKey), spendPub, sharedData)

	if bytes.Compare(ephemeralPublicKey.Bytes(), ephemeralPubKey) != 0 {
		t.Fatalf("ephemeral key mismatch, expected %s, got %s", fasthex.EncodeToString(ephemeralPubKey), ephemeralPublicKey.String())
	}
}

func TestSort(t *testing.T) {
	if testAddress2.Compare(testAddress3) != -1 {
		t.Fatalf("expected address2 < address3, got %d", testAddress2.Compare(testAddress3))
	}
}

func BenchmarkPackedAddress_ComparePacked(b *testing.B) {
	a1, a2 := testAddress.ToPackedAddress(), testAddress2.ToPackedAddress()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if a1.ComparePacked(&a2) == 0 {
				panic("cannot be equal")
			}
		}
	})
	b.ReportAllocs()
}
