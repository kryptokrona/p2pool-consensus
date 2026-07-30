package sidechain

import (
	"encoding/hex"
	"testing"
)

// TestCustomConsensusIdMatchesCpp checks that a custom sidechain's consensus ID
// is byte-for-byte identical to the C++ p2pool fork's
// xkr_cn_turtle_pow(configBuffer). The golden value was produced by the vendored
// kryptokrona C reference (external/src/cryptonight, compiled -O0) over the
// buffer "mainnet\0xkrtest\0\0" "10\0" "100000\0" "2160\0" "20\0".
func TestCustomConsensusIdMatchesCpp(t *testing.T) {
	c := &Consensus{
		NetworkType:       NetworkMainnet,
		PoolName:          "xkrtest",
		PoolPassword:      "",
		TargetBlockTime:   10,
		MinimumDifficulty: 100000,
		ChainWindowSize:   2160,
		UnclePenalty:      20,
	}
	got := c.CalculateId()
	const want = "acd3ac44d92f567ccef36cc53b5f672673323ae0703de65e272173c215212122"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("custom consensus ID mismatch:\n got  %x\n want %s", got[:], want)
	}
}

// TestKnownConsensusIdsHardcoded ensures the well-known chains keep their
// Monero-inherited hardcoded IDs (matching the C++ fork), rather than a
// CN-Turtle-derived value.
func TestKnownConsensusIdsHardcoded(t *testing.T) {
	for _, k := range knownConsensuses {
		if got := k.CalculateId(); got != k.Id {
			t.Fatalf("known chain %q: CalculateId=%x != Id=%x", k.PoolName, got[:], k.Id[:])
		}
	}
}
