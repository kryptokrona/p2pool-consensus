package sidechain

import (
	"git.gammaspectra.live/P2Pool/consensus/v5/monero/cryptonight"
	"git.gammaspectra.live/P2Pool/consensus/v5/monero/randomx"
	"git.gammaspectra.live/P2Pool/consensus/v5/types"
)

// turtleHasher implements randomx.Hasher for Kryptokrona (XKR), whose proof-of-work
// is CryptoNight-Turtle-Lite-v2 rather than RandomX. Unlike RandomX, CN-Turtle is
// stateless and keyless, so the seed key (used by RandomX to select its dataset
// for a given block height) is ignored — the hash is a pure function of the input
// block-hashing blob.
type turtleHasher struct{}

func (t *turtleHasher) Hash(_ []byte, input []byte) (types.Hash, error) {
	return cryptonight.SumTurtle(input, false), nil
}

// OptionFlags / OptionNumberOfCachedStates / Close are RandomX tuning knobs with
// no meaning for CN-Turtle; they are accepted as no-ops so the Hasher interface
// stays a drop-in replacement.
func (t *turtleHasher) OptionFlags(_ ...randomx.Flag) error   { return nil }
func (t *turtleHasher) OptionNumberOfCachedStates(_ int) error { return nil }
func (t *turtleHasher) Close()                                 {}
