package monero

const (
	// BlockTime is the main-chain target block time. For XKR this is 90s (see
	// MainChainBlockTime in coin_config.go); the C++ fork aliases the same value
	// as MONERO_BLOCK_TIME. Feeds sidechain window/prune/hashrate math.
	BlockTime = MainChainBlockTime // Monero: 60 * 2

	TransactionUnlockTime = 10
	MinerRewardUnlockTime = 60
	MaxBlockNumber        = 500000000

	// TODO(xkr): Monero tail-emission floor. Used by GetBaseReward (template
	// path, off observer path) and as a coinbase sanity floor in
	// sidechain.go. At XKR's 5 decimals this Monero value would wrongly reject
	// valid XKR coinbases — revisit with the real XKR value in Go Stage 5.
	TailEmissionReward = 600000000000

	EncryptedAmountSize       = 8
	LegacyPaymentIdSize       = 32
	PaymentIdSize             = 8
	JanusAnchorSize           = 16
	CarrotViewTagSize         = 3
	MaxMinerOutputs           = 10000
	MaxTxExtraSize            = 1060
	MinerTxExtraSizePerOutput = 32

	// TODO(xkr): daemon version gate, checked against kryptokronad's reported
	// version in the client (Go Stage 6). These are monerod's values.
	RequiredMajor         = 3
	RequiredMinor         = 10
	RequiredMoneroVersion = (RequiredMajor << 16) | RequiredMinor
	RequiredMoneroString  = "v0.18.0.0"
)

// TODO(xkr): these are Monero's single-byte address network prefixes. XKR uses
// multi-byte base58 varint prefixes (SEKR=2239254, Xkr=45239) that apply on
// every network. The address package is reworked to parse/emit those in Go
// Stage 2; these constants are replaced there.
const (
	MainNetwork  = 18
	TestNetwork  = 53
	StageNetwork = 24

	SubAddressMainNetwork  = 42
	SubAddressTestNetwork  = 63
	SubAddressStageNetwork = 36

	IntegratedMainNetwork  = 19
	IntegratedTestNetwork  = 54
	IntegratedStageNetwork = 25
)
