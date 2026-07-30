package monero

// -----------------------------------------------------------------------------
//  Kryptokrona (XKR) coin configuration
// -----------------------------------------------------------------------------
//
// This Go consensus library was originally written exclusively for Monero. This
// file is the single source of truth for every coin-defining constant, mirroring
// the C++ p2pool fork's src/coin_config.h so the two implementations stay in
// lock-step and land on the same sidechain.
//
// Values mirror kryptokrona's src/config/cryptonote_config.h. Where Monero and
// Kryptokrona diverge, the Monero value is kept in a trailing comment.
//
// NOTE ON NETWORKS: unlike Monero (distinct address prefixes per network),
// Kryptokrona uses the *same* base58 address prefix on every network; only the
// daemon RPC/P2P ports differ. See monero/constants.go for the address prefixes
// (they are multi-byte varints, handled in the address package).

const (
	// Human-readable identity.
	CoinName   = "kryptokrona"
	CoinTicker = "XKR"

	// Atomic units. Kryptokrona uses 5 decimal places (Monero uses 12).
	//   1 XKR = 100000 atomic units
	DisplayDecimalPoint = 5      // Monero: 12
	AtomicUnits         = 100000 // 10^DisplayDecimalPoint

	// Target main-chain block time in seconds (kryptokrona DIFFICULTY_TARGET).
	// P2Pool historically hard-coded 120 (Monero). Kryptokrona = 90. This is
	// the C++ fork's coin::MAIN_CHAIN_BLOCK_TIME; BlockTime aliases it.
	MainChainBlockTime = 90 // Monero: 120

	// Emission / supply (kryptokrona parameters). NOTE: the observer reads the
	// coinbase TotalReward from observed blocks and does not re-derive emission,
	// so these are informational / template-path only.
	MoneySupply         = uint64(100000000000000)
	EmissionSpeedFactor = 21
	GenesisBlockReward  = uint64(0)

	// Fees / dust.
	MinimumFee = uint64(10)

	// Coinbase / block layout (CryptoNote, differs from Monero):
	//   - coinbase transaction version is 1 (Monero uses 2)
	//   - outputs use TXOUT_TO_KEY tag 0x02 with NO view tag (Monero: 0x03
	//     tagged key + 1 view-tag byte)
	//   - there is NO trailing RingCT type byte (Monero appends 0x00)
	CoinbaseTxVersion = 1
	TxOutToKey        = 2

	// Coinbase unlock window: coinbase.unlock_time = height + this.
	// Kryptokrona uses 20 on mainnet, 1 on testnet.
	MinedMoneyUnlockWindowMainnet = 20
	MinedMoneyUnlockWindowTestnet = 1

	// Default kryptokrona daemon RPC ports p2pool talks to via JSON-RPC.
	// Kryptokrona: mainnet RPC 11898, testnet RPC 11899.
	DefaultDaemonRPCPortMainnet = 11898
	DefaultDaemonRPCPortTestnet = 11899
)
