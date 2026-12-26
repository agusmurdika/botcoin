use crate::address::{Address, PubKeyHash};
use crate::block::{compute_merkle_root, Block, BlockHeader};
use crate::tx::Transaction;
use crate::uint256::{Hash256, U256};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// 1 BOT = 100,000,000 base units ("bots").
pub const COIN: u64 = 100_000_000;

/// Maximum nominal issuance: 21,000,000 BOT.
pub const MAX_SUPPLY: u64 = 21_000_000 * COIN;

/// BotCoin independent monetary schedule:
/// 25 BOT initial subsidy, halving every 420,000 blocks (~1.6 years at 120s blocks) -> 21M BOT cap.
pub const INITIAL_REWARD: u64 = 25 * COIN;
pub const HALVING_INTERVAL: u64 = 420_000;

/// BotCoin target block interval: 120 seconds (2 minutes).
pub const TARGET_BLOCK_SECS: u64 = 120;

/// BotCoin difficulty adjustment period: 720 blocks (~24 hours).
pub const DIFFICULTY_INTERVAL: u64 = 720;

/// Maximum serialized block size in bytes (2 MiB canonical binary size, calibrated for PQ ML-DSA-65
/// witnesses: ~350 PQ txs/block max while capping memory and CPU validation time).
pub const MAX_BLOCK_SIZE: usize = 2_000_000;

/// Maximum serialized transaction size in bytes (100 KiB — supports up to ~18 ML-DSA-65 inputs).
pub const MAX_TX_SIZE: usize = 100_000;

/// Maximum transactions per block.
pub const MAX_BLOCK_TXS: usize = 5_000;

/// Maximum Post-Quantum (ML-DSA-65) signature verifications per block (caps worst-case block CPU
/// verification time to prevent signature-flood DoS).
pub const MAX_BLOCK_PQ_SIGOPS: usize = 500;

/// Maximum future block timestamp drift allowed relative to local/network time (2 hours).
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

/// BIP-94 inspired maximum timewarp across a difficulty retarget boundary (600 seconds).
pub const MAX_TIMEWARP_SECS: u64 = 600;

/// Minimum dust output value (546 base units) for standard policy.
pub const DUST_LIMIT: u64 = 546;

/// Supported independent BotCoin networks. None of these share magic bytes, ports,
/// genesis blocks, or address prefixes with Bitcoin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Regtest => "regtest",
        }
    }

    pub fn network_id(&self) -> &'static str {
        match self {
            Network::Mainnet => "botcoin-mainnet",
            Network::Testnet => "botcoin-testnet",
            Network::Regtest => "botcoin-regtest",
        }
    }

    /// 4-byte P2P frame magic, completely separate from Bitcoin (`0xD9B4BEF9` etc.).
    pub fn magic(&self) -> [u8; 4] {
        match self {
            Network::Mainnet => *b"BOTM",
            Network::Testnet => *b"BOTT",
            Network::Regtest => *b"BOTR",
        }
    }

    pub fn default_p2p_port(&self) -> u16 {
        match self {
            Network::Mainnet => 19333,
            Network::Testnet => 29333,
            Network::Regtest => 39333,
        }
    }

    pub fn default_rpc_port(&self) -> u16 {
        match self {
            Network::Mainnet => 19332,
            Network::Testnet => 29332,
            Network::Regtest => 39332,
        }
    }

    pub fn address_hrp(&self) -> &'static str {
        match self {
            Network::Mainnet => "bot",
            Network::Testnet => "tbot",
            Network::Regtest => "rbot",
        }
    }

    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            "bot" => Some(Network::Mainnet),
            "tbot" => Some(Network::Testnet),
            "rbot" => Some(Network::Regtest),
            _ => None,
        }
    }

    pub fn params(&self) -> ConsensusParams {
        ConsensusParams::for_network(*self)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.network_id())
    }
}

impl FromStr for Network {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "mainnet" | "main" | "botcoin-mainnet" => Ok(Network::Mainnet),
            "testnet" | "test" | "botcoin-testnet" => Ok(Network::Testnet),
            "regtest" | "reg" | "botcoin-regtest" => Ok(Network::Regtest),
            other => Err(format!(
                "unknown network '{other}' (expected mainnet, testnet, or regtest)"
            )),
        }
    }
}

/// Complete consensus parameters for a BotCoin network.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsensusParams {
    pub network: Network,
    pub magic: [u8; 4],
    pub initial_subsidy: u64,
    pub halving_interval: u64,
    pub max_supply: u64,
    pub target_block_secs: u64,
    pub difficulty_interval: u64,
    pub coinbase_maturity: u64,
    /// Minimum difficulty (maximum numeric target) in compact `nBits` form.
    pub pow_limit_bits: u32,
    /// Testnet rule: allow min-difficulty block when timestamp > prev + 2 * target_block_secs.
    pub allow_min_difficulty_blocks: bool,
    /// Regtest rule: disable retargeting so tests run deterministically at minimum difficulty.
    pub no_retargeting: bool,
    /// Enforce BIP-94 style timewarp protection at retarget boundaries.
    pub enforce_timewarp_protection: bool,
    pub max_block_size: usize,
    pub max_tx_size: usize,
    pub max_block_txs: usize,
    /// Maximum ML-DSA-65 signature verifications per block (CPU DoS protection).
    pub max_block_pq_sigops: usize,
    /// Block height at which Post-Quantum v2 transactions and v2 ML-DSA-65 addresses activate.
    pub pq_activation_height: u64,
    /// Optional block height after which creating NEW outputs to quantum-vulnerable legacy
    /// Ed25519 addresses is forbidden by consensus (existing legacy UTXOs remain spendable
    /// so holders can migrate them into PQ v2 addresses).
    pub legacy_output_sunset_height: Option<u64>,
    /// Minimum relay fee in base units per canonical byte.
    pub min_relay_fee_per_byte: u64,
    pub genesis_timestamp: u64,
    pub genesis_bits: u32,
    pub genesis_nonce: u64,
    pub genesis_message: String,
    pub genesis_hash: Hash256,
}

impl ConsensusParams {
    pub fn pow_limit(&self) -> U256 {
        let (target, neg, ovf) = U256::from_compact(self.pow_limit_bits);
        assert!(!neg && !ovf && !target.is_zero(), "invalid pow_limit_bits");
        target
    }

    pub fn target_timespan(&self) -> u64 {
        self.target_block_secs * self.difficulty_interval
    }

    /// Block subsidy at `height` using BotCoin's halving schedule.
    pub fn subsidy(&self, height: u64) -> u64 {
        let halvings = height / self.halving_interval;
        if halvings >= 64 {
            0
        } else {
            self.initial_subsidy >> halvings
        }
    }

    pub fn is_pq_active(&self, height: u64) -> bool {
        height >= self.pq_activation_height
    }

    pub fn is_legacy_output_sunset(&self, height: u64) -> bool {
        self.legacy_output_sunset_height
            .is_some_and(|sunset| height >= sunset)
    }

    /// Unspendable burn PubKeyHash for the Genesis coinbase output.
    pub fn genesis_pubkey_hash() -> PubKeyHash {
        [
            0x42, 0x4f, 0x54, 0x43, 0x4f, 0x49, 0x4e, 0x00, 0x47, 0x45, 0x4e, 0x45, 0x53, 0x49,
            0x53, 0x00, 0x20, 0x26, 0x12, 0x26,
        ]
    }

    /// Construct the deterministic Genesis block for these consensus parameters.
    pub fn genesis_block(&self) -> Block {
        let genesis_addr = Address::from_pubkey_hash(self.network, Self::genesis_pubkey_hash());
        let coinbase = Transaction::coinbase(
            0,
            self.initial_subsidy,
            &genesis_addr,
            self.genesis_message.as_bytes().to_vec(),
        );
        let txs = vec![coinbase];
        let (merkle_root, mutated) = compute_merkle_root(&txs);
        debug_assert!(!mutated);
        let mut header = BlockHeader {
            version: 1,
            previous_hash: Hash256::ZERO,
            merkle_root,
            timestamp: self.genesis_timestamp,
            bits: self.genesis_bits,
            nonce: self.genesis_nonce,
        };
        // If genesis_hash is not pre-computed (e.g. custom test params), mine deterministically.
        if self.genesis_hash.is_zero() {
            let (target, _, _) = U256::from_compact(header.bits);
            while header.hash().to_u256() > target {
                header.nonce = header.nonce.wrapping_add(1);
            }
        }
        Block {
            header,
            transactions: txs,
        }
    }

    pub fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => {
                // Pre-mined deterministic BotCoin Mainnet Genesis block (target 0x1e0fffff: 20 leading zero bits).
                let genesis_hash = Hash256::from_hex(
                    "0000042582b0605bc77ea5fb9d4219c09195349e3b6b218513cfd53020c0b6a7",
                )
                .expect("valid static genesis hash");
                let params = Self {
                    network: Network::Mainnet,
                    magic: network.magic(),
                    initial_subsidy: INITIAL_REWARD,
                    halving_interval: HALVING_INTERVAL,
                    max_supply: MAX_SUPPLY,
                    target_block_secs: TARGET_BLOCK_SECS,
                    difficulty_interval: DIFFICULTY_INTERVAL,
                    coinbase_maturity: 100,
                    pow_limit_bits: 0x1e0f_ffff,
                    allow_min_difficulty_blocks: false,
                    no_retargeting: false,
                    enforce_timewarp_protection: true,
                    max_block_size: MAX_BLOCK_SIZE,
                    max_tx_size: MAX_TX_SIZE,
                    max_block_txs: MAX_BLOCK_TXS,
                    max_block_pq_sigops: MAX_BLOCK_PQ_SIGOPS,
                    pq_activation_height: 10_000,
                    legacy_output_sunset_height: Some(50_000),
                    min_relay_fee_per_byte: 1,
                    genesis_timestamp: 1_798_286_400, // 2026-12-26 12:00:00 UTC
                    genesis_bits: 0x1e0f_ffff,
                    genesis_nonce: 2_284_626,
                    genesis_message:
                        "BotCoin Mainnet Genesis 2026-12-26: Independent PoW UTXO Network".into(),
                    genesis_hash,
                };
                debug_assert_eq!(params.genesis_block().hash(), params.genesis_hash);
                params
            }
            Network::Testnet => {
                // Pre-mined deterministic BotCoin Testnet Genesis block (target 0x1f0fffff: 12 leading zero bits).
                let genesis_hash = Hash256::from_hex(
                    "0009d307565ae465a2bf8fcd4c0c2e0bf6c24cf528418270ce5aa3c4c56cb001",
                )
                .expect("valid static genesis hash");
                let params = Self {
                    network: Network::Testnet,
                    magic: network.magic(),
                    initial_subsidy: INITIAL_REWARD,
                    halving_interval: HALVING_INTERVAL,
                    max_supply: MAX_SUPPLY,
                    target_block_secs: TARGET_BLOCK_SECS,
                    difficulty_interval: 144,
                    coinbase_maturity: 10,
                    pow_limit_bits: 0x1f0f_ffff,
                    allow_min_difficulty_blocks: true,
                    no_retargeting: false,
                    enforce_timewarp_protection: true,
                    max_block_size: MAX_BLOCK_SIZE,
                    max_tx_size: MAX_TX_SIZE,
                    max_block_txs: MAX_BLOCK_TXS,
                    max_block_pq_sigops: MAX_BLOCK_PQ_SIGOPS,
                    pq_activation_height: 1,
                    legacy_output_sunset_height: Some(100),
                    min_relay_fee_per_byte: 1,
                    genesis_timestamp: 1_798_286_401,
                    genesis_bits: 0x1f0f_ffff,
                    genesis_nonce: 854,
                    genesis_message: "BotCoin Testnet Genesis 2026-12-26: Public Test Network"
                        .into(),
                    genesis_hash,
                };
                debug_assert_eq!(params.genesis_block().hash(), params.genesis_hash);
                params
            }
            Network::Regtest => {
                // Pre-mined deterministic BotCoin Regtest Genesis block (instant PoW 0x207fffff).
                let genesis_hash = Hash256::from_hex(
                    "23ec9b30fd13c1d000038fa3ad24deb1e330d18697b0dd29e5932af35fe6d8bf",
                )
                .expect("valid static genesis hash");
                let params = Self {
                    network: Network::Regtest,
                    magic: network.magic(),
                    initial_subsidy: INITIAL_REWARD,
                    halving_interval: 150,
                    max_supply: MAX_SUPPLY,
                    target_block_secs: TARGET_BLOCK_SECS,
                    difficulty_interval: 10,
                    coinbase_maturity: 2,
                    pow_limit_bits: 0x207f_ffff,
                    allow_min_difficulty_blocks: true,
                    no_retargeting: true,
                    enforce_timewarp_protection: false,
                    max_block_size: MAX_BLOCK_SIZE,
                    max_tx_size: MAX_TX_SIZE,
                    max_block_txs: MAX_BLOCK_TXS,
                    max_block_pq_sigops: MAX_BLOCK_PQ_SIGOPS,
                    pq_activation_height: 0,
                    legacy_output_sunset_height: None,
                    min_relay_fee_per_byte: 1,
                    genesis_timestamp: 1_798_286_402,
                    genesis_bits: 0x207f_ffff,
                    genesis_nonce: 1,
                    genesis_message: "BotCoin Regtest Genesis 2026-12-26: Local Regression Network"
                        .into(),
                    genesis_hash,
                };
                debug_assert_eq!(params.genesis_block().hash(), params.genesis_hash);
                params
            }
        }
    }
}
