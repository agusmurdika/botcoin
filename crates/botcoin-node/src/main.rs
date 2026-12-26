use botcoin_core::{
    mine_block_template, resolve_db_path, utxo_set_hash, Address, Blockchain, Network,
    SignatureAlgorithm, Wallet, COIN,
};
use botcoin_node::node::{unix_now, PeerInfo};
use botcoin_node::rpc::{
    http_json_request, BroadcastTxResponse, MineRequest, MineResponse, StatusResponse,
    UtxosResponse,
};
use botcoin_node::start_node_full;
use botcoin_node::tls::P2pSecurityMode;
use clap::{Parser, Subcommand};
use hyper::Method;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "botcoin-node",
    version,
    about = "BotCoin Post-Quantum-Ready full node (ML-DSA-65, X25519MLKEM768 TLS 1.3, redb, SHA-256d PoW)"
)]
struct Cli {
    /// BotCoin network to use: mainnet, testnet, or regtest.
    #[arg(long, global = true, default_value = "testnet")]
    network: Network,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start a BotCoin full node (PQ TLS 1.3 P2P + local HTTP RPC + optional background CPU miner).
    Start {
        /// P2P bind address (defaults to 0.0.0.0:<network default port>).
        #[arg(long)]
        p2p: Option<String>,
        /// Local HTTP RPC bind address (defaults to 127.0.0.1:<network default port>).
        #[arg(long)]
        rpc: Option<String>,
        /// Explicitly allow binding unauthenticated RPC to non-loopback interfaces (unsafe!).
        #[arg(long, default_value_t = false)]
        allow_unsafe_public_rpc: bool,
        /// Explicit test-only fallback disabling TLS 1.3 PQ encryption (FORBIDDEN on mainnet).
        #[arg(long, default_value_t = false)]
        allow_insecure_plaintext_p2p: bool,
        /// Node data directory (stores `chain.redb` and `node-pq-identity.key`).
        #[arg(long, default_value = "botcoin-data")]
        data: PathBuf,
        /// Initial seed peer addresses (host:port) to connect and keep reconnected to (repeatable).
        #[arg(long = "connect")]
        peers: Vec<String>,
        /// Optional externally reachable LAN/WAN P2P address (e.g. 203.0.113.10:29333) to advertise via `addr`.
        #[arg(long)]
        external_addr: Option<String>,
        /// Optional BotCoin address to continuously CPU-mine blocks to while node runs.
        #[arg(long)]
        mine_address: Option<String>,
        /// Number of CPU mining threads when `--mine-address` is enabled.
        #[arg(long, default_value_t = 1)]
        mine_threads: usize,
    },
    /// Show real-time node/blockchain status (from local database or running node RPC).
    Status {
        #[arg(long, default_value = "botcoin-data")]
        data: PathBuf,
        #[arg(long)]
        rpc: Option<String>,
    },
    /// List connected P2P peers with negotiated TLS 1.3 KX group and ML-DSA-65 PQ Peer ID.
    Peers {
        #[arg(long)]
        rpc: Option<String>,
    },
    /// Safely migrate a legacy JSON blockchain file into an ACID `redb` database
    /// (with automatic fsynced backup and full genesis-to-tip replay verification).
    Migrate {
        /// Source legacy JSON chain file.
        #[arg(long)]
        from: PathBuf,
        /// Target data directory or `.redb` database path.
        #[arg(long)]
        to: PathBuf,
    },
    /// Run a complete genesis-to-tip cryptographic consensus replay verification on the local DB.
    VerifyChain {
        #[arg(long, default_value = "botcoin-data")]
        data: PathBuf,
    },
    /// Local wallet management (defaults to BotCoin PQ Wallet v2 ML-DSA-65; keys stay local).
    Wallet {
        #[command(subcommand)]
        command: WalletCommand,
    },
    /// Mine blocks using real SHA-256d CPU Proof of Work.
    Mine {
        #[arg(long, default_value = "botcoin-data")]
        data: PathBuf,
        /// Optional running node RPC URL (e.g. http://127.0.0.1:29332) to mine & broadcast via P2P.
        #[arg(long)]
        rpc: Option<String>,
        /// Local wallet file (used to derive payout address if `--address` is omitted).
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Passphrase if wallet file is encrypted.
        #[arg(long)]
        passphrase: Option<String>,
        /// Direct BotCoin payout address (alternative to `--wallet`).
        #[arg(long)]
        address: Option<String>,
        /// Number of blocks to mine.
        #[arg(long, default_value_t = 1)]
        blocks: u32,
        /// Number of CPU threads.
        #[arg(long, default_value_t = 1)]
        threads: usize,
    },
}

#[derive(Subcommand)]
enum WalletCommand {
    /// Generate a new local BotCoin PQ Wallet v2 (ML-DSA-65 by default, optionally encrypted).
    Create {
        #[arg(long, default_value = "botcoin-wallet.json")]
        output: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        /// Create a legacy Ed25519 wallet instead of PQ ML-DSA-65 (NOT quantum-resistant; testing only).
        #[arg(long, default_value_t = false)]
        legacy_ed25519: bool,
    },
    /// Recover a wallet deterministically from its 24-word recovery phrase.
    /// Defaults to PQ ML-DSA-65; pass `--legacy-ed25519` ONLY to recover a legacy Ed25519 wallet.
    Recover {
        #[arg(long)]
        phrase: String,
        #[arg(long, default_value = "botcoin-wallet.json")]
        output: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = false)]
        legacy_ed25519: bool,
    },
    /// Display a Bech32m BotCoin address derived from the local wallet (and its PQ status).
    Address {
        #[arg(long, default_value = "botcoin-wallet.json")]
        wallet: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    /// Export the 24-word recovery phrase from a local wallet file for offline backup.
    Backup {
        #[arg(long, default_value = "botcoin-wallet.json")]
        wallet: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Check spendable and immature BOT balance (from local DB or live node `--rpc`).
    Balance {
        #[arg(long, default_value = "botcoin-data")]
        data: PathBuf,
        #[arg(long)]
        rpc: Option<String>,
        #[arg(long, default_value = "botcoin-wallet.json")]
        wallet: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    /// Build and sign a transaction strictly locally, then broadcast to a running node via `--rpc`.
    Send {
        #[arg(long, default_value = "botcoin-wallet.json")]
        wallet: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Recipient BotCoin Bech32m address.
        #[arg(long)]
        to: String,
        /// Amount to send in BOT (e.g. 1.5).
        #[arg(long)]
        amount: f64,
        /// Fee rate in base units per canonical byte.
        #[arg(long, default_value_t = 2)]
        fee_per_byte: u64,
        /// Running node RPC URL (e.g. http://127.0.0.1:29332).
        #[arg(long)]
        rpc: String,
    },
    /// Sweep all mature UTXOs from a legacy Ed25519 wallet into a Post-Quantum ML-DSA-65 v2 address.
    MigrateUtxos {
        /// Source legacy Ed25519 wallet file.
        #[arg(long)]
        legacy_wallet: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Destination Post-Quantum v2 ML-DSA-65 address.
        #[arg(long)]
        to_pq_address: String,
        #[arg(long, default_value_t = 2)]
        fee_per_byte: u64,
        /// Running node RPC URL (e.g. http://127.0.0.1:29332).
        #[arg(long)]
        rpc: String,
    },
}

fn format_bot(units: u64) -> String {
    let whole = units / COIN;
    let frac = units % COIN;
    format!("{whole}.{frac:08} BOT")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    let network = cli.network;

    match cli.command {
        Command::Start {
            p2p,
            rpc,
            allow_unsafe_public_rpc,
            allow_insecure_plaintext_p2p,
            data,
            peers,
            external_addr,
            mine_address,
            mine_threads,
        } => {
            let p2p_bind = p2p.unwrap_or_else(|| format!("0.0.0.0:{}", network.default_p2p_port()));
            let rpc_bind =
                rpc.unwrap_or_else(|| format!("127.0.0.1:{}", network.default_rpc_port()));
            if allow_unsafe_public_rpc {
                eprintln!(
                    "WARNING: --allow-unsafe-public-rpc is enabled. RPC has NO authentication; do not expose to untrusted networks!"
                );
            }
            let p2p_security = if allow_insecure_plaintext_p2p {
                eprintln!(
                    "WARNING: --allow-insecure-plaintext-p2p enabled (test-only mode). P2P traffic is NOT PQ-encrypted!"
                );
                P2pSecurityMode::InsecurePlaintextTestOnly
            } else {
                P2pSecurityMode::PqStrict
            };
            let running = start_node_full(
                network,
                &p2p_bind,
                &rpc_bind,
                data.clone(),
                peers,
                external_addr.clone(),
                allow_unsafe_public_rpc,
                p2p_security,
            )
            .await?;

            {
                let chain = running.state.chain.read().await;
                println!(
                    "BotCoin PQ node started ({})\n  Database : {} ({} bytes)\n  Genesis  : {}\n  Height   : {}\n  Tip      : {}\n  UTXO Hash: {}\n  PQ PeerID: {}\n  P2P Mode : {:?}\n  P2P      : {}{}\n  RPC      : http://{} (localhost-only)",
                    network.network_id(),
                    resolve_db_path(&data).display(),
                    chain.db_size_bytes(),
                    chain.genesis_hash(),
                    chain.height(),
                    chain.tip_hash(),
                    utxo_set_hash(chain.utxos()),
                    running.state.pq_tls.pq_peer_id,
                    p2p_security,
                    running.p2p_addr,
                    external_addr
                        .as_deref()
                        .map(|e| format!(" (external: {e})"))
                        .unwrap_or_default(),
                    running.rpc_addr
                );
            }

            if let Some(addr_str) = mine_address {
                Address::decode_for_network(&addr_str, network)?;
                let st = running.state.clone();
                let threads = mine_threads.max(1);
                println!("Background CPU miner enabled -> {addr_str} ({threads} thread(s))");
                tokio::spawn(async move {
                    while !st.is_shutting_down() {
                        match st.mine_blocks(&addr_str, 1, threads).await {
                            Ok(mined) => {
                                for mb in mined {
                                    let h = st.chain.read().await.height();
                                    println!(
                                        "[miner] mined height {} hash {} (txs={}, fees={}, hashes={})",
                                        h,
                                        mb.hash,
                                        mb.block.transactions.len(),
                                        mb.total_fees,
                                        mb.hashes_tried
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!("[miner] error: {e}");
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                        }
                    }
                });
            }

            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await?;
            }
            println!("Shutting down BotCoin node...");
            running.shutdown().await;
        }
        Command::Status { data, rpc } => {
            if let Some(rpc_url) = rpc {
                let st: StatusResponse =
                    http_json_request(&rpc_url, Method::GET, "/status", None::<&()>).await?;
                println!(
                    "network          : {}\ngenesis          : {}\nheight           : {} (headers: {})\nbest_block_hash  : {}\nchain_work       : {}\nbits             : {} (difficulty: {:.4})\nhashrate_est     : {:.2} H/s\ntotal_issued     : {}\nutxos            : {}\nutxo_set_hash    : {}\ndb_size_bytes    : {}\nmempool_txs      : {} ({} bytes)\npeers            : {} (in: {}, out: {})\nsync_status      : {} (best_peer_height: {})\np2p_security     : {}\npq_peer_id       : {}\npq_consensus     : active={} legacy_sunset={}\nuptime_secs      : {}",
                    st.network,
                    st.genesis_hash,
                    st.height,
                    st.headers_height,
                    st.best_block_hash,
                    st.chain_work,
                    st.bits,
                    st.difficulty,
                    st.network_hashrate_hps,
                    format_bot(st.total_issued),
                    st.utxo_count,
                    st.utxo_set_hash,
                    st.db_size_bytes,
                    st.mempool_size,
                    st.mempool_bytes,
                    st.peer_count,
                    st.inbound_peers,
                    st.outbound_peers,
                    st.sync_status,
                    st.best_peer_height,
                    st.p2p_security_mode,
                    st.pq_peer_id,
                    st.pq_active,
                    st.legacy_output_sunset,
                    st.uptime_secs
                );
            } else {
                let chain = Blockchain::open_or_create(&data, network)?;
                let tip = chain.tip_entry();
                println!(
                    "network          : {}\ndatabase         : {} ({} bytes)\ngenesis          : {}\nheight           : {}\nbest_block_hash  : {}\nchain_work       : {}\nbits             : 0x{:08x} (difficulty: {:.4})\nhashrate_est     : {:.2} H/s\ntotal_issued     : {}\nutxos            : {}\nutxo_set_hash    : {}\npq_consensus     : active={} legacy_sunset={}",
                    chain.network().network_id(),
                    resolve_db_path(&data).display(),
                    chain.db_size_bytes(),
                    chain.genesis_hash(),
                    tip.height,
                    tip.hash,
                    tip.chain_work,
                    tip.header.bits,
                    chain.current_difficulty(),
                    chain.network_hashrate_hps(120),
                    format_bot(chain.total_issued()),
                    chain.utxos().len(),
                    utxo_set_hash(chain.utxos()),
                    chain.params().is_pq_active(tip.height + 1),
                    chain.params().is_legacy_output_sunset(tip.height + 1),
                );
            }
        }
        Command::Peers { rpc } => {
            let rpc_url =
                rpc.unwrap_or_else(|| format!("http://127.0.0.1:{}", network.default_rpc_port()));
            let peers: Vec<PeerInfo> =
                http_json_request(&rpc_url, Method::GET, "/peers", None::<&()>).await?;
            if peers.is_empty() {
                println!("No connected peers.");
            } else {
                for p in peers {
                    println!(
                        "peer#{} {} ({}) kx={} pq_peer_id={} height={} rx_msgs={} rx_bytes={} misbehavior={}",
                        p.id,
                        p.remote_addr,
                        if p.outbound { "out" } else { "in" },
                        p.tls_kx_group,
                        p.pq_peer_id,
                        p.best_height,
                        p.messages_received,
                        p.bytes_received,
                        p.misbehavior_score
                    );
                }
            }
        }
        Command::Migrate { from, to } => {
            let target_db = resolve_db_path(&to);
            let report = Blockchain::migrate_json_to_redb(&from, &target_db, network)?;
            println!("Migration succeeded and verified by full genesis-to-tip replay!");
            println!("  Network    : {}", report.network);
            println!("  Source JSON: {}", report.source_json.display());
            println!("  Backup JSON: {}", report.backup_json.display());
            println!("  Target redb: {}", report.target_db.display());
            println!("  Height     : {}", report.height);
            println!("  Tip Hash   : {}", report.tip_hash);
            println!("  UTXO Count : {}", report.utxo_count);
            println!("  Total Issue: {}", format_bot(report.total_issued));
            println!("  Note: original JSON and backup were preserved intact.");
        }
        Command::VerifyChain { data } => {
            let chain = Blockchain::open_or_create(&data, network)?;
            chain.validate_full_chain()?;
            println!(
                "Full consensus replay verified OK: height={}, tip={}, utxos={}",
                chain.height(),
                chain.tip_hash(),
                chain.utxos().len()
            );
        }
        Command::Wallet { command } => match command {
            WalletCommand::Create {
                output,
                passphrase,
                legacy_ed25519,
            } => {
                let alg = if legacy_ed25519 {
                    eprintln!(
                        "WARNING: Creating legacy Ed25519 wallet (NOT quantum-resistant). Use default ML-DSA-65 for PQ security."
                    );
                    SignatureAlgorithm::Ed25519
                } else {
                    SignatureAlgorithm::MlDsa65
                };
                let (wallet, phrase) = Wallet::generate_with_algorithm(network, alg);
                wallet.save(&output, passphrase.as_deref())?;
                println!("Wallet created ({})", network.network_id());
                println!(
                    "  Format   : {}",
                    if wallet.is_quantum_resistant() {
                        "BotCoin PQ Wallet v2 (NIST FIPS 204 ML-DSA-65)"
                    } else {
                        "Legacy Ed25519 (quantum-vulnerable)"
                    }
                );
                println!("  File     : {}", output.display());
                println!("  Encrypted: {}", passphrase.is_some());
                println!("  Address  : {}", wallet.address());
                println!("  Recovery Phrase (24 words - store offline securely!):");
                println!("  {phrase}");
            }
            WalletCommand::Recover {
                phrase,
                output,
                passphrase,
                legacy_ed25519,
            } => {
                let alg = if legacy_ed25519 {
                    SignatureAlgorithm::Ed25519
                } else {
                    SignatureAlgorithm::MlDsa65
                };
                let wallet = Wallet::from_mnemonic_with_algorithm(network, &phrase, alg)?;
                wallet.save(&output, passphrase.as_deref())?;
                println!(
                    "Wallet recovered ({} / {})",
                    network.network_id(),
                    wallet.algorithm()
                );
                println!("  File   : {}", output.display());
                println!("  Address: {}", wallet.address());
            }
            WalletCommand::Address {
                wallet,
                passphrase,
                index,
            } => {
                let w = Wallet::load(&wallet, passphrase.as_deref())?;
                println!("{}", w.address_at(index));
            }
            WalletCommand::Backup { wallet, passphrase } => {
                let w = Wallet::load(&wallet, passphrase.as_deref())?;
                println!("{}", w.recovery_phrase());
            }
            WalletCommand::Balance {
                data,
                rpc,
                wallet,
                passphrase,
                index,
            } => {
                let w = Wallet::load(&wallet, passphrase.as_deref())?;
                let addr = w.address_at(index);
                let addr_str = addr.encode();
                if addr.is_legacy() {
                    eprintln!(
                        "WARNING: This is a legacy Ed25519 address (quantum-vulnerable). Migrate UTXOs to a PQ ML-DSA-65 address."
                    );
                }
                if let Some(rpc_url) = rpc {
                    let resp: UtxosResponse = http_json_request(
                        &rpc_url,
                        Method::GET,
                        &format!("/utxos/{addr_str}"),
                        None::<&()>,
                    )
                    .await?;
                    println!("Address  : {} ({})", resp.address, w.algorithm());
                    println!("Spendable: {}", format_bot(resp.spendable_balance));
                    println!("Immature : {}", format_bot(resp.immature_balance));
                    println!("UTXOs    : {}", resp.utxos.len());
                } else {
                    let chain = Blockchain::open_or_create(&data, w.network())?;
                    let (spendable, immature, utxos) = chain.address_utxos(&addr_str);
                    println!("Address  : {addr_str} ({})", w.algorithm());
                    println!("Spendable: {}", format_bot(spendable));
                    println!("Immature : {}", format_bot(immature));
                    println!("UTXOs    : {}", utxos.len());
                }
            }
            WalletCommand::Send {
                wallet,
                passphrase,
                index,
                to,
                amount,
                fee_per_byte,
                rpc,
            } => {
                if !amount.is_finite() || amount <= 0.0 {
                    return Err("amount must be a positive finite number".into());
                }
                let units = (amount * COIN as f64).round() as u64;
                let w = Wallet::load(&wallet, passphrase.as_deref())?;
                let from_addr = w.address_at(index).encode();

                let utxo_resp: UtxosResponse = http_json_request(
                    &rpc,
                    Method::GET,
                    &format!("/utxos/{from_addr}"),
                    None::<&()>,
                )
                .await?;
                if utxo_resp.network != w.network() {
                    return Err(format!(
                        "node network ({}) does not match wallet network ({})",
                        utxo_resp.network,
                        w.network()
                    )
                    .into());
                }
                let available: Vec<_> = utxo_resp
                    .utxos
                    .into_iter()
                    .map(|u| (u.outpoint, u.coin))
                    .collect();

                let (signed_tx, fee) = w.build_and_sign_tx(
                    &available,
                    &to,
                    units,
                    fee_per_byte,
                    index,
                    utxo_resp.next_height,
                    utxo_resp.coinbase_maturity,
                )?;

                let resp: BroadcastTxResponse =
                    http_json_request(&rpc, Method::POST, "/tx/broadcast", Some(&signed_tx))
                        .await?;
                println!(
                    "Transaction broadcast successfully! (tx v{} / {})",
                    signed_tx.version,
                    w.algorithm()
                );
                println!("  TXID  : {}", resp.txid);
                println!("  Size  : {} bytes", signed_tx.serialized_size());
                println!("  From  : {from_addr}");
                println!("  To    : {to}");
                println!("  Amount: {}", format_bot(units));
                println!("  Fee   : {}", format_bot(fee));
            }
            WalletCommand::MigrateUtxos {
                legacy_wallet,
                passphrase,
                index,
                to_pq_address,
                fee_per_byte,
                rpc,
            } => {
                let w = Wallet::load(&legacy_wallet, passphrase.as_deref())?;
                let from_addr = w.address_at(index).encode();
                let utxo_resp: UtxosResponse = http_json_request(
                    &rpc,
                    Method::GET,
                    &format!("/utxos/{from_addr}"),
                    None::<&()>,
                )
                .await?;
                let available: Vec<_> = utxo_resp
                    .utxos
                    .into_iter()
                    .map(|u| (u.outpoint, u.coin))
                    .collect();
                let (signed_tx, migrated, fee) = w.build_utxo_migration_tx(
                    &available,
                    &to_pq_address,
                    fee_per_byte,
                    index,
                    utxo_resp.next_height,
                    utxo_resp.coinbase_maturity,
                )?;
                let resp: BroadcastTxResponse =
                    http_json_request(&rpc, Method::POST, "/tx/broadcast", Some(&signed_tx))
                        .await?;
                println!("Legacy UTXO -> PQ ML-DSA-65 migration broadcast!");
                println!("  TXID    : {}", resp.txid);
                println!("  From    : {from_addr} (legacy Ed25519)");
                println!("  To      : {to_pq_address} (PQ ML-DSA-65 v2)");
                println!("  Migrated: {}", format_bot(migrated));
                println!("  Fee     : {}", format_bot(fee));
            }
        },
        Command::Mine {
            data,
            rpc,
            wallet,
            passphrase,
            address,
            blocks,
            threads,
        } => {
            let payout_addr = if let Some(addr_str) = address {
                Address::decode_for_network(&addr_str, network)?
            } else if let Some(wallet_path) = wallet {
                let w = Wallet::load(&wallet_path, passphrase.as_deref())?;
                if w.network() != network {
                    return Err(
                        format!("wallet is for {}, expected {}", w.network(), network).into(),
                    );
                }
                w.address()
            } else {
                return Err("provide either --wallet <path> or --address <botcoin_address>".into());
            };

            if let Some(rpc_url) = rpc {
                let req = MineRequest {
                    address: payout_addr.encode(),
                    blocks,
                    threads: threads.max(1),
                };
                let resp: MineResponse =
                    http_json_request(&rpc_url, Method::POST, "/mine", Some(&req)).await?;
                for m in resp.mined {
                    println!(
                        "mined height {} hash {} (txs={}, subsidy={}, fees={}, hashes={})",
                        m.height,
                        m.hash,
                        m.tx_count,
                        format_bot(m.subsidy),
                        format_bot(m.fees),
                        m.hashes_tried
                    );
                }
            } else {
                let mut chain = Blockchain::open_or_create(&data, network)?;
                for _ in 0..blocks {
                    let mb = mine_block_template(
                        &chain,
                        None,
                        &payout_addr,
                        unix_now(),
                        threads.max(1),
                        b"BotCoin-CLI-Miner",
                        None,
                    )?
                    .ok_or("mining aborted before finding valid PoW")?;
                    chain.add_block(mb.block, unix_now())?;
                    println!(
                        "mined height {} hash {} (subsidy={}, hashes={})",
                        chain.height(),
                        mb.hash,
                        format_bot(mb.subsidy),
                        mb.hashes_tried
                    );
                }
            }
        }
    }

    Ok(())
}
