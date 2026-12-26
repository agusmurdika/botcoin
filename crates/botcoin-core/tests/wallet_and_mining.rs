use botcoin_core::{mine_block_template, Address, Blockchain, Mempool, Network, Wallet, COIN};
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[test]
fn wallet_backup_recovery_encryption_and_address_checksum() {
    let (wallet, phrase) = Wallet::generate(Network::Mainnet);
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert_eq!(wallet.recovery_phrase(), phrase);

    // Recover deterministically from 24-word phrase across multiple derived indices.
    let recovered = Wallet::from_mnemonic(Network::Mainnet, &phrase).unwrap();
    for idx in 0..5 {
        assert_eq!(wallet.address_at(idx), recovered.address_at(idx));
        assert!(wallet.address_at(idx).encode().starts_with("bot1"));
    }
    assert_ne!(wallet.address_at(0), wallet.address_at(1));

    // Bech32m checksum detects single-character typo.
    let mut typo = wallet.address().encode();
    let last = typo.pop().unwrap();
    typo.push(if last == 'q' { 'p' } else { 'q' });
    assert!(Address::decode(&typo).is_err());

    // Encrypted save & load with PBKDF2 + ChaCha20-Poly1305.
    let enc_path =
        std::env::temp_dir().join(format!("botcoin-wallet-enc-{}.json", std::process::id()));
    wallet
        .save(&enc_path, Some("strong-secret-passphrase"))
        .unwrap();

    // Raw file must NOT contain plaintext seed_hex.
    let raw = fs::read_to_string(&enc_path).unwrap();
    assert!(raw.contains("\"encrypted\": true"));
    assert!(!raw.contains("seed_hex"));

    // Wrong or missing passphrase MUST fail.
    assert!(Wallet::load(&enc_path, None).is_err());
    assert!(Wallet::load(&enc_path, Some("wrong-pass")).is_err());

    // Right passphrase recovers identical keys.
    let loaded = Wallet::load(&enc_path, Some("strong-secret-passphrase")).unwrap();
    assert_eq!(loaded.address_at(0), wallet.address_at(0));
    assert_eq!(loaded.address_at(3), wallet.address_at(3));
    let _ = fs::remove_file(&enc_path);
}

#[test]
fn multithreaded_cpu_mining_and_mempool_fee_priority() {
    let mut chain = Blockchain::for_network(Network::Testnet);
    let (miner, _) = Wallet::generate(Network::Testnet);
    let (recipient, _) = Wallet::generate(Network::Testnet);

    // Mine 11 blocks on real Testnet difficulty (0x1f0fffff ~ 4096 hashes/block) using 2 CPU threads
    // so block 1's coinbase matures (testnet maturity = 10).
    let mut ts = chain.tip().header.timestamp;
    for _ in 0..11 {
        ts += 120;
        let mb = mine_block_template(&chain, None, &miner.address(), ts, 2, b"mt-miner", None)
            .unwrap()
            .unwrap();
        mb.block.header.check_pow(chain.params()).unwrap();
        chain.add_block(mb.block, ts).unwrap();
    }
    assert_eq!(chain.height(), 11);

    let (spendable, immature, utxos) = chain.address_utxos(&miner.address().encode());
    assert_eq!(spendable, 2 * 25 * COIN); // blocks 1 & 2 mature at next_height = 12 (1+10<=12, 2+10<=12)
    assert_eq!(immature, 9 * 25 * COIN);

    let next_height = chain.height() + 1;
    let maturity = chain.params().coinbase_maturity;
    let mature_utxos: Vec<_> = utxos
        .into_iter()
        .filter(|(_, c)| !c.coinbase || next_height >= c.height + maturity)
        .collect();
    assert_eq!(mature_utxos.len(), 2);

    // Create two non-conflicting transactions with different fee rates from separate mature UTXOs.
    let (tx_low, fee_low) = miner
        .build_and_sign_tx(
            &[mature_utxos[0].clone()],
            &recipient.address().encode(),
            5 * COIN,
            2,
            0,
            next_height,
            maturity,
        )
        .unwrap();
    let (tx_high, fee_high) = miner
        .build_and_sign_tx(
            &[mature_utxos[1].clone()],
            &recipient.address().encode(),
            5 * COIN,
            20,
            0,
            next_height,
            maturity,
        )
        .unwrap();
    assert!(fee_high > fee_low);

    let mut mp = Mempool::new(chain.params().clone());
    let mtp = chain.median_time_past(chain.tip_hash());
    mp.add_transaction(
        tx_low.clone(),
        chain.utxos(),
        chain.height() + 1,
        mtp,
        ts + 1,
    )
    .unwrap();
    mp.add_transaction(
        tx_high.clone(),
        chain.utxos(),
        chain.height() + 1,
        mtp,
        ts + 2,
    )
    .unwrap();

    // Higher fee-rate transaction MUST be ordered first in mined block!
    ts += 120;
    let mb = mine_block_template(&chain, Some(&mp), &miner.address(), ts, 2, b"fees", None)
        .unwrap()
        .unwrap();
    assert_eq!(mb.block.transactions.len(), 3);
    assert_eq!(mb.block.transactions[1].txid(), tx_high.txid());
    assert_eq!(mb.block.transactions[2].txid(), tx_low.txid());
    assert_eq!(mb.total_fees, fee_low + fee_high);
    chain.add_block(mb.block, ts).unwrap();

    let (rec_bal, _, _) = chain.address_utxos(&recipient.address().encode());
    assert_eq!(rec_bal, 10 * COIN);

    // Verify mining cancellation flag works immediately.
    let cancel = Arc::new(AtomicBool::new(true));
    let cancelled = mine_block_template(
        &chain,
        None,
        &miner.address(),
        ts + 120,
        1,
        b"stop",
        Some(cancel),
    )
    .unwrap();
    assert!(cancelled.is_none());
}
