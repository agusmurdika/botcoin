use crate::error::{Error, Result};
use crate::params::ConsensusParams;
use crate::tx::{OutPoint, Transaction};
use crate::uint256::Hash256;
use crate::utxo::{Coin, UtxoSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Default mempool resource limits (calibrated for Post-Quantum ML-DSA-65 tx sizes while
/// capping RAM to prevent OOM DoS).
pub const DEFAULT_MAX_MEMPOOL_TXS: usize = 5_000;
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub txid: Hash256,
    pub fee: u64,
    pub size: usize,
    pub added_time: u64,
}

impl MempoolEntry {
    /// Fee rate in base units per 1,000 bytes (integer arithmetic for deterministic ordering).
    pub fn fee_rate_per_kb(&self) -> u64 {
        let size = (self.size as u128).max(1);
        (((self.fee as u128) * 1000) / size) as u64
    }
}

/// UTXO-validated transaction memory pool inspired by Bitcoin Core's `CTxMemPool`.
/// Enforces strict double-spend rejection, minimum relay fee, signature verification,
/// size/memory bounds, lowest-feerate eviction, and fee-rate prioritized block assembly.
#[derive(Clone, Debug)]
pub struct Mempool {
    params: ConsensusParams,
    entries: HashMap<Hash256, MempoolEntry>,
    /// Tracks every OutPoint currently claimed by a mempool transaction (prevents double-spends).
    spent_outpoints: HashMap<OutPoint, Hash256>,
    /// Outputs created by unconfirmed transactions currently in the mempool (allows tx chaining).
    unconfirmed_outputs: HashMap<OutPoint, Coin>,
    total_bytes: usize,
    max_txs: usize,
    max_bytes: usize,
}

impl Mempool {
    pub fn new(params: ConsensusParams) -> Self {
        Self::with_limits(params, DEFAULT_MAX_MEMPOOL_TXS, DEFAULT_MAX_MEMPOOL_BYTES)
    }

    pub fn with_limits(params: ConsensusParams, max_txs: usize, max_bytes: usize) -> Self {
        Self {
            params,
            entries: HashMap::new(),
            spent_outpoints: HashMap::new(),
            unconfirmed_outputs: HashMap::new(),
            total_bytes: 0,
            max_txs,
            max_bytes,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash256) -> Option<&MempoolEntry> {
        self.entries.get(txid)
    }

    pub fn txids(&self) -> Vec<Hash256> {
        self.entries.keys().copied().collect()
    }

    pub fn entries(&self) -> Vec<&MempoolEntry> {
        let mut list: Vec<&MempoolEntry> = self.entries.values().collect();
        list.sort_by(|a, b| {
            b.fee_rate_per_kb()
                .cmp(&a.fee_rate_per_kb())
                .then_with(|| a.added_time.cmp(&b.added_time))
                .then_with(|| a.txid.cmp(&b.txid))
        });
        list
    }

    /// Validate and insert a transaction into the mempool.
    pub fn add_transaction(
        &mut self,
        tx: Transaction,
        utxos: &UtxoSet,
        next_height: u64,
        median_time_past: u64,
        now: u64,
    ) -> Result<MempoolEntry> {
        if tx.is_coinbase() {
            return Err(Error::Mempool(
                "coinbase transactions cannot enter the mempool".into(),
            ));
        }
        tx.validate_structure(&self.params)?;
        tx.validate_activation_rules(&self.params, next_height)?;
        if !tx.is_final(next_height, median_time_past) {
            return Err(Error::Mempool(
                "transaction is not yet final (locktime)".into(),
            ));
        }

        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(Error::Mempool("transaction already in mempool".into()));
        }

        let mut input_sum = 0u64;
        for (idx, inp) in tx.inputs.iter().enumerate() {
            // Double-spend check against existing mempool transactions.
            if let Some(conflict_txid) = self.spent_outpoints.get(&inp.previous) {
                return Err(Error::Mempool(format!(
                    "double-spend conflict: outpoint {}:{} already spent by mempool tx {}",
                    inp.previous.txid, inp.previous.vout, conflict_txid
                )));
            }
            // Look up coin in confirmed UTXO set first, then unconfirmed mempool outputs.
            let coin = utxos
                .get(&inp.previous)
                .or_else(|| self.unconfirmed_outputs.get(&inp.previous))
                .ok_or_else(|| {
                    Error::Mempool(format!(
                        "missing or already-spent input {}:{}",
                        inp.previous.txid, inp.previous.vout
                    ))
                })?;

            if coin.coinbase
                && next_height < coin.height.saturating_add(self.params.coinbase_maturity)
            {
                return Err(Error::Mempool(format!(
                    "immature coinbase input (created at {}, matures at {}, next height {})",
                    coin.height,
                    coin.height.saturating_add(self.params.coinbase_maturity),
                    next_height
                )));
            }

            tx.verify_input(idx, self.params.network, &coin.output)?;
            input_sum = input_sum
                .checked_add(coin.output.value)
                .ok_or(Error::Overflow)?;
        }

        let output_sum = tx.total_output_value()?;
        if output_sum > input_sum {
            return Err(Error::Mempool("outputs exceed inputs".into()));
        }
        let fee = input_sum - output_sum;
        let size = tx.serialized_size();
        let min_fee = (size as u64).saturating_mul(self.params.min_relay_fee_per_byte);
        if fee < min_fee {
            return Err(Error::Mempool(format!(
                "fee {fee} below minimum relay fee {min_fee} ({size} bytes)"
            )));
        }

        let entry = MempoolEntry {
            tx,
            txid,
            fee,
            size,
            added_time: now,
        };

        // Collect direct and indirect mempool ancestors of the incoming transaction so eviction
        // never removes a parent that this transaction itself depends on.
        let mut protected_ancestors = std::collections::HashSet::new();
        let mut anc_stack: Vec<Hash256> = entry
            .tx
            .inputs
            .iter()
            .filter_map(|inp| {
                self.entries
                    .contains_key(&inp.previous.txid)
                    .then_some(inp.previous.txid)
            })
            .collect();
        while let Some(anc_id) = anc_stack.pop() {
            if protected_ancestors.insert(anc_id) {
                if let Some(anc_entry) = self.entries.get(&anc_id) {
                    for inp in &anc_entry.tx.inputs {
                        if self.entries.contains_key(&inp.previous.txid) {
                            anc_stack.push(inp.previous.txid);
                        }
                    }
                }
            }
        }

        // Enforce memory and count limits by evicting lowest-feerate non-ancestor transactions.
        while (self.entries.len() >= self.max_txs || self.total_bytes + size > self.max_bytes)
            && !self.entries.is_empty()
        {
            let lowest_id = self
                .entries
                .values()
                .filter(|e| !protected_ancestors.contains(&e.txid))
                .min_by(|a, b| {
                    a.fee_rate_per_kb()
                        .cmp(&b.fee_rate_per_kb())
                        .then_with(|| b.added_time.cmp(&a.added_time))
                })
                .map(|e| (e.txid, e.fee_rate_per_kb()));

            let Some((victim_id, victim_rate)) = lowest_id else {
                return Err(Error::Mempool(
                    "mempool full and no non-ancestor transactions available for eviction".into(),
                ));
            };
            if entry.fee_rate_per_kb() <= victim_rate {
                return Err(Error::Mempool(
                    "mempool full and transaction fee rate too low to evict existing entry".into(),
                ));
            }
            self.remove_with_descendants(&victim_id);
        }

        if self.total_bytes + size > self.max_bytes {
            return Err(Error::Mempool(
                "transaction exceeds mempool capacity".into(),
            ));
        }

        // Commit entry into indexes.
        for inp in &entry.tx.inputs {
            self.spent_outpoints.insert(inp.previous.clone(), txid);
        }
        for (vout, out) in entry.tx.outputs.iter().enumerate() {
            self.unconfirmed_outputs.insert(
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                Coin {
                    output: out.clone(),
                    height: u64::MAX,
                    coinbase: false,
                },
            );
        }
        self.total_bytes += size;
        self.entries.insert(txid, entry.clone());
        Ok(entry)
    }

    /// Remove a transaction and any unconfirmed descendants that spend its outputs.
    pub fn remove_with_descendants(&mut self, root_txid: &Hash256) {
        let mut stack = vec![*root_txid];
        while let Some(txid) = stack.pop() {
            let Some(entry) = self.entries.remove(&txid) else {
                continue;
            };
            self.total_bytes = self.total_bytes.saturating_sub(entry.size);
            for inp in &entry.tx.inputs {
                if self.spent_outpoints.get(&inp.previous) == Some(&txid) {
                    self.spent_outpoints.remove(&inp.previous);
                }
            }
            for vout in 0..entry.tx.outputs.len() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                self.unconfirmed_outputs.remove(&op);
                if let Some(&child_txid) = self.spent_outpoints.get(&op) {
                    stack.push(child_txid);
                }
            }
        }
    }

    /// Remove transactions confirmed in `block_txs` and any mempool transactions that conflict
    /// with their spent inputs.
    pub fn remove_for_block(&mut self, block_txs: &[Transaction]) {
        for tx in block_txs {
            if tx.is_coinbase() {
                continue;
            }
            let txid = tx.txid();
            if let Some(entry) = self.entries.remove(&txid) {
                self.total_bytes = self.total_bytes.saturating_sub(entry.size);
                for inp in &entry.tx.inputs {
                    if self.spent_outpoints.get(&inp.previous) == Some(&txid) {
                        self.spent_outpoints.remove(&inp.previous);
                    }
                }
                for vout in 0..entry.tx.outputs.len() {
                    self.unconfirmed_outputs.remove(&OutPoint {
                        txid,
                        vout: vout as u32,
                    });
                }
            }
            // Remove any conflicting double-spend txs (and their descendants).
            for inp in &tx.inputs {
                if let Some(&conflict_txid) = self.spent_outpoints.get(&inp.previous) {
                    if conflict_txid != txid {
                        self.remove_with_descendants(&conflict_txid);
                    }
                }
            }
        }
    }

    /// Revalidate all mempool transactions (plus any newly disconnected reorg transactions)
    /// against the updated UTXO set and tip state.
    pub fn revalidate_with_reorg(
        &mut self,
        disconnected_txs: Vec<Transaction>,
        utxos: &UtxoSet,
        next_height: u64,
        median_time_past: u64,
        now: u64,
    ) {
        let mut candidates: Vec<(u64, Transaction)> = Vec::new();
        for tx in disconnected_txs {
            if !tx.is_coinbase() {
                candidates.push((now, tx));
            }
        }
        let mut existing: Vec<MempoolEntry> = self.entries.drain().map(|(_, e)| e).collect();
        existing.sort_by_key(|e| e.added_time);
        for e in existing {
            candidates.push((e.added_time, e.tx));
        }

        self.spent_outpoints.clear();
        self.unconfirmed_outputs.clear();
        self.total_bytes = 0;

        // Multi-pass insertion handles parent->child ordering naturally.
        let mut remaining = candidates;
        for _ in 0..3 {
            let mut next_round = Vec::new();
            let mut progress = false;
            for (ts, tx) in remaining {
                if self
                    .add_transaction(tx.clone(), utxos, next_height, median_time_past, ts)
                    .is_ok()
                {
                    progress = true;
                } else {
                    next_round.push((ts, tx));
                }
            }
            remaining = next_round;
            if !progress || remaining.is_empty() {
                break;
            }
        }
    }

    /// Select highest-feerate valid transactions for a candidate block template, respecting
    /// `max_block_size`, `max_block_txs`, and topological parent-before-child ordering.
    /// Returns `(selected_txs, total_fees)`.
    pub fn select_for_block(
        &self,
        utxos: &UtxoSet,
        next_height: u64,
        median_time_past: u64,
        reserved_bytes: usize,
    ) -> (Vec<Transaction>, u64) {
        let mut sim_utxos: BTreeMap<OutPoint, Coin> = utxos.clone();
        let mut selected = Vec::new();
        let mut total_fees = 0u64;
        let mut used_bytes = reserved_bytes;
        let mut used_pq_sigops = 0usize;

        let mut remaining: Vec<&MempoolEntry> = self.entries();
        loop {
            let mut added_any = false;
            let mut deferred = Vec::new();
            for entry in remaining {
                if selected.len() + 1 >= self.params.max_block_txs {
                    break;
                }
                let tx_weight = 4 + entry.size;
                if used_bytes + tx_weight > self.params.max_block_size {
                    continue;
                }
                let tx_pq_sigops = entry.tx.pq_sigops();
                if used_pq_sigops + tx_pq_sigops > self.params.max_block_pq_sigops {
                    continue;
                }
                if entry
                    .tx
                    .validate_activation_rules(&self.params, next_height)
                    .is_err()
                {
                    continue;
                }
                if !entry.tx.is_final(next_height, median_time_past) {
                    continue;
                }
                // Check all inputs are available in sim_utxos right now (ensures parent-before-child).
                let all_present = entry.tx.inputs.iter().all(|inp| {
                    sim_utxos.get(&inp.previous).is_some_and(|c| {
                        !c.coinbase
                            || next_height >= c.height.saturating_add(self.params.coinbase_maturity)
                    })
                });
                if !all_present {
                    deferred.push(entry);
                    continue;
                }
                // Apply to simulated UTXO set.
                let mut input_sum = 0u64;
                for inp in &entry.tx.inputs {
                    if let Some(coin) = sim_utxos.remove(&inp.previous) {
                        input_sum = input_sum.saturating_add(coin.output.value);
                    }
                }
                let out_sum = entry.tx.total_output_value().unwrap_or(u64::MAX);
                if out_sum > input_sum {
                    continue;
                }
                let fee = input_sum - out_sum;
                let txid = entry.txid;
                for (vout, out) in entry.tx.outputs.iter().enumerate() {
                    sim_utxos.insert(
                        OutPoint {
                            txid,
                            vout: vout as u32,
                        },
                        Coin {
                            output: out.clone(),
                            height: next_height,
                            coinbase: false,
                        },
                    );
                }
                used_bytes += tx_weight;
                used_pq_sigops += tx_pq_sigops;
                total_fees = total_fees.saturating_add(fee);
                selected.push(entry.tx.clone());
                added_any = true;
            }
            if !added_any || deferred.is_empty() {
                break;
            }
            remaining = deferred;
        }
        (selected, total_fees)
    }
}
