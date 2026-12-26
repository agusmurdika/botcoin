#![no_main]
use botcoin_core::{
    calculate_next_work_required, check_proof_of_work, ConsensusParams, Hash256, Network, U256,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let bits = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let (target, neg, ovf) = U256::from_compact(bits);
    let _ = U256::block_work(bits);
    if !neg && !ovf {
        let _ = target.to_compact();
    }
    let params = ConsensusParams::for_network(Network::Testnet);
    let mut hash = [0u8; 32];
    if data.len() >= 36 {
        hash.copy_from_slice(&data[4..36]);
    }
    let _ = check_proof_of_work(Hash256(hash), bits, &params);
    if data.len() >= 20 {
        let t1 = u64::from_le_bytes(data[4..12].try_into().unwrap());
        let t2 = u64::from_le_bytes(data[12..20].try_into().unwrap());
        let _ = calculate_next_work_required(t2, t1, bits, &params);
    }
});
