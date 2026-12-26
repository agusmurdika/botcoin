#![no_main]

use botcoin_core::{
    ml_dsa_65_verify, ml_kem_768_decapsulate_expanded, ml_kem_768_encapsulate, MlKem768Keypair,
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    match data[0] % 4 {
        0 => {
            // Fuzz ML-DSA-65 verification with arbitrary lengths & byte patterns.
            let body = &data[1..];
            let pk_len = body.len().min(ML_DSA_65_PK_LEN);
            let pk = &body[..pk_len];
            let rest = &body[pk_len..];
            let sig_len = rest.len().min(ML_DSA_65_SIG_LEN);
            let sig = &rest[..sig_len];
            let msg = &rest[sig_len..];
            let _ = ml_dsa_65_verify(pk, msg, b"fuzz-ctx", sig);
        }
        1 => {
            // Fuzz ML-KEM-768 encapsulation against arbitrary candidate encapsulation keys.
            let body = &data[1..];
            let ek = &body[..body.len().min(ML_KEM_768_EK_LEN + 16)];
            let _ = ml_kem_768_encapsulate(ek);
        }
        2 => {
            // Fuzz ML-KEM-768 decapsulation against arbitrary ciphertexts using a fixed seed.
            let body = &data[1..];
            let kp = MlKem768Keypair::from_seed([0x5Au8; 64]);
            let ct = &body[..body.len().min(ML_KEM_768_CT_LEN + 16)];
            let _ = kp.decapsulate(ct);
        }
        _ => {
            // Fuzz ML-KEM-768 expanded decapsulation key + ciphertext parsing.
            let body = &data[1..];
            let dk_len = body.len().min(ML_KEM_768_DK_LEN);
            let dk = &body[..dk_len];
            let ct = &body[dk_len..];
            let _ = ml_kem_768_decapsulate_expanded(dk, ct);
        }
    }
});
