//! Scale harness: deterministic secrets, measured prove/verify timings.
//! Proof nonces are random, so counts (not proof bytes) are the
//! deterministic cross-machine check. Teaching toy only.
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha256};
use si_zero_knowledge::{DLEQProof, SchnorrProof};
use std::time::Instant;

fn secret(i: u64) -> Scalar {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&i.to_le_bytes());
    seed[8] = 0x5a;
    Scalar::from_bytes_mod_order(seed)
}

fn main() {
    let n: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000);

    let t = Instant::now();
    let mut schnorr_ok = 0u64;
    let mut wrong_rejected = 0u64;
    for i in 0..n {
        let (proof, public) = SchnorrProof::prove(&secret(i));
        if proof.verify(&public) {
            schnorr_ok += 1;
        }
        let wrong = secret(i + 1_000_000) * RISTRETTO_BASEPOINT_POINT;
        if !proof.verify(&wrong) {
            wrong_rejected += 1;
        }
    }
    let schnorr_s = t.elapsed().as_secs_f64();
    assert_eq!(schnorr_ok, n);
    assert_eq!(wrong_rejected, n);

    let g1 = RISTRETTO_BASEPOINT_POINT;
    let g2 = Scalar::from_bytes_mod_order(Sha256::digest(g1.compress().as_bytes()).into()) * g1;
    let m = n / 2;
    let t = Instant::now();
    let mut dleq_ok = 0u64;
    for i in 0..m {
        let (proof, p1, p2) = DLEQProof::prove(&secret(i), &g1, &g2);
        if proof.verify(&g1, &g2, &p1, &p2) {
            dleq_ok += 1;
        }
    }
    let dleq_s = t.elapsed().as_secs_f64();
    assert_eq!(dleq_ok, m);

    println!("schnorr_n={n} schnorr_ok={schnorr_ok} wrong_key_rejected={wrong_rejected}");
    println!(
        "schnorr_prove_verify_reject_s={schnorr_s:.4} per_proof_ms={:.3}",
        schnorr_s * 1e3 / n as f64
    );
    println!("dleq_n={m} dleq_ok={dleq_ok}");
    println!(
        "dleq_prove_verify_s={dleq_s:.4} per_proof_ms={:.3}",
        dleq_s * 1e3 / m as f64
    );
    println!("checks=all_schnorr_verify,all_wrong_keys_rejected,all_dleq_verify ALL PASS");
}
