# Thor proving ground — si-zero-knowledge 0.2.0

Measured 2026-12-26. Harness: `examples/proving_ground.rs`
(`cargo run --release --example proving_ground`), deterministic secrets
derived from the proof index; proof nonces are random, so the counts are
the deterministic cross-machine check. Teaching toy only — must not
protect anything; these numbers measure throughput and verify/reject
behaviour, not security.

## Thor (Jetson AGX Thor, aarch64, cargo 1.100.1)

```
schnorr_n=2000 schnorr_ok=2000 wrong_key_rejected=2000
schnorr_prove_verify_reject_s=0.7307 per_proof_ms=0.365
dleq_n=1000 dleq_ok=1000
dleq_prove_verify_s=0.3952 per_proof_ms=0.395
checks=all_schnorr_verify,all_wrong_keys_rejected,all_dleq_verify ALL PASS
```

## ProArt cross-check (x86_64 WSL, cargo 1.93.1)

```
schnorr_n=2000 schnorr_ok=2000 wrong_key_rejected=2000
schnorr_prove_verify_reject_s=0.7285 per_proof_ms=0.364
dleq_n=1000 dleq_ok=1000
dleq_prove_verify_s=0.4106 per_proof_ms=0.411
checks=all_schnorr_verify,all_wrong_keys_rejected,all_dleq_verify ALL PASS
```

Deterministic check: counts match exactly on both machines
(2000/2000 Schnorr verify, 2000/2000 wrong keys rejected, 1000/1000 DLEQ
verify), and per-proof times agree within a few percent.
