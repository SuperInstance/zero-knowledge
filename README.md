# si-zero-knowledge: a teaching toy that must not protect anything

**A teaching toy: it has no published test vectors and no review, and it must not protect anything.**

Schnorr proofs, DLEQ proofs, sigma protocol foundations,
and Fiat-Shamir transform in Rust.

## Features

- **Schnorr proofs** — proof of knowledge of discrete logarithm
- **DLEQ proofs** — discrete log equality across two generators
- **Range proofs** — not supported: `prove` and `verify` return an error
- **Sigma protocols** — generic commitment-challenge-response framework
- **Fiat-Shamir** — non-interactive proof transform via hashing

## Install

```toml
[dependencies]
si-zero-knowledge = "0.2"
```

## Usage

```rust
use si_zero_knowledge::SchnorrProof;
use curve25519_dalek::scalar::Scalar;

let secret = Scalar::random(&mut rand::rngs::OsRng);
let (proof, public_key) = SchnorrProof::prove(&secret);
assert!(proof.verify(&public_key));
```

## Example

`examples/basic.rs` creates and verifies a Schnorr proof and shows a wrong public key being rejected; `examples/proving_ground.rs` is the scale harness.

```bash
cargo run --example basic
cargo run --release --example proving_ground
```

Measured scale numbers: [docs/THOR-PROVING-GROUND.md](docs/THOR-PROVING-GROUND.md).

## Related crates

- [si-commitment-scheme](https://crates.io/crates/si-commitment-scheme) — A teaching toy that must not protect anything: Pedersen and salted hash commitments
- [si-homomorphic-hash](https://crates.io/crates/si-homomorphic-hash) — Teaching toy, must not protect anything: additive and multiset hashing over Ristretto

## License

MIT
