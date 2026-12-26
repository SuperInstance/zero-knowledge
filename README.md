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

## Usage

```rust
use si_zero_knowledge::SchnorrProof;
use curve25519_dalek::scalar::Scalar;

let secret = Scalar::random(&mut rand::rngs::OsRng);
let (proof, public_key) = SchnorrProof::prove(&secret);
assert!(proof.verify(&public_key));
```

## License

MIT
