# si-zero-knowledge: a teaching toy that must not protect anything

**A teaching toy: it has no published test vectors and no review, and it must not protect anything.**

Schnorr proofs of knowledge of a discrete logarithm, DLEQ proofs (the same
secret under two generators), the sigma-protocol transcript shape they share,
and a Fiat-Shamir challenge hasher — over the Ristretto group, in Rust,
written to be read. Range proofs are **not supported**: `prove` and `verify`
return an error, deliberately.

## The idea in one paragraph

A proof of knowledge lets a prover convince a verifier "I know the secret
`x` behind the public value `P = x*G`" without revealing `x`. The classical
pattern is a three-move conversation — commitment, challenge, response —
called a *sigma protocol* because the transcript has that shape. The prover
first commits to a random nonce, the verifier replies with a random
challenge the prover could not have predicted, and the prover answers with a
value that only someone knowing both the nonce and the secret could produce.
The Fiat-Shamir transform replaces the verifier's random challenge with a
hash of the transcript so far, turning the conversation into a single
self-contained proof object. Everything in this crate is that paragraph,
instantiated twice.

## Mathematics

Work in the Ristretto group (prime order `l`, additive notation), with
generator `G` the Ristretto basepoint and scalars in `Z/lZ`. The public key
is `P = x*G`; recovering `x` from `P` is the discrete logarithm problem,
assumed hard.

### Schnorr proof

```text
prover:  choose random k,  R = k*G                 (commitment)
         c = H(G || P || R)                        (Fiat-Shamir challenge)
         s = k + c*x                               (response)
proof:   (R, s)
verify:  recompute c;  check  s*G == R + c*P
```

Correctness is one line of algebra:
`s*G = (k + c*x)*G = k*G + c*(x*G) = R + c*P`.

Why it convinces: if a prover could answer *two different* challenges
`c != c'` for the same commitment `R`, with responses `s, s'`, then
subtracting gives `(s - s')*G = (c - c')*P`, so
`x = (s - s') / (c - c')` — the secret is extractable from two accepting
transcripts. A prover who does not know `x` can therefore answer at most one
challenge per commitment, and since `c` is a hash of `R` itself, they cannot
choose `R` after seeing `c`. (That is the proof sketch; the full argument
needs the random-oracle model for `H`, which is why real deployments care
intensely about exactly what goes into the hash — see Limits.)

Why it leaks nothing (in the interactive version): a simulator who knows
only `P` can pick random `c, s` and set `R = s*G - c*P`; the resulting
transcript verifies and has the same distribution as a real one.
`SigmaProtocol::simulate` is exactly this construction, included so you can
see that an accepting transcript, by itself, is not evidence — the
challenge's unpredictability is what does the work.

### DLEQ proof

Discrete-log *equality*: given two generators `G1, G2` and public values
`P1 = x*G1`, `P2 = x*G2`, prove the *same* `x` underlies both, without
revealing it. It is two Schnorr proofs sharing one nonce and one challenge:

```text
prover:  choose random k,  R1 = k*G1,  R2 = k*G2
         c = H(G1 || G2 || P1 || P2 || R1 || R2)
         s = k + c*x
proof:   (R1, R2, s)
verify:  check  s*G1 == R1 + c*P1   and   s*G2 == R2 + c*P2
```

Sharing `k` and `c` is the point: separate proofs would show knowledge of
*some* secret behind each `P_i`, not that they are the same secret. The
extraction argument above applies to either equation, and the two together
force a single `x`.

### Fiat-Shamir hashing here

`FiatShamirHash` is a small utility: it hashes a length-prefixed context
string plus compressed points (or bytes) with SHA-256 and reduces the digest
modulo `l` to a challenge scalar. The length prefix matters — without it,
context `"ab"` with data `"c"` and context `"a"` with data `"bc"` would hash
identically. Note honestly: the Schnorr and DLEQ implementations above do
**not** use `FiatShamirHash`; they hash the bare compressed points with no
domain-separation context. That is one of the reasons this is a teaching
toy (see Limits).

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

// A proof does not verify against a different public key.
let other = Scalar::random(&mut rand::rngs::OsRng)
    * curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
assert!(!proof.verify(&other));
```

DLEQ, with a second generator derived by hashing (any point whose discrete
log to base `G` is unknown will do for the lesson):

```rust
use si_zero_knowledge::DLEQProof;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::scalar::Scalar;

let secret = Scalar::random(&mut rand::rngs::OsRng);
let g2 = Scalar::from(7u64) * G; // toy second generator
let (proof, p1, p2) = DLEQProof::prove(&secret, &G, &g2);
assert!(proof.verify(&G, &g2, &p1, &p2));
```

## API

| Type | Meaning | Key operations |
|---|---|---|
| `SchnorrProof` | `(commitment R, response s)` | `prove(x) -> (proof, P)`, `prove_with_public`, `verify(P) -> bool` |
| `DLEQProof` | `(r1, r2, s)` for two generators | `prove(x, g1, g2)`, `prove_with_publics`, `verify(g1, g2, p1, p2) -> bool` |
| `SigmaProtocol` | Bare `(commitment, challenge, response)` transcript | `new`, `verify(closure)`, `commitment_nonzero`, `simulate(c, s, G, P)` |
| `FiatShamirHash` | Context-bound challenge hasher (not used by the proofs above) | `new(context)`, `hash_point`, `hash_points`, `hash_many`, `hash_bytes` |
| `RangeProof` | **Not supported** — both entry points return `Err(RangeProofUnsupported)` | `prove`, `verify` |

Nonces are drawn fresh from the OS RNG on every `prove` call. That is not a
detail: reusing a nonce `k` across two challenges is precisely the
two-transcript situation that extracts the secret.

## Complexity

Proving and verifying are a constant number of scalar multiplications and
one SHA-256 over a few 32-byte compressed points: `O(1)` time and space.
Proofs are two group elements plus a scalar (Schnorr) or three elements
counting both commitments (DLEQ), in uncompressed in-memory form; this crate
defines no wire format or serialisation.

## Limits and failure modes

- **Teaching toy**: no review, no test vectors, no security claim. It must
  not protect anything.
- Challenges bind only the points listed above. There is no domain
  separator, no protocol/context string, no message, and no verifier or
  session identity in the hash — so a proof is replayable wherever the same
  public key is accepted, and cross-protocol reuse is not prevented. Real
  Schnorr deployments (e.g. BIP-340) specify all of this exactly; this crate
  specifies none of it.
- The challenge is a 256-bit SHA-256 digest reduced modulo the group order
  (`Scalar::from_bytes_mod_order`), not a wide reduction; the resulting bias
  is tiny but a reviewed construction would not leave it unexamined.
- `SigmaProtocol::verify` runs whatever closure you hand it; it is a
  transcript container, not a verifier. `simulate` shows accepting
  transcripts can be manufactured when the challenge is chosen first.
- Range proofs do not exist here. An earlier placeholder whose `verify`
  accepted everything was removed; the type remains only so callers get an
  explicit error instead of a silent pass.

## Examples and measured numbers

```bash
cargo run --example basic
cargo run --release --example proving_ground
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

`examples/basic.rs` creates and verifies a Schnorr proof and shows a wrong
public key being rejected; `examples/proving_ground.rs` is the scale
harness. Measured scale numbers:
[docs/THOR-PROVING-GROUND.md](docs/THOR-PROVING-GROUND.md).

## References

- Schnorr, C. P. "Efficient Signature Generation by Smart Cards." *Journal
  of Cryptology* 4 (1991).
- Fiat, A. & Shamir, A. "How to Prove Yourself." CRYPTO 1986.
- Chaum, D. & Pedersen, T. P. "Wallet Databases with Observers." CRYPTO 1992
  (DLEQ proofs).
- RFC 9496, "The ristretto255 and decaf448 Groups."

## Related crates

- [si-commitment-scheme](https://crates.io/crates/si-commitment-scheme) — A teaching toy that must not protect anything: Pedersen and salted hash commitments
- [si-homomorphic-hash](https://crates.io/crates/si-homomorphic-hash) — Teaching toy, must not protect anything: additive and multiset hashing over Ristretto

## License

MIT
