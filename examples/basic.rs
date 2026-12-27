//! Basic use: Schnorr proof of knowledge, plus wrong-key rejection.
//! Teaching toy only -- must not protect anything.
use curve25519_dalek::scalar::Scalar;
use si_zero_knowledge::SchnorrProof;

fn main() {
    let secret = Scalar::random(&mut rand::rngs::OsRng);
    let (proof, public_key) = SchnorrProof::prove(&secret);
    assert!(proof.verify(&public_key));
    println!("schnorr proof verified");

    let other_secret = Scalar::random(&mut rand::rngs::OsRng);
    let (_, other_public) = SchnorrProof::prove(&other_secret);
    assert!(!proof.verify(&other_public));
    println!("wrong public key rejected");
}
