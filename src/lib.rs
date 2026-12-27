//! # si-zero-knowledge
//!
//! **A teaching toy. It must not protect anything.**
//!
//! Zero-knowledge proof primitives including Schnorr proofs, discrete log
//! equality proofs (DLEQ), sigma protocol
//! foundations, and the Fiat-Shamir transform.
//!
//! ## Modules
//!
//! - [`schnorr`] — Schnorr proof of knowledge of discrete log
//! - [`dleq`] — Discrete log equality proofs
//! - [`range`] — Range proofs: not supported
//! - [`sigma`] — Sigma protocol foundations
//! - [`fiat_shamir`] — Fiat-Shamir heuristic for non-interactive proofs

#![forbid(unsafe_code)]
pub mod dleq;
pub mod fiat_shamir;
pub mod range;
pub mod schnorr;
pub mod sigma;

pub use dleq::DLEQProof;
pub use fiat_shamir::FiatShamirHash;
pub use range::RangeProof;
pub use schnorr::SchnorrProof;
pub use sigma::SigmaProtocol;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
