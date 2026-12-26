//! Range proofs: **not supported**.
//!
//! Version 0.1 had a placeholder here whose `verify` accepted every input.
//! Both functions now return an error.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

/// The basepoint generator.
pub const G: RistrettoPoint = curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;

/// Range proofs are not implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeProofUnsupported;

impl std::fmt::Display for RangeProofUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("range proofs are not supported by this crate")
    }
}

impl std::error::Error for RangeProofUnsupported {}

/// The shape of the old placeholder proof. It proves nothing.
#[derive(Debug, Clone)]
pub struct RangeProof {
    /// Bit-length of the range.
    pub n_bits: usize,
    /// Commitments to each bit.
    pub bit_commitments: Vec<RistrettoPoint>,
    /// Aggregate response.
    pub response: Scalar,
}

impl RangeProof {
    /// Always returns an error: range proofs are not supported.
    pub fn prove(
        _value: u64,
        _n_bits: usize,
    ) -> Result<(Self, RistrettoPoint), RangeProofUnsupported> {
        Err(RangeProofUnsupported)
    }

    /// Always returns an error: range proofs are not supported.
    pub fn verify(&self, _commitment: &RistrettoPoint) -> Result<bool, RangeProofUnsupported> {
        Err(RangeProofUnsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_accepted() {
        let forged = RangeProof {
            n_bits: 8,
            bit_commitments: vec![G; 8],
            response: Scalar::from(0u64),
        };
        assert_eq!(forged.verify(&G), Err(RangeProofUnsupported));
        for n in [0, 8, 64, usize::MAX] {
            assert!(RangeProof::prove(5, n).is_err());
        }
    }
}
