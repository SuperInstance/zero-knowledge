# Changelog

## 0.2.2

Textbook documentation release: README rewritten to textbook standard (mathematics, worked examples, API, complexity, limits) verified against the source; no code or API changes.

## 0.2.1

Hardening release: homepage=repository removed (STANDARDS); version 0.2.0->0.2.1; README related-crates cross-links; CI: fmt + clippy --all-targets + timeout/concurrency caps.

## 0.2.0

- Labelled a teaching toy.
- Breaking: range proofs are not supported. `RangeProof::prove` and `verify` return an error.
- Breaking: `SigmaProtocol::simulate` takes the public key it simulates for.
- Breaking: `FiatShamirHash` length-prefixes its context, so its outputs differ from 0.1.
- Licence is MIT.
