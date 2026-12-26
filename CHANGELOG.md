# Changelog

## 0.2.0

- Labelled a teaching toy.
- Breaking: range proofs are not supported. `RangeProof::prove` and `verify` return an error.
- Breaking: `SigmaProtocol::simulate` takes the public key it simulates for.
- Breaking: `FiatShamirHash` length-prefixes its context, so its outputs differ from 0.1.
- Licence is MIT.
