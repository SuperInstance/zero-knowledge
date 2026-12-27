// Compile-verified copy of the CONTRACT.md example.
fn main() {
    use si_zero_knowledge::FiatShamirHash;
    let h = FiatShamirHash::new("contract-example");
    let c1 = h.hash_bytes(b"statement");
    let c2 = h.hash_bytes(b"statement");
    assert_eq!(c1, c2);
}
