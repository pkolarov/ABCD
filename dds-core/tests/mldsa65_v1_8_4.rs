//! Signatures made by DDS 1.8.4 (`pqcrypto-mldsa`) must keep verifying.
//! See `fixtures/v1.8.4/README.md`.
#![cfg(feature = "pq")]

use dds_core::crypto::{hybrid, triple_hybrid};
use dds_core::token::Token;

const MSG: &[u8] = b"dds cross-version ML-DSA-65 vector";

type VerifyFn = fn(&[u8], &[u8], &[u8]) -> Result<(), dds_core::crypto::CryptoError>;

#[test]
fn hybrid_and_triple_hybrid_signatures_from_1_8_4_verify() {
    let cases: [(&str, &[u8], &[u8], VerifyFn); 4] = [
        (
            "hybrid v2",
            include_bytes!("fixtures/v1.8.4/hybrid.pk"),
            include_bytes!("fixtures/v1.8.4/hybrid.v2.sig"),
            hybrid::verify_hybrid_v2,
        ),
        (
            "hybrid v1",
            include_bytes!("fixtures/v1.8.4/hybrid.pk"),
            include_bytes!("fixtures/v1.8.4/hybrid.v1.sig"),
            hybrid::verify_hybrid_v1,
        ),
        (
            "triple v2",
            include_bytes!("fixtures/v1.8.4/triple.pk"),
            include_bytes!("fixtures/v1.8.4/triple.v2.sig"),
            triple_hybrid::verify_triple_hybrid_v2,
        ),
        (
            "triple v1",
            include_bytes!("fixtures/v1.8.4/triple.pk"),
            include_bytes!("fixtures/v1.8.4/triple.v1.sig"),
            triple_hybrid::verify_triple_hybrid_v1,
        ),
    ];
    for (name, pk, sig, verify) in cases {
        assert_eq!(verify(pk, MSG, sig), Ok(()), "{name}");
        // The ML-DSA part comes last: a change there must be noticed even
        // though the classical parts still verify.
        let mut bad = sig.to_vec();
        let c_tilde = bad.len() - 3309;
        bad[c_tilde] ^= 1;
        assert!(verify(pk, MSG, &bad).is_err(), "{name}, changed");
        assert!(verify(pk, b"other", sig).is_err(), "{name}, other message");
    }
}

#[test]
fn hybrid_token_from_1_8_4_validates() {
    let token = Token::from_cbor(include_bytes!("fixtures/v1.8.4/token.cbor")).unwrap();
    token.validate().unwrap();
    assert_eq!(token.payload.jti, "fixture-attest");
}
