//! ML-DSA-65 (FIPS 204), the only place DDS touches an ML-DSA library.
//!
//! Backed by AWS-LC through `aws-lc-rs`, which the node already ships for
//! QUIC. Signatures are pure ML-DSA with an empty context, the same as those
//! of DDS 1.8.4 and older (`pqcrypto-mldsa`), so both sides accept each
//! other's signatures.
//!
//! Secret keys are kept in the expanded FIPS 204 encoding (4,032 bytes). Every
//! `domain_key.bin` written so far holds that form and no seed, and the seed
//! cannot be computed from it. A library that imports seeds only cannot
//! replace this one.

use alloc::vec;
use alloc::vec::Vec;

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

use super::traits::CryptoError;

/// Public key length in bytes.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Expanded secret key length in bytes.
pub const SECRET_KEY_LEN: usize = 4032;
/// Detached signature length in bytes.
pub const SIGNATURE_LEN: usize = 3309;

/// An ML-DSA-65 key pair.
pub struct MlDsa65KeyPair(PqdsaKeyPair);

impl MlDsa65KeyPair {
    /// Generate a key pair from the library's own random generator.
    ///
    /// # Panics
    /// If the operating system gives no randomness.
    pub fn generate() -> Self {
        Self(PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("ML-DSA-65 key generation failed"))
    }

    /// Load an expanded secret key.
    ///
    /// The public key is computed again from the secret one, and a secret key
    /// whose parts do not belong together is refused. The exception is the
    /// 32-byte `K` part: it only feeds the signing randomness, so nothing can
    /// be checked against it.
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self, CryptoError> {
        // The library also takes a 32-byte seed in some of its import calls.
        // Accept the one encoding DDS stores.
        if secret.len() != SECRET_KEY_LEN {
            return Err(CryptoError::InvalidSecretKey);
        }
        PqdsaKeyPair::from_raw_private_key(&ML_DSA_65_SIGNING, secret)
            .map(Self)
            .map_err(|_| CryptoError::InvalidSecretKey)
    }

    /// The raw public key ([`PUBLIC_KEY_LEN`] bytes).
    pub fn public_key_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    /// The expanded secret key ([`SECRET_KEY_LEN`] bytes). The caller must
    /// protect it.
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        self.0
            .private_key()
            .as_raw_bytes()
            .expect("an ML-DSA-65 key pair always has an expanded secret key")
            .as_ref()
            .to_vec()
    }

    /// Sign with an empty context ([`SIGNATURE_LEN`] bytes).
    ///
    /// # Panics
    /// If the operating system gives no randomness.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0u8; SIGNATURE_LEN];
        let written = self
            .0
            .sign(message, &mut signature)
            .expect("ML-DSA-65 signing failed");
        assert_eq!(written, SIGNATURE_LEN);
        signature
    }
}

/// Verify a detached signature with an empty context, strictly by FIPS 204.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    // The library also accepts a DER-encoded public key. DDS never sends one,
    // and the same key must not have two encodings.
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey);
    }
    if signature.len() != SIGNATURE_LEN {
        return Err(CryptoError::InvalidSignature);
    }
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Layout of a signature (FIPS 204, sigEncode): c~, z, then the hint, which
    // is `OMEGA` positions followed by one running count per row.
    const C_TILDE: usize = 48;
    const Z: usize = 5 * 640;
    const HINT: usize = C_TILDE + Z;
    const OMEGA: usize = 55;
    const ROWS: usize = 6;

    #[test]
    fn layout_constants_add_up() {
        assert_eq!(HINT + OMEGA + ROWS, SIGNATURE_LEN);
    }

    #[test]
    fn expanded_secret_key_round_trips() {
        let key = MlDsa65KeyPair::generate();
        let secret = key.secret_key_bytes();
        assert_eq!(secret.len(), SECRET_KEY_LEN);
        assert_eq!(key.public_key_bytes().len(), PUBLIC_KEY_LEN);

        let again = MlDsa65KeyPair::from_secret_bytes(&secret).unwrap();
        assert_eq!(again.public_key_bytes(), key.public_key_bytes());
        assert_eq!(again.secret_key_bytes(), secret);
        let sig = again.sign(b"msg");
        assert_eq!(verify(key.public_key_bytes(), b"msg", &sig), Ok(()));
    }

    /// A damaged key file must be refused at load time, not panic and not
    /// load. `K` (bytes 32..64) is left out: see `from_secret_bytes`.
    #[test]
    fn damaged_secret_keys_are_refused() {
        let secret = MlDsa65KeyPair::generate().secret_key_bytes();
        for (part, range) in [
            ("rho", 0..32),
            ("tr", 64..128),
            ("s1", 128..768),
            ("s2", 768..1536),
            ("t0", 1536..4032),
        ] {
            let mut bit = secret.clone();
            bit[range.start] ^= 1;
            let mut filled = secret.clone();
            filled[range].fill(0xff);
            for bad in [bit, filled] {
                assert_eq!(
                    MlDsa65KeyPair::from_secret_bytes(&bad).err(),
                    Some(CryptoError::InvalidSecretKey),
                    "{part}"
                );
            }
        }
        for len in [0, 32, SECRET_KEY_LEN - 1] {
            assert_eq!(
                MlDsa65KeyPair::from_secret_bytes(&secret[..len]).err(),
                Some(CryptoError::InvalidSecretKey),
                "{len} bytes"
            );
        }
    }

    /// FIPS 204 allows exactly one encoding of a signature. Each change below
    /// breaks one rule of `HintBitUnpack` or the bound on `z`.
    #[test]
    fn malformed_signatures_are_refused() {
        let key = MlDsa65KeyPair::generate();
        let mut padded = false;
        let mut reordered = false;
        for i in 0u8..32 {
            let msg = [i];
            let good = key.sign(&msg);
            let change = |f: &dyn Fn(&mut [u8])| {
                let mut bad = good.clone();
                f(&mut bad);
                assert_ne!(bad, good);
                bad
            };
            let mut bad = vec![
                ("c~", change(&|s| s[0] ^= 1)),
                ("z out of range", change(&|s| s[C_TILDE..][..640].fill(0))),
                ("count above omega", change(&|s| s[SIGNATURE_LEN - 1] = 56)),
            ];
            if good[SIGNATURE_LEN - 1] < OMEGA as u8 {
                padded = true;
                bad.push(("used padding", change(&|s| s[HINT + OMEGA - 1] = 1)));
            }
            if good[HINT + OMEGA] >= 2 {
                reordered = true;
                bad.push(("wrong order", change(&|s| s.swap(HINT, HINT + 1))));
                bad.push(("repeated", change(&|s| s[HINT + 1] = s[HINT])));
            }
            assert_eq!(verify(key.public_key_bytes(), &msg, &good), Ok(()));
            for (what, sig) in bad {
                assert_eq!(
                    verify(key.public_key_bytes(), &msg, &sig),
                    Err(CryptoError::InvalidSignature),
                    "{what}"
                );
            }
        }
        assert!(padded && reordered, "no signature had a usable hint");
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let key = MlDsa65KeyPair::generate();
        let sig = key.sign(b"msg");
        let pk = key.public_key_bytes();
        assert_eq!(
            verify(&pk[1..], b"msg", &sig),
            Err(CryptoError::InvalidPublicKey)
        );
        // A valid DER key is not the raw encoding DDS uses.
        let mut der = vec![
            0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
        ];
        der.extend_from_slice(pk);
        assert!(
            UnparsedPublicKey::new(&ML_DSA_65, &der)
                .verify(b"msg", &sig)
                .is_ok()
        );
        assert_eq!(
            verify(&der, b"msg", &sig),
            Err(CryptoError::InvalidPublicKey)
        );
        assert_eq!(
            verify(pk, b"msg", &sig[1..]),
            Err(CryptoError::InvalidSignature)
        );
    }
}
