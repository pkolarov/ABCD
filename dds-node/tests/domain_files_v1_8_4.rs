//! Hybrid domain files written by DDS 1.8.4 (`pqcrypto-mldsa`) must keep
//! loading and verifying. See `fixtures/v1.8.4/README.md`.

use std::path::{Path, PathBuf};

use dds_domain::{AdmissionCert, AdmissionRevocation};
use dds_node::domain_store::{
    DOMAIN_PASSPHRASE_ENV, load_domain_file, load_domain_key, save_domain_key,
};

const PEER: &str = "12D3KooWFixtureFixtureFixtureFixtureFixtureFixture01";
const ISSUED: u64 = 1_790_000_000;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v1.8.4")
        .join(name)
}

#[test]
fn admission_and_revocation_from_1_8_4_verify() {
    let domain = load_domain_file(&fixture("domain.toml")).unwrap();
    assert!(domain.is_hybrid());

    let mut cert =
        AdmissionCert::from_cbor(&std::fs::read(fixture("admission.cbor")).unwrap()).unwrap();
    cert.verify_with_domain(&domain, PEER, ISSUED + 100)
        .unwrap();
    cert.pq_signature.as_mut().unwrap()[0] ^= 1;
    assert!(
        cert.verify_with_domain(&domain, PEER, ISSUED + 100)
            .is_err()
    );

    let mut revocation =
        AdmissionRevocation::from_cbor(&std::fs::read(fixture("revocation.cbor")).unwrap())
            .unwrap();
    revocation.verify_with_domain(&domain).unwrap();
    revocation.pq_signature.as_mut().unwrap()[0] ^= 1;
    assert!(revocation.verify_with_domain(&domain).is_err());
}

/// One test for both files: the passphrase comes from the environment, which
/// tests of one process share.
#[test]
fn domain_keys_from_1_8_4_load_sign_and_save_unchanged() {
    let domain = load_domain_file(&fixture("domain.toml")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut secrets = Vec::new();
    for (name, passphrase) in [
        ("domain_key.v4.bin", None),
        ("domain_key.v5.bin", Some("fixture-passphrase")),
    ] {
        // SAFETY: the other test in this file does not read the environment.
        unsafe {
            match passphrase {
                Some(p) => std::env::set_var(DOMAIN_PASSPHRASE_ENV, p),
                None => std::env::remove_var(DOMAIN_PASSPHRASE_ENV),
            }
        }
        let key = load_domain_key(&fixture(name)).unwrap();
        assert_eq!(key.pubkey(), domain.pubkey, "{name}");
        assert_eq!(key.pq_pubkey_bytes(), domain.pq_pubkey, "{name}");
        key.issue_admission(PEER.into(), ISSUED, None)
            .verify_with_domain(&domain, PEER, ISSUED + 100)
            .unwrap();

        // Saving must write the same expanded key, or 1.8.4 could not read it.
        let saved = dir.path().join(name);
        save_domain_key(&saved, &key).unwrap();
        let again = load_domain_key(&saved).unwrap();
        let secret = key.pq.as_ref().unwrap().secret_key_bytes();
        assert_eq!(secret.len(), 4032, "{name}");
        assert_eq!(again.pq.as_ref().unwrap().secret_key_bytes(), secret);
        if passphrase.is_none() {
            assert_eq!(
                std::fs::read(&saved).unwrap(),
                std::fs::read(fixture(name)).unwrap()
            );
        }
        secrets.push(secret);
    }
    assert_eq!(secrets[0], secrets[1]);
}
