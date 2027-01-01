# Hybrid domain files from DDS 1.8.4

Made on 2026-12-31 with the unchanged source of release 1.8.4 (commit
`65f735a`), which used `pqcrypto-mldsa` 0.1.2. All files belong to one
throwaway domain, `fixture.dds`. **The private key here is public: never use it
for anything else. Do not regenerate these files with newer code.**

| File | Content |
|---|---|
| `domain_key.v4.bin` | plain hybrid domain key, with the 4,032-byte expanded ML-DSA-65 secret key |
| `domain_key.v5.bin` | the same key under the passphrase `fixture-passphrase` |
| `domain.toml` | the public domain file |
| `admission.cbor`, `revocation.cbor` | an admission certificate and a revocation, both with a `pq_signature` |

Used by `dds-node/tests/domain_files_v1_8_4.rs`. The matching signature vectors
are in `dds-core/tests/fixtures/v1.8.4`.
