# ML-DSA-65 vectors from DDS 1.8.4

Made on 2026-12-31 with the unchanged source of release 1.8.4 (commit
`65f735a`), which signed with `pqcrypto-mldsa` 0.1.2. They pin what is already
deployed: a DDS that cannot verify them cannot talk to a 1.8.4 node. **Do not
regenerate them with newer code.**

| File | Content |
|---|---|
| `hybrid.pk`, `hybrid.v2.sig`, `hybrid.v1.sig` | `HybridEdMldsa` public key; `sign_v2` and `sign_v1` over the message |
| `triple.pk`, `triple.v2.sig`, `triple.v1.sig` | the same for `TripleHybridEdEcdsaMldsa65` |
| `token.cbor` | a self-attestation `Token` issued by the hybrid identity |

The message is `dds cross-version ML-DSA-65 vector`. Used by
`dds-core/tests/mldsa65_v1_8_4.rs`.
