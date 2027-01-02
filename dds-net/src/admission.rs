//! Per-peer admission exchange (H-12 from the security review).
//!
//! **Problem.** Without this handshake, any libp2p peer that completes
//! Noise can publish into the gossip / sync streams of any node in the
//! domain. The node verifies its *own* admission cert at startup, but
//! it has no way to tell, on a per-message basis, whether the peer
//! that sent the message is itself admitted to the domain.
//!
//! **Fix.** Immediately after a connection is established we run a
//! request / response exchange over `/dds/admission/1.0.0/<domain>`
//! in which each peer asks the other for its admission cert. We
//! verify the peer's cert against the domain pubkey, the domain id,
//! and the peer's own libp2p `PeerId`. Only peers whose cert verifies
//! are added to the local `admitted_peers` set; gossip and sync
//! messages from any other peer are dropped at the behaviour layer.
//!
//! `dds-net` stays layer-independent of `dds-domain`: the cert is
//! shipped as opaque CBOR bytes in the response, and `dds-node` is
//! responsible for encoding / decoding / verifying it. That keeps
//! the network layer reusable with a different domain-cert scheme.
//!
//! ## Revocation piggyback (threat-model §1 / open item #4 follow-up)
//!
//! [`AdmissionResponse`] also carries an optional list of
//! domain-signed admission-revocation blobs. When two admitted peers
//! complete the H-12 handshake they piggy-back their local revocation
//! list onto the response so the requester can merge any new entries
//! into its own store. This turns admission revocation from a
//! manual file-distribution model into an eventually-consistent
//! gossip overlay — an admin issues `dds-node revoke-admission`
//! against any one node, and as that node's neighbours connect they
//! pick up the revocation transitively. Each entry is independently
//! signed by the domain key, so a malicious admitted peer cannot
//! forge or rewrite revocations; the worst it can do is omit them
//! (no worse than today's manual flow).
//!
//! The wire field is bounded by [`MAX_REVOCATIONS_PER_RESPONSE`]
//! to keep a hostile peer from ballooning a single response. The
//! field is `#[serde(default)]` so a v1-format peer that does not
//! set it still parses cleanly and conversely a v1 peer that does
//! not understand the field simply ignores any extra bytes.

use serde::{Deserialize, Serialize};

/// `serde` helper — serialize `Option<Vec<u8>>` as a CBOR byte string when
/// present, compatible with `#[serde(with = "serde_bytes")]` on `Vec<u8>`.
///
/// Only called when `skip_serializing_if = "Option::is_none"` is satisfied
/// (i.e. the value is `Some`). Deserialization always returns `Some(_)`.
mod opt_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_bytes(b.as_slice()),
            None => unreachable!("skip_serializing_if guards None"),
        }
    }
    // Used by the derived Serialize for AdmissionResponse.challenge_signature
    // and similar opt-bytes fields. Not called by the custom AdmissionRequest
    // Deserialize impl (which handles the challenge field directly).
    #[allow(dead_code)]
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let b: serde_bytes::ByteBuf = Deserialize::deserialize(d)?;
        Ok(Some(b.into_vec()))
    }
}

/// Per-response wire cap on the number of opaque CBOR-encoded
/// admission-revocation blobs an `AdmissionResponse` may carry.
///
/// 1024 entries × ~120 bytes per revocation (peer_id ≈ 52 +
/// signature 64 + small reason) ≈ 125 KB worst case — comfortably
/// under libp2p's request-response default size budget while still
/// large enough to cover the foreseeable revocation ledger of a
/// single domain. When a sender's local list exceeds this number
/// it should ship the first `MAX_REVOCATIONS_PER_RESPONSE` entries
/// and rely on subsequent reconnections to fan out the rest. A
/// receiver that gets more than this cap drops the entire
/// revocations vector (without rejecting the cert itself) so a
/// hostile peer cannot wedge the handshake by oversending.
pub const MAX_REVOCATIONS_PER_RESPONSE: usize = 1024;

/// How many bytes the revocations of one `AdmissionResponse` may take on the
/// wire, where a byte above 23 takes two. A revocation of a hybrid domain
/// takes about 13 KB, so [`MAX_REVOCATIONS_PER_RESPONSE`] of them would not
/// fit the 10 MiB a response may have: the sender stops at this many bytes
/// and sends the newest first.
pub const MAX_REVOCATION_BYTES_PER_RESPONSE: usize = 8 * 1024 * 1024;

/// Asks the remote peer for its admission cert.
///
/// **Phase A2** — gains an optional `challenge` field: 32 random bytes the
/// requester wants the responder to sign with its admission key. The responder
/// returns the signature in [`AdmissionResponse::challenge_signature`]. Absent
/// on pre-Phase-A2 peers; responders MUST ignore a missing challenge (and omit
/// `challenge_signature` in their response). `#[serde(default)]` +
/// `skip_serializing_if` keeps v1 wire encodings byte-identical.
///
/// **Backward compat (Phase A2):** pre-Phase-A2 peers sent `AdmissionRequest`
/// as a unit struct (`struct AdmissionRequest;`). ciborium serializes unit
/// structs as CBOR null (`0xf6`); zero-field named structs encode as an empty
/// map (`0xa0`). The custom `Deserialize` impl handles null, empty map, and
/// the current map encoding transparently so old-peer requests are accepted.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdmissionRequest {
    /// Fresh 32-byte nonce the requester wants the responder to sign.
    /// `None` on pre-Phase-A2 peers; responders skip challenge-response if absent.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_bytes")]
    pub challenge: Option<Vec<u8>>,
}

impl<'de> serde::Deserialize<'de> for AdmissionRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AdmissionRequest;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "AdmissionRequest map or null (pre-Phase-A2 compat)")
            }
            // CBOR null — pre-Phase-A2 unit-struct wire format.
            fn visit_none<E: serde::de::Error>(self) -> Result<AdmissionRequest, E> {
                Ok(AdmissionRequest { challenge: None })
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<AdmissionRequest, E> {
                Ok(AdmissionRequest { challenge: None })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<AdmissionRequest, A::Error> {
                let mut challenge: Option<Vec<u8>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "challenge" => {
                            let buf: serde_bytes::ByteBuf = map.next_value()?;
                            challenge = Some(buf.into_vec());
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(AdmissionRequest { challenge })
            }
        }
        d.deserialize_any(Visitor)
    }
}

/// Response carrying the peer's admission cert and (optionally) a
/// piggy-backed snapshot of the peer's known admission revocations.
///
/// The cert is shipped as opaque CBOR bytes so the network layer
/// doesn't need to depend on `dds-domain`. On the responder side,
/// `cert_cbor` is `Some(<AdmissionCert::to_cbor>)`. On the requester
/// side, `None` means the peer refused or did not have a cert — in
/// either case the remote peer stays **unadmitted**.
///
/// `revocations` carries up to [`MAX_REVOCATIONS_PER_RESPONSE`]
/// opaque CBOR-encoded `AdmissionRevocation` blobs. The receiver
/// verifies each entry independently against the domain pubkey
/// before merging into its local store, so a hostile sender cannot
/// poison the list. Empty / absent vector ⇒ "I have nothing to
/// share" and is the v1 default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdmissionResponse {
    pub cert_cbor: Option<Vec<u8>>,
    /// Opaque CBOR-encoded `dds_domain::AdmissionRevocation` blobs.
    /// Default empty so legacy v1 peers (encoded without this field)
    /// deserialize cleanly.
    #[serde(default)]
    pub revocations: Vec<Vec<u8>>,
    /// **Z-1 Phase B (§4.5)** — opaque CBOR-encoded
    /// [`crate::pq_envelope::EpochKeyRelease`] blobs. Default empty
    /// so legacy v1/v2 peers (encoded without this field) deserialize
    /// cleanly. Bounded by
    /// [`crate::pq_envelope::MAX_EPOCH_KEY_RELEASES_PER_RESPONSE`]
    /// at the receive site.
    #[serde(default)]
    pub epoch_key_releases: Vec<Vec<u8>>,
    /// **Phase A2** — signature of the responder's admission key over the
    /// requester's [`AdmissionRequest::challenge`] (64 bytes for Ed25519,
    /// variable for ECDSA-P256 DER). `None` when the request carried no
    /// challenge or when the responder has no `admission_pubkey` in its cert.
    /// The requester verifies this against `cert.body.admission_pubkey`.
    /// `#[serde(default)]` + `skip_serializing_if` keeps v1/v2/v3 wire
    /// encodings byte-identical for peers that predate Phase A2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_signature: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_request_roundtrip() {
        let req = AdmissionRequest { challenge: None };
        let mut buf = Vec::new();
        ciborium::into_writer(&req, &mut buf).unwrap();
        let _: AdmissionRequest = ciborium::from_reader(&buf[..]).unwrap();
    }

    #[test]
    fn admission_response_roundtrip_some() {
        let resp = AdmissionResponse {
            cert_cbor: Some(b"opaque-cbor-bytes".to_vec()),
            ..Default::default()
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor, resp.cert_cbor);
        assert!(round.revocations.is_empty());
    }

    #[test]
    fn admission_response_roundtrip_none() {
        let resp = AdmissionResponse::default();
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert!(round.cert_cbor.is_none());
        assert!(round.revocations.is_empty());
    }

    #[test]
    fn admission_response_roundtrip_with_revocations() {
        // Three opaque revocation blobs of varying sizes, exactly as
        // `dds-node` would ship them after `AdmissionRevocation::to_cbor`.
        let resp = AdmissionResponse {
            cert_cbor: Some(b"opaque-cert".to_vec()),
            revocations: vec![
                b"rev-blob-1".to_vec(),
                b"rev-blob-2-longer".to_vec(),
                vec![0xa1, 0x82, 0x03, 0x07, 0x42, 0xde, 0xad],
            ],
            ..Default::default()
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor, resp.cert_cbor);
        assert_eq!(round.revocations.len(), 3);
        assert_eq!(round.revocations[0], b"rev-blob-1");
        assert_eq!(
            round.revocations[2],
            vec![0xa1, 0x82, 0x03, 0x07, 0x42, 0xde, 0xad]
        );
    }

    /// A v1 sender (no `revocations` field at all) must still decode
    /// cleanly under the v2 schema, with `revocations` defaulting to
    /// empty. This is the backward-compat invariant a deployed
    /// network depends on during a rolling upgrade.
    #[test]
    fn admission_response_decodes_legacy_v1_wire_without_revocations_field() {
        // The v1 struct only had `cert_cbor`. Reproduce its on-wire
        // shape directly so the test pins the wire format, not just
        // the current Rust struct.
        #[derive(Serialize)]
        struct V1Wire<'a> {
            cert_cbor: Option<&'a [u8]>,
        }
        let v1 = V1Wire {
            cert_cbor: Some(b"v1-cert"),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&v1, &mut buf).unwrap();

        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor.as_deref(), Some(b"v1-cert".as_ref()));
        assert!(
            round.revocations.is_empty(),
            "missing v2 field must default to an empty Vec"
        );
    }

    /// Symmetric: a v2 sender encoding `revocations` must still be
    /// decodable by a v1 reader that ignores unknown fields. ciborium
    /// silently drops unknown fields by default — pin that.
    #[test]
    fn legacy_v1_reader_skips_v2_revocations_field() {
        #[derive(Deserialize)]
        struct V1Wire {
            cert_cbor: Option<Vec<u8>>,
        }
        let v2 = AdmissionResponse {
            cert_cbor: Some(b"v2-cert".to_vec()),
            revocations: vec![b"rev-1".to_vec(), b"rev-2".to_vec()],
            ..Default::default()
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&v2, &mut buf).unwrap();

        let round: V1Wire = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor.as_deref(), Some(b"v2-cert".as_ref()));
    }

    #[test]
    fn cap_constant_is_documented_value() {
        // Pin the wire-cap constant so a future bump must update the
        // docstring + every receiver that hardcodes a matching number.
        assert_eq!(MAX_REVOCATIONS_PER_RESPONSE, 1024);
    }

    /// **Z-1 Phase B (§4.5)** — H-12 piggy-back delivers fresh
    /// `EpochKeyRelease` blobs alongside the cert and revocations.
    /// Receivers iterate `epoch_key_releases`, decode each via
    /// `EpochKeyRelease::from_cbor`, verify the publisher signature,
    /// and install the released key in the local epoch-key store.
    #[test]
    fn admission_response_roundtrip_with_epoch_key_releases() {
        let resp = AdmissionResponse {
            cert_cbor: Some(b"opaque-cert".to_vec()),
            revocations: vec![b"rev-blob-1".to_vec()],
            epoch_key_releases: vec![
                b"opaque-release-1".to_vec(),
                b"opaque-release-2-longer".to_vec(),
            ],
            challenge_signature: None,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor, resp.cert_cbor);
        assert_eq!(round.revocations.len(), 1);
        assert_eq!(round.epoch_key_releases.len(), 2);
        assert_eq!(round.epoch_key_releases[0], b"opaque-release-1");
        assert_eq!(round.epoch_key_releases[1], b"opaque-release-2-longer");
    }

    /// **Z-1 Phase B** — a v2 sender (cert + revocations, no
    /// epoch_key_releases) decodes cleanly under the v3 schema with
    /// `epoch_key_releases` defaulting to empty. Mirrors the v1→v2
    /// invariant for the new field added in Phase B.4.
    #[test]
    fn admission_response_decodes_v2_wire_without_epoch_key_releases_field() {
        #[derive(Serialize)]
        struct V2Wire<'a> {
            cert_cbor: Option<&'a [u8]>,
            revocations: Vec<&'a [u8]>,
        }
        let v2 = V2Wire {
            cert_cbor: Some(b"v2-cert"),
            revocations: vec![b"rev-1", b"rev-2"],
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&v2, &mut buf).unwrap();

        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor.as_deref(), Some(b"v2-cert".as_ref()));
        assert_eq!(round.revocations.len(), 2);
        assert!(round.epoch_key_releases.is_empty());
    }

    /// **Z-1 Phase B** — symmetric for the new field: a v3 sender
    /// (with epoch_key_releases) is decodable by a v2 reader that
    /// only knows about cert + revocations. The field is silently
    /// dropped, mirroring the existing v1↔v2 invariant.
    #[test]
    fn legacy_v2_reader_skips_v3_epoch_key_releases_field() {
        #[derive(Deserialize)]
        struct V2Wire {
            cert_cbor: Option<Vec<u8>>,
            #[serde(default)]
            revocations: Vec<Vec<u8>>,
        }
        let v3 = AdmissionResponse {
            cert_cbor: Some(b"v3-cert".to_vec()),
            revocations: vec![b"rev-1".to_vec()],
            epoch_key_releases: vec![b"release-1".to_vec(), b"release-2".to_vec()],
            challenge_signature: None,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&v3, &mut buf).unwrap();

        let round: V2Wire = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor.as_deref(), Some(b"v3-cert".as_ref()));
        assert_eq!(round.revocations.len(), 1);
    }

    /// **Phase A2** — `AdmissionRequest` with a challenge field round-trips
    /// correctly through CBOR.
    #[test]
    fn admission_request_roundtrip_with_challenge() {
        let challenge = vec![0x01u8; 32];
        let req = AdmissionRequest {
            challenge: Some(challenge.clone()),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&req, &mut buf).unwrap();
        let round: AdmissionRequest = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.challenge.as_deref(), Some(challenge.as_slice()));
    }

    /// **Phase A2** — `AdmissionRequest` with no challenge (`None`) still encodes
    /// and decodes cleanly (pre-Phase-A2 wire format).
    #[test]
    fn admission_request_no_challenge_roundtrip() {
        let req = AdmissionRequest { challenge: None };
        let mut buf = Vec::new();
        ciborium::into_writer(&req, &mut buf).unwrap();
        let round: AdmissionRequest = ciborium::from_reader(&buf[..]).unwrap();
        assert!(round.challenge.is_none());
    }

    /// **Phase A2** — a pre-Phase-A2 sender (no challenge field) must still
    /// decode cleanly under the Phase-A2 schema, with `challenge` defaulting
    /// to `None`. Pins the backwards-compat wire invariant.
    #[test]
    fn admission_request_decodes_pre_a2_wire_without_challenge_field() {
        // Pre-Phase-A2 `AdmissionRequest` had no fields. ciborium encodes
        // a zero-named-field struct as CBOR empty map (0xa0). The Phase-A2
        // schema must accept an empty map — no "challenge" key → `challenge`
        // defaults to `None`. The custom `Deserialize` impl additionally
        // handles actual null (0xf6) from any peer that sent a true unit
        // struct, covering both wire variants for full backward compat.
        #[derive(Serialize)]
        struct PreA2Wire {}
        let pre_a2 = PreA2Wire {};
        let mut buf = Vec::new();
        ciborium::into_writer(&pre_a2, &mut buf).unwrap();
        // PreA2Wire{} encodes as CBOR empty map (0xa0); verify that.
        assert_eq!(
            buf,
            &[0xa0u8],
            "PreA2Wire{{}} must encode as CBOR empty map"
        );
        let round: AdmissionRequest = ciborium::from_reader(&buf[..]).unwrap();
        assert!(
            round.challenge.is_none(),
            "missing Phase-A2 challenge field must default to None"
        );

        // Also verify that actual CBOR null (0xf6) — the true unit-struct
        // encoding — is accepted by the custom Deserialize impl.
        let null_buf = &[0xf6u8];
        let from_null: AdmissionRequest = ciborium::from_reader(&null_buf[..]).unwrap();
        assert!(
            from_null.challenge.is_none(),
            "CBOR null must also decode as default AdmissionRequest"
        );
    }

    /// **Phase A2** — `AdmissionResponse` with `challenge_signature` round-trips.
    #[test]
    fn admission_response_roundtrip_with_challenge_signature() {
        let resp = AdmissionResponse {
            cert_cbor: Some(b"opaque-cert".to_vec()),
            challenge_signature: Some(vec![0xABu8; 64]),
            ..Default::default()
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor, resp.cert_cbor);
        assert_eq!(
            round.challenge_signature.as_deref(),
            Some([0xABu8; 64].as_ref())
        );
    }

    /// **Phase A2** — a pre-Phase-A2 response (no `challenge_signature` field)
    /// must still decode cleanly with `challenge_signature` defaulting to `None`.
    #[test]
    fn admission_response_decodes_pre_a2_wire_without_challenge_signature() {
        #[derive(Serialize)]
        struct PreA2Response<'a> {
            cert_cbor: Option<&'a [u8]>,
            #[serde(default)]
            revocations: Vec<Vec<u8>>,
            #[serde(default)]
            epoch_key_releases: Vec<Vec<u8>>,
        }
        let pre_a2 = PreA2Response {
            cert_cbor: Some(b"v3-cert"),
            revocations: vec![],
            epoch_key_releases: vec![],
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&pre_a2, &mut buf).unwrap();
        let round: AdmissionResponse = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(round.cert_cbor.as_deref(), Some(b"v3-cert".as_ref()));
        assert!(
            round.challenge_signature.is_none(),
            "missing Phase-A2 challenge_signature field must default to None"
        );
    }
}
