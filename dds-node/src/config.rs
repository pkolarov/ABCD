//! Node configuration: storage paths, network settings, bootstrap peers.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Top-level node configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Storage directory for redb database and keys.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,

    /// Network configuration.
    #[serde(default)]
    pub network: NetworkConfig,

    /// Organization root hash this node serves.
    pub org_hash: String,

    /// Domain this node belongs to. Required — a node without a domain
    /// has no place on the network and cannot be admitted to one.
    pub domain: DomainConfig,

    /// Trusted root identity URNs.
    #[serde(default)]
    pub trusted_roots: Vec<String>,

    /// URN of the domain's bootstrap admin — the principal that
    /// completed `admin_setup`. H-8 in the security review: the
    /// bootstrap admin may vouch for any purpose, while non-bootstrap
    /// admins must hold a `dds:admin-vouch:<purpose>` capability vouch
    /// signed by the bootstrap admin. Persisted so that the constraint
    /// survives node restart; rehydrated by `LocalService::new`.
    #[serde(default)]
    pub bootstrap_admin_urn: Option<String>,

    /// Written by the node: which of the trusted roots an administrator
    /// promoted. One of these stops being a root when its approval ends.
    #[serde(default)]
    pub promoted_roots: Vec<String>,

    /// Optional explicit path to the persistent node identity file.
    /// Defaults to `<data_dir>/node_key.bin`. The file is encrypted with
    /// `DDS_NODE_PASSPHRASE` if that environment variable is set.
    #[serde(default)]
    pub identity_path: Option<PathBuf>,

    /// Interval in seconds between scans for expired tokens. The expiry
    /// sweeper drops expired attestations/vouches from the trust graph
    /// and revokes them in the store. Default: 60 seconds. Must be > 0.
    #[serde(default = "default_expiry_scan_interval")]
    pub expiry_scan_interval_secs: u64,

    /// **R1 (single-node review 2026-10-13)** — days an identity may stay
    /// *unanchored* before its tokens are pruned from this node. An
    /// identity is unanchored when nobody with a chain to a trusted root
    /// has an effective vouch for it: a self-enrolled user nobody ever
    /// vouched, an offboarded user whose vouch was revoked or expired, a
    /// throw-away identity minted by a hostile peer. The clock starts at
    /// the identity's first token or at the revocation / expiry of its
    /// last vouch, whichever is later, so a legitimately offboarded user
    /// keeps their record for the full period after the offboarding while
    /// a never-vouched identity cannot postpone its pruning by issuing
    /// more tokens. Revocation records of pruned tokens are kept, so a
    /// replayed copy is refused rather than restored. Trusted roots, the
    /// bootstrap admin, this node's own identity, device-join identities
    /// and identities carrying any document other than a plain or
    /// user-auth attestation are never pruned. Tokens older than this
    /// from an issuer no node has vouched are also refused at ingest, so
    /// pruned material does not return through anti-entropy. `0`
    /// disables pruning and the ingest rule. Default 30.
    #[serde(default = "default_unanchored_identity_ttl_days")]
    pub unanchored_identity_ttl_days: u64,

    /// Whether this node should
    /// attempt to apply inbound `DdsSelfUpdateDocument` tokens. When
    /// `true` (the default), a node that receives a self-update manifest
    /// and decides it is in the target cohort will download and install
    /// the update artifact. Set to `false` for air-gapped or regulated
    /// deployments that maintain their own change-control pipeline — the
    /// node will still ingest, store, and propagate self-update documents
    /// (so peers that are opted-in receive them), but will log
    /// "self-update available, apply disabled by config" and take no
    /// install action itself.
    #[serde(default = "default_true")]
    pub self_update_apply: bool,
}

fn default_expiry_scan_interval() -> u64 {
    60
}

fn default_unanchored_identity_ttl_days() -> u64 {
    30
}

/// Domain identity for this node. The `name` is a display label; the `id`
/// (a `dds-dom:` URN) is the cryptographic source of truth, and `pubkey` is
/// the Ed25519 verifying key whose hash equals `id`.
///
/// At startup the node loads the admission certificate from
/// `admission_path` (default `<data_dir>/admission.cbor`) and verifies that
/// it was signed by `pubkey` and applies to this node's libp2p `PeerId`.
/// If verification fails the node refuses to start.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainConfig {
    /// Human-readable domain name (e.g. "acme.com"). Display only.
    pub name: String,
    /// `dds-dom:<base32>` form of the domain id.
    pub id: String,
    /// Hex-encoded 32-byte Ed25519 public key for the domain.
    pub pubkey: String,
    /// Hex-encoded ML-DSA-65 public key (1,952
    /// bytes ⇒ 3,904 hex chars) when the domain has been rotated to
    /// v2-hybrid. Absent (or empty string) ⇒ legacy Ed25519-only
    /// domain. Once present, the node enforces the hybrid PQ
    /// component on every admission cert and admission revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
    /// Admin-controlled capability tags (e.g.
    /// `["enc-v3"]` to flip the v3 encrypted-gossip gate from "shipped
    /// but disabled" to "publish encrypted + reject plaintext receive").
    /// Defaults to `["enc-v3"]` (PQ-by-default). Operators who need to
    /// opt out for a benchmark or legacy-domain regression test must
    /// set `capabilities = []` explicitly. Recognized tags: `"enc-v3"`.
    /// Unknown tags are ignored at load time.
    #[serde(default = "default_capabilities")]
    pub capabilities: Vec<String>,
    /// Path to the admission certificate. Defaults to
    /// `<data_dir>/admission.cbor`.
    #[serde(default)]
    pub admission_path: Option<PathBuf>,
    /// Whether `audit_log_max_entries` and `audit_log_retention_days` apply
    /// and the domain's audit topic is subscribed to (nothing is published
    /// there yet). The node writes its own audit log in either case.
    #[serde(default = "default_false")]
    pub audit_log_enabled: bool,

    /// Maximum vouch chain depth for trust validation. Bounds the
    /// delegation depth: root → admin → sub-admin → user = depth 3.
    /// Prevents unbounded delegation and limits trust graph traversal.
    /// Default: 5 (from `dds_core::trust::DEFAULT_MAX_CHAIN_DEPTH`).
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: usize,

    /// Maximum number of audit log entries to retain. When exceeded,
    /// oldest entries are pruned on the next sweep. 0 = unlimited.
    #[serde(default)]
    pub audit_log_max_entries: usize,

    /// Maximum age (in days) for audit log entries. Entries older than
    /// this are pruned on the next sweep. 0 = no age limit.
    #[serde(default)]
    pub audit_log_retention_days: u64,

    /// **M-7 (security review)**: when true, only honor a device's
    /// self-attested `tags` / `org_unit` for policy/software scoping
    /// if there is also a vouch from a trusted root with purpose
    /// `dds:device-scope` over the device URN. Default `false` to
    /// preserve behavior on existing deployments — operators can
    /// turn it on once they've vouched all enrolled devices.
    #[serde(default)]
    pub enforce_device_scope_vouch: bool,

    /// **A-1 step-1 (security review)**: opt into accepting FIDO2
    /// enrollment attestations with `fmt = "none"`. Default `false`
    /// — packed self-attestation (or full with `x5c`, after A-1
    /// step-2 lands) is required. Flip to `true` only on
    /// dev/test deployments where a real authenticator is not
    /// available and the operator explicitly accepts that any
    /// local process can mint credentials. Each enrollment that
    /// uses the unattested path is logged at WARN.
    #[serde(default)]
    pub allow_unattested_credentials: bool,

    /// **2026-09-07 review (UV policy)**: when `true`, a Windows account
    /// claim (`POST /v1/windows/claim-account`) requires the session to
    /// have been minted from an assertion whose authenticator reported
    /// user verification (PIN / biometric). The Credential Provider asks
    /// for UV as *discouraged*, so touch-only credentials satisfy the
    /// default `false`; deployments that mandate MFA at logon flip this
    /// on. Enrollment and hmac-secret behaviour are unaffected.
    #[serde(default)]
    pub require_user_verification_for_account_claim: bool,

    /// FIDO2 AAGUID allow-list, see
    /// [`docs/fido2-attestation-allowlist.md`](../../docs/fido2-attestation-allowlist.md).
    /// Each entry is a canonical UUID string
    /// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) or a 32-character
    /// hex string identifying an authenticator model the operator
    /// has approved. When the list is non-empty, enrollment rejects
    /// any FIDO2 credential whose AAGUID is not present. Default is
    /// empty, which preserves existing behavior (any AAGUID,
    /// including all-zero, is accepted).
    #[serde(default)]
    pub fido2_allowed_aaguids: Vec<String>,

    /// FIDO2 attestation trust roots, keyed by AAGUID, see
    /// `docs/fido2-attestation-allowlist.md`. When an entry exists for
    /// the credential's AAGUID, enrollment requires `attStmt.x5c` and
    /// validates the chain against the listed PEM file (any number of
    /// concatenated certs in the file are treated as alternative trust
    /// anchors). The leaf cert's `id-fido-gen-ce-aaguid` extension
    /// (OID `1.3.6.1.4.1.45724.1.1.4`) must equal the AAGUID in
    /// authData. Without an entry, the credential's AAGUID is only
    /// gated by `fido2_allowed_aaguids` (if any) and self-attested
    /// `packed` is still accepted. Empty by default.
    #[serde(default)]
    pub fido2_attestation_roots: Vec<Fido2AttestationRoot>,

    /// Epoch-key rotation interval in seconds.
    /// Every node with a hybrid KEM keypair rolls a new
    /// 32-byte AEAD epoch key and re-emits `EpochKeyRelease` to every
    /// admitted peer on this cadence. The default (86400 s = 24 h)
    /// matches the `EPOCH_LIFETIME_SECS` used when minting releases.
    /// Shorter values increase rekeying overhead; longer values widen
    /// the HNDL window if an epoch key is compromised. Must be > 0.
    #[serde(default = "default_epoch_rotation_secs")]
    pub epoch_rotation_secs: u64,
}

/// A single AAGUID → trust-root binding, see
/// `docs/fido2-attestation-allowlist.md`. Lives at the
/// `[[domain.fido2_attestation_roots]]` array-of-tables in TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fido2AttestationRoot {
    /// Canonical UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) or
    /// 32-char bare-hex AAGUID. Case-insensitive.
    pub aaguid: String,
    /// Filesystem path to a PEM file containing one or more X.509
    /// certificates (any cert in the file is a valid trust anchor —
    /// useful for vendors that rotate roots). The file is read at
    /// startup; subsequent file changes require a node restart.
    pub ca_pem_path: PathBuf,
}

/// Which hardware (or software) backend backs the node's admission key at runtime.
///
/// Set `[network] admission_key_backend = "secure-enclave"` in `dds.toml` after
/// running `dds-node provision-admission-key --backend secure-enclave`.
/// Defaults to `"software"` so existing deployments that only have
/// `admission_key.bin` keep working without a config change.
///
/// See `docs/hardware-bound-admission-plan.md §7` for the full backend matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AdmissionKeyBackend {
    /// Ed25519 key stored in `<data_dir>/admission_key.bin` (dev/CI fallback).
    #[default]
    Software,
    /// ECDSA-P256 key in the macOS system keychain via Apple Secure Enclave.
    SecureEnclave,
    /// TPM 2.0 resident key on Linux/Windows. Not implemented yet.
    Tpm2,
}

/// Network settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Listen address: TCP (`/ip4/0.0.0.0/tcp/4001`), WebSocket
    /// (`.../tcp/8443/ws`, for a node behind an HTTPS tunnel or proxy) or
    /// WebSocket over TLS (`.../tcp/443/wss`, needs `tls_cert_path` and
    /// `tls_key_path`). Empty: listen nowhere and only dial, as a phone does.
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,

    /// More listen addresses, written like `listen_addr`, for example TCP
    /// and a WebSocket side by side.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_listen_addrs: Vec<String>,

    /// How other machines reach this node, for example
    /// `/dns4/dds.example.com/tcp/443/wss`. Written into provisioning
    /// bundles and phone join files instead of the listen address. The
    /// node's own peer ID is added when an address has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_addrs: Vec<String>,

    /// Certificate chain (PEM) for `/wss` listen addresses. Only when the
    /// node ends TLS itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<PathBuf>,

    /// The key (PEM, without a passphrase) of `tls_cert_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<PathBuf>,

    /// A certificate authority (PEM) to trust when dialing `/wss`
    /// addresses, besides the public authorities built into the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_extra_ca_path: Option<PathBuf>,

    /// Bootstrap peer multiaddrs (with embedded peer IDs).
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,

    /// Enable mDNS for local network discovery.
    #[serde(default = "default_true")]
    pub mdns_enabled: bool,

    /// Gossipsub heartbeat interval in seconds.
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,

    /// Idle connection timeout in seconds.
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,

    /// Local API listen address.
    #[serde(default = "default_api_addr")]
    pub api_addr: String,

    /// **H-7 (security review)** — transport-auth policy for the local
    /// API. Governs which callers may reach admin-gated endpoints. See
    /// [`ApiAuthConfig`].
    #[serde(default)]
    pub api_auth: ApiAuthConfig,

    /// **M-1 / M-2 downgrade guard (security review)** — when `false`
    /// (the default), inbound tokens in the legacy v=1 envelope
    /// (pre-canonical-CBOR, pre-domain-separated hybrid) are dropped
    /// at the gossip/sync ingest layer. Persisted v1 tokens already
    /// in the local store still verify and serve normally — this flag
    /// controls only fresh ingest from peers. Operators set it to
    /// `true` during a domain-wide v1→v2 cutover if legacy publishers
    /// are still live, then flip back to `false`.
    #[serde(default = "default_false")]
    pub allow_legacy_v1_tokens: bool,

    /// Prometheus `/metrics` listen
    /// address. When `Some` the node spawns a second axum server
    /// alongside the API listener and answers `GET /metrics` with
    /// the standard Prometheus text exposition. `None` (the default)
    /// keeps the endpoint disabled so existing deployments do not
    /// open a second port without the operator opting in. Recommended
    /// value for an in-cluster Prometheus is `127.0.0.1:9495` plus a
    /// scrape-side TLS sidecar; off-host scrape requires the
    /// operator to supply their own ACL / mTLS posture.
    #[serde(default)]
    pub metrics_addr: Option<String>,

    /// When `true` (default), inbound H-12 admission
    /// requests from peers carrying a v1 cert (no `admission_pubkey`) are
    /// still honoured without challenge-response verification. Set to `false`
    /// once every node in the domain has been re-admitted with a v2 cert to
    /// enforce hardware-bound identity on all peers. Default `true` for the
    /// migration window; operators flip to `false` after full rollout (see
    /// `docs/hardware-bound-admission-plan.md §9`).
    #[serde(default = "default_true")]
    pub allow_v1_certs: bool,

    /// Which backend backs the node's admission key at runtime.
    ///
    /// After running `dds-node provision-admission-key --backend secure-enclave`
    /// set this to `"secure-enclave"` in `dds.toml` so the node loads the key
    /// from the macOS system keychain instead of `admission_key.bin`.
    /// Defaults to `"software"` for backward compatibility.
    ///
    /// See `docs/hardware-bound-admission-plan.md §7`.
    #[serde(default)]
    pub admission_key_backend: AdmissionKeyBackend,

    /// **M-1 (pre-prod review 2026-07-24)** — swarm connection admission
    /// caps. The listener binds `0.0.0.0:4001` by default and every
    /// inbound connection costs a Noise handshake plus an
    /// admission-challenge allocation, so an unbounded swarm is a cheap
    /// resource-exhaustion target. Defaults are sized well above any
    /// legitimate LAN-mesh or bootstrap-anchor topology; operators on
    /// very large fleets can raise them.
    #[serde(default)]
    pub connection_limits: ConnectionLimitsConfig,

    /// **M-1 (pre-prod review 2026-07-24)** — wall-clock budget, in
    /// seconds, for a connected peer to complete the H-12 admission
    /// handshake. Peers still unadmitted after this are disconnected and
    /// placed on the admission denylist. Without it, an unadmitted peer
    /// held a live connection for `MAX_ADMISSION_ATTEMPTS` (5) rounds of
    /// the 60 s anti-entropy tick — roughly five minutes per keypair,
    /// and the attacker rotates keypairs so the PeerId denylist never
    /// bites. Set to `0` to disable the deadline (not recommended).
    #[serde(default = "default_unadmitted_timeout_secs")]
    pub unadmitted_peer_timeout_secs: u64,

    /// **H-1 (pre-prod review 2026-07-24)** — per-peer inbound gossip
    /// message budget per [`Self::gossip_rate_window_secs`]. Messages
    /// past the budget are neither ingested nor relayed; an *unadmitted*
    /// peer that blows the budget is disconnected and denylisted
    /// outright. Set to `0` to disable the cap (not recommended).
    #[serde(default = "default_gossip_rate_max")]
    pub gossip_inbound_max_per_window: u32,

    /// **H-1** — window length, in seconds, for
    /// [`Self::gossip_inbound_max_per_window`].
    #[serde(default = "default_gossip_rate_window_secs")]
    pub gossip_rate_window_secs: u64,

    /// **R1 (single-node review 2026-10-13) — identity-flood budget.**
    /// How many *fresh* identities (issuers this node has never seen a
    /// token from) one peer may introduce per 24 h that are still
    /// unanchored — no effective vouch from anyone with a chain to a
    /// trusted root — after [`Self::fresh_identity_grace_secs`]. A
    /// legitimate onboarding anchors its identities within minutes, so
    /// they stop counting; throw-away identities never anchor. Past the
    /// budget: a gossip *publisher* is quarantined for 24 h (disconnected,
    /// refused admission, its messages dropped and not relayed) and a
    /// sync *responder* is throttled (further fresh identities from it
    /// are dropped until the window resets — never disconnected, because
    /// an honest node may be relaying material it accepted before the
    /// flood was caught). `0` disables. Default 1000.
    #[serde(default = "default_fresh_identity_budget_per_day")]
    pub fresh_identity_budget_per_day: u32,

    /// **R1** — seconds a fresh identity has to become anchored before it
    /// counts against [`Self::fresh_identity_budget_per_day`]. Default
    /// 3600.
    #[serde(default = "default_fresh_identity_grace_secs")]
    pub fresh_identity_grace_secs: u64,

    /// **R1** — hard ceiling on fresh identities (anchored or not) one
    /// peer may introduce per 24 h; beyond it further fresh identities
    /// from that peer are dropped and a gossip publisher is quarantined.
    /// Sized above any realistic bulk onboarding; raise it before a very
    /// large import. `0` disables. Default 50 000.
    #[serde(default = "default_fresh_identity_hard_cap_per_day")]
    pub fresh_identity_hard_cap_per_day: u32,

    /// **R1 follow-up (2026-10-13 review, finding 3) — unanchored token
    /// quota.** How many tokens from *unanchored* issuers (identities
    /// with no effective vouch from anyone with a chain to a trusted
    /// root) one peer may deliver per 24 h, counted per gossip publisher
    /// or sync responder. The identity budget bounds how many throw-away
    /// identities a peer can introduce; this bounds how much each of
    /// them can publish, which the identity budget alone did not (a
    /// known identity was free). Legitimate unanchored traffic is a
    /// handful of self-enrollment tokens per new user, so the default is
    /// generous for honest nodes and small for a flood. Over the quota a
    /// gossip publisher is quarantined and a sync responder throttled,
    /// exactly as for the identity budget. `0` disables. Default 5000.
    #[serde(default = "default_unanchored_token_budget_per_day")]
    pub unanchored_token_budget_per_day: u32,

    /// **R1 follow-up** — bytes of tokens from unanchored issuers one peer
    /// may deliver per 24 h (same accounting as
    /// [`Self::unanchored_token_budget_per_day`]). `0` disables. Default
    /// 16 MiB.
    #[serde(default = "default_unanchored_token_bytes_per_day")]
    pub unanchored_token_bytes_per_day: u64,
}

/// **M-1 (pre-prod review 2026-07-24)** — TOML surface for
/// [`dds_net::transport::ConnectionCaps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLimitsConfig {
    /// Half-open inbound connections (post-accept, pre-Noise). Unset: 64, or
    /// [`dds_net::transport::WEBSOCKET_MAX_PENDING_INCOMING`] on a node with
    /// a WebSocket listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pending_incoming: Option<u32>,
    /// Half-open outbound connections.
    #[serde(default = "default_max_pending_outgoing")]
    pub max_pending_outgoing: u32,
    /// Established inbound connections.
    #[serde(default = "default_max_established_incoming")]
    pub max_established_incoming: u32,
    /// Established outbound connections.
    #[serde(default = "default_max_established_outgoing")]
    pub max_established_outgoing: u32,
    /// Established connections to any one peer. libp2p opens one per
    /// transport (TCP + QUIC), so values below 3 will flap.
    #[serde(default = "default_max_established_per_peer")]
    pub max_established_per_peer: u32,
}

impl Default for ConnectionLimitsConfig {
    fn default() -> Self {
        let caps = dds_net::transport::ConnectionCaps::default();
        Self {
            max_pending_incoming: None,
            max_pending_outgoing: caps.max_pending_outgoing,
            max_established_incoming: caps.max_established_incoming,
            max_established_outgoing: caps.max_established_outgoing,
            max_established_per_peer: caps.max_established_per_peer,
        }
    }
}

impl From<ConnectionLimitsConfig> for dds_net::transport::ConnectionCaps {
    fn from(c: ConnectionLimitsConfig) -> Self {
        Self {
            max_pending_incoming: c
                .max_pending_incoming
                .unwrap_or(Self::default().max_pending_incoming),
            max_pending_outgoing: c.max_pending_outgoing,
            max_established_incoming: c.max_established_incoming,
            max_established_outgoing: c.max_established_outgoing,
            max_established_per_peer: c.max_established_per_peer,
        }
    }
}

impl NetworkConfig {
    /// Every address the node listens on, with the setting it comes from.
    pub fn listen_addrs(&self) -> impl Iterator<Item = (&'static str, &str)> {
        std::iter::once(("listen_addr", self.listen_addr.as_str()))
            .filter(|(_, a)| !a.is_empty())
            .chain(
                self.extra_listen_addrs
                    .iter()
                    .map(|a| ("extra_listen_addrs", a.as_str())),
            )
    }

    /// The TLS files, as the network layer takes them.
    pub fn tls_files(&self) -> dds_net::transport::TlsFiles {
        dds_net::transport::TlsFiles {
            cert_path: self.tls_cert_path.clone(),
            key_path: self.tls_key_path.clone(),
            extra_ca_path: self.tls_extra_ca_path.clone(),
        }
    }

    /// Whether this node listens on, or connects to, a WebSocket address.
    pub fn uses_websocket(&self) -> bool {
        self.listen_addrs()
            .map(|(_, a)| a)
            .chain(self.bootstrap_peers.iter().map(String::as_str))
            .any(is_websocket_address)
    }

    /// Whether a listen address is a WebSocket one. A tunnel or proxy may
    /// then stand in front, and every peer may arrive from its address.
    pub fn listens_on_websocket(&self) -> bool {
        self.listen_addrs().any(|(_, a)| is_websocket_address(a))
    }

    /// Whether any address setting names a WebSocket, so that this node may
    /// be talking to machines outside its own network.
    pub fn has_websocket_address(&self) -> bool {
        self.uses_websocket() || self.advertise_addrs.iter().any(|a| is_websocket_address(a))
    }
}

fn is_websocket_address(address: &str) -> bool {
    use libp2p::multiaddr::Protocol;
    address.parse::<libp2p::Multiaddr>().is_ok_and(|a| {
        a.iter()
            .any(|p| matches!(p, Protocol::Ws(_) | Protocol::Wss(_)))
    })
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            extra_listen_addrs: Vec::new(),
            advertise_addrs: Vec::new(),
            tls_cert_path: None,
            tls_key_path: None,
            tls_extra_ca_path: None,
            bootstrap_peers: Vec::new(),
            mdns_enabled: true,
            heartbeat_secs: default_heartbeat(),
            idle_timeout_secs: default_idle_timeout(),
            api_addr: default_api_addr(),
            api_auth: ApiAuthConfig::default(),
            allow_legacy_v1_tokens: false,
            metrics_addr: None,
            allow_v1_certs: true,
            admission_key_backend: AdmissionKeyBackend::Software,
            connection_limits: ConnectionLimitsConfig::default(),
            unadmitted_peer_timeout_secs: default_unadmitted_timeout_secs(),
            gossip_inbound_max_per_window: default_gossip_rate_max(),
            gossip_rate_window_secs: default_gossip_rate_window_secs(),
            fresh_identity_budget_per_day: default_fresh_identity_budget_per_day(),
            fresh_identity_grace_secs: default_fresh_identity_grace_secs(),
            fresh_identity_hard_cap_per_day: default_fresh_identity_hard_cap_per_day(),
            unanchored_token_budget_per_day: default_unanchored_token_budget_per_day(),
            unanchored_token_bytes_per_day: default_unanchored_token_bytes_per_day(),
        }
    }
}

/// **H-7 (security review)** — transport-authentication policy for
/// the local HTTP API.
///
/// The local API currently binds loopback TCP and has no per-caller
/// identity. G1-S2/S3 of the transport-authn remediation move the
/// listener to a UDS (Unix) or named pipe (Windows) and populate a
/// `CallerIdentity` extension from peer credentials (`SO_PEERCRED` /
/// `GetNamedPipeClientProcessId`). The admin-gate middleware then
/// admits only callers whose `uid` is in `unix_admin_uids` (or `0`)
/// or whose `sid` is in `windows_admin_sids`.
///
/// `trust_loopback_tcp_admin` was the migration escape hatch. While it
/// is `true`, callers whose identity is `Anonymous` — i.e. loopback TCP
/// — are admitted to admin endpoints. **L-12 (pre-prod review
/// 2026-07-24) completes G1-S5 and flips the default to `false`.**
/// G1-S6 removes the TCP listener entirely.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiAuthConfig {
    /// When `true`, callers whose `CallerIdentity` is `Anonymous`
    /// (loopback TCP with no peer creds) are admitted to admin
    /// endpoints.
    ///
    /// **L-12 (pre-prod review 2026-07-24)** — now defaults to `false`.
    ///
    /// The binary's own defaults were `api_addr = 127.0.0.1:5551` plus
    /// this flag `true`, which means an out-of-the-box `dds-node` served
    /// its full admin API to any local process with no authentication at
    /// all — and, absent `Host` validation, to any web page the user
    /// visited that could resolve a hostname to 127.0.0.1 (DNS
    /// rebinding; the browser's SOP does not stop the request being
    /// *sent*). Shipped packaging already provisions a UDS (Unix) or
    /// named pipe (Windows), which browsers cannot reach and which carry
    /// real peer credentials — so this default only ever protected the
    /// raw-binary path, and now it fails closed there too.
    ///
    /// **Compatibility:** a deployment that genuinely relies on
    /// unauthenticated loopback-TCP admin must now set this to `true`
    /// explicitly in `[network.api_auth]`. Prefer moving to
    /// `api_addr = "unix:/…"` or `"pipe:…"` instead.
    #[serde(default = "default_false")]
    pub trust_loopback_tcp_admin: bool,

    /// Additional UIDs permitted on admin endpoints over UDS. `0`
    /// (root) and the service UID (the effective UID of the dds-node
    /// process) are always admitted. Extras listed here let an
    /// operator whitelist specific admin accounts.
    #[serde(default)]
    pub unix_admin_uids: Vec<u32>,

    /// Primary **user** SIDs permitted on admin endpoints over the
    /// Windows named pipe. Only `LocalSystem` (`S-1-5-18`) is
    /// admitted by default — that covers the dds-node service
    /// account and the C++ Auth Bridge / C# Policy Agent when they
    /// run as `LocalSystem` (which they do today per the MSI).
    ///
    /// **Caveat**: this is a primary-SID allowlist, not a group
    /// allowlist. `BUILTIN\Administrators` (`S-1-5-32-544`) is a
    /// group SID that never appears as a caller's primary SID, so
    /// listing it here has no effect. To admit elevated admin
    /// operators running the CLI, enumerate their per-user SIDs
    /// (`S-1-5-21-…`). Once the pipe listener (G1-S3) surfaces
    /// `TokenGroups`, a separate `windows_admin_groups` field will
    /// let operators admit by group membership.
    #[serde(default)]
    pub windows_admin_sids: Vec<String>,

    /// **H-6 (security review)** — path to the per-install HMAC
    /// secret used to authenticate the node's HTTP response bodies.
    /// When set, every response carries an `X-DDS-Body-MAC` header
    /// whose value is
    /// `base64(HMAC-SHA256(key, method || \0 || path || \0 || body))`.
    /// Windows Auth Bridge clients verify the MAC on the
    /// `/v1/session/challenge` response to block the challenge-
    /// substitution attack from H-6. The file must be at least 16
    /// bytes; the MSI / packaging layer generates 32 random bytes
    /// at install time. `None` = feature disabled (signer is a
    /// no-op — existing clients that ignore the header are not
    /// affected).
    #[serde(default)]
    pub node_hmac_secret_path: Option<PathBuf>,

    /// **M-8 step-2 (security review)** — when `true`, `Anonymous`
    /// callers (loopback TCP with no peer credentials) are refused
    /// on device-scoped read endpoints (`/v1/windows/*`,
    /// `/v1/macos/*`). M-8 step-1 wired a TOFU device-binding store
    /// that gates `Uds` / `Pipe` callers; step-2's remaining work
    /// is to drop the `Anonymous` bypass once operators have cut
    /// over to UDS / named-pipe transport (see `api_addr = unix:/…`
    /// or `pipe:…`). Defaults to `false` so existing TCP deployments
    /// keep working during the H-7 transport cutover; flip to
    /// `true` after the cutover and simultaneously drop
    /// `trust_loopback_tcp_admin`.
    #[serde(default)]
    pub strict_device_binding: bool,
}

// L-12: every field now happens to be its type's `Default`, so clippy
// suggests deriving. Kept explicit on purpose — `trust_loopback_tcp_admin`
// is a security-relevant default that was recently flipped, and spelling
// it out here means a future edit to it is a visible diff rather than an
// invisible consequence of a derive.
#[allow(clippy::derivable_impls)]
impl Default for ApiAuthConfig {
    fn default() -> Self {
        Self {
            // L-12: fail closed. See the field docs above.
            trust_loopback_tcp_admin: false,
            unix_admin_uids: Vec::new(),
            windows_admin_sids: Vec::new(),
            node_hmac_secret_path: None,
            strict_device_binding: false,
        }
    }
}

fn default_data_dir() -> PathBuf {
    dirs_next().unwrap_or_else(|| PathBuf::from(".dds"))
}

fn dirs_next() -> Option<PathBuf> {
    home::home_dir().map(|h| h.join(".dds"))
}

fn default_listen_addr() -> String {
    "/ip4/0.0.0.0/tcp/4001".to_string()
}

fn default_api_addr() -> String {
    "127.0.0.1:5551".to_string()
}
fn default_false() -> bool {
    false
}

fn default_max_delegation_depth() -> usize {
    dds_core::trust::DEFAULT_MAX_CHAIN_DEPTH
}

fn default_epoch_rotation_secs() -> u64 {
    86_400
}

/// PQ-by-default: every fresh `[domain]` block (and every existing
/// `dds.toml` that omits `capabilities`) opts into v3 encrypted gossip.
/// Operators who need legacy plaintext gossip must set
/// `capabilities = []` explicitly.
fn default_capabilities() -> Vec<String> {
    vec!["enc-v3".to_string()]
}

fn default_true() -> bool {
    true
}

fn default_heartbeat() -> u64 {
    5
}

fn default_idle_timeout() -> u64 {
    60
}

/// **M-1** — see [`NetworkConfig::unadmitted_peer_timeout_secs`]. 45 s is
/// comfortably above a worst-case admission round-trip (two CBOR
/// request/responses over an already-established Noise channel) while
/// keeping an attacker's per-keypair connection hold-time an order of
/// magnitude below the previous ~5 minutes.
fn default_unadmitted_timeout_secs() -> u64 {
    45
}

/// **H-1** — see [`NetworkConfig::gossip_inbound_max_per_window`]. 1200
/// messages per 60 s window is 20/s sustained from a *single* peer,
/// which is far above steady-state directory churn and above the burst
/// a legitimate peer produces when it catches up after a rejoin
/// (catch-up rides anti-entropy sync, not gossip).
fn default_gossip_rate_max() -> u32 {
    1200
}

/// **H-1** — see [`NetworkConfig::gossip_rate_window_secs`].
fn default_gossip_rate_window_secs() -> u64 {
    60
}

/// **R1** — see [`NetworkConfig::fresh_identity_budget_per_day`].
fn default_fresh_identity_budget_per_day() -> u32 {
    1000
}

/// **R1** — see [`NetworkConfig::fresh_identity_grace_secs`].
fn default_fresh_identity_grace_secs() -> u64 {
    3600
}

/// **R1** — see [`NetworkConfig::fresh_identity_hard_cap_per_day`].
fn default_fresh_identity_hard_cap_per_day() -> u32 {
    50_000
}

/// **R1 follow-up** — see [`NetworkConfig::unanchored_token_budget_per_day`].
fn default_unanchored_token_budget_per_day() -> u32 {
    5000
}

/// **R1 follow-up** — see [`NetworkConfig::unanchored_token_bytes_per_day`].
fn default_unanchored_token_bytes_per_day() -> u64 {
    16 * 1024 * 1024
}

fn default_max_pending_outgoing() -> u32 {
    dds_net::transport::ConnectionCaps::default().max_pending_outgoing
}

fn default_max_established_incoming() -> u32 {
    dds_net::transport::ConnectionCaps::default().max_established_incoming
}

fn default_max_established_outgoing() -> u32 {
    dds_net::transport::ConnectionCaps::default().max_established_outgoing
}

fn default_max_established_per_peer() -> u32 {
    dds_net::transport::ConnectionCaps::default().max_established_per_peer
}

impl NodeConfig {
    /// Load config from a TOML file.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            ConfigError::Io(format!("Cannot read {}: {}", path.display(), io_reason(&e)))
        })?;
        toml::from_str(&content).map_err(|e| {
            ConfigError::Parse(format!(
                "Cannot read {}: {}",
                path.display(),
                toml_reason(&content, &e)
            ))
        })
    }

    /// Load config from a TOML string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self, ConfigError> {
        toml::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Path to the redb database file.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("directory.redb")
    }

    /// Path to the node identity key file.
    pub fn identity_key_path(&self) -> PathBuf {
        self.identity_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("node_key.bin"))
    }

    /// Path to the persistent libp2p keypair file.
    pub fn p2p_key_path(&self) -> PathBuf {
        self.data_dir.join("p2p_key.bin")
    }

    /// Path to the admission key file.
    ///
    /// Separate from `p2p_key.bin` so the admission key can be migrated to
    /// a hardware backend without touching the libp2p identity.
    /// See `docs/hardware-bound-admission-plan.md` §7.1.
    pub fn admission_key_path(&self) -> PathBuf {
        self.data_dir.join("admission_key.bin")
    }

    /// Path to the admission certificate file.
    pub fn admission_path(&self) -> PathBuf {
        self.domain
            .admission_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("admission.cbor"))
    }

    /// Path to the admission revocation list file (CBOR-encoded
    /// `RevocationListV1`). Defaults to `<data_dir>/admission_revocations.cbor`.
    /// The list is loaded once at startup; revocations dropped here
    /// take effect on the next node restart and from then on apply to
    /// every peer admission handshake.
    pub fn admission_revocations_path(&self) -> PathBuf {
        self.data_dir.join("admission_revocations.cbor")
    }

    /// Path to the cached remote peer
    /// admission certs. Populated on every successful H-12 handshake;
    /// consumed to look up a publisher's hybrid KEM
    /// pubkey when decapsulating an `EpochKeyRelease`. Atomic-write
    /// posture (tempfile + rename + 0o600) handled by
    /// [`crate::peer_cert_store::save`]. Defaults to
    /// `<data_dir>/peer_certs.cbor`.
    pub fn peer_certs_path(&self) -> PathBuf {
        self.data_dir.join("peer_certs.cbor")
    }

    /// Path to the local node's
    /// epoch-key store (hybrid KEM keypair, current epoch AEAD key,
    /// and the per-publisher cached releases). Atomic-write posture
    /// (tempfile + rename + 0o600) handled by
    /// [`crate::epoch_key_store::EpochKeyStore::save`]. Defaults to
    /// `<data_dir>/epoch_keys.cbor`.
    pub fn epoch_keys_path(&self) -> PathBuf {
        self.data_dir.join("epoch_keys.cbor")
    }
}

/// A file error in everyday words, without Rust's "(os error N)" for the
/// two cases people meet most.
pub fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "file not found".into(),
        std::io::ErrorKind::PermissionDenied => {
            if cfg!(windows) {
                "permission denied. Use an elevated (administrator) window".into()
            } else {
                "permission denied. Run the command with sudo".into()
            }
        }
        std::io::ErrorKind::AddrInUse => "the address is already in use".into(),
        // Drop the number the standard library adds: "... (os error 48)".
        _ => {
            let text = e.to_string();
            text.split(" (os error").next().unwrap_or(&text).to_string()
        }
    }
}

/// One-line reason for a TOML error: `line 4: <what is wrong>`. The
/// parser's own Display spans several lines and draws a picture.
pub fn toml_reason(content: &str, e: &toml::de::Error) -> String {
    let what = e.message().trim().replace('\n', " ");
    match e.span() {
        Some(span) => {
            let line = content
                .get(..span.start)
                .map_or(1, |before| before.matches('\n').count() + 1);
            format!("line {line}: {what}")
        }
        None => what,
    }
}

/// Every setting the node reads, per TOML table (`""` is the top of the
/// file). `known_settings_match_the_config_structs` keeps this in step with
/// the structs above.
const KNOWN_SETTINGS: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "data_dir",
            "network",
            "org_hash",
            "domain",
            "trusted_roots",
            "bootstrap_admin_urn",
            "promoted_roots",
            "identity_path",
            "expiry_scan_interval_secs",
            "unanchored_identity_ttl_days",
            "self_update_apply",
        ],
    ),
    (
        "domain",
        &[
            "name",
            "id",
            "pubkey",
            "pq_pubkey",
            "capabilities",
            "admission_path",
            "audit_log_enabled",
            "max_delegation_depth",
            "audit_log_max_entries",
            "audit_log_retention_days",
            "enforce_device_scope_vouch",
            "allow_unattested_credentials",
            "require_user_verification_for_account_claim",
            "fido2_allowed_aaguids",
            "fido2_attestation_roots",
            "epoch_rotation_secs",
        ],
    ),
    ("domain.fido2_attestation_roots", &["aaguid", "ca_pem_path"]),
    (
        "network",
        &[
            "listen_addr",
            "extra_listen_addrs",
            "advertise_addrs",
            "tls_cert_path",
            "tls_key_path",
            "tls_extra_ca_path",
            "bootstrap_peers",
            "mdns_enabled",
            "heartbeat_secs",
            "idle_timeout_secs",
            "api_addr",
            "api_auth",
            "allow_legacy_v1_tokens",
            "metrics_addr",
            "allow_v1_certs",
            "admission_key_backend",
            "connection_limits",
            "unadmitted_peer_timeout_secs",
            "gossip_inbound_max_per_window",
            "gossip_rate_window_secs",
            "fresh_identity_budget_per_day",
            "fresh_identity_grace_secs",
            "fresh_identity_hard_cap_per_day",
            "unanchored_token_budget_per_day",
            "unanchored_token_bytes_per_day",
        ],
    ),
    (
        "network.connection_limits",
        &[
            "max_pending_incoming",
            "max_pending_outgoing",
            "max_established_incoming",
            "max_established_outgoing",
            "max_established_per_peer",
        ],
    ),
    (
        "network.api_auth",
        &[
            "trust_loopback_tcp_admin",
            "unix_admin_uids",
            "windows_admin_sids",
            "node_hmac_secret_path",
            "strict_device_binding",
        ],
    ),
];

/// A key in the config file that the node does not know and therefore
/// ignores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownSetting {
    /// Full dotted name, e.g. `network.mdns_enabeld`.
    pub name: String,
    /// What the person most likely meant, ready to print.
    pub suggestion: Option<String>,
}

impl UnknownSetting {
    /// The sentence to show, naming the file.
    pub fn warning(&self, config_path: &Path) -> String {
        let mut text = format!(
            "Unknown setting \"{}\" in {} is ignored.",
            self.name,
            config_path.display()
        );
        if let Some(s) = &self.suggestion {
            text.push_str(&format!(" Did you mean {s}?"));
        }
        text
    }
}

/// List the settings in a config file that the node would silently ignore:
/// misspelled ones and ones placed under the wrong `[section]`. Returns
/// nothing for text that is not valid TOML; loading reports that.
pub fn unknown_settings(content: &str) -> Vec<UnknownSetting> {
    let mut found = Vec::new();
    if let Ok(table) = content.parse::<toml::Table>() {
        collect_unknown("", &table, &mut found);
    }
    found
}

fn collect_unknown(section: &str, table: &toml::Table, found: &mut Vec<UnknownSetting>) {
    let Some((_, known)) = KNOWN_SETTINGS.iter().find(|(name, _)| *name == section) else {
        return;
    };
    for (key, value) in table {
        let full = if section.is_empty() {
            key.clone()
        } else {
            format!("{section}.{key}")
        };
        if !known.contains(&key.as_str()) {
            found.push(UnknownSetting {
                suggestion: suggest_setting(section, key, known),
                name: full,
            });
            continue;
        }
        match value {
            toml::Value::Table(t) => collect_unknown(&full, t, found),
            toml::Value::Array(items) => {
                for t in items.iter().filter_map(|v| v.as_table()) {
                    collect_unknown(&full, t, found);
                }
            }
            _ => {}
        }
    }
}

fn suggest_setting(section: &str, key: &str, known: &[&str]) -> Option<String> {
    // A correct name in the wrong place is as common as a typo: in TOML
    // everything below a `[section]` line belongs to that section.
    if let Some((home, _)) = KNOWN_SETTINGS
        .iter()
        .find(|(name, keys)| *name != section && keys.contains(&key))
    {
        return Some(if home.is_empty() {
            format!("\"{key}\" at the top of the file, above the first [section]")
        } else {
            format!("\"{key}\" in the [{home}] section")
        });
    }
    nearest(key, known.iter().copied()).map(|n| format!("\"{n}\""))
}

/// The candidate closest to `word`, if it is close enough to be a typo of
/// it. Used for settings here and for commands and options on the command
/// line.
pub fn nearest<'a>(word: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let limit = (word.chars().count() / 3).clamp(1, 3);
    candidates
        .into_iter()
        .map(|c| (edit_distance(word, c), c))
        .filter(|(d, _)| *d <= limit)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c)
}

/// Number of single-character changes between two words; swapping two
/// neighbouring letters counts as one.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut rows = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in rows.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in rows[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let substitute = rows[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]);
            let mut best = substitute.min(rows[i - 1][j] + 1).min(rows[i][j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(rows[i - 2][j - 2] + 1);
            }
            rows[i][j] = best;
        }
    }
    rows[a.len()][b.len()]
}

/// Configuration errors.
#[derive(Debug)]
pub enum ConfigError {
    Io(String),
    Parse(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(e) | ConfigError::Parse(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN_TOML: &str = r#"
[domain]
name = "test.local"
id = "dds-dom:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
pubkey = "0000000000000000000000000000000000000000000000000000000000000000"
"#;

    #[test]
    fn test_parse_minimal_config() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(config.org_hash, "abc123");
        assert!(config.network.mdns_enabled);
        assert_eq!(config.domain.name, "test.local");
    }

    /// The list of known settings must name exactly what the structs hold.
    /// Built from the serialised form, so a new field without an entry in
    /// `KNOWN_SETTINGS` fails here instead of producing false warnings.
    #[test]
    fn known_settings_match_the_config_structs() {
        let mut config = NodeConfig::from_str(&format!(r#"org_hash = "x"{DOMAIN_TOML}"#)).unwrap();
        // Fields that are left out when unset.
        config.bootstrap_admin_urn = Some("urn:x".into());
        config.identity_path = Some("x".into());
        config.domain.pq_pubkey = Some("00".into());
        config.domain.admission_path = Some("x".into());
        config.domain.fido2_attestation_roots = vec![Fido2AttestationRoot {
            aaguid: "x".into(),
            ca_pem_path: "x".into(),
        }];
        config.network.metrics_addr = Some("x".into());
        config.network.extra_listen_addrs = vec!["x".into()];
        config.network.advertise_addrs = vec!["x".into()];
        config.network.tls_cert_path = Some("x".into());
        config.network.tls_key_path = Some("x".into());
        config.network.tls_extra_ca_path = Some("x".into());
        config.network.api_auth.node_hmac_secret_path = Some("x".into());
        config.network.connection_limits.max_pending_incoming = Some(1);

        fn walk(section: &str, table: &toml::Table, seen: &mut Vec<(String, Vec<String>)>) {
            seen.push((section.to_string(), table.keys().cloned().collect()));
            for (k, v) in table {
                let full = if section.is_empty() {
                    k.clone()
                } else {
                    format!("{section}.{k}")
                };
                match v {
                    toml::Value::Table(t) => walk(&full, t, seen),
                    toml::Value::Array(a) => {
                        for t in a.iter().filter_map(|v| v.as_table()) {
                            walk(&full, t, seen);
                        }
                    }
                    _ => {}
                }
            }
        }
        let table = toml::Table::try_from(&config).unwrap();
        let mut seen = Vec::new();
        walk("", &table, &mut seen);
        assert_eq!(seen.len(), KNOWN_SETTINGS.len(), "sections: {seen:?}");
        for (section, mut keys) in seen {
            let (_, known) = KNOWN_SETTINGS
                .iter()
                .find(|(name, _)| *name == section)
                .unwrap_or_else(|| panic!("section [{section}] is missing in KNOWN_SETTINGS"));
            let mut known: Vec<String> = known.iter().map(|s| s.to_string()).collect();
            known.sort();
            keys.sort();
            assert_eq!(keys, known, "settings of section [{section}]");
        }
    }

    #[test]
    fn websocket_settings_are_read() {
        let toml = format!(
            r#"
            org_hash = "abc"
            {DOMAIN_TOML}
            [network]
            listen_addr = "/ip4/0.0.0.0/tcp/4001"
            extra_listen_addrs = ["/ip4/127.0.0.1/tcp/8443/ws", "/ip4/0.0.0.0/tcp/443/wss"]
            advertise_addrs = ["/dns4/dds.example.com/tcp/443/wss"]
            tls_cert_path = "/etc/dds/cert.pem"
            tls_key_path = "/etc/dds/key.pem"
            tls_extra_ca_path = "/etc/dds/ca.pem"
        "#
        );
        let network = NodeConfig::from_str(&toml).unwrap().network;
        assert_eq!(unknown_settings(&toml), []);
        assert_eq!(
            network.listen_addrs().collect::<Vec<_>>(),
            [
                ("listen_addr", "/ip4/0.0.0.0/tcp/4001"),
                ("extra_listen_addrs", "/ip4/127.0.0.1/tcp/8443/ws"),
                ("extra_listen_addrs", "/ip4/0.0.0.0/tcp/443/wss"),
            ]
        );
        assert_eq!(
            network.advertise_addrs,
            ["/dns4/dds.example.com/tcp/443/wss"]
        );
        let tls = network.tls_files();
        assert_eq!(tls.cert_path, Some("/etc/dds/cert.pem".into()));
        assert_eq!(tls.key_path, Some("/etc/dds/key.pem".into()));
        assert_eq!(tls.extra_ca_path, Some("/etc/dds/ca.pem".into()));
        assert!(network.uses_websocket());

        // A file without any of them is as before.
        let plain = NodeConfig::from_str(&format!(r#"org_hash = "abc"{DOMAIN_TOML}"#)).unwrap();
        assert!(plain.network.extra_listen_addrs.is_empty());
        assert!(plain.network.advertise_addrs.is_empty());
        assert_eq!(plain.network.tls_files(), Default::default());
        assert!(!plain.network.uses_websocket());
        let mut dials = plain.network.clone();
        dials.bootstrap_peers = vec!["/dns4/dds.example.com/tcp/443/tls/ws".into()];
        assert!(dials.uses_websocket());

        // Misspelled ones are pointed out.
        let wrong = format!(
            r#"
            org_hash = "abc"
            {DOMAIN_TOML}
            [network]
            extra_listen_addr = []
            advertised_addrs = []
        "#
        );
        let found = unknown_settings(&wrong);
        let suggested: Vec<_> = found
            .iter()
            .map(|u| (u.name.as_str(), u.suggestion.as_deref()))
            .collect();
        assert_eq!(
            suggested,
            [
                ("network.advertised_addrs", Some("\"advertise_addrs\"")),
                ("network.extra_listen_addr", Some("\"extra_listen_addrs\"")),
            ]
        );
    }

    #[test]
    fn unknown_keys_are_reported() {
        let toml = format!(
            r#"
            org_hash = "abc"
            trusted_root = []
            {DOMAIN_TOML}
            audit_log_enabeld = true
            [network]
            bootstrap_peer = []
            trusted_roots = []
            [network.api_auth]
            nonsense = 1
        "#
        );
        // It still loads: a warning, not an error, so older files keep working.
        NodeConfig::from_str(&toml).unwrap();
        let path = Path::new("/etc/dds.toml");
        let mut warnings: Vec<String> = unknown_settings(&toml)
            .iter()
            .map(|u| u.warning(path))
            .collect();
        warnings.sort();
        assert_eq!(
            warnings,
            [
                "Unknown setting \"domain.audit_log_enabeld\" in /etc/dds.toml is ignored. \
                 Did you mean \"audit_log_enabled\"?",
                "Unknown setting \"network.api_auth.nonsense\" in /etc/dds.toml is ignored.",
                "Unknown setting \"network.bootstrap_peer\" in /etc/dds.toml is ignored. \
                 Did you mean \"bootstrap_peers\"?",
                "Unknown setting \"network.trusted_roots\" in /etc/dds.toml is ignored. \
                 Did you mean \"trusted_roots\" at the top of the file, above the first [section]?",
                "Unknown setting \"trusted_root\" in /etc/dds.toml is ignored. \
                 Did you mean \"trusted_roots\"?",
            ]
        );
    }

    #[test]
    fn shipped_config_templates_have_no_unknown_settings() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../platform");
        for template in [
            "linux/packaging/config/node.anchor.toml",
            "linux/packaging/config/node.member.toml",
            "macos/packaging/dds.toml.template",
            "windows/installer/config/node.toml",
        ] {
            let text = std::fs::read_to_string(root.join(template)).unwrap();
            // Unquoted placeholders are not TOML until an installer fills them.
            let text = text
                .replace("[__TRUSTED_ROOTS__]", "[]")
                .replace("[__BOOTSTRAP_PEERS__]", "[]");
            text.parse::<toml::Table>()
                .unwrap_or_else(|e| panic!("{template} is not TOML: {e}"));
            assert_eq!(unknown_settings(&text), [], "{template}");
        }
    }

    #[test]
    fn config_errors_name_the_file_and_the_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dds.toml");
        let missing = NodeConfig::from_file(&path).unwrap_err().to_string();
        assert_eq!(
            missing,
            format!("Cannot read {}: file not found", path.display())
        );
        std::fs::write(&path, "org_hash = \"a\"\n\n\ndata_dir = \n").unwrap();
        let bad = NodeConfig::from_file(&path).unwrap_err().to_string();
        assert!(
            bad.starts_with(&format!("Cannot read {}: line 4: ", path.display())),
            "{bad}"
        );
        assert!(!bad.contains('\n'), "one line only: {bad}");
    }

    #[test]
    fn nearest_finds_typos_but_not_unrelated_words() {
        let words = ["init-domain", "admit", "self-admit", "provision"];
        assert_eq!(nearest("init-domian", words), Some("init-domain"));
        assert_eq!(nearest("provison", words), Some("provision"));
        assert_eq!(nearest("banana", words), None);
        assert_eq!(nearest("x", words), None);
    }

    #[test]
    fn test_missing_domain_section_fails() {
        let result = NodeConfig::from_str(r#"org_hash = "abc123""#);
        assert!(result.is_err(), "config without [domain] must fail");
    }

    /// H-8 regression: `bootstrap_admin_urn` must round-trip through
    /// config serialization so the bootstrap admin's "vouch-anything"
    /// privilege survives restart.
    #[test]
    fn test_bootstrap_admin_urn_roundtrip() {
        let toml = format!(
            r#"
            org_hash = "abc"
            bootstrap_admin_urn = "urn:vouchsafe:bootstrap.hash"
            {DOMAIN_TOML}
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(
            config.bootstrap_admin_urn.as_deref(),
            Some("urn:vouchsafe:bootstrap.hash")
        );
    }

    /// Defaults: no bootstrap admin recorded means a fresh node that
    /// has not yet completed `admin_setup`.
    #[test]
    fn test_bootstrap_admin_urn_default_none() {
        let toml = format!(r#"org_hash = "abc"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(config.bootstrap_admin_urn, None);
    }

    #[test]
    fn test_parse_full_config() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            data_dir = "/tmp/dds-test"
            trusted_roots = ["urn:vouchsafe:root.hash1"]
            {DOMAIN_TOML}
            [network]
            listen_addr = "/ip4/10.0.1.1/tcp/9000"
            bootstrap_peers = ["/ip4/10.0.1.2/tcp/4001/p2p/12D3KooWTest"]
            mdns_enabled = false
            heartbeat_secs = 10
            idle_timeout_secs = 120
            api_addr = "127.0.0.1:6661"
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(config.data_dir, PathBuf::from("/tmp/dds-test"));
        assert_eq!(config.trusted_roots.len(), 1);
        assert_eq!(config.network.listen_addr, "/ip4/10.0.1.1/tcp/9000");
        assert!(!config.network.mdns_enabled);
        assert_eq!(config.network.heartbeat_secs, 10);
    }

    #[test]
    fn test_db_path() {
        let toml = format!(
            r#"
            org_hash = "test"
            data_dir = "/data/dds"
            {DOMAIN_TOML}
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(config.db_path(), PathBuf::from("/data/dds/directory.redb"));
        assert_eq!(
            config.admission_path(),
            PathBuf::from("/data/dds/admission.cbor")
        );
    }

    #[test]
    fn test_invalid_toml() {
        let result = NodeConfig::from_str("not valid toml {{{");
        assert!(result.is_err());
    }

    #[test]
    fn test_delegation_depth_defaults_to_5() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(
            config.domain.max_delegation_depth,
            dds_core::trust::DEFAULT_MAX_CHAIN_DEPTH
        );
    }

    #[test]
    fn test_delegation_depth_configurable() {
        let toml = r#"
            org_hash = "abc123"
            [domain]
            name = "test.local"
            id = "dds-dom:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            pubkey = "0000000000000000000000000000000000000000000000000000000000000000"
            max_delegation_depth = 3
        "#;
        let config = NodeConfig::from_str(toml).unwrap();
        assert_eq!(config.domain.max_delegation_depth, 3);
    }

    #[test]
    fn test_audit_retention_defaults() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(config.domain.audit_log_max_entries, 0);
        assert_eq!(config.domain.audit_log_retention_days, 0);
    }

    /// **L-12 (pre-prod review 2026-07-24)** — the default
    /// `ApiAuthConfig` now fails closed.
    ///
    /// This completes G1-S5. The binary's own defaults used to be
    /// `api_addr = 127.0.0.1:5551` *plus* `trust_loopback_tcp_admin =
    /// true`, so an out-of-the-box `dds-node` served its full admin API
    /// to any local process with no authentication — and, absent Host
    /// validation, to any web page that could rebind a name to
    /// 127.0.0.1. Shipped packaging provisions UDS / named pipe (which
    /// browsers cannot reach and which carry peer credentials), so this
    /// default only ever mattered for the raw-binary path.
    ///
    /// A deployment that genuinely needs unauthenticated loopback-TCP
    /// admin must now say so explicitly — as `run_provision` does on
    /// Windows.
    #[test]
    fn test_api_auth_defaults_fail_closed() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(
            !config.network.api_auth.trust_loopback_tcp_admin,
            "L-12: an omitted [network.api_auth] must NOT grant admin to anonymous TCP callers"
        );
        assert!(config.network.api_auth.unix_admin_uids.is_empty());
        assert!(config.network.api_auth.windows_admin_sids.is_empty());
    }

    /// **L-12** — the flag still round-trips when set explicitly, so
    /// operators (and `run_provision`) can opt back in.
    #[test]
    fn test_api_auth_trust_loopback_opt_in_round_trips() {
        let toml = format!(
            r#"org_hash = "abc123"{DOMAIN_TOML}
[network.api_auth]
trust_loopback_tcp_admin = true
"#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(config.network.api_auth.trust_loopback_tcp_admin);
    }

    /// **M-1 / M-2 downgrade guard (security review)** — legacy v1
    /// ingest is refused by default. Flag round-trips through TOML.
    #[test]
    fn test_allow_legacy_v1_tokens_defaults_false() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(!config.network.allow_legacy_v1_tokens);
    }

    #[test]
    fn test_allow_legacy_v1_tokens_roundtrip() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
            [network]
            allow_legacy_v1_tokens = true
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(config.network.allow_legacy_v1_tokens);
    }

    #[test]
    fn test_api_auth_strict_roundtrip() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
            [network]
            [network.api_auth]
            trust_loopback_tcp_admin = false
            unix_admin_uids = [1000, 1001]
            windows_admin_sids = ["S-1-5-21-1-2-3-1000"]
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(!config.network.api_auth.trust_loopback_tcp_admin);
        assert_eq!(config.network.api_auth.unix_admin_uids, vec![1000, 1001]);
        assert_eq!(
            config.network.api_auth.windows_admin_sids,
            vec!["S-1-5-21-1-2-3-1000".to_string()]
        );
    }

    #[test]
    fn test_audit_retention_configurable() {
        let toml = r#"
            org_hash = "abc123"
            [domain]
            name = "test.local"
            id = "dds-dom:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            pubkey = "0000000000000000000000000000000000000000000000000000000000000000"
            audit_log_enabled = true
            audit_log_max_entries = 10000
            audit_log_retention_days = 90
        "#;
        let config = NodeConfig::from_str(toml).unwrap();
        assert!(config.domain.audit_log_enabled);
        assert_eq!(config.domain.audit_log_max_entries, 10000);
        assert_eq!(config.domain.audit_log_retention_days, 90);
    }

    /// `allow_v1_certs` defaults to `true`
    /// (migration window open). When every node in the domain has been
    /// re-admitted with a v2 cert, flip this to `false` and the default
    /// here must change to match (see `hardware-bound-admission-plan.md §9`).
    #[test]
    fn test_allow_v1_certs_defaults_true() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(
            config.network.allow_v1_certs,
            "allow_v1_certs must default to true during the migration window"
        );
    }

    #[test]
    fn test_allow_v1_certs_roundtrip_false() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
            [network]
            allow_v1_certs = false
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(
            !config.network.allow_v1_certs,
            "allow_v1_certs = false must round-trip through TOML"
        );
    }

    #[test]
    fn test_admission_key_backend_default_is_software() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(
            config.network.admission_key_backend,
            AdmissionKeyBackend::Software
        );
    }

    #[test]
    fn test_admission_key_backend_secure_enclave() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
            [network]
            admission_key_backend = "secure-enclave"
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(
            config.network.admission_key_backend,
            AdmissionKeyBackend::SecureEnclave
        );
    }

    #[test]
    fn test_admission_key_backend_software_explicit() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
            [network]
            admission_key_backend = "software"
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(
            config.network.admission_key_backend,
            AdmissionKeyBackend::Software
        );
    }

    #[test]
    fn test_admission_key_backend_tpm2() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            {DOMAIN_TOML}
            [network]
            admission_key_backend = "tpm2"
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert_eq!(
            config.network.admission_key_backend,
            AdmissionKeyBackend::Tpm2
        );
    }

    /// self_update_apply defaults to true (updates are applied by
    /// default; opt-out is explicit for air-gapped/regulated deployments).
    #[test]
    fn test_self_update_apply_defaults_true() {
        let toml = format!(r#"org_hash = "abc123"{DOMAIN_TOML}"#);
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(config.self_update_apply);
    }

    /// self_update_apply = false round-trips through TOML.
    #[test]
    fn test_self_update_apply_roundtrip_false() {
        let toml = format!(
            r#"
            org_hash = "abc123"
            self_update_apply = false
            {DOMAIN_TOML}
        "#
        );
        let config = NodeConfig::from_str(&toml).unwrap();
        assert!(!config.self_update_apply);
    }
}
