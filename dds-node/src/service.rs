//! Local authority service — enrollment, sessions, policy resolution, status.
//!
//! This module turns dds-node into the authoritative local service that
//! client applications talk to. It provides:
//! - **Enrollment**: accept device/user join requests, issue attestation tokens
//! - **Session issuance**: create short-lived SessionDocuments (< 1ms local check)
//! - **Policy resolution**: evaluate access decisions against the trust graph
//! - **Status reporting**: health, sync state, peer count, trust stats

use base64::Engine;
use dds_core::audit::AuditLogEntry;
use dds_core::identity::Identity;
use dds_core::policy::{PolicyEngine, PolicyRule};
use dds_core::text::can_forge;
use dds_core::token::{Token, TokenKind, TokenPayload};
use dds_core::trust::{TrustError, TrustGraph};
use dds_domain::local_node::HostOs;
use dds_domain::{
    AccountAction, AccountDirective, DeviceJoinDocument, DomainDocument, Enforcement,
    LinuxPolicyDocument, MacOsPolicyDocument, PolicyScope, SessionDocument, SoftwareAssignment,
    UserAuthAttestation, WindowsPolicyDocument,
};
use dds_store::traits::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::log_text::log_safe;

/// Request to enroll a user via FIDO2 attestation.
#[derive(Debug, Clone)]
pub struct EnrollUserRequest {
    pub label: String,
    pub credential_id: String,
    pub attestation_object: Vec<u8>,
    pub client_data_hash: Vec<u8>,
    pub rp_id: String,
    pub display_name: String,
    pub authenticator_type: String,
    /// **A-1 step-3 (security review)**: raw UTF-8 bytes of the
    /// authenticator's `clientDataJSON` from MakeCredential. Optional
    /// for backward compatibility — when present, the server parses
    /// the JSON and validates `type == "webauthn.create"`,
    /// `origin == "https://<rp_id>"`, and `crossOrigin != true` per
    /// WebAuthn §7.1 steps 8–11. The supplied JSON is bound to the
    /// signed `client_data_hash` first, so an attacker cannot present
    /// unrelated bytes that happen to parse with the right fields.
    /// When absent, only the `client_data_hash` -> `authData`
    /// rp-id-hash check runs (legacy behaviour). Mirrors the M-12
    /// pattern at the assertion side.
    pub client_data_json: Option<Vec<u8>>,
    /// **A-1 follow-up (server-issued enrollment challenge)**: optional
    /// server-issued challenge ID from `GET /v1/enroll/challenge`. When
    /// present together with `client_data_json`, the server consumes
    /// the challenge atomically and verifies that the
    /// `clientDataJSON.challenge` field decodes to the same bytes the
    /// server issued — closing the last remaining gap in the WebAuthn
    /// §7.1 step list at enrollment (the assertion side already does
    /// this via `consume_challenge`). Backward compatible: when absent
    /// the legacy "no challenge validation at enroll" path runs, so
    /// existing callers (and code paths that still build the request
    /// without a server round-trip, e.g. the bootstrap admin) keep
    /// working unchanged.
    pub challenge_id: Option<String>,
}

/// Request to enroll a device.
#[derive(Debug, Clone)]
pub struct EnrollDeviceRequest {
    pub label: String,
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub tpm_ek_hash: Option<String>,
    pub org_unit: Option<String>,
    pub tags: Vec<String>,
}

/// Request to issue a session from a FIDO2 assertion proof.
#[derive(Debug, Clone)]
pub struct AssertionSessionRequest {
    pub subject_urn: Option<String>,
    pub credential_id: String,
    /// Server-issued challenge ID from `GET /v1/session/challenge`.
    pub challenge_id: String,
    pub client_data_hash: Vec<u8>,
    /// **M-12 (security review)**: raw UTF-8 bytes of the
    /// authenticator's `clientDataJSON`. Optional for backward
    /// compatibility — when present, the server parses the JSON and
    /// validates `type`, `origin`, `challenge` per WebAuthn §7.2
    /// steps 7–9 instead of reconstructing the expected JSON and
    /// comparing hashes (which is fragile: any difference in key
    /// ordering or escaping from the client's serializer produces a
    /// spurious mismatch). When absent, the legacy reconstruct-and-
    /// compare path runs.
    pub client_data_json: Option<Vec<u8>>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub duration_secs: Option<u64>,
}

/// Request to register an admin identity with FIDO2 proof-of-possession.
/// Reuses the same fields as EnrollUserRequest — the only difference is
/// that the generated signing key is persisted for future vouch operations.
pub type AdminSetupRequest = EnrollUserRequest;

/// Request of an administrator to renew their own registration: the
/// ceremony of [`AdminVouchRequest`] without a subject.
#[derive(Debug, Clone)]
pub struct AdminRenewRequest {
    pub credential_id: String,
    /// Server-issued challenge ID from `GET /v1/admin/challenge`.
    pub challenge_id: String,
    pub client_data_hash: Vec<u8>,
    pub client_data_json: Option<Vec<u8>>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// An approval somebody else gave the renewing administrator. It belongs
/// to the registration that is being replaced, so it has to be given again.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ApprovalToRepeat {
    pub purpose: String,
    pub approved_by: String,
    /// When it stops to count, in Unix seconds.
    pub ends_at: u64,
}

/// What [`LocalService::admin_renew`] did.
#[derive(Debug)]
pub struct AdminRenewResult {
    pub admin_urn: String,
    /// When the new registration ends.
    pub registration_expires_at: u64,
    /// Until when they can approve. Earlier than the registration ends for
    /// an administrator whom another one approved.
    pub can_approve_until: u64,
    /// Rights the administrator had given themselves, signed again.
    pub renewed_rights: Vec<String>,
    pub approvals_to_repeat: Vec<ApprovalToRepeat>,
    /// The new registration, then the new rights: for replication.
    pub tokens_cbor: Vec<Vec<u8>>,
}

/// Request for an admin to vouch for (approve) an enrolled user.
#[derive(Debug, Clone)]
pub struct AdminVouchRequest {
    pub subject_urn: String,
    pub credential_id: String,
    /// Server-issued challenge ID from `GET /v1/admin/challenge`.
    pub challenge_id: String,
    pub client_data_hash: Vec<u8>,
    /// M-12 (see `AssertionSessionRequest::client_data_json`).
    pub client_data_json: Option<Vec<u8>>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub purpose: Option<String>,
}

/// Result of an admin vouch operation.
#[derive(Debug)]
pub struct AdminVouchResult {
    pub vouch_jti: String,
    pub subject_urn: String,
    pub admin_urn: String,
    /// CBOR of the signed Vouch token so the HTTP layer can gossip it
    /// via [`crate::node::PublishCommand`] — approvals must replicate
    /// to peer nodes, not just live in this node's store.
    pub token_cbor: Vec<u8>,
}

/// Request for an admin to revoke its previously-issued vouches for a
/// subject (user/admin offboarding). Carries the same FIDO2 UV
/// assertion ceremony as [`AdminVouchRequest`].
#[derive(Debug, Clone)]
pub struct AdminRevokeVouchRequest {
    pub subject_urn: String,
    pub credential_id: String,
    /// Server-issued challenge ID from `GET /v1/admin/challenge`.
    pub challenge_id: String,
    pub client_data_hash: Vec<u8>,
    pub client_data_json: Option<Vec<u8>>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// Restrict revocation to vouches carrying this purpose.
    /// `None` revokes every active vouch this admin issued for the
    /// subject.
    pub purpose: Option<String>,
}

/// One vouch revoked by [`LocalService::admin_revoke_vouch`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct RevokedVouchInfo {
    /// JTI of the newly-minted Revoke token (probe this on peers to
    /// confirm replication).
    pub revoke_jti: String,
    /// JTI of the vouch that was revoked.
    pub target_jti: String,
    pub purpose: Option<String>,
}

/// An active vouch for the subject that THIS admin cannot revoke
/// (H-1: only the issuing admin can). Surfaced so the offboarding
/// wizard can tell the operator which admin must also act.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ForeignVouchInfo {
    pub target_jti: String,
    pub issuer: String,
    pub purpose: Option<String>,
}

/// Result of an admin revoke-vouch (offboarding) operation.
#[derive(Debug)]
pub struct AdminRevokeVouchResult {
    pub subject_urn: String,
    pub admin_urn: String,
    pub revoked: Vec<RevokedVouchInfo>,
    pub foreign: Vec<ForeignVouchInfo>,
    /// True when the subject was also removed from this node's
    /// `trusted_roots` (a `dds:admin` vouch was among the revoked).
    pub demoted_from_trusted_roots: bool,
    /// The signed Revoke tokens, for the HTTP layer to gossip via
    /// [`crate::node::PublishCommand`] so peers apply the revocations.
    pub revoke_tokens: Vec<dds_core::token::Token>,
    /// Other enrollments of the same security key that can still sign in
    /// after this call. The person is not locked out until they are
    /// revoked as well.
    pub same_key_still_approved: Vec<StillApproved>,
}

/// See [`AdminRevokeVouchResult::same_key_still_approved`].
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct StillApproved {
    pub subject_urn: String,
    pub display_name: String,
}

/// One trusted-root entry for `GET /v1/admin/roots`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AdminRootInfo {
    pub urn: String,
    pub is_bootstrap: bool,
    /// Display name from the admin's enrollment attestation, when one
    /// is in the graph.
    pub display_name: Option<String>,
    /// Whether a live (non-revoked, non-expired) `dds:admin` vouch for
    /// this root exists in the graph. The bootstrap admin needs none.
    pub has_active_admin_vouch: bool,
    /// Unix seconds at which this admin stops being able to approve
    /// anybody: when their registration or the approval that made them an
    /// admin runs out, whichever is first. `None` when neither is known to
    /// this node or neither expires.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Internal output of the shared FIDO2 assertion verifier.
#[derive(Debug)]
struct CommonAssertionOutput {
    subject_urn: String,
    user_verified: bool,
    /// Payload hash of the (self-issued) attestation that carried the
    /// authenticating credential; the session path checks it against the
    /// `vch_sum` an effective vouch pins (F1, 2026-09-07 review).
    attestation_hash: String,
}

/// Drop-guard that funnels every exit branch of
/// [`LocalService::verify_assertion_common`] into a single
/// `dds_fido2_assertions_total{result=...}` bump. The default bucket
/// is `"other"`; named branches (`signature`, `rp_id`, `up`,
/// `sign_count`, `ok`) overwrite the field before the function
/// returns. Drop-on-return guarantees the metric advances exactly
/// once per assertion attempt, including paths that exit via `?`
/// without explicit classification (those collapse into `"other"`).
struct AssertionMetricGuard {
    bucket: &'static str,
}

impl AssertionMetricGuard {
    fn new() -> Self {
        Self { bucket: "other" }
    }
}

impl Drop for AssertionMetricGuard {
    fn drop(&mut self) {
        crate::telemetry::record_fido2_assertion(self.bucket);
    }
}

/// Enrolled user info for CP tile enumeration.
///
/// **Security note**: `credential_id` is included because the Windows
/// Credential Provider and Auth Bridge require it to initiate WebAuthn
/// assertions for the correct credential. This endpoint is localhost-only
/// and protected by OS process isolation. The `vouched` field indicates
/// whether the user has any granted purposes in the trust graph.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EnrolledUser {
    pub subject_urn: String,
    pub display_name: String,
    pub credential_id: String,
    #[serde(default)]
    pub vouched: bool,
    /// True when the subject HAD at least one vouch and every vouch is
    /// now revoked — i.e. the user was offboarded (distinct from a
    /// pending user who was never approved). Offboarded users are
    /// excluded from the listing by default so Credential Provider
    /// logon tiles disappear without a bridge change; the console asks
    /// for them explicitly with `?include_revoked=1`.
    #[serde(default)]
    pub revoked: bool,
    /// True when this person is one of the admins this node trusts. An
    /// approved user who is not an admin cannot approve anybody.
    #[serde(default)]
    pub is_admin: bool,
    /// Unix seconds at which this person's access runs out, or `None` when
    /// they have none or it does not expire.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// One enrolled device, for `GET /v1/devices`.
///
/// Exists so operators can *discover* the `device_urn` values they need
/// when targeting policy at specific machines (a `PolicyScope`'s
/// `identity_urns`). Before this, the URN had to be read off each
/// machine by hand — from `appsettings.json` or the registry — which is
/// error-prone precisely where a mistake fails silently: a claim policy
/// scoped to a URN that doesn't match any device publishes successfully
/// and is simply never applied.
///
/// Read-only and derived entirely from replicated `DeviceJoinDocument`
/// attestations, so any node can answer for the whole domain. Note the
/// self-attested caveat that applies to device facts generally: `tags`
/// and `org_unit` are claimed by the device itself.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EnrolledDevice {
    pub device_urn: String,
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_unit: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// `iat` of the join document, i.e. when this identity enrolled.
    ///
    /// Load-bearing for picking the right device, not decoration.
    /// Hostnames do not identify a machine: cloned VMs share one, and a
    /// re-provisioned machine mints a **new** `device_urn` while keeping
    /// its hostname — so a two-machine domain can show four identities
    /// under one name, only some of them live. The enrollment date is
    /// what distinguishes them.
    #[serde(default)]
    pub enrolled_at: u64,
    /// Unix seconds at which this registration runs out.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// True for the machine answering this request.
    ///
    /// Enrolling mints a separate identity for the device, so this is
    /// *not* the node URN: the node remembers which device identity it
    /// enrolled for itself (see [`LocalService::remember_self_device`]).
    #[serde(default)]
    pub is_self: bool,
}

/// Request to issue a session.
#[derive(Debug, Clone)]
pub struct SessionRequest {
    pub subject_urn: String,
    pub device_urn: Option<String>,
    pub requested_resources: Vec<String>,
    pub duration_secs: u64,
    pub mfa_verified: bool,
    pub tls_binding: Option<String>,
}

/// Service response with enrolled identity or session.
#[derive(Debug)]
pub struct EnrollmentResult {
    pub urn: String,
    pub jti: String,
    pub token_cbor: Vec<u8>,
}

/// What [`LocalService::admin_request`] made: a registration that gives no
/// power until an administrator approves it.
#[derive(Debug)]
pub struct AdminRequestResult {
    pub registration: EnrollmentResult,
    /// The approval rights the new key wrote down for itself. They count
    /// only while an administrator approves this ID.
    pub rights_cbor: Vec<Vec<u8>>,
}

/// Session issuance result.
#[derive(Debug)]
pub struct SessionResult {
    pub session_id: String,
    pub token_cbor: Vec<u8>,
    pub expires_at: u64,
}

/// Node status report.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NodeStatus {
    pub peer_id: String,
    pub connected_peers: usize,
    /// Count of `connected_peers` that have completed the H-12 admission
    /// handshake, i.e. the same snapshot backing the `dds_peers_admitted`
    /// Prometheus gauge (mirrors [`crate::node::NodePeerCounts::admitted`]).
    /// Always `<= connected_peers`; callers compute the unadmitted share
    /// as `connected_peers - admitted_peers`. Lets an external watchdog
    /// (no in-process visibility of its own) detect peers that are
    /// connected but stuck pre-admission by polling `/v1/status` alone.
    pub admitted_peers: usize,
    pub dag_operations: usize,
    pub trust_graph_tokens: usize,
    pub trusted_roots: usize,
    pub store_tokens: usize,
    pub store_revoked: usize,
    pub store_burned: usize,
    pub uptime_secs: u64,
    /// Per-redb-table stored-byte snapshot, mirroring the
    /// `dds_store_bytes{table=...}` Prometheus gauge from
    /// observability-plan.md Phase C. `None` on backends that do not
    /// implement [`dds_store::traits::StoreSizeStats`] (e.g.
    /// `MemoryBackend` in test fixtures) and on older clients that
    /// deserialise the response without this field. Closes the
    /// `dds-cli stats` Phase F deferred row by giving operators a
    /// single-call snapshot of on-disk usage without scraping
    /// `/metrics`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_bytes: Option<BTreeMap<String, u64>>,
    /// Unix-seconds timestamp of the most recent non-`ok` inbound H-12
    /// admission handshake (`fail` or `revoked` outcome from
    /// [`crate::node::DdsNode::verify_peer_admission`]). Mirrors the
    /// `dds_admission_handshake_last_failure_seconds` Prometheus gauge
    /// from observability-plan.md Phase C and closes the second
    /// `dds-cli stats` Phase F deferred row (`last admission failure`):
    /// `dds_admission_handshakes_total{result="fail"}` is a since-boot
    /// counter, so a meaningful "how long ago" surface needs the
    /// timestamp gauge as a sibling.
    ///
    /// `None` before the first failure / revocation lands and on
    /// older clients that deserialise the response without this
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_admission_failure_ts: Option<u64>,
    /// Unix seconds at which this node's admission certificate runs out
    /// and other nodes stop talking to it. `None` when it does not expire
    /// or the process runs without a swarm.
    #[serde(default)]
    pub admission_expires_at: Option<u64>,
    /// Plain sentences about things that need somebody's attention soon.
    /// This endpoint is readable by every local account, so they carry
    /// dates and counts but no names or URNs.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Policy evaluation result.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PolicyResult {
    pub allowed: bool,
    pub reason: String,
}

/// One-shot trust-graph counts collected under a single read-lock for
/// the Prometheus exposition (observability-plan.md Phase C). The
/// metrics renderer reads all four gauges from a single snapshot so
/// scrape latency stays bounded by one lock acquisition.
///
/// `attestations_by_body_type` partitions the attestation total by the
/// `payload.body_type` carried on each token, mapped through the
/// fixed [`dds_domain::body_types`] vocabulary into a short label name
/// (the `dds:` URI prefix is stripped — `dds:user-auth-attestation`
/// becomes `body_type="user-auth-attestation"`). Tokens whose
/// `body_type` is `None` or does not match any known body-type URI
/// fall into the `unknown` bucket so the partition's sum is always
/// equal to the unlabeled `attestations` total.
#[derive(Debug, Clone, Default)]
pub struct TrustGraphCounts {
    pub attestations: usize,
    pub vouches: usize,
    pub revocations: usize,
    pub burned: usize,
    pub attestations_by_body_type: std::collections::BTreeMap<&'static str, usize>,
}

/// One-shot per-table byte snapshot for the `dds_store_bytes{table=...}`
/// Prometheus gauge (observability-plan.md Phase C). Wraps the
/// [`dds_store::traits::StoreSizeStats::table_stored_bytes`] result so
/// the renderer's signature stays simple — the renderer takes
/// `Option<StoreByteSizes>` and emits one gauge series per `table`
/// entry, falling back to the empty family on `None` (read failed) so
/// the family's `# HELP` / `# TYPE` headers stay discoverable.
#[derive(Debug, Clone, Default)]
pub struct StoreByteSizes {
    pub tables: std::collections::BTreeMap<&'static str, u64>,
}

/// Map a `body_type` URI from a token payload to the short label used
/// by the `dds_trust_graph_attestations{body_type=...}` Prometheus
/// gauge partition (observability-plan.md Phase C). The vocabulary is
/// bounded by the fixed [`dds_domain::body_types`] catalog; tokens
/// whose `body_type` is `None` or outside that catalog fall into the
/// `"unknown"` bucket so the partition's sum equals the unlabeled
/// total. Adding a new body type to `dds_domain::body_types` requires
/// adding a matching arm here — the
/// `body_type_label_covers_every_body_types_constant` test pins that
/// invariant.
pub(crate) fn body_type_label(body_type: Option<&str>) -> &'static str {
    use dds_domain::body_types;
    match body_type {
        Some(body_types::USER_AUTH_ATTESTATION) => "user-auth-attestation",
        Some(body_types::DEVICE_JOIN) => "device-join",
        Some(body_types::WINDOWS_POLICY) => "windows-policy",
        Some(body_types::MACOS_POLICY) => "macos-policy",
        Some(body_types::LINUX_POLICY) => "linux-policy",
        Some(body_types::MACOS_ACCOUNT_BINDING) => "macos-account-binding",
        Some(body_types::SSO_IDENTITY_LINK) => "sso-identity-link",
        Some(body_types::SOFTWARE_ASSIGNMENT) => "software-assignment",
        Some(body_types::SERVICE_PRINCIPAL) => "service-principal",
        Some(body_types::SESSION) => "session",
        _ => "unknown",
    }
}

// ----------------------------------------------------------------
// Platform applier surface (Windows + macOS)
//
// `LocalService` exposes scope-filtered lists of `WindowsPolicyDocument`
// / `MacOsPolicyDocument` and `SoftwareAssignment` for the loopback
// HTTP API the off-process `DdsPolicyAgent` consumes. The agent itself
// is .NET; we keep the scope-matching logic on the Rust side so that
// policy decisions stay in one place and so non-platform nodes can
// still answer the query (the agent runs on the same box, but a future
// MDM dashboard might query this from a control-plane node).
//
// `record_applied` is the agent's report-back path; for v1 we log via
// `tracing::info!` so the existing observability stack picks it up.
// A future PR can add a persistent applier-audit table.
// ----------------------------------------------------------------

/// One `WindowsPolicyDocument` packaged for the agent. Carries
/// provenance (`jti`, `issuer`, `iat`) so the agent can de-dupe and
/// correlate audit reports back to a specific token.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ApplicableWindowsPolicy {
    pub jti: String,
    pub issuer: String,
    pub iat: u64,
    pub document: WindowsPolicyDocument,
}

/// One `MacOsPolicyDocument` packaged for the agent.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ApplicableMacOsPolicy {
    pub jti: String,
    pub issuer: String,
    pub iat: u64,
    pub document: MacOsPolicyDocument,
}

/// One `LinuxPolicyDocument` packaged for the agent.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ApplicableLinuxPolicy {
    pub jti: String,
    pub issuer: String,
    pub iat: u64,
    pub document: LinuxPolicyDocument,
}

/// One `SoftwareAssignment` packaged for the agent.
/// **F4 (2026-09-07 security review).** Outcome of
/// `POST /v1/linux/account/authorize`: the session subject is allowed to
/// authenticate as `username` on the device, by `policy_id`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct LinuxAccountAuthorization {
    pub subject_urn: String,
    pub username: String,
    pub policy_id: String,
}

/// One enrolled credential the PAM helper may offer for a Unix account.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct LinuxLoginCandidate {
    pub subject_urn: String,
    pub credential_id: String,
    pub rp_id: String,
    pub display_name: String,
}

/// **F4.** Response of `GET /v1/linux/account/login-options`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct LinuxAccountLoginOptions {
    pub username: String,
    pub candidates: Vec<LinuxLoginCandidate>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ApplicableSoftware {
    pub jti: String,
    pub issuer: String,
    pub iat: u64,
    pub document: SoftwareAssignment,
}

/// One local Windows account claim resolved for a DDS subject on a
/// specific device. The Windows Auth Bridge consumes this after it
/// proves user possession of the enrolled FIDO2 credential.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct WindowsAccountClaim {
    pub subject_urn: String,
    pub username: String,
    pub full_name: Option<String>,
    pub description: Option<String>,
    pub groups: Vec<String>,
    pub password_never_expires: Option<bool>,
}

/// The node's authorization to publish a class of managed policy
/// (keyed by `dds:policy-publisher-*` purpose). Surfaced by
/// `GET /v1/policy/publisher-status` so the Users & Policy console can
/// show a ready-to-publish state or the one-time grant command.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PublisherStatus {
    /// The node's own Vouchsafe URN — the issuer of locally-authored policy.
    pub node_urn: String,
    /// The publisher-capability purpose this status is for.
    pub purpose: String,
    /// Whether the node URN already holds `purpose` via a root-chained vouch.
    pub has_capability: bool,
    /// Whether the node URN is itself a domain trusted root (can self-vouch).
    pub is_trusted_root: bool,
    /// Whether a publish would succeed now (`has_capability || is_trusted_root`).
    pub can_publish: bool,
    /// The one-time admin command that grants the capability when a
    /// non-root node lacks it.
    pub grant_command: String,
}

/// Outcome the agent reports back after applying (or attempting to
/// apply) a policy / software assignment directive.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AppliedStatus {
    /// Successfully applied.
    Ok,
    /// Attempted but failed; see `error`.
    Failed,
    /// Skipped (for example: already at the desired state, or in `Audit` mode).
    Skipped,
}

/// What kind of artifact the applier just processed. Drives the
/// audit-action vocabulary split so a SIEM can distinguish a failed
/// software install from a failed Group-Policy-style document apply
/// without parsing `target_id`. Wire field is optional so
/// pre-`kind` agents (anything emitting AppliedReport before the
/// 2026-04-28 wire bump) keep round-tripping under the legacy
/// `apply.*` action vocabulary.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AppliedKind {
    /// `WindowsPolicyDocument` or `MacOsPolicyDocument` apply.
    Policy,
    /// `SoftwareAssignment` apply.
    Software,
    /// Periodic reconciliation pass (stale-item cleanup), not tied
    /// to a specific document. The Worker uses target_id
    /// `_reconciliation`.
    Reconciliation,
    /// Out-of-band heartbeat reporting host-state classification
    /// (e.g. AD-06 Entra-only unsupported). Worker target_id
    /// `_host_state`.
    HostState,
}

/// One report from the Windows applier about a single policy or
/// software assignment that it processed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AppliedReport {
    /// Device URN that did the applying.
    pub device_urn: String,
    /// `policy_id` (for WindowsPolicyDocument) or `package_id` (for
    /// SoftwareAssignment). Identifies *what* was applied.
    pub target_id: String,
    /// Document version (`u64` for policies, `String` for software).
    /// Encoded as a string so both shapes fit one wire field.
    pub version: String,
    pub status: AppliedStatus,
    /// Discriminator that splits the audit action vocabulary
    /// (`policy.applied` / `policy.failed` / `software.applied` /
    /// `software.failed`). Optional so older agents that have not
    /// rolled to the 2026-04-28 wire bump still report — the absence
    /// collapses into the legacy `apply.*` family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AppliedKind>,
    /// Free-form per-directive notes the agent wants to surface.
    /// Empty for `Ok` status with no per-directive detail.
    #[serde(default)]
    pub directives: Vec<String>,
    /// Error message if `status == Failed`.
    #[serde(default)]
    pub error: Option<String>,
    /// Unix seconds the agent finished applying.
    pub applied_at: u64,
}

/// The local authority service.
///
/// `trust_graph` is shared (`Arc<RwLock<TrustGraph>>`) with the owning
/// `DdsNode` so gossip-received tokens are visible to query-time hot
/// paths without rebuilding from the store on every call. See B5b in
/// STATUS.md and the doc on `LocalService::new` for the history.
pub struct LocalService<
    S: TokenStore
        + dds_store::traits::RevocationStore
        + dds_store::traits::AuditStore
        + ChallengeStore
        + CredentialStateStore,
> {
    /// Node signing identity (used to issue tokens).
    node_identity: Identity,
    /// Policy engine with loaded rules.
    policy_engine: PolicyEngine,
    /// Trust graph (shared with the owning `DdsNode` when the service is
    /// run alongside a swarm; otherwise solely owned by the service).
    pub trust_graph: Arc<RwLock<TrustGraph>>,
    /// Trusted root URNs.
    trusted_roots: BTreeSet<String>,
    /// The trusted roots that are roots because an administrator made them
    /// one, not because the config file names them. Written to the config
    /// file, so that it is still known after the approval has run out and
    /// its record was removed.
    promoted_roots: BTreeSet<String>,
    /// **H-8 (security review)**: the URN of the bootstrap admin (the
    /// first principal added to `trusted_roots` via `admin_setup`).
    /// Bootstrap admin can vouch for any purpose; non-bootstrap admins
    /// must possess a `dds:admin-vouch:<purpose>` capability before
    /// they can vouch for `<purpose>`.
    bootstrap_admin_urn: Option<String>,
    /// Storage backend.
    store: S,
    /// Data directory for admin key storage (None in test/bench contexts).
    data_dir: Option<PathBuf>,
    /// Path to the TOML config file (for persisting trusted_roots changes).
    config_path: Option<PathBuf>,
    /// Node start time.
    start_time: u64,
    /// **M-19 (security review)**: monotonic snapshot of `SystemTime::now()`
    /// at service construction. If a later `now()` is *less* than this,
    /// the system clock has regressed (NTP backstep, VM snapshot rewind)
    /// and we refuse session/challenge validations to avoid replays.
    boot_wall_time: SystemTime,
    /// Whether to verify FIDO2 attestation on enroll_user.
    verify_fido2: bool,
    /// **A-1 step-1 (security review)**: when true, accept enrollment
    /// attestations with `fmt = "none"` (no cryptographic
    /// attestation at all). Default `false`; flip to `true` only on
    /// dev/test paths or when an operator has explicitly opted in
    /// via `DomainConfig.allow_unattested_credentials`. Packed
    /// attestation (with or without `x5c`) is verified regardless.
    allow_unattested_credentials: bool,
    /// **2026-09-07 review (UV policy)**: refuse a Windows account claim
    /// unless the session was minted with `mfa_verified` (the
    /// authenticator reported user verification). Default `false`.
    require_uv_for_account_claim: bool,
    /// **M-7 (security review)**: when true, only honor self-attested
    /// device tags/org_unit if the device has a vouch from a trusted
    /// root with purpose `dds:device-scope`. Set from
    /// `NodeConfig.domain.enforce_device_scope_vouch` at startup.
    enforce_device_scope_vouch: bool,
    /// FIDO2 AAGUID allow-list (Phase 1 of
    /// `docs/fido2-attestation-allowlist.md`). When non-empty,
    /// enrollment rejects any FIDO2 credential whose AAGUID is not
    /// in the set. Wired from
    /// `NodeConfig.domain.fido2_allowed_aaguids` at startup.
    fido2_allowed_aaguids: BTreeSet<[u8; 16]>,
    /// FIDO2 attestation trust roots keyed by AAGUID (Phase 2 of
    /// `docs/fido2-attestation-allowlist.md`). For any AAGUID with at
    /// least one configured root, enrollment requires `attStmt.x5c`
    /// and validates the chain to one of the listed roots. Loaded at
    /// startup from `NodeConfig.domain.fido2_attestation_roots`.
    fido2_attestation_roots: BTreeMap<[u8; 16], Vec<Vec<u8>>>,
    /// Which identities were created on this machine; see
    /// [`LocalIdentities`].
    local_identities: LocalIdentities,
    /// Expiry of this node's admission certificate, for the status report.
    admission_expires_at: Option<u64>,
    /// See [`LocalService::set_config_warning`].
    config_warning: Option<String>,
    /// Stored tokens this build could not read at the start; see
    /// [`LocalService::unreadable_records`].
    skipped_records: BTreeSet<String>,
    /// Whether the node records events in its audit log, so that an empty
    /// listing can be told apart from "nothing happened".
    audit_log_enabled: bool,
}

impl<
    S: TokenStore
        + dds_store::traits::RevocationStore
        + dds_store::traits::AuditStore
        + ChallengeStore
        + CredentialStateStore,
> LocalService<S>
{
    /// Create a new local service.
    ///
    /// Rehydrates the in-memory `trust_graph` from any tokens already
    /// present in `store`, then keeps it in sync via the enrollment paths
    /// (`enroll_user`, `enroll_device`) that mutate both. This is the
    /// source of truth for query-time hot paths (`evaluate_policy`,
    /// `issue_session`, `status`).
    ///
    /// **Multi-writer caveat**: if the store is shared with a writer
    /// outside this `LocalService` (e.g. a `DdsNode` swarm event loop
    /// writing gossip-received tokens to the same redb file), those
    /// out-of-band writes are *not* automatically reflected here. The
    /// caller is responsible for routing such writes through
    /// `LocalService` (via the enrollment APIs or a future
    /// `ingest_token` API). The 2026-04-09 chaos soak found that the
    /// previous "rebuild trust graph from store on every query" pattern
    /// turned this hidden assumption into a 10-ms `evaluate_policy`
    /// p99 — a 10× §10 budget violation. See B5b in STATUS.md.
    ///
    /// Panics when the store cannot be read; the node itself uses
    /// [`Self::try_new`].
    pub fn new(
        node_identity: Identity,
        trust_graph: Arc<RwLock<TrustGraph>>,
        trusted_roots: BTreeSet<String>,
        store: S,
    ) -> Self {
        Self::try_new(node_identity, trust_graph, trusted_roots, store)
            .expect("the store can be read")
    }

    /// [`Self::new`] for a store that may be damaged. An error means that
    /// its contents cannot be listed. The node must not run then: with an
    /// empty trust graph it would sign empty policy lists, and every policy
    /// agent would undo what it has applied.
    pub fn try_new(
        node_identity: Identity,
        trust_graph: Arc<RwLock<TrustGraph>>,
        trusted_roots: BTreeSet<String>,
        store: S,
    ) -> Result<Self, ServiceError> {
        let mut svc = Self {
            node_identity,
            policy_engine: PolicyEngine::new(),
            trust_graph,
            trusted_roots,
            promoted_roots: BTreeSet::new(),
            bootstrap_admin_urn: None,
            store,
            data_dir: None,
            config_path: None,
            start_time: now_epoch(),
            boot_wall_time: SystemTime::now(),
            verify_fido2: true,
            allow_unattested_credentials: false,
            require_uv_for_account_claim: false,
            enforce_device_scope_vouch: false,
            fido2_allowed_aaguids: BTreeSet::new(),
            fido2_attestation_roots: BTreeMap::new(),
            local_identities: LocalIdentities::default(),
            admission_expires_at: None,
            config_warning: None,
            skipped_records: BTreeSet::new(),
            audit_log_enabled: true,
        };
        svc.rehydrate_from_store()?;
        Ok(svc)
    }

    /// Fill the in-memory trust graph from the store. Called from
    /// `try_new()` and exposed for tests / future use cases that need to
    /// re-sync after external store mutations. Returns the number of
    /// tokens absorbed, or an error if the store cannot be listed.
    ///
    /// One token that cannot be read does not stop the others. It is left
    /// out, named in the log, and remembered: until it can be read,
    /// [`Self::refuse_incomplete_lists`] applies.
    pub fn rehydrate_from_store(&mut self) -> Result<usize, ServiceError> {
        let cannot_list = |e: StoreError| ServiceError::Store(e.to_string());
        let jtis = self.store.list_tokens(None).map_err(cannot_list)?;
        let revoked = self.store.revoked_set().map_err(cannot_list)?;
        let burned = self.store.burned_set().map_err(cannot_list)?;

        let mut tokens = Vec::with_capacity(jtis.len());
        let mut skipped = BTreeSet::new();
        for jti in jtis {
            match self.store.get_token(&jti) {
                Ok(token) => tokens.push(token),
                // Removed by the other half of the node since the listing.
                Err(StoreError::NotFound(_)) => {}
                Err(e) => {
                    tracing::warn!(jti = %log_safe(&jti), "a stored record cannot be read: {e}");
                    // One that was revoked gave nothing anyway.
                    if !revoked.contains(&jti) {
                        skipped.insert(jti);
                    }
                }
            }
        }
        // Sort by kind so attestations are inserted before vouches
        // (vouches with vch_sum need their target attestation present),
        // and revocations / burns last.
        tokens.sort_by_key(|token| match token.payload.kind {
            TokenKind::Attest => 0,
            TokenKind::Vouch => 1,
            TokenKind::Revoke => 2,
            TokenKind::Burn => 3,
        });

        let mut absorbed = 0usize;
        let mut g = self
            .trust_graph
            .write()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        for token in tokens {
            // An older version stored what a peer sent. It is refused now
            // and removed from the store by `seed_dag_from_store`.
            if let Err(e) = token.payload.check_ids() {
                tracing::warn!(jti = %log_safe(&token.payload.jti), "ignoring a stored record: {e}");
                continue;
            }
            // The graph's add_token re-validates signatures; duplicate
            // inserts are a no-op. We log and skip on rejection rather
            // than failing the whole rehydrate — bad tokens in the store
            // would also have failed the old per-query rebuild.
            // F1: quarantine a forged credential mapping that a pre-fix
            // node may have stored; it must never re-enter the graph.
            if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
                tracing::warn!(
                    jti = %log_safe(&token.payload.jti),
                    issuer = %log_safe(&token.payload.iss),
                    subject = %log_safe(&token.payload.sub),
                    "rehydrate_from_store: skipping user-auth attestation that is not self-issued (iss != sub)"
                );
                continue;
            }
            let jti = token.payload.jti.clone();
            if let Err(e) = g.add_token(token) {
                tracing::warn!(jti = %log_safe(&jti), "rehydrate_from_store: skipping token: {e}");
                // It was valid when it was stored, so its row is damaged.
                if matches!(e, TrustError::TokenValidation(_)) && !revoked.contains(&jti) {
                    skipped.insert(jti);
                }
                continue;
            }
            absorbed += 1;
        }
        // The record of a revocation or a burn may be among the skipped
        // ones, or have been removed as unreadable since.
        g.restore_marks(&revoked, &burned);
        if !skipped.is_empty() {
            tracing::warn!(
                skipped = skipped.len(),
                loaded = absorbed,
                "some stored records cannot be read by this version of DDS; the policy agents get \
                 no lists until they can be. `dds status` says what to do"
            );
        }
        // Look before the sweep: an approval that ran out while the node
        // was off is the only record of how its subject became a root.
        note_promotions(
            &g,
            &self.trusted_roots,
            self.bootstrap_admin_urn.as_deref(),
            &mut self.promoted_roots,
        );
        let _ = g.sweep_expired();
        drop(g);
        self.skipped_records = skipped;
        Ok(absorbed)
    }

    /// The IDs of stored tokens that cannot be read: the row is damaged, or
    /// a newer version of DDS wrote it. One is gone from here as soon as it
    /// arrives again from another machine.
    pub fn unreadable_records(&self) -> Vec<&str> {
        let Ok(g) = self.trust_graph.read() else {
            return self.skipped_records.iter().map(String::as_str).collect();
        };
        self.skipped_records
            .iter()
            .filter(|jti| is_unreadable(&self.store, &g, jti))
            .map(String::as_str)
            .collect()
    }

    /// A policy agent undoes whatever is missing from a list this node
    /// signs, while an error makes it keep what it has. So there is no list
    /// when a policy, or the right to publish it, may be among the records
    /// that cannot be read, or when the node knows nothing at all, as after
    /// its store was lost and before the other machines sent it again.
    fn refuse_incomplete_lists(&self, g: &TrustGraph) -> Result<(), ServiceError> {
        let unreadable = self
            .skipped_records
            .iter()
            .filter(|jti| is_unreadable(&self.store, g, jti))
            .count();
        let (code, message, detail) = if unreadable > 0 {
            (
                RefusalCode::RecordsUnreadable,
                format!(
                    "The DDS node on this machine cannot read {}, so it cannot say which policies \
                     and software apply here. Everything that is applied stays as it is. `{}` says \
                     what to do.",
                    counted(unreadable, "stored record", "stored records"),
                    if cfg!(windows) {
                        "dds status"
                    } else {
                        "sudo dds status"
                    },
                ),
                format!("{unreadable} unreadable record(s) in the store"),
            )
        } else if g.attestation_count() == 0 {
            (
                RefusalCode::NothingKnownYet,
                "The DDS node on this machine has no data of the domain yet, so it cannot say \
                 which policies and software apply here. Everything that is applied stays as it \
                 is. The data arrives when another machine of the domain is connected."
                    .to_string(),
                "the trust graph is empty".to_string(),
            )
        } else {
            return Ok(());
        };
        Err(Refusal::error(code, message, detail))
    }

    /// Disable FIDO2 attestation verification (for test scenarios that
    /// pass synthetic enrollment data). Production code paths should
    /// leave this enabled.
    pub fn set_verify_fido2(&mut self, verify: bool) {
        self.verify_fido2 = verify;
    }

    /// **A-1 step-1**: opt into unattested-credential enrollment.
    /// When `true`, attestations with `fmt = "none"` are accepted.
    /// Default `false`; production deployments should leave this
    /// off so attackers cannot enroll credentials they fully
    /// control without any cryptographic proof at MakeCredential
    /// time. Wired from
    /// `NodeConfig.domain.allow_unattested_credentials`.
    pub fn set_allow_unattested_credentials(&mut self, allow: bool) {
        self.allow_unattested_credentials = allow;
    }

    /// 2026-09-07 review: require user verification (PIN / biometric) on
    /// the session behind a Windows account claim.
    pub fn set_require_uv_for_account_claim(&mut self, require: bool) {
        self.require_uv_for_account_claim = require;
    }

    /// FIDO2 AAGUID allow-list (Phase 1 of
    /// `docs/fido2-attestation-allowlist.md`). Each entry is a
    /// canonical UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
    /// or a 32-character hex string. Returns an error naming the
    /// offending entry if any value cannot be parsed; on success
    /// the parsed set replaces any previously-configured allow-list.
    /// Empty input clears the allow-list (any AAGUID is accepted).
    pub fn set_fido2_allowed_aaguids(&mut self, raw: &[String]) -> Result<(), ServiceError> {
        let mut set: BTreeSet<[u8; 16]> = BTreeSet::new();
        for entry in raw {
            let bytes = parse_aaguid(entry).ok_or_else(|| {
                ServiceError::Fido2(format!(
                    "fido2_allowed_aaguids: cannot parse {entry:?} as a UUID or 32-char hex"
                ))
            })?;
            set.insert(bytes);
        }
        self.fido2_allowed_aaguids = set;
        Ok(())
    }

    /// Reject the parsed attestation when an AAGUID allow-list is
    /// configured and the credential's AAGUID is not in it. Returns
    /// `Ok(())` when the allow-list is empty (default).
    fn enforce_fido2_aaguid_allow_list(
        &self,
        parsed: &dds_domain::fido2::ParsedAttestation,
    ) -> Result<(), ServiceError> {
        if self.fido2_allowed_aaguids.is_empty() {
            return Ok(());
        }
        if !self.fido2_allowed_aaguids.contains(&parsed.aaguid) {
            return Err(ServiceError::Fido2(format!(
                "AAGUID {} not in fido2_allowed_aaguids ({} entries)",
                format_aaguid(&parsed.aaguid),
                self.fido2_allowed_aaguids.len()
            )));
        }
        Ok(())
    }

    /// FIDO2 attestation trust roots keyed by AAGUID (Phase 2 of
    /// `docs/fido2-attestation-allowlist.md`). For each entry, the
    /// PEM file at `ca_pem_path` is read once here and parsed into a
    /// list of DER trust anchors that the enroll-time verifier checks
    /// the `attStmt.x5c` chain against. Multiple PEM-encoded certs in
    /// one file are all treated as alternative anchors (useful for
    /// vendors that rotate roots). Empty input clears the map.
    /// Returns an error naming the offending entry on any parse / I/O
    /// failure; the caller (startup) is expected to refuse to start
    /// rather than fall back to "no chain validation".
    pub fn set_fido2_attestation_roots(
        &mut self,
        entries: &[crate::config::Fido2AttestationRoot],
    ) -> Result<(), ServiceError> {
        let mut map: BTreeMap<[u8; 16], Vec<Vec<u8>>> = BTreeMap::new();
        for entry in entries {
            let aaguid = parse_aaguid(&entry.aaguid).ok_or_else(|| {
                ServiceError::Fido2(format!(
                    "fido2_attestation_roots: cannot parse aaguid {:?} as a UUID or 32-char hex",
                    entry.aaguid
                ))
            })?;
            let pem_bytes = std::fs::read(&entry.ca_pem_path).map_err(|e| {
                ServiceError::Fido2(format!(
                    "fido2_attestation_roots: read {}: {e}",
                    entry.ca_pem_path.display()
                ))
            })?;
            let ders = parse_pem_certificates(&pem_bytes).map_err(|e| {
                ServiceError::Fido2(format!(
                    "fido2_attestation_roots: parse {}: {e}",
                    entry.ca_pem_path.display()
                ))
            })?;
            if ders.is_empty() {
                return Err(ServiceError::Fido2(format!(
                    "fido2_attestation_roots: {} contains no PEM CERTIFICATE blocks",
                    entry.ca_pem_path.display()
                )));
            }
            map.entry(aaguid).or_default().extend(ders);
        }
        self.fido2_attestation_roots = map;
        Ok(())
    }

    /// Phase 2 of `docs/fido2-attestation-allowlist.md`. When the
    /// credential's AAGUID has a configured trust root, require
    /// `attStmt.x5c`, validate the chain to one of the configured
    /// roots, and require that the leaf cert's `id-fido-gen-ce-aaguid`
    /// extension equals the AAGUID in authData. Returns `Ok(())` when
    /// no root is configured for this AAGUID — the operator opted out
    /// of strict mode for this authenticator model.
    fn enforce_fido2_attestation_roots(
        &self,
        parsed: &dds_domain::fido2::ParsedAttestation,
    ) -> Result<(), ServiceError> {
        let roots = match self.fido2_attestation_roots.get(&parsed.aaguid) {
            Some(r) => r,
            None => return Ok(()),
        };
        if parsed.x5c_chain.is_empty() {
            return Err(ServiceError::Fido2(format!(
                "AAGUID {} requires attStmt.x5c (configured trust root, no self-attestation accepted)",
                format_aaguid(&parsed.aaguid)
            )));
        }
        let leaf_aaguid = dds_domain::fido2::extract_attestation_cert_aaguid(&parsed.x5c_chain[0])
            .map_err(|e| ServiceError::Fido2(format!("attestation cert: {e}")))?;
        match leaf_aaguid {
            Some(leaf) if leaf == parsed.aaguid => {}
            Some(leaf) => {
                return Err(ServiceError::Fido2(format!(
                    "leaf cert AAGUID {} does not match authData AAGUID {}",
                    format_aaguid(&leaf),
                    format_aaguid(&parsed.aaguid)
                )));
            }
            None => {
                return Err(ServiceError::Fido2(format!(
                    "AAGUID {} requires leaf cert id-fido-gen-ce-aaguid extension; not present",
                    format_aaguid(&parsed.aaguid)
                )));
            }
        }
        let now = now_epoch();
        dds_domain::fido2::verify_attestation_cert_chain(&parsed.x5c_chain, roots, now).map_err(
            |e| {
                ServiceError::Fido2(format!(
                    "attestation cert chain validation failed for AAGUID {}: {e}",
                    format_aaguid(&parsed.aaguid)
                ))
            },
        )?;
        Ok(())
    }

    /// Set the data directory for admin key storage and for the record of
    /// identities created on this machine.
    pub fn set_data_dir(&mut self, path: PathBuf) {
        self.local_identities = LocalIdentities::load(&path);
        self.data_dir = Some(path);
    }

    /// Tell the service when this node's admission certificate expires.
    pub fn set_admission_expires_at(&mut self, expires_at: Option<u64>) {
        self.admission_expires_at = expires_at;
    }

    /// Something in the config that weakens this node without stopping it.
    /// The status reports it for as long as the node runs.
    pub fn set_config_warning(&mut self, warning: Option<String>) {
        self.config_warning = warning;
    }

    /// Tell the service whether audit logging is switched on
    /// (`NodeConfig.domain.audit_log_enabled`).
    pub fn set_audit_log_enabled(&mut self, enabled: bool) {
        self.audit_log_enabled = enabled;
    }

    /// See [`Self::set_audit_log_enabled`].
    pub fn audit_log_enabled(&self) -> bool {
        self.audit_log_enabled
    }

    /// Record that `device_urn` is the identity of the machine this node
    /// runs on, so `/v1/devices` can point at it.
    pub fn remember_self_device(&mut self, device_urn: &str) {
        if self.local_identities.device_urn.as_deref() == Some(device_urn) {
            return;
        }
        self.local_identities.device_urn = Some(device_urn.to_string());
        self.save_local_identities();
    }

    /// Find the identity this machine registered with a version that kept
    /// no record of it, so that nothing registers the machine again.
    ///
    /// Every administrator of every machine can publish a device with this
    /// host name, so the name proves nothing. Only this node's own signed
    /// audit log says which registrations were made here.
    pub fn recognise_self_device(&mut self, own_hostname: &str) {
        if self.local_identities.device_urn.is_some() {
            return;
        }
        let (Ok(devices), Ok(log)) = (self.list_devices(), self.store.list_audit_entries()) else {
            return;
        };
        let node_urn = self.node_urn();
        let made_here: BTreeSet<String> = log
            .iter()
            .filter(|e| e.action == "enroll.device" && e.node_urn == node_urn)
            .filter(|e| e.verify().is_ok())
            .filter_map(|e| Token::from_cbor(&e.token_bytes).ok())
            .map(|t| t.payload.sub)
            .collect();
        let mut own = devices.iter().filter(|d| {
            made_here.contains(&d.device_urn)
                && !is_replication_test(&d.device_id, &d.tags)
                && same_host(own_hostname, &d.hostname)
        });
        // With several, only the policy agent knows which one is in use.
        if let (Some(device), None) = (own.next(), own.next()) {
            tracing::info!(device = %device.device_urn, "recognised this machine's registration");
            let urn = device.device_urn.clone();
            self.remember_self_device(&urn);
        }
    }

    /// The policy agent that reports to this node runs on this machine.
    /// Machines enrolled before this was recorded are recognised by that.
    pub fn note_reporting_device(&mut self, device_urn: &str) {
        if self.local_identities.device_urn.is_none()
            && self
                .list_devices()
                .is_ok_and(|all| all.iter().any(|d| d.device_urn == device_urn))
        {
            self.remember_self_device(device_urn);
        }
    }

    fn remember_local_user(&mut self, urn: &str) {
        if self.local_identities.user_urns.insert(urn.to_string()) {
            self.save_local_identities();
        }
    }

    /// Losing this file costs a marker in a list, never access, so a
    /// failed write is logged and does not fail the request.
    fn save_local_identities(&self) {
        let Some(dir) = &self.data_dir else { return };
        if let Err(e) = self.local_identities.save(dir) {
            tracing::warn!(error = %e, "could not record which identities were created on this machine");
        }
    }

    /// Make a token this node just signed live. The trust graph goes
    /// first because it is what validates the token: storing one the graph
    /// refuses reports success for something that never appears anywhere.
    fn admit_local_token(&mut self, token: &Token) -> Result<(), ServiceError> {
        {
            let mut g = self
                .trust_graph
                .write()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            g.add_token(token.clone())
                .map_err(|e| ServiceError::Store(format!("new token rejected: {e}")))?;
        }
        if let Err(e) = self.store.put_token(token) {
            if let Ok(mut g) = self.trust_graph.write() {
                g.remove_token(&token.payload.jti);
            }
            return Err(ServiceError::Store(e.to_string()));
        }
        Ok(())
    }

    /// The live enrollment of this security key, if there is one that
    /// should stop a second registration.
    ///
    /// Any admitted peer can publish a copy of somebody's public
    /// `credential_id`, so an entry counts only when an administrator
    /// approved it or it was registered on this machine. Otherwise a peer
    /// could block people from enrolling. One that runs out soon does not
    /// count either: registering again is how it is renewed.
    fn enrolment_of_key(
        &self,
        rp_id: &str,
        credential_id: &str,
    ) -> Result<Option<ExistingEnrolment>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let mut pending = None;
        for (token, doc) in live_user_enrolments(&g) {
            if doc.rp_id != rp_id || !credential_ids_eq(&doc.credential_id, credential_id) {
                continue;
            }
            if runs_out_soon(token.payload.exp) {
                continue;
            }
            let urn = &token.payload.sub;
            let approved = self.trusted_roots.contains(urn)
                || g.attestation_is_vouched(urn, &token.payload_hash(), &self.trusted_roots);
            let existing = ExistingEnrolment {
                urn: urn.clone(),
                display_name: doc.user_display_name,
                enrolled_at: token.payload.iat,
                approved,
            };
            if approved {
                return Ok(Some(existing));
            }
            // Somebody whose approvals were all removed was offboarded and
            // may be registered afresh.
            let offboarded = !self.approvals(&g, urn).is_empty();
            if !offboarded && self.local_identities.user_urns.contains(urn) {
                pending = Some(existing);
            }
        }
        Ok(pending)
    }

    /// Add what the config file says about which roots were promoted.
    pub fn set_promoted_roots(&mut self, urns: BTreeSet<String>) {
        self.promoted_roots.extend(urns);
    }

    /// The trusted roots, and those of them an administrator promoted.
    pub fn root_sets(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        (self.trusted_roots.clone(), self.promoted_roots.clone())
    }

    /// Set the config file path so trusted_roots changes can be persisted.
    pub fn set_config_path(&mut self, path: PathBuf) {
        self.config_path = Some(path);
    }

    /// Test/internal accessor: insert a URN into the trusted_roots set.
    /// Used by integration tests that need to seed multiple admins
    /// without going through the bootstrap-gated `admin_setup`.
    /// **Not** intended for production callers — production code adds
    /// admins via `admin_setup` (initial) or `admin_vouch` (subsequent).
    #[doc(hidden)]
    pub fn insert_trusted_root_for_test(&mut self, urn: String) {
        self.trusted_roots.insert(urn);
    }

    /// Persist the current trusted_roots AND `bootstrap_admin_urn`
    /// back to the TOML config file. **H-8 (security review)**:
    /// `bootstrap_admin_urn` must round-trip across restarts so that
    /// the bootstrap admin's "vouch-anything" privilege does not
    /// silently disappear on node restart.
    fn persist_trusted_roots(&self) -> Result<(), ServiceError> {
        let config_path = match &self.config_path {
            Some(p) => p,
            None => return Ok(()), // No config path — skip (test context)
        };

        let content = std::fs::read_to_string(config_path)
            .map_err(|e| ServiceError::Store(format!("read config: {e}")))?;
        let mut doc: toml_edit::DocumentMut = content
            .parse()
            .map_err(|e| ServiceError::Store(format!("parse config: {e}")))?;

        let roots: Vec<&str> = self.trusted_roots.iter().map(|s| s.as_str()).collect();
        let mut arr = toml_edit::Array::new();
        for r in &roots {
            arr.push(r.to_string());
        }
        doc["trusted_roots"] = toml_edit::value(arr);

        if self.promoted_roots.is_empty() {
            doc.remove("promoted_roots");
        } else {
            let promoted: toml_edit::Array = self.promoted_roots.iter().cloned().collect();
            doc["promoted_roots"] = toml_edit::value(promoted);
        }

        match &self.bootstrap_admin_urn {
            Some(urn) => {
                doc["bootstrap_admin_urn"] = toml_edit::value(urn.as_str());
            }
            None => {
                doc.remove("bootstrap_admin_urn");
            }
        }

        // **L-8 (pre-prod review 2026-07-24)** — write-temp-then-rename.
        //
        // This rewrites the *live* node config in place on every admin
        // ceremony (`admin_setup`, `admin_vouch`, `revoke-vouch`, and
        // every `reconcile_trusted_roots` that changes the root set). A
        // crash, power loss, or full disk partway through `fs::write`
        // left a truncated `dds.toml`, and the node refuses to start on
        // a config it cannot parse — i.e. the host is bricked until an
        // operator hand-repairs the file. That is the same failure shape
        // as the known MSI-upgrade config reset, reached without an
        // upgrade.
        //
        // `NamedTempFile` in the *same directory* keeps the final step a
        // same-filesystem rename, which is atomic: readers see either
        // the old config or the new one, never a partial write. Matches
        // the L-3 posture already used by `identity_store::save` and the
        // other durable stores.
        let parent = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let tmp = tempfile::NamedTempFile::new_in(&parent)
            .map_err(|e| ServiceError::Store(format!("config tempfile: {e}")))?;
        std::fs::write(tmp.path(), doc.to_string())
            .map_err(|e| ServiceError::Store(format!("write config tempfile: {e}")))?;
        // Flush the contents to disk *before* the rename so a crash
        // immediately after the rename cannot expose an empty file.
        tmp.as_file()
            .sync_all()
            .map_err(|e| ServiceError::Store(format!("sync config tempfile: {e}")))?;
        tmp.persist(config_path)
            .map_err(|e| ServiceError::Store(format!("rename config: {e}")))?;

        tracing::info!(
            count = roots.len(),
            bootstrap = ?self.bootstrap_admin_urn,
            "persisted trusted_roots + bootstrap_admin_urn to config"
        );
        Ok(())
    }

    /// Set the `bootstrap_admin_urn` from durable config at startup.
    /// Called by the node initialization path right after
    /// `LocalService::new` so the in-memory state matches what was
    /// previously persisted — without this, the original bootstrap
    /// admin was treated as a non-bootstrap admin after a restart and
    /// would fail `admin_vouch` for purposes it hadn't been vouched
    /// for. H-8 regression.
    pub fn set_bootstrap_admin_urn(&mut self, urn: Option<String>) {
        self.bootstrap_admin_urn = urn;
    }

    /// **M-7 (security review)**: toggle enforcement of the
    /// `dds:device-scope` vouch requirement for honoring self-attested
    /// device tags / org_unit. Wired from
    /// `NodeConfig.domain.enforce_device_scope_vouch` at startup.
    pub fn set_enforce_device_scope_vouch(&mut self, enforce: bool) {
        self.enforce_device_scope_vouch = enforce;
    }

    /// Wrapper around [`TrustGraph::has_purpose`] that funnels the
    /// outcome through [`crate::telemetry::record_purpose_lookup`].
    /// Every capability gate inside `LocalService` should go through
    /// this helper so `dds_purpose_lookups_total{result=ok|denied}`
    /// reflects the real call rate. The helper is a thin synchronous
    /// pass-through — it does not hold any new locks (the caller
    /// already holds the trust-graph read lock as `g`) and adds one
    /// `record_purpose_lookup` call per invocation.
    pub fn has_purpose_observed(&self, g: &TrustGraph, subject_urn: &str, purpose: &str) -> bool {
        let ok = g.has_purpose(subject_urn, purpose, &self.trusted_roots);
        crate::telemetry::record_purpose_lookup(if ok { "ok" } else { "denied" });
        ok
    }

    /// Wrapper around [`dds_domain::fido2::verify_attestation`] that
    /// funnels every enrollment-time call through
    /// [`crate::telemetry::record_fido2_attestation_verify`] so
    /// `dds_fido2_attestation_verify_total{result, fmt}` reflects the
    /// real verifier call rate. The two enrollment entry points
    /// ([`Self::enroll_user`] and [`Self::admin_setup`]) share this
    /// helper; the credential-lookup re-parse inside
    /// [`Self::verify_assertion_common`] does *not* go through this
    /// path (the catalog scopes the counter to enrollment-time only).
    ///
    /// On success the `fmt` label carries `parsed.fmt` (today, one of
    /// `packed|none`); on failure the verifier may reject before the
    /// `fmt` field is parsed (CBOR decode error, missing `fmt`,
    /// unsupported format), so the bump uniformly emits
    /// `fmt="unknown"` for the failure bucket.
    fn verify_attestation_observed(
        attestation_object: &[u8],
        client_data_hash: &[u8],
        allow_unattested_credentials: bool,
    ) -> Result<dds_domain::fido2::ParsedAttestation, dds_domain::fido2::Fido2Error> {
        let outcome = dds_domain::fido2::verify_attestation(
            attestation_object,
            client_data_hash,
            allow_unattested_credentials,
        );
        match &outcome {
            Ok(parsed) => crate::telemetry::record_fido2_attestation_verify("ok", &parsed.fmt),
            Err(_) => crate::telemetry::record_fido2_attestation_verify("fail", "unknown"),
        }
        outcome
    }

    /// **M-7 (security review)**: thin wrapper that reads the
    /// device's self-attested `tags` + `org_unit` via
    /// `device_targeting_facts`, then drops them on the floor when
    /// `enforce_device_scope_vouch` is enabled and the device lacks
    /// a `dds:device-scope` vouch from a trusted root. When
    /// enforcement is off (the default) the function is a no-op
    /// passthrough, preserving behavior on existing deployments.
    fn device_targeting_facts_gated(
        &self,
        g: &TrustGraph,
        device_urn: &str,
    ) -> (Vec<String>, Option<String>) {
        let (tags, ou) = device_targeting_facts(g, device_urn);
        if !self.enforce_device_scope_vouch {
            return (tags, ou);
        }
        let scope_vouched =
            self.has_purpose_observed(g, device_urn, dds_core::token::purpose::DEVICE_SCOPE);
        if scope_vouched {
            (tags, ou)
        } else {
            if !tags.is_empty() || ou.is_some() {
                tracing::warn!(
                    %device_urn,
                    tags_count = tags.len(),
                    org_unit = ?ou,
                    "device has self-attested scope facts but no dds:device-scope \
                     vouch; dropping to avoid honoring unverified claims"
                );
            }
            (Vec::new(), None)
        }
    }

    /// Add a policy rule.
    pub fn add_policy_rule(&mut self, rule: PolicyRule) {
        self.policy_engine.add_rule(rule);
    }

    /// Enroll a user with FIDO2 attestation. Refuses a security key that
    /// is already enrolled, because two entries for one key look the same
    /// in every list and removing one leaves the other able to sign in.
    pub fn enroll_user(
        &mut self,
        req: EnrollUserRequest,
    ) -> Result<EnrollmentResult, ServiceError> {
        self.enroll_user_inner(req, false)
    }

    /// [`Self::enroll_user`] for a deliberate second registration of the
    /// same security key.
    pub fn enroll_user_allowing_duplicate(
        &mut self,
        req: EnrollUserRequest,
    ) -> Result<EnrollmentResult, ServiceError> {
        self.enroll_user_inner(req, true)
    }

    fn enroll_user_inner(
        &mut self,
        req: EnrollUserRequest,
        allow_duplicate: bool,
    ) -> Result<EnrollmentResult, ServiceError> {
        validate_label(&req.label)?;
        validate_name("display_name", "a name to show in lists", &req.display_name)?;
        let mut credential_id = req.credential_id.clone();
        if self.verify_fido2 {
            // A-1 step-3: when the caller supplies raw clientDataJSON,
            // bind it to the signed hash and validate `type` /
            // `origin` / `crossOrigin` per WebAuthn §7.1.
            //
            // **A-1 follow-up**: if `challenge_id` is supplied, the
            // server consumes the challenge atomically here (so a
            // failed enrollment can't replay the same nonce) and
            // forwards the raw bytes to the cdj.challenge check.
            let challenge_bytes = match req.challenge_id.as_deref() {
                Some(id) => Some(
                    self.store
                        .consume_challenge(id, now_epoch())
                        .map_err(|e| challenge_error("enrollment challenge invalid", e))?
                        .to_vec(),
                ),
                None => None,
            };
            verify_enrollment_client_data(
                req.client_data_json.as_deref(),
                &req.client_data_hash,
                &req.rp_id,
                challenge_bytes.as_deref(),
            )?;

            let parsed = Self::verify_attestation_observed(
                &req.attestation_object,
                &req.client_data_hash,
                self.allow_unattested_credentials,
            )
            .map_err(|e| ServiceError::Fido2(e.to_string()))?;

            // A-1 step-1: surface the policy decision when an operator
            // opted into fmt=none. Helps audit trails distinguish
            // "real attestation" from "explicitly unattested".
            if parsed.fmt == "none" {
                tracing::warn!(
                    label = %req.label,
                    "A-1: enrolling user with fmt=none (unattested) — \
                     allow_unattested_credentials is true"
                );
            }

            // Phase 1 of `docs/fido2-attestation-allowlist.md`: when an
            // AAGUID allow-list is configured, reject any authenticator
            // whose AAGUID is not on it (covers `fmt = "none"` too).
            self.enforce_fido2_aaguid_allow_list(&parsed)?;

            // Phase 2 of `docs/fido2-attestation-allowlist.md`: when the
            // operator has bound this AAGUID to a vendor CA root, demand
            // a real attestation chain that validates to that root.
            self.enforce_fido2_attestation_roots(&parsed)?;

            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(req.rp_id.as_bytes());
            let computed_rp_hash = hasher.finalize();
            if computed_rp_hash.as_slice() != parsed.rp_id_hash {
                return Err(ServiceError::Fido2("rp_id hash mismatch".to_string()));
            }
            credential_id =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&parsed.credential_id);
        }
        // After the attestation check, so only somebody holding the key
        // learns whether it is enrolled.
        if !allow_duplicate {
            if let Some(existing) = self.enrolment_of_key(&req.rp_id, &credential_id)? {
                return Err(existing.into_refusal());
            }
        }
        let user_ident = Identity::generate(&req.label, &mut rand::rngs::OsRng);
        let doc = UserAuthAttestation {
            credential_id,
            attestation_object: req.attestation_object,
            client_data_hash: req.client_data_hash,
            rp_id: req.rp_id,
            user_display_name: req.display_name,
            authenticator_type: req.authenticator_type,
        };
        let mut payload = self.make_attest_payload(&user_ident);
        doc.embed(&mut payload)
            .map_err(|e| ServiceError::Domain(e.to_string()))?;

        let token = Token::sign(payload, &user_ident.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        let cbor = token
            .to_cbor()
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        self.admit_local_token(&token)?;
        self.remember_local_user(&user_ident.id.to_urn());

        // Z-3 Phase A.1: user enrollment is a state-mutating action; record it.
        self.emit_local_audit("enroll.user", cbor.clone(), None);

        Ok(EnrollmentResult {
            urn: user_ident.id.to_urn(),
            jti: token.payload.jti.clone(),
            token_cbor: cbor,
        })
    }

    /// Enroll a device.
    ///
    /// **Security note**: tags and org_unit are self-attested by the
    /// enrolling device. They are used for policy scope matching. A
    /// future version should require admin-signed device enrollment
    /// to prevent a rogue local process from claiming privileged tags.
    pub fn enroll_device(
        &mut self,
        req: EnrollDeviceRequest,
    ) -> Result<EnrollmentResult, ServiceError> {
        validate_label(&req.label)?;
        validate_name("hostname", "the name of the computer", &req.hostname)?;
        // Validate tags: reject empty, overly long, or control-char tags.
        for tag in &req.tags {
            if tag.is_empty() || tag.len() > 128 || tag.chars().any(can_forge) {
                return Err(Refusal::error(
                    RefusalCode::InvalidRequest,
                    "A device tag must be 1 to 128 characters without line breaks. \
                     Nothing was registered.",
                    format!("invalid tag: must be 1-128 printable characters, got {tag:?}"),
                ));
            }
        }
        if req.tags.len() > 32 {
            return Err(Refusal::error(
                RefusalCode::InvalidRequest,
                "A device can have at most 32 tags. Nothing was registered.",
                "too many tags: maximum 32",
            ));
        }
        if let Some(ref ou) = req.org_unit {
            if ou.is_empty() || ou.len() > 128 || ou.chars().any(can_forge) {
                return Err(Refusal::error(
                    RefusalCode::InvalidRequest,
                    "The org_unit must be 1 to 128 characters without line breaks, or left out. \
                     Nothing was registered.",
                    format!("invalid org_unit: must be 1-128 printable characters, got {ou:?}"),
                ));
            }
        }

        tracing::info!(
            label = %req.label,
            tags = ?req.tags,
            org_unit = ?req.org_unit,
            "enrolling device (tags/org_unit are self-attested)"
        );

        let device_ident = Identity::generate(&req.label, &mut rand::rngs::OsRng);
        let doc = DeviceJoinDocument {
            device_id: req.device_id,
            hostname: req.hostname,
            os: req.os,
            os_version: req.os_version,
            tpm_ek_hash: req.tpm_ek_hash,
            org_unit: req.org_unit,
            tags: req.tags,
        };
        let mut payload = self.make_attest_payload(&device_ident);
        doc.embed(&mut payload)
            .map_err(|e| ServiceError::Domain(e.to_string()))?;

        let token = Token::sign(payload, &device_ident.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        let cbor = token
            .to_cbor()
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        self.admit_local_token(&token)?;

        // Z-3 Phase A.1: device enrollment is a state-mutating action; record it.
        self.emit_local_audit("enroll.device", cbor.clone(), None);

        Ok(EnrollmentResult {
            urn: device_ident.id.to_urn(),
            jti: token.payload.jti.clone(),
            token_cbor: cbor,
        })
    }

    /// Issue a short-lived session token.
    ///
    /// Tail-bumps `dds_sessions_issued_total{via="legacy"}`. Callers
    /// that already account for issuance under a different `via`
    /// label (e.g. [`issue_session_from_assertion`] which marks
    /// `via="fido2"`) must invoke [`issue_session_inner`] directly to
    /// avoid double counting.
    pub fn issue_session(&mut self, req: SessionRequest) -> Result<SessionResult, ServiceError> {
        let result = self.issue_session_inner(req)?;
        crate::telemetry::record_sessions_issued("legacy");
        Ok(result)
    }

    /// Internal session-mint path — does not bump the
    /// `dds_sessions_issued_total` counter. The two public entry
    /// points ([`issue_session`] and [`issue_session_from_assertion`])
    /// own the correct `via` label and bump exactly once on success.
    fn issue_session_inner(&mut self, req: SessionRequest) -> Result<SessionResult, ServiceError> {
        // Use the shared in-memory trust graph directly via a read lock.
        // It is the source of truth — see `LocalService::new` doc for
        // the multi-writer contract. Previously this rebuilt from the
        // store on every call, which made `evaluate_policy` p99 climb
        // to 10 ms in the 2026-04-09 chaos soak (B5b).
        let granted: BTreeSet<String> = {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            g.purposes_for(&req.subject_urn, &self.trusted_roots)
        };

        if granted.is_empty() {
            return Err(not_approved(
                "subject has no granted purposes; cannot issue session",
            ));
        }

        // Intersect requested resources with granted purposes — only authorize
        // resources that the trust graph actually grants.
        let authorized_resources: Vec<String> = req
            .requested_resources
            .into_iter()
            .filter(|r| granted.contains(r))
            .collect();

        let session_id = format!("sess-{:016x}", rand_u64());
        // Cap session lifetime to 24 hours to limit blast radius of stolen tokens.
        let capped_duration = req.duration_secs.min(86400);
        let expires_at = now_epoch() + capped_duration;

        let doc = SessionDocument {
            session_id: session_id.clone(),
            subject_urn: req.subject_urn.clone(),
            device_urn: req.device_urn,
            granted_purposes: granted.into_iter().collect(),
            authorized_resources,
            session_start: now_epoch(),
            duration_secs: capped_duration,
            mfa_verified: req.mfa_verified,
            tls_binding: req.tls_binding,
        };

        let mut payload = TokenPayload {
            iss: self.node_identity.id.to_urn(),
            iss_key: self.node_identity.public_key.clone(),
            jti: format!("session-{}", session_id),
            sub: req.subject_urn,
            kind: TokenKind::Attest,
            purpose: Some("dds:session".to_string()),
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: now_epoch(),
            exp: Some(expires_at),
            body_type: None,
            body_cbor: None,
        };
        doc.embed(&mut payload)
            .map_err(|e| ServiceError::Domain(e.to_string()))?;

        let token = Token::sign(payload, &self.node_identity.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        let cbor = token
            .to_cbor()
            .map_err(|e| ServiceError::Token(e.to_string()))?;

        Ok(SessionResult {
            session_id,
            token_cbor: cbor,
            expires_at,
        })
    }

    /// Evaluate a policy decision.
    pub fn evaluate_policy(
        &self,
        subject_urn: &str,
        resource: &str,
        action: &str,
    ) -> Result<PolicyResult, ServiceError> {
        // Without rules the engine denies everybody, which reads like an
        // answer about this person. Say that it is not one.
        if self.policy_engine.rules().is_empty() {
            return Ok(PolicyResult {
                allowed: false,
                reason: NO_ACCESS_RULES_REASON.to_string(),
            });
        }
        // Shared in-memory trust graph is the source of truth (see B5b
        // note on `LocalService::new`); take a read lock for the eval.
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let decision =
            self.policy_engine
                .evaluate(subject_urn, resource, action, &g, &self.trusted_roots);
        Ok(PolicyResult {
            allowed: decision.is_allowed(),
            reason: format!("{decision}"),
        })
    }

    /// The node's Vouchsafe URN (used as the `node_urn` field on
    /// signed policy/software envelopes so the agent can record
    /// provenance alongside its signature check).
    pub fn node_urn(&self) -> String {
        self.node_identity.id.to_urn()
    }

    // ---- Local policy publishing (Users & Policy console) ----
    //
    // The node self-signs locally-authored policy attestations with its own
    // identity, then the swarm task applies + gossips them (see
    // `DdsNode::apply_local_publish`). For peers to honor such a policy, the
    // node URN must hold the matching `dds:policy-publisher-*` capability
    // (C-3). Two ways that capability is established:
    //   * the node is a domain trusted root -> it can self-vouch the
    //     capability inline (touchless), or
    //   * an admin (a trusted root) vouches the node URN once with their
    //     security key (see [`grant_command`]).
    // `plan_policy_publish` picks the right ordered token batch, or fails
    // closed with the exact grant command when neither applies.

    /// Whether the node's own identity URN is a domain trusted root.
    pub fn node_is_trusted_root(&self) -> bool {
        self.trusted_roots.contains(&self.node_identity.id.to_urn())
    }

    /// Whether the node currently holds `purpose` (a `dds:policy-publisher-*`
    /// capability) via a trusted-root-chained vouch — i.e. whether it can
    /// publish that policy class right now without bootstrapping.
    pub fn node_has_publisher_capability(&self, purpose: &str) -> bool {
        let g = self.trust_graph.read().expect("trust_graph poisoned");
        g.has_purpose(
            &self.node_identity.id.to_urn(),
            purpose,
            &self.trusted_roots,
        )
    }

    /// When this node's permission to publish under `purpose` runs out,
    /// and with it everything it published. `None` when there is no end to
    /// warn about: a trusted root renews it while publishing.
    pub fn publishing_ends(&self, purpose: &str) -> Option<u64> {
        if self.node_is_trusted_root() {
            return None;
        }
        self.publishing_right_expiry(purpose)
    }

    fn publishing_right_expiry(&self, purpose: &str) -> Option<u64> {
        let g = self.trust_graph.read().ok()?;
        g.purpose_expiry(&self.node_urn(), purpose, &self.trusted_roots)
    }

    /// Refuse unless this node may publish documents that need `purpose`.
    pub fn require_publisher(&self, purpose: &str) -> Result<(), ServiceError> {
        if self.node_has_publisher_capability(purpose) || self.node_is_trusted_root() {
            return Ok(());
        }
        Err(self.publisher_refusal(purpose))
    }

    /// The revision of a policy (or software assignment) that is current as
    /// far as this node knows, whoever published it: also when it is
    /// Disabled and whatever machines it is scoped to. Anything published
    /// below its version can never take effect.
    pub fn current_policy(
        &self,
        platform: PolicyPlatform,
        policy_id: &str,
    ) -> Result<Option<CurrentPolicy>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let to_json = |v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| ServiceError::Store(format!("policy to JSON: {e}")))
        };
        let expires_at = |jti: &str, issuer: &str| {
            let signature = g
                .attestations_iter()
                .find(|t| t.payload.jti == jti)
                .and_then(|t| t.payload.exp);
            let permission = g.purpose_expiry(issuer, platform.purpose(), &self.trusted_roots);
            signature.into_iter().chain(permission).min()
        };
        macro_rules! find {
            ($list:expr) => {
                match $list
                    .into_iter()
                    .find(|p| p.document.policy_id == policy_id)
                {
                    None => None,
                    Some(mut p) => Some(CurrentPolicy {
                        iat: p.iat,
                        published_at: p.document.published_at.take().unwrap_or(p.iat),
                        expires_at: expires_at(&p.jti, &p.issuer),
                        version: p.document.version.into(),
                        enforcement: p.document.enforcement.clone(),
                        document: to_json(serde_json::to_value(&p.document))?,
                        jti: p.jti,
                        issuer_urn: p.issuer,
                    }),
                }
            };
        }
        Ok(match platform {
            PolicyPlatform::Windows => find!(self.current_windows_policies(&g)),
            PolicyPlatform::MacOs => find!(self.current_macos_policies(&g)),
            PolicyPlatform::Linux => find!(self.current_linux_policies(&g)),
            PolicyPlatform::Software => {
                let of_package = self
                    .authorized_software(&g)
                    .into_iter()
                    .filter(|s| s.document.package_id == policy_id)
                    .collect();
                match supersede_software(of_package).pop() {
                    None => None,
                    Some(mut p) => Some(CurrentPolicy {
                        iat: p.iat,
                        published_at: p.document.published_at.take().unwrap_or(p.iat),
                        expires_at: expires_at(&p.jti, &p.issuer),
                        version: p.document.version.clone().into(),
                        enforcement: p.document.enforcement.clone(),
                        document: to_json(serde_json::to_value(&p.document))?,
                        jti: p.jti,
                        issuer_urn: p.issuer,
                    }),
                }
            }
        })
    }

    /// Enrolled machines a document for `platform` with this scope reaches
    /// today, by the same rules the agent listings use.
    pub fn devices_in_scope(
        &self,
        platform: PolicyPlatform,
        scope: &PolicyScope,
    ) -> Result<Vec<EnrolledDevice>, ServiceError> {
        let devices = self.list_devices()?;
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        Ok(devices
            .into_iter()
            .filter(|d| platform.may_run_on(&d.os))
            .filter(|d| {
                let (tags, ou) = self.device_targeting_facts_gated(&g, &d.device_urn);
                scope_matches(scope, &d.device_urn, &tags, ou.as_deref())
            })
            .collect())
    }

    /// Whether anybody with this URN is enrolled as a user.
    pub fn is_enrolled_user(&self, urn: &str) -> bool {
        self.trust_graph
            .read()
            .is_ok_and(|g| live_user_enrolments(&g).any(|(t, _)| t.payload.sub == urn))
    }

    /// Report the node's publish authorization for `purpose`.
    pub fn publisher_status(&self, purpose: &str) -> PublisherStatus {
        let has_capability = self.node_has_publisher_capability(purpose);
        let is_trusted_root = self.node_is_trusted_root();
        PublisherStatus {
            node_urn: self.node_identity.id.to_urn(),
            purpose: purpose.to_string(),
            has_capability,
            is_trusted_root,
            // A root can bootstrap the capability inline on first publish;
            // a non-root that already holds it can publish directly.
            can_publish: has_capability || is_trusted_root,
            grant_command: grant_command(&self.node_identity.id.to_urn(), purpose),
        }
    }

    /// Build a self-signed attestation of the node's own identity — the
    /// live target a publisher-capability self-vouch pins via `vch_sum`.
    pub fn build_node_self_attestation(&self) -> Result<Token, ServiceError> {
        let payload = self.make_attest_payload(&self.node_identity);
        Token::sign(payload, &self.node_identity.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))
    }

    /// Build a self-vouch granting the node `purpose`, pinning `attest_hash`
    /// (the payload hash of [`Self::build_node_self_attestation`]). Only
    /// honored domain-wide when the node URN is a trusted root.
    pub fn build_node_self_vouch(
        &self,
        attest_hash: &str,
        purpose: &str,
    ) -> Result<Token, ServiceError> {
        let urn = self.node_identity.id.to_urn();
        let payload = TokenPayload {
            iss: urn.clone(),
            iss_key: self.node_identity.public_key.clone(),
            jti: format!(
                "vouch-selfpub-{}-{}",
                self.node_identity.id.label(),
                Uuid::new_v4().simple()
            ),
            sub: urn.clone(),
            kind: TokenKind::Vouch,
            purpose: Some(purpose.to_string()),
            vch_iss: Some(urn),
            vch_sum: Some(attest_hash.to_string()),
            revokes: None,
            iat: now_epoch(),
            exp: Some(now_epoch() + 365 * 86400),
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &self.node_identity.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))
    }

    /// Embed a domain document into a fresh Attest payload and sign it with
    /// the node identity — the canonical policy-attestation construction.
    pub fn build_policy_attestation<D: DomainDocument>(
        &self,
        doc: &D,
    ) -> Result<Token, ServiceError> {
        self.build_attestation_after(doc, 0)
    }

    /// [`Self::build_policy_attestation`] with an issue time later than
    /// `previous_iat`. Among software assignments the newest one wins, and
    /// two made within one second would be decided by chance.
    pub fn build_attestation_after<D: DomainDocument>(
        &self,
        doc: &D,
        previous_iat: u64,
    ) -> Result<Token, ServiceError> {
        let mut payload = self.make_attest_payload(&self.node_identity);
        payload.iat = payload.iat.max(previous_iat.saturating_add(1));
        doc.embed(&mut payload)
            .map_err(|e| ServiceError::Domain(e.to_string()))?;
        Token::sign(payload, &self.node_identity.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))
    }

    /// Decide the ordered token batch to publish so a freshly-built
    /// `policy_token` (requiring `purpose`) is honored across the domain:
    ///   * capability already held  -> `[policy_token]`
    ///   * node is a trusted root   -> `[self_attest, self_vouch, policy_token]`
    ///   * otherwise                -> fail closed with the grant command.
    ///
    /// A trusted root whose capability runs out soon gives itself a new
    /// one: the policy would stop applying together with the capability,
    /// long before its own signature runs out.
    pub fn plan_policy_publish(
        &self,
        policy_token: Token,
        purpose: &str,
    ) -> Result<Vec<Token>, ServiceError> {
        let is_root = self.node_is_trusted_root();
        if self.node_has_publisher_capability(purpose)
            && !(is_root && runs_out_soon(self.publishing_right_expiry(purpose)))
        {
            return Ok(vec![policy_token]);
        }
        if is_root {
            let attest = self.build_node_self_attestation()?;
            let attest_hash = attest.payload_hash();
            let vouch = self.build_node_self_vouch(&attest_hash, purpose)?;
            return Ok(vec![attest, vouch, policy_token]);
        }
        Err(self.publisher_refusal(purpose))
    }

    /// The refusal for publishing `purpose` from a node that may not, with
    /// commands that can be pasted as they are.
    fn publisher_refusal(&self, purpose: &str) -> ServiceError {
        let urn = self.node_identity.id.to_urn();
        let command = grant_command(&urn, purpose);
        let platform = PolicyPlatform::for_purpose(purpose)
            .map(PolicyPlatform::as_str)
            .unwrap_or("windows");
        let sudo = if cfg!(windows) { "" } else { "sudo " };
        let what = match platform {
            "software" => "software assignments".to_string(),
            p => format!("{p} policies"),
        };
        Refusal::with_facts(
            RefusalCode::PublisherNotAuthorized,
            format!(
                "This machine is not allowed to publish {what} yet. One-time setup: \
                 1) On this machine run: {sudo}dds policy publisher-init --platform {platform}. \
                 2) An administrator approves it with their security key: {command}. \
                 Then publish again."
            ),
            format!("node '{urn}' is not authorized to publish policy (purpose {purpose})"),
            vec![("grant_command", command.into())],
        )
    }

    /// True iff `admin_setup` would currently pass its C-2 gate:
    /// `trusted_roots` is still empty AND the `<data_dir>/.bootstrap`
    /// sentinel exists. Used by `/v1/node/info` so client tools can
    /// pre-check before triggering a WebAuthn ceremony that would only
    /// be rejected.
    pub fn admin_setup_available(&self) -> bool {
        if !self.trusted_roots.is_empty() {
            return false;
        }
        match self.bootstrap_sentinel_path() {
            Ok(p) => p.exists(),
            Err(_) => false,
        }
    }

    /// observability-plan.md Phase D.2 — store smoke test for `/readyz`.
    ///
    /// Issues a single read against the audit chain. A successful
    /// `audit_chain_head()` proves: the redb file is open, the audit
    /// table is accessible, and the on-disk DACL allows the node user
    /// to read it. We deliberately do not write here — readiness is a
    /// non-mutating probe and the periodic real audit emissions cover
    /// write-path health.
    pub fn readiness_smoketest(&self) -> Result<(), ServiceError> {
        self.store
            .audit_chain_head()
            .map(|_| ())
            .map_err(|e| ServiceError::Store(e.to_string()))
    }

    /// **Z-3 / Phase A.1 (observability-plan.md)**: emit a locally-
    /// chained audit entry for an action this service just performed.
    /// Reads the current chain head from the store, stamps `prev_hash`,
    /// signs with the node identity's Ed25519 key, and appends.
    ///
    /// All HTTP/admin code paths funnel through this single helper so
    /// we don't end up with three separate "build the entry" sites
    /// that drift in chain handling. Errors are logged at `warn!` and
    /// swallowed — a redb-side audit failure must not abort the
    /// caller's primary operation (the token has already been
    /// accepted into the trust graph at this point).
    pub fn emit_local_audit(
        &mut self,
        action: impl Into<String>,
        token_bytes: Vec<u8>,
        reason: Option<String>,
    ) {
        let action_str = action.into();
        let prev_hash = match self.store.audit_chain_head() {
            Ok(h) => h.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(action = %action_str, error = %e, "audit: chain-head read failed");
                return;
            }
        };
        let entry = match AuditLogEntry::sign_ed25519_chained_with_reason(
            action_str.clone(),
            token_bytes,
            self.node_identity.id.to_urn(),
            &self.node_identity.signing_key,
            now_epoch(),
            prev_hash,
            reason,
        ) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(action = %action_str, error = %e, "audit: sign failed");
                return;
            }
        };
        if let Err(e) = self.store.append_audit_entry(&entry) {
            tracing::warn!(action = %action_str, error = %e, "audit: append failed");
            return;
        }
        // observability-plan.md Phase C — bump
        // `dds_audit_entries_total{action=...}` after the chain
        // append succeeds. A failed append above returns early so
        // the counter only ticks for entries that are actually
        // durable on disk.
        crate::telemetry::record_audit_entry(&action_str);
    }

    /// The node's raw Ed25519 public-key bytes. The Windows and macOS
    /// Policy Agents pin this value at install time (via the
    /// provisioning bundle) and use it to verify
    /// `SignedPolicyEnvelope` returned by the policy/software
    /// endpoints (H-2 / H-3 in the security review).
    pub fn node_pubkey_bytes(&self) -> [u8; 32] {
        self.node_identity.verifying_key().to_bytes()
    }

    /// Sign a policy/software response payload with the node's
    /// Ed25519 signing key, producing an envelope the agent can
    /// verify against its pinned node pubkey. `payload_json` is the
    /// exact UTF-8 JSON bytes the agent will later deserialize; we
    /// sign the raw bytes so the agent does not have to re-encode
    /// (re-encoding with a different JSON serializer would make the
    /// signed bytes divergent, see M-12 for the same class of
    /// fragility on `clientDataJSON`).
    pub fn sign_policy_envelope(
        &self,
        device_urn: &str,
        envelope_kind: &str,
        payload_json: &[u8],
    ) -> dds_core::envelope::SignedPolicyEnvelope {
        use base64::Engine as _;
        let issued_at = now_epoch();
        let sig = dds_core::envelope::sign_envelope(
            &self.node_identity.signing_key,
            device_urn,
            envelope_kind,
            issued_at,
            payload_json,
        );
        let b64 = base64::engine::general_purpose::STANDARD;
        dds_core::envelope::SignedPolicyEnvelope {
            version: 1,
            kind: envelope_kind.to_string(),
            device_urn: device_urn.to_string(),
            issued_at,
            payload_b64: b64.encode(payload_json),
            signature_b64: b64.encode(sig),
            node_urn: self.node_identity.id.to_urn(),
            node_pubkey_b64: b64.encode(self.node_pubkey_bytes()),
        }
    }

    /// List every `WindowsPolicyDocument` whose scope matches the
    /// given device URN. Skips revoked, burned, and `Disabled`
    /// documents.
    ///
    /// **B-4 (security review):** if multiple in-scope attestations
    /// share the same logical `policy_id`, only one is returned —
    /// the document with the highest `version`, with ties broken by
    /// the latest `iat`, and final ties broken lexicographically by
    /// `jti`. Agents key applied state by `policy_id`, so without
    /// this filter two attestations carrying conflicting versions
    /// could flap across restarts depending on attestation iteration
    /// order. The result vector is sorted by `policy_id` so callers
    /// observe a stable order on every poll.
    ///
    /// This is the read side of Phase 3 item 9 — the
    /// `DdsPolicyAgent` calls this once a minute via
    /// `GET /v1/windows/policies?device_urn=...`. Scope-matching
    /// rules:
    ///
    /// - empty scope (no tags, no org_units, no identity_urns) =
    ///   global match
    /// - any tag in `scope.device_tags` ∈ device's tags → match
    /// - device's `org_unit` ∈ `scope.org_units` → match
    /// - device URN ∈ `scope.identity_urns` → match
    pub fn list_applicable_windows_policies(
        &self,
        device_urn: &str,
    ) -> Result<Vec<ApplicableWindowsPolicy>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

        self.refuse_incomplete_lists(&g)?;
        let (device_tags, device_ou) = self.device_targeting_facts_gated(&g, device_urn);
        let out = self.current_windows_policies(&g);
        // **S2 (2026-09-08 follow-up review)**: only now, after the true
        // current revision per `policy_id` has been picked, drop winners
        // that are `Disabled` or that don't target this device. Doing
        // this filtering before supersession let an old Enforce/in-scope
        // revision keep applying after a newer Disabled or out-of-scope
        // revision of the same `policy_id` was published, because the
        // newer revision never reached supersession to displace it.
        let out: Vec<ApplicableWindowsPolicy> = out
            .into_iter()
            .filter(|p| !matches!(p.document.enforcement, Enforcement::Disabled))
            .filter(|p| {
                scope_matches(
                    &p.document.scope,
                    device_urn,
                    &device_tags,
                    device_ou.as_deref(),
                )
            })
            .collect();
        Ok(out)
    }

    /// The current revision of every windows policy this node would honour:
    /// signed by an authorized publisher, one winner per `policy_id`,
    /// *before* the Disabled and scope filters. Shared by the agent
    /// listing above and by the publish path, so "which version is
    /// current" has one answer.
    fn current_windows_policies(&self, g: &TrustGraph) -> Vec<ApplicableWindowsPolicy> {
        let mut out = Vec::new();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            let doc = match WindowsPolicyDocument::extract(&token.payload) {
                Ok(Some(mut d)) => {
                    not_after(&mut d.published_at, token.payload.iat);
                    d
                }
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(jti = %token.payload.jti, "policy decode failed: {e}");
                    continue;
                }
            };
            // C-3 (security review): the issuer of an attestation that
            // embeds a WindowsPolicyDocument must hold the
            // `dds:policy-publisher-windows` capability via a vouch
            // chain back to a trusted root. Without this filter, any
            // libp2p peer that completed the Noise handshake could
            // gossip a self-signed token containing arbitrary policy
            // (registry edits, account creation) and have it served to
            // every Policy Agent in the domain.
            //
            // This check (and the revoked/burned-issuer check above) must
            // stay HERE, before a token is even considered a supersession
            // candidate: an unauthorized publisher's token must never be
            // able to compete for "current revision" status.
            if !self.has_purpose_observed(
                g,
                &token.payload.iss,
                dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS,
            ) {
                tracing::warn!(
                    jti = %token.payload.jti,
                    issuer = %token.payload.iss,
                    "rejecting Windows policy: issuer lacks dds:policy-publisher-windows capability"
                );
                continue;
            }
            // **S2 (2026-09-08 follow-up review)**: do NOT filter on
            // `Enforcement::Disabled` or `scope_matches` here. Every
            // token that clears the revoked/burned + publisher-capability
            // gates above is pushed into `out` so that
            // `supersede_windows_policies` below sees the FULL revision
            // history per `policy_id` and can pick the true current
            // revision (highest version, then newest iat, then
            // lex-smallest jti as a tiebreak). Filtering out a Disabled
            // or out-of-scope revision here, before supersession runs,
            // let a stale/superseded revision "win" simply because the
            // real current revision had been filtered out of the
            // candidate set first. Disabled- and scope-filtering now
            // happen AFTER supersession, below.
            out.push(ApplicableWindowsPolicy {
                jti: token.payload.jti.clone(),
                issuer: token.payload.iss.clone(),
                iat: token.payload.iat,
                document: doc,
            });
        }
        // B-4: collapse duplicates by `policy_id`, keep the winner,
        // emit in stable (policy_id-sorted) order.
        supersede_windows_policies(out)
    }

    /// List every `MacOsPolicyDocument` whose scope matches the given
    /// device URN. Skips revoked, burned, and `Disabled` documents.
    /// Scope semantics are identical to
    /// `list_applicable_windows_policies`.
    ///
    /// **B-4 (security review):** see `list_applicable_windows_policies`
    /// — duplicates by `policy_id` are collapsed to the winner
    /// (highest `version`, then latest `iat`, then lex-smallest `jti`).
    pub fn list_applicable_macos_policies(
        &self,
        device_urn: &str,
    ) -> Result<Vec<ApplicableMacOsPolicy>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

        self.refuse_incomplete_lists(&g)?;
        let (device_tags, device_ou) = self.device_targeting_facts_gated(&g, device_urn);
        let out = self.current_macos_policies(&g);
        // **S2 (2026-09-08 follow-up review)**: filter the picked winners
        // — not the pre-supersession candidates — for Disabled and scope.
        let out: Vec<ApplicableMacOsPolicy> = out
            .into_iter()
            .filter(|p| !matches!(p.document.enforcement, Enforcement::Disabled))
            .filter(|p| {
                scope_matches(
                    &p.document.scope,
                    device_urn,
                    &device_tags,
                    device_ou.as_deref(),
                )
            })
            .collect();
        Ok(out)
    }

    /// The current revision of every macos policy this node would honour:
    /// signed by an authorized publisher, one winner per `policy_id`,
    /// *before* the Disabled and scope filters. Shared by the agent
    /// listing above and by the publish path, so "which version is
    /// current" has one answer.
    fn current_macos_policies(&self, g: &TrustGraph) -> Vec<ApplicableMacOsPolicy> {
        let mut out = Vec::new();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            let doc = match MacOsPolicyDocument::extract(&token.payload) {
                Ok(Some(mut d)) => {
                    not_after(&mut d.published_at, token.payload.iat);
                    d
                }
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(jti = %token.payload.jti, "macos policy decode failed: {e}");
                    continue;
                }
            };
            // C-3: same publisher capability gate as Windows policies.
            // This check (and the revoked/burned-issuer check above) must
            // stay HERE, before a token is even considered a supersession
            // candidate — see **S2 (2026-09-08 follow-up review)** below.
            if !self.has_purpose_observed(
                g,
                &token.payload.iss,
                dds_core::token::purpose::POLICY_PUBLISHER_MACOS,
            ) {
                tracing::warn!(
                    jti = %token.payload.jti,
                    issuer = %token.payload.iss,
                    "rejecting macOS policy: issuer lacks dds:policy-publisher-macos capability"
                );
                continue;
            }
            // **S2 (2026-09-08 follow-up review)**: do not filter on
            // `Enforcement::Disabled` or `scope_matches` here — see the
            // matching comment in `list_applicable_windows_policies` for
            // the full rationale. Push every token that clears the gates
            // above so `supersede_macos_policies` sees the full revision
            // history per `policy_id`; Disabled/scope filtering now
            // happens AFTER supersession, below.
            out.push(ApplicableMacOsPolicy {
                jti: token.payload.jti.clone(),
                issuer: token.payload.iss.clone(),
                iat: token.payload.iat,
                document: doc,
            });
        }
        supersede_macos_policies(out)
    }

    /// List every `LinuxPolicyDocument` whose scope matches the given
    /// device URN. Skips revoked, burned, and `Disabled` documents.
    /// Scope semantics are identical to
    /// `list_applicable_windows_policies`.
    pub fn list_applicable_linux_policies(
        &self,
        device_urn: &str,
    ) -> Result<Vec<ApplicableLinuxPolicy>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

        self.refuse_incomplete_lists(&g)?;
        let (device_tags, device_ou) = self.device_targeting_facts_gated(&g, device_urn);
        let out = self.current_linux_policies(&g);
        // **S2 (2026-09-08 follow-up review)**: filter the picked winners
        // — not the pre-supersession candidates — for Disabled and scope.
        let out: Vec<ApplicableLinuxPolicy> = out
            .into_iter()
            .filter(|p| !matches!(p.document.enforcement, Enforcement::Disabled))
            .filter(|p| {
                scope_matches(
                    &p.document.scope,
                    device_urn,
                    &device_tags,
                    device_ou.as_deref(),
                )
            })
            .collect();
        Ok(out)
    }

    /// The current revision of every linux policy this node would honour:
    /// signed by an authorized publisher, one winner per `policy_id`,
    /// *before* the Disabled and scope filters. Shared by the agent
    /// listing above and by the publish path, so "which version is
    /// current" has one answer.
    fn current_linux_policies(&self, g: &TrustGraph) -> Vec<ApplicableLinuxPolicy> {
        let mut out = Vec::new();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            let doc = match LinuxPolicyDocument::extract(&token.payload) {
                Ok(Some(mut d)) => {
                    not_after(&mut d.published_at, token.payload.iat);
                    d
                }
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(jti = %token.payload.jti, "linux policy decode failed: {e}");
                    continue;
                }
            };
            // C-3: same publisher capability gate as Windows policies.
            // This check (and the revoked/burned-issuer check above) must
            // stay HERE, before a token is even considered a supersession
            // candidate — see **S2 (2026-09-08 follow-up review)** below.
            if !self.has_purpose_observed(
                g,
                &token.payload.iss,
                dds_core::token::purpose::POLICY_PUBLISHER_LINUX,
            ) {
                tracing::warn!(
                    jti = %token.payload.jti,
                    issuer = %token.payload.iss,
                    "rejecting Linux policy: issuer lacks dds:policy-publisher-linux capability"
                );
                continue;
            }
            // **S2 (2026-09-08 follow-up review)**: do not filter on
            // `Enforcement::Disabled` or `scope_matches` here — see the
            // matching comment in `list_applicable_windows_policies` for
            // the full rationale. Push every token that clears the gates
            // above so `supersede_linux_policies` sees the full revision
            // history per `policy_id`; Disabled/scope filtering now
            // happens AFTER supersession, below.
            out.push(ApplicableLinuxPolicy {
                jti: token.payload.jti.clone(),
                issuer: token.payload.iss.clone(),
                iat: token.payload.iat,
                document: doc,
            });
        }
        supersede_linux_policies(out)
    }

    /// List every `SoftwareAssignment` whose scope matches the given
    /// device URN. Skips revoked / burned tokens. Same scope rules as
    /// `list_applicable_windows_policies`. Phase 3 item 10.
    ///
    /// **B-4 (security review):** if multiple in-scope assignments
    /// share the same logical `package_id`, only one is returned —
    /// the assignment with the latest `iat`, with ties broken
    /// lexicographically by `jti`. Agents key applied state by
    /// `package_id`; without this filter two attestations carrying
    /// conflicting versions could flap across restarts. (Software
    /// `version` is a free-form string — semver is not assumed —
    /// so we order by signing timestamp rather than the version
    /// field.) The result vector is sorted by `package_id` so
    /// callers observe a stable order.
    pub fn list_applicable_software(
        &self,
        device_urn: &str,
    ) -> Result<Vec<ApplicableSoftware>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

        self.refuse_incomplete_lists(&g)?;
        let (device_tags, device_ou) = self.device_targeting_facts_gated(&g, device_urn);

        // Unlike policies, one package may be assigned to different groups
        // of machines at the same time, so scope is applied first here.
        let out = self
            .authorized_software(&g)
            .into_iter()
            .filter(|s| {
                scope_matches(
                    &s.document.scope,
                    device_urn,
                    &device_tags,
                    device_ou.as_deref(),
                )
            })
            .collect();
        // S2 as for policies: what is withdrawn is decided by the newest
        // assignment. The agents would install a Disabled one.
        let mut out = supersede_software(out);
        out.retain(|s| !matches!(s.document.enforcement, Enforcement::Disabled));
        Ok(out)
    }

    /// Every software assignment signed by an authorized publisher, for
    /// any scope and with older ones still in the list.
    fn authorized_software(&self, g: &TrustGraph) -> Vec<ApplicableSoftware> {
        let mut out = Vec::new();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            let doc = match SoftwareAssignment::extract(&token.payload) {
                Ok(Some(mut d)) => {
                    not_after(&mut d.published_at, token.payload.iat);
                    d
                }
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(jti = %token.payload.jti, "software decode failed: {e}");
                    continue;
                }
            };
            // SC-5 Phase B.1 follow-on: fail closed at decode time when
            // `publisher_identity` is malformed. An empty Authenticode
            // subject or a wrong-shape Apple Team ID would silently
            // match nothing on the agent — observationally identical
            // to "no publisher pinning", which is exactly the silent
            // downgrade the two-signature gate is meant to prevent.
            // Skip the assignment instead of handing it to the agent.
            if let Some(pi) = doc.publisher_identity.as_ref() {
                if let Err(e) = pi.validate() {
                    tracing::warn!(
                        jti = %token.payload.jti,
                        issuer = %token.payload.iss,
                        "rejecting software assignment: malformed publisher_identity: {e}"
                    );
                    continue;
                }
            }
            // C-3: same publisher capability gate.
            if !self.has_purpose_observed(
                g,
                &token.payload.iss,
                dds_core::token::purpose::SOFTWARE_PUBLISHER,
            ) {
                tracing::warn!(
                    jti = %token.payload.jti,
                    issuer = %token.payload.iss,
                    "rejecting software assignment: issuer lacks dds:software-publisher capability"
                );
                continue;
            }
            out.push(ApplicableSoftware {
                jti: token.payload.jti.clone(),
                issuer: token.payload.iss.clone(),
                iat: token.payload.iat,
                document: doc,
            });
        }
        out
    }

    /// Resolve the local Windows account a subject is allowed to claim on
    /// this device. Authorization is bound to a freshly issued local DDS
    /// session token so localhost callers cannot claim accounts by
    /// presenting an arbitrary `subject_urn`.
    pub fn resolve_windows_account_claim(
        &mut self,
        device_urn: &str,
        session_token_cbor: &[u8],
    ) -> Result<WindowsAccountClaim, ServiceError> {
        if device_urn.trim().is_empty() {
            return Err(Refusal::error(
                RefusalCode::InvalidRequest,
                "Missing field device_urn.",
                "device_urn is required for windows account claim",
            ));
        }

        // **F3 (2026-09-07 security review)**: fold replicated admin
        // promotions/demotions in first, so a demoted voucher's chain no
        // longer validates during the live grant re-check below (mirrors
        // `issue_session_from_assertion`).
        self.reconcile_trusted_roots();

        let session = self.validate_local_session_token(session_token_cbor)?;
        if self.require_uv_for_account_claim && !session.mfa_verified {
            return Err(Refusal::error(
                RefusalCode::PinRequired,
                SIGN_IN_NEEDS_PIN,
                format!(
                    "windows account claim for subject '{}' requires user verification \
                     (PIN / biometric); the session was minted from a presence-only assertion",
                    session.subject_urn
                ),
            ));
        }
        let subject_urn = session.subject_urn;

        let policies = self.list_applicable_windows_policies(device_urn)?;
        let mut matches: Vec<AccountDirective> = Vec::new();
        for policy in policies {
            // **S1 (2026-09-08 follow-up review)**: `list_applicable_windows_policies`
            // intentionally still returns Audit-mode documents for
            // listing purposes (S2's fix upstream already excludes
            // Disabled winners). But this function's result is handed
            // straight to the Windows Auth Bridge to call NetUserAdd and
            // set a real password on a real local account — there is no
            // separate "policy agent decided not to apply it" gate on
            // this path. An Audit-mode account-claim directive must
            // therefore never resolve; require `Enforcement::Enforce`.
            if !matches!(policy.document.enforcement, Enforcement::Enforce) {
                continue;
            }
            let Some(bundle) = policy.document.windows else {
                continue;
            };
            for directive in bundle.local_accounts {
                if directive.action != AccountAction::Create {
                    continue;
                }
                if directive.claim_subject_urn.as_deref() == Some(subject_urn.as_str()) {
                    matches.push(directive);
                }
            }
        }

        if matches.is_empty() {
            return Err(Refusal::error(
                RefusalCode::NoAccountPolicy,
                "You are approved, but no Windows account is set up for you on this computer. \
                 Ask your administrator to publish an account policy for you that covers this \
                 computer, wait a minute, then sign in again.",
                format!(
                    "no claimable windows account for subject '{subject_urn}' on device '{device_urn}'"
                ),
            ));
        }

        let claim = matches.remove(0);
        if matches.iter().any(|other| other != &claim) {
            return Err(Refusal::error(
                RefusalCode::AccountPolicyConflict,
                "Two account policies for this computer give you different Windows accounts, so \
                 DDS cannot tell which one to use. Ask your administrator to keep only one.",
                format!(
                    "multiple conflicting windows account claims for subject '{subject_urn}' on \
                     device '{device_urn}'"
                ),
            ));
        }

        if claim.username.trim().is_empty() {
            return Err(ServiceError::Domain(
                "claimable windows account has an empty username".into(),
            ));
        }

        Ok(WindowsAccountClaim {
            subject_urn,
            username: claim.username,
            full_name: claim.full_name,
            description: claim.description,
            groups: claim.groups,
            password_never_expires: claim.password_never_expires,
        })
    }

    /// **F4 (2026-09-07 security review).** Subjects an applicable Linux
    /// policy authorizes to log in as `username` on `device_urn`, paired
    /// with the policy id. The mapping is the directive's explicit
    /// `claim_subject_urn`; `Delete` / `Disable` directives never
    /// authorize a login.
    fn linux_account_subjects(
        &self,
        device_urn: &str,
        username: &str,
    ) -> Result<Vec<(String, String)>, ServiceError> {
        use dds_domain::LinuxUserAction;
        let mut out = Vec::new();
        for policy in self.list_applicable_linux_policies(device_urn)? {
            // **S1 (2026-09-08 follow-up review)**: `list_applicable_linux_policies`
            // intentionally still returns Audit-mode documents (they must
            // reach the agent so it can log instead of enforce). But
            // "Audit" means "log violations but don't enforce" — the
            // Linux policy agent never actually creates/modifies the
            // account for an Audit-mode directive, so it must not grant a
            // real PAM login either. Require `Enforcement::Enforce`
            // specifically (not just "not Disabled" — S2's fix upstream
            // already excludes Disabled from the result set, but Audit
            // must also be excluded here, even though it stays visible
            // for listing purposes elsewhere).
            if !matches!(policy.document.enforcement, Enforcement::Enforce) {
                continue;
            }
            let Some(linux) = policy.document.linux.as_ref() else {
                continue;
            };
            for d in &linux.local_users {
                if d.username != username
                    || !matches!(
                        d.action,
                        LinuxUserAction::Create | LinuxUserAction::Modify | LinuxUserAction::Enable
                    )
                {
                    continue;
                }
                if let Some(subject) = d.claim_subject_urn.as_deref().map(str::trim) {
                    if !subject.is_empty() {
                        out.push((subject.to_owned(), policy.document.policy_id.clone()));
                    }
                }
            }
        }
        Ok(out)
    }

    /// **F4.** Enrolled, vouched credentials whose subject an applicable
    /// Linux policy maps to `username` on `device_urn`. The PAM helper
    /// offers exactly these to the authenticator, so a key that belongs
    /// to an unrelated user is never even prompted for.
    pub fn linux_account_login_options(
        &self,
        device_urn: &str,
        username: &str,
    ) -> Result<LinuxAccountLoginOptions, ServiceError> {
        if device_urn.trim().is_empty() || username.trim().is_empty() {
            return Err(Refusal::error(
                RefusalCode::InvalidRequest,
                "Missing field: both device_urn and username are needed.",
                "device_urn and username are required",
            ));
        }
        let subjects = self.linux_account_subjects(device_urn, username)?;
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let mut candidates = Vec::new();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
                continue;
            }
            if !subjects.iter().any(|(s, _)| *s == token.payload.sub) {
                continue;
            }
            let doc = match UserAuthAttestation::extract(&token.payload) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            if g.purposes_for(&token.payload.sub, &self.trusted_roots)
                .is_empty()
            {
                continue;
            }
            candidates.push(LinuxLoginCandidate {
                subject_urn: token.payload.sub.clone(),
                credential_id: doc.credential_id,
                rp_id: doc.rp_id,
                display_name: doc.user_display_name,
            });
        }
        Ok(LinuxAccountLoginOptions {
            username: username.to_owned(),
            candidates,
        })
    }

    /// **F4.** Authorize a freshly minted local session to log in as
    /// `username` on `device_urn`. Runs the same live grant re-check as the
    /// Windows account claim (F3) and then requires an applicable Linux
    /// policy whose directive for `username` names the session subject.
    pub fn authorize_linux_account(
        &mut self,
        device_urn: &str,
        session_token_cbor: &[u8],
        username: &str,
    ) -> Result<LinuxAccountAuthorization, ServiceError> {
        if device_urn.trim().is_empty() || username.trim().is_empty() {
            return Err(Refusal::error(
                RefusalCode::InvalidRequest,
                "Missing field: both device_urn and username are needed.",
                "device_urn and username are required",
            ));
        }
        self.reconcile_trusted_roots();
        let session = self.validate_local_session_token(session_token_cbor)?;
        if self.require_uv_for_account_claim && !session.mfa_verified {
            return Err(Refusal::error(
                RefusalCode::PinRequired,
                SIGN_IN_NEEDS_PIN,
                format!(
                    "login as '{username}' for subject '{}' requires user verification \
                     (PIN / biometric); the session was minted from a presence-only assertion",
                    session.subject_urn
                ),
            ));
        }
        let subject_urn = session.subject_urn;
        let subjects = self.linux_account_subjects(device_urn, username)?;
        match subjects.into_iter().find(|(s, _)| *s == subject_urn) {
            Some((_, policy_id)) => Ok(LinuxAccountAuthorization {
                subject_urn,
                username: username.to_owned(),
                policy_id,
            }),
            None => Err(Refusal::error(
                RefusalCode::NoAccountPolicy,
                "You are approved, but no policy lets you use this account on this computer. Ask \
                 your administrator to publish an account policy that names you for it, wait a \
                 minute, then sign in again.",
                format!(
                    "subject '{subject_urn}' is not authorized to log in as '{username}' on device '{device_urn}'"
                ),
            )),
        }
    }

    /// Record a `DdsPolicyAgent` apply outcome. v1: this writes a
    /// structured `tracing::info!` line so existing observability
    /// picks it up; a future PR will add a persistent applier-audit
    /// table queryable via a new GET endpoint. The applier audit log
    /// is intentionally distinct from the trust-graph audit log
    /// (`dds_core::audit::AuditLogEntry`) — that one is signed +
    /// gossiped per mutation, this one is local-only telemetry.
    pub fn record_applied(&mut self, report: &AppliedReport) -> Result<(), ServiceError> {
        tracing::info!(
            device = %report.device_urn,
            target = %report.target_id,
            version = %report.version,
            status = ?report.status,
            applied_at = report.applied_at,
            directive_count = report.directives.len(),
            error = ?report.error,
            "applier report"
        );

        // Z-3 Phase A.1 (observability-plan.md): record the applier
        // outcome on the local audit chain. The token_bytes slot
        // carries a CBOR-encoded copy of the report so a SIEM pipeline
        // can reconstruct the full applier context from a single
        // chained line — including target_id, version, and per-
        // directive notes.
        //
        // 2026-04-28: `AppliedReport.kind` now splits the action
        // vocabulary into `policy.*` / `software.*` per the
        // observability-plan.md "deferred row" — agents that send
        // `kind` get the fine-grained slot, agents that don't fall
        // back to `apply.*` so the on-wire change is forwards/
        // backwards compatible.
        let succeeded = matches!(report.status, AppliedStatus::Ok | AppliedStatus::Skipped);
        let action = match report.kind {
            Some(AppliedKind::Policy) if succeeded => "policy.applied",
            Some(AppliedKind::Policy) => "policy.failed",
            Some(AppliedKind::Software) if succeeded => "software.applied",
            Some(AppliedKind::Software) => "software.failed",
            // Reconciliation and HostState heartbeats stay on the
            // generic family because they do not tie to a single
            // document outcome — the dashboard reads them through
            // the `apply.*` rate.
            _ if succeeded => "apply.applied",
            _ => "apply.failed",
        };
        let reason = match report.status {
            AppliedStatus::Failed => report.error.clone(),
            AppliedStatus::Skipped => Some("skipped".to_string()),
            AppliedStatus::Ok => None,
        };
        let mut report_bytes = Vec::new();
        let token_bytes = match ciborium::into_writer(report, &mut report_bytes) {
            Ok(()) => report_bytes,
            Err(e) => {
                tracing::warn!(error = %e, "audit: serializing applier report failed; emitting empty token_bytes");
                Vec::new()
            }
        };
        self.emit_local_audit(action, token_bytes, reason);
        Ok(())
    }

    // ================================================================
    // Credential Provider integration (Phase III)
    // ================================================================

    /// Shared FIDO2 assertion verifier used by both session issuance and
    /// admin vouch. Enforces: credential lookup, crypto, UP flag, RP-ID
    /// binding, server-challenge freshness, and sign-count monotonicity.
    ///
    /// **M-12 (security review)**: `client_data_json`, when `Some`,
    /// is the raw authenticator-signed `clientDataJSON` bytes. The
    /// verifier then parses them and checks `type == "webauthn.get"`,
    /// `challenge == base64url(server_challenge)`, and
    /// `origin == "https://" || enrolled_rp_id` individually per
    /// WebAuthn §7.2 steps 7–9. When `None`, falls back to the
    /// reconstruct-and-hash-compare path (cryptographically
    /// equivalent only if the client emits byte-identical JSON).
    fn verify_assertion_common(
        &mut self,
        credential_id: &str,
        challenge_id: &str,
        client_data_hash: &[u8],
        client_data_json: Option<&[u8]>,
        authenticator_data: &[u8],
        signature: &[u8],
    ) -> Result<CommonAssertionOutput, ServiceError> {
        self.verify_assertion_as(
            false,
            credential_id,
            challenge_id,
            client_data_hash,
            client_data_json,
            authenticator_data,
            signature,
        )
    }

    /// [`Self::verify_assertion_common`]; `as_admin` says that the person
    /// is acting as an administrator, which decides whose entry is meant
    /// when the credential ID occurs in several.
    #[allow(clippy::too_many_arguments)]
    fn verify_assertion_as(
        &mut self,
        as_admin: bool,
        credential_id: &str,
        challenge_id: &str,
        client_data_hash: &[u8],
        client_data_json: Option<&[u8]>,
        authenticator_data: &[u8],
        signature: &[u8],
    ) -> Result<CommonAssertionOutput, ServiceError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::fido2::{cose_to_credential_public_key, verify_assertion};
        use sha2::{Digest, Sha256};

        // observability-plan.md Phase C — every exit branch of this
        // function bumps `dds_fido2_assertions_total{result=...}` exactly
        // once via the drop-guard. Default bucket is `"other"`; named
        // branches overwrite the field before returning.
        let mut metric = AssertionMetricGuard::new();

        // M-19 (security review): refuse if the wall clock has regressed
        // since startup. NTP backstep or VM snapshot-restore could
        // un-expire a previously-consumed challenge or session. Compare
        // against the boot snapshot — `consume_challenge` itself uses
        // wall time below, so a regression there would silently re-validate
        // an already-spent challenge.
        if let Err(_e) = SystemTime::now().duration_since(self.boot_wall_time) {
            return Err(ServiceError::Fido2(
                "system clock regressed since service startup; \
                 refusing FIDO2 assertion to avoid challenge / session replay"
                    .to_string(),
            ));
        }

        // 1. Look up the credential's public key and enrolled RP-ID from the trust graph.
        let (subject_urn, public_key, enrolled_rp_id, attestation_hash) = {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

            // **S3 (2026-09-08 follow-up review)**: `attestations_iter`
            // walks the trust graph's `BTreeMap<String, Token>` keyed by
            // `jti`, so iteration order is jti-string sort order — NOT
            // enrollment/vouch order. A malicious admitted peer can
            // self-issue (iss == sub, so it clears the F1 self-issuance
            // gate above) its own user-auth attestation whose
            // `credential_id` equals a victim's real, vouched credential's
            // id (public and replicable from the victim's own attestation
            // already in the graph), and pick a jti that sorts before the
            // victim's. Taking the first match and `break`ing selects the
            // attacker's unvouched duplicate over the victim's real,
            // vouched one — the victim's own valid assertion then fails
            // (wrong key, or the vouch-pin check downstream rejects the
            // wrongly-selected attestation): a targeted denial of service,
            // no impersonation. Fix: collect every self-issued,
            // non-revoked/non-burned candidate whose credential_id
            // matches, then prefer one that `attestation_is_vouched` right
            // now — the legitimate, vouched enrollment wins over an
            // unvouched impostor regardless of jti ordering. If more than
            // one candidate is currently vouched (should not normally
            // happen), pick deterministically by smallest jti rather than
            // panic. If none are vouched, fall back to the original
            // first-match behavior — that path authorizes nothing either
            // way, so it introduces no new DoS surface.
            // Candidate collection and selection below are deliberately
            // CHEAP — no attestation-object parsing. **S3 hardening**: an
            // earlier version of this fix called
            // `dds_domain::fido2::verify_attestation` (a real CBOR decode
            // + attestation-statement signature verification) inside this
            // loop for every credential_id match, before knowing which
            // candidate would even be selected. Since any admitted peer
            // can self-issue an unlimited number of user-auth attestations
            // for an arbitrary credential_id (this body type carries no
            // publisher-capability gate — see `publisher_capability_ok`),
            // that made every assertion attempt against a targeted
            // credential_id cost one expensive re-parse per attacker-
            // published duplicate — an unbounded CPU-amplification DoS the
            // attacker fully controls the size of. Worse, `verify_attestation`
            // failing on a single MALFORMED decoy (trivial for a self-issuing
            // attacker to publish) propagated via `?` and hard-failed the
            // whole lookup, even when a legitimate vouched candidate also
            // matched — turning a would-be shadow attempt into an outright
            // denial of service. Both are avoided by keeping this phase to
            // cheap trust-graph lookups only (self-issuance check,
            // credential_id byte comparison, `attestation_is_vouched` —
            // itself just BTreeMap lookups over already-verified tokens, no
            // new crypto) and deferring the one real `verify_attestation`
            // call to after the winner is chosen, below.
            struct Candidate {
                jti: String,
                sub: String,
                attestation_object: Vec<u8>,
                client_data_hash: Vec<u8>,
                rp_id: String,
                attest_hash: String,
            }
            let mut candidates: Vec<Candidate> = Vec::new();
            for token in g.attestations_iter() {
                if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                    continue;
                }
                // **F1 (2026-09-07 security review)**: only a self-issued
                // attestation may map a credential to `sub`. A replicated
                // token with `iss != sub` is a forged mapping; ingest now
                // refuses it, but skip it here too so a store written
                // before the fix (or rehydration) can never authenticate
                // as the victim.
                if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
                    tracing::warn!(
                        jti = %token.payload.jti,
                        issuer = %token.payload.iss,
                        subject = %token.payload.sub,
                        "ignoring user-auth attestation that is not self-issued (iss != sub) during credential lookup"
                    );
                    continue;
                }
                let doc = match UserAuthAttestation::extract(&token.payload) {
                    Ok(Some(d)) => d,
                    _ => continue,
                };
                // **L-13 (security review)**: compare credential IDs
                // by the raw bytes they decode to, not by base64
                // string equality. Different clients may emit
                // standard vs base64url, with or without padding;
                // decoding normalizes any of those representations.
                if credential_ids_eq(&doc.credential_id, credential_id) {
                    candidates.push(Candidate {
                        jti: token.payload.jti.clone(),
                        sub: token.payload.sub.clone(),
                        attestation_object: doc.attestation_object.clone(),
                        client_data_hash: doc.client_data_hash.clone(),
                        rp_id: doc.rp_id.clone(),
                        attest_hash: token.payload_hash(),
                    });
                    // No `break` here: a duplicate, unvouched credential_id
                    // published by another self-issuing peer must not be
                    // able to shadow the legitimate one just by sorting
                    // first — see the S3 selection logic below.
                }
            }

            // **S3 (2026-09-08 follow-up review)**: among the candidates,
            // prefer whichever is currently vouched over the (possibly
            // earlier-sorting) first match.
            //
            // The first administrator is vouched for by nobody, so for an
            // administrator's action the trusted list counts before that:
            // otherwise a peer's copy of the credential ID, or an ordinary
            // entry of the same person, would shut them out. Nobody can
            // issue a registration under a trusted URN but its owner.
            let winner = candidates.iter().min_by_key(|c| {
                let is_first_admin = self.bootstrap_admin_urn.as_deref() == Some(c.sub.as_str());
                let rank = if as_admin && self.trusted_roots.contains(&c.sub) {
                    if is_first_admin { 0 } else { 1 }
                } else if g.attestation_is_vouched(&c.sub, &c.attest_hash, &self.trusted_roots) {
                    2
                } else {
                    3
                };
                (rank, c.jti.as_str())
            });

            let (sub, rp_id, attest_hash, attestation_object, client_data_hash) = winner
                .map(|c| {
                    (
                        c.sub.clone(),
                        c.rp_id.clone(),
                        c.attest_hash.clone(),
                        c.attestation_object.clone(),
                        c.client_data_hash.clone(),
                    )
                })
                .ok_or_else(|| {
                    ServiceError::Fido2(format!(
                        "credential_id '{credential_id}' not found in trust graph"
                    ))
                })?;

            // A-1 step-1: re-parse for credential lookup ONLY, and only
            // for the SELECTED winner (see the cost/DoS rationale above).
            // Trust was already established at original enrollment time;
            // pass `true` so the re-parse doesn't reject already-stored
            // unattested credentials retroactively.
            let parsed =
                dds_domain::fido2::verify_attestation(&attestation_object, &client_data_hash, true)
                    .map_err(|e| ServiceError::Fido2(format!("re-parse attestation: {e}")))?;
            let auth_data = &parsed.auth_data;
            let p = 37 + 16 + 2 + parsed.credential_id.len();
            let cose_bytes = &auth_data[p..];
            let pk = cose_to_credential_public_key(cose_bytes)
                .map_err(|e| ServiceError::Fido2(format!("COSE key parse: {e}")))?;
            (sub, pk, rp_id, attest_hash)
        };

        // 2. Cryptographic signature verification.
        let parsed =
            match verify_assertion(authenticator_data, client_data_hash, signature, &public_key) {
                Ok(p) => p,
                Err(dds_domain::fido2::Fido2Error::BadSignature) => {
                    metric.bucket = "signature";
                    return Err(ServiceError::Fido2(
                        dds_domain::fido2::Fido2Error::BadSignature.to_string(),
                    ));
                }
                Err(e) => {
                    // Format / KeyError / etc. — malformed authenticator
                    // payload, not a signature mismatch on a parseable
                    // payload. Collapses into `result="other"`.
                    return Err(ServiceError::Fido2(e.to_string()));
                }
            };

        // 3. User-presence (UP) flag — physical touch/biometric required.
        if !parsed.user_present {
            metric.bucket = "up";
            return Err(ServiceError::Fido2(
                "assertion failed: user_present (UP) flag not set".into(),
            ));
        }

        // 4. RP-ID binding — prevents cross-site assertion replay.
        {
            let expected_hash = Sha256::digest(enrolled_rp_id.as_bytes());
            if parsed.rp_id_hash != expected_hash.as_slice() {
                metric.bucket = "rp_id";
                return Err(ServiceError::Fido2(
                    "assertion rp_id_hash does not match enrolled relying party".into(),
                ));
            }
        }

        // 5. Challenge freshness — consume server-issued challenge and verify
        //    the clientDataJSON. Two validation paths:
        //    - **M-12 preferred**: if the client supplied raw
        //      `clientDataJSON` bytes, parse them and check `type`,
        //      `challenge`, `origin` individually per WebAuthn §7.2
        //      steps 7–9. Then confirm the hash still matches what
        //      the authenticator actually signed.
        //    - **Legacy fallback**: reconstruct the expected JSON
        //      string and hash-compare. Works only if the client
        //      emits byte-identical JSON (fragile).
        {
            let now = now_epoch();
            let challenge_bytes = self
                .store
                .consume_challenge(challenge_id, now)
                .map_err(|e| challenge_error("challenge invalid", e))?;
            let expected_challenge_b64url = URL_SAFE_NO_PAD.encode(challenge_bytes.as_slice());
            let expected_origin = format!("https://{enrolled_rp_id}");

            if let Some(cdj_bytes) = client_data_json {
                // The authenticator signed SHA-256(clientDataJSON). Before
                // parsing, bind the supplied JSON to the signed hash — else
                // an attacker could present unrelated bytes that happen to
                // parse with valid fields.
                let cdj_hash = Sha256::digest(cdj_bytes);
                if cdj_hash.as_slice() != client_data_hash {
                    return Err(ServiceError::Fido2(
                        "client_data_hash does not match SHA-256 of supplied clientDataJSON".into(),
                    ));
                }
                let cdj: serde_json::Value = serde_json::from_slice(cdj_bytes).map_err(|e| {
                    ServiceError::Fido2(format!("clientDataJSON is not valid JSON: {e}"))
                })?;
                // §7.2 step 7: type must be "webauthn.get".
                let ty = cdj.get("type").and_then(|v| v.as_str()).ok_or_else(|| {
                    ServiceError::Fido2("clientDataJSON missing type field".into())
                })?;
                if ty != "webauthn.get" {
                    return Err(ServiceError::Fido2(format!(
                        "clientDataJSON type is {ty:?}, expected \"webauthn.get\""
                    )));
                }
                // §7.2 step 8: challenge must equal server-issued value.
                let ch = cdj
                    .get("challenge")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        ServiceError::Fido2("clientDataJSON missing challenge field".into())
                    })?;
                // Clients may send base64url-without-padding (spec) or
                // base64url-with-padding (some stacks). Decode both
                // sides to raw bytes and compare.
                let ch_raw = decode_b64url_any(ch).ok_or_else(|| {
                    ServiceError::Fido2(
                        "clientDataJSON challenge field is not valid base64url".into(),
                    )
                })?;
                if ch_raw != challenge_bytes {
                    return Err(ServiceError::Fido2(
                        "clientDataJSON challenge does not match server-issued challenge".into(),
                    ));
                }
                // §7.2 step 9: origin must be https://<enrolled_rp_id>.
                let origin = cdj.get("origin").and_then(|v| v.as_str()).ok_or_else(|| {
                    ServiceError::Fido2("clientDataJSON missing origin field".into())
                })?;
                if origin != expected_origin {
                    return Err(ServiceError::Fido2(format!(
                        "clientDataJSON origin is {origin:?}, expected {expected_origin:?}"
                    )));
                }
                // Reject mixed-origin / cross-origin flows we do not support.
                if cdj
                    .get("crossOrigin")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    return Err(ServiceError::Fido2(
                        "clientDataJSON.crossOrigin is true; cross-origin assertions are refused"
                            .into(),
                    ));
                }
            } else {
                let ch_b64url = expected_challenge_b64url;
                let expected_cdj = format!(
                    r#"{{"type":"webauthn.get","challenge":"{ch_b64url}","origin":"{expected_origin}"}}"#
                );
                let expected_hash = Sha256::digest(expected_cdj.as_bytes());
                if expected_hash.as_slice() != client_data_hash {
                    return Err(ServiceError::Fido2(
                        "client_data_hash does not match server-issued challenge".into(),
                    ));
                }
            }
        }

        // 6. Sign-count monotonicity — detect cloned authenticators / replay.
        //    Authenticators that do not support counters report 0; skip the check.
        //    **L-18 (security review)**: use the atomic `bump_sign_count`
        //    primitive so the compare and the write happen under the same
        //    backend transaction. Today the service-wide mutex (see L-17)
        //    serializes these calls, but if L-17 is ever fixed the check
        //    here must remain race-free on its own.
        if parsed.sign_count > 0 {
            // AUDIT-2026-06-11 #9: key the sign-count store on the canonical
            // (decoded) credential id so a re-encoded request can't dodge the
            // replay check by minting a fresh key.
            let sc_key = canonical_credential_key(credential_id);
            match self.store.bump_sign_count(&sc_key, parsed.sign_count) {
                Ok(()) => {}
                Err(dds_store::traits::StoreError::SignCountReplay { stored, attempted }) => {
                    metric.bucket = "sign_count";
                    return Err(ServiceError::Fido2(format!(
                        "sign_count replay detected: received {attempted} <= stored {stored} for credential '{credential_id}'"
                    )));
                }
                Err(e) => return Err(ServiceError::Store(e.to_string())),
            }
        } else {
            tracing::warn!(
                credential_id = %credential_id,
                "authenticator reported sign_count=0; counter-based replay detection skipped"
            );
        }

        metric.bucket = "ok";
        Ok(CommonAssertionOutput {
            subject_urn,
            user_verified: parsed.user_verified,
            attestation_hash,
        })
    }

    /// Issue a session from a FIDO2 assertion proof.
    ///
    /// The caller (Auth Bridge) sends the raw getAssertion output; we verify
    /// the assertion via `verify_assertion_common`, then issue a SessionDocument.
    pub fn issue_session_from_assertion(
        &mut self,
        req: AssertionSessionRequest,
    ) -> Result<SessionResult, ServiceError> {
        // Fold in replicated admin promotions/demotions before the
        // `purposes_for` chain walk below evaluates against
        // `trusted_roots` — an offboarded admin's grants must stop
        // minting sessions here even if no admin ceremony ever runs on
        // this node.
        self.reconcile_trusted_roots();

        let out = self.verify_assertion_common(
            &req.credential_id,
            &req.challenge_id,
            &req.client_data_hash,
            req.client_data_json.as_deref(),
            &req.authenticator_data,
            &req.signature,
        )?;

        // **F1 (2026-09-07 security review)**: the credential that just
        // authenticated must be the enrollment an effective vouch pins
        // (`vch_sum`). `verify_assertion_common` already refuses
        // non-self-issued mappings; this closes the remaining gap where a
        // second self-issued attestation under the same URN would inherit
        // the vouched one's grants. Trusted roots without a vouch cannot
        // mint sessions anyway (`issue_session_inner` requires a grant), so
        // this adds no new restriction for them.
        {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            if !g.attestation_is_vouched(
                &out.subject_urn,
                &out.attestation_hash,
                &self.trusted_roots,
            ) {
                // The signature has verified by now, so the caller holds
                // the key and may learn that it is not approved.
                return Err(not_approved(format!(
                    "credential attestation for subject '{}' is not the enrollment \
                     referenced by any active vouch; refusing session",
                    out.subject_urn
                )));
            }
        }

        // Issue a session bound to the enrolled subject URN. The caller's
        // subject_urn is IGNORED — the session is always bound to the credential
        // owner. mfa_verified reflects the actual UV flag from the authenticator.
        let session_req = SessionRequest {
            subject_urn: out.subject_urn,
            device_urn: None,
            requested_resources: vec![],
            duration_secs: req.duration_secs.unwrap_or(3600).min(86400),
            mfa_verified: out.user_verified,
            tls_binding: None,
        };
        // Use the inner mint path so the `dds_sessions_issued_total`
        // counter bumps `via="fido2"` once, not also `legacy`.
        let result = self.issue_session_inner(session_req)?;
        crate::telemetry::record_sessions_issued("fido2");
        Ok(result)
    }

    /// List enrolled users (UserAuthAttestation documents) for CP tile
    /// enumeration. Returns display names, subject URNs, and credential IDs.
    ///
    /// The `device_urn` parameter is accepted for API consistency but is
    /// intentionally not used for filtering: the Windows Credential Provider
    /// needs the **full** list of enrolled users to display logon tiles for
    /// every user who can authenticate on this machine. Filtering by device
    /// would break the CP tile enumeration flow. The endpoint is localhost-
    /// only, so roster visibility is bounded by OS process isolation.
    pub fn list_enrolled_users(
        &self,
        _device_urn: &str,
        include_revoked: bool,
    ) -> Result<Vec<EnrolledUser>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

        let mut users: Vec<EnrolledUser> = Vec::new();
        // A renewed registration is listed once, with its newest end:
        // the row of each person's key, and when its registration ends.
        let mut rows: BTreeMap<(String, String), (usize, u64)> = BTreeMap::new();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            // F1: a non-self-issued user-auth attestation is a forged
            // credential mapping; never surface it as a logon tile.
            if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
                continue;
            }
            let doc = match UserAuthAttestation::extract(&token.payload) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            let vouched = !g
                .purposes_for(&token.payload.sub, &self.trusted_roots)
                .is_empty();
            // Offboarded = HAD an approval, and no live one remains. A
            // never-approved (pending) user has an empty summary list
            // and stays visible so the approval flow can find them.
            let summaries = self.approvals(&g, &token.payload.sub);
            let revoked = !summaries.is_empty() && summaries.iter().all(|s| s.revoked || s.expired);
            if revoked && !include_revoked {
                continue;
            }
            let row = EnrolledUser {
                subject_urn: token.payload.sub.clone(),
                display_name: doc.user_display_name.clone(),
                credential_id: doc.credential_id.clone(),
                vouched,
                revoked,
                is_admin: self.trusted_roots.contains(&token.payload.sub),
                expires_at: self.access_expiry(&g, token),
            };
            let ends = token.payload.exp.unwrap_or(u64::MAX);
            match rows.entry((row.subject_urn.clone(), row.credential_id.clone())) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert((users.len(), ends));
                    users.push(row);
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    let (at, until) = *e.get();
                    if ends > until {
                        e.insert((at, ends));
                        users[at] = row;
                    }
                }
            }
        }
        Ok(users)
    }

    /// List every device enrolled in the domain, newest-visible-first is
    /// *not* guaranteed — order follows the trust graph's iteration.
    ///
    /// Mirrors [`Self::list_enrolled_users`]: same revoked/burned skip
    /// rules, same "derive from replicated attestations" approach, so a
    /// device enrolled on any node is listed by every node once gossip
    /// has caught up.
    pub fn list_devices(&self) -> Result<Vec<EnrolledDevice>, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

        // Keyed by device_urn so a device that re-published its join
        // document (re-provision, OS upgrade) is listed once, at its
        // newest `iat`, rather than once per historical token.
        let mut devices: std::collections::HashMap<String, (u64, EnrolledDevice)> =
            std::collections::HashMap::new();
        let self_urn = self.local_identities.device_urn.as_deref();
        for token in g.attestations_iter() {
            if g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss) {
                continue;
            }
            // A device-join document is *self*-attested (see
            // `device_targeting_facts`, which resolves targeting facts by
            // `iss == device_urn`). Requiring iss == sub here keeps this
            // listing agreeing with what policy scoping will actually
            // match, instead of surfacing a URN no scope can ever hit.
            if token.payload.iss != token.payload.sub {
                continue;
            }
            let doc = match DeviceJoinDocument::extract(&token.payload) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            let urn = token.payload.sub.clone();
            let iat = token.payload.iat;
            let entry = EnrolledDevice {
                is_self: self_urn == Some(urn.as_str()),
                device_urn: urn.clone(),
                device_id: doc.device_id,
                hostname: doc.hostname,
                os: doc.os,
                os_version: doc.os_version,
                org_unit: doc.org_unit,
                tags: doc.tags,
                enrolled_at: iat,
                expires_at: token.payload.exp,
            };
            match devices.get(&urn) {
                Some((seen_iat, _)) if *seen_iat >= iat => {}
                _ => {
                    devices.insert(urn, (iat, entry));
                }
            }
        }
        let mut out: Vec<EnrolledDevice> = devices.into_values().map(|(_, d)| d).collect();
        // Group by hostname (cloned VMs share one), then newest first
        // within a hostname so the live identity of a re-provisioned
        // machine leads and stale ones sort below it. URN breaks ties so
        // the order is total and scripts don't churn on HashMap order.
        out.sort_by(|a, b| {
            a.hostname
                .cmp(&b.hostname)
                .then(b.enrolled_at.cmp(&a.enrolled_at))
                .then(a.device_urn.cmp(&b.device_urn))
        });
        Ok(out)
    }

    /// Get node status.
    pub fn status(
        &self,
        peer_id: &str,
        connected_peers: usize,
        admitted_peers: usize,
        dag_ops: usize,
    ) -> Result<NodeStatus, ServiceError> {
        let (trust_graph_tokens, warnings) = {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            (g.token_count(), self.status_warnings(&g, now_epoch()))
        };
        Ok(NodeStatus {
            peer_id: peer_id.to_string(),
            connected_peers,
            admitted_peers,
            dag_operations: dag_ops,
            trust_graph_tokens,
            trusted_roots: self.trusted_roots.len(),
            store_tokens: self.store.count_tokens(None).unwrap_or(0),
            store_revoked: self.store.revoked_set().map(|s| s.len()).unwrap_or(0),
            store_burned: self.store.burned_set().map(|s| s.len()).unwrap_or(0),
            uptime_secs: now_epoch() - self.start_time,
            // Populated by callers that have a `StoreSizeStats` backend
            // (production HTTP handler) via [`Self::store_byte_sizes`].
            // Test fixtures using `MemoryBackend` keep this `None`.
            store_bytes: None,
            // Populated by the production HTTP handler from the
            // process-global telemetry handle via
            // [`crate::telemetry::last_admission_failure_ts`]. Test
            // fixtures and harnesses without a telemetry install keep
            // this `None`.
            last_admission_failure_ts: None,
            admission_expires_at: self.admission_expires_at,
            warnings,
        })
    }

    /// What an operator should act on before it stops working. Identities,
    /// approvals and policies run out one year after they were made, and
    /// nothing else in the product says so in advance.
    fn status_warnings(&self, g: &TrustGraph, now: u64) -> Vec<String> {
        let mut out: Vec<String> = self.config_warning.iter().cloned().collect();
        let soon = now + EXPIRY_WARNING_SECS;
        if let Some(exp) = self.admission_expires_at {
            let consequence = format!(
                "it can no longer exchange data with the other machines. Copy the domain's bundle \
                 file to this machine and renew the certificate with: {}",
                crate::provision::RENEW_COMMAND
            );
            if exp < now {
                out.push(format!(
                    "This machine's membership in the domain ran out on {}, so {consequence}",
                    utc_date(exp)
                ));
            } else if exp <= soon {
                out.push(format!(
                    "This machine's membership in the domain runs out on {}. After that {consequence}",
                    utc_date(exp)
                ));
            }
        }
        if self.trusted_roots.is_empty() {
            out.push(format!(
                "This machine trusts no administrator yet, so nobody can be approved and no \
                 sign-in will work. If the domain has none, set up the first one. {}",
                HostOs::current().first_admin_setup()
            ));
        }
        let node_urn = self.node_urn();
        let mut unknown_admins = 0usize;
        for urn in self.trusted_roots.iter().filter(|u| **u != node_urn) {
            let Some(registration) = live_attestation_expiry(g, urn) else {
                unknown_admins += 1;
                continue;
            };
            let Some(exp) = self.admin_expiry(g, urn).filter(|exp| *exp <= soon) else {
                continue;
            };
            out.push(if registration == Some(exp) {
                format!(
                    "The registration of an administrator of this domain runs out on {}. After \
                     that they can no longer approve or remove anybody, and it cannot be renewed \
                     any more. Before then, on the machine where that administrator was set up: \
                     run `sudo dds-user` and choose \"Renew my administrator rights\" (Windows: \
                     DDS Console, \"Manage people & admins\", \"Renew my admin rights\"). To see \
                     which one it is, run: dds admin list",
                    utc_date(exp)
                )
            } else {
                format!(
                    "An administrator of this domain can approve only until {}, when the approval \
                     that made them one runs out. Before then another administrator has to make \
                     them an admin again. To see which one it is, run: dds admin list",
                    utc_date(exp)
                )
            });
        }
        if unknown_admins > 0 {
            out.push(format!(
                "This machine has no valid registration for {unknown_admins} of its {} \
                 administrator(s), so it cannot accept their approvals. If this machine has just \
                 joined, wait until it has caught up with the others. Otherwise the registration \
                 has run out: an administrator can only renew it before that, so another one is \
                 needed.",
                self.trusted_roots.len()
            ));
        }
        out.extend(self.unreadable_warning(g));
        out.extend(self.people_warning(g, now, soon));
        out.extend(self.device_warning(g, now, soon));
        out.extend(self.policy_warning(g, now, soon));
        out.extend(self.software_warning(g, now, soon));
        out.extend(self.publisher_warnings(g, soon));
        out
    }

    /// Stored records this version of DDS cannot read, and the way out.
    fn unreadable_warning(&self, g: &TrustGraph) -> Option<String> {
        let mut unreadable = self
            .skipped_records
            .iter()
            .filter(|jti| is_unreadable(&self.store, g, jti));
        let first = unreadable.next()?;
        let more = unreadable.count();
        let data_dir = match &self.data_dir {
            Some(dir) => crate::provision::shell_word(dir),
            None => "<DIR>".to_string(),
        };
        Some(format!(
            "This machine cannot read {} in its own data ({}{}). They are damaged, or a newer \
             version of DDS wrote them. Until they can be read, policies and software on this \
             machine stay as they are, and changes do not arrive. If DDS was newer here before, \
             install that version again. Otherwise connect this machine to another one of the \
             domain, which sends them again. If there is no other machine, stop DDS and run: \
             dds-node drop-unreadable-records --data-dir {data_dir}",
            counted(more + 1, "record", "records"),
            log_safe(first),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            },
        ))
    }

    /// Approved people who lose access soon.
    fn people_warning(&self, g: &TrustGraph, now: u64, soon: u64) -> Option<String> {
        // Every local account may ask for the status as often as it likes,
        // so look closer only at people for whom something runs out.
        let runs_out = |t: &&Token| t.payload.exp.is_some_and(|e| e >= now && e <= soon);
        let registrations = g
            .attestations_iter()
            .filter(runs_out)
            .filter(|t| t.payload.body_type.as_deref() == Some(UserAuthAttestation::BODY_TYPE))
            .map(|t| t.payload.sub.as_str());
        let approvals = g
            .vouches_iter()
            .filter(runs_out)
            .filter_map(|t| t.payload.vch_iss.as_deref());
        let people: BTreeSet<&str> = registrations.chain(approvals).collect();
        let expiries = people
            .into_iter()
            .filter(|urn| !self.trusted_roots.contains(*urn))
            .filter_map(|urn| {
                g.tokens_issued_by(urn)
                    .into_iter()
                    .filter(|t| {
                        t.payload.body_type.as_deref() == Some(UserAuthAttestation::BODY_TYPE)
                            && dds_domain::user_auth_attestation_is_self_issued(&t.payload)
                            && !is_revoked_or_burned(g, t)
                    })
                    .filter_map(|t| self.access_expiry(g, t))
                    .max()
            });
        let (count, first) = count_expiring(expiries, now, soon)?;
        Some(format!(
            "{} lose{} access by {}, because a registration or approval runs out one year after \
             it was made. Register and approve them again before then. To see who it is, run: \
             dds cp enrolled-users",
            counted(count, "approved person", "approved people"),
            if count == 1 { "s" } else { "" },
            utc_date(first)
        ))
    }

    /// Machines whose registration runs out soon.
    fn device_warning(&self, g: &TrustGraph, now: u64, soon: u64) -> Option<String> {
        let registrations: Vec<&Token> = g
            .attestations_iter()
            .filter(|t| t.payload.body_type.as_deref() == Some(DeviceJoinDocument::BODY_TYPE))
            .filter(|t| t.payload.iss == t.payload.sub && !is_revoked_or_burned(g, t))
            .collect();
        // Status is polled, so the documents are read only when needed.
        count_expiring(
            registrations.iter().filter_map(|t| t.payload.exp),
            now,
            soon,
        )?;
        // A machine that was registered again has two; the longer one counts.
        // Some setup scripts send the full host name, others the short one.
        let mut ends: BTreeMap<(String, String), u64> = BTreeMap::new();
        for t in registrations {
            if let Ok(Some(d)) = DeviceJoinDocument::extract(&t.payload) {
                let end = ends
                    .entry((short_host(&d.hostname), d.device_id))
                    .or_default();
                *end = t.payload.exp.unwrap_or(u64::MAX).max(*end);
            }
        }
        let (count, first) = count_expiring(ends.into_values(), now, soon)?;
        Some(format!(
            "The registration of {} runs out from {}. Policies for a tag or organization unit \
             no longer reach such a machine. Register it again before then: run `sudo dds-node \
             provision --resume` on it (on Windows: Enroll-DdsDevice.ps1).",
            counted(count, "machine", "machines"),
            utc_date(first)
        ))
    }

    /// Policies in force whose signature runs out soon. Machines then act
    /// as if the policy had been withdrawn.
    fn policy_warning(&self, g: &TrustGraph, now: u64, soon: u64) -> Option<String> {
        let expiring: BTreeMap<&str, u64> = g
            .attestations_iter()
            .filter(|t| {
                matches!(
                    t.payload.body_type.as_deref(),
                    Some(WindowsPolicyDocument::BODY_TYPE)
                        | Some(MacOsPolicyDocument::BODY_TYPE)
                        | Some(LinuxPolicyDocument::BODY_TYPE)
                )
            })
            .filter_map(|t| Some((t.payload.jti.as_str(), t.payload.exp?)))
            .filter(|(_, exp)| *exp >= now && *exp <= soon)
            .collect();
        // Picking the revisions in force decodes every policy; status is
        // polled, so only do it when something is about to expire.
        if expiring.is_empty() {
            return None;
        }
        let enabled = |e: &Enforcement| !matches!(e, Enforcement::Disabled);
        let windows = self.current_windows_policies(g).into_iter();
        let macos = self.current_macos_policies(g).into_iter();
        let linux = self.current_linux_policies(g).into_iter();
        let in_force = windows
            .filter(|p| enabled(&p.document.enforcement))
            .map(|p| p.jti)
            .chain(
                macos
                    .filter(|p| enabled(&p.document.enforcement))
                    .map(|p| p.jti),
            )
            .chain(
                linux
                    .filter(|p| enabled(&p.document.enforcement))
                    .map(|p| p.jti),
            );
        let expiries = in_force.filter_map(|jti| expiring.get(jti.as_str()).copied());
        let (count, first) = count_expiring(expiries, now, soon)?;
        Some(format!(
            "{} run{} out from {}. Machines then act as if {} had been withdrawn, which can \
             disable the accounts {} created. Publish {} again with a higher version before then.",
            counted(count, "policy", "policies"),
            if count == 1 { "s" } else { "" },
            utc_date(first),
            if count == 1 { "it" } else { "they" },
            if count == 1 { "it" } else { "they" },
            if count == 1 { "it" } else { "them" },
        ))
    }

    /// Software assignments in force whose signature runs out soon.
    fn software_warning(&self, g: &TrustGraph, now: u64, soon: u64) -> Option<String> {
        // See `policy_warning`: first the cheap question.
        g.attestations_iter().find(|t| {
            t.payload.body_type.as_deref() == Some(SoftwareAssignment::BODY_TYPE)
                && t.payload.exp.is_some_and(|e| e >= now && e <= soon)
        })?;
        // Different groups of machines may have different assignments of
        // one package; within a group the newest counts.
        let mut in_force: BTreeMap<String, ApplicableSoftware> = BTreeMap::new();
        for s in self.authorized_software(g) {
            let group = format!("{}\n{:?}", s.document.package_id, s.document.scope);
            match in_force.get(&group) {
                Some(newer) if newer.iat >= s.iat => {}
                _ => {
                    in_force.insert(group, s);
                }
            }
        }
        in_force.retain(|_, s| !matches!(s.document.enforcement, Enforcement::Disabled));
        let jtis: BTreeSet<&str> = in_force.values().map(|s| s.jti.as_str()).collect();
        let expiries = g
            .attestations_iter()
            .filter(|t| jtis.contains(t.payload.jti.as_str()))
            .filter_map(|t| t.payload.exp);
        let (count, first) = count_expiring(expiries, now, soon)?;
        Some(format!(
            "{} run{} out from {}. Machines then act as if {} had been withdrawn, and Windows \
             machines uninstall what DDS installed. Publish {} again before then.",
            counted(count, "software assignment", "software assignments"),
            if count == 1 { "s" } else { "" },
            utc_date(first),
            if count == 1 { "it" } else { "they" },
            if count == 1 { "it" } else { "them" },
        ))
    }

    /// This machine's own permissions to publish that run out soon, taking
    /// everything it published with them.
    fn publisher_warnings(&self, g: &TrustGraph, soon: u64) -> Vec<String> {
        let node_urn = self.node_urn();
        let own = g.tokens_issued_by(&node_urn);
        // See `policy_warning`: first the cheap question. A permission ends
        // with a vouch for this machine or with one of its registrations.
        let runs_out = |t: &Token| t.payload.exp.is_some_and(|e| e <= soon);
        let vouched = |t: &&Token| t.payload.vch_iss.as_deref() == Some(node_urn.as_str());
        if !own.iter().any(|t| runs_out(t)) && !g.vouches_iter().filter(vouched).any(runs_out) {
            return Vec::new();
        }
        let published = |platform: &PolicyPlatform| {
            own.iter()
                .any(|t| t.payload.body_type.as_deref() == Some(platform.body_type()))
        };
        PolicyPlatform::ALL
            .into_iter()
            .filter(published)
            .filter_map(|p| self.publisher_warning(g, p, soon))
            .collect()
    }

    fn publisher_warning(
        &self,
        g: &TrustGraph,
        platform: PolicyPlatform,
        soon: u64,
    ) -> Option<String> {
        let node_urn = self.node_urn();
        let purpose = platform.purpose();
        let end = g
            .purpose_expiry(&node_urn, purpose, &self.trusted_roots)
            .filter(|end| *end <= soon)?;
        let what = match platform {
            PolicyPlatform::Windows => "Windows policies",
            PolicyPlatform::MacOs => "macOS policies",
            PolicyPlatform::Linux => "Linux policies",
            PolicyPlatform::Software => "software",
        };
        let renew = if self.trusted_roots.contains(&node_urn) {
            "Publish one of them again on this machine before then; that renews the permission \
             for all of them."
                .to_string()
        } else {
            format!(
                "An administrator renews it with their security key: {}",
                grant_command(&node_urn, purpose)
            )
        };
        Some(format!(
            "This machine's permission to publish {what} runs out on {}. Everything of that kind \
             it published then stops applying, even what it published recently, and older \
             versions published elsewhere count again. {renew}",
            utc_date(end)
        ))
    }

    /// [`Self::publisher_warning`] for somebody who has just published. A
    /// trusted root has renewed its permission by doing so.
    pub fn warning_after_publishing(&self, platform: PolicyPlatform) -> Option<String> {
        if self.node_is_trusted_root() {
            return None;
        }
        let g = self.trust_graph.read().ok()?;
        self.publisher_warning(&g, platform, now_epoch() + EXPIRY_WARNING_SECS)
    }

    /// See [`TrustGraph::approvals_for_subject`]. The first admin counts
    /// also when the config no longer trusts them.
    fn approvals(&self, g: &TrustGraph, urn: &str) -> Vec<dds_core::trust::VouchSummary> {
        match &self.bootstrap_admin_urn {
            Some(first) if !self.trusted_roots.contains(first) => {
                let mut roots = self.trusted_roots.clone();
                roots.insert(first.clone());
                g.approvals_for_subject(urn, &roots)
            }
            _ => g.approvals_for_subject(urn, &self.trusted_roots),
        }
    }

    /// When the person behind this enrollment loses access: the earlier
    /// of the registration's expiry and the last approval's. `None` for
    /// somebody who has no access, or whose access does not expire.
    fn access_expiry(&self, g: &TrustGraph, enrolment: &Token) -> Option<u64> {
        let urn = &enrolment.payload.sub;
        if g.purposes_for(urn, &self.trusted_roots).is_empty() {
            return None;
        }
        let approval = self
            .approvals(g, urn)
            .into_iter()
            .filter(|v| !v.revoked && !v.expired)
            // Anybody can sign a vouch; only one from somebody with
            // authority keeps this person approved.
            .filter(|v| {
                self.trusted_roots.contains(&v.issuer)
                    || !g.purposes_for(&v.issuer, &self.trusted_roots).is_empty()
            })
            .filter_map(|v| approval_ends(g, g.vouch_by_jti(&v.jti)?))
            .max();
        match (enrolment.payload.exp, approval) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// When the admin `urn` stops being able to approve: the earlier of
    /// their registration's expiry and, for everybody but the first admin,
    /// the expiry of the approval that made them an admin.
    fn admin_expiry(&self, g: &TrustGraph, urn: &str) -> Option<u64> {
        let registration = live_attestation_expiry(g, urn).flatten();
        let approval = if self.bootstrap_admin_urn.as_deref() == Some(urn) {
            None
        } else {
            g.vouch_summaries_for_subject(urn)
                .into_iter()
                .filter(|v| {
                    !v.revoked
                        && !v.expired
                        && v.purpose.as_deref() == Some(dds_core::token::purpose::ADMIN)
                        && v.issuer != urn
                        && self.trusted_roots.contains(&v.issuer)
                })
                .filter_map(|v| g.vouch_by_jti(&v.jti).and_then(|t| t.payload.exp))
                .max()
        };
        match (registration, approval) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// One page of the audit log.
    ///
    /// The filters (`action`, `since`, `after`) are applied before the
    /// limit. A query that says where to start (`since` or `after`), or
    /// that has no limit of its own, is answered oldest first, so a client
    /// reads the whole log by passing the last `chain_hash` it saw as
    /// `after`. A bare limit asks "what happened last" and is answered
    /// newest first.
    ///
    /// Only a query with `limit` or `after` is ever cut. One with neither
    /// comes from a client that does not know about pages, such as `dds`
    /// 1.8.4: it would report "verified" after the first page.
    pub fn audit_page(&self, q: &AuditQuery<'_>) -> Result<AuditPage, ServiceError> {
        let mut entries = self
            .store
            .list_audit_entries()
            .map_err(|e| ServiceError::Store(e.to_string()))?;
        let chain_length = entries.len();
        let last_hash = match entries.last() {
            Some(e) => e
                .chain_hash()
                .map(hex::encode)
                .map_err(|e| ServiceError::Store(format!("audit chain hash: {e}")))?,
            None => String::new(),
        };
        if let Some(after) = q.after.filter(|a| !a.is_empty()) {
            // Every entry names the hash of the one before it, so the
            // place to continue is found without hashing the whole log.
            let after = after.to_ascii_lowercase();
            let start = if after == last_hash {
                chain_length
            } else {
                entries
                    .iter()
                    .position(|e| !e.prev_hash.is_empty() && hex::encode(&e.prev_hash) == after)
                    .ok_or_else(|| {
                        Refusal::error(
                            RefusalCode::InvalidRequest,
                            "The entry to continue from is not in this machine's audit log. It \
                             may have been cleaned up. Read the log again from the start.",
                            format!("audit page: no entry follows chain hash {after:?}"),
                        )
                    })?
            };
            entries.drain(..start);
        }
        entries.retain(|e| {
            q.action.is_none_or(|a| e.action == a) && q.since.is_none_or(|t| e.timestamp >= t)
        });
        let newest_first = q.limit.is_some() && q.since.is_none() && q.after.is_none();
        if newest_first {
            entries.reverse();
        }
        let limit = match (q.limit, q.after) {
            (Some(limit), _) => limit,
            (None, Some(_)) => AUDIT_PAGE_DEFAULT,
            (None, None) => usize::MAX,
        };
        entries.truncate(limit);
        Ok(AuditPage {
            entries,
            chain_length,
        })
    }

    /// Number of entries currently in the local audit chain.
    /// observability-plan.md Phase C — backs the
    /// `dds_audit_chain_length` Prometheus gauge.
    pub fn audit_chain_length(&self) -> Result<usize, ServiceError> {
        self.store
            .count_audit_entries()
            .map_err(|e| ServiceError::Store(e.to_string()))
    }

    /// Unix-seconds timestamp of the most recently appended audit
    /// entry, or `None` for an empty chain. observability-plan.md
    /// Phase C — backs the `dds_audit_chain_head_age_seconds` gauge
    /// (`now - head.timestamp`).
    pub fn audit_chain_head_timestamp(&self) -> Result<Option<u64>, ServiceError> {
        let entries = self
            .store
            .list_audit_entries()
            .map_err(|e| ServiceError::Store(e.to_string()))?;
        Ok(entries.last().map(|e| e.timestamp))
    }

    /// Number of FIDO2 challenges currently outstanding in the
    /// challenge store (B-5 backstop reference). observability-plan.md
    /// Phase C — backs the `dds_challenges_outstanding` Prometheus
    /// gauge. Returns `None` when the underlying store read fails so
    /// the metrics renderer can degrade to a zero rather than panic
    /// the scrape task; this matches the `trust_graph_counts`
    /// poison-tolerance pattern.
    ///
    /// **Counts live + expired-but-not-yet-swept rows.** The expiry
    /// sweeper ([`crate::expiry::ExpiryConfig`]) clears expired
    /// challenges on its own cadence, so a non-zero gauge between
    /// sweeps is normal. The B-5 alarm condition is *unbounded
    /// growth*, which the gauge will surface as a rising baseline.
    pub fn challenges_outstanding(&self) -> Option<usize> {
        self.store.count_challenges().ok()
    }

    /// One-shot per-table byte snapshot. observability-plan.md Phase C
    /// — backs the `dds_store_bytes{table=...}` Prometheus gauge.
    /// Returns `None` when the underlying store read fails so the
    /// metrics renderer can degrade to a zero rather than panic the
    /// scrape task; matches the `trust_graph_counts` /
    /// `challenges_outstanding` poison-tolerance pattern.
    ///
    /// Backends that do not expose a meaningful byte size (the
    /// in-memory backend used in tests / harnesses) implement
    /// `table_stored_bytes` to return an empty map. The renderer
    /// treats that as "family present, no series" and the `# HELP` /
    /// `# TYPE` headers ship anyway so the family stays discoverable
    /// in the catalog.
    pub fn store_byte_sizes(&self) -> Option<StoreByteSizes>
    where
        S: dds_store::traits::StoreSizeStats,
    {
        self.store
            .table_stored_bytes()
            .ok()
            .map(|tables| StoreByteSizes { tables })
    }

    /// One-shot snapshot of process-lifetime store-write outcomes.
    /// observability-plan.md Phase C — backs the
    /// `dds_store_writes_total{result=ok|conflict|fail}` Prometheus
    /// counter. Reads three atomics with no locking, so it is cheap
    /// to call at every scrape.
    ///
    /// Bucket semantics, mirrored from the
    /// [`dds_store::traits::StoreWriteStats`] doc:
    /// - `ok`: write transaction committed and changed state.
    /// - `conflict`: caller-visible domain conflict that aborted the
    ///   write before commit (`put_operation` duplicate id,
    ///   `bump_sign_count` `SignCountReplay`).
    /// - `fail`: any other unsuccessful write (redb plumbing,
    ///   serialization, or audit chain break).
    pub fn store_write_counts(&self) -> dds_store::traits::StoreWriteCounts
    where
        S: dds_store::traits::StoreWriteStats,
    {
        self.store.store_write_counts()
    }

    /// One-shot trust-graph counts under a single read-lock
    /// acquisition. observability-plan.md Phase C — backs the
    /// `dds_trust_graph_attestations`, `dds_trust_graph_vouches`,
    /// `dds_trust_graph_revocations`, and `dds_trust_graph_burned`
    /// Prometheus gauges. Returns `None` if the trust-graph lock is
    /// poisoned so the metrics renderer can degrade to the previous
    /// scrape value rather than panic the scrape task.
    ///
    /// The attestation total is also partitioned by `body_type` —
    /// the renderer emits one
    /// `dds_trust_graph_attestations{body_type="..."}` series per
    /// non-zero bucket. Bucket vocabulary is bounded by the fixed
    /// [`dds_domain::body_types`] catalog; tokens whose `body_type`
    /// is absent or outside that catalog fall into the `unknown`
    /// bucket, so `sum(dds_trust_graph_attestations) ==
    /// dds_trust_graph_attestations{body_type=*}` always holds.
    pub fn trust_graph_counts(&self) -> Option<TrustGraphCounts> {
        let g = self.trust_graph.read().ok()?;
        let mut by_body_type: std::collections::BTreeMap<&'static str, usize> =
            std::collections::BTreeMap::new();
        for token in g.attestations_iter() {
            let bucket = body_type_label(token.payload.body_type.as_deref());
            *by_body_type.entry(bucket).or_insert(0) += 1;
        }
        Some(TrustGraphCounts {
            attestations: g.attestation_count(),
            vouches: g.vouch_count(),
            revocations: g.revocation_count(),
            burned: g.burned_count(),
            attestations_by_body_type: by_body_type,
        })
    }

    /// Get a clone of the shared trust graph handle. Callers can take a
    /// read or write lock as needed.
    pub fn trust_graph_handle(&self) -> Arc<RwLock<TrustGraph>> {
        Arc::clone(&self.trust_graph)
    }

    /// Access the store mutably.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    // ---- admin enrollment + vouch ----

    /// Register an admin identity. Enrolls the admin as a user (FIDO2
    /// attestation), then persists the generated Ed25519 signing key to
    /// `<data_dir>/admin_keys/` encrypted with AES-256-GCM keyed from
    /// the node's own signing key. The admin's URN is added to the
    /// in-memory `trusted_roots` set.
    ///
    /// **C-2 (security review)**: bootstrap is gated by an out-of-band
    /// sentinel file at `<data_dir>/.bootstrap`. The endpoint refuses
    /// every call unless the sentinel exists, AND refuses to add a
    /// second bootstrap admin once `trusted_roots` is non-empty.
    /// On success the sentinel is removed atomically. Operators must
    /// `touch <data_dir>/.bootstrap` (or use the MSI/launchd installer
    /// hook) before the first call. This blocks the LPE attack where
    /// a local unprivileged process self-enrolled as admin and then
    /// vouched themselves arbitrary purposes.
    ///
    /// Subsequent admins MUST be added via `admin_vouch` from an
    /// existing admin (which itself is capability-gated; see H-8). One who
    /// is to approve from another machine registers there first, with
    /// [`Self::admin_request`].
    pub fn admin_setup(
        &mut self,
        req: AdminSetupRequest,
    ) -> Result<EnrollmentResult, ServiceError> {
        // C-2: gate.
        if !self.trusted_roots.is_empty() {
            return Err(Refusal::error(
                RefusalCode::AdminExists,
                format!(
                    "This domain already has an administrator, so admin setup is closed. {}",
                    HostOs::current().next_admin_setup()
                ),
                "admin_setup: a bootstrap admin already exists; \
                 use admin_vouch to add additional admins",
            ));
        }
        let sentinel = self.bootstrap_sentinel_path()?;
        if !sentinel.exists() {
            return Err(Refusal::error(
                RefusalCode::SetupNotOpened,
                format!(
                    "Admin setup is locked on this machine. {}",
                    HostOs::current().first_admin_setup()
                ),
                format!(
                    "admin_setup: bootstrap sentinel '{}' is absent — \
                     the operator must `touch` it before the first admin_setup call",
                    sentinel.display()
                ),
            ));
        }
        let credential_id = self.verify_admin_registration(&req)?;
        let (admin_ident, token, cbor) = self.sign_admin_registration(req, credential_id)?;
        let admin_urn = admin_ident.id.to_urn();

        // Step 2: save everything a restart depends on, before anything
        // becomes visible. An admin that exists only in memory is gone
        // after a restart, and with the sentinel consumed the domain can
        // then neither be set up nor administered.
        if let Err(e) = self.establish_bootstrap_admin(&admin_urn, &admin_ident.signing_key, &token)
        {
            self.trusted_roots.remove(&admin_urn);
            self.bootstrap_admin_urn = None;
            self.remove_admin_key(&admin_urn);
            // Undo the config write if that part had already succeeded.
            if let Err(undo) = self.persist_trusted_roots() {
                tracing::warn!(error = %undo, "admin_setup: config could not be rewritten during rollback");
            }
            return Err(Refusal::error(
                RefusalCode::SetupNotSaved,
                format!(
                    "Admin setup was not completed: this machine could not save its settings{}. \
                     Nothing was changed. Free some disk space or correct the file permissions, \
                     then run admin setup again.",
                    match &self.config_path {
                        Some(p) => format!(" ({})", p.display()),
                        None => String::new(),
                    }
                ),
                format!("admin_setup rolled back: {e}"),
            ));
        }
        // C-2: consume the sentinel atomically. If removal fails (read-only fs?)
        // we still proceed — the trusted_roots non-empty check is a sufficient
        // gate against a second admin_setup, and the operator can clean up
        // the file out-of-band.
        if let Err(e) = std::fs::remove_file(&sentinel) {
            tracing::warn!(
                path = %sentinel.display(),
                error = %e,
                "admin_setup succeeded but bootstrap sentinel removal failed; please remove manually"
            );
        }
        tracing::info!(admin_urn = %admin_urn, "admin identity registered and added to trusted roots");

        // Z-3 Phase A.1: bootstrap admin establishment is one of the
        // most security-relevant events on a domain — record it.
        self.emit_local_audit("admin.bootstrap", cbor.clone(), None);

        Ok(EnrollmentResult {
            urn: admin_urn,
            jti: token.payload.jti.clone(),
            token_cbor: cbor,
        })
    }

    /// The part of [`Self::admin_setup`] that must happen completely or
    /// not at all: signing key, trusted root, config file, then the token.
    fn establish_bootstrap_admin(
        &mut self,
        admin_urn: &str,
        signing_key: &ed25519_dalek::SigningKey,
        token: &Token,
    ) -> Result<(), ServiceError> {
        self.store_admin_key(admin_urn, signing_key)?;
        self.trusted_roots.insert(admin_urn.to_string());
        // C-2 + H-8: this is THE bootstrap admin (we already refused if any
        // admin existed). Record it so admin_vouch can let the bootstrap
        // admin act unconstrained while constraining sub-admins.
        self.bootstrap_admin_urn = Some(admin_urn.to_string());
        self.persist_trusted_roots()?;
        self.admit_local_token(token)
    }

    /// Resolve the path to the bootstrap sentinel file. Used by C-2:
    /// the file must exist before `admin_setup` can succeed and is
    /// consumed on success.
    fn bootstrap_sentinel_path(&self) -> Result<PathBuf, ServiceError> {
        let dir = self.data_dir.as_ref().ok_or_else(|| {
            ServiceError::Store(
                "admin_setup requires data_dir to be configured \
                 (so the bootstrap sentinel can be located)"
                    .to_string(),
            )
        })?;
        Ok(dir.join(".bootstrap"))
    }

    /// Register a key on this machine for **another** administrator of a
    /// domain that has one. The signing key stays here, so that this person
    /// can approve from this machine.
    ///
    /// It gives no power by itself. The new ID is not a trusted root until
    /// an administrator approves it with `dds:admin`, and the approval
    /// rights written down here (H-8) are honoured only from a trusted
    /// root: before that, and after a demotion, they count for nothing.
    ///
    /// Like first setup it needs the sentinel file. It is refused where the
    /// key of an administrator who can still approve is already kept,
    /// because the tools of a machine remember one admin key.
    pub fn admin_request(
        &mut self,
        req: AdminSetupRequest,
    ) -> Result<AdminRequestResult, ServiceError> {
        self.reconcile_trusted_roots();
        if self.trusted_roots.is_empty() {
            return Err(Refusal::error(
                RefusalCode::NoAdminYet,
                format!(
                    "This machine knows no administrator of the domain yet. {}",
                    HostOs::current().first_admin_setup()
                ),
                "admin_request: trusted_roots is empty",
            ));
        }
        if self.has_working_admin_here()? {
            return Err(Refusal::error(
                RefusalCode::AdminExists,
                "An administrator who can approve is already set up on this machine. Set up \
                 the next one on another machine of the domain.",
                "admin_request: the signing key of a current administrator is kept here",
            ));
        }
        let sentinel = self.bootstrap_sentinel_path()?;
        if !sentinel.exists() {
            return Err(Refusal::error(
                RefusalCode::SetupNotOpened,
                "Setting up another administrator was not started on this machine. Start it \
                 from the DDS setup tools.",
                format!(
                    "admin_request: bootstrap sentinel '{}' is absent",
                    sentinel.display()
                ),
            ));
        }

        let credential_id = self.verify_admin_registration(&req)?;
        let (admin_ident, token, cbor) = self.sign_admin_registration(req, credential_id)?;
        let admin_urn = admin_ident.id.to_urn();
        let rights = self.sign_approval_rights(&admin_ident, &token)?;

        // The key first: an approval for an ID whose key is gone would make
        // an administrator nobody can use.
        let saved = self
            .store_admin_key(&admin_urn, &admin_ident.signing_key)
            .and_then(|()| self.admit_local_token(&token))
            .and_then(|()| rights.iter().try_for_each(|r| self.admit_local_token(r)));
        if let Err(e) = saved {
            self.remove_admin_key(&admin_urn);
            return Err(Refusal::error(
                RefusalCode::SetupNotSaved,
                "The registration was not completed: this machine could not save it. Free some \
                 disk space or correct the file permissions of the DDS folder, then try again.",
                format!("admin_request rolled back: {e}"),
            ));
        }
        if let Err(e) = std::fs::remove_file(&sentinel) {
            tracing::warn!(path = %sentinel.display(), error = %e, "admin_request: the sentinel file could not be removed");
        }
        tracing::info!(admin_urn = %admin_urn, "another administrator registered; waiting for approval");
        self.emit_local_audit("admin.request", cbor.clone(), None);

        let rights_cbor = rights
            .iter()
            .map(|r| r.to_cbor().map_err(|e| ServiceError::Token(e.to_string())))
            .collect::<Result<_, _>>()?;
        Ok(AdminRequestResult {
            registration: EnrollmentResult {
                urn: admin_urn,
                jti: token.payload.jti.clone(),
                token_cbor: cbor,
            },
            rights_cbor,
        })
    }

    /// Whether the signing key of an administrator whose registration is
    /// still valid is kept on this machine.
    fn has_working_admin_here(&self) -> Result<bool, ServiceError> {
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let now = now_epoch();
        Ok(self.trusted_roots.iter().any(|urn| {
            g.tokens_issued_by(urn).into_iter().any(|t| {
                t.payload.kind == TokenKind::Attest
                    && t.payload.sub == *urn
                    && !is_revoked_or_burned(&g, t)
                    && t.payload.exp.is_none_or(|exp| now <= exp)
            }) && self.load_admin_key(urn).is_ok()
        }))
    }

    /// The `dds:admin-vouch:*` rights (H-8) for every fixed purpose, so that
    /// this administrator can do what the first one can once approved.
    fn sign_approval_rights(
        &self,
        admin: &Identity,
        registration: &Token,
    ) -> Result<Vec<Token>, ServiceError> {
        dds_core::token::purpose::KNOWN
            .iter()
            .map(|purpose| {
                let right = format!("{}{purpose}", dds_core::token::purpose::ADMIN_VOUCH_PREFIX);
                sign_self_vouch(registration, &admin.signing_key, right)
            })
            .collect()
    }

    /// Give the administrator who signs this another year: a new
    /// registration of the same identity and security key, and the rights
    /// they had given themselves, signed again for it. Approvals that
    /// others gave belong to the old registration and are listed in the
    /// result. Only while the old registration counts: it holds the public
    /// key that the signature is checked with.
    pub fn admin_renew(
        &mut self,
        req: AdminRenewRequest,
    ) -> Result<AdminRenewResult, ServiceError> {
        self.reconcile_trusted_roots();
        let out = self.verify_assertion_as(
            true,
            &req.credential_id,
            &req.challenge_id,
            &req.client_data_hash,
            req.client_data_json.as_deref(),
            &req.authenticator_data,
            &req.signature,
        )?;
        if !out.user_verified {
            return Err(pin_required(
                "Renewing",
                "admin renew requires a user-verified (UV) assertion",
            ));
        }
        let admin_urn = out.subject_urn;
        if !self.trusted_roots.contains(&admin_urn) {
            return Err(not_a_domain_admin(&admin_urn));
        }
        let key = self.load_admin_key(&admin_urn)?;

        let now = now_epoch();
        let registration_expires_at = now + 365 * 86400;
        let (token, renewed_rights, rights) = {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            let current = live_user_enrolments(&g)
                .filter(|(t, doc)| {
                    t.payload.sub == admin_urn
                        && credential_ids_eq(&doc.credential_id, &req.credential_id)
                })
                .max_by_key(|(t, _)| t.payload.exp.unwrap_or(u64::MAX))
                .map(|(t, _)| t.payload.clone())
                .ok_or_else(|| {
                    subject_not_found(format!("no registration to renew for '{admin_urn}'"))
                })?;
            let label = admin_urn
                .strip_prefix("urn:vouchsafe:")
                .and_then(|rest| rest.rsplit_once('.'))
                .map_or("admin", |(label, _)| label);
            let token = Token::sign(
                TokenPayload {
                    jti: format!("attest-{label}-{}", Uuid::new_v4().simple()),
                    iat: now,
                    exp: Some(registration_expires_at),
                    ..current
                },
                &key,
            )
            .map_err(|e| ServiceError::Token(e.to_string()))?;
            let renewed_rights: BTreeSet<String> = g
                .vouch_summaries_for_subject(&admin_urn)
                .into_iter()
                .filter(|v| v.issuer == admin_urn && !v.revoked && !v.expired)
                .filter_map(|v| v.purpose)
                .collect();
            let rights = renewed_rights
                .iter()
                .map(|right| sign_self_vouch(&token, &key, right.clone()))
                .collect::<Result<Vec<_>, _>>()?;
            (token, renewed_rights, rights)
        };

        // The registration first: the rights are pinned to it. What was
        // there before stays, so stopping half way takes nothing away.
        let saved = self
            .admit_local_token(&token)
            .and_then(|()| rights.iter().try_for_each(|r| self.admit_local_token(r)));
        if let Err(e) = saved {
            return Err(Refusal::error(
                RefusalCode::SetupNotSaved,
                "The renewal was not completed: this machine could not save it. What you could \
                 do before still works. Free some disk space or correct the file permissions of \
                 the DDS folder, then renew again.",
                format!("admin_renew: {e}"),
            ));
        }

        let cbor = |t: &Token| t.to_cbor().map_err(|e| ServiceError::Token(e.to_string()));
        let mut tokens_cbor = vec![cbor(&token)?];
        for right in &rights {
            tokens_cbor.push(cbor(right)?);
        }
        self.emit_local_audit("admin.renew", tokens_cbor[0].clone(), None);
        tracing::info!(admin = %admin_urn, "administrator renewed their registration");

        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let new_hash = token.payload_hash();
        let mut repeat: BTreeMap<(String, String), u64> = BTreeMap::new();
        for v in self.approvals(&g, &admin_urn) {
            if v.revoked || v.expired {
                continue;
            }
            let Some(vouch) = g.vouch_by_jti(&v.jti) else {
                continue;
            };
            if vouch.payload.vch_sum.as_deref() == Some(new_hash.as_str()) {
                continue;
            }
            let (Some(purpose), Some(ends_at)) = (v.purpose, approval_ends(&g, vouch)) else {
                continue;
            };
            let latest = repeat.entry((purpose, v.issuer)).or_default();
            *latest = ends_at.max(*latest);
        }
        let can_approve_until = self
            .admin_expiry(&g, &admin_urn)
            .unwrap_or(registration_expires_at);
        Ok(AdminRenewResult {
            admin_urn,
            registration_expires_at,
            can_approve_until,
            renewed_rights: renewed_rights.into_iter().collect(),
            approvals_to_repeat: repeat
                .into_iter()
                .map(|((purpose, approved_by), ends_at)| ApprovalToRepeat {
                    purpose,
                    approved_by,
                    ends_at,
                })
                .collect(),
            tokens_cbor,
        })
    }

    /// The checks an administrator's key has to pass at registration.
    /// Returns the credential ID to store.
    fn verify_admin_registration(
        &mut self,
        req: &AdminSetupRequest,
    ) -> Result<String, ServiceError> {
        validate_label(&req.label)?;
        validate_name("display_name", "a name to show in lists", &req.display_name)?;

        // Step 1: enroll the admin exactly like a normal user.
        // We need the generated identity to persist the signing key,
        // so we inline the enrollment logic here.
        let mut credential_id = req.credential_id.clone();
        if self.verify_fido2 {
            // A-1 step-3: same clientDataJSON checks as `enroll_user`.
            // **A-1 follow-up**: same challenge consumption as well —
            // a bootstrapping admin who wants the §7.1 step-9 binding
            // can fetch `/v1/enroll/challenge` first and supply
            // `challenge_id` here. Optional; the legacy path preserves
            // setup ergonomics when no challenge_id is provided.
            let challenge_bytes = match req.challenge_id.as_deref() {
                Some(id) => Some(
                    self.store
                        .consume_challenge(id, now_epoch())
                        .map_err(|e| challenge_error("enrollment challenge invalid", e))?
                        .to_vec(),
                ),
                None => None,
            };
            verify_enrollment_client_data(
                req.client_data_json.as_deref(),
                &req.client_data_hash,
                &req.rp_id,
                challenge_bytes.as_deref(),
            )?;

            let parsed = Self::verify_attestation_observed(
                &req.attestation_object,
                &req.client_data_hash,
                self.allow_unattested_credentials,
            )
            .map_err(|e| ServiceError::Fido2(e.to_string()))?;

            // A-1 step-1: same WARN as the user-enroll path so the
            // bootstrap admin's enrollment is auditable when
            // attestation is `none`.
            if parsed.fmt == "none" {
                tracing::warn!(
                    label = %req.label,
                    "A-1: bootstrapping admin with fmt=none (unattested) — \
                     allow_unattested_credentials is true"
                );
            }

            // AAGUID allow-list also gates the bootstrap admin so an
            // operator who restricts which authenticators may enroll
            // cannot be bypassed by going through admin_setup.
            self.enforce_fido2_aaguid_allow_list(&parsed)?;

            // Same for the per-AAGUID attestation root: if the operator
            // requires a vendor-signed cert chain for this authenticator,
            // the bootstrap admin must satisfy it as well.
            self.enforce_fido2_attestation_roots(&parsed)?;

            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(req.rp_id.as_bytes());
            let computed_rp_hash = hasher.finalize();
            if computed_rp_hash.as_slice() != parsed.rp_id_hash {
                return Err(ServiceError::Fido2("rp_id hash mismatch".to_string()));
            }
            credential_id =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&parsed.credential_id);
        }
        Ok(credential_id)
    }

    /// A new administrator identity and its registration, signed by itself.
    fn sign_admin_registration(
        &self,
        req: AdminSetupRequest,
        credential_id: String,
    ) -> Result<(Identity, Token, Vec<u8>), ServiceError> {
        let admin_ident = Identity::generate(&req.label, &mut rand::rngs::OsRng);
        let doc = UserAuthAttestation {
            credential_id,
            attestation_object: req.attestation_object,
            client_data_hash: req.client_data_hash,
            rp_id: req.rp_id,
            user_display_name: req.display_name,
            authenticator_type: req.authenticator_type,
        };
        let mut payload = self.make_attest_payload(&admin_ident);
        doc.embed(&mut payload)
            .map_err(|e| ServiceError::Domain(e.to_string()))?;

        let token = Token::sign(payload, &admin_ident.signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        let cbor = token
            .to_cbor()
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        Ok((admin_ident, token, cbor))
    }

    /// Admin vouches for an enrolled user. The admin proves presence via
    /// FIDO2 assertion. The node verifies the assertion (UP, RP-ID, challenge
    /// freshness, and sign-count via `verify_assertion_common`), requires the
    /// assertion to be user-verified (UV — see AUDIT-2026-06-12 R2), checks
    /// admin is a trusted root, loads the admin's persisted signing key, and
    /// signs a Vouch token granting the subject the requested purpose.
    pub fn admin_vouch(
        &mut self,
        req: AdminVouchRequest,
    ) -> Result<AdminVouchResult, ServiceError> {
        let requested_purpose = req
            .purpose
            .clone()
            .unwrap_or_else(|| dds_core::token::purpose::SESSION.to_string());
        // Before the ceremony is spent: a typing mistake should not cost
        // the challenge.
        validate_purpose(&requested_purpose)?;

        // Fold in any admin promotions/demotions that arrived via
        // gossip/sync since the last admin ceremony on this node.
        self.reconcile_trusted_roots();

        // 1–6. Shared assertion verifier: credential lookup, crypto, UP flag,
        //      RP-ID binding, challenge freshness, sign-count monotonicity.
        let out = self.verify_assertion_as(
            true,
            &req.credential_id,
            &req.challenge_id,
            &req.client_data_hash,
            req.client_data_json.as_deref(),
            &req.authenticator_data,
            &req.signature,
        )?;

        // **AUDIT-2026-06-12 R2**: admin vouching mints durable trust
        // material (Vouch tokens, including `dds:admin` promotions into
        // `trusted_roots`), so it must require User Verification (UV —
        // PIN/biometric, flags bit 0x04), not merely User Presence (UP —
        // a touch, bit 0x01). The Windows tray client requests
        // UV=REQUIRED, but a client-side parameter is not a security
        // boundary: anything that can reach this endpoint can replay a
        // UP-only assertion from a stolen-but-presence-unlocked admin
        // authenticator and mint vouches. The "stolen admin key cannot
        // vouch" guarantee therefore only exists if the node enforces UV
        // here, server-side. (Session issuance via
        // `issue_session_from_assertion` is deliberately NOT gated —
        // it authenticates-and-reflects, surfacing UV downstream as the
        // session's `mfa_verified` property.)
        if !out.user_verified {
            return Err(pin_required(
                "Approving",
                "admin vouch requires a user-verified (UV) assertion: \
                 user_verified flag not set — presence-only (UP) is \
                 insufficient for privileged step-up",
            ));
        }
        let admin_urn = out.subject_urn;

        // 7. Check admin is a trusted root.
        if !self.trusted_roots.contains(&admin_urn) {
            return Err(not_a_domain_admin(&admin_urn));
        }
        // An admin's own `dds:admin` approval keeps nobody an admin, and
        // would only make the date in the lists look later than it is.
        if requested_purpose == dds_core::token::purpose::ADMIN && req.subject_urn == admin_urn {
            return Err(Refusal::error(
                RefusalCode::ApprovalRightMissing,
                "You cannot make yourself an administrator: another administrator has to do it.",
                format!("admin '{admin_urn}' tried to vouch dds:admin for itself"),
            ));
        }

        // H-8 (security review): capability-gate the vouch.
        //
        // The bootstrap admin (the principal that completed `admin_setup`)
        // can vouch for any purpose. Any other admin in `trusted_roots`
        // must hold a vouch from the bootstrap admin with purpose
        // `dds:admin-vouch:<requested-purpose>`. This blocks the
        // composed attack from C-2 + previous behaviour where the first
        // local process to self-enroll as admin obtained unlimited
        // vouching power over the entire domain.
        let is_bootstrap_admin = self
            .bootstrap_admin_urn
            .as_deref()
            .map(|b| b == admin_urn)
            .unwrap_or(false);
        if !is_bootstrap_admin {
            let cap = format!(
                "{}{requested_purpose}",
                dds_core::token::purpose::ADMIN_VOUCH_PREFIX
            );
            let allowed = {
                let g = self
                    .trust_graph
                    .read()
                    .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
                self.has_purpose_observed(&g, &admin_urn, &cap)
            };
            if !allowed {
                return Err(Refusal::error(
                    RefusalCode::ApprovalRightMissing,
                    format!(
                        "You are an administrator, but you may not grant '{requested_purpose}'. \
                         Ask the first administrator of this domain to do it, or to give you \
                         '{cap}'."
                    ),
                    format!(
                        "admin '{admin_urn}' lacks capability '{cap}' to vouch for purpose \
                         '{requested_purpose}' — only the bootstrap admin or an admin holding \
                         this capability vouch may vouch for this purpose"
                    ),
                ));
            }
        }

        // 8. Load admin's persisted signing key.
        let admin_signing_key = self.load_admin_key(&admin_urn)?;

        // 9. Find the subject's attestation token to compute vch_sum.
        let (subject_attest_iss, subject_attest_hash) = {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;

            // The vouch follows whoever ISSUED the attestation it pins, so
            // only one the subject issued itself may stand for the subject
            // (F1). A revoked or expired one would give an approval that
            // has no effect, and the approval ends with the one it pins: a
            // publishing machine has many, so take the one that lasts
            // longest.
            let now = now_epoch();
            g.tokens_issued_by(&req.subject_urn)
                .into_iter()
                .filter(|t| {
                    t.payload.kind == TokenKind::Attest
                        && t.payload.sub == req.subject_urn
                        && !is_revoked_or_burned(&g, t)
                        && t.payload.exp.is_none_or(|exp| now <= exp)
                })
                .max_by_key(|t| t.payload.exp.unwrap_or(u64::MAX))
                .map(|t| (t.payload.iss.clone(), t.payload_hash()))
                .ok_or_else(|| {
                    subject_not_found(format!(
                        "no attestation found for subject '{}'",
                        req.subject_urn
                    ))
                })?
        };

        // 10. Build and sign the vouch token.
        let purpose = requested_purpose.clone();
        let vouch_jti = format!("vouch-{}", Uuid::new_v4().simple());
        let admin_public_key = dds_core::crypto::PublicKeyBundle {
            scheme: dds_core::crypto::SchemeId::Ed25519,
            bytes: admin_signing_key.verifying_key().to_bytes().to_vec(),
        };

        let vouch_payload = TokenPayload {
            iss: admin_urn.clone(),
            iss_key: admin_public_key,
            jti: vouch_jti.clone(),
            sub: req.subject_urn.clone(),
            kind: TokenKind::Vouch,
            purpose: Some(purpose),
            vch_iss: Some(subject_attest_iss),
            vch_sum: Some(subject_attest_hash),
            revokes: None,
            iat: now_epoch(),
            exp: Some(now_epoch() + 365 * 86400),
            body_type: None,
            body_cbor: None,
        };

        let vouch_token = Token::sign(vouch_payload, &admin_signing_key)
            .map_err(|e| ServiceError::Token(e.to_string()))?;
        let vouch_cbor = vouch_token
            .to_cbor()
            .map_err(|e| ServiceError::Token(e.to_string()))?;

        // **H-8 (security review)**: if the purpose is `dds:admin`,
        // promote the subject into `trusted_roots` and persist so the
        // new admin survives restart. This is the production path for
        // "adding a second admin via admin_vouch" that was called out
        // as missing. The capability gate earlier in this function
        // (bootstrap admin OR holder of `dds:admin-vouch:dds:admin`)
        // is what authorizes the promotion. The config is saved first: a
        // promotion that a restart undoes must not be reported as done.
        let promoted = requested_purpose == dds_core::token::purpose::ADMIN
            && self.trusted_roots.insert(req.subject_urn.clone());
        if promoted {
            self.promoted_roots.insert(req.subject_urn.clone());
        }
        let saved = if promoted {
            self.persist_trusted_roots()
        } else {
            Ok(())
        };
        if let Err(e) = saved.and_then(|()| self.admit_local_token(&vouch_token)) {
            if promoted {
                self.trusted_roots.remove(&req.subject_urn);
                self.promoted_roots.remove(&req.subject_urn);
                if let Err(undo) = self.persist_trusted_roots() {
                    tracing::warn!(error = %undo, "admin_vouch: config could not be rewritten during rollback");
                }
            }
            return Err(Refusal::error(
                RefusalCode::SetupNotSaved,
                "The approval was not completed: this machine could not save it. Nothing was \
                 changed. Free some disk space or correct the file permissions of the DDS folder, \
                 then approve again.",
                format!("admin_vouch rolled back: {e}"),
            ));
        }
        if promoted {
            tracing::info!(
                admin = %admin_urn,
                subject = %req.subject_urn,
                "admin_vouch promoted subject to trusted_roots"
            );
        }

        // Z-3 Phase A.1: admin vouches are policy-relevant events.
        self.emit_local_audit("admin.vouch", vouch_cbor.clone(), None);

        // Zeroize the admin signing key bytes.
        drop(admin_signing_key);

        tracing::info!(
            admin = %admin_urn,
            subject = %req.subject_urn,
            jti = %vouch_jti,
            "admin vouched for user"
        );

        Ok(AdminVouchResult {
            vouch_jti,
            subject_urn: req.subject_urn,
            admin_urn,
            token_cbor: vouch_cbor,
        })
    }

    /// Revoke the vouches THIS admin previously issued for a subject —
    /// the offboarding primitive for users and (via `dds:admin`
    /// purpose) sub-admins.
    ///
    /// Design constraints this leans on:
    /// - **H-1** (trust.rs): a Revoke is only accepted when revoker ==
    ///   issuer of the target token. Admin keys are the only persisted
    ///   signing keys on a node, and vouches are the only trust edges
    ///   admins issue — so "revoke my own vouches" is exactly the
    ///   maximal offboarding power the trust model permits. Vouches
    ///   issued by a DIFFERENT admin are returned in `foreign` so the
    ///   wizard can name who else must act.
    /// - The minted Revoke tokens replicate to peers under the
    ///   *existing* wire rules (peers already ingest Revoke tokens via
    ///   gossip + sync and re-check H-1 themselves), so offboarding
    ///   works against older nodes.
    /// - Sessions are stateless bearer tokens (≤24 h); revocation
    ///   blocks NEW session issuance (`purposes_for` skips revoked
    ///   vouches) but cannot recall already-issued sessions. Callers
    ///   must surface that window.
    ///
    /// Requires the same FIDO2 UV assertion ceremony as `admin_vouch`
    /// (AUDIT-2026-06-12 R2 applies equally: this mints durable trust
    /// material — negative trust material, but durable and gossiped).
    pub fn admin_revoke_vouch(
        &mut self,
        req: AdminRevokeVouchRequest,
    ) -> Result<AdminRevokeVouchResult, ServiceError> {
        // Fold in any admin promotions/demotions that arrived via
        // gossip/sync since the last admin ceremony on this node.
        self.reconcile_trusted_roots();

        let out = self.verify_assertion_as(
            true,
            &req.credential_id,
            &req.challenge_id,
            &req.client_data_hash,
            req.client_data_json.as_deref(),
            &req.authenticator_data,
            &req.signature,
        )?;
        if !out.user_verified {
            return Err(pin_required(
                "Removing an approval",
                "admin revoke-vouch requires a user-verified (UV) assertion: \
                 user_verified flag not set — presence-only (UP) is \
                 insufficient for privileged step-up",
            ));
        }
        let admin_urn = out.subject_urn;

        if !self.trusted_roots.contains(&admin_urn) {
            return Err(not_a_domain_admin(&admin_urn));
        }

        // The bootstrap admin is the domain's trust anchor: it holds no
        // vouch (admin_setup inserts it directly into trusted_roots), so
        // there is nothing to revoke — and allowing a "revoke everything
        // for the bootstrap admin" call to half-succeed would only
        // mislead operators into thinking the anchor was offboarded.
        if self
            .bootstrap_admin_urn
            .as_deref()
            .map(|b| b == req.subject_urn)
            .unwrap_or(false)
        {
            return Err(Refusal::error(
                RefusalCode::NothingToRevoke,
                "This is the first administrator of the domain. Their authority does not come \
                 from an approval, so there is nothing to remove and nothing was changed. To \
                 replace them, the domain has to be set up again.",
                "the bootstrap admin cannot be offboarded via revoke-vouch; \
                 its authority comes from trusted_roots, not from a vouch. \
                 Decommission or re-bootstrap the domain to rotate the anchor.",
            ));
        }

        // Snapshot the subject's live vouches and split them into ones
        // this admin issued (revocable here) vs. foreign ones.
        let (summaries, approvals) = {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            let summaries = g.vouch_summaries_for_subject(&req.subject_urn);
            if summaries.is_empty() && !g.knows_issuer(&req.subject_urn) {
                return Err(subject_not_found(format!(
                    "revoke-vouch: subject '{}' is not in the trust graph",
                    req.subject_urn
                )));
            }
            (summaries, self.approvals(&g, &req.subject_urn))
        };
        let purpose_matches = |p: &Option<String>| match req.purpose.as_deref() {
            Some(filter) => p.as_deref() == Some(filter),
            None => true,
        };
        let live: Vec<_> = summaries
            .into_iter()
            .filter(|s| !s.revoked && !s.expired && purpose_matches(&s.purpose))
            .collect();
        let (mine, foreign_raw): (Vec<_>, Vec<_>) =
            live.into_iter().partition(|s| s.issuer == admin_urn);
        // Only approvals another admin can and has to remove. What the
        // subject or a stranger signed gives nothing.
        let foreign: Vec<ForeignVouchInfo> = foreign_raw
            .into_iter()
            .filter(|s| approvals.iter().any(|a| a.jti == s.jti))
            .map(|s| ForeignVouchInfo {
                target_jti: s.jti,
                issuer: s.issuer,
                purpose: s.purpose,
            })
            .collect();
        if mine.is_empty() {
            return Err(self.nothing_to_revoke(&req, foreign));
        }

        let mut revoked = Vec::new();
        let mut revoke_tokens = Vec::new();
        let mut admin_vouch_revoked = false;

        let admin_signing_key = self.load_admin_key(&admin_urn)?;
        let admin_public_key = dds_core::crypto::PublicKeyBundle {
            scheme: dds_core::crypto::SchemeId::Ed25519,
            bytes: admin_signing_key.verifying_key().to_bytes().to_vec(),
        };
        for s in &mine {
            let revoke_jti = format!("revoke-{}", Uuid::new_v4().simple());
            let payload = TokenPayload {
                iss: admin_urn.clone(),
                iss_key: admin_public_key.clone(),
                jti: revoke_jti.clone(),
                sub: req.subject_urn.clone(),
                kind: TokenKind::Revoke,
                purpose: s.purpose.clone(),
                vch_iss: None,
                vch_sum: None,
                revokes: Some(s.jti.clone()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            };
            let token = Token::sign(payload, &admin_signing_key)
                .map_err(|e| ServiceError::Token(e.to_string()))?;
            let cbor = token
                .to_cbor()
                .map_err(|e| ServiceError::Token(e.to_string()))?;
            // Same graph→store sequence as the sync ingest path:
            // the graph enforces H-1, then the store persists the
            // token and the revocation mark.
            {
                let mut g = self
                    .trust_graph
                    .write()
                    .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
                g.add_token(token.clone())
                    .map_err(|e| ServiceError::Trust(format!("revoke rejected: {e}")))?;
            }
            self.store
                .put_token(&token)
                .map_err(|e| ServiceError::Store(e.to_string()))?;
            self.store
                .revoke(&s.jti)
                .map_err(|e| ServiceError::Store(e.to_string()))?;
            self.emit_local_audit("admin.revoke_vouch", cbor, None);
            if s.purpose.as_deref() == Some(dds_core::token::purpose::ADMIN) {
                admin_vouch_revoked = true;
            }
            revoked.push(RevokedVouchInfo {
                revoke_jti,
                target_jti: s.jti.clone(),
                purpose: s.purpose.clone(),
            });
            revoke_tokens.push(token);
        }
        drop(admin_signing_key);

        // Demote: a subject whose `dds:admin` vouch was just revoked must
        // not remain a local trusted root — UNLESS another admin's
        // `dds:admin` vouch for the subject is still live. Demoting on
        // *any* revoked admin-vouch (ignoring surviving co-vouches) would
        // drop a still-valid admin from trusted_roots + node.toml and
        // return demoted_from_trusted_roots=true incorrectly; it also
        // disagrees with the ingest-side (`reconcile_roots_after_token`,
        // node.rs) and reconcile paths, which both gate on a surviving
        // vouch. Delegate to the same reconcile so all three agree.
        let mut demoted = false;
        if admin_vouch_revoked {
            let was_root = self.trusted_roots.contains(&req.subject_urn);
            self.reconcile_trusted_roots();
            demoted = was_root && !self.trusted_roots.contains(&req.subject_urn);
        }
        let same_key_still_approved = self.same_key_still_approved(&req.subject_urn);

        tracing::info!(
            admin = %admin_urn,
            subject = %req.subject_urn,
            revoked = revoked.len(),
            foreign = foreign.len(),
            demoted,
            "admin revoked vouches for subject"
        );

        Ok(AdminRevokeVouchResult {
            subject_urn: req.subject_urn,
            admin_urn,
            revoked,
            foreign,
            demoted_from_trusted_roots: demoted,
            revoke_tokens,
            same_key_still_approved,
        })
    }

    /// The refusal for a revoke call that found nothing this admin may
    /// revoke. When somebody else's approvals are still live the person
    /// can still sign in, so name who has to act.
    fn nothing_to_revoke(
        &self,
        req: &AdminRevokeVouchRequest,
        foreign: Vec<ForeignVouchInfo>,
    ) -> ServiceError {
        let filter = match req.purpose.as_deref() {
            Some(p) => format!(" for '{p}'"),
            None => String::new(),
        };
        let detail = format!(
            "no active vouches found for subject '{}'{filter} — nothing to revoke \
             ({} issued by other admins)",
            req.subject_urn,
            foreign.len()
        );
        if foreign.is_empty() {
            return Refusal::error(
                RefusalCode::NothingToRevoke,
                format!(
                    "Nothing was removed: this person has no active approval{filter}. They may \
                     already have been offboarded."
                ),
                detail,
            );
        }
        let names: BTreeSet<String> = foreign
            .iter()
            .map(|f| self.display_name_or_urn(&f.issuer))
            .collect();
        let names = names.into_iter().collect::<Vec<_>>().join(", ");
        Refusal::with_facts(
            RefusalCode::NothingToRevoke,
            format!(
                "Nothing was removed: this person's approval{filter} was given by {names}, not by \
                 you, and still works. Ask them to remove it."
            ),
            detail,
            vec![("foreign", serde_json::json!(foreign))],
        )
    }

    /// The name people know `urn` by, or the URN when there is none.
    pub(crate) fn display_name_or_urn(&self, urn: &str) -> String {
        let Ok(g) = self.trust_graph.read() else {
            return urn.to_string();
        };
        g.tokens_issued_by(urn)
            .into_iter()
            .filter(|t| dds_domain::user_auth_attestation_is_self_issued(&t.payload))
            .find_map(|t| UserAuthAttestation::extract(&t.payload).ok().flatten())
            .map(|d| format!("{} ({urn})", d.user_display_name))
            .unwrap_or_else(|| urn.to_string())
    }

    /// Other enrollments of the keys `subject_urn` enrolled that can
    /// still sign in. Two can exist when the same key was registered on
    /// two machines before they had synchronised.
    fn same_key_still_approved(&self, subject_urn: &str) -> Vec<StillApproved> {
        let Ok(g) = self.trust_graph.read() else {
            return Vec::new();
        };
        let (own, others): (Vec<_>, Vec<_>) =
            live_user_enrolments(&g).partition(|(t, _)| t.payload.sub == subject_urn);
        others
            .into_iter()
            .filter(|(_, o)| {
                own.iter().any(|(_, m)| {
                    m.rp_id == o.rp_id && credential_ids_eq(&m.credential_id, &o.credential_id)
                })
            })
            .filter(|(t, _)| {
                g.attestation_is_vouched(&t.payload.sub, &t.payload_hash(), &self.trusted_roots)
            })
            .map(|(t, o)| StillApproved {
                subject_urn: t.payload.sub.clone(),
                display_name: o.user_display_name,
            })
            .collect()
    }

    /// Reconcile `trusted_roots` against the (replicated) trust graph
    /// so admin promotion and demotion work across nodes:
    ///
    /// - **Promote**: a subject holding a live `dds:admin` vouch issued
    ///   by a current root becomes a root here too. Before identity
    ///   tokens replicated, promotion only happened on the node where
    ///   the vouching ceremony ran; every other node needed a manual
    ///   `trusted_roots` config edit.
    /// - **Demote**: a *promoted* root (one that has a `dds:admin` vouch
    ///   in the graph **issued by a trusted root**, i.e. it was not
    ///   hand-added to config) is removed when it no longer has a live
    ///   `dds:admin` vouch **from a current trusted root** — the exact
    ///   inverse of the promotion rule. A `dds:admin` vouch signed by a
    ///   non-root is not evidence of promotion: any admitted peer can
    ///   mint one (single-node review 2026-10-13). This
    ///   makes demotion transitive: offboarding admin R also demotes the
    ///   sub-admin S that R promoted, because once R leaves the root set,
    ///   S's vouch-from-R stops counting. Burned roots are demoted
    ///   unconditionally.
    /// - Roots with NO `dds:admin` vouch in the graph at all are left
    ///   alone: they are config-managed (hand-edited node.toml or the
    ///   bootstrap admin), and the graph has no evidence to overrule the
    ///   operator.
    ///
    /// Iterates to a fixpoint so a single call fully cascades a
    /// multi-level demotion. Called lazily from the admin ceremonies, the
    /// admin/user listing surfaces, and session issuance — cheap (a
    /// handful of indexed graph lookups) and idempotent. Persists on change.
    pub fn reconcile_trusted_roots(&mut self) {
        let g = match self.trust_graph.read() {
            Ok(g) => g,
            Err(_) => return,
        };
        let changed_any = reconcile_roots_against_graph(
            &g,
            &mut self.trusted_roots,
            &mut self.promoted_roots,
            self.bootstrap_admin_urn.as_deref(),
        );
        drop(g);
        if changed_any {
            if let Err(e) = self.persist_trusted_roots() {
                tracing::warn!(error = %e, "reconcile: failed to persist trusted_roots (in-memory update still applies)");
            }
        }
    }

    /// **M-5 test hook.** Read the current in-memory root set so tests
    /// can compare the `LocalService` and swarm-task copies converge.
    #[doc(hidden)]
    pub fn trusted_roots_for_tests(&self) -> &BTreeSet<String> {
        &self.trusted_roots
    }

    /// List this node's trusted roots (admins) with display names and
    /// vouch status — the read surface for the console's admin page.
    pub fn list_admin_roots(
        &mut self,
    ) -> Result<(Vec<AdminRootInfo>, Option<String>), ServiceError> {
        self.reconcile_trusted_roots();
        let g = self
            .trust_graph
            .read()
            .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
        let mut roots = Vec::new();
        for urn in &self.trusted_roots {
            let display_name = g
                .attestations_iter()
                .find(|t| t.payload.sub == *urn)
                .and_then(|t| UserAuthAttestation::extract(&t.payload).ok().flatten())
                .map(|d| d.user_display_name);
            let has_active_admin_vouch = self.approvals(&g, urn).iter().any(|s| {
                !s.revoked
                    && !s.expired
                    && s.purpose.as_deref() == Some(dds_core::token::purpose::ADMIN)
            });
            roots.push(AdminRootInfo {
                urn: urn.clone(),
                is_bootstrap: self.bootstrap_admin_urn.as_deref() == Some(urn.as_str()),
                display_name,
                has_active_admin_vouch,
                expires_at: self.admin_expiry(&g, urn),
            });
        }
        Ok((roots, self.bootstrap_admin_urn.clone()))
    }

    // ---- admin key persistence ----

    /// Persist an admin's Ed25519 signing key encrypted with AES-256-GCM.
    ///
    /// **Wire format (security review M-22, L-10):**
    ///   - Version byte (`0x02`) | 12-byte IV | AES-256-GCM ciphertext+tag
    ///   - The wrap key is `SHA-256(node_signing_key || "admin-key-wrap")`
    ///   - **AAD = `admin_urn` bytes** so that swapping one admin's key blob
    ///     for another's fails the AEAD check (M-22 attack #2). Version 1
    ///     blobs (no AAD) are still readable on load for backward compat.
    ///
    /// File mode is set to `0o600` (Unix). The containing directory is set
    /// to `0o700`. Atomic write via tempfile + rename so a crash mid-write
    /// can't leave a torn blob.
    ///
    /// Plaintext key material is zeroized after use.
    ///
    /// **TODO(security)**: bind the wrap key to OS-bound storage (DPAPI
    /// on Windows, Keychain on macOS, TPM on Linux). Currently if the
    /// node key file is compromised on disk, all admin keys fall too —
    /// see M-22 in the security review for the deferred follow-up.
    fn store_admin_key(
        &self,
        admin_urn: &str,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<(), ServiceError> {
        const ADMIN_BLOB_VERSION: u8 = 0x02;

        let data_dir = self.data_dir.as_ref().ok_or_else(|| {
            ServiceError::Store("data_dir not set — cannot persist admin keys".to_string())
        })?;
        let dir = data_dir.join("admin_keys");
        std::fs::create_dir_all(&dir)
            .map_err(|e| ServiceError::Store(format!("create admin_keys dir: {e}")))?;
        // M-22 / L-4: tighten directory perms (Unix only — Windows uses
        // explicit ACLs on the parent ProgramData tree).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }

        let mut wrap_key = self.admin_wrap_key();
        // H-9: wrap plaintext in zeroize-on-drop wrapper before encrypt
        // so an early return can't leave secret bytes on the heap.
        let mut plaintext = signing_key.to_bytes();

        let mut iv = [0u8; 12];
        {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut iv);
        }

        use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
        let cipher = Aes256Gcm::new_from_slice(&wrap_key)
            .map_err(|e| ServiceError::Store(format!("AES key init: {e}")))?;
        let nonce = Nonce::from_slice(&iv);
        // M-22: bind ciphertext to admin_urn via AEAD AAD.
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_ref(),
                    aad: admin_urn.as_bytes(),
                },
            )
            .map_err(|e| {
                // Zeroize before returning the error.
                plaintext.zeroize();
                wrap_key.zeroize();
                ServiceError::Store(format!("AES encrypt: {e}"))
            })?;
        plaintext.zeroize();
        wrap_key.zeroize();

        let urn_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(admin_urn.as_bytes()))
        };
        let path = dir.join(format!("{urn_hash}.key"));
        let mut blob = Vec::with_capacity(1 + 12 + ciphertext.len());
        blob.push(ADMIN_BLOB_VERSION);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ciphertext);

        // L-3: atomic write — tempfile in same directory, then rename.
        let tmp = tempfile::NamedTempFile::new_in(&dir)
            .map_err(|e| ServiceError::Store(format!("admin key tempfile: {e}")))?;
        std::fs::write(tmp.path(), &blob)
            .map_err(|e| ServiceError::Store(format!("admin key tempfile write: {e}")))?;
        // **M-4 (pre-prod review 2026-07-24)** — extended from the
        // Unix-only chmod to the cross-platform helper. This blob is an
        // admin Ed25519 signing key; it normally sits inside the
        // MSI-hardened data dir, but the per-file DACL is the
        // defense-in-depth that covers non-MSI installs and files that
        // pre-date the data-dir hardening.
        crate::file_acl::restrict_to_owner(tmp.path());
        tmp.persist(&path)
            .map_err(|e| ServiceError::Store(format!("admin key persist: {e}")))?;
        crate::file_acl::restrict_to_owner(&path);

        tracing::debug!(path = %path.display(), "persisted admin signing key");
        Ok(())
    }

    /// Delete a key file written by an admin setup that did not complete.
    fn remove_admin_key(&self, admin_urn: &str) {
        use sha2::{Digest, Sha256};
        let Some(data_dir) = &self.data_dir else {
            return;
        };
        let name = format!("{}.key", hex::encode(Sha256::digest(admin_urn.as_bytes())));
        let path = data_dir.join("admin_keys").join(name);
        if let Err(e) = std::fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %path.display(), error = %e, "could not remove unused admin key");
            }
        }
    }

    /// Load an admin's Ed25519 signing key from encrypted storage.
    /// Supports legacy v1 blobs (no version byte, no AAD) and current
    /// v2 blobs (1-byte version `0x02`, AAD = admin_urn).
    fn load_admin_key(&self, admin_urn: &str) -> Result<ed25519_dalek::SigningKey, ServiceError> {
        let data_dir = self.data_dir.as_ref().ok_or_else(|| {
            ServiceError::Store("data_dir not set — cannot load admin keys".to_string())
        })?;
        let urn_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(admin_urn.as_bytes()))
        };
        let path = data_dir.join("admin_keys").join(format!("{urn_hash}.key"));
        let blob = std::fs::read(&path).map_err(|e| {
            let detail = format!("read admin key {}: {e}", path.display());
            if e.kind() != std::io::ErrorKind::NotFound {
                return ServiceError::Store(detail);
            }
            Refusal::error(
                RefusalCode::AdminKeyNotOnThisMachine,
                if cfg!(windows) {
                    "Your security key was accepted, but this machine does not hold your \
                     administrator signing key, so it cannot sign for you. Do this on the machine \
                     where you were set up as an administrator."
                } else {
                    "Your security key was accepted, but this machine does not hold your \
                     administrator signing key, so it cannot sign for you. Do this on the machine \
                     where you were set up as an administrator, or run 'sudo dds-user' here and \
                     choose 'Make THIS machine able to approve things'."
                },
                detail,
            )
        })?;

        use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
        let mut wrap_key = self.admin_wrap_key();
        let cipher = Aes256Gcm::new_from_slice(&wrap_key)
            .map_err(|e| ServiceError::Store(format!("AES key init: {e}")))?;

        // Try v2 (versioned, AEAD bound to admin_urn) first.
        let mut plaintext = if blob.first() == Some(&0x02) && blob.len() >= 1 + 12 + 16 {
            let iv = &blob[1..13];
            let ciphertext = &blob[13..];
            let nonce = Nonce::from_slice(iv);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad: admin_urn.as_bytes(),
                    },
                )
                .map_err(|e| ServiceError::Store(format!("AES decrypt admin key v2: {e}")))?
        } else if blob.len() >= 12 + 32 + 16 {
            // v1 legacy: no version byte, no AAD.
            tracing::warn!(
                path = %path.display(),
                "loading legacy v1 admin key blob (no AAD); will be re-wrapped on next admin_setup"
            );
            let iv = &blob[..12];
            let ciphertext = &blob[12..];
            let nonce = Nonce::from_slice(iv);
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| ServiceError::Store(format!("AES decrypt admin key v1: {e}")))?
        } else {
            wrap_key.zeroize();
            return Err(ServiceError::Store("admin key file too short".to_string()));
        };
        wrap_key.zeroize();

        if plaintext.len() != 32 {
            plaintext.zeroize();
            return Err(ServiceError::Store(format!(
                "decrypted admin key is {} bytes, expected 32",
                plaintext.len()
            )));
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&plaintext);
        plaintext.zeroize();
        let key = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
        key_bytes.zeroize();
        Ok(key)
    }

    /// Derive the AES-256 wrapping key for admin key storage from the
    /// node's own Ed25519 signing key.
    fn admin_wrap_key(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(self.node_identity.signing_key.to_bytes());
        hasher.update(b"admin-key-wrap");
        let result = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&result);
        key
    }

    /// Validate a session token issued by this node and extract its
    /// `SessionDocument` body for privileged localhost follow-on flows
    /// such as Windows account claim.
    ///
    /// **F3 (2026-09-07 security review)**: a session token is a bearer
    /// credential that outlives the grants it was minted from. Beyond the
    /// structural checks, the subject is re-evaluated against the *current*
    /// trust graph: a burned identity, or one whose vouches have since been
    /// revoked or expired, is refused even though the token itself is still
    /// unexpired. Staleness is therefore bounded by replication delay, not
    /// by the 24 h session cap.
    fn validate_local_session_token(
        &self,
        session_token_cbor: &[u8],
    ) -> Result<SessionDocument, ServiceError> {
        let token = Token::from_cbor(session_token_cbor)
            .map_err(|e| ServiceError::Token(format!("session token decode: {e}")))?;
        token
            .validate()
            .map_err(|e| ServiceError::Token(format!("session token validate: {e}")))?;

        let expected_issuer = self.node_identity.id.to_urn();
        if token.payload.iss != expected_issuer {
            return Err(ServiceError::Trust(format!(
                "session token issuer '{}' does not match local node '{}'",
                token.payload.iss, expected_issuer
            )));
        }

        if token.payload.purpose.as_deref() != Some("dds:session") {
            return Err(ServiceError::Token(
                "token is not a DDS session token".into(),
            ));
        }

        let session = SessionDocument::extract(&token.payload)
            .map_err(|e| ServiceError::Domain(format!("session token body: {e}")))?
            .ok_or_else(|| ServiceError::Domain("missing SessionDocument body".into()))?;

        if session.subject_urn != token.payload.sub {
            return Err(ServiceError::Token(
                "session token subject does not match embedded SessionDocument".into(),
            ));
        }

        // F3: live re-check of the subject's authorization.
        {
            let g = self
                .trust_graph
                .read()
                .map_err(|e| ServiceError::Trust(format!("trust_graph poisoned: {e}")))?;
            if g.is_burned(&session.subject_urn) {
                return Err(not_approved(format!(
                    "session subject '{}' has been burned; refusing",
                    session.subject_urn
                )));
            }
            if g.purposes_for(&session.subject_urn, &self.trusted_roots)
                .is_empty()
            {
                return Err(not_approved(format!(
                    "session subject '{}' no longer holds any active grant; refusing",
                    session.subject_urn
                )));
            }
        }

        Ok(session)
    }

    // ---- internal ----

    fn make_attest_payload(&self, ident: &Identity) -> TokenPayload {
        TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            // H-4 (security review): JTIs were `attest-<label>` —
            // deterministic. Two enrollments with the same label
            // collided, letting an attacker overwrite a legitimate
            // attestation in the trust graph and corrupt issuer-keyed
            // lookups. Suffix with a random UUID so JTIs are globally
            // unique. Prior to this, `dds-core::trust::add_token` also
            // silently overwrote duplicate JTIs; that has been
            // tightened to reject duplicates outright (`DuplicateJti`).
            jti: format!("attest-{}-{}", ident.id.label(), Uuid::new_v4().simple()),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: now_epoch(),
            exp: Some(now_epoch() + 365 * 86400),
            body_type: None,
            body_cbor: None,
        }
    }
}

/// The reasons a request is refused that the person at the keyboard can do
/// something about. Each one has a stable short code (what clients branch
/// on) and an HTTP status; both are part of the local API contract, so
/// they live next to each other here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    InvalidRequest,
    InvalidLabel,
    AlreadyEnrolled,
    UnknownPurpose,
    SubjectNotFound,
    NotADomainAdmin,
    ApprovalRightMissing,
    AdminKeyNotOnThisMachine,
    NothingToRevoke,
    PinRequired,
    AdminExists,
    NoAdminYet,
    SetupNotOpened,
    SetupNotSaved,
    NotApproved,
    ChallengeExpired,
    NoAccountPolicy,
    AccountPolicyConflict,
    PublisherNotAuthorized,
    UnknownField,
    EmptyPolicy,
    VersionNotNewer,
    RecordsUnreadable,
    NothingKnownYet,
}

impl RefusalCode {
    /// The value of `error` in the JSON body.
    pub fn as_str(self) -> &'static str {
        self.entry().0
    }

    /// The HTTP status the code is answered with.
    pub fn http_status(self) -> u16 {
        self.entry().1
    }

    fn entry(self) -> (&'static str, u16) {
        match self {
            RefusalCode::InvalidRequest => ("invalid_request", 400),
            RefusalCode::InvalidLabel => ("invalid_label", 400),
            RefusalCode::AlreadyEnrolled => ("already_enrolled", 409),
            RefusalCode::UnknownPurpose => ("unknown_purpose", 400),
            RefusalCode::SubjectNotFound => ("subject_not_found", 404),
            RefusalCode::NotADomainAdmin => ("not_a_domain_admin", 403),
            RefusalCode::ApprovalRightMissing => ("approval_right_missing", 403),
            RefusalCode::AdminKeyNotOnThisMachine => ("admin_key_not_on_this_machine", 409),
            RefusalCode::NothingToRevoke => ("nothing_to_revoke", 409),
            RefusalCode::PinRequired => ("pin_required", 401),
            RefusalCode::AdminExists => ("admin_exists", 409),
            RefusalCode::NoAdminYet => ("no_admin_yet", 409),
            RefusalCode::SetupNotOpened => ("setup_not_opened", 409),
            RefusalCode::SetupNotSaved => ("setup_not_saved", 500),
            RefusalCode::NotApproved => ("not_approved", 403),
            RefusalCode::ChallengeExpired => ("challenge_expired", 401),
            RefusalCode::NoAccountPolicy => ("no_account_policy", 403),
            RefusalCode::AccountPolicyConflict => ("account_policy_conflict", 409),
            RefusalCode::PublisherNotAuthorized => ("publisher_not_authorized", 403),
            RefusalCode::UnknownField => ("unknown_field", 400),
            RefusalCode::EmptyPolicy => ("empty_policy", 400),
            RefusalCode::VersionNotNewer => ("version_not_newer", 409),
            RefusalCode::RecordsUnreadable => ("records_unreadable", 503),
            RefusalCode::NothingKnownYet => ("nothing_known_yet", 503),
        }
    }
}

/// A refusal with the words for the person and, separately, the words for
/// the log.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub code: RefusalCode,
    /// Shown to people as is: what happened, then what to do next. Never
    /// carries internals (I/O errors, trust-graph contents).
    pub message: String,
    /// For the log and for tests only.
    pub detail: String,
    /// Extra machine-readable fields for the JSON body, e.g.
    /// `existing_urn`.
    pub facts: Vec<(&'static str, serde_json::Value)>,
}

impl Refusal {
    pub(crate) fn error(
        code: RefusalCode,
        message: impl Into<String>,
        detail: impl Into<String>,
    ) -> ServiceError {
        ServiceError::Refused(Box::new(Refusal {
            code,
            message: message.into(),
            detail: detail.into(),
            facts: Vec::new(),
        }))
    }

    pub(crate) fn with_facts(
        code: RefusalCode,
        message: impl Into<String>,
        detail: impl Into<String>,
        facts: Vec<(&'static str, serde_json::Value)>,
    ) -> ServiceError {
        ServiceError::Refused(Box::new(Refusal {
            code,
            message: message.into(),
            detail: detail.into(),
            facts,
        }))
    }
}

/// Service errors.
#[derive(Debug)]
pub enum ServiceError {
    Token(String),
    Domain(String),
    Store(String),
    Trust(String),
    Policy(String),
    Fido2(String),
    /// A refusal with a precise reason the caller may be told. The other
    /// variants are answered with a coarse code and their text only logged.
    Refused(Box<Refusal>),
}

impl ServiceError {
    /// The precise refusal code, when this error carries one.
    pub fn refusal_code(&self) -> Option<RefusalCode> {
        match self {
            ServiceError::Refused(r) => Some(r.code),
            _ => None,
        }
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::Token(e) => write!(f, "token error: {e}"),
            ServiceError::Domain(e) => write!(f, "domain error: {e}"),
            ServiceError::Store(e) => write!(f, "store error: {e}"),
            ServiceError::Trust(e) => write!(f, "trust error: {e}"),
            ServiceError::Policy(e) => write!(f, "policy error: {e}"),
            ServiceError::Fido2(e) => write!(f, "fido2 error: {e}"),
            ServiceError::Refused(r) => write!(f, "{}: {}", r.code.as_str(), r.detail),
        }
    }
}

impl std::error::Error for ServiceError {}

/// **B-4 (security review).** Collapse multiple `WindowsPolicyDocument`
/// attestations sharing the same `policy_id` to a single winner.
/// Winner: highest `version`; tiebreak latest `iat`; final tiebreak
/// lex-smallest `jti`. Output is sorted by `policy_id` for stable
/// agent ordering across polls.
fn supersede_windows_policies(items: Vec<ApplicableWindowsPolicy>) -> Vec<ApplicableWindowsPolicy> {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, ApplicableWindowsPolicy> = BTreeMap::new();
    for item in items {
        let key = item.document.policy_id.clone();
        match by_id.get(&key) {
            None => {
                by_id.insert(key, item);
            }
            Some(prev) => {
                let prev_v = prev.document.version;
                let cur_v = item.document.version;
                let take = match cur_v.cmp(&prev_v) {
                    core::cmp::Ordering::Greater => true,
                    core::cmp::Ordering::Less => false,
                    core::cmp::Ordering::Equal => match item.iat.cmp(&prev.iat) {
                        core::cmp::Ordering::Greater => true,
                        core::cmp::Ordering::Less => false,
                        core::cmp::Ordering::Equal => item.jti < prev.jti,
                    },
                };
                if take {
                    tracing::warn!(
                        policy_id = %key,
                        winning_jti = %item.jti,
                        winning_version = item.document.version,
                        loser_jti = %prev.jti,
                        loser_version = prev.document.version,
                        "B-4: superseding duplicate windows policy"
                    );
                    by_id.insert(key, item);
                } else {
                    tracing::warn!(
                        policy_id = %key,
                        winning_jti = %prev.jti,
                        winning_version = prev.document.version,
                        loser_jti = %item.jti,
                        loser_version = item.document.version,
                        "B-4: dropping duplicate windows policy"
                    );
                }
            }
        }
    }
    by_id.into_values().collect()
}

/// **B-4** macOS policy supersession — same rules as
/// [`supersede_windows_policies`].
fn supersede_macos_policies(items: Vec<ApplicableMacOsPolicy>) -> Vec<ApplicableMacOsPolicy> {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, ApplicableMacOsPolicy> = BTreeMap::new();
    for item in items {
        let key = item.document.policy_id.clone();
        match by_id.get(&key) {
            None => {
                by_id.insert(key, item);
            }
            Some(prev) => {
                let prev_v = prev.document.version;
                let cur_v = item.document.version;
                let take = match cur_v.cmp(&prev_v) {
                    core::cmp::Ordering::Greater => true,
                    core::cmp::Ordering::Less => false,
                    core::cmp::Ordering::Equal => match item.iat.cmp(&prev.iat) {
                        core::cmp::Ordering::Greater => true,
                        core::cmp::Ordering::Less => false,
                        core::cmp::Ordering::Equal => item.jti < prev.jti,
                    },
                };
                if take {
                    tracing::warn!(
                        policy_id = %key,
                        winning_jti = %item.jti,
                        loser_jti = %prev.jti,
                        "B-4: superseding duplicate macos policy"
                    );
                    by_id.insert(key, item);
                } else {
                    tracing::warn!(
                        policy_id = %key,
                        winning_jti = %prev.jti,
                        loser_jti = %item.jti,
                        "B-4: dropping duplicate macos policy"
                    );
                }
            }
        }
    }
    by_id.into_values().collect()
}

/// **B-4** Linux policy supersession — same rules as
/// [`supersede_windows_policies`].
fn supersede_linux_policies(items: Vec<ApplicableLinuxPolicy>) -> Vec<ApplicableLinuxPolicy> {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, ApplicableLinuxPolicy> = BTreeMap::new();
    for item in items {
        let key = item.document.policy_id.clone();
        match by_id.get(&key) {
            None => {
                by_id.insert(key, item);
            }
            Some(prev) => {
                let prev_v = prev.document.version;
                let cur_v = item.document.version;
                let take = match cur_v.cmp(&prev_v) {
                    core::cmp::Ordering::Greater => true,
                    core::cmp::Ordering::Less => false,
                    core::cmp::Ordering::Equal => match item.iat.cmp(&prev.iat) {
                        core::cmp::Ordering::Greater => true,
                        core::cmp::Ordering::Less => false,
                        core::cmp::Ordering::Equal => item.jti < prev.jti,
                    },
                };
                if take {
                    tracing::warn!(
                        policy_id = %key,
                        winning_jti = %item.jti,
                        loser_jti = %prev.jti,
                        "B-4: superseding duplicate linux policy"
                    );
                    by_id.insert(key, item);
                } else {
                    tracing::warn!(
                        policy_id = %key,
                        winning_jti = %prev.jti,
                        loser_jti = %item.jti,
                        "B-4: dropping duplicate linux policy"
                    );
                }
            }
        }
    }
    by_id.into_values().collect()
}

/// **B-4** software supersession. Software `version` is a free-form
/// string, so we order by signing timestamp `iat` (latest wins) with a
/// final lex-smallest-`jti` tiebreaker.
fn supersede_software(items: Vec<ApplicableSoftware>) -> Vec<ApplicableSoftware> {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, ApplicableSoftware> = BTreeMap::new();
    for item in items {
        let key = item.document.package_id.clone();
        match by_id.get(&key) {
            None => {
                by_id.insert(key, item);
            }
            Some(prev) => {
                let take = match item.iat.cmp(&prev.iat) {
                    core::cmp::Ordering::Greater => true,
                    core::cmp::Ordering::Less => false,
                    core::cmp::Ordering::Equal => item.jti < prev.jti,
                };
                if take {
                    tracing::warn!(
                        package_id = %key,
                        winning_jti = %item.jti,
                        loser_jti = %prev.jti,
                        "B-4: superseding duplicate software assignment"
                    );
                    by_id.insert(key, item);
                }
            }
        }
    }
    by_id.into_values().collect()
}

/// What a document published through the local API is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyPlatform {
    Windows,
    MacOs,
    Linux,
    /// A `SoftwareAssignment`, which is not tied to one operating system.
    Software,
}

impl PolicyPlatform {
    pub const ALL: [PolicyPlatform; 4] = [
        PolicyPlatform::Windows,
        PolicyPlatform::MacOs,
        PolicyPlatform::Linux,
        PolicyPlatform::Software,
    ];

    /// The word used in the API and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyPlatform::Windows => "windows",
            PolicyPlatform::MacOs => "macos",
            PolicyPlatform::Linux => "linux",
            PolicyPlatform::Software => "software",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
    }

    /// The capability a publisher of this kind of document needs (C-3).
    pub fn purpose(self) -> &'static str {
        use dds_core::token::purpose;
        match self {
            PolicyPlatform::Windows => purpose::POLICY_PUBLISHER_WINDOWS,
            PolicyPlatform::MacOs => purpose::POLICY_PUBLISHER_MACOS,
            PolicyPlatform::Linux => purpose::POLICY_PUBLISHER_LINUX,
            PolicyPlatform::Software => purpose::SOFTWARE_PUBLISHER,
        }
    }

    fn body_type(self) -> &'static str {
        match self {
            PolicyPlatform::Windows => WindowsPolicyDocument::BODY_TYPE,
            PolicyPlatform::MacOs => MacOsPolicyDocument::BODY_TYPE,
            PolicyPlatform::Linux => LinuxPolicyDocument::BODY_TYPE,
            PolicyPlatform::Software => SoftwareAssignment::BODY_TYPE,
        }
    }

    pub fn for_purpose(purpose: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.purpose() == purpose)
    }

    /// Whether a machine that reported `os` could be running the agent
    /// that reads this kind of document. The value is free text, so an
    /// unrecognised one counts.
    fn may_run_on(self, os: &str) -> bool {
        let os = os.to_ascii_lowercase();
        let is_mac = os.contains("mac") || os.contains("darwin");
        let is_windows = os.contains("windows") && !is_mac;
        let is_linux = names_linux(&os);
        match self {
            PolicyPlatform::Windows => !is_mac && !is_linux,
            PolicyPlatform::MacOs => !is_windows && !is_linux,
            PolicyPlatform::Linux => !is_mac && !is_windows,
            PolicyPlatform::Software => true,
        }
    }
}

/// The IDs of the rows in `store` that hold no token this build can use.
pub fn unreadable_rows<S: TokenStore>(store: &S) -> StoreResult<Vec<String>> {
    let mut out = store.list_tokens(None)?;
    out.retain(|jti| match store.get_token(jti) {
        Ok(token) => token
            .validate_shape()
            .and_then(|()| token.verify_signature())
            .and_then(|()| token.verify_issuer_binding())
            .is_err(),
        Err(e) => !matches!(e, StoreError::NotFound(_)),
    });
    Ok(out)
}

/// Whether the stored token `jti`, which could not be read before, still
/// plays no part in the trust graph. It does again once another machine
/// has sent it, and the pruner or an expiry may have removed it since.
pub(crate) fn is_unreadable<S: TokenStore>(store: &S, g: &TrustGraph, jti: &str) -> bool {
    match store.get_token(jti) {
        Ok(token) => match token.payload.kind {
            TokenKind::Attest | TokenKind::Vouch => !g.holds_token(&token),
            TokenKind::Revoke | TokenKind::Burn => false,
        },
        Err(StoreError::NotFound(_)) => false,
        Err(_) => true,
    }
}

/// Whether the free-text `os` of an enrolled machine is a Linux.
pub(crate) fn names_linux(os: &str) -> bool {
    let os = os.to_ascii_lowercase();
    ["linux", "ubuntu", "debian", "fedora", "alpine", "rhel"]
        .iter()
        .any(|n| os.contains(n))
}

/// A content cannot be published after its token was signed. A later date
/// would let its publisher win over every other policy for good.
fn not_after(published_at: &mut Option<u64>, iat: u64) {
    *published_at = published_at.map(|at| at.min(iat));
}

/// See [`LocalService::current_policy`].
#[derive(Debug, Clone)]
pub struct CurrentPolicy {
    pub jti: String,
    pub issuer_urn: String,
    /// When the token was signed.
    pub iat: u64,
    /// When this content was published: earlier than `iat` after a renewal.
    pub published_at: u64,
    /// When machines stop honouring it: its signature or its publisher's
    /// permission runs out.
    pub expires_at: Option<u64>,
    /// A number for policies, a free-form string for software.
    pub version: serde_json::Value,
    pub enforcement: Enforcement,
    /// Without `published_at`, which its author did not write.
    pub document: serde_json::Value,
}

impl CurrentPolicy {
    /// Whether signing the same document again is not pointless: this one
    /// runs out soon, and one signed now by a node whose permission ends at
    /// `publishing_ends` would last longer.
    pub fn worth_renewing(&self, publishing_ends: Option<u64>) -> bool {
        const DAY: u64 = 86_400;
        runs_out_soon(self.expires_at)
            && self
                .expires_at
                .is_some_and(|now| publishing_ends.is_none_or(|then| then > now + DAY))
    }
}

/// How far ahead the status report warns about something running out. From
/// then on it can be renewed by making it again.
const EXPIRY_WARNING_SECS: u64 = 60 * 86_400;

pub(crate) fn runs_out_soon(exp: Option<u64>) -> bool {
    exp.is_some_and(|exp| exp <= now_epoch() + EXPIRY_WARNING_SECS)
}

/// Entries in one audit page when the client continues with `after` but
/// names no limit, and the most it may ask for.
pub const AUDIT_PAGE_DEFAULT: usize = 1000;
pub const AUDIT_PAGE_MAX: usize = 5000;

/// Longest accepted enrollment label. The shipped enrollment scripts use
/// the machine's host name, which may be a full DNS name.
const MAX_LABEL_LEN: usize = 253;

/// Longest accepted display name or host name.
const MAX_NAME_LEN: usize = 256;

const NO_ACCESS_RULES_REASON: &str = "This node has no access rules configured, so this check \
     cannot tell you anything. To see who can sign in, run: dds cp enrolled-users";

const SIGN_IN_NEEDS_PIN: &str = "This computer needs your PIN or fingerprint, not only a touch. \
     Set a PIN on your security key if it has none, then sign in again.";

/// What to select from the audit log; see [`LocalService::audit_page`].
#[derive(Debug, Default)]
pub struct AuditQuery<'a> {
    pub action: Option<&'a str>,
    /// Entries at or after this Unix time.
    pub since: Option<u64>,
    /// Entries that follow the one with this chain hash (hex). An empty
    /// string means "from the first entry".
    pub after: Option<&'a str>,
    pub limit: Option<usize>,
}

/// One page of the audit log and the length of the whole log.
#[derive(Debug)]
pub struct AuditPage {
    pub entries: Vec<AuditLogEntry>,
    pub chain_length: usize,
}

/// `dds replication-test` registers throwaway devices with the host name of
/// the machine it runs on.
pub(crate) fn is_replication_test(device_id: &str, tags: &[String]) -> bool {
    device_id.starts_with("repltest-") || tags.iter().any(|t| t == "replication-test")
}

fn short_host(name: &str) -> String {
    let short = name.split('.').next().unwrap_or_default();
    short.to_ascii_lowercase()
}

/// Whether `given`, from a registration, is the name of the machine `own`.
pub(crate) fn same_host(own: &str, given: &str) -> bool {
    let (own, given) = (short_host(own), short_host(given));
    // Windows scripts send %COMPUTERNAME%, which is cut to 15 characters.
    own == given || (given.len() == 15 && own.starts_with(&given))
}

/// Identities created on this machine. Everything else in the graph looks
/// the same on every node, so without this record a node can neither say
/// which listed device it is nor tell its own pending enrollments from ones
/// a peer published.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct LocalIdentities {
    #[serde(default)]
    device_urn: Option<String>,
    #[serde(default)]
    user_urns: BTreeSet<String>,
}

impl LocalIdentities {
    const FILE_NAME: &'static str = "local_identities.json";

    fn load(dir: &std::path::Path) -> Self {
        let path = dir.join(Self::FILE_NAME);
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                tracing::warn!(path = %path.display(), error = %e, "ignoring unreadable record of local identities");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    fn save(&self, dir: &std::path::Path) -> std::io::Result<()> {
        let tmp = tempfile::NamedTempFile::new_in(dir)?;
        std::fs::write(tmp.path(), serde_json::to_vec_pretty(self)?)?;
        crate::file_acl::restrict_to_owner(tmp.path());
        tmp.persist(dir.join(Self::FILE_NAME))
            .map_err(|e| e.error)?;
        Ok(())
    }
}

/// See [`LocalService::enrolment_of_key`].
#[derive(Debug)]
struct ExistingEnrolment {
    urn: String,
    display_name: String,
    enrolled_at: u64,
    approved: bool,
}

impl ExistingEnrolment {
    fn into_refusal(self) -> ServiceError {
        let state = if self.approved {
            "approved"
        } else {
            "waiting for approval"
        };
        Refusal::with_facts(
            RefusalCode::AlreadyEnrolled,
            format!(
                "This security key is already registered as '{}' (since {}, {state}). Use that \
                 entry, or offboard it first. Nothing was registered.",
                self.display_name,
                utc_date(self.enrolled_at)
            ),
            format!("credential is already enrolled as {}", self.urn),
            vec![("existing_urn", self.urn.into())],
        )
    }
}

/// The command an administrator runs to let `subject_urn` publish. It is
/// shown to people and must work when pasted.
fn grant_command(subject_urn: &str, purpose: &str) -> String {
    if cfg!(windows) {
        format!("dds-enroll-user.exe --vouch --subject-urn {subject_urn} --purpose {purpose}")
    } else {
        format!("sudo dds-fido2 vouch --subject-urn {subject_urn} --purpose {purpose}")
    }
}

/// The enrollment label becomes part of the identity's URN, where
/// whitespace or an empty value produces an identity no node can read back.
fn validate_label(label: &str) -> Result<(), ServiceError> {
    let ok = !label.is_empty()
        && label.len() <= MAX_LABEL_LEN
        && !label.chars().any(|c| c.is_whitespace() || can_forge(c));
    if ok {
        return Ok(());
    }
    Err(Refusal::error(
        RefusalCode::InvalidLabel,
        format!(
            "The short name (label) must be 1 to {MAX_LABEL_LEN} characters without spaces, for \
             example 'jane-smith'. Nothing was registered."
        ),
        format!("invalid enrollment label {label:?}"),
    ))
}

/// `field` is the JSON key, `what` says in plain words what belongs there.
fn validate_name(field: &str, what: &str, value: &str) -> Result<(), ServiceError> {
    let ok = !value.trim().is_empty()
        && value.chars().count() <= MAX_NAME_LEN
        && !value.chars().any(can_forge);
    if ok {
        return Ok(());
    }
    Err(Refusal::error(
        RefusalCode::InvalidRequest,
        format!(
            "{field} must be {what}: 1 to {MAX_NAME_LEN} characters without line breaks. Nothing \
             was registered."
        ),
        format!("invalid {field} {value:?}"),
    ))
}

/// Refuse a purpose nobody acts on. Any granted purpose lets the subject
/// sign in, so a misspelled one is a silent half-approval.
fn validate_purpose(purpose: &str) -> Result<(), ServiceError> {
    use dds_core::token::purpose as p;
    if p::is_grantable(purpose) {
        return Ok(());
    }
    let refuse = |message: String| {
        Err(Refusal::error(
            RefusalCode::UnknownPurpose,
            message,
            format!("refusing to vouch for purpose {purpose:?}"),
        ))
    };
    if purpose.trim().is_empty() {
        return refuse(format!(
            "The purpose is empty. To let somebody sign in, use '{}'. Nothing was approved.",
            p::SESSION
        ));
    }
    let suggestion = match purpose.strip_prefix(p::ADMIN_VOUCH_PREFIX) {
        Some(inner) => did_you_mean(inner.trim(), p::KNOWN.iter().copied())
            .map(|s| format!("{}{s}", p::ADMIN_VOUCH_PREFIX)),
        None => did_you_mean(purpose.trim(), p::KNOWN.iter().copied()).map(str::to_string),
    };
    let shown: String = purpose.chars().take(80).collect();
    refuse(match suggestion {
        Some(s) => {
            format!("Unknown purpose '{shown}'. Did you mean '{s}'? Nothing was approved.")
        }
        None => format!(
            "Unknown purpose '{shown}'. Known purposes: {}. Nothing was approved.",
            p::KNOWN.join(", ")
        ),
    })
}

/// The candidate a mistyped word was most likely meant to be, if any is
/// close enough to suggest.
pub(crate) fn did_you_mean<'a>(
    typed: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let typed = typed.to_lowercase();
    candidates
        .into_iter()
        .map(|c| (edit_distance(&typed, &c.to_lowercase()), c))
        .min_by_key(|(d, _)| *d)
        .filter(|(d, c)| *d <= 2.max(c.chars().count() / 4))
        .map(|(_, c)| c)
}

/// Levenshtein distance.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == *cb { diagonal } else { diagonal + 1 };
            diagonal = row[j + 1];
            row[j + 1] = cost.min(row[j] + 1).min(row[j + 1] + 1);
        }
    }
    row[b.len()]
}

/// A key that verified but has no live approval. Offboarded and never
/// approved look the same to the person: somebody has to approve them.
fn not_approved(detail: impl Into<String>) -> ServiceError {
    Refusal::error(
        RefusalCode::NotApproved,
        "Your security key is registered, but it is not approved for sign-in, or the approval was \
         removed. Ask your administrator to approve you, wait a minute, then try again.",
        detail,
    )
}

/// `action` starts the sentence, e.g. "Approving".
fn pin_required(action: &str, detail: &str) -> ServiceError {
    Refusal::error(
        RefusalCode::PinRequired,
        format!(
            "{action} needs your PIN or fingerprint, not only a touch. Set a PIN on your security \
             key if it has none, then try again."
        ),
        detail,
    )
}

fn not_a_domain_admin(urn: &str) -> ServiceError {
    Refusal::error(
        RefusalCode::NotADomainAdmin,
        "This security key belongs to somebody this machine does not trust as an administrator. \
         Use an administrator's key. If this is a new administrator, an existing one has to \
         approve them as an administrator first.",
        format!("identity '{urn}' is not a trusted root"),
    )
}

fn subject_not_found(detail: impl Into<String>) -> ServiceError {
    Refusal::error(
        RefusalCode::SubjectNotFound,
        "No registered person or machine has this ID on this machine. Check the ID, or wait up to \
         60 seconds if they were just registered on another machine.",
        detail,
    )
}

/// Sort a failed challenge lookup into "took too long" and a real fault.
/// An unknown id is an old one: ids are random, single-use, and removed
/// when they expire.
fn challenge_error(context: &str, e: StoreError) -> ServiceError {
    let expired = match &e {
        StoreError::NotFound(_) => true,
        // The stores report an expired row through their I/O variant.
        StoreError::Io(text) => text.contains("has expired"),
        _ => false,
    };
    if expired {
        Refusal::error(
            RefusalCode::ChallengeExpired,
            "That took too long, so the request is no longer valid. Start again and touch your \
             security key when asked.",
            format!("{context}: {e}"),
        )
    } else {
        ServiceError::Store(format!("{context}: {e}"))
    }
}

fn is_revoked_or_burned(g: &TrustGraph, token: &Token) -> bool {
    g.is_revoked(&token.payload.jti) || g.is_burned(&token.payload.iss)
}

/// Every user enrollment that is neither revoked, burned nor expired, and
/// that the user issued themselves (F1).
fn live_user_enrolments(
    g: &TrustGraph,
) -> impl Iterator<Item = (&Token, UserAuthAttestation)> + '_ {
    let now = now_epoch();
    g.attestations_iter()
        .filter(move |t| t.payload.exp.is_none_or(|exp| now <= exp))
        .filter(|t| !is_revoked_or_burned(g, t))
        .filter(|t| dds_domain::user_auth_attestation_is_self_issued(&t.payload))
        .filter_map(|t| match UserAuthAttestation::extract(&t.payload) {
            Ok(Some(doc)) => Some((t, doc)),
            _ => None,
        })
}

/// A vouch of an administrator for themselves, pinned to `registration`.
fn sign_self_vouch(
    registration: &Token,
    key: &ed25519_dalek::SigningKey,
    purpose: String,
) -> Result<Token, ServiceError> {
    let urn = registration.payload.sub.clone();
    let payload = TokenPayload {
        iss: urn.clone(),
        iss_key: registration.payload.iss_key.clone(),
        jti: format!("vouch-{}", Uuid::new_v4().simple()),
        sub: urn.clone(),
        kind: TokenKind::Vouch,
        purpose: Some(purpose),
        vch_iss: Some(urn),
        vch_sum: Some(registration.payload_hash()),
        revokes: None,
        iat: now_epoch(),
        exp: Some(now_epoch() + 365 * 86400),
        body_type: None,
        body_cbor: None,
    };
    Token::sign(payload, key).map_err(|e| ServiceError::Token(e.to_string()))
}

/// When an approval stops to count: it ends itself, and it ends with the
/// registration it was given for. A `dds:admin` approval keeps its subject
/// a trusted root until it ends itself.
fn approval_ends(g: &TrustGraph, vouch: &Token) -> Option<u64> {
    let end = vouch.payload.exp?;
    if vouch.payload.purpose.as_deref() == Some(dds_core::token::purpose::ADMIN) {
        return Some(end);
    }
    let pinned = vouch.payload.vch_sum.as_deref();
    let registration = vouch.payload.vch_iss.as_deref().and_then(|urn| {
        g.tokens_issued_by(urn)
            .into_iter()
            .find(|t| Some(t.payload_hash().as_str()) == pinned)
    });
    Some(
        registration
            .and_then(|r| r.payload.exp)
            .map_or(end, |r| end.min(r)),
    )
}

/// Expiry of the longest-lived attestation `urn` issued about itself:
/// `None` when there is no live one, `Some(None)` when one never expires.
fn live_attestation_expiry(g: &TrustGraph, urn: &str) -> Option<Option<u64>> {
    let now = now_epoch();
    g.tokens_issued_by(urn)
        .into_iter()
        .filter(|t| {
            t.payload.kind == TokenKind::Attest
                && t.payload.sub == urn
                && !is_revoked_or_burned(g, t)
                && t.payload.exp.is_none_or(|exp| now <= exp)
        })
        .map(|t| t.payload.exp)
        // `None` never expires, so it outlives every date.
        .max_by_key(|exp| exp.unwrap_or(u64::MAX))
}

/// How many of `expiries` fall between `now` and `soon`, and the first.
fn count_expiring(
    expiries: impl Iterator<Item = u64>,
    now: u64,
    soon: u64,
) -> Option<(usize, u64)> {
    expiries
        .filter(|exp| *exp >= now && *exp <= soon)
        .fold(None, |acc, exp| match acc {
            None => Some((1, exp)),
            Some((n, first)) => Some((n + 1, exp.min(first))),
        })
}

fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub(crate) use dds_domain::local_node::utc_date;

pub(crate) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn rand_u64() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    RandomState::new().build_hasher().finish()
}

/// **A-1 step-3 (security review)**: validate the raw
/// `clientDataJSON` from a MakeCredential response, mirroring M-12's
/// assertion-side check. When `cdj_bytes` is `None`, the legacy
/// "no clientDataJSON" path runs (caller still validates the
/// rp-id-hash via `verify_attestation`). When `Some`:
///
/// 1. Bind the supplied JSON to the signed `client_data_hash` via
///    SHA-256 — otherwise an attacker could present unrelated bytes
///    that happen to parse with valid fields.
/// 2. Parse the JSON and enforce per WebAuthn §7.1 steps 8–11:
///    - `type == "webauthn.create"` (assertion path enforces
///      `"webauthn.get"` instead).
///    - `origin == "https://<rp_id>"`.
///    - `crossOrigin != true`.
///    - When `expected_challenge` is supplied, the cdj `challenge`
///      field decodes (base64url, padded or unpadded) to those exact
///      bytes — closing the §7.1 step 9 gap that previously needed
///      the `/v1/enroll/challenge` endpoint to land. The caller is
///      responsible for atomically consuming the challenge from the
///      server-side store before passing the bytes in.
fn verify_enrollment_client_data(
    cdj_bytes: Option<&[u8]>,
    client_data_hash: &[u8],
    rp_id: &str,
    expected_challenge: Option<&[u8]>,
) -> Result<(), ServiceError> {
    use sha2::{Digest, Sha256};

    let Some(cdj_bytes) = cdj_bytes else {
        // No clientDataJSON supplied. If the caller went to the
        // trouble of consuming a server challenge but didn't include
        // the JSON, refuse — silently dropping the binding would let
        // a buggy client bypass the freshness check it requested.
        if expected_challenge.is_some() {
            return Err(ServiceError::Fido2(
                "challenge_id supplied without clientDataJSON; cannot verify cdj.challenge".into(),
            ));
        }
        return Ok(());
    };

    // 1. Bind clientDataJSON to the signed hash.
    let cdj_hash = Sha256::digest(cdj_bytes);
    if cdj_hash.as_slice() != client_data_hash {
        return Err(ServiceError::Fido2(
            "client_data_hash does not match SHA-256 of supplied clientDataJSON".into(),
        ));
    }

    // 2. Parse and validate fields.
    let cdj: serde_json::Value = serde_json::from_slice(cdj_bytes)
        .map_err(|e| ServiceError::Fido2(format!("clientDataJSON is not valid JSON: {e}")))?;

    // §7.1 step 8: type must be "webauthn.create".
    let ty = cdj
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ServiceError::Fido2("clientDataJSON missing type field".into()))?;
    if ty != "webauthn.create" {
        return Err(ServiceError::Fido2(format!(
            "clientDataJSON type is {ty:?}, expected \"webauthn.create\""
        )));
    }

    // §7.1 step 9: when a server-issued challenge is supplied, the
    // cdj challenge field must match it byte-for-byte. Same lenient
    // base64url decoder as the assertion side (some JS stacks emit
    // base64url-with-pad).
    if let Some(expected_bytes) = expected_challenge {
        let ch = cdj
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Fido2("clientDataJSON missing challenge field".into()))?;
        let ch_raw = decode_b64url_any(ch).ok_or_else(|| {
            ServiceError::Fido2("clientDataJSON challenge field is not valid base64url".into())
        })?;
        if ch_raw != expected_bytes {
            return Err(ServiceError::Fido2(
                "clientDataJSON challenge does not match server-issued enrollment challenge".into(),
            ));
        }
    }

    // §7.1 step 10: origin must be https://<rp_id>.
    let expected_origin = format!("https://{rp_id}");
    let origin = cdj
        .get("origin")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ServiceError::Fido2("clientDataJSON missing origin field".into()))?;
    if origin != expected_origin {
        return Err(ServiceError::Fido2(format!(
            "clientDataJSON origin is {origin:?}, expected {expected_origin:?}"
        )));
    }

    // Reject mixed-origin / cross-origin enrollment we do not support.
    if cdj
        .get("crossOrigin")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Err(ServiceError::Fido2(
            "clientDataJSON.crossOrigin is true; cross-origin enrollment is refused".into(),
        ));
    }

    Ok(())
}

/// **M-12 (security review)**: decode a WebAuthn `challenge` field
/// into raw bytes, accepting both base64url-no-pad (per spec) and
/// base64url-with-pad (some JS stacks), but rejecting standard
/// base64 — a WebAuthn client MUST emit base64url here, and
/// accepting `+/` alphabet would hide a client bug.
fn decode_b64url_any(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .ok()
}

/// Parse a FIDO2 AAGUID from a configuration string. Accepts the
/// canonical UUID layout (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`,
/// 36 chars) and the bare 32-char hex form. Case-insensitive.
/// Returns `None` for any other input.
fn parse_aaguid(raw: &str) -> Option<[u8; 16]> {
    let stripped: String = raw.chars().filter(|c| *c != '-').collect();
    if stripped.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = stripped.as_bytes()[i * 2];
        let lo = stripped.as_bytes()[i * 2 + 1];
        let nibble = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        *byte = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(out)
}

/// Parse a PEM blob into a list of DER-encoded X.509 certificates.
/// Tolerates Unix or Windows newlines, optional whitespace around
/// blocks, multiple concatenated `-----BEGIN CERTIFICATE-----` blocks
/// in one file, and other PEM types interleaved (only `CERTIFICATE`
/// blocks are returned). Returns an empty vec when no CERTIFICATE
/// blocks are present, leaving the caller to decide whether that is
/// an error.
fn parse_pem_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not UTF-8 PEM: {e}"))?;
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start..];
        let body_start = rest
            .find('\n')
            .ok_or_else(|| "PEM header not newline-terminated".to_string())?
            + 1;
        let end = rest
            .find("-----END CERTIFICATE-----")
            .ok_or_else(|| "PEM block missing END line".to_string())?;
        let body = &rest[body_start..end];
        let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .map_err(|e| format!("PEM base64: {e}"))?;
        out.push(der);
        rest = &rest[end + "-----END CERTIFICATE-----".len()..];
    }
    Ok(out)
}

/// Format a 16-byte AAGUID as a canonical UUID string. Used in
/// log/error messages so operators see the same string they put in
/// `fido2_allowed_aaguids`.
fn format_aaguid(bytes: &[u8; 16]) -> String {
    let hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            s.push_str(&format!("{byte:02x}"));
        }
        s
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(&bytes[0..4]),
        hex(&bytes[4..6]),
        hex(&bytes[6..8]),
        hex(&bytes[8..10]),
        hex(&bytes[10..16]),
    )
}

/// **L-13 (security review)**: compare two credential-id strings by
/// decoding both to raw bytes first (accepting standard base64 OR
/// base64url, with or without padding) and comparing the bytes.
/// Falls back to string equality if neither decode succeeds, which
/// matches the prior behaviour for opaque/raw inputs.
fn credential_ids_eq(a: &str, b: &str) -> bool {
    let decode = |s: &str| -> Option<Vec<u8>> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            .ok()
    };
    match (decode(a), decode(b)) {
        (Some(da), Some(db)) => da == db,
        _ => a == b,
    }
}

/// **AUDIT-2026-06-11 #9** — canonical, encoding-independent key for the
/// per-credential sign-count store. Credential *lookup* matches by decoded
/// bytes (`credential_ids_eq`), so the sign-count replay check must key on a
/// representation that is identical across base64 encodings. Keying on the raw
/// request string let an attacker re-encode the same credential id (url-safe
/// vs standard, padded vs not) so `bump_sign_count` saw a brand-new key and
/// the cloned-authenticator / replay detection (L-18) was bypassed. Decoded
/// bytes are hex-encoded; a value that is not base64 at all falls back to
/// itself.
fn canonical_credential_key(credential_id: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(credential_id)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(credential_id))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(credential_id))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(credential_id))
        .map(hex::encode)
        .unwrap_or_else(|_| credential_id.to_string())
}

/// Find the device's `tags` + `org_unit` by walking the trust graph
/// for an attestation token where:
/// - issuer == device_urn (the device self-attested), AND
/// - body_type == `dds:device-join`
///
/// Returns `(tags, org_unit)`. If the device has no
/// `DeviceJoinDocument` on this node, both come back empty/None — the
/// device can still be targeted by `identity_urns` but not by tags or
/// org units.
fn device_targeting_facts(g: &TrustGraph, device_urn: &str) -> (Vec<String>, Option<String>) {
    for token in g.attestations_iter() {
        if token.payload.iss != device_urn {
            continue;
        }
        if let Ok(Some(d)) = DeviceJoinDocument::extract(&token.payload) {
            return (d.tags, d.org_unit);
        }
    }
    (Vec::new(), None)
}

/// **M-5 (pre-prod review 2026-07-24)** — the trusted-root reconcile
/// rules, factored out so the two independent copies of `trusted_roots`
/// cannot drift apart.
///
/// Before this existed, [`LocalService::reconcile_trusted_roots`] ran a
/// full eligibility recomputation (expiry-aware, transitive, burn-aware)
/// while the swarm task's copy in `DdsNode::reconcile_roots_after_token`
/// demoted **only** on an explicit `Revoke` token. Since every
/// `dds:admin` vouch carries a finite (1-year) expiry, a delegated
/// sub-admin whose promoting vouch simply *lapsed* stayed a fully
/// authoritative trust root on the swarm ingest gate until the process
/// restarted — expiry-based de-authorization silently failed on exactly
/// the path that gates C-3 publisher capability. Both callers now run
/// this same function.
///
/// Rules (unchanged in substance):
///
/// - **Promote**: a subject holding a live `dds:admin` vouch issued by a
///   current root becomes a root.
/// - **Demote**: a *promoted* root (one with a `dds:admin` vouch in the
///   graph) is removed once it has no live `dds:admin` vouch from a
///   current root — making demotion transitive. Burned roots go
///   unconditionally.
/// - Roots with no `dds:admin` vouch at all are config-managed and left
///   alone, as is `bootstrap_admin_urn`.
///
/// Iterates to a fixpoint (bounded at 64 rounds against a pathological
/// vouch cycle). Returns `true` if the set changed, so callers that
/// persist can skip a no-op write.
pub(crate) fn reconcile_roots_against_graph(
    g: &TrustGraph,
    roots: &mut BTreeSet<String>,
    promoted: &mut BTreeSet<String>,
    bootstrap_admin_urn: Option<&str>,
) -> bool {
    let admin_purpose = dds_core::token::purpose::ADMIN;
    // Roots as of the start of this pass.
    let initial_roots: BTreeSet<String> = roots.clone();
    let mut known_promoted = promoted.clone();
    note_promotions(g, &initial_roots, bootstrap_admin_urn, &mut known_promoted);
    // **Third review round (2026-10-17) — grounded closure.** The previous
    // fixpoint kept any root that held a live `dds:admin` vouch from any
    // current root, promoted ones included. A delegated admin could
    // therefore keep itself a root after its promotion was revoked, with a
    // self-vouch or with a mutual vouch with another delegated admin: each
    // member of the cycle kept the other eligible. Root status is now
    // EARNED from the anchors every pass:
    //
    // - anchors: the bootstrap admin, and every current root that was never
    //   promoted (config-managed roots);
    // - the closure adds, until nothing changes, every subject holding a
    //   live (unrevoked, unexpired) `dds:admin` vouch from a member of the
    //   closure other than itself;
    // - burned identities are never added, and burned roots are dropped
    //   (the bootstrap admin excepted, as before).
    //
    // The new root set is the anchors plus the closure, which promotes,
    // demotes and cascades in one computation.
    let mut closure: BTreeSet<String> = BTreeSet::new();
    for r in &initial_roots {
        let anchored = bootstrap_admin_urn == Some(r.as_str())
            || (!g.is_burned(r) && !known_promoted.contains(r));
        if anchored {
            closure.insert(r.clone());
        }
    }
    let anchors = closure.clone();
    // Promotion candidates: subjects of any dds:admin vouch.
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for v in g.vouches_iter() {
        if v.payload.purpose.as_deref() == Some(admin_purpose) {
            if let Some(sub) = v.payload.vch_iss.as_deref() {
                candidates.insert(sub.to_string());
            }
        }
    }
    loop {
        let mut grew = false;
        for sub in &candidates {
            if closure.contains(sub) || g.is_burned(sub) {
                continue;
            }
            let earned = g.vouch_summaries_for_subject(sub).iter().any(|s| {
                s.purpose.as_deref() == Some(admin_purpose)
                    && s.issuer != *sub
                    && !s.revoked
                    && !s.expired
                    && closure.contains(&s.issuer)
            });
            if earned {
                closure.insert(sub.clone());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let now_promoted: BTreeSet<String> = closure.difference(&anchors).cloned().collect();
    if closure == *roots && now_promoted == *promoted {
        return false;
    }
    for urn in closure.difference(roots) {
        tracing::info!(subject = %urn, "reconcile: promoted to trusted_roots (replicated dds:admin vouch)");
    }
    for urn in roots.difference(&closure) {
        tracing::info!(subject = %urn, "reconcile: demoted from trusted_roots (no live dds:admin vouch chain from an anchored root)");
    }
    *roots = closure;
    *promoted = now_promoted;
    true
}

/// Add to `promoted` every root that the graph shows as promoted: it holds
/// a `dds:admin` vouch, live or not, issued by a root or the bootstrap
/// admin. Vouches are accepted on signature alone, so one from anybody
/// else says nothing, and neither does one for oneself. The vouch leaves
/// the graph when it expires, so what it showed has to be remembered.
pub(crate) fn note_promotions(
    g: &TrustGraph,
    roots: &BTreeSet<String>,
    bootstrap_admin_urn: Option<&str>,
    promoted: &mut BTreeSet<String>,
) {
    for root in roots {
        if bootstrap_admin_urn == Some(root.as_str()) {
            continue;
        }
        let shown = g.vouch_summaries_for_subject(root).iter().any(|s| {
            s.purpose.as_deref() == Some(dds_core::token::purpose::ADMIN)
                && s.issuer != *root
                && (roots.contains(&s.issuer) || bootstrap_admin_urn == Some(s.issuer.as_str()))
        });
        if shown {
            promoted.insert(root.clone());
        }
    }
}

/// Does this `PolicyScope` match the given device's facts?
///
/// Empty scope (no tags, no org_units, no identity_urns) means
/// "global" — every device matches. A non-empty scope matches if at
/// least one of its three criteria is satisfied.
fn scope_matches(
    scope: &PolicyScope,
    device_urn: &str,
    device_tags: &[String],
    device_org_unit: Option<&str>,
) -> bool {
    if scope.identity_urns.is_empty() && scope.device_tags.is_empty() && scope.org_units.is_empty()
    {
        return true;
    }
    if scope.identity_urns.iter().any(|u| u == device_urn) {
        return true;
    }
    if scope
        .device_tags
        .iter()
        .any(|t| device_tags.iter().any(|dt| dt == t))
    {
        return true;
    }
    if let Some(ou) = device_org_unit {
        if scope.org_units.iter().any(|o| o == ou) {
            return true;
        }
    }
    false
}

// Tests that read/compare process-global telemetry counters must hold
// this lock for the duration of the before→action→after window so that
// concurrent tests issuing sessions don't spuriously advance the counter
// between the two snapshots. Tests that call `issue_session` hold it too.
#[cfg(test)]
pub(crate) static TELEMETRY_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod ceremony_tests;

#[cfg(test)]
mod platform_applier_tests {
    use super::*;
    use dds_core::token::TokenPayload;
    use dds_domain::{
        AccountAction, AccountDirective, DeviceJoinDocument, LaunchdAction, LaunchdDirective,
        LinuxFileAction, LinuxFileDirective, LinuxPackageAction, LinuxPackageDirective,
        LinuxPolicyDocument, LinuxSettings, LinuxUserAction, LinuxUserDirective, MacAccountAction,
        MacAccountDirective, MacOsPolicyDocument, MacOsSettings, PasswordPolicy, PolicyScope,
        PreferenceAction, PreferenceDirective, PreferenceScope, ProfileAction, ProfileDirective,
        PublisherIdentity, RegistryAction, RegistryDirective, RegistryHive, RegistryValue,
        SoftwareAssignment, WindowsPolicyDocument, WindowsSettings,
    };
    use dds_store::MemoryBackend;
    use rand::rngs::OsRng;
    use serde_json::json;
    use std::sync::{Arc, RwLock};

    // ---- Local policy publishing (Users & Policy console) ----

    fn minimal_windows_claim_doc(subject_urn: &str) -> WindowsPolicyDocument {
        WindowsPolicyDocument {
            published_at: None,
            policy_id: "windows/claim/bob".to_string(),
            display_name: "New account: bob".to_string(),
            version: 1,
            scope: PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            enforcement: Enforcement::Enforce,
            windows: Some(WindowsSettings {
                local_accounts: vec![AccountDirective {
                    username: "bob".to_string(),
                    action: AccountAction::Create,
                    claim_subject_urn: Some(subject_urn.to_string()),
                    full_name: Some("Bob Novak".to_string()),
                    description: None,
                    groups: vec!["Users".to_string()],
                    password_never_expires: Some(true),
                }],
                ..Default::default()
            }),
        }
    }

    /// A trusted-root node with no publisher capability bootstraps it inline
    /// (self-attest + self-vouch + policy) on first publish, then needs only
    /// the policy token once the capability is established.
    #[test]
    fn plan_policy_publish_bootstraps_capability_on_trusted_root_node() {
        let node = Identity::generate("pubnode", &mut OsRng);
        let node_urn = node.id.to_urn();
        let mut roots = BTreeSet::new();
        roots.insert(node_urn.clone()); // node IS a trusted root
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let svc = LocalService::new(node, graph, roots, MemoryBackend::new());

        let purpose = dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS;
        assert!(!svc.node_has_publisher_capability(purpose));
        assert!(svc.node_is_trusted_root());

        let doc = minimal_windows_claim_doc("urn:vouchsafe:bob.deadbeef");
        let token = svc.build_policy_attestation(&doc).unwrap();
        assert_eq!(token.payload.iss, node_urn);
        assert_eq!(
            token.payload.body_type.as_deref(),
            Some(dds_domain::body_types::WINDOWS_POLICY)
        );

        let batch = svc.plan_policy_publish(token, purpose).unwrap();
        assert_eq!(
            batch.len(),
            3,
            "root node bootstraps: self-attest + self-vouch + policy"
        );

        // Apply the self-attest + self-vouch as the node's run loop would.
        {
            let mut g = svc.trust_graph.write().unwrap();
            g.add_token(batch[0].clone()).unwrap();
            g.add_token(batch[1].clone()).unwrap();
        }
        assert!(
            svc.node_has_publisher_capability(purpose),
            "capability holds after applying the self-vouch"
        );

        // Second publish now needs only the policy token.
        let doc2 = minimal_windows_claim_doc("urn:vouchsafe:carol.feedface");
        let token2 = svc.build_policy_attestation(&doc2).unwrap();
        let batch2 = svc.plan_policy_publish(token2, purpose).unwrap();
        assert_eq!(batch2.len(), 1, "capability established -> only the policy");
    }

    /// A non-root node with no publisher capability fails closed with an
    /// actionable grant command; `publisher_status` reflects the same.
    #[test]
    fn plan_policy_publish_fails_closed_when_node_not_authorized() {
        let node = Identity::generate("pubnode", &mut OsRng);
        let admin = Identity::generate("admin", &mut OsRng);
        let mut roots = BTreeSet::new();
        roots.insert(admin.id.to_urn()); // admin is root; node is NOT
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let svc = LocalService::new(node, graph, roots, MemoryBackend::new());
        let node_urn = svc.node_urn();

        let purpose = dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS;
        let status = svc.publisher_status(purpose);
        assert!(!status.can_publish);
        assert!(!status.is_trusted_root);
        assert!(!status.has_capability);
        assert_eq!(status.grant_command, grant_command(&node_urn, purpose));

        let doc = minimal_windows_claim_doc("urn:vouchsafe:bob.deadbeef");
        let token = svc.build_policy_attestation(&doc).unwrap();
        match svc.plan_policy_publish(token, purpose) {
            Err(ServiceError::Refused(r)) => {
                assert_eq!(r.code, RefusalCode::PublisherNotAuthorized);
                assert!(r.message.contains(&status.grant_command), "{}", r.message);
                assert!(
                    r.message
                        .contains("dds policy publisher-init --platform windows"),
                    "{}",
                    r.message
                );
                assert_eq!(
                    r.facts,
                    [("grant_command", status.grant_command.clone().into())]
                );
            }
            Ok(_) => panic!("expected fail-closed, got Ok"),
            Err(e) => panic!("expected a refusal, got {e:?}"),
        }
    }

    // ---- Console (Users & Policy) wire-format compatibility ----
    //
    // DdsConsole.ps1 builds WindowsPolicyDocument JSON in PowerShell (the
    // first-account claim) and ships JSON templates. These pin the exact
    // wire shapes the console emits — enum tags ("Create"/"Enforce"/"Set"),
    // data-carrying enums ({"Dword":1}), field names — so a serde change
    // here can't silently break the GUI publish path (POST /v1/policy/publish
    // deserializes into these very types).

    #[test]
    fn console_first_account_claim_json_deserializes() {
        // Byte-for-byte the shape `New-ClaimPolicyJson` produces.
        let json = r#"{
            "policy_id": "windows/claim/bob",
            "display_name": "New account: bob",
            "version": 1,
            "scope": { "identity_urns": ["urn:vouchsafe:pc1.def"] },
            "settings": [],
            "enforcement": "Enforce",
            "windows": { "local_accounts": [
                { "username": "bob", "action": "Create",
                  "claim_subject_urn": "urn:vouchsafe:bob.abc", "full_name": "Bob N",
                  "groups": ["Users", "Remote Desktop Users"], "password_never_expires": true }
            ] }
        }"#;
        let doc: WindowsPolicyDocument = serde_json::from_str(json).unwrap();
        assert!(matches!(doc.enforcement, Enforcement::Enforce));
        assert_eq!(doc.scope.identity_urns, vec!["urn:vouchsafe:pc1.def"]);
        let a = &doc.windows.unwrap().local_accounts[0];
        assert!(matches!(a.action, AccountAction::Create));
        assert_eq!(
            a.claim_subject_urn.as_deref(),
            Some("urn:vouchsafe:bob.abc")
        );
        assert_eq!(a.groups, vec!["Users", "Remote Desktop Users"]);
        assert_eq!(a.password_never_expires, Some(true));
    }

    #[test]
    fn console_policy_templates_deserialize() {
        // Registry template.
        let reg = r#"{ "policy_id":"security/example-registry","display_name":"x","version":1,
            "scope":{},"settings":[],"enforcement":"Enforce","windows":{"registry":[
            {"hive":"LocalMachine","key":"SOFTWARE\\Policies\\DDS\\Example","name":"Enabled",
             "value":{"Dword":1},"action":"Set"}]}}"#;
        let d: WindowsPolicyDocument = serde_json::from_str(reg).unwrap();
        let r = &d.windows.unwrap().registry[0];
        assert!(matches!(r.hive, RegistryHive::LocalMachine));
        assert_eq!(r.key, r"SOFTWARE\Policies\DDS\Example");
        assert!(matches!(r.action, RegistryAction::Set));
        assert!(matches!(r.value, Some(RegistryValue::Dword(1))));

        // Service template.
        let svc = r#"{ "policy_id":"services/example","display_name":"x","version":1,
            "scope":{},"settings":[],"enforcement":"Enforce","windows":{"services":[
            {"name":"RemoteRegistry","start_type":"Disabled","action":"Stop"}]}}"#;
        let d: WindowsPolicyDocument = serde_json::from_str(svc).unwrap();
        let s = &d.windows.unwrap().services[0];
        assert_eq!(s.name, "RemoteRegistry");
        assert!(matches!(
            s.start_type,
            Some(dds_domain::ServiceStartType::Disabled)
        ));
        assert!(matches!(s.action, dds_domain::ServiceAction::Stop));

        // Password policy template.
        let pw = r#"{ "policy_id":"security/password-policy","display_name":"x","version":1,
            "scope":{},"settings":[],"enforcement":"Enforce","windows":{"password_policy":{
            "min_length":12,"max_age_days":90,"complexity_required":true,
            "lockout_threshold":5,"lockout_duration_minutes":15}}}"#;
        let d: WindowsPolicyDocument = serde_json::from_str(pw).unwrap();
        let p = d.windows.unwrap().password_policy.unwrap();
        assert_eq!(p.min_length, Some(12));
        assert_eq!(p.complexity_required, Some(true));

        // Local account template.
        let acct = r#"{ "policy_id":"windows/account/svc-example","display_name":"x","version":1,
            "scope":{},"settings":[],"enforcement":"Enforce","windows":{"local_accounts":[
            {"username":"svc-example","action":"Create","full_name":"Example Service Account",
             "groups":["Users"],"password_never_expires":true}]}}"#;
        let d: WindowsPolicyDocument = serde_json::from_str(acct).unwrap();
        let a = &d.windows.unwrap().local_accounts[0];
        assert_eq!(a.username, "svc-example");
        assert_eq!(a.claim_subject_urn, None);
    }

    fn setup() -> (LocalService<MemoryBackend>, Identity, BTreeSet<String>) {
        let admin = Identity::generate("admin", &mut OsRng);
        let mut roots = BTreeSet::new();
        roots.insert(admin.id.to_urn());
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let svc = LocalService::new(
            Identity::generate("node", &mut OsRng),
            graph,
            roots.clone(),
            MemoryBackend::new(),
        );
        // C-3: seed the trust graph with self-issued publisher
        // capability vouches. The admin IS the trusted root in these
        // tests, so a self-vouch is sufficient — production deployments
        // would have a domain admin vouch for a separate publisher
        // identity, but the chain validation logic treats both as
        // equivalent (the chain terminates as soon as it hits a root).
        let admin_attest = make_attest_for_publisher_setup(&admin);
        let admin_attest_hash = admin_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(admin_attest)
            .unwrap();
        for purpose in [
            dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS,
            dds_core::token::purpose::POLICY_PUBLISHER_MACOS,
            dds_core::token::purpose::POLICY_PUBLISHER_LINUX,
            dds_core::token::purpose::SOFTWARE_PUBLISHER,
        ] {
            let v = make_self_vouch(&admin, &admin_attest_hash, purpose);
            svc.trust_graph.write().unwrap().add_token(v).unwrap();
        }
        (svc, admin, roots)
    }

    /// Test helper: create the attestation for the admin so vouches
    /// targeting them have a `vch_sum` to verify against. Mirrors the
    /// production `make_attest_payload` with a deterministic JTI.
    fn make_attest_for_publisher_setup(admin: &Identity) -> Token {
        let payload = TokenPayload {
            iss: admin.id.to_urn(),
            iss_key: admin.public_key.clone(),
            jti: format!("attest-publisher-{}", admin.id.label()),
            sub: admin.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1_700_000_000,
            exp: Some(4_102_444_800),
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &admin.signing_key).unwrap()
    }

    fn make_self_vouch(admin: &Identity, target_hash: &str, purpose: &str) -> Token {
        let payload = TokenPayload {
            iss: admin.id.to_urn(),
            iss_key: admin.public_key.clone(),
            jti: format!(
                "vouch-self-{}-{}",
                admin.id.label(),
                purpose.replace(':', "-")
            ),
            sub: admin.id.to_urn(),
            kind: TokenKind::Vouch,
            purpose: Some(purpose.to_string()),
            vch_iss: Some(admin.id.to_urn()),
            vch_sum: Some(target_hash.to_string()),
            revokes: None,
            iat: 1_700_000_000,
            exp: Some(4_102_444_800),
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &admin.signing_key).unwrap()
    }

    /// Mint a self-signed attestation `Token` carrying a domain
    /// document body. Used to seed the trust graph from tests.
    fn attest_with_body<D: dds_domain::DomainDocument>(
        ident: &Identity,
        jti: &str,
        body: &D,
    ) -> Token {
        let mut payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: jti.to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1_700_000_000,
            exp: Some(4_102_444_800),
            body_type: None,
            body_cbor: None,
        };
        body.embed(&mut payload).unwrap();
        Token::sign(payload, &ident.signing_key).unwrap()
    }

    fn enroll_device(
        svc: &mut LocalService<MemoryBackend>,
        label: &str,
        tags: Vec<String>,
        org_unit: Option<String>,
    ) -> String {
        let r = svc
            .enroll_device(EnrollDeviceRequest {
                label: label.into(),
                device_id: format!("hw-{label}"),
                hostname: label.into(),
                os: "Windows 10".into(),
                os_version: "1809".into(),
                tpm_ek_hash: None,
                org_unit,
                tags,
            })
            .unwrap();
        r.urn
    }

    fn baseline_policy(id: &str, scope: PolicyScope) -> WindowsPolicyDocument {
        WindowsPolicyDocument {
            published_at: None,
            policy_id: id.into(),
            display_name: "Test".into(),
            version: 1,
            enforcement: Enforcement::Enforce,
            scope,
            settings: vec![],
            windows: Some(WindowsSettings {
                registry: vec![RegistryDirective {
                    hive: RegistryHive::LocalMachine,
                    key: "SOFTWARE\\Test".into(),
                    name: Some("Enabled".into()),
                    value: Some(RegistryValue::Dword(1)),
                    action: RegistryAction::Set,
                }],
                ..Default::default()
            }),
        }
    }

    fn baseline_macos_policy(id: &str, scope: PolicyScope) -> MacOsPolicyDocument {
        MacOsPolicyDocument {
            published_at: None,
            policy_id: id.into(),
            display_name: "macOS Test".into(),
            version: 1,
            enforcement: Enforcement::Enforce,
            scope,
            settings: vec![],
            macos: Some(MacOsSettings {
                preferences: vec![PreferenceDirective {
                    domain: "com.apple.screensaver".into(),
                    key: "idleTime".into(),
                    value: Some(json!(600)),
                    scope: PreferenceScope::System,
                    action: PreferenceAction::Set,
                }],
                ..Default::default()
            }),
        }
    }

    fn baseline_linux_policy(id: &str, scope: PolicyScope) -> LinuxPolicyDocument {
        LinuxPolicyDocument {
            published_at: None,
            policy_id: id.into(),
            display_name: "Linux Test".into(),
            version: 1,
            enforcement: Enforcement::Enforce,
            scope,
            settings: vec![],
            linux: None,
        }
    }

    /// `list_devices` is what `dds platform devices` reads, and its whole
    /// point is that the URNs it prints are the ones policy scoping will
    /// actually match. So: every enrolled device, self-attestations only,
    /// deduped, sorted.
    #[test]
    fn list_devices_returns_every_enrolled_device_once() {
        let (mut svc, admin, _) = setup();
        let a = enroll_device(&mut svc, "ws-a", vec!["workstation".into()], None);
        let b = enroll_device(&mut svc, "ws-b", vec![], Some("engineering".into()));

        let devices = svc.list_devices().unwrap();
        assert_eq!(devices.len(), 2, "both devices listed: {devices:?}");
        // Grouped by hostname; "ws-a" < "ws-b" and the two hostnames are
        // distinct, so hostname alone fixes the order here.
        let urns: Vec<&str> = devices.iter().map(|d| d.device_urn.as_str()).collect();
        assert_eq!(urns, vec![a.as_str(), b.as_str()]);
        assert!(
            devices.iter().all(|d| d.enrolled_at > 0),
            "enrolled_at must be populated — it's what distinguishes cloned \
             hostnames and stale re-provisioned identities: {devices:?}"
        );
        assert!(
            devices.iter().all(|d| !d.is_self),
            "no enrolled device is this node in the test fixture"
        );

        let dev_a = devices.iter().find(|d| d.device_urn == a).unwrap();
        assert_eq!(dev_a.hostname, "ws-a");
        assert_eq!(dev_a.os, "Windows 10");
        assert_eq!(dev_a.tags, vec!["workstation".to_string()]);
        let dev_b = devices.iter().find(|d| d.device_urn == b).unwrap();
        assert_eq!(dev_b.org_unit.as_deref(), Some("engineering"));

        // A device-join document attesting to a *different* subject is not
        // a device: `device_targeting_facts` resolves targeting facts by
        // `iss == device_urn`, so listing the `sub` here would print a URN
        // that publishes fine in a policy scope and then never matches.
        let doc = DeviceJoinDocument {
            device_id: "hw-impostor".into(),
            hostname: "impostor".into(),
            os: "Windows 11".into(),
            os_version: "24H2".into(),
            tpm_ek_hash: None,
            org_unit: None,
            tags: vec![],
        };
        let mut payload = TokenPayload {
            iss: admin.id.to_urn(),
            iss_key: admin.public_key.clone(),
            jti: "impostor-device".to_string(),
            sub: "urn:vouchsafe:impostor.notadevice".to_string(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1_700_000_000,
            exp: Some(4_102_444_800),
            body_type: None,
            body_cbor: None,
        };
        doc.embed(&mut payload).unwrap();
        let token = Token::sign(payload, &admin.signing_key).unwrap();
        svc.trust_graph.write().unwrap().add_token(token).unwrap();

        let devices = svc.list_devices().unwrap();
        assert_eq!(
            devices.len(),
            2,
            "a device-join attesting to someone else must not be listed: {devices:?}"
        );
    }

    #[test]
    fn windows_policy_global_scope_matches_every_device() {
        let (mut svc, admin, _) = setup();
        let device_urn = enroll_device(&mut svc, "ws-1", vec!["workstation".into()], None);
        let policy = baseline_policy(
            "p:global",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let token = attest_with_body(&admin, "policy-global", &policy);
        svc.trust_graph.write().unwrap().add_token(token).unwrap();

        let hits = svc.list_applicable_windows_policies(&device_urn).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].document.policy_id, "p:global");
    }

    #[test]
    fn windows_policy_tag_scope_matches_only_tagged_devices() {
        let (mut svc, admin, _) = setup();
        let dev_workstation =
            enroll_device(&mut svc, "ws-tagged", vec!["workstation".into()], None);
        let dev_server = enroll_device(&mut svc, "srv", vec!["server".into()], None);

        let policy = baseline_policy(
            "p:workstations",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let token = attest_with_body(&admin, "policy-ws", &policy);
        svc.trust_graph.write().unwrap().add_token(token).unwrap();

        assert_eq!(
            svc.list_applicable_windows_policies(&dev_workstation)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            svc.list_applicable_windows_policies(&dev_server)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn windows_policy_org_unit_and_identity_scope() {
        let (mut svc, admin, _) = setup();
        let dev_eng = enroll_device(&mut svc, "eng-1", vec![], Some("engineering".into()));
        let dev_sales = enroll_device(&mut svc, "sales-1", vec![], Some("sales".into()));

        let by_ou = baseline_policy(
            "p:eng",
            PolicyScope {
                device_tags: vec![],
                org_units: vec!["engineering".into()],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-by-ou", &by_ou))
            .unwrap();

        let by_id = baseline_policy(
            "p:sales-direct",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![dev_sales.clone()],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-by-id", &by_id))
            .unwrap();

        let eng_hits = svc.list_applicable_windows_policies(&dev_eng).unwrap();
        let sales_hits = svc.list_applicable_windows_policies(&dev_sales).unwrap();
        assert_eq!(eng_hits.len(), 1);
        assert_eq!(eng_hits[0].document.policy_id, "p:eng");
        assert_eq!(sales_hits.len(), 1);
        assert_eq!(sales_hits[0].document.policy_id, "p:sales-direct");
    }

    #[test]
    fn windows_policy_disabled_documents_are_skipped() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-2", vec!["workstation".into()], None);
        let mut policy = baseline_policy(
            "p:disabled",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        policy.enforcement = Enforcement::Disabled;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-dis", &policy))
            .unwrap();

        assert_eq!(svc.list_applicable_windows_policies(&dev).unwrap().len(), 0);
    }

    #[test]
    fn windows_policy_audit_documents_are_returned() {
        // Audit-mode docs must reach the agent — the agent is the
        // one that decides to log instead of enforce. The directory
        // layer must not pre-filter them out.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-3", vec!["workstation".into()], None);
        let mut policy = baseline_policy(
            "p:audit",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        policy.enforcement = Enforcement::Audit;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-audit", &policy))
            .unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(matches!(hits[0].document.enforcement, Enforcement::Audit));
    }

    // ---------- S2 (2026-09-08 follow-up review): supersession must run
    // before Disabled/scope filtering, not after ----------

    #[test]
    fn windows_policy_disabled_v2_supersedes_and_retires_enforced_v1() {
        // The review's own suggested test: a higher-version Disabled
        // revision of the same policy_id must retire the older Enforce
        // revision. Before the fix, v2 was filtered out (Disabled) before
        // supersession ever saw it, so v1 — an already-superseded, dead
        // revision — was returned as if it were still current.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-s2-dis", vec!["workstation".into()], None);
        let v1 = baseline_policy(
            "p:s2-dis",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-dis-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.enforcement = Enforcement::Disabled;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-dis-v2", &v2))
            .unwrap();

        assert_eq!(
            svc.list_applicable_windows_policies(&dev).unwrap().len(),
            0,
            "a higher-version Disabled revision must supersede and retire v1, \
             not leave the stale v1 as the current revision"
        );
    }

    #[test]
    fn windows_policy_narrowed_scope_v2_supersedes_and_retires_v1_on_the_old_device() {
        // v2 raises the version and narrows scope away from the device
        // that matched v1. v2 is current; it does not target this
        // device, so the device must get zero results — not v1's stale
        // match. Before the fix, v2 was filtered out by scope before
        // supersession could see it, so v1 kept "applying" on the device
        // v2 no longer targets.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-s2-scope", vec!["workstation".into()], None);
        let v1 = baseline_policy(
            "p:s2-scope",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-scope-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.scope = PolicyScope {
            device_tags: vec!["server-only".into()],
            org_units: vec![],
            identity_urns: vec![],
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-scope-v2", &v2))
            .unwrap();

        assert_eq!(
            svc.list_applicable_windows_policies(&dev).unwrap().len(),
            0,
            "v2 is the current revision and does not target this device; \
             v1's stale scope match must not be returned"
        );
    }

    #[test]
    fn windows_policy_supersession_still_applies_normal_in_scope_enforced_winner() {
        // Sanity check: when the winning (highest-version) revision IS
        // Enforce and in scope, it is returned as before — the S2
        // restructuring must not change the ordinary case.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-s2-normal", vec!["workstation".into()], None);
        let v1 = baseline_policy(
            "p:s2-normal",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-normal-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.display_name = "Test v2".into();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-normal-v2", &v2))
            .unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].document.version, 2);
        assert_eq!(hits[0].document.display_name, "Test v2");
        assert!(matches!(hits[0].document.enforcement, Enforcement::Enforce));
    }

    /// **S2 macOS parity (2026-09-08 follow-up, added during integration)**:
    /// `list_applicable_macos_policies` received the identical restructuring
    /// as the Windows/Linux functions; these two tests give it the same
    /// direct regression coverage the Windows/Linux paths already have,
    /// closing a gap both the implementer and the adversarial verifier
    /// flagged as a non-blocking but worth-closing coverage hole.
    #[test]
    fn macos_policy_disabled_v2_supersedes_and_retires_enforced_v1() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-s2-dis", vec!["workstation".into()], None);
        let v1 = baseline_macos_policy(
            "p:s2-mac-dis",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-mac-dis-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.enforcement = Enforcement::Disabled;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-mac-dis-v2", &v2))
            .unwrap();

        assert_eq!(
            svc.list_applicable_macos_policies(&dev).unwrap().len(),
            0,
            "a higher-version Disabled revision must supersede and retire v1 on macOS too"
        );
    }

    #[test]
    fn macos_policy_narrowed_scope_v2_supersedes_and_retires_v1_on_the_old_device() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-s2-scope", vec!["workstation".into()], None);
        let v1 = baseline_macos_policy(
            "p:s2-mac-scope",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-mac-scope-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.scope = PolicyScope {
            device_tags: vec!["server-only".into()],
            org_units: vec![],
            identity_urns: vec![],
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-mac-scope-v2", &v2))
            .unwrap();

        assert_eq!(
            svc.list_applicable_macos_policies(&dev).unwrap().len(),
            0,
            "v2 is the current macOS revision and does not target this device; \
             v1's stale scope match must not be returned"
        );
    }

    #[test]
    fn linux_policy_disabled_v2_supersedes_and_retires_enforced_v1() {
        // Linux equivalent of `windows_policy_disabled_v2_supersedes_and_retires_enforced_v1`
        // — S1's fix builds on this same S2 ordering for the Linux path.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-s2-dis", vec!["linux".into()], None);
        let v1 = baseline_linux_policy(
            "p:s2-linux-dis",
            PolicyScope {
                device_tags: vec!["linux".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-linux-dis-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.enforcement = Enforcement::Disabled;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-linux-dis-v2", &v2))
            .unwrap();

        assert_eq!(
            svc.list_applicable_linux_policies(&dev).unwrap().len(),
            0,
            "a higher-version Disabled revision must supersede and retire v1"
        );
    }

    #[test]
    fn linux_policy_narrowed_scope_v2_supersedes_and_retires_v1_on_the_old_device() {
        // Linux equivalent of `windows_policy_narrowed_scope_v2_supersedes_and_retires_v1_on_the_old_device`.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-s2-scope", vec!["linux".into()], None);
        let v1 = baseline_linux_policy(
            "p:s2-linux-scope",
            PolicyScope {
                device_tags: vec!["linux".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-linux-scope-v1", &v1))
            .unwrap();

        let mut v2 = v1.clone();
        v2.version = 2;
        v2.scope = PolicyScope {
            device_tags: vec!["server-only".into()],
            org_units: vec![],
            identity_urns: vec![],
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-s2-linux-scope-v2", &v2))
            .unwrap();

        assert_eq!(
            svc.list_applicable_linux_policies(&dev).unwrap().len(),
            0,
            "v2 is the current revision and does not target this device"
        );
    }

    #[test]
    fn windows_policy_without_publisher_capability_is_rejected() {
        // A Windows policy signed by an identity that lacks the
        // `dds:policy-publisher-windows` purpose vouch must be silently
        // dropped by `list_applicable_windows_policies` (C-3 gate).
        let (mut svc, _admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-gated", vec![], None);

        let bare = Identity::generate("bare-win-publisher", &mut OsRng);
        let bare_attest = Token::sign(
            TokenPayload {
                iss: bare.id.to_urn(),
                iss_key: bare.public_key.clone(),
                jti: "bare-attest-win".into(),
                sub: bare.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &bare.signing_key,
        )
        .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(bare_attest)
            .unwrap();

        let policy = baseline_policy(
            "p:win-gated",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&bare, "p-win-bare", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_windows_policies(&dev).unwrap().len(),
            0,
            "Windows policy from issuer lacking POLICY_PUBLISHER_WINDOWS must be rejected"
        );
    }

    #[test]
    fn software_assignment_scope_matching() {
        let (mut svc, admin, _) = setup();
        let dev_dev = enroll_device(&mut svc, "dev-1", vec!["developer".into()], None);
        let dev_other = enroll_device(&mut svc, "ws-only", vec!["workstation".into()], None);

        let pkg = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.editor".into(),
            display_name: "Editor".into(),
            version: "1.0.0".into(),
            source: "https://cdn.example.com/editor-1.0.0.msi".into(),
            sha256: "deadbeef".into(),
            action: dds_domain::InstallAction::Install,
            scope: PolicyScope {
                device_tags: vec!["developer".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            silent: true,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: None,
            publisher_identity: None,
            enforcement: dds_domain::types::Enforcement::Enforce,
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "sw-1", &pkg))
            .unwrap();

        assert_eq!(svc.list_applicable_software(&dev_dev).unwrap().len(), 1);
        assert_eq!(svc.list_applicable_software(&dev_other).unwrap().len(), 0);
    }

    #[test]
    fn record_applied_does_not_error() {
        // v1 just logs; the contract is "doesn't fail". Future PRs
        // will move this into a queryable applier-audit table.
        let (mut svc, _, _) = setup();
        let report = AppliedReport {
            device_urn: "urn:vouchsafe:dev.xxx".into(),
            target_id: "security/baseline".into(),
            version: "7".into(),
            status: AppliedStatus::Ok,
            kind: None,
            directives: vec!["registry: HKLM\\... = 1".into()],
            error: None,
            applied_at: 1_700_000_000,
        };
        assert!(svc.record_applied(&report).is_ok());
    }

    // ---------------- Z-3 Phase A.3: audit emission tests ----------------
    //
    // observability-plan.md Phase A.3 requires one regression test per
    // accepted-action vocabulary slot confirming the local chain
    // advances. These tests exercise the LocalService HTTP-side hooks
    // (`enroll_user`, `enroll_device`, `admin_setup`, `admin_vouch`,
    // `record_applied`); the gossip-ingest side (`attest`, `vouch`,
    // `revoke`, `burn` directly) is exercised through the
    // `DdsNode::ingest_*` paths and is covered by the multinode
    // integration tests.

    fn enroll_user_for_audit_test(
        svc: &mut LocalService<MemoryBackend>,
        label: &str,
    ) -> EnrollmentResult {
        // Use the verify_fido2=false path so we don't need a real
        // attestation object — the audit emit is the same shape.
        svc.set_verify_fido2(false);
        svc.enroll_user(EnrollUserRequest {
            label: label.into(),
            credential_id: format!("cred-{label}"),
            attestation_object: vec![],
            client_data_hash: vec![0u8; 32],
            rp_id: "example.com".into(),
            display_name: label.into(),
            authenticator_type: "platform".into(),
            challenge_id: None,
            client_data_json: None,
        })
        .unwrap()
    }

    #[test]
    fn audit_enroll_user_advances_chain() {
        let (mut svc, _, _) = setup();
        let head_before = svc.store.audit_chain_head().unwrap();
        let count_before = svc.store.count_audit_entries().unwrap();
        let _ = enroll_user_for_audit_test(&mut svc, "alice");
        let count_after = svc.store.count_audit_entries().unwrap();
        let head_after = svc.store.audit_chain_head().unwrap();
        assert_eq!(count_after, count_before + 1);
        assert_ne!(head_after, head_before, "chain head must advance");
        let entries = svc.store.list_audit_entries().unwrap();
        let last = entries.last().unwrap();
        assert_eq!(last.action, "enroll.user");
        assert!(last.reason.is_none());
        assert!(last.verify().is_ok(), "audit entry signature must verify");
    }

    #[test]
    fn audit_enroll_device_advances_chain() {
        let (mut svc, _, _) = setup();
        let count_before = svc.store.count_audit_entries().unwrap();
        let _ = enroll_device(&mut svc, "ws-audit", vec!["workstation".into()], None);
        let count_after = svc.store.count_audit_entries().unwrap();
        assert_eq!(count_after, count_before + 1);
        let entries = svc.store.list_audit_entries().unwrap();
        let last = entries.last().unwrap();
        assert_eq!(last.action, "enroll.device");
        assert!(last.verify().is_ok());
    }

    #[test]
    fn audit_apply_applied_advances_chain_with_no_reason() {
        let (mut svc, _, _) = setup();
        let count_before = svc.store.count_audit_entries().unwrap();
        let report = AppliedReport {
            device_urn: "urn:vouchsafe:dev.audit-ok".into(),
            target_id: "p:audit-ok".into(),
            version: "1".into(),
            status: AppliedStatus::Ok,
            kind: None,
            directives: vec![],
            error: None,
            applied_at: 1_700_000_000,
        };
        svc.record_applied(&report).unwrap();
        let entries = svc.store.list_audit_entries().unwrap();
        assert_eq!(entries.len(), count_before + 1);
        let last = entries.last().unwrap();
        assert_eq!(last.action, "apply.applied");
        assert!(last.reason.is_none());
    }

    #[test]
    fn audit_apply_failed_carries_error_as_reason() {
        let (mut svc, _, _) = setup();
        let report = AppliedReport {
            device_urn: "urn:vouchsafe:dev.audit-fail".into(),
            target_id: "p:audit-fail".into(),
            version: "1".into(),
            status: AppliedStatus::Failed,
            kind: None,
            directives: vec![],
            error: Some("write protected".into()),
            applied_at: 1_700_000_001,
        };
        svc.record_applied(&report).unwrap();
        let entries = svc.store.list_audit_entries().unwrap();
        let last = entries.last().unwrap();
        assert_eq!(last.action, "apply.failed");
        assert_eq!(last.reason.as_deref(), Some("write protected"));
        // Reason field must remain inside the signed bytes.
        assert!(last.verify().is_ok());
    }

    /// 2026-04-28 (observability-plan.md "deferred row" closeout):
    /// when `AppliedReport.kind` is set, `record_applied` must emit
    /// the fine-grained `policy.applied` / `policy.failed` /
    /// `software.applied` / `software.failed` action vocabulary
    /// instead of collapsing into the generic `apply.*` family.
    /// Reconciliation and HostState heartbeats stay on the legacy
    /// family because they don't represent a single document.
    #[test]
    fn audit_apply_kind_splits_action_vocabulary() {
        let (mut svc, _, _) = setup();
        let cases = [
            (
                Some(AppliedKind::Policy),
                AppliedStatus::Ok,
                "policy.applied",
            ),
            (
                Some(AppliedKind::Policy),
                AppliedStatus::Skipped,
                "policy.applied",
            ),
            (
                Some(AppliedKind::Policy),
                AppliedStatus::Failed,
                "policy.failed",
            ),
            (
                Some(AppliedKind::Software),
                AppliedStatus::Ok,
                "software.applied",
            ),
            (
                Some(AppliedKind::Software),
                AppliedStatus::Skipped,
                "software.applied",
            ),
            (
                Some(AppliedKind::Software),
                AppliedStatus::Failed,
                "software.failed",
            ),
            // Reconciliation and HostState fall back to the generic
            // family — they do not name a single doc the SIEM can
            // pivot on.
            (
                Some(AppliedKind::Reconciliation),
                AppliedStatus::Ok,
                "apply.applied",
            ),
            (
                Some(AppliedKind::Reconciliation),
                AppliedStatus::Failed,
                "apply.failed",
            ),
            (
                Some(AppliedKind::HostState),
                AppliedStatus::Ok,
                "apply.applied",
            ),
            // Backward-compat: agents that never bumped the wire
            // schema still report under `apply.*`.
            (None, AppliedStatus::Ok, "apply.applied"),
            (None, AppliedStatus::Failed, "apply.failed"),
        ];
        for (i, (kind, status, want_action)) in cases.iter().enumerate() {
            let report = AppliedReport {
                device_urn: "urn:vouchsafe:dev.kind-test".into(),
                target_id: format!("p:kind-{i}"),
                version: "1".into(),
                status: *status,
                kind: *kind,
                directives: vec![],
                error: if matches!(status, AppliedStatus::Failed) {
                    Some(format!("err-{i}"))
                } else {
                    None
                },
                applied_at: 1_700_000_100 + i as u64,
            };
            svc.record_applied(&report).unwrap();
            let last = svc.store.list_audit_entries().unwrap().pop().unwrap();
            assert_eq!(
                last.action, *want_action,
                "case {i}: kind={kind:?} status={status:?} got action={}",
                last.action
            );
            assert!(last.verify().is_ok(), "case {i}: signature must verify");
        }
    }

    /// Wire-format guard: the `kind` field round-trips through the
    /// JSON shape exposed at `POST /v1/{windows,macos}/applied` and
    /// is omitted when `None` so older agents that never carried
    /// the field still produce a clean report body. Pinning this
    /// shape prevents a future serde rename from silently breaking
    /// the C# agents.
    #[test]
    fn applied_report_kind_wire_shape() {
        let with_kind = AppliedReport {
            device_urn: "urn:vouchsafe:dev.wire".into(),
            target_id: "p:wire".into(),
            version: "1".into(),
            status: AppliedStatus::Ok,
            kind: Some(AppliedKind::Software),
            directives: vec![],
            error: None,
            applied_at: 1_700_000_200,
        };
        let json = serde_json::to_value(&with_kind).unwrap();
        assert_eq!(json["kind"], "software");
        let round: AppliedReport = serde_json::from_value(json).unwrap();
        assert_eq!(round.kind, Some(AppliedKind::Software));

        let no_kind = AppliedReport {
            device_urn: "urn:vouchsafe:dev.wire".into(),
            target_id: "p:wire".into(),
            version: "1".into(),
            status: AppliedStatus::Ok,
            kind: None,
            directives: vec![],
            error: None,
            applied_at: 1_700_000_201,
        };
        let json = serde_json::to_value(&no_kind).unwrap();
        assert!(
            json.get("kind").is_none(),
            "absent `kind` must be skipped on the wire (got {json:?})"
        );
        // A report missing the `kind` field on ingest must
        // deserialise back to `None` without erroring — protects
        // pre-2026-04-28 agents.
        let legacy_body = serde_json::json!({
            "device_urn": "urn:vouchsafe:dev.wire",
            "target_id": "p:wire",
            "version": "1",
            "status": "ok",
            "applied_at": 1_700_000_300u64,
        });
        let legacy: AppliedReport = serde_json::from_value(legacy_body).unwrap();
        assert!(legacy.kind.is_none());
    }

    #[test]
    fn audit_apply_skipped_marks_reason() {
        let (mut svc, _, _) = setup();
        let report = AppliedReport {
            device_urn: "urn:vouchsafe:dev.audit-skip".into(),
            target_id: "p:audit-skip".into(),
            version: "1".into(),
            status: AppliedStatus::Skipped,
            kind: None,
            directives: vec![],
            error: None,
            applied_at: 1_700_000_002,
        };
        svc.record_applied(&report).unwrap();
        let last = svc.store.list_audit_entries().unwrap().pop().unwrap();
        assert_eq!(last.action, "apply.applied");
        assert_eq!(last.reason.as_deref(), Some("skipped"));
    }

    /// Phase A.3 + A.2 cross-check: the rejection vocabulary that the
    /// gossip path uses (`attest.rejected`, `vouch.rejected`,
    /// `revoke.rejected`, `burn.rejected`) round-trips through
    /// `emit_local_audit` with the reason field intact and signed.
    /// The `publisher-identity-invalid` row is the SC-5 Phase B.1
    /// follow-on stem documented in
    /// [`docs/observability/audit-event-schema.md`](../../../docs/observability/audit-event-schema.md)
    /// §4 — pinning it here keeps the doc and the wire shape from
    /// drifting silently if a future refactor renames the reason stem.
    #[test]
    fn audit_rejection_vocabulary_signs_reason() {
        let (mut svc, _, _) = setup();
        for (action, reason) in [
            ("attest.rejected", "publisher-capability-missing"),
            ("attest.rejected", "publisher-identity-invalid"),
            ("vouch.rejected", "trust-graph-rejected: bad-vch_sum"),
            ("revoke.rejected", "iat-outside-replay-window"),
            ("burn.rejected", "validation-failed: signature mismatch"),
        ] {
            svc.emit_local_audit(action, vec![1, 2, 3], Some(reason.into()));
        }
        let entries = svc.store.list_audit_entries().unwrap();
        // Compare the trailing 5 entries against the expected vocabulary.
        let tail: Vec<(&str, Option<&str>)> = entries
            .iter()
            .rev()
            .take(5)
            .map(|e| (e.action.as_str(), e.reason.as_deref()))
            .collect();
        let actions: Vec<&str> = tail.iter().map(|(a, _)| *a).collect();
        assert!(actions.contains(&"attest.rejected"));
        assert!(actions.contains(&"vouch.rejected"));
        assert!(actions.contains(&"revoke.rejected"));
        assert!(actions.contains(&"burn.rejected"));
        let reasons: Vec<Option<&str>> = tail.iter().map(|(_, r)| *r).collect();
        assert!(reasons.contains(&Some("publisher-capability-missing")));
        assert!(reasons.contains(&Some("publisher-identity-invalid")));
        for e in entries.iter().rev().take(5) {
            assert!(e.reason.is_some(), "rejection must carry a reason");
            assert!(e.verify().is_ok(), "rejection entry must verify");
        }
    }

    #[test]
    fn audit_chain_links_three_actions_in_order() {
        // Confirm prev_hash threading: enroll_user → enroll_device →
        // record_applied stamps three entries whose chain is intact.
        let (mut svc, _, _) = setup();
        let _ = enroll_user_for_audit_test(&mut svc, "chain-user");
        let _ = enroll_device(&mut svc, "chain-dev", vec![], None);
        let report = AppliedReport {
            device_urn: "urn:vouchsafe:dev.chain".into(),
            target_id: "p:chain".into(),
            version: "1".into(),
            status: AppliedStatus::Ok,
            kind: None,
            directives: vec![],
            error: None,
            applied_at: 1_700_000_010,
        };
        svc.record_applied(&report).unwrap();

        let entries = svc.store.list_audit_entries().unwrap();
        assert!(entries.len() >= 3);
        // Walk the last three, verifying chain linkage and signatures.
        for window in entries.windows(2) {
            let prev = &window[0];
            let curr = &window[1];
            let expected = prev.chain_hash().unwrap();
            assert_eq!(
                curr.prev_hash, expected,
                "chain prev_hash mismatch on action={}",
                curr.action
            );
            assert!(prev.verify().is_ok());
            assert!(curr.verify().is_ok());
        }
    }

    /// observability-plan.md Phase C — `emit_local_audit` advances the
    /// `dds_audit_entries_total{action=...}` counter through the
    /// process-global telemetry handle on success. Uses a unique
    /// action label so parallel tests in the same binary cannot
    /// race on the same counter.
    #[test]
    fn audit_emit_advances_telemetry_counter() {
        let (mut svc, _, _) = setup();
        let action = "audit.test.unique-vykfovt9";
        let handle = crate::telemetry::install();
        let before = handle.audit_entries_count(action);
        svc.emit_local_audit(action, vec![1, 2, 3], None);
        let after = handle.audit_entries_count(action);
        assert_eq!(after, before + 1);

        // A failed append (nothing on disk) must not bump the counter
        // — exercise the round-trip on the same handle by verifying a
        // *successful* emission moves the audit chain length up by
        // exactly one alongside the counter.
        let chain_len_after = svc.audit_chain_length().unwrap();
        let head_ts = svc
            .audit_chain_head_timestamp()
            .unwrap()
            .expect("chain head present after emit");
        // head_ts should be a recent unix epoch second.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        assert!(now.saturating_sub(head_ts) < 10);
        assert!(chain_len_after >= 1);
    }

    /// observability-plan.md Phase C — regression test for the
    /// `dds_trust_graph_*` Prometheus gauges. Confirms
    /// `LocalService::trust_graph_counts` reports the four partition
    /// sizes accurately under a single read-lock acquisition. The
    /// `setup()` helper seeds 1 admin attestation + 3 self-vouches so
    /// the baseline is non-empty.
    #[test]
    fn trust_graph_counts_reports_partition_sizes() {
        let (svc, _, _) = setup();
        let counts = svc.trust_graph_counts().expect("graph not poisoned");
        assert_eq!(counts.attestations, 1);
        assert_eq!(counts.vouches, 4);
        assert_eq!(counts.revocations, 0);
        assert_eq!(counts.burned, 0);
        // observability-plan.md Phase C — the body_type partition
        // sums to the unlabeled total. The `setup()` admin
        // attestation has `body_type: None` so it lands in the
        // `unknown` bucket.
        let by_body_type_sum: usize = counts.attestations_by_body_type.values().sum();
        assert_eq!(by_body_type_sum, counts.attestations);
        assert_eq!(counts.attestations_by_body_type.get("unknown"), Some(&1));
    }

    /// observability-plan.md Phase C — pin the contract that every
    /// constant in [`dds_domain::body_types`] has a matching arm in
    /// [`crate::service::body_type_label`]. A new domain document
    /// type added to the catalog without an arm here would silently
    /// land in `body_type="unknown"`, so the test fails loudly to
    /// force the partition update at the same time the new body type
    /// is introduced.
    #[test]
    fn body_type_label_covers_every_body_types_constant() {
        use dds_domain::body_types;
        // Every constant in `dds_domain::body_types` must classify
        // into a non-`unknown` bucket. Adding a new body type
        // without updating `body_type_label` is the regression this
        // test prevents.
        let constants: &[&str] = &[
            body_types::USER_AUTH_ATTESTATION,
            body_types::DEVICE_JOIN,
            body_types::WINDOWS_POLICY,
            body_types::MACOS_POLICY,
            body_types::LINUX_POLICY,
            body_types::MACOS_ACCOUNT_BINDING,
            body_types::SSO_IDENTITY_LINK,
            body_types::SOFTWARE_ASSIGNMENT,
            body_types::SERVICE_PRINCIPAL,
            body_types::SESSION,
        ];
        for c in constants {
            let label = body_type_label(Some(c));
            assert_ne!(
                label, "unknown",
                "body_type_label maps {c:?} into the catch-all unknown bucket — \
                 add a matching arm to body_type_label so the Prometheus \
                 partition stays bounded by the catalog.",
            );
        }
        // Sanity: the absent and out-of-catalog cases both classify
        // as `unknown` so the partition is total.
        assert_eq!(body_type_label(None), "unknown");
        assert_eq!(body_type_label(Some("dds:not-a-real-body-type")), "unknown");
    }

    /// observability-plan.md Phase C — regression test for the
    /// `dds_challenges_outstanding` Prometheus gauge. Pins that
    /// `LocalService::challenges_outstanding` (a) reports zero on a
    /// freshly constructed service, (b) increases monotonically as
    /// challenges are inserted, and (c) drops back as the expiry
    /// sweeper clears them. The B-5 alarm condition is *unbounded
    /// growth* — this gauge is the operator-visible signal that the
    /// sweeper is keeping up.
    #[test]
    fn challenges_outstanding_tracks_store_population() {
        use dds_store::traits::ChallengeStore;

        let (mut svc, _, _) = setup();
        assert_eq!(svc.challenges_outstanding(), Some(0));

        // Insert two challenges with far-future expiry so the sweep
        // is a no-op; gauge must report the live row count.
        let far_future = now_epoch() + 60 * 60;
        svc.store_mut()
            .put_challenge("ch-1", &[7u8; 32], far_future)
            .unwrap();
        svc.store_mut()
            .put_challenge("ch-2", &[8u8; 32], far_future)
            .unwrap();
        assert_eq!(svc.challenges_outstanding(), Some(2));

        // Sweep with a `now` past `far_future` clears both rows;
        // gauge returns to zero.
        svc.store_mut()
            .sweep_expired_challenges(far_future + 1)
            .unwrap();
        assert_eq!(svc.challenges_outstanding(), Some(0));
    }

    /// observability-plan.md Phase C — regression test for the
    /// `dds_sessions_issued_total{via="legacy"}` Prometheus counter.
    /// Pins that direct [`LocalService::issue_session`] callers (the
    /// loadtest harness, in-process Windows account-claim resolver,
    /// any non-FIDO2 entry) advance the `via="legacy"` bucket exactly
    /// once per successful mint. The unauthenticated `POST /v1/session`
    /// HTTP route was removed in the security review (see
    /// `security-gaps.md`), so the production baseline is expected to
    /// be zero — non-zero rate is the regression signal.
    #[test]
    fn issue_session_advances_legacy_telemetry_counter() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let handle = crate::telemetry::install();
        let before = handle.sessions_issued_count("legacy");

        let result = svc
            .issue_session(SessionRequest {
                subject_urn: admin.id.to_urn(),
                device_urn: None,
                requested_resources: vec![],
                duration_secs: 300,
                mfa_verified: false,
                tls_binding: None,
            })
            .expect("session issuance succeeds for self-vouched admin");
        assert!(!result.session_id.is_empty());

        let after = handle.sessions_issued_count("legacy");
        assert_eq!(after, before + 1, "legacy bucket must advance by one");
    }

    /// observability-plan.md Phase C — pins that a *failed*
    /// [`LocalService::issue_session`] call (subject with no granted
    /// purposes) does **not** advance the counter. The bump must
    /// happen at the tail of the success path so the metric reflects
    /// tokens actually returned to the caller.
    #[test]
    fn issue_session_does_not_bump_telemetry_on_failure() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, _, _) = setup();
        let handle = crate::telemetry::install();
        let before = handle.sessions_issued_count("legacy");

        let stranger = Identity::generate("stranger", &mut OsRng);
        let err = svc
            .issue_session(SessionRequest {
                subject_urn: stranger.id.to_urn(),
                device_urn: None,
                requested_resources: vec![],
                duration_secs: 300,
                mfa_verified: false,
                tls_binding: None,
            })
            .expect_err("subject without granted purposes must be rejected");
        // Sanity check the rejection comes from the granted-purpose
        // gate, not somewhere upstream.
        assert!(format!("{err:?}").contains("granted purposes"));

        let after = handle.sessions_issued_count("legacy");
        assert_eq!(after, before, "failure path must not advance counter");
    }

    /// observability-plan.md Phase C — regression test for the
    /// `dds_purpose_lookups_total{result=ok|denied}` Prometheus counter.
    /// Pins that [`LocalService::has_purpose_observed`] funnels both
    /// the grant-granted and grant-denied branches through the
    /// process-global telemetry handle. Uses purposes the `setup()`
    /// helper actually populates (admin holds the three publisher
    /// capabilities + a self-attestation) so the `ok` case is
    /// reproducible without re-deriving the trust-graph fixture.
    ///
    /// Uses `>=` comparisons because the telemetry counters are
    /// process-global and other tests running in parallel may bump them
    /// between the snapshot and the assertion. Re-snapshots between the
    /// two branches to avoid cumulative drift from parallel interference.
    #[test]
    fn has_purpose_observed_advances_ok_and_denied_telemetry_counters() {
        let (svc, admin, _) = setup();
        let handle = crate::telemetry::install();

        // OK branch: admin self-vouched for `dds:policy-publisher-windows`
        // in `setup()`, so the gate must pass.
        let ok_before = handle.purpose_lookups_count("ok");
        {
            let g = svc.trust_graph.read().unwrap();
            assert!(svc.has_purpose_observed(
                &g,
                &admin.id.to_urn(),
                dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS,
            ));
        }
        assert!(
            handle.purpose_lookups_count("ok") > ok_before,
            "ok bucket must advance on grant-granted (before={ok_before}, after={})",
            handle.purpose_lookups_count("ok")
        );

        // DENIED branch: re-snapshot denied baseline immediately before the
        // call so parallel-test noise in the window before this point does
        // not contaminate the delta check.
        let denied_before = handle.purpose_lookups_count("denied");
        {
            let g = svc.trust_graph.read().unwrap();
            assert!(!svc.has_purpose_observed(
                &g,
                "urn:dds:stranger-test-7l3p",
                dds_core::token::purpose::SOFTWARE_PUBLISHER,
            ));
        }
        assert!(
            handle.purpose_lookups_count("denied") > denied_before,
            "denied bucket must advance on grant-denied (before={denied_before}, after={})",
            handle.purpose_lookups_count("denied")
        );
    }

    /// observability-plan.md Phase C — regression test for the
    /// `dds_fido2_attestation_verify_total{result, fmt}` Prometheus
    /// counter. Pins that the shared helper
    /// [`LocalService::verify_attestation_observed`] funnels both the
    /// success branch (a real `fmt=none` attestation built via
    /// [`dds_domain::fido2::build_none_attestation`]) and the failure
    /// branch (garbage bytes that fail CBOR decode before `fmt` is
    /// known) through the process-global telemetry handle. The
    /// success branch labels `fmt` with the authenticator-advertised
    /// value (`none`), and the failure branch uniformly labels `fmt`
    /// as `unknown` because the verifier rejects before the `fmt`
    /// field is parsed.
    #[test]
    fn verify_attestation_observed_advances_ok_and_fail_telemetry_buckets() {
        use ed25519_dalek::SigningKey;
        let handle = crate::telemetry::install();
        let ok_none_before = handle.fido2_attestation_verify_count("ok", "none");
        let fail_unknown_before = handle.fido2_attestation_verify_count("fail", "unknown");

        // OK branch: synthesize a real `fmt=none` attestation object
        // and let the verifier accept it via `allow_unattested=true`.
        let cred_sk = SigningKey::generate(&mut OsRng);
        let cred_pk = cred_sk.verifying_key();
        let rp_id = "example.com";
        let attestation = dds_domain::fido2::build_none_attestation(rp_id, b"cred-tel", &cred_pk);
        // `client_data_hash` is irrelevant for `fmt=none` (no attStmt
        // signature to verify); zeros suffice.
        let client_data_hash = [0u8; 32];
        let parsed = LocalService::<MemoryBackend>::verify_attestation_observed(
            &attestation,
            &client_data_hash,
            true,
        )
        .expect("none-attestation accepted with allow_unattested=true");
        assert_eq!(parsed.fmt, "none");
        assert_eq!(
            handle.fido2_attestation_verify_count("ok", "none"),
            ok_none_before + 1,
            "ok/none bucket must advance by one on a successful fmt=none verify"
        );
        assert_eq!(
            handle.fido2_attestation_verify_count("fail", "unknown"),
            fail_unknown_before,
            "fail/unknown bucket must not advance on a successful verify"
        );

        // FAIL branch: garbage bytes — the CBOR decode rejects before
        // fmt is identified, so the bump emits `fmt="unknown"`.
        let err = LocalService::<MemoryBackend>::verify_attestation_observed(
            b"not cbor",
            &client_data_hash,
            false,
        )
        .expect_err("garbage bytes must be rejected");
        let _ = err; // we don't pin the error variant — the verifier owns the message.
        assert_eq!(
            handle.fido2_attestation_verify_count("fail", "unknown"),
            fail_unknown_before + 1,
            "fail/unknown bucket must advance by one on verifier rejection"
        );
        assert_eq!(
            handle.fido2_attestation_verify_count("ok", "none"),
            ok_none_before + 1,
            "ok/none bucket must not advance on a failed verify"
        );
    }

    /// observability-plan.md Phase C — regression test for the
    /// `dds_fido2_assertions_total{result}` Prometheus counter. Pins
    /// that every named exit branch of
    /// [`LocalService::verify_assertion_common`] (consumed by
    /// `issue_session_from_assertion` and `admin_vouch`) advances the
    /// matching bucket exactly once via the [`AssertionMetricGuard`]
    /// drop-guard. Exercises:
    ///
    /// - `result="ok"` — the happy path: enroll a user, fetch a
    ///   challenge, build a fully-valid assertion, drive
    ///   `verify_assertion_common`.
    /// - `result="signature"` — an assertion signed by a different
    ///   private key than the one enrolled.
    /// - `result="rp_id"` — an assertion whose `auth_data` carries
    ///   the SHA-256 of a *different* relying-party identifier.
    /// - `result="up"` — an assertion whose `auth_data` flags byte
    ///   has the User-Present (UP) bit cleared.
    /// - `result="sign_count"` — replay of a previously-presented
    ///   sign-count value, caught by the
    ///   `CredentialStateStore::bump_sign_count` atomic check.
    /// - `result="other"` — a `credential_id` that the trust graph
    ///   has no record of (lookup miss).
    ///
    /// The catalog's `uv` bucket is *not* covered here because
    /// `verify_assertion_common` itself does not gate on the
    /// User-Verified flag; UV is reported through
    /// [`CommonAssertionOutput::user_verified`] and gated by the
    /// privileged caller (`admin_vouch`, AUDIT-2026-06-12 R2) *after*
    /// the verifier — and the metric guard — have already exited with
    /// `result="ok"`. A future in-verifier UV gate can extend both
    /// this test and the renderer test side-by-side without renaming
    /// the metric.
    #[test]
    fn verify_assertion_common_advances_each_result_bucket() {
        use dds_domain::fido2::{build_assertion_auth_data, build_packed_self_attestation};
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::Digest;
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let handle = crate::telemetry::install();

        // Enroll a user with an Ed25519 packed self-attestation so the
        // credential is in the trust graph.
        let (mut svc, _, _) = setup();
        svc.set_verify_fido2(true);
        let cred_sk = SigningKey::generate(&mut OsRng);
        let cred_bytes = b"cred-assert-bucket-test";
        let rp_id = "dds.local";
        let attestation = build_packed_self_attestation(rp_id, cred_bytes, &cred_sk, &[0u8; 32]);
        let cred_id_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cred_bytes);
        let _ = svc
            .enroll_user(EnrollUserRequest {
                label: "alice-bucket".into(),
                credential_id: cred_id_b64.clone(),
                attestation_object: attestation,
                client_data_hash: vec![0u8; 32],
                rp_id: rp_id.into(),
                display_name: "Alice".into(),
                authenticator_type: "platform".into(),
                challenge_id: None,
                client_data_json: None,
            })
            .expect("enroll_user must succeed for bucket-test setup");

        // Helper: insert a fresh challenge into the store and return
        // its id + base64url challenge bytes the way the production
        // path would.
        let mut next_challenge = 0u32;
        let mut put_challenge = |svc: &mut LocalService<MemoryBackend>| -> (String, String) {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            next_challenge += 1;
            let id = format!("ch-bucket-{next_challenge}");
            let bytes = [next_challenge as u8; 32];
            let far_future = now_epoch() + 600;
            svc.store_mut()
                .put_challenge(&id, &bytes, far_future)
                .expect("put_challenge");
            (id, URL_SAFE_NO_PAD.encode(bytes))
        };

        // Helper: build a full clientDataJSON-style assertion against
        // a given (signing key, rp_id, sign_count, challenge,
        // auth-data override). Returns a populated
        // `AssertionSessionRequest`.
        let build_req = |credential_id: &str,
                         challenge_id: &str,
                         challenge_b64url: &str,
                         signing_sk: &SigningKey,
                         auth_data: Vec<u8>|
         -> AssertionSessionRequest {
            let cdj = format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"https://{rp_id}"}}"#,
                rp_id = rp_id,
            );
            let cdh = sha2::Sha256::digest(cdj.as_bytes());
            let mut signed_msg = Vec::new();
            signed_msg.extend_from_slice(&auth_data);
            signed_msg.extend_from_slice(&cdh);
            let sig = signing_sk.sign(&signed_msg);
            AssertionSessionRequest {
                subject_urn: None,
                credential_id: credential_id.to_string(),
                challenge_id: challenge_id.to_string(),
                client_data_hash: cdh.to_vec(),
                client_data_json: Some(cdj.into_bytes()),
                authenticator_data: auth_data,
                signature: sig.to_bytes().to_vec(),
                duration_secs: None,
            }
        };

        // -------- result="ok" -------------------------------------------------
        let ok_before = handle.fido2_assertions_count("ok");
        let (ch_id, ch_b64) = put_challenge(&mut svc);
        let req = build_req(
            &cred_id_b64,
            &ch_id,
            &ch_b64,
            &cred_sk,
            build_assertion_auth_data(rp_id, 1),
        );
        let _ = svc
            .verify_assertion_common(
                &req.credential_id,
                &req.challenge_id,
                &req.client_data_hash,
                req.client_data_json.as_deref(),
                &req.authenticator_data,
                &req.signature,
            )
            .expect("happy-path assertion must verify");
        assert_eq!(
            handle.fido2_assertions_count("ok"),
            ok_before + 1,
            "ok bucket must advance once on a happy-path assertion"
        );

        // -------- result="signature" -----------------------------------------
        let sig_before = handle.fido2_assertions_count("signature");
        let wrong_sk = SigningKey::generate(&mut OsRng);
        let (ch_id, ch_b64) = put_challenge(&mut svc);
        // sign_count=2 (monotonic forward from the ok bucket above).
        let req = build_req(
            &cred_id_b64,
            &ch_id,
            &ch_b64,
            &wrong_sk, // wrong key → BadSignature
            build_assertion_auth_data(rp_id, 2),
        );
        let err = svc
            .verify_assertion_common(
                &req.credential_id,
                &req.challenge_id,
                &req.client_data_hash,
                req.client_data_json.as_deref(),
                &req.authenticator_data,
                &req.signature,
            )
            .expect_err("wrong-key assertion must reject");
        let _ = err;
        assert_eq!(
            handle.fido2_assertions_count("signature"),
            sig_before + 1,
            "signature bucket must advance on Fido2Error::BadSignature"
        );

        // -------- result="up" -------------------------------------------------
        let up_before = handle.fido2_assertions_count("up");
        let (ch_id, ch_b64) = put_challenge(&mut svc);
        // Hand-build auth_data with the UP bit cleared. Layout:
        //   rpIdHash (32) | flags (1) | signCount (4)
        let mut auth_data = build_assertion_auth_data(rp_id, 3);
        auth_data[32] &= !0x01; // clear UP bit
        let req = build_req(
            &cred_id_b64,
            &ch_id,
            &ch_b64,
            &cred_sk, // correct key — signature verifies, UP fails
            auth_data,
        );
        let err = svc
            .verify_assertion_common(
                &req.credential_id,
                &req.challenge_id,
                &req.client_data_hash,
                req.client_data_json.as_deref(),
                &req.authenticator_data,
                &req.signature,
            )
            .expect_err("UP-clear assertion must reject");
        let _ = err;
        assert_eq!(
            handle.fido2_assertions_count("up"),
            up_before + 1,
            "up bucket must advance when UP flag is cleared"
        );

        // -------- result="rp_id" ---------------------------------------------
        let rp_before = handle.fido2_assertions_count("rp_id");
        let (ch_id, ch_b64) = put_challenge(&mut svc);
        // Build auth_data against a *different* rp_id, then sign over
        // that auth_data so the signature step passes — only the
        // rp_id_hash should mismatch the enrolled rp_id.
        let auth_data = build_assertion_auth_data("evil.example", 4);
        let req = build_req(&cred_id_b64, &ch_id, &ch_b64, &cred_sk, auth_data);
        let err = svc
            .verify_assertion_common(
                &req.credential_id,
                &req.challenge_id,
                &req.client_data_hash,
                req.client_data_json.as_deref(),
                &req.authenticator_data,
                &req.signature,
            )
            .expect_err("wrong-rp_id assertion must reject");
        let _ = err;
        assert_eq!(
            handle.fido2_assertions_count("rp_id"),
            rp_before + 1,
            "rp_id bucket must advance when rp_id_hash mismatches enrolled relying party"
        );

        // -------- result="sign_count" ----------------------------------------
        let sc_before = handle.fido2_assertions_count("sign_count");
        let (ch_id, ch_b64) = put_challenge(&mut svc);
        // sign_count=1 — already consumed by the ok bucket above.
        let req = build_req(
            &cred_id_b64,
            &ch_id,
            &ch_b64,
            &cred_sk,
            build_assertion_auth_data(rp_id, 1),
        );
        let err = svc
            .verify_assertion_common(
                &req.credential_id,
                &req.challenge_id,
                &req.client_data_hash,
                req.client_data_json.as_deref(),
                &req.authenticator_data,
                &req.signature,
            )
            .expect_err("sign_count replay must reject");
        let _ = err;
        assert_eq!(
            handle.fido2_assertions_count("sign_count"),
            sc_before + 1,
            "sign_count bucket must advance on StoreError::SignCountReplay"
        );

        // -------- result="other" ---------------------------------------------
        // An unknown credential_id never reaches the named branches —
        // the trust-graph lookup rejects first, falling through to the
        // default `other` bucket.
        let other_before = handle.fido2_assertions_count("other");
        let (ch_id, ch_b64) = put_challenge(&mut svc);
        let req = build_req(
            "no-such-credential-id-b64",
            &ch_id,
            &ch_b64,
            &cred_sk,
            build_assertion_auth_data(rp_id, 99),
        );
        let err = svc
            .verify_assertion_common(
                &req.credential_id,
                &req.challenge_id,
                &req.client_data_hash,
                req.client_data_json.as_deref(),
                &req.authenticator_data,
                &req.signature,
            )
            .expect_err("unknown credential must reject");
        let _ = err;
        assert_eq!(
            handle.fido2_assertions_count("other"),
            other_before + 1,
            "other bucket must advance on credential lookup miss"
        );

        // The catalog's `uv` bucket must remain untouched — the
        // UV-required gate (AUDIT-2026-06-12 R2) lives in `admin_vouch`,
        // downstream of this verifier, so it never reaches this metric.
        assert_eq!(
            handle.fido2_assertions_count("uv"),
            0,
            "uv bucket is reserved for an in-verifier UV gate and must not advance"
        );
    }

    /// **AUDIT-2026-06-12 R2** — regression: `admin_vouch` must reject a
    /// cryptographically valid assertion whose User-Verified flag (UV,
    /// flags bit 0x04) is clear, and accept the identical flow once UV
    /// is set. The Windows tray client requests UV=REQUIRED at
    /// getAssertion time, but that lives in the client binary — a
    /// tampered client can submit a UP-only assertion, so the
    /// "stolen-but-presence-unlocked admin key cannot vouch" guarantee
    /// holds only if the node enforces UV server-side at the vouch
    /// boundary.
    #[test]
    fn admin_vouch_rejects_assertion_without_uv() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::fido2::build_assertion_auth_data;
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::Digest;

        let (mut svc, _, _) = setup();
        svc.set_verify_fido2(true);
        let data_dir = tempfile::tempdir().expect("tempdir for admin_keys");
        svc.set_data_dir(data_dir.path().to_path_buf());

        // The vouching admin. Built by hand because `enroll_user` hides
        // its key: a vouch signed by any other key is refused by the graph.
        let cred_sk = SigningKey::generate(&mut OsRng);
        let cred_bytes = b"cred-admin-vouch-uv";
        let rp_id = "dds.local";
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_bytes);
        let admin = Identity::generate("vouching-admin-uv", &mut OsRng);
        let admin_urn = admin.id.to_urn();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(self_issued_user_attestation(
                &admin,
                "attest-vouching-admin-uv",
                rp_id,
                cred_bytes,
                &cred_sk,
            ))
            .expect("admin attestation");

        // Promote the credential owner to bootstrap admin: trusted
        // root, bootstrap URN (so the H-8 capability gate does not
        // apply), and a persisted signing key for vouch minting.
        svc.trusted_roots.insert(admin_urn.clone());
        svc.set_bootstrap_admin_urn(Some(admin_urn.clone()));
        svc.store_admin_key(&admin_urn, &admin.signing_key)
            .expect("persist admin signing key");

        // The vouch subject needs an attestation in the graph (step 9
        // of `admin_vouch` computes `vch_sum` from it).
        let subject = Identity::generate("vouch-subject-uv", &mut OsRng);
        let subject_urn = subject.id.to_urn();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(make_attest_for_publisher_setup(&subject))
            .expect("subject attestation");

        // Helper: assemble a full `AdminVouchRequest` around the given
        // auth_data — fresh challenge, matching clientDataJSON, valid
        // signature. Everything except the flags byte is held valid so
        // a reject can only come from the flag gates.
        let mut next = 0u8;
        let mut vouch_req =
            |svc: &mut LocalService<MemoryBackend>, auth_data: Vec<u8>| -> AdminVouchRequest {
                next += 1;
                let ch_id = format!("ch-vouch-uv-{next}");
                let ch_bytes = [0x40 + next; 32];
                svc.store_mut()
                    .put_challenge(&ch_id, &ch_bytes, now_epoch() + 600)
                    .expect("put_challenge");
                let ch_b64 = URL_SAFE_NO_PAD.encode(ch_bytes);
                let cdj = format!(
                    r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"https://{rp_id}"}}"#
                );
                let cdh = sha2::Sha256::digest(cdj.as_bytes());
                let mut signed_msg = Vec::new();
                signed_msg.extend_from_slice(&auth_data);
                signed_msg.extend_from_slice(&cdh);
                let sig = cred_sk.sign(&signed_msg);
                AdminVouchRequest {
                    subject_urn: subject_urn.clone(),
                    credential_id: cred_id_b64.clone(),
                    challenge_id: ch_id,
                    client_data_hash: cdh.to_vec(),
                    client_data_json: Some(cdj.into_bytes()),
                    authenticator_data: auth_data,
                    signature: sig.to_bytes().to_vec(),
                    purpose: None,
                }
            };

        // UV clear, UP still set (flags 0x01): the assertion passes the
        // shared verifier, so the reject must come from the R2 gate.
        let mut auth_data = build_assertion_auth_data(rp_id, 1);
        auth_data[32] &= !0x04; // clear UV; UP (0x01) stays set
        let req = vouch_req(&mut svc, auth_data);
        let err = svc
            .admin_vouch(req)
            .expect_err("UP-only assertion must not mint an admin vouch");
        match &err {
            ServiceError::Refused(r) => {
                assert_eq!(r.code, RefusalCode::PinRequired);
                assert!(
                    r.detail.contains("user-verified (UV)"),
                    "reject must name the UV requirement, got: {}",
                    r.detail
                );
            }
            other => {
                panic!("expected a PIN refusal for UV-clear assertion, got: {other:?}")
            }
        }

        // UV set (helper default flags 0x05 = UP|UV): the identical
        // flow must succeed end-to-end.
        let req = vouch_req(&mut svc, build_assertion_auth_data(rp_id, 2));
        let ok = svc
            .admin_vouch(req)
            .expect("UV-set assertion must mint the vouch");
        assert_eq!(ok.subject_urn, subject_urn);
        assert_eq!(ok.admin_urn, admin_urn);
    }

    /// End-to-end offboarding: an admin vouches a user (dds:session),
    /// then revokes that vouch via `admin_revoke_vouch`. After revoke,
    /// the user must show as `revoked` in the enrolled-users listing and
    /// be hidden from the default (Credential-Provider) view.
    #[test]
    fn admin_revoke_vouch_offboards_user() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::DomainDocument;
        use dds_domain::fido2::{build_assertion_auth_data, build_packed_self_attestation};
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::Digest;

        let (mut svc, _, _) = setup();
        svc.set_verify_fido2(true);
        let data_dir = tempfile::tempdir().expect("tempdir");
        svc.set_data_dir(data_dir.path().to_path_buf());

        // Bootstrap admin: build the attestation self-signed by the SAME
        // identity whose key we persist, so vouches this admin mints
        // pass `verify_issuer_binding` and actually land in the graph.
        // (enroll_user hides its ephemeral key, so a persisted-key admin
        // must be constructed by hand.) The FIDO2 credential (cred_sk)
        // is separate — it authenticates the ceremony assertion.
        let rp_id = "dds.local";
        let admin_ident = Identity::generate("offboard-admin", &mut OsRng);
        let admin_urn = admin_ident.id.to_urn();
        let cred_sk = SigningKey::generate(&mut OsRng);
        let cred_bytes = b"cred-offboard-admin";
        let attestation = build_packed_self_attestation(rp_id, cred_bytes, &cred_sk, &[0u8; 32]);
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_bytes);
        let admin_doc = UserAuthAttestation {
            credential_id: cred_id_b64.clone(),
            attestation_object: attestation,
            client_data_hash: vec![0u8; 32],
            rp_id: rp_id.into(),
            user_display_name: "Offboard Admin".into(),
            authenticator_type: "platform".into(),
        };
        let mut admin_payload = svc.make_attest_payload(&admin_ident);
        admin_doc.embed(&mut admin_payload).unwrap();
        let admin_attest = Token::sign(admin_payload, &admin_ident.signing_key).unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(admin_attest)
            .expect("admin attestation");
        svc.trusted_roots.insert(admin_urn.clone());
        svc.set_bootstrap_admin_urn(Some(admin_urn.clone()));
        svc.store_admin_key(&admin_urn, &admin_ident.signing_key)
            .expect("persist admin key");

        // Enroll the user as a real FIDO2 user so its attestation embeds
        // a UserAuthAttestation (list_enrolled_users skips plain attests).
        let user_cred_sk = SigningKey::generate(&mut OsRng);
        let user_cred_bytes = b"cred-offboard-user";
        let user_attestation =
            build_packed_self_attestation(rp_id, user_cred_bytes, &user_cred_sk, &[0u8; 32]);
        let subject_urn = svc
            .enroll_user(EnrollUserRequest {
                label: "offboard-user".into(),
                credential_id: URL_SAFE_NO_PAD.encode(user_cred_bytes),
                attestation_object: user_attestation,
                client_data_hash: vec![0u8; 32],
                rp_id: rp_id.into(),
                display_name: "Offboard User".into(),
                authenticator_type: "platform".into(),
                challenge_id: None,
                client_data_json: None,
            })
            .expect("user enroll")
            .urn;

        // Assertion builder — fresh challenge + valid signature each call.
        let mut n = 0u8;
        let mut assertion = |svc: &mut LocalService<MemoryBackend>| {
            n += 1;
            let ch_id = format!("ch-offb-{n}");
            let ch_bytes = [0x30 + n; 32];
            svc.store_mut()
                .put_challenge(&ch_id, &ch_bytes, now_epoch() + 600)
                .unwrap();
            let ch_b64 = URL_SAFE_NO_PAD.encode(ch_bytes);
            let cdj = format!(
                r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"https://{rp_id}"}}"#
            );
            let cdh = sha2::Sha256::digest(cdj.as_bytes());
            let auth_data = build_assertion_auth_data(rp_id, n as u32); // flags 0x05 = UP|UV
            let mut signed = Vec::new();
            signed.extend_from_slice(&auth_data);
            signed.extend_from_slice(&cdh);
            let sig = cred_sk.sign(&signed);
            (
                ch_id,
                cdh.to_vec(),
                cdj.into_bytes(),
                auth_data,
                sig.to_bytes().to_vec(),
            )
        };

        // Approve the user.
        let (ch_id, cdh, cdj, auth_data, sig) = assertion(&mut svc);
        svc.admin_vouch(AdminVouchRequest {
            subject_urn: subject_urn.clone(),
            credential_id: cred_id_b64.clone(),
            challenge_id: ch_id,
            client_data_hash: cdh,
            client_data_json: Some(cdj),
            authenticator_data: auth_data,
            signature: sig,
            purpose: None, // dds:session
        })
        .expect("vouch");

        // User is now visible + vouched, not revoked.
        let listed = svc.list_enrolled_users("", false).unwrap();
        let u = listed
            .iter()
            .find(|u| u.subject_urn == subject_urn)
            .unwrap();
        assert!(
            u.vouched && !u.revoked,
            "user approved and active (vouched={}, revoked={})",
            u.vouched,
            u.revoked
        );

        // Offboard: revoke the admin's vouches for the subject.
        let (ch_id, cdh, cdj, auth_data, sig) = assertion(&mut svc);
        let r = svc
            .admin_revoke_vouch(AdminRevokeVouchRequest {
                subject_urn: subject_urn.clone(),
                credential_id: cred_id_b64.clone(),
                challenge_id: ch_id,
                client_data_hash: cdh,
                client_data_json: Some(cdj),
                authenticator_data: auth_data,
                signature: sig,
                purpose: None,
            })
            .expect("revoke-vouch");
        assert_eq!(r.revoked.len(), 1, "one vouch revoked");
        assert!(r.foreign.is_empty(), "no foreign vouches");
        assert!(
            !r.revoke_tokens.is_empty(),
            "revoke token minted for gossip"
        );

        // Default listing hides the offboarded user; include_revoked shows it.
        let default_list = svc.list_enrolled_users("", false).unwrap();
        assert!(
            !default_list.iter().any(|u| u.subject_urn == subject_urn),
            "offboarded user hidden from CP tile view"
        );
        let full_list = svc.list_enrolled_users("", true).unwrap();
        let u = full_list
            .iter()
            .find(|u| u.subject_urn == subject_urn)
            .expect("visible with include_revoked");
        assert!(u.revoked && !u.vouched, "shows as offboarded");

        // Idempotency: a second revoke finds nothing live to revoke.
        let (ch_id, cdh, cdj, auth_data, sig) = assertion(&mut svc);
        let err = svc.admin_revoke_vouch(AdminRevokeVouchRequest {
            subject_urn: subject_urn.clone(),
            credential_id: cred_id_b64,
            challenge_id: ch_id,
            client_data_hash: cdh,
            client_data_json: Some(cdj),
            authenticator_data: auth_data,
            signature: sig,
            purpose: None,
        });
        assert!(
            err.is_err(),
            "nothing left to revoke → error, not a double-revoke"
        );
    }

    /// **Single-node review 2026-10-13.** A `dds:admin` vouch signed by an
    /// identity that is NOT a trusted root — which any admitted peer can
    /// put into the replicated graph — must not demote a config-anchored
    /// root. Before the fix the demotion branch treated any such vouch as
    /// evidence the root had been "promoted" and, finding no live vouch
    /// from a current root, dropped it from `trusted_roots` on every node
    /// (and persisted that to node.toml).
    #[test]
    fn forged_admin_vouch_from_non_root_cannot_demote_config_anchored_root() {
        let (mut svc, admin, _) = setup();
        let data_dir = tempfile::tempdir().expect("tempdir");
        svc.set_data_dir(data_dir.path().to_path_buf());
        svc.set_bootstrap_admin_urn(Some(admin.id.to_urn()));

        // A second root anchored purely by config (the shape every
        // provisioning-bundle-seeded member node has for the founding
        // admin, and every hand-edited `trusted_roots` entry).
        let anchored = Identity::generate("anchored-root", &mut OsRng);
        let anchored_attest = make_attest_for_publisher_setup(&anchored);
        let anchored_hash = anchored_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(anchored_attest)
            .unwrap();
        svc.trusted_roots.insert(anchored.id.to_urn());

        // Mallory is nobody: a fresh identity with no chain to any root.
        let mallory = Identity::generate("mallory", &mut OsRng);
        let forged = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: "forged-admin-vouch".into(),
                sub: anchored.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some(dds_core::token::purpose::ADMIN.to_string()),
                vch_iss: Some(anchored.id.to_urn()),
                vch_sum: Some(anchored_hash),
                revokes: None,
                iat: now_epoch(),
                exp: Some(now_epoch() + 365 * 86400),
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();
        // The graph accepts it: signature-valid, shape-valid. That is the
        // whole point — ingest does not (and cannot) require vouches to
        // chain to a root, so the reconcile rule has to be robust to it.
        svc.trust_graph.write().unwrap().add_token(forged).unwrap();

        svc.reconcile_trusted_roots();
        assert!(
            svc.trusted_roots.contains(&anchored.id.to_urn()),
            "a dds:admin vouch from a non-root must not demote a config-anchored root"
        );
        assert!(
            svc.trusted_roots.contains(&admin.id.to_urn()),
            "the bootstrap admin is untouched"
        );
        assert!(
            !svc.trusted_roots.contains(&mallory.id.to_urn()),
            "and the forger certainly does not get promoted"
        );
    }

    /// Demotion still cascades: revoking the bootstrap admin's `dds:admin`
    /// vouch for R2 demotes R2 *and* the sub-admin R3 that R2 promoted,
    /// in one reconcile pass, even though R2's vouch for R3 is unrevoked.
    #[test]
    fn demotion_cascades_through_sub_admins_in_one_pass() {
        let (mut svc, admin, _) = setup();
        let data_dir = tempfile::tempdir().expect("tempdir");
        svc.set_data_dir(data_dir.path().to_path_buf());
        svc.set_bootstrap_admin_urn(Some(admin.id.to_urn()));

        let r2 = Identity::generate("r2", &mut OsRng);
        let r3 = Identity::generate("r3", &mut OsRng);
        let r2_attest = make_attest_for_publisher_setup(&r2);
        let r3_attest = make_attest_for_publisher_setup(&r3);
        let r2_hash = r2_attest.payload_hash();
        let r3_hash = r3_attest.payload_hash();
        let admin_vouch = |voucher: &Identity, subject: &Identity, hash: String, jti: &str| {
            Token::sign(
                TokenPayload {
                    iss: voucher.id.to_urn(),
                    iss_key: voucher.public_key.clone(),
                    jti: jti.into(),
                    sub: subject.id.to_urn(),
                    kind: TokenKind::Vouch,
                    purpose: Some(dds_core::token::purpose::ADMIN.to_string()),
                    vch_iss: Some(subject.id.to_urn()),
                    vch_sum: Some(hash),
                    revokes: None,
                    iat: now_epoch(),
                    exp: Some(now_epoch() + 365 * 86400),
                    body_type: None,
                    body_cbor: None,
                },
                &voucher.signing_key,
            )
            .unwrap()
        };
        {
            let mut g = svc.trust_graph.write().unwrap();
            g.add_token(r2_attest).unwrap();
            g.add_token(r3_attest).unwrap();
            g.add_token(admin_vouch(&admin, &r2, r2_hash, "vouch-r2"))
                .unwrap();
            g.add_token(admin_vouch(&r2, &r3, r3_hash, "vouch-r3"))
                .unwrap();
        }
        svc.reconcile_trusted_roots();
        assert!(svc.trusted_roots.contains(&r2.id.to_urn()));
        assert!(
            svc.trusted_roots.contains(&r3.id.to_urn()),
            "r3 promoted via r2"
        );

        let revoke = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "revoke-r2".into(),
                sub: r2.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-r2".into()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(revoke).unwrap();
        svc.reconcile_trusted_roots();
        assert!(!svc.trusted_roots.contains(&r2.id.to_urn()), "r2 demoted");
        assert!(
            !svc.trusted_roots.contains(&r3.id.to_urn()),
            "r3's promoter lost root status in the same pass, so r3 is demoted too"
        );
        assert!(svc.trusted_roots.contains(&admin.id.to_urn()));
    }

    /// `reconcile_trusted_roots` promotes a subject holding a live
    /// `dds:admin` vouch from a root, and demotes a root whose only
    /// `dds:admin` vouch was revoked — the cross-node admin
    /// promotion/demotion propagation the offboarding relies on.
    #[test]
    fn reconcile_trusted_roots_promotes_and_demotes() {
        let (mut svc, admin, _) = setup();
        let data_dir = tempfile::tempdir().expect("tempdir");
        svc.set_data_dir(data_dir.path().to_path_buf());
        svc.set_bootstrap_admin_urn(Some(admin.id.to_urn()));

        // A second identity gets a dds:admin vouch from the bootstrap admin.
        let admin2 = Identity::generate("admin2", &mut OsRng);
        let admin2_attest = make_attest_for_publisher_setup(&admin2);
        let admin2_hash = admin2_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(admin2_attest)
            .unwrap();
        let admin_vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "vouch-admin2".into(),
                sub: admin2.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some(dds_core::token::purpose::ADMIN.to_string()),
                vch_iss: Some(admin2.id.to_urn()),
                vch_sum: Some(admin2_hash),
                revokes: None,
                iat: now_epoch(),
                exp: Some(now_epoch() + 365 * 86400),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(admin_vouch)
            .unwrap();

        assert!(!svc.trusted_roots.contains(&admin2.id.to_urn()));
        svc.reconcile_trusted_roots();
        assert!(
            svc.trusted_roots.contains(&admin2.id.to_urn()),
            "live dds:admin vouch from a root promotes the subject"
        );

        // Revoke the dds:admin vouch → reconcile demotes admin2.
        let revoke = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "revoke-admin2".into(),
                sub: admin2.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-admin2".into()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(revoke).unwrap();
        svc.reconcile_trusted_roots();
        assert!(
            !svc.trusted_roots.contains(&admin2.id.to_urn()),
            "revoked dds:admin vouch demotes the subject"
        );
        // The bootstrap admin (no vouch, config-anchored) is never demoted.
        assert!(svc.trusted_roots.contains(&admin.id.to_urn()));
    }

    /// Demotion must be **transitive** and must respect **surviving
    /// co-vouches**: (a) offboarding an admin R also demotes the sub-admin
    /// S that R promoted (once R leaves the root set, S's vouch-from-R stops
    /// counting); (b) if a second still-root admin also vouched S, S stays.
    #[test]
    fn reconcile_trusted_roots_demotion_is_transitive_and_covouch_aware() {
        let (mut svc, boot, _) = setup();
        let data_dir = tempfile::tempdir().expect("tempdir");
        svc.set_data_dir(data_dir.path().to_path_buf());
        svc.set_bootstrap_admin_urn(Some(boot.id.to_urn()));

        // Helper: enroll `who` (attestation) + a dds:admin vouch from `by`.
        let admin_purpose = dds_core::token::purpose::ADMIN;
        let mk_admin_vouch = |svc: &mut LocalService<MemoryBackend>,
                              who: &Identity,
                              by: &Identity,
                              jti: &str,
                              enroll: bool| {
            if enroll {
                let att = make_attest_for_publisher_setup(who);
                svc.trust_graph.write().unwrap().add_token(att).unwrap();
            }
            let hash = svc
                .trust_graph
                .read()
                .unwrap()
                .attestations_iter()
                .find(|t| t.payload.sub == who.id.to_urn())
                .map(|t| t.payload_hash())
                .unwrap();
            let v = Token::sign(
                TokenPayload {
                    iss: by.id.to_urn(),
                    iss_key: by.public_key.clone(),
                    jti: jti.into(),
                    sub: who.id.to_urn(),
                    kind: TokenKind::Vouch,
                    purpose: Some(admin_purpose.to_string()),
                    vch_iss: Some(who.id.to_urn()),
                    vch_sum: Some(hash),
                    revokes: None,
                    iat: now_epoch(),
                    exp: Some(now_epoch() + 365 * 86400),
                    body_type: None,
                    body_cbor: None,
                },
                &by.signing_key,
            )
            .unwrap();
            svc.trust_graph.write().unwrap().add_token(v).unwrap();
        };

        // boot → R → S (chain of promotions).
        let r = Identity::generate("admin-r", &mut OsRng);
        let s = Identity::generate("admin-s", &mut OsRng);
        mk_admin_vouch(&mut svc, &r, &boot, "vouch-boot-r", true);
        svc.reconcile_trusted_roots();
        assert!(
            svc.trusted_roots.contains(&r.id.to_urn()),
            "R promoted by boot"
        );
        mk_admin_vouch(&mut svc, &s, &r, "vouch-r-s", true);
        svc.reconcile_trusted_roots();
        assert!(
            svc.trusted_roots.contains(&s.id.to_urn()),
            "S promoted by R"
        );

        // Offboard R: revoke boot's vouch of R. A single reconcile must
        // cascade — R demoted, and then S demoted (its only vouch was from R).
        let revoke_r = Token::sign(
            TokenPayload {
                iss: boot.id.to_urn(),
                iss_key: boot.public_key.clone(),
                jti: "revoke-boot-r".into(),
                sub: r.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-boot-r".into()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &boot.signing_key,
        )
        .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(revoke_r)
            .unwrap();
        svc.reconcile_trusted_roots();
        assert!(!svc.trusted_roots.contains(&r.id.to_urn()), "R demoted");
        assert!(
            !svc.trusted_roots.contains(&s.id.to_urn()),
            "S demoted transitively once R left the root set"
        );

        // Co-vouch case: boot ALSO vouches S directly, then R's vouch of S
        // is revoked. S must remain a root (boot's live vouch survives).
        mk_admin_vouch(&mut svc, &s, &boot, "vouch-boot-s", false);
        svc.reconcile_trusted_roots();
        assert!(
            svc.trusted_roots.contains(&s.id.to_urn()),
            "S re-promoted by boot"
        );
        let revoke_rs = Token::sign(
            TokenPayload {
                iss: r.id.to_urn(),
                iss_key: r.public_key.clone(),
                jti: "revoke-r-s".into(),
                sub: s.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-r-s".into()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &r.signing_key,
        )
        .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(revoke_rs)
            .unwrap();
        svc.reconcile_trusted_roots();
        assert!(
            svc.trusted_roots.contains(&s.id.to_urn()),
            "S stays a root: boot's co-vouch is still live"
        );
    }

    #[test]
    fn lists_skip_revoked_and_burned() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-rb", vec!["workstation".into()], None);

        let policy = baseline_policy(
            "p:will-revoke",
            PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let policy_token = attest_with_body(&admin, "p-revoke", &policy);
        let policy_jti = policy_token.payload.jti.clone();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(policy_token)
            .unwrap();

        assert_eq!(svc.list_applicable_windows_policies(&dev).unwrap().len(), 1);

        // Revoke the policy: same issuer signs a Revoke targeting
        // the policy JTI. The trust graph drops it from the listing.
        // Note: revocation tokens *must not* carry an `exp` — the
        // token validator enforces that (RevocationMustNotExpire).
        let revoke = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "revoke-1".into(),
                sub: admin.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some(policy_jti),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(revoke).unwrap();

        assert_eq!(svc.list_applicable_windows_policies(&dev).unwrap().len(), 0);
    }

    #[test]
    fn typed_windows_settings_survive_listing_round_trip() {
        // The agent receives the typed bundle exactly as the admin
        // signed it. This is the contract that lets the .NET enforcers
        // dispatch off Rust enums.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-typed", vec!["workstation".into()], None);

        let policy = WindowsPolicyDocument {
            published_at: None,
            policy_id: "p:typed".into(),
            display_name: "Typed".into(),
            version: 4,
            enforcement: Enforcement::Enforce,
            scope: PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            windows: Some(WindowsSettings {
                local_accounts: vec![AccountDirective {
                    username: "ddsadmin".into(),
                    action: AccountAction::Create,
                    claim_subject_urn: None,
                    full_name: Some("DDS Admin".into()),
                    description: None,
                    groups: vec!["Administrators".into()],
                    password_never_expires: Some(true),
                }],
                password_policy: Some(PasswordPolicy {
                    min_length: Some(14),
                    complexity_required: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-typed", &policy))
            .unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        let bundle = hits[0].document.windows.as_ref().unwrap();
        assert_eq!(bundle.local_accounts[0].username, "ddsadmin");
        assert_eq!(
            bundle.password_policy.as_ref().unwrap().min_length,
            Some(14)
        );
    }

    #[test]
    fn windows_claim_resolution_uses_local_session_and_policy_mapping() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, roots) = setup();
        let device_urn = enroll_device(&mut svc, "ws-claim", vec!["workstation".into()], None);

        let user = Identity::generate("alice", &mut OsRng);
        let user_attest = Token::sign(
            TokenPayload {
                iss: user.id.to_urn(),
                iss_key: user.public_key.clone(),
                jti: "attest-user-claim".into(),
                sub: user.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &user.signing_key,
        )
        .unwrap();
        let user_hash = user_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(user_attest)
            .unwrap();

        let vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "vouch-user-claim".into(),
                sub: user.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some("dds:group:employees".into()),
                vch_iss: Some(user.id.to_urn()),
                vch_sum: Some(user_hash),
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(vouch).unwrap();

        let policy = WindowsPolicyDocument {
            published_at: None,
            policy_id: "p:claim".into(),
            display_name: "Claim".into(),
            version: 1,
            enforcement: Enforcement::Enforce,
            scope: PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            windows: Some(WindowsSettings {
                local_accounts: vec![AccountDirective {
                    username: "alice-local".into(),
                    action: AccountAction::Create,
                    claim_subject_urn: Some(user.id.to_urn()),
                    full_name: Some("Alice Local".into()),
                    description: Some("Claimable account".into()),
                    groups: vec!["Users".into(), "Remote Desktop Users".into()],
                    password_never_expires: Some(true),
                }],
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-claim", &policy))
            .unwrap();

        let session = svc
            .issue_session(SessionRequest {
                subject_urn: user.id.to_urn(),
                device_urn: None,
                requested_resources: vec![],
                duration_secs: 300,
                mfa_verified: true,
                tls_binding: None,
            })
            .unwrap();

        let claim = svc
            .resolve_windows_account_claim(&device_urn, &session.token_cbor)
            .unwrap();
        assert_eq!(claim.subject_urn, user.id.to_urn());
        assert_eq!(claim.username, "alice-local");
        assert_eq!(claim.full_name.as_deref(), Some("Alice Local"));
        assert_eq!(
            claim.groups,
            vec!["Users".to_string(), "Remote Desktop Users".to_string()]
        );
        assert_eq!(claim.password_never_expires, Some(true));

        assert!(
            svc.trust_graph
                .read()
                .unwrap()
                .validate_chain(&user.id.to_urn(), &roots)
                .is_ok()
        );
    }

    #[test]
    fn windows_claim_resolution_rejects_conflicting_claims() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let device_urn = enroll_device(
            &mut svc,
            "ws-claim-conflict",
            vec!["workstation".into()],
            None,
        );

        let user = Identity::generate("bob", &mut OsRng);
        let user_attest = Token::sign(
            TokenPayload {
                iss: user.id.to_urn(),
                iss_key: user.public_key.clone(),
                jti: "attest-user-conflict".into(),
                sub: user.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &user.signing_key,
        )
        .unwrap();
        let user_hash = user_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(user_attest)
            .unwrap();

        let vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "vouch-user-conflict".into(),
                sub: user.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some("dds:group:employees".into()),
                vch_iss: Some(user.id.to_urn()),
                vch_sum: Some(user_hash),
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(vouch).unwrap();

        for (jti, username) in [("p-claim-a", "bob-a"), ("p-claim-b", "bob-b")] {
            let policy = WindowsPolicyDocument {
                published_at: None,
                policy_id: jti.into(),
                display_name: "Claim".into(),
                version: 1,
                enforcement: Enforcement::Enforce,
                scope: PolicyScope {
                    device_tags: vec!["workstation".into()],
                    org_units: vec![],
                    identity_urns: vec![],
                },
                settings: vec![],
                windows: Some(WindowsSettings {
                    local_accounts: vec![AccountDirective {
                        username: username.into(),
                        action: AccountAction::Create,
                        claim_subject_urn: Some(user.id.to_urn()),
                        full_name: None,
                        description: None,
                        groups: vec![],
                        password_never_expires: None,
                    }],
                    ..Default::default()
                }),
            };
            svc.trust_graph
                .write()
                .unwrap()
                .add_token(attest_with_body(&admin, jti, &policy))
                .unwrap();
        }

        let session = svc
            .issue_session(SessionRequest {
                subject_urn: user.id.to_urn(),
                device_urn: None,
                requested_resources: vec![],
                duration_secs: 300,
                mfa_verified: true,
                tls_binding: None,
            })
            .unwrap();

        let err = svc
            .resolve_windows_account_claim(&device_urn, &session.token_cbor)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("multiple conflicting windows account claims")
        );
    }

    #[test]
    fn macos_policy_tag_scope_matches_only_tagged_devices() {
        let (mut svc, admin, _) = setup();
        let dev_mac = enroll_device(&mut svc, "mac-1", vec!["mac-laptop".into()], None);
        let dev_other = enroll_device(&mut svc, "win-1", vec!["workstation".into()], None);

        let policy = baseline_macos_policy(
            "p:mac-laptops",
            PolicyScope {
                device_tags: vec!["mac-laptop".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_macos_policies(&dev_mac).unwrap().len(),
            1
        );
        assert_eq!(
            svc.list_applicable_macos_policies(&dev_other)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn macos_policy_global_scope_matches_every_device() {
        // An empty scope (no tags, no OUs, no identity URNs) must match
        // every enrolled device, mirroring the Windows global-scope test.
        let (mut svc, admin, _) = setup();
        let dev_a = enroll_device(&mut svc, "mac-global-a", vec!["mac-laptop".into()], None);
        let dev_b = enroll_device(&mut svc, "mac-global-b", vec![], Some("engineering".into()));

        let policy = baseline_macos_policy(
            "p:mac-global",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-global", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_macos_policies(&dev_a).unwrap().len(),
            1,
            "global-scope policy must match a device with tags"
        );
        assert_eq!(
            svc.list_applicable_macos_policies(&dev_b).unwrap().len(),
            1,
            "global-scope policy must match a device with an org unit"
        );
    }

    #[test]
    fn macos_policy_org_unit_and_identity_scope() {
        // OU-scoped policies must match only devices in that OU;
        // identity-URN-scoped policies must match only the exact device.
        // Mirrors the Windows org_unit_and_identity_scope test.
        let (mut svc, admin, _) = setup();
        let dev_design = enroll_device(&mut svc, "mac-ou-design", vec![], Some("design".into()));
        let dev_eng = enroll_device(&mut svc, "mac-ou-eng", vec![], Some("engineering".into()));

        let by_ou = baseline_macos_policy(
            "p:mac-design",
            PolicyScope {
                device_tags: vec![],
                org_units: vec!["design".into()],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-ou", &by_ou))
            .unwrap();

        let by_id = baseline_macos_policy(
            "p:mac-eng-direct",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![dev_eng.clone()],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-id", &by_id))
            .unwrap();

        let design_hits = svc.list_applicable_macos_policies(&dev_design).unwrap();
        let eng_hits = svc.list_applicable_macos_policies(&dev_eng).unwrap();

        assert_eq!(design_hits.len(), 1);
        assert_eq!(design_hits[0].document.policy_id, "p:mac-design");
        assert_eq!(eng_hits.len(), 1);
        assert_eq!(eng_hits[0].document.policy_id, "p:mac-eng-direct");
    }

    #[test]
    fn typed_macos_settings_survive_listing_round_trip() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-typed", vec!["mac-laptop".into()], None);

        let policy = MacOsPolicyDocument {
            published_at: None,
            policy_id: "p:mac-typed".into(),
            display_name: "Typed macOS".into(),
            version: 2,
            enforcement: Enforcement::Audit,
            scope: PolicyScope {
                device_tags: vec!["mac-laptop".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            macos: Some(MacOsSettings {
                local_accounts: vec![MacAccountDirective {
                    username: "alice".into(),
                    action: MacAccountAction::Create,
                    full_name: Some("Alice Example".into()),
                    shell: Some("/bin/zsh".into()),
                    admin: Some(true),
                    hidden: Some(false),
                    groups: vec![],
                }],
                launchd: vec![LaunchdDirective {
                    label: "com.dds.agent".into(),
                    plist_path: "/Library/LaunchDaemons/com.dds.agent.plist".into(),
                    enabled: Some(true),
                    action: LaunchdAction::Configure,
                }],
                profiles: vec![ProfileDirective {
                    identifier: "com.dds.test".into(),
                    display_name: "DDS Test".into(),
                    payload_sha256: "sha256:test".into(),
                    mobileconfig_b64: "SGVsbG8=".into(),
                    action: ProfileAction::Install,
                }],
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-typed", &policy))
            .unwrap();

        let hits = svc.list_applicable_macos_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(matches!(hits[0].document.enforcement, Enforcement::Audit));
        let bundle = hits[0].document.macos.as_ref().unwrap();
        assert_eq!(bundle.local_accounts[0].username, "alice");
        assert_eq!(bundle.launchd[0].label, "com.dds.agent");
        assert_eq!(bundle.profiles[0].identifier, "com.dds.test");
    }

    #[test]
    fn macos_policy_disabled_documents_are_skipped() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-disabled", vec![], None);
        let mut policy = baseline_macos_policy(
            "p:mac-disabled",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        policy.enforcement = Enforcement::Disabled;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-dis", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_macos_policies(&dev).unwrap().len(),
            0,
            "disabled macOS policies must not be returned"
        );
    }

    #[test]
    fn macos_policy_audit_documents_are_returned() {
        // Audit-mode docs must reach the agent — the agent decides whether
        // to enforce or log. The directory layer must not pre-filter them.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-audit", vec![], None);
        let mut policy = baseline_macos_policy(
            "p:mac-audit",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        policy.enforcement = Enforcement::Audit;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-audit", &policy))
            .unwrap();

        let hits = svc.list_applicable_macos_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(matches!(hits[0].document.enforcement, Enforcement::Audit));
    }

    #[test]
    fn macos_policy_without_publisher_capability_is_rejected() {
        // A macOS policy signed by an identity that lacks the
        // `dds:policy-publisher-macos` purpose vouch must be silently
        // dropped by `list_applicable_macos_policies` (C-3 gate).
        let (mut svc, _admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-gated", vec![], None);

        let bare = Identity::generate("bare-mac-publisher", &mut OsRng);
        let bare_attest = Token::sign(
            TokenPayload {
                iss: bare.id.to_urn(),
                iss_key: bare.public_key.clone(),
                jti: "bare-attest-mac".into(),
                sub: bare.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &bare.signing_key,
        )
        .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(bare_attest)
            .unwrap();

        let policy = baseline_macos_policy(
            "p:mac-gated",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&bare, "p-mac-bare", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_macos_policies(&dev).unwrap().len(),
            0,
            "macOS policy from issuer lacking POLICY_PUBLISHER_MACOS must be rejected"
        );
    }

    /// **B-4 regression.** Two `MacOsPolicyDocument` attestations with
    /// the same `policy_id` but different `version`s must collapse to
    /// the highest version.
    #[test]
    fn b4_macos_policies_supersede_by_version() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-b4", vec!["mac-laptop".into()], None);

        let mut p_old = baseline_macos_policy(
            "p:mac-supersede",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        p_old.version = 2;
        let mut p_new = baseline_macos_policy(
            "p:mac-supersede",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        p_new.version = 5;

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-new", &p_new))
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-mac-old", &p_old))
            .unwrap();

        let hits = svc.list_applicable_macos_policies(&dev).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "duplicate macOS policy_id must collapse to one"
        );
        assert_eq!(hits[0].document.version, 5);
        assert_eq!(hits[0].jti, "p-mac-new");
    }

    /// **B-4 regression.** Two `MacOsPolicyDocument` attestations with
    /// the same `policy_id` and identical `version` must collapse to
    /// the one with the later `iat` (signed timestamp).
    #[test]
    fn b4_macos_policies_supersede_by_iat_on_version_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-b4-iat", vec!["mac-laptop".into()], None);

        let p = baseline_macos_policy(
            "p:mac-iat-tie",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let t_early = attest_with_body(&admin, "p-mac-early", &p);
        let t_late_base = attest_with_body(&admin, "p-mac-late", &p);
        // attest_with_body fixes iat at 1_700_000_000; rebuild with a
        // later iat to exercise the tie-breaker path.
        let p_late_payload = TokenPayload {
            iat: 1_700_001_000,
            ..t_late_base.payload.clone()
        };
        let t_late = Token::sign(p_late_payload, &admin.signing_key).unwrap();

        svc.trust_graph.write().unwrap().add_token(t_early).unwrap();
        svc.trust_graph.write().unwrap().add_token(t_late).unwrap();

        let hits = svc.list_applicable_macos_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].iat, 1_700_001_000,
            "B-4: latest iat must win on macOS version tie"
        );
    }

    /// **B-4 regression.** When two `MacOsPolicyDocument` attestations
    /// share `policy_id`, `version`, *and* `iat`, the lex-smallest `jti`
    /// wins (final tiebreaker).
    #[test]
    fn b4_macos_policies_supersede_by_jti_on_iat_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "mac-b4-jti", vec!["mac-laptop".into()], None);

        let p = baseline_macos_policy(
            "p:mac-jti-tie",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        // Both tokens share the same iat. Lex-smaller jti "p-mac-aaa" must win.
        let t_lex_larger = attest_with_body(&admin, "p-mac-zzz", &p);
        let t_lex_smaller = attest_with_body(&admin, "p-mac-aaa", &p);

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_larger)
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_smaller)
            .unwrap();

        let hits = svc.list_applicable_macos_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].jti, "p-mac-aaa",
            "B-4: lex-smallest jti must win on macOS iat tie"
        );
    }

    // ============================================================
    // B-4 (security review): deterministic supersession
    // ============================================================

    /// **B-4 regression.** Two `WindowsPolicyDocument` attestations with
    /// the same `policy_id` but different `version`s must collapse to
    /// the highest version.
    #[test]
    fn b4_windows_policies_supersede_by_version() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b4", vec!["workstation".into()], None);

        let mut p_old = baseline_policy(
            "p:supersede",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        p_old.version = 3;
        let mut p_new = baseline_policy(
            "p:supersede",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        p_new.version = 7;

        // Insert in "wrong" order: the higher version arrives first,
        // then the older one — supersession must still pick v=7.
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-new", &p_new))
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-old", &p_old))
            .unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1, "duplicate policy_id must collapse to one");
        assert_eq!(hits[0].document.version, 7);
        assert_eq!(hits[0].jti, "p-new");
    }

    /// **B-4 regression.** When two attestations share both `policy_id`
    /// and `version`, the one with the latest `iat` wins.
    #[test]
    fn b4_windows_policies_supersede_by_iat_on_version_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b4-iat", vec!["workstation".into()], None);

        let p = baseline_policy(
            "p:tie",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let mut t_early = attest_with_body(&admin, "p-early", &p);
        let mut t_late = attest_with_body(&admin, "p-late", &p);
        // attest_with_body fixes iat at 1_700_000_000; tweak the late
        // one to be later by re-signing a copy of the payload with a
        // later iat. We rebuild from scratch to avoid mutating the
        // signed bytes.
        let _ = (&mut t_early, &mut t_late);
        let p_late_payload = TokenPayload {
            iat: 1_700_001_000,
            ..t_late.payload.clone()
        };
        t_late = Token::sign(p_late_payload, &admin.signing_key).unwrap();

        svc.trust_graph.write().unwrap().add_token(t_early).unwrap();
        svc.trust_graph.write().unwrap().add_token(t_late).unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].iat, 1_700_001_000,
            "B-4: latest iat must win on version tie"
        );
    }

    /// **B-4 regression.** When two `WindowsPolicyDocument` attestations
    /// share `policy_id`, `version`, *and* `iat`, the lex-smallest `jti`
    /// wins (final tiebreaker).
    #[test]
    fn b4_windows_policies_supersede_by_jti_on_iat_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b4-jti", vec!["workstation".into()], None);

        let p = baseline_policy(
            "p:jti-tie",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        // Both tokens get the same iat (1_700_000_000 from attest_with_body)
        // and same version. Lex-smaller jti "p-aaa" must beat "p-zzz".
        let t_lex_larger = attest_with_body(&admin, "p-zzz", &p);
        let t_lex_smaller = attest_with_body(&admin, "p-aaa", &p);

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_larger)
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_smaller)
            .unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].jti, "p-aaa",
            "B-4: lex-smallest jti must win on Windows iat tie"
        );
    }

    /// **B-4 regression.** Two `SoftwareAssignment` attestations with
    /// the same `package_id` collapse to the latest `iat`.
    #[test]
    fn b4_software_supersedes_by_iat() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b4-sw", vec!["developer".into()], None);

        let pkg_v1 = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.editor".into(),
            display_name: "Editor".into(),
            version: "1.0.0".into(),
            source: "https://cdn.example.com/editor-1.0.0.msi".into(),
            sha256: "deadbeef".into(),
            action: dds_domain::InstallAction::Install,
            scope: PolicyScope {
                device_tags: vec!["developer".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            silent: true,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: None,
            publisher_identity: None,
            enforcement: dds_domain::types::Enforcement::Enforce,
        };
        let pkg_v2 = SoftwareAssignment {
            published_at: None,
            version: "2.0.0".into(),
            source: "https://cdn.example.com/editor-2.0.0.msi".into(),
            sha256: "feedface".into(),
            ..pkg_v1.clone()
        };

        let mut t_v1 = attest_with_body(&admin, "sw-v1", &pkg_v1);
        let _ = &mut t_v1;
        let pkg_v2_payload = TokenPayload {
            iat: 1_700_002_000,
            ..attest_with_body(&admin, "sw-v2", &pkg_v2).payload
        };
        let t_v2 = Token::sign(pkg_v2_payload, &admin.signing_key).unwrap();

        svc.trust_graph.write().unwrap().add_token(t_v1).unwrap();
        svc.trust_graph.write().unwrap().add_token(t_v2).unwrap();

        let hits = svc.list_applicable_software(&dev).unwrap();
        assert_eq!(hits.len(), 1, "duplicate package_id must collapse to one");
        assert_eq!(hits[0].document.version, "2.0.0");
        assert_eq!(hits[0].iat, 1_700_002_000);
    }

    /// **B-4 regression.** When two `SoftwareAssignment` attestations
    /// share `package_id` *and* `iat`, the lex-smallest `jti` wins.
    #[test]
    fn b4_software_supersedes_by_jti_on_iat_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b4-sw-jti", vec!["developer".into()], None);

        let pkg = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.jti-tie".into(),
            display_name: "JtiTie".into(),
            version: "1.0.0".into(),
            source: "https://cdn.example.com/jtitie-1.0.0.msi".into(),
            sha256: "deadbeef".into(),
            action: dds_domain::InstallAction::Install,
            scope: PolicyScope {
                device_tags: vec!["developer".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            silent: true,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: None,
            publisher_identity: None,
            enforcement: dds_domain::types::Enforcement::Enforce,
        };
        // Both tokens share the same iat (1_700_000_000 from attest_with_body).
        // Lex-smaller jti "sw-aaa" must beat "sw-zzz".
        let t_lex_larger = attest_with_body(&admin, "sw-zzz", &pkg);
        let t_lex_smaller = attest_with_body(&admin, "sw-aaa", &pkg);

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_larger)
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_smaller)
            .unwrap();

        let hits = svc.list_applicable_software(&dev).unwrap();
        assert_eq!(hits.len(), 1, "duplicate package_id must collapse to one");
        assert_eq!(
            hits[0].jti, "sw-aaa",
            "B-4: lex-smallest jti must win on software iat tie"
        );
    }

    /// **B-4 regression.** Documents with *different* logical IDs are
    /// preserved — supersession only collapses duplicates within the
    /// same `policy_id` / `package_id`.
    #[test]
    fn b4_distinct_ids_are_not_collapsed() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b4-distinct", vec![], None);

        let a = baseline_policy(
            "p:a",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let b = baseline_policy(
            "p:b",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-a", &a))
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-b", &b))
            .unwrap();

        let hits = svc.list_applicable_windows_policies(&dev).unwrap();
        assert_eq!(hits.len(), 2);
        // Stable order: alphabetic by policy_id.
        assert_eq!(hits[0].document.policy_id, "p:a");
        assert_eq!(hits[1].document.policy_id, "p:b");
    }

    /// **SC-5 Phase B.1 follow-on.** A `SoftwareAssignment` carrying a
    /// malformed `publisher_identity` (e.g. empty Authenticode subject)
    /// is dropped at the agent-facing read path. Without this gate the
    /// blob would land on the agent, the signer-subject compare would
    /// fail to match anything real, and the agent would fall through
    /// to hash-only — observationally identical to "no publisher
    /// pinning" and the exact silent downgrade the two-signature gate
    /// is meant to prevent.
    #[test]
    fn b1_software_with_invalid_publisher_identity_is_skipped() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "ws-b1-bad-pi", vec!["developer".into()], None);

        let bad = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.editor".into(),
            display_name: "Editor".into(),
            version: "1.0.0".into(),
            source: "https://cdn.example.com/editor-1.0.0.msi".into(),
            sha256: "deadbeef".into(),
            action: dds_domain::InstallAction::Install,
            scope: PolicyScope {
                device_tags: vec!["developer".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            silent: true,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: None,
            // Invalid: empty Authenticode subject. `validate()`
            // returns `EmptyAuthenticodeSubject`.
            publisher_identity: Some(PublisherIdentity::Authenticode {
                subject: String::new(),
                root_thumbprint: None,
            }),
            enforcement: dds_domain::types::Enforcement::Enforce,
        };
        let good = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.viewer".into(),
            sha256: "feedface".into(),
            source: "https://cdn.example.com/viewer-1.0.0.msi".into(),
            // Valid Apple Team ID — 10 uppercase alphanumerics.
            publisher_identity: Some(PublisherIdentity::AppleDeveloperId {
                team_id: "ABCDE12345".into(),
            }),
            ..bad.clone()
        };

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "sw-bad", &bad))
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "sw-good", &good))
            .unwrap();

        let hits = svc.list_applicable_software(&dev).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "malformed publisher_identity must be dropped, leaving only the valid assignment"
        );
        assert_eq!(hits[0].document.package_id, "com.example.viewer");
    }

    // ============================================================
    // Linux policy tests
    // ============================================================

    #[test]
    fn linux_policy_tag_scope_matches_only_tagged_devices() {
        let (mut svc, admin, _) = setup();
        let dev_linux = enroll_device(&mut svc, "linux-1", vec!["linux-server".into()], None);
        let dev_other = enroll_device(&mut svc, "win-1", vec!["workstation".into()], None);

        let policy = baseline_linux_policy(
            "p:linux-servers",
            PolicyScope {
                device_tags: vec!["linux-server".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_linux_policies(&dev_linux)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            svc.list_applicable_linux_policies(&dev_other)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn b4_linux_policies_supersede_by_version() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-b4", vec![], None);

        let mut p_old = baseline_linux_policy(
            "p:linux-supersede",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        p_old.version = 3;
        let mut p_new = baseline_linux_policy(
            "p:linux-supersede",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        p_new.version = 7;

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-new", &p_new))
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-old", &p_old))
            .unwrap();

        let hits = svc.list_applicable_linux_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1, "duplicate policy_id must collapse to one");
        assert_eq!(hits[0].document.version, 7);
        assert_eq!(hits[0].jti, "p-linux-new");
    }

    /// **B-4 regression.** Two `LinuxPolicyDocument` attestations with
    /// the same `policy_id` and identical `version` must collapse to
    /// the one with the later `iat` (signed timestamp).
    #[test]
    fn b4_linux_policies_supersede_by_iat_on_version_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-b4-iat", vec![], None);

        let p = baseline_linux_policy(
            "p:linux-iat-tie",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        let t_early = attest_with_body(&admin, "p-linux-early", &p);
        let t_late_base = attest_with_body(&admin, "p-linux-late", &p);
        // attest_with_body fixes iat at 1_700_000_000; rebuild with a
        // later iat to exercise the tie-breaker path.
        let p_late_payload = TokenPayload {
            iat: 1_700_001_000,
            ..t_late_base.payload.clone()
        };
        let t_late = Token::sign(p_late_payload, &admin.signing_key).unwrap();

        svc.trust_graph.write().unwrap().add_token(t_early).unwrap();
        svc.trust_graph.write().unwrap().add_token(t_late).unwrap();

        let hits = svc.list_applicable_linux_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].iat, 1_700_001_000,
            "B-4: latest iat must win on Linux version tie"
        );
    }

    /// **B-4 regression.** When two `LinuxPolicyDocument` attestations
    /// share `policy_id`, `version`, *and* `iat`, the lex-smallest `jti`
    /// wins (final tiebreaker).
    #[test]
    fn b4_linux_policies_supersede_by_jti_on_iat_tie() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-b4-jti", vec![], None);

        let p = baseline_linux_policy(
            "p:linux-jti-tie",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        // Both tokens share the same iat. Lex-smaller jti "p-linux-aaa" must win.
        let t_lex_larger = attest_with_body(&admin, "p-linux-zzz", &p);
        let t_lex_smaller = attest_with_body(&admin, "p-linux-aaa", &p);

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_larger)
            .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(t_lex_smaller)
            .unwrap();

        let hits = svc.list_applicable_linux_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].jti, "p-linux-aaa",
            "B-4: lex-smallest jti must win on Linux iat tie"
        );
    }

    #[test]
    fn linux_policy_disabled_enforcement_is_skipped() {
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-disabled", vec![], None);

        let mut policy = baseline_linux_policy(
            "p:linux-disabled",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        policy.enforcement = Enforcement::Disabled;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-off", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_linux_policies(&dev).unwrap().len(),
            0,
            "disabled Linux policies must not be returned"
        );
    }

    #[test]
    fn linux_policy_without_publisher_capability_is_rejected() {
        // A Linux policy signed by an identity that lacks the
        // `dds:policy-publisher-linux` purpose vouch must be silently
        // dropped by `list_applicable_linux_policies` (C-3 gate).
        let (mut svc, _admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-gated", vec![], None);

        // Create a "bare" publisher: it has an attestation token in the
        // graph but no publisher-capability vouch from any trusted root.
        let bare = Identity::generate("bare-publisher", &mut OsRng);
        let bare_attest = Token::sign(
            TokenPayload {
                iss: bare.id.to_urn(),
                iss_key: bare.public_key.clone(),
                jti: "bare-attest".into(),
                sub: bare.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &bare.signing_key,
        )
        .unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(bare_attest)
            .unwrap();

        // Sign a Linux policy as the bare publisher (no capability vouch).
        let policy = baseline_linux_policy(
            "p:linux-gated",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&bare, "p-linux-bare", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_linux_policies(&dev).unwrap().len(),
            0,
            "Linux policy from issuer lacking POLICY_PUBLISHER_LINUX must be rejected"
        );
    }

    #[test]
    fn linux_policy_global_scope_matches_every_device() {
        // An empty scope (no tags, no OUs, no identity URNs) must match
        // every enrolled device, mirroring the Windows global-scope test.
        let (mut svc, admin, _) = setup();
        let dev_a = enroll_device(&mut svc, "linux-global-a", vec!["server".into()], None);
        let dev_b = enroll_device(
            &mut svc,
            "linux-global-b",
            vec![],
            Some("engineering".into()),
        );

        let policy = baseline_linux_policy(
            "p:linux-global",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-global", &policy))
            .unwrap();

        assert_eq!(
            svc.list_applicable_linux_policies(&dev_a).unwrap().len(),
            1,
            "global-scope policy must match a device with tags"
        );
        assert_eq!(
            svc.list_applicable_linux_policies(&dev_b).unwrap().len(),
            1,
            "global-scope policy must match a device with an org unit"
        );
    }

    #[test]
    fn linux_policy_org_unit_and_identity_scope() {
        // OU-scoped policies must match only devices in that OU;
        // identity-URN-scoped policies must match only the exact device.
        // Mirrors the Windows org_unit_and_identity_scope test.
        let (mut svc, admin, _) = setup();
        let dev_eng = enroll_device(&mut svc, "linux-ou-eng", vec![], Some("engineering".into()));
        let dev_ops = enroll_device(&mut svc, "linux-ou-ops", vec![], Some("ops".into()));

        let by_ou = baseline_linux_policy(
            "p:linux-eng",
            PolicyScope {
                device_tags: vec![],
                org_units: vec!["engineering".into()],
                identity_urns: vec![],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-ou", &by_ou))
            .unwrap();

        let by_id = baseline_linux_policy(
            "p:linux-ops-direct",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![dev_ops.clone()],
            },
        );
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-id", &by_id))
            .unwrap();

        let eng_hits = svc.list_applicable_linux_policies(&dev_eng).unwrap();
        let ops_hits = svc.list_applicable_linux_policies(&dev_ops).unwrap();

        assert_eq!(eng_hits.len(), 1);
        assert_eq!(eng_hits[0].document.policy_id, "p:linux-eng");
        assert_eq!(ops_hits.len(), 1);
        assert_eq!(ops_hits[0].document.policy_id, "p:linux-ops-direct");
    }

    #[test]
    fn typed_linux_settings_survive_listing_round_trip() {
        // A `LinuxPolicyDocument` with fully-typed directives must arrive
        // at the agent exactly as the admin signed it.  Mirrors the
        // `typed_macos_settings_survive_listing_round_trip` test.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-typed", vec!["linux-server".into()], None);

        let policy = LinuxPolicyDocument {
            published_at: None,
            policy_id: "p:linux-typed".into(),
            display_name: "Typed Linux".into(),
            version: 3,
            enforcement: dds_domain::types::Enforcement::Audit,
            scope: PolicyScope {
                device_tags: vec!["linux-server".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            linux: Some(LinuxSettings {
                local_users: vec![LinuxUserDirective {
                    username: "dds-svc".into(),
                    action: LinuxUserAction::Create,
                    uid: Some(1500),
                    shell: Some("/bin/bash".into()),
                    groups: vec!["sudo".into()],
                    full_name: Some("DDS Service Account".into()),
                    claim_subject_urn: None,
                }],
                files: vec![LinuxFileDirective {
                    path: "/etc/dds/agent.conf".into(),
                    action: LinuxFileAction::Set,
                    content_b64: Some("Y29uZg==".into()),
                    content_sha256: Some("abc123".into()),
                    owner: Some("root:root".into()),
                    mode: Some("0640".into()),
                }],
                packages: vec![LinuxPackageDirective {
                    name: "curl".into(),
                    action: LinuxPackageAction::Install,
                    version: Some("7.68.0".into()),
                }],
                ..Default::default()
            }),
        };

        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-typed", &policy))
            .unwrap();

        let hits = svc.list_applicable_linux_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(matches!(
            hits[0].document.enforcement,
            dds_domain::types::Enforcement::Audit
        ));
        assert_eq!(hits[0].document.version, 3);

        let bundle = hits[0].document.linux.as_ref().unwrap();
        assert_eq!(bundle.local_users.len(), 1);
        assert_eq!(bundle.local_users[0].username, "dds-svc");
        assert_eq!(bundle.local_users[0].uid, Some(1500));
        assert_eq!(bundle.local_users[0].groups, vec!["sudo"]);

        assert_eq!(bundle.files.len(), 1);
        assert_eq!(bundle.files[0].path, "/etc/dds/agent.conf");
        assert_eq!(bundle.files[0].owner.as_deref(), Some("root:root"));

        assert_eq!(bundle.packages.len(), 1);
        assert_eq!(bundle.packages[0].name, "curl");
        assert_eq!(bundle.packages[0].version.as_deref(), Some("7.68.0"));
    }

    #[test]
    fn linux_policy_audit_documents_are_returned() {
        // Audit-mode docs must reach the agent — the agent decides whether
        // to enforce or log. The directory layer must not pre-filter them.
        let (mut svc, admin, _) = setup();
        let dev = enroll_device(&mut svc, "linux-audit", vec![], None);
        let mut policy = baseline_linux_policy(
            "p:linux-audit",
            PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
        );
        policy.enforcement = Enforcement::Audit;
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(&admin, "p-linux-audit", &policy))
            .unwrap();

        let hits = svc.list_applicable_linux_policies(&dev).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(matches!(
            hits[0].document.enforcement,
            dds_domain::types::Enforcement::Audit
        ));
    }

    // Silence the unused-import warning when only some helpers are
    // exercised in this module.
    #[allow(dead_code)]
    fn _used(_: DeviceJoinDocument) {}
    // ---------- F1 (2026-09-07 security review): forged credential mappings ----------

    /// Sign a WebAuthn `get` assertion over a fresh server challenge with
    /// `signing_sk`, the way an authenticator holding `credential_id` would.
    fn signed_assertion_request(
        svc: &mut LocalService<MemoryBackend>,
        rp_id: &str,
        credential_id: &str,
        challenge_tag: &str,
        signing_sk: &ed25519_dalek::SigningKey,
        sign_count: u32,
    ) -> AssertionSessionRequest {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::fido2::build_assertion_auth_data;
        use ed25519_dalek::Signer;
        use sha2::Digest;
        let challenge_id = format!("ch-f1-{challenge_tag}");
        let challenge_bytes: [u8; 32] = sha2::Sha256::digest(challenge_tag.as_bytes()).into();
        svc.store_mut()
            .put_challenge(&challenge_id, &challenge_bytes, now_epoch() + 600)
            .expect("put_challenge");
        let challenge_b64url = URL_SAFE_NO_PAD.encode(challenge_bytes);
        let cdj = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"https://{rp_id}"}}"#
        );
        let cdh = sha2::Sha256::digest(cdj.as_bytes());
        let auth_data = build_assertion_auth_data(rp_id, sign_count);
        let mut signed_msg = auth_data.clone();
        signed_msg.extend_from_slice(&cdh);
        let sig = signing_sk.sign(&signed_msg);
        AssertionSessionRequest {
            subject_urn: None,
            credential_id: credential_id.to_string(),
            challenge_id,
            client_data_hash: cdh.to_vec(),
            client_data_json: Some(cdj.into_bytes()),
            authenticator_data: auth_data,
            signature: sig.to_bytes().to_vec(),
            duration_secs: None,
        }
    }

    /// Vouch `subject_urn` for `purpose` from the trusted root `admin`,
    /// pinning the subject's self-issued attestation the way `admin_vouch`
    /// does.
    fn vouch_subject(
        svc: &mut LocalService<MemoryBackend>,
        admin: &Identity,
        subject_urn: &str,
        purpose: &str,
        jti: &str,
    ) {
        let (attest_iss, attest_hash) = {
            let g = svc.trust_graph.read().unwrap();
            g.attestations_iter()
                .find(|t| t.payload.sub == subject_urn && t.payload.iss == subject_urn)
                .map(|t| (t.payload.iss.clone(), t.payload_hash()))
                .expect("subject must have a self-issued attestation")
        };
        let vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: jti.into(),
                sub: subject_urn.into(),
                kind: TokenKind::Vouch,
                purpose: Some(purpose.into()),
                vch_iss: Some(attest_iss),
                vch_sum: Some(attest_hash),
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(vouch).unwrap();
    }

    /// A self-issued user-auth attestation for `owner` carrying `cred`.
    fn self_issued_user_attestation(
        owner: &Identity,
        jti: &str,
        rp_id: &str,
        cred: &[u8],
        cred_sk: &ed25519_dalek::SigningKey,
    ) -> Token {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::fido2::build_packed_self_attestation;
        let doc = UserAuthAttestation {
            credential_id: URL_SAFE_NO_PAD.encode(cred),
            attestation_object: build_packed_self_attestation(rp_id, cred, cred_sk, &[0u8; 32]),
            client_data_hash: vec![0u8; 32],
            rp_id: rp_id.into(),
            user_display_name: owner.id.label().to_string(),
            authenticator_type: "cross-platform".into(),
        };
        let mut payload = TokenPayload {
            iss: owner.id.to_urn(),
            iss_key: owner.public_key.clone(),
            jti: jti.into(),
            sub: owner.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: now_epoch(),
            exp: Some(now_epoch() + 365 * 86400),
            body_type: None,
            body_cbor: None,
        };
        doc.embed(&mut payload).unwrap();
        Token::sign(payload, &owner.signing_key).unwrap()
    }

    #[test]
    fn forged_user_auth_attestation_cannot_authenticate_as_victim() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::fido2::build_packed_self_attestation;
        use ed25519_dalek::SigningKey;
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _roots) = setup();
        svc.set_verify_fido2(true);
        let rp_id = "dds.local";

        // The victim enrolls legitimately (self-issued attestation) and is vouched.
        let victim_sk = SigningKey::generate(&mut OsRng);
        let victim_cred = b"cred-victim";
        let victim_cred_b64 = URL_SAFE_NO_PAD.encode(victim_cred);
        let enrolled = svc
            .enroll_user(EnrollUserRequest {
                label: "victim".into(),
                credential_id: victim_cred_b64.clone(),
                attestation_object: build_packed_self_attestation(
                    rp_id,
                    victim_cred,
                    &victim_sk,
                    &[0u8; 32],
                ),
                client_data_hash: vec![0u8; 32],
                rp_id: rp_id.into(),
                display_name: "Victim".into(),
                authenticator_type: "cross-platform".into(),
                challenge_id: None,
                client_data_json: None,
            })
            .expect("victim enrollment");
        let victim_urn = enrolled.urn.clone();
        vouch_subject(
            &mut svc,
            &admin,
            &victim_urn,
            "dds:group:employees",
            "vouch-victim",
        );

        // Sanity: the victim's own credential mints a session.
        let req =
            signed_assertion_request(&mut svc, rp_id, &victim_cred_b64, "victim-1", &victim_sk, 1);
        svc.issue_session_from_assertion(req)
            .expect("the victim's own credential must authenticate");

        // The attacker forges a mapping: iss = attacker, sub = victim, body =
        // the attacker's own credential. It is signature- and shape-valid.
        let attacker = Identity::generate("mallory", &mut OsRng);
        let attacker_sk = SigningKey::generate(&mut OsRng);
        let attacker_cred = b"cred-mallory";
        let attacker_cred_b64 = URL_SAFE_NO_PAD.encode(attacker_cred);
        let doc = UserAuthAttestation {
            credential_id: attacker_cred_b64.clone(),
            attestation_object: build_packed_self_attestation(
                rp_id,
                attacker_cred,
                &attacker_sk,
                &[0u8; 32],
            ),
            client_data_hash: vec![0u8; 32],
            rp_id: rp_id.into(),
            user_display_name: "Victim".into(),
            authenticator_type: "cross-platform".into(),
        };
        let mut payload = TokenPayload {
            iss: attacker.id.to_urn(),
            iss_key: attacker.public_key.clone(),
            jti: "attest-forged-victim".into(),
            sub: victim_urn.clone(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: now_epoch(),
            exp: Some(now_epoch() + 365 * 86400),
            body_type: None,
            body_cbor: None,
        };
        doc.embed(&mut payload).unwrap();
        let forged = Token::sign(payload, &attacker.signing_key).unwrap();
        assert!(
            forged.validate().is_ok(),
            "forged token passes generic validation"
        );
        assert!(!dds_domain::user_auth_attestation_is_self_issued(
            &forged.payload
        ));

        // Simulate a pre-fix node that replicated it straight into graph and store.
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(forged.clone())
            .unwrap();
        svc.store_mut().put_token(&forged).unwrap();

        // A valid assertion with the attacker's credential must not mint a victim session.
        let req = signed_assertion_request(
            &mut svc,
            rp_id,
            &attacker_cred_b64,
            "mallory-1",
            &attacker_sk,
            1,
        );
        let err = svc
            .issue_session_from_assertion(req)
            .expect_err("a forged mapping must not authenticate as the victim");
        assert!(
            format!("{err:?}").contains("not found in trust graph"),
            "the forged attestation must be invisible to the credential lookup: {err:?}"
        );

        // The forged credential is never offered as a logon tile.
        let users = svc.list_enrolled_users("urn:device:any", true).unwrap();
        assert!(users.iter().any(|u| u.credential_id == victim_cred_b64));
        assert!(!users.iter().any(|u| u.credential_id == attacker_cred_b64));

        // The victim still authenticates.
        let req =
            signed_assertion_request(&mut svc, rp_id, &victim_cred_b64, "victim-2", &victim_sk, 2);
        svc.issue_session_from_assertion(req)
            .expect("the victim still authenticates");

        // Rehydrating from a store that already holds the forged token must
        // quarantine it while readmitting the legitimate enrollment.
        *svc.trust_graph.write().unwrap() = TrustGraph::new();
        svc.rehydrate_from_store().expect("rehydrate");
        let g = svc.trust_graph.read().unwrap();
        assert!(
            !g.attestations_iter()
                .any(|t| t.payload.jti == "attest-forged-victim")
        );
        assert!(g.attestations_iter().any(|t| t.payload.jti == enrolled.jti));
    }

    #[test]
    fn unvouched_second_attestation_cannot_borrow_the_vouched_enrollments_grants() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::SigningKey;
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _roots) = setup();
        svc.set_verify_fido2(true);
        let rp_id = "dds.local";
        let alice = Identity::generate("alice", &mut OsRng);
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let t1 = self_issued_user_attestation(
            &alice,
            "attest-alice-vouched",
            rp_id,
            b"cred-alice-1",
            &sk1,
        );
        let t2 = self_issued_user_attestation(
            &alice,
            "attest-alice-extra",
            rp_id,
            b"cred-alice-2",
            &sk2,
        );
        let t1_hash = t1.payload_hash();
        {
            let mut g = svc.trust_graph.write().unwrap();
            g.add_token(t1).unwrap();
            g.add_token(t2).unwrap();
        }
        // The vouch pins t1 only.
        let vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "vouch-alice".into(),
                sub: alice.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some("dds:group:employees".into()),
                vch_iss: Some(alice.id.to_urn()),
                vch_sum: Some(t1_hash),
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(vouch).unwrap();

        let cred1 = URL_SAFE_NO_PAD.encode(b"cred-alice-1");
        let cred2 = URL_SAFE_NO_PAD.encode(b"cred-alice-2");
        let req = signed_assertion_request(&mut svc, rp_id, &cred2, "alice-extra", &sk2, 1);
        let err = svc
            .issue_session_from_assertion(req)
            .expect_err("the credential of an attestation no vouch pins must not mint a session");
        assert!(
            format!("{err:?}").contains("not the enrollment referenced by any active vouch"),
            "{err:?}"
        );
        let req = signed_assertion_request(&mut svc, rp_id, &cred1, "alice-vouched", &sk1, 1);
        svc.issue_session_from_assertion(req)
            .expect("the vouched enrollment authenticates");
    }

    /// **S3 (2026-09-08 follow-up review)**: `attestations_iter` walks a
    /// `BTreeMap<String, Token>` keyed by `jti`, so lookup order is
    /// jti-string sort order, not enrollment order. Before the fix, a
    /// second self-issuer publishing an unvouched attestation with the
    /// SAME `credential_id` bytes as a real, vouched victim credential —
    /// and a jti that sorts first — would shadow the victim's real
    /// attestation in `verify_assertion_common`'s first-match loop,
    /// locking the victim out even though no impersonation occurs (the F1
    /// vouch-pin check still blocks the attacker's own session). This test
    /// pins jti ordering explicitly, then proves the legitimate vouched
    /// enrollment wins regardless of it.
    #[test]
    fn earlier_sorting_unvouched_duplicate_credential_id_cannot_shadow_the_vouched_owner() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::SigningKey;
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _roots) = setup();
        svc.set_verify_fido2(true);
        let rp_id = "dds.local";

        let victim_jti = "attest-victim-legit-shadow";
        let mallory_jti = "attest-a-mallory-shadow";
        // Pin the ordering the finding depends on: BTreeMap<String, Token>
        // iterates in jti-string sort order, so mallory's token (which
        // must NOT win) has to sort strictly before the victim's.
        assert!(
            mallory_jti < victim_jti,
            "test fixture invariant broken: {mallory_jti:?} must sort before {victim_jti:?}"
        );

        let shared_cred = b"cred-shadow-target";
        let shared_cred_b64 = URL_SAFE_NO_PAD.encode(shared_cred);

        // The victim enrolls legitimately (self-issued attestation) and is
        // vouched by the trusted admin.
        let victim = Identity::generate("victim-shadow", &mut OsRng);
        let victim_sk = SigningKey::generate(&mut OsRng);
        let victim_attest =
            self_issued_user_attestation(&victim, victim_jti, rp_id, shared_cred, &victim_sk);
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(victim_attest)
            .unwrap();
        vouch_subject(
            &mut svc,
            &admin,
            &victim.id.to_urn(),
            "dds:group:employees",
            "vouch-victim-shadow",
        );

        // A different, admitted peer self-issues its OWN attestation (iss
        // == sub == mallory, so it clears the F1 self-issuance gate) that
        // claims the SAME credential_id bytes, signed with a DIFFERENT
        // key, under a jti that sorts first. It is never vouched.
        let mallory = Identity::generate("mallory-shadow", &mut OsRng);
        let mallory_sk = SigningKey::generate(&mut OsRng);
        let mallory_attest =
            self_issued_user_attestation(&mallory, mallory_jti, rp_id, shared_cred, &mallory_sk);
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(mallory_attest)
            .unwrap();

        // The victim's own valid assertion over the shared credential_id
        // must succeed and bind to the victim's subject_urn. Before the
        // fix, the first-match loop would have selected mallory's
        // earlier-sorting, unvouched attestation instead, so the victim's
        // (correctly-signed, but now-mismatched-key) assertion would fail
        // signature verification and lock the victim out.
        let req = signed_assertion_request(
            &mut svc,
            rp_id,
            &shared_cred_b64,
            "victim-shadow-1",
            &victim_sk,
            1,
        );
        let result = svc
            .issue_session_from_assertion(req)
            .expect("the legitimate, vouched enrollment must win over an unvouched duplicate");
        let bound = Token::from_cbor(&result.token_cbor)
            .expect("session token decodes")
            .payload
            .sub;
        assert_eq!(
            bound,
            victim.id.to_urn(),
            "session must bind to the vouched victim, not the duplicate credential_id owner"
        );

        // A second victim login over the same shared credential_id keeps
        // authenticating the victim, never mallory.
        let req = signed_assertion_request(
            &mut svc,
            rp_id,
            &shared_cred_b64,
            "victim-shadow-2",
            &victim_sk,
            2,
        );
        let result = svc
            .issue_session_from_assertion(req)
            .expect("the vouched enrollment keeps authenticating");
        let bound = Token::from_cbor(&result.token_cbor)
            .expect("session token decodes")
            .payload
            .sub;
        assert_eq!(bound, victim.id.to_urn());

        // Mallory cannot borrow a session either: with the victim's
        // attestation now selected (it is the vouched one), an assertion
        // signed with mallory's own key over the same credential_id fails
        // signature verification against the victim's public key — the
        // shadow duplicate grants the attacker nothing.
        let req = signed_assertion_request(
            &mut svc,
            rp_id,
            &shared_cred_b64,
            "mallory-shadow-1",
            &mallory_sk,
            1,
        );
        let err = svc
            .issue_session_from_assertion(req)
            .expect_err("mallory's key must not authenticate the shared credential_id");
        assert!(
            format!("{err:?}").to_lowercase().contains("signature"),
            "{err:?}"
        );
    }

    /// **S3 hardening (2026-09-08 follow-up)**: a malformed, unvouched
    /// decoy sharing a victim's credential_id must not be able to hard-fail
    /// the whole lookup. An earlier version of the S3 fix called
    /// `verify_attestation` (via `?`) on every credential_id-matching
    /// candidate while collecting them, before any vouch-based selection
    /// ran — so a single self-issued attestation whose `attestation_object`
    /// doesn't even parse would propagate an error out of
    /// `verify_assertion_common` regardless of whether a legitimate,
    /// vouched candidate also matched. The fix defers the expensive
    /// re-parse to only the selected winner (chosen by cheap
    /// `attestation_is_vouched` lookups), so a malformed non-winning
    /// candidate is never parsed at all.
    #[test]
    fn malformed_unvouched_decoy_credential_cannot_deny_service_to_the_vouched_owner() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::SigningKey;
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _roots) = setup();
        svc.set_verify_fido2(true);
        let rp_id = "dds.local";

        let victim_jti = "attest-victim-legit-malformed-decoy";
        let decoy_jti = "attest-a-mallory-malformed-decoy";
        assert!(
            decoy_jti < victim_jti,
            "fixture invariant: decoy must sort first"
        );

        let shared_cred = b"cred-malformed-decoy-target";
        let shared_cred_b64 = URL_SAFE_NO_PAD.encode(shared_cred);

        let victim = Identity::generate("victim-malformed-decoy", &mut OsRng);
        let victim_sk = SigningKey::generate(&mut OsRng);
        let victim_attest =
            self_issued_user_attestation(&victim, victim_jti, rp_id, shared_cred, &victim_sk);
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(victim_attest)
            .unwrap();
        vouch_subject(
            &mut svc,
            &admin,
            &victim.id.to_urn(),
            "dds:group:employees",
            "vouch-victim-malformed-decoy",
        );

        // A self-issued decoy sharing the victim's credential_id, but with
        // an attestation_object that is NOT valid CBOR/packed-attestation —
        // trivial for any admitted, self-issuing peer to publish. It is
        // never vouched, and sorts before the victim's jti.
        let decoy = Identity::generate("mallory-malformed-decoy", &mut OsRng);
        let decoy_doc = UserAuthAttestation {
            credential_id: shared_cred_b64.clone(),
            attestation_object: b"not a valid packed attestation object".to_vec(),
            client_data_hash: vec![0u8; 32],
            rp_id: rp_id.into(),
            user_display_name: "decoy".into(),
            authenticator_type: "cross-platform".into(),
        };
        let mut decoy_payload = TokenPayload {
            iss: decoy.id.to_urn(),
            iss_key: decoy.public_key.clone(),
            jti: decoy_jti.into(),
            sub: decoy.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: now_epoch(),
            exp: Some(now_epoch() + 365 * 86400),
            body_type: None,
            body_cbor: None,
        };
        decoy_doc.embed(&mut decoy_payload).unwrap();
        let decoy_token = Token::sign(decoy_payload, &decoy.signing_key).unwrap();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(decoy_token)
            .unwrap();

        // The victim's real, correctly-signed assertion must still succeed
        // — the malformed decoy is never selected (the victim's is vouched)
        // and therefore never parsed, so it cannot hard-fail this call.
        let req = signed_assertion_request(
            &mut svc,
            rp_id,
            &shared_cred_b64,
            "victim-malformed-decoy-1",
            &victim_sk,
            1,
        );
        let result = svc
            .issue_session_from_assertion(req)
            .expect("a malformed unvouched decoy must not deny service to the vouched owner");
        let bound = Token::from_cbor(&result.token_cbor)
            .expect("session token decodes")
            .payload
            .sub;
        assert_eq!(bound, victim.id.to_urn());
    }

    // ---------- F3 (2026-09-07 security review): sessions vs. live authorization ----------

    /// A vouched user, a device, and a claimable Windows account policy
    /// for that user. Returns the device URN and the user identity.
    fn claimable_account_fixture(
        svc: &mut LocalService<MemoryBackend>,
        admin: &Identity,
        tag: &str,
    ) -> (String, Identity) {
        let device_urn = enroll_device(svc, &format!("ws-{tag}"), vec!["workstation".into()], None);
        let user = Identity::generate(&format!("user-{tag}"), &mut OsRng);
        let user_attest = make_attest_for_publisher_setup(&user);
        let user_hash = user_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(user_attest)
            .unwrap();
        let vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: format!("vouch-{tag}"),
                sub: user.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some("dds:group:employees".into()),
                vch_iss: Some(user.id.to_urn()),
                vch_sum: Some(user_hash),
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(vouch).unwrap();
        let policy = WindowsPolicyDocument {
            published_at: None,
            policy_id: format!("p:claim-{tag}"),
            display_name: "Claim".into(),
            version: 1,
            enforcement: Enforcement::Enforce,
            scope: PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            windows: Some(WindowsSettings {
                local_accounts: vec![AccountDirective {
                    username: format!("{tag}-local"),
                    action: AccountAction::Create,
                    claim_subject_urn: Some(user.id.to_urn()),
                    full_name: None,
                    description: None,
                    groups: vec![],
                    password_never_expires: None,
                }],
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(admin, &format!("p-claim-{tag}"), &policy))
            .unwrap();
        (device_urn, user)
    }

    fn local_session_for(
        svc: &mut LocalService<MemoryBackend>,
        user: &Identity,
        mfa_verified: bool,
    ) -> SessionResult {
        svc.issue_session(SessionRequest {
            subject_urn: user.id.to_urn(),
            device_urn: None,
            requested_resources: vec![],
            duration_secs: 300,
            mfa_verified,
            tls_binding: None,
        })
        .unwrap()
    }

    #[test]
    fn account_claim_is_refused_once_the_users_vouch_is_revoked() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let (device_urn, user) = claimable_account_fixture(&mut svc, &admin, "revoked");
        let session = local_session_for(&mut svc, &user, true);
        svc.resolve_windows_account_claim(&device_urn, &session.token_cbor)
            .expect("claim resolves while the vouch is live");

        // The admin revokes the user's vouch. The still-unexpired session
        // must stop authorizing the claim even though the directive stays.
        let revoke = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "revoke-vouch-revoked".into(),
                sub: admin.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-revoked".into()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(revoke).unwrap();

        let err = svc
            .resolve_windows_account_claim(&device_urn, &session.token_cbor)
            .expect_err("a revoked user must not claim with an unexpired session");
        assert!(
            format!("{err:?}").contains("no longer holds any active grant"),
            "{err:?}"
        );
        assert_eq!(
            svc.list_applicable_windows_policies(&device_urn)
                .unwrap()
                .len(),
            1,
            "the refusal comes from the live grant check, not from the policy"
        );
    }

    #[test]
    fn account_claim_is_refused_once_the_identity_is_burned() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let (device_urn, user) = claimable_account_fixture(&mut svc, &admin, "burned");
        let session = local_session_for(&mut svc, &user, true);
        svc.resolve_windows_account_claim(&device_urn, &session.token_cbor)
            .expect("claim resolves before the burn");
        let burn = Token::sign(
            TokenPayload {
                iss: user.id.to_urn(),
                iss_key: user.public_key.clone(),
                jti: "burn-user-burned".into(),
                sub: user.id.to_urn(),
                kind: TokenKind::Burn,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &user.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(burn).unwrap();
        let err = svc
            .resolve_windows_account_claim(&device_urn, &session.token_cbor)
            .expect_err("a burned identity must not claim with an unexpired session");
        assert!(format!("{err:?}").contains("burned"), "{err:?}");
    }

    #[test]
    fn account_claim_requires_user_verification_only_when_configured() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let (device_urn, user) = claimable_account_fixture(&mut svc, &admin, "uv");
        let presence_only = local_session_for(&mut svc, &user, false);
        let verified = local_session_for(&mut svc, &user, true);

        // Default policy: a presence-only session may claim.
        svc.resolve_windows_account_claim(&device_urn, &presence_only.token_cbor)
            .expect("default policy accepts presence-only sessions");

        svc.set_require_uv_for_account_claim(true);
        let err = svc
            .resolve_windows_account_claim(&device_urn, &presence_only.token_cbor)
            .expect_err("presence-only session must not claim when UV is required");
        assert!(format!("{err:?}").contains("user verification"), "{err:?}");
        svc.resolve_windows_account_claim(&device_urn, &verified.token_cbor)
            .expect("a user-verified session still claims");
    }

    /// Like `claimable_account_fixture` but lets the test choose the
    /// policy's `enforcement` value, for S1 Audit-vs-Enforce coverage.
    fn claimable_account_fixture_with_enforcement(
        svc: &mut LocalService<MemoryBackend>,
        admin: &Identity,
        tag: &str,
        enforcement: Enforcement,
    ) -> (String, Identity) {
        let device_urn = enroll_device(svc, &format!("ws-{tag}"), vec!["workstation".into()], None);
        let user = Identity::generate(&format!("user-{tag}"), &mut OsRng);
        let user_attest = make_attest_for_publisher_setup(&user);
        let user_hash = user_attest.payload_hash();
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(user_attest)
            .unwrap();
        let vouch = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: format!("vouch-{tag}"),
                sub: user.id.to_urn(),
                kind: TokenKind::Vouch,
                purpose: Some("dds:group:employees".into()),
                vch_iss: Some(user.id.to_urn()),
                vch_sum: Some(user_hash),
                revokes: None,
                iat: 1_700_000_000,
                exp: Some(4_102_444_800),
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(vouch).unwrap();
        let policy = WindowsPolicyDocument {
            published_at: None,
            policy_id: format!("p:claim-{tag}"),
            display_name: "Claim".into(),
            version: 1,
            enforcement,
            scope: PolicyScope {
                device_tags: vec!["workstation".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            windows: Some(WindowsSettings {
                local_accounts: vec![AccountDirective {
                    username: format!("{tag}-local"),
                    action: AccountAction::Create,
                    claim_subject_urn: Some(user.id.to_urn()),
                    full_name: None,
                    description: None,
                    groups: vec![],
                    password_never_expires: None,
                }],
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(admin, &format!("p-claim-{tag}"), &policy))
            .unwrap();
        (device_urn, user)
    }

    #[test]
    fn windows_account_claim_audit_mode_directive_does_not_resolve_enforce_mode_does() {
        // S1 (2026-09-08 follow-up review): `resolve_windows_account_claim`
        // hands its result straight to the Windows Auth Bridge to call
        // NetUserAdd and set a real password on a real local account —
        // there is no separate "policy agent decided not to apply it"
        // gate on this path. An Audit-mode policy's account-claim
        // directive must therefore never resolve, even though
        // `list_applicable_windows_policies` (correctly) still returns
        // Audit-mode documents for listing purposes.
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();

        let (audit_device, audit_user) = claimable_account_fixture_with_enforcement(
            &mut svc,
            &admin,
            "s1-win-audit",
            Enforcement::Audit,
        );
        let audit_session = local_session_for(&mut svc, &audit_user, true);
        let err = svc
            .resolve_windows_account_claim(&audit_device, &audit_session.token_cbor)
            .expect_err("an Audit-mode account-claim directive must not resolve");
        assert!(
            format!("{err:?}").contains("no claimable windows account"),
            "{err:?}"
        );

        let (enforce_device, enforce_user) = claimable_account_fixture_with_enforcement(
            &mut svc,
            &admin,
            "s1-win-enforce",
            Enforcement::Enforce,
        );
        let enforce_session = local_session_for(&mut svc, &enforce_user, true);
        svc.resolve_windows_account_claim(&enforce_device, &enforce_session.token_cbor)
            .expect("the identical directive authored Enforce resolves");
    }

    // ---------- F4 (2026-09-07 security review): PAM account authorization ----------

    /// A Linux device, a vouched user with a FIDO2 credential, and a Linux
    /// policy mapping that user to the Unix account `tag-login`.
    fn linux_login_fixture(
        svc: &mut LocalService<MemoryBackend>,
        admin: &Identity,
        tag: &str,
    ) -> (String, Identity, String) {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let device_urn = enroll_device(svc, &format!("linux-{tag}"), vec!["linux".into()], None);
        let user = Identity::generate(&format!("pam-{tag}"), &mut OsRng);
        let cred_sk = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let cred = format!("cred-pam-{tag}");
        let attest = self_issued_user_attestation(
            &user,
            &format!("attest-pam-{tag}"),
            "dds.local",
            cred.as_bytes(),
            &cred_sk,
        );
        svc.trust_graph.write().unwrap().add_token(attest).unwrap();
        vouch_subject(
            svc,
            admin,
            &user.id.to_urn(),
            "dds:group:employees",
            &format!("vouch-pam-{tag}"),
        );
        let policy = LinuxPolicyDocument {
            published_at: None,
            policy_id: format!("p:linux-login-{tag}"),
            display_name: "Linux login".into(),
            version: 1,
            scope: PolicyScope {
                device_tags: vec!["linux".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            enforcement: Enforcement::Enforce,
            linux: Some(LinuxSettings {
                local_users: vec![
                    LinuxUserDirective {
                        username: format!("{tag}-login"),
                        action: LinuxUserAction::Create,
                        uid: None,
                        shell: Some("/bin/bash".into()),
                        groups: vec![],
                        full_name: None,
                        claim_subject_urn: Some(user.id.to_urn()),
                    },
                    // A disabled account mapped to the same user must not authorize.
                    LinuxUserDirective {
                        username: format!("{tag}-locked"),
                        action: LinuxUserAction::Disable,
                        uid: None,
                        shell: None,
                        groups: vec![],
                        full_name: None,
                        claim_subject_urn: Some(user.id.to_urn()),
                    },
                ],
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(
                admin,
                &format!("p-linux-login-{tag}"),
                &policy,
            ))
            .unwrap();
        (device_urn, user, URL_SAFE_NO_PAD.encode(cred.as_bytes()))
    }

    #[test]
    fn linux_login_authorizes_only_the_mapped_subject_and_account() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let (device_urn, user, cred_b64) = linux_login_fixture(&mut svc, &admin, "auth");
        let session = local_session_for(&mut svc, &user, true);

        let ok = svc
            .authorize_linux_account(&device_urn, &session.token_cbor, "auth-login")
            .expect("mapped subject authorizes for its account");
        assert_eq!(ok.subject_urn, user.id.to_urn());
        assert_eq!(ok.username, "auth-login");
        assert_eq!(ok.policy_id, "p:linux-login-auth");

        // Another account on the same device: refused.
        let err = svc
            .authorize_linux_account(&device_urn, &session.token_cbor, "root")
            .expect_err("an unmapped account must be refused");
        assert!(
            format!("{err:?}").contains("not authorized to log in as 'root'"),
            "{err:?}"
        );
        // A disabled directive never authorizes.
        svc.authorize_linux_account(&device_urn, &session.token_cbor, "auth-locked")
            .expect_err("a Disable directive must not authorize a login");
        // Another vouched user with a valid session: refused for this account.
        let (_other_device, other, _) = linux_login_fixture(&mut svc, &admin, "other");
        let other_session = local_session_for(&mut svc, &other, true);
        svc.authorize_linux_account(&device_urn, &other_session.token_cbor, "auth-login")
            .expect_err("a different DDS user must not authenticate as this account");
        // A device the policy does not target: refused.
        let elsewhere = enroll_device(&mut svc, "untargeted", vec!["macos".into()], None);
        svc.authorize_linux_account(&elsewhere, &session.token_cbor, "auth-login")
            .expect_err("a device outside the policy scope must be refused");

        // Login options list exactly the mapped user's credential.
        let opts = svc
            .linux_account_login_options(&device_urn, "auth-login")
            .unwrap();
        assert_eq!(opts.candidates.len(), 1);
        assert_eq!(opts.candidates[0].subject_urn, user.id.to_urn());
        assert_eq!(opts.candidates[0].credential_id, cred_b64);
        assert_eq!(opts.candidates[0].rp_id, "dds.local");
        assert!(
            svc.linux_account_login_options(&device_urn, "root")
                .unwrap()
                .candidates
                .is_empty()
        );
    }

    #[test]
    fn linux_login_is_refused_once_the_users_vouch_is_revoked() {
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();
        let (device_urn, user, _) = linux_login_fixture(&mut svc, &admin, "revoke");
        let session = local_session_for(&mut svc, &user, true);
        svc.authorize_linux_account(&device_urn, &session.token_cbor, "revoke-login")
            .expect("authorizes while vouched");
        let revoke = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "revoke-vouch-pam-revoke".into(),
                sub: admin.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-pam-revoke".into()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();
        svc.trust_graph.write().unwrap().add_token(revoke).unwrap();
        let err = svc
            .authorize_linux_account(&device_urn, &session.token_cbor, "revoke-login")
            .expect_err("a revoked user must not authenticate with an unexpired session");
        assert!(
            format!("{err:?}").contains("no longer holds any active grant"),
            "{err:?}"
        );
        assert!(
            svc.linux_account_login_options(&device_urn, "revoke-login")
                .unwrap()
                .candidates
                .is_empty(),
            "a revoked user's credential is no longer offered"
        );
    }

    /// Like `linux_login_fixture` but lets the test choose the policy's
    /// `enforcement` value, for S1 Audit-vs-Enforce coverage.
    fn linux_login_fixture_with_enforcement(
        svc: &mut LocalService<MemoryBackend>,
        admin: &Identity,
        tag: &str,
        enforcement: Enforcement,
    ) -> (String, Identity, String) {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use dds_domain::LinuxUserAction;
        let device_urn = enroll_device(svc, &format!("linux-{tag}"), vec!["linux".into()], None);
        let user = Identity::generate(&format!("pam-{tag}"), &mut OsRng);
        let cred_sk = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let cred = format!("cred-pam-{tag}");
        let attest = self_issued_user_attestation(
            &user,
            &format!("attest-pam-{tag}"),
            "dds.local",
            cred.as_bytes(),
            &cred_sk,
        );
        svc.trust_graph.write().unwrap().add_token(attest).unwrap();
        vouch_subject(
            svc,
            admin,
            &user.id.to_urn(),
            "dds:group:employees",
            &format!("vouch-pam-{tag}"),
        );
        let policy = LinuxPolicyDocument {
            published_at: None,
            policy_id: format!("p:linux-login-{tag}"),
            display_name: "Linux login".into(),
            version: 1,
            scope: PolicyScope {
                device_tags: vec!["linux".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            enforcement,
            linux: Some(LinuxSettings {
                local_users: vec![LinuxUserDirective {
                    username: format!("{tag}-login"),
                    action: LinuxUserAction::Create,
                    uid: None,
                    shell: Some("/bin/bash".into()),
                    groups: vec![],
                    full_name: None,
                    claim_subject_urn: Some(user.id.to_urn()),
                }],
                ..Default::default()
            }),
        };
        svc.trust_graph
            .write()
            .unwrap()
            .add_token(attest_with_body(
                admin,
                &format!("p-linux-login-{tag}"),
                &policy,
            ))
            .unwrap();
        (device_urn, user, URL_SAFE_NO_PAD.encode(cred.as_bytes()))
    }

    #[test]
    fn linux_login_audit_mode_directive_does_not_authorize_enforce_mode_does() {
        // S1 (2026-09-08 follow-up review): `linux_account_subjects` fed
        // straight into `authorize_linux_account` used to grant a real
        // PAM login off an Audit-mode directive, even though "Audit"
        // means "log violations but don't enforce" and the Linux policy
        // agent never actually creates/modifies the account for one.
        // Confirm the fail-then-succeed pair the review asked for.
        let _tel_guard = TELEMETRY_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (mut svc, admin, _) = setup();

        let (audit_device, audit_user, _) = linux_login_fixture_with_enforcement(
            &mut svc,
            &admin,
            "s1-lin-audit",
            Enforcement::Audit,
        );
        let audit_session = local_session_for(&mut svc, &audit_user, true);
        let err = svc
            .authorize_linux_account(
                &audit_device,
                &audit_session.token_cbor,
                "s1-lin-audit-login",
            )
            .expect_err("an Audit-mode local_users directive must not authorize a login");
        assert!(
            format!("{err:?}").contains("not authorized to log in as"),
            "{err:?}"
        );
        assert!(
            svc.linux_account_login_options(&audit_device, "s1-lin-audit-login")
                .unwrap()
                .candidates
                .is_empty(),
            "an Audit-mode mapping must not be offered as a login option either"
        );

        let (enforce_device, enforce_user, _) = linux_login_fixture_with_enforcement(
            &mut svc,
            &admin,
            "s1-lin-enforce",
            Enforcement::Enforce,
        );
        let enforce_session = local_session_for(&mut svc, &enforce_user, true);
        svc.authorize_linux_account(
            &enforce_device,
            &enforce_session.token_cbor,
            "s1-lin-enforce-login",
        )
        .expect("the identical directive authored Enforce authorizes");
    }
}

#[cfg(test)]
mod a1_step3_client_data_tests {
    //! **A-1 step-3**: unit tests for `verify_enrollment_client_data`.
    //! Mirror the M-12 assertion-side coverage. The original step-3
    //! pass landed `type` / `origin` / `crossOrigin`; the
    //! 2026-04-25 follow-up plumbed in the optional server-issued
    //! enrollment challenge (`expected_challenge`) so cdj.challenge
    //! can be bound just like at the assertion side.

    use super::*;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    fn cdj(ty: &str, origin: &str, cross_origin: Option<bool>) -> Vec<u8> {
        let mut obj = serde_json::json!({
            "type": ty,
            "origin": origin,
            "challenge": "AAAA",
        });
        if let Some(co) = cross_origin {
            obj["crossOrigin"] = serde_json::Value::Bool(co);
        }
        serde_json::to_vec(&obj).unwrap()
    }

    fn cdj_with_challenge(ty: &str, origin: &str, challenge_b64url: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": ty,
            "origin": origin,
            "challenge": challenge_b64url,
        }))
        .unwrap()
    }

    fn cdh_of(bytes: &[u8]) -> Vec<u8> {
        Sha256::digest(bytes).to_vec()
    }

    #[test]
    fn legacy_no_cdj_path_passes_through() {
        // None means "old client" — helper must succeed without
        // touching anything else. Caller still validates rp-id-hash
        // via verify_attestation.
        verify_enrollment_client_data(None, &[0u8; 32], "example.com", None).unwrap();
    }

    #[test]
    fn well_formed_cdj_accepted() {
        let bytes = cdj("webauthn.create", "https://example.com", None);
        let cdh = cdh_of(&bytes);
        verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None).unwrap();
    }

    #[test]
    fn cdh_mismatch_rejected() {
        let bytes = cdj("webauthn.create", "https://example.com", None);
        // Pass a CDH that doesn't match the JSON.
        let res = verify_enrollment_client_data(Some(&bytes), &[0u8; 32], "example.com", None);
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(
                    msg.contains("client_data_hash does not match"),
                    "msg: {msg}"
                );
            }
            other => panic!("expected Fido2(cdh mismatch), got {other:?}"),
        }
    }

    #[test]
    fn wrong_type_rejected() {
        // `webauthn.get` is the assertion type; enrollment must be
        // `webauthn.create`. An attacker who replays an assertion-time
        // clientDataJSON to the enrollment endpoint must be rejected.
        let bytes = cdj("webauthn.get", "https://example.com", None);
        let cdh = cdh_of(&bytes);
        let res = verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None);
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("webauthn.create"), "msg: {msg}");
            }
            other => panic!("expected Fido2(type), got {other:?}"),
        }
    }

    #[test]
    fn wrong_origin_rejected() {
        let bytes = cdj("webauthn.create", "https://attacker.com", None);
        let cdh = cdh_of(&bytes);
        let res = verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None);
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("origin"), "msg: {msg}");
                assert!(msg.contains("example.com"), "msg: {msg}");
            }
            other => panic!("expected Fido2(origin), got {other:?}"),
        }
    }

    #[test]
    fn cross_origin_rejected() {
        let bytes = cdj("webauthn.create", "https://example.com", Some(true));
        let cdh = cdh_of(&bytes);
        let res = verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None);
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("crossOrigin"), "msg: {msg}");
            }
            other => panic!("expected Fido2(crossOrigin), got {other:?}"),
        }
    }

    #[test]
    fn cross_origin_false_or_missing_accepted() {
        // Explicit `false` is fine.
        let bytes = cdj("webauthn.create", "https://example.com", Some(false));
        let cdh = cdh_of(&bytes);
        verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None).unwrap();
        // Missing field defaults to `false`.
        let bytes = cdj("webauthn.create", "https://example.com", None);
        let cdh = cdh_of(&bytes);
        verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None).unwrap();
    }

    #[test]
    fn malformed_json_rejected() {
        let bytes = b"this is not json".to_vec();
        let cdh = cdh_of(&bytes);
        let res = verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", None);
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("not valid JSON"), "msg: {msg}");
            }
            other => panic!("expected Fido2(json), got {other:?}"),
        }
    }

    // -- A-1 follow-up: server-issued enrollment challenge --

    #[test]
    fn matching_challenge_accepted() {
        let server_bytes = vec![0xAB; 32];
        let ch_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&server_bytes);
        let bytes = cdj_with_challenge("webauthn.create", "https://example.com", &ch_b64url);
        let cdh = cdh_of(&bytes);
        verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", Some(&server_bytes))
            .unwrap();
    }

    #[test]
    fn mismatched_challenge_rejected() {
        let server_bytes = vec![0xAB; 32];
        // Client signs over a *different* challenge value.
        let other_bytes = vec![0xCD; 32];
        let ch_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&other_bytes);
        let bytes = cdj_with_challenge("webauthn.create", "https://example.com", &ch_b64url);
        let cdh = cdh_of(&bytes);
        let res =
            verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", Some(&server_bytes));
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("challenge does not match"), "msg: {msg}");
            }
            other => panic!("expected Fido2(challenge mismatch), got {other:?}"),
        }
    }

    #[test]
    fn padded_base64url_challenge_accepted() {
        // Some JS stacks emit base64url *with* padding. Mirror the
        // M-12 lenient decode.
        let server_bytes = b"hello world".to_vec();
        let ch_padded = base64::engine::general_purpose::URL_SAFE.encode(&server_bytes);
        assert!(ch_padded.contains('='), "expected padded encoding");
        let bytes = cdj_with_challenge("webauthn.create", "https://example.com", &ch_padded);
        let cdh = cdh_of(&bytes);
        verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", Some(&server_bytes))
            .unwrap();
    }

    #[test]
    fn challenge_supplied_without_cdj_rejected() {
        // The caller went to the trouble of consuming a server
        // challenge but then withheld the JSON — refuse, otherwise
        // the freshness binding is silently skipped.
        let server_bytes = vec![0u8; 32];
        let res =
            verify_enrollment_client_data(None, &[0u8; 32], "example.com", Some(&server_bytes));
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("challenge_id supplied without"), "msg: {msg}");
            }
            other => panic!("expected Fido2(challenge_id without cdj), got {other:?}"),
        }
    }

    #[test]
    fn missing_challenge_field_rejected_when_expected() {
        // Server expects a challenge to be bound, but the cdj has no
        // `challenge` field at all.
        let server_bytes = vec![0u8; 32];
        let bytes = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "origin": "https://example.com",
        }))
        .unwrap();
        let cdh = cdh_of(&bytes);
        let res =
            verify_enrollment_client_data(Some(&bytes), &cdh, "example.com", Some(&server_bytes));
        match res {
            Err(ServiceError::Fido2(msg)) => {
                assert!(msg.contains("missing challenge"), "msg: {msg}");
            }
            other => panic!("expected Fido2(missing challenge), got {other:?}"),
        }
    }
}
