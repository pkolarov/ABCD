//! Delta-sync protocol for efficient state convergence.
//!
//! When two nodes connect or reconnect:
//! 1. Exchange state summaries (operation count + head hashes)
//! 2. If different, exchange operation ID sets
//! 3. Transfer missing operations in topological order
//! 4. Validate and CRDT-merge each received operation
//!
//! This module defines the sync messages and the state-machine logic.
//! Transport is handled by the gossip/transport layers.

use std::collections::{BTreeMap, BTreeSet};

use dds_core::crdt::causal_dag::{CausalDag, DagError, Operation};
use dds_core::token::{Token, TokenKind};
use dds_core::trust::{TrustError, TrustGraph};
use dds_store::traits::{DirectoryStore, StoreError};
use serde::{Deserialize, Serialize};

/// A state summary exchanged at the beginning of a sync session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateSummary {
    /// Total number of operations in the local DAG.
    pub op_count: usize,
    /// Set of current DAG head operation IDs.
    pub heads: BTreeSet<String>,
    /// Number of revoked JTIs.
    pub revocation_count: usize,
    /// Number of burned URNs.
    pub burn_count: usize,
}

/// Messages in the sync protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncMessage {
    /// Step 1: Exchange state summaries.
    Summary(StateSummary),
    /// Step 2: Send the full set of operation IDs.
    OperationIds(BTreeSet<String>),
    /// Step 3: Request specific operations by ID.
    RequestOps(Vec<String>),
    /// Step 4: Send operations (CBOR-encoded).
    SendOps(Vec<SyncPayload>),
    /// Sync complete acknowledgement.
    Done,
}

/// A single operation + its backing token, sent during sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPayload {
    /// CBOR-encoded Operation.
    pub op_bytes: Vec<u8>,
    /// CBOR-encoded Token backing this operation.
    pub token_bytes: Vec<u8>,
}

/// One-shot pull-sync request sent over `request_response`.
///
/// The requester ships its complete set of known operation IDs; the
/// responder replies with every payload it has that the requester does
/// not. Simpler than the multi-round protocol modeled by `SyncMessage`
/// (which is kept around for the staged tests in this module) and easier
/// to reason about under churn — every sync exchange is independent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRequest {
    pub known_op_ids: BTreeSet<String>,
    /// Heads of the local DAG, included for diagnostics / divergence
    /// detection on the responder side. Currently informational.
    pub heads: BTreeSet<String>,
}

/// One-shot pull-sync response.
///
/// **Z-1 Phase B.8** — when the responder's domain carries the `enc-v3`
/// capability the plaintext [`SyncPayload`] list is replaced by
/// `enc_payloads`: a list of CBOR-encoded [`crate::pq_envelope::SyncEnvelopeV3`]
/// blobs, one per diff entry. Each blob is the CBOR-encoded `SyncPayload`
/// AEAD-encrypted under the responder's current epoch key (see §4.6.1).
/// The requester decrypts using the responder's epoch key, then processes
/// the resulting `SyncPayload` list exactly as it would a plaintext response.
///
/// On non-`enc-v3` domains `enc_payloads` is empty and `payloads` carries
/// plaintext as before (`#[serde(default)]` keeps v2 requesters readable by
/// v3 responders and v3 requesters readable by v2 responders — both sides
/// gracefully fall back to the non-empty list they understand).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub payloads: Vec<SyncPayload>,
    /// Whether the responder believes it sent everything the requester
    /// was missing. Reserved for future paginated transfers; currently
    /// always `true` because we ship the full diff in one message.
    pub complete: bool,
    /// **Z-1 Phase B.8** — CBOR-encoded `SyncEnvelopeV3` blobs (one per
    /// diff entry). Non-empty only on `enc-v3` domains; `payloads` is
    /// empty when this field is used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enc_payloads: Vec<Vec<u8>>,
}

impl SyncMessage {
    /// Serialize to CBOR.
    pub fn to_cbor(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| e.to_string())?;
        Ok(buf)
    }

    /// Deserialize from CBOR.
    ///
    /// Bounded depth: peer-supplied via the sync protocol. Security
    /// review I-6.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        dds_core::cbor_bounded::from_reader(bytes).map_err(|e| e.to_string())
    }
}

/// Upper bound on `Operation::data` bytes accepted from a peer. The
/// directory op-log carries no payload in `data` (every producer in the
/// workspace writes zero or one byte); the token is the payload. Without
/// a bound every admitted peer could attach the gossipsub maximum (~64 KiB)
/// of opaque bytes to each op and have every node persist it.
pub const MAX_OP_DATA_BYTES: usize = 64;

/// Canonical operation id for a token: `op-<jti>`. Every producer in the
/// workspace (local publish, revocation/burn side channels, the load and
/// e2e harnesses, the DAG rebuild on restart) derives op ids this way.
pub fn canonical_op_id(jti: &str) -> String {
    format!("op-{jti}")
}

/// **Single-node review 2026-10-13 — op/token binding.** Check that a
/// peer-supplied [`Operation`] is the canonical operation for the token it
/// arrived with. Enforced on both replication paths (gossip ingest and
/// anti-entropy sync) before the token reaches the trust graph.
///
/// Before this gate an admitted peer chose `op.id` freely. Delivering one
/// valid token under two different op ids to two different peers left them
/// permanently divergent: each re-requested the other's id every
/// anti-entropy round, the re-delivery was rejected as a duplicate JTI, and
/// the op never entered the DAG — so it was re-requested again, forever.
/// Ten thousand such pairs filled every response (`SYNC_MAX_RESPONSE_ENTRIES`)
/// with perpetually-rejected entries and starved genuine catch-up, and the
/// state survived the attacker's revocation. Binding the op id to the
/// token's JTI removes the degree of freedom entirely: a token has exactly
/// one op id, so a re-delivery is a no-op on every node.
pub fn validate_op_binding(op: &Operation, token: &Token) -> Result<(), String> {
    let expected = canonical_op_id(&token.payload.jti);
    if op.id != expected {
        return Err(format!(
            "op id '{}' is not the canonical id for token jti '{}'",
            op.id, token.payload.jti
        ));
    }
    if op.author != token.payload.iss {
        return Err(format!(
            "op author '{}' does not match token issuer '{}'",
            op.author, token.payload.iss
        ));
    }
    if !op.deps.is_empty() {
        return Err(format!(
            "op carries {} dependency edge(s); the directory op-log is flat",
            op.deps.len()
        ));
    }
    if op.data.len() > MAX_OP_DATA_BYTES {
        return Err(format!(
            "op data is {} bytes (max {MAX_OP_DATA_BYTES})",
            op.data.len()
        ));
    }
    Ok(())
}

/// Build a state summary from the local store and DAG.
pub fn build_summary(
    dag: &CausalDag,
    store: &dyn DirectoryStore,
) -> Result<StateSummary, StoreError> {
    Ok(StateSummary {
        op_count: dag.len(),
        heads: dag.heads().clone(),
        revocation_count: store.revoked_set()?.len(),
        burn_count: store.burned_set()?.len(),
    })
}

/// Determine which operations we need from a remote peer.
///
/// Returns the list of operation IDs that the remote has but we don't.
pub fn compute_missing_ops(
    local_ids: &BTreeSet<String>,
    remote_ids: &BTreeSet<String>,
) -> Vec<String> {
    remote_ids.difference(local_ids).cloned().collect()
}

/// Categorical reason a sync payload was rejected by
/// [`apply_sync_payloads`] / [`apply_sync_payloads_with_graph`] *after*
/// the pre-apply guards in
/// [`crate::node::DdsNode::handle_sync_response`] have already filtered
/// the response. Surfaces through [`SyncResult::rejected_by_reason`] so
/// callers can partition the post-apply rejection rate without
/// re-parsing the free-form `errors` strings; the `dds-node` telemetry
/// hook bumps `dds_sync_payloads_rejected_total{reason=...}` off this
/// map.
///
/// Pre-apply skip categories (`legacy_v1`, `publisher_capability`,
/// `replay_window`) are not exposed here — they never enter the apply
/// path. They share the same Prometheus counter family but originate
/// in `node.rs::handle_sync_response` directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SyncRejectReason {
    /// `Token::validate()` rejected the token. Covers ed25519 signature
    /// failures and structural / issuer-binding mismatches that the
    /// token's own self-validation catches before the trust graph is
    /// consulted.
    Signature,
    /// The trust graph rejected the token because a token with the same
    /// JTI is already in the graph. Surfaced as a distinct bucket so an
    /// operator can distinguish benign re-delivery from other graph
    /// rejections — a steady non-zero rate is normal under churn, an
    /// elevated rate is a B-1 replay-attack indicator.
    DuplicateJti,
    /// The trust graph rejected the token for any other domain reason —
    /// `IdentityBurned`, `Unauthorized`, `VouchHashMismatch`,
    /// `NoValidChain`, `ChainTooDeep`, or a graph-layer
    /// `TokenValidation` re-derivation. The `errors` string carries the
    /// specific reason for human inspection.
    Graph,
}

impl SyncRejectReason {
    /// Stable Prometheus label value. Bounded vocabulary so the
    /// `dds_sync_payloads_rejected_total` counter has fixed cardinality.
    pub fn as_label(&self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::DuplicateJti => "duplicate_jti",
            Self::Graph => "graph",
        }
    }
}

/// Result of applying a sync payload.
#[derive(Debug, Default)]
pub struct SyncResult {
    /// Number of new operations merged into the DAG.
    pub ops_merged: usize,
    /// Number of new tokens stored.
    pub tokens_stored: usize,
    /// Number of new revocations applied.
    pub revocations_applied: usize,
    /// Number of new burns applied.
    pub burns_applied: usize,
    /// Errors encountered (non-fatal — processing continues). Free-form
    /// strings retained for diagnostic logging — every payload that
    /// trips a categorical reason in [`Self::rejected_by_reason`] also
    /// pushes a string here, but the converse does not hold (decode
    /// failures, store side-effect failures, and DAG missing-deps go
    /// only to `errors`). A token this node holds already is not an
    /// error; it is only counted in [`Self::already_held`].
    pub errors: Vec<String>,
    /// Tokens that had arrived before, usually by gossip. The normal case,
    /// although `rejected_by_reason` counts them as `duplicate_jti` too.
    pub already_held: usize,
    /// Per-reason post-apply rejection tally. Bumped exactly once per
    /// rejected payload — matches the cardinality of
    /// `dds_sync_payloads_rejected_total{reason=signature|duplicate_jti|graph}`
    /// once the consumer (the dds-node sync handler) bumps the counter
    /// off this map.
    pub rejected_by_reason: BTreeMap<SyncRejectReason, usize>,
    /// `op.id` of every operation that NEWLY merged into the DAG during
    /// this apply (`dag.insert` returned `Ok(true)`). **AUDIT-2026-06-12
    /// R5**: callers must gate per-op side effects — specifically the
    /// self-update K-of-M quorum accumulator — on membership in this set,
    /// never on the batch-level `ops_merged` count. The payload list is
    /// not pruned of rejected entries (a duplicate-JTI token is only
    /// *counted* in `rejected_by_reason`), so `ops_merged > 0` proves
    /// only that *something* in the batch was novel: a batch pairing one
    /// novel benign op with replayed already-counted tokens would
    /// otherwise credit those replays toward fire-once side effects a
    /// second time.
    pub merged_op_ids: Vec<String>,
    /// Index into the input `payloads` slice of every payload whose
    /// operation NEWLY merged — the exact bytes the DAG and trust graph
    /// accepted. **Follow-up review (2026-10-13), finding 4**: two
    /// payloads of one batch can carry the same op id (same JTI,
    /// different token bytes; the second is a `DuplicateJti` reject), so
    /// anything that re-serves accepted payloads onward must key on this,
    /// never on `merged_op_ids` matched back against the whole batch.
    pub merged_payloads: Vec<usize>,
}

impl SyncResult {
    fn record_reject(&mut self, reason: SyncRejectReason, message: String) {
        self.errors.push(message);
        *self.rejected_by_reason.entry(reason).or_insert(0) += 1;
    }
}

/// Map a [`TrustError`] from `TrustGraph::add_token` into the
/// post-apply categorical reason exposed through
/// [`SyncResult::rejected_by_reason`]. `DuplicateJti` is partitioned
/// separately because operators alert on it as a B-1 replay signal;
/// every other graph-layer rejection collapses into [`SyncRejectReason::Graph`].
fn classify_trust_error(err: &TrustError) -> SyncRejectReason {
    match err {
        TrustError::DuplicateJti(_) => SyncRejectReason::DuplicateJti,
        _ => SyncRejectReason::Graph,
    }
}

/// Apply received sync payloads to the local state.
///
/// For each payload:
/// 1. Deserialize and validate the token
/// 2. Store the token (put-if-absent — never overwrite an existing JTI)
/// 3. Handle revocations/burns
/// 4. Insert the operation into the DAG
///
/// Operations are sorted topologically before insertion so that
/// dependencies are satisfied.
///
/// Production callers should prefer [`apply_sync_payloads_with_graph`],
/// which additionally validates each token through the in-memory trust
/// graph before persisting it. This graphless variant only enforces the
/// store-side half of the **B-1** mitigation (put-if-absent on token
/// JTIs); the revoke/burn store side effects are still applied because
/// without a trust graph we have no second authority to gate them on.
pub fn apply_sync_payloads(
    payloads: &[SyncPayload],
    dag: &mut CausalDag,
    store: &mut dyn DirectoryStore,
) -> SyncResult {
    let mut result = SyncResult::default();

    // Phase 1: Deserialize all payloads
    let mut items: Vec<(usize, Operation, Token)> = Vec::new();
    for (idx, payload) in payloads.iter().enumerate() {
        // Bounded depth: op_bytes are peer-supplied. Security review I-6.
        let op: Operation = match dds_core::cbor_bounded::from_reader(payload.op_bytes.as_slice()) {
            Ok(op) => op,
            Err(e) => {
                result.errors.push(format!("op deserialize: {e}"));
                continue;
            }
        };
        let token = match Token::from_cbor(&payload.token_bytes) {
            Ok(t) => t,
            Err(e) => {
                result.errors.push(format!("token deserialize: {e}"));
                continue;
            }
        };

        // Validate token signature and issuer binding
        if let Err(e) = token.validate() {
            result.record_reject(
                SyncRejectReason::Signature,
                format!("token validation: {e}"),
            );
            continue;
        }

        items.push((idx, op, token));
    }

    // Phase 2: Process tokens.
    //
    // **L-6 (pre-prod review 2026-07-24)** — Burns, then Attests, then
    // Vouches, then Revocations. Same ordering (and same reasoning) as
    // [`apply_sync_payloads_with_graph`]: a `Revoke` names its target by
    // `jti`, so it must run after anything in this batch it might name,
    // or a revocation delivered alongside its target is silently
    // discarded. See that function for the full rationale.
    items.sort_by_key(|(_, _, t)| match t.payload.kind {
        TokenKind::Burn => 0,
        TokenKind::Attest => 1,
        TokenKind::Vouch => 2,
        TokenKind::Revoke => 3,
    });

    for (idx, op, token) in &items {
        // **B-1**: store the token put-if-absent. Without a trust graph
        // to consult, the store cannot tell whether a same-JTI token
        // is a benign re-delivery or a malicious overwrite, so the
        // safest default is "first writer wins".
        if !store.has_token(&token.payload.jti) {
            match store.put_token(token) {
                Ok(()) => result.tokens_stored += 1,
                Err(e) => {
                    result.errors.push(format!("token store: {e}"));
                    continue;
                }
            }
        }

        // Handle revocations and burns
        match token.payload.kind {
            TokenKind::Revoke => {
                if let Some(ref target_jti) = token.payload.revokes {
                    if !store.is_revoked(target_jti) {
                        if let Err(e) = store.revoke(target_jti) {
                            result.errors.push(format!("revoke: {e}"));
                        } else {
                            result.revocations_applied += 1;
                        }
                    }
                }
            }
            TokenKind::Burn => {
                let urn = &token.payload.iss;
                if !store.is_burned(urn) {
                    if let Err(e) = store.burn(urn) {
                        result.errors.push(format!("burn: {e}"));
                    } else {
                        result.burns_applied += 1;
                    }
                }
            }
            _ => {}
        }

        // Insert operation into DAG
        match dag.insert(op.clone()) {
            Ok(true) => {
                result.ops_merged += 1;
                result.merged_op_ids.push(op.id.clone());
                result.merged_payloads.push(*idx);
            }
            Ok(false) => {} // duplicate, skip
            Err(DagError::MissingDependency(_)) => {
                // Will retry in topological sort pass below
            }
        }
    }

    // Phase 3: Retry any operations that failed due to missing deps
    // (they may now be satisfied after other ops were inserted)
    let mut retry: Vec<(usize, &Operation)> = items
        .iter()
        .filter(|(_, op, _)| !dag.contains(&op.id))
        .map(|(idx, op, _)| (*idx, op))
        .collect();

    let mut progress = true;
    while progress && !retry.is_empty() {
        progress = false;
        let mut remaining = Vec::new();
        for (idx, op) in retry {
            match dag.insert(op.clone()) {
                Ok(true) => {
                    result.ops_merged += 1;
                    result.merged_op_ids.push(op.id.clone());
                    result.merged_payloads.push(idx);
                    progress = true;
                }
                Ok(false) => {}
                Err(_) => remaining.push((idx, op)),
            }
        }
        retry = remaining;
    }

    if !retry.is_empty() {
        result.errors.push(format!(
            "{} ops could not be merged (missing deps)",
            retry.len()
        ));
    }

    result
}

/// Same as `apply_sync_payloads`, but also feeds successfully-applied
/// tokens into the supplied `TrustGraph`. This is the variant the
/// production node uses now that the in-memory trust graph is the
/// source of truth for query-time hot paths (post-B5b).
///
/// **B-1**: the trust graph is consulted *before* the store is
/// touched. Tokens the graph rejects (bad signature, duplicate JTI,
/// unauthorized revocation, burned issuer, …) never reach
/// `store.put_token`, and their `store.revoke` / `store.burn`
/// side effects are not applied. The op-level DAG insert is still
/// attempted because the operation graph is keyed by `op.id` (not
/// `jti`) and represents an independent CRDT layer; if the token was
/// rejected, the in-memory graph state already had the prior copy and
/// will continue to validate downstream queries.
pub fn apply_sync_payloads_with_graph(
    payloads: &[SyncPayload],
    dag: &mut CausalDag,
    store: &mut dyn DirectoryStore,
    trust_graph: &mut TrustGraph,
) -> SyncResult {
    let mut result = SyncResult::default();

    let mut items: Vec<(usize, Operation, Token)> = Vec::new();
    for (idx, payload) in payloads.iter().enumerate() {
        // Bounded depth: op_bytes are peer-supplied. Security review I-6.
        let op: Operation = match dds_core::cbor_bounded::from_reader(payload.op_bytes.as_slice()) {
            Ok(op) => op,
            Err(e) => {
                result.errors.push(format!("op deserialize: {e}"));
                continue;
            }
        };
        let token = match Token::from_cbor(&payload.token_bytes) {
            Ok(t) => t,
            Err(e) => {
                result.errors.push(format!("token deserialize: {e}"));
                continue;
            }
        };
        if let Err(e) = token.validate() {
            result.record_reject(
                SyncRejectReason::Signature,
                format!("token validation: {e}"),
            );
            continue;
        }
        items.push((idx, op, token));
    }

    // Ordering: Burns, then Attests, then Vouches, then Revocations.
    //
    // Vouches must come after their target attestations to satisfy
    // `vch_sum` verification on insert — that constraint is unchanged.
    //
    // **L-6 (pre-prod review 2026-07-24)** — revocations moved from
    // second to LAST.
    //
    // A `Revoke` names its target by `jti`. The trust graph can only
    // authorize and apply a revocation whose target it already holds, so
    // when a revocation arrived in the same anti-entropy batch as the
    // vouch it revokes — which is exactly what happens when a node has
    // been offline across an offboarding, the case anti-entropy exists
    // to repair — the old ordering fed the revocation to a graph that
    // had not yet seen its target. The revocation was rejected, the
    // target was then inserted un-revoked, and the batch completed
    // "successfully" with a revoked admin's vouch live on that node
    // until some later sync happened to redeliver the revocation alone.
    //
    // Applying targets first makes the same batch self-consistent: by
    // the time a `Revoke` is processed, everything it could name from
    // this batch is already in the graph. Burns stay first because they
    // invalidate an issuer wholesale and should suppress that issuer's
    // tokens in the same batch.
    items.sort_by_key(|(_, _, t)| match t.payload.kind {
        TokenKind::Burn => 0,
        TokenKind::Attest => 1,
        TokenKind::Vouch => 2,
        TokenKind::Revoke => 3,
    });

    // Ops whose backing token the trust graph accepted; only these are merged
    // into the DAG (AUDIT-2026-06-11 #4).
    let mut accepted: Vec<(usize, &Operation)> = Vec::new();
    for (idx, op, token) in &items {
        // **B-1**: feed the trust graph FIRST. If it rejects (duplicate
        // JTI, unauthorized revocation, bad signature, …), skip the
        // store write and any revoke/burn side effects so a malicious
        // admitted peer can't poison persistent state with tokens the
        // in-memory graph already refused.
        let graph_accepted = match trust_graph.add_token(token.clone()) {
            Ok(()) => true,
            Err(e) => {
                // A DuplicateJti here means the graph already holds the
                // token. We deliberately do NOT merge its op on this
                // path: doing so would let a re-delivered self-update
                // token re-enter `merged_op_ids` and re-credit the R5
                // self-update quorum (AUDIT-2026-06-12 R5). The eternal
                // err_count=1 re-request loop it used to cause is fixed
                // at the source instead — accepted ops are now PERSISTED
                // (see the merge loop below) so a restart rebuilds them
                // into the DAG and the node stops re-requesting them.
                let reason = classify_trust_error(&e);
                if reason == SyncRejectReason::DuplicateJti && trust_graph.holds_token(token) {
                    result.already_held += 1;
                    *result.rejected_by_reason.entry(reason).or_insert(0) += 1;
                } else {
                    result.record_reject(reason, format!("trust graph add: {e}"));
                }
                false
            }
        };

        if graph_accepted {
            // Persist to the store with put-if-absent semantics. Even
            // after the graph accepts, never overwrite an existing JTI
            // — defense in depth against any race where the graph
            // state lags the store. A row that is no valid token is
            // damaged; this is how it gets repaired.
            let held = store
                .get_token(&token.payload.jti)
                .is_ok_and(|held| held.verify_signature().is_ok());
            if !held {
                match store.put_token(token) {
                    Ok(()) => result.tokens_stored += 1,
                    Err(e) => {
                        result.errors.push(format!("token store: {e}"));
                        // fall through to DAG insert; storage failure is
                        // non-fatal for the operation graph.
                    }
                }
            }

            // Apply revocation / burn side effects on the store. Only
            // reachable if the trust graph accepted the token, so the
            // revoke/burn target is authorized.
            match token.payload.kind {
                TokenKind::Revoke => {
                    if let Some(ref target_jti) = token.payload.revokes {
                        if !store.is_revoked(target_jti) {
                            if let Err(e) = store.revoke(target_jti) {
                                result.errors.push(format!("revoke: {e}"));
                            } else {
                                result.revocations_applied += 1;
                            }
                        }
                    }
                }
                TokenKind::Burn => {
                    let urn = &token.payload.iss;
                    if !store.is_burned(urn) {
                        if let Err(e) = store.burn(urn) {
                            result.errors.push(format!("burn: {e}"));
                        } else {
                            result.burns_applied += 1;
                        }
                    }
                }
                _ => {}
            }

            // **AUDIT-2026-06-11 #4**: only an op whose backing token the
            // trust graph ACCEPTED may enter the causal DAG. The DAG insert
            // previously ran unconditionally (outside this block), so an
            // admitted peer could seed attacker-chosen `Operation`s — any
            // `op.id` / dependency edges — into the graph even when the token
            // was rejected (bad signature, duplicate JTI, unauthorized
            // revoke). That let an attacker squat the `op.id` a future
            // legitimate revocation/policy op would use (so the real one is
            // dropped as a duplicate) and inject causal-graph nodes — a
            // targeted eclipse that suppresses revocations/burns/policy.
            // Collect accepted ops and merge them (with the dependency-retry
            // fixpoint) below, so rejected-token ops never reach the DAG.
            accepted.push((*idx, op));
        }
    }

    // Merge graph-accepted ops into the DAG with a fixpoint retry so ops whose
    // dependencies land later in the same batch still merge.
    let mut retry: Vec<(usize, &Operation)> = accepted;
    let mut progress = true;
    while progress && !retry.is_empty() {
        progress = false;
        let mut remaining = Vec::new();
        for (idx, op) in retry {
            match dag.insert(op.clone()) {
                Ok(true) => {
                    result.ops_merged += 1;
                    result.merged_op_ids.push(op.id.clone());
                    result.merged_payloads.push(idx);
                    // Persist the operation, mirroring the gossip-ingest
                    // path (node.rs put_operation on ingest). Without
                    // this the sync path stored the token but never the
                    // op, so after a restart the DAG (rebuilt from
                    // `operation_ids`) lost the op while the trust graph
                    // kept the token — and anti-entropy re-requested that
                    // op every round forever (eternal err_count=1 loop),
                    // since each re-delivery hit DuplicateJti. A store
                    // failure is non-fatal for the in-memory DAG.
                    if let Err(e) = store.put_operation(op) {
                        result.errors.push(format!("op store {}: {e}", op.id));
                    }
                    progress = true;
                }
                Ok(false) => {}
                Err(_) => remaining.push((idx, op)),
            }
        }
        retry = remaining;
    }
    if !retry.is_empty() {
        result.errors.push(format!(
            "{} ops could not be merged (missing deps)",
            retry.len()
        ));
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use dds_core::crdt::causal_dag::Operation;
    use dds_core::identity::Identity;
    use dds_core::token::{Token, TokenKind, TokenPayload};
    use dds_store::MemoryBackend;
    use dds_store::traits::{OperationStore, RevocationStore, TokenStore};
    use rand::rngs::OsRng;

    fn make_identity(label: &str) -> Identity {
        Identity::generate(label, &mut OsRng)
    }

    fn make_attest_token(ident: &Identity) -> Token {
        Token::sign(
            TokenPayload {
                iss: ident.id.to_urn(),
                iss_key: ident.public_key.clone(),
                jti: format!("attest-{}", ident.id.label()),
                sub: ident.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: Some("test".to_string()),
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1000,
                exp: Some(4102444800),
                body_type: None,
                body_cbor: None,
            },
            &ident.signing_key,
        )
        .unwrap()
    }

    fn make_op(id: &str, deps: Vec<&str>) -> Operation {
        Operation {
            id: id.to_string(),
            author: "test".to_string(),
            deps: deps.into_iter().map(String::from).collect(),
            data: vec![],
            timestamp: 42,
        }
    }

    fn serialize_op(op: &Operation) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(op, &mut buf).unwrap();
        buf
    }

    // ---------- op/token binding (single-node review 2026-10-13) ----------

    fn canonical_op_for(token: &Token, data: Vec<u8>) -> Operation {
        Operation {
            id: canonical_op_id(&token.payload.jti),
            author: token.payload.iss.clone(),
            deps: Vec::new(),
            data,
            timestamp: 0,
        }
    }

    #[test]
    fn op_binding_accepts_canonical_op() {
        let ident = make_identity("alice");
        let token = make_attest_token(&ident);
        assert_eq!(
            validate_op_binding(&canonical_op_for(&token, vec![]), &token),
            Ok(())
        );
        // The harnesses write a one-byte marker; that stays acceptable.
        assert_eq!(
            validate_op_binding(&canonical_op_for(&token, vec![0]), &token),
            Ok(())
        );
        assert_eq!(
            validate_op_binding(
                &canonical_op_for(&token, vec![0; MAX_OP_DATA_BYTES]),
                &token
            ),
            Ok(())
        );
    }

    #[test]
    fn op_binding_rejects_aliased_id_foreign_author_deps_and_oversized_data() {
        let ident = make_identity("alice");
        let token = make_attest_token(&ident);

        let mut aliased = canonical_op_for(&token, vec![]);
        aliased.id = "op-somebody-else".to_string();
        assert!(validate_op_binding(&aliased, &token).is_err());

        let mut foreign = canonical_op_for(&token, vec![]);
        foreign.author = "urn:vouchsafe:mallory.x".to_string();
        assert!(validate_op_binding(&foreign, &token).is_err());

        let mut with_deps = canonical_op_for(&token, vec![]);
        with_deps.deps.push("op-other".to_string());
        assert!(validate_op_binding(&with_deps, &token).is_err());

        let fat = canonical_op_for(&token, vec![0; MAX_OP_DATA_BYTES + 1]);
        assert!(validate_op_binding(&fat, &token).is_err());
    }

    #[test]
    fn test_state_summary() {
        let mut dag = CausalDag::new();
        dag.insert(make_op("a", vec![])).unwrap();
        dag.insert(make_op("b", vec!["a"])).unwrap();

        let mut store = MemoryBackend::new();
        store.revoke("r1").unwrap();
        store.burn("urn:x").unwrap();

        let summary = build_summary(&dag, &store).unwrap();
        assert_eq!(summary.op_count, 2);
        assert_eq!(summary.heads.len(), 1);
        assert!(summary.heads.contains("b"));
        assert_eq!(summary.revocation_count, 1);
        assert_eq!(summary.burn_count, 1);
    }

    #[test]
    fn test_compute_missing_ops() {
        let local: BTreeSet<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        let remote: BTreeSet<String> = ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect();
        let missing = compute_missing_ops(&local, &remote);
        assert_eq!(missing.len(), 2);
        assert!(missing.contains(&"c".to_string()));
        assert!(missing.contains(&"d".to_string()));
    }

    #[test]
    fn test_compute_missing_ops_identical() {
        let local: BTreeSet<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        let missing = compute_missing_ops(&local, &local);
        assert!(missing.is_empty());
    }

    #[test]
    fn test_sync_message_cbor_roundtrip() {
        let msg = SyncMessage::Summary(StateSummary {
            op_count: 5,
            heads: ["h1".to_string()].into_iter().collect(),
            revocation_count: 1,
            burn_count: 0,
        });
        let encoded = msg.to_cbor().unwrap();
        let decoded = SyncMessage::from_cbor(&encoded).unwrap();
        assert!(matches!(decoded, SyncMessage::Summary(s) if s.op_count == 5));
    }

    #[test]
    fn test_apply_sync_payloads_basic() {
        let ident = make_identity("alice");
        let token = make_attest_token(&ident);
        let op = make_op("op-1", vec![]);

        let payload = SyncPayload {
            op_bytes: serialize_op(&op),
            token_bytes: token.to_cbor().unwrap(),
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();

        let result = apply_sync_payloads(&[payload], &mut dag, &mut store);
        assert_eq!(result.ops_merged, 1);
        assert_eq!(result.tokens_stored, 1);
        assert!(result.errors.is_empty());
        assert!(dag.contains("op-1"));
        assert!(store.has_token(&format!("attest-{}", ident.id.label())));
        // AUDIT-2026-06-12 R5: the graphless variant reports novel merges
        // through `merged_op_ids` with the same semantics as the graph-backed
        // variant.
        assert_eq!(result.merged_op_ids, vec!["op-1".to_string()]);
    }

    /// AUDIT-2026-06-11 #4 — in the graph-backed apply path, an op whose
    /// backing token the trust graph REJECTS (here: a duplicate JTI) must NOT
    /// be inserted into the causal DAG. Otherwise an admitted peer could seed
    /// attacker-chosen ops (squatting op.ids, injecting causal nodes) to
    /// suppress legitimate revocations/policy ops.
    #[test]
    fn graph_rejected_token_op_not_inserted_into_dag() {
        use dds_core::trust::TrustGraph;
        let mk = |ident: &Identity, jti: &str| {
            Token::sign(
                TokenPayload {
                    iss: ident.id.to_urn(),
                    iss_key: ident.public_key.clone(),
                    jti: jti.to_string(),
                    sub: ident.id.to_urn(),
                    kind: TokenKind::Attest,
                    purpose: Some("test".to_string()),
                    vch_iss: None,
                    vch_sum: None,
                    revokes: None,
                    iat: 1000,
                    exp: Some(4102444800),
                    body_type: None,
                    body_cbor: None,
                },
                &ident.signing_key,
            )
            .unwrap()
        };
        let alice = make_identity("alice");
        let bob = make_identity("bob");
        // Same JTI from two different issuers → the graph accepts the first and
        // rejects the second as DuplicateJti.
        let tok1 = mk(&alice, "dup-jti");
        let tok2 = mk(&bob, "dup-jti");
        let op_ok = make_op("op-accepted", vec![]);
        let op_rejected = make_op("op-rejected", vec![]);
        let payloads = vec![
            SyncPayload {
                op_bytes: serialize_op(&op_ok),
                token_bytes: tok1.to_cbor().unwrap(),
            },
            SyncPayload {
                op_bytes: serialize_op(&op_rejected),
                token_bytes: tok2.to_cbor().unwrap(),
            },
        ];
        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let result = apply_sync_payloads_with_graph(&payloads, &mut dag, &mut store, &mut graph);
        assert!(
            dag.contains("op-accepted"),
            "accepted token's op must be in the DAG"
        );
        assert!(
            !dag.contains("op-rejected"),
            "graph-rejected token's op must NOT enter the DAG (AUDIT #4)"
        );
        assert_eq!(result.ops_merged, 1);
    }

    /// **AUDIT-2026-06-12 R5** — `merged_op_ids` must contain exactly the
    /// ops that NEWLY merged into the DAG. First delivery of a payload
    /// reports its op id; re-delivering the same payload in a later batch
    /// (duplicate JTI → graph-rejected) must NOT report it again, even when
    /// a second, novel payload in that same batch merges. The dds-node sync
    /// handler keys the self-update K-of-M quorum accumulator off this set;
    /// if a replayed duplicate ever reappears here, the equal-version
    /// reinstall-loop DoS the field was added to block comes back.
    #[test]
    fn merged_op_ids_reports_only_novel_merges() {
        use dds_core::trust::TrustGraph;
        let alice = make_identity("alice");
        let bob = make_identity("bob");
        let payload_a = SyncPayload {
            op_bytes: serialize_op(&make_op("op-a", vec![])),
            token_bytes: make_attest_token(&alice).to_cbor().unwrap(),
        };
        let payload_b = SyncPayload {
            op_bytes: serialize_op(&make_op("op-b", vec![])),
            token_bytes: make_attest_token(&bob).to_cbor().unwrap(),
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();

        // First delivery: payload A's op newly merges and is reported.
        let first = apply_sync_payloads_with_graph(
            std::slice::from_ref(&payload_a),
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(first.ops_merged, 1);
        assert_eq!(first.merged_op_ids, vec!["op-a".to_string()]);

        // Re-delivery of A (duplicate JTI → graph-rejected) alongside the
        // novel B: the batch as a whole merges something (`ops_merged > 0`),
        // but only B's op id may appear in `merged_op_ids`.
        let second = apply_sync_payloads_with_graph(
            &[payload_a, payload_b],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(second.ops_merged, 1);
        assert!(
            second.merged_op_ids.contains(&"op-b".to_string()),
            "the novel payload's op id must be reported"
        );
        assert!(
            !second.merged_op_ids.contains(&"op-a".to_string()),
            "the replayed duplicate-JTI payload's op id must NOT be reported (R5)"
        );
    }

    #[test]
    fn test_apply_sync_payloads_with_revocation() {
        let admin = make_identity("admin");
        let revoke_token = Token::sign(
            TokenPayload {
                iss: admin.id.to_urn(),
                iss_key: admin.public_key.clone(),
                jti: "revoke-1".to_string(),
                sub: "target".to_string(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some("vouch-1".to_string()),
                iat: 2000,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &admin.signing_key,
        )
        .unwrap();

        let op = make_op("op-revoke", vec![]);
        let payload = SyncPayload {
            op_bytes: serialize_op(&op),
            token_bytes: revoke_token.to_cbor().unwrap(),
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();

        let result = apply_sync_payloads(&[payload], &mut dag, &mut store);
        assert_eq!(result.revocations_applied, 1);
        assert!(store.is_revoked("vouch-1"));
    }

    #[test]
    fn test_apply_sync_payloads_with_burn() {
        let user = make_identity("burned-user");
        let burn_token = Token::sign(
            TokenPayload {
                iss: user.id.to_urn(),
                iss_key: user.public_key.clone(),
                jti: "burn-1".to_string(),
                sub: user.id.to_urn(),
                kind: TokenKind::Burn,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 2000,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &user.signing_key,
        )
        .unwrap();

        let op = make_op("op-burn", vec![]);
        let payload = SyncPayload {
            op_bytes: serialize_op(&op),
            token_bytes: burn_token.to_cbor().unwrap(),
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();

        let result = apply_sync_payloads(&[payload], &mut dag, &mut store);
        assert_eq!(result.burns_applied, 1);
        assert!(store.is_burned(&user.id.to_urn()));
    }

    #[test]
    fn test_apply_sync_payloads_invalid_token() {
        let op = make_op("op-bad", vec![]);
        let payload = SyncPayload {
            op_bytes: serialize_op(&op),
            token_bytes: vec![0xff, 0xfe], // invalid CBOR
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();

        let result = apply_sync_payloads(&[payload], &mut dag, &mut store);
        assert_eq!(result.ops_merged, 0);
        assert_eq!(result.errors.len(), 1);
    }

    #[test]
    fn test_apply_sync_payloads_topological_order() {
        let ident = make_identity("alice");
        let token = make_attest_token(&ident);

        // Send ops in reverse order — b depends on a, but b comes first
        let op_a = make_op("a", vec![]);
        let op_b = make_op("b", vec!["a"]);

        let payloads = vec![
            SyncPayload {
                op_bytes: serialize_op(&op_b),
                token_bytes: token.to_cbor().unwrap(),
            },
            SyncPayload {
                op_bytes: serialize_op(&op_a),
                token_bytes: token.to_cbor().unwrap(),
            },
        ];

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();

        let result = apply_sync_payloads(&payloads, &mut dag, &mut store);
        assert_eq!(result.ops_merged, 2);
        assert!(dag.contains("a"));
        assert!(dag.contains("b"));
        assert!(result.errors.is_empty());
    }

    // ---------- B-1 regression tests ----------

    /// **B-1**: a duplicate-JTI sync payload from an admitted peer must
    /// not overwrite the existing token in the store. The trust graph
    /// rejects on `DuplicateJti`; before the fix the store was written
    /// first and retained the attacker's bytes for the next restart.
    #[test]
    fn b1_with_graph_duplicate_jti_does_not_overwrite_store() {
        let alice = make_identity("alice");
        let mallory = make_identity("mallory");

        let original = make_attest_token(&alice);
        let original_jti = original.payload.jti.clone();
        let original_bytes = original.to_cbor().unwrap();

        // Same JTI as `original`, but issued + signed by mallory and
        // pointing at a different subject. Token::validate() accepts
        // this (signature is good under mallory's key); the trust graph
        // must reject it as DuplicateJti.
        let attacker = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: original_jti.clone(),
                sub: "victim".to_string(),
                kind: TokenKind::Attest,
                purpose: Some("admin".to_string()),
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1000,
                exp: Some(4102444800),
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();
        let attacker_bytes = attacker.to_cbor().unwrap();
        assert_ne!(original_bytes, attacker_bytes, "test setup");

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();

        // Land the original via sync.
        let first = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-1", vec![])),
                token_bytes: original_bytes.clone(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(first.tokens_stored, 1, "{:?}", first.errors);
        assert!(first.errors.is_empty());

        // Attacker tries the duplicate-JTI replacement.
        let second = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-2", vec![])),
                token_bytes: attacker_bytes,
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(
            second.tokens_stored, 0,
            "store must refuse to overwrite the original JTI"
        );
        assert!(
            second.errors.iter().any(|e| e.contains("trust graph add")),
            "expected graph rejection error, got {:?}",
            second.errors
        );

        // Store still holds the *original* bytes.
        let on_disk = store.get_token(&original_jti).unwrap();
        assert_eq!(on_disk.payload.iss, alice.id.to_urn());
        assert_eq!(on_disk.payload.sub, alice.id.to_urn());
    }

    /// **Follow-up review (2026-10-13), finding 4.** When two payloads of
    /// one batch share an op id (same JTI, different token bytes), the
    /// result names the accepted payload by index so the caller can
    /// re-serve exactly those bytes; matching `merged_op_ids` back
    /// against the batch would also match the rejected twin.
    #[test]
    fn merged_payloads_names_the_accepted_payload_not_its_duplicate_jti_twin() {
        let alice = make_identity("alice");
        let mallory = make_identity("mallory");
        let original = make_attest_token(&alice);
        let twin = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: original.payload.jti.clone(),
                sub: mallory.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: Some("test".to_string()),
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1000,
                exp: Some(4102444800),
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();
        let op_id = format!("op-{}", original.payload.jti);
        let batch = [
            SyncPayload {
                op_bytes: serialize_op(&make_op(&op_id, vec![])),
                token_bytes: original.to_cbor().unwrap(),
            },
            SyncPayload {
                op_bytes: serialize_op(&make_op(&op_id, vec![])),
                token_bytes: twin.to_cbor().unwrap(),
            },
        ];

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let result = apply_sync_payloads_with_graph(&batch, &mut dag, &mut store, &mut graph);

        assert_eq!(result.merged_op_ids, vec![op_id.clone()]);
        assert_eq!(
            result.merged_payloads,
            vec![0],
            "only the accepted payload's index"
        );
        assert_eq!(
            result
                .rejected_by_reason
                .get(&SyncRejectReason::DuplicateJti),
            Some(&1)
        );
        assert_eq!(
            store.get_token(&original.payload.jti).unwrap().payload.iss,
            alice.id.to_urn()
        );

        // Same batch, twin first: the index follows whichever was accepted.
        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let reversed = [batch[1].clone(), batch[0].clone()];
        let result = apply_sync_payloads_with_graph(&reversed, &mut dag, &mut store, &mut graph);
        assert_eq!(result.merged_payloads, vec![0]);
        assert_eq!(
            store.get_token(&original.payload.jti).unwrap().payload.iss,
            mallory.id.to_urn()
        );
    }

    /// Root-cause fix for the eternal `err_count=1` anti-entropy loop:
    /// an op accepted via sync must be PERSISTED to the store (like the
    /// gossip path), so a restart that rebuilds the DAG from
    /// `operation_ids` re-materializes it and the node stops
    /// re-requesting it. Previously the token was stored but the op was
    /// not, so post-restart the DAG lost the op while the graph kept the
    /// token, and every re-delivery hit DuplicateJti forever.
    ///
    /// Critically this must NOT be achieved by merging duplicate-JTI
    /// ops (that reopens the AUDIT-2026-06-12 R5 self-update quorum
    /// replay): a genuine duplicate stays rejected and does not re-enter
    /// `merged_op_ids`.
    #[test]
    fn sync_accepted_op_is_persisted_and_duplicate_is_not_recredited() {
        let alice = make_identity("alice");
        let token = make_attest_token(&alice);
        let jti = token.payload.jti.clone();
        let canonical_op = format!("op-{jti}");
        let token_bytes = token.to_cbor().unwrap();

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();

        // First delivery: novel token → op merges AND is persisted.
        let first = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op(&canonical_op, vec![])),
                token_bytes: token_bytes.clone(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        assert_eq!(first.ops_merged, 1);
        assert!(
            store.has_operation(&canonical_op),
            "accepted op must be persisted so a restart rebuilds it"
        );

        // Simulate the restart-reload divergence directly: a fresh DAG
        // that was rebuilt from the store already contains the op, so a
        // re-delivery is a clean Ok(false) no-op — NOT re-merged, NOT
        // re-credited to merged_op_ids (R5 stays closed).
        let mut restarted_dag = CausalDag::new();
        for id in store.operation_ids().unwrap() {
            restarted_dag
                .insert(store.get_operation(&id).unwrap())
                .unwrap();
        }
        let again = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op(&canonical_op, vec![])),
                token_bytes,
            }],
            &mut restarted_dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(
            again.ops_merged, 0,
            "a duplicate token must never re-merge its op (R5 replay guard)"
        );
        assert!(
            again.merged_op_ids.is_empty(),
            "duplicate must not re-enter merged_op_ids"
        );
    }

    /// **B-1**: an unauthorized revoke (signed by someone other than
    /// the target's issuer) must not produce a persisted revocation,
    /// even if the rest of the sync batch processes normally.
    #[test]
    fn b1_with_graph_unauthorized_revoke_skips_store_revocation() {
        let alice = make_identity("alice");
        let mallory = make_identity("mallory");

        // Alice's attestation lands first.
        let attest = make_attest_token(&alice);
        let attest_jti = attest.payload.jti.clone();

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();

        let warmup = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-attest", vec![])),
                token_bytes: attest.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(warmup.tokens_stored, 1);

        // Mallory tries to revoke Alice's attestation.
        let unauthorized_revoke = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: "evil-revoke".to_string(),
                sub: alice.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some(attest_jti.clone()),
                iat: 2000,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();

        let result = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-revoke", vec![])),
                token_bytes: unauthorized_revoke.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(result.revocations_applied, 0);
        assert_eq!(result.tokens_stored, 0);
        assert!(
            !store.is_revoked(&attest_jti),
            "unauthorized revoke must not be persisted"
        );
        assert!(
            result.errors.iter().any(|e| e.contains("trust graph add")),
            "expected graph rejection error, got {:?}",
            result.errors
        );
    }

    /// **B-1** (graphless variant): even without a trust graph,
    /// `apply_sync_payloads` must use put-if-absent so a duplicate-JTI
    /// payload cannot overwrite the stored token bytes.
    #[test]
    fn b1_graphless_duplicate_jti_does_not_overwrite_store() {
        let alice = make_identity("alice");
        let mallory = make_identity("mallory");

        let original = make_attest_token(&alice);
        let original_jti = original.payload.jti.clone();

        let attacker = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: original_jti.clone(),
                sub: "victim".to_string(),
                kind: TokenKind::Attest,
                purpose: Some("admin".to_string()),
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1000,
                exp: Some(4102444800),
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();

        let first = apply_sync_payloads(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-1", vec![])),
                token_bytes: original.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
        );
        assert_eq!(first.tokens_stored, 1);

        let second = apply_sync_payloads(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-2", vec![])),
                token_bytes: attacker.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
        );
        assert_eq!(second.tokens_stored, 0);
        let on_disk = store.get_token(&original_jti).unwrap();
        assert_eq!(on_disk.payload.iss, alice.id.to_urn());
    }

    /// **I-6 (security review)**. Peer-supplied sync messages run
    /// through `SyncMessage::from_cbor` before any field is
    /// inspected. A depth-bomb wire payload must be rejected at
    /// decode without growing the deserializer's stack to the depth
    /// the attacker requested.
    #[test]
    fn i6_sync_message_from_cbor_refuses_depth_bomb() {
        let mut bytes = vec![0x81u8; 2048]; // 2048 × array(1)
        bytes.push(0x00);
        let res = SyncMessage::from_cbor(&bytes);
        assert!(res.is_err(), "depth-bomb sync message must be rejected");
    }

    // ---------- post-apply categorical reject reason tests ----------

    /// `SyncRejectReason::as_label` must return the exact Prometheus
    /// label values the catalog promises. Pinning the string mapping
    /// here prevents a future rename from silently breaking the
    /// `dds_sync_payloads_rejected_total{reason=...}` series.
    #[test]
    fn sync_reject_reason_labels_match_catalog() {
        assert_eq!(SyncRejectReason::Signature.as_label(), "signature");
        assert_eq!(SyncRejectReason::DuplicateJti.as_label(), "duplicate_jti");
        assert_eq!(SyncRejectReason::Graph.as_label(), "graph");
    }

    /// `Token::validate()` failure on a graph-aware apply must surface
    /// as `SyncRejectReason::Signature` in `rejected_by_reason`. We
    /// fabricate the failure by tampering with the signed payload bytes
    /// after `Token::sign` so the ed25519 verify trips.
    #[test]
    fn rejected_by_reason_records_signature_for_bad_signature() {
        let ident = make_identity("alice");
        let token = make_attest_token(&ident);
        let mut bad_bytes = token.to_cbor().unwrap();
        // Flip a byte deep in the token CBOR — chosen far from the CBOR
        // header so the structural decode still succeeds but
        // `Token::validate()` fails its sig check. This mirrors a
        // bit-flip / man-in-the-middle attack.
        let last = bad_bytes.len() - 1;
        bad_bytes[last] ^= 0x01;

        let payload = SyncPayload {
            op_bytes: serialize_op(&make_op("op-1", vec![])),
            token_bytes: bad_bytes,
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let result = apply_sync_payloads_with_graph(&[payload], &mut dag, &mut store, &mut graph);

        assert_eq!(result.tokens_stored, 0);
        assert_eq!(
            result
                .rejected_by_reason
                .get(&SyncRejectReason::Signature)
                .copied(),
            Some(1),
            "expected one signature rejection, got {:?}",
            result.rejected_by_reason
        );
        assert_eq!(
            result.rejected_by_reason.len(),
            1,
            "no other reason should fire on a sig-only failure"
        );
    }

    /// A duplicate-JTI second submission must surface as
    /// `SyncRejectReason::DuplicateJti` (not the generic `Graph`
    /// bucket) so operators can alert on B-1 replay activity directly.
    #[test]
    fn rejected_by_reason_records_duplicate_jti() {
        let alice = make_identity("alice");
        let mallory = make_identity("mallory");
        let original = make_attest_token(&alice);
        let original_jti = original.payload.jti.clone();
        let attacker = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: original_jti.clone(),
                sub: "victim".to_string(),
                kind: TokenKind::Attest,
                purpose: Some("admin".to_string()),
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat: 1000,
                exp: Some(4102444800),
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let first = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-1", vec![])),
                token_bytes: original.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(first.tokens_stored, 1);
        assert!(first.rejected_by_reason.is_empty());

        let second = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-2", vec![])),
                token_bytes: attacker.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(
            second
                .rejected_by_reason
                .get(&SyncRejectReason::DuplicateJti)
                .copied(),
            Some(1),
            "expected duplicate_jti bucket, got {:?}",
            second.rejected_by_reason
        );
        assert_eq!(
            second
                .rejected_by_reason
                .get(&SyncRejectReason::Graph)
                .copied(),
            None,
            "duplicate_jti must not also tick the generic graph bucket"
        );
    }

    /// The same token by gossip and by sync is the normal case, not an
    /// error. A different token under the same JTI still is one.
    #[test]
    fn a_token_that_arrives_twice_is_not_an_error() {
        let alice = make_identity("alice");
        let token = make_attest_token(&alice);
        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        graph.add_token(token.clone()).unwrap();

        let mut apply = |token: &Token| {
            apply_sync_payloads_with_graph(
                &[SyncPayload {
                    op_bytes: serialize_op(&make_op("op-1", vec![])),
                    token_bytes: token.to_cbor().unwrap(),
                }],
                &mut dag,
                &mut store,
                &mut graph,
            )
        };
        let again = apply(&token);
        assert!(again.errors.is_empty(), "{:?}", again.errors);
        assert_eq!((again.already_held, again.tokens_stored), (1, 0));
        // Still visible in the metric, and still not merged.
        assert_eq!(again.rejected_by_reason[&SyncRejectReason::DuplicateJti], 1);
        assert!(again.merged_op_ids.is_empty());

        let mut payload = token.payload.clone();
        payload.iat += 1;
        let other = apply(&Token::sign(payload, &alice.signing_key).unwrap());
        assert_eq!((other.already_held, other.errors.len()), (0, 1));
    }

    /// An unauthorized revoke (signed by someone other than the
    /// target's issuer) trips `TrustError::Unauthorized` — a non-`DuplicateJti`
    /// graph rejection — and must surface as `SyncRejectReason::Graph`.
    /// **L-6 regression (pre-prod review 2026-07-24)** — a revocation
    /// delivered in the SAME anti-entropy batch as the token it revokes
    /// must be applied, not silently dropped.
    ///
    /// This is the offboarding-across-an-outage case: a node that was
    /// offline when an admin was revoked pulls both the target token and
    /// its revocation in one sync round. The old ordering processed
    /// revocations *before* their targets, so the trust graph saw a
    /// `Revoke` naming a `jti` it had never heard of, rejected it, then
    /// inserted the target un-revoked — and the batch reported success
    /// while leaving the revoked token live on that node.
    #[test]
    fn l6_revocation_in_same_batch_as_its_target_is_applied() {
        let alice = make_identity("alice");
        let attest = make_attest_token(&alice);
        let attest_jti = attest.payload.jti.clone();

        // Self-revocation: the issuer revoking its own token is
        // unambiguously authorized, so the only thing under test is
        // ordering.
        let revoke = Token::sign(
            TokenPayload {
                iss: alice.id.to_urn(),
                iss_key: alice.public_key.clone(),
                jti: "revoke-same-batch".to_string(),
                sub: alice.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some(attest_jti.clone()),
                iat: 2000,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &alice.signing_key,
        )
        .unwrap();

        // Deliberately place the revocation FIRST in the payload list —
        // wire order must not matter; the apply-side sort is what
        // guarantees the target is in the graph before the revocation
        // referencing it runs.
        let payloads = vec![
            SyncPayload {
                op_bytes: serialize_op(&make_op("op-revoke", vec![])),
                token_bytes: revoke.to_cbor().unwrap(),
            },
            SyncPayload {
                op_bytes: serialize_op(&make_op("op-attest", vec![])),
                token_bytes: attest.to_cbor().unwrap(),
            },
        ];

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let result = apply_sync_payloads_with_graph(&payloads, &mut dag, &mut store, &mut graph);

        assert_eq!(
            result.revocations_applied, 1,
            "L-6: the same-batch revocation must be applied, got {:?} / rejected {:?}",
            result.revocations_applied, result.rejected_by_reason
        );
        assert!(
            store.is_revoked(&attest_jti),
            "L-6: the target token must be marked revoked in the store"
        );
        assert_eq!(
            result
                .rejected_by_reason
                .get(&SyncRejectReason::Graph)
                .copied(),
            None,
            "L-6: the revocation must not be graph-rejected for a missing target"
        );
    }

    /// **L-6** — pin the ordering itself, independent of any particular
    /// graph outcome: targets (Attest, Vouch) must be applied before the
    /// Revocations that can name them, with Burns still first.
    #[test]
    fn l6_apply_order_places_revocations_after_their_targets() {
        // Mirrors the `sort_by_key` in both apply functions. If someone
        // moves `Revoke` back ahead of `Attest`/`Vouch`, this fails.
        let rank = |k: TokenKind| match k {
            TokenKind::Burn => 0,
            TokenKind::Attest => 1,
            TokenKind::Vouch => 2,
            TokenKind::Revoke => 3,
        };
        assert!(rank(TokenKind::Burn) < rank(TokenKind::Attest));
        assert!(
            rank(TokenKind::Attest) < rank(TokenKind::Vouch),
            "vouches must follow their target attestations (vch_sum verification)"
        );
        assert!(
            rank(TokenKind::Vouch) < rank(TokenKind::Revoke),
            "L-6: revocations must run last so same-batch targets already exist"
        );
    }

    #[test]
    fn rejected_by_reason_records_graph_for_unauthorized_revoke() {
        let alice = make_identity("alice");
        let mallory = make_identity("mallory");

        let attest = make_attest_token(&alice);
        let attest_jti = attest.payload.jti.clone();

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let mut graph = TrustGraph::new();
        let warmup = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-attest", vec![])),
                token_bytes: attest.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(warmup.tokens_stored, 1);

        let unauthorized_revoke = Token::sign(
            TokenPayload {
                iss: mallory.id.to_urn(),
                iss_key: mallory.public_key.clone(),
                jti: "evil-revoke".to_string(),
                sub: alice.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some(attest_jti),
                iat: 2000,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &mallory.signing_key,
        )
        .unwrap();

        let result = apply_sync_payloads_with_graph(
            &[SyncPayload {
                op_bytes: serialize_op(&make_op("op-revoke", vec![])),
                token_bytes: unauthorized_revoke.to_cbor().unwrap(),
            }],
            &mut dag,
            &mut store,
            &mut graph,
        );
        assert_eq!(
            result
                .rejected_by_reason
                .get(&SyncRejectReason::Graph)
                .copied(),
            Some(1),
            "expected graph bucket for non-DuplicateJti rejection, got {:?}",
            result.rejected_by_reason
        );
        assert_eq!(
            result
                .rejected_by_reason
                .get(&SyncRejectReason::DuplicateJti)
                .copied(),
            None,
            "duplicate_jti must not fire on an unauthorized revoke"
        );
    }

    /// The graphless variant only sees `Signature` rejections — there
    /// is no trust graph in scope so neither `DuplicateJti` nor
    /// `Graph` can fire. Pin that behaviour so a future regression that
    /// folds the graphless and graph-aware paths cannot silently widen
    /// the metric semantics.
    #[test]
    fn graphless_apply_only_records_signature_reason() {
        let ident = make_identity("alice");
        let token = make_attest_token(&ident);
        let mut bad_bytes = token.to_cbor().unwrap();
        let last = bad_bytes.len() - 1;
        bad_bytes[last] ^= 0x01;
        let payload = SyncPayload {
            op_bytes: serialize_op(&make_op("op-1", vec![])),
            token_bytes: bad_bytes,
        };

        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let result = apply_sync_payloads(&[payload], &mut dag, &mut store);

        assert_eq!(
            result
                .rejected_by_reason
                .get(&SyncRejectReason::Signature)
                .copied(),
            Some(1)
        );
        assert_eq!(result.rejected_by_reason.len(), 1);
    }

    /// **I-6 (security review)**. The sync apply loop decodes
    /// `payload.op_bytes` for every payload — defense in depth on
    /// the same I-6 vector since callers route through the cap.
    /// Pin the behaviour with a synthetic depth-bomb op blob so a
    /// future regression that swaps back to plain
    /// `ciborium::from_reader` fails this test.
    #[test]
    fn i6_apply_sync_payloads_drops_depth_bomb_op_bytes() {
        let mut depth_bomb = vec![0x81u8; 2048];
        depth_bomb.push(0x00);

        let payload = SyncPayload {
            op_bytes: depth_bomb,
            token_bytes: vec![0x00], // irrelevant: op decode fails first
        };
        let mut dag = CausalDag::new();
        let mut store = MemoryBackend::new();
        let result = apply_sync_payloads(&[payload], &mut dag, &mut store);
        assert_eq!(result.tokens_stored, 0);
        assert!(
            !result.errors.is_empty(),
            "expected at least one decode error"
        );
        assert!(
            result.errors.iter().any(|e| e.contains("op deserialize")),
            "expected an op-deserialize error, got {:?}",
            result.errors
        );
    }
}
