//! DDS node: ties together storage, trust, networking, and sync.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dds_core::crdt::causal_dag::{CausalDag, Operation};
use dds_core::identity::Identity;
use dds_core::token::{TOKEN_WIRE_V1, Token, TokenKind};
use dds_core::trust::TrustGraph;
use dds_net::admission::{
    AdmissionRequest, AdmissionResponse, MAX_REVOCATION_BYTES_PER_RESPONSE,
    MAX_REVOCATIONS_PER_RESPONSE,
};
use dds_net::gossip::{DdsTopic, DdsTopicSet, GossipMessage};
use dds_net::pq_envelope::{
    EPOCH_KEY_RELEASE_AEAD_CT_LEN, EPOCH_KEY_RELEASE_ED25519_SIG_LEN, EPOCH_KEY_RELEASE_KEM_CT_LEN,
    EpochKeyRelease, EpochKeyRequest, EpochKeyResponse, GossipEnvelopeV3, SyncEnvelopeV3,
};
use dds_net::sync::{SyncPayload, SyncRequest, SyncResponse, apply_sync_payloads_with_graph};
use dds_net::transport::{
    CONNECTION_TIMEOUT, DdsBehaviour, DdsBehaviourEvent, SYNC_RESPONSE_SIZE_MAXIMUM, SwarmConfig,
    WEBSOCKET_CONNECTION_TIMEOUT, WEBSOCKET_MAX_PENDING_INCOMING,
};
use dds_store::RedbBackend;
use dds_store::traits::*;
use futures::StreamExt;
use libp2p::request_response::{Event as RrEvent, Message as RrMessage, ResponseChannel};
use libp2p::swarm::DialError;
use libp2p::{Multiaddr, PeerId, Swarm};
use tracing::{debug, error, info, warn};

use dds_domain::{DomainId, domain::from_hex};

use crate::admission_revocation_store::{self, AdmissionRevocationStore};
use crate::config::NodeConfig;
use crate::connection_log::{self, Problem, ProblemLog};
use crate::epoch_key_store::{EpochKeyStore, InstallOutcome, is_release_within_replay_window};
use crate::identity_flood::{IdentityLedger, Limits, Refusal};
use crate::peer_cert_store::{self, PeerCertStore};

/// How often we proactively sync against every connected peer as a
/// backstop against gossip drops. The on-connect sync handles fresh
/// rejoin convergence; this catches steady-state divergence.
const ANTI_ENTROPY_INTERVAL: Duration = Duration::from_secs(60);

/// Minimum gap between two outbound sync requests to the same peer.
/// Throttles the on-connect storm when libp2p reconnects flap.
const SYNC_PER_PEER_COOLDOWN: Duration = Duration::from_secs(15);

/// The longest a sync answer waits for the asker to take our epoch key. Below
/// the 10 s the asker waits for the answer.
const SYNC_KEY_WAIT: Duration = Duration::from_secs(3);

/// The most answers that wait for one peer. The next ones go at once. A waiting
/// answer keeps one of the [`dds_net::transport::SYNC_MAX_STREAMS`] of a
/// connection busy, which our own requests to the peer share.
const SYNC_HELD_PER_PEER: usize = 2;

/// A sync answer that waits for the asker to have the key it is under. The
/// answer is kept, not the request: a request lists every id the asker has and
/// can take far more memory than an answer does.
struct HeldSync {
    peer: PeerId,
    /// Our epoch the answer is encrypted under.
    epoch: u64,
    response: SyncResponse,
    channel: ResponseChannel<SyncResponse>,
    until: Instant,
}

/// Gossipsub application score of a peer that has not passed admission. The
/// score weight is 10, so this counts as -100, below gossipsub's graylist
/// threshold (-80): nothing is published, forwarded or gossiped to the peer,
/// it does not join the mesh, and only its topic subscriptions are read.
const UNADMITTED_APP_SCORE: f64 = -10.0;

/// How long gossipsub waits before its first heartbeat, on top of the
/// heartbeat interval (its `heartbeat_initial_delay` default).
const GOSSIP_FIRST_HEARTBEAT_DELAY: Duration = Duration::from_secs(5);

/// **Watchdog plan Step 6**: minimum gap between two admission-retry
/// `AdmissionRequest`s to the same still-connected-but-unadmitted peer.
/// `request_peer_admission` is otherwise only invoked once, from
/// `ConnectionEstablished` — if that one-shot handshake is dropped or
/// times out (the root cause identified by the watchdog investigation),
/// nothing ever retries it. The anti-entropy tick (`ANTI_ENTROPY_INTERVAL`)
/// already bounds the retry cadence to once per minute; this cooldown is
/// defense in depth against hammering a peer if that interval is ever
/// shortened.
const ADMISSION_RETRY_COOLDOWN: Duration = Duration::from_secs(60);

/// **FIX 1 (watchdog remediation)**: hard cap on the number of
/// `AdmissionRequest`s we send to a single still-connected-but-unadmitted
/// peer before giving up, disconnecting it, and denylisting it. 5 sends at
/// the `ADMISSION_RETRY_COOLDOWN` (60s) cadence ⇒ we disconnect at ~+5 min,
/// a 3× margin under the watchdog's 15-min (3-poll) restart trigger. A
/// dropped one-shot `ConnectionEstablished` handshake self-heals on send #2
/// (~+60s), so a legitimately slow peer keeps its full headroom; only a
/// peer that never completes admission exhausts the budget.
const MAX_ADMISSION_ATTEMPTS: u32 = 5;

/// **FIX 1 (watchdog remediation)**: how long a peer stays on the
/// admission denylist after we give up on it (attempt cap reached) or it
/// proves it speaks none of our protocols. Rate-limits reconnect-flap DoS
/// from a peer that can never be admitted, but *expires* so a peer whose
/// cert is later repaired re-admits on its own without operator action.
const ADMISSION_DENY_COOLDOWN: Duration = Duration::from_secs(300);

/// **FIX 1 (watchdog remediation)**: memory backstop on the admission
/// denylist. PeerIds are public-key hashes, so a hostile peer churning
/// identities could otherwise grow `admission_denied_until` without bound;
/// once it exceeds this, `retry_unadmitted_peers` evicts the
/// soonest-to-expire entries. Sized well above any realistic legitimate
/// mesh fan-out.
const ADMISSION_DENYLIST_MAX: usize = 4096;

/// **H-11 (security review)**: hard cap on the number of payloads
/// returned in a single `SyncResponse`. Prevents an attacker (or any
/// admitted peer with an empty `known_op_ids`) from forcing the
/// responder to clone the entire `sync_payloads` cache into one
/// message. Pagination across requests handles the legitimate case.
const SYNC_MAX_RESPONSE_ENTRIES: usize = 1_000;
/// **H-11 (security review)**: hard cap on the size of a single
/// `SyncResponse`, counted as the bytes it takes on the wire
/// ([`sync_wire_len`]). What does not fit follows in the next answer.
///
/// An asker refuses an answer over `SYNC_RESPONSE_SIZE_MAXIMUM`, and one
/// that does not arrive within its request timeout: 10 s up to 1.9.0. This
/// is well under both.
const SYNC_MAX_WIRE_BYTES: usize = 4 * 1024 * 1024;
/// **M-5 (security review)**: cap on `sync_payloads` cache size. The
/// previous unbounded `BTreeMap` accumulated forever; combined with H-11
/// it gave a hostile peer an unbounded amplification factor. Eviction
/// policy is FIFO via `BTreeMap::pop_first` — sufficient since op_ids
/// embed UUIDv7-ish prefixes and are roughly time-ordered.
const SYNC_PAYLOAD_CACHE_CAP: usize = 10_000;

/// **Single-node review 2026-10-13** — per-entry size bounds on an inbound
/// sync payload. Gossip already caps a token at the gossipsub transmit
/// size (64 KiB); the sync path only had a whole-response budget
/// (5 MiB at the time), so one admitted peer could ship a single
/// 5 MiB token and have it persisted and re-served. The op is a fixed
/// shape (`op-<jti>`, no deps, ≤ 64 data bytes) and never needs 4 KiB.
const SYNC_MAX_TOKEN_BYTES: usize = 64 * 1024;
const SYNC_MAX_OP_BYTES: usize = 4 * 1024;
/// More than the envelope of any entry within those bounds: its two byte
/// strings take at most two bytes a byte inside it.
const SYNC_MAX_ENVELOPE_BYTES: usize = 2 * (SYNC_MAX_TOKEN_BYTES + SYNC_MAX_OP_BYTES) + 1024;

/// Whether a peer keeps `payload`, or drops it for its size.
fn sync_entry_fits(payload: &SyncPayload) -> bool {
    payload.token_bytes.len() <= SYNC_MAX_TOKEN_BYTES && payload.op_bytes.len() <= SYNC_MAX_OP_BYTES
}

// An answer has room for any entry a peer accepts, even encrypted (about
// four times its size on the wire), so every answer can carry something.
const _: () = assert!(SYNC_MAX_WIRE_BYTES > 8 * (SYNC_MAX_TOKEN_BYTES + SYNC_MAX_OP_BYTES));
const _: () = assert!((SYNC_MAX_WIRE_BYTES as u64) < SYNC_RESPONSE_SIZE_MAXIMUM);

/// At most what `bytes` takes in a sync answer. CBOR writes a `Vec<u8>` as
/// an array of numbers, one byte for 0–23 and two for the rest. An encrypted
/// entry is written so twice: as the entry, and again as its envelope.
fn sync_wire_len(bytes: &[u8]) -> usize {
    5 + bytes.len() + bytes.iter().filter(|b| **b > 23).count()
}

/// The map and the two field names around a plaintext entry.
const SYNC_ENTRY_WIRE_OVERHEAD: usize = 1 + 9 + 12;

/// At most what a plaintext entry takes in a sync answer.
fn sync_entry_wire_len(payload: &SyncPayload) -> usize {
    SYNC_ENTRY_WIRE_OVERHEAD
        + sync_wire_len(&payload.op_bytes)
        + sync_wire_len(&payload.token_bytes)
}

/// Whether `resp` is as large as a partial answer of one of our nodes: all the
/// entries an answer holds, or half its bytes. Only such an answer is followed
/// by the next request at once, so that a peer that sends little cannot have
/// us ask over and over. Bytes we would drop do not count.
fn is_full_page(resp: &SyncResponse) -> bool {
    // An encrypted answer is its envelopes; anything else in it is ignored.
    let (entries, wire) = if resp.enc_payloads.is_empty() {
        let kept = resp.payloads.iter().filter(|p| sync_entry_fits(p));
        (resp.payloads.len(), kept.map(sync_entry_wire_len).sum())
    } else {
        let kept = (resp.enc_payloads.iter()).filter(|e| e.len() <= SYNC_MAX_ENVELOPE_BYTES);
        let wire: usize = kept.map(|e| sync_wire_len(e)).sum();
        (resp.enc_payloads.len(), wire)
    };
    entries >= SYNC_MAX_RESPONSE_ENTRIES || wire >= SYNC_MAX_WIRE_BYTES / 2
}

/// How many entries and how many pages one paging takes from a peer before it
/// leaves the rest to the next round. No peer holds more than its cache does;
/// the factor leaves room for what other peers delivered while it was on its
/// way. The largest records, encrypted, go some fifteen to a page.
const SYNC_PAGING_MAX_ENTRIES: usize = 4 * SYNC_PAYLOAD_CACHE_CAP;
const SYNC_PAGING_MAX_PAGES: usize = 2_000;

/// How the error of [`DdsNode::init`] starts when the store cannot be
/// opened; `run_checks::start_error` turns it into a sentence.
pub(crate) const STORE_OPEN_ERROR: &str = "failed to open the store: ";

/// How many bytes of op ids [`RefusedOps`] keeps for one peer. They ride in
/// every sync request to it, next to the ids of all known operations.
const SYNC_REFUSED_IDS_MAX_BYTES: usize = 256 * 1024;

/// Op ids one peer serves although this build never accepts their tokens:
/// it cannot decode them, or their IDs are refused
/// (`TokenPayload::check_ids`). A peer with an older or newer version holds
/// them in good faith and offers them again in every round. Naming them as
/// known in the requests to that peer keeps them from filling its capped,
/// oldest-first responses. Per peer, because the claim "op X is a token to
/// refuse" is only true for what this very peer holds as X: shared with
/// other peers it would let one machine hide a genuine token of another.
#[derive(Default)]
struct RefusedOps {
    ids: BTreeSet<String>,
    bytes: usize,
}

impl RefusedOps {
    /// Returns whether `op_id` was added: not when it is there already, or
    /// there is no room left.
    fn insert(&mut self, op_id: String) -> bool {
        if self.bytes + op_id.len() > SYNC_REFUSED_IDS_MAX_BYTES || self.ids.contains(&op_id) {
            return false;
        }
        self.bytes += op_id.len();
        self.ids.insert(op_id)
    }
}

/// Where we are with a peer whose answer did not hold all it had for us.
#[derive(Default)]
struct SyncPaging {
    /// Ops it sent that we did not take in. Requests name them as known while
    /// the paging lasts, so that its answers move on: a record can be refused
    /// only because the one it depends on comes later.
    passed: RefusedOps,
    /// Entries received since the paging began.
    entries: usize,
    /// Pages asked for.
    pages: usize,
    /// The unanswered request for the next page.
    next: Option<libp2p::request_response::OutboundRequestId>,
}

/// **R1 (single-node review 2026-10-13)** — how long a gossip publisher
/// stays quarantined after an identity flood: the rest of the budget
/// window. Operators revoke its admission for anything longer.
const IDENTITY_FLOOD_QUARANTINE: Duration = crate::identity_flood::WINDOW;

/// **R1** — cadence of the unanchored-identity prune
/// (`crate::expiry::prune_unanchored_once`), driven from the expiry tick.
/// Hourly: the TTL is measured in days and the pass walks every issuer.
const UNANCHORED_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// Outcome of ingesting one gossip `DirectoryOp` / `Burn`, used to decide
/// whether gossipsub may relay the message.
///
/// Before this existed every message reached `MessageAcceptance::Accept`
/// once it decoded, so a token every node rejects (bad signature, aliased
/// op id, forged user-auth mapping, identity flood) was still relayed to
/// the whole mesh and cost every node a signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IngestOutcome {
    /// Novel, accepted, persisted: relay.
    Accepted,
    /// Already held (duplicate JTI / op): nothing to relay.
    Duplicate,
    /// Refused for a reason every honest node would refuse too (decode,
    /// signature, shape, binding, flood, stale): do not relay.
    RejectedTerminal,
    /// Refused for a reason that depends on this node's own view (its
    /// trusted-root set, its legacy-token setting): relay, other nodes
    /// may legitimately accept it.
    RejectedPolicy,
}

impl IngestOutcome {
    fn acceptance(self) -> libp2p::gossipsub::MessageAcceptance {
        use libp2p::gossipsub::MessageAcceptance;
        match self {
            IngestOutcome::Accepted | IngestOutcome::RejectedPolicy => MessageAcceptance::Accept,
            IngestOutcome::Duplicate | IngestOutcome::RejectedTerminal => MessageAcceptance::Ignore,
        }
    }
}

/// **Single-node review 2026-10-13** — insertion-ordered sync payload
/// cache.
///
/// The previous `BTreeMap<op_id, SyncPayload>` evicted with `pop_first`
/// (the lexicographically *smallest* key, not the oldest entry — the
/// "roughly time-ordered ids" assumption behind M-5 does not hold for
/// peer-chosen JTIs) and `build_sync_response` served entries in key
/// order. Ten thousand self-signed tokens whose JTIs sort last evicted
/// every genuine entry and then kept the cache 100 % attacker-owned —
/// each new genuine op evicted the previous genuine op — so the node
/// could never again serve anti-entropy catch-up, and the state was
/// rebuilt from the store on restart. Ids sorting first instead filled
/// every response's `SYNC_MAX_RESPONSE_ENTRIES` slots ahead of genuine
/// ops. Keying eviction and serving order on an insertion sequence
/// removes the attacker's control over both.
struct SyncPayloadCache {
    /// op id → (insertion sequence, payload).
    by_id: BTreeMap<String, (u64, SyncPayload)>,
    /// insertion sequence → op id; FIFO eviction and oldest-first serving.
    order: BTreeMap<u64, String>,
    next_seq: u64,
}

impl SyncPayloadCache {
    fn new() -> Self {
        Self {
            by_id: BTreeMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn len(&self) -> usize {
        self.by_id.len()
    }

    fn contains_key(&self, op_id: &str) -> bool {
        self.by_id.contains_key(op_id)
    }

    /// Insert, or replace the payload of an existing entry in place (the
    /// entry keeps its original position).
    fn insert(&mut self, op_id: String, payload: SyncPayload) {
        if let Some((_, slot)) = self.by_id.get_mut(&op_id) {
            *slot = payload;
            return;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.order.insert(seq, op_id.clone());
        self.by_id.insert(op_id, (seq, payload));
    }

    /// Evict the entry inserted longest ago. Returns its op id.
    fn evict_oldest(&mut self) -> Option<String> {
        let (_, id) = self.order.pop_first()?;
        self.by_id.remove(&id);
        Some(id)
    }

    /// Remove one entry by op id. Returns `true` when it was present.
    fn remove(&mut self, op_id: &str) -> bool {
        match self.by_id.remove(op_id) {
            Some((seq, _)) => {
                self.order.remove(&seq);
                true
            }
            None => false,
        }
    }

    /// Entries in insertion order, oldest first.
    fn iter_oldest_first(&self) -> impl Iterator<Item = (&String, &SyncPayload)> {
        self.order
            .values()
            .filter_map(move |id| self.by_id.get(id).map(|(_, p)| (id, p)))
    }
}

#[cfg(test)]
mod sync_payload_cache_tests {
    use super::*;

    fn payload(tag: u8) -> SyncPayload {
        SyncPayload {
            op_bytes: vec![tag],
            token_bytes: vec![tag],
        }
    }

    /// Eviction is by insertion age, not by key order: an entry whose id
    /// sorts last but was inserted first goes first.
    #[test]
    fn evicts_oldest_insertion_not_smallest_key() {
        let mut c = SyncPayloadCache::new();
        c.insert("op-zzz".into(), payload(1));
        c.insert("op-aaa".into(), payload(2));
        c.insert("op-mmm".into(), payload(3));
        assert_eq!(c.evict_oldest().as_deref(), Some("op-zzz"));
        assert!(!c.contains_key("op-zzz"));
        assert_eq!(c.len(), 2);
        let order: Vec<&str> = c.iter_oldest_first().map(|(id, _)| id.as_str()).collect();
        assert_eq!(order, vec!["op-aaa", "op-mmm"], "served oldest first");
    }

    /// Attacker ids that sort LAST cannot push genuine entries out ahead
    /// of their time, and ids that sort FIRST cannot jump the serving
    /// queue: both are purely a function of insertion order.
    #[test]
    fn key_order_has_no_influence_on_eviction_or_serving() {
        let mut c = SyncPayloadCache::new();
        for i in 0..5 {
            c.insert(format!("op-~attacker-{i}"), payload(0));
        }
        c.insert("op-genuine".into(), payload(9));
        for i in 0..5 {
            c.insert(format!("op-!attacker-{i}"), payload(0));
        }
        // Evict five: exactly the five oldest (the "~" batch) go.
        for _ in 0..5 {
            let id = c.evict_oldest().unwrap();
            assert!(id.starts_with("op-~attacker-"), "{id}");
        }
        assert!(c.contains_key("op-genuine"));
        let first = c.iter_oldest_first().next().map(|(id, _)| id.clone());
        assert_eq!(first.as_deref(), Some("op-genuine"));
    }

    #[test]
    fn reinsert_keeps_position_and_replaces_payload() {
        let mut c = SyncPayloadCache::new();
        c.insert("a".into(), payload(1));
        c.insert("b".into(), payload(2));
        c.insert("a".into(), payload(7));
        assert_eq!(c.len(), 2);
        let order: Vec<(&str, u8)> = c
            .iter_oldest_first()
            .map(|(id, p)| (id.as_str(), p.op_bytes[0]))
            .collect();
        assert_eq!(order, vec![("a", 7), ("b", 2)]);
    }
}

/// **M-6 (security review)**: how often to re-verify the admission
/// cert after startup. An expired cert will trigger a clean shutdown
/// — the node stops publishing and returns from `run()`. Set to
/// 10 minutes to balance "catch expiry quickly" against log/CPU
/// overhead.
const ADMISSION_RECHECK_INTERVAL_SECS: u64 = 600;

/// **M-9 (security review)**: maximum age (in seconds) of an inbound
/// revocation or burn `iat` relative to the local wall clock. Older
/// tokens are rejected on the theory that a legitimate revocation
/// will be issued within minutes of its creation. Blocks an attacker
/// from recording an old revocation and replaying it forever with a
/// fresh gossip envelope — the content-hash dedupe in gossipsub is
/// not enough because an attacker can inject a different op_id and
/// force a re-apply + audit-log spam.
/// 7 days accommodates slow human review/approval paths while still
/// bounding the replay window tightly.
const REVOCATION_REPLAY_WINDOW_SECS: u64 = 7 * 86400;

/// **M-4 (security review)**: upper bound on the number of mDNS-
/// discovered peers we accept per minute. Each new peer triggers a
/// Noise handshake (CPU-heavy) and a sync request (allocates
/// response state). Without a cap, a LAN attacker that can
/// fabricate mDNS responses with attacker-controlled peer IDs can
/// burn the node's CPU on handshakes against ghosts and crowd real
/// peers out of the peer table. 60 accept/minute is generous for
/// real deployments (office floors rarely churn that fast) while
/// shutting down Sybil floods.
const MDNS_NEW_PEER_ACCEPT_PER_MINUTE: u32 = 60;

/// **M-4 (security review)**: hard ceiling on the number of
/// actively-tracked mDNS peers the node keeps addresses for in the
/// Kademlia routing table. Once we reach this, new mDNS
/// announcements are ignored (not evicted; we prefer stable
/// known-good peers under attack). Legitimate discovery re-runs on
/// expiry, so a lost real peer will reappear once a fake one is
/// evicted via the mDNS TTL.
const MDNS_PEER_TABLE_MAX: usize = 256;

/// **Z-1 Phase B.7 PQ-B7-RECOVERY-1**: minimum gap between two outbound
/// `EpochKeyRequest`s for the same publisher. A node that drops many
/// gossip envelopes for the same missing epoch key should not flood
/// the publisher with repeated requests before the first response
/// arrives. 30 seconds is long enough that one request-response
/// round-trip completes before the next request is allowed; short
/// enough that a lost response self-heals on the next drop.
const EPOCH_KEY_REQUEST_COOLDOWN: Duration = Duration::from_secs(30);

/// **Z-1 Phase B.9** — maximum jitter added to a revocation-triggered
/// epoch rotation (§6.1). Spreads the "everyone rotates at once"
/// thundering-herd over a 30-second window so a 1000-publisher domain
/// emits ~33 publishers/sec instead of all at once.
const REVOCATION_ROTATION_JITTER_SECS: u64 = 30;

/// **Z-1 Phase B.9** — per-publisher concurrency cap for outbound
/// `EpochKeyRequest` fan-out sends during rotation. Bounds the number
/// of parallel libp2p request-response substreams opened in a single
/// rotation sweep. The remainder queue naturally via the libp2p
/// request-response backpressure mechanism.
const EPOCH_KEY_FANOUT_CONCURRENCY: usize = 10;

/// **NET-REDIAL-1**: how often to re-attempt the `bootstrap_peers` that are
/// not connected. Kademlia only dials bootstrap addrs at startup; if the
/// anchor restarts while a member is running, the member is without it until
/// it also restarts or mDNS re-discovers the anchor. The anchor cannot dial
/// back: it does not know the members, and their firewalls need not let it
/// in. So each configured address is dialed again every 30 s until it is
/// connected, also while other machines are.
const BOOTSTRAP_REDIAL_INTERVAL: Duration = Duration::from_secs(30);

/// **M-1 (pre-prod review 2026-07-24)** — cadence of the fast guard tick
/// in [`DdsNode::run`], which enforces the unadmitted-peer connection
/// deadline.
///
/// 5 s rather than riding the 60 s anti-entropy tick: the sweep is
/// purely in-memory (a scan of a small map, no network I/O), and its
/// whole value is the *width* of the window in which an unadmitted peer
/// still holds resources. It also bounds the deadline overshoot to one
/// tick.
const GUARD_TICK_INTERVAL: Duration = Duration::from_secs(5);

/// **M-5 (pre-prod review 2026-07-24)** — cadence of the expiry-aware
/// `trusted_roots` reconcile in [`DdsNode::run`].
///
/// Deliberately slower than [`GUARD_TICK_INTERVAL`]: the reconcile walks
/// every vouch in the trust graph to build its candidate set, so it is
/// O(vouches) rather than O(connections), and vouch expiry is a
/// wall-clock event that does not need five-second granularity. A minute
/// still turns "stale until the process restarts" — which could be weeks
/// on a long-running node — into a bounded, short window.
const ROOT_RECONCILE_INTERVAL: Duration = Duration::from_secs(60);

/// **L-5 (pre-prod review 2026-07-24)** — how long an mDNS-discovered
/// peer may occupy a peer-table slot without completing the H-12
/// admission handshake before it becomes evictable.
///
/// Sits comfortably above a real admission round-trip (dial + Noise +
/// one CBOR request/response) so a genuine peer mid-handshake is never
/// reclaimed, while keeping a spoofing host's hold on the table to
/// seconds rather than "until the node restarts".
const MDNS_UNADMITTED_GRACE: Duration = Duration::from_secs(30);

/// **L-5** — how many never-admitted mDNS entries one eviction sweep may
/// reclaim. Bounded so a single discovery event cannot cause an
/// unbounded amount of work, but large enough that a table filled with
/// spoofed IDs drains within a few announcements.
const MDNS_EVICTION_BATCH: usize = 32;

/// **L-11 (pre-prod review 2026-07-24)** — cap on outstanding admission
/// challenge nonces.
///
/// Now that challenges are keyed per outbound request rather than per
/// peer, a peer that never answers no longer overwrites its own entry,
/// so the map needs an explicit ceiling. Generous relative to the
/// connection caps (each peer has at most a couple of in-flight
/// requests), and each entry is only a `PeerId` plus 32 bytes.
const PENDING_CHALLENGES_MAX: usize = 4096;

/// A request from the HTTP API task ([`LocalService`]) asking the swarm
/// event loop to publish one or more locally-authored, already-signed
/// tokens into the domain: apply them to the shared trust graph + store
/// (the local-origin analog of [`DdsNode::ingest_operation`]) and then
/// gossip each on the Operations topic so peers replicate them.
///
/// The HTTP service shares only `trust_graph` and `store` with the node
/// and holds no swarm handle, so it cannot gossip directly. This command
/// channel (mirroring the `manual_rotate` `Notify`) is the sole bridge:
/// the handler runs inside `run()`'s `select!` where the swarm is owned.
/// A `oneshot` carries the outcome back to the awaiting HTTP handler.
pub struct PublishCommand {
    /// Signed tokens to apply + gossip, in dependency order (e.g. a
    /// self-attestation before the self-vouch that pins it, before the
    /// policy attestation that needs the capability).
    pub tokens: Vec<Token>,
    /// URNs to add to the swarm task's `trusted_roots` copy **before**
    /// applying `tokens`. Non-empty only for `admin_setup`, which passes
    /// the newly-established bootstrap admin URN.
    ///
    /// This closes a divergence between the two `trusted_roots` copies:
    /// `LocalService.trusted_roots` learns the bootstrap admin from
    /// `admin_setup` (and `bootstrap_admin_urn`), but the swarm task's
    /// copy — the one that gates C-3 `publisher_capability_ok` at apply
    /// time — is seeded only from `config.trusted_roots` at startup and
    /// otherwise chain-promotes from an *existing* root. On a fresh
    /// bootstrap the service starts with `node.toml trusted_roots = []`
    /// (before `admin_setup` runs), so without this the swarm copy stays
    /// empty until a restart and every policy publish 500s
    /// ("issuer lacks the required publisher capability") even though
    /// `publisher-status` reports `can_publish: true`. Approvals/vouches
    /// are unaffected because that gate only applies to policy
    /// attestations.
    pub seed_roots: Vec<String>,
    /// Result channel: `Ok(count)` = tokens applied and gossip attempted;
    /// `Err(msg)` = a token failed validation or the publisher-capability
    /// gate (nothing after the failing token is applied).
    pub respond: tokio::sync::oneshot::Sender<Result<usize, String>>,
}

/// A request from the HTTP API task asking the swarm event loop to
/// confirm, against currently-connected admitted peers, that specific
/// tokens (by JTI) have replicated.
///
/// **Replication probe (lifecycle wizards).** The probe rides the
/// existing anti-entropy sync protocol with no wire change: we send
/// each queried peer a [`SyncRequest`] whose `known_op_ids` is our full
/// DAG set *minus* the synthetic op ids of the probed JTIs
/// (`op-<jti>`, see [`synthetic_op_for_token`]). A responder that has
/// the token returns its payload (it believes we're missing it); a
/// responder that doesn't, doesn't. Works against peers running older
/// builds because the responder side is untouched.
pub struct ProbeCommand {
    /// Token JTIs to confirm on peers.
    pub jtis: Vec<String>,
    /// Result channel. `ProbeReport` is returned even when no peer is
    /// reachable (`peers_queried` empty) so callers can distinguish
    /// "confirmed", "denied", and "nobody to ask".
    pub respond: tokio::sync::oneshot::Sender<ProbeReport>,
}

/// Outcome of a replication probe against the currently-connected
/// admitted peers.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProbeReport {
    /// Number of peers currently connected AND admitted.
    pub admitted_connected: usize,
    /// Per-peer probe outcomes (up to [`PROBE_MAX_PEERS`] peers).
    pub results: Vec<PeerProbeResult>,
}

/// One peer's answer to a replication probe.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerProbeResult {
    /// Stringified libp2p PeerId of the queried peer.
    pub peer_id: String,
    /// JTIs (of those probed) this peer proved it has.
    pub present_jtis: Vec<String>,
    /// The responder's `complete` flag. When `false` the response was
    /// truncated by the H-11 caps, so a probed JTI missing from
    /// `present_jtis` is *inconclusive* rather than absent.
    pub complete: bool,
    /// Set when the request failed outright (outbound failure or
    /// timeout) — `present_jtis` is meaningless in that case.
    pub error: Option<String>,
}

/// In-flight aggregation state for one [`ProbeCommand`].
struct ProbeAgg {
    /// JTIs being probed.
    targets: Vec<String>,
    /// Outstanding request count (drops to 0 → respond).
    outstanding: usize,
    /// Accumulated per-peer results.
    results: Vec<PeerProbeResult>,
    /// Snapshot of admitted+connected peer count at launch.
    admitted_connected: usize,
    /// Response channel (Some until consumed).
    respond: Option<tokio::sync::oneshot::Sender<ProbeReport>>,
    /// Give-up deadline; expired probes respond with what they have.
    deadline: std::time::Instant,
}

/// Max peers queried per replication probe. Confirmation from one
/// independent peer is the product requirement; three bounds the fan-out
/// while tolerating one slow/stale peer.
const PROBE_MAX_PEERS: usize = 3;

/// Per-probe give-up deadline. Sync request-response round trips are
/// sub-second on a LAN; 8s tolerates a WAN peer without making the
/// console wizard feel hung.
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// How many probed tokens one request to a peer may ask about, when it
/// answers several probes. Keeps the answer within the sync response caps.
const PROBE_MAX_JTIS_PER_REQUEST: usize = 256;

/// The running DDS node state.
///
/// `trust_graph` is shared (`Arc<RwLock<TrustGraph>>`) so the swarm event
/// loop and the `LocalService` HTTP API can both observe gossip-received
/// tokens. Before this fix the two had cloned-but-divergent graphs and
/// `LocalService` had to rebuild from the store on every query — which
/// the 2026-04-09 chaos soak found drove `evaluate_policy` p99 to 10 ms
/// (see B5b). The lock is read-heavy: every query reads, only the swarm
/// gossip handlers and enrollment paths write.
pub struct DdsNode {
    pub swarm: Swarm<DdsBehaviour>,
    pub peer_id: PeerId,
    pub store: RedbBackend,
    pub dag: CausalDag,
    pub trust_graph: Arc<RwLock<TrustGraph>>,
    pub trusted_roots: BTreeSet<String>,
    /// Which of `trusted_roots` an administrator promoted.
    promoted_roots: BTreeSet<String>,
    pub topics: DdsTopicSet,
    pub config: NodeConfig,
    /// **M-6 (security review)**: retained admission cert + domain
    /// descriptor so we can re-verify the cert on every
    /// `ADMISSION_RECHECK_INTERVAL` tick. Without a periodic re-verify
    /// a node whose cert has expired keeps operating until restart.
    ///
    /// **Z-1 Phase A**: holds the full [`dds_domain::Domain`]
    /// (including the optional ML-DSA-65 `pq_pubkey`) so verification
    /// routes through `verify_with_domain` and enforces the hybrid
    /// component on every cert / revocation when the domain is v2.
    admission_cert: dds_domain::AdmissionCert,
    domain: dds_domain::Domain,
    /// In-memory cache of live `SyncPayload`s, keyed by operation id.
    /// Built up at gossip-ingest time so the anti-entropy responder can
    /// reply without re-deriving op→token mapping at lookup time.
    /// Resolves B6 (the gossip-only delivery gap from the chaos soak).
    sync_payloads: SyncPayloadCache,
    /// Per-peer "last outbound sync" timestamp for the cooldown throttle.
    sync_last_outbound: BTreeMap<PeerId, Instant>,
    /// Peers admitted lately, and when to sync with each once more (see
    /// `sync_catch_up_due`).
    sync_catch_up: BTreeMap<PeerId, Instant>,
    /// Peers whose sync answer we could not read for want of their epoch key
    /// (see `sync_again_with_key`).
    sync_wants_key: BTreeSet<PeerId>,
    /// Peers we are taking a long answer from, page by page (see
    /// `continue_sync`).
    sync_paging: BTreeMap<PeerId, SyncPaging>,
    /// Our epoch-key pushes not yet answered: to whom, and which epoch.
    key_pushes: BTreeMap<libp2p::request_response::OutboundRequestId, (PeerId, u64)>,
    /// The newest of our epochs each peer has answered a push of.
    key_delivered: BTreeMap<PeerId, u64>,
    /// Sync answers that wait for the asker to have our key (see
    /// `answer_sync`).
    held_syncs: Vec<HeldSync>,
    /// What each peer keeps offering and this build never accepts.
    sync_refused: BTreeMap<PeerId, RefusedOps>,
    /// Stored tokens that could not be read at the start; see
    /// [`Self::set_unreadable_records`].
    unreadable_records: BTreeSet<String>,
    /// **Watchdog plan Step 6 + FIX 1**: per-peer admission-retry state,
    /// `(attempts, last_send)`. `.0` counts the `AdmissionRequest`s sent to
    /// this peer in the current connection lifecycle (bumped in
    /// [`Self::request_peer_admission`]); `.1` is the last-send instant.
    /// Guards [`Self::retry_unadmitted_peers`], called from the
    /// anti-entropy tick: a peer that stays connected but never completes
    /// the H-12 handshake gets a fresh `AdmissionRequest` at most once per
    /// `ADMISSION_RETRY_COOLDOWN`, and after `MAX_ADMISSION_ATTEMPTS` is
    /// disconnected + denylisted instead of being retried forever. Cleared
    /// on admission success and evicted on `ConnectionClosed` so a fresh
    /// reconnect starts a clean attempt cycle.
    admission_retry_last_outbound: BTreeMap<PeerId, (u32, Instant)>,
    /// **FIX 1 (watchdog remediation)**: peers we've given up admitting,
    /// mapped to the [`Instant`] at which their denylist entry expires
    /// (`inserted_at + ADMISSION_DENY_COOLDOWN`). A peer lands here when it
    /// exhausts [`MAX_ADMISSION_ATTEMPTS`] or its transport reports it
    /// speaks none of our protocols (`OutboundFailure::UnsupportedProtocols`).
    /// While an entry is live, `ConnectionEstablished` drops the peer
    /// immediately instead of restarting the doomed handshake. Entries are
    /// time-bounded (so a repaired peer re-admits), pruned lazily in
    /// [`Self::retry_unadmitted_peers`], and capped at
    /// [`ADMISSION_DENYLIST_MAX`]. Deliberately *not* cleared on
    /// `ConnectionClosed` — that is exactly the reconnect-flap we're
    /// rate-limiting — but is cleared on a late-but-valid admission success.
    admission_denied_until: BTreeMap<PeerId, Instant>,
    /// **R1 (single-node review 2026-10-13)** — fresh-identity ledger:
    /// charges each source (gossip publisher / sync responder) for the
    /// identities it introduces that nobody anchors. See
    /// [`crate::identity_flood`].
    identity_ledger: IdentityLedger<PeerId>,
    /// **R1** — gossip publishers caught flooding identities, with the
    /// instant their quarantine ends. While quarantined a peer is refused
    /// admission, disconnected on connect, and its messages are dropped
    /// without relay. Distinct from `admission_denied_until`, which a
    /// late-but-valid handshake clears.
    identity_flood_quarantine: BTreeMap<PeerId, Instant>,
    /// **R1** — when the unanchored-identity prune last ran.
    last_unanchored_prune: Instant,
    /// Sync requests this node answered with a response (the
    /// `record_sync_serve("ok")` path). A peer sends its first
    /// anti-entropy request only after it has admitted us, so the
    /// counter going non-zero is the earliest proof visible to a
    /// publisher that the mesh will accept what it gossips. Read by the
    /// macOS end-to-end tool.
    sync_requests_served: u64,
    /// Rate window for rejection audit entries (see
    /// `emit_audit_from_ingest`): window start and entries recorded in it.
    rejection_audit_window: (Instant, u32),
    /// **M-4 (security review)**: sliding-window counter for newly
    /// accepted mDNS peers. `(window_start, count)`: if `now -
    /// window_start >= 60s`, reset and start a fresh window; else
    /// increment and reject once `count >= MDNS_NEW_PEER_ACCEPT_PER_MINUTE`.
    mdns_rate: (Instant, u32),
    /// **M-4 (security review)**: peer-IDs we've added via mDNS since
    /// startup (and not yet expired), mapped to the [`Instant`] they
    /// were first accepted. Used to enforce the hard ceiling and to
    /// de-duplicate Discovered events for the same peer.
    ///
    /// **L-5 (pre-prod review 2026-07-24)**: was a bare
    /// `BTreeSet<PeerId>`. The insertion instant is what makes eviction
    /// possible — see [`DdsNode::evict_stale_mdns_peers`]. Without it
    /// the table was fill-once/never-drain and a single LAN host
    /// advertising `MDNS_PEER_TABLE_MAX` spoofed IDs permanently locked
    /// out every genuine peer.
    mdns_known_peers: BTreeMap<PeerId, Instant>,
    /// **H-12 (security review)**: peers that have presented a valid
    /// admission cert via the `/dds/admission/1.0.0/<domain>` handshake
    /// since the connection was established. Membership is the
    /// authoritative gate for `handle_gossip_message` and
    /// `handle_sync_event` — messages from unadmitted peers are
    /// dropped at the behaviour layer before `dds-node` ingests them.
    /// Cleared on `ConnectionClosed` so a reconnected peer must
    /// present its cert afresh.
    admitted_peers: BTreeSet<PeerId>,
    /// **M-1 (pre-prod review 2026-07-24)**: wall-clock instant at which
    /// each currently-connected peer's connection was established, used
    /// to enforce [`NetworkConfig::unadmitted_peer_timeout_secs`]. An
    /// entry is removed the moment the peer is admitted (it has cleared
    /// the gate and is no longer on a deadline) or on `ConnectionClosed`.
    /// Peers still present past the deadline are disconnected and
    /// denylisted, which bounds the resources an attacker can pin by
    /// rotating keypairs — the PeerId denylist alone never bites on a
    /// fresh keypair, but a short deadline does.
    unadmitted_since: BTreeMap<PeerId, Instant>,
    /// **H-1 (pre-prod review 2026-07-24)**: per-peer inbound gossip
    /// counter, `(window_start, count)`. Same sliding-window shape as
    /// [`Self::mdns_rate`] but keyed per peer, because the resource
    /// being protected (signature verification + AEAD decrypt + trust
    /// graph insert on every inbound message) is charged per sender.
    /// Enforced in [`Self::classify_gossip_message`]; entries for
    /// disconnected peers are dropped on `ConnectionClosed`.
    gossip_rate: BTreeMap<PeerId, (Instant, u32)>,
    /// **Threat-model §1 — admission cert revocation list (open
    /// item #4)**: domain-signed list of peer ids that are no longer
    /// welcome. Loaded once at startup from
    /// `<data_dir>/admission_revocations.cbor`. Consulted before
    /// admitting a peer in [`Self::verify_peer_admission`] and at
    /// startup in [`Self::init`] so a revoked node refuses to start.
    /// The store is also extended at runtime via the H-12 admission
    /// handshake — neighbours piggy-back their local revocation lists
    /// onto [`AdmissionResponse::revocations`] and the requester
    /// merges any new entries (gated by signature verification).
    admission_revocations: AdmissionRevocationStore,
    /// On-disk path that backs [`Self::admission_revocations`]. Held
    /// here so the H-12 piggy-back path can persist newly-merged
    /// entries without re-reading the config; the same path is
    /// computed by [`crate::config::NodeConfig::admission_revocations_path`]
    /// at startup.
    admission_revocations_path: PathBuf,
    /// **Z-1 Phase B.3 / §4.6.2** — local cache of remote peers'
    /// `AdmissionCert`s, keyed by stringified `PeerId`. Populated on
    /// every successful H-12 admission handshake in
    /// [`Self::verify_peer_admission`] (and re-populated when a peer
    /// re-handshakes after rotating its KEM pubkey). Consumed by Phase
    /// B.7+ to look up a publisher's hybrid KEM pubkey when wrapping
    /// or unwrapping an `EpochKeyRelease`; the cert is *not* a trust
    /// anchor in itself, only a write-after-verify cache of the body
    /// already verified against [`Self::domain`].
    peer_certs: PeerCertStore,
    /// On-disk path that backs [`Self::peer_certs`]. Computed once at
    /// startup by [`crate::config::NodeConfig::peer_certs_path`]; held
    /// here so the H-12 success branch can persist newly-cached certs
    /// without re-reading the config.
    peer_certs_path: PathBuf,
    /// **Z-1 Phase B.5 / §4.4-§4.6** — local epoch-key store. Carries
    /// the node's hybrid X25519 + ML-KEM-768 KEM keypair (the
    /// `pq_kem_pubkey` peers encrypt `EpochKeyRelease` payloads to),
    /// the local node's current `(epoch_id, epoch_key)`, and the
    /// per-publisher cached releases this node has decapped. Loaded
    /// at startup via [`epoch_key_store::EpochKeyStore::load_or_create`]
    /// so a fresh KEM keypair is generated on first start and survives
    /// process restarts. Plaintext at rest today (same posture as
    /// `peer_cert_store` / `admission_revocation_store`); the eventual
    /// encrypted-at-rest tier rides the Z-4 plan.
    epoch_keys: EpochKeyStore,
    /// On-disk path that backs [`Self::epoch_keys`]. Held here so the
    /// receive path (`/dds/epoch-keys/...` request-response responses,
    /// plus the H-12 piggy-back ingest) can persist newly-installed
    /// releases without re-reading the config. Default
    /// `<data_dir>/epoch_keys.cbor`.
    epoch_keys_path: PathBuf,
    /// **Z-3 / Phase A.1 (observability-plan.md)**: optional Vouchsafe
    /// node identity used to emit signed audit-log entries from the
    /// gossip-ingest path. Set via [`Self::set_node_identity`] from
    /// `main.rs` after the identity store has been opened. Tests and
    /// callers that don't care about audit emission leave it `None` —
    /// the emit helpers are no-ops in that case so a missing identity
    /// never crashes the swarm event loop.
    node_identity: Option<Identity>,
    /// **observability-plan.md Phase D.2 (`/readyz` peer check)**:
    /// flipped from `false` to `true` the first time a swarm
    /// `ConnectionEstablished` event fires. Cloned (`Arc::clone`) into
    /// [`crate::http::NodeInfo::peer_seen`] before the HTTP task is
    /// spawned so the readyz handler can observe the same flag without
    /// reaching into the swarm. Sticky once set — `ConnectionClosed`
    /// does not reset it; readiness is "have we ever reached a peer",
    /// not "are we connected right now".
    peer_seen: Arc<AtomicBool>,
    /// **observability-plan.md Phase C — network gauges**: shared
    /// snapshot of `admitted_peers.len()` (`peer_counts.admitted`)
    /// and `swarm.connected_peers().count()` (`peer_counts.connected`),
    /// refreshed by [`Self::refresh_peer_count_gauges`] after every
    /// connection lifecycle event and after every successful inbound
    /// admission handshake. Cloned (`NodePeerCounts::clone`) into
    /// [`crate::telemetry::serve`] so the metrics scrape can read both
    /// gauges without reaching into the swarm task.
    peer_counts: NodePeerCounts,
    /// **Z-1 Phase B.7 / PQ-B7-RECOVERY-1**: per-publisher cooldown
    /// for outbound `EpochKeyRequest`s. Keyed by the publisher's
    /// stringified `PeerId`; value is the `Instant` at which the last
    /// request was sent. Prevents request storms when many consecutive
    /// gossip envelopes arrive for a publisher whose epoch key we
    /// haven't yet received. Entries are cheap to keep indefinitely
    /// (one `PeerId` string + one `Instant` per publisher); no explicit
    /// eviction is needed because the set of publishers in a domain is
    /// bounded and stable.
    epoch_key_request_last: BTreeMap<String, Instant>,
    /// **Z-1 Phase B.9** — pending revocation-triggered epoch rotation.
    /// Set by [`Self::ingest_revocation`] after a valid admission
    /// revocation is applied; cleared by the `run()` loop once the
    /// deferred sleep fires. The sleep duration is `rng.gen_range(0..
    /// REVOCATION_ROTATION_JITTER_SECS)` so the rotation-triggered
    /// thundering-herd (§6.1) is staggered across the mesh. `None`
    /// means no revocation rotation is pending.
    ///
    /// Stored as a `std::time::Instant` deadline rather than an eager
    /// `tokio::time::Sleep` so that callers outside a Tokio runtime
    /// (e.g. unit/integration tests that call
    /// `merge_piggybacked_revocations` synchronously) can set it
    /// without panicking. The `run()` `select!` loop converts it to a
    /// `tokio::time::sleep_until` lazily, where a runtime is guaranteed.
    pending_revocation_rotation: Option<std::time::Instant>,
    /// **Z-1 Phase B.9 / B.10** — manual-rotation notifier. The HTTP
    /// handler for `POST /v1/pq/rotate` calls `notify_one()` on this
    /// `Arc<Notify>`; the `run()` loop wakes up and calls
    /// [`Self::rotate_and_fan_out`] with `reason = "manual"`. The
    /// `Arc` is cloned into [`crate::http::AppState`] at startup so
    /// both tasks share the same notification handle without additional
    /// channel plumbing.
    pub manual_rotate: Arc<tokio::sync::Notify>,
    /// **Local policy publish (Users & Policy console)** — sender side of
    /// the [`PublishCommand`] channel. Retained on the node (in addition to
    /// the clone handed to the HTTP task via [`Self::publish_sender`]) so
    /// the channel never closes while the node is alive, keeping the
    /// `run()` `select!` arm permanently enabled.
    publish_tx: tokio::sync::mpsc::Sender<PublishCommand>,
    /// Receiver side of the [`PublishCommand`] channel, drained in the
    /// `run()` loop. Locally-authored policy attestations arrive here from
    /// `POST /v1/policy/publish` and are applied + gossiped by
    /// [`Self::apply_local_publish`].
    publish_rx: tokio::sync::mpsc::Receiver<PublishCommand>,
    /// **Replication probe** — sender side of the [`ProbeCommand`]
    /// channel. Retained (like `publish_tx`) so the `run()` arm never
    /// sees a closed channel.
    probe_tx: tokio::sync::mpsc::Sender<ProbeCommand>,
    /// Receiver side of the [`ProbeCommand`] channel, drained in `run()`.
    /// `GET /v1/replication/confirm` lands here.
    probe_rx: tokio::sync::mpsc::Receiver<ProbeCommand>,
    /// In-flight probe requests: sync-protocol outbound request id →
    /// (probe sequence number, queried peer). Consulted by
    /// [`Self::handle_sync_event`]'s Response/OutboundFailure arms to
    /// divert probe traffic away from the normal anti-entropy apply path.
    probe_pending: BTreeMap<libp2p::request_response::OutboundRequestId, (Vec<u64>, PeerId)>,
    /// Probes waiting until the probe request to a peer is answered. There
    /// is one at a time per peer, which answers all that waited: a
    /// connection has only a few sync streams
    /// ([`dds_net::transport::SYNC_MAX_STREAMS`]).
    probe_waiting: BTreeMap<PeerId, Vec<u64>>,
    /// In-flight probe aggregations, keyed by probe sequence number.
    probes: BTreeMap<u64, ProbeAgg>,
    /// Monotonic probe sequence counter.
    probe_seq: u64,
    /// **NET-REDIAL-1**: parsed bootstrap peer addresses (peer_id +
    /// multiaddr with /p2p/ suffix) retained so the periodic redial
    /// timer can call `swarm.dial()` without re-parsing the config
    /// strings on every tick. Empty when `config.network.bootstrap_peers`
    /// is empty (e.g. on the anchor itself or on mDNS-only members).
    bootstrap_addrs: Vec<(PeerId, Multiaddr)>,
    /// Which connection and listener errors the log already has.
    problem_log: ProblemLog,
    /// **Z-1 Phase B — EpochKeyRelease signing**: the Ed25519 signing key
    /// extracted from the libp2p keypair at [`Self::init`]. Used by
    /// [`mint_epoch_key_release_for_recipient`] to sign every minted
    /// release so receivers can verify publisher authenticity using the
    /// public key embedded in the publisher's `PeerId` (libp2p Ed25519
    /// PeerIds carry the public key via the identity multihash).
    /// `None` only in unit tests that bypass `init()`.
    p2p_signing_key: Option<ed25519_dalek::SigningKey>,
    /// **Z-2 / Phase A1 — hardware-bound admission key provider**.
    ///
    /// Phase A1 ships the `SoftwareKeyfile` backend (`admission_key.bin`).
    /// Phase A2 wires `sign()` into the H-12 challenge-response step.
    /// Phase A3/A4 replace the backend with TPM 2.0 / Secure Enclave so
    /// that exfiltrating files is no longer enough to clone the node.
    ///
    /// See `docs/hardware-bound-admission-plan.md` §5 and §7.
    pub admission_key_provider: Box<dyn dds_core::key_provider::KeyProvider>,
    /// **Phase A2** — challenge nonces we generated when sending an
    /// `AdmissionRequest`, keyed by the outbound request they belong to.
    /// On response receipt the nonce is consumed and the
    /// `challenge_signature` in the response is verified against the
    /// peer's `cert.body.admission_pubkey`. Entries are inserted in
    /// [`DdsNode::request_peer_admission`] and removed (with
    /// verification) in [`DdsNode::verify_peer_admission`]. Stale entries
    /// (peer disconnected before responding) are evicted on
    /// `ConnectionClosed`.
    ///
    /// **L-11 (pre-prod review 2026-07-24)**: was keyed by `PeerId`, so
    /// a second in-flight `AdmissionRequest` to the same peer simply
    /// overwrote the first one's nonce. libp2p dials TCP *and* QUIC
    /// concurrently, and the watchdog retry can fire while a request is
    /// still outstanding, so two requests to one peer is routine — not
    /// an edge case. Whichever response arrived first would then be
    /// checked against the *other* request's nonce, fail the Phase A2
    /// signature check, and leave a perfectly genuine peer unadmitted
    /// until a later retry happened to land unopposed. Keying by
    /// `OutboundRequestId` makes each challenge match exactly the
    /// response it was issued for. The value carries the `PeerId` so
    /// disconnect eviction can still sweep by peer.
    pending_challenges: BTreeMap<libp2p::request_response::OutboundRequestId, (PeerId, Vec<u8>)>,
    /// **Phase A2** — when `false`, peers presenting a v1 cert (no
    /// `admission_pubkey`) are rejected outright. Default `true` during the
    /// migration window; operators flip to `false` after every node has been
    /// re-admitted with a v2 cert. Sourced from
    /// `config.network.allow_v1_certs`.
    allow_v1_certs: bool,
    /// **Phase D.2** — K-of-M multi-sig accumulator for `DdsSelfUpdateDocument`
    /// tokens. Maps the SHA-256 of the document body to the set of issuer URNs
    /// that have published an attest containing that exact document. Only when
    /// `signers.len() >= K` (where K = max(2, ceil(M/2)) and M = count of
    /// `dds:dds-self-update-publisher` holders in the trust graph) is
    /// `evaluate_self_update_rollout` called. Tokens are always stored and
    /// propagated regardless of quorum; this map gates only the *apply* path.
    pending_self_updates: std::collections::HashMap<[u8; 32], BTreeSet<String>>,
}

/// Shared live-state snapshot for the Prometheus exposition and the
/// HTTP `/v1/status` handler. Each field is an `Arc<AtomicU64>` so the
/// swarm task and the reader tasks each own a cheap-to-clone handle
/// without locking. Updated only by the swarm task in
/// [`DdsNode::refresh_peer_count_gauges`]; reads are `Relaxed` since
/// no field has a happens-before dependency on any other state.
#[derive(Clone, Default)]
pub struct NodePeerCounts {
    /// Backing store for `dds_peers_admitted`: count of peers
    /// currently in [`DdsNode::admitted_peers`]. Reset on
    /// `ConnectionClosed` (which removes the peer from the set) and
    /// re-incremented on a successful H-12 admission handshake.
    pub admitted: Arc<AtomicU64>,
    /// Backing store for `dds_peers_connected`: count returned by
    /// `swarm.connected_peers().count()` at the last connection
    /// lifecycle event. Includes admitted *and* still-unadmitted peers
    /// — readers compute the unadmitted share as `connected - admitted`.
    pub connected: Arc<AtomicU64>,
    /// In-memory [`CausalDag`] operation count at the last
    /// `refresh_peer_count_gauges` call. Reset to 0 on process restart
    /// (the DAG is rebuilt from gossip/sync, not replayed from the
    /// operation store); reflects the running session's operation count.
    pub dag_ops: Arc<AtomicU64>,
}

impl DdsNode {
    /// Initialize a new node from config and a pre-existing libp2p
    /// keypair. The keypair must be persistent across restarts so that the
    /// node's `PeerId` is stable — it is bound by the admission cert.
    pub fn init(
        config: NodeConfig,
        keypair: libp2p::identity::Keypair,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Ensure data directory exists
        std::fs::create_dir_all(&config.data_dir)?;

        // Validate timing configuration early — tokio::time::interval panics on
        // Duration::ZERO, so a zero value for either parameter would cause a
        // panic inside run() rather than a clean startup error.
        if config.expiry_scan_interval_secs == 0 {
            return Err("expiry_scan_interval_secs must be > 0 (see DDS-Admin-Guide.md)".into());
        }
        if config.domain.epoch_rotation_secs == 0 {
            return Err(
                "epoch_rotation_secs must be > 0 (see DDS-Admin-Guide.md §[domain])".into(),
            );
        }

        // Parse domain id and pubkey from config (fail fast on bad config).
        let domain_id = DomainId::parse(&config.domain.id)?;
        let pubkey_bytes = from_hex(&config.domain.pubkey)?;
        if pubkey_bytes.len() != 32 {
            return Err(format!(
                "domain.pubkey: expected 32 bytes, got {}",
                pubkey_bytes.len()
            )
            .into());
        }
        let mut domain_pubkey = [0u8; 32];
        domain_pubkey.copy_from_slice(&pubkey_bytes);
        // Sanity: pubkey must hash to the configured id.
        if DomainId::from_pubkey(&domain_pubkey) != domain_id {
            return Err("domain.pubkey does not hash to domain.id".into());
        }

        // **Z-1 Phase A** — assemble the full Domain descriptor. The
        // optional ML-DSA-65 `pq_pubkey` is parsed from
        // `config.domain.pq_pubkey` when present; absent ⇒ legacy
        // Ed25519-only domain (the v1 default). `verify_self_consistent`
        // re-checks both the Ed25519 hash invariant and the PQ pubkey
        // length so a hand-edited config can't slip past the early-startup
        // gate.
        let pq_pubkey = match config.domain.pq_pubkey.as_deref() {
            Some(hex) if !hex.is_empty() => Some(from_hex(hex)?),
            _ => None,
        };
        // **Z-1 Phase B.3** — capability tags from `[domain].capabilities`
        // in `dds.toml`. Empty by default (legacy v1 / v2 domains); a v3
        // gate flip drops `["enc-v3"]` here once published.
        let capabilities = config.domain.capabilities.clone();
        let domain = dds_domain::Domain {
            name: config.domain.name.clone(),
            id: domain_id,
            pubkey: domain_pubkey,
            pq_pubkey,
            capabilities,
        };
        domain
            .verify_self_consistent()
            .map_err(|e| format!("domain config: {e}"))?;

        // Open storage
        let store =
            RedbBackend::open(config.db_path()).map_err(|e| format!("{STORE_OPEN_ERROR}{e}"))?;

        // Extract the Ed25519 signing key before the keypair is moved into
        // build_swarm. Used to sign `EpochKeyRelease` blobs so receivers can
        // verify publisher authenticity via the public key embedded in the
        // PeerId identity multihash. Yields `None` only if the keypair is not
        // Ed25519 (shouldn't happen — `p2p_identity::load_or_create` always
        // generates Ed25519 keys).
        let p2p_signing_key: Option<ed25519_dalek::SigningKey> =
            keypair.clone().try_into_ed25519().ok().and_then(|kp| {
                // AsRef<[u8]> is the public surface for SecretKey bytes.
                let binding = kp.secret();
                let secret_slice = binding.as_ref();
                let bytes: &[u8; 32] = secret_slice.try_into().ok()?;
                Some(ed25519_dalek::SigningKey::from_bytes(bytes))
            });

        // Build swarm with the persistent libp2p identity.
        let (mut swarm, peer_id) =
            dds_net::transport::build_swarm(swarm_config(&config, domain_id), keypair)?;

        // Verify the admission certificate before doing anything else.
        let admission_path = config.admission_path();
        let mut cert = crate::domain_store::load_admission_cert(&admission_path).map_err(|e| {
            format!(
                "failed to load admission cert from {}: {e} — \
                 a node cannot join a domain without an admission cert signed by the domain key",
                admission_path.display()
            )
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| format!("system clock error, cannot verify admission cert: {e}"))?
            .as_secs();
        cert.verify_with_domain(&domain, &peer_id.to_string(), now)
            .map_err(|e| format!("admission cert verification failed: {e}"))?;
        info!(
            domain = %domain.name,
            %peer_id,
            hybrid = domain.is_hybrid(),
            "admission cert verified"
        );

        // Threat-model §1 — admission cert revocation list (open item #4):
        // Load the domain-signed revocation list and refuse to start if
        // *this* node's PeerId appears in it. Without the self-check a
        // compromised node could keep restarting after the admin issued
        // a revocation — only peer-side enforcement would stop it from
        // talking to the network.
        // **Z-1 Phase A**: when the domain is v2-hybrid, route through
        // `load_or_empty_with_pq` so the store enforces the ML-DSA-65
        // component on every revocation it loads or merges.
        let revocations_path = config.admission_revocations_path();
        let admission_revocations = admission_revocation_store::load_or_empty_with_pq(
            &revocations_path,
            domain.id,
            domain.pubkey,
            domain.pq_pubkey.clone(),
        )
        .map_err(|e| {
            format!(
                "failed to load admission revocation list from {}: {e}",
                revocations_path.display()
            )
        })?;
        if admission_revocations.is_revoked(&peer_id.to_string()) {
            return Err(format!(
                "this node's admission has been revoked (peer_id {peer_id}); refusing to start. \
                 Re-provision with a new libp2p keypair and a fresh admission cert to rejoin."
            )
            .into());
        }
        if !admission_revocations.is_empty() {
            info!(
                count = admission_revocations.len(),
                path = %revocations_path.display(),
                "loaded admission revocation list"
            );
        }

        // **Z-1 Phase B.3 / §4.6.2** — restore the on-disk cache of
        // peer admission certs (cleared on every reboot would force
        // every Phase-B publisher to wait for fresh H-12 handshakes
        // before its KEM pubkey is reachable). The cache is *not* a
        // trust anchor: every entry is re-verified against the live
        // domain on the next handshake, and a stale entry can only
        // delay a freshly-issued cert by one handshake. A torn or
        // version-mismatched file fails loud rather than silently
        // dropping cached pubkeys.
        let peer_certs_path = config.peer_certs_path();
        let mut peer_certs = peer_cert_store::load_or_empty(&peer_certs_path).map_err(|e| {
            format!(
                "failed to load peer cert cache from {}: {e}",
                peer_certs_path.display()
            )
        })?;
        if !peer_certs.is_empty() {
            info!(
                count = peer_certs.len(),
                path = %peer_certs_path.display(),
                "loaded peer cert cache"
            );
        }

        // **Z-1 Phase B.5 / §4.4-§4.6** — bring up the local epoch-key
        // store. `load_or_create` generates a fresh hybrid KEM keypair
        // + seeds `epoch_id = 1` on first start (without touching disk
        // — we save below so the freshly-generated keypair survives
        // restart). Subsequent starts re-load the persisted keypair +
        // current epoch + cached peer releases (the previous-epoch
        // grace window is process-scoped and starts empty after a
        // restart, which is the right posture per the §4.6 design).
        let epoch_keys_path = config.epoch_keys_path();
        let mut rng = rand::rngs::OsRng;
        let was_first_start = !epoch_keys_path.exists();
        let mut epoch_keys =
            EpochKeyStore::load_or_create(&epoch_keys_path, &mut rng).map_err(|e| {
                format!(
                    "failed to load epoch-key store from {}: {e}",
                    epoch_keys_path.display()
                )
            })?;
        if was_first_start {
            // Persist the freshly-generated KEM keypair so the next
            // start finds the same identity + so peer releases that
            // arrive on this start can be decapped after restart.
            if let Err(e) = epoch_keys.save(&epoch_keys_path) {
                warn!(
                    path = %epoch_keys_path.display(),
                    error = %e,
                    "failed to persist freshly-generated epoch-key store on first start"
                );
            } else {
                info!(
                    path = %epoch_keys_path.display(),
                    "epoch-key store: generated fresh hybrid KEM keypair on first start"
                );
            }
        } else {
            info!(
                path = %epoch_keys_path.display(),
                peer_releases = epoch_keys.peer_release_count(),
                "loaded epoch-key store"
            );
        }
        // A peer revoked (`import-revocation` takes effect at this start) or
        // expired since its cert was cached still holds our epoch key. Forget
        // it, and change the key.
        let removed: Vec<String> = peer_certs
            .iter()
            .filter(|(peer, cert)| {
                admission_revocations.is_revoked(peer) || cert_expired(cert, now)
            })
            .map(|(peer, _)| peer.clone())
            .chain(
                admission_revocations
                    .entries()
                    .iter()
                    .map(|r| r.body.peer_id.clone()),
            )
            .collect();
        let mut forgotten = BTreeSet::new();
        for peer in removed {
            let had_cert = peer_certs.remove(&peer).is_some();
            let had_key = epoch_keys.remove_peer(&peer).is_some();
            if had_cert || had_key {
                forgotten.insert(peer);
            }
        }
        if !forgotten.is_empty() {
            let epoch_id = epoch_keys.rotate_my_epoch(&mut rng);
            if let Err(e) = peer_certs.save(&peer_certs_path) {
                warn!(path = %peer_certs_path.display(), error = %e,
                    "failed to persist peer cert cache without removed peers");
            }
            if let Err(e) = epoch_keys.save(&epoch_keys_path) {
                warn!(path = %epoch_keys_path.display(), error = %e,
                    "failed to persist epoch-key store after removing peers");
            }
            crate::telemetry::record_pq_rotation("revocation");
            info!(
                removed = forgotten.len(),
                epoch_id, "forgot revoked or expired peers and rotated the epoch key"
            );
        }
        // Members we have met keep a place when strangers fill the connection
        // limits (see `verify_peer_admission`), also right after a start.
        for (peer, _) in peer_certs.iter() {
            if let Ok(peer) = peer.parse::<PeerId>() {
                swarm.behaviour_mut().limits.bypass_peer_id(&peer);
            }
        }

        // Report initial epoch_id so the dds_pq_epoch_id gauge is
        // non-zero from the first Prometheus scrape after init.
        crate::telemetry::record_pq_epoch_id(epoch_keys.my_current_epoch().0);

        // **PQ-DEFAULT-2 self-repair** — when `enc-v3` is active every
        // peer encrypts gossip/sync under its epoch key, and epoch keys
        // are released to us encapsulated to OUR cert's `pq_kem_pubkey`.
        // If the cert's KEM pubkey is ABSENT (cert issued without
        // `--kem-pubkey`) or STALE (the epoch-key store was regenerated
        // — e.g. `epoch_keys.cbor` lost/restored — so our live keypair
        // no longer matches what the cert advertises), peers encapsulate
        // to a key we can't decap and this node silently drops 100% of
        // inbound encrypted traffic. `pq_kem_pubkey` is advertised
        // transport material outside the signed `AdmissionBody`, so the
        // node can (re)attach its own live KEM pubkey without the domain
        // key — the domain signatures stay valid. Persist so the repair
        // survives restarts; peers pick it up on their next H-12
        // handshake.
        //
        // The trigger is `enc-v3` capability, NOT domain hybrid-ness:
        // `capabilities` defaults to `["enc-v3"]` (PQ-by-default), so a
        // legacy NON-hybrid domain (no `pq_pubkey`, Ed25519-only signing)
        // still encrypts gossip and still needs a cert KEM pubkey — the
        // per-node epoch KEM keypair exists regardless of the domain
        // signing key. Gating on `is_hybrid()` missed exactly this case
        // (observed on `acme.corp`: non-hybrid domain, enc-v3 on by
        // default, certs minted without a KEM pubkey). Operators who
        // want plaintext gossip set `capabilities = []` explicitly, which
        // turns this off.
        if domain.has_capability(dds_domain::domain::CAPABILITY_ENC_V3) {
            let live_kem = epoch_keys.kem_public().to_bytes();
            let cert_matches = cert.pq_kem_pubkey.as_deref() == Some(live_kem.as_slice());
            if !cert_matches {
                let was_absent = cert.pq_kem_pubkey.is_none();
                cert.pq_kem_pubkey = Some(live_kem);
                match crate::domain_store::save_admission_cert(&admission_path, &cert) {
                    Ok(()) => info!(
                        path = %admission_path.display(),
                        was_absent,
                        hybrid = domain.is_hybrid(),
                        "admission cert pq_kem_pubkey was missing or stale while enc-v3 is \
                         active — attached our live KEM pubkey so peers can deliver epoch keys \
                         (effective at their next handshake)"
                    ),
                    Err(e) => warn!(
                        path = %admission_path.display(),
                        error = %e,
                        "failed to persist admission cert with attached pq_kem_pubkey — \
                         repair applies to this run only"
                    ),
                }
            }
        }

        // **Z-2 / Phase A2/A4** — load or create the admission key using the
        // backend selected by `config.network.admission_key_backend`.
        // Software backend: Ed25519 key at `<data_dir>/admission_key.bin`.
        // SecureEnclave backend (macOS, Phase A4): ECDSA-P256 key in the
        //   system keychain; requires `provision-admission-key --backend
        //   secure-enclave` to have run first.
        // Tpm2 backend: not available yet, so the node does not start.
        let admission_key_provider: Box<dyn dds_core::key_provider::KeyProvider> = {
            use crate::config::AdmissionKeyBackend;
            match config.network.admission_key_backend {
                AdmissionKeyBackend::Software => {
                    let admission_key_path = config.admission_key_path();
                    Box::new(
                        crate::key_provider::SoftwareKeyfile::load_or_create(&admission_key_path)
                            .map_err(|e| {
                            format!(
                                "failed to load/create software admission key at {}: {e}",
                                admission_key_path.display()
                            )
                        })?,
                    )
                }
                AdmissionKeyBackend::SecureEnclave => {
                    #[cfg(target_os = "macos")]
                    {
                        Box::new(
                            crate::apple_secure_enclave::AppleSecureEnclaveKeyProvider::load_or_create(
                                "dds-node-admission",
                            )
                            .map_err(|e| {
                                format!("failed to load Secure Enclave admission key: {e}")
                            })?,
                        )
                    }
                    #[cfg(not(target_os = "macos"))]
                    return Err(
                        "admission_key_backend = \"secure-enclave\" is only supported on macOS"
                            .into(),
                    );
                }
                AdmissionKeyBackend::Tpm2 => {
                    return Err(
                        "admission_key_backend = \"tpm2\" is not available yet. Set it to \
                         \"software\" in the [network] section of the config file and start the \
                         node again."
                            .into(),
                    );
                }
            }
        };
        info!(
            handle = %admission_key_provider.identity_handle(),
            kind = ?admission_key_provider.provider_kind(),
            "admission key provider loaded"
        );

        // Build trusted roots set. Seed from `config.trusted_roots` AND
        // the config-anchored `bootstrap_admin_urn`: `persist_trusted_roots`
        // writes both to node.toml, so they normally agree, but seeding
        // the bootstrap admin explicitly is a cheap belt-and-suspenders
        // guard against a node.toml that carries `bootstrap_admin_urn`
        // without the matching `trusted_roots` entry. The runtime path
        // (`admin_setup` → `PublishCommand::seed_roots`) covers the
        // fresh-bootstrap race where neither is set yet at startup.
        let mut trusted_roots: BTreeSet<String> = config.trusted_roots.iter().cloned().collect();
        if let Some(urn) = config.bootstrap_admin_urn.as_ref() {
            trusted_roots.insert(urn.clone());
        }

        let promoted_roots = config.promoted_roots.iter().cloned().collect();

        // Local policy-publish command channel. Bounded so a runaway HTTP
        // caller can't grow an unbounded backlog; 64 comfortably absorbs
        // interactive console publishes. The node also keeps `publish_tx`
        // so the channel stays open for the lifetime of the node.
        let (publish_tx, publish_rx) = tokio::sync::mpsc::channel::<PublishCommand>(64);

        // Replication-probe command channel (same sizing rationale).
        let (probe_tx, probe_rx) = tokio::sync::mpsc::channel::<ProbeCommand>(64);

        // Create topics for the (domain, org) pair.
        let topics = DdsTopic::for_domain_org(&domain_id.protocol_tag(), &config.org_hash);

        // **NET-REDIAL-1**: pre-parse bootstrap peer multiaddrs so the
        // periodic redial timer can call `swarm.dial()` without re-parsing
        // the raw config strings on every 30-second tick. Warn-and-skip any
        // address that fails to parse — the same behaviour as the addr-book
        // registration in `start()`.
        let bootstrap_addrs: Vec<(PeerId, Multiaddr)> = config
            .network
            .bootstrap_peers
            .iter()
            .filter_map(
                |addr_str| match dds_net::discovery::parse_peer_multiaddr(addr_str) {
                    Ok(peer) => Some(peer),
                    Err(e) => {
                        warn!(addr = %addr_str, "NET-REDIAL-1: invalid bootstrap peer addr: {e}");
                        None
                    }
                },
            )
            .collect();

        info!(%peer_id, domain = %config.domain.name, org = %config.org_hash, "DDS node initialized");

        // Extract before `config` is moved into the struct.
        let allow_v1_certs = config.network.allow_v1_certs;
        let identity_limits = Limits {
            budget: config.network.fresh_identity_budget_per_day,
            grace: Duration::from_secs(config.network.fresh_identity_grace_secs),
            hard_cap: config.network.fresh_identity_hard_cap_per_day,
            token_budget: config.network.unanchored_token_budget_per_day,
            byte_budget: config.network.unanchored_token_bytes_per_day,
        };

        Ok(Self {
            swarm,
            peer_id,
            store,
            dag: CausalDag::new(),
            trust_graph: {
                let mut g = TrustGraph::new();
                g.set_max_chain_depth(config.domain.max_delegation_depth);
                Arc::new(RwLock::new(g))
            },
            trusted_roots,
            promoted_roots,
            topics,
            config,
            sync_payloads: SyncPayloadCache::new(),
            sync_last_outbound: BTreeMap::new(),
            sync_catch_up: BTreeMap::new(),
            sync_wants_key: BTreeSet::new(),
            sync_paging: BTreeMap::new(),
            key_pushes: BTreeMap::new(),
            key_delivered: BTreeMap::new(),
            held_syncs: Vec::new(),
            sync_refused: BTreeMap::new(),
            unreadable_records: BTreeSet::new(),
            admission_retry_last_outbound: BTreeMap::new(),
            admission_denied_until: BTreeMap::new(),
            identity_ledger: IdentityLedger::new(identity_limits),
            identity_flood_quarantine: BTreeMap::new(),
            last_unanchored_prune: Instant::now(),
            sync_requests_served: 0,
            rejection_audit_window: (Instant::now(), 0),
            admission_cert: cert,
            domain,
            mdns_rate: (Instant::now(), 0),
            mdns_known_peers: BTreeMap::new(),
            admitted_peers: BTreeSet::new(),
            unadmitted_since: BTreeMap::new(),
            gossip_rate: BTreeMap::new(),
            admission_revocations,
            admission_revocations_path: revocations_path,
            peer_certs,
            peer_certs_path,
            epoch_keys,
            epoch_keys_path,
            node_identity: None,
            peer_seen: Arc::new(AtomicBool::new(false)),
            peer_counts: NodePeerCounts::default(),
            epoch_key_request_last: BTreeMap::new(),
            pending_revocation_rotation: None,
            manual_rotate: Arc::new(tokio::sync::Notify::new()),
            publish_tx,
            publish_rx,
            probe_tx,
            probe_rx,
            probe_pending: BTreeMap::new(),
            probe_waiting: BTreeMap::new(),
            probes: BTreeMap::new(),
            probe_seq: 0,
            bootstrap_addrs,
            problem_log: ProblemLog::default(),
            p2p_signing_key,
            admission_key_provider,
            pending_challenges: BTreeMap::new(),
            allow_v1_certs,
            pending_self_updates: std::collections::HashMap::new(),
        })
    }

    /// **observability-plan.md Phase D.2**: hand out an `Arc` clone of
    /// the peer-seen flag for the HTTP `/readyz` handler. The flag is
    /// flipped on the first `ConnectionEstablished` event (sticky) and
    /// must be plumbed into [`crate::http::NodeInfo`] before
    /// `tokio::spawn(http::serve(...))` so the handler sees the same
    /// `AtomicBool`.
    pub fn peer_seen_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.peer_seen)
    }

    /// **observability-plan.md Phase C — network gauges**: hand out a
    /// `Clone` of the shared peer-count snapshot for
    /// [`crate::telemetry::serve`]. Both gauges are kept in sync by
    /// [`Self::refresh_peer_count_gauges`] inside the swarm event
    /// loop; the metrics scrape task only reads.
    pub fn peer_counts_handle(&self) -> NodePeerCounts {
        self.peer_counts.clone()
    }

    /// Refresh `dds_peers_admitted` + `dds_peers_connected` from the
    /// authoritative state in the swarm task. Called from
    /// [`Self::handle_swarm_event`] after every connection lifecycle
    /// transition and after every H-12 admission handshake outcome,
    /// so the metrics scrape always reads a value that matches a
    /// recent point-in-time snapshot of the swarm. Cheap — two
    /// `connected_peers()` iterator counts plus two `Relaxed` stores.
    fn refresh_peer_count_gauges(&self) {
        let admitted = self.admitted_peers.len() as u64;
        let connected = self.swarm.connected_peers().count() as u64;
        let dag_ops = self.dag.len() as u64;
        self.peer_counts.admitted.store(admitted, Ordering::Relaxed);
        self.peer_counts
            .connected
            .store(connected, Ordering::Relaxed);
        self.peer_counts.dag_ops.store(dag_ops, Ordering::Relaxed);
    }

    /// **Z-3 / Phase A.1**: install the Vouchsafe node identity used to
    /// sign audit-log entries emitted from the gossip-ingest path.
    /// Should be called once after [`Self::init`] from `main.rs`,
    /// before [`Self::run`]. Tests omit this and the audit-emit
    /// helpers stay no-ops.
    pub fn set_node_identity(&mut self, identity: Identity) {
        self.node_identity = Some(identity);
    }

    /// Start listening and subscribe to gossipsub topics.
    pub fn start(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        // Listen on every configured address
        for (setting, address) in self.config.network.listen_addrs() {
            let parsed: Multiaddr = address
                .parse()
                .map_err(|e| format!("{setting} \"{address}\" is not a valid address: {e}"))?;
            crate::run_checks::listen_tls(setting, &parsed, &self.config.network)?;
            self.swarm.listen_on(parsed).map_err(|e| {
                format!(
                    "Cannot listen on {address} ({setting}): {}",
                    connection_log::with_causes(&e)
                )
            })?;
        }

        // Subscribe to org topics
        self.topics.subscribe_all(
            &mut self.swarm.behaviour_mut().gossipsub,
            self.config.domain.audit_log_enabled,
        )?;

        // Add bootstrap peers
        for addr_str in &self.config.network.bootstrap_peers {
            match dds_net::discovery::parse_peer_multiaddr(addr_str) {
                Ok((peer_id, addr)) => {
                    dds_net::discovery::add_bootstrap_peer(&mut self.swarm, peer_id, addr);
                    info!(%peer_id, "added bootstrap peer");
                }
                Err(e) => warn!(addr = %addr_str, "invalid bootstrap peer: {e}"),
            }
        }

        // Bootstrap Kademlia if we have peers
        if !self.config.network.bootstrap_peers.is_empty() {
            if let Err(e) = dds_net::discovery::bootstrap_kademlia(&mut self.swarm) {
                warn!("Kademlia bootstrap failed: {e}");
            }
        }

        info!(
            listen = %self
                .config
                .network
                .listen_addrs()
                .map(|(_, a)| a)
                .collect::<Vec<_>>()
                .join(" "),
            "DDS node started"
        );
        Ok(())
    }

    /// Run the main event loop. Processes swarm events, periodic expiry
    /// sweeps, and periodic anti-entropy sync against connected peers.
    pub async fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let interval_secs = self.config.expiry_scan_interval_secs;
        let mut expiry_interval =
            tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        // The first tick completes immediately; consume it.
        expiry_interval.tick().await;

        // Anti-entropy backstop: periodically pull from every connected
        // peer so we converge even when gossip drops messages or a
        // node missed a window. The on-connect sync covers fresh
        // rejoins; this catches steady-state divergence.
        let mut anti_entropy = tokio::time::interval(ANTI_ENTROPY_INTERVAL);
        anti_entropy.tick().await;

        // **M-6 (security review)**: re-verify the admission cert on
        // a schedule. An expired cert means the node should stop
        // participating — we return cleanly from `run()` rather than
        // continuing to gossip/serve under an invalid admission.
        let mut admission_recheck = tokio::time::interval(std::time::Duration::from_secs(
            ADMISSION_RECHECK_INTERVAL_SECS,
        ));
        admission_recheck.tick().await;

        // **Z-1 Phase B.9** — epoch-key rotation timer. The first tick
        // fires after `epoch_rotation_secs` (not immediately) so we
        // don't rotate on every startup. `init()` already validated > 0.
        let epoch_rotation_secs = self.config.domain.epoch_rotation_secs;
        let mut epoch_rotation_timer =
            tokio::time::interval(std::time::Duration::from_secs(epoch_rotation_secs));
        epoch_rotation_timer.tick().await; // consume the immediate tick

        // **NET-REDIAL-1**: periodic bootstrap-peer re-dial. When a member
        // node configured with WAN bootstrap peers loses all connections (e.g.
        // anchor restart) it stays orphaned because Kademlia only dials
        // bootstrap addrs at startup. This timer fires every
        // `BOOTSTRAP_REDIAL_INTERVAL` and re-dials every configured bootstrap
        // addr whenever `connected_peers == 0`. Skip immediately when
        // `bootstrap_addrs` is empty (anchor itself, mDNS-only members).
        let mut bootstrap_redial = tokio::time::interval(BOOTSTRAP_REDIAL_INTERVAL);
        bootstrap_redial.tick().await; // consume the immediate tick — start first fire after interval

        // **M-1 (pre-prod review 2026-07-24)** — fast guard tick.
        // Deliberately separate from (and much faster than) the 60 s
        // anti-entropy tick: it disconnects peers that have held a
        // connection past the admission deadline without completing the
        // H-12 handshake, and the whole value of that control is how
        // narrow the window is. Purely in-memory; no network I/O.
        let mut guard_tick = tokio::time::interval(GUARD_TICK_INTERVAL);
        guard_tick.tick().await; // consume the immediate tick

        // **M-5 (pre-prod review 2026-07-24)** — expiry-aware
        // `trusted_roots` reconcile, so an admin whose promoting
        // `dds:admin` vouch *expired* (rather than being explicitly
        // revoked) is demoted on the swarm ingest gate without waiting
        // for a process restart. Slower than the guard tick because it
        // walks the whole vouch set; see `ROOT_RECONCILE_INTERVAL`.
        let mut root_reconcile = tokio::time::interval(ROOT_RECONCILE_INTERVAL);
        root_reconcile.tick().await; // consume the immediate tick

        loop {
            // Snapshot the earliest probe deadline before select! so the
            // deadline arm doesn't borrow `self` inside the coroutine
            // (the swarm arm holds the mutable borrow).
            let probe_deadline = self.earliest_probe_deadline();
            let key_deadline = self.held_syncs.iter().map(|sync| sync.until).min();
            tokio::select! {
                event = self.swarm.select_next_some() => {
                    self.handle_swarm_event(event);
                }
                _ = expiry_interval.tick() => {
                    self.expire_and_retire();
                    let window =
                        Duration::from_secs(self.config.network.gossip_rate_window_secs.max(1));
                    self.gossip_rate
                        .retain(|_, (start, _)| start.elapsed() < window);
                    // **R1** — hourly unanchored-identity prune.
                    if self.config.unanchored_identity_ttl_days > 0
                        && self.last_unanchored_prune.elapsed() >= UNANCHORED_PRUNE_INTERVAL
                    {
                        self.prune_unanchored_identities();
                    }

                    // Audit log pruning (only if audit log is enabled)
                    if self.config.domain.audit_log_enabled {
                        self.prune_audit_log();
                    }

                    // **Z-1 Phase B.6** — prune the epoch-key grace cache so
                    // previous-epoch entries don't accumulate across rotations.
                    // Grace entries are only needed for the 5-minute window after
                    // a rotation; dropping them here (keyed to the expiry-sweep
                    // interval, default 60 s) bounds the in-memory and on-disk
                    // size of `epoch_keys.cbor`.
                    let pruned = self.epoch_keys.prune_grace(Instant::now());
                    if pruned > 0 {
                        debug!(pruned, "pruned expired epoch-key grace entries");
                    }
                }
                _ = anti_entropy.tick() => {
                    let peers: Vec<PeerId> = self.swarm.connected_peers().copied().collect();
                    for peer in peers {
                        self.try_sync_with(peer);
                    }
                    // Watchdog plan Step 6: retry the H-12 admission
                    // handshake for any peer that is still connected but
                    // never completed admission — otherwise a dropped or
                    // timed-out one-shot `AdmissionRequest` leaves the
                    // peer permanently unadmitted with nothing to recover
                    // it short of a full connection drop/reconnect.
                    self.retry_unadmitted_peers();
                }
                _ = admission_recheck.tick() => {
                    if let Err(e) = self.verify_admission_still_valid() {
                        tracing::error!(
                            peer_id = %self.peer_id,
                            error = %e,
                            "admission cert no longer valid — shutting down"
                        );
                        return Err(
                            format!("admission cert re-verification failed: {e}").into()
                        );
                    }
                }
                _ = epoch_rotation_timer.tick() => {
                    self.rotate_and_fan_out("time");
                }
                // **Z-1 Phase B.9** — revocation-triggered jittered rotation.
                // `pending_revocation_rotation` is set by `ingest_revocation`
                // when a valid admission revocation arrives. The sleep fires
                // after the jitter expires (0..REVOCATION_ROTATION_JITTER_SECS)
                // and is cleared here so it only fires once per revocation.
                _ = async {
                    if let Some(deadline) = self.pending_revocation_rotation {
                        tokio::time::sleep_until(
                            tokio::time::Instant::from_std(deadline)
                        ).await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    self.pending_revocation_rotation = None;
                    self.rotate_and_fan_out("revocation");
                }
                // **Z-1 Phase B.9 / B.10** — operator-requested manual rotation.
                // `POST /v1/pq/rotate` calls `notify_one()` on `self.manual_rotate`.
                _ = self.manual_rotate.notified() => {
                    self.rotate_and_fan_out("manual");
                }
                // **Local policy publish** — a `POST /v1/policy/publish`
                // handler queued signed policy tokens. Apply them to the
                // shared graph+store (local-origin ingest) and gossip each
                // so peers replicate. The pattern always matches because the
                // node retains its own `publish_tx`, so this arm never
                // becomes permanently disabled by a closed channel.
                Some(cmd) = self.publish_rx.recv() => {
                    self.handle_publish_command(cmd);
                }
                // **Replication probe** — `GET /v1/replication/confirm`
                // queued a probe. Fan a targeted sync request out to up
                // to PROBE_MAX_PEERS connected admitted peers; responses
                // are collected in `handle_sync_event`'s probe diversion.
                Some(cmd) = self.probe_rx.recv() => {
                    self.start_probe(cmd);
                }
                // Probe give-up deadline: like the revocation-rotation
                // arm, converts the earliest pending probe deadline into
                // a lazy sleep. Expired probes respond with the partial
                // results collected so far (missing peers marked timeout).
                _ = async {
                    match probe_deadline {
                        Some(deadline) => tokio::time::sleep_until(
                            tokio::time::Instant::from_std(deadline)
                        ).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.expire_probes();
                }
                // A peer that has not answered our key push in time gets
                // its sync answer anyway.
                _ = async {
                    match key_deadline {
                        Some(deadline) => tokio::time::sleep_until(
                            tokio::time::Instant::from_std(deadline)
                        ).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let now = Instant::now();
                    self.serve_held_syncs(|sync| sync.until <= now);
                }
                // **NET-REDIAL-1**: re-dial the bootstrap peers that are not
                // connected. Fires every BOOTSTRAP_REDIAL_INTERVAL.
                _ = bootstrap_redial.tick() => {
                    self.try_bootstrap_redial();
                }
                // **M-1** — tear down connections that never completed
                // admission within the deadline.
                _ = guard_tick.tick() => {
                    self.disconnect_stale_unadmitted_peers(Instant::now());
                    self.drop_expired_peers(unix_now());
                    self.sync_catch_up_due(Instant::now());
                }
                // **M-5** — demote admins whose promoting vouch lapsed.
                _ = root_reconcile.tick() => {
                    self.reconcile_roots_by_expiry();
                }
            }
        }
    }

    /// **M-6 (security review)**: re-run the same admission-cert
    /// verification that happens at startup. Returns `Err` if the
    /// cert is expired, if its signature no longer checks out, or
    /// if it is bound to a different peer. Exposed publicly for
    /// tests that want to observe expiry handling.
    pub fn verify_admission_still_valid(&self) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| format!("system clock error: {e}"))?
            .as_secs();
        self.admission_cert
            .verify_with_domain(&self.domain, &self.peer_id.to_string(), now)
            .map_err(|e| format!("{e}"))
    }

    /// **NET-REDIAL-1**: dial each configured bootstrap peer that is not
    /// connected. Called from the periodic `run()` timer arm. Exposed as
    /// `pub` so integration tests can call it directly without running the
    /// full async timer loop.
    pub fn try_bootstrap_redial(&mut self) {
        for addr in self.bootstrap_addrs_to_dial() {
            debug!(%addr, "NET-REDIAL-1: re-dialing bootstrap peer");
            if let Err(e) = self.swarm.dial(addr.clone()) {
                warn!(%addr, "NET-REDIAL-1: dial error: {e}");
            }
        }
    }

    /// The configured addresses of the bootstrap peers that are not connected.
    pub fn bootstrap_addrs_to_dial(&self) -> Vec<Multiaddr> {
        self.bootstrap_addrs
            .iter()
            .filter(|(peer, _)| *peer != self.peer_id && !self.swarm.is_connected(peer))
            .map(|(_, addr)| addr.clone())
            .collect()
    }

    /// **NET-REDIAL-1**: number of parsed bootstrap peer addresses retained
    /// for periodic redialing. Exposed so integration tests can verify that
    /// addresses were parsed from config without running the full async loop.
    pub fn bootstrap_addrs_len(&self) -> usize {
        self.bootstrap_addrs.len()
    }

    /// Apply one swarm event using the production ingest path (gossip,
    /// sync, mDNS, lifecycle). Public so integration tests can drive
    /// the same code path that `run()` uses.
    pub fn handle_swarm_event(&mut self, event: libp2p::swarm::SwarmEvent<DdsBehaviourEvent>) {
        use libp2p::swarm::SwarmEvent;

        match event {
            SwarmEvent::Behaviour(DdsBehaviourEvent::Gossipsub(
                libp2p::gossipsub::Event::Message {
                    propagation_source,
                    message_id,
                    message,
                },
            )) => {
                // **H-1 (pre-prod review 2026-07-24)** — the swarm is
                // built with `validate_messages()`, so libp2p is holding
                // this message in its cache and will NOT forward it to
                // our mesh peers until we report a verdict. That is the
                // whole point: before this change the relay had already
                // happened by the time the H-12 gate below ran, so the
                // gate only suppressed *local* ingest while the node
                // still amplified an unadmitted peer's traffic to the
                // entire domain.
                //
                // Every path out of `classify_gossip_message` returns an
                // acceptance, and we report exactly once here. Adding an
                // early `return` inside that function without returning
                // an acceptance would strand the message in gossipsub's
                // cache until its TTL expires — hence the classify /
                // report split rather than in-line reporting.
                let acceptance = self.classify_gossip_message(&propagation_source, &message);
                self.swarm
                    .behaviour_mut()
                    .gossipsub
                    .report_message_validation_result(&message_id, &propagation_source, acceptance);
            }
            SwarmEvent::Behaviour(DdsBehaviourEvent::Mdns(libp2p::mdns::Event::Discovered(
                peers,
            ))) => {
                for (peer_id, addr) in peers {
                    // M-4: gate mDNS-discovered peers on per-minute rate
                    // and a hard table ceiling. Already-known peers
                    // bypass both (a re-announcement from a peer we
                    // already track is not a new resource commitment).
                    if !self.mdns_accept_peer(&peer_id) {
                        debug!(%peer_id, %addr, "mDNS: peer rejected by M-4 caps");
                        continue;
                    }
                    info!(%peer_id, %addr, "mDNS: discovered peer");
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, addr);
                    // An announcement proves nothing: gossip comes with
                    // admission (`verify_peer_admission`).
                    if self.admitted_peers.contains(&peer_id) {
                        dds_net::discovery::add_mdns_peer(&mut self.swarm, peer_id);
                    } else {
                        dds_net::discovery::dial_mdns_peer(&mut self.swarm, peer_id);
                    }
                }
            }
            SwarmEvent::Behaviour(DdsBehaviourEvent::Mdns(libp2p::mdns::Event::Expired(peers))) => {
                for (peer_id, _addr) in peers {
                    info!(%peer_id, "mDNS: peer expired");
                    self.mdns_known_peers.remove(&peer_id);
                    dds_net::discovery::remove_mdns_peer(&mut self.swarm, peer_id);
                }
            }
            SwarmEvent::Behaviour(DdsBehaviourEvent::Sync(sync_event)) => {
                self.handle_sync_event(sync_event);
            }
            SwarmEvent::Behaviour(DdsBehaviourEvent::Admission(admission_event)) => {
                self.handle_admission_event(admission_event);
            }
            SwarmEvent::Behaviour(DdsBehaviourEvent::EpochKeys(event)) => {
                self.handle_epoch_keys_event(event);
            }
            SwarmEvent::NewListenAddr { address, .. } => {
                info!(%address, "listening on");
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                // A member passes `connection_limits` unchecked, also its
                // limit per peer, so that one is applied here.
                let per_peer = self
                    .config
                    .network
                    .connection_limits
                    .max_established_per_peer;
                if num_established.get() > per_peer {
                    debug!(%peer_id, per_peer, "closing a connection above the limit per peer");
                    self.swarm.close_connection(connection_id);
                    return;
                }
                info!(%peer_id, "connection established");
                // Before anything can be published to this peer.
                if !self.admitted_peers.contains(&peer_id) {
                    self.withhold_gossip(&peer_id);
                }
                // FIX 1: if this peer is on the admission denylist and the
                // cooldown has not yet expired, drop the connection at once
                // without starting (another) doomed admission handshake —
                // this is the reconnect-flap rate-limit. An expired entry is
                // removed and we fall through to normal admission so a
                // peer whose cert was repaired re-admits on its own.
                match self.admission_denied_until.get(&peer_id).copied() {
                    Some(until) if denylist_active(Instant::now(), until) => {
                        debug!(%peer_id, "FIX 1: rejecting connection from denylisted peer");
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        return;
                    }
                    Some(_) => {
                        self.admission_denied_until.remove(&peer_id);
                    }
                    None => {}
                }
                // **R1** — a publisher quarantined for an identity flood
                // does not get a connection at all for the rest of its
                // window.
                if self.is_identity_flood_quarantined(&peer_id, Instant::now()) {
                    debug!(%peer_id, "R1: rejecting connection from identity-flood-quarantined peer");
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }
                // observability-plan.md Phase D.2 — sticky readiness
                // signal for `/readyz`. Set on every event because the
                // store is cheap and Relaxed; only the first transition
                // is observable to readers.
                self.peer_seen.store(true, Ordering::Relaxed);
                // H-12: initiate the admission handshake immediately
                // so the peer is either admitted (and can contribute
                // gossip / sync) or silently unadmitted (messages
                // dropped). The peer reciprocates by sending its own
                // AdmissionRequest — we'll answer by returning our
                // own cert in the Message::Request handler.
                self.request_peer_admission(peer_id);
                // **M-1 (pre-prod review 2026-07-24)**: start the
                // wall-clock admission deadline. `entry` (not `insert`)
                // so a second connection to the same peer — TCP and QUIC
                // race on every dial — does not extend a deadline that
                // is already running.
                if !self.admitted_peers.contains(&peer_id) {
                    self.unadmitted_since
                        .entry(peer_id)
                        .or_insert(Instant::now());
                }
                // NOTE: sync is *not* kicked off here any more. We
                // want peers to be admitted before we burn sync-state
                // transfer on them. The admission-success path fires
                // `try_sync_with` once the peer is verified.
                self.refresh_peer_count_gauges();
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                ..
            } => {
                info!(%peer_id, num_established, "connection closed");
                // **Third review round (2026-10-17).** Only the LAST
                // connection to a peer ends its session. Clearing state on
                // any close let a peer that keeps a second connection open
                // reset its gossip budget by flapping the first (and dropped
                // an honest multi-connection peer's admission while it was
                // still connected).
                if num_established > 0 {
                    return;
                }
                // Drop the cooldown so a fresh reconnect immediately
                // re-syncs without waiting out the throttle.
                self.sync_last_outbound.remove(&peer_id);
                // A new connection syncs anew.
                self.sync_wants_key.remove(&peer_id);
                self.forget_key_delivery(&peer_id);
                // Learned again within a round or two after a reconnect.
                self.sync_refused.remove(&peer_id);
                self.sync_paging.remove(&peer_id);
                // Watchdog plan Step 6: same reasoning — a fresh
                // reconnect should get an immediate admission retry
                // rather than waiting out a cooldown left over from
                // the previous connection lifecycle.
                self.admission_retry_last_outbound.remove(&peer_id);
                // H-12: a reconnected peer must present its cert
                // afresh — we don't trust a stale admission across
                // connection lifecycles.
                self.admitted_peers.remove(&peer_id);
                // Phase A2: evict any pending challenge so we don't
                // accumulate stale entries for peers that disconnected
                // before answering. **L-11**: the map is keyed by
                // request id now, so sweep every entry issued to this
                // peer rather than removing a single peer-keyed slot.
                self.pending_challenges
                    .retain(|_, (challenged_peer, _)| *challenged_peer != peer_id);
                // **M-1 / H-1**: drop the per-connection deadline and
                // rate-limit window. Both are scoped to a connection
                // lifecycle: a reconnecting peer gets a fresh admission
                // deadline and a fresh gossip budget, and neither map
                // grows with churn from peers that have gone away.
                self.unadmitted_since.remove(&peer_id);
                // The gossip budget window survives a reconnect: a peer that
                // drops and redials must not get a fresh budget each time
                // (third review round). An expired window is dropped here, and
                // the expiry tick sweeps the rest, so the map stays bounded.
                let window =
                    Duration::from_secs(self.config.network.gossip_rate_window_secs.max(1));
                if self
                    .gossip_rate
                    .get(&peer_id)
                    .is_some_and(|(start, _)| start.elapsed() >= window)
                {
                    self.gossip_rate.remove(&peer_id);
                }
                self.refresh_peer_count_gauges();
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                self.log_connect_error(peer_id, &error);
            }
            SwarmEvent::IncomingConnectionError {
                send_back_addr,
                error,
                ..
            } => {
                // Anyone can cause these, so they are not warnings.
                let reason = connection_log::with_causes(&error);
                debug!(from = %send_back_addr, "incoming connection failed: {reason}");
            }
            SwarmEvent::ListenerError { listener_id, error } => {
                let reason = connection_log::with_causes(&error);
                if self
                    .problem_log
                    .report(Problem::Listener(listener_id), Instant::now())
                {
                    warn!("error on a listen address: {reason}");
                } else {
                    debug!("error on a listen address: {reason}");
                }
            }
            SwarmEvent::ListenerClosed {
                addresses,
                reason: Err(e),
                ..
            } => {
                warn!(?addresses, "no longer listening: {e}");
            }
            _ => {}
        }
    }

    /// Say why a machine could not be reached, without filling the log.
    fn log_connect_error(&mut self, peer_id: Option<PeerId>, error: &DialError) {
        // Not a failure: there was nothing to do.
        let nothing_to_do = matches!(
            error,
            DialError::DialPeerConditionFalse(_)
                | DialError::Aborted
                | DialError::NoAddresses
                | DialError::LocalPeerId { .. }
        );
        // Another address of the machine may have worked.
        let connected = peer_id.is_some_and(|p| self.swarm.is_connected(&p));
        let reason = connection_log::dial_error(error);
        let peer = peer_id.map_or_else(|| "unknown".to_string(), |p| p.to_string());
        if !nothing_to_do
            && !connected
            && self
                .problem_log
                .report(Problem::Connect(peer_id), Instant::now())
        {
            warn!(%peer, "could not connect: {reason}");
        } else {
            debug!(%peer, "could not connect: {reason}");
        }
    }

    /// Publish, forward and gossip nothing to `peer`, and read only its topic
    /// subscriptions, until it is admitted. Admission sets the score back.
    fn withhold_gossip(&mut self, peer: &PeerId) {
        let gossipsub = &mut self.swarm.behaviour_mut().gossipsub;
        // An explicit peer is published to whatever its score.
        gossipsub.remove_explicit_peer(peer);
        // `false` only for a peer gossipsub has no connection or record of.
        let _ = gossipsub.set_application_score(peer, UNADMITTED_APP_SCORE);
    }

    /// Take back what admission gave a peer: gossip, epoch keys and its place
    /// past the connection limits. Returns whether it was admitted.
    fn end_admission(&mut self, peer: &PeerId) -> bool {
        self.withhold_gossip(peer);
        self.swarm.behaviour_mut().limits.remove_peer_id(peer);
        self.sync_catch_up.remove(peer);
        self.sync_wants_key.remove(peer);
        self.sync_paging.remove(peer);
        self.forget_key_delivery(peer);
        self.admitted_peers.remove(peer)
    }

    /// Whether the certificate `peer` was last admitted with has expired.
    fn peer_cert_expired(&self, peer: &PeerId, now_unix: u64) -> bool {
        self.peer_certs
            .get(&peer.to_string())
            .is_some_and(|cert| cert_expired(cert, now_unix))
    }

    /// Disconnect the admitted peers whose certificate has expired since they
    /// connected. Returns how many.
    fn drop_expired_peers(&mut self, now_unix: u64) -> usize {
        let expired: Vec<PeerId> = self
            .admitted_peers
            .iter()
            .filter(|peer| self.peer_cert_expired(peer, now_unix))
            .copied()
            .collect();
        for peer in &expired {
            self.end_admission(peer);
            let _ = self.swarm.disconnect_peer_id(*peer);
            warn!(%peer, "admission cert of a connected peer expired — disconnecting");
        }
        if !expired.is_empty() {
            // It holds our current epoch key.
            self.schedule_rotation();
            self.refresh_peer_count_gauges();
        }
        expired.len()
    }

    /// Test hook: run the expiry sweep as of `now_unix`.
    #[doc(hidden)]
    pub fn drop_expired_peers_for_tests(&mut self, now_unix: u64) -> usize {
        self.drop_expired_peers(now_unix)
    }

    /// Rotate the epoch key soon, at a random moment so that the machines of
    /// a domain do not all do it at once. One pending rotation is enough.
    fn schedule_rotation(&mut self) {
        if self.pending_revocation_rotation.is_some() {
            return;
        }
        let jitter_secs = rand::Rng::gen_range(
            &mut rand::rngs::OsRng,
            0u64..REVOCATION_ROTATION_JITTER_SECS,
        );
        debug!(jitter_secs, "scheduling a jittered epoch rotation");
        self.pending_revocation_rotation = Some(Instant::now() + Duration::from_secs(jitter_secs));
    }

    /// Send an `AdmissionRequest` to a peer we just connected to
    /// (H-12). The peer answers with its admission cert in an
    /// `AdmissionResponse`, which we verify in
    /// `handle_admission_event`. Between `ConnectionEstablished` and
    /// receipt of a valid cert, the peer stays out of
    /// `admitted_peers` and therefore its gossip / sync is dropped.
    ///
    /// **Phase A2** — includes a fresh 32-byte challenge nonce. The
    /// responder signs it with its admission key and returns the
    /// signature in `AdmissionResponse::challenge_signature`. We
    /// stash the nonce in `pending_challenges` so `verify_peer_admission`
    /// can check the signature when the response arrives.
    fn request_peer_admission(&mut self, peer_id: PeerId) {
        // FIX 1: record this send against the per-peer attempt counter.
        // This is the single choke point through which *every*
        // `AdmissionRequest` flows (the `ConnectionEstablished` first
        // handshake and every `retry_unadmitted_peers` retry), so counting
        // here gives `retry_unadmitted_peers` the exact number of sends and
        // the last-send instant it needs to enforce `MAX_ADMISSION_ATTEMPTS`
        // and `ADMISSION_RETRY_COOLDOWN`. `.0` = attempts this connection
        // lifecycle, `.1` = last-send instant.
        let e = self
            .admission_retry_last_outbound
            .entry(peer_id)
            .or_insert((0, Instant::now()));
        e.0 += 1;
        e.1 = Instant::now();
        use rand::RngCore;
        let mut challenge = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        // **L-11**: key the nonce by the request it was sent on, not by
        // the peer. Concurrent TCP + QUIC dials (and a watchdog retry
        // overlapping an in-flight request) mean several requests to the
        // same peer are normal; a peer-keyed map silently clobbered the
        // earlier nonce and made the first response fail Phase A2
        // verification against the wrong challenge.
        let request_id = self.swarm.behaviour_mut().admission.send_request(
            &peer_id,
            AdmissionRequest {
                challenge: Some(challenge.clone()),
            },
        );
        self.pending_challenges
            .insert(request_id, (peer_id, challenge));
        // Backstop against unbounded growth if responses never arrive
        // for some peers (the per-peer eviction on `ConnectionClosed`
        // handles the normal case).
        self.prune_pending_challenges();
        debug!(%peer_id, ?request_id, "H-12: sent admission request with challenge");
    }

    /// **L-11** — bound [`Self::pending_challenges`].
    ///
    /// Entries are normally consumed on response or evicted on
    /// `ConnectionClosed`. This is the belt-and-braces path for a peer
    /// that neither answers nor disconnects: drop the oldest entries
    /// (request ids are monotonically increasing, so `BTreeMap` order is
    /// issue order) once the map exceeds its cap.
    fn prune_pending_challenges(&mut self) {
        while self.pending_challenges.len() > PENDING_CHALLENGES_MAX {
            let Some(oldest) = self.pending_challenges.keys().next().copied() else {
                break;
            };
            self.pending_challenges.remove(&oldest);
        }
    }

    /// **Watchdog plan Step 6**: re-issue an `AdmissionRequest` for every
    /// currently-connected peer that has not (yet) presented a valid
    /// admission cert. `ConnectionEstablished` only calls
    /// `request_peer_admission` once, on the initial handshake; if that
    /// request or its response is dropped, or the peer's process was
    /// mid-restart and missed it, the peer stays connected but
    /// permanently unadmitted — its gossip and sync traffic silently
    /// dropped by the H-12 gate — with nothing to recover it short of a
    /// full connection drop/reconnect. Called from the anti-entropy tick
    /// (`ANTI_ENTROPY_INTERVAL`, currently 60s) so this is also the retry
    /// cadence; each peer is additionally gated by
    /// `admission_retry_last_outbound` / `ADMISSION_RETRY_COOLDOWN` so a
    /// stuck peer isn't re-challenged more often than that even if the
    /// tick interval changes.
    ///
    /// `request_peer_admission` is safe to call repeatedly: it only
    /// `insert`s into `pending_challenges` (a plain overwrite — see that
    /// map's doc comment), and is the same function `ConnectionEstablished`
    /// already invokes, so no new admission state or wire behaviour is
    /// introduced here.
    ///
    /// **FIX 1** — the retry is now *bounded*. Each stuck peer's decision is
    /// delegated to the pure [`decide`] helper: keep sending while under
    /// [`MAX_ADMISSION_ATTEMPTS`] (respecting the per-send cooldown), and
    /// once the budget is exhausted disconnect the peer and place it on the
    /// time-bounded admission denylist so a peer that can never be admitted
    /// stops consuming a live connection slot and stops flapping. This bounds
    /// the "connected but never admitted" state the watchdog was firing on.
    fn retry_unadmitted_peers(&mut self) {
        let now = Instant::now();
        // FIX 1: prune expired denylist entries so repaired peers can
        // re-admit, then enforce the memory backstop by evicting the
        // soonest-to-expire entries if churn has grown the map past its cap.
        self.admission_denied_until.retain(|_, until| now < *until);
        // **R1** — expire identity-flood quarantines and quiet ledger windows.
        self.identity_flood_quarantine
            .retain(|_, until| now < *until);
        self.identity_ledger.sweep(now);
        while self.admission_denied_until.len() > ADMISSION_DENYLIST_MAX {
            let soonest = self
                .admission_denied_until
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(peer, _)| *peer);
            match soonest {
                Some(peer) => {
                    self.admission_denied_until.remove(&peer);
                }
                None => break,
            }
        }
        let stuck: Vec<PeerId> = self
            .swarm
            .connected_peers()
            .filter(|peer| !self.admitted_peers.contains(peer))
            .copied()
            .collect();
        for peer in stuck {
            let (attempts, last) = match self.admission_retry_last_outbound.get(&peer) {
                Some((a, t)) => (*a, Some(*t)),
                None => (0, None),
            };
            match decide(
                attempts,
                last,
                now,
                MAX_ADMISSION_ATTEMPTS,
                ADMISSION_RETRY_COOLDOWN,
            ) {
                RetryAction::Disconnect => {
                    warn!(
                        %peer, attempts,
                        "FIX 1: peer never completed admission after max attempts — \
                         disconnecting and denylisting"
                    );
                    self.deny_and_disconnect(peer, now);
                }
                RetryAction::Send => {
                    debug!(
                        %peer,
                        "watchdog: retrying admission handshake for connected-but-unadmitted peer"
                    );
                    self.request_peer_admission(peer);
                }
                RetryAction::Skip => {}
            }
        }
    }

    /// **FIX 1** — `&mut self` shell: disconnect a connected-but-unadmitted
    /// peer and place it on the time-bounded admission denylist. Shared by
    /// the [`Self::retry_unadmitted_peers`] attempt-cap path and the
    /// `OutboundFailure::UnsupportedProtocols` transport fast-path in
    /// [`Self::handle_admission_event`]. Not unit-tested — the decision
    /// logic lives in the pure [`decide`] / [`denylist_active`] helpers;
    /// this only performs the map mutation + swarm call. `now` is passed so
    /// the denylist expiry is computed against the caller's clock read.
    ///
    /// Disconnecting never *admits* a peer and never bypasses any admission
    /// check — it only stops retrying one that has failed to be admitted.
    /// **M-1 (pre-prod review 2026-07-24)**: disconnect and denylist any
    /// peer that has held a connection past
    /// [`NetworkConfig::unadmitted_peer_timeout_secs`] without
    /// completing the H-12 admission handshake.
    ///
    /// [`Self::retry_unadmitted_peers`] already bounds *retries*, but it
    /// runs on the 60 s anti-entropy tick and spends
    /// [`MAX_ADMISSION_ATTEMPTS`] before giving up, so an unadmitted
    /// peer previously held a live connection — and its Noise session
    /// state and pending challenge — for roughly five minutes. An
    /// attacker rotating keypairs never trips the PeerId denylist, so
    /// that hold time multiplied by the connection cap was the real
    /// ceiling on pinned resources. This deadline collapses it.
    ///
    /// Returns the number of peers disconnected (for tests / telemetry).
    fn disconnect_stale_unadmitted_peers(&mut self, now: Instant) -> usize {
        let timeout_secs = self.config.network.unadmitted_peer_timeout_secs;
        if timeout_secs == 0 {
            return 0;
        }
        let timeout = Duration::from_secs(timeout_secs);
        let stale: Vec<PeerId> = self
            .unadmitted_since
            .iter()
            .filter(|(peer, since)| {
                !self.admitted_peers.contains(*peer) && now.duration_since(**since) >= timeout
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in &stale {
            warn!(
                %peer,
                timeout_secs,
                "M-1: peer never completed admission within the deadline — disconnecting and denylisting"
            );
            self.unadmitted_since.remove(peer);
            self.deny_and_disconnect(*peer, now);
        }
        if !stale.is_empty() {
            self.refresh_peer_count_gauges();
        }
        stale.len()
    }

    /// **M-1 test hook.** Drive the unadmitted-peer deadline sweep
    /// directly, without waiting on the real timer.
    #[doc(hidden)]
    pub fn disconnect_stale_unadmitted_peers_for_tests(&mut self, now: Instant) -> usize {
        self.disconnect_stale_unadmitted_peers(now)
    }

    /// **M-1 test hook.** Seed the unadmitted-connection deadline clock
    /// for a peer, standing in for a `ConnectionEstablished` event.
    #[doc(hidden)]
    pub fn mark_unadmitted_since_for_tests(&mut self, peer: PeerId, since: Instant) {
        self.unadmitted_since.insert(peer, since);
    }

    fn deny_and_disconnect(&mut self, peer_id: PeerId, now: Instant) {
        self.swarm.behaviour_mut().limits.remove_peer_id(&peer_id);
        let _ = self.swarm.disconnect_peer_id(peer_id);
        self.admission_denied_until
            .insert(peer_id, now + ADMISSION_DENY_COOLDOWN);
        // Drop the retry counter — on any future reconnect this peer starts a
        // fresh attempt cycle (gated first by the denylist check above).
        self.admission_retry_last_outbound.remove(&peer_id);
    }

    /// Handle admission-protocol events (H-12). Serves our own cert
    /// in response to inbound requests, and verifies peer-supplied
    /// certs from inbound responses.
    fn handle_admission_event(&mut self, event: RrEvent<AdmissionRequest, AdmissionResponse>) {
        match event {
            RrEvent::Message { peer, message, .. } => match message {
                RrMessage::Request {
                    request, channel, ..
                } => {
                    // Serve our own admission cert. Serialising on
                    // every request is cheap (one CBOR encode of a
                    // ~100-byte struct) and keeps us from caching a
                    // potentially-stale blob if the cert is rotated
                    // at runtime in the future.
                    let cert_cbor = match self.admission_cert.to_cbor() {
                        Ok(b) => Some(b),
                        Err(e) => {
                            warn!(%peer, error = %e, "H-12: failed to serialize our cert");
                            None
                        }
                    };
                    // Threat-model §1 / item #4 follow-up — piggy-back
                    // the local revocation list onto the response so
                    // newly connected peers pick up revocations
                    // transitively. Capped by
                    // `MAX_REVOCATIONS_PER_RESPONSE` to keep a single
                    // exchange bounded; entries beyond the cap fan
                    // out on subsequent reconnections.
                    let revocations = self.serialized_revocations_for_wire();
                    // **Z-1 Phase B.5 / §4.5 H-12 piggy-back**: include
                    // our current epoch-key release for the requester if
                    // we have a cached cert with their KEM pubkey. A first-
                    // ever handshake (no cached cert yet) ships an empty
                    // list — the requester will use `EpochKeyRequest` via
                    // PQ-B7-RECOVERY-1 once they start receiving gossip.
                    let epoch_key_releases = self.epoch_key_releases_for_admission_response(&peer);
                    // **Phase A2** — if the request carries a challenge,
                    // sign it with our admission key so the requester can
                    // verify we hold the private key matching
                    // `cert.body.admission_pubkey`. Skip silently when
                    // the request has no challenge (pre-A2 peer).
                    let challenge_signature = request.challenge.as_deref().and_then(|challenge| {
                        match self.admission_key_provider.sign(challenge) {
                            Ok(sig) => Some(sig),
                            Err(e) => {
                                warn!(%peer, error = %e,
                                        "H-12: failed to sign challenge with admission key");
                                None
                            }
                        }
                    });
                    if self
                        .swarm
                        .behaviour_mut()
                        .admission
                        .send_response(
                            channel,
                            AdmissionResponse {
                                cert_cbor,
                                revocations,
                                epoch_key_releases,
                                challenge_signature,
                            },
                        )
                        .is_err()
                    {
                        warn!(%peer, "H-12: failed to send admission response (channel closed)");
                    }
                }
                // **L-11**: thread the `request_id` through so the
                // challenge nonce consumed below is the one issued for
                // *this* request, not whichever was written last.
                RrMessage::Response {
                    request_id,
                    response,
                } => {
                    self.verify_peer_admission(peer, request_id, response);
                }
            },
            RrEvent::OutboundFailure { peer, error, .. } => {
                debug!(%peer, %error, "H-12: admission outbound failure");
                // FIX 1 transport fast-path: a peer whose transport reports
                // it supports *none* of our protocols can never complete the
                // admission handshake (it does not speak `/dds/admission/…`),
                // and is the prime foreign-mDNS DoS vector. Disconnect and
                // denylist it immediately rather than burning the full
                // `MAX_ADMISSION_ATTEMPTS` budget on it. All other failure
                // kinds (dial / timeout / connection-closed) are transient
                // and left to the attempt counter in
                // `retry_unadmitted_peers`. This keys strictly on
                // `UnsupportedProtocols`; it does not weaken any admission
                // verification, only who we keep retrying.
                if matches!(
                    error,
                    libp2p::request_response::OutboundFailure::UnsupportedProtocols
                ) {
                    warn!(%peer, "FIX 1: peer speaks none of our protocols — disconnecting and denylisting");
                    self.deny_and_disconnect(peer, Instant::now());
                }
            }
            RrEvent::InboundFailure { peer, error, .. } => {
                debug!(%peer, %error, "H-12: admission inbound failure");
            }
            RrEvent::ResponseSent { .. } => {}
        }
    }

    /// Encode up to [`MAX_REVOCATIONS_PER_RESPONSE`] entries from the
    /// local revocation store as opaque CBOR blobs for the H-12
    /// piggy-back, the newest first and no more than
    /// [`MAX_REVOCATION_BYTES_PER_RESPONSE`] on the wire. The receiver
    /// merges by `(peer_id, signature)` independent of position. A
    /// serialization failure on any single entry skips just that entry —
    /// the rest still ship.
    fn serialized_revocations_for_wire(&self) -> Vec<Vec<u8>> {
        let entries = self.admission_revocations.entries();
        let mut out = Vec::with_capacity(entries.len().min(MAX_REVOCATIONS_PER_RESPONSE));
        let mut wire_bytes = 0usize;
        for rev in entries.iter().rev().take(MAX_REVOCATIONS_PER_RESPONSE) {
            match rev.to_cbor() {
                Ok(b) => {
                    // A list of bytes in CBOR: a byte above 23 takes two.
                    wire_bytes += 5 + b.iter().map(|&x| 1 + usize::from(x > 23)).sum::<usize>();
                    if wire_bytes > MAX_REVOCATION_BYTES_PER_RESPONSE {
                        break;
                    }
                    out.push(b);
                }
                Err(e) => {
                    warn!(error = %e, peer_id = %rev.body.peer_id, "H-12: skipping revocation that failed to encode for piggy-back")
                }
            }
        }
        out
    }

    /// **Z-1 Phase B.5 / §4.5 H-12 piggy-back** — mint an
    /// `EpochKeyRelease` for the requesting peer (if we have a cached
    /// cert with a `pq_kem_pubkey` for them) and return it as an opaque
    /// CBOR blob ready for inclusion in [`AdmissionResponse::epoch_key_releases`].
    ///
    /// Called from the admission-request responder path. Returns an empty
    /// `Vec` in all skip cases so the caller always ships a valid (though
    /// possibly empty) `epoch_key_releases` field.
    ///
    /// Skip conditions (all logged at debug):
    /// - requester is not admitted on this connection (a revoked or expired
    ///   node never is), or its cert has expired since;
    /// - requester has no cached cert (first-ever connection; they will
    ///   use `EpochKeyRequest` after the H-12 handshake completes);
    /// - cached cert has no `pq_kem_pubkey` (pre-Phase-B requester);
    /// - KEM pubkey fails the schema gate;
    /// - any inner mint / serialization step fails.
    fn epoch_key_releases_for_admission_response(&self, requester: &PeerId) -> Vec<Vec<u8>> {
        if !self.admitted_peers.contains(requester) || self.peer_cert_expired(requester, unix_now())
        {
            debug!(peer = %requester, "H-12 piggy-back: requester is not admitted — empty releases");
            return Vec::new();
        }
        let requester_str = requester.to_string();
        let recipient_kem_pk = match self
            .peer_certs
            .get(&requester_str)
            .and_then(|cert| cert.pq_kem_pubkey.as_deref())
        {
            Some(bytes) => match dds_core::crypto::kem::HybridKemPublicKey::from_bytes(bytes) {
                Ok(pk) => pk,
                Err(_) => {
                    debug!(
                        peer = %requester,
                        "H-12 piggy-back: cached requester KEM pubkey is malformed — empty releases"
                    );
                    return Vec::new();
                }
            },
            None => {
                debug!(
                    peer = %requester,
                    "H-12 piggy-back: requester has no cached KEM pubkey — empty releases"
                );
                return Vec::new();
            }
        };

        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => return Vec::new(),
        };
        let expires_at = now_unix + 24 * 3600;
        let my_peer_id_str = self.peer_id.to_string();
        let (epoch_id, epoch_key) = self.epoch_keys.my_current_epoch();

        let mut rng = rand::rngs::OsRng;
        let release = match mint_epoch_key_release_for_recipient(
            &mut rng,
            &my_peer_id_str,
            epoch_id,
            epoch_key,
            &requester_str,
            &recipient_kem_pk,
            now_unix,
            expires_at,
            self.p2p_signing_key.as_ref(),
        ) {
            Ok(r) => r,
            Err(e) => {
                debug!(
                    peer = %requester,
                    error = %e,
                    "H-12 piggy-back: mint failed — empty releases"
                );
                return Vec::new();
            }
        };

        let mut blob = Vec::new();
        match ciborium::into_writer(&release, &mut blob) {
            Ok(()) => {
                debug!(peer = %requester, epoch_id, "H-12 piggy-back: minted epoch-key release");
                vec![blob]
            }
            Err(e) => {
                debug!(
                    peer = %requester,
                    error = %e,
                    "H-12 piggy-back: failed to serialize release — empty releases"
                );
                Vec::new()
            }
        }
    }

    /// Verify a peer-supplied admission cert (H-12). On success the
    /// peer is added to `admitted_peers` and an opportunistic sync is
    /// kicked off — at this point we've proven the peer belongs to
    /// the same domain and is worth catching up with.
    ///
    /// Threat-model §1 — admission cert revocation list (open item #4):
    /// before accepting the cert we consult `admission_revocations`.
    /// A peer whose id appears there is rejected even with a valid
    /// cert, since the cert was issued before the admin revoked them.
    ///
    /// Threat-model §1 — gossip-piggyback distribution: any
    /// revocations the peer attached to its response are merged into
    /// the local store *regardless* of whether the cert verification
    /// succeeds. Each entry is independently signed by the domain
    /// key, so a peer that fails to admit can still legitimately
    /// hand us a freshly-issued revocation we should honour. Newly-
    /// merged entries are persisted atomically so the next start-up
    /// applies them at `init`.
    fn verify_peer_admission(
        &mut self,
        peer_id: PeerId,
        request_id: libp2p::request_response::OutboundRequestId,
        response: AdmissionResponse,
    ) {
        // Consume the pending challenge for THIS request (if any). Used
        // below for Phase A2 challenge-response verification.
        //
        // **L-11**: keyed by `request_id`. The entry also records the
        // peer it was issued to; a mismatch would mean libp2p delivered
        // a response under a request id we sent to someone else, which
        // cannot happen — assert it defensively rather than verify a
        // signature against another peer's nonce.
        let our_challenge = match self.pending_challenges.remove(&request_id) {
            Some((expected_peer, nonce)) if expected_peer == peer_id => Some(nonce),
            Some((expected_peer, _)) => {
                warn!(
                    %peer_id,
                    %expected_peer,
                    ?request_id,
                    "H-12: admission response peer does not match the request's peer — ignoring"
                );
                return;
            }
            None => None,
        };

        // Its place past the connection limits comes back below, if it
        // passes.
        if !self.admitted_peers.contains(&peer_id) {
            self.swarm.behaviour_mut().limits.remove_peer_id(&peer_id);
        }

        // Process piggy-backed revocations first. We do this even if
        // the cert later fails to verify — the revocations carry
        // their own domain-signed authority and `add` rejects any
        // entry that doesn't verify against our domain pubkey.
        let epoch_key_releases_from_response = response.epoch_key_releases;
        self.merge_piggybacked_revocations(&peer_id, response.revocations);

        // **R1** — no admission for a publisher quarantined for an
        // identity flood, cert or no cert.
        if self.is_identity_flood_quarantined(&peer_id, Instant::now()) {
            warn!(%peer_id, "R1: peer is quarantined for an identity flood — refusing to admit");
            crate::telemetry::record_admission_handshake("quarantined");
            return;
        }
        let peer_str = peer_id.to_string();
        if self.admission_revocations.is_revoked(&peer_str) {
            warn!(
                %peer_id,
                "H-12: peer is on the domain admission revocation list — refusing to admit"
            );
            crate::telemetry::record_admission_handshake("revoked");
            return;
        }
        let Some(cert_cbor) = response.cert_cbor else {
            warn!(%peer_id, "H-12: peer returned no cert — staying unadmitted");
            crate::telemetry::record_admission_handshake("fail");
            return;
        };
        let cert = match dds_domain::AdmissionCert::from_cbor(&cert_cbor) {
            Ok(c) => c,
            Err(e) => {
                warn!(%peer_id, error = ?e, "H-12: peer cert failed to decode");
                crate::telemetry::record_admission_handshake("fail");
                return;
            }
        };
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(e) => {
                warn!(%peer_id, error = %e, "H-12: system clock error verifying peer cert");
                crate::telemetry::record_admission_handshake("fail");
                return;
            }
        };
        match cert.verify_with_domain(&self.domain, &peer_str, now) {
            Ok(()) => {
                // **Phase A2** — enforce challenge-response proof of possession.
                //
                // Cases:
                // (a) cert.body.admission_pubkey is Some → verify challenge sig.
                //     If sig is missing or invalid → refuse admission.
                // (b) cert.body.admission_pubkey is None (v1 cert) →
                //     honour if allow_v1_certs=true, refuse if false.
                if let Some(admission_pubkey) = &cert.body.admission_pubkey {
                    // v2 cert — challenge signature is mandatory.
                    let challenge = match our_challenge.as_deref() {
                        Some(c) => c,
                        None => {
                            warn!(%peer_id,
                                "H-12: v2 cert but no challenge was sent — \
                                 cannot verify proof of possession; refusing");
                            crate::telemetry::record_admission_handshake("fail");
                            return;
                        }
                    };
                    let sig = match response.challenge_signature.as_deref() {
                        Some(s) => s,
                        None => {
                            warn!(%peer_id,
                                "H-12: v2 cert but peer returned no challenge_signature");
                            crate::telemetry::record_admission_handshake("fail");
                            return;
                        }
                    };
                    if let Err(reason) =
                        verify_admission_challenge(admission_pubkey, challenge, sig)
                    {
                        warn!(%peer_id, reason,
                            "H-12: challenge-response verification failed — refusing");
                        crate::telemetry::record_admission_handshake("fail");
                        return;
                    }
                } else if !self.allow_v1_certs {
                    // v1 cert and operator has disabled the migration window.
                    warn!(%peer_id,
                        "H-12: peer presented a v1 cert (no admission_pubkey) but \
                         allow_v1_certs=false — refusing");
                    crate::telemetry::record_admission_handshake("fail");
                    return;
                }

                info!(%peer_id, "H-12: peer admitted to domain");
                self.admitted_peers.insert(peer_id);
                // Gossip from now on, and a place when strangers fill the
                // connection limits.
                self.sync_catch_up.insert(
                    peer_id,
                    Instant::now()
                        + Duration::from_secs(self.config.network.heartbeat_secs)
                        + GOSSIP_FIRST_HEARTBEAT_DELAY,
                );
                let behaviour = self.swarm.behaviour_mut();
                let _ = behaviour.gossipsub.set_application_score(&peer_id, 0.0);
                behaviour.limits.bypass_peer_id(&peer_id);
                if self.mdns_known_peers.contains_key(&peer_id) {
                    behaviour.gossipsub.add_explicit_peer(&peer_id);
                }
                // FIX 1: admission succeeded — clear the retry counter and,
                // crucially, any denylist entry. A late-but-valid response
                // (e.g. the peer's cert was just repaired, or a slow reply
                // landed after we'd given up) un-denylists the peer here so a
                // genuine peer is never permanently blocked.
                self.admission_retry_last_outbound.remove(&peer_id);
                self.admission_denied_until.remove(&peer_id);
                // **M-1**: the peer cleared the gate — stop its
                // wall-clock admission deadline.
                self.unadmitted_since.remove(&peer_id);
                crate::telemetry::record_admission_handshake("ok");
                self.refresh_peer_count_gauges();
                // **Z-1 Phase B.3 / §4.6.2** — cache the freshly-verified
                // cert so Phase B.7+ can look up the publisher's hybrid
                // KEM pubkey. Must run *after* `verify_with_domain` so
                // a malformed / wrong-length / wrong-signer cert never
                // lands in the cache. Re-handshake on KEM rotation
                // overwrites the previous entry.
                self.cache_peer_admission_cert(peer_str, cert);
                // **Z-1 Phase B.5 / §4.5 H-12 piggy-back ingest** —
                // install any epoch-key releases the responder included.
                // Processed after admission so we only install material
                // from trusted admitted peers. Each blob runs through the
                // full receive pipeline (schema → recipient binding →
                // replay-window → KEM decap → AEAD unwrap) so a
                // malformed or misaddressed blob is rejected harmlessly.
                let got_release = !epoch_key_releases_from_response.is_empty();
                self.ingest_piggybacked_epoch_key_releases(
                    &peer_id,
                    epoch_key_releases_from_response,
                );
                // **PQ-DEFAULT-2 / B.5 follow-up** — the H-12
                // piggy-back only covers the responder side, and on a
                // first-ever mutual handshake both responders race to
                // "no cached cert → empty releases". Now that this
                // peer's cert is verified and cached, deterministically
                // push our current epoch-key release to them and pull
                // theirs if we don't hold one — one round on the
                // existing B.9 wire.
                self.exchange_epoch_keys_after_admission(peer_id, got_release);
                // Now that we've verified the peer belongs to our
                // domain, kick off an opportunistic sync.
                self.try_sync_with(peer_id);
            }
            Err(e) => {
                warn!(%peer_id, error = ?e, "H-12: peer cert rejected — staying unadmitted");
                crate::telemetry::record_admission_handshake("fail");
            }
        }
    }

    /// **Z-1 Phase B.3 / §4.6.2** — insert (or overwrite) the
    /// freshly-verified peer cert into [`Self::peer_certs`] and
    /// persist the cache atomically. Persistence failures are
    /// best-effort: a `warn!` log is emitted, but the in-memory entry
    /// is kept so the running process still has the cert available
    /// for Phase B.7+ KEM lookups. The next successful save will
    /// flush both the new entry and any older entries that survived
    /// the failed write.
    ///
    /// Exposed `pub` (rather than private) so a unit test can drive
    /// the cache funnel directly without spinning up libp2p — the
    /// integration tests at `dds-node/tests/h12_admission.rs` cover
    /// the end-to-end handshake path.
    pub fn cache_peer_admission_cert(&mut self, peer_id: String, cert: dds_domain::AdmissionCert) {
        self.peer_certs.insert(peer_id, cert);
        if let Err(e) = self.peer_certs.save(&self.peer_certs_path) {
            warn!(
                error = %e,
                path = %self.peer_certs_path.display(),
                "H-12: failed to persist peer cert cache (in-memory entry kept)"
            );
        }
    }

    /// Merge piggy-backed admission revocations from a peer's
    /// `AdmissionResponse` into the local store. Drops the entire
    /// list if it exceeds [`MAX_REVOCATIONS_PER_RESPONSE`] so a
    /// hostile sender cannot wedge the handshake by oversending; per-
    /// entry verification (signature against the domain pubkey) is
    /// the gating check for everything that survives the cap. If any
    /// new entries land, the on-disk file is rewritten atomically so
    /// the next start-up sees them.
    ///
    /// Exposed `pub` (rather than private) so an integration test can
    /// drive the merge funnel directly without spinning up libp2p — the
    /// existing `dds-node/tests/h12_revocation_piggyback.rs` covers the
    /// end-to-end handshake; the piggyback-driven audit-emission test
    /// exercises this entry point with a hand-built revocation list.
    pub fn merge_piggybacked_revocations(&mut self, peer_id: &PeerId, revocations: Vec<Vec<u8>>) {
        if revocations.is_empty() {
            return;
        }
        if revocations.len() > MAX_REVOCATIONS_PER_RESPONSE {
            warn!(
                %peer_id,
                count = revocations.len(),
                cap = MAX_REVOCATIONS_PER_RESPONSE,
                "H-12: peer over-sent piggy-backed revocations — dropping"
            );
            return;
        }
        // Decode + carry the original blob so a successfully-added
        // revocation can be audited with the exact CBOR bytes the peer
        // sent — the audit-event-schema.md `token_cbor_b64` field
        // contract is "the exact CBOR-encoded payload the audited
        // action operated on".
        let mut decoded: Vec<(dds_domain::AdmissionRevocation, Vec<u8>)> =
            Vec::with_capacity(revocations.len());
        for blob in revocations {
            match dds_domain::AdmissionRevocation::from_cbor(&blob) {
                Ok(r) => decoded.push((r, blob)),
                Err(e) => debug!(
                    %peer_id,
                    error = %e,
                    "H-12: skipping piggy-backed revocation that failed to decode"
                ),
            }
        }
        if decoded.is_empty() {
            return;
        }
        // Per-entry add so we can emit one `admission.cert.revoked`
        // audit entry per *newly* admitted revocation. Mirrors the
        // existing per-token gossip-ingest funnel — previously the
        // bulk `merge` path lost the per-entry outcome and so could
        // not stamp the audit chain.
        let mut added = 0usize;
        let mut newly_added: Vec<Vec<u8>> = Vec::new();
        let mut newly_revoked_peers: Vec<String> = Vec::new();
        for (rev, blob) in decoded {
            let revoked_peer = rev.body.peer_id.clone();
            match self.admission_revocations.add(rev) {
                Ok(true) => {
                    added += 1;
                    newly_added.push(blob);
                    newly_revoked_peers.push(revoked_peer);
                }
                Ok(false) => {}
                Err(e) => warn!(
                    %peer_id,
                    error = %e,
                    "H-12: skipping piggy-backed revocation that failed to verify"
                ),
            }
        }
        if added == 0 {
            return;
        }
        // **Z-1 Phase B.3 / §4.6.2** — drop cached certs for any
        // newly-revoked peers so a subsequent Phase B.7+ KEM lookup
        // cannot reuse the revoked publisher's pubkey. Best-effort
        // persist; the in-memory eviction is the load-bearing
        // mutation. Idempotent on a peer not currently cached.
        let mut evicted = false;
        let mut epoch_key_removed = false;
        for revoked_peer in &newly_revoked_peers {
            if self.peer_certs.remove(revoked_peer).is_some() {
                evicted = true;
            }
            // Also clean up the epoch-key request cooldown map so a
            // future re-admitted peer (different cert, same PeerId)
            // isn't incorrectly throttled by a stale cooldown entry.
            self.epoch_key_request_last.remove(revoked_peer);
            // Drop the revoked peer's cached epoch-key release so
            // the on-disk snapshot does not contain a stale publisher
            // entry for a revoked node. Persist immediately (see below)
            // so a restart within the Phase B.9 rotation jitter window
            // does not reload the stale entry from epoch_keys.cbor.
            // Grace entries are intentionally left in place — they age
            // out via `prune_grace` within `EPOCH_KEY_GRACE_SECS`.
            if self.epoch_keys.remove_peer(revoked_peer).is_some() {
                epoch_key_removed = true;
            }
            // **AUDIT-2026-06-11 #8**: tear down the revoked peer's *live*
            // admission immediately. Previously `admitted_peers` was only
            // pruned on `ConnectionClosed`, so a peer whose admission cert was
            // just revoked kept ingesting gossip/sync and serving data over its
            // existing connection until it happened to disconnect. Drop it from
            // `admitted_peers` (the H-12 gate refuses its traffic from here on)
            // and close the connection; on reconnect `verify_peer_admission`
            // rejects it because `admission_revocations.is_revoked` now matches.
            if let Ok(pid) = revoked_peer.parse::<PeerId>() {
                if self.end_admission(&pid) {
                    let _ = self.swarm.disconnect_peer_id(pid);
                    warn!(%pid, "AUDIT #8: dropped live admission for revoked peer");
                }
            }
        }
        if evicted {
            if let Err(e) = self.peer_certs.save(&self.peer_certs_path) {
                warn!(
                    error = %e,
                    path = %self.peer_certs_path.display(),
                    "H-12: failed to persist peer cert cache after revocation eviction"
                );
            }
        }
        if epoch_key_removed {
            if let Err(e) = self.epoch_keys.save(&self.epoch_keys_path) {
                warn!(
                    error = %e,
                    path = %self.epoch_keys_path.display(),
                    "H-12: failed to persist epoch-key store after revoked-peer removal"
                );
            }
        }
        // Stamp the audit chain *before* persisting so a write failure
        // on the on-disk revocation file does not silently drop the
        // operator-visible signal that a peer was just revoked. The
        // chain itself is the durability surface for the action.
        for blob in newly_added {
            self.emit_audit_from_ingest("admission.cert.revoked", blob, None);
        }
        // Persist the augmented list so the new entries survive
        // restart. A persistence failure must not break the
        // admission path — log loudly and leave the in-memory store
        // updated. The next successful `import-revocation` or
        // piggy-back will re-attempt the save.
        match crate::admission_revocation_store::save(
            &self.admission_revocations_path,
            &self.admission_revocations,
        ) {
            Ok(()) => info!(
                %peer_id,
                added,
                total = self.admission_revocations.len(),
                "H-12: merged piggy-backed admission revocations from peer"
            ),
            Err(e) => warn!(
                %peer_id,
                added,
                error = %e,
                path = %self.admission_revocations_path.display(),
                "H-12: merged revocations into memory but failed to persist"
            ),
        }
        // **Z-1 Phase B.9** — admission-cert revocation also triggers
        // epoch key rotation so a newly-revoked peer loses the ability
        // to decrypt future gossip/sync payloads once the epoch turns.
        // Mirrors the identical block in `ingest_revocation` (user-token
        // path). Deduplicated: if a user-token revocation already
        // scheduled a rotation, the admission-cert revocation does not
        // reset the jitter window.
        self.schedule_rotation();
    }

    /// **Z-1 Phase B.5 / §4.5 H-12 piggy-back ingest** — process
    /// `EpochKeyRelease` blobs the responder included in its
    /// `AdmissionResponse`. Each blob is run through the full receive
    /// pipeline (schema → recipient binding → replay-window → KEM decap
    /// → AEAD unwrap) via [`Self::install_epoch_key_release`]. A blob
    /// that fails any gate is dropped and logged; the remainder are
    /// installed normally.
    ///
    /// Cap enforcement: a responder that over-sends (more than
    /// [`dds_net::pq_envelope::MAX_EPOCH_KEY_RELEASES_PER_RESPONSE`]
    /// blobs) is dropped wholesale to bound the per-message decap budget,
    /// mirroring the same cap in `handle_epoch_key_response`.
    fn ingest_piggybacked_epoch_key_releases(&mut self, peer_id: &PeerId, releases: Vec<Vec<u8>>) {
        use dds_net::pq_envelope::MAX_EPOCH_KEY_RELEASES_PER_RESPONSE;
        if releases.is_empty() {
            return;
        }
        if releases.len() > MAX_EPOCH_KEY_RELEASES_PER_RESPONSE {
            warn!(
                %peer_id,
                count = releases.len(),
                cap = MAX_EPOCH_KEY_RELEASES_PER_RESPONSE,
                "H-12 piggy-back: peer over-sent epoch-key releases — dropping"
            );
            return;
        }
        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => return,
        };
        let recipient_str = self.peer_id.to_string();
        let mut installed = 0usize;
        for blob in releases {
            // Bounded depth: peer-supplied (mirrors B.5 receive pipeline).
            let release: EpochKeyRelease =
                match dds_core::cbor_bounded::from_reader(blob.as_slice()) {
                    Ok(r) => r,
                    Err(e) => {
                        debug!(
                            %peer_id,
                            error = %e,
                            "H-12 piggy-back: skipping release that failed to decode"
                        );
                        continue;
                    }
                };
            // Third review round (2026-10-17): a node only ever mints
            // releases naming itself as publisher, so one naming anybody
            // else is refused before any KEM work (see `handle_epoch_key_response`).
            if release.publisher != peer_id.to_string() {
                crate::telemetry::record_pq_release_installed("publisher_not_sender");
                continue;
            }
            match self.install_epoch_key_release(&release, &recipient_str, now_unix) {
                Ok(InstallOutcome::Inserted) | Ok(InstallOutcome::Rotated) => installed += 1,
                Ok(InstallOutcome::AlreadyCurrent) | Ok(InstallOutcome::Stale) => {}
                Err(reason) => {
                    debug!(
                        %peer_id,
                        reason,
                        "H-12 piggy-back: epoch-key release rejected"
                    );
                }
            }
        }
        if installed > 0 {
            debug!(%peer_id, installed, "H-12 piggy-back: installed epoch-key releases");
            self.sync_again_with_key(*peer_id);
        }
    }

    /// Threat-model §1 — open item #4 (admission cert revocation list):
    /// expose the in-memory revocation store for tests. The store is
    /// loaded once at startup; callers that want to force a reload
    /// (e.g. after `dds-node import-revocation`) should restart the
    /// node, since the H-12 handshake only fires on connect/reconnect.
    pub fn admission_revocations(&self) -> &AdmissionRevocationStore {
        &self.admission_revocations
    }

    /// **Z-1 Phase B.3 / §4.6.2** — expose the in-memory peer cert
    /// cache for tests and for Phase B.7+ KEM-pubkey lookup paths.
    /// Each entry is a write-after-verify cache (verified against
    /// [`Self::domain`] before insert); callers must not treat it as
    /// a trust anchor.
    pub fn peer_certs(&self) -> &PeerCertStore {
        &self.peer_certs
    }

    /// **M-4 (security review)**: decide whether to accept an
    /// mDNS-discovered peer. Returns `true` if the peer should be
    /// added to the Kademlia routing table and the gossipsub
    /// explicit-peer list; `false` if the per-minute rate or table
    /// ceiling is exceeded (or the peer is already tracked).
    ///
    /// Already-tracked peers return `false` — there is no additional
    /// resource cost to re-announce, and returning `true` would
    /// let an attacker inflate the per-minute counter with re-runs.
    fn mdns_accept_peer(&mut self, peer_id: &PeerId) -> bool {
        if self.mdns_known_peers.contains_key(peer_id) {
            return false;
        }
        let now = Instant::now();
        if self.mdns_known_peers.len() >= MDNS_PEER_TABLE_MAX {
            // **L-5 (pre-prod review 2026-07-24)** — the ceiling used to
            // be terminal: the table counted every *announcement*, which
            // is pre-Noise and therefore entirely unauthenticated, and
            // nothing ever evicted. One LAN host advertising 256 spoofed
            // PeerIds filled it permanently and locked out every real
            // peer thereafter — with no recovery short of a restart.
            // That matters most in exactly the topology DDS ships for
            // zero-config LAN meshes, where mDNS is the only discovery
            // path.
            //
            // Evict the oldest entries that never got admitted before
            // giving up. An admitted peer has cleared the H-12 handshake
            // and is never evicted; an unadmitted entry is at most a
            // claim, so reclaiming it costs nothing but a re-announce.
            let evicted = self.evict_stale_mdns_peers(now);
            if evicted == 0 {
                warn!(
                    known = self.mdns_known_peers.len(),
                    cap = MDNS_PEER_TABLE_MAX,
                    "mDNS peer-table ceiling hit and every entry is admitted; dropping new peer"
                );
                return false;
            }
            debug!(
                evicted,
                remaining = self.mdns_known_peers.len(),
                "L-5: evicted never-admitted mDNS entries to make room"
            );
        }
        if now.duration_since(self.mdns_rate.0) >= Duration::from_secs(60) {
            self.mdns_rate = (now, 0);
        }
        if self.mdns_rate.1 >= MDNS_NEW_PEER_ACCEPT_PER_MINUTE {
            warn!(
                accepted_this_window = self.mdns_rate.1,
                cap = MDNS_NEW_PEER_ACCEPT_PER_MINUTE,
                "mDNS new-peer rate cap hit; dropping discovery"
            );
            return false;
        }
        self.mdns_rate.1 += 1;
        self.mdns_known_peers.insert(*peer_id, now);
        true
    }

    /// **L-5 (pre-prod review 2026-07-24)** — reclaim mDNS peer-table
    /// slots held by entries that never completed the H-12 admission
    /// handshake.
    ///
    /// An mDNS announcement is unauthenticated: it happens before Noise,
    /// so anything in this table is at most a *claim* to be a peer.
    /// Admitted peers (present in [`Self::admitted_peers`]) have proved
    /// domain membership and are never evicted. Everything else is
    /// evictable once it has had [`MDNS_UNADMITTED_GRACE`] to complete
    /// admission — long enough that a genuine peer mid-handshake is
    /// never reclaimed, short enough that a spoofing host cannot hold
    /// the table.
    ///
    /// Evicts oldest-first, up to [`MDNS_EVICTION_BATCH`] entries.
    /// Returns how many were removed.
    fn evict_stale_mdns_peers(&mut self, now: Instant) -> usize {
        let mut candidates: Vec<(Instant, PeerId)> = self
            .mdns_known_peers
            .iter()
            .filter(|(peer, added)| {
                !self.admitted_peers.contains(*peer)
                    && now.duration_since(**added) >= MDNS_UNADMITTED_GRACE
            })
            .map(|(peer, added)| (*added, *peer))
            .collect();
        // Oldest first — the least likely to still be mid-handshake.
        candidates.sort_unstable();

        let mut removed = 0usize;
        for (_, peer) in candidates.into_iter().take(MDNS_EVICTION_BATCH) {
            self.mdns_known_peers.remove(&peer);
            dds_net::discovery::remove_mdns_peer(&mut self.swarm, peer);
            removed += 1;
        }
        removed
    }

    /// **L-5 test hook.** Drive the mDNS eviction sweep directly.
    #[doc(hidden)]
    pub fn evict_stale_mdns_peers_for_tests(&mut self, now: Instant) -> usize {
        self.evict_stale_mdns_peers(now)
    }

    /// **L-5 test hook.** Seed an mDNS table entry with an explicit
    /// insertion instant, standing in for a discovery event.
    #[doc(hidden)]
    pub fn insert_mdns_peer_for_tests(&mut self, peer: PeerId, added: Instant) {
        self.mdns_known_peers.insert(peer, added);
    }

    /// **L-5 test hook.** Current mDNS table size.
    #[doc(hidden)]
    pub fn mdns_known_peer_count(&self) -> usize {
        self.mdns_known_peers.len()
    }

    /// **L-5 test hook.** Run the real admission decision.
    #[doc(hidden)]
    pub fn mdns_accept_peer_for_tests(&mut self, peer: &PeerId) -> bool {
        self.mdns_accept_peer(peer)
    }

    /// **H-1 (pre-prod review 2026-07-24)** — decide what gossipsub
    /// should do with an inbound message, running local ingest as a side
    /// effect when the message is accepted.
    ///
    /// The returned [`MessageAcceptance`] is what stops (or permits)
    /// relay to the rest of the mesh:
    ///
    /// - `Accept` — validated; ingest locally and forward to mesh peers.
    /// - `Ignore` — do not forward, do not penalise the relayer. Used
    ///   where we cannot attribute fault to the peer that handed us the
    ///   message (unadmitted relayer, our own rate cap, an AEAD failure
    ///   that may be the *publisher's* doing).
    /// - `Reject` — do not forward, and charge the relayer a P4
    ///   invalid-message penalty via peer scoring. Used only for
    ///   unambiguous protocol violations that the relayer itself could
    ///   have caught (unknown topic, undecodable payload, plaintext on
    ///   an `enc-v3` domain, topic/kind mismatch).
    ///
    /// An `enc-v3` envelope we hold no key for is `Accept`ed: we cannot
    /// validate it, but the relayer *was* admitted and other mesh
    /// members may hold the publisher's epoch key, so dropping it would
    /// partition late-joining nodes. The token signature + trust-graph
    /// checks inside the ingest functions remain the integrity anchor.
    fn classify_gossip_message(
        &mut self,
        propagation_source: &PeerId,
        message: &libp2p::gossipsub::Message,
    ) -> libp2p::gossipsub::MessageAcceptance {
        use libp2p::gossipsub::MessageAcceptance;

        // H-12: gate gossip on the relayer being admitted. The
        // gossipsub signer (`message.source`) is whoever originally
        // published; `propagation_source` is the peer that actually
        // handed us this envelope. An unadmitted peer must not be able
        // to inject into our ingest pipeline — nor, since H-1, to use us
        // as a relay into the mesh — regardless of whom it claims to be
        // relaying for.
        if !self.admitted_peers.contains(propagation_source) {
            debug!(
                peer = %propagation_source,
                "H-12: dropping gossip from unadmitted peer (not relayed)"
            );
            crate::telemetry::record_gossip_messages_dropped("unadmitted");
            // An unadmitted peer that keeps publishing is the
            // amplification-flood shape from H-1. Charge it against the
            // per-peer budget and cut it loose if it blows through.
            if !self.gossip_rate_ok(propagation_source) {
                warn!(
                    peer = %propagation_source,
                    "H-1: unadmitted peer exceeded inbound gossip budget — disconnecting and denylisting"
                );
                self.deny_and_disconnect(*propagation_source, Instant::now());
            }
            return MessageAcceptance::Ignore;
        }

        // **R1** — drop, without relaying and without blaming the
        // relayer, anything published by a source quarantined for an
        // identity flood. `message.source` is the signed original
        // publisher (Strict validation), not the hop that handed it to us.
        if let Some(source) = message.source {
            if self.is_identity_flood_quarantined(&source, Instant::now()) {
                crate::telemetry::record_gossip_messages_dropped("identity_flood");
                return MessageAcceptance::Ignore;
            }
        }

        // H-1: per-peer inbound budget. Applies to admitted peers too —
        // admission proves domain membership, not good behaviour, and
        // every inbound message costs a signature verify plus (on
        // `enc-v3` domains) an AEAD open and a trust-graph insert.
        if !self.gossip_rate_ok(propagation_source) {
            warn!(
                peer = %propagation_source,
                "H-1: admitted peer exceeded inbound gossip budget — dropping message"
            );
            crate::telemetry::record_gossip_messages_dropped("rate_limited");
            return MessageAcceptance::Ignore;
        }

        // **Third review round (2026-10-17).** Charge the signed publisher
        // only when it is a domain member this node knows — a peer it has
        // admitted directly or holds a verified admission cert for. Strict
        // validation proves `message.source` signed the message, not that
        // it is a member: any admitted relayer can sign each message with
        // a freshly minted libp2p key, and charging that key handed it a
        // fresh budget per message. An unknown source is charged to the
        // admitted peer that handed us the message instead, so a hostile
        // node pays for what it injects, and an honest relayer pays only
        // for what it has itself accepted (bounded by its own budget).
        let origin = Some(self.gossip_charge_key(propagation_source, message.source));
        self.handle_gossip_message(&message.topic, &message.data, origin)
    }

    /// The peer an inbound gossip message is charged to: its signed
    /// `source` when that is a known domain member, else the relayer.
    fn gossip_charge_key(&self, propagation_source: &PeerId, source: Option<PeerId>) -> PeerId {
        match source {
            Some(src)
                if src == *propagation_source
                    || self.admitted_peers.contains(&src)
                    || self.peer_certs.get(&src.to_string()).is_some() =>
            {
                src
            }
            _ => *propagation_source,
        }
    }

    /// **H-1** — per-peer sliding-window gossip budget. Returns `true`
    /// while the peer is within [`NetworkConfig::gossip_inbound_max_per_window`]
    /// for the current [`NetworkConfig::gossip_rate_window_secs`] window.
    /// A configured max of `0` disables the cap.
    fn gossip_rate_ok(&mut self, peer: &PeerId) -> bool {
        let max = self.config.network.gossip_inbound_max_per_window;
        if max == 0 {
            return true;
        }
        let window = Duration::from_secs(self.config.network.gossip_rate_window_secs.max(1));
        let now = Instant::now();
        let entry = self.gossip_rate.entry(*peer).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        if entry.1 >= max {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn handle_gossip_message(
        &mut self,
        topic_hash: &libp2p::gossipsub::TopicHash,
        data: &[u8],
        origin: Option<PeerId>,
    ) -> libp2p::gossipsub::MessageAcceptance {
        use libp2p::gossipsub::MessageAcceptance;

        let topic = match self.topics.identify_topic(topic_hash) {
            Some(t) => t,
            None => {
                warn!(?topic_hash, "received message on unknown topic");
                crate::telemetry::record_gossip_messages_dropped("unknown_topic");
                return MessageAcceptance::Reject;
            }
        };

        // **Z-1 Phase B.7** — detect envelope shape.
        // Try to decode as a `GossipEnvelopeV3` first. A v3 envelope is
        // a CBOR map with `publisher`, `epoch_id`, `nonce`, `ciphertext`
        // fields; a v2 plaintext envelope is a CBOR map with a
        // `DirectoryOp`/`Revocation`/`Burn`/`AuditLog` variant tag.
        // The two shapes are structurally distinct so decoding one won't
        // silently succeed on the other's bytes in practice.
        let payload: std::borrow::Cow<[u8]> = if let Ok(env) = GossipEnvelopeV3::from_cbor(data) {
            // Encrypted envelope — look up epoch key and decrypt.
            let nonce: [u8; 12] = env.nonce;
            match self.epoch_keys.peer_epoch_key(&env.publisher, env.epoch_id) {
                None => {
                    warn!(
                        publisher = %env.publisher,
                        epoch_id = env.epoch_id,
                        "no cached epoch key for publisher — dropping encrypted gossip"
                    );
                    crate::telemetry::record_pq_envelope_decrypt("no_key");
                    crate::telemetry::record_gossip_messages_dropped("enc_v3_no_key");
                    // **PQ-B7-RECOVERY-1**: attempt late-join recovery by
                    // requesting the publisher's current epoch key. The
                    // request is throttled by EPOCH_KEY_REQUEST_COOLDOWN
                    // so rapid successive drops don't flood the publisher.
                    self.try_epoch_key_request(&env.publisher);
                    // **H-1**: `Accept` even though we cannot read it.
                    // The relayer is admitted and other mesh members may
                    // hold this publisher's epoch key — refusing to
                    // forward would partition every node that joined
                    // after the publisher's last rotation, which is
                    // exactly the state this branch exists to recover
                    // from. Nothing is ingested locally.
                    return MessageAcceptance::Accept;
                }
                Some(epoch_key) => {
                    match dds_core::crypto::epoch_key::decrypt_payload(
                        epoch_key,
                        &nonce,
                        &env.ciphertext,
                    ) {
                        Ok(plaintext) => {
                            crate::telemetry::record_pq_envelope_decrypt("ok");
                            std::borrow::Cow::Owned(plaintext)
                        }
                        Err(_) => {
                            warn!(
                                publisher = %env.publisher,
                                epoch_id = env.epoch_id,
                                "AEAD decryption failed for encrypted gossip envelope"
                            );
                            crate::telemetry::record_pq_envelope_decrypt("aead_fail");
                            crate::telemetry::record_gossip_messages_dropped("enc_v3_aead_fail");
                            // **H-1**: `Ignore`, not `Reject` — we hold
                            // the key and it still failed to open, so
                            // the envelope is forged or corrupt, but the
                            // fault belongs to whoever produced it and
                            // we cannot attribute that to the relayer.
                            // Do not forward; do not penalise.
                            return MessageAcceptance::Ignore;
                        }
                    }
                }
            }
        } else {
            // Plaintext envelope — check domain enc-v3 capability.
            if self
                .domain
                .has_capability(dds_domain::domain::CAPABILITY_ENC_V3)
            {
                warn!("received plaintext gossip on enc-v3 domain — dropping");
                crate::telemetry::record_gossip_messages_dropped("enc_v3_plaintext_rejected");
                // Unambiguous protocol violation on an enc-v3 domain:
                // every admitted member knows plaintext is refused here,
                // so the relayer should never have propagated it.
                return MessageAcceptance::Reject;
            }
            std::borrow::Cow::Borrowed(data)
        };

        let msg = match GossipMessage::from_cbor(&payload) {
            Ok(m) => m,
            Err(e) => {
                warn!("invalid gossip message: {e}");
                crate::telemetry::record_gossip_messages_dropped("decode_error");
                return MessageAcceptance::Reject;
            }
        };

        match (topic, msg) {
            (
                DdsTopic::Operations(..),
                GossipMessage::DirectoryOp {
                    op_bytes,
                    token_bytes,
                },
            ) => {
                crate::telemetry::record_gossip_message("op");
                self.ingest_operation(&op_bytes, &token_bytes, origin)
                    .acceptance()
            }
            (DdsTopic::Revocations(..), GossipMessage::Revocation { token_bytes }) => {
                crate::telemetry::record_gossip_message("revocation");
                self.ingest_revocation(&token_bytes, origin).acceptance()
            }
            (DdsTopic::Burns(..), GossipMessage::Burn { token_bytes }) => {
                crate::telemetry::record_gossip_message("burn");
                self.ingest_burn(&token_bytes, origin).acceptance()
            }
            (DdsTopic::AuditLog(..), GossipMessage::AuditLog { entry_bytes }) => {
                crate::telemetry::record_gossip_message("audit");
                // Third review round (2026-10-17): relay only an entry this
                // node verified and appended, not every payload on the topic.
                if self.ingest_audit(&entry_bytes) {
                    MessageAcceptance::Accept
                } else {
                    MessageAcceptance::Ignore
                }
            }
            _ => {
                warn!("message type mismatch for topic");
                crate::telemetry::record_gossip_messages_dropped("topic_kind_mismatch");
                MessageAcceptance::Reject
            }
        }
    }

    /// **Z-1 Phase B.7** — publish a `GossipMessage` on the given topic,
    /// wrapping it in a `GossipEnvelopeV3` when the domain has the
    /// `enc-v3` capability.
    ///
    /// Returns `Ok(())` even when gossipsub reports `NoPeersSubscribedToTopic`
    /// (no mesh peers yet) because callers log that condition
    /// separately via the loadtest / e2e harness. Any other publish
    /// error is returned as a `String`.
    pub fn publish_gossip_op(
        &mut self,
        topic: libp2p::gossipsub::IdentTopic,
        msg: GossipMessage,
    ) -> Result<(), String> {
        let cbor = msg.to_cbor().map_err(|e| format!("gossip encode: {e}"))?;
        let wire: Vec<u8> = if self
            .domain
            .has_capability(dds_domain::domain::CAPABILITY_ENC_V3)
        {
            let (epoch_id, epoch_key) = self.epoch_keys.my_current_epoch();
            let mut rng = rand::rngs::OsRng;
            let (nonce, ciphertext) =
                dds_core::crypto::epoch_key::encrypt_payload(&mut rng, epoch_key, &cbor)
                    .map_err(|e| format!("gossip encrypt: {e:?}"))?;
            let env = GossipEnvelopeV3 {
                publisher: self.peer_id.to_string(),
                epoch_id,
                nonce,
                ciphertext,
            };
            env.to_cbor()
                .map_err(|e| format!("gossip envelope encode: {e}"))?
        } else {
            cbor
        };
        match self.swarm.behaviour_mut().gossipsub.publish(topic, wire) {
            Ok(_) | Err(libp2p::gossipsub::PublishError::NoPeersSubscribedToTopic) => {}
            Err(e) => return Err(format!("gossipsub publish: {e:?}")),
        }
        Ok(())
    }

    /// When this node's membership certificate runs out (Unix seconds),
    /// for the local API to report. `None` when it does not.
    pub fn admission_expires_at(&self) -> Option<u64> {
        self.admission_cert.body.expires_at
    }

    /// Hand out a [`PublishCommand`] sender clone for the HTTP API task.
    /// Mirrors [`Self::manual_rotate`]'s `Arc::clone` sharing: `main.rs`
    /// clones this before spawning `http::serve` so the policy-publish
    /// handler can reach the swarm-owning `run()` loop.
    pub fn publish_sender(&self) -> tokio::sync::mpsc::Sender<PublishCommand> {
        self.publish_tx.clone()
    }

    /// Hand out a [`ProbeCommand`] sender clone for the HTTP API task,
    /// mirroring [`Self::publish_sender`]. `main.rs` clones this before
    /// spawning `http::serve` so `GET /v1/replication/confirm` can ask
    /// the swarm-owning `run()` loop to probe peers.
    pub fn probe_sender(&self) -> tokio::sync::mpsc::Sender<ProbeCommand> {
        self.probe_tx.clone()
    }

    /// Apply a batch of locally-authored, already-signed tokens to the
    /// shared trust graph + store and gossip each on the Operations topic.
    ///
    /// This is the local-origin counterpart of [`Self::ingest_operation`]:
    /// same authoritative C-3 publisher-capability gate, same
    /// graph→store→DAG→sync-cache persistence sequence, then a
    /// [`GossipMessage::DirectoryOp`] broadcast so peers replicate the
    /// token via gossip (and via anti-entropy sync from the seeded cache).
    ///
    /// Tokens are processed in order and the batch is fail-fast: on the
    /// first token that fails validation or the capability gate, returns
    /// `Err` with the count applied so far left committed (callers order
    /// their batches so a partial apply is still coherent — e.g.
    /// `[self_attest, self_vouch, policy]`). A duplicate JTI (token already
    /// present in the graph) is treated as idempotent success.
    /// Handle one [`PublishCommand`] from the HTTP API task: seed any
    /// authoritative trusted roots (the bootstrap admin from
    /// `admin_setup`) into this swarm task's `trusted_roots` copy
    /// **before** applying `tokens` — so a policy publish (even one
    /// batched into this same command) passes the C-3
    /// `publisher_capability_ok` gate — then apply + gossip the tokens
    /// and report the outcome on the command's response channel. See
    /// [`PublishCommand::seed_roots`].
    fn handle_publish_command(&mut self, cmd: PublishCommand) {
        for urn in &cmd.seed_roots {
            if self.trusted_roots.insert(urn.clone()) {
                info!(
                    root = %urn,
                    "seeded trusted root into swarm task (bootstrap admin established at runtime)"
                );
            }
        }
        let result = self.apply_local_publish(cmd.tokens);
        let _ = cmd.respond.send(result);
    }

    fn apply_local_publish(&mut self, tokens: Vec<Token>) -> Result<usize, String> {
        let mut applied = 0usize;
        for token in tokens {
            self.apply_one_local(token)?;
            applied += 1;
        }
        Ok(applied)
    }

    fn apply_one_local(&mut self, token: Token) -> Result<(), String> {
        if let Err(e) = token.validate() {
            return Err(format!("token validation failed: {e}"));
        }
        // **C-3**: authoritative publisher-capability gate — identical to
        // the inbound gossip path. A policy attestation whose issuer lacks
        // the matching `dds:policy-publisher-*` capability is refused here
        // so we never gossip a token our own peers would reject at ingest.
        // **F1 (2026-09-07 security review)**: same self-issuance rule as
        // the gossip and sync gates, for tokens published through the
        // local API.
        if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
            return Err(format!(
                "user-auth attestation '{}' is not self-issued (iss '{}' != sub '{}')",
                token.payload.jti, token.payload.iss, token.payload.sub
            ));
        }
        if !publisher_capability_ok(&token, &self.trust_graph, &self.trusted_roots) {
            return Err(format!(
                "issuer '{}' lacks the required publisher capability for body_type {:?}",
                token.payload.iss, token.payload.body_type
            ));
        }
        // Add to the shared trust graph. A duplicate JTI means the token is
        // already present (idempotent re-publish) — not an error.
        {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            if let Err(e) = g.add_token(token.clone()) {
                // Match the typed variant, not its Display text: a duplicate
                // JTI means the token is already present (idempotent
                // re-publish) and is not an error.
                if !matches!(&e, dds_core::trust::TrustError::DuplicateJti(_)) {
                    return Err(format!("trust graph rejected token: {e}"));
                }
            }
        }
        let token_bytes = token.to_cbor().map_err(|e| format!("token encode: {e}"))?;
        if let Err(e) = self.store.put_token(&token) {
            error!("local publish: store put_token error: {e}");
        }
        // Graph accepted the token — fold any dds:admin promotion or
        // demotion into the swarm task's trusted_roots copy.
        self.reconcile_roots_after_token(&token);
        let op = synthetic_op_for_token(&token);
        let op_id = op.id.clone();
        let op_for_cache = op.clone();
        match self.dag.insert(op) {
            Ok(true) => {
                self.cache_sync_payload(&op_id, &op_for_cache, &token_bytes);
                if let Err(e) = self.store.put_operation(&op_for_cache) {
                    warn!("local publish: put_operation store error: {e}");
                }
                // Stamp the audit chain only on a novel op — a duplicate
                // (DAG returned false) is not a state change, mirroring
                // `ingest_operation`.
                self.emit_audit_from_ingest(
                    accepted_action_for(&token.payload.kind),
                    token_bytes.clone(),
                    None,
                );
            }
            Ok(false) => {} // already in the DAG (idempotent)
            Err(e) => warn!("local publish: DAG insert failed: {e}"),
        }
        // Gossip the (op, token) pair on the Operations topic so peers
        // ingest it exactly as if it had originated remotely.
        let mut op_bytes = Vec::new();
        ciborium::into_writer(&op_for_cache, &mut op_bytes)
            .map_err(|e| format!("op encode: {e}"))?;
        let msg = GossipMessage::DirectoryOp {
            op_bytes,
            token_bytes,
        };
        let topic = self.topics.operations.to_ident_topic();
        self.publish_gossip_op(topic, msg)?;
        info!(
            jti = %token.payload.jti,
            issuer = %token.payload.iss,
            body_type = ?token.payload.body_type,
            "local publish: applied + gossiped token"
        );
        Ok(())
    }

    /// **M-1 / M-2 downgrade guard (security review)**. When
    /// `NetworkConfig::allow_legacy_v1_tokens` is false, drop any
    /// inbound token in the legacy v=1 envelope. Persisted v1 state
    /// already in the local store keeps verifying — only fresh ingest
    /// from peers is gated.
    fn legacy_token_refused(&self, token: &Token, source: &str) -> bool {
        if token.wire_version() == TOKEN_WIRE_V1 && !self.config.network.allow_legacy_v1_tokens {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                source,
                "dropping legacy v1 token (allow_legacy_v1_tokens=false)"
            );
            true
        } else {
            false
        }
    }

    /// **M-5 (pre-prod review 2026-07-24)** — run the authoritative
    /// trusted-root reconcile against the shared trust graph.
    ///
    /// [`Self::reconcile_roots_after_token`] handles the *token-driven*
    /// transitions (a fresh `Vouch` promotes, a `Revoke` demotes), but
    /// nothing was expiry-driven: every `dds:admin` vouch carries a
    /// finite 1-year expiry, and when one simply lapsed the swarm task
    /// kept treating the subject — and everyone that subject vouched for
    /// — as a fully authoritative trust root until the process
    /// restarted. `LocalService` got this right; the swarm's ingest gate
    /// did not, so expiry-based de-authorization silently failed on the
    /// path that actually gates C-3 publisher capability.
    ///
    /// Called from the periodic guard tick. Shares its implementation
    /// with `LocalService::reconcile_trusted_roots`
    /// ([`crate::service::reconcile_roots_against_graph`]) so the two
    /// copies cannot drift again. In-memory only — durable persistence
    /// of `trusted_roots` stays owned by the `LocalService` side, since
    /// two writers to node.toml would race.
    ///
    /// Returns `true` when the root set changed.
    fn reconcile_roots_by_expiry(&mut self) -> bool {
        let g = match self.trust_graph.read() {
            Ok(g) => g,
            Err(e) => {
                warn!(error = %e, "M-5: trust_graph poisoned — skipping expiry reconcile");
                return false;
            }
        };
        let changed = crate::service::reconcile_roots_against_graph(
            &g,
            &mut self.trusted_roots,
            &mut self.promoted_roots,
            self.config.bootstrap_admin_urn.as_deref(),
        );
        drop(g);
        if changed {
            info!(
                roots = self.trusted_roots.len(),
                "M-5: swarm trusted_roots reconciled against vouch expiry"
            );
        }
        changed
    }

    /// Take over the roots the local API arrived at when it loaded the
    /// store. It saw approvals that had run out before they were removed.
    pub fn adopt_roots(&mut self, roots: BTreeSet<String>, promoted: BTreeSet<String>) {
        self.trusted_roots = roots;
        self.trusted_roots
            .extend(self.config.bootstrap_admin_urn.clone());
        self.promoted_roots = promoted;
    }

    /// **M-5 test hook.** Drive the expiry-aware reconcile directly.
    #[doc(hidden)]
    pub fn reconcile_roots_by_expiry_for_tests(&mut self) -> bool {
        self.reconcile_roots_by_expiry()
    }

    /// **M-5 test hook.** Seed the swarm task's `trusted_roots` copy,
    /// standing in for config anchoring or a prior in-memory promotion.
    #[doc(hidden)]
    pub fn seed_trusted_root_for_tests(&mut self, urn: String) {
        self.trusted_roots.insert(urn);
    }

    /// Track replicated admin promotion/demotion in the swarm task's
    /// own `trusted_roots` copy (which gates C-3 publisher-capability
    /// checks). In-memory only: durable persistence of `trusted_roots`
    /// is owned by `LocalService::reconcile_trusted_roots`, which runs
    /// the same rules against the shared graph on the API side — two
    /// writers to node.toml would race.
    ///
    /// Called with every token the trust graph ACCEPTED (gossip ingest,
    /// anti-entropy sync, and local publish), so the H-1/duplicate
    /// gates already ran.
    ///
    /// **M-5**: this handles only the token-driven edges. Expiry-driven
    /// demotion rides [`Self::reconcile_roots_by_expiry`] on the guard
    /// tick, because a vouch lapsing produces no token to react to.
    fn reconcile_roots_after_token(&mut self, token: &Token) {
        let admin_purpose = dds_core::token::purpose::ADMIN;
        // **R1** — a vouch that anchors its subject refunds the
        // fresh-identity charge for it: real onboarding stops counting the
        // moment someone with a chain to a root signs for the identity.
        if token.payload.kind == TokenKind::Vouch {
            if let Some(sub) = token.payload.vch_iss.as_deref() {
                let anchored = self
                    .trust_graph
                    .read()
                    .map(|g| g.has_effective_vouch(sub, &self.trusted_roots))
                    .unwrap_or(false);
                if anchored {
                    self.identity_ledger.anchored(sub);
                }
            }
        }
        // **Third review round (2026-10-17).** Every root change on the
        // token path goes through the shared `reconcile_roots_against_graph`,
        // run on the root set as it stands before the change. The Vouch
        // branch used to insert the vouch's `sub` whenever its issuer was a
        // root, without consulting the graph: a sync responder could order a
        // batch `[revoke(V), V]` so the revocation found no root to demote
        // and the already-revoked V then promoted its subject, and a vouch
        // whose `sub` differed from its `vch_iss` promoted an identity the
        // shared rule (keyed on `vch_iss`) could never demote. Burns did not
        // update the swarm copy at all until the next guard tick. The gates
        // below only skip tokens that cannot change the root set.
        let relevant = match token.payload.kind {
            TokenKind::Vouch => {
                token.payload.purpose.as_deref() == Some(admin_purpose)
                    && self.trusted_roots.contains(&token.payload.iss)
            }
            TokenKind::Revoke => token.payload.revokes.as_deref().is_some_and(|target_jti| {
                let g = self.trust_graph.read().expect("trust_graph poisoned");
                g.vouch_by_jti(target_jti).is_some_and(|v| {
                    v.payload.purpose.as_deref() == Some(admin_purpose)
                        && self.trusted_roots.contains(&v.payload.iss)
                })
            }),
            TokenKind::Burn => self.trusted_roots.contains(&token.payload.iss),
            TokenKind::Attest => false,
        };
        if !relevant {
            return;
        }
        let before = self.trusted_roots.len();
        let changed = {
            let g = self.trust_graph.read().expect("trust_graph poisoned");
            crate::service::reconcile_roots_against_graph(
                &g,
                &mut self.trusted_roots,
                &mut self.promoted_roots,
                self.config.bootstrap_admin_urn.as_deref(),
            )
        };
        if changed {
            info!(
                jti = %token.payload.jti,
                kind = ?token.payload.kind,
                roots_before = before,
                roots_after = self.trusted_roots.len(),
                "ingest: trusted_roots reconciled (in-memory)"
            );
        }
    }

    fn ingest_operation(
        &mut self,
        op_bytes: &[u8],
        token_bytes: &[u8],
        origin: Option<PeerId>,
    ) -> IngestOutcome {
        // Bounded depth: op_bytes are peer-supplied. Security review I-6.
        let op: dds_core::crdt::causal_dag::Operation =
            match dds_core::cbor_bounded::from_reader(op_bytes) {
                Ok(op) => op,
                Err(e) => {
                    error!("op deserialize: {e}");
                    return IngestOutcome::RejectedTerminal;
                }
            };
        let token = match Token::from_cbor(token_bytes) {
            Ok(t) => t,
            Err(e) => {
                error!("token deserialize: {e}");
                return IngestOutcome::RejectedTerminal;
            }
        };
        if self.legacy_token_refused(&token, "gossip-op") {
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some("legacy-v1-refused".to_string()),
            );
            return IngestOutcome::RejectedPolicy;
        }
        if let Err(e) = token.validate() {
            warn!("token validation failed: {e}");
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some(format!("validation-failed: {e}")),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **Third review round (2026-10-17).** A token dated more than the
        // clock-skew tolerance into the future is refused on every path:
        // its issuer chooses `iat`, and a far-future one would keep the
        // identity from ever looking stale or reaching its pruning age.
        if !iat_not_from_future(token.payload.iat) {
            warn!(
                jti = %token.payload.jti,
                iat = token.payload.iat,
                "rejecting inbound token: iat is in the future"
            );
            crate::telemetry::record_gossip_messages_dropped("future_iat");
            return IngestOutcome::RejectedTerminal;
        }
        // **Single-node review 2026-10-13 — op/token binding.** The op
        // must be the canonical operation for this token (see
        // `dds_net::sync::validate_op_binding`). Checked before the trust
        // graph so an attacker-chosen op id is never persisted or relayed.
        if let Err(e) = dds_net::sync::validate_op_binding(&op, &token) {
            warn!(
                jti = %token.payload.jti,
                op_id = %op.id,
                "rejecting inbound token: {e}"
            );
            crate::telemetry::record_gossip_messages_dropped("op_binding");
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some(format!("op-binding: {e}")),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **C-3 (security review)**: before admitting the token to the
        // trust graph, reject attestations that embed a policy or
        // software document whose issuer lacks the matching publisher
        // capability. Filtering only at serve time (see
        // `LocalService::list_applicable_*`) still admitted the rogue
        // token into the graph, letting it propagate to peers whose
        // filters or agents might be older/patched differently.
        // Ingest-side reject is the authoritative gate.
        // **F1 (2026-09-07 security review)**: a user-auth attestation
        // whose issuer is not its subject is a forged credential mapping:
        // whoever signed it could authenticate as `sub` with their own
        // authenticator. Legitimate enrollments are always self-issued.
        // Refuse at ingest so the token never enters the trust graph or
        // the store; the sync pre-filter applies the same rule.
        if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                subject = %token.payload.sub,
                "rejecting inbound token: user-auth attestation is not self-issued (iss != sub)"
            );
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some("user-auth-attestation-not-self-issued".to_string()),
            );
            return IngestOutcome::RejectedTerminal;
        }
        if !publisher_capability_ok(&token, &self.trust_graph, &self.trusted_roots) {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                body_type = ?token.payload.body_type,
                "rejecting inbound token: issuer lacks the required publisher capability"
            );
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some("publisher-capability-missing".to_string()),
            );
            return IngestOutcome::RejectedPolicy;
        }
        // **SC-5 Phase B.1 follow-on**: same authoritative-ingest-gate
        // pattern as C-3, but for `SoftwareAssignment::publisher_identity`.
        // A malformed publisher_identity (empty Authenticode subject,
        // wrong-shape Team ID, etc.) would silently match nothing on
        // the downstream agent — observationally identical to "no
        // publisher pinning". Drop at ingest so the rogue token never
        // enters the trust graph and never propagates to peers.
        if !software_publisher_identity_ok(&token) {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                body_type = ?token.payload.body_type,
                "rejecting inbound token: malformed SoftwareAssignment.publisher_identity"
            );
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some("publisher-identity-invalid".to_string()),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **Follow-up review (2026-10-13), finding 1** — a token whose JTI
        // this node has seen revoked is never re-admitted, even after the
        // pruner removed the original: the revocation outlives the token.
        if self.jti_revoked(&token.payload.jti) {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                "rejecting inbound token: its JTI was revoked on this node"
            );
            crate::telemetry::record_gossip_messages_dropped("revoked_jti");
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some("revoked-jti".to_string()),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **R1 (single-node review 2026-10-13)** — a token older than the
        // unanchored-identity TTL from an issuer no vouch claims is what
        // the pruner just removed, or never-vouched material a lagging
        // peer is re-gossiping; refuse it so pruned identities stay gone.
        if self.stale_unanchored(&token, &BTreeSet::new()) {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                iat = token.payload.iat,
                "rejecting inbound token: older than the unanchored-identity TTL and unvouched"
            );
            crate::telemetry::record_gossip_messages_dropped("stale_unanchored");
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some("stale-unanchored".to_string()),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **R1** — fresh-identity budget, charged to the signed publisher.
        if let Some(source) = origin {
            if let Err(refusal) = self.charge_fresh_identity(&source, &token, token_bytes.len()) {
                self.quarantine_identity_flood(source, refusal, &token, token_bytes);
                return IngestOutcome::RejectedTerminal;
            }
        }
        let graph_err = {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            let refused = g.add_token(token.clone()).err();
            if matches!(&refused, Some(dds_core::trust::TrustError::DuplicateJti(_)))
                && g.holds_token(&token)
            {
                // It came by sync before. Nothing was refused, so there is
                // nothing to warn about and nothing to audit.
                debug!(jti = %token.payload.jti, "token is known already");
                return IngestOutcome::Duplicate;
            }
            refused
        };
        if let Some(e) = graph_err {
            warn!("trust graph rejected token: {e}");
            let outcome = if matches!(e, dds_core::trust::TrustError::DuplicateJti(_)) {
                IngestOutcome::Duplicate
            } else {
                IngestOutcome::RejectedTerminal
            };
            self.emit_audit_from_ingest(
                rejected_action_for(&token.payload.kind),
                token_bytes.to_vec(),
                Some(format!("trust-graph-rejected: {e}")),
            );
            return outcome;
        }
        if let Err(e) = self.store.put_token(&token) {
            error!("store error: {e}");
        }
        // Graph accepted the token — fold any dds:admin promotion or
        // demotion into the swarm task's trusted_roots copy.
        self.reconcile_roots_after_token(&token);
        let op_id = op.id.clone();
        let op_for_cache = op.clone();
        match self.dag.insert(op) {
            Ok(true) => {
                info!(jti = %token.payload.jti, "ingested new operation");
                self.cache_sync_payload(&op_id, &op_for_cache, token_bytes);
                if let Err(e) = self.store.put_operation(&op_for_cache) {
                    warn!("put_operation store error: {e}");
                }
                // Z-3 Phase A.1: stamp the chain only on novel ops; a
                // duplicate token (DAG returned false) is not a state
                // change so we don't log it as one.
                self.emit_audit_from_ingest(
                    accepted_action_for(&token.payload.kind),
                    token_bytes.to_vec(),
                    None,
                );
                // Phase D.2 + D.3 + D.6: gate rollout evaluation behind K-of-M
                // quorum. Tokens are always stored and propagated; only the
                // apply step is held until K distinct self-update-publisher
                // holders have signed the same document content.
                if token.payload.body_type.as_deref()
                    == Some(dds_domain::body_types::DDS_SELF_UPDATE)
                {
                    self.check_self_update_quorum_and_maybe_apply(&token);
                }
                IngestOutcome::Accepted
            }
            Ok(false) => IngestOutcome::Duplicate,
            Err(e) => {
                warn!("DAG insert failed: {e}");
                IngestOutcome::Accepted
            }
        }
    }

    /// Phase D.3 + D.4 — evaluate the rollout policy for a `DdsSelfUpdateDocument`
    /// token and act on the decision. Called by
    /// [`Self::check_self_update_quorum_and_maybe_apply`] only after K-of-M
    /// quorum is satisfied (Phase D.2). When the decision is `ApplyNow`, spawns
    /// a Tokio task that downloads, verifies, and installs the artifact via
    /// [`crate::self_update::apply_update`] (Phase D.4). All other decisions
    /// are logged only.
    fn evaluate_self_update_rollout(&self, payload: &dds_core::token::TokenPayload) {
        use dds_domain::{DomainDocument, RolloutDecision};
        if !self.config.self_update_apply {
            info!(
                jti = %payload.jti,
                "self-update available, apply disabled by config (self_update_apply=false)"
            );
            return;
        }
        match dds_domain::DdsSelfUpdateDocument::extract(payload) {
            Ok(Some(doc)) => {
                let peer_bytes = self.peer_id.to_bytes();
                let current_version = installed_semver();
                let decision = doc.evaluate(&peer_bytes, &payload.jti, current_version.as_ref());
                match decision {
                    RolloutDecision::ApplyNow => {
                        let jti = payload.jti.clone();
                        let version_str = format!(
                            "{}.{}.{}",
                            doc.version.major, doc.version.minor, doc.version.patch
                        );
                        info!(
                            jti = %jti,
                            version = %version_str,
                            "self-update: ApplyNow — spawning Phase D.4 apply task"
                        );
                        tokio::spawn(crate::self_update::apply_update(doc, jti));
                    }
                    RolloutDecision::WaitForCanary {
                        promote_to_full_after_secs,
                    } => info!(
                        jti = %payload.jti,
                        wait_secs = promote_to_full_after_secs,
                        "self-update: not in canary cohort, waiting for canary soak"
                    ),
                    RolloutDecision::Halted => info!(
                        jti = %payload.jti,
                        "self-update: rollout halted by policy"
                    ),
                    RolloutDecision::Skipped => info!(
                        jti = %payload.jti,
                        "self-update: installed version not in allow_versions list, skipping"
                    ),
                    RolloutDecision::StepUpgradeRequired => warn!(
                        jti = %payload.jti,
                        "self-update: step-upgrade required, installed version predates min_supported_from"
                    ),
                    RolloutDecision::RollbackRefused => warn!(
                        jti = %payload.jti,
                        installed = ?installed_semver(),
                        "self-update: REFUSED — manifest version is older than installed (anti-rollback, AUDIT C1)"
                    ),
                }
            }
            Ok(None) => {
                warn!(jti = %payload.jti, "self-update: token body_type mismatch, skipping rollout evaluation");
            }
            Err(e) => {
                warn!(jti = %payload.jti, err = %e, "self-update: failed to parse DdsSelfUpdateDocument");
            }
        }
    }

    /// Phase D.2 — K-of-M multi-sig quorum check for `DdsSelfUpdateDocument`.
    ///
    /// The token has already been admitted to the trust graph and the store
    /// (propagation is unconditional). This method accumulates distinct
    /// `dds:dds-self-update-publisher` signers for the same document content
    /// and fires [`Self::evaluate_self_update_rollout`] only when K distinct
    /// signers have been seen, where K = max(2, ⌈M/2⌉) and M is the count of
    /// self-update publishers currently in the trust graph.
    fn check_self_update_quorum_and_maybe_apply(&mut self, token: &Token) {
        use dds_core::token::purpose;

        // Phase D.2 hardening: a token only counts toward the K-of-M quorum if
        // it passes the same crypto gates `TrustGraph::add_token` enforces on
        // the gossip path (shape + signature + issuer-URN↔key binding). The
        // anti-entropy sync path reaches here without that guarantee (see
        // `self_update_token_quorum_eligible`), so verify before accumulating —
        // otherwise an admitted non-publisher peer could manufacture quorum
        // from K payloads bearing real publisher URNs it holds no keys for.
        if let Err(e) = self_update_token_quorum_eligible(token) {
            warn!(
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                err = %e,
                "self-update: token failed verification — refusing to count toward quorum"
            );
            return;
        }

        // AUDIT-2026-06-11 C1 (defense-in-depth): drop stale self-update tokens
        // before they accumulate toward quorum, so a year-old (still-signed)
        // manifest cannot be replayed into an apply. The version-monotonicity
        // gate in `DdsSelfUpdateDocument::evaluate` is the primary control.
        if !self_update_within_replay_window(token.payload.iat) {
            warn!(
                jti = %token.payload.jti,
                iat = token.payload.iat,
                "self-update: token iat outside replay window — not counting toward quorum (AUDIT C1)"
            );
            return;
        }

        // AUDIT-2026-06-11 #31: bound the pending multi-sig accumulator. Entries
        // are only removed when quorum is reached, so an admitted peer could
        // otherwise exhaust memory by sending many distinct self-update
        // documents that each gather K-1 signatures and never resolve. Once the
        // cap is hit, new distinct documents are not tracked until an existing
        // accumulator entry clears.
        const MAX_PENDING_SELF_UPDATES: usize = 64;
        let content_hash = self_update_content_hash(token);
        if !self.pending_self_updates.contains_key(&content_hash)
            && self.pending_self_updates.len() >= MAX_PENDING_SELF_UPDATES
        {
            warn!(
                jti = %token.payload.jti,
                cap = MAX_PENDING_SELF_UPDATES,
                "self-update: pending accumulator at capacity — not tracking new document (AUDIT #31)"
            );
            return;
        }
        let signers = self.pending_self_updates.entry(content_hash).or_default();
        signers.insert(token.payload.iss.clone());
        let signer_count = signers.len();

        let m = self
            .trust_graph
            .read()
            .map(|g| g.count_purpose_holders(purpose::SELF_UPDATE_PUBLISHER, &self.trusted_roots))
            .unwrap_or(0);
        let k = self_update_quorum_k(m);

        if signer_count >= k {
            // Remove the accumulator entry so additional stragglers don't
            // re-fire evaluate_self_update_rollout for the same content.
            self.pending_self_updates.remove(&content_hash);

            // Phase D.5: if this document carries a Halt policy, drain every
            // other pending accumulator entry. Without this, a non-halted
            // document that already has K-1 signers could collect one more
            // signature after the halt lands and bypass the halt order.
            let halt = is_self_update_halt(&token.payload);
            if halt && !self.pending_self_updates.is_empty() {
                warn!(
                    jti = %token.payload.jti,
                    drained = self.pending_self_updates.len(),
                    "self-update: Halt quorum reached — clearing all pending update accumulators (D.5)"
                );
                self.pending_self_updates.clear();
            }

            info!(
                jti = %token.payload.jti,
                signer_count,
                quorum_k = k,
                publisher_count = m,
                is_halt = halt,
                "self-update: quorum reached — evaluating rollout"
            );
            self.evaluate_self_update_rollout(&token.payload);
        } else {
            info!(
                jti = %token.payload.jti,
                signer_count,
                quorum_k = k,
                publisher_count = m,
                "self-update: pending quorum (have {signer_count}/{k} signatures)"
            );
        }
    }

    /// Insert an op + its backing token bytes into the sync payload cache
    /// so the anti-entropy responder can serve it back to peers without
    /// reconstructing the (op, token) pair from scratch. Called from both
    /// the gossip ingest path and the sync-applied path. Pub so that the
    /// local publish path (HTTP handler, tests) can seed the cache for
    /// ops that originate here and never travel inbound via gossip.
    pub fn cache_sync_payload(&mut self, op_id: &str, op: &Operation, token_bytes: &[u8]) {
        let mut op_bytes = Vec::new();
        if ciborium::into_writer(op, &mut op_bytes).is_err() {
            return;
        }
        if token_bytes.len() > SYNC_MAX_TOKEN_BYTES || op_bytes.len() > SYNC_MAX_OP_BYTES {
            warn!(
                op_id,
                token_bytes = token_bytes.len(),
                "record too large to reach other nodes by sync"
            );
        }
        // M-5: enforce a hard cap with FIFO eviction so the cache can't
        // grow unbounded under steady-state op traffic. Eviction is by
        // insertion age (see `SyncPayloadCache`), never by key order.
        while self.sync_payloads.len() >= SYNC_PAYLOAD_CACHE_CAP
            && !self.sync_payloads.contains_key(op_id)
        {
            self.sync_payloads.evict_oldest();
        }
        self.sync_payloads.insert(
            op_id.to_string(),
            SyncPayload {
                op_bytes,
                token_bytes: token_bytes.to_vec(),
            },
        );
    }

    /// Seed the in-memory [`CausalDag`] and sync-payload cache from
    /// operations persisted to `self.store` in prior runs. Called once
    /// on startup so a restarted node can answer sync requests immediately
    /// rather than waiting for peers to push gossip.
    ///
    /// No-op when the store has no operations (first-time start).
    /// Failures to load individual operations or their backing tokens are
    /// logged and skipped; the trust graph is already populated via
    /// `LocalService::rehydrate_from_store` so these are non-fatal.
    /// Sweep expired tokens from the trust graph and retire them from the
    /// store, the DAG and the sync cache, together with the revocations
    /// that named them. Returns how many expired tokens were swept.
    ///
    /// **Third review round (2026-10-17).** The sweep used to remove an
    /// expired token from the graph and only mark it revoked in the store.
    /// Its bytes and operation stayed in the store and the sync cache and
    /// were served on every anti-entropy round, but no receiving node can
    /// merge an expired token (`Token::validate` refuses it) or a
    /// revocation whose target it does not hold, and the requester keeps
    /// not knowing their op ids. Responses are served oldest first and
    /// capped, so a backlog of expired tokens — ordinary session vouches,
    /// or short-lived tokens an attacker mints on purpose — could fill
    /// every response to a fresh or lagging node and stall its catch-up
    /// for good. The revoked mark stays, so the JTI is still refused.
    fn expire_and_retire(&mut self) -> usize {
        let (expired, revocations) = {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            let expired = g.sweep_expired();
            let mut revocations = Vec::new();
            for jti in &expired {
                revocations.extend(g.revocation_token_jtis(jti));
                g.forget_revocation_tokens(jti);
            }
            (expired, revocations)
        };
        for jti in &expired {
            let _ = self.store.revoke(jti);
            self.retire_payload(jti);
        }
        for jti in &revocations {
            self.retire_payload(jti);
        }
        if !expired.is_empty() {
            info!(
                count = expired.len(),
                revocations = revocations.len(),
                "swept and retired expired tokens"
            );
        }
        expired.len()
    }

    /// **Test hook** — run one expiry tick's sweep-and-retire now.
    #[doc(hidden)]
    pub fn expire_and_retire_for_tests(&mut self) -> usize {
        self.expire_and_retire()
    }

    /// Remove a token's bytes and its canonical operation from the store,
    /// the DAG and the sync cache, so this node stops serving it. The
    /// store's revoked mark, if any, is separate and stays.
    fn retire_payload(&mut self, jti: &str) {
        crate::expiry::delete_token_and_op(&mut self.store, jti);
        let op_id = dds_net::sync::canonical_op_id(jti);
        self.dag.remove(&op_id);
        self.sync_payloads.remove(&op_id);
    }

    /// Whether a stored token can no longer be merged by any peer: its IDs
    /// are refused (an older version stored it), it is expired, or it is a
    /// revocation whose target is no longer in the
    /// store (pruned or retired) or is itself expired. Such tokens are
    /// retired at startup instead of being seeded into the DAG and the
    /// sync cache (third review round, 2026-10-17). Store I/O errors
    /// other than "not found" never count as dead.
    fn stored_token_is_dead(&self, token: &Token, now: u64) -> bool {
        let expired = |t: &Token| t.payload.exp.is_some_and(|exp| now > exp);
        if expired(token) || token.payload.check_ids().is_err() {
            return true;
        }
        if token.payload.kind != TokenKind::Revoke {
            return false;
        }
        let Some(target) = token.payload.revokes.as_deref() else {
            return false;
        };
        match self.store.get_token(target) {
            Ok(t) => expired(&t),
            Err(dds_store::traits::StoreError::NotFound(_)) => true,
            Err(_) => false,
        }
    }

    pub fn seed_dag_from_store(&mut self) {
        let ids = match self.store.operation_ids() {
            Ok(ids) => ids,
            Err(e) => {
                warn!("seed_dag_from_store: operation_ids: {e}");
                return;
            }
        };
        if ids.is_empty() {
            return;
        }

        // Load each operation and its backing token bytes.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut dead: Vec<(String, bool)> = Vec::new();
        let mut pending: Vec<Operation> = Vec::with_capacity(ids.len());
        // With the time each token was issued, and its kind.
        let mut cache_pairs: Vec<((u64, u8), Operation, Vec<u8>)> = Vec::with_capacity(ids.len());
        for id in &ids {
            let op = match self.store.get_operation(id) {
                Ok(op) => op,
                Err(e) => {
                    warn!("seed_dag_from_store: get_operation {id}: {e}");
                    continue;
                }
            };
            // Op IDs follow the "op-{jti}" convention; extract jti for
            // the token lookup.
            let jti = op.id.strip_prefix("op-").unwrap_or(&op.id);
            let (issued, token_bytes) = match self.store.get_token(jti) {
                Ok(t) => {
                    // Third review round (2026-10-17): never seed what no
                    // peer can merge; retire it below instead.
                    if now > 0 && self.stored_token_is_dead(&t, now) {
                        let expired = t.payload.exp.is_some_and(|exp| now > exp);
                        dead.push((jti.to_string(), expired));
                        continue;
                    }
                    let kind = match t.payload.kind {
                        TokenKind::Burn => 0,
                        TokenKind::Attest => 1,
                        TokenKind::Vouch => 2,
                        TokenKind::Revoke => 3,
                    };
                    match t.to_cbor() {
                        Ok(b) => ((t.payload.iat, kind), b),
                        Err(e) => {
                            warn!("seed_dag_from_store: token to_cbor for {id}: {e}");
                            continue;
                        }
                    }
                }
                // `LocalService` names it in the log.
                Err(e) => {
                    debug!("seed_dag_from_store: get_token for {id}: {e}");
                    continue;
                }
            };
            cache_pairs.push((issued, op.clone(), token_bytes));
            pending.push(op);
        }

        // Insert in topological order (iterative pass with progress
        // tracking). Current protocol uses deps=[] for all ops so
        // this converges in one pass; the loop handles any future
        // ops that embed real dependency edges.
        let mut progress = true;
        while progress && !pending.is_empty() {
            progress = false;
            let mut remaining = Vec::new();
            for op in pending {
                let deps_satisfied = op.deps.iter().all(|d| self.dag.get(d).is_some());
                if deps_satisfied {
                    match self.dag.insert(op) {
                        Ok(_) => progress = true,
                        Err(e) => warn!("seed_dag_from_store: dag insert: {e}"),
                    }
                } else {
                    remaining.push(op);
                }
            }
            pending = remaining;
        }
        if !pending.is_empty() {
            warn!(
                skipped = pending.len(),
                "seed_dag_from_store: ops with unresolvable deps skipped"
            );
        }

        // Rebuild the sync-payload cache from the loaded (op, token) pairs.
        // The store lists them by name; answers are served in cache order, and
        // a peer takes a record more easily after those it depends on. Not when
        // they do not all fit: the order then also says which are dropped, and
        // that is left as it was.
        if cache_pairs.len() <= SYNC_PAYLOAD_CACHE_CAP {
            cache_pairs.sort_by_key(|(issued, ..)| *issued);
        } else {
            warn!(
                records = cache_pairs.len(),
                served = SYNC_PAYLOAD_CACHE_CAP,
                "more records than this node serves to peers: a new member may not get them all"
            );
        }
        for (_, op, token_bytes) in cache_pairs {
            let id = op.id.clone();
            self.cache_sync_payload(&id, &op, &token_bytes);
        }

        // Retire what was left behind by builds that kept expired tokens
        // and orphaned revocations in the store (third review round).
        if !dead.is_empty() {
            for (jti, expired) in &dead {
                if *expired {
                    let _ = self.store.revoke(jti);
                }
                crate::expiry::delete_token_and_op(&mut self.store, jti);
            }
            info!(
                retired = dead.len(),
                "seed_dag_from_store: retired expired tokens and orphaned revocations"
            );
        }

        // **Divergence repair.** Older builds' anti-entropy path stored
        // the token but never persisted its operation, so a token that
        // arrived via sync had no entry in `operation_ids` — the DAG
        // rebuild above missed it while the trust graph (rehydrated from
        // tokens) held it, and the node re-requested that op every
        // anti-entropy round forever (err_count=1 loop). Reconcile here
        // from LOCAL trusted store state only: for every stored token
        // whose canonical `op-<jti>` is absent from the DAG, synthesize
        // + insert + persist it. This uses no peer input and never runs
        // the R5 self-update quorum path, so it cannot re-credit a
        // self-update. Current builds also persist sync-accepted ops, so
        // this is a one-time heal for state left by prior versions.
        self.reconcile_missing_operations();

        info!(seeded = self.dag.len(), "seeded DAG from operation store");
    }

    /// Take note of the stored tokens [`LocalService`] could not read. Their
    /// operations are forgotten, so that the next sync with a machine that
    /// has them brings them again; the rows stay for a version that can
    /// read them. Until they are readable no identity is pruned: a missing
    /// approval would make people look like nobody ever approved them.
    ///
    /// [`LocalService`]: crate::service::LocalService
    pub fn set_unreadable_records<'a>(&mut self, jtis: impl IntoIterator<Item = &'a str>) {
        self.unreadable_records = jtis.into_iter().map(String::from).collect();
        for jti in &self.unreadable_records {
            let op_id = dds_net::sync::canonical_op_id(jti);
            self.dag.remove(&op_id);
            self.sync_payloads.remove(&op_id);
        }
    }

    fn has_unreadable_records(&self) -> bool {
        let g = self.trust_graph.read().expect("trust_graph poisoned");
        self.unreadable_records
            .iter()
            .any(|jti| crate::service::is_unreadable(&self.store, &g, jti))
    }

    /// Ensure every stored token has its canonical `op-<jti>` operation
    /// materialized in the DAG and persisted. See the call site in
    /// [`Self::seed_dag_from_store`] for the divergence this repairs.
    fn reconcile_missing_operations(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let jtis = match self.store.list_tokens(None) {
            Ok(j) => j,
            Err(e) => {
                warn!("reconcile_missing_operations: list_tokens: {e}");
                return;
            }
        };
        let mut repaired = 0usize;
        for jti in jtis {
            let op_id = format!("op-{jti}");
            if self.dag.get(&op_id).is_some() {
                continue;
            }
            let token = match self.store.get_token(&jti) {
                Ok(t) => t,
                Err(e) => {
                    debug!("reconcile_missing_operations: get_token {jti}: {e}");
                    continue;
                }
            };
            if now > 0 && self.stored_token_is_dead(&token, now) {
                if token.payload.exp.is_some_and(|exp| now > exp) {
                    let _ = self.store.revoke(&jti);
                }
                crate::expiry::delete_token_and_op(&mut self.store, &jti);
                continue;
            }
            let op = synthetic_op_for_token(&token);
            let token_bytes = match token.to_cbor() {
                Ok(b) => b,
                Err(e) => {
                    warn!("reconcile_missing_operations: to_cbor {jti}: {e}");
                    continue;
                }
            };
            match self.dag.insert(op.clone()) {
                Ok(true) => {
                    if let Err(e) = self.store.put_operation(&op) {
                        warn!("reconcile_missing_operations: put_operation {op_id}: {e}");
                    }
                    self.cache_sync_payload(&op_id, &op, &token_bytes);
                    repaired += 1;
                }
                Ok(false) => {}
                Err(e) => warn!("reconcile_missing_operations: dag insert {op_id}: {e}"),
            }
        }
        if repaired > 0 {
            info!(
                repaired,
                "reconciled stored tokens whose operation was missing from the DAG \
                 (older-build sync divergence)"
            );
        }
    }

    fn ingest_revocation(&mut self, token_bytes: &[u8], origin: Option<PeerId>) -> IngestOutcome {
        let token = match Token::from_cbor(token_bytes) {
            Ok(t) => t,
            Err(e) => {
                error!("revoke token deserialize: {e}");
                return IngestOutcome::RejectedTerminal;
            }
        };
        // **Third review round (2026-10-17).** Only revocations belong on
        // this topic. Any other kind sent here used to reach the trust
        // graph, the store and the sync cache without the ops-topic gates
        // (F1 self-issued user-auth, C-3 publisher capability, SC-5,
        // op binding, the revoked-JTI and stale-unanchored refusals).
        if token.payload.kind != TokenKind::Revoke {
            warn!(
                jti = %token.payload.jti,
                kind = ?token.payload.kind,
                "rejecting non-revocation token on the revocations topic"
            );
            crate::telemetry::record_gossip_messages_dropped("wrong_kind");
            return IngestOutcome::RejectedTerminal;
        }
        if self.legacy_token_refused(&token, "gossip-revocation") {
            self.emit_audit_from_ingest(
                "revoke.rejected",
                token_bytes.to_vec(),
                Some("legacy-v1-refused".to_string()),
            );
            return IngestOutcome::RejectedPolicy;
        }
        if let Err(e) = token.validate() {
            warn!("revocation validation failed: {e}");
            self.emit_audit_from_ingest(
                "revoke.rejected",
                token_bytes.to_vec(),
                Some(format!("validation-failed: {e}")),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **M-9 (security review)**: reject replays of old revocations.
        // A revocation's `iat` must be within REVOCATION_REPLAY_WINDOW_SECS
        // of the local wall clock. Without this gate an attacker could
        // record any old revocation and replay it indefinitely, which
        // pollutes the audit log and can cause a revoked-but-not-yet-
        // expired token to re-enter the revoked set at an inconvenient
        // time.
        if !revocation_within_replay_window(token.payload.iat) {
            warn!(
                jti = %token.payload.jti,
                iat = token.payload.iat,
                "rejecting revocation: iat is outside the replay-tolerance window"
            );
            self.emit_audit_from_ingest(
                "revoke.rejected",
                token_bytes.to_vec(),
                Some("iat-outside-replay-window".to_string()),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **Third review round (2026-10-17)** — a revocation this node
        // already stored, or one for a target that is already revoked, is
        // a duplicate: nothing is stored, relayed or audited again and no
        // epoch rotation is scheduled. The graph accepts a re-delivered
        // revocation without complaint, so without this every replay
        // (re-signed under a new gossip message id, or re-wrapped in a new
        // enc-v3 envelope) redid all of it mesh-wide.
        let redundant = self.store.has_token(&token.payload.jti)
            || token.payload.revokes.as_deref().is_some_and(|target| {
                self.trust_graph
                    .read()
                    .map(|g| g.has_revocation_record(target))
                    .unwrap_or(false)
            });
        if redundant {
            debug!(jti = %token.payload.jti, "duplicate revocation ignored");
            crate::telemetry::record_gossip_messages_dropped("duplicate_revocation");
            return IngestOutcome::Duplicate;
        }
        // **Follow-up review (2026-10-13, second round), finding 1** — the
        // same per-publisher accounting as `ingest_operation` and
        // `ingest_burn`, before anything is persisted. Without it the
        // revocations topic was a quota-free channel: a publisher that had
        // exhausted its unanchored-token quota kept storing revocations
        // (each one a new token, op and sync-cache entry) and was never
        // quarantined. Revocations from roots and anchored issuers stay
        // free, so offboarding is never throttled.
        if let Some(source) = origin {
            if let Err(refusal) = self.charge_fresh_identity(&source, &token, token_bytes.len()) {
                self.quarantine_identity_flood(source, refusal, &token, token_bytes);
                return IngestOutcome::RejectedTerminal;
            }
        }
        let graph_err = {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            g.add_token(token.clone()).err()
        };
        if let Some(e) = graph_err {
            warn!("trust graph rejected revocation: {e}");
            self.emit_audit_from_ingest(
                "revoke.rejected",
                token_bytes.to_vec(),
                Some(format!("trust-graph-rejected: {e}")),
            );
            return IngestOutcome::RejectedTerminal;
        }
        if let Err(e) = self.store.put_token(&token) {
            error!("store error: {e}");
        }
        if let Some(ref target) = token.payload.revokes {
            if let Err(e) = self.store.revoke(target) {
                error!("store revoke error: {e}");
            }
            info!(target_jti = %target, "revocation applied");
        }
        // Z-3 Phase A.1: revocation accepted — record on local chain.
        self.emit_audit_from_ingest("revoke", token_bytes.to_vec(), None);
        // A dds:admin vouch revoked on this topic demotes (and cascades)
        // on the swarm's root copy right away, as on the ops topic and the
        // sync path, instead of waiting for the next guard tick.
        self.reconcile_roots_after_token(&token);
        // Seed the sync-payload cache so a peer that reconnects (or
        // joins fresh) AFTER this revoke landed via gossip can still
        // pull it from us via the request_response sync protocol.
        // Without this, only the originating publisher could relay the
        // revoke — every other node that learned about it via gossip
        // would silently fail to forward it on sync, so a partitioned
        // peer's catch-up depended on the original publisher being
        // reachable. Mirrors the `cache_sync_payload` call in
        // `ingest_operation`.
        let op = synthetic_op_for_token(&token);
        self.cache_sync_payload(&op.id, &op, token_bytes);
        if let Err(e) = self.store.put_operation(&op) {
            warn!("put_operation (revocation) store error: {e}");
        }

        // **Z-1 Phase B.9** — revocation-triggered epoch rotation with
        // jitter (§4.6, §6.1). Set a deferred sleep so the `run()` loop
        // fires `rotate_and_fan_out("revocation")` after a random
        // 0..REVOCATION_ROTATION_JITTER_SECS delay. Only set if there
        // isn't already a pending revocation rotation (deduplicate rapid
        // successive revocations — the single rotation is enough).
        if self.pending_revocation_rotation.is_none() {
            let jitter_secs = rand::Rng::gen_range(
                &mut rand::rngs::OsRng,
                0u64..REVOCATION_ROTATION_JITTER_SECS,
            );
            debug!(
                jitter_secs,
                "Phase B.9: scheduling jittered epoch rotation after revocation"
            );
            self.pending_revocation_rotation =
                Some(std::time::Instant::now() + std::time::Duration::from_secs(jitter_secs));
        }
        IngestOutcome::Accepted
    }

    fn ingest_burn(&mut self, token_bytes: &[u8], origin: Option<PeerId>) -> IngestOutcome {
        let token = match Token::from_cbor(token_bytes) {
            Ok(t) => t,
            Err(e) => {
                error!("burn token deserialize: {e}");
                return IngestOutcome::RejectedTerminal;
            }
        };
        // **Third review round (2026-10-17).** Only burns belong on this
        // topic; see the matching check in `ingest_revocation`.
        if token.payload.kind != TokenKind::Burn {
            warn!(
                jti = %token.payload.jti,
                kind = ?token.payload.kind,
                "rejecting non-burn token on the burns topic"
            );
            crate::telemetry::record_gossip_messages_dropped("wrong_kind");
            return IngestOutcome::RejectedTerminal;
        }
        if self.legacy_token_refused(&token, "gossip-burn") {
            self.emit_audit_from_ingest(
                "burn.rejected",
                token_bytes.to_vec(),
                Some("legacy-v1-refused".to_string()),
            );
            return IngestOutcome::RejectedPolicy;
        }
        if let Err(e) = token.validate() {
            warn!("burn validation failed: {e}");
            self.emit_audit_from_ingest(
                "burn.rejected",
                token_bytes.to_vec(),
                Some(format!("validation-failed: {e}")),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // M-9: same replay window applies to burn tokens.
        if !revocation_within_replay_window(token.payload.iat) {
            warn!(
                jti = %token.payload.jti,
                iat = token.payload.iat,
                "rejecting burn: iat is outside the replay-tolerance window"
            );
            self.emit_audit_from_ingest(
                "burn.rejected",
                token_bytes.to_vec(),
                Some("iat-outside-replay-window".to_string()),
            );
            return IngestOutcome::RejectedTerminal;
        }
        // **R1** — a burn of an identity nobody has seen is a fresh
        // identity too (it grows the burned set forever); charge it.
        if let Some(source) = origin {
            if let Err(refusal) = self.charge_fresh_identity(&source, &token, token_bytes.len()) {
                self.quarantine_identity_flood(source, refusal, &token, token_bytes);
                return IngestOutcome::RejectedTerminal;
            }
        }
        let graph_err = {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            g.add_token(token.clone()).err()
        };
        if let Some(e) = graph_err {
            warn!("trust graph rejected burn: {e}");
            let outcome = if matches!(e, dds_core::trust::TrustError::DuplicateJti(_)) {
                IngestOutcome::Duplicate
            } else {
                IngestOutcome::RejectedTerminal
            };
            self.emit_audit_from_ingest(
                "burn.rejected",
                token_bytes.to_vec(),
                Some(format!("trust-graph-rejected: {e}")),
            );
            return outcome;
        }
        if let Err(e) = self.store.put_token(&token) {
            error!("store error: {e}");
        }
        if let Err(e) = self.store.burn(&token.payload.iss) {
            error!("store burn error: {e}");
        }
        info!(urn = %token.payload.iss, "identity burned");
        // Z-3 Phase A.1: burn accepted — record on local chain.
        self.emit_audit_from_ingest("burn", token_bytes.to_vec(), None);
        // See comment in `ingest_revocation`: cache the burn so a
        // reconnecting peer can sync it from us, not just from the
        // original publisher.
        let op = synthetic_op_for_token(&token);
        self.cache_sync_payload(&op.id, &op, token_bytes);
        if let Err(e) = self.store.put_operation(&op) {
            warn!("put_operation (burn) store error: {e}");
        }
        // Third review round: a burned root (and what it promoted) leaves
        // the swarm's root set now, not at the next guard tick.
        self.reconcile_roots_after_token(&token);
        IngestOutcome::Accepted
    }

    // ---------- R1: identity flood + unanchored-identity pruning ----------

    /// Whether `peer` is currently quarantined for an identity flood.
    /// Expired entries are dropped on the way.
    fn is_identity_flood_quarantined(&mut self, peer: &PeerId, now: Instant) -> bool {
        match self.identity_flood_quarantine.get(peer).copied() {
            Some(until) if now < until => true,
            Some(_) => {
                self.identity_flood_quarantine.remove(peer);
                false
            }
            None => false,
        }
    }

    /// Charge `source` for `token` (`token_len` bytes on the wire):
    ///
    /// - every token from an **unanchored** issuer counts against the
    ///   per-source token and byte quotas (follow-up review 2026-10-13,
    ///   finding 3 — identity counting alone let a known throw-away
    ///   identity publish without limit and postpone its own pruning);
    /// - an issuer this node has never seen a token from counts against
    ///   the fresh-identity budget; one that already holds an effective
    ///   vouch counts only toward the hard cap.
    ///
    /// Trusted roots and anchored issuers are free of the volume quota:
    /// someone with a chain to a root signs for them, so they are
    /// accountable through revocation.
    fn charge_fresh_identity(
        &mut self,
        source: &PeerId,
        token: &Token,
        token_len: usize,
    ) -> Result<(), Refusal> {
        if self.identity_ledger.limits().disabled() {
            return Ok(());
        }
        let iss = token.payload.iss.as_str();
        if self.trusted_roots.contains(iss) {
            return Ok(());
        }
        let (known, anchored) = {
            let g = self.trust_graph.read().expect("trust_graph poisoned");
            (
                g.knows_issuer(iss),
                g.has_effective_vouch(iss, &self.trusted_roots),
            )
        };
        let now = Instant::now();
        if !anchored {
            self.identity_ledger.charge_token(source, token_len, now)?;
        }
        if known
            || !matches!(
                token.payload.kind,
                TokenKind::Attest | TokenKind::Vouch | TokenKind::Burn
            )
        {
            return Ok(());
        }
        self.identity_ledger.charge(source, iss, anchored, now)
    }

    /// **Follow-up review (2026-10-13), finding 1** — whether `jti` was
    /// revoked on this node at any time, even if the target token has
    /// since been pruned. The trust graph keeps revocation records across
    /// a prune and the store keeps its revoked mark across
    /// `delete_token`; either is enough to refuse a replayed copy.
    fn jti_revoked(&self, jti: &str) -> bool {
        let in_graph = self
            .trust_graph
            .read()
            .map(|g| g.has_revocation_record(jti))
            .unwrap_or(false);
        in_graph || self.store.is_revoked(jti)
    }

    /// A gossip publisher blew the fresh-identity budget: quarantine it
    /// for the rest of the window, drop its live connection, and leave an
    /// audit entry naming it so an operator can revoke its admission.
    fn quarantine_identity_flood(
        &mut self,
        source: PeerId,
        refusal: Refusal,
        token: &Token,
        token_bytes: &[u8],
    ) {
        let now = Instant::now();
        let newly = self
            .identity_flood_quarantine
            .insert(source, now + IDENTITY_FLOOD_QUARANTINE)
            .is_none();
        crate::telemetry::record_gossip_messages_dropped("identity_flood");
        if self.end_admission(&source) || self.swarm.is_connected(&source) {
            let _ = self.swarm.disconnect_peer_id(source);
            self.unadmitted_since.remove(&source);
            self.refresh_peer_count_gauges();
        }
        if newly {
            warn!(
                peer = %source,
                ?refusal,
                introduced = self.identity_ledger.total(&source),
                jti = %token.payload.jti,
                issuer = %token.payload.iss,
                "R1: identity flood — publisher quarantined for 24 h; to remove it from the \
                 domain run `dds-node revoke-admission --peer-id {source}`"
            );
            self.emit_audit_from_ingest(
                "peer.identity-flood",
                token_bytes.to_vec(),
                Some(format!("{refusal:?} source={source}")),
            );
        }
    }

    /// **R1** — whether `token` is older than the unanchored-identity TTL
    /// and comes from an issuer that no vouch in the graph (or in
    /// `batch_vouched`, the subjects vouched in the same sync batch)
    /// claims. Only prunable token kinds are judged (see
    /// [`crate::expiry::is_prunable_token`]); trusted roots are exempt.
    fn stale_unanchored(&self, token: &Token, batch_vouched: &BTreeSet<String>) -> bool {
        let ttl_days = self.config.unanchored_identity_ttl_days;
        if ttl_days == 0 || !crate::expiry::is_prunable_token(token) {
            return false;
        }
        let iss = token.payload.iss.as_str();
        if self.trusted_roots.contains(iss) || batch_vouched.contains(iss) {
            return false;
        }
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => return false,
        };
        if now <= token.payload.iat.saturating_add(ttl_days * 86_400) {
            return false;
        }
        let g = self.trust_graph.read().expect("trust_graph poisoned");
        !g.has_any_vouch_for(iss)
    }

    /// **R1** — the identity gates for an anti-entropy batch from `peer`:
    /// drop tokens that are stale-unanchored (vouches in the same batch
    /// count as anchoring) and fresh identities beyond the responder's
    /// budget. A responder over budget is *throttled*, never quarantined:
    /// it may be an honest node relaying what it accepted before the
    /// flood was caught, and anti-entropy from it keeps working for
    /// everything that is not a fresh identity.
    fn apply_identity_gates(
        &mut self,
        peer: PeerId,
        payloads: Vec<SyncPayload>,
    ) -> Vec<SyncPayload> {
        let mut batch_vouched: BTreeSet<String> = BTreeSet::new();
        let mut decoded: Vec<(SyncPayload, Option<Token>)> = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let token = Token::from_cbor(&payload.token_bytes).ok();
            if let Some(t) = token.as_ref() {
                if t.payload.kind == TokenKind::Vouch {
                    if let Some(sub) = t.payload.vch_iss.as_deref() {
                        batch_vouched.insert(sub.to_string());
                    }
                }
            }
            decoded.push((payload, token));
        }
        let mut kept = Vec::with_capacity(decoded.len());
        let mut revoked = 0usize;
        let mut stale = 0usize;
        let mut flooded = 0usize;
        for (payload, token) in decoded {
            let Some(token) = token else {
                kept.push(payload); // apply surfaces the decode error
                continue;
            };
            if self.jti_revoked(&token.payload.jti) {
                revoked += 1;
                crate::telemetry::record_sync_payloads_rejected("revoked_jti");
                continue;
            }
            if self.stale_unanchored(&token, &batch_vouched) {
                stale += 1;
                crate::telemetry::record_sync_payloads_rejected("stale_unanchored");
                continue;
            }
            if self
                .charge_fresh_identity(&peer, &token, payload.token_bytes.len())
                .is_err()
            {
                flooded += 1;
                crate::telemetry::record_sync_payloads_rejected("identity_flood");
                continue;
            }
            kept.push(payload);
        }
        if revoked > 0 {
            debug!(%peer, revoked, "sync: dropped tokens whose JTI this node has seen revoked");
        }
        if stale > 0 {
            debug!(%peer, stale, "sync: dropped stale unvouched tokens (unanchored-identity TTL)");
        }
        if flooded > 0 {
            let (tokens, bytes) = self.identity_ledger.volume(&peer);
            warn!(
                %peer,
                dropped = flooded,
                introduced = self.identity_ledger.total(&peer),
                unanchored_tokens = tokens,
                unanchored_bytes = bytes,
                "R1: responder over the fresh-identity / unanchored-token budget — further \
                 unanchored material from it is dropped until its window resets (not \
                 disconnected: it may be relaying a flood it accepted earlier). If this peer \
                 is the origin, run `dds-node revoke-admission --peer-id {peer}`"
            );
        }
        kept
    }

    /// **R1** — run one unanchored-identity prune pass against the shared
    /// graph and the store, then drop the pruned ops from the in-memory
    /// DAG and the sync cache. Trusted roots, the bootstrap admin and
    /// this node's own identity are protected.
    fn prune_unanchored_identities(&mut self) -> crate::expiry::PruneStats {
        let ttl_days = self.config.unanchored_identity_ttl_days;
        if ttl_days == 0 {
            return crate::expiry::PruneStats::default();
        }
        self.last_unanchored_prune = Instant::now();
        if self.has_unreadable_records() {
            debug!("no unanchored-identity prune while stored records cannot be read");
            return crate::expiry::PruneStats::default();
        }
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(e) => {
                warn!("system clock error, skipping unanchored-identity prune: {e}");
                return crate::expiry::PruneStats::default();
            }
        };
        let mut protected: BTreeSet<String> = BTreeSet::new();
        if let Some(urn) = self.config.bootstrap_admin_urn.as_ref() {
            protected.insert(urn.clone());
        }
        if let Some(id) = self.node_identity.as_ref() {
            protected.insert(id.id.to_urn());
        }
        let stats = {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            crate::expiry::prune_unanchored_once(
                &mut g,
                &mut self.store,
                &self.trusted_roots,
                &protected,
                now,
                ttl_days * 86_400,
            )
        };
        for jti in stats
            .pruned_jtis
            .iter()
            .chain(stats.retired_revocation_jtis.iter())
        {
            let op_id = dds_net::sync::canonical_op_id(jti);
            self.dag.remove(&op_id);
            self.sync_payloads.remove(&op_id);
        }
        if stats.identities_pruned > 0 {
            info!(
                identities = stats.identities_pruned,
                tokens = stats.pruned_jtis.len(),
                ttl_days,
                "R1: pruned unanchored identities"
            );
            self.emit_audit_from_ingest(
                "identity.pruned",
                Vec::new(),
                Some(format!(
                    "identities={} tokens={} ttl_days={ttl_days}",
                    stats.identities_pruned,
                    stats.pruned_jtis.len()
                )),
            );
            self.refresh_peer_count_gauges();
        }
        stats
    }

    /// **R1 test hook** — run the prune pass now, ignoring the hourly cadence.
    #[doc(hidden)]
    pub fn prune_unanchored_identities_for_tests(&mut self) -> crate::expiry::PruneStats {
        self.prune_unanchored_identities()
    }

    /// **R1 test hook** — whether `peer` is quarantined for an identity flood.
    #[doc(hidden)]
    pub fn identity_flood_quarantined_for_tests(&mut self, peer: &PeerId) -> bool {
        self.is_identity_flood_quarantined(peer, Instant::now())
    }

    fn ingest_audit(&mut self, entry_bytes: &[u8]) -> bool {
        if !self.config.domain.audit_log_enabled {
            return false;
        }
        // Bounded depth: entry_bytes are peer-supplied via gossip. Security review I-6.
        let entry = match dds_core::cbor_bounded::from_reader::<dds_core::audit::AuditLogEntry, _>(
            entry_bytes,
        ) {
            Ok(e) => e,
            Err(e) => {
                warn!("audit entry deserialize failed: {e}");
                return false;
            }
        };
        // **M-21 (security review)**: verify the entry's `node_signature`
        // and that `node_urn` cryptographically binds to `node_public_key`
        // before appending. The previous path appended any deserializable
        // entry from any peer, letting a malicious peer poison the
        // compliance trail with forged actions.
        if let Err(e) = entry.verify() {
            warn!(
                node = %entry.node_urn,
                action = %entry.action,
                error = %e,
                "rejecting forged or malformed audit entry"
            );
            return false;
        }
        // **L-12 (security review)**: the store now enforces
        // `entry.prev_hash == local_chain_head()`. Inbound gossip
        // entries carry the SOURCE node's chain linkage which will
        // not match our local chain — log the rejection as an
        // integrity event rather than silently accepting it. When
        // audit-log gossip becomes a live feature it will need a
        // wrapper entry: we stamp a LOCAL `AuditLogEntry` whose
        // `action` encodes "observed inbound" and whose `token_bytes`
        // carry the original — future work.
        if let Err(e) = self.store.append_audit_entry(&entry) {
            warn!(
                node = %entry.node_urn,
                action = %entry.action,
                error = %e,
                "audit entry refused by store (likely chain mismatch from gossip)"
            );
            return false;
        }
        info!(action = %entry.action, node = %entry.node_urn, "audit log entry appended");
        true
    }

    /// **L-12 (security review)**: emit a locally-chained audit
    /// entry for an action this node just performed. Reads the
    /// current chain head from the store, stamps `prev_hash`, signs
    /// with `signing_key`, and appends. Returns the appended entry
    /// so the caller can gossip it if they choose.
    ///
    /// This is the ONE public path production code should use when
    /// generating audit entries — it guarantees the chain property
    /// holds at append time.
    pub fn emit_local_audit(
        &mut self,
        action: impl Into<String>,
        token_bytes: Vec<u8>,
        node_urn: impl Into<String>,
        signing_key: &ed25519_dalek::SigningKey,
        timestamp: u64,
    ) -> Result<dds_core::audit::AuditLogEntry, String> {
        self.emit_local_audit_with_reason(
            action,
            token_bytes,
            node_urn,
            signing_key,
            timestamp,
            None,
        )
    }

    /// Phase A.2 (observability-plan.md): chained-emit with an
    /// optional `reason` covering rejection paths. Older callers stay
    /// on [`Self::emit_local_audit`] for the success-only shape.
    pub fn emit_local_audit_with_reason(
        &mut self,
        action: impl Into<String>,
        token_bytes: Vec<u8>,
        node_urn: impl Into<String>,
        signing_key: &ed25519_dalek::SigningKey,
        timestamp: u64,
        reason: Option<String>,
    ) -> Result<dds_core::audit::AuditLogEntry, String> {
        let prev_hash = self
            .store
            .audit_chain_head()
            .map_err(|e| format!("chain head: {e}"))?
            .unwrap_or_default();
        let entry = dds_core::audit::AuditLogEntry::sign_ed25519_chained_with_reason(
            action,
            token_bytes,
            node_urn,
            signing_key,
            timestamp,
            prev_hash,
            reason,
        )
        .map_err(|e| format!("sign: {e}"))?;
        self.store
            .append_audit_entry(&entry)
            .map_err(|e| format!("append: {e}"))?;
        // observability-plan.md Phase C — bump
        // `dds_audit_entries_total{action=...}` after the chain
        // append succeeds. Mirrors the LocalService side of the
        // funnel (HTTP / admin emissions are funneled through
        // `LocalService::emit_local_audit`; gossip-ingest uses this
        // path).
        crate::telemetry::record_audit_entry(&entry.action);
        Ok(entry)
    }

    /// **Z-3 / Phase A.1 (observability-plan.md)**: emit an audit
    /// entry from a gossip-ingest path using the registered node
    /// identity. No-op when the identity has not been set (tests,
    /// fixture harnesses) so absence of audit never crashes the swarm
    /// event loop. Errors during emission are logged and swallowed —
    /// the inbound token has already been admitted to the trust graph
    /// by the time this is called.
    fn emit_audit_from_ingest(
        &mut self,
        action: &'static str,
        token_bytes: Vec<u8>,
        reason: Option<String>,
    ) {
        let (node_urn, signing_key) = match self.node_identity.as_ref() {
            Some(id) => (id.id.to_urn(), id.signing_key.clone()),
            None => return,
        };
        // **Third review round (2026-10-17).** A rejection is a record of
        // attacker-supplied bytes. Writing them in full, unthrottled, into
        // the local chain let an admitted peer fill the disk of every node
        // (policy rejections are relayed), so a rejection entry now records
        // the SHA-256 of the bytes and its length, and at most
        // `REJECTION_AUDIT_MAX_PER_WINDOW` rejections are recorded per
        // window; the rest are counted in telemetry.
        let rejection = action.ends_with(".rejected") || action == "peer.identity-flood";
        let (token_bytes, reason) = if rejection {
            let now = Instant::now();
            let (start, count) = &mut self.rejection_audit_window;
            if now.duration_since(*start) >= REJECTION_AUDIT_WINDOW {
                *start = now;
                *count = 0;
            }
            if *count >= REJECTION_AUDIT_MAX_PER_WINDOW {
                crate::telemetry::record_gossip_messages_dropped("rejection_audit_suppressed");
                return;
            }
            *count += 1;
            use sha2::Digest;
            let digest = sha2::Sha256::digest(&token_bytes).to_vec();
            let note = format!("token sha256 only, {} bytes", token_bytes.len());
            let reason = Some(match reason {
                Some(r) => format!("{r} [{note}]"),
                None => format!("[{note}]"),
            });
            (digest, reason)
        } else {
            (token_bytes, reason)
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Err(e) = self.emit_local_audit_with_reason(
            action,
            token_bytes,
            node_urn,
            &signing_key,
            now,
            reason,
        ) {
            warn!(action, error = %e, "audit: emit-from-ingest failed");
        }
    }

    // ---------- anti-entropy sync (B6) ----------

    /// Build the response to an inbound sync request: every cached
    /// payload whose op_id is *not* in the requester's `known_op_ids`.
    ///
    /// **H-11 (security review)**: capped at `SYNC_MAX_RESPONSE_ENTRIES`
    /// payloads or `SYNC_MAX_RESPONSE_BYTES` of serialized op + token
    /// bytes, whichever is reached first. The previous unbounded form
    /// let a peer with `known_op_ids: {}` force the responder to clone
    /// the entire `sync_payloads` cache into one message — combined
    /// with no LRU on the cache (M-5) this was an unbounded amplification
    /// attack. Now any peer must page through repeated requests; the
    /// `complete` flag tells them whether more remains.
    /// **Z-1 Phase B.8** — build a sync response, encrypting each payload
    /// under our epoch key when the domain advertises `enc-v3`.
    ///
    /// On non-`enc-v3` domains the response is plaintext (same behaviour as
    /// before B.8). On `enc-v3` domains each `SyncPayload` is CBOR-encoded
    /// then AEAD-encrypted under our current epoch key into a
    /// `SyncEnvelopeV3` blob; the `payloads` field is left empty and
    /// `enc_payloads` carries the ciphertext list so v2 requesters (which
    /// don't know `enc_payloads`) receive an empty `payloads` and do nothing
    /// — acceptable because they can't decrypt anyway (§4.7 mixed-fleet).
    fn build_sync_response(&self, req: &SyncRequest) -> SyncResponse {
        let encrypt = self
            .domain
            .has_capability(dds_domain::domain::CAPABILITY_ENC_V3);
        let mut payloads: Vec<SyncPayload> = Vec::new();
        let mut enc_payloads: Vec<Vec<u8>> = Vec::new();
        let mut wire_bytes: usize = 0;
        let mut complete = true;
        for (id, payload) in self.sync_payloads.iter_oldest_first() {
            if req.known_op_ids.contains(id.as_str()) {
                continue;
            }
            // The asker drops these however often they are sent.
            if !sync_entry_fits(payload) {
                continue;
            }
            if payloads.len() + enc_payloads.len() >= SYNC_MAX_RESPONSE_ENTRIES {
                complete = false;
                break;
            }
            let envelope = if encrypt {
                let Some(envelope) = self.seal_sync_payload(payload) else {
                    continue;
                };
                Some(envelope)
            } else {
                None
            };
            let size = match &envelope {
                Some(envelope) => sync_wire_len(envelope),
                None => sync_entry_wire_len(payload),
            };
            if wire_bytes + size > SYNC_MAX_WIRE_BYTES {
                complete = false;
                break;
            }
            wire_bytes += size;
            match envelope {
                Some(envelope) => enc_payloads.push(envelope),
                None => payloads.push(payload.clone()),
            }
        }
        SyncResponse {
            payloads,
            complete,
            enc_payloads,
        }
    }

    /// `payload` encrypted under our current epoch key, as it goes into
    /// `enc_payloads`.
    fn seal_sync_payload(&self, payload: &SyncPayload) -> Option<Vec<u8>> {
        let (epoch_id, epoch_key) = self.epoch_keys.my_current_epoch();
        let mut payload_cbor: Vec<u8> = Vec::new();
        if let Err(e) = ciborium::into_writer(payload, &mut payload_cbor) {
            warn!(error = %e, "B.8: sync payload CBOR encode failed — skipping entry");
            return None;
        }
        let (nonce, ciphertext) = match dds_core::crypto::epoch_key::encrypt_payload(
            &mut rand::rngs::OsRng,
            epoch_key,
            &payload_cbor,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = ?e, "B.8: sync payload AEAD encrypt failed — skipping entry");
                return None;
            }
        };
        let env = SyncEnvelopeV3 {
            responder: self.peer_id.to_string(),
            epoch_id,
            nonce,
            ciphertext,
        };
        match env.to_cbor() {
            Ok(blob) => Some(blob),
            Err(e) => {
                warn!(error = %e, "B.8: SyncEnvelopeV3 CBOR encode failed — skipping entry");
                None
            }
        }
    }

    fn build_sync_request(&self, peer: &PeerId) -> SyncRequest {
        let mut known_op_ids = self.dag.operation_ids();
        if let Some(refused) = self.sync_refused.get(peer) {
            known_op_ids.extend(refused.ids.iter().cloned());
        }
        if let Some(paging) = self.sync_paging.get(peer) {
            known_op_ids.extend(paging.passed.ids.iter().cloned());
        }
        SyncRequest {
            known_op_ids,
            // No version reads them, and with no dependencies between ops they
            // are all the ids again: half of the room a request has.
            heads: BTreeSet::new(),
        }
    }

    // ---------- replication probe (lifecycle wizards) ----------

    /// Launch a replication probe: ask up to [`PROBE_MAX_PEERS`]
    /// connected admitted peers whether they hold the probed JTIs, by
    /// sending each a [`SyncRequest`] that omits the corresponding
    /// synthetic op ids from `known_op_ids`. A peer that has a probed
    /// token offers its payload back; the offer is the confirmation.
    ///
    /// Responds immediately with an empty report when no admitted peer
    /// is connected — the caller distinguishes "no peer visible" from
    /// "peer denied" via `admitted_connected`.
    fn start_probe(&mut self, cmd: ProbeCommand) {
        let peers: Vec<PeerId> = self
            .swarm
            .connected_peers()
            .copied()
            .filter(|p| self.admitted_peers.contains(p))
            .collect();
        let admitted_connected = peers.len();
        if peers.is_empty() {
            let _ = cmd.respond.send(ProbeReport {
                admitted_connected: 0,
                results: Vec::new(),
            });
            return;
        }
        // Do NOT touch `sync_last_outbound` — probes must neither consume
        // nor reset the anti-entropy cooldown.
        let seq = self.probe_seq;
        self.probe_seq += 1;
        let peers: Vec<PeerId> = peers.into_iter().take(PROBE_MAX_PEERS).collect();
        debug!(seq, outstanding = peers.len(), targets = ?cmd.jtis, "replication probe launched");
        self.probes.insert(
            seq,
            ProbeAgg {
                targets: cmd.jtis,
                outstanding: peers.len(),
                results: Vec::new(),
                admitted_connected,
                respond: Some(cmd.respond),
                deadline: std::time::Instant::now() + PROBE_TIMEOUT,
            },
        );
        for peer in peers {
            self.probe_waiting.entry(peer).or_default().push(seq);
            self.send_waiting_probes(peer);
        }
    }

    /// Ask `peer` for what the probes waiting on it look for, unless a probe
    /// request to it is still unanswered.
    fn send_waiting_probes(&mut self, peer: PeerId) {
        if self.probe_pending.values().any(|(_, p)| *p == peer) {
            return;
        }
        let Some(waiting) = self.probe_waiting.remove(&peer) else {
            return;
        };
        // The request lists our operation ids: only for an admitted peer.
        if !self.admitted_peers.contains(&peer) {
            for seq in waiting {
                self.add_probe_result(
                    seq,
                    failed_probe_result(&peer, "connection closed".to_string()),
                );
            }
            return;
        }
        let mut seqs = Vec::new();
        let mut later = Vec::new();
        let mut target_op_ids: BTreeSet<String> = BTreeSet::new();
        for seq in waiting {
            let Some(agg) = self.probes.get(&seq) else {
                continue;
            };
            if !seqs.is_empty()
                && target_op_ids.len() + agg.targets.len() > PROBE_MAX_JTIS_PER_REQUEST
            {
                later.push(seq);
                continue;
            }
            target_op_ids.extend(agg.targets.iter().map(|jti| format!("op-{jti}")));
            seqs.push(seq);
        }
        if !later.is_empty() {
            self.probe_waiting.insert(peer, later);
        }
        if seqs.is_empty() {
            return;
        }
        // Advertise everything we have EXCEPT the probed ops.
        let mut req = self.build_sync_request(&peer);
        req.known_op_ids.retain(|id| !target_op_ids.contains(id));
        let req_id = self.swarm.behaviour_mut().sync.send_request(&peer, req);
        self.probe_pending.insert(req_id, (seqs, peer));
    }

    /// Record one peer's answer to one probe.
    fn add_probe_result(&mut self, seq: u64, result: PeerProbeResult) {
        if let Some(agg) = self.probes.get_mut(&seq) {
            agg.results.push(result);
            agg.outstanding = agg.outstanding.saturating_sub(1);
        }
        self.maybe_finish_probe(seq);
    }

    /// Consume a sync response that belongs to a pending probe.
    /// Deliberately does NOT feed the payloads through the anti-entropy
    /// apply path: we already hold every probed token, and re-applying
    /// would tick the B-1 duplicate-JTI replay counters on every wizard
    /// confirmation.
    fn handle_probe_response(
        &mut self,
        peer: PeerId,
        request_id: libp2p::request_response::OutboundRequestId,
        resp: SyncResponse,
    ) {
        let Some((seqs, _)) = self.probe_pending.remove(&request_id) else {
            return;
        };
        // **L-10**: clamp BEFORE reading `complete`. Truncation clears
        // the flag, and the probe's "definitively absent" verdict is
        // gated on it — reading `complete` first would let a peer that
        // over-sent claim a complete answer we only partly examined.
        let resp = truncate_sync_response(peer, resp);
        let complete = resp.complete;
        let (payloads, mut dropped) = self.decrypt_sync_payloads(peer, resp);
        let mut present: BTreeSet<String> = BTreeSet::new();
        for p in &payloads {
            let Ok(token) = Token::from_cbor(&p.token_bytes) else {
                continue;
            };
            // **L-7 (pre-prod review 2026-07-24)** — verify the token
            // before counting its `jti` as present.
            //
            // A `jti` is just a string field inside the payload. Without
            // this check an *admitted* peer could answer a probe with a
            // token it synthesised carrying the target `jti` and be
            // counted as holding replication it does not have. The
            // result drives an operator-facing confirmation display
            // (`GET /v1/replication/confirm`), not node state — the
            // payloads are deliberately not applied here — so the impact
            // is a misleading "replicated" verdict rather than a state
            // compromise. Still: a confirmation that can be lied to is
            // not a confirmation.
            //
            // `Token::validate()` checks the self-signature against the
            // embedded issuer key, so a forged `jti` requires actually
            // possessing a key that signs it. A token that fails is
            // counted as `dropped`, which makes the probe report
            // "inconclusive" rather than silently "absent".
            if let Err(e) = token.validate() {
                warn!(
                    %peer,
                    jti = %token.payload.jti,
                    error = %e,
                    "L-7: probe response carried an invalid token — not counting it as present"
                );
                dropped = dropped.saturating_add(1);
                continue;
            }
            present.insert(token.payload.jti.clone());
        }
        for seq in seqs {
            let Some(agg) = self.probes.get(&seq) else {
                continue;
            };
            let result = probe_result_from_response(
                &peer.to_string(),
                &agg.targets,
                &present,
                dropped,
                complete,
            );
            if let Some(err) = result.error.as_deref() {
                warn!(%peer, dropped, err, "replication probe: inconclusive peer response");
            }
            self.add_probe_result(seq, result);
        }
        self.send_waiting_probes(peer);
    }

    /// Record an outbound failure against a pending probe request.
    /// Returns `true` when the request id belonged to a probe.
    fn probe_note_failure(
        &mut self,
        request_id: libp2p::request_response::OutboundRequestId,
        peer: PeerId,
        error: String,
    ) -> bool {
        let Some((seqs, _)) = self.probe_pending.remove(&request_id) else {
            return false;
        };
        for seq in seqs {
            self.add_probe_result(seq, failed_probe_result(&peer, error.clone()));
        }
        self.send_waiting_probes(peer);
        true
    }

    /// Respond and drop a probe whose outstanding count reached zero.
    fn maybe_finish_probe(&mut self, seq: u64) {
        let done = self
            .probes
            .get(&seq)
            .map(|a| a.outstanding == 0)
            .unwrap_or(false);
        if !done {
            return;
        }
        if let Some(mut agg) = self.probes.remove(&seq) {
            if let Some(tx) = agg.respond.take() {
                let _ = tx.send(ProbeReport {
                    admitted_connected: agg.admitted_connected,
                    results: agg.results,
                });
            }
        }
    }

    /// Earliest give-up deadline across in-flight probes, for the
    /// `run()` loop's lazy sleep arm. `None` when no probe is pending.
    fn earliest_probe_deadline(&self) -> Option<std::time::Instant> {
        self.probes.values().map(|a| a.deadline).min()
    }

    /// Respond (with whatever arrived) for every probe past its
    /// deadline, marking still-outstanding peers as timed out.
    fn expire_probes(&mut self) {
        let now = std::time::Instant::now();
        let expired: Vec<u64> = self
            .probes
            .iter()
            .filter(|(_, a)| a.deadline <= now)
            .map(|(s, _)| *s)
            .collect();
        if expired.is_empty() {
            return;
        }
        let mut timed_out: Vec<(u64, PeerId)> = Vec::new();
        let mut give_up = |seqs: &mut Vec<u64>, peer: PeerId| {
            seqs.retain(|seq| {
                let late = expired.contains(seq);
                if late {
                    timed_out.push((*seq, peer));
                }
                !late
            });
            !seqs.is_empty()
        };
        // A request stays listed until libp2p is done with it: until then its
        // stream is open, and no further one is opened to that peer.
        for (seqs, peer) in self.probe_pending.values_mut() {
            give_up(seqs, *peer);
        }
        self.probe_waiting.retain(|peer, seqs| give_up(seqs, *peer));
        for seq in expired {
            if let Some(mut agg) = self.probes.remove(&seq) {
                for (_, peer) in timed_out.iter().filter(|(s, _)| *s == seq) {
                    agg.results
                        .push(failed_probe_result(peer, "timeout".to_string()));
                }
                if let Some(tx) = agg.respond.take() {
                    let _ = tx.send(ProbeReport {
                        admitted_connected: agg.admitted_connected,
                        results: agg.results,
                    });
                }
            }
        }
        let waiting: Vec<PeerId> = self.probe_waiting.keys().copied().collect();
        for peer in waiting {
            self.send_waiting_probes(peer);
        }
    }

    /// Send a sync request to a peer, respecting the per-peer cooldown.
    /// No-op if the peer was contacted within `SYNC_PER_PEER_COOLDOWN`, or
    /// is not admitted: the request lists our operation ids, and they contain
    /// names.
    fn try_sync_with(&mut self, peer: PeerId) {
        if !self.admitted_peers.contains(&peer) {
            return;
        }
        // It would fetch the page that is on its way a second time.
        if (self.sync_paging.get(&peer)).is_some_and(|paging| paging.next.is_some()) {
            return;
        }
        let now = Instant::now();
        if let Some(prev) = self.sync_last_outbound.get(&peer) {
            if now.duration_since(*prev) < SYNC_PER_PEER_COOLDOWN {
                return;
            }
        }
        let req = self.build_sync_request(&peer);
        let req_id = self.swarm.behaviour_mut().sync.send_request(&peer, req);
        self.sync_last_outbound.insert(peer, now);
        debug!(%peer, ?req_id, "sync: sent request");
    }

    /// Gossip is relayed to a peer only once a heartbeat has put it in the
    /// mesh, and its score kept it out until admission. Ask each newly
    /// admitted peer once more, after that heartbeat, for what passed in
    /// between.
    fn sync_catch_up_due(&mut self, now: Instant) {
        let due: Vec<PeerId> = self
            .sync_catch_up
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            // While a page is on its way no request goes out: try again later.
            if (self.sync_paging.get(&peer)).is_some_and(|paging| paging.next.is_some()) {
                continue;
            }
            self.sync_catch_up.remove(&peer);
            self.force_sync_with(peer);
        }
    }

    /// Send a sync request to a peer unconditionally, bypassing the
    /// per-peer cooldown. Intended for tests and for the HTTP layer when
    /// a fresh enrollment makes an immediate re-sync desirable.
    pub fn force_sync_with(&mut self, peer: PeerId) {
        self.sync_last_outbound.remove(&peer);
        self.try_sync_with(peer);
    }

    /// A key of `peer` was just installed. If an answer of theirs was dropped
    /// for want of it, ask again now. That happens when the answer overtakes
    /// the key: both are asked for at admission.
    fn sync_again_with_key(&mut self, peer: PeerId) {
        if self.sync_wants_key.remove(&peer) {
            self.force_sync_with(peer);
        }
    }

    /// **Z-1 Phase B.7 / PQ-B7-RECOVERY-1** — request the epoch key for
    /// `publisher_id` from the publisher itself (if currently admitted).
    ///
    /// Called from [`Self::handle_gossip_message`] when a
    /// `GossipEnvelopeV3` arrives for a publisher whose epoch key is not
    /// yet in the local cache (the `no_key` drop path). Sending a
    /// targeted `EpochKeyRequest` to the publisher triggers
    /// `build_epoch_key_response` on their side, which mints a fresh
    /// `EpochKeyRelease` encapsulated to our hybrid KEM pubkey.
    ///
    /// Respects a per-publisher cooldown (`EPOCH_KEY_REQUEST_COOLDOWN`)
    /// to avoid flooding the publisher on rapid successive drops before
    /// the first response arrives. If the publisher is not currently
    /// in `admitted_peers` the request is silently skipped — the next
    /// reconnect + re-admission will install the release via the H-12
    /// piggy-back path.
    fn try_epoch_key_request(&mut self, publisher_id: &str) {
        let now = Instant::now();
        if let Some(prev) = self.epoch_key_request_last.get(publisher_id) {
            if now.duration_since(*prev) < EPOCH_KEY_REQUEST_COOLDOWN {
                crate::telemetry::record_pq_release_request("cooldown");
                return;
            }
        }

        // Parse the publisher string into a PeerId to look up in
        // admitted_peers. If the publisher is not currently admitted
        // (offline / not yet handshaken), skip — the H-12 piggy-back
        // on the next reconnect will deliver the release.
        let publisher_peer_id: PeerId = match publisher_id.parse() {
            Ok(id) => id,
            Err(_) => {
                debug!(publisher = %publisher_id, "epoch-key request: malformed publisher PeerId — skipping");
                crate::telemetry::record_pq_release_request("malformed_peer_id");
                return;
            }
        };

        if !self.admitted_peers.contains(&publisher_peer_id) {
            debug!(
                publisher = %publisher_id,
                "epoch-key request: publisher not currently admitted — skipping"
            );
            crate::telemetry::record_pq_release_request("not_admitted");
            return;
        }

        let req = EpochKeyRequest {
            publishers: vec![publisher_id.to_string()],
            outbound_releases: vec![],
        };
        self.swarm
            .behaviour_mut()
            .epoch_keys
            .send_request(&publisher_peer_id, req);
        self.epoch_key_request_last
            .insert(publisher_id.to_string(), now);
        crate::telemetry::record_pq_release_request("sent");
        debug!(publisher = %publisher_id, "epoch-key request: sent late-join recovery request");
    }

    /// **PQ-DEFAULT-2 / B.5 follow-up** — deterministic bidirectional
    /// epoch-key establishment right after we admit a peer:
    ///
    /// - *push*: mint our current epoch-key release for the peer
    ///   (their freshly-cached cert supplies the KEM pubkey) and ship
    ///   it in `outbound_releases` (the B.9 rotation fan-out wire);
    /// - *pull*: list the peer in `publishers` when we don't hold a
    ///   release from them yet.
    ///
    /// This closes the mutual-first-contact race in the H-12
    /// piggy-back, where both responders answer before caching the
    /// requester's cert and ship empty releases: previously one (or
    /// both) directions stayed dark until a payload was dropped and
    /// the late-join recovery happened to fire. The request may be
    /// dropped by a peer that hasn't admitted us yet — harmless,
    /// because that peer sends its own exchange once it admits us, and
    /// a single surviving exchange establishes both directions.
    fn exchange_epoch_keys_after_admission(&mut self, peer: PeerId, got_release: bool) {
        let peer_str = peer.to_string();
        let outbound_releases = self.epoch_key_releases_for_admission_response(&peer);
        // An answer without a release means the peer had not admitted us
        // yet, and a key we hold from an earlier connection may be old. Its
        // own push can arrive before we admit it, so ask: one of the two
        // always gets through.
        let need_pull = !got_release || !self.epoch_keys.has_peer_release(&peer_str);
        if outbound_releases.is_empty() && !need_pull {
            return;
        }
        let publishers = if need_pull {
            vec![peer_str.clone()]
        } else {
            Vec::new()
        };
        self.send_epoch_keys(peer, publishers, outbound_releases);
        // Only stamp the pull cooldown when we actually asked for the
        // peer's key. A push-only exchange (need_pull == false) must not
        // arm the 30s cooldown, or a subsequent no-key drop's late-join
        // recovery (`try_epoch_key_request`) would be needlessly
        // suppressed. If this request is dropped (peer hasn't admitted
        // us yet), the epoch-keys OutboundFailure arm clears the stamp
        // so recovery can fire immediately.
        if need_pull {
            self.epoch_key_request_last.insert(peer_str, Instant::now());
        }
        debug!(
            %peer,
            pulled = need_pull,
            "post-admission epoch-key exchange sent"
        );
    }

    /// **Z-1 Phase B.9** — rotate the local epoch key and fan out new
    /// `EpochKeyRelease`s to every admitted peer that already holds a
    /// Phase-B hybrid KEM pubkey in its cached `AdmissionCert`. Bumps
    /// `dds_pq_rotation_total{reason}` and persists the updated store.
    ///
    /// `reason` should be one of `"time"`, `"revocation"`, or `"manual"`.
    /// Called from:
    /// - the `run()` loop's rotation-timer branch (`reason = "time"`)
    /// - the `run()` loop's revocation-jitter branch (`reason = "revocation"`)
    /// - the `POST /v1/pq/rotate` handler (`reason = "manual"`)
    pub fn rotate_and_fan_out(&mut self, reason: &str) {
        let new_epoch_id = self.epoch_keys.rotate_my_epoch(&mut rand::rngs::OsRng);
        if let Err(e) = self.epoch_keys.save(&self.epoch_keys_path) {
            warn!(error = %e, "Phase B.9: failed to persist epoch keys after rotation");
        }
        info!(
            epoch_id = new_epoch_id,
            reason, "Phase B.9: epoch key rotated"
        );
        crate::telemetry::record_pq_rotation(reason);
        crate::telemetry::record_pq_epoch_id(new_epoch_id);
        self.emit_epoch_key_releases_to_all_admitted_peers();
    }

    /// **Z-1 Phase B.9** — push the local node's current epoch key to
    /// every admitted peer that has a Phase-B hybrid KEM pubkey in its
    /// cached `AdmissionCert`.
    ///
    /// For each eligible peer, the publisher mints a fresh
    /// `EpochKeyRelease` encapsulated to the peer's KEM pubkey and sends
    /// it via `EpochKeyRequest { outbound_releases: [blob] }` so the
    /// receiver's `handle_epoch_keys_event` installs it via the normal
    /// B.5 receive pipeline. The request's `publishers` list is empty —
    /// the peer is not asked to reciprocate.
    ///
    /// Per §6.1 the fan-out is capped at `EPOCH_KEY_FANOUT_CONCURRENCY`
    /// concurrent sends; the remainder queue via libp2p's per-peer
    /// request-response backpressure. Only currently admitted + connected
    /// peers receive the push — peers that reconnect later will receive
    /// the release via the H-12 piggy-back path.
    fn emit_epoch_key_releases_to_all_admitted_peers(&mut self) {
        let my_peer_id_str = self.peer_id.to_string();
        let (epoch_id, epoch_key) = self.epoch_keys.my_current_epoch();
        let epoch_key = *epoch_key;
        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => {
                warn!("Phase B.9: clock error, skipping fan-out");
                return;
            }
        };
        const EPOCH_LIFETIME_SECS: u64 = 86_400;
        let expires_at = now_unix.saturating_add(EPOCH_LIFETIME_SECS);

        // Collect eligible (peer_id_str, kem_pk) pairs first to avoid
        // borrowing `self.peer_certs` while driving the swarm.
        let targets: Vec<(String, Vec<u8>)> = self
            .peer_certs
            .iter_kem_pubkeys()
            .map(|(peer_str, pk)| (peer_str.clone(), pk.clone()))
            .collect();

        let mut sent = 0usize;
        for (peer_str, kem_pk_bytes) in &targets {
            // Only push to currently admitted peers; offline peers get
            // the release via the H-12 piggy-back on next reconnect.
            let peer_id: PeerId = match peer_str.parse() {
                Ok(id) => id,
                Err(_) => continue,
            };
            if !self.admitted_peers.contains(&peer_id) {
                continue;
            }
            // Parse the recipient's KEM pubkey.
            let recipient_kem_pk = match dds_core::crypto::kem::HybridKemPublicKey::from_bytes(
                kem_pk_bytes,
            ) {
                Ok(pk) => pk,
                Err(_) => {
                    debug!(peer = %peer_str, "Phase B.9: malformed cached KEM pubkey, skipping fan-out");
                    continue;
                }
            };
            // Mint the per-recipient release.
            let release = match mint_epoch_key_release_for_recipient(
                &mut rand::rngs::OsRng,
                &my_peer_id_str,
                epoch_id,
                &epoch_key,
                peer_str,
                &recipient_kem_pk,
                now_unix,
                expires_at,
                self.p2p_signing_key.as_ref(),
            ) {
                Ok(r) => r,
                Err(reason) => {
                    debug!(peer = %peer_str, reason, "Phase B.9: mint failed, skipping fan-out");
                    continue;
                }
            };
            let blob = match release.to_cbor() {
                Ok(b) => b,
                Err(e) => {
                    debug!(peer = %peer_str, error = %e, "Phase B.9: CBOR-encode failed, skipping fan-out");
                    continue;
                }
            };
            // Push via EpochKeyRequest with empty publishers list and the
            // pre-minted release as an outbound blob. The responder will
            // install the release and reply with an empty response.
            self.send_epoch_keys(peer_id, Vec::new(), vec![blob]);
            sent += 1;
            if sent >= EPOCH_KEY_FANOUT_CONCURRENCY {
                debug!(
                    sent,
                    remaining = targets.len().saturating_sub(sent),
                    "Phase B.9: concurrency cap reached, deferring remaining fan-out to libp2p queue"
                );
                // libp2p request_response queues additional sends; just
                // break the explicit cap loop — the remaining sends still
                // happen, just queued via the behaviour's internal buffer.
                // Reset and continue so all targets get a release.
                sent = 0;
            }
        }
        debug!(
            peers = targets.len(),
            "Phase B.9: epoch-key fan-out complete"
        );
    }

    /// Apply an inbound sync response: merge into trust graph + DAG +
    /// store, and cache the payloads for future serving to other peers.
    ///
    /// **Z-1 Phase B.8** — when the response carries `enc_payloads`
    /// (non-empty), decrypt each `SyncEnvelopeV3` blob using the
    /// responder's cached epoch key before proceeding to the existing
    /// verification + merge pipeline. Plaintext `payloads` are used
    /// unchanged when `enc_payloads` is absent (non-`enc-v3` peers,
    /// mixed-fleet window per §4.7).
    fn handle_sync_response(
        &mut self,
        peer: PeerId,
        request_id: Option<libp2p::request_response::OutboundRequestId>,
        resp: SyncResponse,
    ) {
        // **L-10**: clamp BEFORE reading `complete` — see
        // `handle_probe_response`. A truncated response is not the whole
        // diff, so anti-entropy must keep pulling.
        let resp = truncate_sync_response(peer, resp);
        let complete = resp.complete;
        let full = is_full_page(&resp);
        let (resp_payloads, dropped) = self.decrypt_sync_payloads(peer, resp);
        let received = resp_payloads.len();
        let unseen = self.unseen_ops(&peer, &resp_payloads);

        // Shadow `resp` so the existing pipeline below is unchanged.
        let resp = SyncResponse {
            payloads: resp_payloads,
            complete,
            enc_payloads: Vec::new(),
        };
        self.apply_decrypted_sync_response(peer, resp);
        // Only a full page that we could read is followed up at once.
        let more = !complete && full && dropped == 0;
        self.continue_sync(peer, request_id, more, received, unseen);
    }

    /// The ops of `payloads` that are neither in our DAG nor already passed
    /// over in the paging with `peer`.
    fn unseen_ops(&self, peer: &PeerId, payloads: &[SyncPayload]) -> BTreeSet<String> {
        let passed = self.sync_paging.get(peer).map(|paging| &paging.passed.ids);
        payloads
            .iter()
            // Size before decoding; bounded depth: peer-supplied (I-6).
            .filter(|p| p.op_bytes.len() <= SYNC_MAX_OP_BYTES)
            .filter_map(|p| {
                dds_core::cbor_bounded::from_reader::<Operation, _>(p.op_bytes.as_slice()).ok()
            })
            .map(|op| op.id)
            .filter(|id| self.dag.get(id).is_none() && !passed.is_some_and(|ids| ids.contains(id)))
            .collect()
    }

    /// An answer that did not hold everything is followed by a request for
    /// the next page at once: up to 1.9.0 the rest came a page a minute.
    /// `more` says that the peer has more and that this answer was a full
    /// page. The next page is asked for only if it can differ from this one,
    /// and only so many entries are taken, so the paging ends whatever the
    /// peer sends.
    fn continue_sync(
        &mut self,
        peer: PeerId,
        request_id: Option<libp2p::request_response::OutboundRequestId>,
        more: bool,
        received: usize,
        unseen: BTreeSet<String>,
    ) {
        if !more && !self.sync_paging.contains_key(&peer) {
            return;
        }
        let paging = self.sync_paging.entry(peer).or_default();
        if request_id.is_some() && paging.next == request_id {
            paging.next = None;
        }
        paging.entries = paging.entries.saturating_add(received);
        // With nothing here that is new to us, the paging stops; the next
        // round takes it up again.
        let mut moved = false;
        if more {
            for id in unseen {
                moved |= self.dag.get(&id).is_some() || paging.passed.insert(id);
            }
        }
        if !moved
            || paging.entries > SYNC_PAGING_MAX_ENTRIES
            || paging.pages >= SYNC_PAGING_MAX_PAGES
        {
            // A request may still be out: its answer ends the paging.
            if paging.next.is_none() {
                self.sync_paging.remove(&peer);
            }
            return;
        }
        if paging.next.is_some() || !self.admitted_peers.contains(&peer) {
            return;
        }
        paging.pages += 1;
        let req = self.build_sync_request(&peer);
        let next = self.swarm.behaviour_mut().sync.send_request(&peer, req);
        self.sync_last_outbound.insert(peer, Instant::now());
        self.sync_paging.entry(peer).or_default().next = Some(next);
        debug!(%peer, "sync: asked for the next page");
    }

    /// Resolve a sync response's effective payload list. If
    /// `enc_payloads` is non-empty (enc-v3 domains) each envelope is
    /// AEAD-decrypted under the responder's cached epoch key; otherwise
    /// the plaintext `payloads` pass through. Shared by the anti-entropy
    /// pull path and the replication probe.
    ///
    /// Returns `(payloads, dropped)` where `dropped` counts encrypted
    /// entries that could not be decoded/decrypted (usually: we don't
    /// hold the responder's epoch key yet). The probe path uses the
    /// count to report "inconclusive" instead of a false "peer doesn't
    /// have it".
    fn decrypt_sync_payloads(
        &mut self,
        peer: PeerId,
        resp: SyncResponse,
    ) -> (Vec<SyncPayload>, usize) {
        // **L-10 (pre-prod review 2026-07-24)** — the payload-count cap
        // is applied by the two callers via `truncate_sync_response`,
        // *before* they snapshot `resp.complete`, because truncation has
        // to clear that flag. Belt-and-braces re-clamp here so a future
        // third caller cannot bypass the ceiling; it is a no-op for the
        // existing two.
        let resp = truncate_sync_response(peer, resp);

        if !resp.enc_payloads.is_empty() {
            let responder_str = peer.to_string();
            let total = resp.enc_payloads.len();
            let mut decrypted: Vec<SyncPayload> = Vec::with_capacity(resp.enc_payloads.len());
            for blob in &resp.enc_payloads {
                let env = match SyncEnvelopeV3::from_cbor(blob) {
                    Ok(e) => e,
                    Err(e) => {
                        warn!(%peer, error = %e, "B.8: SyncEnvelopeV3 CBOR decode failed — dropping entry");
                        crate::telemetry::record_pq_envelope_decrypt("aead_fail");
                        continue;
                    }
                };
                if env.responder != responder_str {
                    warn!(
                        %peer,
                        env_responder = %env.responder,
                        "B.8: SyncEnvelopeV3 responder mismatch — dropping entry"
                    );
                    crate::telemetry::record_pq_envelope_decrypt("aead_fail");
                    continue;
                }
                let epoch_key = match self.epoch_keys.peer_epoch_key(&env.responder, env.epoch_id) {
                    Some(k) => k,
                    None => {
                        warn!(
                            %peer,
                            epoch_id = env.epoch_id,
                            "B.8: no cached epoch key for sync responder — dropping entry"
                        );
                        crate::telemetry::record_pq_envelope_decrypt("no_key");
                        self.sync_wants_key.insert(peer);
                        self.try_epoch_key_request(&env.responder);
                        continue;
                    }
                };
                match dds_core::crypto::epoch_key::decrypt_payload(
                    epoch_key,
                    &env.nonce,
                    &env.ciphertext,
                ) {
                    Ok(plaintext) => {
                        crate::telemetry::record_pq_envelope_decrypt("ok");
                        // Bounded depth: the responder controls this
                        // plaintext end to end (I-6 / L-17).
                        match dds_core::cbor_bounded::from_reader::<SyncPayload, _>(
                            plaintext.as_slice(),
                        ) {
                            Ok(p) => decrypted.push(p),
                            Err(e) => {
                                warn!(%peer, error = %e, "B.8: decrypted sync payload CBOR decode failed — dropping entry");
                            }
                        }
                    }
                    Err(_) => {
                        warn!(
                            %peer,
                            epoch_id = env.epoch_id,
                            "B.8: AEAD decryption failed for sync envelope"
                        );
                        crate::telemetry::record_pq_envelope_decrypt("aead_fail");
                    }
                }
            }
            let dropped = total - decrypted.len();
            (decrypted, dropped)
        } else {
            (resp.payloads, 0)
        }
    }

    /// Apply a plaintext sync response through the C-3 capability filter
    /// and the graph-backed apply pipeline. Split from
    /// [`Self::handle_sync_response`] so the decrypt step is reusable by
    /// the replication probe.
    fn apply_decrypted_sync_response(&mut self, peer: PeerId, resp: SyncResponse) {
        if resp.payloads.is_empty() {
            debug!(%peer, "sync: peer reported no diff");
            return;
        }
        // **C-3 (security review)**: filter out any inbound payload whose
        // token is a publisher-kind attestation from an issuer that
        // lacks the matching capability. The sync path receives the same
        // trust-graph additions as the gossip ingest path, so it must
        // run the same gate — otherwise an attacker who hits a peer's
        // sync protocol (bypassing the gossip mesh) can still seed
        // rogue policy/software tokens into every node they sync with.
        let mut never_accepted: Vec<String> = Vec::new();
        let payloads: Vec<SyncPayload> = resp
            .payloads
            .into_iter()
            .filter(|payload| {
                // **Single-node review 2026-10-13** — per-entry size bound
                // (see `SYNC_MAX_TOKEN_BYTES`).
                if !sync_entry_fits(payload) {
                    warn!(
                        %peer,
                        token_bytes = payload.token_bytes.len(),
                        op_bytes = payload.op_bytes.len(),
                        "sync: dropping oversized payload"
                    );
                    crate::telemetry::record_sync_payloads_rejected("oversized");
                    if payload.op_bytes.len() <= SYNC_MAX_OP_BYTES {
                        never_accepted.extend(
                            dds_core::cbor_bounded::from_reader::<Operation, _>(
                                payload.op_bytes.as_slice(),
                            )
                            .ok()
                            .map(|op| op.id),
                        );
                    }
                    return false;
                }
                // Bounded depth: peer-supplied (I-6).
                let op = dds_core::cbor_bounded::from_reader::<Operation, _>(
                    payload.op_bytes.as_slice(),
                )
                .ok();
                let token = match Token::from_cbor(&payload.token_bytes) {
                    Ok(t) => t,
                    Err(_) => {
                        // Perhaps the format of a newer version.
                        never_accepted.extend(op.map(|op| op.id));
                        return true; // let apply_sync_payloads surface the error
                    }
                };
                // Mirror of the gate gossip runs through `Token::validate`.
                if let Err(e) = token.payload.check_ids() {
                    warn!(%peer, jti = %token.payload.jti, "sync: dropping payload: {e}");
                    crate::telemetry::record_sync_payloads_rejected("unprintable_id");
                    never_accepted.extend(op.map(|op| op.id));
                    return false;
                }
                // **Single-node review 2026-10-13 — op/token binding**: the
                // same gate `ingest_operation` runs on gossip. An op that
                // fails to decode is left for `apply_sync_payloads_with_graph`
                // to report.
                if let Some(op) = &op {
                    if let Err(e) = dds_net::sync::validate_op_binding(op, &token) {
                        warn!(
                            %peer,
                            jti = %token.payload.jti,
                            op_id = %op.id,
                            "sync: dropping payload: {e}"
                        );
                        crate::telemetry::record_sync_payloads_rejected("op_binding");
                        return false;
                    }
                }
                // **M-1 / M-2 downgrade guard**: same cutoff as the
                // gossip path. Persisted v1 on this node's disk is
                // fine; fresh ingest from a peer is not, unless the
                // operator has opted in.
                if token.wire_version() == TOKEN_WIRE_V1
                    && !self.config.network.allow_legacy_v1_tokens
                {
                    warn!(
                        %peer,
                        jti = %token.payload.jti,
                        issuer = %token.payload.iss,
                        "sync: dropping legacy v1 token (allow_legacy_v1_tokens=false)"
                    );
                    crate::telemetry::record_sync_payloads_rejected("legacy_v1");
                    never_accepted.extend(op.map(|op| op.id));
                    return false;
                }
                // **F1 (2026-09-07 security review)**: mirror of the gossip
                // gate — every inbound-token guard must run on both
                // replication paths.
                if !dds_domain::user_auth_attestation_is_self_issued(&token.payload) {
                    warn!(
                        %peer,
                        jti = %token.payload.jti,
                        issuer = %token.payload.iss,
                        subject = %token.payload.sub,
                        "sync: dropping user-auth attestation that is not self-issued (iss != sub)"
                    );
                    crate::telemetry::record_sync_payloads_rejected("user_auth_not_self_issued");
                    never_accepted.extend(op.map(|op| op.id));
                    return false;
                }
                if !publisher_capability_ok(&token, &self.trust_graph, &self.trusted_roots) {
                    warn!(
                        %peer,
                        jti = %token.payload.jti,
                        issuer = %token.payload.iss,
                        body_type = ?token.payload.body_type,
                        "sync: dropping payload whose issuer lacks publisher capability"
                    );
                    crate::telemetry::record_sync_payloads_rejected("publisher_capability");
                    return false;
                }
                // **SC-5 Phase B.1 follow-on**: same fail-closed shape
                // gate the gossip ingest path runs via
                // `software_publisher_identity_ok`. A malformed
                // `publisher_identity` on a `SoftwareAssignment`
                // delivered through sync would otherwise silently
                // downgrade to hash-only on the agent.
                if !software_publisher_identity_ok(&token) {
                    warn!(
                        %peer,
                        jti = %token.payload.jti,
                        issuer = %token.payload.iss,
                        body_type = ?token.payload.body_type,
                        "sync: dropping payload with malformed SoftwareAssignment.publisher_identity"
                    );
                    crate::telemetry::record_sync_payloads_rejected("publisher_identity");
                    never_accepted.extend(op.map(|op| op.id));
                    return false;
                }
                // **M-9 (security review) / single-node review 2026-10-13.**
                // The live gossip path refuses revoke/burn tokens older
                // than `REVOCATION_REPLAY_WINDOW_SECS`. Anti-entropy sync
                // exists precisely to deliver what a node missed while it
                // was away, and a revocation is idempotent and permanent:
                // one the graph already holds is refused as a duplicate
                // JTI, one whose target is gone is refused by H-1, and a
                // forged one fails its signature — so an old-but-genuine
                // revocation can only ever *add* a revocation this node
                // should have. Applying the 7-day window here instead
                // meant a node offline for more than a week never learned
                // the revocations issued during the outage (and
                // re-requested them every round forever). Only the
                // forward clock-skew half of M-9 applies on this path.
                // Third review round (2026-10-17): the forward bound now
                // applies to every kind, not only revoke/burn.
                if !iat_not_from_future(token.payload.iat) {
                    warn!(
                        %peer,
                        jti = %token.payload.jti,
                        iat = token.payload.iat,
                        kind = ?token.payload.kind,
                        "sync: dropping payload: iat is in the future"
                    );
                    crate::telemetry::record_sync_payloads_rejected("replay_window");
                    return false;
                }
                true
            })
            .collect();
        if !never_accepted.is_empty() {
            let refused = self.sync_refused.entry(peer).or_default();
            for op_id in never_accepted {
                refused.insert(op_id);
            }
        }
        // **R1** — stale-unanchored and fresh-identity-budget gates.
        let payloads = self.apply_identity_gates(peer, payloads);
        if payloads.is_empty() {
            debug!(%peer, "sync: all payloads rejected by publisher capability filter");
            return;
        }
        let result = {
            let mut g = self.trust_graph.write().expect("trust_graph poisoned");
            apply_sync_payloads_with_graph(&payloads, &mut self.dag, &mut self.store, &mut g)
        };
        // Bump `dds_sync_payloads_rejected_total{reason=...}` for every
        // post-apply rejection partitioned by the dds-net categorical
        // reason. Pre-apply skips already bumped above so the same
        // counter family covers both the pre-apply (legacy_v1 /
        // publisher_capability / replay_window) and the post-apply
        // (signature / duplicate_jti / graph) surfaces.
        for (reason, count) in &result.rejected_by_reason {
            for _ in 0..*count {
                crate::telemetry::record_sync_payloads_rejected(reason.as_label());
            }
        }
        // Record `dds_sync_lag_seconds` — one observation per token that
        // made it through the pre-apply filters, measuring seconds from
        // the token's issued-at time to now (how stale were the ops
        // when they arrived via anti-entropy sync).
        {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now_unix > 0 {
                for payload in &payloads {
                    if let Ok(token) = Token::from_cbor(&payload.token_bytes) {
                        let lag_secs = now_unix.saturating_sub(token.payload.iat) as f64;
                        crate::telemetry::record_sync_lag_seconds(lag_secs);
                    }
                }
            }
        }
        // Repopulate the sync cache so the next inbound request from
        // some other peer can serve these payloads onward. **M-5
        // (security review)**: route through `cache_sync_payload` so
        // the FIFO cap applies — the previous raw `insert` here
        // bypassed the bound. **Single-node review 2026-10-13**: only
        // payloads whose op NEWLY merged are cached. Caching every entry
        // of the batch — including ones the graph rejected (bad
        // signature, duplicate JTI, unauthorized revoke) — made this
        // node a relay for a hostile responder's junk and let that junk
        // evict genuine entries under the cache cap.
        // **Follow-up review (2026-10-13), finding 4**: cache the exact
        // payloads that merged, by batch index, never "every payload whose
        // op id merged". Two payloads can share an op id (same JTI,
        // different token bytes — the second is a DuplicateJti reject),
        // and matching on the id let the rejected one overwrite the
        // accepted one's cache entry and be served onward in its place.
        for &idx in &result.merged_payloads {
            let Some(payload) = payloads.get(idx) else {
                continue;
            };
            // Bounded depth: peer-supplied. Security review I-6.
            if let Ok(op) =
                dds_core::cbor_bounded::from_reader::<Operation, _>(payload.op_bytes.as_slice())
            {
                let id = op.id.clone();
                self.cache_sync_payload(&id, &op, &payload.token_bytes);
            }
        }
        // Phase D.2 + D.3 + D.6: gate rollout evaluation behind K-of-M quorum
        // for self-update manifests arriving via anti-entropy sync.
        //
        // **AUDIT-2026-06-12 R5**: a token may count toward the K-of-M quorum
        // only when its OWN operation newly merged into the DAG — the same
        // novelty gate the gossip path enforces (`ingest_operation` reaches
        // the accumulator only on `dag.insert == Ok(true)`). The constraint
        // exists because the accumulator entry is removed when quorum fires
        // and an equal-version manifest passes the C1 anti-rollback gate by
        // design (reinstall/repair allowance), so quorum counting must be
        // idempotent per token: `apply_sync_payloads_with_graph` keeps
        // duplicate-JTI-rejected payloads in the batch (it only tallies the
        // rejects), and a batch-level `ops_merged > 0` gate would let an
        // admitted peer re-send the K already-counted, genuinely-signed
        // tokens of the CURRENT release alongside one novel benign op and
        // refill the emptied accumulator to quorum — re-running msiexec on
        // every replay for the full self-update iat window after each
        // release (fleet service-restart-loop DoS).
        //
        // The merged-id lookup must also be alias-proof: crediting any
        // payload whose op id is in the merged set would let a crafted batch
        // pair `{op-X, novel-attacker-token}` (which merges op-X) with
        // `{op-X, replayed-publisher-token}` and launder the replay through
        // op-X's novelty. An honest responder can never emit two payloads
        // with the same op id — `build_sync_response` walks a cache keyed by
        // op id — so an op id occurring more than once in one batch is
        // crafted by construction and credits nothing (fail closed).
        if !result.merged_op_ids.is_empty() {
            let merged_ids: std::collections::HashSet<&str> =
                result.merged_op_ids.iter().map(String::as_str).collect();
            // Bounded depth: peer-supplied. Security review I-6.
            let ops: Vec<Option<Operation>> = payloads
                .iter()
                .map(|p| {
                    dds_core::cbor_bounded::from_reader::<Operation, _>(p.op_bytes.as_slice()).ok()
                })
                .collect();
            let mut op_id_occurrences: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for op in ops.iter().flatten() {
                *op_id_occurrences.entry(op.id.as_str()).or_insert(0) += 1;
            }
            for (payload, op) in payloads.iter().zip(&ops) {
                let Some(op) = op else { continue };
                if !merged_ids.contains(op.id.as_str()) {
                    continue;
                }
                if op_id_occurrences.get(op.id.as_str()).copied().unwrap_or(0) != 1 {
                    warn!(
                        %peer,
                        op_id = %op.id,
                        "sync: op id appears in multiple payloads of one batch — \
                         refusing self-update quorum credit (AUDIT-2026-06-12 R5)"
                    );
                    continue;
                }
                if let Ok(token) = Token::from_cbor(&payload.token_bytes) {
                    if token.payload.body_type.as_deref()
                        == Some(dds_domain::body_types::DDS_SELF_UPDATE)
                    {
                        self.check_self_update_quorum_and_maybe_apply(&token);
                    }
                    // Same roots bookkeeping as the gossip ingest path:
                    // a dds:admin vouch/revoke that arrived purely via
                    // anti-entropy must also promote/demote here.
                    self.reconcile_roots_after_token(&token);
                }
            }
        }
        // **AUDIT-2026-06-11 #21**: a revocation/burn applied via anti-entropy
        // sync must trigger the same jittered epoch-key rotation the gossip
        // ingest path schedules (forward secrecy — rotate the epoch key away
        // from a just-revoked/burned member). Previously only the gossip path
        // scheduled it, so a revocation that arrived purely via sync left the
        // epoch key un-rotated. Dedup against an already-pending rotation.
        if (result.revocations_applied > 0 || result.burns_applied > 0)
            && self.pending_revocation_rotation.is_none()
        {
            let jitter_secs = rand::Rng::gen_range(
                &mut rand::rngs::OsRng,
                0u64..REVOCATION_ROTATION_JITTER_SECS,
            );
            debug!(
                jitter_secs,
                "Phase B.9 / AUDIT #21: scheduling jittered epoch rotation after sync-applied revocation/burn"
            );
            self.pending_revocation_rotation =
                Some(std::time::Instant::now() + std::time::Duration::from_secs(jitter_secs));
        }
        info!(
            %peer,
            ops_merged = result.ops_merged,
            tokens_stored = result.tokens_stored,
            revocations_applied = result.revocations_applied,
            burns_applied = result.burns_applied,
            already_held = result.already_held,
            err_count = result.errors.len(),
            "sync: applied response"
        );
        // A bare err_count is undiagnosable from logs (a payload that
        // fails apply every anti-entropy round shows as an eternal
        // err_count=1 with no cause). Surface the first few actual
        // errors at warn.
        if !result.errors.is_empty() {
            let sample: Vec<&str> = result.errors.iter().take(3).map(|e| e.as_str()).collect();
            warn!(%peer, errors = ?sample, "sync: payload apply errors (first 3)");
        }
    }

    /// Handle one libp2p `request_response` event for the sync protocol.
    fn handle_sync_event(&mut self, event: RrEvent<SyncRequest, SyncResponse>) {
        match event {
            RrEvent::Message { peer, message, .. } => match message {
                RrMessage::Request {
                    request, channel, ..
                } => {
                    // H-12: refuse to serve sync data to unadmitted
                    // peers. Dropping the channel closes the stream
                    // without a response; the requester sees an
                    // `OutboundFailure::ConnectionClosed`.
                    if !self.admitted_peers.contains(&peer) {
                        debug!(%peer, "H-12: dropping sync request from unadmitted peer");
                        crate::telemetry::record_sync_serve("unadmitted");
                        drop(channel);
                        return;
                    }
                    self.answer_sync(peer, request, channel);
                }
                RrMessage::Response {
                    request_id,
                    response,
                } => {
                    // H-12: ignore sync responses from unadmitted
                    // peers — their payloads could carry unauthorised
                    // state. Without admission we can't trust the
                    // peer belongs to our domain. A probe that waits
                    // for this answer is told that it failed.
                    if !self.admitted_peers.contains(&peer) {
                        debug!(%peer, "H-12: dropping sync response from unadmitted peer");
                        crate::telemetry::record_sync_pull("fail");
                        self.probe_note_failure(request_id, peer, "not admitted".to_string());
                        return;
                    }
                    // Replication-probe diversion: a probe's response
                    // must not enter the anti-entropy apply path (we
                    // already hold the probed tokens; re-applying would
                    // tick the B-1 replay counters).
                    if self.probe_pending.contains_key(&request_id) {
                        self.handle_probe_response(peer, request_id, response);
                        return;
                    }
                    self.handle_sync_response(peer, Some(request_id), response);
                    crate::telemetry::record_sync_pull("ok");
                }
            },
            RrEvent::OutboundFailure {
                peer,
                error,
                request_id,
                ..
            } => {
                if self.probe_note_failure(request_id, peer, error.to_string()) {
                    debug!(%peer, %error, "replication probe: outbound failure");
                    return;
                }
                // The next periodic request takes the paging up again.
                if let Some(paging) = self.sync_paging.get_mut(&peer)
                    && paging.next == Some(request_id)
                {
                    paging.next = None;
                }
                debug!(%peer, %error, "sync: outbound failure");
                crate::telemetry::record_sync_pull("fail");
            }
            RrEvent::InboundFailure { peer, error, .. } => {
                debug!(%peer, %error, "sync: inbound failure");
            }
            RrEvent::ResponseSent { .. } => {}
        }
    }

    /// Serve a sync request from an admitted peer.
    ///
    /// A peer drops what is encrypted under an epoch key it does not have yet,
    /// and one that then waits for its next round (1.9.0 does) gets it a
    /// minute late. The admission answer to a peer we had not admitted yet
    /// carries no key, and our push needs a new stream, so the answer here can
    /// overtake it. So the key goes first, and the answer once the push is
    /// answered.
    fn answer_sync(
        &mut self,
        peer: PeerId,
        request: SyncRequest,
        channel: ResponseChannel<SyncResponse>,
    ) {
        let response = self.build_sync_response(&request);
        let epoch = self.epoch_keys.my_current_epoch().0;
        if !response.enc_payloads.is_empty()
            && self.key_delivered.get(&peer) != Some(&epoch)
            && self.held_syncs.iter().filter(|s| s.peer == peer).count() < SYNC_HELD_PER_PEER
        {
            let mut on_its_way = self.key_pushes.values().any(|push| *push == (peer, epoch));
            if !on_its_way {
                // Empty for a peer we hold no KEM key of: nothing to wait for.
                let releases = self.epoch_key_releases_for_admission_response(&peer);
                if !releases.is_empty() {
                    self.send_epoch_keys(peer, Vec::new(), releases);
                    on_its_way = true;
                }
            }
            if on_its_way {
                self.held_syncs.push(HeldSync {
                    peer,
                    epoch,
                    response,
                    channel,
                    until: Instant::now() + SYNC_KEY_WAIT,
                });
                return;
            }
        }
        self.send_sync_response(peer, channel, response);
    }

    /// Send the held sync answers that `due` matches, whether or not the key
    /// got there.
    fn serve_held_syncs(&mut self, due: impl Fn(&HeldSync) -> bool) {
        let (ready, held): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held_syncs)
            .into_iter()
            .partition(|sync| due(sync));
        self.held_syncs = held;
        for sync in ready {
            if self.admitted_peers.contains(&sync.peer) {
                self.send_sync_response(sync.peer, sync.channel, sync.response);
            }
        }
    }

    fn send_sync_response(
        &mut self,
        peer: PeerId,
        channel: ResponseChannel<SyncResponse>,
        response: SyncResponse,
    ) {
        // On enc-v3 domains the payloads ride `enc_payloads`; log both
        // counts so a served encrypted diff doesn't read as "served
        // nothing".
        let payload_count = response.payloads.len();
        let enc_count = response.enc_payloads.len();
        if self
            .swarm
            .behaviour_mut()
            .sync
            .send_response(channel, response)
            .is_err()
        {
            warn!(%peer, "sync: failed to send response (channel closed)");
            crate::telemetry::record_sync_serve("channel_closed");
        } else {
            debug!(%peer, payload_count, enc_count, "sync: served request");
            crate::telemetry::record_sync_serve("ok");
            self.sync_requests_served = self.sync_requests_served.saturating_add(1);
        }
    }

    /// Send `peer` our epoch key, ask for `publishers`' keys, or both. A push
    /// is noted until it is answered.
    fn send_epoch_keys(
        &mut self,
        peer: PeerId,
        publishers: Vec<String>,
        outbound_releases: Vec<Vec<u8>>,
    ) {
        let pushed = (!outbound_releases.is_empty()).then(|| self.epoch_keys.my_current_epoch().0);
        let request_id = self.swarm.behaviour_mut().epoch_keys.send_request(
            &peer,
            EpochKeyRequest {
                publishers,
                outbound_releases,
            },
        );
        if let Some(epoch) = pushed {
            self.key_pushes.insert(request_id, (peer, epoch));
        }
    }

    fn forget_key_delivery(&mut self, peer: &PeerId) {
        self.key_pushes.retain(|_, (to, _)| to != peer);
        self.key_delivered.remove(peer);
        self.held_syncs.retain(|sync| sync.peer != *peer);
    }

    /// **Z-1 Phase B.5 + B.9 (`docs/pqc-phase-b-plan.md` §4.5 + §4.5.1)** —
    /// dispatch one libp2p request-response event for the
    /// `/dds/epoch-keys/1.0.0/<domain>` protocol. Inbound requests
    /// from admitted peers are answered with the responder's currently-
    /// available releases for the requested publishers; inbound responses
    /// from admitted peers are fed through the schema + replay-window +
    /// decap pipeline and successful releases are installed in
    /// [`Self::epoch_keys`].
    ///
    /// **B.9 extension**: requests may also carry `outbound_releases`
    /// (pushed by the sender after a rotation). These are processed via
    /// the same `install_epoch_key_release` pipeline as response releases,
    /// independent of the `publishers` pull path.
    ///
    /// **H-12 gating** mirrors the `sync` and `admission` handlers:
    /// requests / responses from un-admitted peers are dropped before
    /// any decap work runs. A relay attempting to inject epoch-key
    /// material from an un-admitted peer cannot reach the schema gate.
    fn handle_epoch_keys_event(&mut self, event: RrEvent<EpochKeyRequest, EpochKeyResponse>) {
        match event {
            RrEvent::Message { peer, message, .. } => match message {
                RrMessage::Request {
                    request, channel, ..
                } => {
                    if !self.admitted_peers.contains(&peer) {
                        debug!(%peer, "Phase B.5: dropping epoch-key request from unadmitted peer");
                        drop(channel);
                        return;
                    }
                    // Schema gate (cap + empty-string check + outbound cap)
                    // — drop wholesale on a malformed shape, mirrors the B.4
                    // pre-decap fail-closed pattern.
                    if let Err(e) = request.validate() {
                        debug!(%peer, error = %e, "Phase B.5: malformed EpochKeyRequest — dropping");
                        drop(channel);
                        return;
                    }
                    // **B.9**: process any outbound releases pushed by the
                    // sender (rotation fan-out path). Run through the same
                    // install pipeline as response releases; failures are
                    // per-blob and don't abort the remaining entries.
                    if !request.outbound_releases.is_empty() {
                        let outbound_blobs = request.outbound_releases.clone();
                        debug!(
                            %peer,
                            count = outbound_blobs.len(),
                            "Phase B.9: processing outbound releases from rotation fan-out"
                        );
                        // Re-use the EpochKeyResponse install pipeline.
                        let wrapped = EpochKeyResponse {
                            releases: outbound_blobs,
                        };
                        self.handle_epoch_key_response(peer, wrapped);
                    }
                    // Respond to the pull part (may be empty publishers).
                    let response = self.build_epoch_key_response(&request, &peer);
                    let release_count = response.releases.len();
                    if self
                        .swarm
                        .behaviour_mut()
                        .epoch_keys
                        .send_response(channel, response)
                        .is_err()
                    {
                        warn!(%peer, "Phase B.5: failed to send epoch-key response (channel closed)");
                    } else {
                        debug!(
                            %peer,
                            release_count,
                            "Phase B.5: served epoch-key request"
                        );
                    }
                }
                RrMessage::Response {
                    request_id,
                    response,
                } => {
                    if !self.admitted_peers.contains(&peer) {
                        debug!(%peer, "Phase B.5: dropping epoch-key response from unadmitted peer");
                        return;
                    }
                    self.handle_epoch_key_response(peer, response);
                    // It takes in a pushed key before it answers.
                    if let Some((_, epoch)) = self.key_pushes.remove(&request_id) {
                        let delivered = self.key_delivered.entry(peer).or_insert(epoch);
                        *delivered = epoch.max(*delivered);
                        self.serve_held_syncs(|sync| sync.peer == peer && sync.epoch <= epoch);
                    }
                }
            },
            RrEvent::OutboundFailure {
                peer,
                error,
                request_id,
                ..
            } => {
                if let Some((_, epoch)) = self.key_pushes.remove(&request_id) {
                    self.serve_held_syncs(|sync| sync.peer == peer && sync.epoch <= epoch);
                }
                // Clear any pull cooldown we stamped for this peer: the
                // request didn't land (e.g. the peer hasn't admitted us
                // yet, so it dropped our epoch-key channel), and holding
                // the 30s stamp would suppress the next no-key-driven
                // late-join recovery (`try_epoch_key_request`).
                self.epoch_key_request_last.remove(&peer.to_string());
                debug!(%peer, %error, "Phase B.5: epoch-key outbound failure");
            }
            RrEvent::InboundFailure { peer, error, .. } => {
                debug!(%peer, %error, "Phase B.5: epoch-key inbound failure");
            }
            RrEvent::ResponseSent { .. } => {}
        }
    }

    /// **Phase B.5 responder + Phase B.7 publisher-side mint.** Build
    /// the response payload for a freshly-validated [`EpochKeyRequest`].
    ///
    /// Filtering rule: the responder can only mint releases for
    /// publishers it can authoritatively speak for — i.e. itself. For
    /// each requested publisher equal to the responder's own PeerId,
    /// the responder mints a fresh [`EpochKeyRelease`] of its current
    /// epoch key, encapsulated to the requester's hybrid KEM pubkey
    /// (looked up in [`Self::peer_certs`]). Requested publishers that
    /// do not match the responder's PeerId are skipped — the
    /// requester is expected to fan out to those publishers directly
    /// (per `pqc-phase-b-plan.md` §4.5.1).
    ///
    /// The forwarding case ("re-encapsulate a peer's epoch key under
    /// my key for a third party") is intentionally **not** wired
    /// here: the original publisher's signature would not verify
    /// against a re-encapsulation, and Phase B's signature shape is
    /// still pending (see [`mint_epoch_key_release_for_recipient`]).
    /// Until that lands, the safe semantics are "I speak only for
    /// myself".
    ///
    /// Skipped reasons (logged at debug level):
    /// - the requester has no cached `AdmissionCert` in
    ///   [`Self::peer_certs`] (handshake never completed, or the
    ///   cache was wiped);
    /// - the requester's cached cert has no
    ///   [`AdmissionCert::pq_kem_pubkey`] (the requester is on a
    ///   pre-Phase-B build);
    /// - the cached pubkey is malformed at the
    ///   [`HybridKemPublicKey::from_bytes`] schema gate;
    /// - any of the inner mint steps (KEM encap, AEAD wrap, CBOR
    ///   serialize) fails.
    ///
    /// In every skipped case the responder ships an *empty* releases
    /// vector rather than failing the request: a partial response
    /// (`releases.len() < requested.len()`) is the wire-level signal
    /// for "I could not honor every publisher you asked about", and
    /// the requester re-fans-out to the next candidate peer.
    fn build_epoch_key_response(
        &self,
        request: &EpochKeyRequest,
        requester: &PeerId,
    ) -> EpochKeyResponse {
        let my_peer_id_str = self.peer_id.to_string();
        let requester_str = requester.to_string();

        if self.peer_cert_expired(requester, unix_now()) {
            debug!(peer = %requester, "Phase B.7: requester's cert has expired — empty response");
            return EpochKeyResponse::default();
        }

        // Requester KEM pubkey lookup. Bail early if any prerequisite
        // is missing — we still ship the (empty) response shape so the
        // libp2p request_response channel doesn't time out.
        let recipient_kem_pk = match self
            .peer_certs
            .get(&requester_str)
            .and_then(|cert| cert.pq_kem_pubkey.as_deref())
        {
            Some(bytes) => match dds_core::crypto::kem::HybridKemPublicKey::from_bytes(bytes) {
                Ok(pk) => pk,
                Err(_) => {
                    warn!(
                        peer = %requester,
                        "Phase B.7: cached requester KEM pubkey is malformed — empty response"
                    );
                    crate::telemetry::record_pq_releases_emitted("malformed_kem_pk");
                    return EpochKeyResponse::default();
                }
            },
            None => {
                // warn, not debug: the requester explicitly asked for
                // our epoch key and we can't honor it — usually their
                // admission cert was issued without `--kem-pubkey`
                // (their node self-repairs the cert at next start, but
                // the operator should know why coverage is 0% now).
                warn!(
                    peer = %requester,
                    "Phase B.7: requester has no cached KEM pubkey (cert issued without \
                     --kem-pubkey?) — empty response"
                );
                crate::telemetry::record_pq_releases_emitted("no_kem_pk");
                return EpochKeyResponse::default();
            }
        };

        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => {
                debug!("Phase B.7: clock error, returning empty response");
                crate::telemetry::record_pq_releases_emitted("clock_error");
                return EpochKeyResponse::default();
            }
        };

        // Mint at most one release per request: the only publisher we
        // can speak for is ourselves, so even if the request lists
        // duplicates of our own peer id (shouldn't happen in practice)
        // we ship one entry.
        let asks_for_self = request
            .publishers
            .iter()
            .any(|p| p.as_str() == my_peer_id_str);
        if !asks_for_self {
            crate::telemetry::record_pq_releases_emitted("not_for_self");
            return EpochKeyResponse::default();
        }

        let (epoch_id, epoch_key) = self.epoch_keys.my_current_epoch();
        // Expires_at: same 24h budget the rotation timer (B.9) will
        // use. Using a static 24h here keeps the schema gate happy
        // (`expires_at > issued_at`) without coupling to the (still
        // unset) rotation cadence.
        const EPOCH_LIFETIME_SECS: u64 = 86_400;
        let expires_at = now_unix.saturating_add(EPOCH_LIFETIME_SECS);

        let release = match mint_epoch_key_release_for_recipient(
            &mut rand::rngs::OsRng,
            &my_peer_id_str,
            epoch_id,
            epoch_key,
            &requester_str,
            &recipient_kem_pk,
            now_unix,
            expires_at,
            self.p2p_signing_key.as_ref(),
        ) {
            Ok(r) => r,
            Err(reason) => {
                debug!(
                    peer = %requester,
                    reason,
                    "Phase B.7: mint failed — empty response"
                );
                crate::telemetry::record_pq_releases_emitted("mint_fail");
                return EpochKeyResponse::default();
            }
        };

        let blob = match release.to_cbor() {
            Ok(b) => b,
            Err(e) => {
                debug!(
                    peer = %requester,
                    error = %e,
                    "Phase B.7: CBOR-encode of fresh release failed — empty response"
                );
                crate::telemetry::record_pq_releases_emitted("cbor_fail");
                return EpochKeyResponse::default();
            }
        };

        crate::telemetry::record_pq_releases_emitted("ok");
        EpochKeyResponse {
            releases: vec![blob],
        }
    }

    /// **Phase B.5 receiver.** Decode every release in `response`,
    /// run the schema + replay-window + recipient-binding gates from
    /// B.4 / B.6, decap each surviving release using
    /// [`Self::epoch_keys`]'s KEM secret, unwrap the AEAD-wrapped
    /// epoch key, and install it in [`Self::epoch_keys`]. Persists
    /// the store on any successful install so a process restart keeps
    /// the freshly-decapped peer key. Failures at any stage drop only
    /// the offending release (the rest still process), mirroring the
    /// `apply_sync_payloads` per-payload error semantics.
    fn handle_epoch_key_response(&mut self, peer: PeerId, response: EpochKeyResponse) {
        // Outer cap — drop the whole response wholesale on overflow,
        // matches the §4.5.1 `MAX_EPOCH_KEY_RELEASES_PER_RESPONSE` cap.
        if let Err(e) = response.validate() {
            warn!(%peer, error = %e, "Phase B.5: dropping over-cap EpochKeyResponse");
            return;
        }

        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(e) => {
                warn!(%peer, error = %e, "Phase B.5: clock error, skipping release ingest");
                return;
            }
        };
        let recipient_str = self.peer_id.to_string();

        let mut installed = 0usize;
        let mut rejected = 0usize;
        for blob in &response.releases {
            // Bounded depth: peer-supplied. Security review I-6.
            let release: EpochKeyRelease =
                match dds_core::cbor_bounded::from_reader(blob.as_slice()) {
                    Ok(r) => r,
                    Err(e) => {
                        debug!(%peer, error = %e, "Phase B.5: release CBOR decode failed");
                        rejected += 1;
                        continue;
                    }
                };
            // **Third review round (2026-10-17).** Every release a node
            // mints names itself as publisher, so a release that names
            // anybody but the peer handing it over is refused before the
            // hybrid decapsulation. Before, any admitted peer could submit
            // releases under any number of fresh publisher ids, each costing
            // a decapsulation and a persisted `peer_releases` entry.
            if release.publisher != peer.to_string() {
                debug!(%peer, publisher = %release.publisher, "Phase B.5: release publisher is not the sender");
                crate::telemetry::record_pq_release_installed("publisher_not_sender");
                rejected += 1;
                continue;
            }
            match self.install_epoch_key_release(&release, &recipient_str, now_unix) {
                Ok(outcome) => match outcome {
                    InstallOutcome::Inserted | InstallOutcome::Rotated => installed += 1,
                    InstallOutcome::AlreadyCurrent | InstallOutcome::Stale => {}
                },
                Err(reason) => {
                    debug!(%peer, publisher = %release.publisher, reason, "Phase B.5: release rejected");
                    rejected += 1;
                }
            }
        }

        if installed > 0 {
            // Persist on any successful install so the new release(s)
            // survive a restart. Best-effort: a write failure is
            // logged but the in-memory entry is kept so the process
            // can still decrypt this epoch's gossip.
            if let Err(e) = self.epoch_keys.save(&self.epoch_keys_path) {
                warn!(
                    path = %self.epoch_keys_path.display(),
                    error = %e,
                    "Phase B.5: failed to persist epoch-key store after install"
                );
            }
            self.sync_again_with_key(peer);
        }
        if installed > 0 || rejected > 0 {
            debug!(
                %peer,
                installed,
                rejected,
                total = response.releases.len(),
                "Phase B.5: processed epoch-key response"
            );
        }
    }

    /// **Phase B.5 release ingest funnel** — applies the full set of
    /// pre-install gates to a single decoded [`EpochKeyRelease`] and,
    /// on success, decaps the AEAD-wrapped epoch key + installs it in
    /// [`Self::epoch_keys`]. Returns the [`InstallOutcome`] from
    /// [`crate::epoch_key_store::EpochKeyStore::install_peer_release`]
    /// on success, or a `&'static str` reason on rejection (suitable
    /// for log + metric labels).
    ///
    /// Gates, in order:
    /// 1. Schema validate ([`EpochKeyRelease::validate`]) — empty
    ///    publisher / recipient, length checks on each fixed-size
    ///    field, expires_at strictly after issued_at.
    /// 2. Recipient binding — `release.recipient == our PeerId`.
    /// 3. Replay window ([`is_release_within_replay_window`]) —
    ///    `issued_at` within
    ///    [`dds_net::pq_envelope::EPOCH_RELEASE_REPLAY_WINDOW_SECS`]
    ///    of `now_unix` (clock-skew futures allowed).
    /// 4. Decap via [`dds_core::crypto::kem::decap`] using the
    ///    canonical binding `(publisher || recipient || epoch_id_be)`
    ///    so a release encapsulated for a different (publisher,
    ///    recipient, epoch) tuple cannot be lifted into this slot.
    /// 5. AEAD unwrap via [`dds_core::crypto::epoch_key::unwrap`] —
    ///    a wrong-key / tampered-ciphertext / tampered-nonce release
    ///    fails-loud here.
    /// 6. Install via
    ///    [`crate::epoch_key_store::EpochKeyStore::install_peer_release`]
    ///    which classifies the install as Inserted / Rotated /
    ///    AlreadyCurrent / Stale.
    ///
    /// Publisher-signature verification (Ed25519) is MANDATORY at step 3a
    /// below (AUDIT-2026-06-11 C2). The public key is recovered from the
    /// publisher PeerId via the libp2p identity multihash — Ed25519 libp2p
    /// PeerIds embed the 32-byte public key in the PeerId bytes, so no
    /// out-of-band pubkey distribution is required. This signature is the
    /// load-bearing forgery defence: the KEM decap + AEAD unwrap pipeline at
    /// steps 4–5 only proves the release was sealed to *this recipient's
    /// public key*, which any admitted peer can do, so it authenticates
    /// nothing about the publisher. A release with a missing, all-zero, or
    /// invalid signature is rejected. (Tests must mint releases with a real
    /// signing key; `mint_epoch_key_release_for_recipient`'s `signing_key`
    /// argument is `None` only in production-bypassing unit fixtures.)
    pub fn install_epoch_key_release(
        &mut self,
        release: &EpochKeyRelease,
        recipient_str: &str,
        now_unix: u64,
    ) -> Result<InstallOutcome, &'static str> {
        if let Err(_e) = release.validate() {
            crate::telemetry::record_pq_release_installed("schema");
            return Err("schema");
        }
        if release.recipient != recipient_str {
            crate::telemetry::record_pq_release_installed("recipient_mismatch");
            return Err("recipient_mismatch");
        }
        if !is_release_within_replay_window(release.issued_at, now_unix) {
            crate::telemetry::record_pq_release_installed("replay_window");
            return Err("replay_window");
        }

        // Step 3a — Ed25519 publisher-signature verification. AUDIT-2026-06-11 C2:
        // this signature is the ONLY publisher authenticator on the install path.
        // KEM decap + AEAD unwrap prove nothing about who minted the release:
        // encap targets the recipient's *public* hybrid-KEM key (published in
        // AdmissionCert.pq_kem_pubkey and served to any admitted peer) and the
        // binding is derived from public PeerId strings, so any admitted peer can
        // produce a decap-able release for any claimed `publisher`. Previously
        // this check was skipped whenever the signature was all-zero ("for test
        // helpers / pre-signing nodes"), which let one admitted, non-publisher
        // peer plant an attacker-chosen epoch key for any publisher
        // (signature=[0;64]) — a persistent, restart-surviving gossip-censorship
        // eclipse. Verification is now MANDATORY: an absent/zero/invalid
        // signature is rejected. Production always signs (`p2p_signing_key` is
        // `None` only in unit tests that bypass `init()`), so this closes the
        // hole without affecting any legitimate flow.
        if let Err(reason) = verify_epoch_key_release_signature(release, &release.publisher) {
            crate::telemetry::record_pq_release_installed(reason);
            return Err(reason);
        }

        // Defensive re-check on the two length-bound slices. Schema
        // validate already covered these but we destructure into
        // fixed-length arrays before handing to the crypto layer.
        if release.kem_ct.len() != EPOCH_KEY_RELEASE_KEM_CT_LEN
            || release.aead_ciphertext.len() != EPOCH_KEY_RELEASE_AEAD_CT_LEN
        {
            crate::telemetry::record_pq_release_installed("schema");
            return Err("schema");
        }

        let kem_ct = match dds_core::crypto::kem::KemCiphertext::from_bytes(&release.kem_ct) {
            Ok(ct) => ct,
            Err(_) => {
                crate::telemetry::record_pq_release_installed("kem_ct");
                return Err("kem_ct");
            }
        };
        let binding = epoch_key_binding(&release.publisher, recipient_str, release.epoch_id);
        let shared =
            match dds_core::crypto::kem::decap(self.epoch_keys.kem_secret(), &kem_ct, &binding) {
                Ok(s) => s,
                Err(_) => {
                    crate::telemetry::record_pq_release_installed("decap");
                    return Err("decap");
                }
            };
        let epoch_key = match dds_core::crypto::epoch_key::unwrap(
            &shared,
            &release.aead_nonce,
            &release.aead_ciphertext,
        ) {
            Ok(k) => k,
            Err(_) => {
                crate::telemetry::record_pq_release_installed("aead");
                return Err("aead");
            }
        };

        let outcome = self.epoch_keys.install_peer_release(
            &release.publisher,
            release.epoch_id,
            epoch_key,
            release.expires_at,
        );
        crate::telemetry::record_pq_release_installed("ok");
        Ok(outcome)
    }

    /// Read-only handle to the epoch-key store. Test-only — the live
    /// node owns the store and mutates it through the receive path.
    #[doc(hidden)]
    /// **Test hook** — run the epoch-key response install pipeline as if
    /// `peer` had answered our request with `response`.
    #[doc(hidden)]
    pub fn handle_epoch_key_response_for_tests(
        &mut self,
        peer: PeerId,
        response: EpochKeyResponse,
    ) {
        self.handle_epoch_key_response(peer, response);
    }

    pub fn epoch_keys_for_tests(&self) -> &EpochKeyStore {
        &self.epoch_keys
    }

    /// This node's libp2p Ed25519 signing key, used to sign minted
    /// `EpochKeyRelease`s. Test-only — integration tests need it to mint a
    /// release whose signature verifies against this node's PeerId now that
    /// the receive path makes the signature mandatory (AUDIT-2026-06-11 C2).
    #[doc(hidden)]
    pub fn p2p_signing_key_for_tests(&self) -> Option<&ed25519_dalek::SigningKey> {
        self.p2p_signing_key.as_ref()
    }

    /// **Z-1 Phase B.7 test hook.** Drive the
    /// [`Self::build_epoch_key_response`] funnel directly without
    /// having to spin up a libp2p swarm + stage an
    /// `EpochKeyRequest` round-trip on the
    /// `/dds/epoch-keys/1.0.0/<domain>` protocol. The contract this
    /// pins (the publisher-side mint of a release encapsulated to
    /// the requester's KEM pubkey) is the load-bearing piece of the
    /// §4.5.1 late-join recovery; the test surface is what unblocks
    /// the B.9 rotation timer + the B.12 multi-node integration
    /// harness.
    #[doc(hidden)]
    pub fn build_epoch_key_response_for_tests(
        &self,
        request: &EpochKeyRequest,
        requester: &PeerId,
    ) -> EpochKeyResponse {
        self.build_epoch_key_response(request, requester)
    }

    /// H-12: read-only view of peers admitted to this node's domain
    /// during the current connection lifecycle. Primarily for tests
    /// that want to assert the admission handshake completed.
    pub fn admitted_peers(&self) -> &BTreeSet<PeerId> {
        &self.admitted_peers
    }

    /// H-12 test hook: overwrite the cert this node hands out to
    /// peers during the admission handshake. Used by the H-12
    /// regression suite to simulate a peer presenting a cert that
    /// will fail verification at the remote end (e.g., issued for
    /// the wrong peer id). Not intended for production use — the
    /// real cert is verified against this node's own peer id at
    /// `init()` time, and we don't want a running node to
    /// accidentally re-key itself.
    #[doc(hidden)]
    pub fn set_admission_cert_for_tests(&mut self, cert: dds_domain::AdmissionCert) {
        self.admission_cert = cert;
    }

    /// **Z-1 Phase B.7 test hook.** Drive `handle_gossip_message`
    /// without spinning up a libp2p swarm. The topic hash must be one
    /// of the topics this node subscribed to at `start()` time — or a
    /// synthetic hash that `identify_topic` will match. The `data`
    /// bytes may be a plaintext CBOR `GossipMessage` or a CBOR-encoded
    /// `GossipEnvelopeV3` depending on which path the test is exercising.
    ///
    /// **H-1**: the inner function now returns the
    /// [`libp2p::gossipsub::MessageAcceptance`] that decides whether the
    /// message is relayed to the mesh. This hook discards it to keep the
    /// existing call sites unchanged; use
    /// [`Self::classify_gossip_message_for_tests`] to assert on the
    /// relay decision itself.
    #[doc(hidden)]
    pub fn handle_gossip_message_for_tests(
        &mut self,
        topic_hash: &libp2p::gossipsub::TopicHash,
        data: &[u8],
    ) {
        let _ = self.handle_gossip_message(topic_hash, data, None);
    }

    /// **H-1 test hook.** Run the full inbound-gossip classification —
    /// H-12 admission gate, per-peer rate budget, payload validation —
    /// and return the verdict that `run()` would hand to
    /// `report_message_validation_result`. `Accept` means "relay to the
    /// mesh"; anything else means the message stops here.
    #[doc(hidden)]
    pub fn classify_gossip_message_for_tests(
        &mut self,
        propagation_source: &PeerId,
        message: &libp2p::gossipsub::Message,
    ) -> libp2p::gossipsub::MessageAcceptance {
        self.classify_gossip_message(propagation_source, message)
    }

    /// **H-12 test hook.** Mark a peer as admitted without running the
    /// full handshake, so H-1 relay-gate tests can exercise the
    /// admitted-peer branch of [`Self::classify_gossip_message`].
    #[doc(hidden)]
    pub fn admit_peer_for_tests(&mut self, peer: PeerId) {
        self.admitted_peers.insert(peer);
        self.unadmitted_since.remove(&peer);
    }

    /// **Z-1 Phase B.7 test hook.** Mutably borrow the epoch-key store
    /// so a test can pre-install a peer epoch key via
    /// `EpochKeyStore::install_peer_release` before calling
    /// `handle_gossip_message_for_tests`.
    #[doc(hidden)]
    pub fn epoch_keys_mut_for_tests(&mut self) -> &mut EpochKeyStore {
        &mut self.epoch_keys
    }

    /// **Z-1 Phase B.8 test hook.** Drive [`Self::build_sync_response`]
    /// without a live libp2p swarm or sync protocol session. Allows tests
    /// to verify encrypted vs. plaintext response shapes depending on the
    /// `enc-v3` capability.
    #[doc(hidden)]
    pub fn build_sync_response_for_tests(&self, req: &SyncRequest) -> SyncResponse {
        self.build_sync_response(req)
    }

    /// **Z-1 Phase B.8 test hook.** Drive [`Self::handle_sync_response`]
    /// without a live libp2p swarm. Allows tests to verify that an
    /// encrypted `SyncResponse` (carrying `enc_payloads`) is correctly
    /// decrypted and merged into the node's state.
    #[doc(hidden)]
    pub fn handle_sync_response_for_tests(&mut self, peer: PeerId, resp: SyncResponse) {
        self.handle_sync_response(peer, None, resp);
    }

    /// Run a single token-expiry sweep using the current system time.
    /// Public so the binary or tests can drive it on demand.
    pub fn sweep_expired(&mut self) -> crate::expiry::SweepStats {
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(e) => {
                warn!("system clock error, skipping expiry sweep: {e}");
                return crate::expiry::SweepStats::default();
            }
        };
        let mut g = self.trust_graph.write().expect("trust_graph poisoned");
        crate::expiry::sweep_once(&mut g, &mut self.store, now)
    }

    /// **Test hook** — drive [`Self::handle_publish_command`] (the swarm
    /// run loop's `PublishCommand` arm: seed roots, then apply + gossip)
    /// without a live event loop.
    #[doc(hidden)]
    pub fn handle_publish_command_for_tests(&mut self, cmd: PublishCommand) {
        self.handle_publish_command(cmd);
    }

    /// **Test hook** — read the swarm task's `trusted_roots` copy (the
    /// set that gates C-3 `publisher_capability_ok` at apply time).
    #[doc(hidden)]
    pub fn trusted_roots_for_tests(&self) -> &BTreeSet<String> {
        &self.trusted_roots
    }

    /// Prune audit log entries based on retention config.
    fn prune_audit_log(&mut self) {
        use dds_store::traits::AuditStore;

        // Prune by age
        if self.config.domain.audit_log_retention_days > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let cutoff = now.saturating_sub(self.config.domain.audit_log_retention_days * 86400);
            match self.store.prune_audit_entries_before(cutoff) {
                Ok(n) if n > 0 => info!(removed = n, "pruned old audit entries"),
                Err(e) => warn!("audit prune by age failed: {e}"),
                _ => {}
            }
        }

        // Prune by count
        if self.config.domain.audit_log_max_entries > 0 {
            match self
                .store
                .prune_audit_entries_to_max(self.config.domain.audit_log_max_entries)
            {
                Ok(n) if n > 0 => info!(removed = n, "pruned excess audit entries"),
                Err(e) => warn!("audit prune by count failed: {e}"),
                _ => {}
            }
        }
    }

    /// Get the number of connected peers.
    pub fn connected_peers(&self) -> usize {
        self.swarm.connected_peers().count()
    }

    /// Number of sync (anti-entropy) requests this node has answered.
    /// See the field doc: non-zero means at least one admitted peer has
    /// completed its side of the handshake and is pulling from us.
    pub fn sync_requests_served(&self) -> u64 {
        self.sync_requests_served
    }

    /// Get the number of operations in the DAG.
    pub fn operation_count(&self) -> usize {
        self.dag.len()
    }

    /// Evaluate a policy decision locally.
    pub fn evaluate_access(
        &self,
        subject_urn: &str,
        resource: &str,
        action: &str,
        policy_engine: &dds_core::policy::PolicyEngine,
    ) -> dds_core::policy::PolicyDecision {
        let g = self.trust_graph.read().expect("trust_graph poisoned");
        policy_engine.evaluate(subject_urn, resource, action, &g, &self.trusted_roots)
    }

    /// Returns `true` if a revocation-triggered epoch rotation is
    /// pending (scheduled but not yet fired). Test-only.
    #[doc(hidden)]
    pub fn has_pending_revocation_rotation_for_tests(&self) -> bool {
        self.pending_revocation_rotation.is_some()
    }

    /// Read-only view of the Phase D.2 pending self-update quorum
    /// accumulator (content hash → distinct signer URNs). Test-only —
    /// lets the **AUDIT-2026-06-12 R5** regression suite observe whether
    /// a replayed duplicate-JTI sync payload was (wrongly) counted
    /// toward quorum.
    #[doc(hidden)]
    pub fn pending_self_updates_for_tests(
        &self,
    ) -> &std::collections::HashMap<[u8; 32], BTreeSet<String>> {
        &self.pending_self_updates
    }

    /// Read-only handle to the epoch-key request cooldown map. Test-only.
    #[doc(hidden)]
    pub fn epoch_key_request_last_for_tests(&self) -> &BTreeMap<String, std::time::Instant> {
        &self.epoch_key_request_last
    }

    /// Path to the on-disk epoch-key store (`epoch_keys.cbor`). Test-only.
    #[doc(hidden)]
    pub fn epoch_keys_path_for_tests(&self) -> &std::path::Path {
        &self.epoch_keys_path
    }
}

/// **Z-1 Phase B.5** — canonical hybrid-KEM `binding_info` for a
/// per-recipient [`dds_net::pq_envelope::EpochKeyRelease`]. The
/// publisher uses this exact binding when calling
/// [`dds_core::crypto::kem::encap`]; the receiver re-derives the same
/// binding before [`dds_core::crypto::kem::decap`] so a release
/// encapsulated for a different `(publisher, recipient, epoch_id)`
/// tuple cannot be lifted into another slot. Mirrors the M-2 / Phase
/// A `dds-hybrid-v2/...` domain-separation pattern: the binding is
/// `b"dds-pqc-epoch-key/" || publisher || b"|" || recipient || b"|"
/// || epoch_id_be`. Publisher and recipient are the base58 PeerId
/// strings exactly as they appear in
/// [`EpochKeyRelease::publisher`](dds_net::pq_envelope::EpochKeyRelease)
/// / [`EpochKeyRelease::recipient`](dds_net::pq_envelope::EpochKeyRelease).
/// The `|` separator + the prefix make a parser-confusion attack
/// (where one peer's PeerId is a suffix of another's, or where a
/// publisher's id ends with a digit indistinguishable from the start
/// of an epoch_id) impossible.
pub fn epoch_key_binding(publisher: &str, recipient: &str, epoch_id: u64) -> Vec<u8> {
    const PREFIX: &[u8] = b"dds-pqc-epoch-key/v1/";
    let mut out = Vec::with_capacity(PREFIX.len() + publisher.len() + 1 + recipient.len() + 1 + 8);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(publisher.as_bytes());
    out.push(b'|');
    out.extend_from_slice(recipient.as_bytes());
    out.push(b'|');
    out.extend_from_slice(&epoch_id.to_be_bytes());
    out
}

/// **Z-1 Phase B.7** — publisher-side mint of an
/// [`EpochKeyRelease`] for one specific recipient.
///
/// Inverse of [`DdsNode::install_epoch_key_release`]: the publisher
/// takes its current `(epoch_id, epoch_key)`, derives the canonical
/// [`epoch_key_binding`] for `(publisher, recipient, epoch_id)`,
/// runs the hybrid X25519 + ML-KEM-768 KEM via
/// [`dds_core::crypto::kem::encap`] against `recipient_kem_pk`, and
/// AEAD-wraps the 32-byte epoch key under the derived shared secret
/// via [`dds_core::crypto::epoch_key::wrap`]. The receiver — having
/// the matching KEM secret in its
/// [`crate::epoch_key_store::EpochKeyStore`] — re-derives the same
/// shared secret via [`dds_core::crypto::kem::decap`] and unwraps to
/// recover `epoch_key`.
///
/// When `signing_key` is `Some`, the `signature` field is a real
/// Ed25519 signature over [`dds_net::pq_envelope::EpochKeyRelease::signing_bytes`]
/// using the publisher's libp2p Ed25519 key. The receiver verifies
/// this signature via [`DdsNode::install_epoch_key_release`] by
/// extracting the public key embedded in the publisher's PeerId
/// (libp2p Ed25519 PeerIds embed the public key via the identity
/// multihash). When `signing_key` is `None` (tests only), the
/// signature field is a 64-byte zero placeholder; such a release is
/// REJECTED by `install_epoch_key_release` (AUDIT-2026-06-11 C2) — a real
/// signing key is required for a release to be accepted by any receiver.
///
/// Errors are short `&'static str` reasons suitable for log + metric
/// labels at the call site, mirroring the receive-side
/// [`DdsNode::install_epoch_key_release`] return shape.
#[allow(clippy::too_many_arguments)]
pub fn mint_epoch_key_release_for_recipient<R: rand_core::CryptoRngCore>(
    rng: &mut R,
    publisher_id: &str,
    epoch_id: u64,
    epoch_key: &[u8; dds_core::crypto::epoch_key::EPOCH_KEY_LEN],
    recipient_id: &str,
    recipient_kem_pk: &dds_core::crypto::kem::HybridKemPublicKey,
    issued_at: u64,
    expires_at: u64,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> Result<EpochKeyRelease, &'static str> {
    if publisher_id.is_empty() {
        return Err("empty_publisher");
    }
    if recipient_id.is_empty() {
        return Err("empty_recipient");
    }
    if expires_at <= issued_at {
        return Err("invalid_expiry");
    }

    let binding = epoch_key_binding(publisher_id, recipient_id, epoch_id);
    let (kem_ct, shared) =
        dds_core::crypto::kem::encap(rng, recipient_kem_pk, &binding).map_err(|_| "encap")?;
    let (aead_nonce, aead_ciphertext) =
        dds_core::crypto::epoch_key::wrap(rng, &shared, epoch_key).map_err(|_| "wrap")?;

    let mut release = EpochKeyRelease {
        publisher: publisher_id.to_string(),
        epoch_id,
        issued_at,
        expires_at,
        recipient: recipient_id.to_string(),
        kem_ct: kem_ct.to_bytes(),
        aead_nonce,
        aead_ciphertext,
        signature: vec![0u8; EPOCH_KEY_RELEASE_ED25519_SIG_LEN],
        pq_signature: None,
    };

    if let Some(sk) = signing_key {
        use ed25519_dalek::Signer;
        let msg = release.signing_bytes();
        let sig = sk.sign(&msg);
        release.signature = sig.to_bytes().to_vec();
    }

    Ok(release)
}

/// Extract an `ed25519_dalek::VerifyingKey` from a libp2p PeerId string.
///
/// libp2p Ed25519 PeerIds embed the protobuf-encoded 32-byte public key in
/// the PeerId's identity multihash (multihash code 0x00), so the public key
/// can be recovered without any out-of-band distribution.
///
/// Returns `Err("bad_peer_id")` if the string cannot be parsed as a PeerId,
/// `Err("no_inline_pubkey")` if the multihash is SHA-256 (i.e. the key was
/// not Ed25519 or the encoding is not identity), and `Err("bad_pubkey")` if
/// the embedded bytes cannot be decoded as an Ed25519 key.
fn ed25519_vk_from_peer_id_str(
    peer_id_str: &str,
) -> Result<ed25519_dalek::VerifyingKey, &'static str> {
    let peer_id: PeerId = peer_id_str.parse().map_err(|_| "bad_peer_id")?;
    // Identity multihash embeds the protobuf-encoded public key in its digest.
    let mh = peer_id.as_ref();
    if mh.code() != 0x00 {
        return Err("no_inline_pubkey");
    }
    let pk =
        libp2p::identity::PublicKey::try_decode_protobuf(mh.digest()).map_err(|_| "bad_pubkey")?;
    let ed_pk = pk.try_into_ed25519().map_err(|_| "bad_pubkey")?;
    ed25519_dalek::VerifyingKey::from_bytes(&ed_pk.to_bytes()).map_err(|_| "bad_pubkey")
}

/// Verify the Ed25519 signature on an `EpochKeyRelease` against the
/// public key embedded in the publisher's PeerId identity multihash.
///
/// Returns `Ok(())` on success, `Err(reason)` where `reason` is one of
/// `"bad_peer_id"`, `"no_inline_pubkey"`, `"bad_pubkey"`, or `"bad_sig"`.
fn verify_epoch_key_release_signature(
    release: &EpochKeyRelease,
    publisher_peer_id_str: &str,
) -> Result<(), &'static str> {
    let vk = ed25519_vk_from_peer_id_str(publisher_peer_id_str)?;
    let msg = release.signing_bytes();
    let sig_bytes: [u8; 64] = release
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "bad_sig")?;
    use ed25519_dalek::Verifier;
    vk.verify(&msg, &ed25519_dalek::Signature::from_bytes(&sig_bytes))
        .map_err(|_| "bad_sig")
}

/// Derive a libp2p Ed25519 identity from a 32-byte secret seed, returning
/// both the [`ed25519_dalek::SigningKey`] (for signing `EpochKeyRelease`
/// bodies) and the matching `PeerId` string from which a receiver recovers
/// the verifying key in [`ed25519_vk_from_peer_id_str`].
///
/// Exposed (non-`cfg(test)`) so integration tests in sibling crates can
/// construct a *signed* publisher identity — required now that
/// [`DdsNode::install_epoch_key_release`] makes the publisher signature
/// mandatory (AUDIT-2026-06-11 C2) — without taking a direct libp2p
/// dependency. Forward inverse of [`ed25519_vk_from_peer_id_str`].
pub fn ed25519_identity_from_seed(seed: [u8; 32]) -> (ed25519_dalek::SigningKey, String) {
    let dalek = ed25519_dalek::SigningKey::from_bytes(&seed);
    let kp = libp2p::identity::Keypair::ed25519_from_bytes(seed)
        .expect("ed25519 keypair from 32-byte seed");
    let peer_id = kp.public().to_peer_id().to_string();
    (dalek, peer_id)
}

/// **M-9 (security review)**: return `true` if a revocation or burn
/// token's `iat` is within `REVOCATION_REPLAY_WINDOW_SECS` of the
/// local wall clock — i.e. neither far in the future (clock skew or
/// malicious) nor far in the past (replay). `iat == 0` is accepted
/// (legacy unstamped tokens from very old exports) to avoid a
/// wholesale rejection of pre-stamp revocations.
fn revocation_within_replay_window(iat: u64) -> bool {
    if iat == 0 {
        return true;
    }
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => return true, // clock pre-1970: don't gate
    };
    // Permit small forward clock skew (up to 1 hour) but reject
    // anything beyond the replay window backwards.
    if iat > now.saturating_add(REVOCATION_FORWARD_SKEW_SECS) {
        return false;
    }
    now.saturating_sub(iat) <= REVOCATION_REPLAY_WINDOW_SECS
}

/// **Third review round (2026-10-17)** — at most this many rejection
/// entries are written to the local audit chain per
/// [`REJECTION_AUDIT_WINDOW`]; see `DdsNode::emit_audit_from_ingest`.
const REJECTION_AUDIT_MAX_PER_WINDOW: u32 = 20;
const REJECTION_AUDIT_WINDOW: Duration = Duration::from_secs(60);

/// Forward clock-skew tolerance shared by [`revocation_within_replay_window`]
/// and [`iat_not_from_future`].
const REVOCATION_FORWARD_SKEW_SECS: u64 = 3600;

/// **Single-node review 2026-10-13** — the forward-skew half of M-9 only:
/// `true` unless the revoke/burn `iat` is more than an hour in the future.
/// Used by the anti-entropy sync path, where an *old* genuine revocation
/// is exactly what a node that was offline needs to receive (see the
/// call site in `apply_decrypted_sync_response`).
fn iat_not_from_future(iat: u64) -> bool {
    if iat == 0 {
        return true;
    }
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => return true,
    };
    iat <= now.saturating_add(REVOCATION_FORWARD_SKEW_SECS)
}

/// **AUDIT-2026-06-11 C1 (defense-in-depth)** — a `DdsSelfUpdateDocument`
/// Attest token must be fresh to count toward the K-of-M quorum, mirroring
/// the revoke/burn replay window. This bounds how long a genuinely-signed
/// self-update manifest stays replayable; the primary anti-rollback control
/// is the version-monotonicity gate in `DdsSelfUpdateDocument::evaluate`.
fn self_update_within_replay_window(iat: u64) -> bool {
    revocation_within_replay_window(iat)
}

/// Z-3 Phase A.1 audit-action vocabulary helpers (observability-plan.md).
/// `Attest` and `Vouch` tokens flow through `ingest_operation`; the
/// dedicated `Revoke` and `Burn` topics have their own ingest paths
/// and pass their action strings inline.
fn accepted_action_for(kind: &TokenKind) -> &'static str {
    match kind {
        TokenKind::Attest => "attest",
        TokenKind::Vouch => "vouch",
        TokenKind::Revoke => "revoke",
        TokenKind::Burn => "burn",
    }
}

fn rejected_action_for(kind: &TokenKind) -> &'static str {
    match kind {
        TokenKind::Attest => "attest.rejected",
        TokenKind::Vouch => "vouch.rejected",
        TokenKind::Revoke => "revoke.rejected",
        TokenKind::Burn => "burn.rejected",
    }
}

/// **C-3 (security review)**: return `true` unless the token is an
/// attestation embedding one of the publisher-gated document types
/// (Windows policy, macOS policy, software assignment) whose issuer
/// does NOT hold the matching `dds:policy-publisher-*` /
/// `dds:software-publisher` capability chained to a trusted root.
///
/// Build a deterministic synthetic `Operation` for a token that
/// arrived on a side-channel topic (Revocation / Burn). The sync
/// protocol carries (op, token) pairs — using a stable id keyed on
/// the token's JTI ensures the publisher and any relay node compute
/// the same cache key, so the responder's `known_op_ids` filter
/// correctly dedupes when the requester already has the token.
/// Build one peer's [`PeerProbeResult`] from a decrypted probe
/// response. Pure so the decision table is unit-testable without a
/// libp2p session.
///
/// Honesty rule (PQ-DEFAULT-2 follow-up): a probed JTI counts as
/// *present* only on positive evidence (its token decrypted and
/// decoded). Absence is *definitive* only when every returned payload
/// was readable (`dropped == 0`) and the response wasn't truncated.
/// When payloads were dropped (usually: the responder's epoch key
/// isn't cached yet) and not every target was proven present, the
/// result carries an `error` so callers treat it as inconclusive and
/// retry — never as "the peer doesn't have it".
/// **L-10 (pre-prod review 2026-07-24)** — clamp an inbound
/// [`SyncResponse`] to [`SYNC_MAX_RESPONSE_ENTRIES`] entries per list.
///
/// Mirrors the cap the serving side already applies to its own
/// responses, so this is a no-op against any well-behaved peer and a
/// hard ceiling against one that decides to answer a one-line
/// `SyncRequest` with a hundred thousand payloads. Truncation is logged
/// at `warn` rather than silently applied — a legitimate peer hitting it
/// would be a protocol bug worth seeing.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The same rule as `AdmissionCert::verify_with_domain`.
fn cert_expired(cert: &dds_domain::AdmissionCert, now_unix: u64) -> bool {
    cert.body.expires_at.is_some_and(|exp| now_unix > exp)
}

/// How the network layer is set up for this configuration.
fn swarm_config(config: &NodeConfig, domain_id: DomainId) -> SwarmConfig {
    let mut connection_caps =
        dds_net::transport::ConnectionCaps::from(config.network.connection_limits);
    if config.network.listens_on_websocket()
        && config
            .network
            .connection_limits
            .max_pending_incoming
            .is_none()
    {
        connection_caps.max_pending_incoming = WEBSOCKET_MAX_PENDING_INCOMING;
    }
    // A silent stranger holds an incoming slot until the limit runs out, so
    // only a node that listens nowhere waits longer.
    let dials_only = config.network.listen_addrs().next().is_none();
    SwarmConfig {
        heartbeat_interval: Duration::from_secs(config.network.heartbeat_secs),
        domain_tag: domain_id.protocol_tag(),
        idle_timeout: Duration::from_secs(config.network.idle_timeout_secs),
        mdns_enabled: config.network.mdns_enabled,
        // **M-1 (pre-prod review 2026-07-24)** — swarm-layer inbound
        // connection ceilings; see `ConnectionLimitsConfig`.
        connection_caps,
        tls: config.network.tls_files(),
        connection_timeout: if dials_only && config.network.uses_websocket() {
            WEBSOCKET_CONNECTION_TIMEOUT
        } else {
            CONNECTION_TIMEOUT
        },
        // Through a tunnel or proxy every peer comes from its address.
        ip_colocation_scoring: !config.network.listens_on_websocket(),
        // Strangers reached through HTTPS need not learn our local addresses.
        hide_listen_addrs: config.network.has_websocket_address(),
    }
}

fn truncate_sync_response(peer: PeerId, mut resp: SyncResponse) -> SyncResponse {
    if resp.payloads.len() > SYNC_MAX_RESPONSE_ENTRIES {
        warn!(
            %peer,
            received = resp.payloads.len(),
            cap = SYNC_MAX_RESPONSE_ENTRIES,
            "L-10: truncating oversized sync response (plaintext payloads)"
        );
        resp.payloads.truncate(SYNC_MAX_RESPONSE_ENTRIES);
        // A truncated response is by definition not the whole diff;
        // clearing `complete` keeps anti-entropy pulling and stops the
        // probe path treating a missing JTI as definitively absent.
        resp.complete = false;
    }
    if resp.enc_payloads.len() > SYNC_MAX_RESPONSE_ENTRIES {
        warn!(
            %peer,
            received = resp.enc_payloads.len(),
            cap = SYNC_MAX_RESPONSE_ENTRIES,
            "L-10: truncating oversized sync response (encrypted payloads)"
        );
        resp.enc_payloads.truncate(SYNC_MAX_RESPONSE_ENTRIES);
        resp.complete = false;
    }
    resp
}

/// The answer for a peer that gave none.
fn failed_probe_result(peer: &PeerId, error: String) -> PeerProbeResult {
    PeerProbeResult {
        peer_id: peer.to_string(),
        present_jtis: Vec::new(),
        complete: false,
        error: Some(error),
    }
}

fn probe_result_from_response(
    peer_id: &str,
    targets: &[String],
    present: &BTreeSet<String>,
    dropped: usize,
    complete: bool,
) -> PeerProbeResult {
    let present_jtis: Vec<String> = targets
        .iter()
        .filter(|j| present.contains(j.as_str()))
        .cloned()
        .collect();
    let all_present = present_jtis.len() == targets.len();
    let error = if dropped > 0 && !all_present {
        Some(format!(
            "{dropped} sync payload(s) from this peer could not be decrypted \
             (epoch key not yet exchanged) — absence is inconclusive, retry shortly"
        ))
    } else {
        None
    };
    PeerProbeResult {
        peer_id: peer_id.to_string(),
        present_jtis,
        complete: complete && dropped == 0,
        error,
    }
}

fn synthetic_op_for_token(token: &Token) -> Operation {
    Operation {
        id: format!("op-{}", token.payload.jti),
        author: token.payload.iss.clone(),
        deps: Vec::new(),
        data: Vec::new(),
        timestamp: 0,
    }
}

/// Non-publisher tokens (user-auth attestations, device joins,
/// vouches, revocations, burns) are always accepted here — this
/// gate is specifically for the unauthenticated-remote-state
/// injection path the security review called out as C-3.
/// Phase D.2 — Compute the SHA-256 of a token's body bytes, used as the
/// content-identity key for the multi-sig accumulator. Tokens with the same
/// document content (same version, artifacts, rollout policy) share the same
/// hash regardless of issuer or JTI.
fn self_update_content_hash(token: &Token) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let body = token.payload.body_cbor.as_deref().unwrap_or(&[]);
    let mut h = Sha256::new();
    h.update(body);
    h.finalize().into()
}

/// Phase D.2 — Derive the quorum threshold K from the publisher count M.
///
/// K = max(2, ⌈M/2⌉) so that:
/// - A single-admin deployment (M=1) still requires 2 signatures → impossible
///   to satisfy, which is intentional: self-update should not be possible with
///   a single key. Operators must provision at least 2 self-update publishers.
/// - A two-admin deployment (M=2) requires both to sign (K=2).
/// - A five-admin deployment (M=5) requires 3 of 5 to sign (K=3).
fn self_update_quorum_k(m: usize) -> usize {
    m.div_ceil(2).max(2)
}

/// Parse the application release version (from the repo-root `VERSION` file,
/// injected as `DDS_VERSION` at compile time by `build.rs`) into a
/// [`dds_domain::types::SemVer`] so that `Pinned` rollout policies can compare
/// against the installed version. Returns `None` if the string is malformed.
fn installed_semver() -> Option<dds_domain::types::SemVer> {
    let v = env!("DDS_VERSION");
    let mut parts = v.splitn(3, '.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    Some(dds_domain::types::SemVer {
        major,
        minor,
        patch,
    })
}

/// Phase D.5 — Return `true` if the token payload contains a
/// `DdsSelfUpdateDocument` whose rollout policy is `RolloutPolicy::Halt`.
/// Used to clear all other pending accumulator entries when a Halt reaches
/// quorum, so no queued non-halted update can fire while the halt is active.
fn is_self_update_halt(payload: &dds_core::token::TokenPayload) -> bool {
    use dds_domain::{DomainDocument, types::RolloutPolicy};
    matches!(
        dds_domain::DdsSelfUpdateDocument::extract(payload),
        Ok(Some(doc)) if matches!(doc.rollout, RolloutPolicy::Halt)
    )
}

/// Phase D.2 hardening — confirm a `DdsSelfUpdateDocument` token clears the
/// same cryptographic bar the gossip ingest path enforces through
/// [`dds_core::trust::TrustGraph::add_token`] before it may be counted toward
/// the K-of-M quorum: canonical shape, a valid issuer signature, and an
/// issuer URN cryptographically bound to the signing key.
///
/// The gossip path satisfies this implicitly — it only reaches
/// [`DdsNode::check_self_update_quorum_and_maybe_apply`] after `add_token`
/// already succeeded. The anti-entropy **sync** path does not: its pre-apply
/// filter runs only the publisher-capability gate, and
/// `apply_sync_payloads_with_graph` merely *counts* signature / issuer-binding
/// rejections without removing the offending payloads from the batch the
/// quorum loop iterates. Without this gate a single admitted, non-publisher
/// peer could submit K self-update payloads — each carrying a real publisher's
/// `iss` URN (public information) but the attacker's own key and signature, so
/// `publisher_capability_ok` passes on the URN while `verify_issuer_binding`
/// would have failed — and reach quorum with zero publisher keys, defeating
/// the entire multi-signature control. Verifying here keeps both call sites
/// safe and localises the invariant to the accumulator.
fn self_update_token_quorum_eligible(token: &Token) -> Result<(), dds_core::token::TokenError> {
    token.validate_shape()?;
    token.verify_signature()?;
    token.verify_issuer_binding()?;
    Ok(())
}

fn publisher_capability_ok(
    token: &Token,
    trust_graph: &Arc<RwLock<TrustGraph>>,
    trusted_roots: &BTreeSet<String>,
) -> bool {
    use dds_core::token::purpose;
    use dds_domain::body_types;

    if token.payload.kind != TokenKind::Attest {
        return true;
    }
    let body_type = match token.payload.body_type.as_deref() {
        Some(bt) => bt,
        None => return true,
    };
    let required = match body_type {
        body_types::WINDOWS_POLICY => purpose::POLICY_PUBLISHER_WINDOWS,
        body_types::MACOS_POLICY => purpose::POLICY_PUBLISHER_MACOS,
        // AUDIT-2026-06-11 #16: LinuxPolicyDocument was missing from this C-3
        // ingest gate, so one admitted peer could seed unauthorized Linux
        // policy into every peer's trust graph (and have it propagate). Gate it
        // like the Windows/macOS policy publishers.
        body_types::LINUX_POLICY => purpose::POLICY_PUBLISHER_LINUX,
        body_types::SOFTWARE_ASSIGNMENT => purpose::SOFTWARE_PUBLISHER,
        // Phase D.2: require the dedicated SELF_UPDATE_PUBLISHER capability.
        // K-of-M quorum enforcement runs after the capability gate in
        // DdsNode::check_self_update_quorum_and_maybe_apply.
        body_types::DDS_SELF_UPDATE => purpose::SELF_UPDATE_PUBLISHER,
        _ => return true,
    };
    let g = match trust_graph.read() {
        Ok(g) => g,
        // Defensive: if the lock is poisoned, prefer to err on the
        // side of rejecting the token rather than panicking the event
        // loop or silently admitting a potentially rogue token.
        Err(_) => return false,
    };
    let ok = g.has_purpose(&token.payload.iss, required, trusted_roots);
    crate::telemetry::record_purpose_lookup(if ok { "ok" } else { "denied" });
    ok
}

/// SC-5 Phase B.1 follow-on — ingest-time fail-closed gate on
/// `SoftwareAssignment::publisher_identity` shape. Mirrors the C-3
/// pattern: filtering only at serve time
/// ([`crate::service::LocalService::list_applicable_software`])
/// still admits the rogue token into the trust graph and lets it
/// propagate to peers whose serve-time filters might be older or
/// patched differently. An empty Authenticode subject or a
/// wrong-shape Apple Team ID would silently match nothing on the
/// downstream agent — observationally indistinguishable from "no
/// publisher pinning", which is exactly the silent downgrade the
/// two-signature gate is meant to prevent.
///
/// Returns `true` (admit) when the token does not carry a
/// `SoftwareAssignment` body, when the body decodes cleanly without a
/// `publisher_identity` (legacy v1 publishers), or when the embedded
/// `publisher_identity` passes
/// [`dds_domain::PublisherIdentity::validate`]. Returns `false` only
/// for a CBOR-decodable `SoftwareAssignment` whose `publisher_identity`
/// is malformed. CBOR decode failures are *not* this gate's
/// responsibility — they surface separately through the existing
/// `SyncResult::errors` path and through the per-token validation
/// guard at the top of [`DdsNode::ingest_operation`].
fn software_publisher_identity_ok(token: &Token) -> bool {
    use dds_domain::{DomainDocument, SoftwareAssignment, body_types};

    if token.payload.kind != TokenKind::Attest {
        return true;
    }
    let body_type = match token.payload.body_type.as_deref() {
        Some(bt) => bt,
        None => return true,
    };
    if body_type != body_types::SOFTWARE_ASSIGNMENT {
        return true;
    }
    let doc = match SoftwareAssignment::extract(&token.payload) {
        Ok(Some(d)) => d,
        // No body / different body type — handled by other gates.
        Ok(None) => return true,
        // Decode failure — not this gate's concern; the upstream
        // ingest paths already surface decode errors.
        Err(_) => return true,
    };
    match doc.publisher_identity.as_ref() {
        Some(pi) => pi.validate().is_ok(),
        None => true,
    }
}

/// **Phase A2** — verify a challenge-response signature from a peer's
/// `AdmissionResponse::challenge_signature` against the public key in the
/// peer's cert body (`AdmissionBody::admission_pubkey`).
///
/// Returns `Ok(())` on success; `Err(reason)` with a short human-readable
/// description on failure. Callers log the reason at `warn!` level.
fn verify_admission_challenge(
    pubkey: &dds_core::key_provider::AdmissionPublicKey,
    challenge: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    use dds_core::key_provider::AdmissionPublicKey;
    match pubkey {
        AdmissionPublicKey::Ed25519(key_bytes) => {
            use ed25519_dalek::Verifier as _;
            let arr: [u8; 32] = key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "ed25519 pubkey is not 32 bytes")?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&arr)
                .map_err(|_| "ed25519 pubkey is invalid")?;
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| "ed25519 signature is not 64 bytes")?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            vk.verify(challenge, &sig)
                .map_err(|_| "ed25519 challenge signature invalid")
        }
        AdmissionPublicKey::EcdsaP256(key_bytes) => {
            use p256::ecdsa::{
                Signature as P256Signature, VerifyingKey as P256VerifyingKey,
                signature::Verifier as _,
            };
            let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| "ecdsa-p256 pubkey is invalid")?;
            let sig = P256Signature::from_der(signature)
                .or_else(|_| P256Signature::from_slice(signature))
                .map_err(|_| "ecdsa-p256 signature is invalid")?;
            vk.verify(challenge, &sig)
                .map_err(|_| "ecdsa-p256 challenge signature invalid")
        }
    }
}

/// **FIX 1 (watchdog remediation)** — outcome of evaluating one
/// still-connected-but-unadmitted peer on the admission-retry tick. Kept a
/// plain three-way enum so the decision is a pure, exhaustively-tested
/// function ([`decide`]) with no swarm or map access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryAction {
    /// Send another `AdmissionRequest` (under the attempt cap, cooldown
    /// elapsed).
    Send,
    /// Do nothing this tick (still inside the per-send cooldown).
    Skip,
    /// Give up: disconnect the peer and denylist it (attempt cap reached).
    Disconnect,
}

/// **FIX 1** — pure decision for one stuck peer, extracted from
/// [`DdsNode::retry_unadmitted_peers`] so the branch logic is unit-testable
/// without a live swarm.
///
/// * `attempts` — how many `AdmissionRequest`s we have already sent this
///   peer in the current connection lifecycle.
/// * `last_outbound` — when we last sent one; `None` means we never have
///   (treated as "cooldown elapsed").
/// * `now` — the tick's clock read.
/// * `max` / `cooldown` — [`MAX_ADMISSION_ATTEMPTS`] /
///   [`ADMISSION_RETRY_COOLDOWN`] in production; parameters here purely so
///   the tests can pin small values.
///
/// The attempt cap is checked **first**, so a peer that has exhausted its
/// budget is disconnected even if it is still inside the per-send cooldown.
fn decide(
    attempts: u32,
    last_outbound: Option<Instant>,
    now: Instant,
    max: u32,
    cooldown: Duration,
) -> RetryAction {
    if attempts >= max {
        return RetryAction::Disconnect;
    }
    if let Some(last) = last_outbound {
        if now.duration_since(last) < cooldown {
            return RetryAction::Skip;
        }
    }
    RetryAction::Send
}

/// **FIX 1** — pure predicate: is a denylist entry still in force at `now`?
/// Expiry is exclusive: exactly at `until` the entry is considered expired
/// (re-admission allowed), matching the pruning in
/// [`DdsNode::retry_unadmitted_peers`] (`retain(|_, until| now < *until)`).
fn denylist_active(now: Instant, until: Instant) -> bool {
    now < until
}

#[cfg(test)]
mod prod_review_2026_07_24_tests {
    //! Unit coverage for the 2026-07-24 pre-production review fixes that
    //! live in free functions rather than on `DdsNode`.

    use super::*;

    fn payload(n: usize) -> Vec<SyncPayload> {
        (0..n)
            .map(|i| SyncPayload {
                op_bytes: vec![i as u8],
                token_bytes: vec![i as u8],
            })
            .collect()
    }

    /// **L-10** — an oversized plaintext payload list is clamped to the
    /// same ceiling the serving side enforces on its own responses.
    ///
    /// Every entry costs a CBOR decode, a signature verify and a trust
    /// graph insert, so an admitted peer answering one cheap
    /// `SyncRequest` with an unbounded list was CPU amplification.
    #[test]
    fn l10_truncates_oversized_plaintext_payloads() {
        let peer = PeerId::random();
        let resp = SyncResponse {
            payloads: payload(SYNC_MAX_RESPONSE_ENTRIES + 500),
            complete: true,
            enc_payloads: Vec::new(),
        };
        let clamped = truncate_sync_response(peer, resp);
        assert_eq!(clamped.payloads.len(), SYNC_MAX_RESPONSE_ENTRIES);
        assert!(
            !clamped.complete,
            "L-10: a truncated response is not the whole diff — `complete` must be cleared so \
             anti-entropy keeps pulling and the probe cannot report a definitive absence"
        );
    }

    /// **L-10** — the same ceiling applies to the `enc-v3` list, which
    /// additionally costs an AEAD open per entry.
    #[test]
    fn l10_truncates_oversized_encrypted_payloads() {
        let peer = PeerId::random();
        let resp = SyncResponse {
            payloads: Vec::new(),
            complete: true,
            enc_payloads: (0..SYNC_MAX_RESPONSE_ENTRIES + 10)
                .map(|i| vec![i as u8])
                .collect(),
        };
        let clamped = truncate_sync_response(peer, resp);
        assert_eq!(clamped.enc_payloads.len(), SYNC_MAX_RESPONSE_ENTRIES);
        assert!(!clamped.complete);
    }

    /// **L-10** — a well-behaved peer is untouched, including its
    /// `complete` flag. Without this the clamp would silently break
    /// anti-entropy's convergence signal on every normal response.
    #[test]
    fn l10_leaves_a_well_behaved_response_untouched() {
        let peer = PeerId::random();
        let resp = SyncResponse {
            payloads: payload(10),
            complete: true,
            enc_payloads: Vec::new(),
        };
        let clamped = truncate_sync_response(peer, resp);
        assert_eq!(clamped.payloads.len(), 10);
        assert!(
            clamped.complete,
            "an in-bounds response must keep `complete` — the flag drives convergence"
        );
    }

    /// **L-10** — exactly at the cap is in-bounds, not truncated.
    #[test]
    fn l10_boundary_at_the_cap_is_not_truncated() {
        let peer = PeerId::random();
        let resp = SyncResponse {
            payloads: payload(SYNC_MAX_RESPONSE_ENTRIES),
            complete: true,
            enc_payloads: Vec::new(),
        };
        let clamped = truncate_sync_response(peer, resp);
        assert_eq!(clamped.payloads.len(), SYNC_MAX_RESPONSE_ENTRIES);
        assert!(clamped.complete);
    }
}

#[cfg(test)]
mod admission_challenge_tests {
    //! Phase A2 — unit coverage for [`verify_admission_challenge`].
    //!
    //! Each test constructs a real key, signs a challenge, and exercises
    //! one branch of the verifier. The negative paths confirm the function
    //! returns `Err` (not `Ok`) and does not panic.

    use super::*;
    use dds_core::key_provider::AdmissionPublicKey;

    fn ed25519_keypair() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)
    }

    #[test]
    fn ed25519_valid_signature_accepted() {
        let sk = ed25519_keypair();
        let vk = sk.verifying_key();
        let pubkey = AdmissionPublicKey::Ed25519(vk.to_bytes().to_vec());
        let challenge = b"h12-challenge-nonce-abcdefghij12";
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(challenge).to_bytes().to_vec();
        assert!(verify_admission_challenge(&pubkey, challenge, &sig).is_ok());
    }

    #[test]
    fn ed25519_wrong_signature_rejected() {
        let sk = ed25519_keypair();
        let vk = sk.verifying_key();
        let pubkey = AdmissionPublicKey::Ed25519(vk.to_bytes().to_vec());
        let challenge = b"h12-challenge-nonce-abcdefghij12";
        // Sign a different message — signature will not verify against challenge.
        use ed25519_dalek::Signer as _;
        let sig = sk
            .sign(b"wrong-message-entirely-different")
            .to_bytes()
            .to_vec();
        assert!(verify_admission_challenge(&pubkey, challenge, &sig).is_err());
    }

    #[test]
    fn ed25519_wrong_key_rejected() {
        // Sign with one key, verify against a different key's public bytes.
        let sk_signer = ed25519_keypair();
        let sk_other = ed25519_keypair();
        let pubkey = AdmissionPublicKey::Ed25519(sk_other.verifying_key().to_bytes().to_vec());
        let challenge = b"h12-challenge-nonce-abcdefghij12";
        use ed25519_dalek::Signer as _;
        let sig = sk_signer.sign(challenge).to_bytes().to_vec();
        assert!(verify_admission_challenge(&pubkey, challenge, &sig).is_err());
    }

    #[test]
    fn ed25519_bad_pubkey_length_rejected() {
        let pubkey = AdmissionPublicKey::Ed25519(vec![0u8; 16]); // wrong length
        let sig = vec![0u8; 64];
        assert!(verify_admission_challenge(&pubkey, b"challenge", &sig).is_err());
    }

    #[test]
    fn ed25519_bad_signature_length_rejected() {
        let sk = ed25519_keypair();
        let pubkey = AdmissionPublicKey::Ed25519(sk.verifying_key().to_bytes().to_vec());
        let sig = vec![0u8; 32]; // Ed25519 sigs must be 64 bytes
        assert!(verify_admission_challenge(&pubkey, b"challenge", &sig).is_err());
    }

    #[test]
    fn ecdsa_p256_valid_signature_accepted() {
        use p256::ecdsa::{SigningKey as P256SigningKey, signature::Signer as _};
        let sk = P256SigningKey::random(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        let pubkey_bytes = vk.to_encoded_point(true).as_bytes().to_vec(); // SEC1 compressed
        let pubkey = AdmissionPublicKey::EcdsaP256(pubkey_bytes);
        let challenge = b"h12-challenge-nonce-abcdefghij12";
        let sig: p256::ecdsa::Signature = sk.sign(challenge);
        // Use fixed-size r||s encoding; verify_admission_challenge accepts
        // both DER and fixed-size via from_der || from_slice.
        let sig_bytes = sig.to_bytes().to_vec();
        assert!(verify_admission_challenge(&pubkey, challenge, &sig_bytes).is_ok());
    }

    #[test]
    fn ecdsa_p256_wrong_signature_rejected() {
        use p256::ecdsa::{SigningKey as P256SigningKey, signature::Signer as _};
        let sk = P256SigningKey::random(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        let pubkey_bytes = vk.to_encoded_point(true).as_bytes().to_vec();
        let pubkey = AdmissionPublicKey::EcdsaP256(pubkey_bytes);
        let sig: p256::ecdsa::Signature = sk.sign(b"wrong-message");
        let sig_bytes = sig.to_bytes().to_vec();
        assert!(verify_admission_challenge(&pubkey, b"correct-challenge", &sig_bytes).is_err());
    }

    #[test]
    fn ecdsa_p256_bad_pubkey_rejected() {
        let pubkey = AdmissionPublicKey::EcdsaP256(vec![0u8; 33]); // all-zero is invalid
        let sig = vec![0u8; 64];
        assert!(verify_admission_challenge(&pubkey, b"challenge", &sig).is_err());
    }
}

#[cfg(test)]
mod admission_retry_tests {
    //! **FIX 1 (watchdog remediation)** — unit coverage for the pure
    //! admission-retry decision helpers [`decide`] and [`denylist_active`].
    //!
    //! These exercise the exact branch logic that
    //! [`DdsNode::retry_unadmitted_peers`] and the `ConnectionEstablished`
    //! denylist gate delegate to, without needing a live swarm. The `&mut
    //! self` shell that mutates the maps and calls `disconnect_peer_id` is
    //! deliberately left out of scope — it has no logic beyond wiring these
    //! decisions to side effects.

    use super::*;

    // Small, explicit values so the boundaries are unambiguous.
    const MAX: u32 = 5;
    const COOLDOWN: Duration = Duration::from_secs(60);

    #[test]
    fn decide_under_cap_with_cooldown_elapsed_sends() {
        // attempts == MAX - 1 (still under the cap) and no prior send
        // (cooldown vacuously elapsed) => Send.
        let now = Instant::now();
        assert_eq!(decide(MAX - 1, None, now, MAX, COOLDOWN), RetryAction::Send);
    }

    #[test]
    fn decide_at_cap_disconnects() {
        // attempts == MAX => Disconnect, regardless of cooldown state.
        let now = Instant::now();
        assert_eq!(
            decide(MAX, None, now, MAX, COOLDOWN),
            RetryAction::Disconnect
        );
    }

    #[test]
    fn decide_at_cap_disconnects_even_inside_cooldown() {
        // The attempt cap is checked first: an exhausted peer is
        // disconnected even though its last send was just now.
        let now = Instant::now();
        assert_eq!(
            decide(MAX, Some(now), now, MAX, COOLDOWN),
            RetryAction::Disconnect
        );
    }

    #[test]
    fn decide_over_cap_disconnects() {
        // Defensive: attempts strictly greater than MAX still disconnects.
        let now = Instant::now();
        assert_eq!(
            decide(MAX + 3, None, now, MAX, COOLDOWN),
            RetryAction::Disconnect
        );
    }

    #[test]
    fn decide_cooldown_live_skips() {
        // Under the cap but the last send was within the cooldown => Skip.
        let now = Instant::now();
        let last = now - Duration::from_secs(30); // 30s < 60s cooldown
        assert_eq!(decide(2, Some(last), now, MAX, COOLDOWN), RetryAction::Skip);
    }

    #[test]
    fn decide_cooldown_boundary_exclusive_sends() {
        // Exactly at the cooldown boundary is treated as elapsed (the
        // comparison is `< cooldown`, not `<=`), so we Send.
        let now = Instant::now();
        let last = now - COOLDOWN; // duration_since == cooldown, not < cooldown
        assert_eq!(decide(2, Some(last), now, MAX, COOLDOWN), RetryAction::Send);
    }

    #[test]
    fn decide_cooldown_expired_sends() {
        // Under the cap and the last send is comfortably older than the
        // cooldown => Send.
        let now = Instant::now();
        let last = now - Duration::from_secs(120); // 120s > 60s cooldown
        assert_eq!(decide(2, Some(last), now, MAX, COOLDOWN), RetryAction::Send);
    }

    #[test]
    fn denylist_active_before_expiry_true() {
        let now = Instant::now();
        let until = now + Duration::from_secs(1);
        assert!(denylist_active(now, until));
    }

    #[test]
    fn denylist_active_at_expiry_false() {
        // Exclusive expiry: at exactly `until` the entry is expired.
        let now = Instant::now();
        assert!(!denylist_active(now, now));
    }

    #[test]
    fn denylist_active_after_expiry_false() {
        let now = Instant::now();
        let until = now - Duration::from_secs(1);
        assert!(!denylist_active(now, until));
    }
}

#[cfg(test)]
mod publisher_identity_gate_tests {
    //! SC-5 Phase B.1 follow-on — unit coverage for
    //! [`software_publisher_identity_ok`], the ingest-side fail-closed
    //! gate that mirrors C-3's `publisher_capability_ok` for the
    //! `SoftwareAssignment::publisher_identity` shape invariants.
    //!
    //! Both ingest call sites (gossip in
    //! [`DdsNode::ingest_operation`] and sync in
    //! [`DdsNode::handle_sync_response`]) route through this helper, so
    //! covering it directly covers both wire paths.
    use super::*;
    use dds_core::identity::Identity;
    use dds_core::token::{Token, TokenKind, TokenPayload};
    use dds_domain::DomainDocument;
    use dds_domain::body_types;
    use dds_domain::types::{InstallAction, PolicyScope, PublisherIdentity, SoftwareAssignment};
    use rand::rngs::OsRng;

    fn make_software_token(publisher_identity: Option<PublisherIdentity>) -> Token {
        let ident = Identity::generate("publisher", &mut OsRng);
        let pkg = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.app".to_string(),
            display_name: "Example".to_string(),
            version: "1.0.0".to_string(),
            source: "https://example.test/app.msi".to_string(),
            sha256: "0".repeat(64),
            action: InstallAction::Install,
            scope: PolicyScope {
                device_tags: Vec::new(),
                org_units: Vec::new(),
                identity_urns: Vec::new(),
            },
            silent: true,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: None,
            publisher_identity,
            enforcement: dds_domain::types::Enforcement::Enforce,
        };
        let mut payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "ingest-pi-test".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: None,
            body_cbor: None,
        };
        pkg.embed(&mut payload).expect("embed software assignment");
        Token::sign(payload, &ident.signing_key).expect("sign attest token")
    }

    #[test]
    fn admits_software_token_without_publisher_identity() {
        let token = make_software_token(None);
        assert!(software_publisher_identity_ok(&token));
    }

    #[test]
    fn admits_software_token_with_valid_authenticode_publisher() {
        let token = make_software_token(Some(PublisherIdentity::Authenticode {
            subject: "Example Corp".to_string(),
            root_thumbprint: Some("a".repeat(40)),
        }));
        assert!(software_publisher_identity_ok(&token));
    }

    #[test]
    fn admits_software_token_with_valid_apple_publisher() {
        let token = make_software_token(Some(PublisherIdentity::AppleDeveloperId {
            team_id: "ABCDE12345".to_string(),
        }));
        assert!(software_publisher_identity_ok(&token));
    }

    #[test]
    fn rejects_software_token_with_empty_authenticode_subject() {
        let token = make_software_token(Some(PublisherIdentity::Authenticode {
            subject: String::new(),
            root_thumbprint: None,
        }));
        assert!(!software_publisher_identity_ok(&token));
    }

    #[test]
    fn rejects_software_token_with_malformed_root_thumbprint() {
        let token = make_software_token(Some(PublisherIdentity::Authenticode {
            subject: "Example Corp".to_string(),
            // Uppercase hex — validate() requires lowercase.
            root_thumbprint: Some("A".repeat(40)),
        }));
        assert!(!software_publisher_identity_ok(&token));
    }

    #[test]
    fn rejects_software_token_with_malformed_apple_team_id() {
        let token = make_software_token(Some(PublisherIdentity::AppleDeveloperId {
            // Lowercase — validate() requires uppercase alphanumerics.
            team_id: "abcde12345".to_string(),
        }));
        assert!(!software_publisher_identity_ok(&token));
    }

    #[test]
    fn admits_non_attest_tokens_unconditionally() {
        let ident = Identity::generate("revoker", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "revoke-test".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Revoke,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: Some("target-jti".to_string()),
            iat: 1714605000,
            // Revoke tokens must not carry an `exp` (RevocationMustNotExpire).
            exp: None,
            body_type: None,
            body_cbor: None,
        };
        let token = Token::sign(payload, &ident.signing_key).expect("sign");
        assert!(software_publisher_identity_ok(&token));
    }

    #[test]
    fn admits_attest_tokens_with_no_body() {
        let ident = Identity::generate("attester", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "no-body-test".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: Some("dds:directory-entry".to_string()),
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: None,
            body_cbor: None,
        };
        let token = Token::sign(payload, &ident.signing_key).expect("sign");
        assert!(software_publisher_identity_ok(&token));
    }

    #[test]
    fn admits_attest_tokens_carrying_non_software_bodies() {
        let ident = Identity::generate("policy-publisher", &mut OsRng);
        // Hand-construct a payload tagged with WINDOWS_POLICY but with
        // an empty body_cbor so we don't have to round-trip the full
        // policy document type — `software_publisher_identity_ok` only
        // looks at body_type and short-circuits before decode.
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "windows-policy-test".to_string(),
            sub: "device:fake".to_string(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::WINDOWS_POLICY.to_string()),
            body_cbor: Some(vec![0xA0]), // empty CBOR map
        };
        let token = Token::sign(payload, &ident.signing_key).expect("sign");
        assert!(software_publisher_identity_ok(&token));
    }

    #[test]
    fn admits_software_token_when_body_decode_fails() {
        // Decode failures are not this gate's responsibility — they
        // surface elsewhere (SyncResult::errors / the per-token
        // validation path). The gate must not panic and must not
        // silently reject because a malformed CBOR blob *might*
        // contain a malformed publisher_identity.
        let ident = Identity::generate("torn-publisher", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "torn-cbor-test".to_string(),
            sub: "device:fake".to_string(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::SOFTWARE_ASSIGNMENT.to_string()),
            // Junk bytes that won't decode as a SoftwareAssignment.
            body_cbor: Some(vec![0xFF, 0xFE, 0xFD]),
        };
        let token = Token::sign(payload, &ident.signing_key).expect("sign");
        assert!(software_publisher_identity_ok(&token));
    }
}

#[cfg(test)]
mod publisher_capability_dds_self_update_tests {
    //! Phase D.2 — unit coverage confirming that [`publisher_capability_ok`]
    //! demands `SELF_UPDATE_PUBLISHER` for `DdsSelfUpdateDocument` tokens.
    //!
    //! This module covers the capability-gate layer: a token whose issuer lacks
    //! the `dds:dds-self-update-publisher` vouch must be rejected even if its
    //! body_type is `dds:dds-self-update`. The K-of-M quorum accumulation is
    //! covered in `d2_multisig_quorum_tests`.
    //!
    //! The gate is exercised via an empty trust graph (no vouches), which makes
    //! `has_purpose` return `false` for any issuer, simulating an unauthorized
    //! publisher. Separately we verify the gate is a no-op for body types it
    //! doesn't know about.

    use super::*;
    use dds_core::identity::Identity;
    use dds_core::token::{Token, TokenKind, TokenPayload};
    use dds_domain::body_types;
    use rand::rngs::OsRng;
    use std::collections::BTreeSet;
    use std::sync::{Arc, RwLock};

    fn make_self_update_token(body_type: &str) -> Token {
        let ident = Identity::generate("publisher", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "self-update-cap-test".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_type.to_string()),
            body_cbor: Some(vec![0xA0]), // empty CBOR map — shape not inspected by the capability gate
        };
        Token::sign(payload, &ident.signing_key).expect("sign")
    }

    /// An issuer without a SELF_UPDATE_PUBLISHER vouch must be rejected for
    /// DDS_SELF_UPDATE tokens. An empty trust graph has no vouches, so
    /// `has_purpose` returns false for every issuer.
    #[test]
    fn rejects_self_update_token_without_publisher_capability() {
        let token = make_self_update_token(body_types::DDS_SELF_UPDATE);
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let roots: BTreeSet<String> = BTreeSet::new();
        // No vouches in the graph → publisher_capability_ok returns false.
        assert!(!publisher_capability_ok(&token, &graph, &roots));
    }

    /// Non-Attest tokens (Vouch, Revoke, Burn) are not publisher-gated.
    #[test]
    fn passes_non_attest_tokens_unconditionally() {
        let ident = Identity::generate("revoker", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "revoke-test".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Revoke,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: Some("some-target-jti".to_string()),
            iat: 1714605000,
            exp: None,
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: None,
        };
        let token = Token::sign(payload, &ident.signing_key).expect("sign");
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let roots: BTreeSet<String> = BTreeSet::new();
        assert!(publisher_capability_ok(&token, &graph, &roots));
    }

    /// Attest tokens with an unknown body_type are not publisher-gated —
    /// the gate only covers the explicitly enumerated types.
    #[test]
    fn passes_attest_tokens_with_unknown_body_type() {
        let token = make_self_update_token("dds:unknown-future-type");
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let roots: BTreeSet<String> = BTreeSet::new();
        assert!(publisher_capability_ok(&token, &graph, &roots));
    }
}

#[cfg(test)]
mod d2_multisig_quorum_tests {
    //! Phase D.2 — unit tests for the K-of-M quorum threshold and the
    //! `self_update_content_hash` / `self_update_quorum_k` helpers.

    use super::*;
    use dds_core::identity::Identity;
    use dds_core::token::{Token, TokenKind, TokenPayload};
    use dds_domain::body_types;
    use rand::rngs::OsRng;

    // --- self_update_quorum_k ---

    #[test]
    fn quorum_k_zero_publishers_requires_two() {
        // M=0 → K=max(2,0)=2.  No self-update is possible without at least 2 publishers.
        assert_eq!(self_update_quorum_k(0), 2);
    }

    #[test]
    fn quorum_k_one_publisher_requires_two() {
        // M=1 → ceil(1/2)=1, K=max(2,1)=2.
        assert_eq!(self_update_quorum_k(1), 2);
    }

    #[test]
    fn quorum_k_two_publishers_requires_two() {
        // M=2 → ceil(2/2)=1, K=max(2,1)=2.
        assert_eq!(self_update_quorum_k(2), 2);
    }

    #[test]
    fn quorum_k_four_publishers_requires_two() {
        // M=4 → ceil(4/2)=2, K=max(2,2)=2.
        assert_eq!(self_update_quorum_k(4), 2);
    }

    #[test]
    fn quorum_k_five_publishers_requires_three() {
        // M=5 → ceil(5/2)=3, K=max(2,3)=3.
        assert_eq!(self_update_quorum_k(5), 3);
    }

    #[test]
    fn quorum_k_six_publishers_requires_three() {
        // M=6 → ceil(6/2)=3, K=max(2,3)=3.
        assert_eq!(self_update_quorum_k(6), 3);
    }

    // --- self_update_content_hash ---

    fn make_self_update_attest(body_cbor: Vec<u8>, jti: &str) -> Token {
        let ident = Identity::generate("publisher", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: jti.to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: Some(body_cbor),
        };
        Token::sign(payload, &ident.signing_key).expect("sign")
    }

    #[test]
    fn same_body_different_jti_yields_same_hash() {
        // Two admins publish the same DdsSelfUpdateDocument body content
        // but with different JTIs (their own random token IDs).
        let body = vec![0xA1, 0x61, 0x76, 0x61, 0x31]; // CBOR: {"v": "1"}
        let t1 = make_self_update_attest(body.clone(), "jti-admin1");
        let t2 = make_self_update_attest(body.clone(), "jti-admin2");
        assert_eq!(
            self_update_content_hash(&t1),
            self_update_content_hash(&t2),
            "identical body must produce identical content hash regardless of JTI or issuer"
        );
    }

    #[test]
    fn different_body_yields_different_hash() {
        let body1 = vec![0xA1, 0x61, 0x76, 0x61, 0x31]; // {"v": "1"}
        let body2 = vec![0xA1, 0x61, 0x76, 0x61, 0x32]; // {"v": "2"}
        let t1 = make_self_update_attest(body1, "jti-v1");
        let t2 = make_self_update_attest(body2, "jti-v2");
        assert_ne!(
            self_update_content_hash(&t1),
            self_update_content_hash(&t2),
            "different body content must produce different hashes"
        );
    }

    #[test]
    fn empty_body_produces_deterministic_hash() {
        let ident = Identity::generate("p", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "empty-body".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: None, // no body
        };
        let t = Token::sign(payload, &ident.signing_key).expect("sign");
        let h1 = self_update_content_hash(&t);
        let h2 = self_update_content_hash(&t);
        assert_eq!(h1, h2, "content hash must be deterministic");
    }
}

#[cfg(test)]
mod d2_quorum_eligibility_tests {
    //! Phase D.2 hardening — `self_update_token_quorum_eligible` gates the
    //! K-of-M accumulator so the anti-entropy sync path cannot count a
    //! self-update token toward quorum unless it clears the same crypto bar as
    //! the gossip path (shape + signature + issuer-URN↔key binding).
    //!
    //! Regression for the sync-path quorum bypass: a single admitted,
    //! non-publisher peer could otherwise submit K payloads each stamped with a
    //! real publisher's `iss` URN (public information) but the attacker's own
    //! key, pass `publisher_capability_ok` on the URN, and forge quorum with
    //! zero publisher keys.

    use super::*;
    use dds_core::identity::Identity;
    use dds_core::token::{Token, TokenKind, TokenPayload};
    use dds_domain::DomainDocument;
    use dds_domain::body_types;
    use dds_domain::types::{DdsSelfUpdateDocument, ReleaseChannel, RolloutPolicy, SemVer};
    use rand::rngs::OsRng;

    fn self_update_body() -> Vec<u8> {
        DdsSelfUpdateDocument {
            channel: ReleaseChannel::Stable,
            version: SemVer {
                major: 9,
                minor: 9,
                patch: 9,
            },
            artifacts: vec![],
            min_supported_from: None,
            rollout: RolloutPolicy::Staged {
                canary_pct: 100,
                promote_to_full_after_secs: 0,
                halt_on_health_regression: false,
            },
            provenance: None,
        }
        .to_cbor()
        .expect("cbor")
    }

    /// Build a self-update Attest payload whose `iss` URN is `iss` and whose
    /// embedded `iss_key` is `key_owner`'s public key. Separating the two lets
    /// the spoof test claim one identity's URN while embedding another's key.
    fn self_update_payload(iss: String, key_owner: &Identity) -> TokenPayload {
        TokenPayload {
            iss,
            iss_key: key_owner.public_key.clone(),
            jti: "elig-test".to_string(),
            sub: key_owner.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: Some(self_update_body()),
        }
    }

    /// A normally-signed self-update token (issuer URN bound to the signing
    /// key) is eligible to count toward quorum.
    #[test]
    fn validly_signed_token_is_eligible() {
        let publisher = Identity::generate("publisher", &mut OsRng);
        let payload = self_update_payload(publisher.id.to_urn(), &publisher);
        let token = Token::sign(payload, &publisher.signing_key).expect("sign");
        assert!(self_update_token_quorum_eligible(&token).is_ok());
    }

    /// THE SYNC-PATH BYPASS: a token claiming a real publisher's `iss` URN but
    /// carrying the attacker's own key — and a signature valid under that
    /// attacker key — is NOT eligible. The issuer-binding gate rejects it even
    /// though `publisher_capability_ok` would accept the (real) URN, so a
    /// single admitted peer cannot forge quorum without the publisher keys.
    #[test]
    fn token_with_spoofed_publisher_urn_is_ineligible() {
        let real_publisher = Identity::generate("real-publisher", &mut OsRng);
        let attacker = Identity::generate("attacker", &mut OsRng);
        // iss = the real publisher's URN, iss_key = the attacker's key.
        let payload = self_update_payload(real_publisher.id.to_urn(), &attacker);
        // Signed by the attacker key, so the signature itself is valid against
        // the embedded iss_key — proving the rejection comes from the binding
        // gate, not the signature gate.
        let token = Token::sign(payload, &attacker.signing_key).expect("sign");
        assert!(token.verify_signature().is_ok());
        assert!(
            self_update_token_quorum_eligible(&token).is_err(),
            "a spoofed publisher URN must not be eligible for quorum"
        );
    }

    /// A token whose signature does not match its embedded issuer key is not
    /// eligible (covers a corrupted / forged signature arriving via sync).
    #[test]
    fn token_with_invalid_signature_is_ineligible() {
        let publisher = Identity::generate("publisher", &mut OsRng);
        let wrong_signer = Identity::generate("wrong-signer", &mut OsRng);
        // iss/iss_key are self-consistent (binding would pass) but the token is
        // signed by a different key, so verify_signature fails first.
        let payload = self_update_payload(publisher.id.to_urn(), &publisher);
        let token = Token::sign(payload, &wrong_signer.signing_key).expect("sign");
        assert!(self_update_token_quorum_eligible(&token).is_err());
    }
}

#[cfg(test)]
mod d5_halt_tests {
    //! Phase D.5 — unit tests for `is_self_update_halt` and the
    //! "Halt clears pending accumulator" behaviour in
    //! `check_self_update_quorum_and_maybe_apply`.

    use super::*;
    use dds_core::identity::Identity;
    use dds_core::token::{Token, TokenKind, TokenPayload};
    use dds_domain::body_types;
    use dds_domain::types::{DdsSelfUpdateDocument, ReleaseChannel, RolloutPolicy, SemVer};
    use rand::rngs::OsRng;

    fn make_self_update_token(rollout: RolloutPolicy, jti: &str) -> Token {
        let ident = Identity::generate("publisher", &mut OsRng);
        let doc = DdsSelfUpdateDocument {
            channel: ReleaseChannel::Stable,
            version: SemVer {
                major: 1,
                minor: 2,
                patch: 3,
            },
            artifacts: vec![],
            min_supported_from: None,
            rollout,
            provenance: None,
        };
        use dds_domain::DomainDocument;
        let body_cbor = doc.to_cbor().expect("cbor");
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: jti.to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: Some(body_cbor),
        };
        Token::sign(payload, &ident.signing_key).expect("sign")
    }

    #[test]
    fn is_self_update_halt_returns_true_for_halt_document() {
        let token = make_self_update_token(RolloutPolicy::Halt, "halt-jti");
        assert!(is_self_update_halt(&token.payload));
    }

    #[test]
    fn is_self_update_halt_returns_false_for_pinned_document() {
        let token = make_self_update_token(
            RolloutPolicy::Pinned {
                allow_versions: vec![],
            },
            "pinned-jti",
        );
        assert!(!is_self_update_halt(&token.payload));
    }

    #[test]
    fn is_self_update_halt_returns_false_for_no_body() {
        let ident = Identity::generate("p", &mut OsRng);
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: "no-body".to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1714605000,
            exp: Some(4102444800),
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: None,
        };
        assert!(!is_self_update_halt(&payload));
    }

    #[test]
    fn installed_semver_parses_dds_version() {
        let sv = installed_semver().expect("DDS_VERSION should always parse as semver");
        // We can't assert exact values since they change with releases, but we
        // can assert the format parsed as a valid triple.  The version from the
        // repo-root VERSION file is "major.minor.patch" with no pre-release suffix.
        let _ = format!("{}.{}.{}", sv.major, sv.minor, sv.patch);
    }
}

#[cfg(test)]
mod admission_cert_revocation_epoch_rotation_tests {
    //! Phase B.9 follow-up — regression tests for the property that an
    //! admission-cert revocation (arriving via H-12 piggy-back) schedules
    //! a jittered epoch-key rotation, exactly as a user-token revocation
    //! (gossip path) does.
    //!
    //! Also covers the `epoch_key_request_last` cooldown-map pruning that
    //! prevents a revoked peer's stale cooldown entry from throttling
    //! legitimate late-join requests after re-admission.
    //!
    //! **Env-lock discipline**: `DdsNode::init` creates an `admission_key.bin`
    //! via the `SoftwareKeyfile` backend. When another test (e.g. in
    //! `domain_store` or `identity_store`) sets `DDS_REQUIRE_ENCRYPTED_KEYS=1`
    //! concurrently, `init` refuses to write a plaintext key and panics.
    //! Every test in this module acquires `TEST_ENV_LOCK` (the process-wide
    //! env-var mutex) inside its `run_with_time` closure and clears
    //! `DDS_REQUIRE_ENCRYPTED_KEYS` before calling `make_node`, preventing
    //! the race.

    use super::*;
    use crate::config::{DomainConfig, NetworkConfig, NodeConfig};
    use crate::identity_store::REQUIRE_ENCRYPTED_KEYS_ENV;

    fn make_node(domain_key: &dds_domain::DomainKey) -> (DdsNode, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();
        let domain = domain_key.domain();
        let p2p_kp = libp2p::identity::Keypair::generate_ed25519();
        let peer_id = libp2p::PeerId::from(p2p_kp.public());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
        crate::domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();
        let cfg = NodeConfig {
            data_dir,
            network: NetworkConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
                bootstrap_peers: Vec::new(),
                mdns_enabled: false,
                heartbeat_secs: 1,
                idle_timeout_secs: 60,
                api_addr: "127.0.0.1:0".to_string(),
                api_auth: Default::default(),
                allow_legacy_v1_tokens: false,
                metrics_addr: None,
                allow_v1_certs: true,
                admission_key_backend: Default::default(),
                // M-1 / H-1: connection caps, unadmitted-peer deadline, and the
                // per-peer gossip budget all take their production defaults here.
                ..Default::default()
            },
            org_hash: "test-org".to_string(),
            domain: DomainConfig {
                name: domain.name.clone(),
                id: domain.id.to_string(),
                pubkey: dds_domain::domain::to_hex(&domain.pubkey),
                pq_pubkey: None,
                capabilities: Vec::new(),
                admission_path: None,
                audit_log_enabled: false,
                max_delegation_depth: 5,
                audit_log_max_entries: 0,
                audit_log_retention_days: 0,
                enforce_device_scope_vouch: false,
                allow_unattested_credentials: false,
                require_user_verification_for_account_claim: false,
                fido2_allowed_aaguids: Vec::new(),
                fido2_attestation_roots: Vec::new(),
                epoch_rotation_secs: 86_400,
            },
            trusted_roots: Vec::new(),
            bootstrap_admin_urn: None,
            promoted_roots: Vec::new(),
            identity_path: None,
            expiry_scan_interval_secs: 60,
            unanchored_identity_ttl_days: 0,
            self_update_apply: true,
        };
        let node = DdsNode::init(cfg, p2p_kp).expect("init node");
        (node, dir)
    }

    /// Wrap a test body in a minimal single-thread Tokio runtime with
    /// time enabled. Required because `merge_piggybacked_revocations`
    /// → `ingest_revocation_piggybacked` creates a `tokio::time::sleep`
    /// future when scheduling the jittered epoch rotation.
    fn run_with_time<F: FnOnce()>(f: F) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build tokio runtime");
        rt.block_on(async { f() });
    }

    /// Ingesting a valid admission-cert revocation via the H-12 piggy-back
    /// path must schedule a pending epoch rotation (same as a user-token
    /// revocation does on the gossip path).
    #[test]
    fn admission_cert_revocation_schedules_epoch_rotation() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let dkey = dds_domain::DomainKey::from_secret_bytes("revoke-epoch.local", [42u8; 32]);
            let (mut node, _dir) = make_node(&dkey);
            let peer_id: libp2p::PeerId = "12D3KooWNodeX"
                .parse()
                .unwrap_or_else(|_| libp2p::PeerId::random());

            assert!(
                !node.has_pending_revocation_rotation_for_tests(),
                "no rotation should be pending before any revocation"
            );

            // Build a domain-signed revocation for an arbitrary peer and
            // ship it as a piggy-back blob.
            let rev =
                dkey.revoke_admission("12D3KooWVictim".into(), 1_000_000, Some("test".into()));
            let blob = rev.to_cbor().expect("cbor");
            node.merge_piggybacked_revocations(&peer_id, vec![blob]);

            assert!(
                node.has_pending_revocation_rotation_for_tests(),
                "admission-cert revocation must schedule a pending epoch rotation"
            );
        });
    }

    /// A second admission-cert revocation while a rotation is already
    /// pending must NOT reset or create a second timer — deduplication
    /// must hold just as it does for user-token revocations.
    #[test]
    fn admission_cert_revocation_deduplicates_pending_rotation() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let dkey = dds_domain::DomainKey::from_secret_bytes("revoke-dedup.local", [43u8; 32]);
            let (mut node, _dir) = make_node(&dkey);
            let peer_id: libp2p::PeerId = "12D3KooWNodeY"
                .parse()
                .unwrap_or_else(|_| libp2p::PeerId::random());

            let rev1 = dkey.revoke_admission("12D3KooWVictimA".into(), 1_000_001, Some("a".into()));
            let rev2 = dkey.revoke_admission("12D3KooWVictimB".into(), 1_000_002, Some("b".into()));
            let blob1 = rev1.to_cbor().expect("cbor");
            let blob2 = rev2.to_cbor().expect("cbor");

            node.merge_piggybacked_revocations(&peer_id, vec![blob1]);
            assert!(node.has_pending_revocation_rotation_for_tests());

            // A second call must not panic and must leave the rotation pending.
            node.merge_piggybacked_revocations(&peer_id, vec![blob2]);
            assert!(
                node.has_pending_revocation_rotation_for_tests(),
                "rotation must remain pending after a second revocation"
            );
        });
    }

    /// Revoking a peer clears their stale entry from the epoch-key-request
    /// cooldown map so a future re-admitted peer with the same PeerId
    /// can immediately request a late-join epoch key without hitting the
    /// cooldown from the previous (now-revoked) identity.
    #[test]
    fn admission_cert_revocation_clears_epoch_key_request_cooldown() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let dkey =
                dds_domain::DomainKey::from_secret_bytes("revoke-cooldown.local", [44u8; 32]);
            let (mut node, _dir) = make_node(&dkey);
            let peer_id: libp2p::PeerId = "12D3KooWNodeZ"
                .parse()
                .unwrap_or_else(|_| libp2p::PeerId::random());

            // Pre-seed a stale cooldown entry for the peer we're about to revoke.
            let victim_peer_str = "12D3KooWVictimCooldown";
            node.epoch_key_request_last
                .insert(victim_peer_str.to_string(), std::time::Instant::now());
            assert!(
                node.epoch_key_request_last_for_tests()
                    .contains_key(victim_peer_str),
                "pre-condition: cooldown entry present"
            );

            let rev = dkey.revoke_admission(victim_peer_str.into(), 1_000_003, Some("c".into()));
            let blob = rev.to_cbor().expect("cbor");
            node.merge_piggybacked_revocations(&peer_id, vec![blob]);

            assert!(
                !node
                    .epoch_key_request_last_for_tests()
                    .contains_key(victim_peer_str),
                "cooldown entry must be removed when the peer's admission cert is revoked"
            );
        });
    }

    /// Revoking a peer also drops their cached epoch-key release from the
    /// local epoch-key store so the stale entry is not persisted on the
    /// next `epoch_keys.cbor` write.
    #[test]
    fn admission_cert_revocation_removes_peer_epoch_key_entry() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let dkey =
                dds_domain::DomainKey::from_secret_bytes("revoke-epochkey.local", [45u8; 32]);
            let (mut node, _dir) = make_node(&dkey);
            let peer_id: libp2p::PeerId = "12D3KooWNodeW"
                .parse()
                .unwrap_or_else(|_| libp2p::PeerId::random());

            let victim_peer_str = "12D3KooWVictimEpoch";

            // Seed a fake peer epoch-key release in the epoch-key store so we
            // can verify it's removed on revocation.
            {
                let store = node.epoch_keys_mut_for_tests();
                let far_future = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 86_400;
                store.install_peer_release(victim_peer_str, 1, [0u8; 32], far_future);
            }
            assert!(
                node.epoch_keys_for_tests()
                    .peer_epoch_key(victim_peer_str, 1)
                    .is_some(),
                "pre-condition: epoch-key entry present for victim"
            );

            let epoch_keys_path = node.epoch_keys_path_for_tests().to_path_buf();
            let rev = dkey.revoke_admission(victim_peer_str.into(), 1_000_004, Some("d".into()));
            let blob = rev.to_cbor().expect("cbor");
            node.merge_piggybacked_revocations(&peer_id, vec![blob]);

            // Verify in-memory removal.
            assert!(
                node.epoch_keys_for_tests()
                    .peer_epoch_key(victim_peer_str, 1)
                    .is_none(),
                "epoch-key release must be removed when the peer's admission cert is revoked"
            );

            // Verify on-disk removal: reload from the path and confirm the
            // victim's entry is not present. This guards against a restart
            // within the Phase B.9 rotation jitter window reloading a stale
            // peer entry from epoch_keys.cbor.
            let reloaded = crate::epoch_key_store::EpochKeyStore::load_or_create(
                &epoch_keys_path,
                &mut rand::rngs::OsRng,
            )
            .expect("reload epoch_keys.cbor");
            assert!(
                reloaded.peer_epoch_key(victim_peer_str, 1).is_none(),
                "epoch-key release must not be present on disk after revocation \
                 (guards against stale entry reappearing after a restart)"
            );
        });
    }
}

#[cfg(test)]
mod timing_config_validation_tests {
    //! Regression tests for the zero-value timing-config validation added
    //! in `DdsNode::init`. A zero `expiry_scan_interval_secs` or
    //! `epoch_rotation_secs` would otherwise cause a panic inside `run()`
    //! when `tokio::time::interval` receives a `Duration::ZERO` (which
    //! tokio documents as a panic condition). The validation fires early
    //! in `init()` — before domain parsing or admission-cert loading — so
    //! the tests only need a valid `data_dir`; a full admission cert is
    //! not required for the error path.

    use super::*;
    use crate::config::{DomainConfig, NetworkConfig, NodeConfig};
    use crate::identity_store::{PASSPHRASE_ENV, PASSPHRASE_ENV_LOCK};

    /// Minimal config that passes data_dir creation and reaches the timing
    /// validation checks. Domain id / pubkey fields are deliberately left as
    /// empty strings — they are never reached because the error fires first.
    fn minimal_config(data_dir: std::path::PathBuf) -> NodeConfig {
        NodeConfig {
            data_dir,
            network: NetworkConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
                bootstrap_peers: Vec::new(),
                mdns_enabled: false,
                heartbeat_secs: 1,
                idle_timeout_secs: 60,
                api_addr: "127.0.0.1:0".to_string(),
                api_auth: Default::default(),
                allow_legacy_v1_tokens: false,
                metrics_addr: None,
                allow_v1_certs: true,
                admission_key_backend: Default::default(),
                // M-1 / H-1: connection caps, unadmitted-peer deadline, and the
                // per-peer gossip budget all take their production defaults here.
                ..Default::default()
            },
            org_hash: "test-org".to_string(),
            domain: DomainConfig {
                name: "test".to_string(),
                id: String::new(), // never reached; error fires before domain parsing
                pubkey: String::new(),
                pq_pubkey: None,
                capabilities: Vec::new(),
                admission_path: None,
                audit_log_enabled: false,
                max_delegation_depth: 5,
                audit_log_max_entries: 0,
                audit_log_retention_days: 0,
                enforce_device_scope_vouch: false,
                allow_unattested_credentials: false,
                require_user_verification_for_account_claim: false,
                fido2_allowed_aaguids: Vec::new(),
                fido2_attestation_roots: Vec::new(),
                epoch_rotation_secs: 86_400,
            },
            trusted_roots: Vec::new(),
            bootstrap_admin_urn: None,
            promoted_roots: Vec::new(),
            identity_path: None,
            expiry_scan_interval_secs: 60,
            unanchored_identity_ttl_days: 0,
            self_update_apply: true,
        }
    }

    #[test]
    fn zero_expiry_scan_interval_rejected_at_init() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = minimal_config(dir.path().to_path_buf());
        cfg.expiry_scan_interval_secs = 0;

        let kp = libp2p::identity::Keypair::generate_ed25519();
        match DdsNode::init(cfg, kp) {
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("expiry_scan_interval_secs"),
                    "error must name the offending field: {msg}"
                );
            }
            Ok(_) => panic!("init must fail when expiry_scan_interval_secs = 0"),
        }
    }

    #[test]
    fn zero_epoch_rotation_secs_rejected_at_init() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = minimal_config(dir.path().to_path_buf());
        cfg.domain.epoch_rotation_secs = 0;

        let kp = libp2p::identity::Keypair::generate_ed25519();
        match DdsNode::init(cfg, kp) {
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("epoch_rotation_secs"),
                    "error must name the offending field: {msg}"
                );
            }
            Ok(_) => panic!("init must fail when epoch_rotation_secs = 0"),
        }
    }
}

#[cfg(test)]
mod r5_sync_quorum_replay_tests {
    //! **AUDIT-2026-06-12 R5** — the sync-path self-update quorum must count
    //! a token only when its OWN op newly merged into the DAG (matching the
    //! gossip path's novelty gate). The accumulator entry is removed when
    //! quorum fires and an equal-version manifest passes the C1 anti-rollback
    //! gate by design (reinstall/repair allowance), so an admitted peer who
    //! could re-credit the K already-known, genuinely-signed tokens of the
    //! CURRENT release — by pairing them with one novel benign op so the old
    //! batch-level `ops_merged > 0` gate opened — would refill the emptied
    //! accumulator and re-trigger msiexec on every replay for the full
    //! self-update iat window after each release.
    //!
    //! Observability: `pending_self_updates_for_tests` exposes the Phase D.2
    //! accumulator. A counted signer creates/extends an entry; a fired quorum
    //! removes it. The replay test asserts the accumulator stays EMPTY after
    //! a duplicate-token re-delivery — any entry means the replay was counted.
    //!
    //! **Env-lock discipline**: same as
    //! `admission_cert_revocation_epoch_rotation_tests` — `DdsNode::init`
    //! writes a plaintext `admission_key.bin`, so each test holds
    //! `TEST_ENV_LOCK` and clears `DDS_REQUIRE_ENCRYPTED_KEYS` first.

    use super::*;
    use crate::config::{DomainConfig, NetworkConfig, NodeConfig};
    use crate::identity_store::REQUIRE_ENCRYPTED_KEYS_ENV;
    use dds_core::token::{TokenPayload, purpose};
    use dds_domain::DomainDocument;
    use dds_domain::body_types;
    use dds_domain::types::{DdsSelfUpdateDocument, ReleaseChannel, RolloutPolicy, SemVer};
    use rand::rngs::OsRng;

    /// Same shape as the `admission_cert_revocation_epoch_rotation_tests`
    /// node builder, except `trusted_roots` is caller-supplied (the quorum
    /// publishers must chain to a trusted root) and `self_update_apply` is
    /// false so a fired quorum only logs instead of spawning the Phase D.4
    /// download task.
    fn make_node(
        domain_key: &dds_domain::DomainKey,
        trusted_roots: Vec<String>,
    ) -> (DdsNode, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();
        let domain = domain_key.domain();
        let p2p_kp = libp2p::identity::Keypair::generate_ed25519();
        let peer_id = libp2p::PeerId::from(p2p_kp.public());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
        crate::domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();
        let cfg = NodeConfig {
            data_dir,
            network: NetworkConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
                bootstrap_peers: Vec::new(),
                mdns_enabled: false,
                heartbeat_secs: 1,
                idle_timeout_secs: 60,
                api_addr: "127.0.0.1:0".to_string(),
                api_auth: Default::default(),
                allow_legacy_v1_tokens: false,
                metrics_addr: None,
                allow_v1_certs: true,
                admission_key_backend: Default::default(),
                // M-1 / H-1: connection caps, unadmitted-peer deadline, and the
                // per-peer gossip budget all take their production defaults here.
                ..Default::default()
            },
            org_hash: "test-org".to_string(),
            domain: DomainConfig {
                name: domain.name.clone(),
                id: domain.id.to_string(),
                pubkey: dds_domain::domain::to_hex(&domain.pubkey),
                pq_pubkey: None,
                capabilities: Vec::new(),
                admission_path: None,
                audit_log_enabled: false,
                max_delegation_depth: 5,
                audit_log_max_entries: 0,
                audit_log_retention_days: 0,
                enforce_device_scope_vouch: false,
                allow_unattested_credentials: false,
                require_user_verification_for_account_claim: false,
                fido2_allowed_aaguids: Vec::new(),
                fido2_attestation_roots: Vec::new(),
                epoch_rotation_secs: 86_400,
            },
            trusted_roots,
            bootstrap_admin_urn: None,
            promoted_roots: Vec::new(),
            identity_path: None,
            expiry_scan_interval_secs: 60,
            unanchored_identity_ttl_days: 0,
            self_update_apply: false,
        };
        let node = DdsNode::init(cfg, p2p_kp).expect("init node");
        (node, dir)
    }

    /// Minimal single-thread Tokio runtime, matching the sibling module —
    /// `DdsNode::init` is driven inside an async context in production.
    fn run_with_time<F: FnOnce()>(f: F) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build tokio runtime");
        rt.block_on(async { f() });
    }

    fn make_attest(ident: &Identity) -> Token {
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: format!("attest-{}", ident.id.label()),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: Some(String::from("dds:directory-entry")),
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1000,
            exp: Some(4102444800), // 2100-01-01
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &ident.signing_key).unwrap()
    }

    fn make_vouch(
        voucher: &Identity,
        target: &Identity,
        target_token: &Token,
        purpose: &str,
        jti: &str,
    ) -> Token {
        let payload = TokenPayload {
            iss: voucher.id.to_urn(),
            iss_key: voucher.public_key.clone(),
            jti: String::from(jti),
            sub: target.id.to_urn(),
            kind: TokenKind::Vouch,
            purpose: Some(String::from(purpose)),
            vch_iss: Some(target.id.to_urn()),
            vch_sum: Some(target_token.payload_hash()),
            revokes: None,
            iat: 1000,
            exp: Some(4102444800), // 2100-01-01
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &voucher.signing_key).unwrap()
    }

    /// Shared `DdsSelfUpdateDocument` body — both publishers sign the SAME
    /// content so their tokens accumulate under one content hash.
    fn self_update_body() -> Vec<u8> {
        DdsSelfUpdateDocument {
            channel: ReleaseChannel::Stable,
            version: SemVer {
                major: 9,
                minor: 9,
                patch: 9,
            },
            artifacts: vec![],
            min_supported_from: None,
            rollout: RolloutPolicy::Staged {
                canary_pct: 100,
                promote_to_full_after_secs: 0,
                halt_on_health_regression: false,
            },
            provenance: None,
        }
        .to_cbor()
        .expect("cbor")
    }

    /// A publisher-signed self-update Attest with a fresh `iat` (the C1
    /// replay-window gate runs against the wall clock).
    fn self_update_token(publisher: &Identity, jti: &str) -> Token {
        let iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = TokenPayload {
            iss: publisher.id.to_urn(),
            iss_key: publisher.public_key.clone(),
            jti: jti.to_string(),
            sub: publisher.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat,
            exp: Some(4102444800),
            body_type: Some(body_types::DDS_SELF_UPDATE.to_string()),
            body_cbor: Some(self_update_body()),
        };
        Token::sign(payload, &publisher.signing_key).expect("sign")
    }

    fn sync_payload(op_id: &str, token: &Token) -> SyncPayload {
        let op = Operation {
            id: op_id.to_string(),
            author: token.payload.iss.clone(),
            deps: Vec::new(),
            data: Vec::new(),
            timestamp: 0,
        };
        let mut op_bytes = Vec::new();
        ciborium::into_writer(&op, &mut op_bytes).unwrap();
        SyncPayload {
            op_bytes,
            token_bytes: token.to_cbor().unwrap(),
        }
    }

    /// The canonical `(op, token)` pair for a token — what every honest
    /// producer emits and what the op/token binding gate requires.
    fn canonical_payload(token: &Token) -> SyncPayload {
        sync_payload(&format!("op-{}", token.payload.jti), token)
    }

    fn sync_response(payloads: Vec<SyncPayload>) -> SyncResponse {
        SyncResponse {
            payloads,
            complete: true,
            enc_payloads: Vec::new(),
        }
    }

    /// Set up a node whose trust graph holds two self-update publishers
    /// (M=2 ⇒ K=2) chained to a trusted root, plus the publisher identities.
    fn node_with_two_publishers() -> (DdsNode, tempfile::TempDir, Identity, Identity) {
        let root = Identity::generate("root", &mut OsRng);
        let pub1 = Identity::generate("pub1", &mut OsRng);
        let pub2 = Identity::generate("pub2", &mut OsRng);
        let dkey = dds_domain::DomainKey::from_secret_bytes("r5-quorum.local", [7u8; 32]);
        let (node, dir) = make_node(&dkey, vec![root.id.to_urn()]);
        {
            let mut g = node.trust_graph.write().unwrap();
            let a1 = make_attest(&pub1);
            let a2 = make_attest(&pub2);
            let v1 = make_vouch(
                &root,
                &pub1,
                &a1,
                purpose::SELF_UPDATE_PUBLISHER,
                "r5-vouch-pub1",
            );
            let v2 = make_vouch(
                &root,
                &pub2,
                &a2,
                purpose::SELF_UPDATE_PUBLISHER,
                "r5-vouch-pub2",
            );
            g.add_token(a1).unwrap();
            g.add_token(a2).unwrap();
            g.add_token(v1).unwrap();
            g.add_token(v2).unwrap();
            assert_eq!(
                g.count_purpose_holders(purpose::SELF_UPDATE_PUBLISHER, &node.trusted_roots),
                2,
                "fixture: both publishers must count toward M"
            );
        }
        (node, dir, pub1, pub2)
    }

    /// Positive path (guards against over-tightening): K publisher tokens
    /// delivered across TWO separate sync batches still reach quorum — each
    /// token's op merges as novel in its own batch, so each is counted.
    /// A user-auth attestation token whose issuer may differ from its
    /// subject (F1, 2026-09-07 review). The body is irrelevant to the
    /// ingest gates, which only look at `body_type`, `iss` and `sub`.
    fn user_auth_attestation_token(issuer: &Identity, subject_urn: &str, jti: &str) -> Token {
        let iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = TokenPayload {
            iss: issuer.id.to_urn(),
            iss_key: issuer.public_key.clone(),
            jti: jti.to_string(),
            sub: subject_urn.to_string(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat,
            exp: Some(4102444800),
            body_type: Some(body_types::USER_AUTH_ATTESTATION.to_string()),
            body_cbor: Some(Vec::new()),
        };
        Token::sign(payload, &issuer.signing_key).expect("sign")
    }

    #[test]
    fn every_ingest_path_drops_user_auth_attestation_that_is_not_self_issued() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("f1-forged.local", [9u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let attacker = Identity::generate("mallory", &mut OsRng);
            let victim = Identity::generate("victim", &mut OsRng);
            let victim_urn = victim.id.to_urn();
            let has = |node: &DdsNode, jti: &str| {
                node.trust_graph
                    .read()
                    .unwrap()
                    .attestations_iter()
                    .any(|t| t.payload.jti == jti)
            };

            // Anti-entropy sync: the forged mapping is dropped by the
            // pre-filter, the legitimate self-issued one is admitted.
            let forged = user_auth_attestation_token(&attacker, &victim_urn, "attest-forged-sync");
            let legit = user_auth_attestation_token(&victim, &victim_urn, "attest-legit-sync");
            assert!(forged.validate().is_ok(), "forged token is otherwise valid");
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![canonical_payload(&forged), canonical_payload(&legit)]),
            );
            assert!(
                !has(&node, "attest-forged-sync"),
                "sync must drop iss != sub"
            );
            assert!(
                has(&node, "attest-legit-sync"),
                "sync must admit iss == sub"
            );

            // Gossip: same rule.
            let forged =
                user_auth_attestation_token(&attacker, &victim_urn, "attest-forged-gossip");
            let legit = user_auth_attestation_token(&victim, &victim_urn, "attest-legit-gossip");
            let p = canonical_payload(&forged);
            node.ingest_operation(&p.op_bytes, &p.token_bytes, None);
            let p = canonical_payload(&legit);
            node.ingest_operation(&p.op_bytes, &p.token_bytes, None);
            assert!(
                !has(&node, "attest-forged-gossip"),
                "gossip must drop iss != sub"
            );
            assert!(
                has(&node, "attest-legit-gossip"),
                "gossip must admit iss == sub"
            );

            // Local publish: refused with an explicit error.
            let forged = user_auth_attestation_token(&attacker, &victim_urn, "attest-forged-local");
            let err = node
                .apply_one_local(forged)
                .expect_err("local publish must refuse iss != sub");
            assert!(err.contains("not self-issued"), "{err}");
            assert!(!has(&node, "attest-forged-local"));
        });
    }

    /// **Single-node review 2026-10-13 — op/token binding.** On both
    /// replication paths an op that is not the canonical `op-<jti>` for
    /// its token is dropped before the trust graph, a canonical payload
    /// in the same sync batch is still admitted, and the dropped payload
    /// is NOT cached for onward serving to other peers.
    #[test]
    fn aliased_op_ids_are_rejected_on_both_replication_paths_and_not_relayed() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("op-binding.local", [11u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let has = |node: &DdsNode, jti: &str| {
                node.trust_graph
                    .read()
                    .unwrap()
                    .attestations_iter()
                    .any(|t| t.payload.jti == jti)
            };
            let served_ids = |node: &DdsNode| -> Vec<String> {
                node.build_sync_response_for_tests(&SyncRequest {
                    known_op_ids: BTreeSet::new(),
                    heads: BTreeSet::new(),
                })
                .payloads
                .iter()
                .filter_map(|p| {
                    ciborium::from_reader::<Operation, _>(p.op_bytes.as_slice())
                        .ok()
                        .map(|o| o.id)
                })
                .collect()
            };

            // Sync: aliased op id dropped, canonical sibling admitted.
            let alice = Identity::generate("alice", &mut OsRng);
            let bob = Identity::generate("bob", &mut OsRng);
            let alice_tok = make_attest(&alice);
            let bob_tok = make_attest(&bob);
            let alice_jti = alice_tok.payload.jti.clone();
            let bob_jti = bob_tok.payload.jti.clone();
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![
                    sync_payload("op-not-alice", &alice_tok),
                    canonical_payload(&bob_tok),
                ]),
            );
            assert!(!has(&node, &alice_jti), "aliased op id must be dropped");
            assert!(
                has(&node, &bob_jti),
                "canonical payload in the same batch is admitted"
            );
            let ids = served_ids(&node);
            assert!(ids.contains(&format!("op-{bob_jti}")), "{ids:?}");
            assert!(!ids.iter().any(|id| id == "op-not-alice"), "{ids:?}");

            // A graph-rejected payload (duplicate JTI under its own
            // canonical id) must not be re-cached either.
            let before = served_ids(&node).len();
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![canonical_payload(&bob_tok)]),
            );
            assert_eq!(served_ids(&node).len(), before);

            // Gossip: same rule.
            let carol = Identity::generate("carol", &mut OsRng);
            let carol_tok = make_attest(&carol);
            let carol_jti = carol_tok.payload.jti.clone();
            let p = sync_payload("op-not-carol", &carol_tok);
            node.ingest_operation(&p.op_bytes, &p.token_bytes, None);
            assert!(!has(&node, &carol_jti), "gossip must drop an aliased op id");
            let p = canonical_payload(&carol_tok);
            node.ingest_operation(&p.op_bytes, &p.token_bytes, None);
            assert!(has(&node, &carol_jti));
        });
    }

    /// **Single-node review 2026-10-13.** A genuine revocation older than
    /// the 7-day gossip replay window — the shape a node sees when it
    /// returns from a long outage — is applied via anti-entropy sync. A
    /// revocation stamped in the future is still refused.
    #[test]
    fn sync_applies_old_genuine_revocation_but_refuses_future_stamped_one() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("old-revoke.local", [12u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let revoke_for = |issuer: &Identity, target_jti: &str, jti: &str, iat: u64| {
                Token::sign(
                    TokenPayload {
                        iss: issuer.id.to_urn(),
                        iss_key: issuer.public_key.clone(),
                        jti: jti.to_string(),
                        sub: issuer.id.to_urn(),
                        kind: TokenKind::Revoke,
                        purpose: None,
                        vch_iss: None,
                        vch_sum: None,
                        revokes: Some(target_jti.to_string()),
                        iat,
                        exp: None,
                        body_type: None,
                        body_cbor: None,
                    },
                    &issuer.signing_key,
                )
                .unwrap()
            };

            let alice = Identity::generate("alice", &mut OsRng);
            let a_tok = make_attest(&alice);
            let a_jti = a_tok.payload.jti.clone();
            // 30 days old: well outside the gossip replay window.
            let old_revoke = revoke_for(&alice, &a_jti, "revoke-old", now - 30 * 86_400);
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![
                    canonical_payload(&a_tok),
                    canonical_payload(&old_revoke),
                ]),
            );
            assert!(
                node.trust_graph.read().unwrap().is_revoked(&a_jti),
                "an old genuine revocation delivered by anti-entropy must apply"
            );

            let bob = Identity::generate("bob", &mut OsRng);
            let b_tok = make_attest(&bob);
            let b_jti = b_tok.payload.jti.clone();
            let future_revoke = revoke_for(&bob, &b_jti, "revoke-future", now + 2 * 86_400);
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![
                    canonical_payload(&b_tok),
                    canonical_payload(&future_revoke),
                ]),
            );
            assert!(
                !node.trust_graph.read().unwrap().is_revoked(&b_jti),
                "a future-stamped revocation is still refused on sync"
            );
        });
    }

    #[test]
    fn k_tokens_across_two_sync_batches_reach_quorum() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let (mut node, _dir, pub1, pub2) = node_with_two_publishers();
            let peer = PeerId::random();

            let tok1 = self_update_token(&pub1, "r5-su-pub1");
            let tok2 = self_update_token(&pub2, "r5-su-pub2");

            // Batch 1: first publisher signature — counted, below quorum.
            node.handle_sync_response_for_tests(
                peer,
                sync_response(vec![canonical_payload(&tok1)]),
            );
            let pending = node.pending_self_updates_for_tests();
            assert_eq!(
                pending.len(),
                1,
                "first signer must open an accumulator entry"
            );
            assert_eq!(
                pending.values().next().unwrap().len(),
                1,
                "exactly one distinct signer counted after batch 1"
            );

            // Batch 2: second publisher signature — quorum fires (K=2) and
            // the accumulator entry is removed.
            node.handle_sync_response_for_tests(
                peer,
                sync_response(vec![canonical_payload(&tok2)]),
            );
            assert!(
                node.pending_self_updates_for_tests().is_empty(),
                "quorum must fire across two separate sync batches (entry removed)"
            );
        });
    }

    /// THE R5 REPLAY: after quorum fired once via sync, re-delivering an
    /// already-counted publisher token (duplicate JTI, op already in the
    /// DAG) alongside one NOVEL benign op must not credit the replayed
    /// token again — the batch merges something, but the replayed token's
    /// own op did not newly merge. Before the fix the batch-level
    /// `ops_merged > 0` gate re-counted it, refilling the emptied
    /// accumulator toward a second (equal-version ⇒ C1-passing) apply.
    #[test]
    fn replayed_duplicate_token_does_not_recount_toward_quorum() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let (mut node, _dir, pub1, pub2) = node_with_two_publishers();
            let peer = PeerId::random();

            let tok1 = self_update_token(&pub1, "r5-su-pub1");
            let tok2 = self_update_token(&pub2, "r5-su-pub2");
            let payload1 = canonical_payload(&tok1);
            let payload2 = canonical_payload(&tok2);

            // Reach quorum once (same flow the positive test pins).
            node.handle_sync_response_for_tests(peer, sync_response(vec![payload1.clone()]));
            node.handle_sync_response_for_tests(peer, sync_response(vec![payload2]));
            assert!(
                node.pending_self_updates_for_tests().is_empty(),
                "fixture: quorum must have fired and emptied the accumulator"
            );
            let ops_before = node.operation_count();

            // The attack batch: replay one already-counted publisher token
            // plus a novel benign op (a fresh identity attestation) that
            // opens the old batch-level gate.
            let benign = Identity::generate("benign", &mut OsRng);
            let benign_payload = canonical_payload(&make_attest(&benign));
            node.handle_sync_response_for_tests(
                peer,
                sync_response(vec![payload1, benign_payload]),
            );

            // The novel op merged — the batch was NOT empty, so the old
            // `ops_merged > 0` gate would have iterated every payload.
            assert_eq!(
                node.operation_count(),
                ops_before + 1,
                "the benign op must have merged (the gate the attack pried open)"
            );
            // …but the replayed token must not have been counted: any
            // accumulator entry here means the duplicate re-entered the
            // quorum count and the reinstall loop is back.
            assert!(
                node.pending_self_updates_for_tests().is_empty(),
                "replayed duplicate-JTI self-update token must NOT re-open \
                 the quorum accumulator (AUDIT-2026-06-12 R5)"
            );
        });
    }

    /// The op-id ALIAS variant of the R5 replay: a crafted batch pairs a
    /// replayed publisher token with the op id of a novel attacker payload
    /// (`{op-X, novel-attacker-token}` + `{op-X, replayed-publisher-token}`)
    /// so the replayed token's payload bears an op id that DID newly merge.
    /// An honest responder can never emit duplicate op ids in one batch
    /// (`build_sync_response` walks an op-id-keyed cache), so the handler
    /// fails closed on the duplicate and the replay still must not count.
    #[test]
    fn aliased_op_id_does_not_launder_replayed_token_into_quorum() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let (mut node, _dir, pub1, pub2) = node_with_two_publishers();
            let peer = PeerId::random();

            let tok1 = self_update_token(&pub1, "r5-su-pub1");
            let tok2 = self_update_token(&pub2, "r5-su-pub2");

            // Reach quorum once; the accumulator empties.
            node.handle_sync_response_for_tests(
                peer,
                sync_response(vec![canonical_payload(&tok1)]),
            );
            node.handle_sync_response_for_tests(
                peer,
                sync_response(vec![canonical_payload(&tok2)]),
            );
            assert!(
                node.pending_self_updates_for_tests().is_empty(),
                "fixture: quorum must have fired and emptied the accumulator"
            );

            // The alias batch: a novel attacker token merges op id
            // "r5-op-alias"; the replayed publisher token rides the same
            // op id in a second payload. (Since the op/token binding gate
            // of 2026-10-13 both payloads are already refused before the
            // apply step; the R5 occurrence check stays as defense in
            // depth and this test pins the end-to-end outcome.)
            let attacker = Identity::generate("alias-attacker", &mut OsRng);
            node.handle_sync_response_for_tests(
                peer,
                sync_response(vec![
                    sync_payload("r5-op-alias", &make_attest(&attacker)),
                    sync_payload("r5-op-alias", &tok1),
                ]),
            );
            assert!(
                node.pending_self_updates_for_tests().is_empty(),
                "a replayed token aliased onto a merged op id must NOT be \
                 credited toward quorum (AUDIT-2026-06-12 R5)"
            );
        });
    }

    // ---------- R1: identity flood + unanchored-identity pruning ----------

    fn attest_at(ident: &Identity, iat: u64) -> Token {
        Token::sign(
            TokenPayload {
                iss: ident.id.to_urn(),
                iss_key: ident.public_key.clone(),
                jti: format!("attest-{}-{}", ident.id.label(), uuid::Uuid::new_v4()),
                sub: ident.id.to_urn(),
                kind: TokenKind::Attest,
                purpose: Some("dds:directory-entry".into()),
                vch_iss: None,
                vch_sum: None,
                revokes: None,
                iat,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &ident.signing_key,
        )
        .unwrap()
    }

    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn knows(node: &DdsNode, urn: &str) -> bool {
        node.trust_graph.read().unwrap().knows_issuer(urn)
    }

    /// **R1.** A sync responder that introduces more unanchored fresh
    /// identities than the budget is throttled — later fresh identities
    /// from it are dropped — but stays admitted, and a root vouch for one
    /// of its identities refunds the charge.
    #[test]
    fn sync_responder_over_identity_budget_is_throttled_not_quarantined() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("flood-sync.local", [21u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.identity_ledger = IdentityLedger::new(Limits {
                budget: 2,
                grace: Duration::from_secs(0),
                hard_cap: 0,
                token_budget: 0,
                byte_budget: 0,
            });
            let peer = PeerId::random();
            node.admit_peer_for_tests(peer);

            let ids: Vec<Identity> = (0..5)
                .map(|i| Identity::generate(&format!("u{i}"), &mut OsRng))
                .collect();
            let toks: Vec<Token> = ids.iter().map(|id| attest_at(id, now_unix())).collect();
            node.apply_decrypted_sync_response(
                peer,
                sync_response(toks.iter().map(canonical_payload).collect()),
            );
            let accepted = ids
                .iter()
                .filter(|id| knows(&node, &id.id.to_urn()))
                .count();
            assert_eq!(
                accepted, 3,
                "budget 2 ⇒ the first three land, the rest are dropped"
            );
            assert!(
                !node.identity_flood_quarantined_for_tests(&peer),
                "a sync responder is throttled, never quarantined"
            );
            assert!(node.admitted_peers().contains(&peer));

            // The root vouches the first identity: it stops counting, so
            // one more fresh identity fits.
            let vouch = make_vouch(&root, &ids[0], &toks[0], "dds:session", "v-u0");
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![canonical_payload(&vouch)]),
            );
            let late = Identity::generate("late", &mut OsRng);
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![canonical_payload(&attest_at(&late, now_unix()))]),
            );
            assert!(knows(&node, &late.id.to_urn()), "refund after anchoring");
        });
    }

    /// **R1.** A gossip publisher that blows the budget is quarantined:
    /// the offending token is refused and not relayed, the publisher is
    /// dropped from the admitted set, and its further tokens are refused.
    #[test]
    fn gossip_publisher_over_identity_budget_is_quarantined() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("flood-gossip.local", [22u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.identity_ledger = IdentityLedger::new(Limits {
                budget: 2,
                grace: Duration::from_secs(0),
                hard_cap: 0,
                token_budget: 0,
                byte_budget: 0,
            });
            let publisher = PeerId::random();
            node.admit_peer_for_tests(publisher);

            let mut outcomes = Vec::new();
            for i in 0..4 {
                let id = Identity::generate(&format!("g{i}"), &mut OsRng);
                let p = canonical_payload(&attest_at(&id, now_unix()));
                outcomes.push(node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(publisher)));
            }
            assert_eq!(
                outcomes,
                vec![
                    IngestOutcome::Accepted,
                    IngestOutcome::Accepted,
                    IngestOutcome::Accepted,
                    IngestOutcome::RejectedTerminal
                ]
            );
            assert!(node.identity_flood_quarantined_for_tests(&publisher));
            assert!(
                !node.admitted_peers().contains(&publisher),
                "quarantine drops the live admission"
            );
            // The root's own first token is never charged.
            let p = canonical_payload(&attest_at(&root, now_unix()));
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(PeerId::random())),
                IngestOutcome::Accepted
            );
        });
    }

    /// **R1.** Tokens older than the unanchored-identity TTL from an
    /// issuer no vouch claims are refused on both paths; a vouch in the
    /// same sync batch, a vouch already in the graph, or being a trusted
    /// root makes them acceptable again.
    #[test]
    fn stale_unanchored_tokens_are_refused_unless_vouched() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("stale.local", [23u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.config.unanchored_identity_ttl_days = 30;
            let peer = PeerId::random();
            let old = now_unix() - 40 * 86_400;

            // Alone: refused on sync and on gossip.
            let ghost = Identity::generate("ghost", &mut OsRng);
            let ghost_tok = attest_at(&ghost, old);
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![canonical_payload(&ghost_tok)]),
            );
            assert!(!knows(&node, &ghost.id.to_urn()));
            let p = canonical_payload(&ghost_tok);
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(peer)),
                IngestOutcome::RejectedTerminal
            );

            // With its vouch in the same batch: accepted.
            let user = Identity::generate("user", &mut OsRng);
            let user_tok = attest_at(&user, old);
            let vouch = make_vouch(&root, &user, &user_tok, "dds:session", "v-old-user");
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![
                    canonical_payload(&user_tok),
                    canonical_payload(&vouch),
                ]),
            );
            assert!(knows(&node, &user.id.to_urn()));

            // The root's own old token is exempt.
            let p = canonical_payload(&attest_at(&root, old));
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(peer)),
                IngestOutcome::Accepted
            );

            // Disabled TTL accepts the ghost.
            node.config.unanchored_identity_ttl_days = 0;
            let p = canonical_payload(&ghost_tok);
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(peer)),
                IngestOutcome::Accepted
            );
        });
    }

    /// **R1.** The prune pass removes an identity nobody vouched after
    /// the TTL from the graph, the store, the DAG and the sync cache, and
    /// leaves vouched identities and the root alone.
    #[test]
    fn prune_removes_unanchored_identity_everywhere() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("prune.local", [24u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let old = now_unix() - 40 * 86_400;

            // Land everything with pruning off (the ingest gate would
            // refuse the old ghost otherwise), then switch it on.
            let ghost = Identity::generate("ghost", &mut OsRng);
            let ghost_tok = attest_at(&ghost, old);
            let user = Identity::generate("user", &mut OsRng);
            let user_tok = attest_at(&user, old);
            let vouch = make_vouch(&root, &user, &user_tok, "dds:session", "v-prune-user");
            let root_tok = attest_at(&root, old);
            let peer = PeerId::random();
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![
                    canonical_payload(&ghost_tok),
                    canonical_payload(&user_tok),
                    canonical_payload(&vouch),
                    canonical_payload(&root_tok),
                ]),
            );
            assert!(knows(&node, &ghost.id.to_urn()));
            node.config.unanchored_identity_ttl_days = 30;

            let stats = node.prune_unanchored_identities_for_tests();
            assert_eq!(stats.identities_pruned, 1, "{stats:?}");
            assert_eq!(stats.pruned_jtis, vec![ghost_tok.payload.jti.clone()]);
            assert!(!knows(&node, &ghost.id.to_urn()));
            assert!(!node.store.has_token(&ghost_tok.payload.jti));
            let ghost_op = format!("op-{}", ghost_tok.payload.jti);
            assert!(node.dag.get(&ghost_op).is_none());
            assert!(!node.store.has_operation(&ghost_op));
            let served = node.build_sync_response_for_tests(&SyncRequest {
                known_op_ids: BTreeSet::new(),
                heads: BTreeSet::new(),
            });
            let served_ids: Vec<String> = served
                .payloads
                .iter()
                .filter_map(|p| {
                    ciborium::from_reader::<Operation, _>(p.op_bytes.as_slice())
                        .ok()
                        .map(|o| o.id)
                })
                .collect();
            assert!(!served_ids.contains(&ghost_op));
            assert!(served_ids.contains(&format!("op-{}", user_tok.payload.jti)));
            assert!(knows(&node, &user.id.to_urn()), "vouched identity survives");
            assert!(knows(&node, &root.id.to_urn()), "root survives");
            // Idempotent.
            assert_eq!(
                node.prune_unanchored_identities_for_tests()
                    .identities_pruned,
                0
            );
        });
    }

    // ---------- follow-up review (2026-10-13): findings 1-4 ----------

    fn revoke_at(revoker: &Identity, target_jti: &str, iat: u64) -> Token {
        Token::sign(
            TokenPayload {
                iss: revoker.id.to_urn(),
                iss_key: revoker.public_key.clone(),
                jti: format!("revoke-{target_jti}"),
                sub: revoker.id.to_urn(),
                kind: TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some(target_jti.to_string()),
                iat,
                exp: None,
                body_type: None,
                body_cbor: None,
            },
            &revoker.signing_key,
        )
        .unwrap()
    }

    /// **Finding 1.** A token that was revoked and then pruned is refused
    /// on both ingest paths when it is replayed: the revocation outlives
    /// the token in the graph and in the store.
    #[test]
    fn revoked_then_pruned_token_is_refused_on_replay() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("revoked-replay.local", [25u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let two_days_ago = now_unix() - 2 * 86_400;
            let ghost = Identity::generate("ghost", &mut OsRng);
            let ghost_tok = attest_at(&ghost, two_days_ago);
            let jti = ghost_tok.payload.jti.clone();
            let peer = PeerId::random();
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![
                    canonical_payload(&ghost_tok),
                    canonical_payload(&revoke_at(&ghost, &jti, two_days_ago + 1)),
                ]),
            );
            assert!(knows(&node, &ghost.id.to_urn()));
            assert!(node.trust_graph.read().unwrap().is_revoked(&jti));
            assert!(node.store.is_revoked(&jti));

            node.config.unanchored_identity_ttl_days = 1;
            let stats = node.prune_unanchored_identities_for_tests();
            assert_eq!(stats.pruned_jtis, vec![jti.clone()]);
            assert!(!knows(&node, &ghost.id.to_urn()));
            assert!(node.trust_graph.read().unwrap().has_revocation_record(&jti));
            assert!(node.store.is_revoked(&jti));

            // Replay with the TTL gate off, so only the revocation can
            // refuse it.
            node.config.unanchored_identity_ttl_days = 0;
            let p = canonical_payload(&ghost_tok);
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(peer)),
                IngestOutcome::RejectedTerminal
            );
            assert!(!knows(&node, &ghost.id.to_urn()), "gossip replay refused");
            node.apply_decrypted_sync_response(peer, sync_response(vec![p]));
            assert!(!knows(&node, &ghost.id.to_urn()), "sync replay refused");
            assert!(!node.store.has_token(&jti));
            assert!(node.dag.get(&format!("op-{jti}")).is_none());
        });
    }

    /// **Finding 2.** A dds:admin vouch for a config-anchored root signed
    /// by a throw-away identity, then revoked, must not demote the root
    /// on the token-driven path; a genuine promotion by a root is still
    /// undone when that root revokes it.
    #[test]
    fn throwaway_admin_vouch_then_revoke_does_not_demote_a_config_root() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let root_urn = root.id.to_urn();
            let dkey = dds_domain::DomainKey::from_secret_bytes("root-demote.local", [26u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root_urn.clone()]);
            let now = now_unix();
            let root_tok = attest_at(&root, now);
            let attacker = Identity::generate("attacker", &mut OsRng);
            let attacker_tok = attest_at(&attacker, now);
            let fake = make_vouch(&attacker, &root, &root_tok, "dds:admin", "v-fake-admin");
            let peer = PeerId::random();
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![
                    canonical_payload(&root_tok),
                    canonical_payload(&attacker_tok),
                    canonical_payload(&fake),
                ]),
            );
            assert!(node.trusted_roots.contains(&root_urn));
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![canonical_payload(&revoke_at(
                    &attacker,
                    "v-fake-admin",
                    now,
                ))]),
            );
            assert!(
                node.trust_graph.read().unwrap().is_revoked("v-fake-admin"),
                "test setup: the attacker's revocation of its own vouch applied"
            );
            assert!(
                node.trusted_roots.contains(&root_urn),
                "a root nobody authorised ever promoted cannot be demoted by revoking a \
                 throw-away vouch"
            );

            // Control: a genuine promotion is still undone by its revocation.
            let admin2 = Identity::generate("admin2", &mut OsRng);
            let admin2_urn = admin2.id.to_urn();
            let admin2_tok = attest_at(&admin2, now);
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![
                    canonical_payload(&admin2_tok),
                    canonical_payload(&make_vouch(
                        &root,
                        &admin2,
                        &admin2_tok,
                        "dds:admin",
                        "v-admin2",
                    )),
                ]),
            );
            assert!(
                node.trusted_roots.contains(&admin2_urn),
                "promoted by a root"
            );
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![canonical_payload(&revoke_at(&root, "v-admin2", now))]),
            );
            assert!(
                !node.trusted_roots.contains(&admin2_urn),
                "demoted by its promoter"
            );
            assert!(node.trusted_roots.contains(&root_urn));
        });
    }

    /// **Finding 3.** A known but unanchored identity is bounded by the
    /// per-source token and byte quotas; an anchored identity is not
    /// charged.
    #[test]
    fn known_unanchored_identity_cannot_flood_tokens() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("token-flood.local", [27u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let quota = |token_budget: u32, byte_budget: u64| {
                IdentityLedger::new(Limits {
                    budget: 0,
                    grace: Duration::from_secs(0),
                    hard_cap: 0,
                    token_budget,
                    byte_budget,
                })
            };
            node.identity_ledger = quota(10, 0);
            let publisher = PeerId::random();
            node.admit_peer_for_tests(publisher);
            let ghost = Identity::generate("ghost", &mut OsRng);
            let mut accepted = 0;
            for _ in 0..12 {
                let p = canonical_payload(&attest_at(&ghost, now_unix()));
                if node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(publisher))
                    == IngestOutcome::Accepted
                {
                    accepted += 1;
                }
            }
            assert_eq!(
                accepted, 10,
                "one known identity is capped by the token quota"
            );
            assert!(node.identity_flood_quarantined_for_tests(&publisher));
            assert!(!node.admitted_peers().contains(&publisher));

            // Byte quota: three tokens fit, the fourth does not.
            node.identity_ledger = quota(0, 0);
            let sample = canonical_payload(&attest_at(&ghost, now_unix()));
            node.identity_ledger = quota(0, 3 * sample.token_bytes.len() as u64 + 2);
            let publisher2 = PeerId::random();
            node.admit_peer_for_tests(publisher2);
            let mut outcomes = Vec::new();
            for _ in 0..4 {
                let p = canonical_payload(&attest_at(&ghost, now_unix()));
                outcomes.push(node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(publisher2)));
            }
            assert_eq!(
                outcomes,
                vec![
                    IngestOutcome::Accepted,
                    IngestOutcome::Accepted,
                    IngestOutcome::Accepted,
                    IngestOutcome::RejectedTerminal
                ]
            );
            assert!(node.identity_flood_quarantined_for_tests(&publisher2));

            // An anchored identity is not charged at all.
            node.identity_ledger = quota(2, 0);
            let user = Identity::generate("user", &mut OsRng);
            let user_tok = attest_at(&user, now_unix());
            let relay = PeerId::random();
            node.apply_decrypted_sync_response(
                relay,
                sync_response(vec![
                    canonical_payload(&user_tok),
                    canonical_payload(&make_vouch(
                        &root,
                        &user,
                        &user_tok,
                        "dds:session",
                        "v-user-anchor",
                    )),
                ]),
            );
            assert!(
                node.trust_graph
                    .read()
                    .unwrap()
                    .has_effective_vouch(&user.id.to_urn(), &node.trusted_roots)
            );
            let publisher3 = PeerId::random();
            node.admit_peer_for_tests(publisher3);
            for _ in 0..6 {
                let p = canonical_payload(&attest_at(&user, now_unix()));
                assert_eq!(
                    node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(publisher3)),
                    IngestOutcome::Accepted
                );
            }
            assert!(!node.identity_flood_quarantined_for_tests(&publisher3));
        });
    }

    /// **Finding 4.** When a sync batch carries a duplicate-JTI twin of an
    /// accepted token under the same op id, the sync cache keeps the
    /// accepted bytes, so the twin is never served onward.
    #[test]
    fn sync_cache_serves_the_accepted_payload_not_its_duplicate_jti_twin() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("cache-twin.local", [28u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let alice = Identity::generate("alice", &mut OsRng);
            let mallory = Identity::generate("mallory", &mut OsRng);
            let original = attest_at(&alice, now_unix());
            let twin = Token::sign(
                TokenPayload {
                    iss: mallory.id.to_urn(),
                    iss_key: mallory.public_key.clone(),
                    jti: original.payload.jti.clone(),
                    sub: mallory.id.to_urn(),
                    kind: TokenKind::Attest,
                    purpose: Some("dds:directory-entry".into()),
                    vch_iss: None,
                    vch_sum: None,
                    revokes: None,
                    iat: now_unix(),
                    exp: None,
                    body_type: None,
                    body_cbor: None,
                },
                &mallory.signing_key,
            )
            .unwrap();
            let original_bytes = original.to_cbor().unwrap();
            let twin_bytes = twin.to_cbor().unwrap();
            assert_ne!(original_bytes, twin_bytes);
            let op_id = format!("op-{}", original.payload.jti);

            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![canonical_payload(&original), canonical_payload(&twin)]),
            );
            assert!(knows(&node, &alice.id.to_urn()));
            assert!(!knows(&node, &mallory.id.to_urn()), "the twin was rejected");

            let served = node.build_sync_response_for_tests(&SyncRequest {
                known_op_ids: BTreeSet::new(),
                heads: BTreeSet::new(),
            });
            let cached: Vec<&SyncPayload> = served
                .payloads
                .iter()
                .filter(|p| {
                    ciborium::from_reader::<Operation, _>(p.op_bytes.as_slice())
                        .map(|o| o.id == op_id)
                        .unwrap_or(false)
                })
                .collect();
            assert_eq!(cached.len(), 1);
            assert_eq!(
                cached[0].token_bytes, original_bytes,
                "the cache must hold the accepted token, not the rejected twin"
            );
        });
    }

    // ---------- follow-up review (2026-10-13), second round ----------

    fn revocation_gossip(node: &DdsNode, token: &Token) -> (libp2p::gossipsub::TopicHash, Vec<u8>) {
        let msg = GossipMessage::Revocation {
            token_bytes: token.to_cbor().unwrap(),
        };
        (
            node.topics.revocations.to_ident_topic().hash(),
            msg.to_cbor().unwrap(),
        )
    }

    /// **Second round, finding 1.** Revocations on the revocations topic
    /// are charged against the same per-publisher quota as everything
    /// else: once a publisher's unanchored-token quota is spent, further
    /// revocations are not stored, not relayed, and the publisher is
    /// quarantined. Revocations from a root are never charged.
    #[test]
    fn revocation_gossip_is_charged_against_the_unanchored_token_quota() {
        use libp2p::gossipsub::MessageAcceptance;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("revoke-quota.local", [29u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let quota = |token_budget: u32| {
                IdentityLedger::new(Limits {
                    budget: 0,
                    grace: Duration::from_secs(0),
                    hard_cap: 0,
                    token_budget,
                    byte_budget: 0,
                })
            };

            // A known, unanchored identity with 17 tokens it may revoke.
            node.identity_ledger = quota(0);
            let ghost = Identity::generate("ghost", &mut OsRng);
            let targets: Vec<Token> = (0..17).map(|_| attest_at(&ghost, now_unix())).collect();
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(targets.iter().map(canonical_payload).collect()),
            );
            assert_eq!(
                node.trust_graph
                    .read()
                    .unwrap()
                    .tokens_issued_by(&ghost.id.to_urn())
                    .len(),
                17
            );

            node.identity_ledger = quota(1);
            let publisher = PeerId::random();
            node.admit_peer_for_tests(publisher);
            let mut verdicts = Vec::new();
            for t in &targets {
                let rev = revoke_at(&ghost, &t.payload.jti, now_unix());
                let (topic, data) = revocation_gossip(&node, &rev);
                verdicts.push(node.handle_gossip_message(&topic, &data, Some(publisher)));
            }
            assert!(matches!(verdicts[0], MessageAcceptance::Accept));
            assert!(
                verdicts[1..]
                    .iter()
                    .all(|v| matches!(v, MessageAcceptance::Ignore)),
                "over quota: not relayed"
            );
            assert!(node.identity_flood_quarantined_for_tests(&publisher));
            assert!(!node.admitted_peers().contains(&publisher));
            let first = &targets[0].payload.jti;
            assert!(node.trust_graph.read().unwrap().is_revoked(first));
            assert!(node.store.has_token(&format!("revoke-{first}")));
            for t in &targets[1..] {
                let jti = &t.payload.jti;
                assert!(!node.trust_graph.read().unwrap().is_revoked(jti));
                assert!(!node.store.is_revoked(jti), "not persisted");
                assert!(!node.store.has_token(&format!("revoke-{jti}")));
                assert!(!node.store.has_operation(&format!("op-revoke-{jti}")));
            }

            // Control: a root's revocations are free.
            node.identity_ledger = quota(0);
            let users: Vec<(Identity, Token)> = (0..3)
                .map(|i| {
                    let u = Identity::generate(&format!("u{i}"), &mut OsRng);
                    let t = attest_at(&u, now_unix());
                    (u, t)
                })
                .collect();
            let mut batch = Vec::new();
            for (i, (u, t)) in users.iter().enumerate() {
                batch.push(canonical_payload(t));
                batch.push(canonical_payload(&make_vouch(
                    &root,
                    u,
                    t,
                    "dds:session",
                    &format!("v-root-u{i}"),
                )));
            }
            node.apply_decrypted_sync_response(PeerId::random(), sync_response(batch));
            node.identity_ledger = quota(1);
            let root_publisher = PeerId::random();
            node.admit_peer_for_tests(root_publisher);
            for i in 0..3 {
                let rev = revoke_at(&root, &format!("v-root-u{i}"), now_unix());
                let (topic, data) = revocation_gossip(&node, &rev);
                assert!(matches!(
                    node.handle_gossip_message(&topic, &data, Some(root_publisher)),
                    MessageAcceptance::Accept
                ));
                assert!(
                    node.trust_graph
                        .read()
                        .unwrap()
                        .is_revoked(&format!("v-root-u{i}"))
                );
            }
            assert!(!node.identity_flood_quarantined_for_tests(&root_publisher));
        });
    }

    /// **Second round, finding 2.** Revoking the vouch that promoted a
    /// delegated admin demotes the whole chain it promoted, on the
    /// token-driven path and after the periodic pass, whether the
    /// revocation arrives by anti-entropy or on the revocations topic;
    /// a demoted sub-admin can no longer grant a publisher capability.
    #[test]
    fn revoking_a_delegated_admin_cascades_through_its_sub_admins() {
        use dds_core::token::purpose;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            for via_gossip in [false, true] {
                let root = Identity::generate("root", &mut OsRng);
                let dkey = dds_domain::DomainKey::from_secret_bytes(
                    "admin-cascade.local",
                    [30u8 + via_gossip as u8; 32],
                );
                let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
                let now = now_unix();
                let a = Identity::generate("admin-a", &mut OsRng);
                let b = Identity::generate("admin-b", &mut OsRng);
                let c = Identity::generate("admin-c", &mut OsRng);
                let p = Identity::generate("publisher", &mut OsRng);
                let (a_tok, b_tok, c_tok, p_tok) = (
                    attest_at(&a, now),
                    attest_at(&b, now),
                    attest_at(&c, now),
                    attest_at(&p, now),
                );
                let peer = PeerId::random();
                // One promotion per batch so each lands after its promoter.
                for batch in [
                    vec![
                        canonical_payload(&attest_at(&root, now)),
                        canonical_payload(&a_tok),
                        canonical_payload(&make_vouch(&root, &a, &a_tok, purpose::ADMIN, "v-r-a")),
                    ],
                    vec![
                        canonical_payload(&b_tok),
                        canonical_payload(&make_vouch(&a, &b, &b_tok, purpose::ADMIN, "v-a-b")),
                    ],
                    vec![
                        canonical_payload(&c_tok),
                        canonical_payload(&make_vouch(&b, &c, &c_tok, purpose::ADMIN, "v-b-c")),
                        canonical_payload(&p_tok),
                        canonical_payload(&make_vouch(
                            &b,
                            &p,
                            &p_tok,
                            purpose::POLICY_PUBLISHER_WINDOWS,
                            "v-b-p",
                        )),
                    ],
                ] {
                    node.apply_decrypted_sync_response(peer, sync_response(batch));
                }
                let urns = [a.id.to_urn(), b.id.to_urn(), c.id.to_urn()];
                for urn in &urns {
                    assert!(
                        node.trusted_roots.contains(urn),
                        "test setup: {urn} promoted"
                    );
                }
                let can_publish = |node: &DdsNode| {
                    node.trust_graph.read().unwrap().has_purpose(
                        &p.id.to_urn(),
                        purpose::POLICY_PUBLISHER_WINDOWS,
                        &node.trusted_roots,
                    )
                };
                assert!(
                    can_publish(&node),
                    "test setup: B, a root, can grant the capability"
                );

                let rev = revoke_at(&root, "v-r-a", now);
                if via_gossip {
                    let (topic, data) = revocation_gossip(&node, &rev);
                    let _ = node.handle_gossip_message(&topic, &data, Some(peer));
                } else {
                    node.apply_decrypted_sync_response(
                        peer,
                        sync_response(vec![canonical_payload(&rev)]),
                    );
                }
                assert!(node.trust_graph.read().unwrap().is_revoked("v-r-a"));
                for urn in &urns {
                    assert!(
                        !node.trusted_roots.contains(urn),
                        "via_gossip={via_gossip}: {urn} must be demoted with its promoter"
                    );
                }
                assert!(node.trusted_roots.contains(&root.id.to_urn()));
                node.reconcile_roots_by_expiry_for_tests();
                for urn in &urns {
                    assert!(!node.trusted_roots.contains(urn), "periodic pass agrees");
                }
                assert!(
                    !can_publish(&node),
                    "via_gossip={via_gossip}: a demoted sub-admin's grant confers nothing"
                );
            }
        });
    }

    // ---------- third review round (2026-10-17) ----------

    fn served_op_ids(node: &DdsNode, known: BTreeSet<String>) -> BTreeSet<String> {
        node.build_sync_response_for_tests(&SyncRequest {
            known_op_ids: known,
            heads: BTreeSet::new(),
        })
        .payloads
        .iter()
        .filter_map(|p| {
            ciborium::from_reader::<Operation, _>(p.op_bytes.as_slice())
                .ok()
                .map(|o| o.id)
        })
        .collect()
    }

    /// Expired tokens, and the revocations that named them, are retired
    /// from the store, the DAG and the sync cache by the expiry tick, so a
    /// fresh node is never served payloads it must refuse forever.
    #[test]
    fn expiry_tick_retires_expired_tokens_and_their_revocations() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("expiry-retire.local", [32u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let user = Identity::generate("shortlived", &mut OsRng);
            let now = now_unix();
            let short = Token::sign(
                TokenPayload {
                    iss: user.id.to_urn(),
                    iss_key: user.public_key.clone(),
                    jti: format!("short-{}", uuid::Uuid::new_v4()),
                    sub: user.id.to_urn(),
                    kind: TokenKind::Attest,
                    purpose: Some("dds:directory-entry".into()),
                    vch_iss: None,
                    vch_sum: None,
                    revokes: None,
                    iat: now,
                    exp: Some(now + 1),
                    body_type: None,
                    body_cbor: None,
                },
                &user.signing_key,
            )
            .unwrap();
            let jti = short.payload.jti.clone();
            let rev = revoke_at(&user, &jti, now);
            let keep = attest_at(&root, now);
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![
                    canonical_payload(&short),
                    canonical_payload(&rev),
                    canonical_payload(&keep),
                ]),
            );
            let short_op = format!("op-{jti}");
            let rev_op = format!("op-{}", rev.payload.jti);
            let served = served_op_ids(&node, BTreeSet::new());
            assert!(
                served.contains(&short_op) && served.contains(&rev_op),
                "test setup"
            );

            std::thread::sleep(Duration::from_millis(2100));
            assert_eq!(node.expire_and_retire_for_tests(), 1);

            let served = served_op_ids(&node, BTreeSet::new());
            assert!(
                !served.contains(&short_op),
                "expired token no longer served"
            );
            assert!(!served.contains(&rev_op), "its revocation no longer served");
            assert!(served.contains(&format!("op-{}", keep.payload.jti)));
            assert!(!node.store.has_token(&jti) && !node.store.has_token(&rev.payload.jti));
            assert!(!node.store.has_operation(&short_op) && !node.store.has_operation(&rev_op));
            assert!(node.dag.get(&short_op).is_none() && node.dag.get(&rev_op).is_none());
            assert!(node.store.is_revoked(&jti), "the revoked mark stays");
        });
    }

    /// A pruned identity's self-revocations leave with it (no orphan is
    /// served), while a revoked attestation that a live root vouch still
    /// pins is kept with its revocation and reaches a fresh node as
    /// revoked.
    #[test]
    fn prune_leaves_nothing_a_fresh_node_cannot_merge() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("prune-orphans.local", [33u8; 32]);
            let (mut a, _da) = make_node(&dkey, vec![root.id.to_urn()]);
            let (mut b, _db) = make_node(&dkey, vec![root.id.to_urn()]);
            let old = now_unix() - 3 * 86_400;
            let ghost = Identity::generate("ghost", &mut OsRng);
            let ghost_tok = attest_at(&ghost, old);
            let ghost_rev = revoke_at(&ghost, &ghost_tok.payload.jti, old + 1);
            let user = Identity::generate("selfrevoker", &mut OsRng);
            let user_tok = attest_at(&user, old);
            let pin = make_vouch(&root, &user, &user_tok, "dds:session", "v-pin");
            let user_rev = revoke_at(&user, &user_tok.payload.jti, old + 1);
            a.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![
                    canonical_payload(&attest_at(&root, old)),
                    canonical_payload(&ghost_tok),
                    canonical_payload(&ghost_rev),
                    canonical_payload(&user_tok),
                    canonical_payload(&pin),
                    canonical_payload(&user_rev),
                ]),
            );
            a.config.unanchored_identity_ttl_days = 1;
            let stats = a.prune_unanchored_identities_for_tests();
            assert_eq!(stats.pruned_jtis, vec![ghost_tok.payload.jti.clone()]);
            assert_eq!(
                stats.retired_revocation_jtis,
                vec![ghost_rev.payload.jti.clone()]
            );
            assert_eq!(stats.kept_pinned_revoked, 1);

            let served = served_op_ids(&a, BTreeSet::new());
            assert!(!served.contains(&format!("op-{}", ghost_tok.payload.jti)));
            assert!(
                !served.contains(&format!("op-{}", ghost_rev.payload.jti)),
                "an orphaned revocation must not be served"
            );
            assert!(served.contains(&format!("op-{}", user_tok.payload.jti)));
            assert!(served.contains(&format!("op-{}", user_rev.payload.jti)));

            // A fresh node merges everything it is served, so its next
            // request leaves nothing for A to send.
            let resp = a.build_sync_response_for_tests(&SyncRequest {
                known_op_ids: BTreeSet::new(),
                heads: BTreeSet::new(),
            });
            b.apply_decrypted_sync_response(PeerId::random(), resp);
            let known = b.dag.operation_ids();
            assert!(
                served_op_ids(&a, known).is_empty(),
                "every payload A serves must be mergeable by a fresh node"
            );
            let g = b.trust_graph.read().unwrap();
            assert!(g.is_revoked(&user_tok.payload.jti));
            assert!(!g.has_effective_vouch(&user.id.to_urn(), &b.trusted_roots));
        });
    }

    /// State left by earlier builds — expired tokens and revocations whose
    /// target is gone — is retired at startup instead of being seeded into
    /// the DAG and the sync cache.
    #[test]
    fn startup_seed_retires_expired_tokens_and_orphaned_revocations() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("seed-retire.local", [34u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let ident = Identity::generate("legacy", &mut OsRng);
            let now = now_unix();
            let expired = Token::sign(
                TokenPayload {
                    iss: ident.id.to_urn(),
                    iss_key: ident.public_key.clone(),
                    jti: "legacy-expired".into(),
                    sub: ident.id.to_urn(),
                    kind: TokenKind::Attest,
                    purpose: None,
                    vch_iss: None,
                    vch_sum: None,
                    revokes: None,
                    iat: now - 100,
                    exp: Some(now - 50),
                    body_type: None,
                    body_cbor: None,
                },
                &ident.signing_key,
            )
            .unwrap();
            let orphan = revoke_at(&ident, "pruned-long-ago", now - 10);
            let live = attest_at(&ident, now);
            for t in [&expired, &orphan, &live] {
                node.store.put_token(t).unwrap();
                node.store
                    .put_operation(&synthetic_op_for_token(t))
                    .unwrap();
            }
            node.seed_dag_from_store();

            let served = served_op_ids(&node, BTreeSet::new());
            assert_eq!(
                served,
                [format!("op-{}", live.payload.jti)].into_iter().collect(),
                "only the live token is seeded"
            );
            for jti in ["legacy-expired", orphan.payload.jti.as_str()] {
                assert!(!node.store.has_token(jti), "{jti} retired from the store");
                assert!(!node.store.has_operation(&format!("op-{jti}")));
                assert!(node.dag.get(&format!("op-{jti}")).is_none());
            }
            assert!(node.store.is_revoked("legacy-expired"));
        });
    }

    /// A token as a hostile or older machine makes it: nothing checks its
    /// IDs.
    fn hostile_attest(label: &str, jti: &str) -> Token {
        let ident = Identity::generate(label, &mut OsRng);
        let mut payload = attest_at(&Identity::generate("x", &mut OsRng), now_unix()).payload;
        payload.iss = ident.id.to_urn();
        payload.iss_key = ident.public_key.clone();
        payload.sub = ident.id.to_urn();
        payload.jti = jti.into();
        Token::sign_unchecked(payload, &ident.signing_key)
    }

    /// IDs are printed in lists, logs and questions to admins, so one that
    /// can start a line or reverse the text is refused wherever it comes
    /// from. One with a space keeps working: such identities exist.
    #[test]
    fn ids_that_forge_text_are_refused_on_every_path() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("ids.local", [35u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let peer = PeerId::random();
            let hostile = [
                hostile_attest("jane", "attest-jane\n  urn:x  approved"),
                hostile_attest("jane\u{202e}nimda", "attest-1"),
                hostile_attest("jane\u{2028}", "attest-2"),
            ];
            let spaced = [
                hostile_attest("front desk", "attest-front desk-1"),
                hostile_attest("front desk", "attest-front desk-2"),
            ];
            let known = |node: &DdsNode| -> BTreeSet<String> {
                let g = node.trust_graph.read().unwrap();
                g.attestations_iter()
                    .map(|t| t.payload.jti.clone())
                    .collect()
            };

            // Gossip.
            for t in hostile.iter().chain(&spaced[..1]) {
                let p = canonical_payload(t);
                node.ingest_operation(&p.op_bytes, &p.token_bytes, None);
            }
            let mut expected = BTreeSet::from(["attest-front desk-1".to_string()]);
            assert_eq!(known(&node), expected);
            // Sync.
            let batch = hostile.iter().chain(&spaced[1..]).map(canonical_payload);
            node.apply_decrypted_sync_response(peer, sync_response(batch.collect()));
            expected.insert("attest-front desk-2".to_string());
            assert_eq!(known(&node), expected);
            // The two other topics.
            for (kind, revokes) in [
                (TokenKind::Revoke, Some("attest-1\nx".to_string())),
                (TokenKind::Burn, None),
            ] {
                let burn = kind == TokenKind::Burn;
                let mut p = hostile_attest("jane", "r\u{9b}1").payload;
                p.kind = kind;
                p.revokes = revokes;
                let ident = Identity::generate("jane", &mut OsRng);
                p.iss = ident.id.to_urn();
                p.iss_key = ident.public_key.clone();
                let bytes = Token::sign_unchecked(p, &ident.signing_key)
                    .to_cbor()
                    .unwrap();
                if burn {
                    node.ingest_burn(&bytes, None);
                } else {
                    node.ingest_revocation(&bytes, None);
                }
                assert!(!node.store.has_token("r\u{9b}1"));
            }
            assert_eq!(known(&node), expected);

            // Load: what an older version stored is removed, so that it is
            // not served to others either.
            for t in &hostile {
                node.store.put_token(t).unwrap();
                node.store
                    .put_operation(&synthetic_op_for_token(t))
                    .unwrap();
            }
            node.seed_dag_from_store();
            let stored = node.store.list_tokens(None).unwrap();
            assert_eq!(stored.into_iter().collect::<BTreeSet<_>>(), expected);
            assert_eq!(
                served_op_ids(&node, BTreeSet::new()),
                expected.iter().map(|jti| format!("op-{jti}")).collect()
            );
        });
    }

    /// An older machine keeps serving tokens this version refuses, oldest
    /// first and in pages of limited size. They must not keep a newer
    /// genuine token from ever arriving.
    #[test]
    fn refused_tokens_do_not_block_the_sync() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("paging.local", [36u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let (mut old, _dir2) = make_node(&dkey, vec![root.id.to_urn()]);
            let refused = SYNC_MAX_RESPONSE_ENTRIES + 5;
            let ident = Identity::generate("jane", &mut OsRng);
            let template = attest_at(&ident, now_unix()).payload;
            for i in 0..refused {
                let mut payload = template.clone();
                payload.jti = format!("a{i}\n");
                let t = Token::sign_unchecked(payload, &ident.signing_key);
                // Every other one is of a format this version cannot decode.
                let bytes = if i % 2 == 0 {
                    t.to_cbor().unwrap()
                } else {
                    b"\xffnewer".to_vec()
                };
                let op = synthetic_op_for_token(&t);
                old.cache_sync_payload(&op.id, &op, &bytes);
            }
            let genuine = attest_at(&Identity::generate("bob", &mut OsRng), now_unix());
            let op = synthetic_op_for_token(&genuine);
            old.cache_sync_payload(&op.id, &op, &genuine.to_cbor().unwrap());

            let peer = PeerId::random();
            for _ in 0..2 {
                let request = node.build_sync_request(&peer);
                let response = old.build_sync_response_for_tests(&request);
                node.apply_decrypted_sync_response(peer, response);
            }
            assert!(knows(&node, &genuine.payload.iss));
            // Nothing is sent again in the next round.
            let request = node.build_sync_request(&peer);
            assert!(served_op_ids(&old, request.known_op_ids).is_empty());
            // What one machine says about an ID hides nothing at another.
            let other = node.build_sync_request(&PeerId::random());
            assert_eq!(other.known_op_ids, BTreeSet::from([op.id]));
        });
    }

    /// A record that cannot be read arrives again from another machine, is
    /// repaired in the store, and until then nobody is removed because
    /// their approval seems to be missing.
    #[test]
    fn an_unreadable_record_is_repaired_by_the_next_sync() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("repair.local", [37u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.config.unanchored_identity_ttl_days = 30;
            let old = now_unix() - 40 * 86_400;
            let user = Identity::generate("user", &mut OsRng);
            let user_tok = attest_at(&user, old);
            let root_tok = attest_at(&root, old);
            let vouch = make_vouch(&root, &user, &user_tok, "dds:session", "v-repair");
            let mut broken = vouch.to_cbor().unwrap();
            *broken.last_mut().unwrap() ^= 1;
            for damaged in [b"\xff".to_vec(), broken] {
                *node.trust_graph.write().unwrap() = TrustGraph::new();
                for t in [&user_tok, &root_tok, &vouch] {
                    node.store.put_token(t).unwrap();
                    let _ = node.store.put_operation(&synthetic_op_for_token(t));
                }
                node.store.put_token_bytes("v-repair", &damaged).unwrap();
                node.seed_dag_from_store();
                let service = crate::service::LocalService::new(
                    Identity::generate("node", &mut OsRng),
                    Arc::clone(&node.trust_graph),
                    BTreeSet::from([root.id.to_urn()]),
                    node.store.clone(),
                );
                node.set_unreadable_records(service.unreadable_records());
                assert_eq!(service.unreadable_records(), ["v-repair"]);
                let device = "urn:vouchsafe:pc.x";
                assert!(service.list_applicable_linux_policies(device).is_err());
                assert_eq!(
                    node.prune_unanchored_identities_for_tests()
                        .identities_pruned,
                    0,
                    "the approval is there, it only cannot be read"
                );

                let peer = PeerId::random();
                let request = node.build_sync_request(&peer);
                assert!(!request.known_op_ids.contains("op-v-repair"));
                node.apply_decrypted_sync_response(
                    peer,
                    sync_response(vec![canonical_payload(&vouch)]),
                );
                assert_eq!(service.unreadable_records(), Vec::<&str>::new());
                assert!(service.list_applicable_linux_policies(device).is_ok());
                let stored = node.store.get_token("v-repair").unwrap();
                assert_eq!(stored.validate(), Ok(()));
                assert_eq!(
                    node.prune_unanchored_identities_for_tests()
                        .identities_pruned,
                    0
                );
                assert!(knows(&node, &user.id.to_urn()));
            }
        });
    }

    /// A delegated admin cannot keep itself a root after its promotion is
    /// revoked, whether by a self-vouch or by a mutual vouch with another
    /// delegated admin, on the token path or the periodic pass; a sub-admin
    /// that a still-legitimate admin co-vouches survives.
    #[test]
    fn self_supporting_admin_vouches_do_not_survive_revocation() {
        use dds_core::token::purpose;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("admin-cycle.local", [35u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let now = now_unix();
            let a = Identity::generate("self-voucher", &mut OsRng);
            let b = Identity::generate("cycle-b", &mut OsRng);
            let c = Identity::generate("cycle-c", &mut OsRng);
            let d = Identity::generate("covouched-d", &mut OsRng);
            let toks: Vec<Token> = [&root, &a, &b, &c, &d]
                .iter()
                .map(|i| attest_at(i, now))
                .collect();
            let (a_tok, b_tok, c_tok, d_tok) = (&toks[1], &toks[2], &toks[3], &toks[4]);
            let peer = PeerId::random();
            node.apply_decrypted_sync_response(
                peer,
                sync_response(toks.iter().map(canonical_payload).collect()),
            );
            for batch in [
                vec![
                    make_vouch(&root, &a, a_tok, purpose::ADMIN, "v-r-a"),
                    make_vouch(&root, &b, b_tok, purpose::ADMIN, "v-r-b"),
                    make_vouch(&root, &d, d_tok, purpose::ADMIN, "v-r-d"),
                ],
                vec![
                    make_vouch(&a, &a, a_tok, purpose::ADMIN, "v-a-a"),
                    make_vouch(&b, &c, c_tok, purpose::ADMIN, "v-b-c"),
                    make_vouch(&c, &b, b_tok, purpose::ADMIN, "v-c-b"),
                    make_vouch(&b, &d, d_tok, purpose::ADMIN, "v-b-d"),
                ],
            ] {
                node.apply_decrypted_sync_response(
                    peer,
                    sync_response(batch.iter().map(canonical_payload).collect()),
                );
            }
            for i in [&a, &b, &c, &d] {
                assert!(node.trusted_roots.contains(&i.id.to_urn()), "test setup");
            }
            // Root revokes A's and B's promotions, keeps D's.
            node.apply_decrypted_sync_response(
                peer,
                sync_response(vec![
                    canonical_payload(&revoke_at(&root, "v-r-a", now)),
                    canonical_payload(&revoke_at(&root, "v-r-b", now)),
                ]),
            );
            let check = |node: &DdsNode, when: &str| {
                assert!(
                    !node.trusted_roots.contains(&a.id.to_urn()),
                    "{when}: a self-vouch must not keep A a root"
                );
                assert!(
                    !node.trusted_roots.contains(&b.id.to_urn())
                        && !node.trusted_roots.contains(&c.id.to_urn()),
                    "{when}: B and C must not keep each other roots"
                );
                assert!(
                    node.trusted_roots.contains(&d.id.to_urn()),
                    "{when}: D keeps the root's own live vouch"
                );
                assert!(node.trusted_roots.contains(&root.id.to_urn()));
            };
            check(&node, "token path");
            node.reconcile_roots_by_expiry_for_tests();
            check(&node, "periodic pass");
        });
    }

    /// A sync responder cannot get a revoked admin vouch to promote its
    /// subject by ordering the vouch after its revocation in the batch.
    #[test]
    fn batch_order_cannot_promote_through_a_revoked_admin_vouch() {
        use dds_core::token::purpose;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("batch-order.local", [36u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let now = now_unix();
            let a = Identity::generate("offboarded", &mut OsRng);
            let a_tok = attest_at(&a, now);
            let v = make_vouch(&root, &a, &a_tok, purpose::ADMIN, "v-r-a");
            let r = revoke_at(&root, "v-r-a", now);
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![
                    canonical_payload(&attest_at(&root, now)),
                    canonical_payload(&a_tok),
                    canonical_payload(&r),
                    canonical_payload(&v),
                ]),
            );
            assert!(node.trust_graph.read().unwrap().is_revoked("v-r-a"));
            assert!(
                !node.trusted_roots.contains(&a.id.to_urn()),
                "a revoked admin vouch must not promote, whatever the batch order"
            );
        });
    }

    fn burn_gossip(node: &DdsNode, token: &Token) -> (libp2p::gossipsub::TopicHash, Vec<u8>) {
        let msg = GossipMessage::Burn {
            token_bytes: token.to_cbor().unwrap(),
        };
        (
            node.topics.burns.to_ident_topic().hash(),
            msg.to_cbor().unwrap(),
        )
    }

    /// Only revocations are accepted on the revocations topic and only
    /// burns on the burns topic; a replayed revocation, or a second one for
    /// an already-revoked target, is a duplicate that is not stored or
    /// relayed again.
    #[test]
    fn topic_kind_is_enforced_and_revocation_replays_are_duplicates() {
        use libp2p::gossipsub::MessageAcceptance;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("topic-kind.local", [37u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let peer = PeerId::random();
            node.admit_peer_for_tests(peer);
            let mallory = Identity::generate("mallory", &mut OsRng);
            let attest = attest_at(&mallory, now_unix());
            for (topic, data) in [
                revocation_gossip(&node, &attest),
                burn_gossip(&node, &attest),
            ] {
                assert!(matches!(
                    node.handle_gossip_message(&topic, &data, Some(peer)),
                    MessageAcceptance::Ignore
                ));
            }
            assert!(
                !knows(&node, &mallory.id.to_urn()),
                "wrong-kind token never stored"
            );
            assert!(!node.store.has_token(&attest.payload.jti));

            // A real revocation, then its replay, then a second revocation
            // of the same target under a new jti.
            let user = Identity::generate("user", &mut OsRng);
            let user_tok = attest_at(&user, now_unix());
            node.apply_decrypted_sync_response(
                PeerId::random(),
                sync_response(vec![canonical_payload(&user_tok)]),
            );
            let rev = revoke_at(&user, &user_tok.payload.jti, now_unix());
            let (topic, data) = revocation_gossip(&node, &rev);
            assert!(matches!(
                node.handle_gossip_message(&topic, &data, Some(peer)),
                MessageAcceptance::Accept
            ));
            assert_eq!(
                node.ingest_revocation(&rev.to_cbor().unwrap(), Some(peer)),
                IngestOutcome::Duplicate
            );
            let mut again = rev.payload.clone();
            again.jti = format!("revoke-again-{}", uuid::Uuid::new_v4());
            let again = Token::sign(again, &user.signing_key).unwrap();
            assert_eq!(
                node.ingest_revocation(&again.to_cbor().unwrap(), Some(peer)),
                IngestOutcome::Duplicate
            );
            assert!(
                !node.store.has_token(&again.payload.jti),
                "redundant revocation not stored"
            );
        });
    }

    /// A relayer that signs each gossip message with a freshly minted
    /// source key is charged itself: the fresh keys are not known domain
    /// members, so they cannot hand it a new budget per message.
    #[test]
    fn fresh_gossip_source_keys_are_charged_to_the_relayer() {
        use libp2p::gossipsub::MessageAcceptance;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("fresh-source.local", [38u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.identity_ledger = IdentityLedger::new(Limits {
                budget: 0,
                grace: Duration::from_secs(0),
                hard_cap: 0,
                token_budget: 2,
                byte_budget: 0,
            });
            let relayer = PeerId::random();
            node.admit_peer_for_tests(relayer);
            let ghost = Identity::generate("ghost", &mut OsRng);
            let mut verdicts = Vec::new();
            for _ in 0..4 {
                let p = canonical_payload(&attest_at(&ghost, now_unix()));
                let msg = libp2p::gossipsub::Message {
                    source: Some(PeerId::random()),
                    data: GossipMessage::DirectoryOp {
                        op_bytes: p.op_bytes,
                        token_bytes: p.token_bytes,
                    }
                    .to_cbor()
                    .unwrap(),
                    sequence_number: None,
                    topic: node.topics.operations.to_ident_topic().hash(),
                };
                verdicts.push(node.classify_gossip_message_for_tests(&relayer, &msg));
            }
            assert!(matches!(verdicts[0], MessageAcceptance::Accept));
            assert!(matches!(verdicts[1], MessageAcceptance::Accept));
            assert!(
                verdicts[2..]
                    .iter()
                    .all(|v| !matches!(v, MessageAcceptance::Accept)),
                "fresh source keys must not reset the budget"
            );
            assert!(node.identity_flood_quarantined_for_tests(&relayer));

            // A known member's own messages are charged to it, not to the
            // admitted relayer that forwarded them.
            let member = PeerId::random();
            node.admit_peer_for_tests(member);
            let relayer2 = PeerId::random();
            node.admit_peer_for_tests(relayer2);
            assert_eq!(node.gossip_charge_key(&relayer2, Some(member)), member);
            assert_eq!(
                node.gossip_charge_key(&relayer2, Some(PeerId::random())),
                relayer2
            );
            assert_eq!(node.gossip_charge_key(&relayer2, None), relayer2);
        });
    }

    /// Tokens dated beyond the clock-skew tolerance are refused on gossip
    /// and on sync, and an attestation with a body type this build does
    /// not know no longer exempts its issuer from pruning.
    #[test]
    fn future_dated_tokens_are_refused_and_unknown_body_types_are_prunable() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("future-iat.local", [39u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            let ghost = Identity::generate("time-traveller", &mut OsRng);
            let future = attest_at(&ghost, now_unix() + 30 * 86_400);
            let p = canonical_payload(&future);
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, Some(PeerId::random())),
                IngestOutcome::RejectedTerminal
            );
            node.apply_decrypted_sync_response(PeerId::random(), sync_response(vec![p]));
            assert!(!knows(&node, &ghost.id.to_urn()));

            let mut odd = attest_at(&ghost, now_unix()).payload.clone();
            odd.body_type = Some("x-made-up:keeps-me-forever".into());
            odd.body_cbor = Some(vec![0xa0]);
            let odd = Token::sign(odd, &ghost.signing_key).unwrap();
            assert!(crate::expiry::is_prunable_token(&odd));
            let mut join = odd.payload.clone();
            join.body_type = Some(dds_domain::body_types::DEVICE_JOIN.into());
            let join = Token::sign(join, &ghost.signing_key).unwrap();
            assert!(
                !crate::expiry::is_prunable_token(&join),
                "known retained types stay exempt"
            );
        });
    }

    /// A token that sync delivered first and gossip after it is no
    /// rejection, so it does not fill the audit chain with false alarms.
    #[test]
    fn a_token_known_from_sync_is_not_audited_as_rejected() {
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            use dds_store::traits::AuditStore;
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("twice.local", [41u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.set_node_identity(Identity::generate("node-self", &mut OsRng));
            let user = Identity::generate("user", &mut OsRng);
            let token = attest_at(&user, now_unix());
            let p = canonical_payload(&token);
            node.apply_decrypted_sync_response(PeerId::random(), sync_response(vec![p.clone()]));
            let rejections = |node: &DdsNode| {
                let entries = node.store.list_audit_entries().unwrap();
                entries
                    .iter()
                    .filter(|e| e.action == "attest.rejected")
                    .count()
            };
            assert_eq!(
                node.ingest_operation(&p.op_bytes, &p.token_bytes, None),
                IngestOutcome::Duplicate
            );
            assert_eq!(rejections(&node), 0);

            // Another token under the same JTI is one.
            let mut other = token.payload.clone();
            other.sub = "urn:vouchsafe:somebody-else".into();
            let p = canonical_payload(&Token::sign(other, &user.signing_key).unwrap());
            node.ingest_operation(&p.op_bytes, &p.token_bytes, None);
            assert_eq!(rejections(&node), 1);
        });
    }

    /// A rejection is recorded in the local audit chain as a digest, not
    /// the attacker's bytes, and only up to the per-window limit; a junk
    /// payload on the audit topic is not relayed.
    #[test]
    fn rejection_audits_are_digests_and_rate_limited() {
        use libp2p::gossipsub::MessageAcceptance;
        run_with_time(|| {
            let _g = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
            use dds_store::traits::AuditStore;
            let root = Identity::generate("root", &mut OsRng);
            let dkey = dds_domain::DomainKey::from_secret_bytes("audit-reject.local", [40u8; 32]);
            let (mut node, _dir) = make_node(&dkey, vec![root.id.to_urn()]);
            node.set_node_identity(Identity::generate("node-self", &mut OsRng));
            let before = node.store.count_audit_entries().unwrap();
            let mallory = Identity::generate("mallory", &mut OsRng);
            for _ in 0..(REJECTION_AUDIT_MAX_PER_WINDOW + 10) {
                // Aliased op id: refused by the op/token binding gate.
                let t = attest_at(&mallory, now_unix());
                let p = sync_payload(&format!("op-alias-{}", uuid::Uuid::new_v4()), &t);
                assert_eq!(
                    node.ingest_operation(&p.op_bytes, &p.token_bytes, None),
                    IngestOutcome::RejectedTerminal
                );
            }
            let entries = node.store.list_audit_entries().unwrap();
            let rejections: Vec<_> = entries[before..]
                .iter()
                .filter(|e| e.action.ends_with(".rejected"))
                .collect();
            assert_eq!(rejections.len() as u32, REJECTION_AUDIT_MAX_PER_WINDOW);
            assert!(rejections.iter().all(|e| e.token_bytes.len() == 32));

            let topic = node.topics.audit_log.to_ident_topic().hash();
            let junk = GossipMessage::AuditLog {
                entry_bytes: b"not an audit entry".to_vec(),
            }
            .to_cbor()
            .unwrap();
            assert!(matches!(
                node.handle_gossip_message(&topic, &junk, None),
                MessageAcceptance::Ignore
            ));
        });
    }
}

#[cfg(test)]
mod probe_honesty_and_kem_repair_tests {
    //! **PQ-DEFAULT-2 follow-up** — regression coverage for the two
    //! defects behind the `/v1/replication/confirm` false negative:
    //!
    //! 1. `probe_result_from_response` must never convert an
    //!    undecryptable sync payload into a definitive "peer doesn't
    //!    hold the token" (the enc-v3 epoch-key gap made every probe
    //!    against a not-yet-keyed peer report `complete=true` with an
    //!    empty `present_jtis`).
    //! 2. Attaching a node's own KEM pubkey to an admission cert that
    //!    was issued without `--kem-pubkey` must keep the domain
    //!    signatures valid — `pq_kem_pubkey` lives outside the signed
    //!    `AdmissionBody`, which is what makes the startup self-repair
    //!    possible without the domain key.

    use super::*;
    use rand::rngs::OsRng;

    fn targets(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn present(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn probe_present_without_drops_confirms_and_keeps_complete() {
        let r = probe_result_from_response("p1", &targets(&["a"]), &present(&["a"]), 0, true);
        assert_eq!(r.present_jtis, vec!["a".to_string()]);
        assert!(r.complete);
        assert!(r.error.is_none());
    }

    #[test]
    fn probe_absent_without_drops_is_definitive() {
        // Every payload was readable and the target still wasn't
        // offered: that IS evidence of absence — no error.
        let r = probe_result_from_response("p1", &targets(&["a"]), &present(&[]), 0, true);
        assert!(r.present_jtis.is_empty());
        assert!(r.complete);
        assert!(r.error.is_none());
    }

    #[test]
    fn probe_absent_with_drops_is_inconclusive_not_definitive() {
        // The exact loopback failure: the peer returned the probed
        // token but we couldn't decrypt it (no epoch key cached).
        let r = probe_result_from_response("p1", &targets(&["a"]), &present(&[]), 1, true);
        assert!(r.present_jtis.is_empty());
        assert!(!r.complete, "dropped payloads must clear `complete`");
        assert!(
            r.error.is_some(),
            "absence with undecryptable payloads must be inconclusive"
        );
    }

    #[test]
    fn probe_all_present_with_drops_still_confirms() {
        // Positive evidence stands on its own; the dropped entries can
        // only have been NON-target payloads.
        let r = probe_result_from_response("p1", &targets(&["a"]), &present(&["a"]), 2, true);
        assert_eq!(r.present_jtis, vec!["a".to_string()]);
        assert!(!r.complete);
        assert!(r.error.is_none());
    }

    #[test]
    fn probe_partial_present_with_drops_keeps_positives_and_flags_rest() {
        let r = probe_result_from_response("p1", &targets(&["a", "b"]), &present(&["a"]), 1, true);
        assert_eq!(r.present_jtis, vec!["a".to_string()]);
        assert!(r.error.is_some(), "missing 'b' may be among the drops");
    }

    #[test]
    fn kem_pubkey_attach_preserves_cert_signatures() {
        let key = dds_domain::DomainKey::generate_hybrid("kemfix.test", &mut OsRng);
        let domain = key.domain();
        let mut cert = key.issue_admission_with_kem("peer-kemfix".into(), 0, None, None);
        assert!(cert.pq_kem_pubkey.is_none());
        cert.verify_with_domain(&domain, "peer-kemfix", 1)
            .expect("cert without kem pubkey must verify");

        // The startup self-repair: attach a KEM pubkey after issuance.
        cert.pq_kem_pubkey = Some(vec![7u8; dds_domain::HYBRID_KEM_PUBKEY_LEN]);
        cert.verify_with_domain(&domain, "peer-kemfix", 1)
            .expect("attaching pq_kem_pubkey must not invalidate the domain signatures");
    }

    #[test]
    fn non_hybrid_enc_v3_domain_triggers_kem_repair_and_keeps_signatures() {
        // The acme.corp case: a NON-hybrid (Ed25519-only) domain whose
        // `capabilities` defaulted to ["enc-v3"]. The self-repair must
        // key off enc-v3 capability, not is_hybrid() — and attaching a
        // KEM pubkey to a non-hybrid cert must keep its signature valid.
        let key = dds_domain::DomainKey::generate("legacy-encv3.test", &mut OsRng);
        let mut domain = key.domain();
        assert!(!domain.is_hybrid(), "test setup: domain must be non-hybrid");
        domain
            .capabilities
            .push(dds_domain::domain::CAPABILITY_ENC_V3.to_string());
        // The exact guard the startup self-repair now uses.
        assert!(
            domain.has_capability(dds_domain::domain::CAPABILITY_ENC_V3),
            "enc-v3 capability must gate the repair even on a non-hybrid domain"
        );

        let mut cert = key.issue_admission("peer-legacy".into(), 0, None);
        assert!(cert.pq_kem_pubkey.is_none());
        cert.verify_with_domain(&domain, "peer-legacy", 1)
            .expect("baseline non-hybrid cert must verify");
        cert.pq_kem_pubkey = Some(vec![9u8; dds_domain::HYBRID_KEM_PUBKEY_LEN]);
        cert.verify_with_domain(&domain, "peer-legacy", 1)
            .expect("attaching pq_kem_pubkey to a non-hybrid cert must keep signatures valid");
    }
}

#[cfg(test)]
mod publish_seed_roots_tests {
    //! **swarm trusted_roots bootstrap gap** — regression coverage for the
    //! fresh-domain policy-publish 500. The swarm task's `trusted_roots`
    //! copy (which gates C-3 `publisher_capability_ok` at apply time) is
    //! seeded from `config.trusted_roots` + `config.bootstrap_admin_urn`
    //! at startup and, at runtime, from `PublishCommand::seed_roots`
    //! (sent by `admin_setup`). Without the latter, a domain bootstrapped
    //! while `node.toml trusted_roots = []` leaves the swarm copy empty
    //! until a restart, and every policy publish 500s even though
    //! `publisher-status` reports `can_publish: true`.

    use super::*;
    use crate::config::{DomainConfig, NetworkConfig, NodeConfig};
    use dds_core::token::{TokenPayload, purpose};
    use dds_domain::{
        AccountAction, AccountDirective, DomainDocument, Enforcement, PolicyScope,
        WindowsPolicyDocument, WindowsSettings, body_types,
    };
    use rand::rngs::OsRng;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn build_node(
        trusted_roots: Vec<String>,
        bootstrap_admin_urn: Option<String>,
    ) -> (DdsNode, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();
        let domain_key = dds_domain::DomainKey::generate("seedroots.test", &mut OsRng);
        let domain = domain_key.domain();
        let p2p_kp = libp2p::identity::Keypair::generate_ed25519();
        let peer_id = libp2p::PeerId::from(p2p_kp.public());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
        crate::domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();
        let cfg = NodeConfig {
            data_dir,
            network: NetworkConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
                bootstrap_peers: Vec::new(),
                mdns_enabled: false,
                heartbeat_secs: 1,
                idle_timeout_secs: 60,
                api_addr: "127.0.0.1:0".to_string(),
                api_auth: Default::default(),
                allow_legacy_v1_tokens: false,
                metrics_addr: None,
                allow_v1_certs: true,
                admission_key_backend: Default::default(),
                // M-1 / H-1: connection caps, unadmitted-peer deadline, and the
                // per-peer gossip budget all take their production defaults here.
                ..Default::default()
            },
            org_hash: "test-org".to_string(),
            domain: DomainConfig {
                name: domain.name.clone(),
                id: domain.id.to_string(),
                pubkey: dds_domain::domain::to_hex(&domain.pubkey),
                pq_pubkey: None,
                capabilities: Vec::new(),
                admission_path: None,
                audit_log_enabled: false,
                max_delegation_depth: 5,
                audit_log_max_entries: 0,
                audit_log_retention_days: 0,
                enforce_device_scope_vouch: false,
                allow_unattested_credentials: false,
                require_user_verification_for_account_claim: false,
                fido2_allowed_aaguids: Vec::new(),
                fido2_attestation_roots: Vec::new(),
                epoch_rotation_secs: 86_400,
            },
            trusted_roots,
            bootstrap_admin_urn,
            promoted_roots: Vec::new(),
            identity_path: None,
            expiry_scan_interval_secs: 60,
            unanchored_identity_ttl_days: 0,
            self_update_apply: false,
        };
        unsafe { std::env::remove_var(crate::identity_store::REQUIRE_ENCRYPTED_KEYS_ENV) };
        let node = DdsNode::init(cfg, p2p_kp).expect("init node");
        (node, dir)
    }

    fn oneshot_publish(
        node: &mut DdsNode,
        tokens: Vec<Token>,
        seed_roots: Vec<String>,
    ) -> Result<usize, String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        node.handle_publish_command_for_tests(PublishCommand {
            tokens,
            seed_roots,
            respond: tx,
        });
        rx.blocking_recv().expect("publish command must respond")
    }

    fn make_attest(ident: &Identity, jti: &str) -> Token {
        let payload = TokenPayload {
            iss: ident.id.to_urn(),
            iss_key: ident.public_key.clone(),
            jti: jti.to_string(),
            sub: ident.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: Some("dds:directory-entry".to_string()),
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1000,
            exp: Some(4102444800),
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &ident.signing_key).unwrap()
    }

    fn make_vouch(
        voucher: &Identity,
        target: &Identity,
        target_token: &Token,
        purpose: &str,
        jti: &str,
    ) -> Token {
        let payload = TokenPayload {
            iss: voucher.id.to_urn(),
            iss_key: voucher.public_key.clone(),
            jti: jti.to_string(),
            sub: target.id.to_urn(),
            kind: TokenKind::Vouch,
            purpose: Some(purpose.to_string()),
            vch_iss: Some(target.id.to_urn()),
            vch_sum: Some(target_token.payload_hash()),
            revokes: None,
            iat: 1000,
            exp: Some(4102444800),
            body_type: None,
            body_cbor: None,
        };
        Token::sign(payload, &voucher.signing_key).unwrap()
    }

    fn make_windows_policy(publisher: &Identity, jti: &str) -> Token {
        let doc = WindowsPolicyDocument {
            published_at: None,
            policy_id: "windows/claim/test".to_string(),
            display_name: "New account: test".to_string(),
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
                    username: "test".to_string(),
                    action: AccountAction::Create,
                    claim_subject_urn: Some("urn:vouchsafe:test.deadbeef".to_string()),
                    full_name: Some("Tester".to_string()),
                    description: None,
                    groups: vec![],
                    password_never_expires: None,
                }],
                ..Default::default()
            }),
        };
        let mut payload = TokenPayload {
            iss: publisher.id.to_urn(),
            iss_key: publisher.public_key.clone(),
            jti: jti.to_string(),
            sub: publisher.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1000,
            exp: Some(4102444800),
            body_type: None,
            body_cbor: None,
        };
        doc.embed(&mut payload).unwrap();
        assert_eq!(
            payload.body_type.as_deref(),
            Some(body_types::WINDOWS_POLICY)
        );
        Token::sign(payload, &publisher.signing_key).unwrap()
    }

    #[test]
    fn publish_command_seed_roots_populates_swarm_trusted_roots() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (mut node, _dir) = build_node(vec![], None);
        assert!(node.trusted_roots_for_tests().is_empty());
        let admin_urn = "urn:vouchsafe:admin.abcd".to_string();
        let _ = oneshot_publish(&mut node, vec![], vec![admin_urn.clone()]);
        assert!(
            node.trusted_roots_for_tests().contains(&admin_urn),
            "seed_roots must add the bootstrap admin to the swarm trusted_roots copy"
        );
    }

    #[test]
    fn init_seeds_bootstrap_admin_urn_into_swarm_trusted_roots() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let admin_urn = "urn:vouchsafe:admin.efgh".to_string();
        let (node, _dir) = build_node(vec![], Some(admin_urn.clone()));
        assert!(
            node.trusted_roots_for_tests().contains(&admin_urn),
            "init must seed bootstrap_admin_urn into the swarm trusted_roots copy"
        );
    }

    #[test]
    fn policy_publish_denied_without_seed_but_succeeds_with_seed() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let admin = Identity::generate("admin", &mut OsRng);
        let publisher = Identity::generate("pubnode", &mut OsRng);
        let admin_urn = admin.id.to_urn();

        let pub_attest = make_attest(&publisher, "attest-pub-1");
        let cap_vouch = make_vouch(
            &admin,
            &publisher,
            &pub_attest,
            purpose::POLICY_PUBLISHER_WINDOWS,
            "vouch-pub-cap-1",
        );

        // --- No seed_roots: reproduces the 500 (empty swarm roots) ---
        {
            let (mut node, _dir) = build_node(vec![], None);
            let policy = make_windows_policy(&publisher, "attest-winpolicy-a");
            let res = oneshot_publish(
                &mut node,
                vec![pub_attest.clone(), cap_vouch.clone(), policy],
                vec![],
            );
            assert!(
                res.is_err(),
                "policy publish must FAIL when the swarm has no trusted root (the bug)"
            );
            assert!(
                res.unwrap_err().contains("publisher capability"),
                "failure must be the C-3 capability gate"
            );
        }

        // --- With seed_roots=[admin]: the fix ---
        {
            let (mut node, _dir) = build_node(vec![], None);
            let policy = make_windows_policy(&publisher, "attest-winpolicy-b");
            let res = oneshot_publish(
                &mut node,
                vec![pub_attest, cap_vouch, policy],
                vec![admin_urn.clone()],
            );
            assert_eq!(
                res.expect("policy publish must SUCCEED once the bootstrap admin is seeded"),
                3,
                "all three tokens (attest + cap vouch + policy) apply"
            );
        }
    }
}

#[cfg(test)]
mod swarm_config_tests {
    use super::*;

    fn configured(network: &str) -> SwarmConfig {
        let domain = dds_domain::DomainKey::from_secret_bytes("settings.local", [9; 32]);
        let config: NodeConfig = toml::from_str(&format!(
            "data_dir = '/nowhere'\norg_hash = 'o'\n[network]\n{network}\n\
             [domain]\nname = 'settings.local'\nid = '{}'\npubkey = '{}'\n",
            domain.id(),
            dds_domain::domain::to_hex(&domain.pubkey()),
        ))
        .expect("config");
        swarm_config(&config, domain.id())
    }

    #[test]
    fn a_node_on_its_own_network_keeps_the_defaults() {
        let c = configured("listen_addr = '/ip4/0.0.0.0/tcp/4001'");
        assert!(c.ip_colocation_scoring);
        assert!(!c.hide_listen_addrs);
    }

    /// Only a node that listens nowhere gives a new connection more than
    /// libp2p's time, and a WebSocket listener more room for incoming ones.
    #[test]
    fn incoming_connections_are_not_waited_for_longer() {
        let wss = "bootstrap_peers = ['/dns4/dds.example.com/tcp/443/wss']";
        let c = configured(&format!("listen_addr = ''\n{wss}"));
        assert_eq!(c.connection_timeout, WEBSOCKET_CONNECTION_TIMEOUT);
        for (listen, pending) in [
            ("listen_addr = '/ip4/0.0.0.0/tcp/4001'", 64),
            ("listen_addr = '/ip4/127.0.0.1/tcp/4002/ws'", 256),
            (
                "listen_addr = '/ip4/127.0.0.1/tcp/4002/ws'\n\
                 connection_limits = { max_pending_incoming = 32 }",
                32,
            ),
            (
                "listen_addr = ''\n\
                 extra_listen_addrs = ['/ip4/127.0.0.1/tcp/4002/ws']",
                256,
            ),
        ] {
            let c = configured(&format!("{listen}\n{wss}"));
            assert_eq!(c.connection_timeout, CONNECTION_TIMEOUT, "{listen}");
            assert_eq!(c.connection_caps.max_pending_incoming, pending, "{listen}");
        }
    }

    /// A tunnel or proxy in front: all peers share its address, and they are
    /// not told ours.
    #[test]
    fn a_websocket_listener_turns_colocation_off_and_hides_addresses() {
        let c = configured("listen_addr = '/ip4/127.0.0.1/tcp/4002/ws'");
        assert!(!c.ip_colocation_scoring);
        assert!(c.hide_listen_addrs);
        let c = configured(
            "listen_addr = '/ip4/0.0.0.0/tcp/4001'\n\
             extra_listen_addrs = ['/ip4/127.0.0.1/tcp/4002/ws']",
        );
        assert!(!c.ip_colocation_scoring);
        assert!(c.hide_listen_addrs);
    }

    /// Dialing or announcing a WebSocket address says nothing about what
    /// stands in front of our own listeners.
    #[test]
    fn a_websocket_elsewhere_only_hides_addresses() {
        for network in [
            "listen_addr = '/ip4/0.0.0.0/tcp/4001'\n\
             advertise_addrs = ['/dns4/dds.example.com/tcp/443/wss']",
            "listen_addr = '/ip4/0.0.0.0/tcp/4001'\n\
             bootstrap_peers = ['/dns4/dds.example.com/tcp/443/wss']",
        ] {
            let c = configured(network);
            assert!(c.ip_colocation_scoring, "{network}");
            assert!(c.hide_listen_addrs, "{network}");
        }
    }
}
