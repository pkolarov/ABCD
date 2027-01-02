//! A node that strangers can reach.
//!
//! The node under test runs its production event handler. The other machines
//! are the real network behaviour driven by the test, so they can ask for
//! things and stay silent the way a hostile or revoked machine would.
//! Everything stays on the loopback address.

use std::time::Duration;

use dds_core::crdt::causal_dag::Operation;
use dds_core::crypto::epoch_key::decrypt_payload;
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenKind, TokenPayload};
use dds_domain::{AdmissionCert, AdmissionRevocation, DomainKey};
use dds_net::admission::{AdmissionRequest, AdmissionResponse};
use dds_net::gossip::GossipMessage;
use dds_net::pq_envelope::{EpochKeyRequest, EpochKeyResponse, SyncEnvelopeV3};
use dds_net::sync::{SyncPayload, SyncRequest, SyncResponse};
use dds_net::transport::{
    BoundedCborCodec, DdsBehaviour, DdsBehaviourEvent, SYNC_RESPONSE_SIZE_MAXIMUM, SwarmConfig,
    build_swarm,
};
use dds_node::admission_revocation_store::{self, AdmissionRevocationStore};
use dds_node::config::{DomainConfig, NetworkConfig, NodeConfig};
use dds_node::epoch_key_store::EpochKeyStore;
use dds_node::node::{DdsNode, ProbeCommand, PublishCommand, mint_epoch_key_release_for_recipient};
use dds_node::peer_cert_store::PeerCertStore;
use dds_store::traits::TokenStore as _;
use futures::StreamExt;
use futures::future::{Either, select, select_all};
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{
    Codec as _, Event as RrEvent, Message as RrMessage, ResponseChannel,
};
use libp2p::swarm::SwarmEvent;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::{Multiaddr, PeerId, StreamProtocol, Swarm, gossipsub};
use rand::rngs::OsRng;
use tempfile::TempDir;
use tokio::io::AsyncReadExt as _;

const LIMIT: Duration = Duration::from_secs(8);

fn run_in_bounded_rt<F>(test: F)
where
    F: std::future::Future<Output = ()>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(test);
    }));
    rt.shutdown_timeout(Duration::from_secs(5));
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn self_attestation(jti: &str) -> Token {
    let identity = Identity::generate("test", &mut OsRng);
    Token::sign(
        TokenPayload {
            iss: identity.id.to_urn(),
            iss_key: identity.public_key.clone(),
            jti: jti.to_string(),
            sub: identity.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: now() - 60,
            exp: Some(now() + 3600),
            body_type: None,
            body_cbor: None,
        },
        &identity.signing_key,
    )
    .unwrap()
}

/// The identity of a machine, with an admission cert that has a key for
/// epoch keys.
struct Machine {
    keypair: Keypair,
    id: PeerId,
    cert: AdmissionCert,
}

fn machine(domain: &DomainKey, expires_at: Option<u64>) -> Machine {
    let keypair = Keypair::generate_ed25519();
    let id = PeerId::from(keypair.public());
    let kem = EpochKeyStore::new(&mut OsRng).kem_public().to_bytes();
    let cert = domain.issue_admission_with_kem(id.to_string(), 0, expires_at, Some(kem));
    Machine { keypair, id, cert }
}

fn node_config(domain_key: &DomainKey, dir: &TempDir) -> NodeConfig {
    let domain = domain_key.domain();
    NodeConfig {
        data_dir: dir.path().to_path_buf(),
        network: NetworkConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
            mdns_enabled: false,
            heartbeat_secs: 1,
            api_addr: "127.0.0.1:0".to_string(),
            ..Default::default()
        },
        org_hash: "exposure".to_string(),
        domain: DomainConfig {
            name: domain.name,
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
    }
}

/// Write the node's own admission cert and start it.
async fn start_node(node: &Machine, config: NodeConfig) -> (DdsNode, Multiaddr) {
    dds_node::domain_store::save_admission_cert(
        &config.data_dir.join("admission.cbor"),
        &node.cert,
    )
    .unwrap();
    let mut node = DdsNode::init(config, node.keypair.clone()).expect("init node");
    node.start().expect("start node");
    let address = tokio::time::timeout(LIMIT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.swarm.select_next_some().await {
                return address;
            }
        }
    })
    .await
    .expect("listen address");
    (node, address)
}

fn cache_certs(config: &NodeConfig, machines: &[&Machine]) {
    let mut store = PeerCertStore::new();
    for m in machines {
        store.insert(m.id.to_string(), m.cert.clone());
    }
    store.save(&config.peer_certs_path()).unwrap();
}

/// Another machine, and everything the node under test sent it.
struct Outsider {
    swarm: Swarm<DdsBehaviour>,
    id: PeerId,
    cert: AdmissionCert,
    node: PeerId,
    /// The node's admission requests that have no answer yet.
    asked: Vec<ResponseChannel<AdmissionResponse>>,
    /// The node's answers to our admission requests.
    answers: Vec<AdmissionResponse>,
    sync_requests: usize,
    /// The op ids each of them named as known.
    sync_known: Vec<std::collections::BTreeSet<String>>,
    /// The node's answers to our sync requests.
    sync_answers: Vec<SyncResponse>,
    /// Keep sync requests open instead of dropping them.
    hold_sync: bool,
    unanswered: Vec<ResponseChannel<SyncResponse>>,
    /// Keep epoch-key requests open instead of dropping them.
    hold_keys: bool,
    unanswered_keys: Vec<ResponseChannel<EpochKeyResponse>>,
    gossip: usize,
    /// Epoch keys of the node, pushed or asked for.
    releases: usize,
    /// Publishers whose epoch keys the node asked us for.
    wanted: Vec<String>,
    /// Connections to the node that are open now.
    connections: usize,
}

impl Outsider {
    fn new(domain: &DomainKey, m: &Machine, node: &DdsNode) -> Self {
        let (mut swarm, id) = build_swarm(
            SwarmConfig {
                domain_tag: domain.domain().id.protocol_tag(),
                mdns_enabled: false,
                heartbeat_interval: Duration::from_secs(1),
                ..SwarmConfig::default()
            },
            m.keypair.clone(),
        )
        .expect("build swarm");
        for topic in [&node.topics.operations, &node.topics.revocations] {
            swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&topic.to_ident_topic())
                .unwrap();
        }
        Self {
            swarm,
            id,
            cert: m.cert.clone(),
            node: node.peer_id,
            asked: Vec::new(),
            answers: Vec::new(),
            sync_requests: 0,
            sync_known: Vec::new(),
            sync_answers: Vec::new(),
            hold_sync: false,
            unanswered: Vec::new(),
            hold_keys: false,
            unanswered_keys: Vec::new(),
            gossip: 0,
            releases: 0,
            wanted: Vec::new(),
            connections: 0,
        }
    }

    fn dial(&mut self, address: &Multiaddr) {
        self.swarm.dial(address.clone()).expect("dial");
    }

    fn ask_for_admission(&mut self) {
        let node = self.node;
        self.swarm
            .behaviour_mut()
            .admission
            .send_request(&node, AdmissionRequest { challenge: None });
    }

    fn ask_for_sync(&mut self) {
        let node = self.node;
        self.swarm.behaviour_mut().sync.send_request(
            &node,
            SyncRequest {
                known_op_ids: Default::default(),
                heads: Default::default(),
            },
        );
    }

    /// Answer the epoch-key requests held back.
    fn take_keys(&mut self) {
        for channel in self.unanswered_keys.drain(..) {
            let response = EpochKeyResponse {
                releases: Vec::new(),
            };
            let _ = self
                .swarm
                .behaviour_mut()
                .epoch_keys
                .send_response(channel, response);
        }
    }

    /// Answer the node's admission requests with our cert.
    fn answer(&mut self, revocations: &[AdmissionRevocation]) {
        for channel in self.asked.drain(..) {
            let response = AdmissionResponse {
                cert_cbor: Some(self.cert.to_cbor().unwrap()),
                revocations: revocations.iter().map(|r| r.to_cbor().unwrap()).collect(),
                epoch_key_releases: Vec::new(),
                challenge_signature: None,
            };
            let _ = self
                .swarm
                .behaviour_mut()
                .admission
                .send_response(channel, response);
        }
    }

    fn keep(&mut self, event: SwarmEvent<DdsBehaviourEvent>) {
        let behaviour = match event {
            SwarmEvent::ConnectionEstablished { .. } => {
                self.connections += 1;
                return;
            }
            SwarmEvent::ConnectionClosed { .. } => {
                self.connections -= 1;
                return;
            }
            SwarmEvent::Behaviour(behaviour) => behaviour,
            _ => return,
        };
        match behaviour {
            DdsBehaviourEvent::Admission(RrEvent::Message { message, .. }) => match message {
                RrMessage::Request { channel, .. } => self.asked.push(channel),
                RrMessage::Response { response, .. } => self.answers.push(response),
            },
            DdsBehaviourEvent::Sync(RrEvent::Message { message, .. }) => match message {
                RrMessage::Request {
                    request, channel, ..
                } => {
                    self.sync_requests += 1;
                    self.sync_known.push(request.known_op_ids);
                    if self.hold_sync {
                        self.unanswered.push(channel);
                    }
                }
                RrMessage::Response { response, .. } => self.sync_answers.push(response),
            },
            DdsBehaviourEvent::EpochKeys(RrEvent::Message { message, .. }) => match message {
                RrMessage::Request {
                    request, channel, ..
                } => {
                    self.releases += request.outbound_releases.len();
                    self.wanted.extend(request.publishers);
                    if self.hold_keys {
                        self.unanswered_keys.push(channel);
                    }
                }
                RrMessage::Response { response, .. } => self.releases += response.releases.len(),
            },
            DdsBehaviourEvent::Gossipsub(gossipsub::Event::Message { .. }) => self.gossip += 1,
            _ => {}
        }
    }
}

/// Drive the node and the others until `done`, or for `time`. Returns whether
/// `done` came true.
async fn pump(
    node: &mut DdsNode,
    others: &mut [&mut Outsider],
    time: Duration,
    mut done: impl FnMut(&DdsNode, &[&mut Outsider]) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + time;
    loop {
        if done(node, others) {
            return true;
        }
        let from_others = select_all(
            others
                .iter_mut()
                .map(|o| o.swarm.select_next_some())
                .collect::<Vec<_>>(),
        );
        let next = select(node.swarm.select_next_some(), from_others);
        match tokio::time::timeout_at(deadline, next).await {
            Err(_) => return false,
            Ok(Either::Left((event, _))) => node.handle_swarm_event(event),
            Ok(Either::Right(((event, index, _), _))) => others[index].keep(event),
        }
    }
}

/// Connect, answer the node's admission request and wait to be admitted.
async fn join(
    node: &mut DdsNode,
    member: &mut Outsider,
    address: &Multiaddr,
    revocations: &[AdmissionRevocation],
) {
    member.dial(address);
    let mut others = [member];
    assert!(
        pump(node, &mut others, LIMIT, |_, o| !o[0].asked.is_empty()).await,
        "the node asked for no admission"
    );
    let member = &mut others[0];
    member.answer(revocations);
    let id = member.id;
    assert!(
        pump(node, &mut others, LIMIT, |n, _| n
            .admitted_peers()
            .contains(&id))
        .await,
        "not admitted"
    );
}

/// Publish something new on the node's operations topic.
fn publish(node: &mut DdsNode, n: u8) {
    let topic = node.topics.operations.to_ident_topic();
    node.publish_gossip_op(
        topic,
        GossipMessage::Revocation {
            token_bytes: vec![n; 32],
        },
    )
    .unwrap();
}

/// Publish, run the anti-entropy step and see what arrives at `other`.
async fn offer_everything(node: &mut DdsNode, other: &mut Outsider, n: u8) {
    publish(node, n);
    node.force_sync_with(other.id);
    pump(node, &mut [other], Duration::from_secs(2), |_, _| false).await;
}

/// F1, F2, F3: a peer that has not passed admission on this connection gets
/// no epoch key, no operation ids and no gossip, even one whose cert the node
/// knows from before, and even one gossipsub was told to always publish to.
#[test]
fn nothing_goes_to_a_peer_before_admission() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let config = node_config(&domain, &dir);
        cache_certs(&config, &[&other]);
        let (mut node, address) = start_node(&own, config).await;
        let mut peer = Outsider::new(&domain, &other, &node);
        node.swarm
            .behaviour_mut()
            .gossipsub
            .add_explicit_peer(&peer.id);

        peer.dial(&address);
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| o[0].connections
                == 1)
            .await,
            "no connection"
        );
        peer.ask_for_admission();
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| {
                !o[0].answers.is_empty() && !o[0].asked.is_empty()
            })
            .await
        );
        assert_eq!(
            peer.answers[0].epoch_key_releases.len(),
            0,
            "epoch key in the answer to a peer that is not admitted"
        );

        offer_everything(&mut node, &mut peer, 1).await;
        assert_eq!(peer.gossip, 0, "gossip before admission");
        assert_eq!(peer.sync_requests, 0, "operation ids before admission");
        assert_eq!(peer.releases, 0, "epoch key before admission");

        // The same peer, once admitted, gets all of it.
        peer.answer(&[]);
        let id = peer.id;
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |n, _| n
                .admitted_peers()
                .contains(&id))
            .await
        );
        offer_everything(&mut node, &mut peer, 2).await;
        assert!(peer.gossip > 0, "no gossip after admission");
        assert!(peer.sync_requests > 0, "no sync after admission");
        assert!(peer.releases > 0, "no epoch key after admission");
        peer.ask_for_admission();
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| o[0]
                .answers
                .len()
                == 2)
            .await
        );
        assert_eq!(peer.answers[1].epoch_key_releases.len(), 1);
    });
}

/// A revoked member is cut off, loses its place past the connection limits,
/// and gets nothing when it comes back with its old cert.
#[test]
fn a_revoked_member_gets_nothing_when_it_comes_back() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let (lost, other) = (machine(&domain, None), machine(&domain, None));
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        let mut member = Outsider::new(&domain, &lost, &node);
        let mut reporter = Outsider::new(&domain, &other, &node);

        join(&mut node, &mut member, &address, &[]).await;
        assert!(node.swarm.behaviour().limits.is_bypassed(&lost.id));

        let revocation = domain.revoke_admission(lost.id.to_string(), now(), None);
        join(&mut node, &mut reporter, &address, &[revocation]).await;
        assert!(!node.admitted_peers().contains(&lost.id));
        assert!(!node.swarm.behaviour().limits.is_bypassed(&lost.id));
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .connections
                == 0)
            .await,
            "the revoked member stayed connected"
        );
        // The score that holds gossip back stays for when it returns.
        let score = node.swarm.behaviour().gossipsub.peer_score(&lost.id);
        assert!(score.is_some_and(|s| s < -80.0), "score {score:?}");

        member.asked.clear();
        let (gossip, syncs, releases) = (member.gossip, member.sync_requests, member.releases);
        member.dial(&address);
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .connections
                == 1)
            .await
        );
        member.ask_for_admission();
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| {
                !o[0].answers.is_empty() && !o[0].asked.is_empty()
            })
            .await
        );
        member.answer(&[]);
        assert!(member.answers.last().unwrap().epoch_key_releases.is_empty());
        offer_everything(&mut node, &mut member, 3).await;
        assert!(!node.admitted_peers().contains(&lost.id));
        assert_eq!(member.gossip, gossip, "gossip to a revoked member");
        assert_eq!(
            member.sync_requests, syncs,
            "operation ids to a revoked member"
        );
        assert_eq!(member.releases, releases, "epoch key to a revoked member");
    });
}

/// F1: a peer revoked or expired while the node was down still has a cached
/// cert and holds the node's epoch key. Both are dropped at start and the
/// key is changed, once.
#[test]
fn revoked_and_expired_peers_are_forgotten_at_start() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let good = machine(&domain, Some(now() + 3600));
        let revoked = machine(&domain, None);
        let expired = machine(&domain, Some(now() - 10));
        let dir = tempfile::tempdir().unwrap();
        let config = node_config(&domain, &dir);

        cache_certs(&config, &[&good, &revoked, &expired]);
        let mut list = AdmissionRevocationStore::for_domain(domain.id(), domain.pubkey());
        list.add(domain.revoke_admission(revoked.id.to_string(), now(), None))
            .unwrap();
        admission_revocation_store::save(&config.admission_revocations_path(), &list).unwrap();
        let mut keys = EpochKeyStore::new(&mut OsRng);
        for m in [&good, &revoked, &expired] {
            keys.install_peer_release(&m.id.to_string(), 1, [7; 32], now() + 3600);
        }
        let epoch_before = keys.my_current_epoch().0;
        keys.save(&config.epoch_keys_path()).unwrap();

        for _start in 0..2 {
            let (node, _) = start_node(&own, config.clone()).await;
            let cached: Vec<&String> = node.peer_certs().iter().map(|(p, _)| p).collect();
            assert_eq!(cached, [&good.id.to_string()]);
            let keys = node.epoch_keys_for_tests();
            assert!(keys.has_peer_release(&good.id.to_string()));
            assert!(!keys.has_peer_release(&revoked.id.to_string()));
            assert!(!keys.has_peer_release(&expired.id.to_string()));
            assert_eq!(keys.my_current_epoch().0, epoch_before + 1);
            assert!(node.swarm.behaviour().limits.is_bypassed(&good.id));
            assert!(!node.swarm.behaviour().limits.is_bypassed(&revoked.id));
            assert!(!node.swarm.behaviour().limits.is_bypassed(&expired.id));
        }
    });
}

/// F1, F10: a cert that expires ends the admission, also on a connection
/// that is already open, and no epoch key is given to it.
#[test]
fn an_expired_certificate_ends_admission() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, Some(now() + 3600));
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        let mut member = Outsider::new(&domain, &other, &node);
        join(&mut node, &mut member, &address, &[]).await;

        assert_eq!(node.drop_expired_peers_for_tests(now()), 0);
        assert_eq!(node.drop_expired_peers_for_tests(now() + 7200), 1);
        assert!(!node.admitted_peers().contains(&other.id));
        assert!(!node.swarm.behaviour().limits.is_bypassed(&other.id));
        assert!(node.has_pending_revocation_rotation_for_tests());
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .connections
                == 0)
            .await
        );

        let request = EpochKeyRequest {
            publishers: vec![own.id.to_string()],
            outbound_releases: Vec::new(),
        };
        let releases = |node: &mut DdsNode| {
            node.build_epoch_key_response_for_tests(&request, &other.id)
                .releases
                .len()
        };
        assert_eq!(releases(&mut node), 1);
        let kem = other.cert.pq_kem_pubkey.clone();
        node.cache_peer_admission_cert(
            other.id.to_string(),
            domain.issue_admission_with_kem(other.id.to_string(), 0, Some(now() - 10), kem),
        );
        assert_eq!(releases(&mut node), 0, "epoch key for an expired cert");
    });
}

/// F4: strangers fill the incoming limit; a member met before still gets in,
/// also after the node has restarted. The limit per peer still holds for it.
#[test]
fn a_member_keeps_a_place_when_strangers_fill_the_limit() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let (known, unknown) = (machine(&domain, None), machine(&domain, None));
        let dir = tempfile::tempdir().unwrap();
        let mut config = node_config(&domain, &dir);
        config.network.connection_limits.max_established_incoming = 1;
        config.network.connection_limits.max_established_per_peer = 1;

        for restarted in [false, true] {
            let (mut node, address) = start_node(&own, config.clone()).await;
            let mut member = Outsider::new(&domain, &known, &node);
            let mut stranger = Outsider::new(&domain, &unknown, &node);

            if !restarted {
                join(&mut node, &mut member, &address, &[]).await;
                member.swarm.disconnect_peer_id(own.id).unwrap();
                assert!(
                    pump(&mut node, &mut [&mut member], LIMIT, |n, o| {
                        o[0].connections == 0 && n.swarm.connected_peers().count() == 0
                    })
                    .await
                );
                member.asked.clear();
            }

            stranger.dial(&address);
            assert!(
                pump(&mut node, &mut [&mut stranger], LIMIT, |n, _| n
                    .swarm
                    .is_connected(&unknown.id))
                .await,
                "the stranger did not take the one place"
            );

            member.dial(&address);
            let mut both = [&mut member, &mut stranger];
            assert!(
                pump(&mut node, &mut both, LIMIT, |n, o| {
                    n.swarm.is_connected(&known.id) && !o[0].asked.is_empty()
                })
                .await,
                "the member was refused (restarted: {restarted})"
            );
            both[0].answer(&[]);
            assert!(
                pump(&mut node, &mut both, LIMIT, |n, _| n
                    .admitted_peers()
                    .contains(&known.id))
                .await
            );

            // A second connection from the member is over the limit per peer.
            both[0].dial(&address);
            pump(&mut node, &mut both, Duration::from_secs(2), |_, _| false).await;
            assert_eq!(
                node.swarm
                    .network_info()
                    .connection_counters()
                    .num_established(),
                2,
                "one for the member and one for the stranger"
            );
        }
    });
}

/// F5: a revocation list too large for one answer is cut to the newest ones,
/// so the answer still arrives.
#[test]
fn a_long_revocation_list_still_fits_the_admission_answer() {
    run_in_bounded_rt(async {
        // Revocations of a hybrid domain are large.
        let domain = DomainKey::generate_hybrid("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let config = node_config(&domain, &dir);
        const REVOKED: u64 = 1000;
        // Signing, loading and sending this much is slow in a debug build.
        const SLOW: Duration = Duration::from_secs(40);
        let mut list = AdmissionRevocationStore::for_domain(domain.id(), domain.pubkey());
        for n in 0..REVOKED {
            list.add(domain.revoke_admission(format!("12D3KooWGone{n}"), n, None))
                .unwrap();
        }
        admission_revocation_store::save(&config.admission_revocations_path(), &list).unwrap();

        let (mut node, address) = start_node(&own, config).await;
        let mut peer = Outsider::new(&domain, &other, &node);
        peer.dial(&address);
        assert!(
            pump(&mut node, &mut [&mut peer], SLOW, |_, o| o[0].connections
                == 1)
            .await
        );
        peer.ask_for_admission();
        assert!(
            pump(&mut node, &mut [&mut peer], SLOW, |_, o| !o[0]
                .answers
                .is_empty())
            .await,
            "no admission answer"
        );
        let sent = &peer.answers[0].revocations;
        assert!(
            (500..REVOKED as usize).contains(&sent.len()),
            "{} revocations sent",
            sent.len()
        );
        let first = AdmissionRevocation::from_cbor(&sent[0]).unwrap();
        assert_eq!(first.body.revoked_at, REVOKED - 1, "newest first");
    });
}

/// An answer without an epoch key means the peer had not admitted us yet, so
/// the node asks, also when it still holds a key from an earlier connection.
#[test]
fn a_returning_peer_is_asked_for_its_key_again() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        node.epoch_keys_mut_for_tests().install_peer_release(
            &other.id.to_string(),
            1,
            [7; 32],
            now() + 3600,
        );
        let mut member = Outsider::new(&domain, &other, &node);
        join(&mut node, &mut member, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| {
                o[0].wanted.contains(&other.id.to_string())
            })
            .await,
            "the node did not ask for the peer's key"
        );
    });
}

/// A node whose cert carries the KEM key it really holds.
async fn full_node(domain: &DomainKey, dir: &TempDir) -> (DdsNode, Multiaddr) {
    let config = node_config(domain, dir);
    let keys = EpochKeyStore::new(&mut OsRng);
    keys.save(&config.epoch_keys_path()).unwrap();
    let mut own = machine(domain, None);
    own.cert = domain.issue_admission_with_kem(
        own.id.to_string(),
        0,
        None,
        Some(keys.kem_public().to_bytes()),
    );
    start_node(&own, config).await
}

/// Drive two nodes until `done`.
async fn pump_nodes(
    a: &mut DdsNode,
    b: &mut DdsNode,
    done: impl Fn(&DdsNode, &DdsNode) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + LIMIT;
    while !done(a, b) {
        let next = select(a.swarm.select_next_some(), b.swarm.select_next_some());
        match tokio::time::timeout_at(deadline, next).await {
            Err(_) => return false,
            Ok(Either::Left((event, _))) => a.handle_swarm_event(event),
            Ok(Either::Right((event, _))) => b.handle_swarm_event(event),
        }
    }
    true
}

/// Between members nothing changes: both get the other's epoch key when they
/// first meet, and the new one after a rotation.
#[test]
fn two_members_exchange_epoch_keys_when_they_meet_and_after_a_rotation() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (mut a, _) = full_node(&domain, &dir_a).await;
        let (mut b, address_b) = full_node(&domain, &dir_b).await;
        let (id_a, id_b) = (a.peer_id.to_string(), b.peer_id.to_string());

        a.swarm.dial(address_b.clone()).unwrap();
        assert!(
            pump_nodes(&mut a, &mut b, |a, b| {
                a.epoch_keys_for_tests().has_peer_release(&id_b)
                    && b.epoch_keys_for_tests().has_peer_release(&id_a)
            })
            .await,
            "no epoch keys on first contact"
        );

        a.swarm.disconnect_peer_id(b.peer_id).unwrap();
        assert!(
            pump_nodes(&mut a, &mut b, |a, b| {
                a.admitted_peers().is_empty() && b.admitted_peers().is_empty()
            })
            .await
        );
        let epoch = a.epoch_keys_mut_for_tests().rotate_my_epoch(&mut OsRng);
        // From a new port: the old pair of ports is not free again yet.
        a.swarm
            .dial(
                DialOpts::unknown_peer_id()
                    .address(address_b)
                    .allocate_new_port()
                    .build(),
            )
            .unwrap();
        assert!(
            pump_nodes(&mut a, &mut b, |_, b| {
                b.epoch_keys_for_tests()
                    .peer_epoch_key(&id_a, epoch)
                    .is_some()
            })
            .await,
            "no new epoch key after the rotation"
        );
    });
}

/// The timers of the running node: it asks a newly admitted peer for a second
/// sync, and disconnects one whose cert has run out. Takes about 16 s.
#[test]
fn the_running_node_syncs_again_and_drops_an_expired_peer() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, Some(now() + 12));
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        let mut member = Outsider::new(&domain, &other, &node);
        member.dial(&address);

        let mut connected = false;
        let others = async {
            while !(connected && member.connections == 0) {
                let event = member.swarm.select_next_some().await;
                member.keep(event);
                connected |= member.connections > 0;
                member.answer(&[]);
            }
        };
        tokio::select! {
            result = node.run() => panic!("the node stopped: {:?}", result.err()),
            result = tokio::time::timeout(Duration::from_secs(25), others) => {
                result.expect("the expired peer stayed connected");
            }
        }
        assert!(!node.admitted_peers().contains(&other.id));
        assert_eq!(member.sync_requests, 2, "at admission and once after");
    });
}

/// A stranger who connects and says nothing holds one of the slots for
/// incoming connections. A WebSocket listener gets it back as soon as a TCP
/// one does, after libp2p's 10 s. Takes about 10 s.
#[test]
fn a_silent_connection_to_a_websocket_listener_is_closed() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let mut config = node_config(&domain, &dir);
        config.network.listen_addr = "/ip4/127.0.0.1/tcp/0/ws".to_string();
        let (mut node, address) = start_node(&own, config).await;
        let port = address
            .iter()
            .find_map(|p| match p {
                Protocol::Tcp(port) => Some(port),
                _ => None,
            })
            .expect("a port");
        let mut silent = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let drive = async {
            loop {
                let event = node.swarm.select_next_some().await;
                node.handle_swarm_event(event);
            }
        };
        let mut byte = [0; 1];
        tokio::select! {
            () = drive => {}
            read = tokio::time::timeout(Duration::from_secs(20), silent.read(&mut byte)) => {
                let read = read.expect("still held after 20 s");
                assert!(!matches!(read, Ok(1..)), "{read:?}");
            }
        }
    });
}

/// Several consoles and scripts may check replication at once. The checks
/// must not use up the few sync streams a connection has.
#[test]
fn many_replication_checks_at_once_are_all_answered() {
    run_in_bounded_rt(async {
        const CHECKS: usize = 40;
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (mut a, _) = full_node(&domain, &dir_a).await;
        let (mut b, address_b) = full_node(&domain, &dir_b).await;
        a.swarm.dial(address_b).unwrap();
        assert!(
            pump_nodes(&mut a, &mut b, |a, b| {
                a.admitted_peers().len() == 1 && b.admitted_peers().len() == 1
            })
            .await
        );

        // The other node holds a token for every second check.
        let mut tokens = Vec::new();
        for n in (0..CHECKS).step_by(2) {
            tokens.push(self_attestation(&format!("check-{n}")));
        }
        let (respond, mut published) = tokio::sync::oneshot::channel();
        b.handle_publish_command_for_tests(PublishCommand {
            tokens,
            seed_roots: Vec::new(),
            respond,
        });
        assert_eq!(published.try_recv().unwrap(), Ok(CHECKS / 2));

        let probes = a.probe_sender();
        let mut answers = Vec::new();
        for n in 0..CHECKS {
            let (respond, answer) = tokio::sync::oneshot::channel();
            probes
                .try_send(ProbeCommand {
                    jtis: vec![format!("check-{n}")],
                    respond,
                })
                .unwrap_or_else(|_| panic!("check {n} not queued"));
            answers.push(answer);
        }
        let reports = tokio::select! {
            r = a.run() => panic!("the node stopped: {:?}", r.err()),
            r = b.run() => panic!("the node stopped: {:?}", r.err()),
            r = tokio::time::timeout(Duration::from_secs(20), futures::future::join_all(answers)) => {
                r.expect("checks left unanswered")
            }
        };
        let mut failed = Vec::new();
        for (n, report) in reports.into_iter().enumerate() {
            let report = report.expect("a report");
            let [peer] = report.results.as_slice() else {
                panic!("check {n}: {report:?}");
            };
            if let Some(error) = &peer.error {
                failed.push(format!("check {n}: {error}"));
                continue;
            }
            assert!(peer.complete, "check {n}");
            let expected: Vec<String> = if n % 2 == 0 {
                vec![format!("check-{n}")]
            } else {
                Vec::new()
            };
            assert_eq!(peer.present_jtis, expected, "check {n}");
        }
        assert_eq!(failed, Vec::<String>::new());
    });
}

/// A check that waits for the one before it is answered too when the peer
/// says nothing. Takes about 8 s.
#[test]
fn checks_of_a_silent_peer_all_time_out() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        let mut member = Outsider::new(&domain, &other, &node);
        member.hold_sync = true;
        join(&mut node, &mut member, &address, &[]).await;

        let probes = node.probe_sender();
        let mut answers = Vec::new();
        for n in 0..2 {
            let (respond, answer) = tokio::sync::oneshot::channel();
            probes
                .try_send(ProbeCommand {
                    jtis: vec![format!("check-{n}")],
                    respond,
                })
                .unwrap_or_else(|_| panic!("check {n} not queued"));
            answers.push(answer);
        }
        let drive = async {
            loop {
                let event = member.swarm.select_next_some().await;
                member.keep(event);
            }
        };
        let reports = tokio::select! {
            r = node.run() => panic!("the node stopped: {:?}", r.err()),
            () = drive => unreachable!(),
            r = tokio::time::timeout(LIMIT * 4, futures::future::join_all(answers)) => {
                r.expect("a check was left unanswered")
            }
        };
        for report in reports {
            let report = report.expect("a report");
            let [peer] = report.results.as_slice() else {
                panic!("{report:?}");
            };
            assert_eq!(peer.error.as_deref(), Some("timeout"));
        }
    });
}

/// A check is given up on before its request is. Until then the request holds
/// one of the few streams a connection has, so no further one goes out. Takes
/// about 10 s.
#[test]
fn a_silent_peer_holds_one_check_at_a_time() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        // Requests name what the node holds, except what a check looks for.
        let (respond, mut published) = tokio::sync::oneshot::channel();
        node.handle_publish_command_for_tests(PublishCommand {
            tokens: vec![self_attestation("check-0"), self_attestation("check-1")],
            seed_roots: Vec::new(),
            respond,
        });
        assert_eq!(published.try_recv().unwrap(), Ok(2));
        let mut member = Outsider::new(&domain, &other, &node);
        member.hold_sync = true;
        join(&mut node, &mut member, &address, &[]).await;

        let probes = node.probe_sender();
        let check = |jti: &str| {
            let (respond, answer) = tokio::sync::oneshot::channel();
            probes
                .try_send(ProbeCommand {
                    jtis: vec![jti.to_string()],
                    respond,
                })
                .unwrap_or_else(|_| panic!("{jti} not queued"));
            answer
        };
        let looked_for =
            |member: &Outsider, op: &str| member.sync_known.iter().any(|known| !known.contains(op));
        let first = check("check-0");
        tokio::select! {
            r = node.run() => panic!("the node stopped: {:?}", r.err()),
            () = drive(&mut member) => unreachable!(),
            r = tokio::time::timeout(LIMIT * 3, first) => {
                r.expect("the first check was left unanswered").expect("a report");
            }
        }
        assert!(
            looked_for(&member, "op-check-0"),
            "the first check was not sent"
        );

        let _second = check("check-1");
        tokio::select! {
            r = node.run() => panic!("the node stopped: {:?}", r.err()),
            () = drive(&mut member) => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        assert!(
            !looked_for(&member, "op-check-1"),
            "a second request went out over the first"
        );
    });
}

/// A sync answer can overtake the epoch key it is encrypted under: both are
/// asked for at admission. The node asks again as soon as the key is there.
/// (No timer runs here, so no later round can stand in for that.)
#[test]
fn a_sync_answer_ahead_of_its_key_is_asked_for_again() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let mut config = node_config(&domain, &dir);
        config.domain.capabilities = vec!["enc-v3".to_string()];
        let (mut node, address) = start_node(&own, config).await;
        let mut peer = Outsider::new(&domain, &other, &node);
        peer.hold_sync = true;
        peer.hold_keys = true;
        join(&mut node, &mut peer, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| {
                !o[0].unanswered.is_empty() && !o[0].unanswered_keys.is_empty()
            })
            .await,
            "no sync or no epoch key request after admission"
        );

        // The peer's sync answer, under a key the node does not have yet.
        let key = [7u8; 32];
        let token = self_attestation("ahead-of-its-key");
        let answer = encrypted_answer(other.id, &key, &token);
        let channel = peer.unanswered.remove(0);
        peer.swarm
            .behaviour_mut()
            .sync
            .send_response(channel, answer.clone())
            .unwrap();
        until_answer_handled(&mut node, &mut peer).await;
        let held = |node: &DdsNode| node.store.get_token("ahead-of-its-key").is_ok();
        assert!(!held(&node), "read without the key");
        assert!(peer.unanswered.is_empty(), "asked again without the key");

        // Now the key.
        let release = release_for(&node, &other, &key);
        let channel = peer.unanswered_keys.remove(0);
        peer.swarm
            .behaviour_mut()
            .epoch_keys
            .send_response(
                channel,
                EpochKeyResponse {
                    releases: vec![release],
                },
            )
            .unwrap();
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| !o[0]
                .unanswered
                .is_empty())
            .await,
            "not asked again when the key arrived"
        );
        let channel = peer.unanswered.remove(0);
        peer.swarm
            .behaviour_mut()
            .sync
            .send_response(channel, answer)
            .unwrap();
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |n, _| held(n)).await,
            "the data did not arrive"
        );
    });
}

/// A node on an enc-v3 domain holding one token, and a member that has its
/// cert but holds back its epoch-key answers.
async fn node_with_something_to_offer(
    domain: &DomainKey,
    own: &Machine,
    other: &Machine,
    dir: &TempDir,
) -> (DdsNode, Outsider, Multiaddr) {
    let mut config = node_config(domain, dir);
    config.domain.capabilities = vec!["enc-v3".to_string()];
    let (mut node, address) = start_node(own, config).await;
    let (respond, mut published) = tokio::sync::oneshot::channel();
    node.handle_publish_command_for_tests(PublishCommand {
        tokens: vec![self_attestation("to-offer")],
        seed_roots: Vec::new(),
        respond,
    });
    assert_eq!(published.try_recv().unwrap(), Ok(1));
    let mut member = Outsider::new(domain, other, &node);
    member.hold_keys = true;
    (node, member, address)
}

/// A peer drops what is encrypted under a key it does not have, and 1.9.0 then
/// waits a minute for its next sync. So the node's key goes ahead of its sync
/// answer.
#[test]
fn a_sync_answer_waits_until_the_asker_has_the_key() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, mut member, address) =
            node_with_something_to_offer(&domain, &own, &other, &dir).await;
        join(&mut node, &mut member, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| !o[0]
                .unanswered_keys
                .is_empty())
            .await,
            "no key pushed at admission"
        );

        member.ask_for_sync();
        assert!(
            !pump(
                &mut node,
                &mut [&mut member],
                Duration::from_secs(1),
                |_, o| !o[0].sync_answers.is_empty()
            )
            .await,
            "answered before the key was taken"
        );
        member.take_keys();
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| !o[0]
                .sync_answers
                .is_empty())
            .await,
            "not answered when the key was taken"
        );
        assert_eq!(member.sync_answers[0].enc_payloads.len(), 1);

        // The peer has this epoch's key: answered at once, nothing pushed.
        let releases = member.releases;
        member.ask_for_sync();
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .sync_answers
                .len()
                == 2)
            .await,
            "not answered at once"
        );
        assert_eq!(member.releases, releases);

        // A new epoch waits again, and a peer that refuses the push is still
        // answered.
        node.rotate_and_fan_out("manual");
        member.ask_for_sync();
        assert!(
            !pump(
                &mut node,
                &mut [&mut member],
                Duration::from_secs(1),
                |_, o| o[0].sync_answers.len() == 3
            )
            .await,
            "answered before the new key was taken"
        );
        member.unanswered_keys.clear();
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .sync_answers
                .len()
                == 3)
            .await,
            "not answered after the push was refused"
        );
    });
}

/// A peer that never answers the push is answered all the same, by the running
/// node's timer. Takes about 3 s.
#[test]
fn a_sync_answer_does_not_wait_for_a_silent_peer() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, mut member, address) =
            node_with_something_to_offer(&domain, &own, &other, &dir).await;
        join(&mut node, &mut member, &address, &[]).await;

        member.ask_for_sync();
        let started = std::time::Instant::now();
        let others = async {
            while member.sync_answers.is_empty() {
                let event = member.swarm.select_next_some().await;
                member.keep(event);
            }
        };
        tokio::select! {
            result = node.run() => panic!("the node stopped: {:?}", result.err()),
            result = tokio::time::timeout(LIMIT, others) => {
                result.expect("never answered");
            }
        }
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "answered early"
        );
    });
}

/// An answer built before a rotation goes when the peer has the key it is
/// under. One built after waits for the new key.
#[test]
fn a_held_answer_goes_with_the_key_it_is_under() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, mut member, address) =
            node_with_something_to_offer(&domain, &own, &other, &dir).await;
        join(&mut node, &mut member, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| !o[0]
                .unanswered_keys
                .is_empty())
            .await,
            "no key pushed at admission"
        );
        member.ask_for_sync();
        let short = Duration::from_millis(500);
        pump(&mut node, &mut [&mut member], short, |_, _| false).await;

        node.rotate_and_fan_out("manual");
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .unanswered_keys
                .len()
                == 2)
            .await,
            "the new key was not pushed"
        );
        member.ask_for_sync();
        pump(&mut node, &mut [&mut member], short, |_, _| false).await;
        assert!(member.sync_answers.is_empty(), "answered before any key");

        // The first key is taken: only the first answer goes.
        let first = member.unanswered_keys.remove(0);
        member
            .swarm
            .behaviour_mut()
            .epoch_keys
            .send_response(
                first,
                EpochKeyResponse {
                    releases: Vec::new(),
                },
            )
            .unwrap();
        pump(&mut node, &mut [&mut member], short, |_, _| false).await;
        let epochs = |member: &Outsider| -> Vec<u64> {
            member
                .sync_answers
                .iter()
                .map(|a| {
                    SyncEnvelopeV3::from_cbor(&a.enc_payloads[0])
                        .unwrap()
                        .epoch_id
                })
                .collect()
        };
        assert_eq!(epochs(&member), [1]);
        member.take_keys();
        pump(&mut node, &mut [&mut member], short, |_, _| false).await;
        assert_eq!(epochs(&member), [1, 2]);
    });
}

/// A member that never takes the key has only a few answers kept for it, and
/// the node can still ask it for its own sync meanwhile.
#[test]
fn only_a_few_answers_wait_for_one_peer() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, mut member, address) =
            node_with_something_to_offer(&domain, &own, &other, &dir).await;
        join(&mut node, &mut member, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| !o[0]
                .unanswered_keys
                .is_empty())
            .await,
            "no key pushed at admission"
        );
        for _ in 0..4 {
            member.ask_for_sync();
        }
        let short = Duration::from_millis(500);
        pump(&mut node, &mut [&mut member], short, |_, _| false).await;
        assert_eq!(member.sync_answers.len(), 2, "two wait, two go at once");

        let asked = member.sync_requests;
        node.force_sync_with(member.id);
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .sync_requests
                > asked)
            .await,
            "the node's own request did not get through"
        );
        member.take_keys();
        assert!(
            pump(&mut node, &mut [&mut member], LIMIT, |_, o| o[0]
                .sync_answers
                .len()
                == 4)
            .await,
            "the waiting ones were not sent"
        );
    });
}

/// A sync answer with `token`, encrypted as `publisher` would send it in the
/// first epoch.
/// A self-attestation about `size` bytes long, all of them bytes that a sync
/// answer writes as two.
fn large_attestation(jti: &str, size: usize, iat: u64) -> Token {
    let identity = Identity::generate("test", &mut OsRng);
    let mut payload = self_attestation(jti).payload;
    payload.iss = identity.id.to_urn();
    payload.sub = identity.id.to_urn();
    payload.iss_key = identity.public_key.clone();
    payload.iat = iat;
    payload.exp = Some(iat + 3600);
    payload.body_cbor = Some(vec![b'x'; size]);
    Token::sign(payload, &identity.signing_key).unwrap()
}

/// Let `node` serve `token` as if it had taken it in.
fn serve(node: &mut DdsNode, token: &Token) {
    let op = Operation {
        id: format!("op-{}", token.payload.jti),
        author: token.payload.iss.clone(),
        deps: Vec::new(),
        data: Vec::new(),
        timestamp: 0,
    };
    let bytes = token.to_cbor().unwrap();
    node.cache_sync_payload(&op.id.clone(), &op, &bytes);
}

/// What `answer` takes on the wire.
async fn wire_size(answer: SyncResponse) -> u64 {
    let mut wire = futures::io::Cursor::new(Vec::new());
    BoundedCborCodec::<SyncRequest, SyncResponse>::default()
        .write_response(&StreamProtocol::new("/size"), &mut wire, answer)
        .await
        .unwrap();
    wire.into_inner().len() as u64
}

/// The ops in `answer`, which `node` made.
fn ops_in(node: &DdsNode, answer: &SyncResponse) -> Vec<String> {
    let op_id = |bytes: &[u8]| {
        ciborium::from_reader::<Operation, _>(bytes)
            .expect("an operation")
            .id
    };
    let (_, key) = node.epoch_keys_for_tests().my_current_epoch();
    let sealed = answer.enc_payloads.iter().map(|blob| {
        let envelope = SyncEnvelopeV3::from_cbor(blob).unwrap();
        let plain = decrypt_payload(key, &envelope.nonce, &envelope.ciphertext).unwrap();
        ciborium::from_reader::<SyncPayload, _>(plain.as_slice()).unwrap()
    });
    answer
        .payloads
        .iter()
        .cloned()
        .chain(sealed)
        .map(|p| op_id(&p.op_bytes))
        .collect()
}

/// A member of `domain` with an epoch key, on a plaintext or an enc-v3 domain.
async fn member(domain: &DomainKey, dir: &TempDir, encrypted: bool) -> (DdsNode, Multiaddr) {
    let mut config = node_config(domain, dir);
    if encrypted {
        config.domain.capabilities = vec!["enc-v3".to_string()];
    }
    let keys = EpochKeyStore::new(&mut OsRng);
    keys.save(&config.epoch_keys_path()).unwrap();
    let mut own = machine(domain, None);
    own.cert = domain.issue_admission_with_kem(
        own.id.to_string(),
        0,
        None,
        Some(keys.kem_public().to_bytes()),
    );
    start_node(&own, config).await
}

/// Drive two nodes until `b` holds all of `jtis`. Nothing here is on a timer,
/// so what arrives, arrives without waiting for a next round.
async fn converge(a: &mut DdsNode, b: &mut DdsNode, jtis: &[String]) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !jtis.iter().all(|jti| b.store.get_token(jti).is_ok()) {
        let next = select(a.swarm.select_next_some(), b.swarm.select_next_some());
        match tokio::time::timeout_at(deadline, next).await {
            Err(_) => return false,
            Ok(Either::Left((event, _))) => a.handle_swarm_event(event),
            Ok(Either::Right((event, _))) => b.handle_swarm_event(event),
        }
    }
    true
}

/// An answer over the limit never arrives, and the next one holds the same
/// entries, so the asker would never sync.
#[test]
fn a_sync_answer_stays_within_the_limit_and_the_rest_follows() {
    run_in_bounded_rt(async {
        for encrypted in [false, true] {
            let domain = DomainKey::generate("exposure.local", &mut OsRng);
            let dir = tempfile::tempdir().unwrap();
            let (mut node, _) = member(&domain, &dir, encrypted).await;
            let mut expected = Vec::new();
            for n in 0..100 {
                let jti = format!("large-{n}");
                serve(&mut node, &large_attestation(&jti, 60_000, now() - 60));
                expected.push(format!("op-{jti}"));
            }
            // Longer than anyone accepts, so not worth sending.
            serve(
                &mut node,
                &large_attestation("too-long", 70_000, now() - 60),
            );

            let mut known = std::collections::BTreeSet::new();
            let mut received = Vec::new();
            let mut answers = 0;
            loop {
                let answer = node.build_sync_response_for_tests(&SyncRequest {
                    known_op_ids: known.clone(),
                    heads: Default::default(),
                });
                let complete = answer.complete;
                let ops = ops_in(&node, &answer);
                let size = wire_size(answer).await;
                assert!(
                    size <= SYNC_RESPONSE_SIZE_MAXIMUM / 2,
                    "encrypted={encrypted}: an answer of {size} bytes"
                );
                assert!(!ops.is_empty() || complete, "an empty partial answer");
                answers += 1;
                known.extend(ops.iter().cloned());
                received.extend(ops);
                if complete {
                    break;
                }
            }
            assert_eq!(received, expected, "encrypted={encrypted}");
            assert!(answers > 1, "encrypted={encrypted}: one answer held it all");
        }
    });
}

#[test]
fn a_new_member_gets_a_large_directory_over_several_answers() {
    run_in_bounded_rt(async {
        for encrypted in [false, true] {
            let domain = DomainKey::generate("exposure.local", &mut OsRng);
            let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (mut a, address) = member(&domain, &da, encrypted).await;
            let jtis: Vec<String> = (0..200).map(|n| format!("large-{n}")).collect();
            for jti in &jtis {
                serve(&mut a, &large_attestation(jti, 30_000, now() - 60));
            }
            let (mut b, _) = member(&domain, &db, encrypted).await;
            b.swarm.dial(address).expect("dial");
            assert!(
                converge(&mut a, &mut b, &jtis).await,
                "encrypted={encrypted}: {} of {} arrived",
                jtis.iter().filter(|j| b.store.get_token(j).is_ok()).count(),
                jtis.len()
            );
        }
    });
}

/// A record the asker refuses is served again in every answer. A page full of
/// them must not keep it from what comes after.
#[test]
fn refused_records_do_not_keep_the_rest_from_arriving() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (mut a, address) = member(&domain, &da, false).await;
        for n in 0..100 {
            // Issued tomorrow: refused until then.
            let jti = format!("early-{n}");
            serve(&mut a, &large_attestation(&jti, 60_000, now() + 86_400));
        }
        let wanted = vec!["behind-them".to_string()];
        serve(&mut a, &self_attestation(&wanted[0]));
        let (mut b, _) = member(&domain, &db, false).await;
        b.swarm.dial(address).expect("dial");
        assert!(
            converge(&mut a, &mut b, &wanted).await,
            "never got past them"
        );
        assert!(b.store.get_token("early-0").is_err());
    });
}

/// A peer that says it has more is asked again at once only if it sent about a
/// page, the node could read all of it, and it held something new. Otherwise a
/// peer could have the node send its request, which names everything it holds,
/// over and over.
#[test]
fn only_a_full_page_with_something_new_is_followed_at_once() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let mut config = node_config(&domain, &dir);
        config.domain.capabilities = vec!["enc-v3".to_string()];
        let (mut node, address) = start_node(&own, config).await;
        let mut peer = Outsider::new(&domain, &other, &node);
        peer.hold_sync = true;
        peer.hold_keys = true;
        join(&mut node, &mut peer, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| {
                !o[0].unanswered.is_empty() && !o[0].unanswered_keys.is_empty()
            })
            .await,
            "no sync or no epoch key request after admission"
        );
        let key = [7u8; 32];
        let release = release_for(&node, &other, &key);
        let channel = peer.unanswered_keys.remove(0);
        peer.swarm
            .behaviour_mut()
            .epoch_keys
            .send_response(
                channel,
                EpochKeyResponse {
                    releases: vec![release],
                },
            )
            .unwrap();
        let publisher = peer.id.to_string();
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |n, _| n
                .epoch_keys_for_tests()
                .peer_epoch_key(&publisher, 1)
                .is_some())
            .await,
            "the key was not taken"
        );

        // A partial answer holding `count` new records. 24 of them make half a
        // page, one does not.
        let id = peer.id;
        let partial = |name: &str, count: usize| {
            let mut answer = SyncResponse {
                payloads: Vec::new(),
                complete: false,
                enc_payloads: Vec::new(),
            };
            for n in 0..count {
                let token = large_attestation(&format!("{name}-{n}"), 30_000, now() - 60);
                answer
                    .enc_payloads
                    .extend(encrypted_answer(id, &key, &token).enc_payloads);
            }
            answer
        };

        answer_request(&mut node, &mut peer, partial("one", 1)).await;
        assert!(node.store.get_token("one-0").is_ok());
        assert!(peer.unanswered.is_empty(), "asked again after one record");

        // Beside envelopes, plain entries are not read, so they fill no page.
        ask_again(&mut node, &mut peer).await;
        let mut padded = partial("padded", 1);
        padded.payloads = vec![
            SyncPayload {
                op_bytes: Vec::new(),
                token_bytes: Vec::new(),
            };
            999
        ];
        answer_request(&mut node, &mut peer, padded).await;
        assert!(peer.unanswered.is_empty(), "asked again after padding");

        // Nor does what is dropped for its size, 1.2 MB a record here.
        ask_again(&mut node, &mut peer).await;
        let mut long = partial("long", 0);
        for n in 0..6 {
            let token = large_attestation(&format!("long-{n}"), 100_000, now() - 60);
            long.enc_payloads
                .extend(encrypted_answer(id, &key, &token).enc_payloads);
        }
        answer_request(&mut node, &mut peer, long).await;
        assert!(node.store.get_token("long-0").is_err());
        assert!(peer.unanswered.is_empty(), "asked again after long records");

        // And what will never be taken is not asked for again.
        ask_again(&mut node, &mut peer).await;
        assert!(peer.sync_known.last().unwrap().contains("op-long-0"));
        answer_request(&mut node, &mut peer, partial("more", 1)).await;

        ask_again(&mut node, &mut peer).await;
        let mut torn = partial("torn", 24);
        torn.enc_payloads.push(vec![1]);
        answer_request(&mut node, &mut peer, torn).await;
        assert!(node.store.get_token("torn-23").is_ok());
        assert!(
            peer.unanswered.is_empty(),
            "asked again after an answer it could not read"
        );

        ask_again(&mut node, &mut peer).await;
        let page = partial("page", 24);
        answer_request(&mut node, &mut peer, page.clone()).await;
        assert_eq!(peer.unanswered.len(), 1, "the next page was not asked for");

        // Not a second time while that request is open.
        node.force_sync_with(peer.id);
        pump(
            &mut node,
            &mut [&mut peer],
            Duration::from_secs(1),
            |_, _| false,
        )
        .await;
        assert_eq!(peer.unanswered.len(), 1, "asked twice for the same page");

        answer_request(&mut node, &mut peer, page).await;
        assert!(
            peer.unanswered.is_empty(),
            "asked again for what it had just been sent"
        );
    });
}

/// Drive the two until the node has dealt with an answer from `peer`.
async fn until_answer_handled(node: &mut DdsNode, peer: &mut Outsider) {
    tokio::time::timeout(LIMIT, async {
        loop {
            match select(node.swarm.select_next_some(), peer.swarm.select_next_some()).await {
                Either::Left((event, _)) => {
                    let answer = matches!(
                        event,
                        SwarmEvent::Behaviour(DdsBehaviourEvent::Sync(RrEvent::Message {
                            message: RrMessage::Response { .. },
                            ..
                        }))
                    );
                    node.handle_swarm_event(event);
                    if answer {
                        return;
                    }
                }
                Either::Right((event, _)) => peer.keep(event),
            }
        }
    })
    .await
    .expect("the answer did not arrive");
}

/// Shortly after admission the node asks once more, for what gossip did not
/// reach it with yet. A page on its way must not swallow that request. Takes
/// about 20 s.
#[test]
fn the_request_after_admission_waits_for_a_page() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let other = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        let (mut node, address) = start_node(&own, node_config(&domain, &dir)).await;
        let mut peer = Outsider::new(&domain, &other, &node);
        peer.hold_sync = true;
        join(&mut node, &mut peer, &address, &[]).await;
        assert!(
            pump(&mut node, &mut [&mut peer], LIMIT, |_, o| {
                !o[0].unanswered.is_empty()
            })
            .await,
            "no request after admission"
        );
        let page = SyncResponse {
            payloads: (0..40)
                .map(|n| {
                    let jti = format!("page-{n}");
                    payload_of(&large_attestation(&jti, 30_000, now() - 60))
                })
                .collect(),
            complete: false,
            enc_payloads: Vec::new(),
        };
        answer_request(&mut node, &mut peer, page).await;
        assert_eq!(peer.unanswered.len(), 1, "the next page was not asked for");

        // Past the time of that request, with the page still open.
        tokio::select! {
            r = node.run() => panic!("the node stopped: {:?}", r.err()),
            () = drive(&mut peer) => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(13)) => {}
        }
        assert_eq!(peer.unanswered.len(), 1, "asked over the open request");

        let last = SyncResponse {
            payloads: Vec::new(),
            complete: true,
            enc_payloads: Vec::new(),
        };
        answer_request(&mut node, &mut peer, last).await;
        let asked = peer.sync_requests;
        tokio::select! {
            r = node.run() => panic!("the node stopped: {:?}", r.err()),
            () = drive(&mut peer) => unreachable!(),
            () = tokio::time::sleep(LIMIT) => {}
        }
        assert!(peer.sync_requests > asked, "the request was dropped");
    });
}

/// Keep `peer` going while the node runs.
async fn drive(peer: &mut Outsider) {
    loop {
        let event = peer.swarm.select_next_some().await;
        peer.keep(event);
    }
}

/// Answer the sync request `peer` holds, and give a further request the node
/// may send on reading the answer time to arrive.
async fn answer_request(node: &mut DdsNode, peer: &mut Outsider, answer: SyncResponse) {
    let channel = peer.unanswered.remove(0);
    peer.swarm
        .behaviour_mut()
        .sync
        .send_response(channel, answer)
        .unwrap();
    until_answer_handled(node, peer).await;
    let arrived = |_: &DdsNode, o: &[&mut Outsider]| !o[0].unanswered.is_empty();
    pump(node, &mut [peer], Duration::from_secs(2), arrived).await;
}

/// Have the node send `peer` its next request.
async fn ask_again(node: &mut DdsNode, peer: &mut Outsider) {
    node.force_sync_with(peer.id);
    assert!(
        pump(node, &mut [peer], LIMIT, |_, o| !o[0].unanswered.is_empty()).await,
        "the node sent no request"
    );
}

/// The store lists records by name. A restarted node serves them as they were
/// issued, so that a peer gets what a record depends on before the record.
#[test]
fn a_restarted_node_serves_the_oldest_record_first() {
    run_in_bounded_rt(async {
        let domain = DomainKey::generate("exposure.local", &mut OsRng);
        let own = machine(&domain, None);
        let dir = tempfile::tempdir().unwrap();
        {
            let (mut node, _) = start_node(&own, node_config(&domain, &dir)).await;
            let (respond, mut published) = tokio::sync::oneshot::channel();
            node.handle_publish_command_for_tests(PublishCommand {
                tokens: vec![
                    large_attestation("zz-first", 10, now() - 600),
                    large_attestation("aa-second", 10, now() - 60),
                ],
                seed_roots: Vec::new(),
                respond,
            });
            assert_eq!(published.try_recv().unwrap(), Ok(2));
        }
        let (mut node, _) = start_node(&own, node_config(&domain, &dir)).await;
        node.seed_dag_from_store();
        let answer = node.build_sync_response_for_tests(&SyncRequest {
            known_op_ids: Default::default(),
            heads: Default::default(),
        });
        assert_eq!(ops_in(&node, &answer), ["op-zz-first", "op-aa-second"]);
    });
}

/// `token` as an entry of a sync answer.
fn payload_of(token: &Token) -> SyncPayload {
    let op = Operation {
        id: format!("op-{}", token.payload.jti),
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

fn encrypted_answer(publisher: PeerId, key: &[u8; 32], token: &Token) -> SyncResponse {
    let mut plain = Vec::new();
    ciborium::into_writer(&payload_of(token), &mut plain).unwrap();
    let (nonce, ciphertext) =
        dds_core::crypto::epoch_key::encrypt_payload(&mut OsRng, key, &plain).unwrap();
    let envelope = SyncEnvelopeV3 {
        responder: publisher.to_string(),
        epoch_id: 1,
        nonce,
        ciphertext,
    };
    SyncResponse {
        payloads: Vec::new(),
        complete: true,
        enc_payloads: vec![envelope.to_cbor().unwrap()],
    }
}

/// `from`'s release of its first epoch key to the node.
fn release_for(node: &DdsNode, from: &Machine, key: &[u8; 32]) -> Vec<u8> {
    let secret = from.keypair.clone().try_into_ed25519().unwrap().secret();
    let signing = ed25519_dalek::SigningKey::from_bytes(secret.as_ref().try_into().unwrap());
    mint_epoch_key_release_for_recipient(
        &mut OsRng,
        &from.id.to_string(),
        1,
        key,
        &node.peer_id.to_string(),
        node.epoch_keys_for_tests().kem_public(),
        now(),
        now() + 3600,
        Some(&signing),
    )
    .unwrap()
    .to_cbor()
    .unwrap()
}
