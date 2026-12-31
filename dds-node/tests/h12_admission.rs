//! H-12 regression tests.
//!
//! These exercise the production `handle_swarm_event` path end-to-end
//! (unlike `multinode.rs`, which uses a custom ingester that bypasses
//! admission-gating on purpose). The goal is to pin two properties:
//!
//! 1. **Positive**: two nodes with valid admission certs exchange
//!    certs after `ConnectionEstablished`, both land in each other's
//!    `admitted_peers`, and gossip flows normally through the
//!    production ingest path.
//! 2. **Negative**: a peer presenting a cert that doesn't verify
//!    (wrong `peer_id`, expired, or wrong domain) stays out of
//!    `admitted_peers`, and its gossip is silently dropped — the
//!    other node's trust graph never grows.

use std::time::Duration;

use dds_core::crdt::causal_dag::Operation;
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenKind, TokenPayload};
use dds_net::gossip::GossipMessage;
use dds_node::config::{NetworkConfig, NodeConfig};
use dds_node::node::DdsNode;
use futures::StreamExt;
use libp2p::{Multiaddr, swarm::SwarmEvent};
use rand::rngs::OsRng;
use tempfile::TempDir;
use tokio::time::{Instant, sleep, timeout};

const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const PROPAGATION_TIMEOUT: Duration = Duration::from_secs(15);

/// Run `test` on a multi-thread tokio runtime and force shutdown after
/// 5 seconds. This avoids the libp2p QUIC background-task hang that
/// occurs when `#[tokio::test]` calls `Runtime::drop()` →
/// `shutdown_timeout(Duration::MAX)`.
fn run_in_bounded_rt<F>(test: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    // Catch panics so shutdown_timeout(5s) always runs, not Runtime::drop(MAX).
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(test);
    }));
    rt.shutdown_timeout(std::time::Duration::from_secs(5));
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

/// Spin up a node belonging to `domain_key`, with an admission cert
/// that the test can choose to leave valid or deliberately break.
///
/// If `break_cert_for_peer_id` is `Some(wrong)`, the admission cert
/// is issued for `wrong` instead of the node's actual peer id, so any
/// peer that verifies it will reject it. `init()` still accepts the
/// cert because it verifies against *this* node's own peer id — we
/// only break it relative to the remote verifier.
async fn spawn_with_domain(
    domain_key: &dds_domain::DomainKey,
    org: &str,
    break_cert_for_peer_id: Option<libp2p::PeerId>,
) -> (DdsNode, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();
    let domain = domain_key.domain();
    let p2p_keypair = libp2p::identity::Keypair::generate_ed25519();
    let peer_id = libp2p::PeerId::from(p2p_keypair.public());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // In the "broken" branch, the cert is issued for the wrong peer
    // id — passes the local self-check in `init` iff we also issue a
    // correct one for self-verification. Simpler: issue a valid cert
    // for ourselves so `init` succeeds, then overwrite the file on
    // disk with the bad one before any peer reads it. Wait — init
    // reads the cert once and keeps it in memory. So we need to
    // patch the in-memory `admission_cert` *after* init, not rewrite
    // the file.
    let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
    dds_node::domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();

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
        org_hash: org.to_string(),
        domain: dds_node::config::DomainConfig {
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
    let mut node = DdsNode::init(cfg, p2p_keypair).expect("init node");
    if let Some(wrong_pid) = break_cert_for_peer_id {
        // Overwrite the in-memory cert with one issued for the wrong
        // peer id. The remote verifier compares the cert's peer id
        // against the remote libp2p peer id on the connection, so a
        // cert for a different peer id will always fail verification.
        let bad = domain_key.issue_admission(wrong_pid.to_string(), now, None);
        node.set_admission_cert_for_tests(bad);
    }
    node.swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    node.topics
        .subscribe_all(&mut node.swarm.behaviour_mut().gossipsub, false)
        .unwrap();
    (node, dir)
}

/// Wait for a node to learn its first listen address.
async fn wait_for_listen(node: &mut DdsNode) -> Multiaddr {
    timeout(Duration::from_secs(5), async {
        loop {
            let event = node.swarm.select_next_some().await;
            if let SwarmEvent::NewListenAddr { address, .. } = event {
                return address;
            }
        }
    })
    .await
    .expect("listen addr")
}

/// Drive two nodes concurrently through the production
/// `handle_swarm_event` path for at most `dur`, stopping early when
/// `stop` returns true.
async fn pump_until<F>(a: &mut DdsNode, b: &mut DdsNode, dur: Duration, mut stop: F)
where
    F: FnMut(&DdsNode, &DdsNode) -> bool,
{
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if stop(a, b) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        // Scope `futs` so its borrows of `a.swarm` / `b.swarm` are
        // released before we hand the resulting event back to the
        // owning node's `handle_swarm_event`.
        let routed = {
            let futs: Vec<
                std::pin::Pin<
                    Box<
                        dyn std::future::Future<
                                Output = SwarmEvent<dds_net::transport::DdsBehaviourEvent>,
                            > + Send,
                    >,
                >,
            > = vec![
                Box::pin(a.swarm.select_next_some()),
                Box::pin(b.swarm.select_next_some()),
            ];
            match timeout(remaining, futures::future::select_all(futs)).await {
                Ok((event, idx, _rest)) => Some((event, idx)),
                Err(_) => None,
            }
        };
        match routed {
            Some((event, 0)) => a.handle_swarm_event(event),
            Some((event, 1)) => b.handle_swarm_event(event),
            Some((_, _)) => unreachable!(),
            None => return,
        }
    }
}

fn make_attest_token(label: &str, jti: &str) -> (Identity, Token) {
    let id = Identity::generate(label, &mut OsRng);
    let payload = TokenPayload {
        iss: id.id.to_urn(),
        iss_key: id.public_key.clone(),
        jti: jti.to_string(),
        sub: id.id.to_urn(),
        kind: TokenKind::Attest,
        purpose: Some("dds:directory-entry".into()),
        vch_iss: None,
        vch_sum: None,
        revokes: None,
        iat: 0,
        exp: Some(u64::MAX / 2),
        body_type: None,
        body_cbor: None,
    };
    let t = Token::sign(payload, &id.signing_key).unwrap();
    (id, t)
}

fn op_for(token: &Token) -> Operation {
    Operation {
        id: format!("op-{}", token.payload.jti),
        author: token.payload.iss.clone(),
        deps: Vec::new(),
        data: vec![0],
        timestamp: 0,
    }
}

fn publish_attest(node: &mut DdsNode, op: &Operation, token: &Token) {
    let mut op_bytes = Vec::new();
    ciborium::into_writer(op, &mut op_bytes).unwrap();
    let token_bytes = token.to_cbor().unwrap();
    let msg = GossipMessage::DirectoryOp {
        op_bytes,
        token_bytes,
    };
    let topic = node.topics.operations.to_ident_topic();
    let _ = node.publish_gossip_op(topic, msg);
}

fn connect_one_sided(
    initiator: &mut DdsNode,
    initiator_pid: libp2p::PeerId,
    initiator_addr: Multiaddr,
    responder: &mut DdsNode,
    responder_pid: libp2p::PeerId,
    responder_addr: Multiaddr,
) {
    let init_addr = initiator_addr.with(libp2p::multiaddr::Protocol::P2p(initiator_pid));
    let resp_addr = responder_addr.with(libp2p::multiaddr::Protocol::P2p(responder_pid));
    initiator
        .swarm
        .add_peer_address(responder_pid, resp_addr.clone());
    responder.swarm.add_peer_address(initiator_pid, init_addr);
    initiator.swarm.dial(resp_addr).unwrap();
}

/// **Positive case**: two nodes with valid certs admit each other
/// and gossip flows through the production ingest path.
#[test]
fn admitted_peers_populated_and_gossip_flows() {
    run_in_bounded_rt(async {
        admitted_peers_populated_and_gossip_flows_inner().await;
    });
}

async fn admitted_peers_populated_and_gossip_flows_inner() {
    let _ = tracing_subscriber::fmt::try_init();
    let dkey = dds_domain::DomainKey::from_secret_bytes("test.local", [42u8; 32]);

    // observability-plan.md Phase C — pin the
    // `dds_admission_handshakes_total{result="ok"}` counter against
    // the production verify path. Install is idempotent across
    // integration tests in the same process; we delta against the
    // pre-handshake snapshot to stay robust to other tests bumping
    // the global counter.
    let telemetry = dds_node::telemetry::install();
    let ok_before = telemetry.admission_handshakes_count("ok");

    let (mut a, _ad) = spawn_with_domain(&dkey, "h12-ok", None).await;
    let (mut b, _bd) = spawn_with_domain(&dkey, "h12-ok", None).await;
    let a_addr = wait_for_listen(&mut a).await;
    let b_addr = wait_for_listen(&mut b).await;
    let a_pid = a.peer_id;
    let b_pid = b.peer_id;

    connect_one_sided(&mut a, a_pid, a_addr, &mut b, b_pid, b_addr);
    a.swarm.behaviour_mut().gossipsub.add_explicit_peer(&b_pid);

    // Admission handshake should complete within a few seconds.
    pump_until(&mut a, &mut b, ADMISSION_TIMEOUT, |a, b| {
        a.admitted_peers().contains(&b_pid) && b.admitted_peers().contains(&a_pid)
    })
    .await;
    assert!(
        a.admitted_peers().contains(&b_pid),
        "A never admitted B: {:?}",
        a.admitted_peers()
    );
    assert!(
        b.admitted_peers().contains(&a_pid),
        "B never admitted A: {:?}",
        b.admitted_peers()
    );

    // Each node verified the other's cert successfully, so the
    // `result="ok"` bucket must have advanced by at least 2.
    let ok_after = telemetry.admission_handshakes_count("ok");
    assert!(
        ok_after >= ok_before + 2,
        "dds_admission_handshakes_total{{result=\"ok\"}} delta = {} (before {} after {}); expected >= 2",
        ok_after - ok_before,
        ok_before,
        ok_after
    );

    // observability-plan.md Phase C — `dds_peers_admitted` /
    // `dds_peers_connected` are refreshed from the swarm task on every
    // connection lifecycle event and after every successful admission
    // handshake. After this point both nodes must report ≥ 1 admitted
    // and ≥ 1 connected peer in their respective `peer_counts` snapshots.
    let a_counts = a.peer_counts_handle();
    let b_counts = b.peer_counts_handle();
    let a_admitted = a_counts.admitted.load(std::sync::atomic::Ordering::Relaxed);
    let a_connected = a_counts
        .connected
        .load(std::sync::atomic::Ordering::Relaxed);
    let b_admitted = b_counts.admitted.load(std::sync::atomic::Ordering::Relaxed);
    let b_connected = b_counts
        .connected
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        a_admitted >= 1 && a_connected >= 1,
        "A peer-count gauges did not advance: admitted={a_admitted} connected={a_connected}"
    );
    assert!(
        b_admitted >= 1 && b_connected >= 1,
        "B peer-count gauges did not advance: admitted={b_admitted} connected={b_connected}"
    );

    // Publish via gossip from A; B must ingest through the production
    // `handle_swarm_event` path (with H-12 gating active).
    //
    // observability-plan.md Phase C — delta the
    // `dds_gossip_messages_total{kind="op"}` counter so we pin that the
    // post-decode bump in `handle_gossip_message` runs at the same
    // production call site that ingests the operation.
    let gossip_op_before = telemetry.gossip_messages_count("op");

    let (_id, token) = make_attest_token("alice", "att-h12-ok");
    let op = op_for(&token);
    publish_attest(&mut a, &op, &token);

    pump_until(&mut a, &mut b, PROPAGATION_TIMEOUT, |_, b| {
        b.trust_graph.read().unwrap().attestations_iter().count() > 0
    })
    .await;
    let b_attests = b.trust_graph.read().unwrap().attestations_iter().count();
    assert!(
        b_attests > 0,
        "attestation did not propagate to B under valid admission"
    );
    let gossip_op_after = telemetry.gossip_messages_count("op");
    assert!(
        gossip_op_after > gossip_op_before,
        "dds_gossip_messages_total{{kind=\"op\"}} delta = {} (before {} after {}); expected >= 1",
        gossip_op_after - gossip_op_before,
        gossip_op_before,
        gossip_op_after
    );
}

/// **Negative case**: B presents a cert that doesn't verify (issued
/// for the wrong peer id). A must NOT admit B, and gossip from B
/// must NOT land in A's trust graph.
#[test]
fn unadmitted_peer_gossip_dropped() {
    run_in_bounded_rt(async {
        unadmitted_peer_gossip_dropped_inner().await;
    });
}

async fn unadmitted_peer_gossip_dropped_inner() {
    let _ = tracing_subscriber::fmt::try_init();
    let dkey = dds_domain::DomainKey::from_secret_bytes("test.local", [42u8; 32]);

    // observability-plan.md Phase C — delta the
    // `dds_admission_handshakes_total{result="fail"}` counter so we
    // pin that the cert-verify-rejected branch in
    // `verify_peer_admission` bumps the right bucket.
    let telemetry = dds_node::telemetry::install();
    let fail_before = telemetry.admission_handshakes_count("fail");
    // observability-plan.md Phase C — also delta the
    // `dds_gossip_messages_dropped_total{reason="unadmitted"}` counter
    // so we pin that the H-12 unadmitted-relayer drop in
    // `handle_swarm_event` bumps the right pre-decode bucket.
    let dropped_before = telemetry.gossip_messages_dropped_count("unadmitted");

    // Pre-allocate a "wrong" peer id: a fresh keypair whose id is
    // NOT the same as B's actual libp2p peer id. The cert issued for
    // this wrong peer id will fail verification when A checks it
    // against B's real peer id on the connection.
    let fake_kp = libp2p::identity::Keypair::generate_ed25519();
    let fake_pid = libp2p::PeerId::from(fake_kp.public());

    let (mut a, _ad) = spawn_with_domain(&dkey, "h12-bad", None).await;
    let (mut b, _bd) = spawn_with_domain(&dkey, "h12-bad", Some(fake_pid)).await;
    let a_addr = wait_for_listen(&mut a).await;
    let b_addr = wait_for_listen(&mut b).await;
    let a_pid = a.peer_id;
    let b_pid = b.peer_id;

    connect_one_sided(&mut a, a_pid, a_addr, &mut b, b_pid, b_addr);
    a.swarm.behaviour_mut().gossipsub.add_explicit_peer(&b_pid);

    // Give the handshake + a round of heartbeats a chance to run.
    pump_until(&mut a, &mut b, ADMISSION_TIMEOUT, |_, _| false).await;

    // A must NOT have admitted B — B's cert has the wrong peer id.
    assert!(
        !a.admitted_peers().contains(&b_pid),
        "A admitted B despite bad cert: {:?}",
        a.admitted_peers()
    );

    // B publishes an attestation. A must NOT ingest it: the gossip
    // handler drops it because B is unadmitted.
    let (_id, token) = make_attest_token("mallory", "att-h12-bad");
    let op = op_for(&token);
    publish_attest(&mut b, &op, &token);

    // Pump for a further propagation window and then verify A's
    // trust graph is still empty.
    pump_until(&mut a, &mut b, PROPAGATION_TIMEOUT, |_, _| false).await;
    // Give gossipsub one more heartbeat just in case.
    sleep(Duration::from_secs(2)).await;
    pump_until(&mut a, &mut b, Duration::from_secs(1), |_, _| false).await;

    let a_attests = a.trust_graph.read().unwrap().attestations_iter().count();
    assert_eq!(
        a_attests, 0,
        "A ingested a token from unadmitted peer B (H-12 gate failed)"
    );

    // A processed B's bad cert via `cert.verify(..)` returning Err —
    // that branch must bump `result="fail"` at least once. (B's view
    // of A is fine, so this is asymmetric: we only assert the fail
    // bucket advanced, not by exactly one, since other tests in the
    // same process can also bump it.)
    let fail_after = telemetry.admission_handshakes_count("fail");
    assert!(
        fail_after > fail_before,
        "dds_admission_handshakes_total{{result=\"fail\"}} did not advance under bad-cert handshake (before {} after {})",
        fail_before,
        fail_after
    );

    // The H-12 gate in `handle_swarm_event` must have dropped at least
    // one of B's published envelopes (B is unadmitted from A's POV
    // because the cert verify failed). Robust to other tests in the
    // same process bumping the global counter — assert delta only.
    let dropped_after = telemetry.gossip_messages_dropped_count("unadmitted");
    assert!(
        dropped_after > dropped_before,
        "dds_gossip_messages_dropped_total{{reason=\"unadmitted\"}} did not advance under unadmitted gossip drop (before {} after {})",
        dropped_before,
        dropped_after
    );
}
