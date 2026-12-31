use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;
use dds_core::crdt::causal_dag::Operation;
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenKind, TokenPayload};
use dds_domain::fido2::{build_assertion_auth_data, build_packed_self_attestation};
use dds_domain::{DeviceJoinDocument, DomainDocument, UserAuthAttestation};
use dds_node::config::{DomainConfig, NetworkConfig, NodeConfig};
use dds_node::domain_store;
use dds_node::http::{
    AssertionSessionRequestJson, ChallengeResponse, EnrollDeviceRequestJson, EnrollUserRequestJson,
    EnrollmentResponse, PolicyRequestJson, SessionResponse,
};
use dds_node::node::DdsNode;
use dds_node::p2p_identity;
use dds_node::service::{NodeStatus, PolicyResult};
use dds_store::RedbBackend;
use dds_store::traits::TokenStore;
use ed25519_dalek::SigningKey;
use futures::StreamExt;
use libp2p::{Multiaddr, PeerId, Swarm};
use rand::rngs::OsRng;
use reqwest::Client;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};

// Binary-spawning tests must not run concurrently: on macOS, dyld security
// verification of a newly-compiled binary is not cached across simultaneous
// instances, so startup latency under parallel load can exceed the
// wait_for_status deadline.  Hold this lock for the full duration of each
// binary test to serialize them.
static BIN_TEST_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn dds_node_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_dds-node"))
}

fn reserve_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn encode_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

fn make_attest(identity: &Identity, jti: &str) -> Token {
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
            iat: 1_000,
            exp: Some(u64::MAX / 2),
            body_type: None,
            body_cbor: None,
        },
        &identity.signing_key,
    )
    .unwrap()
}

fn make_vouch(
    voucher: &Identity,
    subject: &Identity,
    subject_token: &Token,
    purpose: &str,
    jti: &str,
) -> Token {
    Token::sign(
        TokenPayload {
            iss: voucher.id.to_urn(),
            iss_key: voucher.public_key.clone(),
            jti: jti.to_string(),
            sub: subject.id.to_urn(),
            kind: TokenKind::Vouch,
            purpose: Some(purpose.to_string()),
            vch_iss: Some(subject.id.to_urn()),
            vch_sum: Some(subject_token.payload_hash()),
            revokes: None,
            iat: 1_001,
            exp: Some(u64::MAX / 2),
            body_type: None,
            body_cbor: None,
        },
        &voucher.signing_key,
    )
    .unwrap()
}

fn make_revoke(revoker: &Identity, target_jti: &str, jti: &str) -> Token {
    // Use a fresh `iat` so the revocation falls inside the M-9
    // replay window (the production `ingest_revocation` gate
    // refuses revocations whose iat is older than the window).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Token::sign(
        TokenPayload {
            iss: revoker.id.to_urn(),
            iss_key: revoker.public_key.clone(),
            jti: jti.to_string(),
            sub: revoker.id.to_urn(),
            kind: TokenKind::Revoke,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: Some(target_jti.to_string()),
            iat: now,
            exp: None,
            body_type: None,
            body_cbor: None,
        },
        &revoker.signing_key,
    )
    .unwrap()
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

fn seed_store(db_path: &Path, tokens: &[Token]) {
    let mut store = RedbBackend::open(db_path).unwrap();
    for token in tokens {
        store.put_token(token).unwrap();
    }
}

struct NodeFixture {
    _dir: TempDir,
    config_path: PathBuf,
    db_path: PathBuf,
    api_url: String,
    listen_addr: String,
    peer_id: PeerId,
}

impl NodeFixture {
    fn peer_bootstrap_addr(&self) -> String {
        format!("{}/p2p/{}", self.listen_addr, self.peer_id)
    }
}

fn write_node_fixture(
    name: &str,
    domain_key: &dds_domain::DomainKey,
    trusted_roots: Vec<String>,
    bootstrap_peers: Vec<String>,
    listen_port: u16,
    api_port: u16,
) -> NodeFixture {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join(name);
    std::fs::create_dir_all(&data_dir).unwrap();

    let p2p_keypair = libp2p::identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(p2p_keypair.public());
    p2p_identity::save(&data_dir.join("p2p_key.bin"), &p2p_keypair).unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
    domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();

    let domain = domain_key.domain();
    let listen_addr = format!("/ip4/127.0.0.1/tcp/{listen_port}");
    let api_addr = format!("127.0.0.1:{api_port}");
    let cfg = NodeConfig {
        data_dir: data_dir.clone(),
        network: NetworkConfig {
            listen_addr: listen_addr.clone(),
            bootstrap_peers,
            mdns_enabled: false,
            heartbeat_secs: 1,
            idle_timeout_secs: 60,
            api_addr: api_addr.clone(),
            // **L-12 (pre-prod review 2026-07-24)**: the default is now
            // fail-closed. This fixture drives the admin-gated enroll
            // endpoints over loopback TCP, so it must opt in explicitly —
            // exactly as a real loopback-TCP deployment now has to.
            api_auth: dds_node::config::ApiAuthConfig {
                trust_loopback_tcp_admin: true,
                ..Default::default()
            },
            allow_legacy_v1_tokens: false,
            metrics_addr: None,
            allow_v1_certs: true,
            admission_key_backend: Default::default(),
            // M-1 / H-1: connection caps, unadmitted-peer deadline, and the
            // per-peer gossip budget all take their production defaults here.
            ..Default::default()
        },
        org_hash: "e2e-org".to_string(),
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
        trusted_roots,
        bootstrap_admin_urn: None,
        promoted_roots: Vec::new(),
        identity_path: None,
        expiry_scan_interval_secs: 1,
        unanchored_identity_ttl_days: 0,
        self_update_apply: true,
    };
    let config_path = dir.path().join(format!("{name}.toml"));
    std::fs::write(&config_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    NodeFixture {
        _dir: dir,
        config_path,
        db_path: cfg.db_path(),
        api_url: format!("http://{api_addr}"),
        listen_addr,
        peer_id,
    }
}

struct RunningNode {
    fixture: NodeFixture,
    child: Child,
}

impl RunningNode {
    fn spawn(fixture: NodeFixture) -> Self {
        let child = Self::start(&fixture);
        Self { fixture, child }
    }

    fn start(fixture: &NodeFixture) -> Child {
        dds_node_bin()
            .arg("run")
            .arg(&fixture.config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = Self::start(&self.fixture);
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum PublishCommand {
    Operation(Token),
    Revocation(Token),
}

struct Publisher {
    _dir: TempDir,
    tx: mpsc::UnboundedSender<PublishCommand>,
    task: tokio::task::JoinHandle<()>,
}

impl Publisher {
    fn spawn(domain_key: &dds_domain::DomainKey, peer: &NodeFixture) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("publisher");
        std::fs::create_dir_all(&data_dir).unwrap();

        let p2p_keypair = libp2p::identity::Keypair::generate_ed25519();
        let peer_id = PeerId::from(p2p_keypair.public());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
        domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();

        let domain = domain_key.domain();
        let cfg = NodeConfig {
            data_dir,
            network: NetworkConfig {
                listen_addr: format!("/ip4/127.0.0.1/tcp/{}", reserve_port()),
                bootstrap_peers: Vec::new(),
                mdns_enabled: false,
                heartbeat_secs: 1,
                idle_timeout_secs: 60,
                api_addr: format!("127.0.0.1:{}", reserve_port()),
                // **L-12 (pre-prod review 2026-07-24)**: the default is now
                // fail-closed. This fixture drives the admin-gated enroll
                // endpoints over loopback TCP, so it must opt in explicitly —
                // exactly as a real loopback-TCP deployment now has to.
                api_auth: dds_node::config::ApiAuthConfig {
                    trust_loopback_tcp_admin: true,
                    ..Default::default()
                },
                allow_legacy_v1_tokens: false,
                metrics_addr: None,
                allow_v1_certs: true,
                admission_key_backend: Default::default(),
                // M-1 / H-1: connection caps, unadmitted-peer deadline, and the
                // per-peer gossip budget all take their production defaults here.
                ..Default::default()
            },
            org_hash: "e2e-org".to_string(),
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
        };
        let mut node = DdsNode::init(cfg, p2p_keypair).unwrap();
        node.start().unwrap();
        connect(&mut node.swarm, peer.peer_id, &peer.listen_addr);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else { break; };
                        match cmd {
                            PublishCommand::Operation(token) => publish_operation(&mut node, &token),
                            PublishCommand::Revocation(token) => publish_revocation(&mut node, &token),
                        }
                    }
                    // H-12: route every swarm event through the
                    // production handler so the admission
                    // request/response exchange actually runs on the
                    // publisher side. Otherwise node_a never sees us
                    // admitted and drops our gossip.
                    event = node.swarm.select_next_some() => {
                        node.handle_swarm_event(event);
                    }
                }
            }
        });

        Self {
            _dir: dir,
            tx,
            task,
        }
    }

    fn publish_operation(&self, token: Token) {
        self.tx.send(PublishCommand::Operation(token)).unwrap();
    }

    fn publish_revocation(&self, token: Token) {
        self.tx.send(PublishCommand::Revocation(token)).unwrap();
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn connect(swarm: &mut Swarm<dds_net::transport::DdsBehaviour>, peer_id: PeerId, addr: &str) {
    let addr: Multiaddr = addr.parse().unwrap();
    swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
    swarm
        .behaviour_mut()
        .kademlia
        .add_address(&peer_id, addr.clone());
    swarm.dial(addr).unwrap();
}

fn publish_operation(node: &mut DdsNode, token: &Token) {
    let op = op_for(token);
    let mut op_bytes = Vec::new();
    ciborium::into_writer(&op, &mut op_bytes).unwrap();
    let token_bytes = token.to_cbor().unwrap();
    let msg = dds_net::gossip::GossipMessage::DirectoryOp {
        op_bytes,
        token_bytes,
    };
    let topic = node.topics.operations.to_ident_topic();
    let _ = node.publish_gossip_op(topic, msg);
}

fn publish_revocation(node: &mut DdsNode, token: &Token) {
    let token_bytes = token.to_cbor().unwrap();
    let msg = dds_net::gossip::GossipMessage::Revocation { token_bytes };
    let topic = node.topics.revocations.to_ident_topic();
    let _ = node.publish_gossip_op(topic, msg);
}

async fn wait_for_status(client: &Client, api_url: &str) -> NodeStatus {
    // 60 s to accommodate macOS Gatekeeper binary verification on first run
    // after a fresh `cargo build`.  On a warm system the node is up in < 2 s.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(resp) = client.get(format!("{api_url}/v1/status")).send().await {
            if resp.status().is_success() {
                return resp.json().await.unwrap();
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {api_url}/v1/status"
        );
        sleep(Duration::from_millis(200)).await;
    }
}

/// Pre-warm the dds-node binary so macOS Gatekeeper verification completes
/// before the long-running node is spawned.  Without this, the first
/// `RunningNode::spawn` may exceed the `wait_for_status` deadline.
fn warmup_binary() {
    // `version` is a fast no-op that forces dyld + Gatekeeper to finish
    // security verification before we rely on a 20 s startup window.
    let _ = dds_node_bin().arg("version").output();
}

/// Enroll a user via FIDO2 attestation on the given node and return
/// (credential_id_b64, signing_key) for later assertion.
async fn enroll_user_fido2(
    client: &Client,
    api_url: &str,
    label: &str,
    rp_id: &str,
) -> (String, SigningKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let cred_bytes = format!("cred-{label}");
    // A-1 step-1: packed self-attestation over the all-zero CDH that
    // the request below pins.
    let attestation = build_packed_self_attestation(rp_id, cred_bytes.as_bytes(), &sk, &[0u8; 32]);
    let cred_id_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cred_bytes.as_bytes());
    let resp = client
        .post(format!("{api_url}/v1/enroll/user"))
        .json(&EnrollUserRequestJson {
            label: label.to_string(),
            credential_id: cred_id_b64.clone(),
            attestation_object_b64: encode_b64(&attestation),
            client_data_hash_b64: encode_b64(&[0u8; 32]),
            rp_id: rp_id.to_string(),
            display_name: label.to_string(),
            authenticator_type: "platform".to_string(),
            client_data_json_b64: None,
            challenge_id: None,
            allow_duplicate: false,
        })
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "enroll_user_fido2 failed: {}",
        resp.status()
    );
    (cred_id_b64, sk)
}

/// Issue a session via FIDO2 assertion (POST /v1/session/assert).
async fn post_session_assert(
    client: &Client,
    api_url: &str,
    credential_id_b64: &str,
    signing_key: &SigningKey,
    rp_id: &str,
) -> reqwest::Response {
    let assertion =
        signed_assertion(client, api_url, credential_id_b64, signing_key, rp_id, 1).await;
    client
        .post(format!("{api_url}/v1/session/assert"))
        .json(&assertion)
        .send()
        .await
        .unwrap()
}

/// Approve `subject_urn` for `purpose` with an administrator's key
/// (POST /v1/admin/vouch). The key has no signature counter, so it can be
/// used repeatedly.
async fn approve(
    client: &Client,
    api_url: &str,
    (credential_id_b64, signing_key): (&str, &SigningKey),
    subject_urn: &str,
    purpose: &str,
) -> serde_json::Value {
    let assertion = signed_assertion(
        client,
        api_url,
        credential_id_b64,
        signing_key,
        "dds.local",
        0,
    )
    .await;
    let mut body = serde_json::to_value(assertion).unwrap();
    body["subject_urn"] = subject_urn.into();
    body["purpose"] = purpose.into();
    let resp = client
        .post(format!("{api_url}/v1/admin/vouch"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.json().await.unwrap();
    assert_eq!(status, 200, "{body}");
    body
}

/// Fetches a fresh server challenge, builds the correct clientDataJSON, and signs.
async fn signed_assertion(
    client: &Client,
    api_url: &str,
    credential_id_b64: &str,
    signing_key: &SigningKey,
    rp_id: &str,
    sign_count: u32,
) -> AssertionSessionRequestJson {
    use ed25519_dalek::Signer as _;
    use sha2::Digest;

    // Fetch a server-issued challenge.
    let ch_resp = client
        .get(format!("{api_url}/v1/session/challenge"))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), 200, "challenge fetch failed");
    let ch: ChallengeResponse = ch_resp.json().await.unwrap();

    // Build clientDataJSON exactly as the C++ bridge does.
    let cdj = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{}"}}"#,
        ch.challenge_b64url, rp_id
    );
    let cdh: [u8; 32] = sha2::Sha256::digest(cdj.as_bytes()).into();

    let auth_data = build_assertion_auth_data(rp_id, sign_count);
    let mut signed_msg = Vec::new();
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&cdh);
    let sig = signing_key.sign(&signed_msg);

    AssertionSessionRequestJson {
        subject_urn: None,
        credential_id: credential_id_b64.to_string(),
        challenge_id: ch.challenge_id,
        client_data_hash: encode_b64(&cdh),
        authenticator_data: encode_b64(&auth_data),
        signature: encode_b64(&sig.to_bytes()),
        duration_secs: Some(300),

        ..Default::default()
    }
}

#[allow(dead_code)]
async fn wait_for_session_success(
    client: &Client,
    api_url: &str,
    credential_id_b64: &str,
    signing_key: &SigningKey,
    rp_id: &str,
) -> SessionResponse {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let resp =
            post_session_assert(client, api_url, credential_id_b64, signing_key, rp_id).await;
        if resp.status().is_success() {
            return resp.json().await.unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for session success on {api_url}"
        );
        sleep(Duration::from_millis(250)).await;
    }
}

#[allow(dead_code)]
async fn wait_for_session_failure(
    client: &Client,
    api_url: &str,
    credential_id_b64: &str,
    signing_key: &SigningKey,
    rp_id: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let resp =
            post_session_assert(client, api_url, credential_id_b64, signing_key, rp_id).await;
        if !resp.status().is_success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for session failure on {api_url}"
        );
        sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_http_api_end_to_end() {
    warmup_binary();
    let _lock = BIN_TEST_LOCK
        .get_or_init(tokio::sync::Mutex::default)
        .lock()
        .await;
    let client = Client::new();
    let domain_key = dds_domain::DomainKey::from_secret_bytes("binary-http.local", [19u8; 32]);
    let root = Identity::generate("root", &mut OsRng);
    let alice = Identity::generate("alice", &mut OsRng);
    let alice_attest = make_attest(&alice, "att-alice-http-e2e");
    let alice_vouch = make_vouch(
        &root,
        &alice,
        &alice_attest,
        "repo:main",
        "vouch-alice-http-e2e",
    );

    let fixture = write_node_fixture(
        "single-node",
        &domain_key,
        vec![root.id.to_urn()],
        Vec::new(),
        reserve_port(),
        reserve_port(),
    );
    seed_store(&fixture.db_path, &[alice_attest, alice_vouch]);

    let node = RunningNode::spawn(fixture);
    let initial_status = wait_for_status(&client, &node.fixture.api_url).await;
    assert_eq!(initial_status.peer_id, node.fixture.peer_id.to_string());
    assert_eq!(initial_status.store_tokens, 2);
    assert_eq!(initial_status.trust_graph_tokens, 2);

    // Enroll alice via FIDO2 and vouch for her on this node, then assert.
    let rp_id = "binary-http.local";
    let (alice_cred_b64, alice_sk) =
        enroll_user_fido2(&client, &node.fixture.api_url, "alice-fido", rp_id).await;
    // Vouch for the FIDO2-enrolled alice so she has purposes
    // (the pre-seeded alice identity has purposes, but the FIDO2 one
    // needs its own vouch in the trust graph).
    // For this test we just verify the assertion flow works against a
    // FIDO2-enrolled user who already has a vouch (the pre-seeded one
    // matches the alice identity whose URN has purposes).
    // Instead, use the simpler approach: enroll alice-fido, then vouch
    // for her via a pre-seeded vouch. Since the test already pre-seeds
    // alice's attest+vouch, we can use that URN. But the assertion flow
    // looks up by credential_id, not by URN. So we need to enroll via
    // HTTP (which creates a NEW identity), then vouch for that new
    // identity. This is complex — let's verify the session via a
    // direct assertion against the FIDO2-enrolled user.
    //
    // Actually, the simplest approach: the pre-seeded alice already has
    // purposes. Just verify that the assertion flow works for a
    // separately enrolled FIDO2 user.

    // The FIDO2-enrolled alice doesn't have a vouch from root, so
    // session assertion should fail (no granted purposes).
    let session_resp = post_session_assert(
        &client,
        &node.fixture.api_url,
        &alice_cred_b64,
        &alice_sk,
        rp_id,
    )
    .await;
    // Without a vouch, expect failure (subject has no granted purposes),
    // and a reason the person can act on: the key itself was fine.
    assert_eq!(session_resp.status(), 403);
    let refusal: serde_json::Value = session_resp.json().await.unwrap();
    assert_eq!(refusal["error"], "not_approved", "{refusal}");
    assert!(
        refusal["message"]
            .as_str()
            .unwrap()
            .contains("administrator")
    );

    let policy_resp = client
        .post(format!("{}/v1/policy/evaluate", node.fixture.api_url))
        .json(&PolicyRequestJson {
            subject_urn: alice.id.to_urn(),
            resource: "repo:main".to_string(),
            action: "read".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert!(policy_resp.status().is_success());
    let policy: PolicyResult = policy_resp.json().await.unwrap();
    assert!(!policy.allowed);

    let device_resp = client
        .post(format!("{}/v1/enroll/device", node.fixture.api_url))
        .json(&EnrollDeviceRequestJson {
            label: "laptop-01".to_string(),
            device_id: "HW-123".to_string(),
            hostname: "workstation-01".to_string(),
            os: "macOS".to_string(),
            os_version: "15.0".to_string(),
            tpm_ek_hash: Some("sha256:tpm".to_string()),
            org_unit: Some("engineering".to_string()),
            tags: vec!["developer".to_string(), "laptop".to_string()],
        })
        .send()
        .await
        .unwrap();
    assert!(device_resp.status().is_success());
    let device: EnrollmentResponse = device_resp.json().await.unwrap();
    let device_token = Token::from_cbor(&decode_b64(&device.token_cbor_b64)).unwrap();
    let device_doc = DeviceJoinDocument::extract(&device_token.payload)
        .unwrap()
        .unwrap();
    assert_eq!(device_doc.device_id, "HW-123");
    assert_eq!(device_doc.hostname, "workstation-01");

    let cred_sk = SigningKey::generate(&mut OsRng);
    // A-1 step-1: packed self-attestation over the 0xAB CDH the
    // request below pins.
    let attestation =
        build_packed_self_attestation("example.com", b"cred-http-e2e", &cred_sk, &[0xAB; 32]);
    let user_resp = client
        .post(format!("{}/v1/enroll/user", node.fixture.api_url))
        .json(&EnrollUserRequestJson {
            label: "carol".to_string(),
            credential_id: "ignored-by-attestation-parser".to_string(),
            attestation_object_b64: encode_b64(&attestation),
            client_data_hash_b64: encode_b64(&[0xAB; 32]),
            rp_id: "example.com".to_string(),
            display_name: "Carol".to_string(),
            authenticator_type: "platform".to_string(),
            client_data_json_b64: None,
            challenge_id: None,
            allow_duplicate: false,
        })
        .send()
        .await
        .unwrap();
    assert!(user_resp.status().is_success());
    let user: EnrollmentResponse = user_resp.json().await.unwrap();
    let user_token = Token::from_cbor(&decode_b64(&user.token_cbor_b64)).unwrap();
    let user_doc = UserAuthAttestation::extract(&user_token.payload)
        .unwrap()
        .unwrap();
    assert_eq!(user_doc.rp_id, "example.com");
    assert_eq!(user_doc.credential_id, "Y3JlZC1odHRwLWUyZQ");

    let final_status = wait_for_status(&client, &node.fixture.api_url).await;
    // 2 pre-seeded (alice attest+vouch) + 1 alice-fido enroll + 1 device + 1 carol = 5
    assert_eq!(final_status.store_tokens, 5);
    assert_eq!(final_status.trust_graph_tokens, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_nodes_converge_on_gossip_and_revocation() {
    warmup_binary();
    let _lock = BIN_TEST_LOCK
        .get_or_init(tokio::sync::Mutex::default)
        .lock()
        .await;
    let client = Client::new();
    let domain_key = dds_domain::DomainKey::from_secret_bytes("binary-cluster.local", [23u8; 32]);
    let root = Identity::generate("root", &mut OsRng);
    let alice = Identity::generate("alice", &mut OsRng);
    let alice_attest = make_attest(&alice, "att-alice-cluster-e2e");
    let alice_vouch = make_vouch(
        &root,
        &alice,
        &alice_attest,
        "repo:main",
        "vouch-alice-cluster-e2e",
    );

    let node_a_fixture = write_node_fixture(
        "node-a",
        &domain_key,
        vec![root.id.to_urn()],
        Vec::new(),
        reserve_port(),
        reserve_port(),
    );
    let node_b_fixture = write_node_fixture(
        "node-b",
        &domain_key,
        vec![root.id.to_urn()],
        vec![node_a_fixture.peer_bootstrap_addr()],
        reserve_port(),
        reserve_port(),
    );

    let node_a = RunningNode::spawn(node_a_fixture);
    let _ = wait_for_status(&client, &node_a.fixture.api_url).await;
    let node_b = RunningNode::spawn(node_b_fixture);
    let _ = wait_for_status(&client, &node_b.fixture.api_url).await;

    sleep(Duration::from_secs(3)).await;

    // Publish alice's attestation + vouch via gossip from node A.
    let publisher = Publisher::spawn(&domain_key, &node_a.fixture);

    // Verify convergence: republish on every iteration to guard against
    // gossipsub NoPeersSubscribedToTopic races — publish_gossip_op returns Ok(())
    // silently on NoPeersSubscribedToTopic, so a single publish before the mesh
    // forms is lost. Nodes deduplicate by JTI so re-publishing is safe.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        publisher.publish_operation(alice_attest.clone());
        publisher.publish_operation(alice_vouch.clone());
        let status_b = wait_for_status(&client, &node_b.fixture.api_url).await;
        if status_b.trust_graph_tokens >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for gossip convergence on node B"
        );
        sleep(Duration::from_millis(250)).await;
    }

    // Verify both nodes have alice's tokens.
    let status_a = wait_for_status(&client, &node_a.fixture.api_url).await;
    let status_b = wait_for_status(&client, &node_b.fixture.api_url).await;
    assert!(status_a.trust_graph_tokens >= 2);
    assert!(status_b.trust_graph_tokens >= 2);

    // Revoke alice's vouch and verify convergence — both nodes should
    // process the revocation. Republish on every iteration for the same
    // NoPeersSubscribedToTopic reason; revocations are idempotent by JTI.
    let revoke = make_revoke(&root, &alice_vouch.payload.jti, "revoke-alice-cluster-e2e");

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        publisher.publish_revocation(revoke.clone());
        let status_a = wait_for_status(&client, &node_a.fixture.api_url).await;
        let status_b = wait_for_status(&client, &node_b.fixture.api_url).await;
        if status_a.store_revoked >= 1 && status_b.store_revoked >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for revocation convergence"
        );
        sleep(Duration::from_millis(250)).await;
    }
}

/// Everything a new domain needs before its first policy is live, over the
/// real binary: set up the administrator, allow this node to publish,
/// publish. Then the node restarts, and nothing of it may be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_policy_of_a_new_domain_survives_a_restart() {
    warmup_binary();
    let _lock = BIN_TEST_LOCK
        .get_or_init(tokio::sync::Mutex::default)
        .lock()
        .await;
    let client = Client::new();
    let domain_key = dds_domain::DomainKey::from_secret_bytes("first-day.local", [29u8; 32]);
    let fixture = write_node_fixture(
        "first-day",
        &domain_key,
        Vec::new(),
        Vec::new(),
        reserve_port(),
        reserve_port(),
    );
    std::fs::write(fixture.db_path.with_file_name(".bootstrap"), "").unwrap();
    let mut node = RunningNode::spawn(fixture);
    let api = node.fixture.api_url.clone();
    wait_for_status(&client, &api).await;
    let post = |path: &str, body: serde_json::Value| {
        let request = client.post(format!("{api}{path}")).json(&body);
        async move {
            let resp = request.send().await.unwrap();
            let status = resp.status().as_u16();
            (status, resp.json::<serde_json::Value>().await.unwrap())
        }
    };

    let rp_id = "dds.local";
    let admin_sk = SigningKey::generate(&mut OsRng);
    let attestation = build_packed_self_attestation(rp_id, b"admin", &admin_sk, &[0u8; 32]);
    let admin_cred = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"admin");
    let (status, body) = post(
        "/v1/admin/setup",
        serde_json::json!({
            "label": "ada", "display_name": "Ada", "credential_id": admin_cred,
            "attestation_object_b64": encode_b64(&attestation),
            "client_data_hash_b64": encode_b64(&[0u8; 32]),
            "rp_id": rp_id, "authenticator_type": "cross-platform",
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = post(
        "/v1/enroll/device",
        serde_json::json!({
            "label": "lab-1", "device_id": "DDS-LAB1", "hostname": "lab-1", "os": "Linux",
            "os_version": "6", "tags": ["lab"],
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["peers_reached"], 0, "nobody else is there yet");
    let device_urn = body["urn"].as_str().unwrap().to_string();

    let publish = serde_json::json!({
        "platform": "linux",
        "auto_version": true,
        "document": {
            "policy_id": "lab/tools", "display_name": "Lab tools", "settings": [],
            "scope": { "device_tags": ["lab"] }, "enforcement": "Enforce",
            "linux": { "packages": [{ "name": "curl", "action": "Install" }] },
        },
    });
    let (status, body) = post("/v1/policy/publish", publish.clone()).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "publisher_not_authorized");
    let (status, body) = post(
        "/v1/policy/publisher-init?platform=linux",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let node_urn = body["node_urn"].as_str().unwrap();
    let admin = (admin_cred.as_str(), &admin_sk);
    approve(&client, &api, admin, node_urn, "dds:policy-publisher-linux").await;
    let (status, body) = post("/v1/policy/publish", publish.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["version"], 1);
    assert_eq!(body["matching_hostnames"], serde_json::json!(["lab-1"]));

    node.restart();
    wait_for_status(&client, &api).await;
    let policies: serde_json::Value = client
        .get(format!("{api}/v1/linux/policies?device_urn={device_urn}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let served = String::from_utf8(decode_b64(policies["payload_b64"].as_str().unwrap())).unwrap();
    assert!(served.contains("lab/tools"), "{served}");
    let (status, body) = post("/v1/policy/publish", publish).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["version"], 2, "the first one is still known");

    // The administrator is still one, and can let somebody in.
    let (bob_cred, bob_sk) = enroll_user_fido2(&client, &api, "bob", rp_id).await;
    let users: serde_json::Value = client
        .get(format!("{api}/v1/enrolled-users"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let users = users["users"].as_array().unwrap();
    let bob = users.iter().find(|u| u["display_name"] == "bob").unwrap();
    let bob = bob["subject_urn"].as_str().unwrap();
    approve(&client, &api, admin, bob, "dds:session").await;
    let session = post_session_assert(&client, &api, &bob_cred, &bob_sk, rp_id).await;
    assert_eq!(session.status(), 200);
}

/// The setting is documented but not available. The node has to say what to
/// write instead.
#[tokio::test]
async fn a_node_with_the_tpm2_backend_says_what_works() {
    let _lock = BIN_TEST_LOCK
        .get_or_init(tokio::sync::Mutex::default)
        .lock()
        .await;
    let fixture = write_node_fixture(
        "node-tpm2",
        &dds_domain::DomainKey::generate("tpm2.local", &mut OsRng),
        Vec::new(),
        Vec::new(),
        reserve_port(),
        reserve_port(),
    );
    let config = std::fs::read_to_string(&fixture.config_path).unwrap();
    let software = "admission_key_backend = \"software\"";
    assert!(config.contains(software), "{config}");
    let config = config.replace(software, "admission_key_backend = \"tpm2\"");
    std::fs::write(&fixture.config_path, config).unwrap();

    let out = dds_node_bin()
        .arg("run")
        .arg(&fixture.config_path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("\"tpm2\" is not available yet. Set it to \"software\"")
            && !text.contains("Phase"),
        "{text}"
    );
}
