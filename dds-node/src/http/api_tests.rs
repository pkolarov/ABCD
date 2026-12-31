//! What a client of the local API sees, asked through the production
//! router: status, `error` code, the sentence for the person, and the
//! fields other DDS tools read.

use super::*;
use crate::node::PublishCommand;
use axum::body::Body;
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenKind, TokenPayload};
use dds_core::trust::TrustGraph;
use dds_domain::fido2::{build_assertion_auth_data, build_packed_self_attestation};
use dds_domain::{DomainDocument, SoftwareAssignment, WindowsPolicyDocument};
use dds_store::MemoryBackend;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sha2::Digest;
use std::collections::BTreeSet;
use std::sync::RwLock;
use std::sync::atomic::Ordering;
use tower::ServiceExt as _;

/// How the pretend network task answers.
#[derive(Clone, Copy, PartialEq)]
enum Network {
    Works,
    Fails,
    DropsRequests,
    NeverAnswers,
    Stopped,
    Absent,
}

struct Api {
    app: Router,
    svc: SharedService<MemoryBackend>,
    graph: Arc<RwLock<TrustGraph>>,
    admin: Identity,
    counts: crate::node::NodePeerCounts,
    /// Tokens that reached the network.
    sent: Arc<StdMutex<Vec<Token>>>,
    dir: tempfile::TempDir,
}

fn local_callers(admin: bool) -> AdminPolicy {
    AdminPolicy {
        trust_loopback_tcp_admin: admin,
        admin_uids: vec![],
        admin_sids: vec![],
        service_uid: None,
        strict_device_binding: false,
    }
}

impl Api {
    /// A node that may publish everything.
    fn new() -> Self {
        Self::with(Network::Works, true, local_callers(true))
    }

    fn with(network: Network, may_publish: bool, policy: AdminPolicy) -> Self {
        let node = Identity::generate("node", &mut OsRng);
        let admin = Identity::generate("admin", &mut OsRng);
        let mut roots = BTreeSet::from([admin.id.to_urn()]);
        if may_publish {
            roots.insert(node.id.to_urn());
        }
        Self::build(network, policy, node, admin, roots)
    }

    /// A new node that nobody has set up yet.
    fn fresh() -> Self {
        let node = Identity::generate("node", &mut OsRng);
        let admin = Identity::generate("unused", &mut OsRng);
        let roots = BTreeSet::new();
        Self::build(Network::Works, local_callers(true), node, admin, roots)
    }

    fn build(
        network: Network,
        policy: AdminPolicy,
        node: Identity,
        admin: Identity,
        roots: BTreeSet<String>,
    ) -> Self {
        let graph = Arc::new(RwLock::new(TrustGraph::new()));
        let dir = tempfile::tempdir().unwrap();
        let mut svc = LocalService::new(node, graph.clone(), roots, MemoryBackend::new());
        svc.set_verify_fido2(true);
        svc.set_data_dir(dir.path().to_path_buf());
        std::fs::write(dir.path().join("dds.toml"), "").unwrap();
        svc.set_config_path(dir.path().join("dds.toml"));
        let svc = Arc::new(Mutex::new(svc));
        let sent = Arc::new(StdMutex::new(Vec::new()));
        let counts = crate::node::NodePeerCounts::default();
        let binding =
            DeviceBindingStore::load_or_empty(dir.path().join("device_bindings.json")).unwrap();
        let app = router(
            svc.clone(),
            NodeInfo {
                peer_id: "12D3KooWApi".into(),
                peer_seen: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                bootstrap_empty: true,
                peer_counts: Some(counts.clone()),
            },
            policy,
            None,
            Some(Arc::new(binding)),
            Some(Arc::new(tokio::sync::Notify::new())),
            start_network(network, graph.clone(), sent.clone()),
            None,
        );
        Self {
            app,
            svc,
            graph,
            admin,
            counts,
            sent,
            dir,
        }
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.request("GET", path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.request("POST", path, Some(body.to_string())).await
    }

    async fn request(&self, method: &str, path: &str, body: Option<String>) -> (u16, Value) {
        let mut req = axum::http::Request::builder().method(method).uri(path);
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let req = req.body(Body::from(body.unwrap_or_default())).unwrap();
        answer(self.app.clone().oneshot(req).await.unwrap()).await
    }

    async fn publish(&self, platform: &str, document: Value) -> (u16, Value) {
        self.post(
            "/v1/policy/publish",
            json!({ "platform": platform, "document": document }),
        )
        .await
    }

    async fn enroll_device(&self, hostname: &str, os: &str, tags: &[&str]) -> String {
        let (status, body) = self
            .post("/v1/enroll/device", device(hostname, os, tags))
            .await;
        assert_eq!(status, 200, "{body}");
        body["urn"].as_str().unwrap().to_string()
    }

    async fn enroll(&self, key: &Key, name: &str) -> String {
        let (status, body) = self.post("/v1/enroll/user", key.registration(name)).await;
        assert_eq!(status, 200, "{body}");
        body["urn"].as_str().unwrap().to_string()
    }

    /// Approved by the administrator, who works on another machine.
    fn approve(&self, subject: &str) {
        self.grant(subject, "dds:session");
    }

    fn grant(&self, subject: &str, purpose: &str) {
        self.grant_until(subject, purpose, 4_102_444_800);
    }

    fn grant_until(&self, subject: &str, purpose: &str, exp: u64) {
        let mut token = token_of(&self.admin, TokenKind::Vouch);
        token.exp = Some(exp);
        token.sub = subject.into();
        token.purpose = Some(purpose.into());
        token.vch_iss = Some(subject.into());
        token.vch_sum =
            Some(self.graph.read().unwrap().tokens_issued_by(subject)[0].payload_hash());
        self.replicate(token, &self.admin);
    }

    /// A token that arrives from another machine.
    fn replicate(&self, payload: TokenPayload, by: &Identity) {
        let token = Token::sign(payload, &by.signing_key).unwrap();
        self.graph.write().unwrap().add_token(token).unwrap();
    }

    /// A Windows policy published on another machine by `by`.
    fn replicate_policy(&self, by: &Identity, document: Value) {
        let document: WindowsPolicyDocument = serde_json::from_value(document).unwrap();
        let mut token = token_of(by, TokenKind::Attest);
        document.embed(&mut token).unwrap();
        self.replicate(token, by);
    }

    /// The document of the token published last, as other machines get it.
    fn last_document(&self) -> (u64, Value) {
        let sent = self.sent.lock().unwrap();
        let token = sent.iter().rfind(|t| t.payload.body_cbor.is_some());
        let token = &token.unwrap().payload;
        let body: ciborium::Value =
            ciborium::from_reader(token.body_cbor.as_deref().unwrap()).unwrap();
        (token.iat, body.deserialized().unwrap())
    }

    fn sent_bodies(&self, body_type: &str) -> usize {
        let sent = self.sent.lock().unwrap();
        sent.iter()
            .filter(|t| t.payload.body_type.as_deref() == Some(body_type))
            .count()
    }
}

/// A token `by` issues about itself; the caller fills in the rest.
fn token_of(by: &Identity, kind: TokenKind) -> TokenPayload {
    TokenPayload {
        iss: by.id.to_urn(),
        iss_key: by.public_key.clone(),
        jti: format!("test-{}", uuid::Uuid::new_v4().simple()),
        sub: by.id.to_urn(),
        kind,
        purpose: None,
        vch_iss: None,
        vch_sum: None,
        revokes: None,
        iat: 1_700_000_000,
        exp: Some(4_102_444_800),
        body_type: None,
        body_cbor: None,
    }
}

/// Applies tokens to the shared graph like the swarm task does.
fn start_network(
    network: Network,
    graph: Arc<RwLock<TrustGraph>>,
    sent: Arc<StdMutex<Vec<Token>>>,
) -> Option<PublishSender> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<PublishCommand>(8);
    match network {
        Network::Absent => return None,
        Network::Stopped => return Some(tx),
        _ => {}
    }
    tokio::spawn(async move {
        let mut unanswered = Vec::new();
        while let Some(cmd) = rx.recv().await {
            match network {
                Network::Works => {
                    let n = cmd.tokens.len();
                    // Long enough for a second publish to overtake.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    for t in cmd.tokens {
                        // Enrollments are in the graph already.
                        let _ = graph.write().unwrap().add_token(t.clone());
                        sent.lock().unwrap().push(t);
                    }
                    let _ = cmd.respond.send(Ok(n));
                }
                Network::Fails => {
                    let _ = cmd.respond.send(Err("trust graph rejected token x".into()));
                }
                Network::NeverAnswers => unanswered.push(cmd),
                _ => drop(cmd),
            }
        }
    });
    Some(tx)
}

async fn answer(resp: Response) -> (u16, Value) {
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!("not JSON ({e}): {}", String::from_utf8_lossy(&bytes));
        })
    };
    (status, body)
}

/// The error contract, and the message for further checks.
#[track_caller]
fn assert_error((status, body): (u16, Value), expected_status: u16, code: &str) -> String {
    assert_eq!(
        (status, body["error"].as_str()),
        (expected_status, Some(code)),
        "{body}"
    );
    let message = body["message"].as_str().expect("a message").to_string();
    assert!(message.len() > 10, "{message}");
    for internal in [
        "trust graph",
        "redb",
        "serde",
        "swarm",
        "ServiceError",
        "::",
    ] {
        assert!(!message.contains(internal), "{internal}: {message}");
    }
    message
}

struct Key {
    sk: SigningKey,
    id: Vec<u8>,
}

impl Key {
    fn new(id: &str) -> Self {
        Self {
            sk: SigningKey::generate(&mut OsRng),
            id: id.as_bytes().to_vec(),
        }
    }

    fn credential_id(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.id)
    }

    fn registration(&self, name: &str) -> Value {
        json!({
            "label": name.to_lowercase(),
            "credential_id": self.credential_id(),
            "attestation_object_b64": b64_encode(&build_packed_self_attestation(
                "dds.local", &self.id, &self.sk, &[0u8; 32],
            )),
            "client_data_hash_b64": b64_encode(&[0u8; 32]),
            "rp_id": "dds.local",
            "display_name": name,
            "authenticator_type": "cross-platform",
        })
    }

    async fn sign_in(&self, api: &Api) -> (u16, Value) {
        api.post("/v1/session/assert", self.touch(api, true).await)
            .await
    }

    /// Approve or offboard `subject` (`POST /v1/admin/<action>`).
    async fn decide(
        &self,
        api: &Api,
        action: &str,
        subject: &str,
        purpose: Option<&str>,
    ) -> (u16, Value) {
        let mut body = self.touch(api, true).await;
        body["subject_urn"] = json!(subject);
        body["purpose"] = json!(purpose);
        api.post(&format!("/v1/admin/{action}"), body).await
    }

    /// The assertion fields of a request; `pin` is whether the key also
    /// checked who holds it.
    async fn touch(&self, api: &Api, pin: bool) -> Value {
        let (status, challenge) = api.get("/v1/admin/challenge").await;
        assert_eq!(status, 200, "{challenge}");
        let client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://dds.local"}}"#,
            challenge["challenge_b64url"].as_str().unwrap()
        );
        let mut auth_data = build_assertion_auth_data("dds.local", 0);
        if !pin {
            auth_data[32] &= !0x04;
        }
        let hash = sha2::Sha256::digest(client_data.as_bytes());
        let signature = self.sk.sign(&[auth_data.as_slice(), &hash].concat());
        json!({
            "credential_id": self.credential_id(),
            "challenge_id": challenge["challenge_id"],
            "client_data_hash": b64_encode(&hash),
            "client_data_json_b64": b64_encode(client_data.as_bytes()),
            "authenticator_data": b64_encode(&auth_data),
            "signature": b64_encode(&signature.to_bytes()),
        })
    }
}

fn device(hostname: &str, os: &str, tags: &[&str]) -> Value {
    json!({
        "label": hostname, "device_id": format!("DDS-{hostname}"), "hostname": hostname,
        "os": os, "os_version": "1", "tags": tags,
    })
}

fn example(platform: &str) -> Value {
    let text = match platform {
        "windows" => include_str!("../../../platform/windows/examples/account-claim-by-tag.json"),
        "macos" => {
            include_str!("../../../platform/macos/packaging/examples/account-create.json")
        }
        "linux" => {
            include_str!("../../../platform/linux/packaging/examples/account-create.json")
        }
        other => panic!("{other}"),
    };
    // As the comment in the Windows one asks.
    let text = text.replace(
        "urn:vouchsafe:REPLACE-WITH-ALICES-SUBJECT-URN",
        "urn:vouchsafe:alice.abc",
    );
    serde_json::from_str(&text).unwrap()
}

/// A small policy for `id`; `min_length` makes contents differ.
fn policy(id: &str, version: u64, min_length: u32) -> Value {
    json!({
        "policy_id": id, "display_name": "Passwords", "version": version, "scope": {},
        "settings": [], "enforcement": "Enforce",
        "windows": { "password_policy": { "min_length": min_length } },
    })
}

fn software(version: &str) -> Value {
    json!({
        "package_id": "com.example.editor", "display_name": "Editor", "version": version,
        "source": "https://example.com/editor.msi", "sha256": "ab".repeat(32),
        "action": "Install", "scope": { "device_tags": ["lab"] }, "silent": true,
    })
}

// ---------- the error contract ----------

#[tokio::test]
async fn unreadable_requests_get_a_code_and_a_sentence() {
    let api = Api::new();
    let m = assert_error(
        api.post("/v1/enroll/user", json!({ "label": "bob" })).await,
        400,
        "invalid_request",
    );
    assert_eq!(m, "Missing field credential_id.");
    let m = assert_error(
        api.get("/v1/windows/policies").await,
        400,
        "invalid_request",
    );
    assert_eq!(m, "Missing field device_urn.");
    let m = assert_error(
        api.request("POST", "/v1/policy/publish", Some("{\"platform\":".into()))
            .await,
        400,
        "invalid_request",
    );
    assert!(m.starts_with("The request could not be read: "), "{m}");
    let m = assert_error(
        api.request("POST", "/v1/policy/publish", None).await,
        400,
        "invalid_request",
    );
    assert!(m.contains("application/json"), "{m}");

    let mut bad = Key::new("k").registration("Bob");
    bad["attestation_object_b64"] = json!("***");
    let m = assert_error(
        api.post("/v1/enroll/user", bad).await,
        400,
        "invalid_request",
    );
    assert_eq!(m, "The field attestation_object_b64 is not valid base64.");

    let big = json!({ "platform": "x".repeat(HTTP_MAX_BODY_BYTES) });
    let m = assert_error(
        api.post("/v1/policy/publish", big).await,
        413,
        "invalid_request",
    );
    assert!(m.contains("The limit is 256 KB"), "{m}");

    let m = assert_error(api.get("/v1/policy/history").await, 404, "invalid_request");
    assert!(m.contains("different versions"), "{m}");
}

#[tokio::test]
async fn admin_routes_tell_other_callers_to_use_sudo() {
    let api = Api::with(Network::Works, true, local_callers(false));
    for (method, path) in [
        ("POST", "/v1/enroll/user"),
        ("POST", "/v1/enroll/device"),
        ("GET", "/v1/enroll/challenge"),
        ("GET", "/v1/enrolled-users"),
        ("GET", "/v1/devices"),
        ("GET", "/v1/admin/challenge"),
        ("POST", "/v1/admin/setup"),
        ("POST", "/v1/admin/request"),
        ("POST", "/v1/admin/renew"),
        ("POST", "/v1/admin/vouch"),
        ("POST", "/v1/admin/revoke-vouch"),
        ("GET", "/v1/admin/roots"),
        ("POST", "/v1/admin/device-binding"),
        ("GET", "/v1/replication/confirm"),
        ("GET", "/v1/audit/entries"),
        ("POST", "/v1/pq/rotate"),
        ("POST", "/v1/policy/publish"),
        ("GET", "/v1/policy/current?platform=windows&policy_id=x"),
        ("GET", "/v1/policy/publisher-status"),
        ("POST", "/v1/policy/publisher-init"),
        ("POST", "/v1/policy/evaluate"),
    ] {
        let m = assert_error(api.request(method, path, None).await, 403, "not_authorized");
        assert_eq!(
            m,
            "This action needs administrator rights on this machine. Run it with sudo, or in an \
             elevated window on Windows.",
            "{method} {path}"
        );
    }
    assert!(api.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_flood_and_a_foreign_host_name_are_refused_in_json() {
    let api = Api::new();
    let mut last = (200, Value::Null);
    for _ in 0..=RATE_LIMIT_BURST {
        last = api.get("/v1/node/info").await;
        if last.0 == 429 {
            break;
        }
    }
    assert_error(last, 429, "rate_limited");

    let guarded = Router::new()
        .route("/", get(healthz))
        .layer(axum::middleware::from_fn(dns_rebinding_guard_middleware));
    let req = axum::http::Request::builder()
        .uri("/")
        .header("host", "evil.example")
        .body(Body::empty())
        .unwrap();
    let m = assert_error(
        answer(guarded.oneshot(req).await.unwrap()).await,
        403,
        "not_authorized",
    );
    assert!(m.contains("127.0.0.1"), "{m}");
}

#[tokio::test]
async fn a_result_that_is_too_large_says_what_to_do_and_is_still_signed() {
    let key = ResponseMacKey(Arc::new(Zeroizing::new(vec![7; 32])));
    let app = Router::new()
        .route(
            "/v1/audit/entries",
            get(|| async { "x".repeat(RESPONSE_MAC_MAX_BODY_BYTES + 1) }),
        )
        .layer(axum::middleware::from_fn_with_state(
            key.clone(),
            sign_response_body_middleware,
        ));
    let req = axum::http::Request::builder()
        .uri("/v1/audit/entries")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let mac = resp.headers()[RESPONSE_MAC_HEADER]
        .to_str()
        .unwrap()
        .to_string();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        mac,
        b64_encode(&key.sign("GET", "/v1/audit/entries", &bytes))
    );
    let m = assert_error(
        (status, serde_json::from_slice(&bytes).unwrap()),
        413,
        "response_too_large",
    );
    assert!(m.contains("smaller limit"), "{m}");
}

#[tokio::test]
async fn too_many_open_sign_ins_answer_busy() {
    let api = Api::new();
    {
        let mut svc = api.svc.lock().await;
        for i in 0..MAX_OUTSTANDING_CHALLENGES {
            svc.store_mut()
                .put_challenge(&format!("c{i}"), &[0; 32], u64::MAX)
                .unwrap();
        }
    }
    let m = assert_error(api.get("/v1/session/challenge").await, 503, "busy");
    assert!(m.contains("try again"), "{m}");
    assert!(!m.contains("4096"), "{m}");
}

// ---------- publishing ----------

#[tokio::test]
async fn publishing_answers_with_what_is_live_and_whom_it_reaches() {
    let api = Api::new();
    api.enroll_device("lab-1", "Windows 11", &["lab"]).await;
    api.enroll_device("lab-2", "Windows 11", &["lab"]).await;
    api.enroll_device("lab-3", "Linux", &["lab"]).await;
    api.enroll_device("desk-1", "Windows 11", &[]).await;

    let mut doc = policy("p/passwords", 3, 12);
    doc["scope"]["device_tags"] = json!(["lab"]);
    let (status, body) = api.publish("windows", doc.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["policy_id"], "p/passwords");
    assert_eq!(
        (&body["version"], &body["previous_version"]),
        (&json!(3), &Value::Null)
    );
    assert_eq!(body["outcome"], "published");
    assert_eq!(
        body["tokens_published"], 3,
        "with the node's own permission"
    );
    assert_eq!(body["bootstrapped_capability"], true);
    assert_eq!(body["matching_devices"], 2);
    assert_eq!(body["matching_hostnames"], json!(["lab-1", "lab-2"]));
    assert_eq!(body["warnings"], json!([]));

    doc["version"] = json!(4);
    doc["scope"] = json!({});
    let (_, body) = api.publish("Windows", doc.clone()).await;
    assert_eq!(body["previous_version"], 3);
    assert_eq!(body["tokens_published"], 1);
    assert_eq!(body["matching_devices"], 3);
    assert_eq!(
        body["warnings"],
        json!(["This policy applies to ALL devices."])
    );

    doc["version"] = json!(5);
    doc["scope"]["device_tags"] = json!(["labb"]);
    let (_, body) = api.publish("windows", doc.clone()).await;
    assert_eq!(body["matching_devices"], 0);
    let w = body["warnings"][0].as_str().unwrap();
    assert!(
        w.starts_with("No machine enrolled today matches this scope."),
        "{w}"
    );

    doc["version"] = json!(6);
    doc["enforcement"] = json!("Disabled");
    let (_, body) = api.publish("windows", doc).await;
    let w = body["warnings"].as_array().unwrap();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].as_str().unwrap().contains("switched off"), "{w:?}");
}

#[tokio::test]
async fn hostnames_are_listed_up_to_a_limit() {
    let api = Api::new();
    {
        // Past the HTTP rate limit, so not through it.
        let mut svc = api.svc.lock().await;
        for i in 0..25 {
            svc.enroll_device(EnrollDeviceRequest {
                label: format!("pc-{i:02}"),
                device_id: format!("DDS-{i}"),
                hostname: format!("pc-{i:02}"),
                os: "Windows 11".into(),
                os_version: "1".into(),
                tpm_ek_hash: None,
                org_unit: None,
                tags: vec![],
            })
            .unwrap();
        }
    }
    let (_, body) = api.publish("windows", policy("p", 1, 8)).await;
    assert_eq!(body["matching_devices"], 25);
    let names = body["matching_hostnames"].as_array().unwrap();
    assert_eq!((names.len(), &names[0]), (20, &json!("pc-00")));
}

#[tokio::test]
async fn a_policy_for_another_platform_is_never_published() {
    let api = Api::new();
    for (own, names) in [
        ("windows", "Windows policy"),
        ("macos", "macOS policy"),
        ("linux", "Linux policy"),
    ] {
        for platform in ["windows", "macos", "linux", "software"] {
            let answer = api.publish(platform, example(own)).await;
            if platform == own {
                assert_eq!(answer.0, 200, "{own}: {}", answer.1);
                continue;
            }
            let m = assert_error(answer, 400, "empty_policy");
            assert!(
                m.contains(&format!("This file is a {names}"))
                    && m.contains(&format!("dds policy publish-{own}"))
                    && m.contains("Nothing was published."),
                "{own} as {platform}: {m}"
            );
        }
        let answer = api.publish(own, software("1.0")).await;
        let m = assert_error(answer, 400, "empty_policy");
        assert!(m.contains("dds policy publish-software"), "{m}");
    }
    let sent = api.sent.lock().unwrap();
    let documents = sent.iter().filter(|t| t.payload.body_type.is_some());
    assert_eq!(documents.count(), 3, "only the three right ones");
}

#[tokio::test]
async fn misspelled_settings_are_named_and_comments_are_allowed() {
    let api = Api::new();
    let mut doc = policy("p", 1, 8);
    doc["windows"]["local_acounts"] = json!([]);
    doc["windows"]["password_policy"]["zzz"] = json!(1);
    let answer = api.publish("windows", doc.clone()).await;
    assert_eq!(
        answer.1["unknown_fields"],
        json!(["windows.local_acounts", "windows.password_policy.zzz"])
    );
    let m = assert_error(answer, 400, "unknown_field");
    assert!(
        m.contains("windows.local_acounts (did you mean \"local_accounts\"?)")
            && m.contains("windows.password_policy.zzz")
            && m.contains("Nothing was published."),
        "{m}"
    );
    assert!(api.sent.lock().unwrap().is_empty());

    let mut doc = policy("p", 1, 8);
    doc["_comment"] = json!(["why"]);
    doc["windows"]["_note"] = json!("x");
    assert_eq!(api.publish("windows", doc).await.0, 200);
}

#[tokio::test]
async fn documents_that_would_do_nothing_or_harm_are_refused() {
    let api = Api::new();
    let mut unnamed = policy("p", 1, 8);
    unnamed.as_object_mut().unwrap().remove("policy_id");
    let m = assert_error(api.publish("windows", unnamed).await, 400, "empty_policy");
    assert!(m.contains("has no policy_id"), "{m}");
    let m = assert_error(
        api.publish("windows", policy("  ", 1, 8)).await,
        400,
        "empty_policy",
    );
    assert!(m.contains("has no policy_id"), "{m}");

    let mut empty = policy("p", 1, 8);
    empty.as_object_mut().unwrap().remove("windows");
    let m = assert_error(
        api.publish("windows", empty.clone()).await,
        400,
        "empty_policy",
    );
    assert!(m.contains("contains no settings"), "{m}");
    // Switching a policy off needs no settings.
    empty["enforcement"] = json!("Disabled");
    assert_eq!(api.publish("windows", empty).await.0, 200);

    let mut wrong = policy("q", 1, 8);
    wrong["windows"]["password_policy"]["min_length"] = json!("eight");
    let m = assert_error(api.publish("windows", wrong).await, 400, "invalid_request");
    assert!(
        m.contains("in windows.password_policy.min_length") && m.contains("expected u32"),
        "{m}"
    );

    let mut placeholder = example("windows");
    placeholder["windows"]["local_accounts"][0]["claim_subject_urn"] =
        json!("urn:vouchsafe:REPLACE-WITH-ALICES-SUBJECT-URN");
    let m = assert_error(
        api.publish("windows", placeholder).await,
        400,
        "invalid_request",
    );
    assert!(
        m.contains("windows.local_accounts[0].claim_subject_urn")
            && m.contains("dds cp enrolled-users"),
        "{m}"
    );

    let mut forever = policy("q", 1, 8);
    forever["version"] = json!(u64::MAX);
    assert_error(
        api.publish("windows", forever).await,
        400,
        "invalid_request",
    );

    let m = assert_error(
        api.publish("beos", policy("q", 1, 8)).await,
        400,
        "invalid_request",
    );
    assert!(m.contains("Use windows, macos, linux or software."), "{m}");
    assert_error(
        api.publish("windows", json!([])).await,
        400,
        "invalid_request",
    );
}

#[tokio::test]
async fn an_account_for_somebody_unknown_is_published_with_a_warning() {
    let api = Api::new();
    let (status, body) = api.publish("windows", example("windows")).await;
    assert_eq!(status, 200, "{body}");
    let warnings = body["warnings"].to_string();
    assert!(
        warnings.contains("Nobody with the URN urn:vouchsafe:alice.abc"),
        "{warnings}"
    );

    let alice = api.enroll(&Key::new("alice"), "Alice").await;
    let mut doc = example("windows");
    doc["version"] = json!(2);
    doc["windows"]["local_accounts"][0]["claim_subject_urn"] = json!(alice);
    let (_, body) = api.publish("windows", doc).await;
    assert!(!body["warnings"].to_string().contains("Nobody"), "{body}");
}

/// The agents refuse most of the registry and of the file system. The
/// person who publishes should not have to find that out on a machine.
#[tokio::test]
async fn settings_the_agents_refuse_are_named() {
    let api = Api::new();
    let registry = |hive: &str, key: &str| json!({ "hive": hive, "key": key, "name": "X", "value": { "Dword": 1 }, "action": "Set" });
    let mut doc = policy("p", 1, 8);
    doc["windows"]["registry"] = json!([
        registry("LocalMachine", r"software\policies\Example"),
        registry("CurrentUser", r"SOFTWARE\Policies\Example"),
        registry("LocalMachine", r"SOFTWARE\Example"),
    ]);
    let (status, body) = api.publish("windows", doc.clone()).await;
    assert_eq!(status, 200, "{body}");
    let w = body["warnings"][1].as_str().unwrap();
    assert!(
        w.starts_with(
            r"Windows machines will refuse windows.registry[1] (CurrentUser\SOFTWARE\Policies\Example), windows.registry[2] (LocalMachine\SOFTWARE\Example): "
        ) && w.contains("hive LocalMachine"),
        "{w}"
    );
    doc["version"] = json!(2);
    doc["windows"]["registry"] = json!(vec![registry("Users", "X"); 7]);
    let (_, body) = api.publish("windows", doc).await;
    let w = body["warnings"][1].as_str().unwrap();
    assert!(w.contains(r"registry[4] (Users\X) and 2 more: "), "{w}");

    let files = |paths: &[&str]| -> Value {
        let file = |p: &&str| json!({ "path": p, "action": "Delete" });
        json!({
            "policy_id": "l", "display_name": "Files", "version": 0, "scope": {},
            "settings": [], "enforcement": "Enforce",
            "linux": { "files": paths.iter().map(file).collect::<Vec<_>>() },
        })
    };
    let send = |doc: Value| {
        let body = json!({ "platform": "linux", "document": doc, "auto_version": true });
        api.post("/v1/policy/publish", body)
    };
    let (_, body) = send(files(&["/etc/dds/motd", "/etc/systemd/system/a.service"])).await;
    assert_eq!(body["warnings"].as_array().unwrap().len(), 1, "{body}");
    for bad in [
        "/etc/motd",
        "/etc/dds/../shadow",
        "/etc/dds//x",
        "/etc/dds/x/",
        "/etc/dds/",
        "etc/dds/x",
        "",
    ] {
        let (_, body) = send(files(&[bad])).await;
        let w = body["warnings"][1].as_str().unwrap_or_default();
        assert!(
            w.starts_with(&format!(
                "Linux machines will refuse linux.files[0] ({bad}): "
            )) && w.contains("/etc/dds/, /etc/ssh/sshd_config.d/"),
            "{bad}: {body}"
        );
    }
}

/// The lists belong to the agents; here is only a copy.
#[test]
fn the_lists_of_what_agents_allow_are_the_agents_own() {
    let quoted = |source: &str| -> Vec<String> {
        let list = source.split_once("AllowedPrefixes =").unwrap().1;
        let list = list.split_once("];").unwrap().0;
        list.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect()
    };
    let windows =
        include_str!("../../../platform/windows/DdsPolicyAgent/Enforcers/RegistryEnforcer.cs");
    let linux = include_str!("../../../platform/linux/DdsPolicyAgent/Enforcers/FileEnforcer.cs");
    assert_eq!(quoted(windows), policy_publish::REGISTRY_KEYS);
    assert_eq!(quoted(linux), policy_publish::LINUX_FILES);
}

#[tokio::test]
async fn a_version_that_would_lose_is_refused_and_a_repeat_changes_nothing() {
    let api = Api::new();
    let (_, first) = api.publish("windows", policy("p", 5, 8)).await;

    let (status, again) = api.publish("windows", policy("p", 5, 8)).await;
    assert_eq!((status, &again["outcome"]), (200, &json!("unchanged")));
    assert_eq!(again["tokens_published"], 0);
    assert_eq!(again["jti"], first["jti"]);
    assert_eq!(api.sent_bodies(dds_domain::body_types::WINDOWS_POLICY), 1);

    let answer = api.publish("windows", policy("p", 5, 14)).await;
    assert_eq!(answer.1["current_version"], 5);
    let m = assert_error(answer, 409, "version_not_newer");
    assert!(
        m.contains("version 5 with different content") && m.contains("Set \"version\" to 6"),
        "{m}"
    );

    let m = assert_error(
        api.publish("windows", policy("p", 2, 14)).await,
        409,
        "version_not_newer",
    );
    assert!(m.contains("newer than version 2 in your file"), "{m}");
    assert!(m.contains(&crate::service::utc_date(now())), "{m}");

    // Another policy and another platform have their own numbers.
    assert_eq!(api.publish("windows", policy("q", 1, 8)).await.0, 200);
    let mut mac = example("macos");
    mac["policy_id"] = json!("p");
    assert_eq!(api.publish("macos", mac).await.0, 200);

    // Switched off and for another group of machines: still the version
    // to beat, although no machine lists it.
    let mut off = policy("p", 6, 8);
    off["enforcement"] = json!("Disabled");
    off["scope"]["device_tags"] = json!(["nowhere"]);
    assert_eq!(api.publish("windows", off).await.0, 200);
    let m = assert_error(
        api.publish("windows", policy("p", 6, 20)).await,
        409,
        "version_not_newer",
    );
    assert!(m.contains("switched off"), "{m}");
    assert_eq!(api.publish("windows", policy("p", 7, 20)).await.0, 200);
}

/// Two machines may publish the same policy. What counts is the highest
/// version from anybody who is allowed to, and from nobody else.
#[tokio::test]
async fn the_version_to_beat_may_come_from_another_publisher() {
    let api = Api::new();
    let stranger = Identity::generate("stranger", &mut OsRng);
    api.replicate_policy(&stranger, policy("p", 99, 8));
    assert_eq!(api.publish("windows", policy("p", 1, 8)).await.0, 200);

    let colleague = Identity::generate("colleague", &mut OsRng);
    api.replicate(token_of(&colleague, TokenKind::Attest), &colleague);
    api.grant(&colleague.id.to_urn(), "dds:policy-publisher-windows");
    api.replicate_policy(&colleague, policy("p", 9, 8));
    let answer = api.publish("windows", policy("p", 2, 14)).await;
    assert_eq!(answer.1["current_version"], 9);
    let m = assert_error(answer, 409, "version_not_newer");
    assert!(m.contains("published 2023-11-14"), "{m}");
    let (_, current) = api
        .get("/v1/policy/current?platform=windows&policy_id=p")
        .await;
    assert_eq!(current["issuer_urn"], colleague.id.to_urn());
    let (_, body) = publish_next(&api, policy("p", 0, 14)).await;
    assert_eq!(
        (&body["version"], &body["previous_version"]),
        (&json!(10), &json!(9))
    );
}

/// Signatures last a year. Whoever publishes the same file every month
/// must not find it gone one day.
#[tokio::test]
async fn publishing_the_same_again_renews_what_is_about_to_run_out() {
    let api = Api::new();
    let colleague = Identity::generate("colleague", &mut OsRng);
    api.replicate(token_of(&colleague, TokenKind::Attest), &colleague);
    let live_since = |token: &mut TokenPayload, exp_days: u64| {
        token.iat = now() - 300 * 86_400;
        token.exp = Some(now() + exp_days * 86_400);
    };
    for (platform, purpose, id, document) in [
        (
            "windows",
            "dds:policy-publisher-windows",
            "p",
            policy("p", 3, 8),
        ),
        (
            "software",
            "dds:software-publisher",
            "com.example.editor",
            software("1"),
        ),
    ] {
        api.grant(&colleague.id.to_urn(), purpose);
        // As the node would write it back.
        let replicate = |days: u64| {
            let mut token = token_of(&colleague, TokenKind::Attest);
            if platform == "software" {
                let d: SoftwareAssignment = serde_json::from_value(document.clone()).unwrap();
                d.embed(&mut token).unwrap();
            } else {
                let d: WindowsPolicyDocument = serde_json::from_value(document.clone()).unwrap();
                d.embed(&mut token).unwrap();
            }
            live_since(&mut token, days);
            api.replicate(token, &colleague);
        };
        replicate(20);
        let (status, body) = api.publish(platform, document.clone()).await;
        assert_eq!((status, &body["outcome"]), (200, &json!("published")));
        assert_eq!(body["version"], body["previous_version"]);

        let (_, current) = api
            .get(&format!(
                "/v1/policy/current?platform={platform}&policy_id={id}"
            ))
            .await;
        assert_eq!(current["issuer_urn"], body["issuer_urn"], "ours counts now");
        // Signed anew, but no newer than it was: the policies published
        // since then go on winning over it.
        let first_published = now() - 300 * 86_400;
        let (iat, sent) = api.last_document();
        assert!(iat >= now() - 60);
        let sent = sent["published_at"].as_u64().unwrap();
        assert!(sent.abs_diff(first_published) < 60, "{sent}");
        assert_eq!(current["published_at"], sent);
        let (_, body) = api.publish(platform, document.clone()).await;
        assert_eq!(body["outcome"], "unchanged");
    }
}

/// The date decides which of two policies wins, so DDS writes it, not the
/// author of a file.
#[tokio::test]
async fn the_date_of_a_policy_is_set_by_the_node_and_kept_by_every_renewal() {
    let api = Api::new();
    for (platform, mut document) in [
        ("windows", policy("p", 1, 8)),
        ("macos", example("macos")),
        ("linux", example("linux")),
        ("software", software("1")),
    ] {
        document["published_at"] = json!(1);
        let answer = api.publish(platform, document.clone()).await;
        let m = assert_error(answer, 400, "unknown_field");
        assert!(m.contains("Remove it from the file"), "{m}");
        document.as_object_mut().unwrap().remove("published_at");
        assert_eq!(api.publish(platform, document.clone()).await.0, 200);
        let (iat, sent) = api.last_document();
        assert_eq!(sent["published_at"], iat, "{platform}");

        // What the API hands out for editing can be published again.
        let id = document.get("policy_id").or(document.get("package_id"));
        let path = format!(
            "/v1/policy/current?platform={platform}&policy_id={}",
            id.unwrap().as_str().unwrap()
        );
        let (_, current) = api.get(&path).await;
        assert_eq!(current["published_at"], iat, "{platform}");
        assert_eq!(current["document"].get("published_at"), None);
        let (_, body) = api.publish(platform, current["document"].clone()).await;
        assert_eq!(body["outcome"], "unchanged", "{platform}");
    }
    // A misspelled setting is not taken for the date.
    let mut typo = policy("p", 2, 8);
    typo["publishedat"] = json!(1);
    let m = assert_error(api.publish("windows", typo).await, 400, "unknown_field");
    assert!(!m.contains("published_at"), "{m}");

    // The next renewal copies the date, and one after the signature does
    // not count.
    let colleague = Identity::generate("colleague", &mut OsRng);
    api.replicate(token_of(&colleague, TokenKind::Attest), &colleague);
    api.grant(&colleague.id.to_urn(), "dds:policy-publisher-windows");
    let signed = now() - 300 * 86_400;
    for (id, claimed, counts) in [
        ("renewed", signed - 5, signed - 5),
        ("future", signed + 5, signed),
    ] {
        let mut document = policy(id, 3, 8);
        document["published_at"] = json!(claimed);
        let document: WindowsPolicyDocument = serde_json::from_value(document).unwrap();
        let mut token = token_of(&colleague, TokenKind::Attest);
        document.embed(&mut token).unwrap();
        token.iat = signed;
        token.exp = Some(now() + 20 * 86_400);
        api.replicate(token, &colleague);
        let (status, body) = api.publish("windows", policy(id, 3, 8)).await;
        assert_eq!((status, &body["outcome"]), (200, &json!("published")));
        assert_eq!(api.last_document().1["published_at"], counts, "{id}");
    }
}

#[tokio::test]
async fn publishing_with_a_permission_about_to_run_out_says_who_can_renew_it() {
    let api = Api::with(Network::Works, false, local_callers(true));
    let node_urn = api.svc.lock().await.node_urn();
    api.request("POST", "/v1/policy/publisher-init?platform=windows", None)
        .await;
    let purpose = "dds:policy-publisher-windows";
    api.grant_until(&node_urn, purpose, now() + 20 * 86_400);
    let (_, body) = api.publish("windows", policy("p", 1, 8)).await;
    let w = body["warnings"][1].as_str().unwrap();
    assert!(
        w.contains(&crate::service::utc_date(now() + 20 * 86_400))
            && w.contains(&format!("--subject-urn {node_urn} --purpose {purpose}")),
        "{w}"
    );
    // It cannot last longer than the permission.
    let (_, body) = api.publish("windows", policy("p", 1, 8)).await;
    assert_eq!(body["outcome"], "unchanged");

    api.grant(&node_urn, purpose);
    let (_, body) = api.publish("windows", policy("p", 1, 8)).await;
    assert_eq!(body["warnings"].as_array().unwrap().len(), 1, "{body}");
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn publish_next(api: &Api, document: Value) -> (u16, Value) {
    api.post(
        "/v1/policy/publish",
        json!({ "platform": "windows", "document": document, "auto_version": true }),
    )
    .await
}

#[tokio::test]
async fn auto_version_picks_the_next_number_even_for_two_at_once() {
    let api = Api::new();
    let mut doc = policy("p", 99, 8);
    let (_, body) = publish_next(&api, doc.clone()).await;
    assert_eq!(
        (&body["version"], &body["previous_version"]),
        (&json!(1), &Value::Null)
    );

    doc.as_object_mut().unwrap().remove("version");
    let (_, body) = publish_next(&api, doc.clone()).await;
    assert_eq!(body["version"], 2);

    let (a, b) = tokio::join!(
        publish_next(&api, policy("p", 0, 9)),
        publish_next(&api, policy("p", 0, 10)),
    );
    let mut versions = [a.1["version"].clone(), b.1["version"].clone()];
    versions.sort_by_key(|v| v.as_u64());
    assert_eq!(versions, [json!(3), json!(4)]);
}

#[tokio::test]
async fn software_is_published_and_the_newest_assignment_counts() {
    let api = Api::new();
    let lab = api.enroll_device("lab-1", "Windows 11", &["lab"]).await;
    let (status, body) = api.publish("software", software("1.2-beta")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["policy_id"], "com.example.editor");
    assert_eq!(body["version"], "1.2-beta");
    assert_eq!(body["matching_hostnames"], json!(["lab-1"]));
    assert_eq!(body["warnings"], json!([]));

    // The Linux agent does not install these.
    api.enroll_device("lab-2", "Ubuntu 24.04", &["lab"]).await;
    let (_, body) = api.publish("software", software("1.2-beta")).await;
    assert_eq!(body["outcome"], "unchanged");
    let w = body["warnings"][0].as_str().unwrap();
    assert!(
        w.contains("Linux machines in this scope will not install it"),
        "{w}"
    );

    // Within the same second, in both directions: vendors do roll back.
    for version in ["1.3", "1.2"] {
        let (_, body) = api.publish("software", software(version)).await;
        assert_eq!(
            (&body["version"], &body["outcome"]),
            (&json!(version), &json!("published"))
        );
        let served = api.svc.lock().await.list_applicable_software(&lab).unwrap();
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].document.version, version);
    }
    let (_, body) = api
        .get("/v1/policy/current?platform=software&policy_id=com.example.editor")
        .await;
    assert_eq!(
        (&body["found"], &body["version"]),
        (&json!(true), &json!("1.2"))
    );

    // Both agents would install a Disabled one, so they must not get it.
    let mut off = software("1.2");
    off["enforcement"] = json!("Disabled");
    let (_, body) = api.publish("software", off).await;
    assert_eq!(body["outcome"], "published");
    let w = body["warnings"][0].as_str().unwrap();
    assert!(
        w.contains("will not install it") && w.contains("1.8.4 or older"),
        "{w}"
    );
    let served = api.svc.lock().await.list_applicable_software(&lab).unwrap();
    assert_eq!(served, []);

    let mut bad = software("2");
    bad["publisher_identity"] = json!({ "AppleDeveloperId": { "team_id": "short" } });
    assert_error(api.publish("software", bad).await, 400, "invalid_request");
    let m = assert_error(
        api.post(
            "/v1/policy/publish",
            json!({ "platform": "software", "document": software("2"), "auto_version": true }),
        )
        .await,
        400,
        "invalid_request",
    );
    assert!(m.contains("vendor's version number"), "{m}");
}

#[tokio::test]
async fn macos_account_groups_reach_the_machine() {
    let api = Api::new();
    // The tag every joined machine has, which the shipped example names.
    let mac = api
        .enroll_device("mac-1", "macOS", &["auto-provisioned"])
        .await;
    let mut doc = example("macos");
    doc["macos"]["local_accounts"][0]["groups"] = json!(["staff", "com.apple.access_ssh"]);
    let (status, body) = api.publish("macos", doc).await;
    assert_eq!(status, 200, "{body}");
    let served = api
        .svc
        .lock()
        .await
        .list_applicable_macos_policies(&mac)
        .unwrap();
    assert_eq!(
        served[0].document.macos.as_ref().unwrap().local_accounts[0].groups,
        ["staff", "com.apple.access_ssh"]
    );
}

/// The console extends a policy with one more person or machine by
/// reading it, adding to it and publishing it again. Both machines then
/// have to get the merged document.
#[tokio::test]
async fn an_edited_policy_reaches_the_machines_of_both_revisions() {
    let api = Api::new();
    let one = api.enroll_device("pc-1", "Windows 11", &[]).await;
    let two = api.enroll_device("pc-2", "Windows 11", &[]).await;
    let mut doc = policy("p", 1, 8);
    doc["scope"]["identity_urns"] = json!([one]);
    api.publish("windows", doc).await;

    let (_, current) = api
        .get("/v1/policy/current?platform=windows&policy_id=p")
        .await;
    let mut doc = current["document"].clone();
    doc["scope"]["identity_urns"]
        .as_array_mut()
        .unwrap()
        .push(json!(two));
    let (_, body) = publish_next(&api, doc).await;
    assert_eq!(
        (&body["version"], &body["matching_devices"]),
        (&json!(2), &json!(2))
    );
    let svc = api.svc.lock().await;
    for urn in [&one, &two] {
        let served = svc.list_applicable_windows_policies(urn).unwrap();
        assert_eq!((served.len(), served[0].document.version), (1, 2));
    }
}

/// `provision` asks before a machine gets a new ID when policies name the
/// old one. It reads them from these two lists.
#[tokio::test]
async fn provision_finds_the_policies_that_name_a_machine() {
    use crate::provision::machine::{ApiAddr, Os, policies_naming, testing::FakeMachine};
    for (os, name) in [(Os::Linux, "linux"), (Os::MacOs, "macos")] {
        let api = Api::new();
        let urn = api.enroll_device("pc-1", name, &["lab"]).await;
        for (id, scope) in [
            ("everybody", json!({})),
            ("tag", json!({ "device_tags": ["lab"] })),
            ("machine", json!({ "identity_urns": [urn] })),
        ] {
            let mut doc = example(name);
            doc["policy_id"] = json!(id);
            doc["display_name"] = json!(id);
            doc["scope"] = scope;
            let (status, body) = api.publish(name, doc).await;
            assert_eq!(status, 200, "{body}");
        }
        let mut editor = software("1");
        editor["scope"] = json!({ "identity_urns": [urn] });
        assert_eq!(api.publish("software", editor).await.0, 200);

        let mut m = FakeMachine::default();
        for list in ["policies", "software"] {
            let path = format!("/v1/{name}/{list}");
            let (status, body) = api.get(&format!("{path}?device_urn={urn}")).await;
            m = m.answering(&path, status, &body.to_string());
        }
        let found = policies_naming(&m, os, &ApiAddr::from("unix:/x"), &urn);
        assert_eq!(found.unwrap(), ["\"machine\"", "\"Editor\""]);
    }
}

#[tokio::test]
async fn the_current_policy_can_be_fetched_also_when_it_is_switched_off() {
    let api = Api::new();
    let path = "/v1/policy/current?platform=windows&policy_id=p%2Fpasswords";
    let (status, body) = api.get(path).await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({ "found": false, "platform": "windows", "policy_id": "p/passwords" })
    );

    api.publish("windows", policy("p/passwords", 1, 8)).await;
    let mut off = policy("p/passwords", 2, 9);
    off["enforcement"] = json!("Disabled");
    let (_, published) = api.publish("windows", off.clone()).await;
    let (_, body) = api.get(path).await;
    assert_eq!(body["found"], true);
    assert_eq!(body["version"], 2);
    assert_eq!(body["enforcement"], "Disabled");
    assert_eq!(body["issuer_urn"], published["issuer_urn"]);
    assert!(body["published_at"].as_u64().unwrap() <= now());
    assert_eq!(body["document"]["windows"], off["windows"]);

    assert_error(
        api.get("/v1/policy/current?platform=windows&policy_id=%20")
            .await,
        400,
        "invalid_request",
    );
    assert_error(
        api.get("/v1/policy/current?platform=dos&policy_id=p").await,
        400,
        "invalid_request",
    );
}

#[tokio::test]
async fn a_machine_that_may_not_publish_gets_the_command_that_allows_it() {
    let api = Api::with(Network::Works, false, local_callers(true));
    let node_urn = api.svc.lock().await.node_urn();
    for (platform, purpose) in [
        ("windows", "dds:policy-publisher-windows"),
        ("macos", "dds:policy-publisher-macos"),
        ("linux", "dds:policy-publisher-linux"),
        ("software", "dds:software-publisher"),
    ] {
        // Even with a broken document: this has to be solved first.
        let answer = api.publish(platform, json!({})).await;
        let command = answer.1["grant_command"].as_str().unwrap().to_string();
        assert!(
            command.ends_with(&format!(
                "vouch --subject-urn {node_urn} --purpose {purpose}"
            )),
            "{command}"
        );
        #[cfg(not(windows))]
        assert!(command.starts_with("sudo dds-fido2 vouch"), "{command}");
        let m = assert_error(answer, 403, "publisher_not_authorized");
        assert!(
            m.contains(&command)
                && m.contains(&format!("dds policy publisher-init --platform {platform}")),
            "{m}"
        );

        let (_, body) = api
            .get(&format!("/v1/policy/publisher-status?platform={platform}"))
            .await;
        assert_eq!(
            (&body["can_publish"], &body["purpose"]),
            (&json!(false), &json!(purpose))
        );
        assert_eq!(body["grant_command"], command);
    }

    let (status, body) = api
        .request("POST", "/v1/policy/publisher-init?platform=linux", None)
        .await;
    assert_eq!((status, &body["already_authorized"]), (200, &json!(false)));
    assert_eq!(body["node_urn"], node_urn);
    let sent = api.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(body["attestation_jti"], sent[0].payload.jti);
}

#[tokio::test]
async fn publisher_init_has_nothing_to_do_on_an_authorised_machine() {
    let api = Api::new();
    let (status, body) = api
        .request("POST", "/v1/policy/publisher-init?platform=software", None)
        .await;
    assert_eq!((status, &body["already_authorized"]), (200, &json!(true)));
    assert_eq!(body["attestation_jti"], "");
    assert!(api.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn network_trouble_is_told_apart() {
    for (network, status, code, says) in [
        (
            Network::Fails,
            500,
            "publish_failed",
            "Check the DDS node's log",
        ),
        (
            Network::DropsRequests,
            500,
            "publish_failed",
            "Check the DDS node's log",
        ),
        (
            Network::NeverAnswers,
            504,
            "publish_timeout",
            "dds policy current",
        ),
        (
            Network::Stopped,
            503,
            "network_part_down",
            "Restart the DDS node",
        ),
        (
            Network::Absent,
            503,
            "network_part_down",
            "Restart the DDS node",
        ),
    ] {
        let api = Api::with(network, true, local_callers(true));
        let m = assert_error(
            api.publish("windows", policy("p", 1, 8)).await,
            status,
            code,
        );
        assert!(m.contains(says), "{m}");

        let api = Api::with(network, false, local_callers(true));
        let answer = api.request("POST", "/v1/policy/publisher-init", None).await;
        assert_error(answer, status, code);
    }
}

// ---------- the administrator ----------

/// Asking to be another administrator over HTTP: the two refusals an
/// operator can run into on the first machine, and what is published.
#[tokio::test]
async fn another_administrator_is_asked_for_over_http() {
    let api = Api::fresh();
    api.counts.admitted.store(2, Ordering::Relaxed);
    let sam = Key::new("sam").registration("Sam");
    let m = assert_error(
        api.post("/v1/admin/request", sam.clone()).await,
        409,
        "no_admin_yet",
    );
    assert!(m.contains("no administrator of the domain yet"), "{m}");

    std::fs::write(api.dir.path().join(".bootstrap"), "").unwrap();
    let (status, body) = api
        .post("/v1/admin/setup", Key::new("ada").registration("Ada"))
        .await;
    assert_eq!(status, 200, "{body}");
    let m = assert_error(
        api.post("/v1/admin/request", sam).await,
        409,
        "admin_exists",
    );
    assert!(m.contains("another machine"), "{m}");
}

#[tokio::test]
async fn an_administrator_renews_over_http() {
    let api = Api::fresh();
    api.counts.admitted.store(2, Ordering::Relaxed);
    std::fs::write(api.dir.path().join(".bootstrap"), "").unwrap();
    let ada_key = Key::new("ada");
    let (status, body) = api
        .post("/v1/admin/setup", ada_key.registration("Ada"))
        .await;
    assert_eq!(status, 200, "{body}");
    let ada = body["urn"].as_str().unwrap().to_string();

    let without_pin = ada_key.touch(&api, false).await;
    assert_error(
        api.post("/v1/admin/renew", without_pin).await,
        401,
        "pin_required",
    );
    let (status, body) = api
        .post("/v1/admin/renew", ada_key.touch(&api, true).await)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["admin_urn"], &body["peers_reached"]),
        (&json!(ada), &json!(2))
    );
    assert_eq!(body["can_approve_until"], body["registration_expires_at"]);
    assert_eq!(body["approvals_to_repeat"], json!([]));
}

/// The whole first day over HTTP: set up, approve, sign in, offboard,
/// with every refusal an administrator can run into on the way.
#[tokio::test]
async fn an_administrator_sets_up_approves_and_offboards() {
    let api = Api::fresh();
    api.counts.admitted.store(2, Ordering::Relaxed);
    let ada_key = Key::new("ada");
    let setup = ada_key.registration("Ada");
    let m = assert_error(
        api.post("/v1/admin/setup", setup.clone()).await,
        409,
        "setup_not_opened",
    );
    assert!(m.contains("locked on this machine"), "{m}");

    std::fs::write(api.dir.path().join(".bootstrap"), "").unwrap();
    api.svc
        .lock()
        .await
        .set_config_path(api.dir.path().join("missing/dds.toml"));
    let m = assert_error(
        api.post("/v1/admin/setup", setup.clone()).await,
        500,
        "setup_not_saved",
    );
    assert!(m.contains("Nothing was changed"), "{m}");
    assert!(m.contains("missing/dds.toml"), "which file to look at: {m}");
    api.svc
        .lock()
        .await
        .set_config_path(api.dir.path().join("dds.toml"));

    let (status, body) = api.post("/v1/admin/setup", setup).await;
    assert_eq!(status, 200, "{body}");
    let ada = body["urn"].as_str().unwrap().to_string();
    let m = assert_error(
        api.post("/v1/admin/setup", Key::new("eve").registration("Eve"))
            .await,
        409,
        "admin_exists",
    );
    assert!(m.contains("already has an administrator"), "{m}");

    let bob_key = Key::new("bob");
    let bob = api.enroll(&bob_key, "Bob").await;
    let vouch = |key, subject, purpose| Key::decide(key, &api, "vouch", subject, purpose);
    let revoke = |key, subject| Key::decide(key, &api, "revoke-vouch", subject, None);
    let nobody = "urn:vouchsafe:nobody.abc";
    assert_error(
        vouch(&ada_key, nobody, None).await,
        404,
        "subject_not_found",
    );
    assert_error(vouch(&bob_key, &bob, None).await, 403, "not_a_domain_admin");
    let m = assert_error(
        vouch(&ada_key, &bob, Some("dds:sesion")).await,
        400,
        "unknown_purpose",
    );
    assert!(m.contains("Did you mean 'dds:session'?"), "{m}");
    let mut without_pin = ada_key.touch(&api, false).await;
    without_pin["subject_urn"] = json!(bob);
    let m = assert_error(
        api.post("/v1/admin/vouch", without_pin).await,
        401,
        "pin_required",
    );
    assert!(m.contains("PIN"), "{m}");
    let mut stale = ada_key.touch(&api, true).await;
    stale["subject_urn"] = json!(bob);
    stale["challenge_id"] = json!("gone");
    assert_error(
        api.post("/v1/admin/vouch", stale).await,
        401,
        "challenge_expired",
    );
    assert_error(revoke(&ada_key, &bob).await, 409, "nothing_to_revoke");

    let (status, body) = vouch(&ada_key, &bob, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (
            &body["admin_urn"],
            &body["published"],
            &body["peers_reached"]
        ),
        (&json!(ada), &json!(true), &json!(2))
    );
    assert_eq!(bob_key.sign_in(&api).await.0, 200);

    // The same key once more, on purpose, and approved too.
    let mut again = bob_key.registration("Robert");
    again["allow_duplicate"] = json!(true);
    let (_, body) = api.post("/v1/enroll/user", again).await;
    let robert = body["urn"].as_str().unwrap().to_string();
    assert_eq!(vouch(&ada_key, &robert, None).await.0, 200);

    let (status, body) = revoke(&ada_key, &bob).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["peers_reached"], 2);
    assert_eq!(body["same_key_still_approved"][0]["subject_urn"], robert);
    let warning = body["warnings"][0].as_str().unwrap();
    assert!(
        warning.contains("Robert") && warning.contains("still"),
        "{warning}"
    );
    let (_, body) = revoke(&ada_key, &robert).await;
    assert_eq!(body["warnings"], json!([]));
    assert_error(bob_key.sign_in(&api).await, 403, "not_approved");

    // A second administrator who has not been given the right to approve.
    let sam_key = Key::new("sam");
    let sam = api.enroll(&sam_key, "Sam").await;
    assert_eq!(vouch(&ada_key, &sam, Some("dds:admin")).await.0, 200);
    let m = assert_error(
        vouch(&sam_key, &bob, None).await,
        403,
        "approval_right_missing",
    );
    assert!(m.contains("may not grant 'dds:session'"), "{m}");

    std::fs::remove_dir_all(api.dir.path().join("admin_keys")).unwrap();
    let m = assert_error(
        vouch(&ada_key, &bob, None).await,
        409,
        "admin_key_not_on_this_machine",
    );
    assert!(m.contains("the machine where you were set up"), "{m}");
}

// ---------- people and machines ----------

#[tokio::test]
async fn enrolling_reports_how_many_machines_got_it() {
    let api = Api::new();
    api.counts.admitted.store(3, Ordering::Relaxed);
    let (_, body) = api
        .post("/v1/enroll/user", Key::new("bob").registration("Bob"))
        .await;
    assert_eq!(
        (&body["published"], &body["peers_reached"]),
        (&json!(true), &json!(3))
    );
    let (_, body) = api
        .post("/v1/enroll/device", device("pc-1", "Linux", &[]))
        .await;
    assert_eq!(
        (&body["published"], &body["peers_reached"]),
        (&json!(true), &json!(3))
    );

    let api = Api::with(Network::Fails, true, local_callers(true));
    api.counts.admitted.store(3, Ordering::Relaxed);
    let (status, body) = api
        .post("/v1/enroll/user", Key::new("bob").registration("Bob"))
        .await;
    assert_eq!(status, 200, "registered here even so");
    assert_eq!(
        (&body["published"], &body["peers_reached"]),
        (&json!(false), &json!(0))
    );
}

#[tokio::test]
async fn enrolling_a_known_key_needs_allow_duplicate() {
    let api = Api::new();
    let key = Key::new("bob");
    let urn = api.enroll(&key, "Bob").await;
    let answer = api.post("/v1/enroll/user", key.registration("Bob")).await;
    assert_eq!(answer.1["existing_urn"], urn);
    let m = assert_error(answer, 409, "already_enrolled");
    assert!(m.contains("already registered as 'Bob'"), "{m}");

    let mut again = key.registration("Robert");
    again["allow_duplicate"] = json!(true);
    assert_eq!(api.post("/v1/enroll/user", again).await.0, 200);

    let mut bad = Key::new("x").registration("X Y");
    bad["label"] = json!("x y");
    assert_error(api.post("/v1/enroll/user", bad).await, 400, "invalid_label");

    let mut broken = Key::new("z").registration("Zed");
    broken["attestation_object_b64"] = json!("AAAA");
    let m = assert_error(
        api.post("/v1/enroll/user", broken).await,
        401,
        "auth_failed",
    );
    assert!(m.contains("could not be registered"), "{m}");
}

#[tokio::test]
async fn enrolled_users_need_no_device_and_mark_admins() {
    let api = Api::new();
    let bob = api.enroll(&Key::new("bob"), "Bob").await;
    let ada = api.enroll(&Key::new("ada"), "Ada").await;
    api.svc
        .lock()
        .await
        .insert_trusted_root_for_test(ada.clone());
    api.approve(&bob);
    for path in ["/v1/enrolled-users", "/v1/enrolled-users?device_urn=urn:x"] {
        let (status, body) = api.get(path).await;
        assert_eq!(status, 200, "{body}");
        let user = |urn: &str| {
            let users = body["users"].as_array().unwrap();
            users
                .iter()
                .find(|u| u["subject_urn"] == urn)
                .unwrap()
                .clone()
        };
        assert_eq!(user(&bob)["is_admin"], false);
        assert_eq!(user(&bob)["vouched"], true);
        assert!(user(&bob)["expires_at"].as_u64().unwrap() > now());
        assert_eq!(user(&ada)["is_admin"], true);
    }
}

#[tokio::test]
async fn only_this_machine_is_marked_as_this_machine() {
    let host = own_hostname().expect("this machine has a name");
    let api = Api::new();
    let mut throwaway = device(&host, "macOS", &["replication-test"]);
    throwaway["device_id"] = json!("repltest-1");
    api.post("/v1/enroll/device", throwaway).await;
    api.enroll_device("some-other-machine", "Linux", &[]).await;
    let marked = |body: &Value| -> Vec<Value> {
        let all = body["devices"].as_array().unwrap();
        all.iter()
            .filter(|d| d["is_self"] == true)
            .map(|d| d["device_urn"].clone())
            .collect()
    };
    assert_eq!(marked(&api.get("/v1/devices").await.1), [""; 0]);

    let own = api.enroll_device(&host, "macOS", &["joined-node"]).await;
    let (status, body) = api.get("/v1/devices").await;
    assert_eq!((status, marked(&body)), (200, vec![json!(own)]));
}

#[test]
fn hostnames_are_compared_the_way_the_scripts_send_them() {
    let same = |own: &str, sent: &str| {
        let req: EnrollDeviceRequestJson = serde_json::from_value(device(sent, "x", &[])).unwrap();
        describes_this_machine(&req, Some(own))
    };
    assert!(same("lab-1.corp.example", "LAB-1"));
    assert!(
        same("reception-desktop-04", "RECEPTION-DESKT"),
        "COMPUTERNAME"
    );
    assert!(!same("lab-10", "lab-1"));
    assert!(!same("lab-1", "lab-2"));
}

#[tokio::test]
async fn an_agents_report_identifies_a_machine_enrolled_by_an_older_version() {
    let api = Api::new();
    let urn = api.enroll_device("some-other-name", "Linux", &[]).await;
    let report = json!({
        "device_urn": urn, "target_id": "p", "version": "1", "status": "ok",
        "directives": [], "error": null, "applied_at": now(), "kind": "policy",
    });
    assert_eq!(api.post("/v1/linux/applied", report).await.0, 202);
    let (_, body) = api.get("/v1/devices").await;
    assert_eq!(body["devices"][0]["is_self"], true);
}

#[tokio::test]
async fn signing_in_without_approval_is_not_a_key_problem() {
    let api = Api::new();
    let key = Key::new("bob");
    let urn = api.enroll(&key, "Bob").await;
    let m = assert_error(key.sign_in(&api).await, 403, "not_approved");
    assert!(m.contains("administrator"), "{m}");

    // A key that does not verify learns nothing about the approval.
    let m = assert_error(Key::new("bob").sign_in(&api).await, 401, "auth_failed");
    assert!(!m.contains("approv"), "{m}");

    api.approve(&urn);
    let (status, body) = key.sign_in(&api).await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn windows_and_linux_accounts_explain_why_there_is_none() {
    let api = Api::new();
    let pc = api.enroll_device("pc-1", "Windows 11", &[]).await;
    let key = Key::new("bob");
    let bob = api.enroll(&key, "Bob").await;
    api.approve(&bob);
    let (_, session) = key.sign_in(&api).await;
    let claim = json!({
        "device_urn": pc, "session_token_cbor_b64": session["token_cbor_b64"],
    });
    let m = assert_error(
        api.post("/v1/windows/claim-account", claim.clone()).await,
        403,
        "no_account_policy",
    );
    assert!(m.contains("no Windows account is set up for you"), "{m}");

    let account = |id: &str, name: &str| {
        json!({
            "policy_id": id, "display_name": id, "version": 1, "scope": {}, "settings": [],
            "enforcement": "Enforce",
            "windows": { "local_accounts": [
                { "username": name, "action": "Create", "claim_subject_urn": bob },
            ]},
        })
    };
    api.publish("windows", account("a", "bob")).await;
    let (status, body) = api.post("/v1/windows/claim-account", claim.clone()).await;
    assert_eq!((status, &body["username"]), (200, &json!("bob")));
    api.publish("windows", account("b", "robert")).await;
    let m = assert_error(
        api.post("/v1/windows/claim-account", claim).await,
        409,
        "account_policy_conflict",
    );
    assert!(m.contains("keep only one"), "{m}");

    let linux = json!({
        "device_urn": pc, "session_token_cbor_b64": session["token_cbor_b64"],
        "username": "bob",
    });
    assert_eq!(api.post("/v1/linux/account/authorize", linux).await.0, 403);
    let (status, body) = api
        .get(&format!(
            "/v1/linux/account/login-options?device_urn={pc}&username=bob"
        ))
        .await;
    assert_eq!(status, 200, "{body}");
}

// ---------- the agents ----------

/// What the agents send, from the file their own tests are checked
/// against. A report the node refuses is lost: the agents only log it.
#[tokio::test]
async fn every_report_the_agents_send_is_accepted() {
    let api = Api::new();
    let reports: Value = serde_json::from_str(include_str!(
        "../../../platform/testdata/applied-reports.json"
    ))
    .unwrap();
    for (platform, reports) in reports.as_object().unwrap() {
        let path = format!("/v1/{platform}/applied");
        for report in reports.as_array().unwrap() {
            let (status, body) = api.post(&path, report.clone()).await;
            assert_eq!(status, 202, "{platform} {report}: {body}");
        }
        for status in ["audit", "unsupported", "error"] {
            let mut report = reports[0].clone();
            report["status"] = json!(status);
            let m = assert_error(api.post(&path, report).await, 400, "invalid_request");
            assert!(m.contains(status), "{m}");
        }
    }
}

/// The documents the agents' tests are written against can really be
/// published, and arrive unchanged.
#[tokio::test]
async fn the_agents_test_documents_can_be_published() {
    let api = Api::new();
    for (platform, id, text) in [
        (
            "windows",
            "testdata/windows",
            include_str!("../../../platform/testdata/windows-policy.json"),
        ),
        (
            "macos",
            "testdata/macos",
            include_str!("../../../platform/testdata/macos-policy.json"),
        ),
        (
            "linux",
            "testdata/linux",
            include_str!("../../../platform/testdata/linux-policy.json"),
        ),
        (
            "software",
            "com.example.editor",
            include_str!("../../../platform/testdata/software-assignment.json"),
        ),
    ] {
        let mut document: Value = serde_json::from_str(text).unwrap();
        // The node writes this one.
        document.as_object_mut().unwrap().remove("published_at");
        let (status, body) = api.publish(platform, document.clone()).await;
        assert_eq!(status, 200, "{platform}: {body}");
        let (_, current) = api
            .get(&format!(
                "/v1/policy/current?platform={platform}&policy_id={id}"
            ))
            .await;
        assert_eq!(current["document"], document, "{platform}");
    }
}

// ---------- the rest of the surface ----------

#[tokio::test]
async fn status_warns_and_node_info_and_rotation_answer() {
    let api = Api::new();
    api.svc
        .lock()
        .await
        .set_admission_expires_at(Some(now() + 86_400));
    let (status, body) = api.get("/v1/status").await;
    assert_eq!(status, 200);
    assert_eq!(body["admission_expires_at"], now() + 86_400);
    let warnings = body["warnings"].to_string();
    assert!(
        warnings.contains("membership in the domain runs out on"),
        "{warnings}"
    );

    let (status, body) = api.get("/v1/node/info").await;
    assert_eq!(
        (status, &body["admin_setup_available"]),
        (200, &json!(false))
    );
    assert_eq!(body["node_urn"], api.svc.lock().await.node_urn());

    assert_eq!(api.request("POST", "/v1/pq/rotate", None).await.0, 200);
    let bare = router(
        api.svc.clone(),
        NodeInfo {
            peer_id: "x".into(),
            peer_seen: Arc::default(),
            bootstrap_empty: true,
            peer_counts: None,
        },
        local_callers(true),
        None,
        None,
        None,
        None,
        None,
    );
    let req = axum::http::Request::post("/v1/pq/rotate")
        .body(Body::empty())
        .unwrap();
    let m = assert_error(
        answer(bare.oneshot(req).await.unwrap()).await,
        503,
        "network_part_down",
    );
    assert!(m.contains("Restart the DDS node"), "{m}");
}

#[tokio::test]
async fn admin_roots_say_when_they_expire() {
    let api = Api::new();
    let ada = api.enroll(&Key::new("ada"), "Ada").await;
    api.svc
        .lock()
        .await
        .insert_trusted_root_for_test(ada.clone());
    let (_, body) = api.get("/v1/admin/roots").await;
    let roots = body["roots"].as_array().unwrap();
    let root = |urn: &str| roots.iter().find(|r| r["urn"] == urn).unwrap();
    assert!(root(&ada)["expires_at"].as_u64().unwrap() > now());
    assert_eq!(root(&api.admin.id.to_urn())["expires_at"], Value::Null);
}

#[tokio::test]
async fn the_audit_log_is_read_in_pages_and_written_whatever_the_setting() {
    let api = Api::new();
    {
        let mut svc = api.svc.lock().await;
        for i in 0..5u8 {
            svc.emit_local_audit("attest", vec![i], None);
        }
    }
    let (_, body) = api.get("/v1/audit/entries?limit=2").await;
    assert_eq!(
        (&body["total"], &body["chain_length"]),
        (&json!(2), &json!(5))
    );
    assert_eq!(body["audit_log_enabled"], true);
    assert_eq!(
        body["entries"][0]["token_cbor_b64"],
        b64_encode(&[4]),
        "newest first"
    );

    let (mut after, mut read) = (String::new(), 0);
    loop {
        let (_, body) = api
            .get(&format!("/v1/audit/entries?after={after}&limit=2"))
            .await;
        let entries = body["entries"].as_array().unwrap();
        let Some(last) = entries.last() else { break };
        assert_eq!(entries[0]["prev_hash_hex"], after, "nothing skipped");
        after = last["chain_hash_hex"].as_str().unwrap().to_string();
        read += entries.len();
    }
    assert_eq!(read, 5);

    let m = assert_error(
        api.get("/v1/audit/entries?limit=5001").await,
        400,
        "invalid_request",
    );
    assert!(m.contains("at most 5000"), "{m}");

    api.svc.lock().await.set_audit_log_enabled(false);
    api.svc
        .lock()
        .await
        .emit_local_audit("attest", vec![5], None);
    let (_, body) = api.get("/v1/audit/entries").await;
    assert_eq!(body["audit_log_enabled"], false);
    assert_eq!(body["chain_length"], 6, "`dds audit list` says so");
}

#[tokio::test]
async fn a_device_can_be_moved_to_another_account_on_purpose() {
    let api = Api::new();
    let bind = |uid: u32, replace: bool| {
        let mut body = json!({ "device_urn": "urn:vouchsafe:pc.abc", "uid": uid });
        if replace {
            body["replace"] = json!(true);
        }
        api.post("/v1/admin/device-binding", body)
    };
    assert_eq!(bind(501, false).await.1["outcome"], "established");
    assert_eq!(bind(501, true).await.1["outcome"], "unchanged");
    let m = assert_error(bind(502, false).await, 409, "device_already_bound");
    assert!(
        m.contains("assigned to uid 501")
            && m.contains("uid 502")
            && m.contains("\"replace\": true"),
        "{m}"
    );
    assert_eq!(bind(502, true).await.1["outcome"], "replaced");
    assert_eq!(bind(502, false).await.1["outcome"], "unchanged");
    let m = assert_error(
        api.post(
            "/v1/admin/device-binding",
            json!({ "device_urn": "urn:x", "uid": 1, "sid": "S-1" }),
        )
        .await,
        400,
        "invalid_request",
    );
    assert!(m.contains("either uid"), "{m}");
}

#[tokio::test]
async fn an_agent_without_permission_is_told_how_to_get_it() {
    let policy = AdminPolicy {
        strict_device_binding: true,
        ..local_callers(false)
    };
    let api = Api::with(Network::Works, true, policy);
    let m = assert_error(
        api.get("/v1/linux/policies?device_urn=urn:x").await,
        403,
        "not_authorized",
    );
    assert!(m.contains("socket or named pipe"), "{m}");
    let HttpError { message, .. } = HttpError::not_this_devices_agent();
    assert!(message.contains("dds platform bind-device"), "{message}");
}

/// The body type of everything the API can publish has a gate in the
/// network task; a new kind must not slip past it.
#[test]
fn every_platform_has_its_own_permission() {
    use crate::service::PolicyPlatform;
    let purposes: BTreeSet<_> = PolicyPlatform::ALL.iter().map(|p| p.purpose()).collect();
    assert_eq!(purposes.len(), PolicyPlatform::ALL.len());
    for p in PolicyPlatform::ALL {
        assert_eq!(PolicyPlatform::parse(&p.as_str().to_uppercase()), Some(p));
        assert_eq!(PolicyPlatform::for_purpose(p.purpose()), Some(p));
    }
    assert_eq!(
        dds_domain::SoftwareAssignment::BODY_TYPE,
        dds_domain::body_types::SOFTWARE_ASSIGNMENT
    );
}
