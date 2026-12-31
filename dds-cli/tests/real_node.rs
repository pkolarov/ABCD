//! Runs the `dds` binary against a real node: the main journeys of an
//! administrator, in order. `cli_mock_node.rs` covers what a real node cannot
//! easily be made to answer; what it is made to answer is checked here.
//!
//! The node runs in this process, put together from the library like in
//! `dds-node run`, so that a test run of this package alone always uses the
//! current code. It listens on this machine only and finds no other nodes.

use base64::Engine as _;
use dds_domain::fido2::{build_assertion_auth_data, build_packed_self_attestation};
use dds_node::config::{ApiAuthConfig, NodeConfig};
use dds_node::device_binding::DeviceBindingStore;
use dds_node::http::{self, AdminPolicy, NodeInfo};
use dds_node::node::DdsNode;
use dds_node::service::{AppliedKind, AppliedReport, AppliedStatus, LocalService};
use dds_node::{domain_store, identity_store, p2p_identity};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const RP_ID: &str = "dds.local";

// ------------------------------------------------------------ real node

type Service = Arc<tokio::sync::Mutex<LocalService<dds_store::RedbBackend>>>;

struct RealNode {
    /// For an administrator of this machine.
    url: String,
    /// The same node for everybody else.
    url_without_rights: String,
    service: Service,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Last, because Windows deletes only files that nobody has open.
    dir: tempfile::TempDir,
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl RealNode {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();

        // What `dds-node init-domain` and `provision` leave on the disk.
        let domain_key = dds_domain::DomainKey::generate("acme", &mut rand::rngs::OsRng);
        let domain = domain_key.domain();
        let p2p = p2p_identity::load_or_create(&data.join("p2p_key.bin")).unwrap();
        let cert = domain_key.issue_admission(p2p.public().to_peer_id().to_string(), now(), None);
        domain_store::save_admission_cert(&data.join("admission.cbor"), &cert).unwrap();
        let config_path = dir.path().join("dds.toml");
        let url = if cfg!(unix) {
            format!("unix:{}", dir.path().join("dds.sock").display())
        } else {
            format!("http://127.0.0.1:{}", free_port())
        };
        let config = format!(
            "org_hash = \"acme\"\ndata_dir = {data:?}\ntrusted_roots = []\n\n\
             [network]\nlisten_addr = \"/ip4/127.0.0.1/tcp/0\"\nbootstrap_peers = []\n\
             mdns_enabled = false\napi_addr = {:?}\n\n\
             [network.api_auth]\ntrust_loopback_tcp_admin = {}\n\n\
             [domain]\nname = \"acme\"\nid = \"{}\"\npubkey = \"{}\"\naudit_log_enabled = true\n",
            url.trim_start_matches("http://"),
            cfg!(not(unix)),
            domain.id,
            hex::encode(domain.pubkey),
        );
        std::fs::write(&config_path, config).unwrap();
        // The operator opens the setup of the first admin.
        std::fs::write(data.join(".bootstrap"), "").unwrap();

        let port = free_port();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (started, service) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(run(config_path, port, started, stopped));
        });
        let service = service
            .recv_timeout(Duration::from_secs(60))
            .expect("the node starts");
        let node = Self {
            url,
            url_without_rights: format!("http://127.0.0.1:{port}"),
            service,
            stop: Some(stop),
            thread: Some(thread),
            dir,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        for url in [&node.url, &node.url_without_rights] {
            while dds_at(url, &["debug", "ping"]).code != Some(0) {
                assert!(Instant::now() < deadline, "no answer at {url}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        node
    }

    fn dds(&self, args: &[&str]) -> Ran {
        dds_at(&self.url, args)
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    fn file(&self, name: &str, content: &Value) -> String {
        std::fs::write(self.dir.path().join(name), content.to_string()).unwrap();
        self.path(name)
    }

    /// Reports of a policy agent, the quickest way to fill the audit log.
    fn record(&self, reports: usize) {
        let mut service = self.service.blocking_lock();
        for i in 0..reports {
            let failed = i % 10 == 0;
            let report = AppliedReport {
                device_urn: "urn:vouchsafe:pc.x".into(),
                target_id: format!("p{i}"),
                version: "1".into(),
                status: match failed {
                    true => AppliedStatus::Failed,
                    false => AppliedStatus::Ok,
                },
                kind: Some(AppliedKind::Policy),
                directives: Vec::new(),
                error: failed.then(|| "access denied\nat line 1".to_string()),
                applied_at: now(),
            };
            service.record_applied(&report).unwrap();
        }
    }
}

impl Drop for RealNode {
    fn drop(&mut self) {
        let _ = self.stop.take().map(|s| s.send(()));
        let ended = self.thread.take().map(|t| t.join());
        if !std::thread::panicking() {
            assert!(matches!(ended, Some(Ok(()))), "the node failed");
        }
    }
}

/// The parts of `dds-node run`, and a second listener that gives no rights.
async fn run(
    config_path: PathBuf,
    port: u16,
    started: std::sync::mpsc::Sender<Service>,
    stopped: tokio::sync::oneshot::Receiver<()>,
) {
    let config = NodeConfig::from_file(&config_path).unwrap();
    let p2p = p2p_identity::load_or_create(&config.p2p_key_path()).unwrap();
    let mut node = DdsNode::init(config.clone(), p2p).unwrap();
    node.start().unwrap();
    let identity_path = config.identity_key_path();
    let identity = || identity_store::load_or_create(&identity_path, "dds-node").unwrap();
    let for_service = identity();
    node.set_node_identity(identity());
    let mut service = LocalService::new(
        for_service,
        Arc::clone(&node.trust_graph),
        Default::default(),
        node.store.clone(),
    );
    service.set_data_dir(config.data_dir.clone());
    service.set_config_path(config_path);
    service.set_audit_log_enabled(config.domain.audit_log_enabled);
    let service = Arc::new(tokio::sync::Mutex::new(service));
    let bindings = DeviceBindingStore::default_path(&config.data_dir);
    let bindings = Arc::new(DeviceBindingStore::load_or_empty(bindings).unwrap());

    let mut listeners = tokio::task::JoinSet::new();
    for (address, auth) in [
        (
            config.network.api_addr.clone(),
            config.network.api_auth.clone(),
        ),
        (format!("127.0.0.1:{port}"), ApiAuthConfig::default()),
    ] {
        let info = NodeInfo {
            peer_id: node.peer_id.to_string(),
            peer_seen: node.peer_seen_handle(),
            bootstrap_empty: true,
            peer_counts: Some(node.peer_counts_handle()),
        };
        let (service, bindings) = (service.clone(), bindings.clone());
        let rotate = node.manual_rotate.clone();
        let (publish, probe) = (node.publish_sender(), node.probe_sender());
        listeners.spawn(async move {
            http::serve(
                &address,
                service,
                info,
                AdminPolicy::from_config(&auth),
                None,
                Some(bindings),
                Some(rotate),
                Some(publish),
                Some(probe),
            )
            .await
            .map_err(|e| e.to_string())
        });
    }
    started.send(service).unwrap();
    tokio::select! {
        ended = node.run() => panic!("the node ended: {ended:?}"),
        ended = listeners.join_next() => panic!("its API ended: {ended:?}"),
        _ = stopped => {}
    }
}

// ------------------------------------------------------------------ dds

#[derive(Debug)]
struct Ran {
    code: Option<i32>,
    out: String,
    err: String,
}

fn dds_at(url: &str, args: &[&str]) -> Ran {
    let o = Command::new(env!("CARGO_BIN_EXE_dds"))
        .args([&["--node-url", url, "--timeout", "60"], args].concat())
        .env_remove("DDS_NODE_URL")
        .env_remove("DDS_NODE_PUBKEY")
        .output()
        .unwrap();
    Ran {
        code: o.status.code(),
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

impl Ran {
    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(self.code, Some(0), "{self:#?}");
        self
    }

    #[track_caller]
    fn failed(self) -> Self {
        assert_eq!(self.code, Some(1), "{self:#?}");
        assert!(self.out.is_empty(), "{self:#?}");
        assert!(self.err.starts_with("Error: "), "{self:#?}");
        self
    }

    #[track_caller]
    fn says(self, texts: &[&str]) -> Self {
        for t in texts {
            assert!(
                self.out.contains(t) || self.err.contains(t),
                "missing {t:?}\n{}\n{}",
                self.out,
                self.err
            );
        }
        self
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {self:#?}"))
    }

    /// The value behind `label` in the output.
    #[track_caller]
    fn value(&self, label: &str) -> String {
        let line = self.out.lines().find_map(|l| l.trim().strip_prefix(label));
        line.unwrap_or_else(|| panic!("no {label:?} in {self:#?}"))
            .trim()
            .to_string()
    }
}

// --------------------------------------------------- software security key

struct SecurityKey {
    signing: SigningKey,
    id: Vec<u8>,
    uses: u32,
}

/// Standard base64, as the raw FIDO2 options of `dds` take it.
fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl SecurityKey {
    fn new() -> Self {
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let id = signing.verifying_key().as_bytes()[..16].to_vec();
        Self {
            signing,
            id,
            uses: 0,
        }
    }

    fn credential_id(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.id)
    }

    /// Challenge id and client data for a new challenge of the node.
    fn challenge(node: &RealNode, from: &[&str], kind: &str) -> (String, String) {
        let c = node.dds(from).ok();
        let client_data = json!({"type": kind, "challenge": c.value("challenge_b64url:"),
            "origin": format!("https://{RP_ID}")});
        (c.value("challenge_id:"), client_data.to_string())
    }

    /// `enroll user` or `admin setup`.
    fn register(&self, node: &RealNode, command: &[&str], label: &str) -> Ran {
        let (id, client_data) = Self::challenge(node, &["enroll", "challenge"], "webauthn.create");
        let hash = Sha256::digest(&client_data);
        let attestation =
            build_packed_self_attestation(RP_ID, &self.id, &self.signing, hash.as_slice());
        node.dds(
            &[
                command,
                &["--label", label, "--display-name", label],
                &["--credential-id", &self.credential_id()],
                &["--attestation-object", &b64(&attestation)],
                &["--client-data-hash", &b64(&hash), "--rp-id", RP_ID],
                &["--challenge-id", &id],
                &["--client-data-json", &b64(client_data.as_bytes())],
            ]
            .concat(),
        )
    }

    /// Any command that needs a touch: `admin vouch`, `cp session-assert`, …
    fn touch(&mut self, node: &RealNode, challenge: &[&str], command: &[&str]) -> Ran {
        self.uses += 1;
        let (id, client_data) = Self::challenge(node, challenge, "webauthn.get");
        let hash = Sha256::digest(&client_data);
        let data = build_assertion_auth_data(RP_ID, self.uses);
        let signature = self.signing.sign(&[&data[..], &hash].concat());
        node.dds(
            &[
                command,
                &["--credential-id", &self.credential_id()],
                &["--challenge-id", &id, "--authenticator-data", &b64(&data)],
                &["--client-data-hash", &b64(&hash)],
                &["--client-data-json", &b64(client_data.as_bytes())],
                &["--signature", &b64(&signature.to_bytes())],
            ]
            .concat(),
        )
    }

    fn vouch(&mut self, node: &RealNode, subject: &str, purpose: &str) -> Ran {
        let command = ["admin", "vouch", "--subject-urn", subject];
        let command = [&command[..], &["--purpose", purpose]].concat();
        self.touch(node, &["admin", "challenge"], &command)
    }
}

// ------------------------------------------------------------- journeys

fn status_of(node: &RealNode, name: &str) -> String {
    let list = node.dds(&["cp", "enrolled-users"]).ok();
    let line = list.out.lines().find(|l| l.starts_with(name));
    let line = line.unwrap_or_else(|| panic!("no {name} in {list:#?}"));
    // Columns are separated by at least two spaces, a status has single ones.
    line.split("  ")
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .nth(1)
        .unwrap()
        .to_string()
}

#[test]
fn people_policies_and_devices_from_an_empty_domain_on() {
    let node = RealNode::start();
    node.dds(&["status"]).ok().says(&["Connected peers:  0"]);
    node.dds(&["cp", "enrolled-users"])
        .ok()
        .says(&["Nobody is enrolled yet."]);
    node.dds(&["admin", "list"])
        .ok()
        .says(&["trusts no admin yet"]);

    // The first admin and a person.
    let mut admin = SecurityKey::new();
    let setup = ["admin", "setup"];
    admin.register(&node, &setup, "ann").ok();
    SecurityKey::new()
        .register(&node, &setup, "eve")
        .failed()
        .says(&["already has an admin"]);
    let mut bob = SecurityKey::new();
    let enroll = ["enroll", "user"];
    let bob_urn = bob.register(&node, &enroll, "bob").ok().value("URN:");
    bob.register(&node, &enroll, "bob")
        .failed()
        .says(&["already registered", "(code: already_enrolled)"]);
    assert_eq!(status_of(&node, "ann"), "Admin");
    assert_eq!(status_of(&node, "bob"), "Waiting for approval");
    let sign_in = ["cp", "session-assert"];
    bob.touch(&node, &["cp", "session-challenge"], &sign_in)
        .failed()
        .says(&["(code: not_approved)"]);
    admin.vouch(&node, &bob_urn, "dds:session").ok();
    assert_eq!(status_of(&node, "bob"), "Approved");
    bob.touch(&node, &["cp", "session-challenge"], &sign_in)
        .ok()
        .says(&["Session issued"]);
    bob.vouch(&node, &bob_urn, "dds:session")
        .failed()
        .says(&["(code: not_a_domain_admin)"]);
    admin
        .vouch(&node, "urn:vouchsafe:nobody.x", "dds:session")
        .failed()
        .says(&["(code: subject_not_found)"]);

    // A device.
    let device = [
        "enroll",
        "device",
        "--label",
        "pc1",
        "--device-id",
        "d1",
        "--hostname",
        "pc1.local",
        "--os",
        "linux",
        "--os-version",
        "12",
        "--tag",
        "eng",
    ];
    let pc = node.dds(&device).ok().value("URN:");
    node.dds(&["platform", "devices"]).ok().says(&[
        "Enrolled devices (1)",
        &pc,
        "pc1.local — linux 12",
        "eng",
    ]);

    // The right to publish. The message names both steps, because the second
    // is refused for a node that the domain does not know.
    let policy = |version: u64, shell: &str| {
        json!({"policy_id": "accounts/eng", "display_name": "Engineers", "version": version,
            "scope": {"device_tags": ["eng"], "org_units": [], "identity_urns": []},
            "enforcement": "Enforce", "settings": [], "linux": {"local_users": [
                {"username": "bob", "action": "Create", "full_name": "Bob", "shell": shell}]}})
    };
    let first = node.file("v1.json", &policy(1, "/bin/sh"));
    let publish = |file: &str, more: &[&str]| {
        node.dds(&[&["policy", "publish-linux", "--from-file", file], more].concat())
    };
    let refused = publish(&first, &[]).failed();
    let status = node.dds(&["policy", "publisher-status", "--platform", "linux"]);
    let node_urn = status
        .ok()
        .says(&["Can publish:     NO"])
        .value("Node URN:");
    let step_2 = format!("vouch --subject-urn {node_urn} --purpose dds:policy-publisher-linux");
    let refused = refused.says(&[
        "This node may not publish a Linux policy yet. Nothing was published.",
        "1) ",
        "dds policy publisher-init --platform linux",
        "2) ",
        &step_2,
    ]);
    assert!(refused.err.find("publisher-init") < refused.err.find("--subject-urn"));
    let purpose = "dds:policy-publisher-linux";
    admin
        .vouch(&node, &node_urn, purpose)
        .failed()
        .says(&["(code: subject_not_found)"]);
    node.dds(&["policy", "publisher-init", "--platform", "linux"])
        .ok()
        .says(&[&step_2]);
    admin.vouch(&node, &node_urn, purpose).ok();
    node.dds(&["policy", "publisher-status", "--platform", "linux"])
        .ok()
        .says(&["Can publish:     YES"]);

    // Publish, the same again, a conflict, and a version chosen by the node.
    publish(&first, &[]).ok().says(&[
        "Published Linux policy 'accounts/eng' version 1 (new).",
        "Applies to: devices tagged eng",
        "Matching devices now: 1: pc1.local",
    ]);
    publish(&first, &[]).ok().says(&["Nothing to do"]);
    let second = node.file("v2.json", &policy(1, "/bin/bash"));
    publish(&second, &[]).failed().says(&[
        "Nothing was published",
        "--auto-version",
        "(code: version_not_newer)",
    ]);
    let current = [
        "policy",
        "current",
        "--platform",
        "linux",
        "--policy-id",
        "accounts/eng",
    ];
    node.dds(&current)
        .ok()
        .says(&["Linux policy 'accounts/eng' version 1\n", "Engineers"]);
    publish(&second, &["--auto-version"])
        .ok()
        .says(&["Published Linux policy 'accounts/eng' version 2 (was 1)."]);
    let now_current = node.dds(&[&current[..], &["--json"]].concat()).ok().json();
    assert_eq!(now_current["version"], 2);
    let shell = &now_current["document"]["linux"]["local_users"][0]["shell"];
    assert_eq!(shell, "/bin/bash");
    let mut typo = policy(3, "/bin/sh");
    typo["enforcment"] = json!("Audit");
    let typo = node.file("typo.json", &typo);
    publish(&typo, &[])
        .failed()
        .says(&["enforcment", "Nothing was published"]);
    node.dds(&["platform", "linux", "policies", "--device-urn", &pc])
        .ok()
        .says(&["(1):", "accounts/eng   v2   Enforce", "Engineers"]);
    node.dds(&[
        "policy",
        "current",
        "--platform",
        "linux",
        "--policy-id",
        "x",
    ])
    .ok()
    .says(&["No Linux policy with the id 'x' is published."]);

    // The account the policy agent of the device runs under.
    let bind = |urn: &str, uid: &str, more: &[&str]| {
        let args = ["platform", "bind-device", "--device-urn", urn, "--uid", uid];
        node.dds(&[&args[..], more].concat())
    };
    let bound = bind(&pc, "4000", &[]).ok();
    assert!(bound.err.is_empty(), "{bound:#?}");
    bound.says(&["From now on the account with UID 4000 acts for device"]);
    bind(&pc, "4000", &[]).ok().says(&["Nothing to do"]);
    let taken = bind(&pc, "4001", &[]).failed();
    assert_eq!(
        taken.err,
        "Error: This device is already assigned to uid 4000. Nothing was changed. To move it to \
         this account, add --replace.\n"
    );
    bind(&pc, "4001", &["--replace"])
        .ok()
        .says(&["From now on the account with UID 4001"]);
    bind("urn:vouchsafe:typo.x", "4000", &[])
        .ok()
        .says(&["Warning: no enrolled device has this URN"]);

    // The rest of what an administrator looks at.
    let stats = node.dds(&["stats", "--format", "json"]).ok().json();
    assert_eq!(stats["node"]["connected_peers"], 0);
    assert!(stats["audit"]["chain_length"].as_u64() > Some(8), "{stats}");
    node.dds(&["pq", "rotate"]).ok();
    node.dds(&["admin", "list"])
        .ok()
        .says(&["Admins this node trusts (1)", "ann  -  first admin"]);
    node.dds(&["audit", "verify"])
        .ok()
        .says(&["signatures and links intact"]);
}

#[test]
fn a_log_longer_than_one_answer_is_listed_checked_and_exported_completely() {
    let node = RealNode::start();
    node.dds(&["audit", "list"])
        .ok()
        .says(&["The audit log is empty."]);
    let state = node.path("audit.state");
    let tail = ["audit", "tail", "--state-file", &state];
    // The node sends at most 1000 at once.
    let first = 1100;
    node.record(first);
    let printed = node.dds(&tail).ok();
    assert_eq!(printed.out.lines().count(), first);
    assert!(printed.err.is_empty(), "{}", printed.err);
    assert_eq!(node.dds(&tail).ok().out, "", "nothing is sent twice");
    node.record(3);
    assert_eq!(node.dds(&tail).ok().out.lines().count(), 3);
    let all = first + 3;

    node.dds(&["audit", "verify"])
        .ok()
        .says(&[&format!("OK ({all} entries, signatures and links intact)")]);
    let list = |more: &[&str]| node.dds(&[&["audit", "list"], more].concat()).ok();
    list(&[]).says(&[&format!("Showing the newest 50 of {all} entries.")]);
    let long = list(&["--limit", "1050"]);
    assert_eq!(long.out.lines().count(), 1052);
    // Above what the node allows for one answer.
    let longest = list(&["--limit", "6000"]);
    assert_eq!(longest.out.lines().count(), all + 2);
    longest.says(&[&format!("{all} entries, newest first.")]);

    let out = node.path("export.jsonl");
    node.dds(&["audit", "export", "--out", &out])
        .ok()
        .says(&[&format!("Exported {all} audit entries to")]);
    let mut previous = String::new();
    let text = std::fs::read_to_string(&out).unwrap();
    for line in text.lines() {
        let e: Value = serde_json::from_str(line).unwrap();
        assert_eq!(e["prev_hash"], previous.as_str(), "in order, none missing");
        assert_eq!(e["sig_ok"], true);
        previous = e["chain_hash"].as_str().unwrap().to_string();
    }
    assert_eq!(text.lines().count(), all);

    // One line per event, although the agent's errors have several.
    let failed = ["audit", "export", "--action", "policy.failed", "--format"];
    for format in ["syslog", "cef"] {
        let ran = node.dds(&[&failed[..], &[format]].concat()).ok();
        assert_eq!(ran.out.lines().count(), 111, "{format}");
        assert!(ran.out.contains("access denied\\nat line 1"), "{format}");
        if format == "cef" {
            // The version that `dds --version` prints.
            let header = concat!("CEF:0|Anthropic|DDS|", env!("DDS_VERSION"), "|");
            assert!(ran.out.starts_with(header), "{}", ran.out);
        }
    }
}

#[test]
fn without_rights_every_refusal_says_so() {
    let node = RealNode::start();
    let doc = json!({"policy_id": "x", "version": 1, "linux": {"local_users": []}});
    let doc = node.file("p.json", &doc);
    for args in [
        &["cp", "enrolled-users"][..],
        &["admin", "list"],
        &["audit", "list"],
        &["audit", "tail"],
        &["platform", "devices"],
        &["platform", "bind-device", "--device-urn", "u", "--uid", "0"],
        &["policy", "publish-linux", "--from-file", &doc],
        &["policy", "publisher-init", "--platform", "linux"],
        &["pq", "rotate"],
    ] {
        dds_at(&node.url_without_rights, args)
            .failed()
            .says(&["administrator", "(code: not_authorized)"]);
    }
    // Everybody on the machine may see whether it works.
    dds_at(&node.url_without_rights, &["status"]).ok();
}
