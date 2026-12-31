//! A record in the node's store that this build cannot read, because the
//! row is damaged or was written by a newer version. The policy agents undo
//! whatever is missing from a list the node signs, so the node must never
//! hand out a list it knows to be incomplete.

mod cli_support;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, RwLock};

use base64::Engine as _;
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenKind, TokenPayload, purpose};
use dds_core::trust::TrustGraph;
use dds_domain::{
    DomainDocument, Enforcement, LinuxPolicyDocument, MacOsPolicyDocument, PolicyScope,
    SoftwareAssignment, WindowsPolicyDocument,
};
use dds_node::service::{LocalService, ServiceError};
use dds_store::RedbBackend;
use dds_store::traits::{RevocationStore, TokenStore};
use rand::rngs::OsRng;

use cli_support::{Lab, Node, Running, run, s};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn payload(issuer: &Identity, jti: &str, kind: TokenKind) -> TokenPayload {
    TokenPayload {
        iss: issuer.id.to_urn(),
        iss_key: issuer.public_key.clone(),
        jti: jti.into(),
        sub: issuer.id.to_urn(),
        kind,
        purpose: None,
        vch_iss: None,
        vch_sum: None,
        revokes: None,
        iat: now() - 60,
        exp: Some(now() + 86_400),
        body_type: None,
        body_cbor: None,
    }
}

fn attest(issuer: &Identity, jti: &str) -> Token {
    Token::sign(payload(issuer, jti, TokenKind::Attest), &issuer.signing_key).unwrap()
}

fn document<D: DomainDocument>(issuer: &Identity, jti: &str, doc: &D) -> Token {
    let mut p = payload(issuer, jti, TokenKind::Attest);
    doc.embed(&mut p).unwrap();
    Token::sign(p, &issuer.signing_key).unwrap()
}

fn vouch(issuer: &Identity, target: &Token, purpose: &str, jti: &str) -> Token {
    let mut p = payload(issuer, jti, TokenKind::Vouch);
    p.sub = target.payload.sub.clone();
    p.purpose = Some(purpose.into());
    p.vch_iss = Some(target.payload.iss.clone());
    p.vch_sum = Some(target.payload_hash());
    Token::sign(p, &issuer.signing_key).unwrap()
}

/// The store file of a machine with one policy per system and one package,
/// published by the domain's admin.
fn store_with_policies(path: &Path) -> (Identity, RedbBackend) {
    let admin = Identity::generate("admin", &mut OsRng);
    let mut store = RedbBackend::open(path).unwrap();
    let me = attest(&admin, "attest-admin");
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
    let policy = |id: &str| {
        json(&format!(
            r#"{{"policy_id":"{id}","display_name":"{id}","version":1,"enforcement":"Enforce","scope":{{"device_tags":[],"org_units":[],"identity_urns":[]}},"settings":[]}}"#
        ))
    };
    let win: WindowsPolicyDocument = serde_json::from_value(policy("win")).unwrap();
    let mac: MacOsPolicyDocument = serde_json::from_value(policy("mac")).unwrap();
    let lin: LinuxPolicyDocument = serde_json::from_value(policy("lin")).unwrap();
    let soft = SoftwareAssignment {
        published_at: None,
        package_id: "pkg".into(),
        display_name: "pkg".into(),
        version: "1".into(),
        source: "https://example.org/pkg".into(),
        sha256: "00".repeat(32),
        action: serde_json::from_value(json("\"Install\"")).unwrap(),
        scope: PolicyScope {
            device_tags: vec![],
            org_units: vec![],
            identity_urns: vec![],
        },
        silent: true,
        pre_install_script: None,
        post_install_script: None,
        uninstall_script: None,
        publisher_identity: None,
        enforcement: Enforcement::Enforce,
    };
    for token in [
        document(&admin, "policy-win", &win),
        document(&admin, "policy-mac", &mac),
        document(&admin, "policy-lin", &lin),
        document(&admin, "software-pkg", &soft),
        vouch(&admin, &me, purpose::POLICY_PUBLISHER_WINDOWS, "vouch-win"),
        vouch(&admin, &me, purpose::POLICY_PUBLISHER_MACOS, "vouch-mac"),
        vouch(&admin, &me, purpose::POLICY_PUBLISHER_LINUX, "vouch-lin"),
        vouch(&admin, &me, purpose::SOFTWARE_PUBLISHER, "vouch-soft"),
        me,
    ] {
        store.put_token(&token).unwrap();
    }
    (admin, store)
}

fn service(admin: &Identity, store: RedbBackend) -> LocalService<RedbBackend> {
    LocalService::new(
        Identity::generate("node", &mut OsRng),
        Arc::new(RwLock::new(TrustGraph::new())),
        BTreeSet::from([admin.id.to_urn()]),
        store,
    )
}

/// How many entries each of the four listings has; `None` when refused.
fn lists(svc: &LocalService<RedbBackend>) -> [Option<usize>; 4] {
    let device = "urn:vouchsafe:pc.x";
    [
        svc.list_applicable_windows_policies(device)
            .map(|l| l.len()),
        svc.list_applicable_macos_policies(device).map(|l| l.len()),
        svc.list_applicable_linux_policies(device).map(|l| l.len()),
        svc.list_applicable_software(device).map(|l| l.len()),
    ]
    .map(Result::ok)
}

/// The code and the text of a refused listing.
fn refusal(svc: &LocalService<RedbBackend>) -> (&'static str, u16, String) {
    let error = svc
        .list_applicable_linux_policies("urn:vouchsafe:pc.x")
        .expect_err("refused");
    let ServiceError::Refused(refusal) = error else {
        panic!("{error}");
    };
    let code = refusal.code;
    (code.as_str(), code.http_status(), refusal.message.clone())
}

fn warnings(svc: &LocalService<RedbBackend>) -> Vec<String> {
    svc.status("p", 0, 0, 0)
        .unwrap()
        .warnings
        .into_iter()
        .filter(|w| w.contains("cannot read"))
        .collect()
}

#[test]
fn no_list_is_signed_while_a_stored_record_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, mut store) = store_with_policies(&dir.path().join("directory.redb"));
    let intact = service(&admin, store.clone());
    assert_eq!(lists(&intact), [Some(1); 4]);
    assert_eq!(warnings(&intact), Vec::<String>::new());

    store
        .put_token_bytes("bad\nrow", b"\xff\x00garbage")
        .unwrap();
    store.put_token_bytes("worse", b"").unwrap();
    let svc = service(&admin, store);
    assert_eq!(lists(&svc), [None; 4]);
    let (code, status, message) = refusal(&svc);
    assert_eq!((code, status), ("records_unreadable", 503));
    assert!(
        message.contains("cannot read 2 stored records"),
        "{message}"
    );
    let warnings = warnings(&svc);
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].contains(r"2 records in its own data (bad\x0arow and 1 more)"),
        "{warnings:?}"
    );
    // Everything else is loaded: the other policies are not lost.
    assert_eq!(svc.trust_graph.read().unwrap().attestation_count(), 5);
}

/// After a downgrade the store holds records of a newer format. They stay
/// in the store, so installing the newer version again brings all back.
#[test]
fn a_record_of_a_newer_version_is_kept_and_counts_as_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, mut store) = store_with_policies(&dir.path().join("directory.redb"));
    let now_format = store.get_token("policy-lin").unwrap().to_cbor().unwrap();
    // The version number of the envelope, `"v": 2`.
    let at = now_format
        .windows(3)
        .position(|w| w == b"\x61v\x02")
        .unwrap();
    let mut newer = now_format.clone();
    newer[at + 2] = 9;
    store.put_token_bytes("policy-lin", &newer).unwrap();

    let svc = service(&admin, store.clone());
    assert_eq!(lists(&svc), [None; 4]);
    assert_eq!(svc.unreadable_records(), ["policy-lin"]);

    store.put_token_bytes("policy-lin", &now_format).unwrap();
    assert_eq!(lists(&service(&admin, store)), [Some(1); 4]);
}

/// A row whose bytes still decode but whose signature is broken is as lost
/// as one that does not decode.
#[test]
fn a_record_with_a_broken_signature_counts_as_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, mut store) = store_with_policies(&dir.path().join("directory.redb"));
    let mut bytes = store.get_token("vouch-lin").unwrap().to_cbor().unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    store.put_token_bytes("vouch-lin", &bytes).unwrap();
    assert!(store.get_token("vouch-lin").is_ok());
    let svc = service(&admin, store);
    assert_eq!(lists(&svc), [None; 4]);
    assert_eq!(svc.unreadable_records(), ["vouch-lin"]);
}

/// The record of a revocation is the damaged one: what it took away must
/// not come back, and a damaged record that was revoked is no loss.
#[test]
fn what_was_revoked_stays_revoked_when_the_revocation_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, mut store) = store_with_policies(&dir.path().join("directory.redb"));
    let mut revoke = payload(&admin, "revoke-lin", TokenKind::Revoke);
    revoke.exp = None;
    revoke.revokes = Some("vouch-lin".into());
    let revoke = Token::sign(revoke, &admin.signing_key).unwrap();
    store.put_token(&revoke).unwrap();
    store.revoke("vouch-lin").unwrap();
    let expected = [Some(1), Some(1), Some(0), Some(1)];
    assert_eq!(lists(&service(&admin, store.clone())), expected);

    store.put_token_bytes("revoke-lin", b"\xff").unwrap();
    let svc = service(&admin, store.clone());
    assert!(svc.trust_graph.read().unwrap().is_revoked("vouch-lin"));
    assert_eq!(lists(&svc), [None; 4]);
    // Also after somebody removed the damaged row.
    store.delete_token("revoke-lin").unwrap();
    assert_eq!(lists(&service(&admin, store.clone())), expected);

    store.put_token_bytes("vouch-lin", b"\xff").unwrap();
    assert_eq!(lists(&service(&admin, store)), expected);
}

/// A store that was lost and made anew knows no policy, which is not the
/// same as "no policy applies".
#[test]
fn an_empty_store_gives_no_list() {
    let dir = tempfile::tempdir().unwrap();
    let admin = Identity::generate("admin", &mut OsRng);
    let store = RedbBackend::open(dir.path().join("directory.redb")).unwrap();
    let svc = service(&admin, store);
    assert_eq!(lists(&svc), [None; 4]);
    let (code, status, _) = refusal(&svc);
    assert_eq!((code, status), ("nothing_known_yet", 503));
}

/// Status and body of a GET from the node's local API.
fn get(addr: &str, path: &str) -> (String, String) {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap();
    (status.to_string(), body.to_string())
}

fn api_addr(node: &Node) -> String {
    let config = std::fs::read_to_string(node.config()).unwrap();
    let line = config.lines().find(|l| l.starts_with("api_addr")).unwrap();
    line.split('"').nth(1).unwrap().to_string()
}

/// The program itself, with a damaged row in its store file: what the
/// policy agent and a person get, and the way out for a machine that no
/// other one can help.
#[test]
fn the_node_refuses_lists_and_says_how_to_go_on() {
    let lab = Lab::new();
    let domain = lab.domain("domain", "acme.com", "");
    let node = lab.node("a", &lab.bundle(&domain, ""));
    let store_file = node.data().join("directory.redb");
    let (admin, mut store) = store_with_policies(&store_file);
    store.put_token_bytes("damaged-1", b"\xff").unwrap();
    drop(store);
    let admin = admin.id.to_urn();
    node.edit_config(|c| {
        c.lines()
            .map(|l| match l.starts_with("trusted_roots") {
                true => format!("trusted_roots = [\"{admin}\"]"),
                false => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
            .replace(
                "strict_device_binding = true",
                "strict_device_binding = false",
            )
    });
    let addr = api_addr(&node);
    let list = "/v1/linux/policies?device_urn=urn:vouchsafe:pc.x";

    let mut running = Running::start(&node, &[]);
    running.wait_for_api(&addr);
    let (status, body) = get(&addr, list);
    assert_eq!(status, "503", "{body}");
    assert!(body.contains("records_unreadable"), "{body}");
    let (_, body) = get(&addr, "/v1/status");
    assert!(
        body.contains("cannot read 1 record in its own data (damaged-1)"),
        "{body}"
    );
    let command = format!(
        "dds-node drop-unreadable-records --data-dir {}",
        s(&node.data())
    );
    // In JSON a backslash of a Windows path is written twice.
    let in_json = command.replace('\\', "\\\\");
    assert!(body.contains(&in_json), "{body}");
    let data_dir = node.data();
    let args = ["drop-unreadable-records", "--data-dir", s(&data_dir)];
    let busy = run(&args).error(1);
    assert_eq!(busy, "DDS is running on this machine. Stop it first.");
    let said = running.stop().stdout;
    let named = |l: &&str| l.contains("a stored record cannot be read") && l.contains("damaged-1");
    assert_eq!(said.lines().filter(named).count(), 1, "{said}");
    assert!(
        said.contains("some stored records cannot be read"),
        "{said}"
    );

    // Listed first, removed only with --yes.
    let listed = run(&args).ok().stdout;
    assert!(
        listed.contains("damaged-1") && listed.contains("Nothing was changed"),
        "{listed}"
    );
    let removed = run(&[&args[..], &["--yes"]].concat()).ok().stdout;
    assert!(removed.contains("Removed. Start DDS again."), "{removed}");
    let none = run(&args).ok().stdout;
    assert!(none.starts_with("Every record in "), "{none}");

    let mut running = Running::start(&node, &[]);
    running.wait_for_api(&addr);
    let (status, body) = get(&addr, list);
    assert_eq!(status, "200", "{body}");
    let envelope: serde_json::Value = serde_json::from_str(&body).unwrap();
    let signed = base64::engine::general_purpose::STANDARD
        .decode(envelope["payload_b64"].as_str().unwrap())
        .unwrap();
    let signed = String::from_utf8(signed).unwrap();
    assert!(signed.contains("policy-lin"), "{signed}");
}

/// With a store it cannot read the node does not start at all.
#[test]
fn the_node_does_not_start_with_a_store_it_cannot_read() {
    let lab = Lab::new();
    let domain = lab.domain("domain", "acme.com", "");
    let node = lab.node("a", &lab.bundle(&domain, ""));
    let store_file = node.data().join("directory.redb");
    drop(store_with_policies(&store_file));
    let intact = std::fs::read(&store_file).unwrap();
    let mut damaged_pages = intact.clone();
    damaged_pages[4096..].fill(0x5a);
    for content in [vec![0x5a; 64 * 1024], damaged_pages] {
        std::fs::write(&store_file, content).unwrap();
        let ran = node.run_to_end(&[]);
        let error = ran.error(1);
        assert!(
            error.starts_with(&format!(
                "Cannot read the node's data in {}: ",
                s(&store_file)
            )),
            "{error}"
        );
        assert!(
            error.contains("DDS does not start, so that the policies"),
            "{error}"
        );
        assert!(!ran.stderr.contains("panicked"), "{}", ran.stderr);
    }
    let data_dir = node.data();
    let args = ["drop-unreadable-records", "--data-dir", s(&data_dir)];
    let error = run(&args).error(1);
    assert!(
        error.starts_with(&format!("Cannot read {}: ", s(&store_file))),
        "{error}"
    );
}
