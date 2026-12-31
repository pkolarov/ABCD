//! Runs `dds-fido2` against a stand-in for dds-node. Every case ends before
//! the security key is used, so no key is needed and one that happens to be
//! plugged in is not touched.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

struct MockNode {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

/// Answers every request with `status` and `body`, until the test ends.
fn mock(status: u16, body: &'static str) -> MockNode {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut head = Vec::new();
            let mut byte = [0u8];
            while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let first = head.lines().next().unwrap_or_default();
            log.lock()
                .unwrap()
                .push(first.trim_end_matches(" HTTP/1.1").to_string());
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    MockNode { url, requests }
}

fn dds_fido2(store: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dds-fido2"));
    c.env_remove("DDS_NODE_URL")
        .arg("--credential-store")
        .arg(store)
        .args(args);
    c
}

fn save_admins(path: &Path, labels: &[&str]) {
    let text: String = labels
        .iter()
        .map(|l| {
            format!("[[admin]]\nlabel = \"{l}\"\ncredential_id = \"Q1JFRA\"\ncreated_at = 1\n")
        })
        .collect();
    std::fs::write(path, text).unwrap();
}

#[track_caller]
fn assert_fails(out: &Output, texts: &[&str]) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.starts_with("Error: "), "{err}");
    for t in texts {
        assert!(err.contains(t), "missing {t:?} in {err}");
    }
}

const VOUCH: [&str; 5] = [
    "vouch",
    "--subject-urn",
    "urn:x",
    "--purpose",
    "dds:session",
];

/// The node accepts the first admin only once. A name that is taken must be
/// found before that, not when the result is saved.
#[test]
fn a_taken_admin_name_is_refused_before_the_node_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("admins.toml");
    save_admins(&store, &["ann"]);
    let node = mock(200, "{}");
    let args = ["--node-url", &node.url, "admin-setup", "--label", "ann"];
    let out = dds_fido2(&store, &args).output().unwrap();
    assert_fails(
        &out,
        &["'ann' is already saved", "Choose another name", "--force"],
    );
    assert_eq!(*node.requests.lock().unwrap(), [] as [String; 0]);
}

#[test]
fn a_closed_admin_setup_says_how_to_add_an_admin() {
    let dir = tempfile::tempdir().unwrap();
    let node = mock(
        200,
        r#"{"node_urn":"u","node_pubkey_b64":"","peer_id":"p","admin_setup_available":false}"#,
    );
    let out = dds_fido2(
        &dir.path().join("a.toml"),
        &["--node-url", &node.url, "admin-setup"],
    )
    .output()
    .unwrap();
    assert_fails(
        &out,
        &[
            "already has an admin",
            "Make THIS machine able to approve things",
            "sudo dds-enroll-admin",
        ],
    );
    assert_eq!(*node.requests.lock().unwrap(), ["GET /v1/node/info"]);
}

/// `http_proxy` is often set for a whole company, and the proxy would see
/// what is sent to the node of this machine.
#[test]
fn a_proxy_is_not_used_for_this_machine() {
    let dir = tempfile::tempdir().unwrap();
    let body =
        r#"{"node_urn":"u","node_pubkey_b64":"","peer_id":"p","admin_setup_available":false}"#;
    let (node, proxy) = (mock(200, body), mock(502, "{}"));
    let args = ["--node-url", &node.url, "admin-setup"];
    let mut c = dds_fido2(&dir.path().join("a.toml"), &args);
    for name in ["http_proxy", "HTTP_PROXY", "ALL_PROXY"] {
        c.env(name, &proxy.url);
    }
    c.env_remove("no_proxy").env_remove("NO_PROXY");
    assert_fails(&c.output().unwrap(), &["already has an admin"]);
    assert!(proxy.requests.lock().unwrap().is_empty());
}

#[test]
fn a_node_that_is_down_is_reported_before_anybody_touches_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a.toml");
    save_admins(&store, &["ann"]);
    for args in [
        &["new-user", "--label", "bob", "--display-name", "Bob"][..],
        &["admin-setup", "--label", "jane"],
        &VOUCH,
        &["revoke-vouch", "--subject-urn", "urn:x"],
        &["renew-admin"],
    ] {
        // The option also works behind the command, where the wizards put it.
        let out = dds_fido2(&store, args)
            .args(["--node-url", "http://127.0.0.1:1"])
            .output()
            .unwrap();
        assert_fails(
            &out,
            &[
                "The DDS node is not running",
                "http://127.0.0.1:1",
                if cfg!(windows) {
                    "Get-Service DdsNode"
                } else {
                    "dds-status"
                },
            ],
        );
    }
}

#[test]
fn dds_node_url_is_used() {
    let dir = tempfile::tempdir().unwrap();
    let node = mock(403, r#"{"error":"not_authorized"}"#);
    let args = ["new-user", "--label", "bob", "--display-name", "Bob"];
    let out = dds_fido2(&dir.path().join("a.toml"), &args)
        .env("DDS_NODE_URL", &node.url)
        .output()
        .unwrap();
    assert_fails(&out, &["administrator rights"]);
    assert_eq!(node.requests.lock().unwrap().len(), 1);
}

#[test]
fn a_refusal_of_the_node_is_a_sentence() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a.toml");
    save_admins(&store, &["ann"]);
    for (status, body, says) in [
        (
            403,
            r#"{"error":"not_a_domain_admin","message":"Your admin is not trusted here yet."}"#,
            "Your admin is not trusted here yet. (code: not_a_domain_admin)",
        ),
        (
            403,
            r#"{"error":"permission_denied"}"#,
            if cfg!(windows) {
                "Make THIS PC able to approve"
            } else {
                "Make THIS machine able to approve things"
            },
        ),
        // Where to read the log differs between systems.
        (500, "", "for the reason"),
    ] {
        let node = mock(status, body);
        let out = dds_fido2(&store, &VOUCH)
            .args(["--node-url", &node.url])
            .output()
            .unwrap();
        assert_fails(&out, &[says]);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("HTTP 403"));
    }
}

#[test]
fn an_approval_is_not_sent_unencrypted_to_another_computer() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a.toml");
    save_admins(&store, &["ann"]);
    let out = dds_fido2(&store, &VOUCH)
        .args(["--node-url", "http://192.0.2.1:5551"])
        .output()
        .unwrap();
    assert_fails(
        &out,
        &["Refusing to send data unencrypted to '192.0.2.1:5551'"],
    );
}

#[test]
fn the_admin_has_to_be_named_when_there_are_several() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a.toml");
    let node = mock(200, "{}");
    let run = || {
        dds_fido2(&store, &VOUCH)
            .args(["--node-url", &node.url])
            .output()
            .unwrap()
    };
    assert_fails(&run(), &["no admin key yet", "sudo dds-user"]);
    save_admins(&store, &["ann", "jane"]);
    assert_fails(&run(), &["ann, jane", "--label"]);
    assert!(node.requests.lock().unwrap().is_empty());
}

/// Scripts read this list.
#[test]
fn list_admins_json_keeps_its_shape() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a.toml");
    save_admins(&store, &["ann"]);
    let out = dds_fido2(&store, &["list-admins", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        list,
        serde_json::json!([{"label": "ann", "credential_id": "Q1JFRA", "created_at": 1}])
    );
}
