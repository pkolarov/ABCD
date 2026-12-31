//! `dds-node run`: whatever keeps a node from running ends the process
//! with exit code 1 and one sentence that names the cause and the remedy.
//! The nodes here use temporary directories and 127.0.0.1 only.

mod cli_support;

use cli_support::*;
use dds_node::domain_store;

fn admit(domain: &std::path::Path, peer_id: &str, out: &std::path::Path) {
    run(&[
        "admit",
        "--domain-key",
        s(&domain.join("domain_key.bin")),
        "--domain",
        s(&domain.join("domain.toml")),
        "--peer-id",
        peer_id,
        "--kem-pubkey",
        &"00".repeat(1216),
        "--out",
        s(out),
    ])
    .ok();
}

#[test]
fn run_needs_an_existing_and_readable_config() {
    let lab = Lab::new();
    let missing = lab.path("dds.toml");
    assert_eq!(
        run(&["run", s(&missing)]).error(1),
        format!(
            "There is no configuration file at {}. Run: dds-node run <path to dds.toml>. \
             To join this machine to a domain, run: sudo dds-node provision <bundle.dds>. \
             For all commands: dds-node --help",
            missing.display()
        )
    );
    std::fs::write(&missing, "data_dir = \"x\"\norg_hash = oops\n").unwrap();
    let error = run(&["run", s(&missing)]).error(1);
    assert!(
        error.starts_with(&format!("Cannot read {}: line 2: ", missing.display())),
        "{error}"
    );
}

#[test]
fn run_explains_every_unusable_certificate() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    let cert = node.data().join("admission.cbor");
    let peer_id = node.peer_id();
    let original = std::fs::read(&cert).unwrap();

    std::fs::remove_file(&cert).unwrap();
    assert_eq!(
        node.run_to_end(&[]).error(1),
        format!(
            "This machine is not part of a domain yet: {} is missing. \
             Join with: sudo dds-node provision <bundle.dds>, \
             or ask your admin for an admission.cbor and put it there.",
            cert.display()
        )
    );

    std::fs::write(&cert, "garbage").unwrap();
    assert_eq!(
        node.run_to_end(&[]).error(1),
        format!(
            "{} is damaged or incomplete. Ask your admin for a new admission.cbor.",
            cert.display()
        )
    );

    let other_peer = libp2p::PeerId::random().to_string();
    admit(&domain, &other_peer, &cert);
    assert_eq!(
        node.run_to_end(&[]).error(1),
        format!(
            "{} was made for another machine. \
             Ask your admin for an admission.cbor for this machine's peer ID: {peer_id}",
            cert.display()
        )
    );

    let other_domain = lab.domain("other", "other.com", "");
    admit(&other_domain, &peer_id, &cert);
    assert_eq!(
        node.run_to_end(&[]).error(1),
        format!(
            "{} is for another domain than the one in {}. \
             Ask the admin of \"acme.com\" for an admission.cbor.",
            cert.display(),
            node.config().display()
        )
    );

    // Expired: the command line cannot make one, so sign it here.
    let key = domain_store::load_domain_key(&domain.join("domain_key.bin")).unwrap();
    let expired = key.issue_admission(peer_id.clone(), 1_000, Some(1_800_000_000 - 86_400 * 365));
    domain_store::save_admission_cert(&cert, &expired).unwrap();
    assert_eq!(
        node.run_to_end(&[]).error(1),
        format!(
            "This node's admission certificate expired on 2026-01-15. \
             Renew it with: {}, or ask your admin for a new admission.cbor.",
            dds_node::provision::RENEW_COMMAND
        )
    );

    // Revoked.
    std::fs::write(&cert, original).unwrap();
    let revocation = lab.path("rev.cbor");
    run(&[
        "revoke-admission",
        "--domain-key",
        s(&domain.join("domain_key.bin")),
        "--domain",
        s(&domain.join("domain.toml")),
        "--peer-id",
        &peer_id,
        "--out",
        s(&revocation),
    ])
    .ok();
    run(&[
        "import-revocation",
        "--data-dir",
        s(&node.data()),
        "--in",
        s(&revocation),
    ])
    .ok();
    let error = node.run_to_end(&[]).error(1);
    assert!(
        error.starts_with("This machine was removed from the domain \"acme.com\""),
        "{error}"
    );
}

#[test]
fn run_explains_a_missing_or_wrong_passphrase() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    run_env(
        &["rewrap-identity", "--data-dir", s(&node.data())],
        &[("DDS_NODE_PASSPHRASE", "right")],
    )
    .ok();
    let key = node.data().join("p2p_key.bin");

    let error = node.run_to_end(&[]).error(1);
    assert!(
        error.contains(&key.display().to_string()) && error.contains("DDS_NODE_PASSPHRASE"),
        "{error}"
    );
    assert_eq!(
        node.run_to_end(&[("DDS_NODE_PASSPHRASE", "wrong")])
            .error(1),
        format!("Wrong passphrase, or {} is damaged.", key.display())
    );
}

#[test]
fn a_second_node_is_refused_on_the_same_data_api_or_port() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let bundle = lab.bundle(&domain, "");
    let first = lab.node("n1", &bundle);
    let (p2p, api) = (free_port(), free_port());
    first.edit_config(|c| set(c, p2p, api));
    let mut running = Running::start(&first, &[]);
    running.wait_for_api(&format!("127.0.0.1:{api}"));

    // The same node once more.
    assert_eq!(
        first.run_to_end(&[]).error(1),
        format!(
            "Another dds-node is already using {}. Stop it first.",
            first.data().display()
        )
    );

    // Another node with the same API address: before, it kept running
    // without an API.
    let second = lab.node("n2", &bundle);
    second.edit_config(|c| set(c, free_port(), api));
    assert_eq!(
        second.run_to_end(&[]).error(1),
        format!(
            "Cannot open the local DDS API at 127.0.0.1:{api}: \
             the address is already in use. \
             If another dds-node is running, stop it first. \
             Otherwise change api_addr in {}.",
            second.config().display()
        )
    );

    // The same peer port: before, both shared it.
    second.edit_config(|c| set(c, p2p, free_port()));
    assert_eq!(
        second.run_to_end(&[]).error(1),
        format!(
            "Port {p2p} is already in use, probably by another dds-node. \
             Stop it, or change listen_addr in {}.",
            second.config().display()
        )
    );
}

fn set(config: &str, p2p: u16, api: u16) -> String {
    config
        .lines()
        .map(|l| match l.split_once(" = ") {
            Some(("listen_addr", _)) => {
                format!("listen_addr = \"/ip4/127.0.0.1/tcp/{p2p}\"")
            }
            Some(("api_addr", _)) => format!("api_addr = \"127.0.0.1:{api}\""),
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(unix)]
#[test]
fn run_exits_when_socket_path_too_long() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    let socket = lab.path(&"x".repeat(120));
    node.edit_config(|c| {
        c.lines()
            .map(|l| match l.starts_with("api_addr = ") {
                true => format!("api_addr = \"unix:{}\"", socket.display()),
                false => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    let error = node.run_to_end(&[]).error(1);
    assert!(
        error.contains("the path is too long, about 100 characters are allowed"),
        "{error}"
    );
}

#[test]
fn run_warns_about_ignored_settings_and_a_certificate_near_its_end() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    let api = free_port();
    node.edit_config(|c| format!("trusted_root = []\n{}", set(c, free_port(), api)));
    let key = domain_store::load_domain_key(&domain.join("domain_key.bin")).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let soon = key.issue_admission(node.peer_id(), now, Some(now + 10 * 86_400 - 60));
    domain_store::save_admission_cert(&node.data().join("admission.cbor"), &soon).unwrap();

    let mut running = Running::start(&node, &[]);
    running.wait_for_api(&format!("127.0.0.1:{api}"));
    // The date is looked at by another task than the one that answers.
    std::thread::sleep(std::time::Duration::from_secs(1));
    let log = running.stop().stdout;
    assert!(
        log.contains("trusted_root") && log.contains("trusted_roots"),
        "{log}"
    );
    assert!(
        log.contains("(in 9 days); the node stops then. Renew it with"),
        "{log}"
    );
}

/// The node verifies with one key only, which nobody would notice.
#[test]
fn run_warns_when_the_post_quantum_key_is_missing_in_the_config() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    let api = format!("127.0.0.1:{}", free_port());
    let port = api.rsplit(':').next().unwrap().parse().unwrap();
    node.edit_config(|c| set(c, free_port(), port));
    let warning = format!(
        "Copy the pq_pubkey line from {} into the [domain] section of {}, \
         then restart dds-node.",
        node.data().join("domain.toml").display(),
        node.config().display()
    );
    let start = || {
        let mut running = Running::start(&node, &[]);
        running.wait_for_api(&api);
        let status = get(&api, "/v1/status").replace("\\\\", "\\");
        (running.stop().stdout, status)
    };
    let (log, status) = start();
    assert!(
        !log.contains(&warning) && !status.contains(&warning),
        "{log}"
    );

    node.edit_config(|c| {
        let kept = c.lines().filter(|l| !l.starts_with("pq_pubkey"));
        kept.collect::<Vec<_>>().join("\n")
    });
    let (log, status) = start();
    assert_eq!(log.matches(&warning).count(), 1, "{log}");
    assert!(status.contains(&warning), "{status}");
}

fn get(addr: &str, path: &str) -> String {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}
