//! The node inside another program (`embed`), the way the Android app runs it:
//! started and stopped again and again in one process, asked in memory.

#![cfg(unix)] // the in-memory caller counts as administrator by its user ID

mod cli_support;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use cli_support::*;
use dds_node::embed::EmbeddedNode;
use zeroize::Zeroizing;

/// The passphrase of the key files is one setting of the whole process, so
/// these tests take turns.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A domain and the bundle that further nodes join it with.
fn domain(lab: &Lab) -> std::path::PathBuf {
    let domain = lab.domain("domain", "example.local", "");
    lab.bundle(&domain, "")
}

fn start(node: &Node) -> EmbeddedNode {
    EmbeddedNode::start(&node.config(), None).unwrap()
}

fn get(node: &EmbeddedNode, path: &str) -> serde_json::Value {
    let reply = node.request("GET", path, None).unwrap();
    assert_eq!(reply.status, 200, "{path}: {}", reply.body);
    serde_json::from_str(&reply.body).unwrap()
}

#[track_caller]
fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let begin = Instant::now();
    while !done() {
        assert!(begin.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn api_addr(node: &Node) -> String {
    dds_node::config::NodeConfig::from_file(&node.config())
        .unwrap()
        .network
        .api_addr
}

/// Make `node` listen on `port`, and let `other` dial it.
fn connect(node: &Node, port: u16, other: &Node) {
    let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", node.peer_id());
    node.edit_config(|c| {
        c.replace(
            "listen_addr = \"/ip4/127.0.0.1/tcp/0\"",
            &format!("listen_addr = \"/ip4/127.0.0.1/tcp/{port}\""),
        )
    });
    other.edit_config(|c| {
        c.replace(
            "bootstrap_peers = []",
            &format!("bootstrap_peers = [\"{address}\"]"),
        )
    });
}

#[test]
fn starts_and_stops_many_times_in_one_process() {
    let _turn = turn();
    let lab = Lab::new();
    let node = lab.node("one", &domain(&lab));
    let peer_id = node.peer_id();

    for round in 0..8 {
        let running = start(&node);
        assert!(running.is_running());
        assert_eq!(running.exit_reason(), None);
        assert_eq!(running.peer_id(), peer_id);
        assert_eq!(get(&running, "/v1/status")["peer_id"], peer_id.as_str());
        // Only an administrator may read the audit log.
        get(&running, "/v1/audit/entries");
        if round % 2 == 0 {
            running.stop();
            assert!(!running.is_running());
            assert_eq!(running.exit_reason(), None);
            assert_eq!(
                running.request("GET", "/v1/status", None),
                Err("The node is not running.".to_string())
            );
            running.stop(); // a second time does nothing
        }
        // Otherwise dropping it stops it.
    }
}

#[test]
fn a_request_is_checked_like_one_over_the_network() {
    let _turn = turn();
    let lab = Lab::new();
    let node = lab.node("one", &domain(&lab));
    let running = start(&node);

    assert_eq!(
        running.request("GET", "/v1/nothing", None).unwrap().status,
        404
    );
    let reply = running
        .request("POST", "/v1/policy/evaluate", Some("{"))
        .unwrap();
    assert_eq!(reply.status, 400, "{}", reply.body);
    let reply = running
        .request("POST", "/v1/enroll/user", Some(&"x".repeat(300_000)))
        .unwrap();
    assert_eq!(reply.status, 413, "{}", reply.body);
    assert!(running.request("GE T", "/v1/status", None).is_err());
    assert!(running.request("GET", "v1/status", None).is_err());
    assert!(running.request("GET", "/v1/ status", None).is_err());
}

#[test]
fn a_start_that_fails_holds_nothing() {
    let _turn = turn();
    let lab = Lab::new();
    let node = lab.node("one", &domain(&lab));
    let good = std::fs::read_to_string(node.config()).unwrap();

    let failed = |config: &str| {
        std::fs::write(node.config(), config).unwrap();
        EmbeddedNode::start(&node.config(), None)
            .err()
            .expect("it started")
    };
    assert!(!failed("nonsense").is_empty());
    // This one fails late, when the store is already open.
    let reason = failed(&good.replace(
        "audit_log_enabled = false",
        "audit_log_enabled = false\nfido2_allowed_aaguids = [\"nonsense\"]",
    ));
    assert!(reason.contains("fido2_allowed_aaguids"), "{reason}");

    std::fs::write(node.config(), &good).unwrap();
    let running = start(&node);
    let second = EmbeddedNode::start(&node.config(), None).err().unwrap();
    assert!(
        second.contains("Another dds-node is already using"),
        "{second}"
    );
    assert!(running.is_running());
    get(&running, "/v1/status");
    running.stop();
    start(&node).stop();
}

#[test]
fn requests_end_when_the_node_stops_under_them() {
    let _turn = turn();
    let lab = Lab::new();
    let node = lab.node("one", &domain(&lab));

    for _ in 0..3 {
        let running = Arc::new(start(&node));
        let callers: Vec<_> = (0..4)
            .map(|_| {
                let running = Arc::clone(&running);
                std::thread::spawn(move || {
                    let mut answered = 0;
                    while running.request("GET", "/v1/status", None).is_ok() {
                        answered += 1;
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    answered
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        running.stop();
        for caller in callers {
            caller.join().unwrap();
        }
    }
    start(&node).stop();
}

#[test]
fn stops_with_a_connected_peer_and_joins_it_again() {
    let _turn = turn();
    let lab = Lab::new();
    let bundle = domain(&lab);
    let one = lab.node("one", &bundle);
    let two = lab.node("two", &bundle);
    connect(&one, free_port(), &two);

    let first = start(&one);
    for _ in 0..3 {
        let second = start(&two);
        wait_for("the two did not connect", || {
            get(&second, "/v1/status")["admitted_peers"] == 1
        });
        second.stop();
        wait_for("the first did not see the second leave", || {
            get(&first, "/v1/status")["connected_peers"] == 0
        });
    }
    first.stop();
}

#[test]
fn stops_while_a_request_waits_for_a_peer() {
    let _turn = turn();
    let lab = Lab::new();
    let bundle = domain(&lab);
    let one = lab.node("one", &bundle);
    let two = lab.node("two", &bundle);
    connect(&one, free_port(), &two);

    // Listening before the other dials: a failed dial is tried again late.
    let mut other = Running::start(&one, &[]);
    other.wait_for_api(&api_addr(&one));
    let running = Arc::new(start(&two));
    wait_for("the two did not connect", || {
        get(&running, "/v1/status")["admitted_peers"] == 1
    });
    // Freeze the other node: what is asked of it now stays unanswered.
    // SAFETY: our own child process, which is still alive.
    assert_eq!(
        unsafe { libc::kill(other.id().cast_signed(), libc::SIGSTOP) },
        0
    );

    let request = std::thread::spawn({
        let running = Arc::clone(&running);
        move || running.request("GET", "/v1/replication/confirm?jtis=none", None)
    });
    std::thread::sleep(Duration::from_secs(1));
    assert!(!request.is_finished(), "the request did not wait");

    let begin = Instant::now();
    running.stop();
    assert!(begin.elapsed() < Duration::from_secs(5), "stop waited");
    // An answer or a reason, but it ends.
    match request.join().unwrap() {
        Ok(reply) => assert_eq!(reply.status, 500, "{}", reply.body),
        Err(reason) => assert_eq!(reason, "The node stopped."),
    }
    start(&two).stop();
}

#[test]
fn the_passphrase_is_handed_over_without_the_environment() {
    let _turn = turn();
    let lab = Lab::new();
    let node = lab.node_with(
        "one",
        &domain(&lab),
        &[("DDS_NODE_PASSPHRASE", "the right one")],
    );
    let with = |passphrase: Option<&str>| {
        EmbeddedNode::start(
            &node.config(),
            passphrase.map(|p| Zeroizing::new(p.to_string())),
        )
    };

    if std::env::var_os("DDS_NODE_PASSPHRASE").is_none() {
        let reason = with(None).err().unwrap();
        assert!(reason.contains("encrypted"), "{reason}");
    }
    let reason = with(Some("the wrong one")).err().unwrap();
    assert!(reason.contains("Wrong passphrase"), "{reason}");
    // Twice: the second start reads what the first one wrote.
    for _ in 0..2 {
        let running = with(Some("the right one")).unwrap();
        get(&running, "/v1/status");
        running.stop();
    }
    assert!(with(Some("the wrong one")).is_err());
}
