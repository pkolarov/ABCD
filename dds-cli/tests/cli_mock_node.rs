//! Runs the `dds` binary against a stand-in for dds-node, on TCP and on a
//! unix socket: what a person sees, what the exit code is, and what is sent.
//! The answers are copied from a running node, and from one of 1.8.4 where
//! that differs. `real_node.rs` runs the main journeys against a real node.

use base64::Engine as _;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ------------------------------------------------------------ mock node

#[derive(Clone, Debug)]
struct Request {
    method: String,
    path: String,
    query: String,
    body: Value,
}

impl Request {
    fn param(&self, name: &str) -> Option<&str> {
        self.query
            .split('&')
            .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
    }
}

type Handler = Arc<dyn Fn(&Request) -> Option<(u16, String)> + Send + Sync>;

struct MockNode {
    url: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<Request>>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl MockNode {
    fn on(listener: TcpListener, answer: Handler) -> Self {
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        Self::serve(url, answer, move || {
            let (stream, _) = listener.accept()?;
            stream.set_nonblocking(false)?;
            Ok(stream)
        })
    }

    fn serve<S: Read + Write + Send + 'static>(
        url: String,
        answer: Handler,
        accept: impl Fn() -> std::io::Result<S> + Send + 'static,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (stopped, log) = (stop.clone(), requests.clone());
        let worker = std::thread::spawn(move || {
            // Connections that get no answer stay open until the end.
            let mut silent = Vec::new();
            while !stopped.load(Ordering::Relaxed) {
                let Ok(mut stream) = accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let Some(req) = read_request(&mut stream) else {
                    continue;
                };
                log.lock().unwrap().push(req.clone());
                match answer(&req) {
                    Some((status, body)) => {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    None => silent.push(stream),
                }
            }
        });
        Self {
            url,
            stop,
            requests,
            worker: Some(worker),
        }
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// The only request, for tests about what is sent.
    fn request(&self) -> Request {
        let all = self.requests();
        assert_eq!(all.len(), 1, "{all:?}");
        all[0].clone()
    }

    fn dds(&self, args: &[&str]) -> Ran {
        dds(&[&["--node-url", &self.url], args].concat())
    }
}

impl Drop for MockNode {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

fn read_request(stream: &mut impl Read) -> Option<Request> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => data.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while data.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => data.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some(Request {
        method,
        path: path.to_string(),
        query: query.to_string(),
        body: serde_json::from_slice(&data[head_end..]).unwrap_or(Value::Null),
    })
}

/// A node that answers with `f`.
fn node(f: impl Fn(&Request) -> Option<(u16, String)> + Send + Sync + 'static) -> MockNode {
    MockNode::on(TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(f))
}

/// A node with one answer to everything.
fn answers(status: u16, body: Value) -> MockNode {
    let body = body.to_string();
    node(move |_| Some((status, body.clone())))
}

// ------------------------------------------------------------------ dds

#[derive(Debug)]
struct Ran {
    code: Option<i32>,
    out: String,
    err: String,
}

impl Ran {
    fn new(o: Output) -> Self {
        Self {
            code: o.status.code(),
            out: String::from_utf8_lossy(&o.stdout).into_owned(),
            err: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(self.code, Some(0), "{self:?}");
        self
    }

    /// Failed, with one plain sentence on stderr.
    #[track_caller]
    fn failed(self) -> Self {
        assert_eq!(self.code, Some(1), "{self:?}");
        assert!(self.err.contains("Error: "), "{self:?}");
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

    #[track_caller]
    fn never_says(self, texts: &[&str]) -> Self {
        for t in texts {
            assert!(
                !self.out.contains(t) && !self.err.contains(t),
                "unwanted {t:?}\n{}\n{}",
                self.out,
                self.err
            );
        }
        self
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {self:?}"))
    }
}

fn command(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dds"));
    c.args(args)
        .env_remove("DDS_NODE_URL")
        .env_remove("DDS_NODE_PUBKEY");
    c
}

fn dds(args: &[&str]) -> Ran {
    Ran::new(command(args).output().unwrap())
}

fn file(content: &Value) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(content.to_string().as_bytes()).unwrap();
    f
}

fn status_body() -> Value {
    json!({"peer_id": "12D3peer", "connected_peers": 2, "admitted_peers": 2,
        "dag_operations": 1, "trust_graph_tokens": 9, "trusted_roots": 1, "store_tokens": 9,
        "store_revoked": 0, "store_burned": 0, "uptime_secs": 60,
        "store_bytes": {"tokens": 5599}, "admission_expires_at": null, "warnings": []})
}

// ------------------------------------------------------ finding the node

#[test]
fn dds_node_url_is_used_and_the_flag_wins() {
    let right = answers(200, status_body());
    let wrong = answers(500, json!({"error": "internal_error"}));
    let run = |args: &[&str], env: &str| {
        Ran::new(command(args).env("DDS_NODE_URL", env).output().unwrap())
    };
    run(&["debug", "ping"], &right.url).ok().says(&["OK"]);
    run(&["--node-url", &right.url, "debug", "ping"], &wrong.url).ok();
    assert!(wrong.requests().is_empty());
}

#[cfg(unix)]
mod unix_socket {
    use super::*;
    use std::os::unix::net::UnixListener;

    pub(super) fn on_socket(
        dir: &std::path::Path,
        f: impl Fn(&Request) -> Option<(u16, String)> + Send + Sync + 'static,
    ) -> MockNode {
        let path = dir.join("dds.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        MockNode::serve(format!("unix:{}", path.display()), Arc::new(f), move || {
            let (stream, _) = listener.accept()?;
            stream.set_nonblocking(false)?;
            Ok(stream)
        })
    }

    #[test]
    fn works_for_get_and_post() {
        let dir = tempfile::tempdir().unwrap();
        let n = on_socket(dir.path(), |r| {
            Some(match r.path.as_str() {
                "/v1/status" => (200, status_body().to_string()),
                _ => (403, json!({"error": "not_authorized"}).to_string()),
            })
        });
        n.dds(&["status"]).ok().says(&["Connected peers:  2"]);
        n.dds(&["pq", "rotate"]).failed().says(&[
            "administrator rights",
            "sudo",
            "(code: not_authorized)",
        ]);
    }

    #[test]
    fn a_stuck_node_is_reported_instead_of_waiting_for_ever() {
        let dir = tempfile::tempdir().unwrap();
        let n = on_socket(dir.path(), |_| None);
        let start = std::time::Instant::now();
        n.dds(&["--timeout", "1", "debug", "ping"])
            .failed()
            .says(&["did not answer within 1 seconds", "busy or stuck"]);
        assert!(start.elapsed() < Duration::from_secs(10));
        n.dds(&["--timeout", "1", "health"]).failed();
    }

    #[test]
    fn missing_socket_and_missing_permission_are_told_apart() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let gone = format!("unix:{}/none.sock", dir.path().display());
        dds(&["--node-url", &gone, "stats"]).failed().says(&[
            "is not running, or is not listening at",
            "dds-status",
            "--node-url",
        ]);

        let n = on_socket(dir.path(), |_| Some((200, status_body().to_string())));
        let path = dir.path().join("dds.sock");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return; // Root may open everything.
        }
        n.dds(&["stats"])
            .failed()
            .says(&["do not have permission", "Run the command again with sudo"]);
    }
}

#[test]
fn a_stuck_node_on_tcp_is_reported_too() {
    let n = node(|_| None);
    n.dds(&["--timeout", "1", "stats"])
        .failed()
        .says(&["did not answer within 1 seconds"]);
}

#[test]
fn unusable_addresses_are_explained() {
    dds(&["--node-url", "/var/lib/dds/dds.sock", "stats"])
        .failed()
        .says(&["Did you mean --node-url \"unix:/var/lib/dds/dds.sock\"?"]);
    dds(&["--node-url", "http://192.0.2.1:5551", "stats"])
        .failed()
        .says(&["Refusing to send data unencrypted to '192.0.2.1:5551'"])
        .never_says(&["L-6"]);
}

/// `http_proxy` is often set for a whole company. The proxy would see the
/// session tokens, and could not reach this machine anyway.
#[test]
fn a_proxy_is_not_used_for_this_machine() {
    let right = answers(200, status_body());
    let proxy = answers(502, json!({"error": "bad gateway of the proxy"}));
    let mut c = command(&["--node-url", &right.url, "debug", "ping"]);
    for name in ["http_proxy", "HTTP_PROXY", "ALL_PROXY"] {
        c.env(name, &proxy.url);
    }
    c.env_remove("no_proxy").env_remove("NO_PROXY");
    Ran::new(c.output().unwrap()).ok().says(&["OK"]);
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());
}

// ------------------------------------------- every command, every failure

fn remote_commands(doc: &str) -> Vec<Vec<&str>> {
    let mut all: Vec<Vec<&str>> = [
        "status",
        "stats",
        "debug ping",
        "debug stats",
        "debug node-info",
        "debug confirm-replication --jti a",
        "policy check --remote --user u --resource r --action a",
        "policy current --policy-id p",
        "policy publisher-status",
        "policy publisher-init",
        "enroll challenge",
        "admin list",
        "admin challenge",
        "audit list",
        "audit tail",
        "audit verify",
        "audit export",
        "platform devices",
        "platform bind-device --device-urn u --uid 0",
        "platform windows policies --device-urn u",
        "platform macos policies --device-urn u",
        "platform linux software --device-urn u",
        "cp enrolled-users",
        "cp session-challenge",
        "pq rotate",
    ]
    .iter()
    .map(|c| c.split(' ').collect())
    .collect();
    for (group, command) in [
        ("platform linux", "applied"),
        ("policy", "publish-linux"),
        ("policy", "publish-software"),
    ] {
        let mut args: Vec<&str> = group.split(' ').collect();
        args.extend([command, "--from-file", doc]);
        all.push(args);
    }
    all
}

#[test]
fn every_command_explains_every_failure() {
    let doc = file(&json!({"linux": {}, "package_id": "x"}));
    let doc = doc.path().to_str().unwrap().to_string();
    let codes = [
        (401, "auth_failed"),
        (403, "not_authorized"),
        (403, "permission_denied"),
        (500, "internal_error"),
        (503, "network_part_down"),
        (418, "never_heard_of"),
    ];
    let mut cases: Vec<(u16, String)> = codes
        .iter()
        .map(|(s, c)| (*s, json!({"error": c}).to_string()))
        .collect();
    cases.push((503, String::new()));
    cases.push((422, "Failed to deserialize the JSON body".to_string()));
    cases.push((200, "<html>not json".to_string()));
    for (status, body) in cases {
        let answer = body.clone();
        let n = node(move |_| Some((status, answer.clone())));
        for args in remote_commands(&doc) {
            if status == 200 && (args.contains(&"rotate") || args.contains(&"applied")) {
                continue; // Their answers have no content to read.
            }
            let ran = n.dds(&args);
            let context = format!("{args:?} on {status} {body:?}: {ran:?}");
            assert_eq!(ran.code, Some(1), "{context}");
            assert!(ran.out.is_empty(), "{context}");
            assert_eq!(ran.err.matches("Error: ").count(), 1, "{context}");
            // More than a code: at least a short sentence before it.
            let text = ran.err.trim().strip_prefix("Error: ").expect(&context);
            let sentence = text.split(" (").next().unwrap();
            assert!(sentence.split(' ').count() >= 4, "{context}");
            assert!(
                !text.contains("HTTP 403") && !text.contains('{'),
                "{context}"
            );
        }
    }
}

#[test]
fn the_sentence_of_the_node_is_shown() {
    let n = answers(
        409,
        json!({"error": "nothing_to_revoke", "message": "Bob has no approval from you."}),
    );
    let ran = n.dds(&["platform", "devices"]).failed();
    assert_eq!(
        ran.err,
        "Error: Bob has no approval from you. (code: nothing_to_revoke)\n"
    );
}

// ------------------------------------------------------ status and health

#[test]
fn status_asks_the_running_node_and_shows_what_needs_attention() {
    let mut body = status_body();
    body["warnings"] = json!(["The admission certificate of this machine ends in 20 days."]);
    body["admission_expires_at"] = json!(1_785_000_000u64);
    let n = answers(200, body);
    for args in [&["status"][..], &["status", "--remote"]] {
        n.dds(args).ok().says(&[
            "Connected peers:  2",
            "Membership until: 2026-07-25",
            "Warning: The admission certificate of this machine ends in 20 days.",
        ]);
    }
    assert!(n.requests().iter().all(|r| r.path == "/v1/status"));
}

#[test]
fn health_exit_code_follows_the_node() {
    let ready = answers(200, json!({"ready": true, "checks": {"store": "ok"}}));
    ready.dds(&["health"]).ok().says(&["READY", "store: ok"]);
    assert_eq!(
        ready.dds(&["health", "--format", "json"]).ok().json()["ready"],
        true
    );
    let busy = node(|r| {
        Some(match r.path.as_str() {
            "/healthz" => (200, "ok".to_string()),
            _ => (
                503,
                json!({"ready": false, "checks": {"peers": "none"}}).to_string(),
            ),
        })
    });
    let ran = busy.dds(&["health"]);
    assert_eq!(ran.code, Some(1));
    ran.says(&["ALIVE", "NOT READY", "peers: none"]);
}

#[test]
fn stats_asks_only_for_the_newest_audit_entry() {
    let log = chain(&[("attest", 10), ("vouch", 20)]);
    let n = audit_node(Arc::new(Mutex::new(log)), Some(true));
    let stats = n.dds(&["stats", "--format", "json"]).ok().json();
    assert_eq!(stats["node"]["connected_peers"], 2);
    assert_eq!(stats["audit"]["chain_length"], 2);
    assert_eq!(stats["audit"]["head_action"], "vouch");
    let asked: Vec<Request> = n
        .requests()
        .into_iter()
        .filter(|r| r.path == "/v1/audit/entries")
        .collect();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].param("limit"), Some("1"));
}

/// The Windows watchdog reads the peer counts from here; before, a log that
/// was too large for one answer made the whole command fail.
#[test]
fn stats_still_works_when_the_audit_part_fails() {
    let n = node(|r| {
        Some(match r.path.as_str() {
            "/v1/status" => (200, status_body().to_string()),
            _ => (500, json!({"error": "internal_error"}).to_string()),
        })
    });
    let stats = n.dds(&["stats", "--format", "json"]).ok().json();
    assert_eq!(stats["node"]["admitted_peers"], 2);
    assert!(
        stats["audit"]["error"]
            .as_str()
            .unwrap()
            .contains("internal")
    );
    n.dds(&["stats"])
        .ok()
        .says(&["Admitted peers:   2", "Not available:"]);
}

#[test]
fn stats_on_an_older_node_reads_the_length_from_the_complete_log() {
    let log = chain(&[("a", 1), ("b", 2), ("c", 3)]);
    let n = audit_node(Arc::new(Mutex::new(log)), None);
    let stats = n.dds(&["stats", "--format", "json"]).ok().json();
    assert_eq!(stats["audit"]["chain_length"], 3);
    assert_eq!(stats["audit"]["head_ts"], 3);
}

// --------------------------------------------------------------- policy

fn publish_answer() -> Value {
    json!({"policy_id": "accounts/x", "jti": "attest-1", "issuer_urn": "urn:vouchsafe:n.x",
        "tokens_published": 1, "bootstrapped_capability": false, "version": 6,
        "previous_version": 5, "outcome": "published", "matching_devices": 1,
        "matching_hostnames": ["build-1"], "warnings": []})
}

#[test]
fn publish_prints_version_scope_and_next_step() {
    let doc = file(
        &json!({"policy_id": "accounts/x", "version": 6, "linux": {"local_users": []},
        "scope": {"device_tags": ["linux-eng"], "org_units": [], "identity_urns": []}}),
    );
    let doc = doc.path().to_str().unwrap();
    let n = answers(200, publish_answer());
    let ran = n
        .dds(&["policy", "publish-linux", "--from-file", doc])
        .ok()
        .says(&[
            "Published Linux policy 'accounts/x' version 6 (was 5).",
            "Applies to: devices tagged linux-eng",
            "Matching devices now: 1: build-1",
            "within about 2 minutes",
            "dds platform linux policies --device-urn <urn>",
        ])
        .never_says(&["attest-1"]);
    assert!(ran.err.is_empty(), "{ran:?}");
    let sent = n.request();
    assert_eq!(
        (sent.method.as_str(), sent.path.as_str()),
        ("POST", "/v1/policy/publish")
    );
    assert_eq!(sent.body["platform"], "linux");
    assert_eq!(sent.body["document"]["policy_id"], "accounts/x");
    assert!(sent.body.get("auto_version").is_none());
}

#[test]
fn publish_json_is_the_answer_unchanged_and_auto_version_is_sent() {
    let doc = file(&json!({"policy_id": "accounts/x", "macos": {}}));
    let doc = doc.path().to_str().unwrap();
    let n = answers(200, publish_answer());
    let args = [
        "policy",
        "publish-macos",
        "--auto-version",
        "--json",
        "--from-file",
        doc,
    ];
    assert_eq!(n.dds(&args).ok().json(), publish_answer());
    assert_eq!(n.request().body["auto_version"], true);
}

#[test]
fn publish_software_sends_a_software_assignment() {
    let doc = file(&json!({"package_id": "com.example", "version": "1.2", "scope": {}}));
    let doc = doc.path().to_str().unwrap();
    let mut answer = publish_answer();
    answer["policy_id"] = json!("com.example");
    answer["version"] = json!("1.2");
    answer["previous_version"] = Value::Null;
    let n = answers(200, answer);
    n.dds(&["policy", "publish-software", "--from-file", doc])
        .ok()
        .says(&[
            "Published software assignment 'com.example' version 1.2 (new).",
            "ALL devices in this domain",
        ]);
    assert_eq!(n.request().body["platform"], "software");
}

#[test]
fn a_policy_for_another_platform_is_not_sent() {
    let doc = file(&json!({"policy_id": "x", "version": 1, "macos": {}, "settings": []}));
    let doc = doc.path().to_str().unwrap();
    let n = answers(200, publish_answer());
    n.dds(&["policy", "publish-linux", "--from-file", doc])
        .failed()
        .says(&["dds policy publish-macos", "Nothing was published"]);
    assert!(n.requests().is_empty());
}

#[test]
fn publish_without_permission_shows_a_way_that_works() {
    let doc = file(&json!({"policy_id": "x", "version": 1, "linux": {}}));
    let doc = doc.path().to_str().unwrap();
    let grant = "sudo dds-fido2 vouch --subject-urn u --purpose dds:policy-publisher-linux";
    let n = answers(
        403,
        json!({"error": "publisher_not_authorized", "grant_command": grant, "message": format!(
            "This machine is not allowed to publish linux policies yet. One-time setup: 1) On \
             this machine run: sudo dds policy publisher-init --platform linux. 2) An \
             administrator approves it with their security key: {grant}. Then publish again.")}),
    );
    n.dds(&["policy", "publish-linux", "--from-file", doc])
        .failed()
        .says(&[
            "may not publish a Linux policy yet",
            "Nothing was published",
            "dds policy publisher-init --platform linux\n",
            grant,
        ])
        .never_says(&["dds admin vouch"]);
}

#[test]
fn an_old_version_is_refused_with_the_way_out() {
    let doc = file(&json!({"policy_id": "x", "version": 3, "linux": {}}));
    let doc = doc.path().to_str().unwrap();
    let n = answers(
        409,
        json!({"error": "version_not_newer", "current_version": 5,
            "message": "'x' is already published as version 5, which is newer than version 3 in \
                        your file (published 2026-12-30). Set \"version\" to 6 or more, or let DDS \
                        choose it with --auto-version. Nothing was published."}),
    );
    n.dds(&["policy", "publish-linux", "--from-file", doc])
        .failed()
        .says(&[
            "already published as version 5, which is newer than version 3",
            "with --auto-version. Nothing was published. (code: version_not_newer)\n",
        ])
        .never_says(&["Published Linux"]);
}

/// Nodes up to 1.8.4 do not compare versions and know no software.
#[test]
fn publishing_with_an_older_node_says_what_it_cannot_do() {
    let doc = file(&json!({"policy_id": "x", "version": 3, "linux": {}}));
    let doc = doc.path().to_str().unwrap();
    let old = json!({"policy_id": "x", "jti": "attest-1", "issuer_urn": "u",
        "tokens_published": 1, "bootstrapped_capability": false});
    answers(200, old)
        .dds(&["policy", "publish-linux", "--from-file", doc])
        .ok()
        .says(&[
            "Published Linux policy 'x' version 3.",
            "Warning: this node is too old to compare versions. If a higher version is already \
             published, devices ignore this one.",
        ]);

    let package = file(&json!({"package_id": "com.example", "version": "1.2", "scope": {}}));
    let package = package.path().to_str().unwrap();
    let n = answers(
        400,
        json!({"error": "unknown platform 'software' (expected windows|macos|linux)"}),
    );
    for args in [
        &["publish-software", "--from-file", package][..],
        &["publisher-status", "--platform", "software"],
        &["publisher-init", "--platform", "software"],
    ] {
        n.dds(&[&["policy"], args].concat())
            .failed()
            .says(&[
                "older than this tool and cannot publish a software assignment",
                "Update DDS on this machine",
            ])
            .never_says(&["unknown platform"]);
    }
}

#[test]
fn publisher_status_steps_carry_the_platform() {
    let n = node(|r| {
        assert_eq!(r.param("platform"), Some("linux"));
        Some((
            200,
            json!({"node_urn": "urn:vouchsafe:n.x", "purpose": "dds:policy-publisher-linux",
                "has_capability": false, "is_trusted_root": false, "can_publish": false,
                "grant_command": "dds admin vouch --subject-urn urn:vouchsafe:n.x --purpose p"})
            .to_string(),
        ))
    });
    n.dds(&["policy", "publisher-status", "--platform", "Linux"])
        .ok()
        .says(&[
            "Can publish:     NO",
            "dds policy publisher-init --platform linux",
            // Named after the tool of the system `dds` runs on.
            if cfg!(windows) {
                "dds-enroll-user.exe --vouch --subject-urn urn:vouchsafe:n.x \
                 --purpose dds:policy-publisher-linux"
            } else {
                "sudo dds-fido2 vouch --subject-urn urn:vouchsafe:n.x \
                 --purpose dds:policy-publisher-linux"
            },
        ])
        .never_says(&["dds admin vouch"]);
}

#[test]
fn publisher_commands_default_to_this_computer() {
    let here = match std::env::consts::OS {
        os @ ("windows" | "macos") => os,
        _ => "linux",
    };
    let body = json!({"node_urn": "u", "attestation_jti": "", "purpose": "p",
        "grant_command": "", "already_authorized": true, "has_capability": true,
        "is_trusted_root": true, "can_publish": true});
    let n = answers(200, body.clone());
    n.dds(&["policy", "publisher-status"])
        .ok()
        .says(&["Can publish:     YES"]);
    n.dds(&["policy", "publisher-init"])
        .ok()
        .says(&["Nothing to do"]);
    for r in n.requests() {
        assert_eq!(r.param("platform"), Some(here), "{r:?}");
    }
    let ran = n.dds(&["policy", "publisher-status", "--json"]).ok();
    assert_eq!(ran.json(), body);
}

#[test]
fn policy_current_shows_the_published_version() {
    let body = json!({"found": true, "platform": "linux", "policy_id": "a/b", "version": 5,
        "enforcement": "Enforce", "issuer_urn": "u", "published_at": 0,
        "document": {"display_name": "Staff", "scope": {"device_tags": ["t"]}}});
    let n = answers(200, body.clone());
    let args = [
        "policy",
        "current",
        "--platform",
        "linux",
        "--policy-id",
        "a/b",
    ];
    n.dds(&args)
        .ok()
        .says(&["Linux policy 'a/b' version 5", "Staff", "devices tagged t"]);
    let sent = n.request();
    assert_eq!(sent.path, "/v1/policy/current");
    assert_eq!(sent.param("policy_id"), Some("a%2Fb"));
    assert_eq!(n.dds(&[&args[..], &["--json"]].concat()).ok().json(), body);
    answers(
        200,
        json!({"found": false, "platform": "linux", "policy_id": "a/b"}),
    )
    .dds(&args)
    .ok()
    .says(&["No Linux policy with the id 'a/b' is published."]);
}

#[test]
fn policy_check_explains_the_answer() {
    let args = [
        "policy",
        "check",
        "--remote",
        "--user",
        "u",
        "--resource",
        "repo:main",
        "--action",
        "read",
    ];
    answers(200, json!({"allowed": true, "reason": "rule 1"}))
        .dds(&args)
        .ok()
        .says(&["Policy decision: ALLOW", "rule 1"]);
    answers(
        200,
        json!({"allowed": false, "reason": "no matching policy rule"}),
    )
    .dds(&args)
    .ok()
    .says(&[
        "Policy decision: DENY",
        "this node has no rule for resource 'repo:main' and action 'read'",
        "application rules only",
    ]);
    // What a current node without such rules says.
    let reason = "This node has no access rules configured, so this check cannot tell you \
                  anything. To see who can sign in, run: dds cp enrolled-users";
    answers(200, json!({"allowed": false, "reason": reason}))
        .dds(&args)
        .ok()
        .says(&["Policy decision: DENY", reason]);
}

// ------------------------------------------------------- people and admins

#[test]
fn enrolled_users_show_who_may_sign_in() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ends = |name: &str| match name {
        "Bob" => Some(now + 61 * 86_400),
        "Eva" => Some(now + 59 * 86_400),
        "Fay" => Some(1_785_000_000),
        _ => None,
    };
    let user = |name: &str, vouched, revoked, is_admin| {
        json!({"subject_urn": format!("urn:vouchsafe:{name}.x"), "display_name": name,
            "credential_id": "Y3JlZA", "vouched": vouched, "revoked": revoked,
            "is_admin": is_admin, "expires_at": ends(name)})
    };
    // Nobody approves the first admin, so `vouched` is false.
    let body = json!({"users": [user("Ann", false, false, true), user("Bob", true, false, false),
        user("Cid", false, false, false), user("Dee", false, true, false),
        user("Eva", true, false, false), user("Fay", true, false, true)]});
    let n = answers(200, body.clone());
    let ran = n.dds(&["cp", "enrolled-users", "--all"]).ok();
    for (name, status) in [
        ("Ann", "Admin"),
        ("Bob", "Approved"),
        ("Cid", "Waiting for approval"),
        ("Dee", "Removed"),
        ("Eva", "Approved, until 20"),
        ("Fay", "Admin, ended 2026-07-25"),
    ] {
        let line = ran.out.lines().find(|l| l.starts_with(name)).unwrap();
        assert!(line.contains(status), "{line}");
        assert!(line.contains(&format!("urn:vouchsafe:{name}.x")), "{line}");
        let dated = ["Eva", "Fay"].contains(&name);
        assert_eq!(line.contains(','), dated, "only when it matters: {line}");
    }
    assert!(ran.out.contains("After the date shown"), "{}", ran.out);
    let tool = if cfg!(windows) {
        "DDS Console"
    } else {
        "sudo dds-user"
    };
    assert!(ran.out.contains(tool), "{}", ran.out);
    assert_eq!(n.request().param("include_revoked"), Some("1"));
    assert_eq!(n.dds(&["cp", "enrolled-users", "--json"]).ok().json(), body);
    assert_eq!(n.requests()[1].param("include_revoked"), None);
    // The option of `cp` itself keeps working.
    dds(&["cp", "--node-url", &n.url, "enrolled-users"]).ok();
}

/// Nodes up to 1.8.4 do not mark admins, and nobody approves the first one.
#[test]
fn an_admin_of_an_older_node_does_not_wait_for_approval() {
    let user = |name: &str| {
        json!({"subject_urn": format!("urn:{name}"), "display_name": name,
            "credential_id": "Y3JlZA", "vouched": false, "revoked": false})
    };
    let n = node(move |r| {
        Some(match r.path.as_str() {
            "/v1/admin/roots" => (
                200,
                json!({"bootstrap_admin_urn": "urn:Ann", "roots": [{"urn": "urn:Ann",
                    "is_bootstrap": true, "display_name": "Ann", "has_active_admin_vouch": false}]})
                .to_string(),
            ),
            _ => (
                200,
                json!({"users": [user("Ann"), user("Bob")]}).to_string(),
            ),
        })
    });
    let ran = n.dds(&["cp", "enrolled-users"]).ok();
    let line = |name: &str| ran.out.lines().find(|l| l.starts_with(name)).unwrap();
    assert!(line("Ann").contains("  Admin  "), "{ran:?}");
    assert!(line("Bob").contains("  Waiting for approval  "), "{ran:?}");
}

/// Names come from other machines, which may run an older node that lets
/// anything through.
#[test]
fn a_name_cannot_fake_another_line() {
    let evil = "Zed\nBob  Admin  urn:fake\u{1b}[2J";
    let users = json!({"users": [{"subject_urn": "urn:zed", "display_name": evil,
        "vouched": false, "revoked": false, "is_admin": false, "expires_at": null}]});
    let devices = json!({"devices": [{"device_urn": "urn:pc", "device_id": "d",
        "hostname": "pc\n  urn:other   <- THIS MACHINE", "os": "linux\u{1b}[2J",
        "os_version": "1\r", "org_unit": "a\nb", "tags": ["t\n"], "enrolled_at": 0,
        "is_self": false, "expires_at": null}]});
    let admins = json!({"bootstrap_admin_urn": null, "roots": [{"urn": "urn:zed",
        "is_bootstrap": false, "display_name": evil, "has_active_admin_vouch": true}]});
    for (body, args) in [
        (users, ["cp", "enrolled-users"]),
        (devices, ["platform", "devices"]),
        (admins, ["admin", "list"]),
    ] {
        let ran = answers(200, body).dds(&args).ok();
        assert!(!ran.out.contains(['\u{1b}', '\r']), "{ran:?}");
        for line in ran.out.lines() {
            let line = line.trim_start();
            assert!(
                !line.starts_with("Bob") && !line.starts_with("urn:other"),
                "{ran:?}"
            );
        }
    }
}

#[test]
fn admin_list_names_the_admins() {
    let body = json!({"bootstrap_admin_urn": "urn:a", "roots": [
        {"urn": "urn:a", "is_bootstrap": true, "display_name": "Ann",
         "has_active_admin_vouch": false, "expires_at": 1_785_000_000u64},
        {"urn": "urn:b", "is_bootstrap": false, "display_name": null,
         "has_active_admin_vouch": false}]});
    let n = answers(200, body.clone());
    n.dds(&["admin", "list"]).ok().says(&[
        "Admins this node trusts (2)",
        "Ann  -  first admin of the domain, valid until 2026-07-25",
        "(no name)  -  no valid approval",
        "urn:b",
    ]);
    assert_eq!(n.request().path, "/v1/admin/roots");
    assert_eq!(n.dds(&["admin", "list", "--json"]).ok().json(), body);
}

const REVOKE: [&str; 14] = [
    "admin",
    "revoke-vouch",
    "--subject-urn",
    "urn:bob",
    "--credential-id",
    "c",
    "--challenge-id",
    "h",
    "--authenticator-data",
    "a",
    "--client-data-hash",
    "d",
    "--signature",
    "s",
];

fn revoke_answer(revoked: bool, foreign: bool) -> Value {
    let grant = json!([{"revoke_jti": "r1", "target_jti": "v1", "purpose": "dds:session"}]);
    let other = json!([{"target_jti": "v2", "issuer": "urn:jane", "purpose": null}]);
    json!({"subject_urn": "urn:bob", "admin_urn": "urn:ann", "published": true,
        "demoted_from_trusted_roots": false, "peers_reached": 3,
        "revoked": if revoked { grant } else { json!([]) },
        "foreign": if foreign { other } else { json!([]) }})
}

#[test]
fn revoke_says_what_was_taken_back_and_what_was_not() {
    let ran = answers(200, revoke_answer(true, true)).dds(&REVOKE).ok();
    assert!(ran.err.is_empty(), "{ran:?}");
    ran.says(&[
        "Taken back from urn:bob",
        "approval for dds:session",
        "Still valid, because other admins gave these approvals",
        "approval for any purpose  given by urn:jane",
    ])
    .never_says(&["Some(", "None"]);
    answers(200, revoke_answer(false, true))
        .dds(&REVOKE)
        .failed()
        .says(&["Nothing was taken back", "urn:jane"]);
    answers(200, revoke_answer(false, false))
        .dds(&REVOKE)
        .failed()
        .says(&["Nothing was taken back: this admin has not approved urn:bob."]);
}

#[test]
fn a_change_that_stayed_on_this_machine_is_pointed_out() {
    let mut alone = revoke_answer(true, false);
    alone["peers_reached"] = json!(0);
    answers(200, alone).dds(&REVOKE).ok().says(&[
        "Warning: Saved on this machine. No other machine is connected right now",
        "other machines may still accept this person",
    ]);
    let mut failed = revoke_answer(true, false);
    failed["published"] = json!(false);
    failed.as_object_mut().unwrap().remove("peers_reached");
    answers(200, failed).dds(&REVOKE).ok().says(&[
        "could not be shared with other machines",
        "dds-verify-replication",
    ]);

    let vouch: Vec<&str> = REVOKE
        .iter()
        .map(|a| if *a == "revoke-vouch" { "vouch" } else { a })
        .collect();
    let answer = json!({"vouch_jti": "v", "subject_urn": "urn:bob", "admin_urn": "urn:ann",
        "published": false});
    answers(200, answer)
        .dds(&vouch)
        .ok()
        .says(&["could not be shared with other machines"])
        .never_says(&["may still accept"]);
}

/// Nodes up to 1.8.4 refuse a person nobody approved without a reason, with
/// the code they also use for an admin without rights.
#[test]
fn a_person_without_approval_on_an_older_node_is_told_so() {
    let args: Vec<&str> = ["cp", "session-assert"]
        .into_iter()
        .chain(REVOKE[4..].iter().copied())
        .collect();
    answers(403, json!({"error": "permission_denied"}))
        .dds(&args)
        .failed()
        .says(&["nobody has approved them yet", "(code: permission_denied)"])
        .never_says(&["this admin"]);
}

// -------------------------------------------------------------- devices

#[test]
fn devices_with_the_same_hostname_can_be_told_apart() {
    let device = |urn: &str| {
        json!({"device_urn": urn, "device_id": "d", "hostname": "vm", "os": "Linux",
            "os_version": "12", "tags": [], "enrolled_at": 0, "is_self": urn == "urn:one"})
    };
    let body = json!({"devices": [device("urn:one"), device("urn:two")]});
    let n = answers(200, body.clone());
    n.dds(&["platform", "devices"])
        .ok()
        .says(&[
            "urn:one   <- THIS MACHINE",
            "DeviceUrn /etc/dds/policy-agent.json",
        ])
        .never_says(&["node_urn", "127.0.0.1"]);
    let list = n.dds(&["platform", "devices", "--json"]).ok().json();
    assert_eq!(list.as_array().unwrap().len(), 2, "scripts read an array");
}

fn envelope(kind: &str, payload: Value) -> Value {
    let b64 = base64::engine::general_purpose::STANDARD;
    json!({"version": 1, "kind": kind, "device_urn": "urn:dev", "node_urn": "urn:n", "node_pubkey_b64": b64.encode([9u8; 32]), "issued_at": 0,
        "payload_b64": b64.encode(payload.to_string()), "signature_b64": b64.encode([0u8; 64])})
}

fn policy_node(os: &'static str) -> MockNode {
    node(move |r| {
        let policy = json!({"policies": [{"jti": "attest-9", "issuer": "urn:i", "iat": 1_785_000_000u64,
            "document": {"policy_id": "accounts/eng", "display_name": "Engineers", "version": 5,
                "enforcement": "Enforce"}}]});
        let software = json!({"software": [{"jti": "attest-8", "issuer": "urn:i", "iat": 1_785_000_000u64,
            "document": {"package_id": "com.example", "display_name": "Editor", "version": "1.2",
                "action": "Install"}}]});
        let body = if r.path == "/v1/devices" {
            json!({"devices": [{"device_urn": "urn:dev", "hostname": "h"}]})
        } else if r.path.ends_with("/policies") {
            envelope(&format!("{os}-policies"), policy)
        } else {
            envelope(&format!("{os}-software"), software)
        };
        Some((200, body.to_string()))
    })
}

#[test]
fn device_policies_show_name_and_version() {
    for os in ["windows", "macos", "linux"] {
        let n = policy_node(os);
        let ran = n
            .dds(&["platform", os, "policies", "--device-urn", "urn:dev"])
            .ok()
            .says(&["accounts/eng   v5   Enforce   published 2026-07-25   Engineers"])
            .never_says(&["attest-9", "DDS_NODE_PUBKEY"]);
        assert!(ran.err.is_empty(), "{ran:?}");
        n.dds(&["platform", os, "software", "--device-urn", "urn:dev"])
            .ok()
            .says(&["com.example   1.2   Install   published 2026-07-25   Editor"]);
        let list = n
            .dds(&[
                "platform",
                os,
                "policies",
                "--device-urn",
                "urn:dev",
                "--json",
            ])
            .ok()
            .json();
        assert_eq!(list[0]["version"], 5);
    }
}

#[test]
fn a_mistyped_device_is_pointed_out() {
    policy_node("linux")
        .dds(&["platform", "linux", "policies", "--device-urn", "urn:typo"])
        .ok()
        .says(&[
            "Warning: no enrolled device has this URN",
            "dds platform devices",
        ]);
}

#[test]
fn a_reply_with_a_wrong_signature_is_refused_when_the_key_is_given() {
    let n = policy_node("linux");
    let args = [
        "--node-url",
        &n.url,
        "platform",
        "linux",
        "policies",
        "--device-urn",
        "urn:dev",
    ];
    let key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    let ran = Ran::new(command(&args).env("DDS_NODE_PUBKEY", key).output().unwrap());
    ran.failed()
        .says(&["not signed by the node", "Do not trust it"]);
}

#[test]
fn bind_device_sends_one_account() {
    let bound = |outcome: &str| {
        json!({"device_urn": "urn:dev", "principal": {"kind": "unix_uid", "uid": 0},
            "outcome": outcome})
    };
    // Every command looks up the device afterwards.
    let bind_node = |answer: Value| {
        node(move |r| {
            Some(match r.path.as_str() {
                "/v1/devices" => (
                    200,
                    json!({"devices": [{"device_urn": "urn:dev"}]}).to_string(),
                ),
                _ if r.body["replace"] == true || answer["error"].is_null() => {
                    (200, answer.to_string())
                }
                _ => (409, answer.to_string()),
            })
        })
    };
    let n = bind_node(bound("established"));
    n.dds(&[
        "platform",
        "bind-device",
        "--device-urn",
        "urn:dev",
        "--uid",
        "0",
    ])
    .ok()
    .says(&["From now on the account with UID 0 acts for device urn:dev."])
    .never_says(&["Warning"]);
    let sent = n.requests()[0].clone();
    assert_eq!(sent.path, "/v1/admin/device-binding");
    assert_eq!(sent.body, json!({"device_urn": "urn:dev", "uid": 0}));
    let bind = ["platform", "bind-device", "--device-urn", "urn:dev"];
    let ran = n.dds(&bind);
    assert_eq!(ran.code, Some(2), "an account is required");
    ran.says(&["--uid <UID>", "--sid <SID>"]);
    let ran = n.dds(&[&bind[..], &["--uid", "0", "--sid", "S-1-5-18"]].concat());
    assert_eq!(ran.code, Some(2), "one account");
    let taken = bind_node(json!({"error": "device_already_bound",
        "message": "This device is already assigned to uid 502. To move it to uid 0, send the \
                    request again with \"replace\": true."}));
    let args = [
        "platform",
        "bind-device",
        "--device-urn",
        "urn:dev",
        "--uid",
        "0",
    ];
    assert_eq!(
        taken.dds(&args).failed().err,
        "Error: This device is already assigned to uid 502. Nothing was changed. To move it to \
         this account, add --replace.\n"
    );
    taken.dds(&[&args[..], &["--replace"]].concat()).ok();
    // A node up to 1.8.4 shows its own data types, and cannot replace.
    let old = answers(
        409,
        json!({"error": "device_urn is already bound to a different principal (UnixUid { uid: 501 })"}),
    );
    for args in [args.to_vec(), [&args[..], &["--replace"]].concat()] {
        old.dds(&args)
            .failed()
            .says(&[
                "already belongs to another account",
                "too old to move it. Nothing was changed. Update DDS on this machine",
            ])
            .never_says(&["UnixUid"]);
    }
    // The node binds a mistyped device too.
    n.dds(&[
        "platform",
        "bind-device",
        "--device-urn",
        "urn:typo",
        "--uid",
        "0",
    ])
    .ok()
    .says(&["Warning: no enrolled device has this URN"]);
    bind_node(bound("unchanged"))
        .dds(&[
            "platform",
            "bind-device",
            "--device-urn",
            "urn:dev",
            "--sid",
            "S-1-5-18",
        ])
        .ok()
        .says(&["Nothing to do: the account S-1-5-18 already acts for device urn:dev."]);
}

#[test]
fn confirm_replication_tells_the_three_outcomes_apart() {
    let args = ["debug", "confirm-replication", "--jti", "a", "--jti", "b"];
    let answer = |n: u64, confirmed: Value| {
        answers(
            200,
            json!({"admitted_connected": n, "confirmed_jtis": confirmed, "results": []}),
        )
    };
    let all = answer(2, json!(["a", "b"]));
    all.dds(&args)
        .ok()
        .says(&["Confirmed: at least one other machine"]);
    assert_eq!(all.request().param("jtis"), Some("a%2Cb"));
    answer(2, json!(["a"]))
        .dds(&args)
        .failed()
        .says(&["Not confirmed yet", ": b."]);
    answer(0, json!([]))
        .dds(&args)
        .failed()
        .says(&["No other machine is connected right now"]);
}

#[test]
fn rotate_needs_the_network_part_of_the_node() {
    let message = "The node's network part is not running. Restart the DDS node and try again.";
    answers(
        503,
        json!({"error": "network_part_down", "message": message}),
    )
    .dds(&["pq", "rotate"])
    .failed()
    .says(&[message, "(code: network_part_down)"]);
    node(|_| Some((200, String::new())))
        .dds(&["pq", "rotate"])
        .ok()
        .says(&["The encryption key was changed"]);
}

// ---------------------------------------------------------------- audit

type Log = Arc<Mutex<Vec<Value>>>;

/// A log signed the way the node signs it.
fn chain(events: &[(&str, u64)]) -> Vec<Value> {
    let node = dds_core::identity::Identity::generate("node", &mut rand::rngs::OsRng);
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut prev = Vec::new();
    events
        .iter()
        .map(|(action, ts)| {
            let e = dds_core::audit::AuditLogEntry::sign_ed25519_chained(
                *action,
                b"token".to_vec(),
                node.id.to_urn(),
                &node.signing_key,
                *ts,
                std::mem::take(&mut prev),
            )
            .unwrap();
            prev = e.chain_hash().unwrap();
            let mut cbor = Vec::new();
            ciborium::into_writer(&e, &mut cbor).unwrap();
            json!({"action": action, "node_urn": e.node_urn, "timestamp": ts,
                "token_cbor_b64": b64.encode(b"token"), "entry_cbor_b64": b64.encode(&cbor),
                "chain_hash_hex": hex::encode(&prev), "prev_hash_hex": hex::encode(&e.prev_hash)})
        })
        .collect()
}

/// `/v1/audit/entries` (and `/v1/status`). With `enabled` this is a current
/// node: the filters come before `limit`, an answer has at most `PAGE`
/// entries, oldest first unless only `limit` is given, and `after` continues
/// after the entry with that hash. Without it a node up to 1.8.4: everything,
/// or the newest `limit` entries newest first, and `since` applied after that.
fn audit_node(log: Log, enabled: Option<bool>) -> MockNode {
    node(move |r| {
        let answer = audit_answer(r, &log.lock().unwrap(), enabled);
        let status = if answer["error"].is_null() { 200 } else { 400 };
        Some((status, answer.to_string()))
    })
}

const PAGE: usize = 1000;
const MAX_PAGE: usize = 5000;

fn audit_answer(r: &Request, log: &[Value], enabled: Option<bool>) -> Value {
    if r.path == "/v1/status" {
        return status_body();
    }
    let since = r.param("since").and_then(|s| s.parse::<u64>().ok());
    let limit = r.param("limit").and_then(|s| s.parse::<usize>().ok());
    let late = |e: &Value| since.is_none_or(|s| e["timestamp"].as_u64().unwrap() >= s);
    let wanted = |e: &Value| r.param("action").is_none_or(|a| e["action"] == a);
    let mut entries = log.to_vec();
    let mut body = json!({});
    if let Some(enabled) = enabled {
        let refused = |message: &str| json!({"error": "invalid_request", "message": message});
        if limit.is_some_and(|l| l > MAX_PAGE) {
            return refused("limit can be at most 5000. To read more, continue with after= and …");
        }
        if let Some(hash) = r.param("after").filter(|h| !h.is_empty()) {
            // The last entry that was removed is still named by the next.
            let next = entries.iter().position(|e| e["prev_hash_hex"] == hash);
            let last = entries.last().is_some_and(|e| e["chain_hash_hex"] == hash);
            let Some(start) = next.or(last.then_some(entries.len())) else {
                return refused("The entry to continue from is not in this machine's audit log. …");
            };
            entries.drain(..start);
        }
        entries.retain(|e| late(e) && wanted(e));
        if limit.is_some() && since.is_none() && r.param("after").is_none() {
            entries.reverse();
        }
        entries.truncate(limit.unwrap_or(PAGE));
        body["audit_log_enabled"] = json!(enabled);
        body["chain_length"] = json!(log.len());
    } else {
        entries.retain(wanted);
        if let Some(limit) = limit {
            entries.reverse();
            entries.truncate(limit);
        }
        entries.retain(late);
    }
    body["total"] = json!(entries.len());
    body["entries"] = json!(entries);
    body
}

/// Every audit test runs against a current and an older node.
fn both(log: &[Value], check: impl Fn(&MockNode)) {
    for enabled in [Some(true), None] {
        check(&audit_node(Arc::new(Mutex::new(log.to_vec())), enabled));
    }
}

#[test]
fn audit_list_is_newest_first_with_dates_and_a_limit() {
    let log = chain(&[
        ("attest", 1_785_000_000),
        ("vouch", 1_785_000_060),
        ("burn", 1_785_000_120),
    ]);
    both(&log, |n| {
        let ran = n.dds(&["audit", "list"]).ok();
        let lines: Vec<&str> = ran.out.lines().collect();
        assert!(
            lines[0].starts_with("2026-07-25T17:22:00Z  burn"),
            "{ran:?}"
        );
        assert!(
            lines[2].starts_with("2026-07-25T17:20:00Z  attest"),
            "{ran:?}"
        );
        assert_eq!(n.request().param("limit"), Some("50"));
        let ran = n.dds(&["audit", "list", "--limit", "2"]).ok();
        assert!(ran.out.starts_with("2026-07-25T17:22:00Z  burn"), "{ran:?}");
        assert!(!ran.out.contains("attest"));
        ran.says(&["Showing the newest 2", "Use --limit to see more."]);
        n.dds(&["audit", "list", "--action", "x"])
            .ok()
            .says(&["No audit entries match action 'x'."]);
    });
}

/// The node refuses to send more than 5000 at once.
#[test]
fn audit_list_can_show_more_than_one_answer_holds() {
    let events: Vec<(&str, u64)> = (0..5100u64).map(|i| ("attest", i)).collect();
    both(&chain(&events), |n| {
        let ran = n.dds(&["audit", "list", "--limit", "5050"]).ok();
        assert!(ran.out.starts_with("1970-01-01T01:24:59Z  attest"));
        assert_eq!(ran.out.matches("  attest").count(), 5050);
        ran.says(&["Showing the newest 5050", "Use --limit to see more."])
            .never_says(&["after="]);
        n.dds(&["audit", "list", "--limit", "9000"])
            .ok()
            .says(&["5100 entries, newest first."]);
    });
}

/// The node records its events also with `audit_log_enabled = false`; the
/// tool said that it does not.
#[test]
fn the_audit_setting_is_described_as_it_works() {
    let log = chain(&[("attest", 1000), ("vouch", 2000)]);
    let n = audit_node(Arc::new(Mutex::new(log)), Some(false));
    for args in [
        &["audit", "list"][..],
        &["audit", "tail"],
        &["audit", "verify"],
        &["stats"],
    ] {
        n.dds(args)
            .ok()
            .never_says(&["turned off", "Turned off", "not recorded", "no events"]);
    }
    n.dds(&["audit", "list"])
        .ok()
        .says(&["Old entries are never removed", "recorded all the same"]);
    n.dds(&["stats"]).ok().says(&["never removed"]);

    for enabled in [Some(false), Some(true), None] {
        let empty = audit_node(Log::default(), enabled);
        empty
            .dds(&["audit", "list"])
            .ok()
            .says(&["The audit log is empty."]);
        empty
            .dds(&["audit", "verify"])
            .ok()
            .says(&["nothing to check"]);
    }
}

#[test]
fn audit_verify_accepts_a_log_with_old_entries_removed() {
    let log = chain(&[("a", 100), ("b", 200), ("a", 300), ("b", 400), ("a", 500)]);
    both(&log, |n| {
        n.dds(&["audit", "verify"])
            .ok()
            .says(&["OK (5 entries", "Newest entry: 1970-01-01T00:08:20Z"])
            .never_says(&["Older entries"]);
    });
    both(&log[2..], |n| {
        n.dds(&["audit", "verify"]).ok().says(&[
            "OK (3 entries",
            "The log starts at 1970-01-01T00:05:00Z",
            "Older entries are not on this node",
        ]);
    });
}

#[test]
fn audit_verify_finds_a_removed_entry() {
    let mut log = chain(&[("a", 1), ("b", 2), ("c", 3), ("d", 4)]);
    log.remove(1);
    both(&log, |n| {
        n.dds(&["audit", "verify"]).failed().says(&[
            "The audit log was changed: entry 2 of 3 (c, ",
            "altered or removed",
        ]);
    });
}

#[test]
fn audit_verify_with_an_action_checks_the_whole_chain() {
    let log = chain(&[("attest", 1), ("vouch", 2), ("attest", 3), ("vouch", 4)]);
    both(&log, |n| {
        n.dds(&["audit", "verify", "--action", "attest"])
            .ok()
            .says(&["OK (4 entries", "With action 'attest': 2"]);
        assert!(n.requests().iter().all(|r| r.param("action").is_none()));
    });
}

/// Longer than one answer, with a page border inside one second.
#[test]
fn a_long_log_is_read_completely_and_in_order() {
    let events: Vec<(&str, u64)> = (0..2300u64).map(|i| ("attest", 1000 + i / 7)).collect();
    let log = chain(&events);
    both(&log, |n| {
        n.dds(&["audit", "verify"]).ok().says(&["OK (2300 entries"]);
        let ran = n.dds(&["audit", "tail"]).ok();
        let hashes: Vec<String> = ran
            .out
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["chain_hash"].to_string())
            .collect();
        let expected: Vec<String> = log
            .iter()
            .map(|e| e["chain_hash_hex"].to_string())
            .collect();
        assert!(hashes == expected, "{} of {}", hashes.len(), expected.len());
    });
}

/// A node that cuts its answer but cannot continue it: say so instead of
/// calling the log changed or exporting a part of it.
#[test]
fn an_answer_that_cannot_be_completed_is_not_called_tampering() {
    let events: Vec<(&str, u64)> = (0..1500u64).map(|i| ("attest", i)).collect();
    let log = chain(&events);
    let n = node(move |r| {
        let mut r = r.clone();
        r.query = r.query.replace("after=", "unknown=");
        Some((200, audit_answer(&r, &log, Some(true)).to_string()))
    });
    n.dds(&["audit", "verify"])
        .failed()
        .says(&[
            "not complete",
            "1000 of 1500",
            "not known whether the log is intact",
        ])
        .never_says(&["was changed", "OK"]);
    n.dds(&["audit", "export"])
        .failed()
        .says(&["nothing was exported"]);
}

#[test]
fn audit_export_writes_a_private_file_for_the_period() {
    let log = chain(&[("a", 10), ("b", 20), ("c", 30)]);
    let dir = tempfile::tempdir().unwrap();
    both(&log, |n| {
        let out = dir.path().join("e.jsonl");
        let path = out.to_str().unwrap();
        n.dds(&[
            "audit", "export", "--since", "15", "--until", "25", "--out", path,
        ])
        .ok()
        .says(&["Exported 1 audit entry to"]);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("\"action\":\"b\"") && text.contains("\"sig_ok\":true"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    });
}

/// `dds audit tail --follow-interval 1`, with its output as it arrives.
struct Tail {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Tail {
    fn start(url: &str, more: &[&str]) -> Self {
        let args = ["--node-url", url, "audit", "tail", "--follow-interval", "1"];
        let mut child = command(&[&args[..], more].concat())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = std::sync::mpsc::channel();
        let out: [Box<dyn Read + Send>; 2] = [
            Box::new(child.stdout.take().unwrap()),
            Box::new(child.stderr.take().unwrap()),
        ];
        for stream in out {
            let tx = tx.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let _ = tx.send(line);
                }
            });
        }
        Self { child, lines }
    }

    #[track_caller]
    fn next(&self) -> String {
        self.lines
            .recv_timeout(Duration::from_secs(20))
            .expect("the tail printed nothing")
    }

    /// The action of the next event.
    #[track_caller]
    fn action(&self) -> String {
        let line = self.next();
        let v: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("{line}"));
        v["action"].as_str().unwrap().to_string()
    }
}

impl Drop for Tail {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn audit_tail_follow_emits_late_entries_of_the_same_second() {
    let all = chain(&[("a", 100), ("b", 100), ("c", 100), ("d", 101)]);
    for enabled in [Some(true), None] {
        let log: Log = Arc::new(Mutex::new(all[..1].to_vec()));
        let n = audit_node(log.clone(), enabled);
        let tail = Tail::start(&n.url, &[]);
        assert_eq!(tail.action(), "a");
        log.lock().unwrap().extend_from_slice(&all[1..3]);
        assert_eq!((tail.action(), tail.action()), ("b".into(), "c".into()));
        log.lock().unwrap().push(all[3].clone());
        assert_eq!(tail.action(), "d", "nothing twice, nothing lost");
    }
}

/// An hour of events would otherwise be missing in the log collector after
/// the clock was corrected by an hour.
#[test]
fn audit_tail_finds_entries_with_an_earlier_time() {
    let all = chain(&[("a", 5000), ("b", 1400), ("c", 1500), ("d", 5001)]);
    let log: Log = Arc::new(Mutex::new(all[..1].to_vec()));
    let n = audit_node(log.clone(), Some(true));
    let tail = Tail::start(&n.url, &[]);
    assert_eq!(tail.action(), "a");
    log.lock().unwrap().push(all[1].clone());
    assert_eq!(tail.action(), "b");
    log.lock().unwrap().extend_from_slice(&all[2..]);
    assert_eq!((tail.action(), tail.action()), ("c".into(), "d".into()));
}

/// The retention settings can remove the entry a state file ends with.
#[test]
fn audit_tail_goes_on_when_its_last_entry_was_removed() {
    let all = chain(&[("a", 100), ("b", 101), ("c", 102), ("d", 103)]);
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("audit.state");
    let args = ["audit", "tail", "--state-file", state.to_str().unwrap()];
    let log: Log = Arc::new(Mutex::new(all[..1].to_vec()));
    let n = audit_node(log.clone(), Some(true));
    n.dds(&args).ok().says(&["\"action\":\"a\""]);
    *log.lock().unwrap() = all[2..].to_vec();
    let ran = n.dds(&args).ok();
    assert_eq!(ran.out.lines().count(), 2, "{ran:?}");
    ran.says(&["\"action\":\"c\"", "\"action\":\"d\""]);
}

#[test]
fn audit_tail_follow_survives_a_restart_of_the_node() {
    let all = chain(&[("a", 100), ("b", 101)]);
    let first = audit_node(Arc::new(Mutex::new(all[..1].to_vec())), Some(true));
    let address = first.url.trim_start_matches("http://").to_string();
    let tail = Tail::start(&first.url, &[]);
    assert_eq!(tail.action(), "a");
    drop(first);
    let note = tail.next();
    assert!(
        note.contains("not running") && note.contains("Trying again every 1 seconds"),
        "{note}"
    );
    // The next failures are not repeated; then the same address answers.
    std::thread::sleep(Duration::from_millis(1500));
    let log: Log = Arc::new(Mutex::new(all));
    let _second = MockNode::on(
        TcpListener::bind(address).unwrap(),
        Arc::new(move |r: &Request| {
            Some((
                200,
                audit_answer(r, &log.lock().unwrap(), Some(true)).to_string(),
            ))
        }),
    );
    assert!(tail.next().contains("answers again"));
    assert_eq!(tail.action(), "b");
}

#[test]
fn audit_tail_does_not_retry_what_cannot_get_better() {
    let n = answers(403, json!({"error": "not_authorized"}));
    n.dds(&["audit", "tail", "--follow-interval", "1"])
        .failed()
        .says(&["administrator rights"]);
}

#[test]
fn audit_tail_state_file_continues_where_it_stopped() {
    let all = chain(&[("a", 100), ("b", 100), ("c", 102)]);
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("audit.state");
    let args = ["audit", "tail", "--state-file", state.to_str().unwrap()];
    let log: Log = Arc::new(Mutex::new(all[..1].to_vec()));
    let n = audit_node(log.clone(), Some(true));
    assert_eq!(n.dds(&args).ok().out.lines().count(), 1);
    assert_eq!(n.dds(&args).ok().out, "", "already sent");
    *log.lock().unwrap() = all;
    let ran = n.dds(&args).ok();
    assert_eq!(ran.out.lines().count(), 2, "{ran:?}");
    assert!(ran.out.contains("\"action\":\"b\"") && ran.out.contains("\"action\":\"c\""));
    std::fs::write(&state, "garbage").unwrap();
    n.dds(&args).failed().says(&["is damaged", "Delete it"]);
}
