//! What each function of `NativeNode` does, in plain Rust, so that it is
//! tested on any computer. Every function returns the JSON for Kotlin.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use dds_node::embed::EmbeddedNode;
use dds_node::{identity_store, join};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::log;

struct Running {
    data_dir: PathBuf,
    node: Arc<EmbeddedNode>,
}

/// The node of this app, if it was started. Held only to look or to swap, so
/// that asking never waits for a start.
static NODE: Mutex<Option<Running>> = Mutex::new(None);
/// Held by whatever starts or stops the node or writes its files, so that
/// these happen one at a time.
static CHANGES: Mutex<()> = Mutex::new(());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The reply for an error.
pub fn failed(error: &str) -> String {
    json!({ "ok": false, "error": error }).to_string()
}

fn reply(result: Result<Value, String>) -> String {
    match result {
        Ok(mut fields) => {
            fields["ok"] = json!(true);
            fields.to_string()
        }
        Err(error) => failed(&error),
    }
}

/// Like [`reply`], for the steps whose failure belongs in the log.
fn logged(what: &str, result: Result<Value, String>) -> String {
    if let Err(error) = &result {
        tracing::warn!("{what} failed: {error}");
    }
    reply(result)
}

fn text(passphrase: &[u8]) -> Result<Zeroizing<String>, String> {
    std::str::from_utf8(passphrase)
        .ok()
        .filter(|p| !p.is_empty())
        .map(|p| Zeroizing::new(p.to_string()))
        .ok_or_else(|| "The passphrase of the key files is missing.".into())
}

fn current() -> Option<Arc<EmbeddedNode>> {
    lock(&NODE)
        .as_ref()
        .map(|running| Arc::clone(&running.node))
}

/// The passphrase of the key files from here on. A node that runs keeps the
/// one it was started with: it writes those files too.
fn use_passphrase(passphrase: Zeroizing<String>) {
    if !current().is_some_and(|node| node.is_running()) {
        identity_store::set_passphrase(Some(passphrase));
    }
}

fn take_and_stop() {
    let old = lock(&NODE).take();
    if let Some(old) = old {
        old.node.stop();
    }
}

/// Start the node of `data_dir`. Doing it again while it runs does nothing.
pub fn start(data_dir: &str, passphrase: &[u8]) -> String {
    let data_dir = Path::new(data_dir);
    log::to(data_dir);
    let started = || {
        let passphrase = text(passphrase)?;
        let _changes = lock(&CHANGES);
        if let Some(running) = lock(&NODE).as_ref()
            && running.data_dir == data_dir
            && running.node.is_running()
        {
            return Ok(json!({ "peer_id": running.node.peer_id() }));
        }
        // What is left of a node that stopped by itself.
        take_and_stop();
        let config = data_dir.join(join::CONFIG_FILE);
        if !config.is_file() {
            return Err("This device has not joined a domain yet.".to_string());
        }
        let node = Arc::new(EmbeddedNode::start(&config, Some(passphrase))?);
        let peer_id = node.peer_id().to_string();
        *lock(&NODE) = Some(Running {
            data_dir: data_dir.to_path_buf(),
            node,
        });
        Ok(json!({ "peer_id": peer_id }))
    };
    logged("Starting the node", started())
}

pub fn stop() -> String {
    let _changes = lock(&CHANGES);
    take_and_stop();
    reply(Ok(json!({})))
}

pub fn state() -> String {
    let node = current();
    reply(Ok(json!({
        "running": node.as_ref().is_some_and(|n| n.is_running()),
        "exit_reason": node.and_then(|n| n.exit_reason()),
    })))
}

pub fn request(method: &str, path: &str, body: Option<&str>) -> String {
    reply(match current() {
        None => Err("The node is not running.".into()),
        Some(node) => node
            .request(method, path, body)
            .map(|answer| json!({ "status": answer.status, "body": answer.body })),
    })
}

/// Make the device's keys, if needed, and its join request.
pub fn create_join_request(data_dir: &str, passphrase: &[u8], device_name: &str) -> String {
    let data_dir = Path::new(data_dir);
    log::to(data_dir);
    let made = || {
        let passphrase = text(passphrase)?;
        let _changes = lock(&CHANGES);
        use_passphrase(passphrase);
        let created = join::create_request(data_dir, device_name)?;
        tracing::info!(peer_id = %created.peer_id, "made a join request");
        Ok(json!({
            "peer_id": created.peer_id,
            "request": created.request,
            "file_name": created.file_name,
        }))
    };
    logged("Making the join request", made())
}

pub fn inspect_join_file(data_dir: &str, passphrase: &[u8], file: &[u8]) -> String {
    let data_dir = Path::new(data_dir);
    log::to(data_dir);
    let looked = || {
        let passphrase = text(passphrase)?;
        let _changes = lock(&CHANGES);
        use_passphrase(passphrase);
        let info = join::inspect(data_dir, file)?;
        Ok(json!({
            "domain_name": info.domain_name,
            "domain_id": info.domain_id,
            "fingerprint": info.fingerprint,
            "peer_addresses": info.peer_addresses,
            "expires_at": info.expires_at,
        }))
    };
    logged("Reading the join file", looked())
}

pub fn apply_join_file(data_dir: &str, passphrase: &[u8], file: &[u8]) -> String {
    let data_dir = Path::new(data_dir);
    log::to(data_dir);
    let joined = || {
        let passphrase = text(passphrase)?;
        let _changes = lock(&CHANGES);
        use_passphrase(passphrase);
        let info = join::apply(data_dir, file)?;
        tracing::info!(domain = %info.domain_id, "joined the domain");
        Ok(json!({}))
    };
    logged("Joining", joined())
}

pub fn log_tail(data_dir: &str, max_lines: i32) -> String {
    let lines = log::tail(Path::new(data_dir), usize::try_from(max_lines).unwrap_or(0));
    reply(Ok(json!({ "lines": lines })))
}

#[cfg(test)]
mod tests {
    use dds_domain::DomainKey;
    use dds_domain::domain::to_hex;
    use dds_node::config::NodeConfig;

    use super::*;

    const SECRET: &[u8] = b"made at random by the app";

    #[track_caller]
    fn ok(reply: String) -> Value {
        let value: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(value["ok"], true, "{reply}");
        value
    }

    #[track_caller]
    fn error(reply: String) -> String {
        let value: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(value["ok"], false, "{reply}");
        value["error"].as_str().unwrap().to_string()
    }

    /// The join file a computer would answer `request` with.
    fn answer(computer: &Path, request: &str) -> String {
        let key = DomainKey::generate_hybrid("example.local", &mut rand::rngs::OsRng);
        let domain = key.domain();
        let config = NodeConfig::from_str(&format!(
            "data_dir = '{}'\norg_hash = \"acme\"\n\
             trusted_roots = [\"urn:vouchsafe:admin.aaaa\"]\n[network]\n\
             [domain]\nname = \"{}\"\nid = \"{}\"\npubkey = \"{}\"\npq_pubkey = \"{}\"\n",
            computer.display(),
            domain.name,
            domain.id,
            to_hex(&domain.pubkey),
            to_hex(domain.pq_pubkey.as_deref().unwrap()),
        ))
        .unwrap();
        let device = join::read_request(request.as_bytes()).unwrap();
        join::issue(
            &device,
            &join::Issue {
                config: &config,
                config_path: Path::new("dds.toml"),
                key: &key,
                domain: &domain,
                peer_addresses: &["/ip4/192.0.2.1/tcp/4001/p2p/\
                                   12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
                    .to_string()],
                issued_at: 1_700_000_000,
                expires_at: None,
            },
        )
        .unwrap()
        .text
    }

    /// One test, because the node of the app is one per process.
    #[test]
    fn the_app_joins_starts_asks_and_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("node");
        std::fs::create_dir(&dir).unwrap();
        let dir_text = dir.to_str().unwrap();

        assert_eq!(ok(state())["running"], false);
        assert_eq!(
            error(request("GET", "/v1/status", None)),
            "The node is not running."
        );
        assert!(error(start(dir_text, SECRET)).contains("not joined"));
        assert!(error(start(dir_text, b"")).contains("passphrase"));
        assert!(error(create_join_request(dir_text, b"\xff", "phone")).contains("passphrase"));

        let made = ok(create_join_request(dir_text, SECRET, "Pixel 9"));
        assert_eq!(made["file_name"], "Pixel-9.ddsreq");
        let file = answer(
            &tmp.path().join("computer"),
            made["request"].as_str().unwrap(),
        );

        let seen = ok(inspect_join_file(dir_text, SECRET, file.as_bytes()));
        assert_eq!(seen["domain_name"], "example.local");
        assert_eq!(seen["fingerprint"], join::fingerprint(file.as_bytes()));
        assert_eq!(seen["peer_addresses"].as_array().unwrap().len(), 1);
        assert_eq!(seen["expires_at"], Value::Null);
        assert!(
            error(inspect_join_file(dir_text, b"another", file.as_bytes()))
                .contains("Wrong passphrase")
        );
        assert!(error(apply_join_file(dir_text, SECRET, b"{}")).contains("not a join file"));

        ok(apply_join_file(dir_text, SECRET, file.as_bytes()));
        assert!(dir.join("dds.toml").is_file());

        assert!(error(start(dir_text, b"another")).contains("Wrong passphrase"));
        for _ in 0..3 {
            let peer_id = ok(start(dir_text, SECRET))["peer_id"].clone();
            assert_eq!(peer_id, made["peer_id"]);
            // Starting what runs already changes nothing.
            assert_eq!(ok(start(dir_text, SECRET))["peer_id"], peer_id);
            let now = ok(state());
            assert_eq!(now["running"], true);
            assert_eq!(now["exit_reason"], Value::Null);
            let reply = ok(request("GET", "/v1/status", None));
            assert_eq!(reply["status"], 200);
            let status: Value = serde_json::from_str(reply["body"].as_str().unwrap()).unwrap();
            assert_eq!(status["peer_id"], peer_id);
            // The app is the administrator of its own node (told by its user
            // ID, which Windows has not; there is no app there).
            #[cfg(unix)]
            assert_eq!(ok(request("GET", "/v1/audit/entries", None))["status"], 200);
            ok(stop());
            assert_eq!(ok(state())["running"], false);
        }
        ok(stop());

        let lines = ok(log_tail(dir_text, 1000))["lines"].clone();
        let log: Vec<&str> = lines
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap())
            .collect();
        assert!(
            log.iter().any(|l| l.contains("joined the domain")),
            "{log:?}"
        );
        assert!(
            log.iter().any(|l| l.contains("DDS node running")),
            "{log:?}"
        );
        assert!(
            !log.iter().any(|l| l.contains("made at random")),
            "the passphrase is in the log"
        );
        assert_eq!(
            ok(log_tail(dir_text, 1))["lines"].as_array().unwrap().len(),
            1
        );
        assert_eq!(ok(log_tail(dir_text, -1))["lines"], json!([]));
    }
}
