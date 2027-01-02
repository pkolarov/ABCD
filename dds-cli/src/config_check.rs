//! `dds debug config`: find what the node would refuse, or silently
//! ignore, in a dds.toml before the node is started with it.

use std::path::Path;

use dds_domain::local_node::HostOs;
use dds_net::websocket::check_tls_files;
use dds_node::config::{NodeConfig, unknown_settings};
use dds_node::p2p_identity::{self, P2pIdentityError};
use dds_node::provision::check_peer_address;
use dds_node::{domain_store, identity_store, run_checks};

/// A valid peer id, used only to run the node's own address parser on an
/// address that has none.
const ANY_PEER: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Findings {
    /// The node will not start.
    pub problems: Vec<String>,
    /// The node starts, but does not do what the file seems to say.
    pub warnings: Vec<String>,
}

/// Check a parsed config against the text it came from. `path` is the
/// file, as the messages name it.
pub fn check(text: &str, cfg: &NodeConfig, path: &Path) -> Findings {
    let mut f = Findings {
        warnings: unknown_settings(text)
            .iter()
            .map(|u| u.warning(path))
            .collect(),
        ..Default::default()
    };
    match run_checks::configured_domain(cfg, path) {
        Ok(_) => check_admission(cfg, path, &mut f),
        Err(e) => f.problems.push(e),
    }
    f.warnings.extend(run_checks::pq_not_checked(cfg, path));
    for (setting, listen) in cfg.network.listen_addrs() {
        match dds_net::discovery::parse_peer_multiaddr(&format!("{listen}/p2p/{ANY_PEER}")) {
            // A node cannot listen on a name.
            Ok((_, parsed)) if !listen.starts_with("/dns") => {
                if run_checks::listen_tls(setting, &parsed, &cfg.network).is_err() {
                    f.problems.push(format!(
                        "network.{setting} \"{listen}\" needs tls_cert_path and tls_key_path. \
                         Behind an HTTPS tunnel or proxy, listen with /ws instead."
                    ));
                }
            }
            _ => f.problems.push(format!(
                "network.{setting} \"{listen}\" is not usable. Write it like \
                 \"/ip4/0.0.0.0/tcp/4001\"."
            )),
        }
    }
    check_tls(cfg, &mut f);
    for address in &cfg.network.advertise_addrs {
        let named = if address.contains("/p2p/") {
            address.clone()
        } else {
            format!("{}/p2p/{ANY_PEER}", address.trim_end_matches('/'))
        };
        if check_peer_address(&named).is_err() {
            f.warnings.push(format!(
                "network.advertise_addrs entry \"{address}\" cannot be put into a bundle. \
                 Write it like \"/dns4/dds.example.com/tcp/443/wss\"."
            ));
        }
    }
    match check_api_addr(&cfg.network.api_addr, HostOs::current()) {
        Ok(None) => {}
        Ok(Some(warning)) => f.warnings.push(warning),
        Err(problem) => f.problems.push(problem),
    }
    for peer in &cfg.network.bootstrap_peers {
        match dds_net::discovery::parse_peer_multiaddr(peer) {
            Err(_) => f.warnings.push(format!(
                "network.bootstrap_peers entry \"{peer}\" is ignored. Write it like \
                 \"/ip4/192.0.2.10/tcp/4001/p2p/<peer id of that machine>\"."
            )),
            Ok(_) if run_checks::name_without_websocket(peer) => f.warnings.push(format!(
                "network.bootstrap_peers entry \"{peer}\" cannot be used: a name works \
                     only in an HTTPS address, which ends in /wss before /p2p. Otherwise use the \
                     IP address."
            )),
            Ok(_) => {}
        }
    }
    if cfg.expiry_scan_interval_secs == 0 {
        f.problems
            .push("expiry_scan_interval_secs must be more than 0.".to_string());
    }
    if cfg.domain.epoch_rotation_secs == 0 {
        f.problems
            .push("domain.epoch_rotation_secs must be more than 0.".to_string());
    }
    f
}

/// The TLS files the node reads when it starts.
fn check_tls(cfg: &NodeConfig, f: &mut Findings) {
    let files = cfg.network.tls_files();
    for file in [&files.cert_path, &files.key_path, &files.extra_ca_path]
        .into_iter()
        .flatten()
    {
        let denied = std::io::ErrorKind::PermissionDenied;
        if std::fs::File::open(file).is_err_and(|e| e.kind() == denied) {
            f.warnings.push(format!(
                "The TLS files were not checked: no permission to read {}. {}",
                file.display(),
                HostOs::current().elevate()
            ));
            return;
        }
    }
    if let Err(problem) = check_tls_files(&files) {
        f.problems.push(problem);
    }
}

/// The test the node makes before it starts: is this machine admitted to
/// the domain in the config?
fn check_admission(cfg: &NodeConfig, path: &Path, f: &mut Findings) {
    let cert = cfg.admission_path();
    let key = cfg.p2p_key_path();
    for file in [&cert, &key] {
        let denied = std::io::ErrorKind::PermissionDenied;
        if std::fs::File::open(file).is_err_and(|e| e.kind() == denied) {
            f.warnings.push(format!(
                "Whether this machine is admitted to the domain was not checked: no permission \
                 to read {}. {}",
                file.display(),
                HostOs::current().elevate()
            ));
            return;
        }
    }
    // Without the machine's own ID everything else can still be checked.
    let (peer_id, unknown) = match p2p_identity::load(&key) {
        Ok(k) => (k.public().to_peer_id().to_string(), None),
        Err(e) => {
            let named = domain_store::load_admission_cert(&cert);
            (named.map(|c| c.body.peer_id).unwrap_or_default(), Some(e))
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Err(problem) = run_checks::admission(cfg, path, &peer_id, now) {
        f.problems.push(problem);
        return;
    }
    match unknown {
        None => {}
        // Only the node itself knows the passphrase of its key.
        Some(P2pIdentityError::Crypto(_)) if key.exists() => f.warnings.push(format!(
            "Whether {} was made for this machine was not checked, because {} is protected by a \
             passphrase. The node checks it when it starts.",
            cert.display(),
            key.display()
        )),
        Some(_) if !key.exists() => f.problems.push(format!(
            "{} is missing. The node would make a new one, and {} does not fit a new one. Put the \
             file back, or ask your admin to admit this machine again.",
            key.display(),
            cert.display()
        )),
        Some(e) => f.problems.push(identity_store::key_file_error(&key, &e)),
    }
}

/// `Ok(Some(_))` is a warning: the address belongs to another system.
fn check_api_addr(addr: &str, os: HostOs) -> Result<Option<String>, String> {
    let wrong = |hint: &str| Err(format!("network.api_addr \"{addr}\" is not usable. {hint}"));
    if let Some(path) = addr.strip_prefix("unix:") {
        return match (path.is_empty(), os) {
            (true, _) => wrong("Write the socket path after \"unix:\"."),
            (_, HostOs::Windows) => Ok(Some(format!(
                "network.api_addr \"{addr}\" does not work on Windows; use \"pipe:dds-api\" there."
            ))),
            _ => Ok(None),
        };
    }
    if let Some(name) = addr.strip_prefix("pipe:") {
        return match (name.is_empty(), os) {
            (true, _) => wrong("Write the pipe name after \"pipe:\"."),
            (_, HostOs::Windows) => Ok(None),
            _ => Ok(Some(format!(
                "network.api_addr \"{addr}\" works only on Windows; use \"unix:<path>\" here."
            ))),
        };
    }
    match addr.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => Ok(None),
        _ => wrong("Write it like \"127.0.0.1:5551\" or \"unix:/var/lib/dds/dds.sock\"."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dds_domain::DomainKey;

    /// A machine that has joined: its folder, its peer ID and its domain.
    struct Machine {
        dir: tempfile::TempDir,
        peer_id: String,
        domain: DomainKey,
    }

    impl Machine {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let key = p2p_identity::load_or_create(&dir.path().join("p2p_key.bin")).unwrap();
            let machine = Machine {
                dir,
                peer_id: key.public().to_peer_id().to_string(),
                domain: DomainKey::from_secret_bytes("d", [7; 32]),
            };
            machine.admit(&machine.domain, &machine.peer_id, None);
            machine
        }

        fn file(&self, name: &str) -> std::path::PathBuf {
            self.dir.path().join(name)
        }

        fn admit(&self, domain: &DomainKey, peer_id: &str, expires_at: Option<u64>) {
            let cert = domain.issue_admission(peer_id.into(), 1_000, expires_at);
            domain_store::save_admission_cert(&self.file("admission.cbor"), &cert).unwrap();
        }

        fn findings(&self, edit: impl Fn(String) -> String) -> Findings {
            let domain = self.domain.domain();
            let text = edit(format!(
                "org_hash = \"x\"\ndata_dir = '{}'\n[network]\nmdns_enabled = false\n\
                 listen_addr = \"/ip4/0.0.0.0/tcp/4001\"\napi_addr = \"127.0.0.1:5551\"\n\
                 [domain]\nname = \"d\"\nid = \"{}\"\npubkey = \"{}\"\n",
                self.dir.path().display(),
                domain.id,
                hex::encode(domain.pubkey),
            ));
            let config = NodeConfig::from_str(&text).unwrap();
            check(&text, &config, &self.file("dds.toml"))
        }
    }

    /// A config the node starts with, apart from what `edit` changes.
    fn findings(edit: impl Fn(String) -> String) -> Findings {
        Machine::new().findings(edit)
    }

    #[test]
    fn a_certificate_the_node_refuses_is_a_problem() {
        let m = Machine::new();
        let one = |want: &str| {
            let f = m.findings(|t| t);
            assert_eq!((f.problems.len(), f.warnings.len()), (1, 0), "{f:?}");
            assert!(f.problems[0].contains(want), "{want}: {f:?}");
        };
        m.admit(&m.domain, "12D3KooWsomebody", None);
        one("was made for another machine");
        let other = DomainKey::from_secret_bytes("d", [8; 32]);
        m.admit(&other, &m.peer_id, None);
        one("is for another domain than the one in");
        m.admit(&m.domain, &m.peer_id, Some(2_000));
        one("expired on 1970-01-01");
        std::fs::write(m.file("admission.cbor"), b"x").unwrap();
        one("is damaged or incomplete");
        std::fs::remove_file(m.file("admission.cbor")).unwrap();
        one("is not part of a domain yet");

        // The node would make a new key, with a new peer ID.
        m.admit(&m.domain, &m.peer_id, None);
        std::fs::remove_file(m.file("p2p_key.bin")).unwrap();
        one("p2p_key.bin is missing");
        std::fs::write(m.file("p2p_key.bin"), b"x").unwrap();
        one("p2p_key.bin");
    }

    /// The packaged macOS node keeps the passphrase in the Keychain, where
    /// this command does not look. The rest is still checked.
    #[test]
    fn a_locked_key_leaves_only_the_machine_unchecked() {
        let m = Machine::new();
        std::fs::write(m.file("p2p_key.bin"), locked_key()).unwrap();
        let f = m.findings(|t| t);
        assert!(f.problems.is_empty(), "{f:?}");
        assert_eq!(f.warnings.len(), 1, "{f:?}");
        assert!(f.warnings[0].contains("protected by a passphrase"), "{f:?}");
        m.admit(&m.domain, &m.peer_id, Some(2_000));
        let f = m.findings(|t| t);
        assert!(f.problems[0].contains("expired on"), "{f:?}");
    }

    /// As `p2p_identity::save` writes it when a passphrase is set.
    fn locked_key() -> Vec<u8> {
        use ciborium::value::Value;
        let entry = |k: &str, v: Value| (Value::Text(k.into()), v);
        let map = Value::Map(vec![
            entry("v", Value::Integer(3.into())),
            entry("salt", Value::Bytes(vec![1; 16])),
            entry("nonce", Value::Bytes(vec![1; 12])),
            entry("m_cost", Value::Integer(65_536.into())),
            entry("t_cost", Value::Integer(3.into())),
            entry("p_cost", Value::Integer(4.into())),
            entry("key", Value::Bytes(vec![1; 64])),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).unwrap();
        out
    }

    #[test]
    fn a_hybrid_domain_without_its_second_key_is_a_warning() {
        let mut m = Machine::new();
        m.domain = DomainKey::generate_hybrid("d", &mut rand::rngs::OsRng);
        m.admit(&m.domain, &m.peer_id, None);
        domain_store::save_domain_file(&m.file("domain.toml"), &m.domain.domain()).unwrap();
        let f = m.findings(|t| t);
        assert!(f.problems.is_empty(), "{f:?}");
        assert_eq!(f.warnings.len(), 1, "{f:?}");
        assert!(f.warnings[0].contains("Copy the pq_pubkey line"), "{f:?}");
        let key = hex::encode(m.domain.domain().pq_pubkey.unwrap());
        let f = m.findings(|t| format!("{t}pq_pubkey = \"{key}\"\n"));
        assert_eq!(f, Findings::default());
    }

    #[test]
    fn a_good_file_has_no_findings() {
        assert_eq!(findings(|t| t), Findings::default());
    }

    #[test]
    fn a_misspelled_setting_is_named_with_the_right_one() {
        let f = findings(|t| t.replace("mdns_enabled", "mdns_enabeld"));
        assert_eq!(f.warnings.len(), 1, "{f:?}");
        assert!(
            f.warnings[0].contains("\"network.mdns_enabeld\"")
                && f.warnings[0].ends_with("Did you mean \"mdns_enabled\"?"),
            "{f:?}"
        );
        assert!(f.problems.is_empty());
        let f = findings(|t| t + "admision_path = \"/x\"\nsomething_else = 1\n");
        assert_eq!(f.warnings.len(), 2, "{f:?}");
        assert!(
            f.warnings[0].ends_with("Did you mean \"admission_path\"?"),
            "{f:?}"
        );
        assert!(f.warnings[1].ends_with("is ignored."), "{f:?}");
    }

    #[test]
    fn every_known_setting_is_accepted_even_when_empty() {
        let f = findings(|t| {
            format!(
                "trusted_roots = []\n{}pq_pubkey = \"\"\ncapabilities = []\n",
                t.replace("[network]\n", "[network]\nbootstrap_peers = []\n")
            )
        });
        assert_eq!(f, Findings::default());
    }

    #[test]
    fn what_stops_the_node_is_a_problem() {
        let one = |edit: &dyn Fn(String) -> String, want: &str| {
            let f = findings(edit);
            assert_eq!(f.problems.len(), 1, "{want}: {f:?}");
            assert!(f.problems[0].contains(want), "{want}: {f:?}");
        };
        one(
            &|t| t.replace("/ip4/0.0.0.0/tcp/4001", "0.0.0.0:4001"),
            "listen_addr",
        );
        one(&|t| t.replace("127.0.0.1:5551", "5551"), "api_addr");
        one(
            &|t| t.replace("id = \"dds-dom:", "id = \"dds-dom:zz"),
            "[domain] id",
        );
        one(
            &|t| t.replace("pubkey = \"", "pubkey = \"0"),
            "[domain] pubkey",
        );
        one(
            &|t| {
                t.replace(
                    "pubkey = \"",
                    &format!("pubkey = \"{}\" # ", "08".repeat(32)),
                )
            },
            "do not belong together",
        );
        one(&|t| t + "pq_pubkey = \"00\"\n", "pq_pubkey");
        one(
            &|t| t + "admission_path = \"/nowhere/a.cbor\"\n",
            "/nowhere/a.cbor",
        );
        one(&|t| t + "epoch_rotation_secs = 0\n", "epoch_rotation_secs");
    }

    #[test]
    fn a_bad_bootstrap_address_is_reported_as_ignored() {
        let f = findings(|t| {
            t.replace(
                "[network]",
                "[network]\nbootstrap_peers = [\"10.0.0.1:4001\"]",
            )
        });
        assert!(f.problems.is_empty());
        assert!(f.warnings[0].contains("10.0.0.1:4001") && f.warnings[0].contains("ignored"));
    }

    #[test]
    fn websocket_and_tls_settings_are_checked() {
        let with =
            |lines: &str| findings(|t| t.replace("[network]\n", &format!("[network]\n{lines}\n")));
        let good = with(
            "extra_listen_addrs = [\"/ip4/127.0.0.1/tcp/8443/ws\"]\n\
             advertise_addrs = [\"/dns4/dds.example.com/tcp/443/wss\"]\n\
             bootstrap_peers = [\"/dns4/dds.example.com/tcp/443/wss/p2p/\
             12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN\"]",
        );
        assert_eq!(good, Findings::default());

        let f = with("extra_listen_addrs = [\"/ip4/0.0.0.0/tcp/443/wss\", \"443\"]");
        assert_eq!(f.problems.len(), 2, "{f:?}");
        assert!(
            f.problems[0].contains("needs tls_cert_path and tls_key_path"),
            "{f:?}"
        );
        assert!(
            f.problems[1].starts_with("network.extra_listen_addrs \"443\" is not usable"),
            "{f:?}"
        );

        let f = with("tls_extra_ca_path = \"/nowhere/ca.pem\"");
        assert_eq!(f.problems.len(), 1, "{f:?}");
        assert!(
            f.problems[0].starts_with("tls_extra_ca_path /nowhere/ca.pem could not be read"),
            "{f:?}"
        );
        let f = with("tls_key_path = \"/nowhere/key.pem\"");
        assert!(f.problems[0].contains("belong together"), "{f:?}");

        let f = with(
            "advertise_addrs = [\"/dns4/dds.example.com/tcp/4001\"]\n\
             bootstrap_peers = [\"/dns4/dds.example.com/tcp/4001/p2p/\
             12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN\"]",
        );
        assert!(f.problems.is_empty(), "{f:?}");
        assert_eq!(f.warnings.len(), 2, "{f:?}");
        assert!(
            f.warnings[0].contains("cannot be put into a bundle"),
            "{f:?}"
        );
        assert!(f.warnings[1].contains("a name works only"), "{f:?}");
    }

    #[test]
    fn an_api_address_for_another_system_is_only_a_warning() {
        assert_eq!(check_api_addr("unix:/x", HostOs::Linux), Ok(None));
        assert_eq!(check_api_addr("pipe:dds-api", HostOs::Windows), Ok(None));
        assert!(matches!(
            check_api_addr("unix:/x", HostOs::Windows),
            Ok(Some(_))
        ));
        assert!(matches!(
            check_api_addr("pipe:dds-api", HostOs::MacOs),
            Ok(Some(_))
        ));
        assert!(check_api_addr("unix:", HostOs::Linux).is_err());
    }
}
