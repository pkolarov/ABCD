//! A phone joins a domain with a join request and a join file: the phone's
//! half is the library (`join`), the computer's half `dds-node admit-device`.

mod cli_support;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cli_support::*;
use dds_domain::AdmissionCert;
use dds_node::config::NodeConfig;
use dds_node::join;
use serde_json::{Value, json};

const ADMIN: &str = "urn:vouchsafe:admin.aaaa";
const PROMOTED: &str = "urn:vouchsafe:second.bbbb";
const ADDRESS: &str = "/ip4/192.0.2.10/tcp/4001";

/// A domain and the node of the computer that holds its key.
struct Home {
    lab: Lab,
    domain: PathBuf,
    computer: Node,
}

impl Home {
    fn new() -> Self {
        Self::with(&[])
    }

    /// `more` goes to `init-domain`.
    fn with(more: &[&str]) -> Self {
        let lab = Lab::new();
        let domain = lab.path("domain");
        let mut args = vec![
            "init-domain",
            "--name",
            "example.local",
            "--dir",
            s(&domain),
        ];
        args.extend_from_slice(more);
        run_env(&args, &[("DDS_DOMAIN_PASSPHRASE", "")]).ok();
        let computer = lab.node("computer", &lab.bundle(&domain, ""));
        computer.edit_config(|c| {
            c.replace(
                "trusted_roots = []",
                &format!(
                    "trusted_roots = [\"{ADMIN}\", \"{PROMOTED}\"]\n\
                     bootstrap_admin_urn = \"{ADMIN}\"\n\
                     promoted_roots = [\"{PROMOTED}\"]"
                ),
            )
            .replace(
                "mdns_enabled = false",
                &format!("mdns_enabled = false\nadvertise_addrs = [\"{ADDRESS}\"]"),
            )
        });
        Home {
            lab,
            domain,
            computer,
        }
    }

    /// Make a phone's request and write it to a file.
    fn phone(&self, name: &str) -> (PathBuf, PathBuf) {
        let dir = self.lab.path(name).join("node");
        let created = join::create_request(&dir, name).unwrap();
        let request = self.lab.path(&created.file_name);
        std::fs::write(&request, &created.request).unwrap();
        (dir, request)
    }

    fn admit(&self, request: &Path, more: &[&str]) -> Ran {
        let (key, domain) = (
            self.domain.join("domain_key.bin"),
            self.domain.join("domain.toml"),
        );
        let out = request.with_extension("ddsjoin");
        let config = self.computer.config();
        let mut args = vec![
            "admit-device",
            s(request),
            "--config",
            s(&config),
            "--out",
            s(&out),
            "--domain-key",
            s(&key),
            "--domain",
            s(&domain),
        ];
        // What the person reads off the phone.
        let shown = std::fs::read(request)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v["peer_id"].as_str().map(str::to_string));
        if let Some(shown) = shown.as_deref()
            && !more.contains(&"--peer-id")
        {
            args.extend_from_slice(&["--peer-id", shown]);
        }
        args.extend_from_slice(more);
        run(&args)
    }

    /// The join file of a new phone, and the phone's data directory.
    fn join_file(&self, name: &str) -> (PathBuf, Vec<u8>) {
        let (dir, request) = self.phone(name);
        self.admit(&request, &[]).ok();
        let file = std::fs::read(request.with_extension("ddsjoin")).unwrap();
        (dir, file)
    }
}

/// `file` with one field changed.
fn with(file: &[u8], field: &str, value: Value) -> Vec<u8> {
    let mut json: Value = serde_json::from_slice(file).unwrap();
    json[field] = value;
    serde_json::to_vec(&json).unwrap()
}

fn text(file: &[u8], field: &str) -> String {
    serde_json::from_slice::<Value>(file).unwrap()[field]
        .as_str()
        .unwrap()
        .to_string()
}

fn certificate(file: &[u8]) -> AdmissionCert {
    let cbor = BASE64.decode(text(file, "admission_cbor_b64")).unwrap();
    AdmissionCert::from_cbor(&cbor).unwrap()
}

fn with_certificate(file: &[u8], cert: &AdmissionCert) -> Vec<u8> {
    let b64 = BASE64.encode(cert.to_cbor().unwrap());
    with(file, "admission_cbor_b64", json!(b64))
}

/// Nothing of a join may be left behind when a file is refused.
#[track_caller]
fn refused(dir: &Path, file: &[u8], because: &str) {
    for result in [join::inspect(dir, file), join::apply(dir, file)] {
        let reason = result.expect_err("accepted");
        assert!(reason.contains(because), "{reason:?} lacks {because:?}");
    }
    for name in ["dds.toml", "admission.cbor", "tls-extra-ca.pem"] {
        assert!(!dir.join(name).exists(), "{name} was written");
    }
}

#[test]
fn a_join_file_makes_the_phone_a_member() {
    let home = Home::new();
    let (dir, request) = home.phone("Pixel 9");
    assert!(request.ends_with("Pixel-9.ddsreq"), "{}", request.display());
    let asked: Value = serde_json::from_slice(&std::fs::read(&request).unwrap()).unwrap();
    assert_eq!(asked["dds_join_request"], 1);
    assert_eq!(asked["device_name"], "Pixel 9");
    // The same keys again, so a second request is as good as the first.
    let again = join::create_request(&dir, "Pixel 9").unwrap();
    assert_eq!(asked["peer_id"], again.peer_id.as_str());

    let out = home.admit(&request, &["--ttl-days", "30"]).ok();
    let path = request.with_extension("ddsjoin");
    let file = std::fs::read(&path).unwrap();
    let code = join::fingerprint(&file);
    assert_eq!(code.len(), 64);
    assert_eq!(value(&out.stdout, "sha256:"), code);
    let shown = format!(
        "  {} {} {} {}\n",
        &code[0..4],
        &code[4..8],
        &code[8..12],
        &code[12..16]
    );
    assert!(out.stdout.contains(&shown), "{}", out.stdout);
    assert_eq!(value(&out.stdout, "peer_id:"), again.peer_id);

    // Nothing secret is in it.
    let listed = String::from_utf8(file.clone()).unwrap();
    assert!(!listed.contains("PRIVATE"), "{listed}");
    let json: Value = serde_json::from_slice(&file).unwrap();
    assert_eq!(json["trusted_roots"], json!([ADMIN]));
    assert_eq!(json["bootstrap_admin_urn"], ADMIN);

    let computer = home.computer.peer_id();
    let info = join::inspect(&dir, &file).unwrap();
    assert_eq!(info.domain_name, "example.local");
    assert!(info.domain_id.starts_with("dds-dom:"));
    assert_eq!(info.fingerprint, code);
    assert_eq!(info.peer_addresses, [format!("{ADDRESS}/p2p/{computer}")]);
    assert!(info.expires_at.is_some());
    assert!(!dir.join("dds.toml").exists(), "looking wrote it");

    join::apply(&dir, &file).unwrap();
    let written = std::fs::read_to_string(dir.join("dds.toml")).unwrap();
    assert!(dds_node::config::unknown_settings(&written).is_empty());
    let config = NodeConfig::from_file(&dir.join("dds.toml")).unwrap();
    assert_eq!(config.data_dir, dir);
    assert_eq!(config.org_hash, "acme");
    assert_eq!(config.trusted_roots, [ADMIN]);
    assert_eq!(config.bootstrap_admin_urn.as_deref(), Some(ADMIN));
    // Loopback is shared by all apps on a phone, so not there either.
    assert_eq!(config.network.listen_addr, "");
    assert_eq!(config.network.listen_addrs().count(), 0);
    assert!(!config.network.mdns_enabled);
    assert!(!config.self_update_apply);
    assert_eq!(config.network.bootstrap_peers, info.peer_addresses);
    assert_eq!(config.network.tls_extra_ca_path, None);
    assert_eq!(config.domain.id, info.domain_id);
    assert!(config.domain.pq_pubkey.is_some(), "a hybrid domain");
    assert_eq!(config.domain.capabilities, ["enc-v3"]);
    assert_eq!(config.admission_path(), dir.join("admission.cbor"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join("dds.toml"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o077, 0);
    }

    // Once is enough.
    let reason = join::apply(&dir, &file).unwrap_err();
    assert!(reason.contains("already belongs to a domain"), "{reason}");
    let reason = join::create_request(&dir, "Pixel 9").unwrap_err();
    assert!(reason.contains("already belongs to a domain"), "{reason}");
}

#[test]
fn a_domain_without_a_post_quantum_key_works_too() {
    let home = Home::with(&["--legacy"]);
    let (dir, file) = home.join_file("phone");
    join::apply(&dir, &file).unwrap();
    let config = NodeConfig::from_file(&dir.join("dds.toml")).unwrap();
    assert_eq!(config.domain.pq_pubkey, None);
    assert_eq!(certificate(&file).pq_signature, None);
}

#[test]
fn capabilities_switched_off_stay_off() {
    let home = Home::new();
    home.computer
        .edit_config(|c| c.replace("[domain]", "[domain]\ncapabilities = []"));
    let (dir, file) = home.join_file("phone");
    join::apply(&dir, &file).unwrap();
    let config = NodeConfig::from_file(&dir.join("dds.toml")).unwrap();
    assert!(config.domain.capabilities.is_empty());
}

#[test]
fn the_domain_files_are_found_in_the_data_directory() {
    let home = Home::new();
    let (_, request) = home.phone("phone");
    let config = home.computer.config();
    let out = request.with_extension("ddsjoin");
    let shown = text(&std::fs::read(&request).unwrap(), "peer_id");
    let args = [
        "admit-device",
        s(&request),
        "--config",
        s(&config),
        "--out",
        s(&out),
        "--peer-id",
        &shown,
    ];
    let error = run(&args).error(1);
    assert!(error.contains("--domain-key"), "{error}");
    assert!(!out.exists());
    for name in ["domain_key.bin", "domain.toml"] {
        std::fs::copy(home.domain.join(name), home.computer.data().join(name)).unwrap();
    }
    run(&args).ok();
    assert!(out.exists());
}

#[test]
fn addresses_come_from_the_config_or_the_command_line() {
    let home = Home::new();
    let computer = home.computer.peer_id();
    let (dir, request) = home.phone("phone");
    let tunnel = format!("/dns4/dds.example.com/tcp/443/wss/p2p/{computer}");
    let other = format!("/ip4/192.0.2.11/tcp/4001/p2p/{computer}");
    home.admit(
        &request,
        &[
            "--peer-address",
            &tunnel,
            "--peer-address",
            &format!("{other},{tunnel}"),
        ],
    )
    .ok();
    let file = std::fs::read(request.with_extension("ddsjoin")).unwrap();
    assert_eq!(
        join::inspect(&dir, &file).unwrap().peer_addresses,
        [tunnel.clone(), other, format!("{ADDRESS}/p2p/{computer}")]
    );
    std::fs::remove_file(request.with_extension("ddsjoin")).unwrap();

    let error = home
        .admit(&request, &["--peer-address", "/ip4/192.0.2.11/tcp/4001"])
        .error(1);
    assert!(error.contains("not an address"), "{error}");

    home.computer
        .edit_config(|c| c.replace(&format!("advertise_addrs = [\"{ADDRESS}\"]"), ""));
    let error = home.admit(&request, &[]).error(1);
    assert!(error.contains("advertise_addrs"), "{error}");
    assert!(error.contains("--peer-address"), "{error}");
    assert!(!request.with_extension("ddsjoin").exists());
    home.admit(&request, &["--peer-address", &tunnel]).ok();
}

#[test]
fn admit_device_refuses_what_it_cannot_trust() {
    let home = Home::new();
    let (_, request) = home.phone("phone");
    let good = std::fs::read(&request).unwrap();

    let refused = |content: &[u8], because: &str| {
        std::fs::write(&request, content).unwrap();
        let error = home.admit(&request, &[]).error(1);
        assert!(error.contains(because), "{error:?} lacks {because:?}");
        assert!(!request.with_extension("ddsjoin").exists());
    };
    refused(b"nonsense", "not a join request");
    refused(br#"{"dds_join":1}"#, "not a join request");
    refused(&vec![b' '; 20_000], "not a join request");
    refused(&with(&good, "dds_join_request", json!(2)), "newer version");
    refused(
        &with(&good, "peer_id", json!("12D3KooWnonsense")),
        "peer ID",
    );
    refused(
        &with(&good, "kem_pubkey_hex", json!("abcd")),
        "encryption key",
    );
    refused(
        &with(&good, "admission_pubkey_hex", json!("zz")),
        "admission key",
    );
    std::fs::write(&request, &good).unwrap();

    let error = run(&["admit-device", "--config", "x", "--out", "y"]).error(2);
    assert!(error.contains("<PHONE.ddsreq>"), "{error}");
    let error = run(&["admit-device", s(&request), "--out", "y"]).error(2);
    assert!(error.contains("--config"), "{error}");
    let error = home.admit(&request, &["--ttl-days", "0"]).error(2);
    assert!(error.contains("--ttl-days"), "{error}");

    // A request that is not the phone's: its file was swapped on the way.
    let (_, swapped) = home.phone("someone-else");
    let shown = text(&good, "peer_id");
    std::fs::copy(&swapped, &request).unwrap();
    let in_the_file = text(&std::fs::read(&swapped).unwrap(), "peer_id");
    let error = home.admit(&request, &["--peer-id", &shown]).error(1);
    assert!(error.contains("Nothing was signed"), "{error}");
    assert!(!error.contains(&in_the_file), "{error}");
    assert!(!request.with_extension("ddsjoin").exists());
    std::fs::write(&request, &good).unwrap();

    // With no terminal to ask at, the ID has to be given.
    let (key, domain) = (
        home.domain.join("domain_key.bin"),
        home.domain.join("domain.toml"),
    );
    let (config, out) = (home.computer.config(), request.with_extension("ddsjoin"));
    let error = run(&[
        "admit-device",
        s(&request),
        "--config",
        s(&config),
        "--out",
        s(&out),
        "--domain-key",
        s(&key),
        "--domain",
        s(&domain),
    ])
    .error(1);
    assert!(error.contains("--peer-id"), "{error}");
    assert!(!error.contains(&shown), "{error}");
    assert!(!out.exists());

    // The key of another domain.
    let other = home.lab.domain("other", "other.local", "");
    let (key, domain) = (other.join("domain_key.bin"), other.join("domain.toml"));
    let out = request.with_extension("ddsjoin");
    let config = home.computer.config();
    let shown = text(&good, "peer_id");
    let error = run(&[
        "admit-device",
        s(&request),
        "--config",
        s(&config),
        "--out",
        s(&out),
        "--domain-key",
        s(&key),
        "--domain",
        s(&domain),
        "--peer-id",
        &shown,
    ])
    .error(1);
    assert!(error.contains("another domain"), "{error}");
    assert!(!out.exists());

    // A config that lost track of the post-quantum key of its domain.
    home.computer.edit_config(|c| {
        c.lines()
            .map(|l| {
                if l.starts_with("pq_pubkey = ") {
                    "pq_pubkey = \"00\""
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    let error = home.admit(&request, &[]).error(1);
    assert!(error.contains("pq_pubkey"), "{error}");
}

#[test]
fn the_phone_refuses_a_certificate_that_does_not_fit() {
    let home = Home::new();
    let (dir, file) = home.join_file("phone");
    let (_, of_another_phone) = home.join_file("second");
    refused(&dir, &of_another_phone, "for another device");

    let good = certificate(&file);

    let mut cert = good.clone();
    cert.signature[0] ^= 1;
    refused(
        &dir,
        &with_certificate(&file, &cert),
        "not signed by its domain",
    );

    let mut cert = good.clone();
    cert.pq_signature.as_mut().unwrap()[0] ^= 1;
    refused(
        &dir,
        &with_certificate(&file, &cert),
        "not signed by its domain",
    );

    let mut cert = good.clone();
    cert.pq_signature = None;
    refused(
        &dir,
        &with_certificate(&file, &cert),
        "not signed by its domain",
    );

    // A later end than the domain signed.
    let mut cert = good.clone();
    cert.body.expires_at = Some(u64::MAX);
    refused(
        &dir,
        &with_certificate(&file, &cert),
        "not signed by its domain",
    );

    // The certificate of one domain, the description of another.
    let other = home.lab.domain("other", "other.local", "");
    let described = std::fs::read_to_string(other.join("domain.toml")).unwrap();
    refused(
        &dir,
        &with(&file, "domain_toml", json!(described)),
        "another domain",
    );

    // Expired: issued by the domain, long ago.
    let config = NodeConfig::from_file(&home.computer.config()).unwrap();
    let key = dds_node::domain_store::load_domain_key(&home.domain.join("domain_key.bin")).unwrap();
    let domain =
        dds_node::domain_store::load_domain_file(&home.domain.join("domain.toml")).unwrap();
    let request = join::create_request(&dir, "phone").unwrap();
    let old = join::issue(
        &join::read_request(request.request.as_bytes()).unwrap(),
        &join::Issue {
            config: &config,
            config_path: &home.computer.config(),
            key: &key,
            domain: &domain,
            peer_addresses: &[],
            issued_at: 1_000,
            expires_at: Some(2_000),
        },
    )
    .unwrap();
    refused(&dir, old.text.as_bytes(), "expired");

    // The untouched file is still good.
    join::inspect(&dir, &file).unwrap();
}

#[test]
fn the_phone_refuses_a_file_that_could_write_anything_else() {
    let home = Home::new();
    let (dir, file) = home.join_file("phone");
    let domain_toml = text(&file, "domain_toml");
    let address = format!("{ADDRESS}/p2p/{}", home.computer.peer_id());

    refused(&dir, b"nonsense", "not a join file");
    refused(&dir, b"{}", "not a join file");
    refused(&dir, &vec![b' '; 70_000], "not a join file");
    let request = join::create_request(&dir, "phone").unwrap();
    refused(&dir, request.request.as_bytes(), "join request itself");
    refused(&dir, &with(&file, "dds_join", json!(2)), "newer version");

    for (field, value, because) in [
        ("domain_toml", json!("nonsense"), "domain cannot be read"),
        (
            "domain_toml",
            json!(domain_toml.replace("example.local", "a\\\"\\nb")),
            "domain name",
        ),
        (
            "domain_toml",
            json!(domain_toml.replace("\"enc-v3\"", "\"a\\\"b\"")),
            "capabilities",
        ),
        (
            "org_hash",
            json!("a\"\nself_update_apply = true"),
            "org_hash",
        ),
        (
            "trusted_roots",
            json!(["urn:x\"]\n[network]"]),
            "administrators",
        ),
        ("trusted_roots", json!(vec![ADMIN; 65]), "administrators"),
        ("bootstrap_admin_urn", json!("admin"), "first administrator"),
        ("bootstrap_peers", json!([]), "addresses"),
        ("bootstrap_peers", json!(vec![&address; 9]), "addresses"),
        (
            "bootstrap_peers",
            json!(["/ip4/192.0.2.10/tcp/4001"]),
            "addresses",
        ),
        (
            "admission_cbor_b64",
            json!("!!!"),
            "certificate cannot be read",
        ),
        (
            "admission_cbor_b64",
            json!("AAAA"),
            "certificate cannot be read",
        ),
        (
            "tls_extra_ca_pem",
            json!("nonsense"),
            "certificate authority",
        ),
        (
            "tls_extra_ca_pem",
            json!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
            "certificate authority",
        ),
    ] {
        refused(&dir, &with(&file, field, value), because);
    }

    // A phone that made no request has no keys, and looking makes none.
    let empty = home.lab.path("empty");
    refused(&empty, &file, "no keys yet");
    assert!(!empty.join("p2p_key.bin").exists());

    join::apply(&dir, &file).unwrap();
}

#[test]
fn only_the_certificate_of_a_private_authority_travels() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let key = KeyPair::generate().unwrap();
    let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let authority = authority.self_signed(&key).unwrap();

    let home = Home::new();
    let path = home.lab.path("authority.pem");
    // The key does not belong in that file, but if it is there it stays.
    std::fs::write(&path, format!("{}{}", key.serialize_pem(), authority.pem())).unwrap();
    home.computer.edit_config(|c| {
        c.replace(
            "mdns_enabled = false",
            &format!(
                "mdns_enabled = false\ntls_extra_ca_path = '{}'",
                path.display()
            ),
        )
    });
    let (dir, file) = home.join_file("phone");
    let sent = text(&file, "tls_extra_ca_pem");
    assert!(sent.contains("BEGIN CERTIFICATE"), "{sent}");
    assert!(!sent.contains("PRIVATE"), "{sent}");

    join::apply(&dir, &file).unwrap();
    let config = NodeConfig::from_file(&dir.join("dds.toml")).unwrap();
    let written = config.network.tls_extra_ca_path.unwrap();
    assert_eq!(
        std::path::PathBuf::from(&written),
        dir.join("tls-extra-ca.pem")
    );
    assert_eq!(std::fs::read_to_string(written).unwrap(), sent);
}

#[test]
fn the_joined_phone_connects_to_the_computer() {
    let home = Home::new();
    let port = free_port();
    home.computer.edit_config(|c| {
        c.replace(
            "listen_addr = \"/ip4/127.0.0.1/tcp/0\"",
            &format!("listen_addr = \"/ip4/127.0.0.1/tcp/{port}\""),
        )
        .replace(ADDRESS, &format!("/ip4/127.0.0.1/tcp/{port}"))
    });
    let (dir, file) = home.join_file("phone");
    join::apply(&dir, &file).unwrap();

    // Listening before the phone dials: a failed dial is tried again late.
    let api = NodeConfig::from_file(&home.computer.config())
        .unwrap()
        .network
        .api_addr;
    let mut computer = Running::start(&home.computer, &[]);
    computer.wait_for_api(&api);
    let phone = dds_node::embed::EmbeddedNode::start(&dir.join("dds.toml"), None).unwrap();
    let begin = Instant::now();
    loop {
        let reply = phone.request("GET", "/v1/status", None).unwrap();
        let status: Value = serde_json::from_str(&reply.body).unwrap();
        // Admitted means each checked the other's certificate.
        if status["admitted_peers"] == 1 {
            break;
        }
        assert!(begin.elapsed() < Duration::from_secs(60), "{status}");
        std::thread::sleep(Duration::from_millis(100));
    }
    phone.stop();
}
