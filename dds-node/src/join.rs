//! A phone joins a domain with two small files, and never gets the domain key
//! (`platform/android/DESIGN.md`, section 3).
//!
//! 1. The phone makes its keys and writes a join request, `<name>.ddsreq`
//!    ([`create_request`]).
//! 2. The computer that holds the domain key answers with a join file,
//!    `<name>.ddsjoin` (`dds-node admit-device`: [`read_request`], [`issue`]).
//! 3. The phone checks the join file ([`inspect`]), the person compares its
//!    SHA-256 with the one the computer printed, and [`apply`] writes the
//!    phone's `dds.toml`.
//!
//! Neither file holds a secret. The join file may come from anyone, so all of
//! it is checked before anything is written.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use dds_core::key_provider::{AdmissionPublicKey, KeyProvider as _};
use dds_domain::domain::{from_hex, to_hex};
use dds_domain::{AdmissionCert, Domain, DomainKey, HYBRID_KEM_PUBKEY_LEN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use toml_edit::{Array, DocumentMut, Item, Table, value};

use crate::config::{NodeConfig, io_reason};
use crate::domain_store::{self, DomainFile};
use crate::epoch_key_store::EpochKeyStore;
use crate::identity_store::key_file_error;
use crate::key_provider::SoftwareKeyfile;
use crate::log_text::log_safe;
use crate::p2p_identity;
use crate::provision;

/// The configuration file of a node that joined, in its data directory.
pub const CONFIG_FILE: &str = "dds.toml";
/// The extra certificate authority of a join file, next to `dds.toml`.
pub const EXTRA_CA_FILE: &str = "tls-extra-ca.pem";
const ADMISSION_FILE: &str = "admission.cbor";
/// The keys of a device, as `NodeConfig` names them.
const KEY_FILES: [&str; 3] = ["p2p_key.bin", "epoch_keys.cbor", "admission_key.bin"];

const REQUEST_VERSION: u64 = 1;
const JOIN_VERSION: u64 = 1;

/// A join request is well below this.
pub const MAX_REQUEST_BYTES: u64 = 16 * 1024;
/// A join file, with its certificate authority, is well below this.
pub const MAX_JOIN_FILE_BYTES: u64 = 64 * 1024;
const MAX_ROOTS: usize = 64;
const MAX_PEERS: usize = 8;
const MAX_NAME: usize = 253;
const MAX_DEVICE_NAME: usize = 63;

const ALREADY_JOINED: &str = "This device already belongs to a domain. Leave the domain first.";

/// `<name>.ddsreq`.
#[derive(Debug, Serialize, Deserialize)]
struct RequestFile {
    dds_join_request: u64,
    peer_id: String,
    kem_pubkey_hex: String,
    admission_pubkey_hex: String,
    device_name: String,
    os: String,
}

/// `<name>.ddsjoin`.
#[derive(Debug, Serialize, Deserialize)]
struct JoinFile {
    dds_join: u64,
    domain_toml: String,
    admission_cbor_b64: String,
    org_hash: String,
    trusted_roots: Vec<String>,
    bootstrap_admin_urn: String,
    bootstrap_peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_extra_ca_pem: Option<String>,
}

/// The SHA-256 of a join file, as both sides show it: 64 hex digits.
pub fn fingerprint(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
}

// ---- The phone: the request ----

/// A join request the phone made, ready to be shared.
#[derive(Debug, Clone)]
pub struct CreatedRequest {
    pub peer_id: String,
    /// The text of the file.
    pub request: String,
    /// A file name that every system takes, ending in `.ddsreq`.
    pub file_name: String,
}

/// The public keys of this device, made on the first call.
struct DeviceKeys {
    peer_id: String,
    kem_pubkey: Vec<u8>,
    admission_pubkey: AdmissionPublicKey,
}

impl DeviceKeys {
    fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("Cannot create {}: {}", data_dir.display(), io_reason(&e)))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
        }

        let path = data_dir.join(KEY_FILES[0]);
        let keypair = p2p_identity::load_or_create(&path).map_err(|e| key_file_error(&path, &e))?;
        let peer_id = libp2p::PeerId::from(keypair.public()).to_string();

        let path = data_dir.join(KEY_FILES[1]);
        let is_new = !path.exists();
        let epoch_keys = EpochKeyStore::load_or_create(&path, &mut rand::thread_rng())
            .map_err(|e| key_file_error(&path, &e))?;
        if is_new {
            epoch_keys
                .save(&path)
                .map_err(|e| key_file_error(&path, &e))?;
        }

        let path = data_dir.join(KEY_FILES[2]);
        let admission_pubkey = SoftwareKeyfile::load_or_create(&path)
            .map_err(|e| key_file_error(&path, &e))?
            .public_key();

        Ok(DeviceKeys {
            peer_id,
            kem_pubkey: epoch_keys.kem_public().to_bytes(),
            admission_pubkey,
        })
    }
}

fn key_bytes(key: &AdmissionPublicKey) -> &[u8] {
    match key {
        AdmissionPublicKey::Ed25519(bytes) | AdmissionPublicKey::EcdsaP256(bytes) => bytes,
    }
}

/// A name a person can read back: no control characters, not too long.
fn device_name(given: &str) -> String {
    let name: String = given
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DEVICE_NAME)
        .collect();
    if name.is_empty() {
        "phone".into()
    } else {
        name
    }
}

fn request_file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let safe = safe.trim_matches(|c| matches!(c, '.' | '-'));
    let safe = if safe.is_empty() { "phone" } else { safe };
    format!("{safe}.ddsreq")
}

/// Make the keys of this device in `data_dir`, if they are not there yet, and
/// the join request that names their public halves.
pub fn create_request(data_dir: &Path, name: &str) -> Result<CreatedRequest, String> {
    if data_dir.join(CONFIG_FILE).exists() {
        return Err(ALREADY_JOINED.into());
    }
    let keys = DeviceKeys::load_or_create(data_dir)?;
    let name = device_name(name);
    let file = RequestFile {
        dds_join_request: REQUEST_VERSION,
        peer_id: keys.peer_id.clone(),
        kem_pubkey_hex: to_hex(&keys.kem_pubkey),
        admission_pubkey_hex: to_hex(key_bytes(&keys.admission_pubkey)),
        device_name: name.clone(),
        os: std::env::consts::OS.into(),
    };
    let request = serde_json::to_string_pretty(&file)
        .map_err(|e| format!("Cannot write the join request: {e}"))?;
    Ok(CreatedRequest {
        peer_id: keys.peer_id,
        request: request + "\n",
        file_name: request_file_name(&name),
    })
}

// ---- The computer: the join file ----

/// A join request that was read and checked.
#[derive(Debug, Clone)]
pub struct Device {
    pub peer_id: String,
    /// Safe to print.
    pub name: String,
    kem_pubkey: Vec<u8>,
    admission_pubkey: AdmissionPublicKey,
}

/// `Some(version)` when `bytes` is JSON with a number at `field`.
fn version_of(bytes: &[u8], field: &str) -> Option<u64> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()?
        .get(field)?
        .as_u64()
}

/// Read a `.ddsreq` file.
pub fn read_request(bytes: &[u8]) -> Result<Device, String> {
    const NOT_ONE: &str = "This is not a join request. It is the .ddsreq file that the phone \
                           made on its Join screen.";
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(NOT_ONE.into());
    }
    match version_of(bytes, "dds_join_request") {
        Some(REQUEST_VERSION) => {}
        Some(_) => {
            return Err("The join request is of a newer version. Update DDS here.".into());
        }
        None => return Err(NOT_ONE.into()),
    }
    let file: RequestFile = serde_json::from_slice(bytes).map_err(|_| NOT_ONE.to_string())?;

    let damaged = |what: &str| {
        format!("The {what} in the join request is not usable. Make a new request on the phone.")
    };
    let peer_id = file
        .peer_id
        .parse::<libp2p::PeerId>()
        .map_err(|_| damaged("peer ID"))?
        .to_string();
    let kem_pubkey = from_hex(&file.kem_pubkey_hex)
        .ok()
        .filter(|k| k.len() == HYBRID_KEM_PUBKEY_LEN)
        .ok_or_else(|| damaged("encryption key"))?;
    let admission_pubkey = match from_hex(&file.admission_pubkey_hex) {
        Ok(k) if k.len() == 32 => AdmissionPublicKey::Ed25519(k),
        Ok(k) if k.len() == 33 => AdmissionPublicKey::EcdsaP256(k),
        _ => return Err(damaged("admission key")),
    };
    Ok(Device {
        peer_id,
        name: log_safe(&file.device_name),
        kem_pubkey,
        admission_pubkey,
    })
}

/// What the computer puts into a join file.
pub struct Issue<'a> {
    /// The computer's own node.
    pub config: &'a NodeConfig,
    /// Where that configuration is, for messages.
    pub config_path: &'a Path,
    pub key: &'a DomainKey,
    pub domain: &'a Domain,
    /// Addresses given besides the ones in `advertise_addrs`.
    pub peer_addresses: &'a [String],
    pub issued_at: u64,
    pub expires_at: Option<u64>,
}

/// A join file that is ready to be written.
#[derive(Debug, Clone)]
pub struct Issued {
    /// The text of the file.
    pub text: String,
    pub peer_addresses: Vec<String>,
    /// Sentences the person should read.
    pub warnings: Vec<String>,
}

/// The join file for `device`, signed with the domain key.
pub fn issue(device: &Device, issue: &Issue<'_>) -> Result<Issued, String> {
    let Issue {
        config,
        config_path,
        key,
        domain,
        ..
    } = *issue;
    let config_name = config_path.display();
    let mut warnings = Vec::new();

    if key.id() != domain.id {
        return Err("The domain key and the domain file belong to different domains.".into());
    }
    if config.domain.id != domain.id.to_string() {
        return Err(format!(
            "{config_name} is of another domain ({}) than the domain file ({}).",
            log_safe(&config.domain.id),
            domain.id
        ));
    }
    // A phone must never check less than this machine does.
    let configured_pq = config.domain.pq_pubkey.as_deref().filter(|h| !h.is_empty());
    let pq_differs = configured_pq
        .is_some_and(|hex| from_hex(hex).ok().as_deref() != domain.pq_pubkey.as_deref());
    if pq_differs || key.pq_pubkey_bytes().as_deref() != domain.pq_pubkey.as_deref() {
        return Err(format!(
            "The post-quantum key (pq_pubkey) is not the same in {config_name}, the domain file \
             and the domain key. Use the files of one domain."
        ));
    }

    let checked = |value: &str, field: &str| {
        provision::validate_toml_safe_string(value, field).map_err(|e| e.to_string())
    };
    checked(&domain.name, "the domain name")?;
    checked(&config.org_hash, "org_hash")?;

    // The configured roots only: the phone learns the promoted ones from the
    // approvals themselves, and forgets them when those are taken back.
    let mut trusted_roots: Vec<String> = Vec::new();
    let admin = config
        .bootstrap_admin_urn
        .clone()
        .filter(|urn| !urn.is_empty());
    let configured = config
        .trusted_roots
        .iter()
        .filter(|urn| !config.promoted_roots.contains(urn))
        .chain(admin.iter());
    for urn in configured {
        provision::validate_bootstrap_admin_urn(urn)
            .map_err(|_| format!("{config_name} names a trusted root that is not a URN."))?;
        if !trusted_roots.contains(urn) {
            trusted_roots.push(urn.clone());
        }
    }
    if trusted_roots.len() > MAX_ROOTS {
        return Err(format!("{config_name} names more than {MAX_ROOTS} roots."));
    }
    if trusted_roots.is_empty() {
        warnings.push(format!(
            "{config_name} names no administrator (trusted_roots). The phone will accept no \
             approval."
        ));
    }

    let mut peer_addresses: Vec<String> = Vec::new();
    for address in issue.peer_addresses {
        provision::check_peer_address(address).map_err(|e| e.to_string())?;
        peer_addresses.push(address.clone());
    }
    if !config.network.advertise_addrs.is_empty() {
        peer_addresses.extend(
            provision::advertised_addresses(config).map_err(|e| format!("{config_name}: {e}"))?,
        );
    }
    let mut seen = std::collections::HashSet::new();
    peer_addresses.retain(|a| seen.insert(a.clone()));
    if peer_addresses.is_empty() {
        return Err(format!(
            "There is no address the phone could reach this domain at. Set advertise_addrs in \
             [network] of {config_name} to the address of this machine, or of its tunnel, or \
             give --peer-address <multiaddr>."
        ));
    }
    if peer_addresses.len() > MAX_PEERS {
        return Err(format!(
            "A join file holds at most {MAX_PEERS} addresses. Give fewer of them."
        ));
    }

    let tls_extra_ca_pem = match &config.network.tls_extra_ca_path {
        None => None,
        Some(path) => {
            let path = Path::new(path);
            let pem = std::fs::read(path).map_err(|e| {
                format!(
                    "Cannot read tls_extra_ca_path {}: {}",
                    path.display(),
                    io_reason(&e)
                )
            })?;
            // Only the certificates leave this machine, whatever else the
            // file holds.
            let certs = dds_net::transport::authority_certificates(&pem)
                .map_err(|e| format!("tls_extra_ca_path {} {e}.", path.display()))?;
            Some(to_pem(&certs))
        }
    };

    let cert = key.issue_admission_v2(
        device.peer_id.clone(),
        issue.issued_at,
        issue.expires_at,
        Some(device.kem_pubkey.clone()),
        Some(device.admission_pubkey.clone()),
    );
    cert.verify_with_domain(domain, &device.peer_id, issue.issued_at)
        .map_err(|e| format!("The certificate did not verify: {e}"))?;
    let cbor = cert
        .to_cbor()
        .map_err(|e| format!("Cannot write the certificate: {e}"))?;

    let file = JoinFile {
        dds_join: JOIN_VERSION,
        domain_toml: domain_toml(domain, &config.domain.capabilities),
        admission_cbor_b64: BASE64.encode(cbor),
        org_hash: config.org_hash.clone(),
        trusted_roots,
        bootstrap_admin_urn: admin.unwrap_or_default(),
        bootstrap_peers: peer_addresses.clone(),
        tls_extra_ca_pem,
    };
    let text = serde_json::to_string_pretty(&file)
        .map_err(|e| format!("Cannot write the join file: {e}"))?
        + "\n";
    if text.len() as u64 > MAX_JOIN_FILE_BYTES {
        return Err(
            "The join file would be too large. Give tls_extra_ca_path only the authority \
             that is needed."
                .into(),
        );
    }
    Ok(Issued {
        text,
        peer_addresses,
        warnings,
    })
}

/// A domain file with the capabilities always written out: leaving the line
/// out of `dds.toml` would mean the default, not "none".
fn domain_toml(domain: &Domain, capabilities: &[String]) -> String {
    let file = DomainFile::from_domain(domain);
    let mut doc = DocumentMut::new();
    doc["name"] = value(file.name);
    doc["id"] = value(file.id);
    doc["pubkey"] = value(file.pubkey);
    if let Some(pq) = file.pq_pubkey {
        doc["pq_pubkey"] = value(pq);
    }
    doc["capabilities"] = value(capabilities.iter().collect::<Array>());
    doc.to_string()
}

fn to_pem(certificates: &[Vec<u8>]) -> String {
    let mut pem = String::new();
    for certificate in certificates {
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        let mut text = BASE64.encode(certificate);
        while !text.is_empty() {
            let rest = text.split_off(text.len().min(64));
            pem.push_str(&text);
            pem.push('\n');
            text = rest;
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

// ---- The phone: the answer ----

/// What a join file says, for the person to confirm.
#[derive(Debug, Clone)]
pub struct JoinInfo {
    pub domain_name: String,
    pub domain_id: String,
    /// See [`fingerprint`].
    pub fingerprint: String,
    pub peer_addresses: Vec<String>,
    /// When the admission of this device ends; `None` is never.
    pub expires_at: Option<u64>,
}

/// A join file that passed every check.
struct Checked {
    info: JoinInfo,
    domain: Domain,
    /// `None`: the file does not say, and the default applies.
    capabilities: Option<Vec<String>>,
    cert: AdmissionCert,
    org_hash: String,
    trusted_roots: Vec<String>,
    bootstrap_admin_urn: String,
    extra_ca_pem: Option<String>,
}

fn check(data_dir: &Path, bytes: &[u8], now: u64) -> Result<Checked, String> {
    const NOT_ONE: &str = "This is not a join file. Choose the .ddsjoin file that the computer \
                           made with dds-node admit-device.";
    if bytes.len() as u64 > MAX_JOIN_FILE_BYTES {
        return Err(NOT_ONE.into());
    }
    match version_of(bytes, "dds_join") {
        Some(JOIN_VERSION) => {}
        Some(_) => return Err("The join file is of a newer version. Update this app.".into()),
        None if version_of(bytes, "dds_join_request").is_some() => {
            return Err(
                "This is the join request itself. Choose the .ddsjoin file that the \
                        computer made from it."
                    .into(),
            );
        }
        None => return Err(NOT_ONE.into()),
    }
    let file: JoinFile = serde_json::from_slice(bytes).map_err(|_| NOT_ONE.to_string())?;

    // Every text that ends up in dds.toml is checked, as for a provision
    // bundle.
    let damaged =
        |what: &str| format!("The join file is not usable: {what}. Ask for a new join file.");
    let plain = |text: &str, max: usize| {
        text.len() <= max && provision::validate_toml_safe_string(text, "a value").is_ok()
    };
    let urn = |text: &str| {
        text.len() <= MAX_NAME && provision::validate_bootstrap_admin_urn(text).is_ok()
    };

    let bad_domain = || damaged("its domain cannot be read");
    let table: toml::Table = toml::from_str(&file.domain_toml).map_err(|_| bad_domain())?;
    let domain_file: DomainFile = toml::from_str(&file.domain_toml).map_err(|_| bad_domain())?;
    if domain_file.name.is_empty() || !plain(&domain_file.name, MAX_NAME) {
        return Err(damaged("the domain name"));
    }
    if domain_file.capabilities.len() > 16 || !domain_file.capabilities.iter().all(|c| plain(c, 64))
    {
        return Err(damaged("the capabilities of the domain"));
    }
    let capabilities = table
        .contains_key("capabilities")
        .then(|| domain_file.capabilities.clone());
    let domain = domain_file.into_domain().map_err(|_| bad_domain())?;

    if !plain(&file.org_hash, 128) {
        return Err(damaged("org_hash"));
    }
    if file.trusted_roots.len() > MAX_ROOTS || !file.trusted_roots.iter().all(|u| urn(u)) {
        return Err(damaged("the list of administrators"));
    }
    if !file.bootstrap_admin_urn.is_empty() && !urn(&file.bootstrap_admin_urn) {
        return Err(damaged("the first administrator"));
    }
    if file.bootstrap_peers.is_empty()
        || file.bootstrap_peers.len() > MAX_PEERS
        || !file
            .bootstrap_peers
            .iter()
            .all(|a| provision::check_peer_address(a).is_ok())
    {
        return Err(damaged("the addresses of the domain"));
    }
    let extra_ca_pem = match &file.tls_extra_ca_pem {
        None => None,
        Some(pem) => {
            let certs = dds_net::transport::authority_certificates(pem.as_bytes())
                .map_err(|_| damaged("its certificate authority"))?;
            Some(to_pem(&certs))
        }
    };

    let cert = BASE64
        .decode(&file.admission_cbor_b64)
        .ok()
        .and_then(|cbor| AdmissionCert::from_cbor(&cbor).ok())
        .ok_or_else(|| damaged("its certificate cannot be read"))?;

    // Looking at a file makes no keys.
    if !KEY_FILES.iter().all(|file| data_dir.join(file).exists()) {
        return Err(
            "This device has no keys yet. Make a join request here first, and a join file \
             from that request."
                .into(),
        );
    }
    let keys = DeviceKeys::load_or_create(data_dir)?;
    let another_device = "This join file is for another device. Make a join request on this one, \
                          and a join file from that request.";
    if cert.body.peer_id != keys.peer_id {
        return Err(another_device.into());
    }
    if cert.body.domain_id != domain.id {
        return Err(
            "The certificate in this file is for another domain than the file says.".into(),
        );
    }
    if cert.body.expires_at.is_some_and(|end| end <= now) {
        return Err(
            "The certificate in this file has expired. Ask the computer for a new join file, \
             and check the clocks of both."
                .into(),
        );
    }
    cert.verify_with_domain(&domain, &keys.peer_id, now)
        .map_err(|e| format!("The certificate in this file is not signed by its domain ({e})."))?;
    if cert
        .body
        .admission_pubkey
        .as_ref()
        .is_some_and(|k| *k != keys.admission_pubkey)
        || cert
            .pq_kem_pubkey
            .as_ref()
            .is_some_and(|k| *k != keys.kem_pubkey)
    {
        return Err(another_device.into());
    }

    Ok(Checked {
        info: JoinInfo {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            fingerprint: fingerprint(bytes),
            peer_addresses: file.bootstrap_peers,
            expires_at: cert.body.expires_at,
        },
        domain,
        capabilities,
        cert,
        org_hash: file.org_hash,
        trusted_roots: file.trusted_roots,
        bootstrap_admin_urn: file.bootstrap_admin_urn,
        extra_ca_pem,
    })
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Check a join file and say what it holds. Writes nothing.
pub fn inspect(data_dir: &Path, bytes: &[u8]) -> Result<JoinInfo, String> {
    Ok(check(data_dir, bytes, now_epoch())?.info)
}

/// Check a join file and, when all of it holds, join: write the certificate,
/// the extra certificate authority and `dds.toml` into `data_dir`.
pub fn apply(data_dir: &Path, bytes: &[u8]) -> Result<JoinInfo, String> {
    let config_path = data_dir.join(CONFIG_FILE);
    if config_path.exists() {
        return Err(ALREADY_JOINED.into());
    }
    let checked = check(data_dir, bytes, now_epoch())?;

    let ca_path = data_dir.join(EXTRA_CA_FILE);
    let text = config_text(data_dir, &ca_path, &checked)?;
    // The node must be able to read what is about to be written.
    NodeConfig::from_str(&text)
        .map_err(|e| format!("The configuration from this join file is not usable: {e}"))?;

    domain_store::save_admission_cert(&data_dir.join(ADMISSION_FILE), &checked.cert)
        .map_err(|e| e.to_string())?;
    if let Some(pem) = &checked.extra_ca_pem {
        domain_store::atomic_write_owner_only(&ca_path, pem.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    // Last: its presence means "joined".
    domain_store::atomic_write_owner_only(&config_path, text.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(checked.info)
}

/// The `dds.toml` of a phone. It listens nowhere, not even on the loopback
/// address, which every app on the phone can reach: the node only dials out.
/// It announces nothing on the local network, and it does not update itself.
fn config_text(data_dir: &Path, ca_path: &Path, join: &Checked) -> Result<String, String> {
    let text_of = |path: &Path| {
        path.to_str()
            .map(str::to_string)
            .ok_or_else(|| "The name of the data folder is not usable.".to_string())
    };
    let list = |items: &[String]| value(items.iter().collect::<Array>());

    let mut doc = DocumentMut::new();
    doc["data_dir"] = value(text_of(data_dir)?);
    doc["org_hash"] = value(&join.org_hash);
    doc["trusted_roots"] = list(&join.trusted_roots);
    if !join.bootstrap_admin_urn.is_empty() {
        doc["bootstrap_admin_urn"] = value(&join.bootstrap_admin_urn);
    }
    doc["self_update_apply"] = value(false);

    let mut network = Table::new();
    network["listen_addr"] = value("");
    network["bootstrap_peers"] = list(&join.info.peer_addresses);
    network["mdns_enabled"] = value(false);
    if join.extra_ca_pem.is_some() {
        network["tls_extra_ca_path"] = value(text_of(ca_path)?);
    }
    doc["network"] = Item::Table(network);

    let mut domain = Table::new();
    domain["name"] = value(&join.domain.name);
    domain["id"] = value(join.domain.id.to_string());
    domain["pubkey"] = value(to_hex(&join.domain.pubkey));
    if let Some(pq) = &join.domain.pq_pubkey {
        domain["pq_pubkey"] = value(to_hex(pq));
    }
    if let Some(capabilities) = &join.capabilities {
        domain["capabilities"] = list(capabilities);
    }
    doc["domain"] = Item::Table(domain);

    Ok(format!(
        "# DDS node configuration, made from a join file.\n{doc}"
    ))
}
