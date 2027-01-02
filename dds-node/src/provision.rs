//! Single-file node provisioning — `.dds` bundle format.
//!
//! A provision bundle is a CBOR file containing all domain info + the
//! encrypted domain key. An admin creates it once, puts it on a USB
//! stick, and any new machine can self-provision with one command:
//!
//! ```text
//! dds-node provision /mnt/usb/acme.dds
//! # touch FIDO2 key → node is admitted, configured, enrolled, started
//! ```
//!
//! The domain key inside the bundle is FIDO2-encrypted (v3) and can
//! only be decrypted by the admin's physical hardware key. It is
//! decrypted in memory, used to sign an admission cert, then zeroed.
//! It never touches disk on the new machine.

use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::value::Value as CborValue;
use dds_core::text::can_forge;
use dds_domain::Domain;
use dds_domain::DomainKey;
use dds_domain::domain::{DomainId, from_hex, to_hex};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::domain_store::unlock::{Operator, Terminal, unlock_domain_key};
use crate::service::runs_out_soon;
use crate::{domain_store, identity_store, p2p_identity};

pub mod machine;
use machine::{ApiAddr, Os, StartError, System, ThisMachine};

/// Current wire version. v3 bundles carry a mandatory Ed25519
/// signature over the canonical signing bytes, verified on load
/// against the embedded `domain_pubkey`. v4 (**SC-1 / Z-1 Phase A
/// follow-up**) extends the signed payload with the optional
/// `domain_pq_pubkey` (hex-encoded ML-DSA-65 public key) so a v2-hybrid
/// domain survives the bundle round-trip. v5 (**C-4 / trust-bootstrap
/// propagation**) further extends it with the optional
/// `bootstrap_admin_urn` — the domain's first admin, established by a
/// local `admin_setup` ceremony that (by design) never emits a
/// gossip-replicable `dds:admin` vouch, so a node that joins after the
/// fact previously had no way to ever learn it and every vouch that
/// admin issued looked unverifiable there (see the doc comment on
/// [`ProvisionBundle::bootstrap_admin_urn`]). The writer picks the
/// lowest version the bundle's populated fields require, so a plain
/// Ed25519 domain bootstrapped before any admin exists still emits a
/// byte-identical v3 bundle. v7 is for addresses that older programs cannot
/// use: a name, or WebSocket (HTTPS). They then say the file was made by a
/// newer version.
const BUNDLE_VERSION: u64 = 7;
/// Minimum supported bundle version for read. v1 had no integrity
/// metadata; v2 carried a SHA-256 fingerprint but no signature; we
/// still read both but emit a warning because neither prevents a
/// bundle-signing-key swap on its own.
const MIN_READ_VERSION: u64 = 1;

// ---- Error type ----

#[derive(Debug)]
pub enum ProvisionError {
    Io(String),
    /// The bundle cannot be read as one; holds its path.
    NotABundle(PathBuf),
    Format(String),
    DomainStore(domain_store::DomainStoreError),
    /// Holds the admission certificate that is already there.
    AlreadyProvisioned(PathBuf),
    /// A complete sentence for the person at the prompt.
    Refused(String),
}

impl std::fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProvisionError::Io(e) | ProvisionError::Format(e) | ProvisionError::Refused(e) => {
                write!(f, "{e}")
            }
            ProvisionError::NotABundle(path) => write!(
                f,
                "{} is not a join file, or not a complete one. The join file is called \
                 provision.dds. To see where it is, run on the first machine: sudo dds-domain, \
                 and choose Add another machine. Then copy it here again.",
                path.display()
            ),
            ProvisionError::DomainStore(e) => write!(f, "{e}"),
            ProvisionError::AlreadyProvisioned(cert) => write!(
                f,
                "This machine already belongs to a domain ({} exists). \
                 To finish an interrupted setup use --resume. \
                 To renew its certificate use --renew. \
                 To join another domain, remove DDS from this machine first.",
                cert.display()
            ),
        }
    }
}

impl std::error::Error for ProvisionError {}

impl From<domain_store::DomainStoreError> for ProvisionError {
    fn from(e: domain_store::DomainStoreError) -> Self {
        ProvisionError::DomainStore(e)
    }
}

// ---- Bundle ----

/// A provision bundle containing everything needed to join a domain.
#[derive(Debug, Clone)]
pub struct ProvisionBundle {
    pub domain_name: String,
    pub domain_id: String,
    pub domain_pubkey: String,
    /// **SC-1 / Z-1 Phase A** — hex-encoded ML-DSA-65 public key
    /// (1,952 bytes ⇒ 3,904 hex chars) when the issuing domain is
    /// v2-hybrid. `None` for legacy v1 (Ed25519-only) domains.
    /// When `Some`, the bundle is written / verified as v4 and is
    /// stamped into both the provisioned node's `domain.toml`
    /// (`pq_pubkey = "..."`) and `dds.toml` (`[domain].pq_pubkey =
    /// "..."`) so the new node starts as a v2-hybrid verifier and
    /// will reject any Ed25519-only admission cert / revocation.
    pub domain_pq_pubkey: Option<String>,
    pub domain_key_blob: Vec<u8>,
    pub org_hash: String,
    pub listen_port: u16,
    pub api_port: u16,
    pub mdns_enabled: bool,
    /// **C-4** — the domain's bootstrap admin URN, when known at bundle
    /// creation time. `admin_setup` (the C-2-gated ceremony that
    /// establishes a domain's first admin) inserts straight into the
    /// bootstrapping node's local `trusted_roots` — it does not mint a
    /// `dds:admin` vouch token, so there is nothing for
    /// `reconcile_trusted_roots` on any OTHER node to ever observe via
    /// gossip (this is intentional: trust in the very first admin can't
    /// come from a peer's say-so, only from an out-of-band channel).
    /// Every node that joins the domain after admin_setup has run
    /// previously started with `trusted_roots = []` permanently — no
    /// amount of replication ever seeded it, so every vouch that admin
    /// issued looked unverifiable (`vouched: false`) on that node
    /// forever. Embedding the URN here — signed, same as every other
    /// bundle field — lets `run_provision` seed the new node's
    /// `trusted_roots` + `bootstrap_admin_urn` at join time, closing the
    /// gap the same way `domain_pq_pubkey` closes the v2-hybrid one.
    /// `None` when the bundle was created before any admin exists (the
    /// common case — `create-provision-bundle` normally runs during
    /// initial domain bootstrap, before admin_setup); operators should
    /// re-run `create-provision-bundle --bootstrap-admin-urn <urn>`
    /// (or `--config <node.toml>` to have it read the URN back out of
    /// the node's own config once `admin_setup` has populated it) once
    /// an admin is established if they intend to onboard more nodes, so
    /// those nodes ship with a live seed. `Some` only ever
    /// carries the ONE bootstrap admin — additional admins promoted via
    /// `dds:admin` vouches self-propagate through the normal
    /// `reconcile_trusted_roots` gossip path once this one seed is in
    /// place, so there is no need (and no attempt) to carry the full
    /// `trusted_roots` set here.
    pub bootstrap_admin_urn: Option<String>,
    /// Addresses of machines of the domain, the first machine's first. A
    /// machine that joins writes them into its `bootstrap_peers` and
    /// connects outwards, so only the machines named here need a port open.
    /// Signed like the rest (v6); written only when there is one, so a
    /// bundle without stays readable for DDS 1.8.4.
    pub bootstrap_peers: Vec<String>,
    /// SHA-256 fingerprint of the integrity-bound metadata fields
    /// (domain_id + domain_pubkey + org_hash + ports + domain_key_blob,
    /// plus `domain_pq_pubkey` for v4+ and `bootstrap_admin_urn` for
    /// v5+). Populated on load for v2+ bundles. Operators MUST confirm
    /// this fingerprint OUT-OF-BAND before importing; the in-bundle
    /// signature (v3+) catches the common tamper case where the
    /// metadata is altered without re-deriving a new domain key.
    pub fingerprint: String,
}

/// Pick the on-disk wire version for a bundle: the lowest version that
/// covers every populated field. v5 when `bootstrap_admin_urn` is
/// carried (regardless of `domain_pq_pubkey` — v5 is a strict
/// superset of v4's signed fields, see `signing_bytes`), else v4 when
/// (and only when) `domain_pq_pubkey` is carried (v2-hybrid domain),
/// else v3 for legacy Ed25519-only domains with no bootstrap admin
/// seed — so existing fleets keep emitting byte-identical bundles.
fn wire_version(bundle: &ProvisionBundle) -> u64 {
    if bundle.bootstrap_peers.iter().any(|a| needs_version_7(a)) {
        7
    } else if !bundle.bootstrap_peers.is_empty() {
        6
    } else if bundle.bootstrap_admin_urn.is_some() {
        5
    } else if bundle.domain_pq_pubkey.is_some() {
        4
    } else {
        3
    }
}

/// Canonical bytes covered by the bundle's signature and fingerprint.
/// Order is fixed; any field added in a future version must go AFTER
/// the existing fields. The version-distinct prefix
/// (`dds-bundle-v3|` / `v4|` / `v5|`) prevents cross-version signature
/// replay — a v3 signature does not validate a v4 or v5 message and
/// vice versa. v4 appends the optional `domain_pq_pubkey` hex
/// (length-prefixed so an empty string and an absent field can never
/// collide); v5 further appends the optional `bootstrap_admin_urn`
/// (same length-prefixed scheme — **C-4**: this is the field that
/// authenticates a domain's trust anchor to a joining node, so it MUST
/// be covered by the signature same as everything else here, or a
/// tampered bundle could inject an arbitrary trusted root). Includes
/// `domain_key_blob` so a MITM swapping the encrypted key for one they
/// control invalidates the signature.
fn signing_bytes(bundle: &ProvisionBundle) -> Vec<u8> {
    let version = wire_version(bundle);
    let mut h = Sha256::new();
    match version {
        7 => h.update(b"dds-bundle-v7|"),
        6 => h.update(b"dds-bundle-v6|"),
        5 => h.update(b"dds-bundle-v5|"),
        4 => h.update(b"dds-bundle-v4|"),
        _ => h.update(b"dds-bundle-v3|"),
    }
    h.update(bundle.domain_id.as_bytes());
    h.update(b"|");
    h.update(bundle.domain_pubkey.as_bytes());
    h.update(b"|");
    h.update(bundle.org_hash.as_bytes());
    h.update(b"|");
    h.update(bundle.listen_port.to_be_bytes());
    h.update(b"|");
    h.update(bundle.api_port.to_be_bytes());
    h.update(b"|");
    h.update([u8::from(bundle.mdns_enabled)]);
    h.update(b"|");
    h.update((bundle.domain_key_blob.len() as u64).to_be_bytes());
    h.update(&bundle.domain_key_blob);
    if version >= 4 {
        h.update(b"|");
        let pq_hex = bundle.domain_pq_pubkey.as_deref().unwrap_or("");
        h.update((pq_hex.len() as u64).to_be_bytes());
        h.update(pq_hex.as_bytes());
    }
    if version >= 5 {
        h.update(b"|");
        let admin_urn = bundle.bootstrap_admin_urn.as_deref().unwrap_or("");
        h.update((admin_urn.len() as u64).to_be_bytes());
        h.update(admin_urn.as_bytes());
    }
    if version >= 6 {
        h.update(b"|");
        h.update((bundle.bootstrap_peers.len() as u64).to_be_bytes());
        for addr in &bundle.bootstrap_peers {
            h.update((addr.len() as u64).to_be_bytes());
            h.update(addr.as_bytes());
        }
    }
    h.finalize().to_vec()
}

/// Save a v3 provision bundle to a `.dds` file, signed by `signer`
/// (the domain Ed25519 signing key).
///
/// **H-10 (security review)**: the bundle body is hashed via
/// `signing_bytes` and signed with the domain key. The verifying
/// pubkey embedded in `bundle.domain_pubkey` is what `load_bundle`
/// will verify against. Combined with the fingerprint printed on
/// both create and load paths, this defends against two distinct
/// attacks:
///
///   - Metadata tamper *without* key swap: signature verification
///     fails (because the same key signs a different message hash).
///   - Full swap including pubkey and signing key: signature verifies
///     against the attacker's key; the fingerprint changes; the
///     operator MUST detect the mismatch out-of-band via the
///     fingerprint that was printed at bundle-creation time.
pub fn save_bundle(
    path: &Path,
    bundle: &ProvisionBundle,
    signer: &DomainKey,
) -> Result<(), ProvisionError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ProvisionError::Io(e.to_string()))?;
    }
    // Sanity-check: the signer's pubkey must match the embedded
    // domain_pubkey, otherwise `load_bundle` would reject the bundle.
    let signer_pubkey_hex = to_hex(&signer.pubkey());
    if signer_pubkey_hex != bundle.domain_pubkey {
        return Err(ProvisionError::Format(format!(
            "signer pubkey ({signer_pubkey_hex}) does not match \
             bundle.domain_pubkey ({}) — refusing to write a bundle \
             that would fail verification on load",
            bundle.domain_pubkey
        )));
    }
    // **SC-1** — refuse to silently downgrade a v2-hybrid signer:
    // if the signing key carries an ML-DSA-65 half, the bundle MUST
    // carry the matching `domain_pq_pubkey`, and conversely a bundle
    // claiming a hybrid pubkey MUST be backed by a hybrid signer
    // whose ML-DSA-65 public key matches. (dds-domain is always built
    // with the `pq` feature in this workspace, so no cfg gate.)
    {
        let signer_pq_hex = signer.pq_pubkey_bytes().as_deref().map(to_hex);
        match (&signer_pq_hex, &bundle.domain_pq_pubkey) {
            (Some(_), None) => {
                return Err(ProvisionError::Format(
                    "signer is v2-hybrid (carries ML-DSA-65) but bundle.domain_pq_pubkey \
                     is None — refusing to write a v3 bundle that would silently downgrade \
                     the verifier side of single-file provisioning to Ed25519-only"
                        .into(),
                ));
            }
            (None, Some(_)) => {
                return Err(ProvisionError::Format(
                    "bundle claims domain_pq_pubkey but signer is Ed25519-only — refusing \
                     to write a v4 bundle whose hybrid pubkey cannot be authenticated by \
                     the included signer"
                        .into(),
                ));
            }
            (Some(s), Some(b)) if s != b => {
                return Err(ProvisionError::Format(format!(
                    "signer pq_pubkey ({} chars) does not match bundle.domain_pq_pubkey \
                     ({} chars) — refusing to write an inconsistent hybrid bundle",
                    s.len(),
                    b.len()
                )));
            }
            _ => {}
        }
    }
    let fingerprint = compute_fingerprint(bundle);
    let msg = signing_bytes(bundle);
    let signature = signer.signing_key.sign(&msg).to_bytes().to_vec();
    let version = wire_version(bundle);

    let mut map = vec![
        (
            CborValue::Text("version".into()),
            CborValue::Integer(version.into()),
        ),
        (
            CborValue::Text("domain_name".into()),
            CborValue::Text(bundle.domain_name.clone()),
        ),
        (
            CborValue::Text("domain_id".into()),
            CborValue::Text(bundle.domain_id.clone()),
        ),
        (
            CborValue::Text("domain_pubkey".into()),
            CborValue::Text(bundle.domain_pubkey.clone()),
        ),
        (
            CborValue::Text("domain_key".into()),
            CborValue::Bytes(bundle.domain_key_blob.clone()),
        ),
        (
            CborValue::Text("org_hash".into()),
            CborValue::Text(bundle.org_hash.clone()),
        ),
        (
            CborValue::Text("listen_port".into()),
            CborValue::Integer(u64::from(bundle.listen_port).into()),
        ),
        (
            CborValue::Text("api_port".into()),
            CborValue::Integer(u64::from(bundle.api_port).into()),
        ),
        (
            CborValue::Text("mdns_enabled".into()),
            CborValue::Bool(bundle.mdns_enabled),
        ),
        (
            CborValue::Text("fingerprint".into()),
            CborValue::Text(fingerprint),
        ),
        (
            CborValue::Text("signature".into()),
            CborValue::Bytes(signature),
        ),
    ];
    // **SC-1** — v4 carries the hybrid domain PQ pubkey so the verifier
    // side of single-file provisioning is no longer silently downgraded
    // from v2-hybrid to v1.
    if let Some(pq_hex) = &bundle.domain_pq_pubkey {
        map.push((
            CborValue::Text("domain_pq_pubkey".into()),
            CborValue::Text(pq_hex.clone()),
        ));
    }
    // **C-4** — v5 carries the bootstrap admin URN so a joining node can
    // seed `trusted_roots` and correctly resolve `vouched` for that
    // admin's vouches without ever restarting into a stale state.
    if let Some(urn) = &bundle.bootstrap_admin_urn {
        map.push((
            CborValue::Text("bootstrap_admin_urn".into()),
            CborValue::Text(urn.clone()),
        ));
    }
    if !bundle.bootstrap_peers.is_empty() {
        map.push((
            CborValue::Text("bootstrap_peers".into()),
            CborValue::Array(
                bundle
                    .bootstrap_peers
                    .iter()
                    .map(|a| CborValue::Text(a.clone()))
                    .collect(),
            ),
        ));
    }
    let mut buf = Vec::new();
    ciborium::into_writer(&CborValue::Map(map), &mut buf)
        .map_err(|e| ProvisionError::Format(e.to_string()))?;
    // L-5 / M-4: the bundle carries the domain's signing key, encrypted or
    // not, and `--out` is usually a folder that others can read. The
    // file is made owner-only before it has any content, and replaced in one
    // step: writing into an existing file would hand the key to everybody
    // who has that file open. Best effort, as for the other secrets: a USB
    // stick has no access rights.
    domain_store::atomic_write_owner_only(path, &buf)?;
    Ok(())
}

/// **C-4 (security review round 2)** — `bootstrap_admin_urn` gets
/// string-interpolated verbatim into a generated TOML file
/// (`run_provision`'s `trusted_roots = ["{urn}"]` /
/// `bootstrap_admin_urn = "{urn}"` lines), and that same text is later
/// re-extracted and spliced into a PowerShell `-replace` call by
/// `Enroll-DdsDevice.ps1`'s join-path patcher. The bundle signature
/// protects the value from tampering in transit, but says nothing
/// about whether it's safe for either of those TWO separate downstream
/// consumers. An earlier version of this function used a denylist
/// (reject `"`, `\`, CR, LF) and an independent security review found
/// it insufficient THREE separate ways: a `]` truncates
/// Enroll-DdsDevice.ps1's non-quote-aware extraction regex, a `$`
/// (e.g. `$1`, `$_`, `$&`) gets reinterpreted as a substitution token
/// by that same script's `-replace` REPLACEMENT argument, and raw C0
/// control characters (vertical tab, NUL, DEL) are accepted by TOML's
/// grammar at write time but make the file fail to re-parse the next
/// time this node's own service starts. A denylist that needs a new
/// character added every review cycle is the wrong shape for a field
/// that has exactly one legitimate structure — switch to an
/// ALLOWLIST matching the real Vouchsafe URN grammar
/// (`urn:<label>.<base32-hash>`, see `VouchsafeId::to_urn` in
/// dds-core/src/identity.rs): `urn:` followed only by ASCII
/// alphanumerics, `:`, `.`, `-`, `_`. This closes every character
/// class above (and any the next reviewer would have found) in one
/// check instead of accumulating exceptions. Called at both the point
/// a URN is accepted into a bundle (`create_bundle`) and the point
/// it's about to be written to disk (`run_provision`), so this can
/// never be reached through either the CLI or a hand-crafted bundle.
pub(crate) fn validate_bootstrap_admin_urn(urn: &str) -> Result<(), ProvisionError> {
    if urn.is_empty() {
        return Err(ProvisionError::Format(
            "bootstrap_admin_urn must not be empty".into(),
        ));
    }
    if !urn.starts_with("urn:")
        || !urn[4..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '-' | '_'))
    {
        return Err(ProvisionError::Format(
            "bootstrap_admin_urn must be \"urn:\" followed only by ASCII letters, digits, \
             ':', '.', '-', or '_' (the real Vouchsafe URN shape) — refusing to embed \
             anything else in the generated TOML config or the join-path PowerShell patcher \
             that later re-extracts it"
                .into(),
        ));
    }
    Ok(())
}

/// **C-4 round 2** — `org_hash` and `domain_name` are interpolated
/// into the exact same TOML template `bootstrap_admin_urn` is (see
/// `run_provision`'s `config_content`), but unlike that field they're
/// free-form human text (an org tag, a domain display name) rather
/// than a rigid URN shape, so a full allowlist would be too strict.
/// Apply the narrower guard instead: reject only what's provably
/// dangerous for TOML embedding — `"`, `\`, and any C0 control
/// character (which includes CR/LF; TOML basic strings require ALL of
/// 0x00-0x1F and 0x7F to be escaped, not just CR/LF). Called at both
/// bundle-creation time (`create_bundle`) and consumption time
/// (`run_provision`), mirroring `validate_bootstrap_admin_urn`.
pub(crate) fn validate_toml_safe_string(
    value: &str,
    field_name: &str,
) -> Result<(), ProvisionError> {
    if value.contains(['"', '\\']) || value.chars().any(can_forge) {
        return Err(ProvisionError::Format(format!(
            "{field_name} contains a '\"', '\\\\', or control character that would break \
             out of the generated TOML string — refusing to embed it"
        )));
    }
    Ok(())
}

/// How many addresses a bundle may name.
const MAX_BUNDLE_PEERS: usize = 8;

/// An address a bundle may name: one the node can dial (an IP address, a TCP
/// port and the machine's peer ID, or a name with WebSocket on TLS), in
/// characters that cannot leave the string they are written into in the
/// config.
pub fn check_peer_address(addr: &str) -> Result<(), ProvisionError> {
    let plain = addr.len() <= 256
        && addr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.:-_".contains(&b));
    let dialable = if addr.starts_with("/ip4/") || addr.starts_with("/ip6/") {
        dds_net::discovery::parse_peer_multiaddr(addr).is_ok()
    } else {
        is_https_by_name(addr)
    };
    if plain && dialable {
        return Ok(());
    }
    Err(ProvisionError::Format(format!(
        "'{}' is not an address a machine can connect to. It looks like \
         /ip4/192.0.2.10/tcp/4001/p2p/<peer ID> with an IP address, or like \
         /dns4/dds.example.com/tcp/443/wss/p2p/<peer ID> with a name, for HTTPS",
        crate::log_text::log_safe(addr)
    )))
}

/// `/dns4/<name>/tcp/<port>/wss/p2p/<peer ID>`, also with `/dns`, `/dns6` or
/// `/tls/ws`, and nothing else.
fn is_https_by_name(addr: &str) -> bool {
    use libp2p::multiaddr::Protocol;
    let Ok(parsed) = addr.parse::<libp2p::Multiaddr>() else {
        return false;
    };
    let mut parts = parsed.iter();
    let name = match parts.next() {
        Some(Protocol::Dns(n) | Protocol::Dns4(n) | Protocol::Dns6(n)) => n,
        _ => return false,
    };
    let host_name = name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    let port = matches!(parts.next(), Some(Protocol::Tcp(p)) if p != 0);
    let secure = match parts.next() {
        Some(Protocol::Wss(path)) => path == "/",
        Some(Protocol::Tls) => matches!(parts.next(), Some(Protocol::Ws(path)) if path == "/"),
        _ => false,
    };
    host_name
        && port
        && secure
        && matches!(parts.next(), Some(Protocol::P2p(_)))
        && parts.next().is_none()
}

/// Whether programs older than bundle version 7 could not use the address.
fn needs_version_7(addr: &str) -> bool {
    use libp2p::multiaddr::Protocol;
    addr.parse::<libp2p::Multiaddr>().is_ok_and(|a| {
        a.iter().any(|p| {
            matches!(
                p,
                Protocol::Dns(_)
                    | Protocol::Dns4(_)
                    | Protocol::Dns6(_)
                    | Protocol::Dnsaddr(_)
                    | Protocol::Tls
                    | Protocol::Ws(_)
                    | Protocol::Wss(_)
            )
        })
    })
}

/// Which machines a new bundle names, see [`ProvisionBundle::bootstrap_peers`].
pub enum BundleAddresses<'a> {
    /// This machine and the ones its config connects to. Nothing without a
    /// config.
    FromConfig,
    /// Exactly these.
    These(&'a [String]),
    /// None, for machines with DDS 1.8.4 or older: they cannot read a bundle
    /// that names addresses.
    Leave,
}

/// The addresses `advertise_addrs` names, each with this node's peer ID.
pub(crate) fn advertised_addresses(
    config: &crate::config::NodeConfig,
) -> Result<Vec<String>, String> {
    use libp2p::multiaddr::Protocol;
    let own = own_peer_id(config)?;
    config
        .network
        .advertise_addrs
        .iter()
        .map(|given| {
            let parsed: libp2p::Multiaddr = given
                .parse()
                .map_err(|e| format!("advertise_addrs '{given}' could not be read: {e}"))?;
            let named = parsed.iter().find_map(|p| match p {
                Protocol::P2p(id) => Some(id.to_string()),
                _ => None,
            });
            let address = match named {
                Some(id) if id == own => given.clone(),
                Some(_) => {
                    return Err(format!(
                        "advertise_addrs '{given}' has the peer ID of another machine"
                    ));
                }
                None => format!("{}/p2p/{own}", given.trim_end_matches('/')),
            };
            check_peer_address(&address).map_err(|e| format!("advertise_addrs: {e}"))?;
            Ok(address)
        })
        .collect()
}

fn own_peer_id(config: &crate::config::NodeConfig) -> Result<String, String> {
    domain_store::load_admission_cert(&config.admission_path())
        .map(|cert| cert.body.peer_id)
        .map_err(|e| format!("its admission certificate could not be read: {e}"))
}

/// The address other machines reach this one at, taken from where it listens:
/// the port and, when it listens on every address, the one it connects
/// outwards from. Plain TCP comes first: a WebSocket listener is often only
/// for a proxy or tunnel on this machine.
fn listening_address(config: &crate::config::NodeConfig) -> Result<String, String> {
    use libp2p::multiaddr::Protocol;
    let listen = &config.network.listen_addr;
    let mut websocket = None;
    let mut tcp = None;
    for (_, address) in config.network.listen_addrs() {
        let parsed: libp2p::Multiaddr = address
            .parse()
            .map_err(|e| format!("listen address '{address}' could not be read: {e}"))?;
        let (mut ip, mut port, mut ws, mut tls) = (None, None, false, false);
        for part in parsed.iter() {
            match part {
                Protocol::Ip4(a) => ip = Some(IpAddr::from(a)),
                Protocol::Ip6(a) => ip = Some(IpAddr::from(a)),
                Protocol::Tcp(p) if p != 0 => port = Some(p),
                Protocol::Ws(_) => ws = true,
                Protocol::Wss(_) | Protocol::Tls => tls = true,
                _ => {}
            }
        }
        let (Some(ip), Some(port)) = (ip, port) else {
            continue;
        };
        if !ws && !tls {
            tcp = Some((ip, port, ""));
            break;
        }
        // Others can use an IP address only without TLS, and only when the
        // listener is not for this machine alone.
        if !tls && !ip.is_loopback() {
            websocket.get_or_insert((ip, port, "/ws"));
        }
    }
    let Some((ip, port, suffix)) = tcp.or(websocket) else {
        return Err(if config.network.uses_websocket() {
            format!(
                "others cannot be told a WebSocket address such as '{listen}'; set \
                 advertise_addrs to the address they use"
            )
        } else {
            format!("listen_addr '{listen}' has no fixed IP port")
        });
    };
    let ip = if ip.is_unspecified() {
        outward_address().ok_or("this machine has no network connection")?
    } else {
        ip
    };
    let peer_id = own_peer_id(config)?;
    let kind = if ip.is_ipv4() { "ip4" } else { "ip6" };
    Ok(format!("/{kind}/{ip}/tcp/{port}{suffix}/p2p/{peer_id}"))
}

/// The IPv4 address this machine uses to reach other networks. Connecting a
/// UDP socket only picks the route: nothing is sent.
fn outward_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    // An address reserved for documentation: no machine has it.
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// The addresses to write into a new bundle.
fn bundle_peers(
    addresses: &BundleAddresses<'_>,
    config: Option<&crate::config::NodeConfig>,
) -> Result<Vec<String>, ProvisionError> {
    let mut peers = match (addresses, config) {
        (BundleAddresses::These(list), _) => {
            for addr in *list {
                check_peer_address(addr)?;
            }
            list.to_vec()
        }
        (BundleAddresses::FromConfig, Some(config)) => {
            let mut peers = Vec::new();
            if config.network.advertise_addrs.is_empty() {
                match listening_address(config) {
                    Ok(addr) => peers.push(addr),
                    Err(why) => eprintln!(
                        "WARNING: the address of this machine is not in the bundle, because \
                         {why}. Give it with --peer-address."
                    ),
                }
            } else {
                // Asked for in the config: a mistake there stops the command.
                peers.extend(advertised_addresses(config).map_err(ProvisionError::Format)?);
            }
            // One that cannot be written into a bundle, such as a name without
            // HTTPS, is left out: the machine that joins can be told by hand.
            peers.extend(
                config
                    .network
                    .bootstrap_peers
                    .iter()
                    .filter(|a| check_peer_address(a).is_ok())
                    .cloned(),
            );
            peers
        }
        _ => Vec::new(),
    };
    let mut seen = std::collections::BTreeSet::new();
    peers.retain(|a| seen.insert(a.clone()));
    peers.truncate(MAX_BUNDLE_PEERS);
    Ok(peers)
}

/// SHA-256 fingerprint over the same canonical signing bytes used
/// for the bundle signature. Operators confirm this value
/// out-of-band — it covers `domain_id`, `domain_pubkey`, `org_hash`,
/// ports, `mdns_enabled`, and `domain_key_blob` so that any
/// attacker-controlled substitution changes the fingerprint too.
fn compute_fingerprint(bundle: &ProvisionBundle) -> String {
    let digest = signing_bytes(bundle);
    let mut s = String::with_capacity(64);
    for b in &digest {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// The texts of a bundle are shown on the terminal and written into the
/// config. Whoever made the file chose them, and a signature by the key in
/// the same file says nothing about them.
fn check_texts(bundle: &ProvisionBundle, path: &Path) -> Result<(), ProvisionError> {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let id = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-_.".contains(&b))
    };
    let free = |s: &str| validate_toml_safe_string(s, "").is_ok();
    let pq = bundle.domain_pq_pubkey.as_deref().unwrap_or_default();
    let admin = bundle.bootstrap_admin_urn.as_deref().unwrap_or_default();
    for (ok, what) in [
        (free(&bundle.domain_name), "the name of the domain"),
        (free(&bundle.org_hash), "the organisation"),
        (id(&bundle.domain_id), "the ID of the domain"),
        (hex(&bundle.domain_pubkey), "the domain's key"),
        (hex(pq), "the domain's post-quantum key"),
        (
            admin.is_empty() || validate_bootstrap_admin_urn(admin).is_ok(),
            "the ID of the first administrator",
        ),
        (
            bundle.bootstrap_peers.len() <= MAX_BUNDLE_PEERS
                && bundle
                    .bootstrap_peers
                    .iter()
                    .all(|a| check_peer_address(a).is_ok()),
            "the addresses of the other machines",
        ),
    ] {
        if !ok {
            return refused(format!(
                "{} is not safe to use: {what} in it contains characters that do not belong \
                 there. Nothing was changed. Copy provision.dds again from the first machine; if \
                 it says the same, do not use it.",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Load a provision bundle from a `.dds` file.
pub fn load_bundle(path: &Path) -> Result<ProvisionBundle, ProvisionError> {
    let bytes = std::fs::read(path).map_err(|e| cannot("read", path, &e))?;
    let not_a_bundle = |detail: String| {
        tracing::debug!("{}: {detail}", path.display());
        ProvisionError::NotABundle(path.to_path_buf())
    };
    // Bounded depth: provision bundles originate from a separate
    // admin machine and travel as a file the operator drops in.
    // Security review I-6.
    let value: CborValue =
        dds_core::cbor_bounded::from_reader(&bytes[..]).map_err(|e| not_a_bundle(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| not_a_bundle("not a CBOR map".into()))?;

    let get_text = |key: &str| -> Result<String, ProvisionError> {
        map.iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some(key) {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| not_a_bundle(format!("missing field: {key}")))
    };
    let get_u64 = |key: &str, default: u64| -> u64 {
        map.iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some(key) {
                    v.as_integer().and_then(|i| u64::try_from(i).ok())
                } else {
                    None
                }
            })
            .unwrap_or(default)
    };
    let get_bool = |key: &str, default: bool| -> bool {
        map.iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some(key) {
                    v.as_bool()
                } else {
                    None
                }
            })
            .unwrap_or(default)
    };
    let get_bytes = |key: &str| -> Result<Vec<u8>, ProvisionError> {
        map.iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some(key) {
                    v.as_bytes().cloned()
                } else {
                    None
                }
            })
            .ok_or_else(|| not_a_bundle(format!("missing field: {key}")))
    };

    let version = get_u64("version", 0);
    if version > BUNDLE_VERSION {
        return refused(format!(
            "{} was made by a newer version of DDS. Update DDS on this machine to the version of \
             the first machine, then try again.",
            path.display()
        ));
    }
    if version < MIN_READ_VERSION {
        return Err(not_a_bundle("no bundle version".into()));
    }
    let stored_fingerprint: Option<String> = map.iter().find_map(|(k, v)| {
        if k.as_text() == Some("fingerprint") {
            v.as_text().map(|s| s.to_string())
        } else {
            None
        }
    });
    let stored_signature: Option<Vec<u8>> = map.iter().find_map(|(k, v)| {
        if k.as_text() == Some("signature") {
            v.as_bytes().cloned()
        } else {
            None
        }
    });

    // **SC-1** — v4 carries `domain_pq_pubkey`; older versions never
    // do, so a forged v3 bundle that bolts the field on still hashes
    // under the v3 prefix (which excludes pq_pubkey) and the field is
    // discarded on load. We additionally require that v1..v3 bundles
    // never carry the field (defense in depth against a downgrade
    // attempt that includes the field but uses the v3 prefix).
    let stored_pq_pubkey: Option<String> = map.iter().find_map(|(k, v)| {
        if k.as_text() == Some("domain_pq_pubkey") {
            v.as_text().map(|s| s.to_string())
        } else {
            None
        }
    });
    if version < 4 && stored_pq_pubkey.is_some() {
        return Err(ProvisionError::Format(format!(
            "v{version} bundle carries `domain_pq_pubkey` — only v4+ may include \
             a hybrid PQ key, refuse to import to prevent silent downgrade"
        )));
    }

    // **C-4** — same downgrade guard as `domain_pq_pubkey` above: a
    // forged bundle claiming a lower version hashes under that
    // version's prefix (which excludes `bootstrap_admin_urn`), so the
    // field is discarded on load; this additionally refuses to import
    // a bundle that bolts the field onto an older version wrapper.
    let stored_bootstrap_admin_urn: Option<String> = map.iter().find_map(|(k, v)| {
        if k.as_text() == Some("bootstrap_admin_urn") {
            v.as_text().map(|s| s.to_string())
        } else {
            None
        }
    });
    if version < 5 && stored_bootstrap_admin_urn.is_some() {
        return Err(ProvisionError::Format(format!(
            "v{version} bundle carries `bootstrap_admin_urn` — only v5+ may include \
             a trust-anchor seed, refuse to import to prevent silent downgrade"
        )));
    }

    // Same guard for the addresses: a version that does not sign them may
    // not carry them.
    let stored_peers = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("bootstrap_peers"))
        .map(|(_, v)| {
            v.as_array()
                .and_then(|a| {
                    a.iter()
                        .map(|v| v.as_text().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or_else(|| not_a_bundle("bootstrap_peers is not a list of addresses".into()))
        })
        .transpose()?
        .unwrap_or_default();
    if version < 6 && !stored_peers.is_empty() {
        return Err(ProvisionError::Format(format!(
            "v{version} bundle carries `bootstrap_peers` — only v6+ may include \
             addresses, refuse to import"
        )));
    }

    if version < 7 && stored_peers.iter().any(|a| needs_version_7(a)) {
        return Err(ProvisionError::Format(format!(
            "v{version} bundle carries a name or a WebSocket address — only v7+ may \
             include one, refuse to import"
        )));
    }

    let bundle = ProvisionBundle {
        bootstrap_peers: stored_peers,
        domain_name: get_text("domain_name")?,
        domain_id: get_text("domain_id")?,
        domain_pubkey: get_text("domain_pubkey")?,
        domain_pq_pubkey: if version >= 4 { stored_pq_pubkey } else { None },
        bootstrap_admin_urn: if version >= 5 {
            stored_bootstrap_admin_urn
        } else {
            None
        },
        domain_key_blob: get_bytes("domain_key")?,
        org_hash: get_text("org_hash")?,
        listen_port: {
            let p = get_u64("listen_port", 4001);
            if p == 0 || p > 65535 {
                return Err(ProvisionError::Format(format!(
                    "listen_port {p} is out of valid range 1–65535"
                )));
            }
            p as u16
        },
        api_port: {
            let p = get_u64("api_port", 5551);
            if p == 0 || p > 65535 {
                return Err(ProvisionError::Format(format!(
                    "api_port {p} is out of valid range 1–65535"
                )));
            }
            p as u16
        },
        mdns_enabled: get_bool("mdns_enabled", true),
        fingerprint: String::new(),
    };
    check_texts(&bundle, path)?;
    let computed_fingerprint = compute_fingerprint(&bundle);

    match version {
        3..=7 => {
            // **H-10 (security review)**: v3 and later MUST carry a
            // signature and MUST carry the fingerprint. Both are
            // verified here; the caller then prints the fingerprint
            // for operator OOB confirmation. **SC-1**: v4 also folds
            // the optional `domain_pq_pubkey` into both the signed
            // bytes and the fingerprint via the bumped `dds-bundle-v4|`
            // prefix in [`signing_bytes`]. **C-4**: v5 further folds in
            // the optional `bootstrap_admin_urn` via `dds-bundle-v5|`.
            let sig_bytes = stored_signature.ok_or_else(|| {
                ProvisionError::Format(format!(
                    "v{version} bundle missing signature field — refuse to import"
                ))
            })?;
            let stored = stored_fingerprint.ok_or_else(|| {
                ProvisionError::Format(format!(
                    "v{version} bundle missing fingerprint field — refuse to import"
                ))
            })?;
            if stored != computed_fingerprint {
                return Err(ProvisionError::Format(format!(
                    "bundle fingerprint mismatch: the bundle was changed after it was made \
                     (its content has the fingerprint {computed_fingerprint})"
                )));
            }
            // Verify the Ed25519 signature against the embedded pubkey.
            // This catches metadata tampering that re-computes the
            // fingerprint but does not have the domain signing key.
            let pk_bytes = from_hex(&bundle.domain_pubkey).map_err(|e| {
                ProvisionError::Format(format!("bundle domain_pubkey is not hex: {e}"))
            })?;
            if pk_bytes.len() != 32 {
                return Err(ProvisionError::Format(
                    "bundle domain_pubkey is not 32 bytes".into(),
                ));
            }
            let mut pk_arr = [0u8; 32];
            pk_arr.copy_from_slice(&pk_bytes);
            let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
                ProvisionError::Format(format!("bundle domain_pubkey invalid: {e}"))
            })?;
            if sig_bytes.len() != 64 {
                return Err(ProvisionError::Format(
                    "bundle signature is not 64 bytes".into(),
                ));
            }
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(&sig_bytes);
            let sig = Signature::from_bytes(&sig_arr);
            let msg = signing_bytes(&bundle);
            vk.verify(&msg, &sig).map_err(|_| {
                ProvisionError::Format(
                    "bundle signature does not verify against embedded domain_pubkey \
                     — the bundle has been tampered with or the pubkey was substituted"
                        .into(),
                )
            })?;
            Ok(ProvisionBundle {
                fingerprint: computed_fingerprint,
                ..bundle
            })
        }
        2 => {
            // v2 legacy: fingerprint but no signature.
            let stored = stored_fingerprint.ok_or_else(|| {
                ProvisionError::Format(
                    "v2 bundle is missing the fingerprint field — refuse to import".into(),
                )
            })?;
            if stored != computed_fingerprint {
                return Err(ProvisionError::Format(format!(
                    "bundle fingerprint mismatch: the bundle was changed after it was made \
                     (its content has the fingerprint {computed_fingerprint})"
                )));
            }
            tracing::warn!(
                "loading legacy v2 provision bundle (unsigned, fingerprint only); \
                 re-create with the current toolchain to get an Ed25519-signed v3 bundle"
            );
            Ok(ProvisionBundle {
                fingerprint: computed_fingerprint,
                ..bundle
            })
        }
        _ => {
            // v1: no integrity metadata at all.
            tracing::warn!(
                "loading legacy v1 provision bundle (no integrity metadata); \
                 confirm the displayed fingerprint out-of-band before trusting"
            );
            Ok(ProvisionBundle {
                fingerprint: computed_fingerprint,
                ..bundle
            })
        }
    }
}

// ---- Bundle creation ----

/// Create a provision bundle from the domain directory (after init-domain).
///
/// Unwraps the domain key from `<domain_dir>/domain_key.bin` (this
/// triggers the FIDO2 touch / passphrase prompt) so it can sign the
/// bundle body per H-10. If the operator cannot unwrap the key here,
/// the fallback is out of scope — they cannot create a v3 bundle
/// without access to the signing key.
///
/// **C-4** — `bootstrap_admin_urn`: pass the domain's bootstrap admin
/// URN (e.g. read back from `node.toml` after `admin_setup` has run)
/// to seed it into the bundle so nodes that join via THIS bundle start
/// with a working trust anchor. `None` when no admin exists yet (the
/// bundle created during initial domain bootstrap, before admin_setup
/// runs) — callers should re-invoke this once an admin is established
/// if they intend to onboard more nodes.
///
/// `config_path`: when `bootstrap_admin_urn` is `None`, this is used as
/// a fallback — the node's `node.toml` (loaded via
/// [`crate::config::NodeConfig::from_file`]) is read for its own
/// `bootstrap_admin_urn`, which `admin_setup` populates. This lets a
/// caller that only knows the config path (not the URN itself) still
/// pick up the trust anchor automatically, e.g. when re-creating a
/// bundle right after admin setup completes. Ignored if
/// `bootstrap_admin_urn` is already `Some`. The resolved URN (from
/// either source) is validated identically before being sealed into
/// the bundle.
pub fn create_bundle(
    domain_dir: &Path,
    org_hash: &str,
    out_path: &Path,
    bootstrap_admin_urn: Option<&str>,
    config_path: Option<&Path>,
    addresses: BundleAddresses<'_>,
) -> Result<(), ProvisionError> {
    let domain_toml = domain_dir.join("domain.toml");
    let domain_key_bin = domain_dir.join("domain_key.bin");

    // **C-4 / re-bundle-after-admin-setup** — when the caller didn't pass
    // an explicit `--bootstrap-admin-urn`, fall back to reading it back
    // out of the node's own config file (populated by `admin_setup`), so
    // re-running bundle creation after admin setup picks up the trust
    // anchor automatically instead of silently emitting another bundle
    // with no seed.
    let config = config_path
        .map(crate::config::NodeConfig::from_file)
        .transpose()
        .map_err(|e| ProvisionError::Io(e.to_string()))?;
    let resolved_bootstrap_admin_urn: Option<String> = bootstrap_admin_urn
        .map(str::to_string)
        .or_else(|| config.as_ref().and_then(|c| c.bootstrap_admin_urn.clone()));
    let bootstrap_peers = bundle_peers(&addresses, config.as_ref())?;

    if let Some(urn) = &resolved_bootstrap_admin_urn {
        validate_bootstrap_admin_urn(urn)?;
    }
    validate_toml_safe_string(org_hash, "org_hash")?;

    let domain = domain_store::load_domain_file(&domain_toml)?;
    validate_toml_safe_string(&domain.name, "domain_name")?;
    let key_blob = domain_store::read_domain_key_file(&domain_key_bin)?;
    // Unwrap the signing key (may prompt for passphrase / FIDO2 touch).
    let key_file = domain_key_bin.display().to_string();
    let signer = unlock_domain_key(&key_blob, &key_file, &Terminal)?;
    let unprotected = domain_store::key_protection(&key_blob)? == domain_store::KeyProtection::None;

    // **SC-1** — preserve the hybrid pubkey through the bundle so the
    // verifier side of single-file provisioning is no longer silently
    // downgraded from v2-hybrid to v1.
    let domain_pq_pubkey = domain.pq_pubkey.as_deref().map(to_hex);
    let bundle = ProvisionBundle {
        domain_name: domain.name,
        domain_id: domain.id.to_string(),
        domain_pubkey: to_hex(&domain.pubkey),
        domain_pq_pubkey,
        bootstrap_admin_urn: resolved_bootstrap_admin_urn,
        bootstrap_peers,
        domain_key_blob: key_blob,
        org_hash: org_hash.to_string(),
        listen_port: 4001,
        api_port: 5551,
        mdns_enabled: true,
        fingerprint: String::new(),
    };

    save_bundle(out_path, &bundle, &signer)?;
    // Zeroize the unwrapped signing key.
    let mut secret = signer.signing_key.to_bytes();
    secret.zeroize();
    drop(signer);

    // H-10 (security review): print the fingerprint so the operator
    // can confirm it out-of-band on the importing side.
    let fp = compute_fingerprint(&bundle);
    println!("Bundle integrity fingerprint: {fp}");
    println!("  Confirm this fingerprint on the importing host BEFORE provisioning.");
    // **C-4**: make it obvious at creation time whether this bundle can
    // seed a joining node's trust anchor, so a stale (pre-admin) bundle
    // isn't handed out by mistake once an admin exists.
    match &bundle.bootstrap_admin_urn {
        Some(urn) => println!("  Bootstrap admin seed: {urn}"),
        None => println!(
            "  Bootstrap admin seed: none. Machines that join with this bundle will not \
             trust any admin. Once the first admin exists, make the bundle again with \
             --config <dds.toml of this machine>."
        ),
    }
    if bundle.bootstrap_peers.is_empty() {
        println!(
            "  Address of this machine: none. A machine in another network is told it by hand, \
             see bootstrap_peers in its config."
        );
    } else {
        println!("  Machines that join connect to:");
        for addr in &bundle.bootstrap_peers {
            println!("    {addr}");
        }
        if wire_version(&bundle) >= 7 {
            println!(
                "  (DDS 1.9.0 and older cannot read a bundle with a name or a WebSocket \
                 address.)"
            );
            if config.is_some_and(|c| c.network.tls_extra_ca_path.is_some()) {
                println!(
                    "  The bundle does not carry your own certificate authority: copy it to the \
                     new machine and set tls_extra_ca_path there."
                );
            }
        } else {
            println!(
                "  (DDS 1.8.4 and older cannot read such a bundle; for them add --no-address.)"
            );
        }
    }
    if unprotected {
        eprintln!(
            "WARNING: this bundle contains your domain's signing key without any protection. \
             Anyone who gets this file can take over the domain. Protect the key with a \
             passphrase or security key before sharing it."
        );
    }
    Ok(())
}

// ---- Provisioning orchestrator ----

/// What the person asked for on the command line.
#[derive(Default)]
pub struct ProvisionOptions<'a> {
    pub data_dir: Option<&'a Path>,
    /// Start the node and register the device after writing the files.
    pub start: bool,
    /// Do not ask to confirm the fingerprint or, when resuming, a new ID.
    pub yes: bool,
    /// Continue only with this fingerprint.
    pub fingerprint: Option<&'a str>,
}

/// The machine and the person; a parameter so that every failure branch can
/// be tested.
pub struct Host<'a> {
    pub os: Os,
    pub is_admin: bool,
    pub system: &'a dyn System,
    pub operator: &'a dyn Operator,
}

impl Host<'static> {
    pub fn this_machine() -> Self {
        Host {
            os: Os::current(),
            #[cfg(unix)]
            // SAFETY: geteuid has no preconditions and cannot fail.
            is_admin: unsafe { libc::geteuid() } == 0,
            #[cfg(not(unix))]
            is_admin: true,
            system: &ThisMachine,
            operator: &Terminal,
        }
    }
}

/// How far a run got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The node runs and the device is registered.
    Complete,
    /// The files are complete and nothing was started, as requested. Holds
    /// what to do next.
    FilesOnly(String),
    /// Something after the files failed. Holds what and how to go on.
    NotFinished(String),
}

/// Result of a run that got as far as writing its files.
#[derive(Debug)]
pub struct ProvisionSummary {
    pub domain_name: String,
    pub domain_id: String,
    pub peer_id: String,
    pub device_urn: Option<String>,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub outcome: Outcome,
    /// Sentences to show at the very end, where they are read.
    pub warnings: Vec<String>,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn refused<T>(sentence: impl Into<String>) -> Result<T, ProvisionError> {
    Err(ProvisionError::Refused(sentence.into()))
}

const KEYCHAIN_UNSEAL: &str = "/usr/local/sbin/dds-keychain-unseal";
const KEYCHAIN_SEAL: &str = "/usr/local/sbin/dds-keychain-seal";

fn passphrase_is_set() -> bool {
    std::env::var(identity_store::PASSPHRASE_ENV).is_ok_and(|p| !p.is_empty())
}

fn set_passphrase(pass: &str) {
    // SAFETY: provision runs single-threaded before the tokio runtime
    // starts; no other thread observes the env var.
    unsafe { std::env::set_var(identity_store::PASSPHRASE_ENV, pass) }
}

/// The System Keychain has one entry for the whole machine: the passphrase
/// of the packaged node. A node kept anywhere else, for a test or as a
/// second one, must neither read nor create it, or it would take the
/// installed node's passphrase away.
fn may_use_keychain(place: &Place, host: &Host) -> bool {
    matches!(host.os, Os::MacOs)
        && host.is_admin
        && place.packaged
        && !passphrase_is_set()
        && host.system.exists(KEYCHAIN_UNSEAL)
}

/// Take the passphrase from the System Keychain. Whether there was one.
fn unseal_from_keychain(place: &Place, host: &Host) -> bool {
    if !may_use_keychain(place, host) {
        return false;
    }
    let ran = host.system.run(KEYCHAIN_UNSEAL, &[]);
    let pass = Zeroizing::new(ran.text);
    if !ran.ok || pass.is_empty() {
        return false;
    }
    set_passphrase(&pass);
    true
}

/// **macOS auto-seal**: when `DDS_NODE_PASSPHRASE` is unset and the
/// keychain helpers from the .pkg installer are present at
/// `/usr/local/sbin/dds-keychain-{seal,unseal}`, fetch (or create) a
/// sealed passphrase from the System Keychain so node identity lands
/// encrypted at rest *without* the operator running a separate seal
/// command. The LaunchDaemon wrapper unseals at every boot, so the
/// only command an end-user runs after `installer -pkg` is
/// `sudo dds-node provision <bundle>`.
///
/// Falls through quietly if the helpers aren't installed (dev builds,
/// hand-built dds-node) so this never breaks the provision flow.
/// Linux is intentionally manual (operator runs `dds-tpm-seal` first)
/// because PCR-policy choice is host-specific and shouldn't be picked
/// silently. On Windows, `seal-passphrase` is a separate command.
fn try_auto_seal_passphrase(place: &Place, host: &Host) {
    if unseal_from_keychain(place, host) {
        println!();
        println!("  System Keychain holds a sealed DDS_NODE_PASSPHRASE for this host —");
        println!("  reusing it so node identity lands encrypted at rest.");
        println!();
        return;
    }
    // No sealed passphrase yet — create one.
    if !may_use_keychain(place, host) || !host.system.exists(KEYCHAIN_SEAL) {
        return;
    }
    let ran = host.system.run(KEYCHAIN_SEAL, &[]);
    let text = Zeroizing::new(ran.text);
    if ran.ok && !text.is_empty() {
        println!();
        println!("  Sealed a fresh DDS_NODE_PASSPHRASE in the System Keychain so");
        println!("  node identity lands encrypted at rest. The LaunchDaemon");
        println!("  wrapper unseals it at every boot — no further action needed.");
        println!();
        set_passphrase(&text);
    } else if !ran.ok && !text.is_empty() {
        eprintln!();
        eprintln!("  Note: dds-keychain-seal failed: {}", text.as_str());
        eprintln!("  Continuing without sealed passphrase.");
        eprintln!();
    }
}

/// Open the keys that this machine already has the way its service does. A
/// passphrase that was sealed to the machine is known to nobody, so without
/// this `--renew` could never open the keys of such a machine.
fn unseal_passphrase(place: &Place, host: &Host) {
    if !host.is_admin || passphrase_is_set() {
        return;
    }
    let sealed: Result<Option<Zeroizing<String>>, String> = match host.os {
        Os::MacOs => {
            unseal_from_keychain(place, host);
            return;
        }
        Os::Linux => {
            let dir = place.data_dir.display().to_string();
            if !host.system.exists(&format!("{dir}/seal.priv")) {
                return;
            }
            let ran = host
                .system
                .run("/usr/local/sbin/dds-tpm-unseal", &[dir.as_str()]);
            let text = Zeroizing::new(ran.text);
            if ran.ok {
                Ok(Some(text))
            } else {
                Err(text.to_string())
            }
        }
        #[cfg(windows)]
        Os::Windows => {
            crate::win_dpapi::unseal_file(&place.config_dir.join("node-passphrase.dpapi"))
        }
        #[cfg(not(windows))]
        Os::Windows => return,
    };
    match sealed {
        Ok(Some(pass)) if !pass.is_empty() => set_passphrase(&pass),
        Ok(_) => {}
        Err(reason) => eprintln!("WARNING: the sealed node passphrase cannot be opened. {reason}"),
    }
}

/// The way of SEALED-PASSPHRASE.md: when sealing fails it stops there,
/// instead of going on with an empty passphrase, and the passphrase is in no
/// list of processes. Only the packaged service unlocks the keys again.
#[cfg(any(target_os = "linux", test))]
fn tpm_hint(place: &Place) -> String {
    let start = "  This node's keys will be stored unencrypted, readable only by the account that\n  \
                 runs this command.";
    if !place.packaged {
        return start.into();
    }
    let dir = place.data_dir.display();
    // A passphrase that was sealed before is the one to use.
    let helper = if place.data_dir.join("seal.priv").exists() {
        "dds-tpm-unseal"
    } else {
        "dds-tpm-seal"
    };
    format!(
        "{start} This machine has a TPM that can protect them. To use it,\n  \
         press Ctrl+C and join with this command instead:\n\n\
         sudo sh -c '\n  \
           DDS_NODE_PASSPHRASE=\"$(/usr/local/sbin/{helper} {dir})\" &&\n  \
           export DDS_NODE_PASSPHRASE &&\n  \
           exec /usr/bin/dds-node provision /path/to/provision.dds'"
    )
}

/// At-rest-storage advisory. Printed at the top of every provision run
/// so the operator knows whether `node_key.bin` / `p2p_key.bin` are
/// going to land encrypted (DDS_NODE_PASSPHRASE set) or plaintext (env
/// unset) before any keys are written. On Linux without a TPM the
/// message is loud — sealed-passphrase wrappers are the recommended
/// path and a missing TPM is a real production gap. On macOS the
/// message only fires when the .pkg helpers are absent (dev builds) or
/// could not be used (not root); the install path runs
/// `try_auto_seal_passphrase` first which sets the env and silences
/// this advisory.
fn warn_at_rest_storage(place: &Place) {
    let _ = place; // Linux only
    // Operator already supplied a wrap key — no advisory needed.
    if passphrase_is_set() {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let has_tpm = std::path::Path::new("/dev/tpm0").exists()
            || std::path::Path::new("/dev/tpmrm0").exists();
        if has_tpm {
            println!();
            println!("{}", tpm_hint(place));
            println!();
        } else {
            println!();
            println!("  ============================================================");
            println!("  WARNING: no TPM detected on this host");
            println!("  ============================================================");
            println!("  /dev/tpm0 and /dev/tpmrm0 are absent. Node identity");
            println!("  (node_key.bin, p2p_key.bin) will be stored UNENCRYPTED at");
            println!("  rest, protected only by filesystem permissions");
            println!("  (/var/lib/dds/node mode 0700 root:root, files 0600).");
            println!();
            println!("  Production hosts should have a TPM, so that the keys can be");
            println!("  encrypted with a passphrase that only this machine can open.");
            println!();
            println!("  Continuing — Ctrl-C now if you want to abort and add a TPM.");
            println!("  ============================================================");
            println!();
        }
    }

    #[cfg(target_os = "macos")]
    {
        println!();
        println!("  Note: this node's keys will be stored unencrypted, readable only by");
        println!("  the account that runs this command. The installed DDS package run");
        println!("  with sudo encrypts them with a passphrase from the System Keychain.");
        println!();
    }

    #[cfg(target_os = "windows")]
    {
        println!();
        println!("  Note: this node's keys will be stored unencrypted, readable only by");
        println!("  the system and administrators. To encrypt them, press Ctrl+C, run this");
        println!("  in PowerShell and then start the command again:");
        println!("    $env:DDS_NODE_PASSPHRASE = & dds-node.exe seal-passphrase");
        println!();
    }
}

/// Where this node's files go.
#[derive(Debug)]
struct Place {
    data_dir: PathBuf,
    config_dir: PathBuf,
    /// The packaged service runs this very config. Otherwise nothing but
    /// the person can start the node.
    packaged: bool,
}

impl Place {
    fn choose(data_dir: Option<&Path>, host: &Host) -> Result<Self, ProvisionError> {
        let standard = machine::packaged(host.os);
        let Some(dir) = data_dir else {
            if !host.is_admin {
                return refused(
                    "This needs administrator rights. Run the command with sudo, \
                     or choose another place with --data-dir <DIR>.",
                );
            }
            return Ok(Place {
                data_dir: standard.data_dir,
                config_dir: standard.config_dir,
                packaged: true,
            });
        };
        // The config names this directory, and the node may be started from
        // anywhere.
        let data_dir = std::path::absolute(dir).map_err(|e| cannot("use", dir, &e))?;
        let config_dir = data_dir
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.clone());
        let packaged = config_dir == standard.config_dir;
        Ok(Place {
            data_dir,
            config_dir,
            packaged,
        })
    }

    fn admission(&self) -> PathBuf {
        self.data_dir.join("admission.cbor")
    }

    fn config(&self) -> PathBuf {
        self.config_dir.join("dds.toml")
    }

    /// The command that finishes the setup of this node.
    fn resume_command(&self, os: Os) -> String {
        if self.data_dir == machine::packaged(os).data_dir {
            "sudo dds-node provision --resume".into()
        } else {
            format!(
                "sudo dds-node provision --resume --data-dir {}",
                shell_word(&self.data_dir)
            )
        }
    }
}

/// A path as it can be pasted into a command line, also with spaces in it.
pub fn shell_word(path: &Path) -> String {
    let text = path.display().to_string();
    let plain =
        |c: char| c.is_alphanumeric() || "/._-+:@%=,~".contains(c) || (cfg!(windows) && c == '\\');
    if !text.is_empty() && text.chars().all(plain) {
        text
    } else if cfg!(windows) {
        format!("\"{text}\"")
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// An error as the first part of a longer text, which adds the full stop.
fn without_stop(e: &dyn std::fmt::Display) -> String {
    e.to_string().trim_end_matches('.').to_string()
}

fn cannot(verb: &str, path: &Path, e: &std::io::Error) -> ProvisionError {
    ProvisionError::Io(format!(
        "Cannot {verb} {}: {}",
        path.display(),
        crate::config::io_reason(e)
    ))
}

/// H-10 (security review): the person compares the fingerprint with the one
/// shown when the bundle was made. The signature inside the bundle cannot
/// defend against a bundle made entirely with another key.
fn confirm_fingerprint(
    actual: &str,
    options: &ProvisionOptions,
    operator: &dyn Operator,
) -> Result<(), ProvisionError> {
    if let Some(expected) = options.fingerprint {
        let plain: String = expected
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect();
        if !plain.eq_ignore_ascii_case(actual) {
            return refused(format!(
                "This is not the bundle you expect: its fingerprint is {actual}, \
                 not {expected}. Nothing was changed."
            ));
        }
        println!("  The fingerprint matches.");
        return Ok(());
    }
    if options.yes {
        return Ok(());
    }
    if !operator.is_interactive() {
        println!(
            "  >>> Confirm this fingerprint matches the one printed at \
             `dds-node create-provision-bundle` time <<<"
        );
        return Ok(());
    }
    if says_yes(
        operator,
        "  Does this match the code shown when the bundle was made? [y/N] ",
    ) {
        return Ok(());
    }
    refused(
        "Stopped, nothing was changed. If the codes differ, do not use this bundle: \
         copy it again from the first machine.",
    )
}

/// Open the domain key inside the bundle and check that it belongs to the
/// bundle's domain.
fn unlock_bundle(
    bundle: &ProvisionBundle,
    bundle_path: &Path,
    operator: &dyn Operator,
) -> Result<(DomainKey, DomainId), ProvisionError> {
    let file = bundle_path.display().to_string();
    let key = unlock_domain_key(&bundle.domain_key_blob, &file, operator)?;
    let expected_id = DomainId::parse(&bundle.domain_id)
        .map_err(|e| ProvisionError::Format(format!("bad domain_id: {e}")))?;
    if key.id() != expected_id {
        return Err(ProvisionError::Format(
            "domain key does not match bundle domain_id".into(),
        ));
    }
    Ok((key, expected_id))
}

fn show_bundle(bundle: &ProvisionBundle) {
    println!("  Domain: {} ({})", bundle.domain_name, bundle.domain_id);
    println!("  Bundle fingerprint: {}", bundle.fingerprint);
}

/// How to renew this machine's admission certificate. One wording for the
/// log, the status and the error messages.
pub const RENEW_COMMAND: &str = if cfg!(windows) {
    "dds-node provision --renew <bundle.dds>"
} else {
    "sudo dds-node provision --renew <bundle.dds>"
};

/// How long a joined machine's certificate is valid.
const ADMISSION_TTL_SECS: u64 = 365 * 86_400;

/// Join this machine to the bundle's domain.
///
/// This is the core "one command, one touch" flow:
/// 1. Load bundle, confirm its fingerprint
/// 2. Decrypt domain key (FIDO2 touch or passphrase)
/// 3. Generate node identity + sign admission cert
/// 4. Write config files
/// 5. Start the node and register the device, unless told not to
pub fn provision(
    bundle_path: &Path,
    options: &ProvisionOptions,
    host: &Host,
) -> Result<ProvisionSummary, ProvisionError> {
    let place = Place::choose(options.data_dir, host)?;
    let (data_dir, config_dir) = (&place.data_dir, &place.config_dir);
    let admission_path = place.admission();

    // Everything that rules the run out, before anything is asked or
    // written.
    if admission_path.exists() {
        return Err(ProvisionError::AlreadyProvisioned(admission_path));
    }
    if data_dir.join("domain_key.bin").exists() {
        return refused(format!(
            "{} already contains a domain signing key (domain_key.bin). \
             This looks like the machine where a domain was created. \
             Move that file to a safe place, or choose another --data-dir.",
            data_dir.display()
        ));
    }

    // 1. Load bundle
    println!("[1/6] Loading provision bundle...");
    let bundle = load_bundle(bundle_path)?;
    show_bundle(&bundle);
    confirm_fingerprint(&bundle.fingerprint, options, host.operator)?;

    // Try to set DDS_NODE_PASSPHRASE from OS-bound storage BEFORE
    // emitting the warn — if the auto-seal succeeds, the warn becomes
    // a no-op (it gates on PASSPHRASE_ENV being non-empty).
    try_auto_seal_passphrase(&place, host);
    warn_at_rest_storage(&place);

    // 2. Create the directories first: without the right to do so there is
    // no point in asking for the key.
    for dir in [data_dir, config_dir] {
        std::fs::create_dir_all(dir).map_err(|e| cannot("create", dir, &e))?;
    }

    // 3. Decrypt domain key
    println!("[2/6] Decrypting domain key...");
    let (domain_key, expected_id) = unlock_bundle(&bundle, bundle_path, host.operator)?;
    println!("  Domain key decrypted.");

    // 4. Generate p2p identity + sign admission cert
    println!("[3/6] Generating node identity...");
    let node = NodeKeys::load_or_create(data_dir)?;
    println!("  Peer ID: {}", node.peer_id);
    println!("  KEM pubkey: set");

    let now = now_epoch();
    let cert = domain_key.issue_admission_with_kem(
        node.peer_id.clone(),
        now,
        Some(now + ADMISSION_TTL_SECS),
        Some(node.kem_pubkey.clone()),
    );

    // Zeroize domain key — never touches disk on this machine
    let mut secret = domain_key.signing_key.to_bytes();
    secret.zeroize();
    drop(domain_key);

    // 5. Write files
    println!("[4/6] Writing configuration...");

    // **L-9 (pre-prod review 2026-07-24)** — `admission.cbor` is written
    // LAST, not first.
    //
    // Its existence is the `AlreadyProvisioned` sentinel checked at the
    // top of this function. When it was written first, a crash (or a
    // power loss, or a Ctrl-C) anywhere between it and the `dds.toml`
    // write left the node in a state that was neither provisioned nor
    // re-provisionable: no config to run from, and every retry bounced
    // with `AlreadyProvisioned`, recoverable only by hand-deleting the
    // file. Writing it after every other artifact makes the sentinel
    // mean what it claims — "provisioning got far enough to be usable" —
    // so any earlier crash simply leaves a partial tree that the next
    // run overwrites. See the `save_admission_cert` call below.

    // domain.toml
    let pk_bytes = from_hex(&bundle.domain_pubkey)
        .map_err(|e| ProvisionError::Format(format!("bad pubkey hex: {e}")))?;
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pk_bytes);
    // **SC-1** — propagate the hybrid PQ pubkey from the bundle so the
    // provisioned node starts as a v2-hybrid verifier (and therefore
    // rejects any Ed25519-only admission cert / revocation that targets
    // this domain).
    let pq_pubkey_bytes = match bundle.domain_pq_pubkey.as_deref() {
        Some(hex) if !hex.is_empty() => Some(
            from_hex(hex).map_err(|e| ProvisionError::Format(format!("bad pq_pubkey hex: {e}")))?,
        ),
        _ => None,
    };
    let domain = Domain {
        name: bundle.domain_name.clone(),
        id: expected_id,
        pubkey,
        pq_pubkey: pq_pubkey_bytes,
        // **Z-1 Phase B.3** — provisioning bundles do not yet ship
        // capabilities (no `enc-v3` flip at first install). Operators
        // populate `[domain].capabilities` post-provision once the v3
        // gate is ready to flip; the field defaults empty here.
        capabilities: Vec::new(),
    };
    // `verify_self_consistent` (called inside `save_domain_file ->
    // DomainFile::into_domain` round-trips below) catches a wrong
    // ML-DSA-65 length; do an early check too so we fail before
    // touching disk.
    domain
        .verify_self_consistent()
        .map_err(|e| ProvisionError::Format(format!("provisioned domain inconsistent: {e}")))?;
    domain_store::save_domain_file(&data_dir.join("domain.toml"), &domain)?;

    // node_key.bin — its public key is pinned in the policy agent's
    // settings below (SC-3).
    let node_pubkey_b64 = node_pubkey(data_dir)?;

    // dds.toml — **SC-1**: when the bundle carries a hybrid pubkey,
    // stamp `pq_pubkey` into `[domain]` so `cmd_run` loads a v2-hybrid
    // verifier. Plain Ed25519 deployments emit a byte-identical config
    // to the pre-SC-1 layout.
    //
    // **SC-2**: on Unix the local API now defaults to a UDS instead of
    // anonymous loopback TCP. The Rust node's UDS listener extracts
    // peer credentials (`getpeereid` / `SO_PEERCRED`) on every accepted
    // connection so admin endpoints are gated on the caller's UID.
    // Pair the UDS with `[network.api_auth] trust_loopback_tcp_admin =
    // false` (refuse anonymous TCP fallbacks) and `strict_device_binding
    // = true` (M-8 step-2 — refuse Anonymous callers on device-scoped
    // reads). On Windows the same role is filled by the named-pipe
    // listener configured by the MSI; until single-file provisioning
    // grows pipe-first defaults too, the Windows branch keeps the
    // pre-SC-2 loopback TCP layout.
    let config_path = place.config();
    #[cfg(unix)]
    let (api_addr_for_config, api_auth_block) = (
        format!("unix:{}", config_dir.join("dds.sock").display()),
        "\n[network.api_auth]\n\
         trust_loopback_tcp_admin = false\n\
         strict_device_binding = true\n"
            .to_string(),
    );
    // **L-12 (pre-prod review 2026-07-24)** — the binary default for
    // `trust_loopback_tcp_admin` is now `false` (fail closed), so the
    // Windows branch has to state its requirement explicitly instead of
    // inheriting it. Behaviour is unchanged from before the flip: this
    // path deliberately provisions a loopback-TCP admin API, because
    // single-file provisioning has no pipe-first layout yet. Writing it
    // into the file is strictly better than depending on an implicit
    // default — an operator reading `dds.toml` can now see that this
    // node grants admin to any local caller, and the DNS-rebinding Host
    // allowlist added in the same review guards the listener either way.
    #[cfg(not(unix))]
    let (api_addr_for_config, api_auth_block) = (
        format!("127.0.0.1:{}", bundle.api_port),
        "\n[network.api_auth]\n\
         # L-12: stated explicitly — the binary default is now false.\n\
         # Windows single-file provisioning serves the admin API over\n\
         # loopback TCP, which carries no peer credentials. Prefer\n\
         # `api_addr = \"pipe:dds-api\"` where the MSI layout allows it.\n\
         trust_loopback_tcp_admin = true\n"
            .to_string(),
    );
    let pq_pubkey_line = match bundle.domain_pq_pubkey.as_deref() {
        Some(hex) if !hex.is_empty() => format!("pq_pubkey = \"{hex}\"\n"),
        _ => String::new(),
    };
    // **C-4 round 2** — same TOML-injection guard as bootstrap_admin_urn
    // below, for the bundle's two OTHER free-form fields that land in
    // this exact template. Re-validated here (not just at
    // create_bundle time) so a bundle that reached this point some
    // other way — hand-crafted and independently signed, an
    // older/different tool — still can't smuggle a TOML-breaking
    // org_hash or domain_name into the joining node's config.
    validate_toml_safe_string(&bundle.org_hash, "org_hash")?;
    validate_toml_safe_string(&bundle.domain_name, "domain_name")?;
    // **C-4** — seed `trusted_roots` (and `bootstrap_admin_urn`, so
    // `reconcile_trusted_roots` never demotes it and `DdsNode::init`
    // seeds the swarm-task copy too, see node.rs) from the bundle when
    // the bootstrap admin was known at bundle-creation time. Absent a
    // seed this stays the pre-C-4 hardcoded `trusted_roots = []` — a
    // node provisioned from a pre-admin bundle is no worse off than
    // before; it just still needs the manual/tray-icon path to catch up.
    let trusted_roots_lines = match bundle.bootstrap_admin_urn.as_deref() {
        Some(urn) if !urn.is_empty() => {
            validate_bootstrap_admin_urn(urn)?;
            format!("trusted_roots = [\"{urn}\"]\nbootstrap_admin_urn = \"{urn}\"")
        }
        _ => "trusted_roots = []".to_string(),
    };
    // **Windows path escaping** — `data_dir` and `admission_path`
    // can be Windows-style (`C:\Users\...`) and TOML basic strings
    // (double-quoted) interpret backslashes as escape sequences, so
    // `\Users` looks like a malformed `\U` Unicode escape and the
    // re-load via `NodeConfig::from_str` panics. TOML *literal*
    // strings (single-quoted) take the bytes verbatim. Path values
    // never contain a single quote on either Windows or Unix, so
    // single-quote framing is safe across platforms.
    let config_content = format!(
        r#"# DDS Node Configuration — provisioned from bundle
data_dir = '{data_dir}'
org_hash = "{org_hash}"
{trusted_roots_lines}

[network]
listen_addr = "/ip4/0.0.0.0/tcp/{listen_port}"
bootstrap_peers = [{peers}]
mdns_enabled = {mdns}
heartbeat_secs = 5
idle_timeout_secs = 60
api_addr = "{api_addr}"

[domain]
name = "{domain_name}"
id = "{domain_id}"
pubkey = "{domain_pubkey}"
{pq_pubkey_line}admission_path = '{admission}'
audit_log_enabled = false
{api_auth_block}"#,
        data_dir = data_dir.display(),
        org_hash = bundle.org_hash,
        trusted_roots_lines = trusted_roots_lines,
        peers = bundle
            .bootstrap_peers
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect::<Vec<_>>()
            .join(", "),
        listen_port = bundle.listen_port,
        mdns = bundle.mdns_enabled,
        api_addr = api_addr_for_config,
        api_auth_block = api_auth_block,
        domain_name = bundle.domain_name,
        domain_id = bundle.domain_id,
        domain_pubkey = bundle.domain_pubkey,
        pq_pubkey_line = pq_pubkey_line,
        admission = admission_path.display(),
    );
    write_config(&config_path, &config_content, &bundle, now)?;
    println!("  Config: {}", config_path.display());
    // What the node will really read, which may be an older file.
    let warnings = no_admin_warning(
        &crate::config::NodeConfig::from_file(&config_path)
            .map_err(|e| ProvisionError::Io(e.to_string()))?,
        &config_path,
    );

    // **L-9** — commit point. Every other artifact (domain.toml,
    // p2p_key.bin, node_key.bin, epoch_keys.cbor, dds.toml) is now on
    // disk, so writing the admission cert both completes provisioning
    // and arms the `AlreadyProvisioned` guard at the same instant. A
    // crash before this line leaves a re-provisionable tree; a crash
    // after it leaves a node that can actually start.
    domain_store::save_admission_cert(&admission_path, &cert)?;
    println!("  Admission cert: {}", admission_path.display());

    if let Some(urn) = &bundle.bootstrap_admin_urn {
        println!("  Trust anchor seeded from bundle: {urn}");
    }

    // The key was opened in memory only; a copy on disk here would hand the
    // whole domain to whoever takes this machine.
    if data_dir.join("domain_key.bin").exists() {
        return refused(format!(
            "The domain's signing key was found in {}. It must not stay on this machine: \
             delete {} and report this as a bug.",
            data_dir.display(),
            data_dir.join("domain_key.bin").display()
        ));
    }

    // **SC-3** — pin the node's public key in the policy agent's settings
    // before anything can start the agent; it refuses to run without. The
    // device's identity follows after registration.
    if let Err(e) = agent_settings(host, config_dir).and_then(|found| {
        found.map_or(Ok(()), |p| {
            stamp_agent_file(&p, None, Some(&node_pubkey_b64), None)
        })
    }) {
        println!("  Warning: could not update the policy agent's settings: {e}");
    }

    let mut summary = ProvisionSummary {
        domain_name: bundle.domain_name.clone(),
        domain_id: bundle.domain_id.clone(),
        peer_id: node.peer_id,
        device_urn: None,
        data_dir: data_dir.clone(),
        config_path: config_path.clone(),
        outcome: Outcome::Complete,
        warnings,
    };

    // 6. Start node and register the device
    if host.os == Os::Windows {
        // Enroll-DdsDevice.ps1 moves these settings into the installed
        // service and registers the device through it. A node started here
        // would run beside that service.
        summary.outcome =
            Outcome::FilesOnly("On Windows, finish setup with Enroll-DdsDevice.ps1.".into());
    } else if !options.start {
        println!("[5/6] Skipping node start (--no-start)");
        println!("[6/6] Skipping device enrollment");
        let resume = place.resume_command(host.os);
        summary.outcome = Outcome::FilesOnly(if place.packaged {
            format!("The node is not running yet. Start it and finish setup with: {resume}")
        } else {
            format!(
                "The node is not running yet. Start it with: dds-node run {}\n  \
                 Then register this device with: {resume}",
                shell_word(&config_path)
            )
        });
    } else {
        finish(&mut summary, &place, &bundle.org_hash, false, options, host);
    }

    Ok(summary)
}

/// Finish a setup whose files are complete: start the node and register the
/// device (`provision --resume`). Safe to repeat.
pub fn resume(
    bundle_path: Option<&Path>,
    options: &ProvisionOptions,
    host: &Host,
) -> Result<ProvisionSummary, ProvisionError> {
    if host.os == Os::Windows {
        return refused("On Windows, finish setup with Enroll-DdsDevice.ps1.");
    }
    let place = Place::choose(options.data_dir, host)?;
    let config_path = place.config();
    if !place.admission().exists() || !config_path.exists() {
        let missing = if place.admission().exists() {
            config_path
        } else {
            place.admission()
        };
        return Err(not_joined("resume", &missing, options, host));
    }
    let config = crate::config::NodeConfig::from_file(&config_path)
        .map_err(|e| ProvisionError::Io(e.to_string()))?;
    if let Some(path) = bundle_path {
        same_domain(&load_bundle(path)?, &config.domain.id, &config.domain.name)?;
    }
    // The policy agent's settings may still need the node's public key,
    // which is read from the encrypted key file.
    unseal_passphrase(&place, host);
    let cert = domain_store::load_admission_cert(&place.admission())?;
    let mut summary = ProvisionSummary {
        domain_name: config.domain.name.clone(),
        domain_id: config.domain.id.clone(),
        peer_id: cert.body.peer_id,
        device_urn: None,
        data_dir: place.data_dir.clone(),
        config_path,
        outcome: Outcome::Complete,
        warnings: no_admin_warning(&config, &place.config()),
    };
    finish(&mut summary, &place, &config.org_hash, true, options, host);
    Ok(summary)
}

/// `--renew` or `--resume` found no node.
fn not_joined(
    what: &str,
    missing: &Path,
    options: &ProvisionOptions,
    host: &Host,
) -> ProvisionError {
    // Up to version 1.8.4 the standard place on Linux was in the home folder.
    if host.os == Os::Linux && options.data_dir.is_none() {
        let old = PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".dds");
        if host
            .system
            .exists(&old.join("admission.cbor").to_string_lossy())
        {
            return ProvisionError::Refused(format!(
                "There is no node in the standard place ({} is missing), but an earlier version \
                 of DDS made one in {old}. If you mean that one, add: --data-dir {word}",
                missing.display(),
                old = old.display(),
                word = shell_word(&old)
            ));
        }
    }
    ProvisionError::Refused(format!(
        "There is nothing to {what}: this machine has not joined a domain yet \
         ({} is missing). Run: sudo dds-node provision <bundle.dds>",
        missing.display()
    ))
}

fn same_domain(bundle: &ProvisionBundle, id: &str, name: &str) -> Result<(), ProvisionError> {
    if bundle.domain_id == id {
        return Ok(());
    }
    if bundle.domain_name == name {
        // The domain was created a second time.
        return refused(format!(
            "This bundle is for a different domain that is also called \"{name}\": \
             its ID is {}, but this machine belongs to {id}. \
             Use a bundle of that domain.",
            bundle.domain_id
        ));
    }
    refused(format!(
        "This bundle is for the domain \"{}\", but this machine belongs to \"{name}\". \
         Use the bundle of \"{name}\".",
        bundle.domain_name
    ))
}

/// Start the node, register the device, start the policy agent. Never
/// fails the run: the machine has joined, so what is missing goes into the
/// outcome together with the way to finish it.
fn finish(
    summary: &mut ProvisionSummary,
    place: &Place,
    org_hash: &str,
    resuming: bool,
    options: &ProvisionOptions,
    host: &Host,
) {
    let (os, sys) = (host.os, host.system);
    let resume = place.resume_command(os);
    let domain = summary.domain_name.clone();
    let unfinished = |what: String| setup_not_finished(&domain, &what);
    let check_log = check_log(place, host);
    let by_hand = format!(
        "The node is set up but not running. \
         Start it with: dds-node run {}, then run: {resume}",
        shell_word(&place.config())
    );

    println!("[5/6] Starting node...");
    let api = match crate::config::NodeConfig::from_file(&place.config()) {
        Ok(config) => config.network.api_addr,
        Err(e) => {
            summary.outcome = unfinished(format!(
                "{}. Correct it, then run: {resume}",
                without_stop(&e)
            ));
            return;
        }
    };
    let (api_addr, api) = (api.as_str(), ApiAddr::from(api.as_str()));
    // Asked for on --resume only: a node that already answers must not be
    // restarted for nothing. On the first run an answer could come from an
    // older node that has to go.
    if !(resuming && machine::api_answers(sys, &api)) {
        if !place.packaged {
            summary.outcome = unfinished(format!(
                "no service runs a node outside the standard place. {by_hand}"
            ));
            return;
        }
        match machine::start_node(os, sys) {
            Ok(()) => {}
            Err(StartError::NoService(reason)) => {
                summary.outcome = unfinished(format!("{} {by_hand}", lower_first(&reason)));
                return;
            }
            Err(StartError::Failed(reason)) => {
                summary.outcome = unfinished(format!("{} {check_log}", lower_first(&reason)));
                return;
            }
        }
        println!("  Waiting for the node to answer (up to 30 seconds)...");
        if !machine::wait_for_api(sys, &api) {
            summary.outcome = unfinished(format!(
                "the node did not answer within 30 seconds. {check_log}"
            ));
            return;
        }
    }
    println!("  The node is running.");

    println!("[6/6] Registering this device...");
    // On a first run --yes is about the bundle.
    let new_id_agreed = resuming && options.yes;
    let done = register(place, &domain, org_hash, api_addr, new_id_agreed, host);
    summary.device_urn = done.urn;
    summary.warnings.extend(done.note);
    summary.outcome = done.outcome;
}

fn setup_not_finished(domain: &str, what: &str) -> Outcome {
    Outcome::NotFinished(format!(
        "This machine joined {domain}, but setup is NOT finished: {what}"
    ))
}

fn check_log(place: &Place, host: &Host) -> String {
    format!(
        "Check the log ({}), then run: {}",
        machine::log_place(host.os, host.system),
        place.resume_command(host.os)
    )
}

/// Result of [`register`].
struct Registered {
    urn: Option<String>,
    /// What to tell the person at the very end.
    note: Option<String>,
    outcome: Outcome,
}

/// Register the device with its running node and start the policy agent.
fn register(
    place: &Place,
    domain: &str,
    org_hash: &str,
    api_addr: &str,
    new_id_agreed: bool,
    host: &Host,
) -> Registered {
    let (os, sys) = (host.os, host.system);
    let api = ApiAddr::from(api_addr);
    let resume = place.resume_command(os);
    let unfinished = |what: String| setup_not_finished(domain, &what);
    let mut done = Registered {
        urn: None,
        note: None,
        outcome: Outcome::Complete,
    };
    let settings = agent_settings(host, &place.config_dir);
    let known = settings
        .as_ref()
        .ok()
        .and_then(|p| p.as_deref())
        .and_then(|p| agent_setting(p, "DeviceUrn"));
    match registration(place, org_hash, &api, known.as_deref(), new_id_agreed, host) {
        Ok((urn, note)) => {
            println!("  Device URN: {urn}");
            done.urn = Some(urn);
            done.note = note;
        }
        Err(reason) => {
            done.outcome = unfinished(format!(
                "registering this device failed: {reason}. {}",
                check_log(place, host)
            ));
            return done;
        }
    }

    // The policy agent applies the accounts and settings; it needs to know
    // the device and the node's key before it can start.
    let no_agent = "accounts and settings will not be applied";
    let written = settings.and_then(|path| {
        let Some(path) = path else {
            return Ok(false);
        };
        let pubkey = match agent_setting(&path, "PinnedNodePubkeyB64") {
            Some(_) => None,
            None => Some(node_pubkey(&place.data_dir)?),
        };
        stamp_agent_file(
            &path,
            done.urn.as_deref(),
            pubkey.as_deref(),
            Some(api_addr),
        )?;
        Ok(true)
    });
    match written {
        // The installed policy agent belongs to the node in the standard
        // place. Another node must neither start nor miss it.
        Ok(_) if !place.packaged => return done,
        Ok(true) => {}
        Ok(false) if machine::agent_installed(os, sys) => {
            done.outcome = unfinished(format!(
                "the policy agent has no settings file, so {no_agent}. \
                 Reinstall the DDS package, then run: {resume}"
            ));
            return done;
        }
        Ok(false) => {
            println!("  No policy agent is installed on this machine.");
            return done;
        }
        Err(e) => {
            done.outcome = unfinished(format!(
                "the settings of the policy agent could not be updated, so {no_agent}. \
                 {}. Correct that, then run: {resume}",
                without_stop(&e)
            ));
            return done;
        }
    }
    match machine::start_agent(os, sys) {
        Ok(true) => println!("  The policy agent is running."),
        Ok(false) => println!("  No policy agent is installed on this machine."),
        Err(reason) => {
            tracing::debug!("policy agent: {reason}");
            done.outcome = Outcome::NotFinished(format!(
                "This machine joined, but its policy agent is not running, so {no_agent}. Run: {}",
                machine::agent_status_command(os, sys)
            ));
        }
    }
    done
}

/// The ID of this machine in policies. It is registered now if it is not
/// yet, or if the registration is about to end: that one cannot be extended,
/// and a new one has a new ID. The second value says what that means.
///
/// `new_id_agreed`: also when policies name the old ID.
fn registration(
    place: &Place,
    org_hash: &str,
    api: &ApiAddr,
    known: Option<&str>,
    new_id_agreed: bool,
    host: &Host,
) -> Result<(String, Option<String>), String> {
    let (os, sys) = (host.os, host.system);
    let register = |org_unit: Option<&str>, tags: &[String]| {
        machine::register_device(sys, os, api, org_unit, tags)
    };
    let (default_unit, default_tags) = (Some(org_hash), ["auto-provisioned".to_string()]);
    let current = machine::registered_device(sys, api, known)?;
    let old = match current.as_ref().map(|d| d.device_urn.as_str()).or(known) {
        Some(old) => old.to_string(),
        None => return Ok((register(default_unit, &default_tags)?, None)),
    };
    let ends = match &current {
        Some(d) if !runs_out_soon(d.expires_at) => return Ok((old, None)),
        Some(d) => format!(
            "ends on {}",
            domain_store::utc_date(d.expires_at.unwrap_or_default())
        ),
        // The node forgets a registration that is over; the policy agent's
        // settings still name it.
        None => "is over".to_string(),
    };

    let policies = machine::policies_naming(sys, os, api, &old)?;
    let names = policies.join(", ");
    if !policies.is_empty() && !new_id_agreed {
        let interactive = host.operator.is_interactive();
        if interactive {
            println!("  The registration of this machine {ends}. A new one gives it a new ID.");
            println!("  These policies name the old ID: {names}");
            println!("  They stop reaching this machine until you change them.");
        }
        if !(interactive && says_yes(host.operator, "  Register this machine again now? [y/N] ")) {
            let note = format!(
                "NOTE: the registration of this machine {ends}. It was not registered again, \
                 because that gives it a new ID and these policies name the old one: {names}. When \
                 you can change them right away, run: {} --yes",
                place.resume_command(os)
            );
            return Ok((old, Some(note)));
        }
    }
    let urn = match &current {
        Some(d) => register(d.org_unit.as_deref(), &d.tags)?,
        None => register(default_unit, &default_tags)?,
    };
    let what_to_do = if !policies.is_empty() {
        format!(
            "Policies that name the old ID do not reach it until you put the new one there: {names}"
        )
    } else if current.is_none() {
        // Perhaps an ID from another domain; nothing here depends on it.
        return Ok((urn, None));
    } else {
        "No policy names the old ID, so there is nothing to change.".to_string()
    };
    let note = format!(
        "NOTE: this machine has a new ID, because its registration {ends}.\n  \
         Old ID: {old}\n  New ID: {urn}\n{what_to_do}"
    );
    Ok((urn, Some(note)))
}

fn says_yes(operator: &dyn Operator, question: &str) -> bool {
    let answer = operator.ask(question).unwrap_or_default();
    matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")
}

fn lower_first(sentence: &str) -> String {
    let mut chars = sentence.chars();
    chars
        .next()
        .map(|c| c.to_lowercase().chain(chars).collect())
        .unwrap_or_default()
}

/// What `provision --renew` did.
#[derive(Debug)]
pub struct Renewal {
    pub domain_name: String,
    pub peer_id: String,
    pub path: PathBuf,
    /// `None`: it never expires, like the one before.
    pub valid_until: Option<u64>,
    /// The old certificate lasted longer than a new one would.
    pub kept_end: bool,
    /// About the machine's registration, if that was renewed or has to be.
    pub note: Option<String>,
    pub outcome: Outcome,
}

/// Issue a new admission certificate for a machine that already belongs to
/// the bundle's domain (`provision --renew`). Identity, keys and
/// configuration stay; the registration is renewed only when it is about to
/// end, too.
///
/// Without `ttl_days` a certificate is never shortened: the first machine
/// of a domain gets ten years from its setup.
pub fn renew(
    bundle_path: &Path,
    ttl_days: Option<u64>,
    options: &ProvisionOptions,
    host: &Host,
) -> Result<Renewal, ProvisionError> {
    let place = Place::choose(options.data_dir, host)?;
    let data_dir = &place.data_dir;
    let domain_path = data_dir.join("domain.toml");
    let p2p_path = data_dir.join("p2p_key.bin");
    for needed in [&domain_path, &p2p_path] {
        if !needed.exists() {
            return Err(not_joined("renew", needed, options, host));
        }
    }
    let domain = domain_store::load_domain_file(&domain_path)?;

    println!("[1/3] Loading provision bundle...");
    let bundle = load_bundle(bundle_path)?;
    show_bundle(&bundle);
    same_domain(&bundle, &domain.id.to_string(), &domain.name)?;
    confirm_fingerprint(&bundle.fingerprint, options, host.operator)?;

    unseal_passphrase(&place, host);
    // Open this machine's own keys before asking for the domain key.
    let node = NodeKeys::load_or_create(data_dir)?;

    println!("[2/3] Decrypting domain key...");
    let (domain_key, _) = unlock_bundle(&bundle, bundle_path, host.operator)?;

    println!("[3/3] Writing the new certificate...");
    let now = now_epoch();
    let path = place.admission();
    // A certificate can name the key that proves the machine is the one it
    // was issued to. Carry it over, but only from a certificate the domain
    // really signed for this machine; its age does not matter.
    let old = domain_store::load_admission_cert(&path)
        .ok()
        .filter(|old| {
            old.verify_with_domain(&domain, &node.peer_id, old.body.issued_at)
                .is_ok()
        })
        .map(|old| old.body);
    let fresh = now + ttl_days.map_or(ADMISSION_TTL_SECS, |days| days * 86_400);
    let (valid_until, kept_end) = match &old {
        // `None` never expires.
        Some(old) if ttl_days.is_none() && old.expires_at.is_none_or(|end| end > fresh) => {
            (old.expires_at, true)
        }
        _ => (Some(fresh), false),
    };
    let admission_pubkey = old.and_then(|old| old.admission_pubkey);
    let cert = domain_key.issue_admission_v2(
        node.peer_id.clone(),
        now,
        valid_until,
        Some(node.kem_pubkey),
        admission_pubkey,
    );
    let mut secret = domain_key.signing_key.to_bytes();
    secret.zeroize();
    drop(domain_key);
    // Before the old certificate is replaced: would the node accept it?
    cert.verify_with_domain(&domain, &node.peer_id, now)
        .map_err(|e| {
            ProvisionError::Format(format!(
                "the new certificate does not fit this machine's domain file: {e}"
            ))
        })?;
    domain_store::save_admission_cert(&path, &cert)?;

    let (outcome, note) = match restart_after_renewal(&place, options.start, valid_until, host) {
        Outcome::Complete => renew_registration(&place, host),
        other => (other, None),
    };
    Ok(Renewal {
        domain_name: domain.name,
        peer_id: node.peer_id,
        path,
        valid_until,
        kept_end,
        note,
        outcome,
    })
}

/// The end of a certificate, for people.
pub fn end_date(valid_until: Option<u64>) -> String {
    valid_until.map_or_else(|| "it never expires".into(), domain_store::utc_date)
}

/// A running node keeps the certificate it started with.
fn restart_after_renewal(
    place: &Place,
    start: bool,
    valid_until: Option<u64>,
    host: &Host,
) -> Outcome {
    let (os, sys) = (host.os, host.system);
    if !start || !place.packaged || os == Os::Windows {
        return Outcome::FilesOnly(
            "Restart the node now; until then it keeps using the old certificate.".into(),
        );
    }
    let failed = |what: &str| {
        Outcome::NotFinished(format!(
            "The certificate is renewed{}, but {what} Check the log ({}).",
            valid_until.map_or_else(String::new, |t| format!(
                " until {}",
                domain_store::utc_date(t)
            )),
            machine::log_place(os, sys)
        ))
    };
    if let Err(StartError::NoService(e) | StartError::Failed(e)) = machine::start_node(os, sys) {
        return failed(&format!("the node was not restarted. {e}"));
    }
    let api = crate::config::NodeConfig::from_file(&place.config())
        .map(|c| ApiAddr::from(c.network.api_addr.as_str()));
    match api {
        Ok(api) if machine::wait_for_api(sys, &api) => Outcome::Complete,
        Ok(_) => failed("the node did not answer within 30 seconds."),
        Err(e) => failed(&format!("the node cannot start. {}.", without_stop(&e))),
    }
}

/// Both last 365 days, so they usually end together.
fn renew_registration(place: &Place, host: &Host) -> (Outcome, Option<String>) {
    // The node just started with this file.
    let Ok(config) = crate::config::NodeConfig::from_file(&place.config()) else {
        return (Outcome::Complete, None);
    };
    let known = configured_device(host, place);
    let api = ApiAddr::from(config.network.api_addr.as_str());
    let due = match machine::registered_device(host.system, &api, known.as_deref()) {
        Ok(Some(device)) => runs_out_soon(device.expires_at),
        // Over, or never registered, which is not the business of a renewal.
        Ok(None) => known.is_some(),
        // Registering says what is wrong.
        Err(_) => true,
    };
    if !due {
        return (Outcome::Complete, None);
    }
    println!("The registration of this machine ends, too. Registering it again...");
    let done = register(
        place,
        &config.domain.name,
        &config.org_hash,
        &config.network.api_addr,
        false,
        host,
    );
    (done.outcome, done.note)
}

/// The device the policy agent works for.
fn configured_device(host: &Host, place: &Place) -> Option<String> {
    let settings = agent_settings(host, &place.config_dir).ok()??;
    agent_setting(&settings, "DeviceUrn")
}

/// The keys of this node that its admission certificate names.
struct NodeKeys {
    peer_id: String,
    kem_pubkey: Vec<u8>,
}

impl NodeKeys {
    fn load_or_create(data_dir: &Path) -> Result<Self, ProvisionError> {
        let p2p_path = data_dir.join("p2p_key.bin");
        let kp = p2p_identity::load_or_create(&p2p_path)
            .map_err(|e| ProvisionError::Io(identity_store::key_file_error(&p2p_path, &e)))?;

        // PQ-DEFAULT-2: generate (or reload) the hybrid KEM keypair so the
        // admission cert carries pq_kem_pubkey on first connect — enc-v3
        // coverage is no longer 0% out of the box on hybrid domains.
        //
        // Always embed this node's KEM pubkey. `enc-v3` (encrypted gossip)
        // is on by default and is a per-node capability independent of the
        // domain SIGNING key being hybrid — a non-hybrid domain still needs
        // cert KEM pubkeys for epoch-key delivery (see the node.rs startup
        // self-repair). The pubkey is harmless when enc-v3 is off (peers
        // only encapsulate to it when encrypting), so embedding it
        // unconditionally is strictly safer than gating on `domain_pq_pubkey`
        // and avoids a first-start window where the cert lacks it.
        let path = data_dir.join("epoch_keys.cbor");
        let error = |e: crate::epoch_key_store::EpochKeyStoreError| {
            ProvisionError::Io(identity_store::key_file_error(&path, &e))
        };
        let needs_save = !path.exists();
        let epoch_keys =
            crate::epoch_key_store::EpochKeyStore::load_or_create(&path, &mut rand::thread_rng())
                .map_err(error)?;
        if needs_save {
            epoch_keys.save(&path).map_err(error)?;
        }
        Ok(NodeKeys {
            peer_id: libp2p::PeerId::from(kp.public()).to_string(),
            kem_pubkey: epoch_keys.kem_public().to_bytes(),
        })
    }
}

/// The node's public signing key, as the policy agent's settings hold it.
/// The same key that `/v1/node/info` serves, taken from the key file so the
/// pin does not depend on whoever answers on the API address.
fn node_pubkey(data_dir: &Path) -> Result<String, ProvisionError> {
    use base64::Engine as _;
    let path = data_dir.join("node_key.bin");
    let ident = identity_store::load_or_create(&path, "dds-node")
        .map_err(|e| ProvisionError::Io(identity_store::key_file_error(&path, &e)))?;
    Ok(base64::engine::general_purpose::STANDARD
        .encode(ident.signing_key.verifying_key().to_bytes()))
}

/// Said when the node's own configuration trusts nobody: approvals from an
/// existing admin stay without effect here, and no sync ever changes that.
fn no_admin_warning(config: &crate::config::NodeConfig, path: &Path) -> Vec<String> {
    if !config.trusted_roots.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "WARNING: this bundle was made before your first admin existed, so this machine \
         does not trust any admin. Make a new bundle on the first machine, or set \
         trusted_roots in {}.",
        path.display()
    )]
}

/// Write dds.toml without losing what an admin changed in an earlier one.
///
/// A file for the same domain and place is kept; only what the bundle knows
/// and the file lacks is added. Any other file is moved aside first.
fn write_config(
    path: &Path,
    content: &str,
    bundle: &ProvisionBundle,
    now: u64,
) -> Result<(), ProvisionError> {
    if !path.exists() {
        return std::fs::write(path, content).map_err(|e| cannot("write", path, &e));
    }
    let old = std::fs::read_to_string(path).map_err(|e| cannot("read", path, &e))?;
    if let Some(merged) = keep_config(&old, content, bundle) {
        println!("  Keeping the existing configuration {}.", path.display());
        if merged != old {
            std::fs::write(path, merged).map_err(|e| cannot("write", path, &e))?;
        }
        return Ok(());
    }
    let mut backup = path.to_path_buf();
    backup.set_file_name(format!("dds.toml.bak-{now}"));
    std::fs::rename(path, &backup).map_err(|e| cannot("rename", path, &e))?;
    println!("  {} It is now {}.", why_replaced(&old), backup.display());
    std::fs::write(path, content).map_err(|e| cannot("write", path, &e))
}

fn why_replaced(old: &str) -> &'static str {
    // As the package installs it. Its placeholders were never filled in.
    if old.contains("__DOMAIN_ID__") {
        "The example configuration of the package was replaced."
    } else {
        "The old configuration was for another setup."
    }
}

/// The old config, completed from the bundle, or `None` when it does not
/// describe this node.
fn keep_config(old: &str, new: &str, bundle: &ProvisionBundle) -> Option<String> {
    let config = crate::config::NodeConfig::from_str(old).ok()?;
    let fresh = crate::config::NodeConfig::from_str(new).ok()?;
    if config.domain.id != fresh.domain.id
        || config.data_dir != fresh.data_dir
        || config.admission_path() != fresh.admission_path()
    {
        return None;
    }
    let mut doc: toml_edit::DocumentMut = old.parse().ok()?;
    let missing = |v: &Option<String>| v.as_deref().unwrap_or_default().is_empty();
    // Without the post-quantum key the node would check only the classical
    // signature; a different one means the file is not for this domain.
    if config.domain.pq_pubkey != fresh.domain.pq_pubkey {
        if !missing(&config.domain.pq_pubkey) {
            return None;
        }
        doc["domain"]["pq_pubkey"] =
            toml_edit::value(fresh.domain.pq_pubkey.as_deref().unwrap_or_default());
    }
    if let Some(urn) = &bundle.bootstrap_admin_urn {
        if config.trusted_roots.is_empty() {
            doc["trusted_roots"] = toml_edit::value(toml_edit::Array::from_iter([urn.as_str()]));
        }
        if config.trusted_roots.is_empty() && missing(&config.bootstrap_admin_urn) {
            doc["bootstrap_admin_urn"] = toml_edit::value(urn.as_str());
        }
    }
    Some(doc.to_string())
}

/// The policy agent's settings file. On an installed Linux machine it is
/// created from the packaged example, which the installer does not do.
fn agent_settings(host: &Host, config_dir: &Path) -> Result<Option<PathBuf>, ProvisionError> {
    create_agent_settings(&machine::agent_files(host.os, config_dir))
}

fn create_agent_settings(files: &machine::AgentFiles) -> Result<Option<PathBuf>, ProvisionError> {
    if let Some(found) = files.candidates.iter().find(|p| p.exists()) {
        return Ok(Some(found.clone()));
    }
    let (Some(target), Some(example)) = (files.candidates.first(), &files.example) else {
        return Ok(None);
    };
    if !example.exists() {
        return Ok(None);
    }
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir).map_err(|e| cannot("create", dir, &e))?;
    }
    std::fs::copy(example, target).map_err(|e| cannot("write", target, &e))?;
    println!("  Policy agent settings: {}", target.display());
    Ok(Some(target.clone()))
}

/// A setting of the policy agent, unless it is empty or still one of the
/// `__PLACEHOLDER__` values of the example.
fn agent_setting(path: &Path, name: &str) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    root["DdsPolicyAgent"][name]
        .as_str()
        .filter(|v| !v.is_empty() && !v.starts_with("__"))
        .map(str::to_string)
}

/// The policy agent's settings file for the installer's stamp command.
fn agent_appsettings_path(config_dir: &Path) -> Option<PathBuf> {
    machine::agent_files(Os::current(), config_dir)
        .candidates
        .into_iter()
        .find(|p| p.exists())
}

/// **SC-3** — stamp Policy Agent install-time pinning into
/// `appsettings.json`. Updates the `DdsPolicyAgent` section in place,
/// preserving every other key (logging settings, RequirePackageSignature
/// on macOS, etc). Either field may be `None` to leave it untouched —
/// the caller stamps the node pubkey before starting the node and
/// stamps the device URN after enrollment, so the field is updated as
/// each value becomes available.
///
/// Returns `Ok(true)` when the file existed and was rewritten,
/// `Ok(false)` when no agent config was found (legitimate on hosts
/// without the agent installed). Errors propagate as `ProvisionError`.
pub fn stamp_agent_appsettings(
    config_dir: &Path,
    device_urn: Option<&str>,
    node_pubkey_b64: Option<&str>,
) -> Result<bool, ProvisionError> {
    match agent_appsettings_path(config_dir) {
        Some(path) => stamp_agent_file(&path, device_urn, node_pubkey_b64, None).map(|()| true),
        None => Ok(false),
    }
}

/// Where the policy agents of early versions looked for the node. A node
/// whose config names a socket or a pipe does not listen there.
const OLD_AGENT_URLS: [&str; 4] = [
    "http://127.0.0.1:5551",
    "http://127.0.0.1:5551/",
    "http://localhost:5551",
    "http://localhost:5551/",
];

/// The address for the policy agent when `url` is the default of an early
/// version and the node listens elsewhere. Any other address is the admin's.
fn corrected_agent_url<'a>(url: Option<&str>, api_addr: &'a str) -> Option<&'a str> {
    let moved = api_addr.starts_with("unix:") || api_addr.starts_with("pipe:");
    (moved && url.is_some_and(|u| OLD_AGENT_URLS.contains(&u))).then_some(api_addr)
}

/// Point the policy agent at the address in the node's config next to its
/// settings. Returns the new address when it had to be changed.
pub fn follow_node_address(config_dir: &Path) -> Result<Option<String>, ProvisionError> {
    let Some(settings) = agent_appsettings_path(config_dir) else {
        return Ok(None);
    };
    // The Windows service reads node.toml, the others read dds.toml.
    let config = ["dds.toml", "node.toml"]
        .iter()
        .find_map(|name| crate::config::NodeConfig::from_file(&config_dir.join(name)).ok());
    let Some(config) = config else {
        return Ok(None);
    };
    let url = agent_setting(&settings, "NodeBaseUrl");
    let Some(addr) = corrected_agent_url(url.as_deref(), &config.network.api_addr) else {
        return Ok(None);
    };
    stamp_agent_file(&settings, None, None, Some(addr))?;
    Ok(Some(addr.to_string()))
}

/// `api_addr` is the node's own; see [`corrected_agent_url`].
fn stamp_agent_file(
    path: &Path,
    device_urn: Option<&str>,
    node_pubkey_b64: Option<&str>,
    api_addr: Option<&str>,
) -> Result<(), ProvisionError> {
    let raw = std::fs::read_to_string(path).map_err(|e| cannot("read", path, &e))?;
    // Tolerate a UTF-8 BOM at the start of appsettings.json. PowerShell
    // 5.1's `Set-Content -Encoding UTF8` writes a BOM by default, and
    // operator scripts (Bootstrap-DdsDomain.ps1, GUI tools) commonly
    // re-stamp this file from PS — without this strip, the next
    // CA_StampAgentPubkey on MSI re-install fails with
    //   parse appsettings.json: expected value at line 1 column 1
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let mut root: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        ProvisionError::Format(format!("{} is not valid JSON: {e}", path.display()))
    })?;

    let agent = root
        .as_object_mut()
        .ok_or_else(|| ProvisionError::Format(format!("{} is not a JSON object", path.display())))?
        .entry("DdsPolicyAgent".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            ProvisionError::Format(format!(
                "{}: DdsPolicyAgent is not a JSON object",
                path.display()
            ))
        })?;

    if let Some(urn) = device_urn {
        agent.insert("DeviceUrn".into(), serde_json::Value::String(urn.into()));
    }
    if let Some(pk) = node_pubkey_b64 {
        agent.insert(
            "PinnedNodePubkeyB64".into(),
            serde_json::Value::String(pk.into()),
        );
    }
    let url = agent.get("NodeBaseUrl").and_then(|u| u.as_str());
    if let Some(addr) = api_addr.and_then(|a| corrected_agent_url(url, a)) {
        agent.insert("NodeBaseUrl".into(), serde_json::Value::String(addr.into()));
    }

    let mut out = serde_json::to_string_pretty(&root)
        .map_err(|e| ProvisionError::Format(format!("serialize {}: {e}", path.display())))?;
    out.push('\n');
    std::fs::write(path, &out).map_err(|e| cannot("write", path, &e))
}

/// **SC-3-W** — derive the node Ed25519 pubkey from `<data_dir>/node_key.bin`
/// (creating the identity if it does not yet exist) and stamp it into the
/// Policy Agent's `appsettings.json`. Used by the Windows MSI custom action
/// `CA_StampAgentPubkey` so a fresh MSI install ships the pinning field
/// populated *before* the Policy Agent first starts; the agent fails closed
/// on an empty `PinnedNodePubkeyB64`, so without this stamp the SCM auto-
/// start would crash-loop until an operator either runs single-file
/// `dds-node provision` or hand-edits the JSON.
///
/// `config_dir` points at the directory holding `appsettings.json` (the
/// Windows MSI passes `[INSTALLFOLDER]config`). [`stamp_agent_appsettings`]
/// falls back to `%ProgramFiles%\DDS\config\appsettings.json` on Windows
/// when `config_dir` is the packaged one and has no such file. Returns `true` when the
/// file existed and was rewritten, `false` when no agent config could be
/// located (legitimate on hosts without the .NET agent installed — the MSI
/// custom action treats this as success so dev/loadtest installs proceed
/// cleanly). `DeviceUrn` is intentionally **not** stamped here: it is only
/// known after enrollment with a domain, which is not part of the MSI
/// install path.
pub fn stamp_pubkey(data_dir: &Path, config_dir: &Path) -> Result<bool, ProvisionError> {
    std::fs::create_dir_all(data_dir).map_err(|e| cannot("create", data_dir, &e))?;
    let node_pubkey_b64 = node_pubkey(data_dir)?;
    stamp_agent_appsettings(config_dir, None, Some(&node_pubkey_b64))
}

/// Read the current `DdsPolicyAgent.PinnedNodePubkeyB64` from the Policy
/// Agent's `appsettings.json`, returning `Some(pin)` only when the file
/// exists and the field is a non-empty string. Returns `Ok(None)` when the
/// file is absent, the field is missing/empty, or the file cannot be
/// read/parsed (best-effort: the caller then falls back to a normal stamp,
/// which surfaces any real parse error consistently with today's behaviour).
///
/// Used by the `--keep-existing` guard on `stamp-agent-pubkey` so an MSI
/// UPGRADE does not re-derive and overwrite an already-pinned key. Re-deriving
/// reads `<data_dir>/node_key.bin`, which on Windows can drift between
/// `%ProgramData%\DDS` and `…\node-data` (the two-locations issue) and would
/// stamp the WRONG pubkey into the operator's preserved `appsettings.json`.
pub fn agent_pinned_pubkey(config_dir: &Path) -> Result<Option<String>, ProvisionError> {
    Ok(agent_appsettings_path(config_dir).and_then(|p| agent_setting(&p, "PinnedNodePubkeyB64")))
}

// ---- Tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use dds_domain::DomainKey;
    use rand::rngs::OsRng;
    use tempfile::TempDir;

    use crate::TEST_ENV_LOCK as ENV_LOCK;
    use crate::domain_store::unlock::testing::FakeOperator;

    /// A run by a script, without any service on this machine.
    fn run_provision(
        bundle: &Path,
        data_dir: Option<&Path>,
        start: bool,
    ) -> Result<ProvisionSummary, ProvisionError> {
        provision(
            bundle,
            &ProvisionOptions {
                data_dir,
                start,
                ..Default::default()
            },
            &Host {
                os: Os::current(),
                is_admin: false,
                system: &ThisMachine,
                operator: &FakeOperator::in_script(),
            },
        )
    }

    #[test]
    fn bundle_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.dds");
        let key = DomainKey::generate("test.local", &mut OsRng);
        let domain = key.domain();

        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3, 4],
            org_hash: "test-org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };

        save_bundle(&path, &bundle, &key).unwrap();
        let loaded = load_bundle(&path).unwrap();
        assert!(
            !loaded.fingerprint.is_empty(),
            "fingerprint populated on load"
        );
        assert_eq!(loaded.fingerprint, compute_fingerprint(&bundle));

        assert_eq!(loaded.domain_name, domain.name);
        assert_eq!(loaded.domain_id, domain.id.to_string());
        assert_eq!(loaded.domain_key_blob, vec![1, 2, 3, 4]);
        assert_eq!(loaded.org_hash, "test-org");
        assert_eq!(loaded.listen_port, 4001);
        assert_eq!(loaded.api_port, 5551);
        assert!(loaded.mdns_enabled);
        assert!(loaded.domain_pq_pubkey.is_none());
        // Ed25519-only domain ⇒ writer picks v3 (byte-identical to
        // the pre-SC-1 layout). Verify the on-disk version field.
        let raw = std::fs::read(&path).unwrap();
        let cbor: CborValue = ciborium::from_reader(&raw[..]).unwrap();
        let v = cbor
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("version") {
                    v.as_integer().and_then(|i| u64::try_from(i).ok())
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(v, 3, "ed25519-only bundle stays at v3");
    }

    /// L-5 follow-on regression: the provision bundle file carries the
    /// passphrase-/FIDO2-wrapped domain key blob and other sensitive
    /// provisioning metadata; mirror the `dds export` / `dds-cli audit
    /// export --out` idiom and pin owner-only on Unix.
    #[cfg(unix)]
    #[test]
    fn save_bundle_writes_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("owner-only.dds");
        let key = DomainKey::generate("test.local", &mut OsRng);
        let domain = key.domain();
        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3, 4],
            org_hash: "test-org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        save_bundle(&path, &bundle, &key).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "bundle file must be owner-only (0o600)");
    }

    /// H-10 regression: a bundle whose signature doesn't match the
    /// embedded pubkey must be rejected.
    #[test]
    fn bundle_rejects_tampered_signature() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("tampered.dds");
        let key = DomainKey::generate("test.local", &mut OsRng);
        let domain = key.domain();

        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3, 4],
            org_hash: "test-org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        save_bundle(&path, &bundle, &key).unwrap();

        // Flip a byte in the signature.
        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let mut map = value.into_map().unwrap();
        for (k, v) in map.iter_mut() {
            if k.as_text() == Some("signature") {
                if let CborValue::Bytes(b) = v {
                    b[0] ^= 0xFF;
                }
            }
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();

        let err = load_bundle(&path).unwrap_err();
        assert!(
            err.to_string().contains("signature does not verify"),
            "expected signature verification error, got: {err}"
        );
    }

    /// H-10 regression: if the attacker substitutes a whole new key
    /// (both pubkey and signature re-derived with it) the signature
    /// verifies, but the fingerprint changes — operator OOB check
    /// is the last line of defense. We verify the fingerprint
    /// genuinely differs between the two signers.
    #[test]
    fn bundle_fingerprint_diverges_under_key_swap() {
        let dir = TempDir::new().unwrap();
        let legit = DomainKey::generate("legit", &mut OsRng);
        let attacker = DomainKey::generate("attacker", &mut OsRng);

        let b1 = ProvisionBundle {
            domain_name: "x".into(),
            domain_id: legit.id().to_string(),
            domain_pubkey: to_hex(&legit.pubkey()),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3],
            org_hash: "org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        let b2 = ProvisionBundle {
            domain_pubkey: to_hex(&attacker.pubkey()),
            domain_id: attacker.id().to_string(),
            ..b1.clone()
        };
        // Each bundle signs cleanly with ITS key but the fingerprints
        // differ — operator OOB would catch the swap.
        let p1 = dir.path().join("legit.dds");
        let p2 = dir.path().join("attacker.dds");
        save_bundle(&p1, &b1, &legit).unwrap();
        save_bundle(&p2, &b2, &attacker).unwrap();
        let l1 = load_bundle(&p1).unwrap();
        let l2 = load_bundle(&p2).unwrap();
        assert_ne!(l1.fingerprint, l2.fingerprint);
    }

    #[test]
    fn bundle_rejects_unknown_version() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad.dds");

        let map = vec![(
            CborValue::Text("version".into()),
            CborValue::Integer(99i64.into()),
        )];
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();

        let err = load_bundle(&path).unwrap_err();
        let err = err.to_string();
        assert!(err.contains("newer version of DDS. Update DDS"), "{err}");

        // Everything else is some other file, not an old or new bundle.
        let text = |key: &str, v: &str| (CborValue::Text(key.into()), CborValue::Text(v.into()));
        for map in [
            vec![],
            vec![text("domain_name", "acme.com")],
            vec![text("version", "99")],
        ] {
            let mut buf = Vec::new();
            ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
            std::fs::write(&path, &buf).unwrap();
            let err = load_bundle(&path).unwrap_err().to_string();
            assert!(err.contains("is not a join file"), "{err}");
            assert!(
                err.contains("sudo dds-domain") && !err.contains("Update"),
                "{err}"
            );
        }
    }

    /// The person decides by what is shown about the file, and whoever made
    /// it chose those texts, with a key and a signature of their own.
    #[test]
    fn no_text_of_a_bundle_can_forge_what_is_shown() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("provision.dds");
        let key = DomainKey::generate_hybrid("acme.com", &mut OsRng);
        let domain = key.domain();
        let good = ProvisionBundle {
            domain_name: "Zoë's Büro 李".into(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: domain.pq_pubkey.as_ref().map(|k| to_hex(k)),
            bootstrap_admin_urn: Some("urn:vouchsafe:ada.abc".into()),
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3],
            org_hash: "acme inc".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        save_bundle(&path, &good, &key).unwrap();
        load_bundle(&path).unwrap();
        for evil in [
            "acme.com\n  Bundle fingerprint: 0000",
            "acme.com\u{1b}[8m",
            "moc.\u{202e}emca",
            "acme\u{2028}com",
        ] {
            let with = |change: &dyn Fn(&mut ProvisionBundle)| {
                let mut b = good.clone();
                change(&mut b);
                b
            };
            for bundle in [
                with(&|b| b.domain_name = evil.into()),
                with(&|b| b.org_hash = evil.into()),
                with(&|b| b.domain_id = evil.into()),
                with(&|b| b.bootstrap_admin_urn = Some(evil.into())),
            ] {
                save_bundle(&path, &bundle, &key).unwrap();
                let err = load_bundle(&path).unwrap_err().to_string();
                assert!(err.contains("is not safe to use"), "{err}");
                assert!(!err.contains(evil), "{err}");
            }
        }
    }

    /// H-10 regression: if a v2 bundle has a fingerprint that does not
    /// match the other metadata, loading must fail.
    #[test]
    fn bundle_rejects_tampered_fingerprint() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("tampered.dds");

        // Build a legitimate bundle, then corrupt the stored fingerprint.
        let map = vec![
            (
                CborValue::Text("version".into()),
                CborValue::Integer(2i64.into()),
            ),
            (
                CborValue::Text("domain_name".into()),
                CborValue::Text("test.local".into()),
            ),
            (
                CborValue::Text("domain_id".into()),
                CborValue::Text("dds-dom:aaaa".into()),
            ),
            (
                CborValue::Text("domain_pubkey".into()),
                CborValue::Text("ff".repeat(32)),
            ),
            (
                CborValue::Text("domain_key".into()),
                CborValue::Bytes(vec![1, 2, 3]),
            ),
            (
                CborValue::Text("org_hash".into()),
                CborValue::Text("org".into()),
            ),
            (
                CborValue::Text("listen_port".into()),
                CborValue::Integer(4001u64.into()),
            ),
            (
                CborValue::Text("api_port".into()),
                CborValue::Integer(5551u64.into()),
            ),
            (
                CborValue::Text("mdns_enabled".into()),
                CborValue::Bool(true),
            ),
            (
                CborValue::Text("fingerprint".into()),
                // Deliberately wrong.
                CborValue::Text("00".repeat(32)),
            ),
        ];
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();

        let err = load_bundle(&path).unwrap_err();
        assert!(
            err.to_string().contains("fingerprint mismatch"),
            "expected fingerprint mismatch error, got: {err}"
        );
    }

    #[test]
    fn provision_with_plain_domain_key() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        // Create a domain key (plain, no passphrase).
        // Use set_var to "" rather than remove_var to avoid racing
        // other tests that check this env var.
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        // Sibling test in p2p_identity::tests holds a different lock
        // (`PASSPHRASE_ENV_LOCK`) and may have set this env var without
        // unsetting it before our `ENV_LOCK` was acquired. Clear it so
        // the plaintext save we exercise here is not gated.
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("provision-test", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        // Create bundle
        let bundle_path = dir.path().join("test.dds");
        create_bundle(
            &domain_dir,
            "test-org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();
        assert!(bundle_path.exists());

        // Provision (no start, no enrollment)
        let data_dir = dir.path().join("node-data");
        let result = run_provision(&bundle_path, Some(&data_dir), false).unwrap();

        assert_eq!(result.domain_name, "provision-test");
        assert!(!result.peer_id.is_empty());
        assert!(data_dir.join("admission.cbor").exists());
        assert!(data_dir.join("domain.toml").exists());
        assert!(data_dir.join("p2p_key.bin").exists());
        assert!(data_dir.join("node_key.bin").exists());
        assert!(!data_dir.join("domain_key.bin").exists()); // never written

        // Config written
        let config = std::fs::read_to_string(&result.config_path).unwrap();
        assert!(config.contains("provision-test"));
        assert!(config.contains("test-org"));
        // **C-4** — no seed was passed to create_bundle, so this stays
        // the pre-C-4 behavior: empty trusted_roots, no bootstrap_admin_urn.
        let parsed = crate::config::NodeConfig::from_str(&config).unwrap();
        assert!(
            parsed.trusted_roots.is_empty(),
            "no bundle seed => trusted_roots stays empty"
        );
        assert!(
            parsed.bootstrap_admin_urn.is_none(),
            "no bundle seed => bootstrap_admin_urn stays unset"
        );
    }

    /// **C-4 end-to-end**: a bundle created WITH `--bootstrap-admin-urn`
    /// (i.e. `create_bundle(..., Some(urn))`) seeds the provisioned
    /// node's `trusted_roots` + `bootstrap_admin_urn` — closing the gap
    /// where a node joining a domain after its first admin was
    /// established could never resolve `vouched` for that admin's
    /// vouches, no matter how much gossip replicated.
    #[test]
    fn provision_with_bootstrap_admin_urn_seeds_trusted_roots() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("c4-provision-test", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let admin_urn = "urn:vouchsafe:admin.c4test".to_string();
        let bundle_path = dir.path().join("c4-test.dds");
        create_bundle(
            &domain_dir,
            "c4-test-org",
            &bundle_path,
            Some(&admin_urn),
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();

        let data_dir = dir.path().join("node-data");
        let result = run_provision(&bundle_path, Some(&data_dir), false).unwrap();

        let config = std::fs::read_to_string(&result.config_path).unwrap();
        let parsed = crate::config::NodeConfig::from_str(&config).unwrap();
        assert_eq!(
            parsed.trusted_roots,
            vec![admin_urn.clone()],
            "bundle seed must land in trusted_roots; got config:\n{config}"
        );
        assert_eq!(
            parsed.bootstrap_admin_urn.as_deref(),
            Some(admin_urn.as_str()),
            "bundle seed must also land in bootstrap_admin_urn (so reconcile_trusted_roots \
             never demotes it and DdsNode::init seeds the swarm-task copy too); got config:\n{config}"
        );
    }

    /// The join file made on the first machine says where that machine is,
    /// and whoever joins with it connects there.
    #[test]
    fn the_join_file_names_the_first_machine_and_the_joiner_connects_there() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("peer-test", &mut OsRng);
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &key.domain()).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();
        let file = |name: &str| dir.path().join(name);
        let make = |out: &Path, config: Option<&Path>, addresses| {
            create_bundle(&domain_dir, "org", out, None, config, addresses)
        };
        let peers_of = |path: &Path| load_bundle(path).unwrap().bootstrap_peers;

        // No config, so nothing is known about where this machine is.
        let first_bundle = file("first.dds");
        make(&first_bundle, None, BundleAddresses::FromConfig).unwrap();
        assert_eq!(peers_of(&first_bundle), [] as [String; 0]);
        assert_eq!(wire_version(&load_bundle(&first_bundle).unwrap()), 3);
        let first = run_provision(&first_bundle, Some(&file("one")), false).unwrap();
        let text = std::fs::read_to_string(&first.config_path).unwrap();
        assert!(text.contains("bootstrap_peers = []"), "{text}");
        std::fs::write(
            &first.config_path,
            text.replace("/ip4/0.0.0.0/tcp/4001", "/ip4/127.0.0.1/tcp/4777"),
        )
        .unwrap();

        let second_bundle = file("second.dds");
        let config = Some(first.config_path.as_path());
        make(&second_bundle, config, BundleAddresses::FromConfig).unwrap();
        let address = format!("/ip4/127.0.0.1/tcp/4777/p2p/{}", first.peer_id);
        assert_eq!(peers_of(&second_bundle), std::slice::from_ref(&address));
        assert_eq!(wire_version(&load_bundle(&second_bundle).unwrap()), 6);
        let second = run_provision(&second_bundle, Some(&file("two")), false).unwrap();
        let joined = crate::config::NodeConfig::from_file(&second.config_path).unwrap();
        assert_eq!(
            joined.network.bootstrap_peers,
            std::slice::from_ref(&address)
        );

        // For older machines, and by hand.
        let left = file("left.dds");
        make(&left, config, BundleAddresses::Leave).unwrap();
        assert_eq!(peers_of(&left), [] as [String; 0]);
        let other = [format!("/ip4/192.0.2.7/tcp/443/p2p/{}", first.peer_id)];
        let given = file("given.dds");
        make(&given, config, BundleAddresses::These(&other)).unwrap();
        assert_eq!(peers_of(&given), other);
        for bad in [
            "/dns4/dds.example/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN",
            "/ip4/192.0.2.7/tcp/4001",
            "192.0.2.7:4001",
            "/ip4/192.0.2.7/tcp/4001\"]\ntrusted_roots = [\"x",
        ] {
            let bad = [bad.to_string()];
            let addresses = BundleAddresses::These(&bad);
            let out = file("bad.dds");
            let refused = create_bundle(&domain_dir, "org", &out, None, config, addresses);
            let message = refused.unwrap_err().to_string();
            assert!(message.contains("is not an address"), "{message}");
            assert!(!file("bad.dds").exists());
        }

        // The addresses are signed: another one does not load.
        let mut changed = load_bundle(&second_bundle).unwrap();
        let before = signing_bytes(&changed);
        changed.bootstrap_peers = other.to_vec();
        assert_ne!(signing_bytes(&changed), before);
        let bytes = std::fs::read(&given).unwrap();
        let port = bytes.windows(9).position(|w| w == b"/tcp/443/").unwrap();
        let mut tampered = bytes.clone();
        tampered[port + 5] = b'5';
        std::fs::write(&given, tampered).unwrap();
        let message = load_bundle(&given).unwrap_err().to_string();
        assert!(message.contains("changed after it was made"), "{message}");
    }

    /// A node reached over HTTPS is named by `advertise_addrs`; the bundle
    /// is then version 7, which older programs refuse as too new.
    #[test]
    fn a_bundle_with_an_https_name_is_version_7_and_the_joiner_connects_there() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("https-test", &mut OsRng);
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &key.domain()).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();
        let file = |name: &str| dir.path().join(name);
        let make = |out: &Path, config: Option<&Path>, addresses| {
            create_bundle(&domain_dir, "org", out, None, config, addresses)
        };

        make(&file("first.dds"), None, BundleAddresses::FromConfig).unwrap();
        let first = run_provision(&file("first.dds"), Some(&file("one")), false).unwrap();
        let id = first.peer_id.clone();
        let text = std::fs::read_to_string(&first.config_path).unwrap();
        // Behind a tunnel: plain WebSocket for the proxy on this machine.
        let with = |network: &str| {
            let changed = text.replace("listen_addr = \"/ip4/0.0.0.0/tcp/4001\"", network);
            assert_ne!(changed, text);
            std::fs::write(&first.config_path, changed).unwrap();
            crate::config::NodeConfig::from_file(&first.config_path).unwrap()
        };
        let config = Some(first.config_path.as_path());
        with(
            "listen_addr = \"/ip4/127.0.0.1/tcp/8443/ws\"\n\
             advertise_addrs = [\"/dns4/dds.example.com/tcp/443/wss\"]",
        );
        let bundle_path = file("https.dds");
        make(&bundle_path, config, BundleAddresses::FromConfig).unwrap();
        let address = format!("/dns4/dds.example.com/tcp/443/wss/p2p/{id}");
        let loaded = load_bundle(&bundle_path).unwrap();
        assert_eq!(loaded.bootstrap_peers, std::slice::from_ref(&address));
        assert_eq!(wire_version(&loaded), 7);

        let second = run_provision(&bundle_path, Some(&file("two")), false).unwrap();
        let joined = crate::config::NodeConfig::from_file(&second.config_path).unwrap();
        assert_eq!(
            joined.network.bootstrap_peers,
            std::slice::from_ref(&address)
        );
        assert!(joined.network.uses_websocket());

        // The same file with the version of older programs is refused.
        let bytes = std::fs::read(&bundle_path).unwrap();
        let mut value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        for (k, v) in value.as_map_mut().unwrap() {
            if k.as_text() == Some("version") {
                assert_eq!(*v, CborValue::Integer(7u64.into()));
                *v = CborValue::Integer(6u64.into());
            }
        }
        let mut older = Vec::new();
        ciborium::into_writer(&value, &mut older).unwrap();
        std::fs::write(file("older.dds"), older).unwrap();
        let message = load_bundle(&file("older.dds")).unwrap_err().to_string();
        assert!(message.contains("only v7+"), "{message}");
        // And another name does not load.
        let at = bytes
            .windows(15)
            .position(|w| w == b"dds.example.com")
            .unwrap();
        let mut tampered = bytes.clone();
        tampered[at] = b'x';
        std::fs::write(file("tampered.dds"), tampered).unwrap();
        let message = load_bundle(&file("tampered.dds")).unwrap_err().to_string();
        assert!(message.contains("changed after it was made"), "{message}");

        // Without advertise_addrs a WebSocket for a proxy is not named: the
        // others could not use it. A TCP listener beside it is.
        let none = file("none.dds");
        with("listen_addr = \"/ip4/127.0.0.1/tcp/8443/ws\"");
        make(&none, config, BundleAddresses::FromConfig).unwrap();
        assert!(load_bundle(&none).unwrap().bootstrap_peers.is_empty());
        with(
            "listen_addr = \"/ip4/127.0.0.1/tcp/8443/ws\"\n\
             extra_listen_addrs = [\"/ip4/192.0.2.5/tcp/4001\"]",
        );
        make(&none, config, BundleAddresses::FromConfig).unwrap();
        assert_eq!(
            load_bundle(&none).unwrap().bootstrap_peers,
            [format!("/ip4/192.0.2.5/tcp/4001/p2p/{id}")]
        );
        assert_eq!(wire_version(&load_bundle(&none).unwrap()), 6);

        // A mistake in advertise_addrs stops the command.
        for (advertise, expected) in [
            ("/dns4/dds.example.com/tcp/443", "is not an address"),
            (
                "/dns4/dds.example.com/tcp/443/wss/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN",
                "the peer ID of another machine",
            ),
            ("dds.example.com:443", "could not be read"),
        ] {
            with(&format!(
                "listen_addr = \"/ip4/127.0.0.1/tcp/8443/ws\"\n\
                 advertise_addrs = [\"{advertise}\"]"
            ));
            let out = file("bad.dds");
            let message = make(&out, config, BundleAddresses::FromConfig)
                .unwrap_err()
                .to_string();
            assert!(message.contains(expected), "{message}");
            assert!(!out.exists());
        }
    }

    /// A bundle made by DDS 1.9.0, which knows nothing of names or HTTPS.
    #[test]
    fn a_bundle_from_dds_1_9_0_still_loads() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let bundle =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1.9.0/provision-v6.dds");
        let loaded = load_bundle(&bundle).unwrap();
        assert_eq!(wire_version(&loaded), 6);
        let address = "/ip4/192.0.2.19/tcp/4001/p2p/\
                       12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
        assert_eq!(loaded.bootstrap_peers, [address]);

        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "fixture-passphrase") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("node-data");
        let result = run_provision(&bundle, Some(&data_dir), false).unwrap();
        let joined = crate::config::NodeConfig::from_file(&result.config_path).unwrap();
        assert_eq!(joined.network.bootstrap_peers, [address]);
    }

    /// Only whole, plain addresses: an IP address, or a name with HTTPS.
    #[test]
    fn peer_addresses_with_names_are_checked_strictly() {
        const ID: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
        for good in [
            "/dns/dds.example.com/tcp/443/wss",
            "/dns4/dds.example.com/tcp/443/wss",
            "/dns6/dds.example.com/tcp/8443/tls/ws",
            "/dns4/localhost/tcp/443/wss",
            "/dns4/my_host-1.internal/tcp/443/wss",
            "/ip4/192.0.2.7/tcp/443/wss",
            "/ip4/192.0.2.7/tcp/4001",
        ] {
            let address = format!("{good}/p2p/{ID}");
            check_peer_address(&address).unwrap_or_else(|e| panic!("{address}: {e}"));
        }
        for bad in [
            "/dns4/dds.example.com/tcp/443/ws",
            "/dns4/dds.example.com/tcp/4001",
            "/dns4/dds.example.com/tcp/0/wss",
            "/dns4/dds.example.com/udp/443/quic-v1",
            "/dns4/dds.example.com/tcp/443/tls/sni/other.example/ws",
            "/dns4/dds.example.com/tcp/443/tls/wss",
            "/dns4/-dds.example.com/tcp/443/wss",
            "/dns4/dds..example.com/tcp/443/wss",
            "/dns4/dds.example.com./tcp/443/wss",
            "/dns4/dds example.com/tcp/443/wss",
            "/dnsaddr/dds.example.com/tcp/443/wss",
            "/dns4/dds.example.com/tcp/443/wss/tcp/1",
        ] {
            let address = format!("{bad}/p2p/{ID}");
            assert!(check_peer_address(&address).is_err(), "{address}");
        }
        for bad in [
            "/dns4/dds.example.com/tcp/443/wss".to_string(),
            format!("/dns4/dds.example.com/tcp/443/wss/p2p/{ID}/p2p/{ID}"),
            format!("/dns4/dds.example.com/tcp/443/wss/p2p/{ID}\"]\ntrusted_roots = [\"x"),
            format!("/dns4/{}/tcp/443/wss/p2p/{ID}", "a".repeat(64)),
        ] {
            assert!(check_peer_address(&bad).is_err(), "{bad}");
        }
    }

    /// **SC-2** — single-file provisioning emits UDS-first defaults
    /// on Unix: `api_addr` points at a `unix:` socket inside the
    /// config dir and `[network.api_auth]` flips
    /// `trust_loopback_tcp_admin = false` + `strict_device_binding =
    /// true`. On Windows the legacy loopback TCP layout still applies
    /// (the named-pipe MSI handles the equivalent role there) and the
    /// `[network.api_auth]` block must NOT appear.
    ///
    /// The domain key is saved under an explicit passphrase so the
    /// test stays green even when `DDS_REQUIRE_ENCRYPTED_KEYS` happens
    /// to be set by a sibling test running concurrently under the
    /// `PASSPHRASE_ENV_LOCK` (a separate mutex from the `ENV_LOCK`
    /// we hold here — see `identity_store::PASSPHRASE_ENV_LOCK` and
    /// `crate::TEST_ENV_LOCK`).
    #[test]
    fn provision_writes_uds_first_api_defaults() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "sc2-test-pass") };
        let key = DomainKey::generate("sc2-test", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("test.dds");
        create_bundle(
            &domain_dir,
            "sc2-org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();

        let data_dir = dir.path().join("node-data");
        let result = run_provision(&bundle_path, Some(&data_dir), false).unwrap();

        let cfg = std::fs::read_to_string(&result.config_path).unwrap();

        // SC-2 also re-loads the emitted dds.toml through the real
        // parser so a typo in the [network.api_auth] block would fail
        // the test rather than silently regress.
        let parsed = crate::config::NodeConfig::from_str(&cfg).unwrap();

        #[cfg(unix)]
        {
            let expected_sock = data_dir
                .parent()
                .expect("config_dir = data_dir.parent()")
                .join("dds.sock");
            assert_eq!(
                parsed.network.api_addr,
                format!("unix:{}", expected_sock.display()),
                "Unix provisioning must default to unix: socket api_addr; got: {}",
                parsed.network.api_addr
            );
            assert!(
                !parsed.network.api_auth.trust_loopback_tcp_admin,
                "Unix provisioning must disable trust_loopback_tcp_admin"
            );
            assert!(
                parsed.network.api_auth.strict_device_binding,
                "Unix provisioning must enable strict_device_binding"
            );
            assert!(
                cfg.contains("[network.api_auth]"),
                "Unix provisioning must emit [network.api_auth] block; got:\n{cfg}"
            );
        }
        #[cfg(not(unix))]
        {
            assert!(
                parsed.network.api_addr.starts_with("127.0.0.1:"),
                "Windows provisioning keeps loopback TCP api_addr; got: {}",
                parsed.network.api_addr
            );
            assert!(
                parsed.network.api_auth.trust_loopback_tcp_admin,
                "Windows provisioning keeps trust_loopback_tcp_admin = true \
                 until single-file provisioning grows pipe-first defaults"
            );
            // **L-12 (pre-prod review 2026-07-24)**: the binary default
            // is now `false` (fail closed), so this branch must state
            // the requirement in the emitted config rather than relying
            // on an implicit default. Behaviour is unchanged; the
            // difference is that it is now visible in `dds.toml`.
            assert!(
                cfg.contains("[network.api_auth]"),
                "Windows provisioning must emit [network.api_auth] with an explicit \
                 trust_loopback_tcp_admin now that the default fails closed; got:\n{cfg}"
            );
            assert!(
                cfg.contains("trust_loopback_tcp_admin = true"),
                "the loopback-TCP admin grant must be explicit; got:\n{cfg}"
            );
        }

        unsafe { std::env::remove_var("DDS_DOMAIN_PASSPHRASE") };
    }

    #[test]
    fn provision_refuses_double() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        unsafe { std::env::remove_var("DDS_DOMAIN_PASSPHRASE") };
        // See provision_with_plain_domain_key: a sibling p2p_identity
        // test under `PASSPHRASE_ENV_LOCK` may have left this set.
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("double-test", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("test.dds");
        create_bundle(
            &domain_dir,
            "org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();

        let data_dir = dir.path().join("node-data");
        run_provision(&bundle_path, Some(&data_dir), false).unwrap();

        // Second provision should fail
        let err = run_provision(&bundle_path, Some(&data_dir), false).unwrap_err();
        assert!(matches!(err, ProvisionError::AlreadyProvisioned(_)));
    }

    // ---- SC-1 (Z-1 Phase A follow-up) — hybrid bundle round-trip ----
    //
    // The four tests below cover the gap STATUS.md lists as SC-1:
    // single-file provisioning silently downgraded a v2-hybrid domain
    // to a v1 verifier because `ProvisionBundle` did not carry
    // `domain_pq_pubkey`. The fix bumps the bundle wire to v4 and
    // pipes the hybrid pubkey through `create_bundle` →
    // `run_provision` so the provisioned `domain.toml` and `dds.toml`
    // both keep the ML-DSA-65 component.

    /// **SC-1**: a v2-hybrid bundle round-trips its `domain_pq_pubkey`,
    /// the on-disk version is v4, and tampering with the embedded PQ
    /// pubkey is caught by the v4 signature.
    #[test]

    fn hybrid_bundle_roundtrip_preserves_pq_pubkey() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("hybrid.dds");
        let key = DomainKey::generate_hybrid("hybrid.local", &mut OsRng);
        let domain = key.domain();
        let pq_hex = to_hex(domain.pq_pubkey.as_ref().expect("hybrid domain"));

        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: Some(pq_hex.clone()),
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3, 4],
            org_hash: "hybrid-org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };

        save_bundle(&path, &bundle, &key).unwrap();

        // On-disk version is v4 (writer picks v4 when pq_pubkey is set).
        let raw = std::fs::read(&path).unwrap();
        let cbor: CborValue = ciborium::from_reader(&raw[..]).unwrap();
        let v = cbor
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("version") {
                    v.as_integer().and_then(|i| u64::try_from(i).ok())
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(v, 4, "hybrid bundle uses v4 wire");

        let loaded = load_bundle(&path).unwrap();
        assert_eq!(loaded.domain_pq_pubkey.as_deref(), Some(pq_hex.as_str()));

        // Tamper with the stored pq_pubkey but keep the original
        // signature; v4 includes pq in the signed bytes so verify
        // must fail (this is exactly the silent-downgrade defence).
        let mut map = cbor.into_map().unwrap();
        for (k, v) in map.iter_mut() {
            if k.as_text() == Some("domain_pq_pubkey") {
                if let CborValue::Text(s) = v {
                    // Flip the first hex digit ('a'..'f' rotate by 1
                    // stays in-set so the field still parses as hex).
                    let mut bytes = s.as_bytes().to_vec();
                    bytes[0] = match bytes[0] {
                        b'0'..=b'8' => bytes[0] + 1,
                        b'9' => b'0',
                        b'a'..=b'e' => bytes[0] + 1,
                        b'f' => b'a',
                        _ => bytes[0] ^ 0x01,
                    };
                    *s = String::from_utf8(bytes).unwrap();
                }
            }
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();
        let err = load_bundle(&path).unwrap_err();
        assert!(
            err.to_string().contains("signature does not verify")
                || err.to_string().contains("fingerprint mismatch"),
            "expected v4 to detect pq_pubkey tamper, got: {err}"
        );
    }

    /// **C-4**: a bundle carrying `bootstrap_admin_urn` round-trips it,
    /// the on-disk version is v5, and tampering with the embedded URN
    /// (leaving the signature alone) is caught — the whole point of
    /// signing this field is that a joining node can trust it exactly
    /// as much as it trusts the rest of the bundle.
    #[test]
    fn bundle_roundtrip_preserves_bootstrap_admin_urn() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("c4.dds");
        let key = DomainKey::generate("c4.local", &mut OsRng);
        let domain = key.domain();
        let admin_urn = "urn:vouchsafe:admin.deadbeef".to_string();

        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: Some(admin_urn.clone()),
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1, 2, 3, 4],
            org_hash: "c4-org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };

        save_bundle(&path, &bundle, &key).unwrap();

        // On-disk version is v5 (writer picks v5 when bootstrap_admin_urn is set).
        let raw = std::fs::read(&path).unwrap();
        let cbor: CborValue = ciborium::from_reader(&raw[..]).unwrap();
        let v = cbor
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("version") {
                    v.as_integer().and_then(|i| u64::try_from(i).ok())
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(v, 5, "bundle with bootstrap_admin_urn uses v5 wire");

        let loaded = load_bundle(&path).unwrap();
        assert_eq!(
            loaded.bootstrap_admin_urn.as_deref(),
            Some(admin_urn.as_str())
        );

        // Tamper with the stored URN but keep the original signature;
        // v5 includes it in the signed bytes so verify must fail — a
        // bundle in flight can't have its trust anchor silently swapped.
        let mut map = cbor.into_map().unwrap();
        for (k, v) in map.iter_mut() {
            if k.as_text() == Some("bootstrap_admin_urn") {
                if let CborValue::Text(s) = v {
                    *s = "urn:vouchsafe:attacker.evil".to_string();
                }
            }
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();
        let err = load_bundle(&path).unwrap_err();
        assert!(
            err.to_string().contains("signature does not verify")
                || err.to_string().contains("fingerprint mismatch"),
            "expected v5 to detect bootstrap_admin_urn tamper, got: {err}"
        );
    }

    /// **C-4**: an attacker tries the same silent-downgrade trick SC-1
    /// defends against for `domain_pq_pubkey` — forge a v4 bundle that
    /// bolts a `bootstrap_admin_urn` field onto the CBOR map. The v4
    /// prefix in `signing_bytes` excludes it, so signature verification
    /// would still pass; `load_bundle` must refuse the bundle outright
    /// rather than let a joining node pick up an unauthenticated trust
    /// anchor.
    #[test]
    fn bundle_rejects_v4_with_bootstrap_admin_urn_field() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("c4-smuggled.dds");
        let key = DomainKey::generate_hybrid("c4-smuggle", &mut OsRng);
        let domain = key.domain();
        let pq_hex = to_hex(domain.pq_pubkey.as_ref().expect("hybrid domain"));

        // Build a legitimate v4 bundle (hybrid, no bootstrap_admin_urn),
        // then bolt on `bootstrap_admin_urn`.
        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: Some(pq_hex),
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![9, 8, 7],
            org_hash: "c4-org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        save_bundle(&path, &bundle, &key).unwrap();

        let raw = std::fs::read(&path).unwrap();
        let cbor: CborValue = ciborium::from_reader(&raw[..]).unwrap();
        let mut map = cbor.into_map().unwrap();
        map.push((
            CborValue::Text("bootstrap_admin_urn".into()),
            CborValue::Text("urn:vouchsafe:smuggled.admin".into()),
        ));
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();

        let err = load_bundle(&path).unwrap_err();
        assert!(
            err.to_string().contains("only v5+ may include"),
            "expected silent-downgrade rejection, got: {err}"
        );
    }

    /// **C-4**: `bootstrap_admin_urn` gets string-interpolated verbatim
    /// into a TOML basic string in `run_provision`. `create_bundle`
    /// must refuse a value containing a quote (which would break out
    /// of `trusted_roots = ["{urn}"]` and let the rest be interpreted
    /// as new TOML) before it ever touches the domain key / FIDO2
    /// prompt.
    #[test]
    fn create_bundle_rejects_malformed_bootstrap_admin_urn() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("c4-validate", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("c4-validate.dds");
        let malicious = "urn:vouchsafe:admin.x\"]\ntrusted_roots = [\"pwned";
        let err = create_bundle(
            &domain_dir,
            "org",
            &bundle_path,
            Some(malicious),
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("must be \"urn:\" followed only by"),
            "expected the allowlist guard to reject the URN, got: {err}"
        );
        assert!(
            !bundle_path.exists(),
            "no bundle should be written on rejection"
        );
    }

    /// **C-4**: even if a malformed `bootstrap_admin_urn` reached
    /// `run_provision` some other way (bundle hand-crafted and signed
    /// outside `create_bundle`, an older/different tool, etc.),
    /// `run_provision` re-validates before writing it into the
    /// generated TOML — defense in depth, not just a `create_bundle`
    /// gate.
    #[test]
    fn run_provision_rejects_malformed_bootstrap_admin_urn_in_bundle() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("c4-consume-validate", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();
        let key_blob = std::fs::read(domain_dir.join("domain_key.bin")).unwrap();
        let malicious = "urn:vouchsafe:admin.x\"]\ntrusted_roots = [\"pwned";

        // Bypass create_bundle's validation on purpose -- this proves
        // that loading a bundle has its OWN check, not just create_bundle's.
        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: Some(malicious.to_string()),
            bootstrap_peers: Vec::new(),
            domain_key_blob: key_blob,
            org_hash: "org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        let bundle_path = dir.path().join("c4-consume-validate.dds");
        save_bundle(&bundle_path, &bundle, &key).unwrap();

        let data_dir = dir.path().join("node-data");
        let err = run_provision(&bundle_path, Some(&data_dir), false).unwrap_err();
        assert!(
            err.to_string()
                .contains("the ID of the first administrator"),
            "expected the allowlist guard to reject the URN, got: {err}"
        );
        let config_dir = data_dir.parent().unwrap();
        assert!(
            !config_dir.join("dds.toml").exists(),
            "must fail before the malformed URN is written into dds.toml"
        );
    }

    /// **C-4 round 2 regression**: a `]` inside the URN doesn't break a
    /// TOML string on its own, but it truncates
    /// `Enroll-DdsDevice.ps1`'s non-quote-aware extraction regex
    /// (`trusted_roots\s*=\s*\[.*?\]`) at the wrong bracket, splicing
    /// an unterminated array into the joining node's node.toml. The
    /// old denylist (`"`, `\`, CR, LF) didn't catch this; the allowlist
    /// does, structurally.
    #[test]
    fn validate_bootstrap_admin_urn_rejects_bracket() {
        assert!(validate_bootstrap_admin_urn("urn:vouchsafe:ab]cd.hash").is_err());
    }

    /// **C-4 round 2 regression**: a `$`-token sequence (`$1`, `$_`,
    /// `$&`, ...) inside the URN is invisible to a TOML parser but
    /// gets reinterpreted as a substitution token when
    /// `Enroll-DdsDevice.ps1` splices the extracted text into the
    /// REPLACEMENT argument of PowerShell's `-replace` operator,
    /// silently corrupting what's actually written to node.toml.
    #[test]
    fn validate_bootstrap_admin_urn_rejects_dollar_sign() {
        assert!(validate_bootstrap_admin_urn("urn:vouchsafe:admin$1").is_err());
        assert!(validate_bootstrap_admin_urn("urn:vouchsafe:admin$_").is_err());
    }

    /// **C-4 round 2 regression**: raw C0 control characters (e.g.
    /// vertical tab) are accepted by TOML's grammar at WRITE time
    /// (`std::fs::write` doesn't care), but the `toml` crate rejects
    /// them on the next READ — so a node provisioned with one reports
    /// success and then fails to parse its own node.toml the next time
    /// the service starts. The old denylist only checked `\r`/`\n`.
    #[test]
    fn validate_bootstrap_admin_urn_rejects_control_char() {
        assert!(validate_bootstrap_admin_urn("urn:vouchsafe:admin\u{000B}evil").is_err());
        assert!(validate_bootstrap_admin_urn("urn:vouchsafe:admin\u{0000}evil").is_err());
    }

    /// **C-4 round 2**: `org_hash` lands in the exact same
    /// hand-formatted TOML template as `bootstrap_admin_urn` but
    /// wasn't guarded — `create_bundle` must reject a value that would
    /// break out of the generated `dds.toml`'s `org_hash = "..."` line,
    /// the same way it already rejects a malformed
    /// `bootstrap_admin_urn`.
    #[test]
    fn create_bundle_rejects_malformed_org_hash() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("c4-org-validate", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("c4-org-validate.dds");
        let malicious_org = "evil\"]\ntrusted_roots = [\"pwned";
        let err = create_bundle(
            &domain_dir,
            malicious_org,
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("org_hash contains"),
            "expected org_hash TOML-injection guard to fire, got: {err}"
        );
        assert!(
            !bundle_path.exists(),
            "no bundle should be written on rejection"
        );
    }

    /// **C-4 round 2**: same guard for `domain_name` — sourced from
    /// `domain.toml` (itself safely written by the real `toml` crate,
    /// so an operator-chosen name round-trips there without issue) but
    /// re-embedded into `dds.toml` via the same hand-formatted
    /// template as `bootstrap_admin_urn` and `org_hash`.
    #[test]
    fn create_bundle_rejects_malformed_domain_name() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate("evil\"]\ntrusted_roots = [\"pwned", &mut OsRng);
        let domain = key.domain();
        // save_domain_file uses the real `toml` crate, so this write
        // itself is safe -- the danger is purely in create_bundle's own
        // hand-formatted dds.toml template, which is what we're testing.
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("c4-name-validate.dds");
        let err = create_bundle(
            &domain_dir,
            "org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("domain_name contains"),
            "expected domain_name TOML-injection guard to fire, got: {err}"
        );
        assert!(
            !bundle_path.exists(),
            "no bundle should be written on rejection"
        );
    }

    /// **SC-1**: an attacker tries the silent downgrade by forging a
    /// v3 bundle that bolts a `domain_pq_pubkey` field onto the CBOR
    /// map. The v3 prefix in `signing_bytes` excludes pq, so
    /// signature verification would still pass — load_bundle must
    /// instead refuse the bundle outright.
    #[test]
    fn bundle_rejects_v3_with_pq_pubkey_field() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("smuggled.dds");
        let key = DomainKey::generate("v3-smuggle", &mut OsRng);
        let domain = key.domain();

        // Build a legitimate v3 bundle, then bolt on `domain_pq_pubkey`.
        let bundle = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![9, 8, 7],
            org_hash: "org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        save_bundle(&path, &bundle, &key).unwrap();

        let raw = std::fs::read(&path).unwrap();
        let cbor: CborValue = ciborium::from_reader(&raw[..]).unwrap();
        let mut map = cbor.into_map().unwrap();
        map.push((
            CborValue::Text("domain_pq_pubkey".into()),
            CborValue::Text("ab".repeat(1952)),
        ));
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();

        let err = load_bundle(&path).unwrap_err();
        assert!(
            err.to_string().contains("only v4+ may include"),
            "expected silent-downgrade rejection, got: {err}"
        );
    }

    /// **SC-1**: `save_bundle` refuses to write a bundle whose
    /// signer/bundle pq state disagree (signer is hybrid but bundle
    /// claims no pq, or vice versa). This is the producer-side gate
    /// that would have prevented the original SC-1 gap from being
    /// reachable through the toolchain.
    #[test]

    fn save_bundle_refuses_signer_bundle_pq_mismatch() {
        let dir = TempDir::new().unwrap();
        let hybrid = DomainKey::generate_hybrid("hybrid.local", &mut OsRng);
        let domain = hybrid.domain();

        // Hybrid signer but bundle drops the pq_pubkey ⇒ refused.
        let bad = ProvisionBundle {
            domain_name: domain.name.clone(),
            domain_id: domain.id.to_string(),
            domain_pubkey: to_hex(&domain.pubkey),
            domain_pq_pubkey: None,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1],
            org_hash: "org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        let err = save_bundle(&dir.path().join("a.dds"), &bad, &hybrid).unwrap_err();
        assert!(
            err.to_string().contains("v2-hybrid"),
            "expected hybrid-signer / no-pq bundle to be refused, got: {err}"
        );

        // Conversely: Ed25519-only signer but bundle asserts a pq_pubkey.
        let plain = DomainKey::generate("plain.local", &mut OsRng);
        let plain_dom = plain.domain();
        let bogus_pq = "ab".repeat(1952);
        let bad2 = ProvisionBundle {
            domain_name: plain_dom.name.clone(),
            domain_id: plain_dom.id.to_string(),
            domain_pubkey: to_hex(&plain_dom.pubkey),
            domain_pq_pubkey: Some(bogus_pq),
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            domain_key_blob: vec![1],
            org_hash: "org".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            fingerprint: String::new(),
        };
        let err2 = save_bundle(&dir.path().join("b.dds"), &bad2, &plain).unwrap_err();
        assert!(
            err2.to_string().contains("Ed25519-only"),
            "expected ed25519-signer / pq-bundle to be refused, got: {err2}"
        );
    }

    /// **SC-1 end-to-end**: provisioning a v2-hybrid bundle stamps
    /// `pq_pubkey` into both `domain.toml` and `dds.toml`, so the
    /// provisioned node starts as a v2-hybrid verifier instead of
    /// the v1 verifier the original gap produced. This is the
    /// "downgrade rejection" regression: it pins the verifier-side
    /// state that admission certs / revocations are gated on.
    #[test]

    fn provision_with_hybrid_domain_key_keeps_pq_pubkey() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        // See provision_with_plain_domain_key: a sibling p2p_identity
        // test under `PASSPHRASE_ENV_LOCK` may have left this set.
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        let key = DomainKey::generate_hybrid("provision-hybrid", &mut OsRng);
        let domain = key.domain();
        let expected_pq_hex = to_hex(domain.pq_pubkey.as_ref().expect("hybrid"));
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("hybrid.dds");
        create_bundle(
            &domain_dir,
            "hybrid-org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();

        // The created bundle must be v4 and carry the same pq_pubkey.
        let loaded = load_bundle(&bundle_path).unwrap();
        assert_eq!(
            loaded.domain_pq_pubkey.as_deref(),
            Some(expected_pq_hex.as_str())
        );

        let data_dir = dir.path().join("node-data");
        let result = run_provision(&bundle_path, Some(&data_dir), false).unwrap();
        assert_eq!(result.domain_name, "provision-hybrid");

        // domain.toml on the provisioned node carries the pq pubkey.
        let provisioned_domain =
            domain_store::load_domain_file(&data_dir.join("domain.toml")).unwrap();
        assert!(
            provisioned_domain.is_hybrid(),
            "provisioned domain.toml lost pq_pubkey — silent downgrade"
        );
        assert_eq!(
            provisioned_domain
                .pq_pubkey
                .as_deref()
                .map(to_hex)
                .as_deref(),
            Some(expected_pq_hex.as_str())
        );

        // dds.toml on the provisioned node carries `[domain].pq_pubkey`,
        // so `cmd_run` will boot a v2-hybrid verifier.
        let cfg = std::fs::read_to_string(&result.config_path).unwrap();
        assert!(
            cfg.contains(&format!("pq_pubkey = \"{expected_pq_hex}\"")),
            "provisioned dds.toml missing [domain].pq_pubkey line:\n{cfg}"
        );

        // Sanity: an Ed25519-only admission cert (i.e., one whose
        // `pq_signature` is None) must fail under the verifier the
        // provisioned node would build (v2-hybrid). Issue a real
        // hybrid cert so the Ed25519 part still verifies, then strip
        // the PQ component to isolate the v2 gate. This pins the
        // "downgrade rejection" guarantee called out in SC-1.
        let mut hybrid_cert = key.issue_admission(result.peer_id.clone(), 0, None);
        assert!(
            hybrid_cert.pq_signature.is_some(),
            "hybrid issuer should populate pq_signature"
        );
        hybrid_cert.pq_signature = None;
        let err = hybrid_cert
            .verify_with_domain(&provisioned_domain, &result.peer_id, 1)
            .unwrap_err();
        let err_str = err.to_string();
        assert!(
            err_str.contains("pq_signature") || err_str.contains("hybrid"),
            "expected v2-hybrid verifier to reject v1-only cert, got: {err_str}"
        );
    }

    /// **SC-3** — `stamp_agent_appsettings` must be a no-op (returning
    /// `false`) on a host without an agent appsettings file. This is
    /// the dev / loadtest case, where `run_provision` should still
    /// proceed even though there is no Policy Agent to pin.
    #[test]
    fn stamp_agent_appsettings_missing_returns_false() {
        // Clear ProgramFiles so agent_appsettings_path's Windows fallback to
        // %ProgramFiles%\DDS\config\appsettings.json cannot resolve to a REAL
        // installed config on a developer machine — which this "missing" test
        // would otherwise stamp, corrupting the operator's live pin. Held under
        // ENV_LOCK because remove_var is process-global. Mirrors the guard in
        // stamp_pubkey_returns_false_when_appsettings_absent.
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var("ProgramFiles") };
        let dir = TempDir::new().unwrap();
        let written =
            stamp_agent_appsettings(dir.path(), Some("urn:vouchsafe:abc"), Some("pk")).unwrap();
        assert!(!written, "no appsettings.json present ⇒ Ok(false)");
    }

    /// **SC-3** — happy-path: stamping both fields rewrites them and
    /// preserves every other key in both the agent section and the
    /// rest of the file (Logging block, RequirePackageSignature, etc).
    #[test]
    fn stamp_agent_appsettings_writes_both_fields() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("appsettings.json");
        std::fs::write(
            &path,
            r#"{
  "Logging": { "LogLevel": { "Default": "Information" } },
  "DdsPolicyAgent": {
    "DeviceUrn": "",
    "NodeBaseUrl": "unix:/var/run/dds.sock",
    "PollIntervalSeconds": 60,
    "RequirePackageSignature": true
  }
}"#,
        )
        .unwrap();

        let written = stamp_agent_appsettings(
            dir.path(),
            Some("urn:vouchsafe:device-xyz"),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        )
        .unwrap();
        assert!(written, "appsettings.json was rewritten");

        let raw = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let agent = v.get("DdsPolicyAgent").unwrap();
        assert_eq!(
            agent.get("DeviceUrn").and_then(|x| x.as_str()),
            Some("urn:vouchsafe:device-xyz")
        );
        assert_eq!(
            agent.get("PinnedNodePubkeyB64").and_then(|x| x.as_str()),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        );
        // Unrelated keys preserved.
        assert_eq!(
            agent.get("PollIntervalSeconds").and_then(|x| x.as_i64()),
            Some(60)
        );
        assert_eq!(
            agent.get("NodeBaseUrl").and_then(|x| x.as_str()),
            Some("unix:/var/run/dds.sock")
        );
        assert_eq!(
            agent
                .get("RequirePackageSignature")
                .and_then(|x| x.as_bool()),
            Some(true)
        );
        // Top-level Logging block preserved.
        assert!(v.get("Logging").is_some());
    }

    /// **SC-3** — partial stamp: passing `None` for one field must not
    /// clobber a previously-stamped value. Pubkey is set first (before
    /// the node starts), then enrollment populates DeviceUrn — the
    /// pubkey must still be there afterwards.
    #[test]
    fn stamp_agent_appsettings_partial_preserves_other_field() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("appsettings.json");
        std::fs::write(
            &path,
            r#"{ "DdsPolicyAgent": { "DeviceUrn": "", "PinnedNodePubkeyB64": "" } }"#,
        )
        .unwrap();

        // Phase 1: stamp pubkey only (pre-start of node).
        stamp_agent_appsettings(dir.path(), None, Some("PUBKEY-PHASE-1")).unwrap();
        // Phase 2: stamp DeviceUrn only (post-enrollment).
        stamp_agent_appsettings(dir.path(), Some("urn:vouchsafe:dev"), None).unwrap();

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let agent = v.get("DdsPolicyAgent").unwrap();
        assert_eq!(
            agent.get("DeviceUrn").and_then(|x| x.as_str()),
            Some("urn:vouchsafe:dev")
        );
        assert_eq!(
            agent.get("PinnedNodePubkeyB64").and_then(|x| x.as_str()),
            Some("PUBKEY-PHASE-1"),
            "pubkey from phase 1 must survive the phase-2 partial stamp"
        );
    }

    /// **SC-3** — agent section absent: a fresh appsettings.json that
    /// only has unrelated top-level keys (e.g. a loadtest harness)
    /// should grow a new `DdsPolicyAgent` block rather than fail.
    #[test]
    fn stamp_agent_appsettings_creates_section_when_absent() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("appsettings.json");
        std::fs::write(&path, r#"{ "Logging": {} }"#).unwrap();
        let written = stamp_agent_appsettings(dir.path(), Some("urn:x"), Some("pk")).unwrap();
        assert!(written);
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let agent = v.get("DdsPolicyAgent").unwrap().as_object().unwrap();
        assert_eq!(agent.get("DeviceUrn").unwrap().as_str(), Some("urn:x"));
        assert_eq!(
            agent.get("PinnedNodePubkeyB64").unwrap().as_str(),
            Some("pk")
        );
    }

    /// **SC-3** — malformed JSON returns `ProvisionError::Format` so
    /// the caller can degrade gracefully (we log a warning and
    /// continue). It must not panic and must not silently overwrite.
    #[test]
    fn stamp_agent_appsettings_rejects_malformed_json() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("appsettings.json");
        std::fs::write(&path, "not json {").unwrap();
        let err = stamp_agent_appsettings(dir.path(), Some("u"), Some("p")).unwrap_err();
        assert!(
            matches!(err, ProvisionError::Format(_)),
            "expected Format error, got: {err}"
        );
        // Confirm we did NOT rewrite the file.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json {");
    }

    /// **SC-3-W** — `stamp_pubkey` is the Windows-MSI install-time entry
    /// point. It must (a) create `node_key.bin` if missing so a fresh
    /// install gets a stable identity, (b) derive the same base64 pubkey
    /// that `/v1/node/info` would later return, and (c) write it into
    /// the agent's `appsettings.json` without touching unrelated keys.
    #[test]
    fn stamp_pubkey_creates_node_key_and_writes_appsettings() {
        use base64::Engine as _;

        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        unsafe { std::env::remove_var("DDS_NODE_PASSPHRASE") };

        let data_dir = TempDir::new().unwrap();
        let config_dir = TempDir::new().unwrap();

        // Pre-seed a populated agent appsettings.json — `Logging` and
        // `NodeBaseUrl` must survive untouched, the empty pubkey gets
        // overwritten with the real one.
        let appsettings_path = config_dir.path().join("appsettings.json");
        std::fs::write(
            &appsettings_path,
            r#"{
  "Logging": { "LogLevel": { "Default": "Information" } },
  "DdsPolicyAgent": {
    "DeviceUrn": "",
    "PinnedNodePubkeyB64": "",
    "NodeBaseUrl": "pipe:dds-api",
    "PollIntervalSeconds": 60,
    "StateDir": "C:\\ProgramData\\DDS"
  }
}"#,
        )
        .unwrap();

        // Pre-condition: no node_key.bin yet.
        assert!(!data_dir.path().join("node_key.bin").exists());

        let written = stamp_pubkey(data_dir.path(), config_dir.path()).unwrap();
        assert!(written, "stamp_pubkey returned false despite present file");

        // Post-condition: node_key.bin was created.
        assert!(
            data_dir.path().join("node_key.bin").exists(),
            "node_key.bin must be created on first stamp"
        );

        // Pubkey on disk matches what `/v1/node/info` would return.
        let ident = identity_store::load(&data_dir.path().join("node_key.bin")).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .encode(ident.signing_key.verifying_key().to_bytes());

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&appsettings_path).unwrap()).unwrap();
        let agent = v.get("DdsPolicyAgent").unwrap();
        assert_eq!(
            agent.get("PinnedNodePubkeyB64").and_then(|x| x.as_str()),
            Some(expected.as_str()),
            "stamped pubkey must match the freshly-loaded identity"
        );

        // DeviceUrn is left as an empty string by stamp_pubkey — only
        // post-enrollment populates it.
        assert_eq!(
            agent.get("DeviceUrn").and_then(|x| x.as_str()),
            Some(""),
            "stamp_pubkey must not touch DeviceUrn"
        );

        // Unrelated keys preserved.
        assert!(v.get("Logging").is_some());
        assert_eq!(
            agent.get("NodeBaseUrl").and_then(|x| x.as_str()),
            Some("pipe:dds-api")
        );
        assert_eq!(
            agent.get("PollIntervalSeconds").and_then(|x| x.as_u64()),
            Some(60)
        );
    }

    /// **SC-3-W** — second invocation must not rotate the identity:
    /// the MSI repair / upgrade path may re-run the custom action and
    /// the stamped pubkey must remain stable so the Policy Agent does
    /// not lose envelope-verification trust. Mirrors the
    /// `--keep-existing` semantics of `gen-hmac-secret`.
    #[test]
    fn stamp_pubkey_is_idempotent_across_repeats() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        unsafe { std::env::remove_var("DDS_NODE_PASSPHRASE") };

        let data_dir = TempDir::new().unwrap();
        let config_dir = TempDir::new().unwrap();
        std::fs::write(
            config_dir.path().join("appsettings.json"),
            r#"{ "DdsPolicyAgent": { "DeviceUrn": "", "PinnedNodePubkeyB64": "" } }"#,
        )
        .unwrap();

        stamp_pubkey(data_dir.path(), config_dir.path()).unwrap();
        let first = std::fs::read_to_string(config_dir.path().join("appsettings.json")).unwrap();

        stamp_pubkey(data_dir.path(), config_dir.path()).unwrap();
        let second = std::fs::read_to_string(config_dir.path().join("appsettings.json")).unwrap();

        assert_eq!(
            first, second,
            "second stamp_pubkey call rotated the identity (MSI repair would break the agent)"
        );
    }

    /// **SC-3-W** — when no `appsettings.json` is present (dev /
    /// loadtest hosts that install only the Rust node, not the .NET
    /// Policy Agent), `stamp_pubkey` must still seed `node_key.bin`
    /// (so a later `dds-node run` finds a stable identity) and report
    /// `false` so the MSI custom action exits cleanly without
    /// failing the install.
    #[test]
    fn stamp_pubkey_returns_false_when_appsettings_absent() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };
        unsafe { std::env::remove_var("DDS_NODE_PASSPHRASE") };
        // Also clear ProgramFiles so the Windows fallback path inside
        // `agent_appsettings_path` cannot find an unrelated install.
        unsafe { std::env::remove_var("ProgramFiles") };

        let data_dir = TempDir::new().unwrap();
        let config_dir = TempDir::new().unwrap();

        let written = stamp_pubkey(data_dir.path(), config_dir.path()).unwrap();
        assert!(!written, "expected false when no appsettings.json present");
        assert!(
            data_dir.path().join("node_key.bin").exists(),
            "node_key.bin must still be seeded so dds-node run finds it"
        );
    }

    /// **PQ-DEFAULT-2** — provisioning a hybrid domain must:
    /// 1. write `epoch_keys.cbor` to `data_dir`, and
    /// 2. embed the hybrid KEM pubkey in the issued admission cert.
    ///
    /// Before this fix, `run_provision` always called `issue_admission`
    /// (KEM pubkey = None), which meant `v3 coverage` stayed at 0% even
    /// when the domain was enc-v3 capable.
    #[test]
    fn provision_hybrid_domain_embeds_kem_pubkey_in_admission_cert() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };

        let key = DomainKey::generate_hybrid("pqd2-hybrid", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("pqd2.dds");
        create_bundle(
            &domain_dir,
            "pqd2-org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();

        let data_dir = dir.path().join("node-data");
        let result = run_provision(&bundle_path, Some(&data_dir), false).unwrap();

        // epoch_keys.cbor must be written by run_provision.
        assert!(
            data_dir.join("epoch_keys.cbor").exists(),
            "epoch_keys.cbor must be created by provision (PQ-DEFAULT-2)"
        );

        // The admission cert must carry the hybrid KEM pubkey.
        let cert = domain_store::load_admission_cert(&data_dir.join("admission.cbor")).unwrap();
        assert!(
            cert.pq_kem_pubkey.is_some(),
            "admission cert must embed pq_kem_pubkey on hybrid domain (PQ-DEFAULT-2); peer_id={}",
            result.peer_id
        );
        assert_eq!(
            cert.pq_kem_pubkey.as_ref().unwrap().len(),
            dds_domain::HYBRID_KEM_PUBKEY_LEN,
            "pq_kem_pubkey length mismatch"
        );
    }

    /// **PQ-DEFAULT-2** — provisioning now embeds this node's KEM pubkey
    /// even on a legacy (Ed25519-only) domain. `enc-v3` (encrypted
    /// gossip) is on by default and is independent of the domain signing
    /// key being hybrid: a non-hybrid domain still needs cert KEM pubkeys
    /// so peers can deliver epoch keys. The pubkey is harmless when
    /// enc-v3 is off, so embedding unconditionally is strictly safer than
    /// gating on `domain_pq_pubkey` (which left `acme.corp`-style
    /// non-hybrid enc-v3 domains unable to replicate).
    #[test]
    fn provision_legacy_domain_embeds_kem_pubkey() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        std::fs::create_dir_all(&domain_dir).unwrap();

        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        unsafe { std::env::remove_var("DDS_REQUIRE_ENCRYPTED_KEYS") };

        let key = DomainKey::generate("pqd2-legacy", &mut OsRng);
        let domain = key.domain();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &domain).unwrap();
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();

        let bundle_path = dir.path().join("pqd2-legacy.dds");
        create_bundle(
            &domain_dir,
            "pqd2-legacy-org",
            &bundle_path,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();

        let data_dir = dir.path().join("node-data");
        run_provision(&bundle_path, Some(&data_dir), false).unwrap();

        let cert = domain_store::load_admission_cert(&data_dir.join("admission.cbor")).unwrap();
        assert!(
            cert.pq_kem_pubkey.is_some(),
            "provisioned cert must carry this node's KEM pubkey (enc-v3 default-on)"
        );
        assert_eq!(
            cert.pq_kem_pubkey.as_ref().unwrap().len(),
            dds_domain::HYBRID_KEM_PUBKEY_LEN,
            "embedded KEM pubkey length mismatch"
        );
    }

    /// `warn_at_rest_storage` must be a no-op (no panic, no output side
    /// effects that could affect other tests) when `DDS_NODE_PASSPHRASE`
    /// is already set to a non-empty value.
    #[test]
    fn warn_at_rest_storage_silent_when_passphrase_set() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(crate::identity_store::PASSPHRASE_ENV, "s3cr3t") };
        warn_at_rest_storage(&joined().place); // must return immediately without panic
        unsafe { std::env::remove_var(crate::identity_store::PASSPHRASE_ENV) };
    }

    /// `warn_at_rest_storage` must complete without panicking when
    /// `DDS_NODE_PASSPHRASE` is unset, regardless of whether a TPM is
    /// present on the host running the test.
    #[test]
    fn warn_at_rest_storage_no_panic_when_passphrase_unset() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(crate::identity_store::PASSPHRASE_ENV) };
        warn_at_rest_storage(&joined().place); // must not panic on any supported platform
    }

    /// Port values outside 1–65535 must be rejected at bundle-decode time
    /// so malformed bundles never silently truncate to a different port.
    #[test]
    fn bundle_rejects_out_of_range_ports() {
        use ciborium::value::Value as CborValue;

        let key = DomainKey::generate("port-test.local", &mut OsRng);
        let domain = key.domain();

        // Helper: write a CBOR bundle map with an overridden port to a temp
        // file and attempt to load it. The fingerprint check runs inside
        // `load_bundle`; we reach the port validation first.
        let load_with_port =
            |field: &str, port_val: u64| -> Result<ProvisionBundle, ProvisionError> {
                let other_port_field = if field == "listen_port" {
                    "api_port"
                } else {
                    "listen_port"
                };
                let map = vec![
                    (
                        CborValue::Text("version".into()),
                        CborValue::Integer(3u64.into()),
                    ),
                    (
                        CborValue::Text("domain_name".into()),
                        CborValue::Text(domain.name.clone()),
                    ),
                    (
                        CborValue::Text("domain_id".into()),
                        CborValue::Text(domain.id.to_string()),
                    ),
                    (
                        CborValue::Text("domain_pubkey".into()),
                        CborValue::Text(to_hex(&domain.pubkey)),
                    ),
                    (
                        CborValue::Text("domain_key".into()),
                        CborValue::Bytes(vec![1, 2, 3]),
                    ),
                    (
                        CborValue::Text("org_hash".into()),
                        CborValue::Text("test-org".into()),
                    ),
                    (
                        CborValue::Text(field.to_string()),
                        CborValue::Integer(port_val.into()),
                    ),
                    (
                        CborValue::Text(other_port_field.to_string()),
                        CborValue::Integer(4001u64.into()),
                    ),
                ];
                let mut buf = Vec::new();
                ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("bad.dds");
                std::fs::write(&path, &buf).unwrap();
                load_bundle(&path)
            };

        // port 0 is invalid
        let err = load_with_port("listen_port", 0).expect_err("port 0 must be rejected");
        assert!(
            err.to_string().contains("listen_port")
                && err.to_string().contains("out of valid range"),
            "unexpected error: {err}"
        );

        // port 65536 exceeds u16::MAX
        let err = load_with_port("api_port", 65536).expect_err("port 65536 must be rejected");
        assert!(
            err.to_string().contains("api_port") && err.to_string().contains("out of valid range"),
            "unexpected error: {err}"
        );
    }

    // ---- What happens after the files ----

    use machine::testing::FakeMachine;

    const PUBKEY_SET: &str =
        r#"{"DdsPolicyAgent":{"DeviceUrn":"__DEVICE_URN__","PinnedNodePubkeyB64":"cGs="}}"#;

    /// A machine whose files are complete, in the place the packaged
    /// service reads. The services and the API are made up.
    struct Joined {
        dir: TempDir,
        place: Place,
        config: crate::config::NodeConfig,
    }

    fn joined() -> Joined {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("node");
        std::fs::create_dir_all(&data_dir).unwrap();
        let domain = DomainKey::generate("acme.com", &mut OsRng).domain();
        let toml = format!(
            "data_dir = '{}'\norg_hash = \"acme\"\n\
             [network]\nlisten_addr = \"/ip4/127.0.0.1/tcp/0\"\napi_addr = \"127.0.0.1:1\"\n\
             [domain]\nname = \"acme.com\"\nid = \"{}\"\npubkey = \"{}\"\n",
            data_dir.display(),
            domain.id,
            dds_domain::domain::to_hex(&domain.pubkey),
        );
        std::fs::write(dir.path().join("dds.toml"), &toml).unwrap();
        std::fs::write(dir.path().join("policy-agent.json"), PUBKEY_SET).unwrap();
        Joined {
            place: Place {
                data_dir,
                config_dir: dir.path().to_path_buf(),
                packaged: true,
            },
            config: crate::config::NodeConfig::from_str(&toml).unwrap(),
            dir,
        }
    }

    impl Joined {
        fn finish(&self, machine: &FakeMachine, resuming: bool) -> ProvisionSummary {
            self.finish_with(machine, resuming, false, &FakeOperator::in_script())
        }

        fn finish_with(
            &self,
            machine: &FakeMachine,
            resuming: bool,
            yes: bool,
            operator: &FakeOperator,
        ) -> ProvisionSummary {
            let mut summary = ProvisionSummary {
                domain_name: self.config.domain.name.clone(),
                domain_id: self.config.domain.id.clone(),
                peer_id: "12D3KooW".into(),
                device_urn: None,
                data_dir: self.place.data_dir.clone(),
                config_path: self.place.config(),
                outcome: Outcome::Complete,
                warnings: Vec::new(),
            };
            let host = Host {
                os: Os::Linux,
                is_admin: true,
                system: machine,
                operator,
            };
            let options = ProvisionOptions {
                yes,
                ..Default::default()
            };
            finish(
                &mut summary,
                &self.place,
                &self.config.org_hash,
                resuming,
                &options,
                &host,
            );
            summary
        }

        fn agent_settings(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("policy-agent.json")).unwrap()
        }

        fn resume(&self) -> String {
            format!(
                "sudo dds-node provision --resume --data-dir {}",
                self.place.data_dir.display()
            )
        }
    }

    fn systemd() -> FakeMachine {
        FakeMachine::with_files(&["/run/systemd/system"])
    }

    fn answering() -> FakeMachine {
        systemd()
            .answering("/v1/status", 200, "{}")
            .answering("/v1/devices", 200, r#"{"devices":[]}"#)
            .answering("/v1/enroll/device", 200, r#"{"urn":"urn:vouchsafe:me"}"#)
            .with_policies(&[])
    }

    impl FakeMachine {
        /// Policies as (name, the device IDs they name).
        fn with_policies(self, policies: &[(&str, &[&str])]) -> Self {
            let list: Vec<_> = policies
                .iter()
                .map(|(name, urns)| {
                    serde_json::json!({ "document": {
                        "display_name": name, "scope": { "identity_urns": urns },
                    }})
                })
                .collect();
            let signed = |payload: serde_json::Value| {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(payload.to_string());
                serde_json::json!({ "payload_b64": b64 }).to_string()
            };
            let policies = signed(serde_json::json!({ "policies": list }));
            let software = signed(serde_json::json!({ "software": [] }));
            self.answering("/v1/linux/policies", 200, &policies)
                .answering("/v1/linux/software", 200, &software)
        }

        /// The device this machine registered as, `days` before its end.
        fn registered(self, days: u64) -> Self {
            let device = serde_json::json!({ "devices": [
                { "device_urn": "urn:vouchsafe:other", "device_id": "x", "hostname": "x",
                  "os": "Linux", "os_version": "1" },
                { "device_urn": "urn:vouchsafe:old", "device_id": "DDS-LINUX-TEST-HOST",
                  "hostname": "test-host", "os": "Linux", "os_version": "1", "org_unit": "acme",
                  "tags": ["bootstrap-node"], "is_self": true,
                  "expires_at": now_epoch() + days * 86_400 },
            ]});
            self.answering("/v1/status", 200, "{}")
                .answering("/v1/devices", 200, &device.to_string())
                .answering("/v1/enroll/device", 200, r#"{"urn":"urn:vouchsafe:new"}"#)
        }

        fn registrations(&self) -> Vec<serde_json::Value> {
            self.requests
                .borrow()
                .iter()
                .filter(|(r, _)| r.starts_with("POST /v1/enroll/device"))
                .map(|(_, body)| serde_json::from_str(body).unwrap())
                .collect()
        }
    }

    #[test]
    fn a_registration_about_to_end_is_made_again() {
        let j = joined();
        let m = systemd().registered(61).with_policies(&[]);
        let summary = j.finish(&m, true);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:old"));
        assert_eq!((m.registrations().len(), summary.warnings.len()), (0, 0));

        // A policy for another device does not matter.
        let m = systemd()
            .registered(59)
            .with_policies(&[("Everybody", &[]), ("Other", &["urn:vouchsafe:other"])]);
        let summary = j.finish(&m, true);
        assert_eq!(summary.outcome, Outcome::Complete);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:new"));
        assert!(j.agent_settings().contains("urn:vouchsafe:new"));
        assert!(m.commands().contains("restart dds-policy-agent.service"));
        // Policies for a tag or an organization unit have to keep reaching it.
        let [sent] = &m.registrations()[..] else {
            panic!("one registration");
        };
        assert_eq!(sent["tags"], serde_json::json!(["bootstrap-node"]));
        assert_eq!(sent["org_unit"], "acme");
        let [note] = &summary.warnings[..] else {
            panic!("{:?}", summary.warnings);
        };
        for part in [
            "Old ID: urn:vouchsafe:old",
            "New ID: urn:vouchsafe:new",
            "nothing to change",
        ] {
            assert!(note.contains(part), "{note}");
        }
    }

    /// Accounts that such a policy created would be locked at once.
    #[test]
    fn a_machine_named_by_policies_gets_a_new_id_only_when_somebody_agrees() {
        let machine = || {
            systemd()
                .registered(10)
                .with_policies(&[("Lab login", &["urn:vouchsafe:old"])])
        };
        let j = joined();
        let kept = |yes, operator: &FakeOperator| {
            let m = machine();
            let summary = j.finish_with(&m, true, yes, operator);
            assert_eq!(summary.outcome, Outcome::Complete);
            assert_eq!(summary.warnings.len(), 1);
            let kept = summary.device_urn.as_deref() == Some("urn:vouchsafe:old");
            assert_eq!(kept, m.registrations().is_empty());
            (kept, summary.warnings[0].clone())
        };
        let (old, note) = kept(false, &FakeOperator::in_script());
        assert!(
            old && note.contains("\"Lab login\"")
                && note.ends_with(&format!("{} --yes", j.resume())),
            "{note}"
        );
        let refuses = FakeOperator::at_terminal(&["n"]);
        assert!(kept(false, &refuses).0);
        assert!(refuses.shown().contains("Register this machine again now?"));

        let (old, note) = kept(false, &FakeOperator::at_terminal(&["y"]));
        assert!(
            !old && note.ends_with("put the new one there: \"Lab login\""),
            "{note}"
        );
        assert!(!kept(true, &FakeOperator::in_script()).0);
    }

    #[test]
    fn a_registration_that_is_over_is_made_again() {
        let j = joined();
        let settings = PUBKEY_SET.replace("__DEVICE_URN__", "urn:vouchsafe:old");
        let set = || std::fs::write(j.dir.path().join("policy-agent.json"), &settings).unwrap();
        set();
        let summary = j.finish(&answering(), true);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:me"));
        assert_eq!(summary.warnings, [""; 0], "perhaps from another domain");

        // Policies that name a device do not look at its registration.
        set();
        let mut m = answering();
        m.answers
            .retain(|(path, _, _)| path != "/v1/linux/policies");
        let m = m.with_policies(&[("Lab login", &["urn:vouchsafe:old"])]);
        let summary = j.finish(&m, true);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:old"));
        assert!(
            summary.warnings[0].contains("registration of this machine is over"),
            "{:?}",
            summary.warnings
        );
    }

    #[test]
    fn a_renewal_registers_the_machine_again_only_when_needed() {
        let j = joined();
        let renew = |m: &FakeMachine| {
            let host = Host {
                os: Os::Linux,
                is_admin: true,
                system: m,
                operator: &FakeOperator::in_script(),
            };
            renew_registration(&j.place, &host)
        };
        let m = systemd().registered(200).with_policies(&[]);
        assert_eq!(renew(&m), (Outcome::Complete, None));
        assert_eq!((m.registrations().len(), m.commands().as_str()), (0, ""));
        // Never registered: the setup is not finished, --resume does that.
        let m = answering();
        assert_eq!(renew(&m), (Outcome::Complete, None));
        assert_eq!(m.registrations().len(), 0);

        let m = systemd().registered(20).with_policies(&[]);
        let (outcome, note) = renew(&m);
        assert_eq!(outcome, Outcome::Complete);
        assert!(note.unwrap().contains("New ID: urn:vouchsafe:new"));
        assert!(j.agent_settings().contains("urn:vouchsafe:new"));
        assert!(m.commands().contains("restart dds-policy-agent.service"));
    }

    fn not_finished(summary: &ProvisionSummary) -> &str {
        match &summary.outcome {
            Outcome::NotFinished(what) => what,
            other => panic!("expected an unfinished setup, got {other:?}"),
        }
    }

    #[test]
    fn provision_reports_not_finished_when_api_never_answers() {
        let j = joined();
        let summary = j.finish(&systemd(), false);
        assert_eq!(
            not_finished(&summary),
            format!(
                "This machine joined acme.com, but setup is NOT finished: \
                 the node did not answer within 30 seconds. \
                 Check the log (journalctl -u dds-node), then run: {}",
                j.resume()
            )
        );
        assert_eq!(summary.device_urn, None);
    }

    #[test]
    fn provision_reports_enroll_error_body() {
        let j = joined();
        let refusing = systemd()
            .answering("/v1/status", 200, "{}")
            .answering("/v1/devices", 200, r#"{"devices":[]}"#)
            .answering(
                "/v1/enroll/device",
                400,
                r#"{"error":"bad_label","message":"The device name is too long."}"#,
            );
        let summary = j.finish(&refusing, false);
        let what = not_finished(&summary);
        assert!(
            what.contains("registering this device failed: The device name is too long."),
            "{what}"
        );
        assert!(what.ends_with(&j.resume()), "{what}");
        assert!(j.agent_settings().contains("__DEVICE_URN__"));
    }

    #[test]
    fn provision_starts_registers_and_starts_the_agent() {
        let j = joined();
        let m = answering();
        let summary = j.finish(&m, false);
        assert_eq!(summary.outcome, Outcome::Complete);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:me"));
        assert!(j.agent_settings().contains("urn:vouchsafe:me"));
        let commands = m.commands();
        let node = commands.find("restart dds-node.service").unwrap();
        let agent = commands.find("restart dds-policy-agent.service").unwrap();
        assert!(node < agent, "{commands}");
    }

    #[test]
    fn provision_resume_enrolls_existing_node() {
        let j = joined();
        let m = answering();
        let summary = j.finish(&m, true);
        assert_eq!(summary.outcome, Outcome::Complete);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:me"));
        // The node runs already and must not be interrupted.
        assert!(
            !m.commands().contains("dds-node.service"),
            "{}",
            m.commands()
        );

        // Once more: the device is known now and keeps its identity.
        let known = r#"{"devices":[{"device_urn":"urn:vouchsafe:me","device_id":"x",
            "hostname":"x","os":"Linux","os_version":"1"}]}"#;
        let m = systemd()
            .answering("/v1/status", 200, "{}")
            .answering("/v1/devices", 200, known);
        let summary = j.finish(&m, true);
        assert_eq!(summary.outcome, Outcome::Complete);
        assert_eq!(summary.device_urn.as_deref(), Some("urn:vouchsafe:me"));
        assert!(m.registrations().is_empty(), "registered twice");

        // Without the list nobody knows whether it is registered.
        let m = systemd().answering("/v1/status", 200, "{}").answering(
            "/v1/devices",
            500,
            r#"{"error":"store is locked"}"#,
        );
        assert!(not_finished(&j.finish(&m, true)).contains("store is locked"));
        assert!(m.registrations().is_empty());
    }

    /// A sentence of its own inside a longer one brought its full stop.
    #[test]
    fn messages_have_one_full_stop() {
        let j = joined();
        std::fs::write(j.place.config(), "org_hash = oops\n").unwrap();
        let summary = j.finish(&systemd(), false);
        let what = not_finished(&summary);
        assert!(what.contains(". Correct it, then run: "), "{what}");
        assert!(!what.contains(".."), "{what}");

        let j = joined();
        std::fs::write(j.dir.path().join("policy-agent.json"), "{").unwrap();
        let summary = j.finish(&answering(), false);
        let what = not_finished(&summary);
        assert!(what.contains(". Correct that, then run: "), "{what}");
        assert!(!what.contains(".."), "{what}");
        // Errors about key files are sentences already.
        assert_eq!(
            without_stop(&"Cannot open x: not set."),
            "Cannot open x: not set"
        );
    }

    #[test]
    fn the_registration_names_the_system_not_the_processor() {
        let m = answering();
        joined().finish(&m, false);
        let requests = m.requests.borrow();
        let (_, body) = requests
            .iter()
            .find(|(r, _)| r.starts_with("POST"))
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["os_version"], "Debian GNU/Linux 12 (bookworm)");
    }

    #[test]
    fn the_agents_old_default_address_follows_the_node_to_its_socket() {
        let j = joined();
        let settings = j.dir.path().join("policy-agent.json");
        let url_after = |api_addr: &str, url: &str| {
            let config = std::fs::read_to_string(j.place.config()).unwrap();
            let config: String = config
                .lines()
                .map(|l| match l.starts_with("api_addr") {
                    true => format!("api_addr = \"{api_addr}\"\n"),
                    false => format!("{l}\n"),
                })
                .collect();
            std::fs::write(j.place.config(), config).unwrap();
            let text = format!(
                r#"{{"DdsPolicyAgent":{{"NodeBaseUrl":"{url}","PinnedNodePubkeyB64":"cGs="}}}}"#
            );
            std::fs::write(&settings, text).unwrap();
            j.finish(&answering(), false);
            agent_setting(&settings, "NodeBaseUrl").unwrap()
        };
        let (socket, old) = ("unix:/var/lib/dds/dds.sock", "http://127.0.0.1:5551");
        assert_eq!(url_after(socket, old), socket);
        assert_eq!(url_after(socket, "http://localhost:5551/"), socket);
        // An address the admin chose, and a node that really is there.
        assert_eq!(
            url_after(socket, "http://10.0.0.1:80"),
            "http://10.0.0.1:80"
        );
        assert_eq!(url_after("127.0.0.1:5551", old), old);
    }

    #[test]
    fn the_untouched_template_is_not_called_another_setup() {
        let platform = Path::new(env!("CARGO_MANIFEST_DIR")).join("../platform");
        for template in [
            "macos/packaging/dds.toml.template",
            "linux/packaging/config/node.member.toml",
        ] {
            let text = std::fs::read_to_string(platform.join(template)).unwrap();
            assert!(why_replaced(&text).contains("example"), "{template}");
        }
        let used = std::fs::read_to_string(joined().place.config()).unwrap();
        assert!(why_replaced(&used).contains("another setup"));
    }

    #[cfg(unix)]
    #[test]
    fn paths_in_commands_can_be_pasted() {
        let word = |p: &str| shell_word(Path::new(p));
        assert_eq!(word("/var/lib/dds/node"), "/var/lib/dds/node");
        assert_eq!(word("/Volumes/USB 1/a.dds"), "'/Volumes/USB 1/a.dds'");
        assert_eq!(word("it's"), r"'it'\''s'");
        assert_eq!(word("$HOME"), "'$HOME'");
    }

    #[test]
    fn provision_reports_a_service_that_does_not_start() {
        let j = joined();
        let m = systemd().failing("systemctl restart dds-node", "Job failed.");
        let summary = j.finish(&m, false);
        let what = not_finished(&summary);
        assert!(
            what.contains("the service dds-node.service did not start: Job failed. Check the log"),
            "{what}"
        );
        assert!(m.requests.borrow().is_empty());

        // Without any service manager a person has to run the node.
        let summary = j.finish(&FakeMachine::default(), false);
        let what = not_finished(&summary);
        assert!(
            what.contains(
                "this system has no systemd or OpenRC. The node is set up but not running."
            ),
            "{what}"
        );
        assert!(what.contains("Start it with: dds-node run "), "{what}");
    }

    #[test]
    fn provision_reports_a_policy_agent_that_does_not_run() {
        let j = joined();
        let m = answering().failing("systemctl is-active", "failed");
        let summary = j.finish(&m, false);
        assert_eq!(
            not_finished(&summary),
            "This machine joined, but its policy agent is not running, \
             so accounts and settings will not be applied. \
             Run: sudo systemctl status dds-policy-agent"
        );

        // Installed, but nothing to configure it with.
        std::fs::remove_file(j.dir.path().join("policy-agent.json")).unwrap();
        let summary = j.finish(&answering(), false);
        let what = not_finished(&summary);
        assert!(
            what.contains("the policy agent has no settings file"),
            "{what}"
        );

        // Not installed at all is fine.
        let m = answering().failing("systemctl cat dds-policy-agent", "none");
        assert_eq!(j.finish(&m, false).outcome, Outcome::Complete);
    }

    #[test]
    fn a_node_outside_the_standard_place_is_started_by_hand() {
        let mut j = joined();
        j.place.packaged = false;
        let m = systemd();
        let summary = j.finish(&m, false);
        let what = not_finished(&summary);
        assert!(what.contains("Start it with: dds-node run "), "{what}");
        assert_eq!(m.commands(), "", "the packaged service must stay alone");

        // Once a person runs it, the device is registered. The installed
        // policy agent serves the packaged node and is left alone, too.
        let m = answering();
        let summary = j.finish(&m, true);
        assert_eq!(summary.outcome, Outcome::Complete);
        assert!(j.agent_settings().contains("urn:vouchsafe:me"));
        assert_eq!(m.commands(), "");
    }

    #[test]
    fn agent_settings_are_created_from_the_packaged_example() {
        let dir = TempDir::new().unwrap();
        let example = dir.path().join("example.json");
        std::fs::write(&example, PUBKEY_SET).unwrap();
        let target = dir.path().join("etc").join("policy-agent.json");
        let files = machine::AgentFiles {
            candidates: vec![target.clone(), dir.path().join("other.json")],
            example: Some(example),
        };
        assert_eq!(create_agent_settings(&files).unwrap(), Some(target.clone()));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), PUBKEY_SET);

        // An existing file is the admin's.
        std::fs::write(&target, "{}").unwrap();
        create_agent_settings(&files).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "{}");
    }

    #[test]
    fn renewal_restarts_the_node() {
        let j = joined();
        let host = |machine| Host {
            os: Os::Linux,
            is_admin: true,
            system: machine,
            operator: &Terminal,
        };
        let m = answering();
        assert_eq!(
            restart_after_renewal(&j.place, true, Some(0), &host(&m)),
            Outcome::Complete
        );
        assert!(m.commands().contains("restart dds-node.service"));
        // Asked not to, or not possible: say that the old one is in use.
        let m = answering();
        let outcome = restart_after_renewal(&j.place, false, Some(0), &host(&m));
        assert!(matches!(&outcome, Outcome::FilesOnly(t) if t.starts_with("Restart the node")));
        assert_eq!(m.commands(), "");
        let outcome = restart_after_renewal(&j.place, true, Some(0), &host(&systemd()));
        assert!(
            matches!(&outcome, Outcome::NotFinished(t)
                if t.starts_with("The certificate is renewed until 1970-01-01, but the node did not")),
            "{outcome:?}"
        );
    }

    // ---- What rules a run out ----

    fn confirm(options: &ProvisionOptions, operator: &FakeOperator) -> Result<(), String> {
        confirm_fingerprint("abc123", options, operator).map_err(|e| e.to_string())
    }

    #[test]
    fn fingerprint_is_confirmed_by_the_person() {
        let asked = ProvisionOptions::default();
        for yes in ["y", "YES"] {
            confirm(&asked, &FakeOperator::at_terminal(&[yes])).unwrap();
        }
        // No answer at all counts as no.
        for no in [&["n"][..], &[""], &["maybe"], &[]] {
            let err = confirm(&asked, &FakeOperator::at_terminal(no)).unwrap_err();
            assert!(err.starts_with("Stopped, nothing was changed."), "{err}");
        }
        // A script is not asked; the fake operator panics if it is.
        confirm(&asked, &FakeOperator::in_script()).unwrap();
        let yes = ProvisionOptions {
            yes: true,
            ..Default::default()
        };
        let operator = FakeOperator::at_terminal(&[]);
        confirm(&yes, &operator).unwrap();
        assert_eq!(operator.shown(), "");
    }

    #[test]
    fn a_given_fingerprint_must_match() {
        let given = |fingerprint| ProvisionOptions {
            fingerprint: Some(fingerprint),
            // Never overrides a given fingerprint.
            yes: true,
            ..Default::default()
        };
        let operator = FakeOperator::at_terminal(&[]);
        for same in ["abc123", "ABC123", "ab:c1:23", " abc 123 "] {
            confirm(&given(same), &operator).unwrap();
        }
        for other in ["abc124", "abc12", ""] {
            let err = confirm(&given(other), &operator).unwrap_err();
            assert!(
                err.starts_with("This is not the bundle you expect"),
                "{err}"
            );
        }
    }

    #[cfg(unix)] // elsewhere the Linux paths are not absolute
    #[test]
    fn the_standard_place_needs_administrator_rights() {
        let host = |os, is_admin| Host {
            os,
            is_admin,
            system: &ThisMachine,
            operator: &Terminal,
        };
        let err = Place::choose(None, &host(Os::Linux, false)).unwrap_err();
        assert!(err.to_string().contains("with sudo"), "{err}");

        let place = Place::choose(None, &host(Os::Linux, true)).unwrap();
        assert_eq!(place.config(), Path::new("/var/lib/dds/dds.toml"));
        assert!(place.packaged);
        assert_eq!(
            place.resume_command(Os::Linux),
            "sudo dds-node provision --resume"
        );

        // Named explicitly, the standard place is still the standard one.
        let named = Path::new("/var/lib/dds/node");
        assert!(
            Place::choose(Some(named), &host(Os::Linux, true))
                .unwrap()
                .packaged
        );
        let elsewhere = Place::choose(Some(Path::new("node")), &host(Os::Linux, false)).unwrap();
        assert!(!elsewhere.packaged);
        assert!(elsewhere.data_dir.is_absolute());
    }

    #[test]
    fn renew_opens_keys_whose_passphrase_only_the_tpm_knows() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let name = crate::identity_store::PASSPHRASE_ENV;
        let dir = TempDir::new().unwrap();
        let domain_dir = dir.path().join("domain");
        let bundle = dir.path().join("acme.dds");
        let data_dir = dir.path().join("dds").join("node");
        std::fs::create_dir_all(&domain_dir).unwrap();
        let key = DomainKey::generate("acme.com", &mut OsRng);
        // SAFETY: ENV_LOCK is held.
        unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
        domain_store::save_domain_key(&domain_dir.join("domain_key.bin"), &key).unwrap();
        domain_store::save_domain_file(&domain_dir.join("domain.toml"), &key.domain()).unwrap();
        create_bundle(
            &domain_dir,
            "acme",
            &bundle,
            None,
            None,
            BundleAddresses::FromConfig,
        )
        .unwrap();
        unsafe { std::env::set_var(name, "sealed") };
        run_provision(&bundle, Some(&data_dir), false).unwrap();
        unsafe { std::env::remove_var(name) };

        let renew_on = |machine: &FakeMachine| {
            renew(
                &bundle,
                None,
                &ProvisionOptions {
                    data_dir: Some(&data_dir),
                    ..Default::default()
                },
                &Host {
                    os: Os::Linux,
                    is_admin: true,
                    system: machine,
                    operator: &FakeOperator::in_script(),
                },
            )
        };
        let unseal = format!("/usr/local/sbin/dds-tpm-unseal {}", data_dir.display());
        // Nothing is sealed here: the TPM is left alone.
        let machine = FakeMachine::default();
        let err = renew_on(&machine).unwrap_err().to_string();
        assert!(err.contains("DDS_NODE_PASSPHRASE is not set"), "{err}");
        assert_eq!(machine.commands(), "");

        let mut machine = FakeMachine::with_files(&[&format!("{}/seal.priv", data_dir.display())]);
        machine.printing.push((unseal.clone(), "sealed".into()));
        let renewed = renew_on(&machine);
        unsafe { std::env::remove_var(name) };
        assert_eq!(renewed.unwrap().domain_name, "acme.com");
        assert_eq!(machine.commands(), unseal);

        // The TPM refuses: the keys stay closed, nothing is made up.
        let machine = machine.failing(&unseal, "the TPM could not unlock it");
        assert!(renew_on(&machine).is_err());
    }

    /// The command is the documented one, which stops when sealing fails.
    #[test]
    fn the_tpm_hint_is_the_documented_command() {
        let doc = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../platform/linux/packaging/SEALED-PASSPHRASE.md"),
        )
        .unwrap();
        let standard = machine::packaged(Os::Linux);
        let mut place = Place {
            data_dir: standard.data_dir,
            config_dir: standard.config_dir,
            packaged: true,
        };
        let hint = tpm_hint(&place);
        let command = &hint[hint.find("sudo sh -c").unwrap()..];
        assert!(doc.replace("\r\n", "\n").contains(command), "{command}");

        place.packaged = false;
        assert!(!tpm_hint(&place).contains("tpm-seal"));
    }

    /// The Keychain entry belongs to the packaged node. A test node or a
    /// second one, started as root on the same Mac, took it over.
    #[test]
    fn only_the_packaged_node_uses_the_keychain() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let passphrase = || std::env::var(identity_store::PASSPHRASE_ENV).unwrap_or_default();
        // SAFETY: ENV_LOCK is held.
        let clear = || unsafe { std::env::remove_var(identity_store::PASSPHRASE_ENV) };
        let tmp = TempDir::new().unwrap();
        let on = |machine: &FakeMachine, data_dir: Option<&Path>, is_admin: bool, new: bool| {
            clear();
            let host = Host {
                os: Os::MacOs,
                is_admin,
                system: machine,
                operator: &FakeOperator::in_script(),
            };
            let mut place = Place::choose(data_dir.or(Some(tmp.path())), &host).unwrap();
            place.packaged = data_dir.is_none();
            if new {
                try_auto_seal_passphrase(&place, &host);
            } else {
                unseal_passphrase(&place, &host);
            }
            let set = passphrase();
            clear();
            (machine.commands(), set)
        };
        let mac = || {
            let mut m = FakeMachine::with_files(&[KEYCHAIN_SEAL, KEYCHAIN_UNSEAL]);
            m.printing.push((KEYCHAIN_SEAL.into(), "new".into()));
            m
        };
        let elsewhere = tmp.path().join("node");
        for new in [true, false] {
            let nothing = (String::new(), String::new());
            assert_eq!(on(&mac(), Some(&elsewhere), true, new), nothing);
            assert_eq!(on(&mac(), None, false, new), nothing, "without rights");

            let mut sealed = mac();
            sealed.printing.push((KEYCHAIN_UNSEAL.into(), "old".into()));
            let (commands, set) = on(&sealed, None, true, new);
            assert_eq!((commands.trim(), set.as_str()), (KEYCHAIN_UNSEAL, "old"));
        }
        let empty = || mac().failing(KEYCHAIN_UNSEAL, "not found");
        let (commands, set) = on(&empty(), None, true, true);
        assert_eq!(commands, format!("{KEYCHAIN_UNSEAL} \n{KEYCHAIN_SEAL} "));
        assert_eq!(set, "new");
        // Existing keys cannot have a passphrase that is made up now.
        let (commands, set) = on(&empty(), None, true, false);
        assert_eq!((commands.trim(), set.as_str()), (KEYCHAIN_UNSEAL, ""));
        assert!(
            !Place::choose(
                Some(&elsewhere),
                &Host {
                    os: Os::MacOs,
                    is_admin: true,
                    system: &mac(),
                    operator: &FakeOperator::in_script(),
                }
            )
            .unwrap()
            .packaged
        );
    }

    #[cfg(unix)] // elsewhere the Linux paths are not absolute
    #[test]
    fn renew_and_resume_find_the_place_an_earlier_version_used() {
        let old = format!("{}/.dds", std::env::var("HOME").unwrap_or_default());
        for (files, hint) in [
            (vec![format!("{old}/admission.cbor")], true),
            (Vec::new(), false),
        ] {
            let machine = FakeMachine {
                files,
                ..Default::default()
            };
            let host = Host {
                os: Os::Linux,
                is_admin: true,
                system: &machine,
                operator: &FakeOperator::in_script(),
            };
            let options = ProvisionOptions::default();
            let nothing = Path::new("acme.dds");
            for (what, err) in [
                ("renew", renew(nothing, None, &options, &host).unwrap_err()),
                ("resume", resume(None, &options, &host).unwrap_err()),
            ] {
                let err = err.to_string();
                assert_eq!(err.ends_with(&format!("--data-dir {old}")), hint, "{err}");
                assert_eq!(
                    err.contains(&format!("nothing to {what}: ")),
                    !hint,
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn a_second_domain_with_the_same_name_is_told_apart() {
        let j = joined();
        let bundle = ProvisionBundle {
            domain_name: "acme.com".into(),
            domain_id: "dds-dom:other".into(),
            domain_pubkey: String::new(),
            domain_pq_pubkey: None,
            domain_key_blob: Vec::new(),
            org_hash: "acme".into(),
            listen_port: 4001,
            api_port: 5551,
            mdns_enabled: true,
            bootstrap_admin_urn: None,
            bootstrap_peers: Vec::new(),
            fingerprint: String::new(),
        };
        let id = &j.config.domain.id;
        let err = same_domain(&bundle, id, "acme.com")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("also called \"acme.com\"")
                && err.contains("dds-dom:other")
                && err.contains(id),
            "{err}"
        );
    }

    #[test]
    fn windows_is_finished_by_the_enrollment_script() {
        let err = resume(
            None,
            &ProvisionOptions::default(),
            &Host {
                os: Os::Windows,
                is_admin: true,
                system: &FakeMachine::default(),
                operator: &Terminal,
            },
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "On Windows, finish setup with Enroll-DdsDevice.ps1."
        );
    }
}
