//! Persistence for the [`DomainKey`] secret and the public [`Domain`] info,
//! plus load/save helpers for [`AdmissionCert`].
//!
//! - The **public** domain (name + id + pubkey) is stored as TOML in
//!   `domain.toml`. Safe to share with sibling nodes.
//! - The **secret** domain key is stored as CBOR in `domain_key.bin`,
//!   plain or encrypted with `DDS_DOMAIN_PASSPHRASE` (mirrors
//!   [`crate::identity_store`]). Held only by the admin who created the
//!   domain (in Stage 2 this moves to a FIDO2 authenticator).
//! - Admission certs are CBOR (no encryption — they are public bearer
//!   tokens authorising one node to participate in the domain).

use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ciborium::value::Value as CborValue;
use dds_domain::domain::{from_hex, to_hex};
use dds_domain::{AdmissionCert, Domain, DomainId, DomainKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::config::io_reason;

pub mod unlock;

pub const DOMAIN_PASSPHRASE_ENV: &str = "DDS_DOMAIN_PASSPHRASE";

// AUDIT-2026-06-11 #26: the domain root key is the most sensitive key
// (embedded in provision bundles), so its KDF must be at least as strong
// as the per-node keys hardened under M-10. We raise the Argon2id params
// to OWASP tier 2 (m=64 MiB, t=3, p=4) to match `identity_store` /
// `p2p_identity`. Backward compatibility: existing on-disk blobs were
// written with the legacy params (m=19 MiB, t=2, p=1) and did NOT store
// the params in the blob, so we cannot bump them blindly. Approach
// (mirrors M-10's v=2->v=3 migration): the encrypted passphrase blobs
// (v=2 / v=5) now carry `m_cost` / `t_cost` / `p_cost` fields. On load,
// params are read from the blob when present and fall back to the legacy
// V2 constants when absent (the pre-#26 on-disk shape) so existing
// `domain_key.bin` files still DECRYPT. On save we always write the
// strong V3 params + the fields, so the next save lazily upgrades the
// blob. No keyfile version bump was needed: CBOR maps are open, and the
// legacy reader tolerated unknown keys, so adding the param fields to
// v=2 / v=5 is forward- and backward-compatible.
const VERSION_PLAIN: u8 = 1;
const VERSION_ENCRYPTED: u8 = 2;
/// Version 3: domain key encrypted with FIDO2 hmac-secret output.
/// The CBOR map stores `credential_id` (bytes) and `hmac_salt` (bytes)
/// alongside the encrypted key. No passphrase needed — touch the
/// FIDO2 key to decrypt.
const VERSION_FIDO2: u8 = 3;
/// **Z-1 Phase A** — Version 4: plain hybrid (Ed25519 + ML-DSA-65)
/// domain key. Map fields:
///   `v: 4`, `name: <text>`, `ed: <32B>`, `pq_sk: <4032B>`,
///   `pq_pk: <1952B>`.
/// The Ed25519 secret stays a top-level `ed` field for symmetry with
/// the v5 encrypted variant — `key` was retained for v1/v2/v3 only so
/// a quick `xxd` of the file shows the v4 schema is hybrid.
const VERSION_PLAIN_HYBRID: u8 = 4;
/// **Z-1 Phase A** — Version 5: passphrase-encrypted hybrid domain
/// key. Map fields:
///   `v: 5`, `name: <text>`, `salt: <16B argon2 salt>`,
///   `nonce: <12B chacha20-poly1305 nonce>`,
///   `blob: <ciphertext over CBOR-encoded HybridKeyMaterial>`.
/// One nonce + one ciphertext over the whole `{ed, pq_sk, pq_pk}`
/// CBOR struct rather than three independent fields — simpler than
/// managing three nonces and avoids the nonce-reuse foot-gun if a
/// future maintainer copy-pastes the encrypt path.
const VERSION_ENCRYPTED_HYBRID: u8 = 5;

// AUDIT-2026-06-11 #26: legacy Argon2id params, retained only for
// backward-compatible decryption of pre-#26 blobs that did not embed
// their KDF params. New blobs always use `KdfParams::V3`.
const V2_M_COST_KIB: u32 = 19 * 1024;
const V2_T_COST: u32 = 2;
const V2_P_COST: u32 = 1;

// AUDIT-2026-06-11 #26: strong Argon2id params (OWASP tier 2), matching
// `identity_store` / `p2p_identity` M-10. The domain root key is the
// most sensitive key in the system, so it must not be weaker than the
// per-node keys.
const V3_M_COST_KIB: u32 = 64 * 1024;
const V3_T_COST: u32 = 3;
const V3_P_COST: u32 = 4;

/// AUDIT-2026-06-11 #26: Argon2id parameters read from / written to the
/// encrypted domain-key blob. Carried in the blob so a future bump is
/// just another value here plus a lazy rewrap (no new keyfile version),
/// mirroring `identity_store::KdfParams`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// Legacy params for pre-#26 blobs that lack embedded param fields.
    const V2: Self = Self {
        m_cost_kib: V2_M_COST_KIB,
        t_cost: V2_T_COST,
        p_cost: V2_P_COST,
    };
    /// Strong params written by all new saves.
    const V3: Self = Self {
        m_cost_kib: V3_M_COST_KIB,
        t_cost: V3_T_COST,
        p_cost: V3_P_COST,
    };
}

/// **security-gaps.md remaining work / AUDIT-2026-06-11 #27**: path of
/// the sticky "this domain key was once encrypted" marker file. Mirrors
/// [`crate::identity_store`]'s M-14 marker so an attacker who clears
/// `DDS_DOMAIN_PASSPHRASE` cannot force a silent downgrade of an
/// encrypted `domain_key.bin` to plaintext. Kept as a side file (not a
/// blob field) so the invariant is checkable without first parsing an
/// attacker-swappable file.
fn encrypted_marker_path(key_path: &Path) -> std::path::PathBuf {
    let mut p = key_path.as_os_str().to_os_string();
    p.push(".encrypted-marker");
    std::path::PathBuf::from(p)
}

/// **Z-1 Phase A** — inner CBOR struct that is the plaintext payload
/// of a v5 encrypted blob (and the conceptual shape of v4 plain
/// fields). Used only inside `save_domain_key` / `load_domain_key_*`.
#[derive(Serialize, Deserialize)]
struct HybridKeyMaterial {
    /// Ed25519 secret key (32 bytes).
    #[serde(with = "serde_bytes")]
    ed: Vec<u8>,
    /// ML-DSA-65 secret key (4,032 bytes).
    #[serde(with = "serde_bytes")]
    pq_sk: Vec<u8>,
    /// ML-DSA-65 public key (1,952 bytes). Carried alongside the
    /// secret so `DomainPqKey::from_secret_bytes` can run its
    /// secret/public self-test at load time without re-deriving the
    /// public key (which would require an extra round-trip through
    /// pqcrypto-mldsa internals we don't expose).
    #[serde(with = "serde_bytes")]
    pq_pk: Vec<u8>,
}

#[derive(Debug)]
pub enum DomainStoreError {
    Io(String),
    Cbor(String),
    Toml(String),
    Format(String),
    Crypto(String),
    Domain(String),
    /// The key file is passphrase-protected and no passphrase was given.
    PassphraseNotSet,
    /// Decryption failed: wrong passphrase or damaged file; the cipher
    /// cannot tell which.
    WrongPassphrase,
}

impl std::fmt::Display for DomainStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DomainStoreError::Io(e)
            | DomainStoreError::Toml(e)
            | DomainStoreError::Crypto(e)
            | DomainStoreError::Domain(e) => write!(f, "{e}"),
            // The inner text is a decoder dump; it helps nobody at a prompt.
            DomainStoreError::Cbor(_) => write!(f, "the file is damaged or incomplete"),
            DomainStoreError::Format(e) => write!(f, "the file is damaged ({e})"),
            DomainStoreError::PassphraseNotSet => write!(
                f,
                "The domain key is protected by a passphrase, but {DOMAIN_PASSPHRASE_ENV} is not set."
            ),
            DomainStoreError::WrongPassphrase => {
                write!(f, "Wrong passphrase, or the domain key file is damaged.")
            }
        }
    }
}

impl std::error::Error for DomainStoreError {}

/// On-disk TOML representation of the public [`Domain`].
///
/// **Z-1 Phase A** — the optional `pq_pubkey` field carries the
/// hex-encoded ML-DSA-65 public key (1,952 bytes ⇒ 3,904 hex chars)
/// when the domain has been rotated to v2-hybrid. Absent on v1
/// domains; legacy `domain.toml` files without the field
/// deserialize cleanly under `#[serde(default)]`.
///
/// **Z-1 Phase B.3** — the optional `capabilities` field carries
/// admin-controlled capability tags (e.g. `["enc-v3"]`). Empty vec
/// is the v1 / v2 default; an absent field also deserializes to an
/// empty vec.
#[derive(Debug, Serialize, Deserialize)]
pub struct DomainFile {
    pub name: String,
    /// `dds-dom:<base32>` form of the domain id.
    pub id: String,
    /// Hex-encoded 32-byte Ed25519 public key.
    pub pubkey: String,
    /// **Z-1 Phase A** — hex-encoded ML-DSA-65 public key for v2
    /// hybrid domains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
    /// **Z-1 Phase B.3** — admin-controlled capability tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl DomainFile {
    pub fn from_domain(domain: &Domain) -> Self {
        Self {
            name: domain.name.clone(),
            id: domain.id.to_string(),
            pubkey: to_hex(&domain.pubkey),
            pq_pubkey: domain.pq_pubkey.as_deref().map(to_hex),
            capabilities: domain.capabilities.clone(),
        }
    }

    pub fn into_domain(self) -> Result<Domain, DomainStoreError> {
        let id = DomainId::parse(&self.id).map_err(|e| DomainStoreError::Domain(e.to_string()))?;
        let pk_vec = from_hex(&self.pubkey).map_err(|e| DomainStoreError::Domain(e.to_string()))?;
        if pk_vec.len() != 32 {
            return Err(DomainStoreError::Format(format!(
                "pubkey: expected 32 bytes, got {}",
                pk_vec.len()
            )));
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&pk_vec);
        let pq_pubkey = match self.pq_pubkey {
            Some(hex) if !hex.is_empty() => {
                Some(from_hex(&hex).map_err(|e| DomainStoreError::Domain(e.to_string()))?)
            }
            _ => None,
        };
        let domain = Domain {
            name: self.name,
            id,
            pubkey,
            pq_pubkey,
            capabilities: self.capabilities,
        };
        domain
            .verify_self_consistent()
            .map_err(|e| DomainStoreError::Domain(e.to_string()))?;
        Ok(domain)
    }
}

pub fn save_domain_file(path: &Path, domain: &Domain) -> Result<(), DomainStoreError> {
    // The file is public. Only a directory made here gets the owner-only
    // mode; an existing one keeps the mode its owner chose.
    if create_parent_dir(path)? {
        tighten_parent_dir_perms(path);
    }
    let f = DomainFile::from_domain(domain);
    let s = toml::to_string_pretty(&f).map_err(|e| DomainStoreError::Toml(e.to_string()))?;
    atomic_write_owner_only(path, s.as_bytes())?;
    Ok(())
}

pub fn load_domain_file(path: &Path) -> Result<Domain, DomainStoreError> {
    let s = read_error_with_path(path, std::fs::read_to_string(path))?;
    let f: DomainFile = toml::from_str(&s).map_err(|e| {
        DomainStoreError::Toml(format!(
            "Cannot read {}: {}",
            path.display(),
            crate::config::toml_reason(&s, &e)
        ))
    })?;
    f.into_domain().map_err(|e| {
        DomainStoreError::Domain(format!(
            "{} is not a usable domain file: {e}",
            path.display()
        ))
    })
}

pub fn save_domain_key(path: &Path, key: &DomainKey) -> Result<(), DomainStoreError> {
    create_parent_dir(path)?;
    tighten_parent_dir_perms(path);
    let secret = key.signing_key.to_bytes();
    let name = key.name.clone();
    let passphrase = match std::env::var(DOMAIN_PASSPHRASE_ENV) {
        Ok(p) if !p.is_empty() => Some(p),
        _ => None,
    };

    // **security-gaps.md remaining work #4** — operator opt-in to
    // refuse a plaintext domain key. When `DDS_REQUIRE_ENCRYPTED_KEYS`
    // is set, fail-closed before writing v=1 / v=4 plain blobs. The
    // FIDO2 path goes through `save_domain_key_fido2` and is already
    // encrypted, so it is unaffected.
    if passphrase.is_none() && crate::identity_store::require_encrypted_keys() {
        return Err(DomainStoreError::Crypto(format!(
            "refusing to write plaintext domain key at {} — \
             {} is set but {DOMAIN_PASSPHRASE_ENV} is empty. \
             Set {DOMAIN_PASSPHRASE_ENV} to a non-empty value, use \
             `--fido2`, or unset {} on dev hosts.",
            path.display(),
            crate::identity_store::REQUIRE_ENCRYPTED_KEYS_ENV,
            crate::identity_store::REQUIRE_ENCRYPTED_KEYS_ENV,
        )));
    }

    // AUDIT-2026-06-11 #27: sticky plaintext-downgrade guard, mirroring
    // identity_store's M-14 marker (which only covered node_key.bin).
    // If a previous save wrote an encrypted domain key (the marker is
    // present) and this save would write plaintext (passphrase cleared),
    // refuse so an attacker with filesystem write cannot force a silent
    // downgrade by clearing DDS_DOMAIN_PASSPHRASE. Override is the same
    // operator-acknowledged DDS_NODE_ALLOW_PLAINTEXT_DOWNGRADE env var.
    let will_be_plaintext = passphrase.is_none();
    if will_be_plaintext && encrypted_marker_path(path).exists() {
        let allow_downgrade = std::env::var(crate::identity_store::ALLOW_PLAINTEXT_DOWNGRADE_ENV)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if !allow_downgrade {
            return Err(DomainStoreError::Crypto(format!(
                "refusing to overwrite encrypted domain key at {} with plaintext \
                 ({DOMAIN_PASSPHRASE_ENV} is empty but an encrypted-marker is present). \
                 If this is intentional (e.g., rotating to a new passphrase), set {}=1 \
                 to override.",
                path.display(),
                crate::identity_store::ALLOW_PLAINTEXT_DOWNGRADE_ENV,
            )));
        }
        tracing::warn!(
            "plaintext downgrade of encrypted domain key at {} permitted by {}",
            path.display(),
            crate::identity_store::ALLOW_PLAINTEXT_DOWNGRADE_ENV,
        );
    }

    // **Z-1 Phase A** — branch on hybrid vs Ed25519-only and on
    // whether a passphrase is set, picking one of v1 / v2 / v4 / v5.
    // (v3 = FIDO2 stays Ed25519-only via `save_domain_key_fido2`.)
    let map = match (key.is_hybrid(), passphrase) {
        (false, None) => {
            tracing::warn!(
                "{DOMAIN_PASSPHRASE_ENV} not set; domain key will be stored unencrypted at {}",
                path.display()
            );
            vec![
                (
                    CborValue::Text("v".into()),
                    CborValue::Integer(VERSION_PLAIN.into()),
                ),
                (CborValue::Text("name".into()), CborValue::Text(name)),
                (
                    CborValue::Text("key".into()),
                    CborValue::Bytes(secret.to_vec()),
                ),
            ]
        }
        (false, Some(pass)) => {
            // AUDIT-2026-06-11 #26: derive with the strong V3 params and
            // embed them in the blob so this and future bumps migrate
            // lazily without a keyfile version change.
            let params = KdfParams::V3;
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);
            let mut k = derive_key(pass.as_bytes(), &salt, params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let ct = cipher
                .encrypt(Nonce::from_slice(&nonce), secret.as_ref())
                .map_err(|e| DomainStoreError::Crypto(e.to_string()))?;
            k.zeroize();
            vec![
                (
                    CborValue::Text("v".into()),
                    CborValue::Integer(VERSION_ENCRYPTED.into()),
                ),
                (CborValue::Text("name".into()), CborValue::Text(name)),
                (
                    CborValue::Text("salt".into()),
                    CborValue::Bytes(salt.to_vec()),
                ),
                (
                    CborValue::Text("nonce".into()),
                    CborValue::Bytes(nonce.to_vec()),
                ),
                // AUDIT-2026-06-11 #26: embed Argon2id params.
                (
                    CborValue::Text("m_cost".into()),
                    CborValue::Integer(params.m_cost_kib.into()),
                ),
                (
                    CborValue::Text("t_cost".into()),
                    CborValue::Integer(params.t_cost.into()),
                ),
                (
                    CborValue::Text("p_cost".into()),
                    CborValue::Integer(params.p_cost.into()),
                ),
                (CborValue::Text("key".into()), CborValue::Bytes(ct)),
            ]
        }
        (true, None) => {
            tracing::warn!(
                "{DOMAIN_PASSPHRASE_ENV} not set; hybrid domain key will be stored \
                 unencrypted at {} (v4 plain hybrid)",
                path.display()
            );
            let pq = key.pq.as_ref().expect("hybrid branch implies pq is Some");
            vec![
                (
                    CborValue::Text("v".into()),
                    CborValue::Integer(VERSION_PLAIN_HYBRID.into()),
                ),
                (CborValue::Text("name".into()), CborValue::Text(name)),
                (
                    CborValue::Text("ed".into()),
                    CborValue::Bytes(secret.to_vec()),
                ),
                (
                    CborValue::Text("pq_sk".into()),
                    CborValue::Bytes(pq.secret_key_bytes()),
                ),
                (
                    CborValue::Text("pq_pk".into()),
                    CborValue::Bytes(pq.public_key_bytes()),
                ),
            ]
        }
        (true, Some(pass)) => {
            let pq = key.pq.as_ref().expect("hybrid branch implies pq is Some");
            // CBOR-encode the inner material, then encrypt the whole
            // blob under one key + one nonce so we never have to manage
            // multiple nonces with the same passphrase-derived key.
            let inner = HybridKeyMaterial {
                ed: secret.to_vec(),
                pq_sk: pq.secret_key_bytes(),
                pq_pk: pq.public_key_bytes(),
            };
            let mut inner_bytes = Vec::new();
            ciborium::into_writer(&inner, &mut inner_bytes)
                .map_err(|e| DomainStoreError::Cbor(e.to_string()))?;
            // AUDIT-2026-06-11 #26: strong V3 params, embedded in the blob.
            let params = KdfParams::V3;
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);
            let mut k = derive_key(pass.as_bytes(), &salt, params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let ct = cipher
                .encrypt(Nonce::from_slice(&nonce), inner_bytes.as_ref())
                .map_err(|e| DomainStoreError::Crypto(e.to_string()))?;
            k.zeroize();
            inner_bytes.zeroize();
            vec![
                (
                    CborValue::Text("v".into()),
                    CborValue::Integer(VERSION_ENCRYPTED_HYBRID.into()),
                ),
                (CborValue::Text("name".into()), CborValue::Text(name)),
                (
                    CborValue::Text("salt".into()),
                    CborValue::Bytes(salt.to_vec()),
                ),
                (
                    CborValue::Text("nonce".into()),
                    CborValue::Bytes(nonce.to_vec()),
                ),
                // AUDIT-2026-06-11 #26: embed Argon2id params.
                (
                    CborValue::Text("m_cost".into()),
                    CborValue::Integer(params.m_cost_kib.into()),
                ),
                (
                    CborValue::Text("t_cost".into()),
                    CborValue::Integer(params.t_cost.into()),
                ),
                (
                    CborValue::Text("p_cost".into()),
                    CborValue::Integer(params.p_cost.into()),
                ),
                (CborValue::Text("blob".into()), CborValue::Bytes(ct)),
            ]
        }
    };
    let mut buf = Vec::new();
    ciborium::into_writer(&CborValue::Map(map), &mut buf)
        .map_err(|e| DomainStoreError::Cbor(e.to_string()))?;
    atomic_write_owner_only(path, &buf)?;

    // AUDIT-2026-06-11 #27: drop the sticky marker once an encrypted blob
    // has been written. Created only on success and never removed, so a
    // later plaintext downgrade is always explicit (see the guard above).
    if !will_be_plaintext {
        let marker = encrypted_marker_path(path);
        if !marker.exists() {
            let _ = std::fs::write(&marker, []);
            set_owner_only_permissions(&marker);
        }
    }
    Ok(())
}

/// Best-effort: restrict file to owner-only access.
///
/// Delegates to [`crate::file_acl::restrict_to_owner`] — `chmod 0o600`
/// on Unix, protected DACL on Windows. See `file_acl.rs` for the SDDL
/// detail.
fn set_owner_only_permissions(path: &Path) {
    crate::file_acl::restrict_to_owner(path);
}

/// L-4 (security review): tighten the parent directory of a written
/// key/cert file to `0o700` on Unix.
///
/// `create_dir_all` honours the process umask (typically `0o022`),
/// which leaves the data directory at `0o755` and a co-tenant readable.
/// Mirrors the same idiom in [`crate::identity_store::save`] and
/// [`crate::p2p_identity::save`]. Best-effort: ignore failures so a
/// pre-existing directory whose mode we cannot change does not break
/// the save (the per-file `0o600` and the data-dir DACL on Windows
/// are the authoritative perimeters). On Windows the parent perimeter
/// is the protected DACL applied by the MSI custom action
/// `CA_RestrictDataDirAcl` and the per-file DACL via
/// [`crate::file_acl::restrict_to_owner`], so this helper is a no-op.
///
/// A shared directory (sticky bit set, like `/tmp`) is left alone: closing
/// it would break every other program on the machine, and the file itself
/// is owner-only either way.
fn tighten_parent_dir_perms(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        use std::os::unix::fs::PermissionsExt;
        let shared = std::fs::metadata(parent)
            .map(|m| m.permissions().mode() & 0o1000 != 0)
            .unwrap_or(false);
        if !shared {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Create the directory a file goes into. Returns true when it did not
/// exist before.
fn create_parent_dir(path: &Path) -> Result<bool, DomainStoreError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(false);
    };
    if parent.is_dir() {
        return Ok(false);
    }
    std::fs::create_dir_all(parent).map_err(|e| {
        DomainStoreError::Io(format!(
            "Cannot create {}: {}",
            parent.display(),
            io_reason(&e)
        ))
    })?;
    Ok(true)
}

fn read_error_with_path<T>(path: &Path, r: std::io::Result<T>) -> Result<T, DomainStoreError> {
    r.map_err(|e| {
        DomainStoreError::Io(format!("Cannot read {}: {}", path.display(), io_reason(&e)))
    })
}

/// L-3 (security review): atomic write — `tempfile::NamedTempFile` in
/// the same parent directory + `persist` (POSIX `rename`) so a crash
/// mid-write can't leave a torn key/cert blob on disk. Owner-only
/// permissions are applied to the tempfile *before* the rename so the
/// final file is never observably world-readable. Mirrors the same
/// idiom landed in [`crate::identity_store::save`] and
/// [`crate::p2p_identity::save`]; closes the L-3 follow-on for the
/// four `domain_store` save paths (`save_domain_file`,
/// `save_domain_key`, `save_admission_cert`,
/// `save_domain_key_fido2`) which previously used a non-atomic
/// `std::fs::write`.
pub(crate) fn atomic_write_owner_only(path: &Path, buf: &[u8]) -> Result<(), DomainStoreError> {
    let cannot_write = |e: std::io::Error| {
        DomainStoreError::Io(format!(
            "Cannot write {}: {}",
            path.display(),
            io_reason(&e)
        ))
    };
    let parent = path
        .parent()
        .ok_or_else(|| DomainStoreError::Io(format!("{} is not a file name", path.display())))?;
    let tmp = tempfile::NamedTempFile::new_in(parent).map_err(cannot_write)?;
    std::fs::write(tmp.path(), buf).map_err(cannot_write)?;
    set_owner_only_permissions(tmp.path());
    tmp.persist(path).map_err(|e| cannot_write(e.error))?;
    set_owner_only_permissions(path);
    Ok(())
}

pub fn load_domain_key(path: &Path) -> Result<DomainKey, DomainStoreError> {
    let bytes = read_domain_key_file(path)?;
    load_domain_key_from_bytes(&bytes)
}

/// The raw content of a domain key file, for [`unlock::unlock_domain_key`].
pub fn read_domain_key_file(path: &Path) -> Result<Vec<u8>, DomainStoreError> {
    read_error_with_path(path, std::fs::read(path))
}

/// Load a domain key from raw CBOR bytes (already in memory).
/// Used by the provisioning flow to decrypt a domain key embedded
/// in a provision bundle without writing it to disk first.
///
/// Takes the passphrase from the environment only. Commands run by a
/// person use [`unlock::unlock_domain_key`], which can ask.
pub fn load_domain_key_from_bytes(bytes: &[u8]) -> Result<DomainKey, DomainStoreError> {
    let pass = std::env::var(DOMAIN_PASSPHRASE_ENV)
        .ok()
        .filter(|p| !p.is_empty())
        .map(zeroize::Zeroizing::new);
    open_domain_key(
        bytes,
        pass.as_deref().map(String::as_str),
        &unlock::Terminal,
    )
}

/// What stands between a copy of a domain key file and the signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProtection {
    /// Whoever has the file has the domain.
    None,
    Passphrase,
    SecurityKey,
}

/// Read only the version of a domain key, to know what has to be asked for
/// before trying to open it.
pub fn key_protection(bytes: &[u8]) -> Result<KeyProtection, DomainStoreError> {
    let value: CborValue =
        ciborium::from_reader(bytes).map_err(|e| DomainStoreError::Cbor(e.to_string()))?;
    let version = value
        .as_map()
        .ok_or_else(|| DomainStoreError::Format("not a map".into()))?
        .iter()
        .find(|(k, _)| k.as_text() == Some("v"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u8::try_from(i).ok());
    match version {
        Some(VERSION_PLAIN | VERSION_PLAIN_HYBRID) => Ok(KeyProtection::None),
        Some(VERSION_ENCRYPTED | VERSION_ENCRYPTED_HYBRID) => Ok(KeyProtection::Passphrase),
        Some(VERSION_FIDO2) => Ok(KeyProtection::SecurityKey),
        other => Err(DomainStoreError::Format(format!(
            "unknown version {other:?}"
        ))),
    }
}

/// True when this program can talk to security keys at all.
pub const SECURITY_KEY_SUPPORT: bool = cfg!(feature = "fido2");

fn require_security_key_support() -> Result<(), DomainStoreError> {
    if SECURITY_KEY_SUPPORT {
        return Ok(());
    }
    Err(DomainStoreError::Crypto(
        "The domain key is protected by a security key, but this program was built \
         without security key support. Use the official package."
            .into(),
    ))
}

#[cfg_attr(not(feature = "fido2"), allow(unused_variables))]
fn open_domain_key(
    bytes: &[u8],
    passphrase: Option<&str>,
    operator: &dyn unlock::Operator,
) -> Result<DomainKey, DomainStoreError> {
    let value: CborValue =
        ciborium::from_reader(bytes).map_err(|e| DomainStoreError::Cbor(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| DomainStoreError::Format("not a map".into()))?;

    let mut version: Option<i64> = None;
    let mut name: Option<String> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut nonce: Option<Vec<u8>> = None;
    let mut key_field: Option<Vec<u8>> = None;
    // **Z-1 Phase A** — v4 plain hybrid + v5 encrypted hybrid fields.
    let mut ed_field: Option<Vec<u8>> = None;
    let mut pq_sk_field: Option<Vec<u8>> = None;
    let mut pq_pk_field: Option<Vec<u8>> = None;
    let mut blob_field: Option<Vec<u8>> = None;
    // AUDIT-2026-06-11 #26: optional embedded Argon2id params (absent on
    // pre-#26 blobs, in which case we fall back to the legacy V2 params).
    let mut m_cost: Option<u32> = None;
    let mut t_cost: Option<u32> = None;
    let mut p_cost: Option<u32> = None;
    for (k, v) in map.iter() {
        if let Some(n) = k.as_text() {
            match n {
                "v" => version = v.as_integer().and_then(|i| i64::try_from(i).ok()),
                "name" => name = v.as_text().map(|s| s.to_string()),
                "salt" => salt = v.as_bytes().cloned(),
                "nonce" => nonce = v.as_bytes().cloned(),
                "key" => key_field = v.as_bytes().cloned(),
                "ed" => ed_field = v.as_bytes().cloned(),
                "pq_sk" => pq_sk_field = v.as_bytes().cloned(),
                "pq_pk" => pq_pk_field = v.as_bytes().cloned(),
                "blob" => blob_field = v.as_bytes().cloned(),
                "m_cost" => m_cost = v.as_integer().and_then(|i| u32::try_from(i).ok()),
                "t_cost" => t_cost = v.as_integer().and_then(|i| u32::try_from(i).ok()),
                "p_cost" => p_cost = v.as_integer().and_then(|i| u32::try_from(i).ok()),
                _ => {}
            }
        }
    }
    let name = name.ok_or_else(|| DomainStoreError::Format("missing name".into()))?;

    // AUDIT-2026-06-11 #26: resolve the KDF params for the encrypted
    // paths. If the blob carries all three fields, use them; otherwise
    // (pre-#26 blob) fall back to the legacy V2 params so existing
    // `domain_key.bin` files still decrypt.
    let kdf_params = match (m_cost, t_cost, p_cost) {
        (Some(m), Some(t), Some(p)) => KdfParams {
            m_cost_kib: m,
            t_cost: t,
            p_cost: p,
        },
        _ => KdfParams::V2,
    };

    // **Z-1 Phase A** — short-circuit for hybrid (v4 / v5) so we can
    // return a `from_secret_bytes_hybrid` DomainKey before falling
    // through to the v1 / v2 / v3 Ed25519-only path.
    match version {
        Some(v) if v == VERSION_PLAIN_HYBRID as i64 => {
            let ed = ed_field.ok_or_else(|| DomainStoreError::Format("missing ed".into()))?;
            let pq_sk =
                pq_sk_field.ok_or_else(|| DomainStoreError::Format("missing pq_sk".into()))?;
            let pq_pk =
                pq_pk_field.ok_or_else(|| DomainStoreError::Format("missing pq_pk".into()))?;
            if ed.len() != 32 {
                return Err(DomainStoreError::Format(format!(
                    "v4 ed: expected 32 bytes, got {}",
                    ed.len()
                )));
            }
            let mut ed_arr = [0u8; 32];
            ed_arr.copy_from_slice(&ed);
            return DomainKey::from_secret_bytes_hybrid(&name, ed_arr, &pq_sk, &pq_pk)
                .map_err(|e| DomainStoreError::Crypto(e.to_string()));
        }
        Some(v) if v == VERSION_ENCRYPTED_HYBRID as i64 => {
            let pass = passphrase.ok_or(DomainStoreError::PassphraseNotSet)?;
            let salt = salt.ok_or_else(|| DomainStoreError::Format("missing salt".into()))?;
            let nonce = nonce.ok_or_else(|| DomainStoreError::Format("missing nonce".into()))?;
            let blob = blob_field.ok_or_else(|| DomainStoreError::Format("missing blob".into()))?;
            let mut k = derive_key(pass.as_bytes(), &salt, kdf_params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let mut pt = cipher
                .decrypt(Nonce::from_slice(&nonce), blob.as_ref())
                .map_err(|_| DomainStoreError::WrongPassphrase)?;
            k.zeroize();
            let inner: HybridKeyMaterial = ciborium::from_reader(&pt[..])
                .map_err(|e| DomainStoreError::Cbor(format!("inner: {e}")))?;
            pt.zeroize();
            if inner.ed.len() != 32 {
                return Err(DomainStoreError::Format(format!(
                    "v5 ed: expected 32 bytes, got {}",
                    inner.ed.len()
                )));
            }
            let mut ed_arr = [0u8; 32];
            ed_arr.copy_from_slice(&inner.ed);
            return DomainKey::from_secret_bytes_hybrid(&name, ed_arr, &inner.pq_sk, &inner.pq_pk)
                .map_err(|e| DomainStoreError::Crypto(e.to_string()));
        }
        _ => {}
    }

    let key_field = key_field.ok_or_else(|| DomainStoreError::Format("missing key".into()))?;

    let raw = match version {
        Some(v) if v == VERSION_PLAIN as i64 => {
            if key_field.len() != 32 {
                return Err(DomainStoreError::Format("plain key wrong length".into()));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&key_field);
            k
        }
        Some(v) if v == VERSION_ENCRYPTED as i64 => {
            let pass = passphrase.ok_or(DomainStoreError::PassphraseNotSet)?;
            let salt = salt.ok_or_else(|| DomainStoreError::Format("missing salt".into()))?;
            let nonce = nonce.ok_or_else(|| DomainStoreError::Format("missing nonce".into()))?;
            let mut k = derive_key(pass.as_bytes(), &salt, kdf_params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let pt = cipher
                .decrypt(Nonce::from_slice(&nonce), key_field.as_ref())
                .map_err(|_| DomainStoreError::WrongPassphrase)?;
            k.zeroize();
            if pt.len() != 32 {
                return Err(DomainStoreError::Format(
                    "decrypted key wrong length".into(),
                ));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&pt);
            k
        }
        #[cfg(feature = "fido2")]
        Some(v) if v == VERSION_FIDO2 as i64 => {
            let cred_id = map
                .iter()
                .find_map(|(k, v)| {
                    if k.as_text() == Some("credential_id") {
                        v.as_bytes().cloned()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| DomainStoreError::Format("missing credential_id".into()))?;
            let hmac_salt = map
                .iter()
                .find_map(|(k, v)| {
                    if k.as_text() == Some("hmac_salt") {
                        v.as_bytes().cloned()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| DomainStoreError::Format("missing hmac_salt".into()))?;
            let salt = salt.ok_or_else(|| DomainStoreError::Format("missing salt".into()))?;
            let nonce = nonce.ok_or_else(|| DomainStoreError::Format("missing nonce".into()))?;

            // Absent in files written before the field existed; those are
            // opened with exactly the request that made them.
            let recorded_check = map.iter().find_map(|(k, v)| {
                (k.as_text() == Some(USER_CHECK_FIELD))
                    .then(|| v.as_text().map(str::to_string))
                    .flatten()
            });
            let device = open_security_key()?;
            let pin = security_key_pin(&device, recorded_check.as_deref(), operator)?;
            let hmac_key = fido2_hmac_secret(
                &device,
                &cred_id,
                &hmac_salt,
                pin.as_deref().map(String::as_str),
            )?;
            // AUDIT-2026-06-11 #26: the FIDO2 hmac-secret output is already
            // a 32-byte high-entropy key, so Argon2 params are not a
            // weakness here; we keep this path on V2-equivalent params via
            // the `kdf_params` fallback (v3 FIDO2 blobs do not embed
            // params) to avoid breaking existing FIDO2-protected blobs.
            let mut k = derive_key(&hmac_key, &salt, kdf_params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let pt = cipher
                .decrypt(Nonce::from_slice(&nonce), key_field.as_ref())
                .map_err(|_| {
                    DomainStoreError::Crypto(
                        "This security key did not open the domain key. \
                         Use the security key that was used when the domain was created."
                            .into(),
                    )
                })?;
            k.zeroize();
            if pt.len() != 32 {
                return Err(DomainStoreError::Format(
                    "decrypted key wrong length".into(),
                ));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&pt);
            k
        }
        #[cfg(not(feature = "fido2"))]
        Some(v) if v == VERSION_FIDO2 as i64 => {
            require_security_key_support()?;
            unreachable!("built without the fido2 feature");
        }
        other => {
            return Err(DomainStoreError::Format(format!(
                "unknown version {other:?}"
            )));
        }
    };
    Ok(DomainKey::from_secret_bytes(&name, raw))
}

pub fn save_admission_cert(path: &Path, cert: &AdmissionCert) -> Result<(), DomainStoreError> {
    // The directory keeps its mode: `admit --out` may point anywhere, even
    // at /tmp, and the certificate is public. The node's data directory is
    // already owner-only from the key saves.
    create_parent_dir(path)?;
    let bytes = cert
        .to_cbor()
        .map_err(|e| DomainStoreError::Cbor(e.to_string()))?;
    atomic_write_owner_only(path, &bytes)?;
    Ok(())
}

/// A certificate time as a date, e.g. `2027-12-30` (UTC).
pub fn utc_date(unix: u64) -> String {
    // Days to civil date, Howard Hinnant's algorithm; avoids a date crate
    // for one line of output.
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

pub fn load_admission_cert(path: &Path) -> Result<AdmissionCert, DomainStoreError> {
    let bytes = read_error_with_path(path, std::fs::read(path))?;
    AdmissionCert::from_cbor(&bytes).map_err(|e| DomainStoreError::Cbor(e.to_string()))
}

/// Additive field of the v3 file: how the security key checked the person
/// when the domain was created. The secret the key returns differs with and
/// without that check, so unlocking has to use the same way.
#[cfg(feature = "fido2")]
const USER_CHECK_FIELD: &str = "user_check";
#[cfg(any(feature = "fido2", test))]
const USER_CHECK_PIN: &str = "pin";
/// The key's own check (fingerprint), or none: the request DDS always sent.
#[cfg(any(feature = "fido2", test))]
const USER_CHECK_KEY: &str = "key";

/// Decide whether the security key's PIN has to be asked for.
///
/// `options` is what the key reports about itself; `recorded` is
/// [`USER_CHECK_FIELD`] of the file being opened, `None` for a new domain
/// and for files from before the field existed.
///
/// A PIN is asked for only where the request without one is refused by the
/// key: it has a PIN and cannot check the person by itself. A file made
/// with a PIN also keeps using it after a fingerprint was added later.
#[cfg(any(feature = "fido2", test))]
fn needs_pin(options: &[(String, bool)], recorded: Option<&str>) -> bool {
    let reports = |name: &str| options.iter().any(|(k, on)| k == name && *on);
    reports("clientPin") && (!reports("uv") || recorded == Some(USER_CHECK_PIN))
}

/// Turn a security key error into a sentence. The library reports CTAP
/// codes such as `0x31 CTAP2_ERR_PIN_INVALID PIN Invalid.`
#[cfg(any(feature = "fido2", test))]
fn security_key_message(err: &str) -> String {
    let has = |name: &str| err.contains(name);
    if has("PIN_INVALID") || has("PIN_AUTH_INVALID") {
        "Wrong security key PIN. Run the command again. \
         The key locks itself after too many wrong attempts."
            .into()
    } else if has("PIN_AUTH_BLOCKED") {
        "The security key refuses more PIN attempts for now. \
         Unplug it, plug it in again, and run the command again."
            .into()
    } else if has("PIN_BLOCKED") {
        "The security key is locked because of too many wrong PINs. \
         It has to be reset with the maker's tool, which erases everything on it."
            .into()
    } else if has("ACTION_TIMEOUT") || has("KEEPALIVE_CANCEL") {
        "The security key was not touched in time. \
         Run the command again and touch the key when it blinks."
            .into()
    } else if has("NO_CREDENTIALS") || has("INVALID_CREDENTIAL") {
        "This is not the security key that protects this domain. \
         Insert the right one and run the command again."
            .into()
    } else if has("UNSUPPORTED_OPTION") || has("INVALID_OPTION") || has("PIN_NOT_SET") {
        "This security key cannot confirm who is using it. \
         Set a PIN or a fingerprint on it first, then run the command again."
            .into()
    } else if has("Multiple FIDO") {
        "More than one security key is connected. \
         Leave only the one for this domain and run the command again."
            .into()
    } else if has("device not found") {
        "No security key found. Insert it and run the command again.".into()
    } else {
        let code = err
            .split_whitespace()
            .find(|w| w.starts_with("0x") || w.starts_with("CTAP"))
            .unwrap_or("no code");
        format!("The security key reported an error. Try again, or use another key. ({code})")
    }
}

#[cfg(feature = "fido2")]
fn security_key_error(e: impl std::fmt::Display) -> DomainStoreError {
    let text = e.to_string();
    tracing::debug!("security key: {text}");
    DomainStoreError::Crypto(security_key_message(&text))
}

#[cfg(feature = "fido2")]
fn open_security_key() -> Result<ctap_hid_fido2::FidoKeyHid, DomainStoreError> {
    ctap_hid_fido2::FidoKeyHidFactory::create(&ctap_hid_fido2::Cfg::init())
        .map_err(security_key_error)
}

/// Ask for the key's PIN if [`needs_pin`] says so. `None` means the request
/// DDS always sent works for this key.
#[cfg(feature = "fido2")]
fn security_key_pin(
    device: &ctap_hid_fido2::FidoKeyHid,
    recorded: Option<&str>,
    operator: &dyn unlock::Operator,
) -> Result<Option<zeroize::Zeroizing<String>>, DomainStoreError> {
    let info = device.get_info().map_err(security_key_error)?;
    if !needs_pin(&info.options, recorded) {
        return Ok(None);
    }
    if !operator.is_interactive() {
        return Err(DomainStoreError::Crypto(
            "This security key asks for its PIN. Run the command in a terminal.".into(),
        ));
    }
    operator
        .secret("Security key PIN: ")
        .map(|p| Some(zeroize::Zeroizing::new(p)))
        .map_err(|_| DomainStoreError::Crypto("No PIN was entered.".into()))
}

/// The request that creates the credential protecting the domain key.
///
/// `hmac-secret` has to be asked for here: many keys derive that secret
/// only at creation, and then fail at the first unlock without it.
#[cfg(feature = "fido2")]
fn make_credential_request<'a>(
    challenge: &[u8],
    pin: Option<&'a str>,
) -> ctap_hid_fido2::fidokey::make_credential::MakeCredentialArgs<'a> {
    use ctap_hid_fido2::fidokey::{
        MakeCredentialArgsBuilder, make_credential::make_credential_params::Extension,
    };
    let mut request = MakeCredentialArgsBuilder::new("dds-domain-key", challenge)
        .extensions(&[Extension::HmacSecret(Some(true))]);
    if let Some(pin) = pin {
        request = request.pin(pin);
    }
    request.build()
}

/// Save the domain key encrypted with FIDO2 hmac-secret (version 3).
///
/// Creates a FIDO2 credential on the hardware key, uses the hmac-secret
/// extension output to derive an encryption key, and stores the encrypted
/// Ed25519 domain key alongside the credential_id and hmac_salt.
///
/// No passphrase needed — touch the FIDO2 key to create/decrypt.
#[cfg(feature = "fido2")]
pub fn save_domain_key_fido2(
    path: &Path,
    key: &DomainKey,
    operator: &dyn unlock::Operator,
) -> Result<Vec<u8>, DomainStoreError> {
    use ctap_hid_fido2::verifier;

    create_parent_dir(path)?;
    tighten_parent_dir_perms(path);

    let device = open_security_key()?;
    let pin = security_key_pin(&device, None, operator)?;
    let pin = pin.as_deref().map(String::as_str);
    let user_check = if pin.is_some() {
        USER_CHECK_PIN
    } else {
        USER_CHECK_KEY
    };

    operator.say("Touch your security key now (1 of 2).");
    let challenge = verifier::create_challenge();
    let attestation = device
        .make_credential_with_args(&make_credential_request(&challenge, pin))
        .map_err(security_key_error)?;

    let verify_result = verifier::verify_attestation("dds-domain-key", &challenge, &attestation);
    if !verify_result.is_success {
        return Err(DomainStoreError::Crypto(
            "The security key's answer could not be verified. Try again, or use another key."
                .into(),
        ));
    }
    let credential_id = verify_result.credential_id;

    // Generate a random salt for hmac-secret
    let mut hmac_salt = [0u8; 32];
    OsRng.fill_bytes(&mut hmac_salt);

    // Get hmac-secret output: do a getAssertion with the just-created credential
    operator.say("Touch it again (2 of 2).");
    let hmac_output = fido2_hmac_secret(&device, &credential_id, &hmac_salt, pin)?;

    // Encrypt the domain key with hmac-secret-derived key
    let secret = key.signing_key.to_bytes();
    let name = key.name.clone();

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    // AUDIT-2026-06-11 #26: hmac-secret output is already high-entropy;
    // keep V2 params (no embedded param fields) so the load-path
    // fallback decrypts both pre- and post-#26 FIDO2 blobs identically.
    let mut k = derive_key(&hmac_output, &salt, KdfParams::V2)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), secret.as_ref())
        .map_err(|e| DomainStoreError::Crypto(e.to_string()))?;
    k.zeroize();

    let map = vec![
        (
            CborValue::Text("v".into()),
            CborValue::Integer(VERSION_FIDO2.into()),
        ),
        (CborValue::Text("name".into()), CborValue::Text(name)),
        (
            CborValue::Text("credential_id".into()),
            CborValue::Bytes(credential_id.clone()),
        ),
        (
            CborValue::Text("hmac_salt".into()),
            CborValue::Bytes(hmac_salt.to_vec()),
        ),
        (
            CborValue::Text(USER_CHECK_FIELD.into()),
            CborValue::Text(user_check.into()),
        ),
        (
            CborValue::Text("salt".into()),
            CborValue::Bytes(salt.to_vec()),
        ),
        (
            CborValue::Text("nonce".into()),
            CborValue::Bytes(nonce.to_vec()),
        ),
        (CborValue::Text("key".into()), CborValue::Bytes(ct)),
    ];
    let mut buf = Vec::new();
    ciborium::into_writer(&CborValue::Map(map), &mut buf)
        .map_err(|e| DomainStoreError::Cbor(e.to_string()))?;
    atomic_write_owner_only(path, &buf)?;

    // AUDIT-2026-06-11 #27: a FIDO2-protected domain key is encrypted, so
    // drop the sticky marker to block any later silent plaintext downgrade.
    let marker = encrypted_marker_path(path);
    if !marker.exists() {
        let _ = std::fs::write(&marker, []);
        set_owner_only_permissions(&marker);
    }

    tracing::info!(
        "Domain key saved (FIDO2-protected, credential_id={} bytes)",
        credential_id.len()
    );
    Ok(credential_id)
}

/// Perform a FIDO2 getAssertion with hmac-secret extension to derive a
/// deterministic 32-byte key from the authenticator.
#[cfg(feature = "fido2")]
fn fido2_hmac_secret(
    device: &ctap_hid_fido2::FidoKeyHid,
    credential_id: &[u8],
    hmac_salt: &[u8],
    pin: Option<&str>,
) -> Result<Vec<u8>, DomainStoreError> {
    use ctap_hid_fido2::{
        fidokey::{GetAssertionArgsBuilder, get_assertion::Extension},
        verifier,
    };

    // Convert salt to fixed [u8; 32]
    let mut salt_arr = [0u8; 32];
    let copy_len = hmac_salt.len().min(32);
    salt_arr[..copy_len].copy_from_slice(&hmac_salt[..copy_len]);

    let challenge = verifier::create_challenge();
    let mut request = GetAssertionArgsBuilder::new("dds-domain-key", &challenge)
        .credential_id(credential_id)
        .extensions(&[Extension::HmacSecret(Some(salt_arr))]);
    if let Some(pin) = pin {
        request = request.pin(pin);
    }

    let assertions = device
        .get_assertion_with_args(&request.build())
        .map_err(security_key_error)?;

    if assertions.is_empty() {
        return Err(security_key_error("empty answer"));
    }

    // Extract hmac-secret output from extensions
    for ext in &assertions[0].extensions {
        if let Extension::HmacSecret(Some(output)) = ext {
            return Ok(output.to_vec());
        }
    }

    Err(DomainStoreError::Crypto(
        "This security key cannot protect a domain key: it does not support the \
         \"hmac-secret\" feature. Use another security key or a passphrase."
            .into(),
    ))
}

fn derive_key(passphrase: &[u8], salt: &[u8], p: KdfParams) -> Result<[u8; 32], DomainStoreError> {
    // AUDIT-2026-06-11 #26: params are now supplied by the caller (read
    // from the blob on load, `KdfParams::V3` on save) rather than
    // hardcoded to the weak legacy values.
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| DomainStoreError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| DomainStoreError::Crypto(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use tempfile::TempDir;

    use crate::TEST_ENV_LOCK as ENV_LOCK;

    #[test]
    fn domain_file_roundtrip() {
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let domain = key.domain();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain.toml");
        save_domain_file(&path, &domain).unwrap();
        let loaded = load_domain_file(&path).unwrap();
        assert_eq!(loaded, domain);
    }

    fn key_reports(options: &[(&str, bool)]) -> Vec<(String, bool)> {
        options.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    /// The PIN is asked for only where the request without one fails, so
    /// keys and files that work today keep working without a new question.
    #[test]
    fn security_key_pin_is_asked_for_only_when_the_key_needs_it() {
        let pin_only = key_reports(&[("rk", true), ("clientPin", true)]);
        let pin_uv_off = key_reports(&[("clientPin", true), ("uv", false)]);
        let fingerprint = key_reports(&[("clientPin", true), ("uv", true)]);
        let fingerprint_no_pin = key_reports(&[("uv", true)]);
        let no_pin_set = key_reports(&[("clientPin", false)]);
        let nothing = key_reports(&[]);

        // A new domain, and files from before the check was recorded.
        for (key, expected) in [
            (&pin_only, true),
            (&pin_uv_off, true),
            (&fingerprint, false),
            (&fingerprint_no_pin, false),
            (&no_pin_set, false),
            (&nothing, false),
        ] {
            assert_eq!(needs_pin(key, None), expected, "{key:?}");
            assert_eq!(needs_pin(key, Some(USER_CHECK_KEY)), expected, "{key:?}");
        }
        // Made with a PIN, fingerprint added to the key later: still the PIN.
        assert!(needs_pin(&fingerprint, Some(USER_CHECK_PIN)));
        assert!(needs_pin(&pin_only, Some(USER_CHECK_PIN)));
        assert!(!needs_pin(&no_pin_set, Some(USER_CHECK_PIN)));
    }

    #[cfg(feature = "fido2")]
    #[test]
    fn new_domain_credential_asks_for_hmac_secret() {
        use ctap_hid_fido2::fidokey::make_credential::make_credential_params::Extension;
        let without_pin = make_credential_request(b"challenge", None);
        assert!(matches!(
            without_pin.extensions.as_deref(),
            Some([Extension::HmacSecret(Some(true))])
        ));
        assert_eq!(without_pin.uv, Some(true), "the request DDS always sent");
        assert_eq!(without_pin.pin, None);

        let with_pin = make_credential_request(b"challenge", Some("1234"));
        assert!(with_pin.extensions.is_some());
        assert_eq!(with_pin.pin, Some("1234"));
        assert_eq!(with_pin.uv, None, "uv and a PIN must not be combined");
    }

    #[test]
    fn security_key_errors_are_plain_sentences() {
        for (raw, expected) in [
            ("FIDO device not found.", "No security key found. Insert it"),
            ("Multiple FIDO devices found.", "More than one security key"),
            (
                "response_status err = 0x31 CTAP2_ERR_PIN_INVALID   PIN Invalid.",
                "Wrong security key PIN.",
            ),
            ("0x32 CTAP2_ERR_PIN_BLOCKED PIN Blocked.", "is locked"),
            (
                "0x34 CTAP2_ERR_PIN_AUTH_BLOCKED PIN authentication, pinAuth, blocked.",
                "Unplug it",
            ),
            (
                "0x2F CTAP2_ERR_USER_ACTION_TIMEOUT   Timeout waiting for user interaction.",
                "not touched in time",
            ),
            (
                "0x2E CTAP2_ERR_NO_CREDENTIALS    No valid credentials provided.",
                "not the security key that protects this domain",
            ),
            (
                "0x2B CTAP2_ERR_UNSUPPORTED_OPTION",
                "Set a PIN or a fingerprint",
            ),
            ("0x7F CTAP1_ERR_OTHER Other unspecified error.", "(0x7F)"),
        ] {
            let shown = security_key_message(raw);
            assert!(shown.contains(expected), "{raw} -> {shown}");
            assert!(!shown.contains("CTAP2_ERR"), "{shown}");
        }
    }

    #[test]
    fn utc_date_is_a_calendar_date() {
        for (unix, date) in [
            (0, "1970-01-01"),
            (951_782_400, "2000-02-29"),
            (1_798_675_199, "2026-12-30"),
            (1_798_675_200, "2026-12-31"),
            (4_107_542_400, "2100-03-01"),
        ] {
            assert_eq!(utc_date(unix), date);
        }
    }

    #[test]
    fn key_protection_is_read_without_opening_the_key() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("k.bin");
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        for key in [
            DomainKey::generate("a.test", &mut OsRng),
            DomainKey::generate_hybrid("a.test", &mut OsRng),
        ] {
            save_domain_key(&path, &key).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(key_protection(&bytes).unwrap(), KeyProtection::None);
        }
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "p") };
        save_domain_key(&path, &DomainKey::generate("a.test", &mut OsRng)).unwrap();
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(key_protection(&bytes).unwrap(), KeyProtection::Passphrase);

        let mut v3 = Vec::new();
        ciborium::into_writer(
            &CborValue::Map(vec![(
                CborValue::Text("v".into()),
                CborValue::Integer(VERSION_FIDO2.into()),
            )]),
            &mut v3,
        )
        .unwrap();
        assert_eq!(key_protection(&v3).unwrap(), KeyProtection::SecurityKey);
        assert!(key_protection(b"not cbor at all").is_err());
    }

    /// `admit --out /tmp/x.cbor` once closed /tmp for everyone else.
    #[cfg(unix)]
    #[test]
    fn saving_keeps_the_mode_of_directories_that_are_not_ours() {
        use std::os::unix::fs::PermissionsExt;
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let set =
            |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();

        set(dir.path(), 0o755);
        let cert = key.issue_admission("peerX".into(), 0, None);
        save_admission_cert(&dir.path().join("a.cbor"), &cert).unwrap();
        save_domain_file(&dir.path().join("domain.toml"), &key.domain()).unwrap();
        assert_eq!(mode(dir.path()), 0o755);

        // A shared directory stays shared even for the secret key; the file
        // itself is owner-only.
        set(dir.path(), 0o1777);
        let key_path = dir.path().join("domain_key.bin");
        save_domain_key(&key_path, &key).unwrap();
        assert_eq!(mode(dir.path()), 0o1777);
        assert_eq!(mode(&key_path) & 0o777, 0o600);

        // A directory made by the save is owner-only.
        let new_dir = dir.path().join("new");
        save_domain_file(&new_dir.join("domain.toml"), &key.domain()).unwrap();
        assert_eq!(mode(&new_dir), 0o700);
    }

    #[test]
    fn domain_file_rejects_inconsistent_pubkey() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain.toml");
        // Hand-write a file where the id doesn't match the pubkey.
        std::fs::write(
            &path,
            r#"name = "fake"
id = "dds-dom:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
pubkey = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        assert!(load_domain_file(&path).is_err());
    }

    #[test]
    fn domain_key_plain_roundtrip() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();
        let loaded = load_domain_key(&path).unwrap();
        assert_eq!(loaded.name, key.name);
        assert_eq!(loaded.pubkey(), key.pubkey());
    }

    #[test]
    fn domain_key_encrypted_roundtrip() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "domain-pass") };
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();
        let loaded = load_domain_key(&path).unwrap();
        assert_eq!(loaded.pubkey(), key.pubkey());

        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "wrong") };
        assert!(load_domain_key(&path).is_err());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
    }

    #[test]
    fn admission_cert_file_roundtrip() {
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let cert = key.issue_admission("peerX".into(), 0, Some(9999));
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("admission.cbor");
        save_admission_cert(&path, &cert).unwrap();
        let loaded = load_admission_cert(&path).unwrap();
        let d = key.domain();
        loaded.verify(&d.pubkey, &d.id, "peerX", 100).unwrap();
    }

    /// L-4 (security review): the parent directory of a written
    /// `domain_key.bin` is tightened to `0o700` so the secret is not
    /// reachable through a co-tenant-readable directory entry. Mirrors
    /// the existing idiom in [`crate::identity_store::save`] and
    /// [`crate::p2p_identity::save`]; closes the "sibling" gap that
    /// L-4's "+ siblings" qualifier left open in `domain_store.rs`.
    #[test]
    #[cfg(unix)]
    fn save_domain_key_tightens_parent_dir_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();
        // Pre-loosen the directory so the assertion below proves the
        // save call is what tightened it (not the umask at create).
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();
        let mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "save_domain_key must tighten parent dir to 0o700 (got {mode:o})"
        );
    }

    /// L-3 follow-on: every `domain_store` save path goes through the
    /// shared `atomic_write_owner_only` helper (`tempfile::NamedTempFile`
    /// in the same parent directory + `persist`). The test pins three
    /// invariants per save call: (1) the target file ends up with mode
    /// `0o600`; (2) no `tmpfile` leftovers remain in the parent
    /// directory after success — `NamedTempFile::persist` renames the
    /// tempfile so only the target should be present; (3) the helper
    /// is overwrite-safe — saving a second time over an existing file
    /// succeeds with no orphan tempfile and the new bytes are present.
    /// Mirrors the L-3 regression coverage already in
    /// [`crate::identity_store`] and [`crate::p2p_identity`].
    #[test]
    #[cfg(unix)]
    fn save_paths_are_atomic_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let dir = TempDir::new().unwrap();

        // Closure: assert exactly one entry under `dir`, named `expected`,
        // and that its mode is `0o600`. The "exactly one entry" check
        // catches a stray `.tmp*` left over by a future regression that
        // reverts to non-atomic write semantics.
        let assert_only_target = |expected: &Path, label: &str| {
            let entries: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(
                entries.len(),
                1,
                "{label}: expected only the target file in parent dir, got {entries:?}"
            );
            assert_eq!(
                entries[0].to_string_lossy(),
                expected.file_name().unwrap().to_string_lossy(),
                "{label}: unexpected entry {entries:?}"
            );
            let mode = std::fs::metadata(expected).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{label}: target file mode {mode:o} != 0o600");
        };

        // 1. save_domain_file: no temp leftover, mode 0o600, overwrite-safe.
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let domain = key.domain();
        let domain_path = dir.path().join("domain.toml");
        save_domain_file(&domain_path, &domain).unwrap();
        assert_only_target(&domain_path, "save_domain_file first call");
        save_domain_file(&domain_path, &domain).unwrap();
        assert_only_target(&domain_path, "save_domain_file second call (overwrite)");
        std::fs::remove_file(&domain_path).unwrap();

        // 2. save_domain_key (plain v=1): same invariants.
        let key_path = dir.path().join("domain_key.bin");
        save_domain_key(&key_path, &key).unwrap();
        assert_only_target(&key_path, "save_domain_key first call");
        save_domain_key(&key_path, &key).unwrap();
        assert_only_target(&key_path, "save_domain_key second call (overwrite)");
        std::fs::remove_file(&key_path).unwrap();

        // 3. save_admission_cert: cert files are public bearer tokens but
        // the atomicity guarantee still applies — a torn cert would block
        // node startup just as effectively as a torn key.
        let cert_path = dir.path().join("admission.cbor");
        let cert = key.issue_admission("peerL3".into(), 0, None);
        save_admission_cert(&cert_path, &cert).unwrap();
        assert_only_target(&cert_path, "save_admission_cert first call");
        save_admission_cert(&cert_path, &cert).unwrap();
        assert_only_target(&cert_path, "save_admission_cert second call (overwrite)");
    }

    // -----------------------------------------------------------------
    // Z-1 Phase A — v4 (plain hybrid) + v5 (encrypted hybrid) on-disk
    // -----------------------------------------------------------------

    /// A hybrid `DomainKey` round-trips through the v4 plain on-disk
    /// format with both the Ed25519 and ML-DSA-65 halves intact: the
    /// reloaded key still produces a hybrid admission cert that
    /// verifies under the original `Domain`.
    #[test]
    fn domain_key_plain_hybrid_v4_roundtrip() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let key = DomainKey::generate_hybrid("acme.com", &mut OsRng);
        let original_domain = key.domain();
        assert!(original_domain.is_hybrid());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();
        // Sanity: the on-disk header is v=4.
        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let v = value
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                (k.as_text() == Some("v"))
                    .then(|| v.as_integer().and_then(|i| i64::try_from(i).ok()))
            })
            .flatten()
            .unwrap();
        assert_eq!(v, VERSION_PLAIN_HYBRID as i64);

        let loaded = load_domain_key(&path).unwrap();
        assert!(loaded.is_hybrid());
        assert_eq!(loaded.pubkey(), key.pubkey());
        assert_eq!(loaded.pq_pubkey_bytes(), key.pq_pubkey_bytes());
        // End-to-end: a hybrid cert from the reloaded key verifies
        // under the original domain (catches a torn pq secret/public
        // pair that would silently switch to a different keypair).
        let cert = loaded.issue_admission("peerX".into(), 0, None);
        cert.verify_with_domain(&original_domain, "peerX", 0)
            .unwrap();
    }

    /// A hybrid `DomainKey` round-trips through the v5 encrypted
    /// on-disk format. Wrong passphrase rejects.
    #[test]
    fn domain_key_encrypted_hybrid_v5_roundtrip() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "hybrid-pass") };
        let key = DomainKey::generate_hybrid("acme.com", &mut OsRng);
        let original_domain = key.domain();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let v = value
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                (k.as_text() == Some("v"))
                    .then(|| v.as_integer().and_then(|i| i64::try_from(i).ok()))
            })
            .flatten()
            .unwrap();
        assert_eq!(v, VERSION_ENCRYPTED_HYBRID as i64);

        let loaded = load_domain_key(&path).unwrap();
        assert!(loaded.is_hybrid());
        assert_eq!(loaded.pubkey(), key.pubkey());
        assert_eq!(loaded.pq_pubkey_bytes(), key.pq_pubkey_bytes());
        let cert = loaded.issue_admission("peerY".into(), 0, None);
        cert.verify_with_domain(&original_domain, "peerY", 0)
            .unwrap();

        // Wrong passphrase → load fails (Crypto error from the
        // ChaCha20-Poly1305 AEAD tag mismatch).
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "wrong") };
        assert!(load_domain_key(&path).is_err());

        // Missing passphrase → load fails with the Crypto missing-env
        // message (mirrors the v2 behaviour for non-hybrid keys).
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let err = match load_domain_key(&path) {
            Ok(_) => panic!("missing pass must fail to load encrypted hybrid v5"),
            Err(e) => e,
        };
        assert!(err.to_string().contains(DOMAIN_PASSPHRASE_ENV));
    }

    /// **Backward compat.** A v1 plain (Ed25519-only) on-disk key
    /// still loads after the v4/v5 schema additions. Belt-and-suspenders
    /// regression test for the `match version` short-circuit ordering.
    #[test]
    fn domain_key_plain_v1_still_loads_after_hybrid_additions() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let v = value
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                (k.as_text() == Some("v"))
                    .then(|| v.as_integer().and_then(|i| i64::try_from(i).ok()))
            })
            .flatten()
            .unwrap();
        assert_eq!(v, VERSION_PLAIN as i64);
        let loaded = load_domain_key(&path).unwrap();
        assert!(!loaded.is_hybrid());
        assert_eq!(loaded.pubkey(), key.pubkey());
    }

    /// **security-gaps.md remaining work #4** — when
    /// `DDS_REQUIRE_ENCRYPTED_KEYS` is set and `DDS_DOMAIN_PASSPHRASE`
    /// is empty, both the Ed25519-only (v=1) and hybrid (v=4 plain
    /// hybrid) save paths must refuse to write a plaintext domain
    /// key. With a passphrase set, the same call succeeds and writes
    /// v=2 / v=5 respectively.
    #[test]
    fn domain_key_save_refuses_plaintext_when_required_env_set() {
        use crate::identity_store::REQUIRE_ENCRYPTED_KEYS_ENV;
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        unsafe { std::env::set_var(REQUIRE_ENCRYPTED_KEYS_ENV, "1") };

        let dir = TempDir::new().unwrap();

        // (1) Ed25519-only path → would write v=1 plain; must refuse.
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let path = dir.path().join("domain_key.bin");
        let err = save_domain_key(&path, &key).expect_err("v=1 save must refuse plaintext");
        match err {
            DomainStoreError::Crypto(msg) => {
                assert!(
                    msg.contains("refusing to write plaintext domain key")
                        && msg.contains(REQUIRE_ENCRYPTED_KEYS_ENV)
                        && msg.contains(DOMAIN_PASSPHRASE_ENV),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected Crypto error, got {other:?}"),
        }
        assert!(!path.exists(), "v=1 path must not be created on refusal");

        // (2) Hybrid path → would write v=4 plain hybrid; must refuse.
        let hybrid = DomainKey::generate_hybrid("acme.com", &mut OsRng);
        let path_h = dir.path().join("domain_key_hybrid.bin");
        let err = save_domain_key(&path_h, &hybrid).expect_err("v=4 save must refuse plaintext");
        match err {
            DomainStoreError::Crypto(msg) => {
                assert!(
                    msg.contains("refusing to write plaintext domain key")
                        && msg.contains(REQUIRE_ENCRYPTED_KEYS_ENV),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected Crypto error, got {other:?}"),
        }
        assert!(
            !path_h.exists(),
            "v=4 hybrid path must not be created on refusal"
        );

        // (3) With a passphrase set, both saves proceed (v=2 + v=5).
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "domain-require-test") };
        save_domain_key(&path, &key).expect("v=2 encrypted save must proceed");
        save_domain_key(&path_h, &hybrid).expect("v=5 encrypted save must proceed");
        let v_ed = std::fs::read(&path).unwrap();
        let v_h = std::fs::read(&path_h).unwrap();
        let read_v = |b: &[u8]| -> i64 {
            let val: CborValue = ciborium::from_reader(b).unwrap();
            val.as_map()
                .unwrap()
                .iter()
                .find_map(|(k, v)| {
                    (k.as_text() == Some("v"))
                        .then(|| v.as_integer().and_then(|i| i64::try_from(i).ok()))
                })
                .flatten()
                .unwrap()
        };
        assert_eq!(read_v(&v_ed), VERSION_ENCRYPTED as i64);
        assert_eq!(read_v(&v_h), VERSION_ENCRYPTED_HYBRID as i64);

        unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
    }

    /// **AUDIT-2026-06-11 #26**: a new encrypted domain-key save embeds
    /// the strong V3 Argon2id params (m=64 MiB, t=3, p=4) in the blob.
    #[test]
    fn save_domain_key_embeds_v3_params() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "audit26-params") };
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");
        save_domain_key(&path, &key).unwrap();

        let bytes = std::fs::read(&path).unwrap();
        let val: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let map = val.as_map().unwrap();
        let get_u32 = |name: &str| -> Option<u32> {
            map.iter().find_map(|(k, v)| {
                (k.as_text() == Some(name))
                    .then(|| v.as_integer().and_then(|i| u32::try_from(i).ok()))
                    .flatten()
            })
        };
        assert_eq!(get_u32("m_cost"), Some(V3_M_COST_KIB));
        assert_eq!(get_u32("t_cost"), Some(V3_T_COST));
        assert_eq!(get_u32("p_cost"), Some(V3_P_COST));

        // And it still round-trips.
        let loaded = load_domain_key(&path).unwrap();
        assert_eq!(loaded.pubkey(), key.pubkey());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
    }

    /// **AUDIT-2026-06-11 #26 backward-compat**: a legacy v=2 blob written
    /// with the old params and WITHOUT embedded param fields must still
    /// decrypt (params fall back to `KdfParams::V2`).
    #[test]
    fn legacy_v2_domain_key_without_params_still_decrypts() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let pass = "audit26-legacy";
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, pass) };
        let key = DomainKey::generate("acme.com", &mut OsRng);
        let secret = key.signing_key.to_bytes();

        // Hand-craft a pre-#26 v=2 blob: legacy params, no m/t/p fields.
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut k = derive_key(pass.as_bytes(), &salt, KdfParams::V2).unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), secret.as_ref())
            .unwrap();
        k.zeroize();
        let map = vec![
            (
                CborValue::Text("v".into()),
                CborValue::Integer((VERSION_ENCRYPTED as i64).into()),
            ),
            (
                CborValue::Text("name".into()),
                CborValue::Text("acme.com".into()),
            ),
            (
                CborValue::Text("salt".into()),
                CborValue::Bytes(salt.to_vec()),
            ),
            (
                CborValue::Text("nonce".into()),
                CborValue::Bytes(nonce.to_vec()),
            ),
            (CborValue::Text("key".into()), CborValue::Bytes(ct)),
        ];
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();

        let loaded = load_domain_key_from_bytes(&buf).expect("legacy v=2 blob must decrypt");
        assert_eq!(loaded.pubkey(), key.pubkey());
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
    }

    /// **AUDIT-2026-06-11 #27**: once an encrypted domain key has been
    /// written (marker present), a subsequent plaintext save (passphrase
    /// cleared) is refused — unless the explicit override is set.
    #[test]
    fn save_domain_key_refuses_plaintext_downgrade() {
        use crate::identity_store::ALLOW_PLAINTEXT_DOWNGRADE_ENV;
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(ALLOW_PLAINTEXT_DOWNGRADE_ENV) };
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "audit27-pass") };

        let key = DomainKey::generate("acme.com", &mut OsRng);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("domain_key.bin");

        // (1) Encrypted save drops the sticky marker.
        save_domain_key(&path, &key).unwrap();
        assert!(encrypted_marker_path(&path).exists(), "marker must be set");

        // (2) Clearing the passphrase and saving again must be refused.
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        let err = save_domain_key(&path, &key).expect_err("plaintext downgrade must be refused");
        match err {
            DomainStoreError::Crypto(msg) => {
                assert!(
                    msg.contains("refusing to overwrite encrypted domain key"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected Crypto error, got {other:?}"),
        }

        // (3) With the override set, the downgrade proceeds.
        unsafe { std::env::set_var(ALLOW_PLAINTEXT_DOWNGRADE_ENV, "1") };
        save_domain_key(&path, &key).expect("override must permit downgrade");
        unsafe { std::env::remove_var(ALLOW_PLAINTEXT_DOWNGRADE_ENV) };
    }
}
