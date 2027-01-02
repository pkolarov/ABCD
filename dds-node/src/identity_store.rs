//! Persistent, encrypted-at-rest node identity.
//!
//! The node Ed25519 signing key is stored on disk encrypted with
//! ChaCha20-Poly1305 using a key derived from a passphrase via Argon2id.
//! The passphrase is read from the `DDS_NODE_PASSPHRASE` environment
//! variable, unless the program that holds the node inside itself handed one
//! over with [`set_passphrase`]. Without one, the key is stored unencrypted with
//! a clearly-labelled "plain" version byte (suitable for development on a
//! trusted host but logged as a warning).
//!
//! File format (CBOR map):
//! ```text
//! {
//!   "v":      u8,          // 1=plain, 2=argon2id(legacy), 3=argon2id+params-in-blob
//!   "label":  text,
//!   "salt":   bytes(16)?,  // v>=2
//!   "nonce":  bytes(12)?,  // v>=2
//!   "m_cost": u32?,        // v=3 (Argon2id memory, KiB)
//!   "t_cost": u32?,        // v=3 (Argon2id iterations)
//!   "p_cost": u32?,        // v=3 (Argon2id lanes)
//!   "key":    bytes,       // 32 raw bytes (v=1) or ciphertext (v>=2)
//! }
//! ```
//!
//! Versioning is explicit so future migrations (e.g. PQ wrap, OS keyring)
//! can land without breaking existing on-disk material. **M-10 (security
//! review)**: v=3 stores Argon2id parameters inside the blob (rather than
//! hardcoding them) so a future parameter bump does not need yet another
//! schema version. Loads of v=2 blobs transparently re-encrypt as v=3
//! (lazy rewrap) so the migration is invisible to operators.

use std::path::Path;
use std::sync::{PoisonError, RwLock};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ciborium::value::Value as CborValue;
use dds_core::identity::Identity;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::{Zeroize, Zeroizing};

/// Environment variable name for the optional disk-encryption passphrase.
pub const PASSPHRASE_ENV: &str = "DDS_NODE_PASSPHRASE";

/// **M-14 (security review)**: escape hatch for explicit,
/// operator-acknowledged plaintext downgrade (dev/testing only).
/// Set to a non-empty value to allow `save()` to write an
/// unencrypted blob even when an encrypted marker exists.
pub const ALLOW_PLAINTEXT_DOWNGRADE_ENV: &str = "DDS_NODE_ALLOW_PLAINTEXT_DOWNGRADE";

/// What a failed unlock says. An AEAD failure cannot tell a wrong
/// passphrase from a damaged file, so the text names both.
pub(crate) const WRONG_PASSPHRASE: &str = "wrong passphrase, or the file is damaged";

/// The passphrase handed over with [`set_passphrase`].
static GIVEN_PASSPHRASE: RwLock<Option<Zeroizing<String>>> = RwLock::new(None);

/// Use `passphrase` for the key files of this process from now on, in place
/// of the environment variable, or `None` to go back to the variable. For a
/// program that runs the node inside itself (see [`crate::embed`]): setting
/// an environment variable is not safe while other threads run.
pub fn set_passphrase(passphrase: Option<Zeroizing<String>>) {
    *GIVEN_PASSPHRASE
        .write()
        .unwrap_or_else(PoisonError::into_inner) = passphrase;
}

/// The node passphrase. An empty value counts as "not set": the bootstrap
/// scripts export it empty on purpose.
pub(crate) fn node_passphrase() -> Option<Zeroizing<String>> {
    GIVEN_PASSPHRASE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .or_else(|| std::env::var(PASSPHRASE_ENV).ok().map(Zeroizing::new))
        .filter(|p| !p.is_empty())
}

/// The sentence for a node key file that could not be opened. `e` is the
/// error of this module, [`crate::p2p_identity`] or
/// [`crate::epoch_key_store`]; none of them knows the file name.
pub fn key_file_error(path: &Path, e: &dyn std::fmt::Display) -> String {
    let reason = e.to_string();
    if reason == WRONG_PASSPHRASE {
        return format!("Wrong passphrase, or {} is damaged.", path.display());
    }
    format!("Cannot open {}: {reason}.", path.display())
}

/// **security-gaps.md remaining work #4** — operator opt-in to refuse
/// storing any node-side key in plaintext. When this env var is set
/// to a truthy value (`1`, `true`, `yes`, case-insensitive), the
/// three plaintext save paths (`identity_store::save`,
/// `p2p_identity::save`, `domain_store::save_domain_key` in its
/// non-FIDO2 plain branches) refuse to write a v=1 / v=4 plain
/// blob and return a `Crypto` error instructing the operator to
/// supply `DDS_NODE_PASSPHRASE` / `DDS_DOMAIN_PASSPHRASE` (or use
/// `--fido2`). Default off so existing dev workflows keep working;
/// production deployments turn it on alongside the passphrase env
/// vars to fail-closed instead of silently writing plaintext.
pub const REQUIRE_ENCRYPTED_KEYS_ENV: &str = "DDS_REQUIRE_ENCRYPTED_KEYS";

/// Returns true when `DDS_REQUIRE_ENCRYPTED_KEYS` is set to a truthy
/// value. Recognised truthy values: `1`, `true`, `yes` (any case).
/// Anything else (including empty / unset) is treated as off.
pub(crate) fn require_encrypted_keys() -> bool {
    match std::env::var(REQUIRE_ENCRYPTED_KEYS_ENV) {
        Ok(v) => {
            let s = v.trim().to_ascii_lowercase();
            matches!(s.as_str(), "1" | "true" | "yes")
        }
        Err(_) => false,
    }
}

// All test modules that mutate process env vars (passphrase + require-encrypted)
// must hold this shared lock.  Using `TEST_ENV_LOCK` from the crate root so
// `identity_store`, `p2p_identity`, and `domain_store` tests all serialise on the
// same mutex — a separate `Mutex<()>` here caused cross-module races when
// `domain_store` tests set `DDS_REQUIRE_ENCRYPTED_KEYS` concurrently.
#[cfg(test)]
pub(crate) use crate::TEST_ENV_LOCK as PASSPHRASE_ENV_LOCK;

const VERSION_PLAIN: u8 = 1;
const VERSION_ENCRYPTED: u8 = 2;
/// **M-10 (security review)**: v=3 carries Argon2id parameters in the
/// blob and uses OWASP second-tier defaults (m=64 MiB, t=3, p=4).
const VERSION_ENCRYPTED_V3: u8 = 3;

/// Legacy v=2 Argon2id parameters, retained for backward-compatible
/// decryption of existing blobs during the lazy-rewrap window.
const V2_M_COST_KIB: u32 = 19 * 1024;
const V2_T_COST: u32 = 2;
const V2_P_COST: u32 = 1;

/// **M-10** — v=3 Argon2id parameters. OWASP's second tier for
/// interactive unlock; target unlock time ~200–500 ms on modern
/// hardware. Parameters live in the blob so a future bump is just
/// another value here + a migration step (no new `v`).
const V3_M_COST_KIB: u32 = 64 * 1024;
const V3_T_COST: u32 = 3;
const V3_P_COST: u32 = 4;

/// Argon2id parameters read from / written to the v=3 blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    const V2: Self = Self {
        m_cost_kib: V2_M_COST_KIB,
        t_cost: V2_T_COST,
        p_cost: V2_P_COST,
    };
    const V3: Self = Self {
        m_cost_kib: V3_M_COST_KIB,
        t_cost: V3_T_COST,
        p_cost: V3_P_COST,
    };
}

/// **M-14 (security review)**: path of the sticky "this node was
/// once encrypted" marker file. When present, `save()` refuses to
/// write a plaintext blob so an attacker with filesystem write
/// cannot force a silent downgrade by clearing the passphrase env
/// var. The marker is intentionally a side file (same name + suffix)
/// rather than a field inside the key blob: we must be able to
/// detect the invariant without first parsing (and thus trusting) an
/// arbitrary file an attacker may have swapped in.
fn encrypted_marker_path(key_path: &Path) -> std::path::PathBuf {
    let mut p = key_path.as_os_str().to_os_string();
    p.push(".encrypted-marker");
    std::path::PathBuf::from(p)
}

/// Errors loading or saving the persistent identity.
#[derive(Debug)]
pub enum IdentityStoreError {
    Io(String),
    Cbor(String),
    Format(String),
    Crypto(String),
}

impl std::fmt::Display for IdentityStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityStoreError::Io(e) | IdentityStoreError::Crypto(e) => write!(f, "{e}"),
            // The inner text is a decoder dump; it helps nobody at a prompt.
            IdentityStoreError::Cbor(_) => write!(f, "the file is damaged or incomplete"),
            IdentityStoreError::Format(e) => write!(f, "the file is damaged ({e})"),
        }
    }
}

impl std::error::Error for IdentityStoreError {}

/// Load an identity from `path`, or generate and persist one if missing.
pub fn load_or_create(path: &Path, label: &str) -> Result<Identity, IdentityStoreError> {
    if path.exists() {
        load(path)
    } else {
        let ident = Identity::generate(label, &mut OsRng);
        save(path, &ident)?;
        Ok(ident)
    }
}

/// Save an identity to disk, encrypting if `DDS_NODE_PASSPHRASE` is set.
pub fn save(path: &Path, ident: &Identity) -> Result<(), IdentityStoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| IdentityStoreError::Io(e.to_string()))?;
        // L-4 (security review): tighten parent directory perms.
        // `create_dir_all` uses the process umask (typically 0o755)
        // and leaves key files in a world-readable parent.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut key_bytes = ident.signing_key.to_bytes();
    let label = ident.id.label().to_string();

    // M-14 (security review): compute whether the caller is about to
    // produce a plaintext blob, and refuse if a previous save wrote
    // an encrypted blob. The attacker's scenario is: unset the
    // passphrase env var (or remove/corrupt the passphrase source)
    // and wait for the next save — without this gate, the key on
    // disk would silently roll back to plaintext.
    let passphrase = node_passphrase();
    let will_be_plaintext = passphrase.is_none();
    if will_be_plaintext && require_encrypted_keys() {
        return Err(IdentityStoreError::Crypto(format!(
            "refusing to write plaintext node identity at {} — \
             {REQUIRE_ENCRYPTED_KEYS_ENV} is set but {PASSPHRASE_ENV} is empty. \
             Set {PASSPHRASE_ENV} to a non-empty value, or unset \
             {REQUIRE_ENCRYPTED_KEYS_ENV} on dev hosts.",
            path.display()
        )));
    }
    if will_be_plaintext && encrypted_marker_path(path).exists() {
        let allow_downgrade = std::env::var(ALLOW_PLAINTEXT_DOWNGRADE_ENV)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if !allow_downgrade {
            return Err(IdentityStoreError::Crypto(format!(
                "refusing to overwrite encrypted identity at {} with plaintext \
                 ({PASSPHRASE_ENV} is empty but an encrypted-marker is present). \
                 If this is intentional (e.g., rotating to a new passphrase), \
                 set {ALLOW_PLAINTEXT_DOWNGRADE_ENV}=1 to override.",
                path.display()
            )));
        }
        tracing::warn!(
            "plaintext downgrade of encrypted identity at {} permitted by \
             {ALLOW_PLAINTEXT_DOWNGRADE_ENV}",
            path.display()
        );
    }

    // H-9 (security review): wrap the passphrase in `Zeroizing` so it
    // is wiped on drop even on the early-error paths that follow.
    let map = match passphrase {
        Some(pass) => {
            // M-10: write v=3 with parameters embedded in the blob so
            // future parameter bumps do not need yet another schema
            // version. Loads of legacy v=2 blobs are rewrapped to v=3
            // transparently (see `load`).
            let params = KdfParams::V3;
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let mut nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut nonce_bytes);
            let mut key = derive_key(pass.as_bytes(), &salt, params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
            let ct = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), key_bytes.as_ref())
                .map_err(|e| IdentityStoreError::Crypto(e.to_string()))?;
            key.zeroize();
            key_bytes.zeroize();
            vec![
                (
                    CborValue::Text("v".into()),
                    CborValue::Integer(VERSION_ENCRYPTED_V3.into()),
                ),
                (CborValue::Text("label".into()), CborValue::Text(label)),
                (
                    CborValue::Text("salt".into()),
                    CborValue::Bytes(salt.to_vec()),
                ),
                (
                    CborValue::Text("nonce".into()),
                    CborValue::Bytes(nonce_bytes.to_vec()),
                ),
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
        _ => {
            tracing::info!(
                "node identity stored unencrypted at {} ({PASSPHRASE_ENV} unset \
                 — default for unattended service boot; FIDO2 protects the *domain* \
                 key, not per-node identity. Relies on parent dir 0700 root:root)",
                path.display()
            );
            let v = vec![
                (
                    CborValue::Text("v".into()),
                    CborValue::Integer(VERSION_PLAIN.into()),
                ),
                (CborValue::Text("label".into()), CborValue::Text(label)),
                (
                    CborValue::Text("key".into()),
                    CborValue::Bytes(key_bytes.to_vec()),
                ),
            ];
            key_bytes.zeroize();
            v
        }
    };
    let mut buf = Vec::new();
    ciborium::into_writer(&CborValue::Map(map), &mut buf)
        .map_err(|e| IdentityStoreError::Cbor(e.to_string()))?;
    // L-3 (security review): atomic write — tempfile + rename so a
    // crash mid-write can't leave a torn key blob on disk. Set perms
    // before the rename so the final file is never world-readable.
    let parent = path
        .parent()
        .ok_or_else(|| IdentityStoreError::Io("identity path has no parent".into()))?;
    let tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| IdentityStoreError::Io(format!("tempfile: {e}")))?;
    std::fs::write(tmp.path(), &buf)
        .map_err(|e| IdentityStoreError::Io(format!("tempfile write: {e}")))?;
    set_owner_only_permissions(tmp.path());
    tmp.persist(path)
        .map_err(|e| IdentityStoreError::Io(format!("rename: {e}")))?;
    set_owner_only_permissions(path);

    // M-14: drop the sticky marker once we've written an encrypted
    // blob. We intentionally only create the marker on success, and
    // never remove it once present (downgrade is then always explicit).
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
/// - Unix: `chmod 0o600`.
/// - Windows: protected DACL granting only LocalSystem +
///   `BUILTIN\Administrators` (defense-in-depth alongside the data-dir
///   DACL applied by the `CA_RestrictDataDirAcl` MSI custom action;
///   closes [`security-gaps.md`](../../security-gaps.md) Remaining
///   Work #3).
fn set_owner_only_permissions(path: &Path) {
    crate::file_acl::restrict_to_owner(path);
}

/// Read a file without following symlinks (L-2). On Unix uses
/// `O_NOFOLLOW`; on Windows we just call `std::fs::read` because NTFS
/// semantics differ and parent-directory ACLs are the standard
/// hardening mechanism.
fn read_no_follow(path: &Path) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        std::fs::read(path)
    }
}

/// Load an identity from disk.
pub fn load(path: &Path) -> Result<Identity, IdentityStoreError> {
    // L-2 (security review): refuse to follow symlinks on Unix so a
    // local attacker who controls a sibling path can't redirect the
    // read to an attacker-chosen blob. Windows: rely on parent ACL.
    let bytes =
        read_no_follow(path).map_err(|e| IdentityStoreError::Io(crate::config::io_reason(&e)))?;
    let value: CborValue =
        ciborium::from_reader(&bytes[..]).map_err(|e| IdentityStoreError::Cbor(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| IdentityStoreError::Format("not a map".into()))?;

    let mut version: Option<i64> = None;
    let mut label: Option<String> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut nonce: Option<Vec<u8>> = None;
    let mut key_field: Option<Vec<u8>> = None;
    let mut m_cost: Option<u32> = None;
    let mut t_cost: Option<u32> = None;
    let mut p_cost: Option<u32> = None;
    for (k, v) in map.iter() {
        if let Some(name) = k.as_text() {
            match name {
                "v" => version = v.as_integer().and_then(|i| i64::try_from(i).ok()),
                "label" => label = v.as_text().map(|s| s.to_string()),
                "salt" => salt = v.as_bytes().cloned(),
                "nonce" => nonce = v.as_bytes().cloned(),
                "key" => key_field = v.as_bytes().cloned(),
                "m_cost" => {
                    m_cost = v.as_integer().and_then(|i| u32::try_from(i).ok());
                }
                "t_cost" => {
                    t_cost = v.as_integer().and_then(|i| u32::try_from(i).ok());
                }
                "p_cost" => {
                    p_cost = v.as_integer().and_then(|i| u32::try_from(i).ok());
                }
                _ => {}
            }
        }
    }
    let label = label.ok_or_else(|| IdentityStoreError::Format("missing label".into()))?;
    let key_field = key_field.ok_or_else(|| IdentityStoreError::Format("missing key".into()))?;

    let mut rewrap_v2_to_v3 = false;
    let mut raw = match version {
        Some(v) if v == VERSION_PLAIN as i64 => {
            if key_field.len() != 32 {
                return Err(IdentityStoreError::Format("plain key wrong length".into()));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&key_field);
            k
        }
        Some(v) if v == VERSION_ENCRYPTED as i64 || v == VERSION_ENCRYPTED_V3 as i64 => {
            // H-9: passphrase wiped on drop.
            let pass = node_passphrase().ok_or_else(|| {
                IdentityStoreError::Crypto(format!(
                    "it is encrypted, but {PASSPHRASE_ENV} is not set"
                ))
            })?;
            let salt = salt.ok_or_else(|| IdentityStoreError::Format("missing salt".into()))?;
            let nonce = nonce.ok_or_else(|| IdentityStoreError::Format("missing nonce".into()))?;
            // v=2 uses legacy params; v=3 uses the params baked into
            // the blob. If v=3 lacks any of m/t/p, reject as malformed
            // rather than silently falling back.
            let params = if v == VERSION_ENCRYPTED as i64 {
                rewrap_v2_to_v3 = true;
                KdfParams::V2
            } else {
                let m = m_cost
                    .ok_or_else(|| IdentityStoreError::Format("v=3 missing m_cost".into()))?;
                let t = t_cost
                    .ok_or_else(|| IdentityStoreError::Format("v=3 missing t_cost".into()))?;
                let p = p_cost
                    .ok_or_else(|| IdentityStoreError::Format("v=3 missing p_cost".into()))?;
                KdfParams {
                    m_cost_kib: m,
                    t_cost: t,
                    p_cost: p,
                }
            };
            let mut key = derive_key(pass.as_bytes(), &salt, params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
            let mut pt = cipher
                .decrypt(Nonce::from_slice(&nonce), key_field.as_ref())
                .map_err(|_| IdentityStoreError::Crypto(WRONG_PASSPHRASE.into()))?;
            key.zeroize();
            if pt.len() != 32 {
                pt.zeroize();
                return Err(IdentityStoreError::Format(
                    "decrypted key wrong length".into(),
                ));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&pt);
            pt.zeroize();
            k
        }
        other => {
            return Err(IdentityStoreError::Format(format!(
                "unknown version {other:?}"
            )));
        }
    };

    let signing_key = SigningKey::from_bytes(&raw);
    raw.zeroize();
    let ident = Identity::from_signing_key(&label, signing_key);

    // **M-10**: lazy rewrap. When the blob on disk is v=2 and the
    // passphrase is available, re-encrypt as v=3 with the new
    // Argon2id parameters. On failure log and return the identity
    // anyway — we've successfully decrypted, so the caller should
    // proceed; a subsequent save on a writable volume will migrate
    // on its own.
    if rewrap_v2_to_v3 {
        match save(path, &ident) {
            Ok(()) => {
                tracing::info!(
                    path = %path.display(),
                    "node identity file moved to the stronger passphrase protection"
                );
            }
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "could not move the node identity file to the stronger passphrase \
                     protection; the old file stays in use"
                );
            }
        }
    }

    Ok(ident)
}

/// Like [`load`] but decrypts with `pass` instead of reading
/// `DDS_NODE_PASSPHRASE` from the environment.  Used by
/// `rewrap-identity` to load a key encrypted under an *old* passphrase
/// before re-saving it under a new one.  M-10 lazy-rewrap is skipped
/// intentionally — the caller will call [`save`] immediately after,
/// which handles the re-encryption.
pub fn load_with_passphrase(
    path: &Path,
    pass: Option<&str>,
) -> Result<Identity, IdentityStoreError> {
    let bytes =
        read_no_follow(path).map_err(|e| IdentityStoreError::Io(crate::config::io_reason(&e)))?;
    let value: CborValue =
        ciborium::from_reader(&bytes[..]).map_err(|e| IdentityStoreError::Cbor(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| IdentityStoreError::Format("not a map".into()))?;

    let mut version: Option<i64> = None;
    let mut label: Option<String> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut nonce: Option<Vec<u8>> = None;
    let mut key_field: Option<Vec<u8>> = None;
    let mut m_cost: Option<u32> = None;
    let mut t_cost: Option<u32> = None;
    let mut p_cost: Option<u32> = None;
    for (k, v) in map.iter() {
        if let Some(name) = k.as_text() {
            match name {
                "v" => version = v.as_integer().and_then(|i| i64::try_from(i).ok()),
                "label" => label = v.as_text().map(|s| s.to_string()),
                "salt" => salt = v.as_bytes().cloned(),
                "nonce" => nonce = v.as_bytes().cloned(),
                "key" => key_field = v.as_bytes().cloned(),
                "m_cost" => m_cost = v.as_integer().and_then(|i| u32::try_from(i).ok()),
                "t_cost" => t_cost = v.as_integer().and_then(|i| u32::try_from(i).ok()),
                "p_cost" => p_cost = v.as_integer().and_then(|i| u32::try_from(i).ok()),
                _ => {}
            }
        }
    }
    let label = label.ok_or_else(|| IdentityStoreError::Format("missing label".into()))?;
    let key_field = key_field.ok_or_else(|| IdentityStoreError::Format("missing key".into()))?;

    let mut raw = match version {
        Some(v) if v == VERSION_PLAIN as i64 => {
            if key_field.len() != 32 {
                return Err(IdentityStoreError::Format("plain key wrong length".into()));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&key_field);
            k
        }
        Some(v) if v == VERSION_ENCRYPTED as i64 || v == VERSION_ENCRYPTED_V3 as i64 => {
            let pass = Zeroizing::new(
                pass.ok_or_else(|| {
                    IdentityStoreError::Crypto(
                        "it is encrypted, but no passphrase was given. \
                         Set DDS_NODE_PASSPHRASE_OLD to the current passphrase"
                            .into(),
                    )
                })?
                .to_owned(),
            );
            let salt = salt.ok_or_else(|| IdentityStoreError::Format("missing salt".into()))?;
            let nonce = nonce.ok_or_else(|| IdentityStoreError::Format("missing nonce".into()))?;
            let params = if v == VERSION_ENCRYPTED as i64 {
                KdfParams::V2
            } else {
                let m = m_cost
                    .ok_or_else(|| IdentityStoreError::Format("v=3 missing m_cost".into()))?;
                let t = t_cost
                    .ok_or_else(|| IdentityStoreError::Format("v=3 missing t_cost".into()))?;
                let p = p_cost
                    .ok_or_else(|| IdentityStoreError::Format("v=3 missing p_cost".into()))?;
                KdfParams {
                    m_cost_kib: m,
                    t_cost: t,
                    p_cost: p,
                }
            };
            let mut key = derive_key(pass.as_bytes(), &salt, params)?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
            let mut pt = cipher
                .decrypt(Nonce::from_slice(&nonce), key_field.as_ref())
                .map_err(|_| IdentityStoreError::Crypto(WRONG_PASSPHRASE.into()))?;
            key.zeroize();
            if pt.len() != 32 {
                pt.zeroize();
                return Err(IdentityStoreError::Format(
                    "decrypted key wrong length".into(),
                ));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&pt);
            pt.zeroize();
            k
        }
        other => {
            return Err(IdentityStoreError::Format(format!(
                "unknown version {other:?}"
            )));
        }
    };

    let signing_key = SigningKey::from_bytes(&raw);
    raw.zeroize();
    Ok(Identity::from_signing_key(&label, signing_key))
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    p: KdfParams,
) -> Result<[u8; 32], IdentityStoreError> {
    derive_argon2id_key(passphrase, salt, p.m_cost_kib, p.t_cost, p.p_cost)
        .map_err(IdentityStoreError::Crypto)
}

/// **M-3 (pre-prod review 2026-07-24)** — shared Argon2id KDF so every
/// encrypted-at-rest key blob in the node derives its wrapping key the
/// same way.
///
/// `epoch_key_store` was the one secret store still written in
/// plaintext; giving it its own copy of these parameters would have let
/// the two drift. Exposed here rather than duplicated so a future
/// parameter bump is a single edit.
pub(crate) fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], String> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// **M-3** — the v=3 Argon2id parameters, re-exported for other stores
/// that adopt the same encrypted-at-rest envelope. See
/// [`V3_M_COST_KIB`] / [`V3_T_COST`] / [`V3_P_COST`] for the rationale.
pub(crate) const SHARED_KDF_PARAMS: (u32, u32, u32) = (V3_M_COST_KIB, V3_T_COST, V3_P_COST);

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_plain_roundtrip() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
        unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");
        let ident = load_or_create(&path, "node-a").unwrap();
        let urn = ident.id.to_urn();
        let again = load(&path).unwrap();
        assert_eq!(again.id.to_urn(), urn);
    }

    #[test]
    fn test_encrypted_roundtrip() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(PASSPHRASE_ENV, "correct horse battery staple") };
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");
        let ident = load_or_create(&path, "node-b").unwrap();
        let urn = ident.id.to_urn();
        let again = load(&path).unwrap();
        assert_eq!(again.id.to_urn(), urn);

        // Wrong passphrase fails.
        unsafe { std::env::set_var(PASSPHRASE_ENV, "wrong passphrase") };
        let res = load(&path);
        assert!(res.is_err());

        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
        // Now plain-mode load of an encrypted file must error too.
        let res = load(&path);
        assert!(res.is_err());
    }

    #[test]
    fn test_load_or_create_persists_across_calls() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Clear both env vars so a prior test that panicked mid-set can't
        // leave DDS_REQUIRE_ENCRYPTED_KEYS active and cause a spurious failure.
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
        unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");
        let a = load_or_create(&path, "node").unwrap();
        let b = load_or_create(&path, "node").unwrap();
        assert_eq!(a.id.to_urn(), b.id.to_urn());
    }

    /// **M-10 (security review)**: new saves use the v=3 schema
    /// with Argon2id parameters embedded in the blob.
    #[test]
    fn test_m10_save_writes_v3_with_embedded_params() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(PASSPHRASE_ENV, "unit-test-m10") };
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");
        let _ = load_or_create(&path, "node-m10").unwrap();

        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let map = value.as_map().unwrap();
        let mut v: Option<i64> = None;
        let mut m: Option<u32> = None;
        let mut t: Option<u32> = None;
        let mut p: Option<u32> = None;
        for (k, val) in map {
            match k.as_text().unwrap_or("") {
                "v" => v = val.as_integer().and_then(|i| i64::try_from(i).ok()),
                "m_cost" => m = val.as_integer().and_then(|i| u32::try_from(i).ok()),
                "t_cost" => t = val.as_integer().and_then(|i| u32::try_from(i).ok()),
                "p_cost" => p = val.as_integer().and_then(|i| u32::try_from(i).ok()),
                _ => {}
            }
        }
        assert_eq!(v, Some(VERSION_ENCRYPTED_V3 as i64));
        assert_eq!(m, Some(V3_M_COST_KIB));
        assert_eq!(t, Some(V3_T_COST));
        assert_eq!(p, Some(V3_P_COST));
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
    }

    /// **M-10**: a blob saved under v=2 legacy params is
    /// transparently rewrapped to v=3 on the next successful load.
    /// The identity is preserved; only the on-disk KDF parameters
    /// change.
    #[test]
    fn test_m10_lazy_rewrap_v2_to_v3() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let pass = "unit-test-m10-rewrap";
        unsafe { std::env::set_var(PASSPHRASE_ENV, pass) };
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");

        // Hand-craft a v=2 blob for a freshly-generated identity.
        let ident = Identity::generate("legacy", &mut OsRng);
        let urn = ident.id.to_urn();
        let mut key_bytes = ident.signing_key.to_bytes();
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let mut k = derive_key(pass.as_bytes(), &salt, KdfParams::V2).unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), key_bytes.as_ref())
            .unwrap();
        k.zeroize();
        key_bytes.zeroize();
        let map = vec![
            (
                CborValue::Text("v".into()),
                CborValue::Integer((VERSION_ENCRYPTED as i64).into()),
            ),
            (
                CborValue::Text("label".into()),
                CborValue::Text("legacy".into()),
            ),
            (
                CborValue::Text("salt".into()),
                CborValue::Bytes(salt.to_vec()),
            ),
            (
                CborValue::Text("nonce".into()),
                CborValue::Bytes(nonce_bytes.to_vec()),
            ),
            (CborValue::Text("key".into()), CborValue::Bytes(ct)),
        ];
        let mut buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(map), &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();
        // M-14's marker must exist so `save` doesn't refuse (encrypted
        // save will also create it, but simulate the pre-existing
        // state to be safe).
        std::fs::write(encrypted_marker_path(&path), []).unwrap();

        // Load — must succeed AND trigger lazy rewrap.
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.id.to_urn(), urn);

        // On-disk version is now v=3.
        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let map = value.as_map().unwrap();
        let v = map
            .iter()
            .find_map(|(k, val)| (k.as_text()? == "v").then(|| val.as_integer()))
            .flatten()
            .and_then(|i| i64::try_from(i).ok());
        assert_eq!(v, Some(VERSION_ENCRYPTED_V3 as i64));

        // And a fresh load still returns the same identity.
        let again = load(&path).unwrap();
        assert_eq!(again.id.to_urn(), urn);

        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
    }

    /// **M-14 (security review)**: once the identity has been saved
    /// encrypted, a subsequent save with `DDS_NODE_PASSPHRASE` unset
    /// must fail — the sticky marker prevents a silent downgrade
    /// that a local attacker could force by clearing the env var.
    #[test]
    fn test_m14_refuses_plaintext_downgrade() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::set_var(PASSPHRASE_ENV, "correct horse battery staple") };
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");
        let ident = load_or_create(&path, "node-m14").unwrap();
        assert!(encrypted_marker_path(&path).exists());

        // Now clear the passphrase and try to overwrite with plaintext.
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
        let err = save(&path, &ident).expect_err("save must refuse downgrade");
        match err {
            IdentityStoreError::Crypto(msg) => {
                assert!(
                    msg.contains("refusing to overwrite encrypted identity"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected Crypto error, got {other:?}"),
        }

        // Explicit override allows downgrade (dev/testing).
        unsafe {
            std::env::set_var(ALLOW_PLAINTEXT_DOWNGRADE_ENV, "1");
        }
        save(&path, &ident).expect("explicit override must succeed");
        unsafe {
            std::env::remove_var(ALLOW_PLAINTEXT_DOWNGRADE_ENV);
        }
    }

    /// **security-gaps.md remaining work #4** — when
    /// `DDS_REQUIRE_ENCRYPTED_KEYS` is set and `DDS_NODE_PASSPHRASE`
    /// is empty/unset, `save` must refuse to write plaintext on a
    /// fresh path (no marker yet). With a passphrase set, the same
    /// `DDS_REQUIRE_ENCRYPTED_KEYS=1` save proceeds normally.
    #[test]
    fn test_save_refuses_plaintext_when_required_env_set() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
        unsafe { std::env::set_var(REQUIRE_ENCRYPTED_KEYS_ENV, "1") };

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node_key.bin");
        let ident = Identity::generate("require-test", &mut OsRng);
        let err = save(&path, &ident).expect_err("save must refuse plaintext");
        match err {
            IdentityStoreError::Crypto(msg) => {
                assert!(
                    msg.contains("refusing to write plaintext node identity")
                        && msg.contains(REQUIRE_ENCRYPTED_KEYS_ENV),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected Crypto error, got {other:?}"),
        }
        // No file should have been written.
        assert!(!path.exists(), "file must not be created on refusal");

        // With a passphrase set, the same gate is satisfied and save
        // succeeds — the gate fails closed only for the plaintext path.
        unsafe { std::env::set_var(PASSPHRASE_ENV, "require-test-pass") };
        save(&path, &ident).expect("encrypted save must proceed under require-encrypted");
        assert!(path.exists());
        let bytes = std::fs::read(&path).unwrap();
        let value: CborValue = ciborium::from_reader(&bytes[..]).unwrap();
        let map = value.as_map().unwrap();
        let v = map
            .iter()
            .find_map(|(k, val)| (k.as_text()? == "v").then(|| val.as_integer()))
            .flatten()
            .and_then(|i| i64::try_from(i).ok());
        assert_eq!(v, Some(VERSION_ENCRYPTED_V3 as i64));

        unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
        unsafe { std::env::remove_var(PASSPHRASE_ENV) };
    }

    /// `DDS_REQUIRE_ENCRYPTED_KEYS` recognises the documented truthy
    /// vocabulary (`1`, `true`, `yes`, case-insensitive) and treats
    /// everything else (including empty / random text / `0`) as off.
    #[test]
    fn test_require_encrypted_keys_truthy_vocabulary() {
        let _g = PASSPHRASE_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for v in ["1", "true", "TRUE", "True", "yes", "YES"] {
            unsafe { std::env::set_var(REQUIRE_ENCRYPTED_KEYS_ENV, v) };
            assert!(require_encrypted_keys(), "expected truthy: {v:?}");
        }
        for v in ["", "0", "false", "no", "off", "anythingelse"] {
            unsafe { std::env::set_var(REQUIRE_ENCRYPTED_KEYS_ENV, v) };
            assert!(!require_encrypted_keys(), "expected falsy: {v:?}");
        }
        unsafe { std::env::remove_var(REQUIRE_ENCRYPTED_KEYS_ENV) };
        assert!(!require_encrypted_keys(), "unset must be falsy");
    }
}
