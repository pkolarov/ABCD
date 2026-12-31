//! Admin FIDO2 credential store — `${DDS_ROOT}/admin-fido2-credentials.toml`.
//!
//! No prior art for this exists anywhere in the repo (Windows included —
//! `DdsEnrollUser.exe` stores a single credential_id in the registry). This
//! store is keyed by `label` specifically so a shared bootstrap box with
//! more than one admin doesn't silently clobber one admin's credential_id
//! with another's: `admin-setup` refuses to overwrite an existing label
//! without `--force`, and `vouch`/`revoke-vouch` require an explicit
//! `--label` whenever the store holds more than one entry rather than
//! guessing which admin is running the ceremony.
//!
//! Written with the same tempfile-then-atomic-rename-then-owner-only-perms
//! idiom `dds-node/src/domain_store.rs`'s `atomic_write_owner_only` uses —
//! duplicated here (not depended on) so this crate never links `dds-node`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCredential {
    pub label: String,
    pub credential_id: String,
    pub created_at: u64,
    /// The admin identity URN `admin-setup` minted for this credential.
    ///
    /// Recorded so a wizard can answer "is the admin on this machine
    /// trusted by the domain yet?" without the operator keeping the URN
    /// in a terminal scrollback: the on-disk signing key is named by
    /// `SHA256(urn)` and so can't be reversed, and an untrusted admin
    /// doesn't appear in `/v1/admin/roots` to be discovered from there.
    ///
    /// `#[serde(default)]` because stores written before this field
    /// existed have no value for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urn: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CredentialStore {
    #[serde(default, rename = "admin")]
    pub admins: Vec<AdminCredential>,
}

/// OS-appropriate default path. This tool only targets macOS/Linux
/// (Windows keeps `DdsEnrollUser.exe`); other targets fall back to a
/// path under the current directory so `--credential-store` becomes
/// mandatory rather than silently writing somewhere unexpected.
pub fn default_store_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/DDS/admin-fido2-credentials.toml")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/var/lib/dds/admin-fido2-credentials.toml")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        PathBuf::from("./admin-fido2-credentials.toml")
    }
}

pub fn load(path: &Path) -> Result<CredentialStore, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CredentialStore::default());
        }
        Err(e) => return Err(file_error("read", path, &e)),
    };
    toml::from_str(&raw).map_err(|e| {
        format!(
            "The list of admins on this machine ({}) is damaged: {}",
            path.display(),
            e.message()
        )
    })
}

fn file_error(what: &str, path: &Path, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "You do not have permission to {what} the list of admins on this machine ({}). Run \
             the command again with sudo.",
            path.display()
        )
    } else {
        format!(
            "Cannot {what} the list of admins on this machine ({}): {e}",
            path.display()
        )
    }
}

/// Make sure `save` will work. The first admin of a domain can be created
/// only once, so this is checked before the node is asked.
pub fn check_writable(path: &Path) -> Result<(), String> {
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)
        .and_then(|_| tempfile::NamedTempFile::new_in(parent))
        .map(|_| ())
        .map_err(|e| file_error("write", path, &e))
}

/// Atomic write: tempfile in the same parent dir, owner-only permissions
/// applied before the rename so the final file is never observably
/// world-readable, then `persist` (POSIX rename). Root-owned 0600 for
/// consistency with sibling files (`domain_key.bin`, `admission.cbor`)
/// even though the content itself (a public credential_id) isn't secret.
fn atomic_write_owner_only(path: &Path, buf: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "path has no parent".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
    let tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("tempfile in {}: {e}", parent.display()))?;
    std::fs::write(tmp.path(), buf).map_err(|e| format!("tempfile write: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600));
    }
    tmp.persist(path)
        .map_err(|e| format!("rename to {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn save(path: &Path, store: &CredentialStore) -> Result<(), String> {
    let header = "# Written by dds-fido2-cli only. Do not hand-edit or parse from shell —\n\
                  # use `dds-fido2 list-admins` / pass --label instead.\n";
    let body = toml::to_string_pretty(store).map_err(|e| format!("serialize: {e}"))?;
    atomic_write_owner_only(path, format!("{header}{body}").as_bytes())
}

/// Refuse a name that is taken, unless `force` is set — this is the concrete
/// guard against one admin's re-enrollment silently clobbering another's
/// stored credential_id on a shared box.
pub fn check_label(store: &CredentialStore, label: &str, force: bool) -> Result<(), String> {
    if !force && store.admins.iter().any(|a| a.label == label) {
        return Err(format!(
            "An admin named '{label}' is already saved on this machine. Choose another name with \
             --label, or add --force to replace it."
        ));
    }
    Ok(())
}

/// Insert a new admin credential under `label`, see [`check_label`].
pub fn add(
    store: &mut CredentialStore,
    credential: AdminCredential,
    force: bool,
) -> Result<(), String> {
    check_label(store, &credential.label, force)?;
    store.admins.retain(|a| a.label != credential.label);
    store.admins.push(credential);
    Ok(())
}

/// Resolve which admin credential a `vouch`/`revoke-vouch` ceremony
/// should use. Exactly one entry in the store is used unconditionally;
/// more than one requires an explicit `--label` rather than guessing —
/// this is the fix for the multi-admin collision risk a flat single-value
/// store would have.
pub fn resolve<'a>(
    store: &'a CredentialStore,
    requested_label: Option<&str>,
) -> Result<&'a AdminCredential, String> {
    let known: Vec<&str> = store.admins.iter().map(|a| a.label.as_str()).collect();
    match (&store.admins[..], requested_label) {
        ([], _) => Err(
            "This machine has no admin key yet. Run `sudo dds-user` and choose \"Make THIS \
             machine able to approve things\"."
                .to_string(),
        ),
        (admins, Some(label)) => admins.iter().find(|a| a.label == label).ok_or_else(|| {
            format!(
                "No admin named '{label}' is saved on this machine. Saved here: {}.",
                known.join(", ")
            )
        }),
        ([only], None) => Ok(only),
        (_, None) => Err(format!(
            "More than one admin is saved on this machine: {}. Say which one you are, for \
             example: --label {}",
            known.join(", "),
            known[0]
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin(label: &str) -> AdminCredential {
        AdminCredential {
            label: label.to_string(),
            credential_id: format!("id-of-{label}"),
            created_at: 1,
            urn: Some(format!("urn:vouchsafe:{label}.x")),
        }
    }

    fn store(labels: &[&str]) -> CredentialStore {
        CredentialStore {
            admins: labels.iter().map(|l| admin(l)).collect(),
        }
    }

    #[test]
    fn a_taken_name_is_refused_unless_forced() {
        let mut s = store(&["ann"]);
        let err = add(&mut s, admin("ann"), false).unwrap_err();
        assert!(err.contains("'ann' is already saved"), "{err}");
        assert!(err.contains("--label") && err.contains("--force"), "{err}");
        let mut new = admin("ann");
        new.credential_id = "new".into();
        add(&mut s, new, true).unwrap();
        assert_eq!(s.admins.len(), 1);
        assert_eq!(s.admins[0].credential_id, "new");
        add(&mut s, admin("jane"), false).unwrap();
        assert_eq!(s.admins.len(), 2);
    }

    #[test]
    fn the_admin_is_chosen_or_asked_for_never_guessed() {
        let none = resolve(&store(&[]), None).unwrap_err();
        assert!(none.contains("Make THIS machine able to approve"), "{none}");
        assert_eq!(resolve(&store(&["ann"]), None).unwrap().label, "ann");
        let two = store(&["ann", "jane"]);
        let err = resolve(&two, None).unwrap_err();
        assert!(
            err.contains("ann, jane") && err.contains("--label ann"),
            "{err}"
        );
        assert_eq!(resolve(&two, Some("jane")).unwrap().label, "jane");
        let err = resolve(&two, Some("bob")).unwrap_err();
        assert!(err.contains("'bob'") && err.contains("ann, jane"), "{err}");
    }

    #[test]
    fn a_saved_store_is_read_back_and_damage_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/admins.toml");
        assert!(load(&path).unwrap().admins.is_empty());
        check_writable(&path).unwrap();
        save(&path, &store(&["ann"])).unwrap();
        assert_eq!(load(&path).unwrap().admins[0].label, "ann");
        std::fs::write(&path, "[[admin").unwrap();
        assert!(load(&path).unwrap_err().contains("is damaged"));
    }

    /// Without sudo the store is unreadable; that is not "no admins".
    #[cfg(unix)]
    #[test]
    fn an_unreadable_store_asks_for_sudo() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admins.toml");
        save(&path, &store(&["ann"])).unwrap();
        let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        let (read, write) = (load(&path), check_writable(&path));
        mode(0o700).unwrap();
        if read.is_ok() {
            return; // Root may read everything.
        }
        for err in [read.err(), write.err()] {
            assert!(err.unwrap().contains("again with sudo"));
        }
    }
}
