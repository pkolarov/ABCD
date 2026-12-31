//! The part of `dds-node uninstall-cleanup` that deletes the data
//! directory, without destroying the domain signing key.
//!
//! The Windows uninstaller first runs `Backup-DdsDomainKey.ps1`. Where
//! PowerShell is blocked, or that script fails, nothing has been saved when
//! the cleanup starts, and without the key no PC can ever be added to the
//! domain or revoked from it again. So the cleanup looks for itself. Both
//! use the same kind of folder, and one copy is enough for both.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rand::Rng;
use zeroize::Zeroizing;

use crate::config::io_reason;

/// Delete the data directory. A domain signing key in it is first copied to
/// a folder next to it; when that cannot be done, everything stays.
pub fn remove_data_root(data_root: &Path) {
    if !data_root.exists() {
        return;
    }
    match save_domain_key(data_root) {
        Ok(None) => {}
        Ok(Some(folder)) => println!("  The domain signing key is kept in {}", folder.display()),
        Err(e) => {
            println!("  WARNING: the domain signing key could not be saved: {e}");
            println!(
                "  {} was not removed. Move node-data\\domain_key.bin to a safe place, \
                 then delete the folder.",
                data_root.display()
            );
            return;
        }
    }
    match std::fs::remove_dir_all(data_root) {
        Ok(()) => println!("  Removed {}", data_root.display()),
        Err(e) => println!(
            "  WARNING: failed to remove {}: {}",
            data_root.display(),
            io_reason(&e)
        ),
    }
}

/// Returns the folder that holds a proven copy of the domain signing key, or
/// `None` when this PC has no such key.
fn save_domain_key(data_root: &Path) -> Result<Option<PathBuf>, String> {
    let node_data = data_root.join("node-data");
    let read = |name: &str| match std::fs::read(node_data.join(name)) {
        Ok(content) => Ok(Some(Zeroizing::new(content))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {name}: {}", io_reason(&e))),
    };
    // Until the copies have been looked at, nobody else can open the
    // original (on Windows): a folder that leads back to it, put in place
    // between two of the checks below, cannot pass for a copy.
    let mut only_here = std::fs::OpenOptions::new();
    only_here.read(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut only_here, 0);
    let unreadable = |e| format!("cannot read domain_key.bin: {}", io_reason(&e));
    let mut original = match only_here.open(node_data.join("domain_key.bin")) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(e)),
    };
    let mut key = Zeroizing::new(Vec::new());
    original.read_to_end(&mut key).map_err(unreadable)?;
    let domain = read("domain.toml")?;
    let beside = data_root.parent().ok_or("there is no place next to it")?;
    let prefix = format!("DDS-domain-key-{}-", folder_name(domain.as_deref()));

    // Only a real folder counts. Every user may create a junction here that
    // leads back to the original, which is about to be deleted.
    let is_copy = |folder: &std::fs::DirEntry| {
        let file = folder.path().join("domain_key.bin");
        folder.file_name().to_string_lossy().starts_with(&prefix)
            && folder.file_type().is_ok_and(|t| t.is_dir())
            && std::fs::symlink_metadata(&file).is_ok_and(|m| m.is_file())
            && std::fs::read(&file).is_ok_and(|c| Zeroizing::new(c) == key)
    };
    if let Some(folder) = std::fs::read_dir(beside)
        .into_iter()
        .flatten()
        .flatten()
        .find(is_copy)
    {
        return Ok(Some(folder.path()));
    }
    drop(original);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let folder = beside.join(format!(
        "{prefix}{}-{:02}{:02}{:02}-{}",
        crate::domain_store::utc_date(now).replace('-', ""),
        now / 3600 % 24,
        now / 60 % 60,
        now % 60,
        rand::thread_rng().gen_range(0..10_000)
    ));
    let failed =
        |e: std::io::Error| format!("cannot write to {}: {}", folder.display(), io_reason(&e));
    crate::file_acl::create_private_dir(&folder).map_err(failed)?;
    for (name, content) in [("domain_key.bin", Some(key)), ("domain.toml", domain)] {
        let Some(content) = content else { continue };
        let copy = folder.join(name);
        let mut file = std::fs::File::create_new(&copy).map_err(failed)?;
        file.write_all(&content).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        if Zeroizing::new(std::fs::read(&copy).map_err(failed)?) != content {
            return Err(format!("the copy {} is damaged", copy.display()));
        }
    }
    Ok(Some(folder))
}

/// The domain name as part of a folder name, the way `Backup-DomainKey` in
/// `DdsSetup.Logic.ps1` writes it.
fn folder_name(domain_toml: Option<&Vec<u8>>) -> String {
    domain_toml
        .and_then(|t| toml::from_str::<toml::Table>(std::str::from_utf8(t).ok()?).ok())
        .and_then(|t| Some(t.get("name")?.as_str()?.to_string()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "domain".into())
        .chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | '-' => c,
            _ => '_',
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `<tmp>/DDS/node-data` as on a PC, with a domain key when asked for.
    fn pc(with_key: bool) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("DDS");
        std::fs::create_dir_all(root.join("node-data")).unwrap();
        std::fs::write(root.join("node-data/p2p_key.bin"), b"node").unwrap();
        std::fs::write(root.join("node-data/domain.toml"), "name = \"acme corp\"").unwrap();
        if with_key {
            std::fs::write(root.join("node-data/domain_key.bin"), b"signing key").unwrap();
        }
        (tmp, root)
    }

    /// Real folders with a saved key; a link to one does not count.
    fn saved(tmp: &tempfile::TempDir) -> Vec<PathBuf> {
        std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name() != "DDS" && e.file_type().unwrap().is_dir())
            .map(|e| e.path())
            .collect()
    }

    #[test]
    fn the_domain_key_survives_an_uninstall_without_a_backup() {
        let (tmp, root) = pc(true);
        remove_data_root(&root);
        assert!(!root.exists());
        let folders = saved(&tmp);
        assert_eq!(folders.len(), 1, "{folders:?}");
        let name = folders[0].file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("DDS-domain-key-acme_corp-2"), "{name}");
        let content = |f: &str| std::fs::read(folders[0].join(f)).unwrap();
        assert_eq!(content("domain_key.bin"), b"signing key");
        assert_eq!(content("domain.toml"), b"name = \"acme corp\"");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&folders[0]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn the_copy_made_by_the_installer_script_is_enough() {
        let (tmp, root) = pc(true);
        let folder = tmp
            .path()
            .join("DDS-domain-key-acme_corp-20260102-030405-17");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("domain_key.bin"), b"signing key").unwrap();
        remove_data_root(&root);
        assert!(!root.exists());
        assert_eq!(saved(&tmp), [folder]);
    }

    #[test]
    fn the_copy_of_another_key_is_not_a_backup() {
        let (tmp, root) = pc(true);
        let folder = tmp
            .path()
            .join("DDS-domain-key-acme_corp-20260102-030405-17");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("domain_key.bin"), b"an older key").unwrap();
        remove_data_root(&root);
        assert_eq!(saved(&tmp).len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_original_is_not_a_backup() {
        let (tmp, root) = pc(true);
        let link = tmp.path().join("DDS-domain-key-acme_corp-1");
        std::os::unix::fs::symlink(root.join("node-data"), link).unwrap();
        remove_data_root(&root);
        assert!(!root.exists());
        let folders = saved(&tmp);
        assert_eq!(folders.len(), 1, "{folders:?}");
        assert_eq!(
            std::fs::read(folders[0].join("domain_key.bin")).unwrap(),
            b"signing key"
        );
    }

    /// A second name in a real folder passes every check but the one that
    /// nobody else can open the original meanwhile.
    #[cfg(windows)]
    #[test]
    fn another_way_to_the_original_is_not_a_backup() {
        let (tmp, root) = pc(true);
        let folder = tmp.path().join("DDS-domain-key-acme_corp-1");
        std::fs::create_dir(&folder).unwrap();
        std::fs::hard_link(
            root.join("node-data/domain_key.bin"),
            folder.join("domain_key.bin"),
        )
        .unwrap();
        remove_data_root(&root);
        assert!(!root.exists());
        assert_eq!(saved(&tmp).len(), 2, "a copy of its own was made");
    }

    #[test]
    fn nothing_is_deleted_when_the_key_cannot_be_saved() {
        let (tmp, root) = pc(false);
        // Reading this fails for every account, also for root.
        std::fs::create_dir(root.join("node-data/domain_key.bin")).unwrap();
        remove_data_root(&root);
        assert!(root.join("node-data/domain_key.bin").exists());
        assert!(root.join("node-data/p2p_key.bin").exists());
        assert!(saved(&tmp).is_empty());
    }

    #[test]
    fn a_pc_without_a_domain_key_leaves_nothing_behind() {
        let (tmp, root) = pc(false);
        remove_data_root(&root);
        assert!(!root.exists());
        assert!(saved(&tmp).is_empty());
        // And again, with nothing there.
        remove_data_root(&root);
    }
}
