//! End-to-end CLI test for `dds-node rewrap-identity`
//! (Admin Guide § "Re-encrypting Node Keys Under a New Passphrase").
//!
//! Verifies the operator round-trip: re-encrypt `node_key.bin` and
//! `p2p_key.bin` with a new passphrase (or write plaintext when no
//! passphrase is set).  The PeerId must be identical after rewrap;
//! backup files must appear by default and be absent with `--no-backup`;
//! and error paths for missing data-dir and missing key files must fail
//! with clear messages.

mod cli_support;

use std::path::Path;
use std::process::Command;

use dds_core::identity::Identity;
use dds_node::{identity_store, p2p_identity};
use libp2p::{PeerId, identity::Keypair};
use rand::rngs::OsRng;

fn dds_node_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_dds-node"))
}

fn run_capture(cmd: &mut Command) -> (bool, String, String) {
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    (out.status.success(), stdout, stderr)
}

/// Writes both node_key.bin and p2p_key.bin into data_dir (plaintext, no
/// passphrase).  Returns the PeerId so tests can verify it is unchanged.
fn create_node_keys(data_dir: &Path) -> PeerId {
    // p2p identity key (libp2p Ed25519)
    let p2p_path = data_dir.join("p2p_key.bin");
    let kp = Keypair::generate_ed25519();
    p2p_identity::save(&p2p_path, &kp).unwrap();

    // node signing identity key
    let node_path = data_dir.join("node_key.bin");
    let ident = Identity::generate("dds-node", &mut OsRng);
    identity_store::save(&node_path, &ident).unwrap();

    PeerId::from(kp.public())
}

// ──────────────────────────────────────────────────────────────────────────
// Error paths
// ──────────────────────────────────────────────────────────────────────────

#[test]
fn rewrap_identity_missing_data_dir_fails() {
    // Create and immediately drop a tempdir so we have a guaranteed-absent path.
    let absent_path = {
        let tmp = tempfile::tempdir().unwrap();
        tmp.path().to_path_buf()
    };
    // tmp was dropped here, so absent_path no longer exists.
    let (ok, _stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        absent_path.to_str().unwrap(),
    ]));
    assert!(!ok, "should fail when data_dir does not exist");
    assert!(
        stderr.contains("does not exist") || stderr.contains("No such"),
        "error must mention missing dir; stderr={stderr}"
    );
}

#[test]
fn rewrap_identity_missing_node_key_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();

    // Only create p2p_key.bin; leave node_key.bin absent.
    let kp = Keypair::generate_ed25519();
    p2p_identity::save(&data_dir.join("p2p_key.bin"), &kp).unwrap();

    let (ok, _stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        data_dir.to_str().unwrap(),
    ]));
    assert!(!ok, "should fail when node_key.bin is absent");
    assert!(
        stderr.contains("key file not found") || stderr.contains("node_key.bin"),
        "error must mention missing key file; stderr={stderr}"
    );
}

#[test]
fn rewrap_identity_missing_p2p_key_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();

    // Only create node_key.bin; leave p2p_key.bin absent.
    let ident = Identity::generate("dds-node", &mut OsRng);
    identity_store::save(&data_dir.join("node_key.bin"), &ident).unwrap();

    let (ok, _stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        data_dir.to_str().unwrap(),
    ]));
    assert!(!ok, "should fail when p2p_key.bin is absent");
    assert!(
        stderr.contains("key file not found") || stderr.contains("p2p_key.bin"),
        "error must mention missing key file; stderr={stderr}"
    );
}

// ──────────────────────────────────────────────────────────────────────────
// Success paths
// ──────────────────────────────────────────────────────────────────────────

#[test]
fn rewrap_identity_plaintext_roundtrip_peer_id_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();

    let original_peer_id = create_node_keys(data_dir);

    // Run rewrap without passphrase — plaintext → plaintext.
    let (ok, stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        data_dir.to_str().unwrap(),
    ]));
    assert!(ok, "rewrap-identity must succeed; stderr={stderr}");
    assert!(
        stdout.contains("rewrap-identity complete"),
        "stdout must confirm completion; got: {stdout}"
    );

    // PeerId must be unchanged — the p2p key bytes are only re-saved, not replaced.
    let reloaded_kp = p2p_identity::load(&data_dir.join("p2p_key.bin")).unwrap();
    let new_peer_id = PeerId::from(reloaded_kp.public());
    assert_eq!(
        new_peer_id, original_peer_id,
        "PeerId must be unchanged after rewrap"
    );

    // node_key.bin must still be loadable.
    identity_store::load(&data_dir.join("node_key.bin"))
        .expect("node_key.bin must be loadable after rewrap");
}

#[test]
fn rewrap_identity_backup_created_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    create_node_keys(data_dir);

    let (ok, _stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        data_dir.to_str().unwrap(),
    ]));
    assert!(ok, "rewrap-identity must succeed; stderr={stderr}");

    assert!(
        data_dir.join("node_key.bin.bak").exists(),
        "node_key.bin.bak must be created by default"
    );
    assert!(
        data_dir.join("p2p_key.bin.bak").exists(),
        "p2p_key.bin.bak must be created by default"
    );
}

#[test]
fn rewrap_identity_no_backup_skips_backup_files() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    create_node_keys(data_dir);

    let (ok, _stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--no-backup",
    ]));
    assert!(
        ok,
        "rewrap-identity --no-backup must succeed; stderr={stderr}"
    );

    assert!(
        !data_dir.join("node_key.bin.bak").exists(),
        "node_key.bin.bak must NOT be created with --no-backup"
    );
    assert!(
        !data_dir.join("p2p_key.bin.bak").exists(),
        "p2p_key.bin.bak must NOT be created with --no-backup"
    );
}

#[test]
fn rewrap_identity_stdout_reports_peer_id_and_encryption_status() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let original_peer_id = create_node_keys(data_dir);

    let (ok, stdout, stderr) = run_capture(dds_node_bin().args([
        "rewrap-identity",
        "--data-dir",
        data_dir.to_str().unwrap(),
    ]));
    assert!(ok, "rewrap-identity must succeed; stderr={stderr}");

    let peer_id_str = original_peer_id.to_string();
    assert!(
        stdout.contains(&peer_id_str),
        "stdout must include the peer_id ({peer_id_str}); got: {stdout}"
    );
    assert!(
        stdout.contains("PLAINTEXT"),
        "stdout must note plaintext status when no passphrase set; got: {stdout}"
    );
}

/// The files that DDS_NODE_PASSPHRASE protects.
const SECRET_FILES: [&str; 4] = [
    "node_key.bin",
    "p2p_key.bin",
    "admission_key.bin",
    "epoch_keys.cbor",
];

/// A joined node with all four secret files, and its API address.
fn full_node(lab: &cli_support::Lab) -> (cli_support::Node, String) {
    use cli_support::*;
    let domain = lab.domain("dom", "acme.test", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    run(&["provision-admission-key", "--data-dir", s(&node.data())]).ok();
    for name in SECRET_FILES {
        assert!(node.data().join(name).exists(), "{name}");
    }
    let config = std::fs::read_to_string(node.config()).unwrap();
    let api = value(&config, "api_addr = ").trim_matches('"').to_string();
    (node, api)
}

fn rewrap(node: &cli_support::Node, old: &str, new: &str) -> cli_support::Ran {
    use cli_support::*;
    run_env(
        &["rewrap-identity", "--data-dir", s(&node.data())],
        &[
            ("DDS_NODE_PASSPHRASE_OLD", old),
            ("DDS_NODE_PASSPHRASE", new),
        ],
    )
}

fn starts(node: &cli_support::Node, api: &str, passphrase: &str) {
    let mut running = cli_support::Running::start(node, &[("DDS_NODE_PASSPHRASE", passphrase)]);
    running.wait_for_api(api);
}

#[test]
fn rewrap_old_to_new_passphrase_node_still_starts() {
    let lab = cli_support::Lab::new();
    let (node, api) = full_node(&lab);
    rewrap(&node, "", "first").ok();
    let out = rewrap(&node, "first", "second").ok().stdout;
    for name in SECRET_FILES {
        assert!(cli_support::value(&out, "files:").contains(name), "{out}");
        assert!(cli_support::value(&out, "backups:").contains(&format!("{name}.bak")));
    }
    assert!(
        out.contains("Delete them once the node has started."),
        "{out}"
    );
    starts(&node, &api, "second");
}

#[test]
fn rewrap_plaintext_to_encrypted_covers_all_secret_files() {
    let lab = cli_support::Lab::new();
    let (node, _) = full_node(&lab);
    let before = SECRET_FILES.map(|f| std::fs::read(node.data().join(f)).unwrap());
    rewrap(&node, "", "new").ok();
    for (name, before) in SECRET_FILES.iter().zip(before) {
        let path = node.data().join(name);
        assert_ne!(std::fs::read(&path).unwrap(), before, "{name}");
        // The secret itself is nowhere in the new file.
        assert_eq!(
            std::fs::read(node.data().join(format!("{name}.bak"))).unwrap(),
            before
        );
    }
    assert!(
        p2p_identity::load_with_passphrase(&node.data().join("admission_key.bin"), None).is_err()
    );
    assert!(
        dds_node::epoch_key_store::EpochKeyStore::load_with_passphrase(
            &node.data().join("epoch_keys.cbor"),
            None
        )
        .is_err()
    );
}

#[test]
fn rewrap_repairs_a_node_where_only_some_files_were_changed() {
    let lab = cli_support::Lab::new();
    let (node, _) = full_node(&lab);
    rewrap(&node, "", "old").ok();
    // What the earlier version left behind: two files with the new
    // passphrase, two with the old one.
    let keep: Vec<_> = ["admission_key.bin", "epoch_keys.cbor"]
        .map(|f| {
            (
                node.data().join(f),
                std::fs::read(node.data().join(f)).unwrap(),
            )
        })
        .into();
    rewrap(&node, "old", "new").ok();
    for (path, bytes) in keep {
        std::fs::write(path, bytes).unwrap();
    }
    rewrap(&node, "old", "new").ok();
    for (name, open) in [
        ("p2p_key.bin", open_p2p as fn(&Path) -> bool),
        ("admission_key.bin", open_p2p),
        ("epoch_keys.cbor", open_epoch_keys),
    ] {
        assert!(open(&node.data().join(name)), "{name}");
    }
}

fn open_p2p(path: &Path) -> bool {
    p2p_identity::load_with_passphrase(path, Some("new")).is_ok()
}

fn open_epoch_keys(path: &Path) -> bool {
    dds_node::epoch_key_store::EpochKeyStore::load_with_passphrase(path, Some("new")).is_ok()
}

#[test]
fn rewrap_with_a_wrong_old_passphrase_changes_nothing() {
    let lab = cli_support::Lab::new();
    let (node, _) = full_node(&lab);
    rewrap(&node, "", "old").ok();
    let content = || SECRET_FILES.map(|f| std::fs::read(node.data().join(f)).unwrap());
    let before = content();
    let error = rewrap(&node, "mistyped", "new").error(1);
    assert_eq!(
        error,
        format!(
            "Wrong passphrase, or {} is damaged. Nothing was changed. \
             If the current passphrase is another one, set DDS_NODE_PASSPHRASE_OLD to it.",
            node.data().join("node_key.bin").display()
        )
    );
    assert_eq!(content(), before);
}
