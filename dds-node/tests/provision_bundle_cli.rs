//! CLI integration tests for `dds-node create-provision-bundle` and
//! `dds-node provision`.
//!
//! These two commands implement the air-gapped deployment workflow: an
//! admin creates a bundle on the anchor node and carries it (USB/QR) to
//! each worker node to bootstrap without network access.
//!
//! Covers:
//!  - create-provision-bundle: creates a .dds bundle file from a domain dir
//!  - create-provision-bundle: stdout reports "Bundle integrity fingerprint:"
//!  - create-provision-bundle: --legacy domain creates a bundle (v3 wire format)
//!  - create-provision-bundle: --dir is required
//!  - create-provision-bundle: --org is required
//!  - create-provision-bundle: fails when domain dir has no domain.toml
//!  - create-provision-bundle: --config seeds bootstrap_admin_urn into the bundle
//!  - provision: happy path writes expected files and prints domain + peer_id
//!  - provision: refuses double-provision on the same data_dir
//!  - provision: requires a positional bundle path
//!  - provision: fails with a meaningful error on a nonexistent bundle

mod cli_support;

use std::path::Path;
use std::process::{Command, Stdio};

fn dds_node_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_dds-node"))
}

fn run_capture(cmd: &mut Command) -> (bool, String, String) {
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    (out.status.success(), stdout, stderr)
}

/// Create a plain (no passphrase) legacy domain in `dir`.
/// Legacy (`--legacy`) is used so all bundle round-trip tests stay
/// deterministic — the passphrase env is always empty, and there is no
/// FIDO2 hardware prompt to worry about.  The hybrid path is exercised
/// by the `create-provision-bundle` hybrid test below.
fn init_legacy_domain(dir: &Path, name: &str) {
    let status = dds_node_bin()
        .env("DDS_DOMAIN_PASSPHRASE", "")
        .args([
            "init-domain",
            "--name",
            name,
            "--dir",
            dir.to_str().unwrap(),
            "--legacy",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "init-domain --legacy should succeed");
}

/// Create a plain hybrid domain in `dir`.
fn init_hybrid_domain(dir: &Path, name: &str) {
    let status = dds_node_bin()
        .env("DDS_DOMAIN_PASSPHRASE", "")
        .args([
            "init-domain",
            "--name",
            name,
            "--dir",
            dir.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "init-domain should succeed");
}

// ================================================================
// create-provision-bundle tests
// ================================================================

#[test]
fn create_provision_bundle_creates_file() {
    let tmp = tempfile::tempdir().unwrap();
    let domain_dir = tmp.path().join("domain");
    std::fs::create_dir_all(&domain_dir).unwrap();
    init_legacy_domain(&domain_dir, "bundle-test.local");

    let bundle_path = tmp.path().join("out.dds");

    let status = dds_node_bin()
        .env("DDS_DOMAIN_PASSPHRASE", "")
        .args([
            "create-provision-bundle",
            "--dir",
            domain_dir.to_str().unwrap(),
            "--org",
            "test-org",
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "create-provision-bundle should succeed");
    assert!(bundle_path.exists(), "bundle file should be created");
    assert!(
        std::fs::metadata(&bundle_path).unwrap().len() > 0,
        "bundle file must not be empty"
    );
}

#[test]
fn create_provision_bundle_stdout_includes_fingerprint() {
    let tmp = tempfile::tempdir().unwrap();
    let domain_dir = tmp.path().join("domain");
    std::fs::create_dir_all(&domain_dir).unwrap();
    init_legacy_domain(&domain_dir, "fp-test.local");

    let bundle_path = tmp.path().join("fp.dds");

    let (ok, stdout, stderr) = run_capture(dds_node_bin().env("DDS_DOMAIN_PASSPHRASE", "").args([
        "create-provision-bundle",
        "--dir",
        domain_dir.to_str().unwrap(),
        "--org",
        "test-org",
        "--out",
        bundle_path.to_str().unwrap(),
    ]));
    assert!(
        ok,
        "create-provision-bundle should succeed; stderr={stderr}"
    );
    assert!(
        stdout.contains("Bundle integrity fingerprint:"),
        "stdout must report fingerprint; got: {stdout}"
    );
    assert!(
        stdout.contains("Confirm this fingerprint"),
        "stdout must include confirmation reminder; got: {stdout}"
    );
}

#[test]
fn create_provision_bundle_hybrid_domain_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let domain_dir = tmp.path().join("domain");
    std::fs::create_dir_all(&domain_dir).unwrap();
    init_hybrid_domain(&domain_dir, "hybrid-bundle.local");

    let bundle_path = tmp.path().join("hybrid.dds");

    let (ok, _stdout, stderr) =
        run_capture(dds_node_bin().env("DDS_DOMAIN_PASSPHRASE", "").args([
            "create-provision-bundle",
            "--dir",
            domain_dir.to_str().unwrap(),
            "--org",
            "hybrid-org",
            "--out",
            bundle_path.to_str().unwrap(),
        ]));
    assert!(
        ok,
        "create-provision-bundle on hybrid domain should succeed; stderr={stderr}"
    );
    assert!(bundle_path.exists(), "hybrid bundle file should exist");
}

#[test]
fn create_provision_bundle_requires_dir_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = tmp.path().join("out.dds");

    let (ok, _stdout, stderr) =
        run_capture(dds_node_bin().env("DDS_DOMAIN_PASSPHRASE", "").args([
            "create-provision-bundle",
            "--org",
            "test-org",
            "--out",
            bundle_path.to_str().unwrap(),
        ]));
    assert!(!ok, "missing --dir must fail");
    assert!(
        stderr.contains("--dir"),
        "error must mention --dir; got: {stderr}"
    );
}

#[test]
fn create_provision_bundle_requires_org_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let domain_dir = tmp.path().join("domain");
    std::fs::create_dir_all(&domain_dir).unwrap();
    init_legacy_domain(&domain_dir, "org-test.local");

    let bundle_path = tmp.path().join("out.dds");

    let (ok, _stdout, stderr) =
        run_capture(dds_node_bin().env("DDS_DOMAIN_PASSPHRASE", "").args([
            "create-provision-bundle",
            "--dir",
            domain_dir.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ]));
    assert!(!ok, "missing --org must fail");
    assert!(
        stderr.contains("--org"),
        "error must mention --org; got: {stderr}"
    );
}

#[test]
fn create_provision_bundle_fails_on_missing_domain_toml() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let bundle_path = tmp.path().join("out.dds");

    let (ok, _stdout, _stderr) =
        run_capture(dds_node_bin().env("DDS_DOMAIN_PASSPHRASE", "").args([
            "create-provision-bundle",
            "--dir",
            empty_dir.to_str().unwrap(),
            "--org",
            "test-org",
            "--out",
            bundle_path.to_str().unwrap(),
        ]));
    assert!(
        !ok,
        "create-provision-bundle must fail when domain.toml is absent"
    );
    assert!(
        !bundle_path.exists(),
        "bundle file must not be created when domain.toml is absent"
    );
}

#[test]
fn create_provision_bundle_config_seeds_bootstrap_admin_urn() {
    // **C-4 / FIX 2** — `--config <node.toml>` seeds the bundle's
    // bootstrap_admin_urn by reading it back out of the node's own config
    // (exactly what `admin_setup` persists), so the DdsConsole reseed step
    // can re-seal the bundle without the operator ever handling the URN.
    // This mirrors the precise CLI the console now runs:
    //   create-provision-bundle --dir <d> --org test-org --out b.dds --config <node.toml>
    // A legacy empty-passphrase domain keeps it deterministic (no FIDO2).
    let tmp = tempfile::tempdir().unwrap();
    let domain_dir = tmp.path().join("domain");
    std::fs::create_dir_all(&domain_dir).unwrap();
    init_legacy_domain(&domain_dir, "seed-cfg.local");

    // node.toml as admin_setup leaves it: a parseable [domain] section plus
    // the bootstrap_admin_urn the ceremony persisted. (The bundle's domain
    // itself comes from domain_dir/domain.toml; this [domain] only needs to
    // satisfy NodeConfig parsing — bootstrap_admin_urn is the field read.)
    const ADMIN_URN: &str = "urn:vouchsafe:seed-cfg-admin.deadbeef";
    let node_toml = tmp.path().join("node.toml");
    std::fs::write(
        &node_toml,
        format!(
            "org_hash = \"test-org\"\n\
             bootstrap_admin_urn = \"{ADMIN_URN}\"\n\
             \n\
             [domain]\n\
             name = \"seed-cfg.local\"\n\
             id = \"dds-dom:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\
             pubkey = \"0000000000000000000000000000000000000000000000000000000000000000\"\n"
        ),
    )
    .unwrap();

    let bundle_path = tmp.path().join("b.dds");
    let (ok, stdout, stderr) = run_capture(dds_node_bin().env("DDS_DOMAIN_PASSPHRASE", "").args([
        "create-provision-bundle",
        "--dir",
        domain_dir.to_str().unwrap(),
        "--org",
        "test-org",
        "--out",
        bundle_path.to_str().unwrap(),
        "--config",
        node_toml.to_str().unwrap(),
    ]));
    assert!(
        ok,
        "create-provision-bundle --config should succeed; stderr={stderr}"
    );

    // create_bundle echoes the resolved seed at creation time.
    assert!(
        stdout.contains(&format!("Bootstrap admin seed: {ADMIN_URN}")),
        "stdout must report the seed resolved from --config; got: {stdout}"
    );

    // Authoritative check: load the sealed bundle back and assert the
    // embedded URN matches what --config supplied.
    let bundle = dds_node::provision::load_bundle(&bundle_path).expect("sealed bundle must load");
    assert_eq!(
        bundle.bootstrap_admin_urn.as_deref(),
        Some(ADMIN_URN),
        "the bundle must embed the bootstrap_admin_urn read back from --config"
    );
}

// ================================================================
// provision tests
// ================================================================

/// Helper: create a domain, build a bundle, return the bundle path.
fn make_bundle(tmp_root: &Path, domain_name: &str) -> std::path::PathBuf {
    let domain_dir = tmp_root.join("domain");
    std::fs::create_dir_all(&domain_dir).unwrap();
    init_legacy_domain(&domain_dir, domain_name);

    let bundle_path = tmp_root.join("node.dds");
    let status = dds_node_bin()
        .env("DDS_DOMAIN_PASSPHRASE", "")
        .args([
            "create-provision-bundle",
            "--dir",
            domain_dir.to_str().unwrap(),
            "--org",
            "test-org",
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        status.success(),
        "create-provision-bundle must succeed in make_bundle helper"
    );
    bundle_path
}

#[test]
fn provision_creates_expected_files() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = make_bundle(tmp.path(), "prov-test.local");

    let data_dir = tmp.path().join("node-data");

    let (ok, _stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                bundle_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(ok, "provision should succeed; stderr={stderr}");

    // Critical files that provision must create.
    for fname in [
        "admission.cbor",
        "domain.toml",
        "p2p_key.bin",
        "node_key.bin",
    ] {
        assert!(
            data_dir.join(fname).exists(),
            "provision must create {fname}; stderr={stderr}"
        );
    }
    // The domain key must NEVER be written to the data dir.
    assert!(
        !data_dir.join("domain_key.bin").exists(),
        "provision must not write domain_key.bin to the data dir (security invariant)"
    );
}

#[test]
fn provision_stdout_reports_domain_and_peer_id() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = make_bundle(tmp.path(), "prov-stdout.local");

    let data_dir = tmp.path().join("node-data");

    let (ok, stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                bundle_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(ok, "provision should succeed; stderr={stderr}");
    assert!(
        stdout.contains("Node Provisioned"),
        "stdout must include 'Node Provisioned' banner; got: {stdout}"
    );
    assert!(
        stdout.contains("prov-stdout.local"),
        "stdout must include domain name; got: {stdout}"
    );
    assert!(
        stdout.contains("Peer ID:"),
        "stdout must include 'Peer ID:' line; got: {stdout}"
    );
}

#[test]
fn provision_stdout_peer_id_has_expected_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = make_bundle(tmp.path(), "prov-peerid.local");

    let data_dir = tmp.path().join("node-data");

    let (ok, stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                bundle_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(ok, "provision should succeed; stderr={stderr}");
    assert!(
        stdout.contains("12D3KooW"),
        "Peer ID must have libp2p Ed25519 PeerId prefix '12D3KooW'; got: {stdout}"
    );
}

#[test]
fn provision_writes_dds_toml_config() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = make_bundle(tmp.path(), "prov-config.local");

    let data_dir = tmp.path().join("node-data");

    let (ok, _stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                bundle_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(ok, "provision should succeed; stderr={stderr}");

    // A sibling dds.toml config must be created next to the data dir.
    // The exact path is data_dir.parent() / "dds.toml" on Unix.
    let config_path = data_dir.parent().unwrap().join("dds.toml");
    assert!(
        config_path.exists(),
        "dds.toml config must be created alongside the data dir; stderr={stderr}"
    );
    let config_text = std::fs::read_to_string(&config_path).unwrap();
    assert!(
        config_text.contains("prov-config.local"),
        "dds.toml must contain the domain name; got: {config_text}"
    );
}

#[test]
fn provision_refuses_double_provision() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = make_bundle(tmp.path(), "prov-double.local");

    let data_dir = tmp.path().join("node-data");

    // First provision must succeed.
    let (ok, _stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                bundle_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(ok, "first provision should succeed; stderr={stderr}");

    // Second provision on the same data dir must be rejected.
    let (ok2, _stdout2, stderr2) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                bundle_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(!ok2, "second provision on the same dir must fail");
    let combined = format!("{_stdout2}{stderr2}");
    assert!(
        combined.to_lowercase().contains("already"),
        "error must mention 'already' (already provisioned); got: {combined}"
    );
}

#[test]
fn provision_requires_bundle_path() {
    let (ok, _stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .args(["provision"]),
    );
    assert!(!ok, "provision without bundle path must fail");
    assert!(
        !stderr.is_empty(),
        "error message must be non-empty; got empty stderr"
    );
}

#[test]
fn provision_fails_with_nonexistent_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_bundle = tmp.path().join("does-not-exist.dds");
    let data_dir = tmp.path().join("node-data");

    let (ok, _stdout, stderr) = run_capture(
        dds_node_bin()
            .env("DDS_DOMAIN_PASSPHRASE", "")
            .env_remove("DDS_NODE_PASSPHRASE")
            .args([
                "provision",
                missing_bundle.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--no-start",
            ]),
    );
    assert!(!ok, "provision with nonexistent bundle must fail");
    assert!(
        !stderr.is_empty(),
        "error message must be non-empty; got empty stderr"
    );
}

// ================================================================
// What an operator reads and types
// ================================================================

use cli_support::{Lab, Ran, run, run_env, s, value};

/// `provision --no-start` into `<lab>/n1/node`.
fn provision(lab: &Lab, bundle: &Path, more: &[&str], env: &[(&str, &str)]) -> Ran {
    let data = lab.path("n1").join("node");
    let mut args = vec!["provision", s(bundle), "--no-start", "--data-dir", s(&data)];
    args.extend(more);
    run_env(&args, env)
}

#[test]
fn provision_passphrase_bundle_without_passphrase_explains_it() {
    let lab = Lab::new();
    let bundle = lab.bundle(&lab.domain("dom", "acme.test", "secret"), "secret");
    let ran = provision(&lab, &bundle, &[], &[]);
    let error = ran.error(1);
    assert!(
        error.starts_with(&format!(
            "{} is protected by a passphrase. \
             Run the command in a terminal, or set DDS_DOMAIN_PASSPHRASE.",
            bundle.display()
        )),
        "{error}"
    );
    // Nothing stands in the way of the next attempt.
    provision(&lab, &bundle, &[], &[("DDS_DOMAIN_PASSPHRASE", "secret")]).ok();
}

#[test]
fn provision_encrypted_bundle_wrong_passphrase() {
    let lab = Lab::new();
    let bundle = lab.bundle(&lab.domain("dom", "acme.test", "secret"), "secret");
    let ran = provision(&lab, &bundle, &[], &[("DDS_DOMAIN_PASSPHRASE", "wrong")]);
    let error = ran.error(1);
    assert!(error.to_lowercase().contains("wrong passphrase"), "{error}");
    assert!(!ran.stdout.contains("Node Provisioned"));
}

#[test]
fn provision_never_mentions_touch_for_non_fido2_bundle() {
    let lab = Lab::new();
    let domain = lab.domain("dom", "acme.test", "secret");
    let env = [("DDS_DOMAIN_PASSPHRASE", "secret")];
    let ran = provision(&lab, &lab.bundle(&domain, "secret"), &[], &env).ok();
    let shown = format!("{}{}", ran.stdout, ran.stderr).to_lowercase();
    assert!(
        !shown.contains("touch") && !shown.contains("fido"),
        "{shown}"
    );
}

#[test]
fn provision_accepts_options_before_bundle_path() {
    let lab = Lab::new();
    let bundle = lab.bundle(&lab.domain("dom", "acme.test", ""), "");
    let data = lab.path("n1").join("node");
    run(&[
        "provision",
        "--no-start",
        "--data-dir",
        s(&data),
        s(&bundle),
    ])
    .ok();
    assert!(data.join("admission.cbor").exists());
}

#[test]
fn provision_checks_a_given_fingerprint() {
    let lab = Lab::new();
    let domain = lab.domain("dom", "acme.test", "");
    let bundle = lab.path("b.dds");
    let made = run(&[
        "create-provision-bundle",
        "--dir",
        s(&domain),
        "--org",
        "acme",
        "--out",
        s(&bundle),
    ])
    .ok();
    let fingerprint = value(&made.stdout, "Bundle integrity fingerprint:");

    let wrong = "0".repeat(64);
    let error = provision(&lab, &bundle, &["--fingerprint", &wrong], &[]).error(1);
    assert_eq!(
        error,
        format!(
            "This is not the bundle you expect: its fingerprint is {fingerprint}, not {wrong}. \
             Nothing was changed."
        )
    );
    assert!(!lab.path("n1").exists());
    provision(&lab, &bundle, &["--fingerprint", &fingerprint], &[]).ok();
}

/// Forget everything about a node except its configuration.
fn forget_node(lab: &Lab) -> std::path::PathBuf {
    std::fs::remove_dir_all(lab.path("n1").join("node")).unwrap();
    lab.path("n1").join("dds.toml")
}

#[test]
fn provision_keeps_existing_config_for_same_domain() {
    let lab = Lab::new();
    let domain = lab.domain("dom", "acme.test", "");
    let bundle = lab.bundle(&domain, "");
    provision(&lab, &bundle, &[], &[]).ok();
    let config = forget_node(&lab);
    let admin = "urn:vouchsafe:admin.abc";
    let edited = std::fs::read_to_string(&config)
        .unwrap()
        .replace("heartbeat_secs = 5", "heartbeat_secs = 7 # slow link");
    std::fs::write(&config, &edited).unwrap();

    let ran = provision(&lab, &bundle, &[], &[]).ok();
    assert_eq!(std::fs::read_to_string(&config).unwrap(), edited);
    assert!(ran.stdout.contains("Keeping the existing configuration"));

    // The admin that a newer bundle knows is added, the edit stays.
    forget_node(&lab);
    let newer = lab.path("newer.dds");
    run(&[
        "create-provision-bundle",
        "--dir",
        s(&domain),
        "--org",
        "acme",
        "--bootstrap-admin-urn",
        admin,
        "--out",
        s(&newer),
    ])
    .ok();
    let ran = provision(&lab, &newer, &[], &[]).ok();
    let now = std::fs::read_to_string(&config).unwrap();
    assert!(now.contains("heartbeat_secs = 7 # slow link"), "{now}");
    let parsed = dds_node::config::NodeConfig::from_str(&now).unwrap();
    assert_eq!(parsed.trusted_roots, [admin]);
    assert_eq!(parsed.bootstrap_admin_urn.as_deref(), Some(admin));
    assert!(!ran.stderr.contains("does not trust any admin"));
}

#[test]
fn provision_backs_up_config_of_other_domain() {
    let lab = Lab::new();
    provision(
        &lab,
        &lab.bundle(&lab.domain("one", "one.test", ""), ""),
        &[],
        &[],
    )
    .ok();
    let config = forget_node(&lab);
    let old = std::fs::read_to_string(&config).unwrap();
    provision(
        &lab,
        &lab.bundle(&lab.domain("two", "two.test", ""), ""),
        &[],
        &[],
    )
    .ok();
    assert!(
        std::fs::read_to_string(&config)
            .unwrap()
            .contains("two.test")
    );
    let backup = std::fs::read_dir(lab.path("n1"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| s(p).contains("dds.toml.bak-"))
        .expect("a backup of the old config");
    assert_eq!(std::fs::read_to_string(backup).unwrap(), old);
}

#[test]
fn create_bundle_warns_when_domain_key_is_unencrypted() {
    let lab = Lab::new();
    let warning = "WARNING: this bundle contains your domain's signing key without any protection.";
    for (name, passphrase) in [("open", ""), ("closed", "secret")] {
        let dir = lab.domain(name, "acme.test", passphrase);
        let out = lab.path("b.dds");
        let ran = run_env(
            &[
                "create-provision-bundle",
                "--dir",
                s(&dir),
                "--org",
                "acme",
                "--out",
                s(&out),
            ],
            &[("DDS_DOMAIN_PASSPHRASE", passphrase)],
        )
        .ok();
        assert_eq!(
            ran.stderr.contains(warning),
            passphrase.is_empty(),
            "{}",
            ran.stderr
        );
    }
}

/// The bundle holds the domain's signing key. Somebody who already has the
/// old, readable file open must not see the new content through it.
#[cfg(unix)]
#[test]
fn create_bundle_never_writes_into_a_file_others_can_read() {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    let dir = lab.domain("dom", "acme.test", "");
    let out = dir.with_extension("dds");
    std::fs::write(&out, "old").unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut other = std::fs::File::open(&out).unwrap();
    lab.bundle(&dir, "");
    let mut seen = Vec::new();
    other.read_to_end(&mut seen).unwrap();
    assert!(seen == b"old", "the old file got {} new bytes", seen.len());
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    dds_node::provision::load_bundle(&out).unwrap();
}

#[test]
fn provision_no_start_prints_start_command() {
    let lab = Lab::new();
    let bundle = lab.bundle(&lab.domain("dom", "acme.test", ""), "");
    let out = provision(&lab, &bundle, &[], &[]).ok().stdout;
    if cfg!(windows) {
        assert!(out.contains("Enroll-DdsDevice.ps1"), "{out}");
        return;
    }
    let dir = lab.path("n1");
    let start = format!("dds-node run {}", dir.join("dds.toml").display());
    let resume = format!(
        "sudo dds-node provision --resume --data-dir {}",
        dir.join("node").display()
    );
    assert!(out.contains("The node is not running yet."), "{out}");
    assert!(out.contains(&start) && out.contains(&resume), "{out}");
}

#[test]
fn provision_warns_when_bundle_has_no_admin() {
    let lab = Lab::new();
    let bundle = lab.bundle(&lab.domain("dom", "acme.test", ""), "");
    let ran = provision(&lab, &bundle, &[], &[]).ok();
    assert!(
        ran.stderr.contains(&format!(
            "WARNING: this bundle was made before your first admin existed, so this machine \
             does not trust any admin. Make a new bundle on the first machine, or set \
             trusted_roots in {}.",
            lab.path("n1").join("dds.toml").display()
        )),
        "{}",
        ran.stderr
    );
}

#[test]
fn provision_refuses_dir_with_domain_key() {
    let lab = Lab::new();
    let domain = lab.domain("dom", "acme.test", "");
    let bundle = lab.bundle(&domain, "");
    let before = std::fs::read(domain.join("domain_key.bin")).unwrap();
    let error = run(&[
        "provision",
        s(&bundle),
        "--no-start",
        "--data-dir",
        s(&domain),
    ])
    .error(1);
    assert_eq!(
        error,
        format!(
            "{} already contains a domain signing key (domain_key.bin). \
             This looks like the machine where a domain was created. \
             Move that file to a safe place, or choose another --data-dir.",
            domain.display()
        )
    );
    assert_eq!(
        std::fs::read(domain.join("domain_key.bin")).unwrap(),
        before
    );
    assert!(!domain.join("admission.cbor").exists());
}

#[test]
fn provision_renew_replaces_only_admission_cert() {
    use dds_node::domain_store::{load_admission_cert, load_domain_key, save_admission_cert};
    let lab = Lab::new();
    let domain = lab.domain("dom", "acme.test", "");
    let bundle = lab.bundle(&domain, "");
    provision(&lab, &bundle, &[], &[]).ok();
    let data = lab.path("n1").join("node");
    let cert_path = data.join("admission.cbor");
    // An expired certificate that names the key of this machine.
    let old = load_admission_cert(&cert_path).unwrap();
    let expired = load_domain_key(&domain.join("domain_key.bin"))
        .unwrap()
        .issue_admission_v2(
            old.body.peer_id.clone(),
            1_000,
            Some(2_000),
            old.pq_kem_pubkey.clone(),
            Some(dds_core::key_provider::AdmissionPublicKey::Ed25519(vec![
                7;
                32
            ])),
        );
    save_admission_cert(&cert_path, &expired).unwrap();

    let content = || {
        let mut files: Vec<_> = [lab.path("n1"), data.clone()]
            .iter()
            .flat_map(|d| std::fs::read_dir(d).unwrap())
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file() && *p != cert_path)
            .map(|p| (p.clone(), std::fs::read(p).unwrap()))
            .collect();
        files.sort();
        files
    };
    let before = content();
    let ran = run(&["provision", "--renew", s(&bundle), "--data-dir", s(&data)]).ok();
    assert_eq!(content(), before, "only admission.cbor may change");

    let cert = load_admission_cert(&cert_path).unwrap();
    assert_eq!(cert.pq_kem_pubkey, old.pq_kem_pubkey);
    let new = cert.body;
    assert_eq!(new.peer_id, old.body.peer_id);
    assert_eq!(new.admission_pubkey, expired.body.admission_pubkey);
    assert_eq!(new.expires_at.unwrap() - new.issued_at, 365 * 86_400);
    assert!(new.issued_at > 1_700_000_000);
    assert!(ran.stdout.contains("Admission certificate renewed"));
    assert!(
        ran.stdout.contains("Restart the node now"),
        "{}",
        ran.stdout
    );
}

/// The first machine is admitted for ten years; a renewal must not turn
/// that into one year without a word.
#[test]
fn provision_renew_never_shortens_a_certificate_unasked() {
    use dds_node::domain_store::{load_admission_cert, load_domain_key, save_admission_cert};
    let lab = Lab::new();
    let domain = lab.domain("dom", "acme.test", "");
    let bundle = lab.bundle(&domain, "");
    provision(&lab, &bundle, &[], &[]).ok();
    let data = lab.path("n1").join("node");
    let cert_path = data.join("admission.cbor");
    let old = load_admission_cert(&cert_path).unwrap().body;
    let key = load_domain_key(&domain.join("domain_key.bin")).unwrap();
    let admit = |key: &dds_domain::DomainKey, end: Option<u64>| {
        let cert = key.issue_admission(old.peer_id.clone(), old.issued_at, end);
        save_admission_cert(&cert_path, &cert).unwrap();
    };
    let renew = |more: &[&str]| {
        let args = ["provision", "--renew", s(&bundle), "--data-dir", s(&data)];
        let ran = run(&[&args[..], more].concat()).ok();
        let new = load_admission_cert(&cert_path).unwrap().body;
        (ran.stdout, new.expires_at.map(|end| end - new.issued_at))
    };
    const DAY: u64 = 86_400;
    let ten_years = old.issued_at + 3650 * DAY;

    admit(&key, Some(ten_years));
    let (said, _) = renew(&[]);
    let kept = load_admission_cert(&cert_path).unwrap().body.expires_at;
    assert_eq!(kept, Some(ten_years));
    assert!(said.contains("(the same as before,"), "{said}");
    // Shorter only when somebody says so.
    let (said, days) = renew(&["--ttl-days", "30"]);
    assert_eq!(days, Some(30 * DAY));
    assert!(!said.contains("the same as before"), "{said}");
    assert_eq!(renew(&[]).1, Some(365 * DAY));

    admit(&key, None);
    let (said, days) = renew(&[]);
    assert_eq!(days, None);
    assert!(said.contains("Valid until: it never expires"), "{said}");

    // Only the domain's own word counts.
    let other = dds_domain::DomainKey::from_secret_bytes("acme.test", [9; 32]);
    admit(&other, None);
    assert_eq!(renew(&[]).1, Some(365 * DAY));

    let error = run(&["provision", s(&bundle), "--ttl-days", "30"]).error(2);
    assert_eq!(error, "--ttl-days works only together with --renew.");
}

/// The way out of an interrupted setup, with a real node.
#[cfg(unix)]
#[test]
fn provision_resume_registers_a_running_node() {
    let lab = Lab::new();
    let node = lab.node("n1", &lab.bundle(&lab.domain("dom", "acme.test", ""), ""));
    let data = node.data();
    let resume = ["provision", "--resume", "--data-dir", s(&data)];

    let error = run(&resume).error(1);
    assert!(
        error.starts_with("This machine joined acme.test, but setup is NOT finished:"),
        "{error}"
    );
    assert!(error.contains("Start it with: dds-node run "), "{error}");

    // The API takes registrations over TCP only when allowed to.
    let config = std::fs::read_to_string(node.config()).unwrap();
    let socket = node.dir.join("s");
    node.edit_config(|c| {
        c.lines()
            .map(|l| match l.starts_with("api_addr = ") {
                true => format!("api_addr = \"unix:{}\"", socket.display()),
                false => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    assert!(config.contains("[network.api_auth]"), "{config}");
    let _running = cli_support::Running::start(&node, &[]);
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let ran = run(&resume).ok();
    assert!(ran.stdout.contains("Node Provisioned"), "{}", ran.stdout);
    let urn = value(&ran.stdout, "Device URN:");
    assert!(urn.starts_with("urn:"), "{urn}");
}

#[test]
fn provision_options_that_exclude_each_other() {
    for other in ["--renew", "--no-start"] {
        let error = run(&["provision", "--resume", other]).error(2);
        assert!(
            error.contains("--resume") && error.contains(other),
            "{error}"
        );
    }
    let error = run(&["provision", "--no-start"]).error(2);
    assert!(error.contains("needs the bundle file"), "{error}");
}

/// The hint is pasted on the new machine, where the file is often on a USB
/// stick with a space in its name.
#[cfg(unix)]
#[test]
fn the_bundle_hint_can_be_pasted() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let out = lab.path("USB 1.dds");
    let args = [
        "create-provision-bundle",
        "--dir",
        s(&domain),
        "--org",
        "acme",
    ];
    let ran = run(&[&args[..], &["--out", s(&out)]].concat()).ok();
    let hint = format!("  sudo dds-node provision '{}'", out.display());
    assert!(ran.stdout.lines().any(|l| l == hint), "{}", ran.stdout);
}
