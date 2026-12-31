//! CLI integration tests for `dds-node init-domain`.
//!
//! Covers:
//!  - Happy path: hybrid domain creates domain.toml + domain_key.bin
//!  - stdout reports name, id, pubkey, pq_pubkey, scheme line
//!  - --legacy flag: creates Ed25519-only domain without pq_pubkey
//!  - --legacy and --fido2 are mutually exclusive
//!  - --name is required
//!  - --dir is required
//!  - --dir is created if it does not yet exist
//!  - An existing domain is never overwritten; a failed run leaves nothing

mod cli_support;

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

#[test]
fn init_domain_hybrid_creates_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let status = dds_node_bin()
        .args([
            "init-domain",
            "--name",
            "acme.test",
            "--dir",
            dom.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "init-domain should succeed");
    assert!(
        dom.join("domain.toml").exists(),
        "domain.toml should be created"
    );
    assert!(
        dom.join("domain_key.bin").exists(),
        "domain_key.bin should be created"
    );
}

#[test]
fn init_domain_hybrid_stdout_reports_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let (ok, stdout, _stderr) = run_capture(dds_node_bin().args([
        "init-domain",
        "--name",
        "acme.test",
        "--dir",
        dom.to_str().unwrap(),
    ]));
    assert!(ok, "init-domain should succeed; stderr may contain errors");
    assert!(
        stdout.contains("acme.test"),
        "stdout should include the domain name; got: {stdout}"
    );
    assert!(
        stdout.contains("id:"),
        "stdout should include id; got: {stdout}"
    );
    assert!(
        stdout.contains("pubkey:"),
        "stdout should include pubkey; got: {stdout}"
    );
    assert!(
        stdout.contains("pq_pubkey:"),
        "hybrid stdout should include pq_pubkey; got: {stdout}"
    );
    assert!(
        stdout.contains("v2 hybrid"),
        "hybrid scheme line; got: {stdout}"
    );
    // The whole key has 3,904 characters; domain.toml has it.
    let longest = stdout.lines().map(str::len).max().unwrap();
    assert!(longest < 300, "{longest}: {stdout}");
}

#[test]
fn init_domain_legacy_no_pq_pubkey_in_stdout() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let (ok, stdout, _stderr) = run_capture(dds_node_bin().args([
        "init-domain",
        "--name",
        "acme.test",
        "--dir",
        dom.to_str().unwrap(),
        "--legacy",
    ]));
    assert!(ok, "init-domain --legacy should succeed; got: {stdout}");
    assert!(
        stdout.contains("v1 legacy"),
        "legacy scheme line; got: {stdout}"
    );
    assert!(
        !stdout.contains("pq_pubkey:"),
        "legacy domain must not report pq_pubkey; got: {stdout}"
    );
}

#[test]
fn init_domain_legacy_domain_toml_has_no_pq_pubkey() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let status = dds_node_bin()
        .args([
            "init-domain",
            "--name",
            "test.local",
            "--dir",
            dom.to_str().unwrap(),
            "--legacy",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());

    let toml_str = std::fs::read_to_string(dom.join("domain.toml")).unwrap();
    assert!(
        !toml_str.contains("pq_pubkey"),
        "legacy domain.toml must not carry pq_pubkey; got: {toml_str}"
    );
}

#[test]
fn init_domain_hybrid_domain_toml_has_pq_pubkey() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let status = dds_node_bin()
        .args([
            "init-domain",
            "--name",
            "test.local",
            "--dir",
            dom.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());

    let toml_str = std::fs::read_to_string(dom.join("domain.toml")).unwrap();
    assert!(
        toml_str.contains("pq_pubkey"),
        "hybrid domain.toml must carry pq_pubkey; got: {toml_str}"
    );
}

#[test]
fn init_domain_legacy_and_fido2_are_mutually_exclusive() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let (ok, _stdout, stderr) = run_capture(dds_node_bin().args([
        "init-domain",
        "--name",
        "acme.test",
        "--dir",
        dom.to_str().unwrap(),
        "--legacy",
        "--fido2",
    ]));
    assert!(!ok, "--legacy --fido2 must fail");
    assert!(
        stderr.contains("mutually exclusive")
            || stderr.contains("--legacy")
            || stderr.contains("--fido2"),
        "stderr should mention mutual exclusion; got: {stderr}",
    );
}

#[test]
fn init_domain_requires_name_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("dom");

    let (ok, _stdout, stderr) =
        run_capture(dds_node_bin().args(["init-domain", "--dir", dom.to_str().unwrap()]));
    assert!(!ok, "missing --name must fail");
    assert!(
        stderr.contains("--name") || stderr.contains("name"),
        "stderr should mention --name; got: {stderr}",
    );
}

#[test]
fn init_domain_requires_dir_flag() {
    let (ok, _stdout, stderr) =
        run_capture(dds_node_bin().args(["init-domain", "--name", "acme.test"]));
    assert!(!ok, "missing --dir must fail");
    assert!(
        stderr.contains("--dir") || stderr.contains("dir"),
        "stderr should mention --dir; got: {stderr}",
    );
}

#[test]
fn init_domain_creates_dir_if_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let dom = tmp.path().join("nonexistent").join("nested").join("dom");
    assert!(!dom.exists(), "test setup: dir must not exist yet");

    let status = dds_node_bin()
        .args([
            "init-domain",
            "--name",
            "acme.test",
            "--dir",
            dom.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "init-domain should create missing --dir");
    assert!(dom.join("domain.toml").exists());
}

#[test]
fn init_domain_refuses_existing_domain() {
    use cli_support::*;
    let lab = Lab::new();
    let dir = lab.domain("dom", "acme.test", "");
    let (key, file) = (dir.join("domain_key.bin"), dir.join("domain.toml"));
    let before = (std::fs::read(&key).unwrap(), std::fs::read(&file).unwrap());
    let args = ["init-domain", "--name", "new.test", "--dir", s(&dir)];
    let refused = format!(
        "{} already contains a domain. Creating a new one here would permanently destroy its \
         signing key. Choose an empty directory, or move domain_key.bin and domain.toml \
         somewhere safe first.",
        dir.display()
    );
    assert_eq!(run(&args).error(1), refused);
    let after = (std::fs::read(&key).unwrap(), std::fs::read(&file).unwrap());
    assert_eq!(before, after);

    // One of the two files is enough: the key alone is the domain.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(run(&args).error(1), refused);
    assert_eq!(std::fs::read(&key).unwrap(), before.0);
    assert!(!file.exists());
}

#[cfg(not(feature = "fido2"))]
#[test]
fn init_domain_fido2_failure_leaves_no_files() {
    use cli_support::*;
    let lab = Lab::new();
    let dir = lab.path("dom");
    let args = [
        "init-domain",
        "--fido2",
        "--name",
        "x.test",
        "--dir",
        s(&dir),
    ];
    assert_eq!(
        run(&args).error(1),
        "This dds-node was built without security key support. Use the official package, \
         or leave out --fido2 and set DDS_DOMAIN_PASSPHRASE."
    );
    assert!(!dir.exists());
    // So the next attempt is not refused as an existing domain.
    lab.domain("dom", "x.test", "");
}

#[test]
fn a_failed_init_domain_leaves_no_files() {
    use cli_support::*;
    let lab = Lab::new();
    let dir = lab.path("dom");
    let args = ["init-domain", "--name", "x.test", "--dir", s(&dir)];
    // Fails when the key is saved: encryption is demanded, but there is no
    // passphrase.
    let error = run_env(&args, &[("DDS_REQUIRE_ENCRYPTED_KEYS", "1")]).error(1);
    assert!(error.ends_with(". Nothing was created."), "{error}");
    assert!(!dir.exists());

    // A directory that was there stays, with everything in it.
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("init-domain.out"), "").unwrap();
    run_env(&args, &[("DDS_REQUIRE_ENCRYPTED_KEYS", "1")]).error(1);
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["init-domain.out"]);
    run(&args).ok();
}

#[test]
fn init_domain_reports_missing_protection() {
    use cli_support::*;
    let lab = Lab::new();
    let made = |dir: &str, passphrase: &str| {
        let args = [
            "init-domain",
            "--name",
            "x.test",
            "--dir",
            s(&lab.path(dir)),
        ]
        .map(str::to_string);
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let out = run_env(&args, &[("DDS_DOMAIN_PASSPHRASE", passphrase)]).ok();
        value(&out.stdout, "protection:")
    };
    assert_eq!(
        made("open", ""),
        "NONE - anyone who copies domain_key.bin controls this domain"
    );
    assert!(made("closed", "secret").starts_with("passphrase"));
}
