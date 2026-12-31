//! CLI smoke tests — build and run the binary with various subcommands.

use std::path::Path;
use std::process::{Command, Output};

fn dds_cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dds"));
    c.env_remove("DDS_NODE_URL");
    c
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The command must fail with exit code 1 and say all of `texts`.
#[track_caller]
fn assert_fails(o: &Output, texts: &[&str]) {
    let err = stderr(o);
    assert_eq!(o.status.code(), Some(1), "{}\n{err}", stdout(o));
    assert!(err.contains("Error: "), "{err}");
    for t in texts {
        assert!(err.contains(t), "missing {t:?} in: {err}");
    }
}

#[test]
fn test_help() {
    let output = dds_cli().arg("--help").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Decentralized Directory Service CLI"));
    // All top-level subcommands should be advertised in --help.
    for cmd in [
        "identity", "group", "policy", "status", "enroll", "admin", "audit", "platform", "cp",
        "debug", "stats", "health", "export", "import", "pq",
    ] {
        assert!(stdout.contains(cmd), "help missing {cmd}: {stdout}");
    }
}

#[test]
fn test_subcommand_help() {
    // Every new subcommand tree must have its own --help without crashing.
    for tree in [
        vec!["audit", "--help"],
        vec!["audit", "list", "--help"],
        vec!["audit", "tail", "--help"],
        vec!["audit", "verify", "--help"],
        vec!["admin", "--help"],
        vec!["admin", "setup", "--help"],
        vec!["admin", "vouch", "--help"],
        vec!["admin", "challenge", "--help"],
        vec!["enroll", "--help"],
        vec!["enroll", "user", "--help"],
        vec!["enroll", "device", "--help"],
        vec!["enroll", "challenge", "--help"],
        vec!["cp", "--help"],
        vec!["cp", "enrolled-users", "--help"],
        vec!["cp", "session-challenge", "--help"],
        vec!["cp", "session-assert", "--help"],
        vec!["platform", "--help"],
        vec!["platform", "windows", "--help"],
        vec!["platform", "windows", "policies", "--help"],
        vec!["platform", "windows", "software", "--help"],
        vec!["platform", "windows", "applied", "--help"],
        vec!["platform", "windows", "claim-account", "--help"],
        vec!["platform", "macos", "--help"],
        vec!["platform", "macos", "policies", "--help"],
        vec!["platform", "macos", "software", "--help"],
        vec!["platform", "macos", "applied", "--help"],
        vec!["platform", "linux", "--help"],
        vec!["platform", "linux", "policies", "--help"],
        vec!["platform", "linux", "software", "--help"],
        vec!["platform", "linux", "applied", "--help"],
        vec!["debug", "--help"],
        vec!["debug", "ping", "--help"],
        vec!["debug", "stats", "--help"],
        vec!["debug", "config", "--help"],
        vec!["debug", "node-info", "--help"],
        vec!["stats", "--help"],
        vec!["health", "--help"],
        vec!["audit", "export", "--help"],
        vec!["export", "--help"],
        vec!["import", "--help"],
        vec!["pq", "--help"],
        vec!["pq", "status", "--help"],
        vec!["pq", "list-pubkeys", "--help"],
        vec!["pq", "rotate", "--help"],
    ] {
        let out = dds_cli().args(&tree).output().unwrap();
        assert!(
            out.status.success(),
            "help failed for {tree:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn test_remote_commands_fail_when_node_absent() {
    // Use an unreachable node URL (an unassigned loopback port on a reserved
    // 127.x range) so the CLI is forced to report the reach error cleanly.
    let bad_url = "http://127.0.0.1:1"; // port 1 won't accept connections
    for tree in [
        vec!["--node-url", bad_url, "status"],
        vec!["--node-url", bad_url, "status", "--remote"],
        vec!["--node-url", bad_url, "audit", "list"],
        vec!["--node-url", bad_url, "debug", "ping"],
        vec!["--node-url", bad_url, "debug", "stats"],
        vec!["--node-url", bad_url, "debug", "node-info"],
        vec!["--node-url", bad_url, "stats"],
        vec!["--node-url", bad_url, "health"],
        vec!["--node-url", bad_url, "audit", "export"],
        vec!["--node-url", bad_url, "enroll", "challenge"],
        vec!["--node-url", bad_url, "admin", "challenge"],
        vec!["--node-url", bad_url, "cp", "session-challenge"],
    ] {
        let out = dds_cli().args(&tree).output().unwrap();
        assert!(!out.status.success(), "expected failure for {tree:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("The DDS node is not running, or is not listening at"),
            "unexpected stderr for {tree:?}: {stderr}"
        );
    }
}

#[test]
fn test_audit_export_rejects_unknown_format() {
    // Format check happens before any HTTP call, so an unreachable
    // node-url is fine — the CLI must exit non-zero with a clear
    // message naming the unsupported format and the supported set.
    // `xml` is intentionally unsupported (jsonl / cef / syslog all
    // ship); historically this test guarded `cef` rejection but those
    // formats now ship under the Phase B.1 follow-up.
    let bad_url = "http://127.0.0.1:1";
    let out = dds_cli()
        .args(["--node-url", bad_url, "audit", "export", "--format", "xml"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported audit format"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        stderr.contains("jsonl, cef, syslog"),
        "expected supported-format hint, got: {stderr}"
    );
}

#[test]
fn test_audit_export_accepts_cef_and_syslog_format_args() {
    // Negative test: CEF and syslog must NOT be rejected at format
    // parse time — only the HTTP reach failure should surface.
    let bad_url = "http://127.0.0.1:1";
    for fmt in ["cef", "syslog"] {
        let out = dds_cli()
            .args(["--node-url", bad_url, "audit", "export", "--format", fmt])
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure for {fmt}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("The DDS node is not running, or is not listening at"),
            "{fmt}: expected reach failure, got: {stderr}"
        );
        assert!(
            !stderr.contains("unsupported"),
            "{fmt}: format should have parsed: {stderr}"
        );
    }
}

/// A typo in --format is reported even when the node is down.
#[test]
fn test_unknown_text_or_json_format_is_a_usage_error() {
    for command in ["health", "stats"] {
        let out = dds_cli()
            .args([
                "--node-url",
                "http://127.0.0.1:1",
                command,
                "--format",
                "yaml",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains("Unknown --format \"yaml\". Use text or json."));
    }
}

/// A config the node starts with, with its key and admission certificate.
/// `more` is added to the `[domain]` table.
fn write_config(dir: &Path, more: &str) -> std::path::PathBuf {
    let key = dds_domain::DomainKey::generate("test.local", &mut rand::rngs::OsRng);
    let domain = key.domain();
    let machine = dds_node::p2p_identity::load_or_create(&dir.join("p2p_key.bin")).unwrap();
    let peer_id = machine.public().to_peer_id().to_string();
    let cert = key.issue_admission(peer_id, 1_000, None);
    dds_node::domain_store::save_admission_cert(&dir.join("admission.cbor"), &cert).unwrap();
    let path = dir.join("dds.toml");
    let text = format!(
        r#"
data_dir = "{}"
org_hash = "test-org-hash"

[domain]
name = "test.local"
id = "{}"
pubkey = "{}"
max_delegation_depth = 7
audit_log_enabled = true
audit_log_max_entries = 500
{more}
"#,
        dir.display().to_string().replace('\\', "/"),
        domain.id,
        hex::encode(domain.pubkey),
    );
    std::fs::write(&path, text).unwrap();
    path
}

fn debug_config(path: &Path) -> Output {
    dds_cli()
        .args(["debug", "config", path.to_str().unwrap()])
        .output()
        .unwrap()
}

#[test]
fn test_debug_config_accepts_a_good_file() {
    let tmp = tempfile::tempdir().unwrap();
    let out = debug_config(&write_config(tmp.path(), ""));
    assert!(out.status.success(), "{}", stderr(&out));
    let stdout = stdout(&out);
    assert!(stdout.contains("max_delegation_depth: 7"));
    assert!(stdout.contains("audit_log_enabled: true"));
    assert!(stdout.contains("audit_log_max_entries: 500"));
    assert!(stdout.contains("Result: OK, the node can start with this file."));
    assert_eq!(stderr(&out), "");
}

/// The node ignores a setting it does not know, so a typo is silent there.
#[test]
fn test_debug_config_warns_about_a_misspelled_setting() {
    let tmp = tempfile::tempdir().unwrap();
    let out = debug_config(&write_config(
        tmp.path(),
        "enforce_device_scope_vouchh = true",
    ));
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Warning: ") && err.contains("enforce_device_scope_vouchh"),
        "{err}"
    );
    assert!(err.contains("Did you mean"), "{err}");
}

#[test]
fn test_debug_config_reports_what_stops_the_node() {
    let tmp = tempfile::tempdir().unwrap();
    let path = write_config(tmp.path(), "");
    std::fs::remove_file(tmp.path().join("admission.cbor")).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("expiry_scan_interval_secs = 0\n{text}")).unwrap();
    let out = debug_config(&path);
    assert_fails(
        &out,
        &[
            "The node will not start with this file (2 problems)",
            "admission.cbor",
        ],
    );
    assert!(!stdout(&out).contains("OK"));
}

#[test]
fn test_debug_config_rejects_invalid_toml() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("broken.toml");
    std::fs::write(&path, "[domain\nthis is = not = valid").unwrap();
    assert_fails(
        &debug_config(&path),
        &["The node will not start with this file, because it cannot be read"],
    );
}

#[test]
fn test_identity_create_classical() {
    let output = dds_cli()
        .args(["identity", "create", "smoke-test-alice"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("urn:vouchsafe:smoke-test-alice."));
    assert!(stdout.contains("Ed25519"));
    assert!(stdout.contains("32 bytes"));
}

#[test]
fn test_identity_create_hybrid() {
    let output = dds_cli()
        .args(["identity", "create", "smoke-quantum", "--hybrid"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("urn:vouchsafe:smoke-quantum."));
    assert!(stdout.contains("hybrid"));
    assert!(stdout.contains("1984 bytes"));
}

#[test]
fn test_identity_show_valid() {
    let output = dds_cli()
        .args(["identity", "show", "urn:vouchsafe:alice.abcdef123"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Label: alice"));
    assert!(stdout.contains("Hash:  abcdef123"));
}

#[test]
fn test_identity_show_invalid() {
    let output = dds_cli()
        .args(["identity", "show", "not-a-urn"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Invalid URN"));
}

#[test]
fn test_policy_check() {
    let output = dds_cli()
        .args([
            "policy",
            "check",
            "--user",
            "urn:vouchsafe:bob.hash",
            "--resource",
            "repo:main",
            "--action",
            "read",
        ])
        .output()
        .unwrap();
    // Without a node there are no rules, so any answer would be a guess.
    assert_eq!(output.status.code(), Some(2));
    assert!(!stdout(&output).contains("DENY"));
    assert!(stderr(&output).contains("--remote"), "{}", stderr(&output));
}

#[test]
fn test_status_no_store() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_str().unwrap();
    for args in [
        &["--data-dir", dir, "status"][..],
        &["--data-dir", dir, "status", "--local"],
    ] {
        let out = dds_cli().args(args).output().unwrap();
        assert_fails(&out, &["dds status", "--data-dir"]);
    }
    assert!(!tmp.path().join("directory.redb").exists());
}

#[test]
fn test_group_commands_refuse_without_demo() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_str().unwrap();
    let revoke = ["group", "revoke", "--as-label", "admin", "--jti", "x"];
    let vouch = [
        "group",
        "vouch",
        "--as-label",
        "admin",
        "--user",
        "urn:vouchsafe:b.h",
        "--purpose",
        "g",
    ];
    for (args, way) in [
        (&revoke[..], "sudo dds-fido2 revoke-vouch --subject-urn"),
        (&vouch[..], "sudo dds-fido2 vouch --subject-urn"),
    ] {
        let out = dds_cli()
            .args(["--data-dir", dir])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let err = stderr(&out);
        // Windows has the Console where the others have `sudo` tools.
        let here = if cfg!(windows) {
            vec!["DDS Console"]
        } else {
            vec!["sudo dds-user", way]
        };
        for t in ["no admin key", "--demo"].into_iter().chain(here) {
            assert!(err.contains(t), "missing {t:?} in {err}");
        }
        assert_eq!(stdout(&out), "", "nothing that looks like a success");
    }
    assert!(!tmp.path().join("directory.redb").exists());
}

#[test]
fn test_group_revoke_of_an_unknown_id_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_str().unwrap();
    let out = dds_cli()
        .args([
            "--data-dir",
            dir,
            "group",
            "revoke",
            "--demo",
            "--as-label",
            "a",
            "--jti",
            "nope",
        ])
        .output()
        .unwrap();
    assert_fails(&out, &["nope"]);
    assert!(!stdout(&out).contains("Revoked JTI"));
}

#[test]
fn test_group_vouch_and_status() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().to_str().unwrap();

    // Vouch
    let output = dds_cli()
        .args([
            "--data-dir",
            data_dir,
            "group",
            "vouch",
            "--demo",
            "--as-label",
            "admin",
            "--user",
            "urn:vouchsafe:bob.fakehash",
            "--purpose",
            "group:backend",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "vouch failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        stderr
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Vouch created"));
    assert!(stdout.contains("group:backend"));

    // Status should now show 1 token
    let output = dds_cli()
        .args(["--data-dir", data_dir, "status"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Tokens:       1"));
}

// ================================================================
// export / import (air-gapped sync)
// ================================================================

/// Write a minimal `domain.toml` + `domain_key.bin` next to the
/// store so the export path (which now signs the dump with the
/// domain key per M-16) has a real key to unwrap. The `id` arg is
/// ignored for v2 signed dumps — the id is derived from the
/// generated key so the fixture must use whatever that yields. Kept
/// as `_id` for source-compat with the legacy callers.
#[allow(dead_code)]
fn seed_domain(dir: &std::path::Path, _id: &str) {
    use dds_domain::DomainKey;
    use rand::rngs::OsRng;
    // Plain-mode domain key (no passphrase) so tests don't need to
    // juggle env state. Matches the existing `provision_with_plain_domain_key`
    // convention.
    // SAFETY: set_var is required because the signing path reads
    // DDS_DOMAIN_PASSPHRASE from the environment; an empty value
    // keeps tests deterministic under parallel execution.
    unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
    let key = DomainKey::generate("test.example", &mut OsRng);
    let domain = key.domain();
    dds_node::domain_store::save_domain_file(&dir.join("domain.toml"), &domain).unwrap();
    dds_node::domain_store::save_domain_key(&dir.join("domain_key.bin"), &key).unwrap();
}

/// Helper: the real domain id the test fixture will have, derived
/// from the key generated in `seed_domain`. Tests that compare
/// domain ids should call `seed_domain_returning_id` instead.
#[allow(dead_code)]
fn seed_domain_returning_id(dir: &std::path::Path) -> String {
    use dds_domain::DomainKey;
    use rand::rngs::OsRng;
    unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
    let key = DomainKey::generate("test.example", &mut OsRng);
    let domain = key.domain();
    dds_node::domain_store::save_domain_file(&dir.join("domain.toml"), &domain).unwrap();
    dds_node::domain_store::save_domain_key(&dir.join("domain_key.bin"), &key).unwrap();
    domain.id.to_string()
}

#[test]
fn test_export_import_round_trip() {
    // Node A: create a vouch + revocation + burn, export.
    let src = tempfile::tempdir().unwrap();
    let src_dir = src.path().to_str().unwrap();
    let domain_id = seed_domain_returning_id(src.path());

    // Populate with a vouch.
    let out = dds_cli()
        .args([
            "--data-dir",
            src_dir,
            "group",
            "vouch",
            "--demo",
            "--as-label",
            "admin",
            "--user",
            "urn:vouchsafe:bob.fakehash",
            "--purpose",
            "group:backend",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Export.
    let dump_path = src.path().join("sync.ddsdump");
    let out = dds_cli()
        .args([
            "--data-dir",
            src_dir,
            "export",
            "--out",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Tokens:     1"));
    assert!(dump_path.exists());

    // L-5 (security review) — the dump carries every signed token plus
    // the revoked / burned sets, so the writer must restrict the file
    // to owner-only. Pin the 0o600 mode on Unix so a regression that
    // drops the `set_permissions` call surfaces here.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dump_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "dump file mode must be 0o600");
    }

    // Z-5 (security review) — the dump is signed for integrity but is
    // NOT encrypted. The CLI must surface that confidentiality posture
    // explicitly so an operator who pipes the dump into a courier flow
    // does not silently ship plaintext directory state.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("WARNING") && stderr.contains("NOT encrypted"),
        "export must warn that the dump is not encrypted; stderr was: {stderr}"
    );

    // Node B: empty, same domain. Clone the src's domain files so
    // the signed dump verifies against dst's copy of the pubkey.
    let dst = tempfile::tempdir().unwrap();
    let dst_dir = dst.path().to_str().unwrap();
    std::fs::copy(
        src.path().join("domain.toml"),
        dst.path().join("domain.toml"),
    )
    .unwrap();
    // dst intentionally does NOT have domain_key.bin — it's an
    // importer, not a signer.
    let _ = domain_id; // same domain by construction

    let out = dds_cli()
        .args([
            "--data-dir",
            dst_dir,
            "import",
            "--in",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Tokens:     1 new"));
    // The node loads its data only at startup.
    assert!(stdout.contains("restart it if it is running"), "{stdout}");

    // Node B's status should now show 1 token.
    let out = dds_cli()
        .args(["--data-dir", dst_dir, "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Tokens:       1"));

    // Second import is idempotent — everything duplicated.
    let out = dds_cli()
        .args([
            "--data-dir",
            dst_dir,
            "import",
            "--in",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 new, 1 already present"));
}

#[test]
fn test_import_rejects_domain_mismatch() {
    let src = tempfile::tempdir().unwrap();
    let _src_id = seed_domain_returning_id(src.path());
    // Populate something exportable.
    let out = dds_cli()
        .args([
            "--data-dir",
            src.path().to_str().unwrap(),
            "group",
            "vouch",
            "--demo",
            "--as-label",
            "a",
            "--user",
            "urn:vouchsafe:x.h",
            "--purpose",
            "group:x",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let dump_path = src.path().join("alpha.ddsdump");
    let out = dds_cli()
        .args([
            "--data-dir",
            src.path().to_str().unwrap(),
            "export",
            "--out",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Destination node on a different domain.
    let dst = tempfile::tempdir().unwrap();
    let _ = seed_domain_returning_id(dst.path());
    let out = dds_cli()
        .args([
            "--data-dir",
            dst.path().to_str().unwrap(),
            "import",
            "--in",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "import should have been rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("domain mismatch"));
}

#[test]
fn test_import_dry_run_makes_no_writes() {
    let src = tempfile::tempdir().unwrap();
    let _ = seed_domain_returning_id(src.path());
    let out = dds_cli()
        .args([
            "--data-dir",
            src.path().to_str().unwrap(),
            "group",
            "vouch",
            "--demo",
            "--as-label",
            "a",
            "--user",
            "urn:vouchsafe:x.h",
            "--purpose",
            "group:x",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let dump_path = src.path().join("dry.ddsdump");
    let out = dds_cli()
        .args([
            "--data-dir",
            src.path().to_str().unwrap(),
            "export",
            "--out",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Empty dest — dry-run should print summary but not create a store.
    // Clone src's domain so signature verification passes.
    let dst = tempfile::tempdir().unwrap();
    std::fs::copy(
        src.path().join("domain.toml"),
        dst.path().join("domain.toml"),
    )
    .unwrap();
    let out = dds_cli()
        .args([
            "--data-dir",
            dst.path().to_str().unwrap(),
            "import",
            "--in",
            dump_path.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("(dry run"));
    assert!(!dst.path().join("directory.redb").exists());
}

#[test]
fn test_group_vouch_then_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().to_str().unwrap();

    // Vouch first
    let output = dds_cli()
        .args([
            "--data-dir",
            data_dir,
            "group",
            "vouch",
            "--demo",
            "--as-label",
            "admin",
            "--user",
            "urn:vouchsafe:carol.hash",
            "--purpose",
            "group:dev",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    // Extract JTI from output
    let stdout = String::from_utf8_lossy(&output.stdout);
    let jti_line = stdout.lines().find(|l| l.contains("JTI:")).unwrap();
    let jti = jti_line.split_whitespace().last().unwrap();

    // Revoke
    let output = dds_cli()
        .args([
            "--data-dir",
            data_dir,
            "group",
            "revoke",
            "--demo",
            "--as-label",
            "admin",
            "--jti",
            jti,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Revoked JTI:"));

    // Status should show revocation
    let output = dds_cli()
        .args(["--data-dir", data_dir, "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Revocations:  1"));
}

// ================================================================
// pq (Z-1 Phase B operator surface)
// ================================================================

#[test]
fn test_pq_status_no_state() {
    let tmp = tempfile::tempdir().unwrap();
    let out = dds_cli()
        .args(["--data-dir", tmp.path().to_str().unwrap(), "pq", "status"])
        .output()
        .unwrap();
    assert_fails(&out, &["There is no epoch_keys.cbor in", "--data-dir"]);
}

/// Z-5 — encrypted export/import round-trip using hybrid-KEM envelope.
///
/// The destination's KEM keypair is created ahead of time via
/// `EpochKeyStore::new`. The source exports with `--encrypt-to <hex>` and the
/// destination imports transparently (auto-loading `epoch_keys.cbor` to decap).
#[test]
fn test_export_import_encrypted_round_trip() {
    use dds_node::epoch_key_store::EpochKeyStore;
    use rand::rngs::OsRng;

    // ---- Source node: seed domain + one vouch ----
    let src = tempfile::tempdir().unwrap();
    let src_dir = src.path().to_str().unwrap();
    let _domain_id = seed_domain_returning_id(src.path());
    let out = dds_cli()
        .args([
            "--data-dir",
            src_dir,
            "group",
            "vouch",
            "--demo",
            "--as-label",
            "admin",
            "--user",
            "urn:vouchsafe:encrypted.fakehash",
            "--purpose",
            "group:backend",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "vouch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // ---- Destination node: create epoch key store ----
    let dst = tempfile::tempdir().unwrap();
    let dst_dir = dst.path().to_str().unwrap();
    let mut rng = OsRng;
    let dst_store = EpochKeyStore::new(&mut rng);
    let epoch_path = dst.path().join("epoch_keys.cbor");
    dst_store.save(&epoch_path).unwrap();
    let kem_pubkey_hex = hex::encode(dst_store.kem_public().to_bytes());

    // ---- Export from source with --encrypt-to ----
    let dump_path = src.path().join("encrypted.ddsdump");
    let out = dds_cli()
        .args([
            "--data-dir",
            src_dir,
            "export",
            "--out",
            dump_path.to_str().unwrap(),
            "--encrypt-to",
            &kem_pubkey_hex,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Should NOT warn about plaintext since we encrypted.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("NOT encrypted"),
        "encrypted export must not warn about plaintext; stderr was: {stderr}"
    );
    assert!(
        stderr.contains("hybrid-KEM encrypted"),
        "encrypted export must confirm encryption; stderr was: {stderr}"
    );

    // Verify the file has the MAGIC prefix.
    let raw = std::fs::read(&dump_path).unwrap();
    assert!(
        raw.starts_with(b"DDSDUMP_ENC_V1\0"),
        "encrypted dump must start with DDSDUMP_ENC_V1\\0 magic"
    );

    // ---- Destination node: copy domain.toml so signature verifies ----
    std::fs::copy(
        src.path().join("domain.toml"),
        dst.path().join("domain.toml"),
    )
    .unwrap();

    let out = dds_cli()
        .args([
            "--data-dir",
            dst_dir,
            "import",
            "--in",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("encrypted for this machine and could be read"),
        "import must confirm decryption; stderr was: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Tokens:     1 new"),
        "import must report 1 new token; stdout was: {stdout}"
    );

    // Second import is idempotent.
    let out = dds_cli()
        .args([
            "--data-dir",
            dst_dir,
            "import",
            "--in",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("0 new, 1 already present"),
        "second encrypted import must be idempotent; stdout was: {stdout}"
    );
}

#[test]
fn test_pq_list_pubkeys_no_state() {
    let tmp = tempfile::tempdir().unwrap();
    let out = dds_cli()
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "pq",
            "list-pubkeys",
        ])
        .output()
        .unwrap();
    assert_fails(&out, &["There is no peer_certs.cbor in", "--data-dir"]);
}

#[test]
fn test_pq_status_reports_initialized_store() {
    use rand::rngs::OsRng;
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();

    // Seed a fresh epoch_keys.cbor by constructing the store and saving.
    let mut rng = OsRng;
    let store = dds_node::epoch_key_store::EpochKeyStore::new(&mut rng);
    store.save(&data_dir.join("epoch_keys.cbor")).unwrap();

    let out = dds_cli()
        .args(["--data-dir", data_dir.to_str().unwrap(), "pq", "status"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("KEM pubkey hash"), "stdout: {stdout}");
    // Fresh store seeds epoch_id = 1 (B.6 contract).
    assert!(
        stdout.contains("Current epoch_id:         1"),
        "stdout: {stdout}"
    );
    // Fresh store has no cached peer releases yet.
    assert!(
        stdout.contains("Cached peer releases:     0"),
        "stdout: {stdout}"
    );
    // Peer cert cache file still missing.
    assert!(
        stdout.contains("Peer cert cache:          not initialized"),
        "stdout: {stdout}"
    );
}

// ================================================================
// export / import: what must be refused, and how it is explained
// ================================================================

/// A signed export of a domain with one token, and that domain's folder.
struct Exported {
    dir: tempfile::TempDir,
    file: std::path::PathBuf,
}

fn seed_store(dir: &Path) {
    seed_domain(dir, "");
    let out = dds_cli()
        .args(["--data-dir", dir.to_str().unwrap()])
        .args(["group", "vouch", "--demo", "--as-label", "a"])
        .args(["--user", "urn:vouchsafe:x.h", "--purpose", "group:x"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
}

fn run_export(dir: &Path, more: &[&str]) -> Output {
    dds_cli()
        .args(["--data-dir", dir.to_str().unwrap(), "export", "--out"])
        .arg(dir.join("a.ddsdump"))
        .args(more)
        .output()
        .unwrap()
}

fn exported(more: &[&str]) -> Exported {
    let dir = tempfile::tempdir().unwrap();
    seed_store(dir.path());
    let out = run_export(dir.path(), more);
    assert!(out.status.success(), "{}", stderr(&out));
    let file = dir.path().join("a.ddsdump");
    Exported { dir, file }
}

/// Import into an empty node of the same domain; also returns whether a
/// store was written.
fn import_into_fresh_node(e: &Exported, more: &[&str]) -> (Output, bool) {
    let dst = tempfile::tempdir().unwrap();
    std::fs::copy(
        e.dir.path().join("domain.toml"),
        dst.path().join("domain.toml"),
    )
    .unwrap();
    let out = dds_cli()
        .args(["--data-dir", dst.path().to_str().unwrap(), "import", "--in"])
        .arg(&e.file)
        .args(more)
        .output()
        .unwrap();
    (out, dst.path().join("directory.redb").exists())
}

/// The export file as a CBOR map, to change single fields.
fn edit_dump(e: &Exported, change: impl Fn(&str, &mut ciborium::Value)) {
    let bytes = std::fs::read(&e.file).unwrap();
    let mut dump: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
    for (name, value) in dump.as_map_mut().unwrap() {
        change(name.as_text().unwrap(), value);
    }
    let mut out = Vec::new();
    ciborium::into_writer(&dump, &mut out).unwrap();
    std::fs::write(&e.file, out).unwrap();
}

#[test]
fn test_import_rejects_tampered_dump() {
    let e = exported(&[]);
    edit_dump(&e, |name, value| {
        if name == "revoked" {
            *value = ciborium::Value::Array(vec!["made-up".into()]);
        }
    });
    for more in [&[][..], &["--allow-unsigned"], &["--dry-run"]] {
        let (out, written) = import_into_fresh_node(&e, more);
        assert_fails(
            &out,
            &["signature of the file is wrong", "Nothing was imported"],
        );
        assert!(!written, "{more:?}");
    }
}

#[test]
fn test_import_unsigned_v1_needs_the_flag() {
    let e = exported(&[]);
    edit_dump(&e, |name, value| match name {
        "version" => *value = 1.into(),
        "signature" => *value = ciborium::Value::Bytes(Vec::new()),
        _ => {}
    });
    let (out, written) = import_into_fresh_node(&e, &[]);
    assert_fails(
        &out,
        &[
            "has no signature",
            "Nothing was imported",
            "--allow-unsigned",
        ],
    );
    assert!(!written);
    let (out, written) = import_into_fresh_node(&e, &["--allow-unsigned"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("WARNING: this file has no signature"));
    assert!(written);
}

#[test]
fn test_import_needs_the_domain_of_this_machine() {
    let e = exported(&[]);
    let empty = tempfile::tempdir().unwrap();
    let out = dds_cli()
        .args([
            "--data-dir",
            empty.path().to_str().unwrap(),
            "import",
            "--in",
        ])
        .arg(&e.file)
        .output()
        .unwrap();
    assert_fails(
        &out,
        &["there is no domain.toml in", "Nothing was imported"],
    );
}

#[test]
fn test_import_encrypted_for_other_node_fails() {
    use dds_node::epoch_key_store::EpochKeyStore;
    let mut rng = rand::rngs::OsRng;
    let right = EpochKeyStore::new(&mut rng);
    let key = hex::encode(right.kem_public().to_bytes());
    let e = exported(&["--encrypt-to", &key]);

    let (out, _) = import_into_fresh_node(&e, &[]);
    assert_fails(&out, &["the key to read it is not in", "dds pq status"]);

    let dst = tempfile::tempdir().unwrap();
    std::fs::copy(
        e.dir.path().join("domain.toml"),
        dst.path().join("domain.toml"),
    )
    .unwrap();
    EpochKeyStore::new(&mut rng)
        .save(&dst.path().join("epoch_keys.cbor"))
        .unwrap();
    let out = dds_cli()
        .args(["--data-dir", dst.path().to_str().unwrap(), "import", "--in"])
        .arg(&e.file)
        .output()
        .unwrap();
    assert_fails(
        &out,
        &["encrypted for another machine", "Nothing was imported"],
    );
    assert!(!dst.path().join("directory.redb").exists());
}

#[test]
fn test_import_of_something_else_is_explained() {
    let e = exported(&[]);
    for content in ["", "{\"a\": 1}", "DDSDUMP_ENC_V1\0short"] {
        std::fs::write(&e.file, content).unwrap();
        let (out, written) = import_into_fresh_node(&e, &[]);
        assert_fails(
            &out,
            &[
                "Copy it again from the machine that made it",
                "Nothing was imported",
            ],
        );
        assert!(!stderr(&out).contains("Semantic") && !stderr(&out).contains("Io("));
        assert!(!written);
    }
}

#[test]
fn test_export_without_domain_key_explains() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run_export(tmp.path(), &[]);
    assert_fails(&out, &["There is no domain.toml in", "--data-dir"]);
    seed_store(tmp.path());
    std::fs::remove_file(tmp.path().join("domain_key.bin")).unwrap();
    let out = run_export(tmp.path(), &[]);
    assert_fails(
        &out,
        &["on the machine that created the domain", "domain_key.bin"],
    );
    assert!(!tmp.path().join("a.ddsdump").exists());
}

#[test]
fn test_export_passphrase_messages() {
    let tmp = tempfile::tempdir().unwrap();
    seed_store(tmp.path());
    // Protect the key in a process of its own: the passphrase is an
    // environment variable, and other tests in this process use it.
    let key = tmp.path().join("domain_key.bin");
    let protected = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "protect_domain_key_helper", "--ignored"])
        .env("DDS_TEST_PROTECT_KEY", &key)
        .env("DDS_DOMAIN_PASSPHRASE", "right")
        .output()
        .unwrap();
    assert!(protected.status.success(), "{}", stdout(&protected));

    let export = |passphrase: Option<&str>| {
        let mut c = dds_cli();
        c.env_remove("DDS_DOMAIN_PASSPHRASE");
        if let Some(p) = passphrase {
            c.env("DDS_DOMAIN_PASSPHRASE", p);
        }
        c.args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "export",
            "--out",
        ])
        .arg(tmp.path().join("a.ddsdump"))
        .output()
        .unwrap()
    };
    assert_fails(
        &export(None),
        &[
            "domain_key.bin is protected by a passphrase. Run the command in a terminal",
            if cfg!(windows) {
                "or set DDS_DOMAIN_PASSPHRASE."
            } else {
                "--preserve-env=DDS_DOMAIN_PASSPHRASE"
            },
        ],
    );
    assert_fails(
        &export(Some("wrong")),
        &[
            "Wrong passphrase, or ",
            "The passphrase came from DDS_DOMAIN_PASSPHRASE.",
        ],
    );
    let out = export(Some("right"));
    assert!(out.status.success(), "{}", stderr(&out));
}

/// Not a test: run by `test_export_passphrase_messages`.
#[test]
#[ignore]
fn protect_domain_key_helper() {
    let Some(path) = std::env::var_os("DDS_TEST_PROTECT_KEY") else {
        return;
    };
    let path = Path::new(&path);
    // SAFETY: this process runs only this function.
    let passphrase = std::env::var("DDS_DOMAIN_PASSPHRASE").unwrap();
    unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", "") };
    let key = dds_node::domain_store::load_domain_key(path).unwrap();
    unsafe { std::env::set_var("DDS_DOMAIN_PASSPHRASE", passphrase) };
    dds_node::domain_store::save_domain_key(path, &key).unwrap();
}

#[test]
fn test_running_node_locks_the_data() {
    let tmp = tempfile::tempdir().unwrap();
    seed_store(tmp.path());
    let dir = tmp.path().to_str().unwrap();
    let _node = dds_store::RedbBackend::open(tmp.path().join("directory.redb")).unwrap();
    let out = run_export(tmp.path(), &[]);
    assert_fails(
        &out,
        &[
            "The DDS node is running and has the data locked",
            "stop:",
            "start:",
        ],
    );
    let out = dds_cli()
        .args(["--data-dir", dir, "status"])
        .output()
        .unwrap();
    assert_fails(&out, &["has the data locked"]);
}

// ================================================================
// help and printed commands
// ================================================================

fn help(path: &[String]) -> String {
    let out = dds_cli().args(path).arg("--help").output().unwrap();
    assert!(out.status.success(), "{path:?}: {}", stderr(&out));
    stdout(&out)
}

/// Every command and subcommand, read from the help itself.
fn all_commands() -> Vec<Vec<String>> {
    let mut all = vec![Vec::new()];
    let mut i = 0;
    while i < all.len() {
        let text = help(&all[i]);
        let names = text
            .lines()
            .skip_while(|l| *l != "Commands:")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
            .filter_map(|l| l.split_whitespace().next())
            .filter(|n| *n != "help");
        let next: Vec<Vec<String>> = names
            .map(|n| [&all[i][..], &[n.to_string()]].concat())
            .collect();
        all.extend(next);
        i += 1;
    }
    all
}

#[test]
fn help_is_written_for_people() {
    let all = all_commands();
    assert!(all.len() > 50, "found only {} commands", all.len());
    for path in all {
        let text = help(&path);
        for bad in ["Phase", "security review", "AUDIT-", ".md", "**"] {
            assert!(!text.contains(bad), "{path:?} has {bad:?}:\n{text}");
        }
        // Ids of review findings: a capital, a dash, digits ("M-16"), except
        // the formats and algorithms people know ("RFC", "SHA-256", "S-1-5-18").
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
            let id = word.len() > 2
                && word.starts_with(|c: char| c.is_ascii_uppercase())
                && word[1..].starts_with('-')
                && word[2..].chars().all(|c| c.is_ascii_digit());
            assert!(!id, "{path:?} has {word:?}:\n{text}");
        }
    }
}

/// Commands that messages tell people to run must exist.
#[test]
fn commands_named_in_messages_exist() {
    let all = all_commands();
    for file in [
        "main.rs",
        "audit.rs",
        "publish.rs",
        "client.rs",
        "config_check.rs",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file);
        let source = std::fs::read_to_string(path).unwrap();
        for part in source.split("`dds ").skip(1) {
            let command = part.split('`').next().unwrap();
            let words: Vec<String> = command
                .split_whitespace()
                .take_while(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
                .take_while(|w| !w.starts_with('-'))
                .map(str::to_string)
                .collect();
            assert!(all.contains(&words), "{file} names `dds {command}`");
        }
    }
}

/// The forwarder examples are copied as they are; the command in them must
/// run. The node is not there, so it ends with that message and not with a
/// usage error. With --follow-interval it would wait for the node forever.
/// Both warn about every failure an agent reports, not only `apply.failed`.
#[test]
fn log_forwarder_examples_run() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/observability");
    let vector: toml::Value =
        toml::from_str(&std::fs::read_to_string(docs.join("vector.toml")).unwrap()).unwrap();
    let rules = vector["transforms"]["dds_audit_parsed"]["source"]
        .as_str()
        .unwrap();
    assert!(rules.contains(r#"ends_with(string!(.action), ".failed") { .severity = "warning" }"#));
    let vector: Vec<String> = vector["sources"]["dds_audit"]["command"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap().to_string())
        .collect();
    let fluent_bit = std::fs::read_to_string(docs.join("fluent-bit.conf")).unwrap();
    assert!(fluent_bit.contains(r"action ^(apply|policy|software)\.failed$"));
    let fluent_bit: Vec<String> = fluent_bit
        .lines()
        .find_map(|l| l.trim().strip_prefix("Command "))
        .unwrap()
        .split_whitespace()
        .map(str::to_string)
        .collect();

    let dir = tempfile::tempdir().unwrap();
    for mut command in [vector, fluent_bit] {
        assert_eq!(command[0], "dds");
        let at = command.iter().position(|w| w == "--state-file").unwrap();
        command[at + 1] = "state".to_string();
        // Only Vector keeps the command running; fluent-bit repeats it.
        if let Some(at) = command.iter().position(|w| w == "--follow-interval") {
            command[at + 1] = "0".to_string();
        }
        let out = dds_cli()
            .current_dir(dir.path())
            .env("DDS_NODE_URL", "http://127.0.0.1:1")
            .args(&command[1..])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("is not running"), "{err}");
    }
}
