//! The command line of `dds-node`: nothing a person types is ignored, and
//! help is available everywhere.

mod cli_support;

use cli_support::*;

const COMMANDS: &[&str] = &[
    "provision",
    "run",
    "init-domain",
    "create-provision-bundle",
    "gen-node-key",
    "admit",
    "admit-device",
    "self-admit",
    "revoke-admission",
    "import-revocation",
    "list-revocations",
    "rewrap-identity",
    "rotate-identity",
    "provision-admission-key",
    "rotate-admission-key",
    "gen-hmac-secret",
    "stamp-agent-pubkey",
    "restrict-data-dir-acl",
];

#[test]
fn unknown_option_is_rejected_for_every_subcommand() {
    for command in COMMANDS {
        let error = run(&[command, "--no-such-option"]).error(2);
        assert!(error.contains("--no-such-option"), "{command}: {error}");
    }
    // The typo that made a certificate valid for ever.
    let error = run(&["admit", "--ttl-day", "30"]).error(2);
    assert!(error.contains("--ttl-days"), "{error}");
}

#[test]
fn equals_form_is_accepted() {
    let lab = Lab::new();
    let dir = format!("--data-dir={}", s(&lab.path("node")));
    let out = run(&["gen-node-key", &dir]).ok();
    assert!(value(&out.stdout, "peer_id:").starts_with("12D3KooW"));
    assert!(lab.path("node").join("p2p_key.bin").exists());
}

#[test]
fn option_without_value_is_rejected() {
    let error = run(&["gen-node-key", "--data-dir"]).error(2);
    assert_eq!(error, "--data-dir needs a value.");
    // Before, the second option became the directory of the first.
    let error = run(&["init-domain", "--dir", "--name", "acme.com"]).error(2);
    assert_eq!(error, "--dir needs a value.");
}

#[test]
fn unknown_command_suggests_nearest() {
    let error = run(&["provison"]).error(2);
    assert!(error.contains("provison"), "{error}");
    assert!(error.contains("provision"), "{error}");
}

#[test]
fn help_exits_zero_on_stdout() {
    for args in [&["--help"][..], &["-h"], &["help"]] {
        let out = run(args).ok();
        assert_eq!(out.stderr, "");
        for command in COMMANDS {
            assert!(out.stdout.contains(command), "{command} is not in the help");
        }
    }
}

#[test]
fn every_subcommand_has_help() {
    for command in COMMANDS {
        let out = run(&[command, "--help"]).ok();
        assert!(out.stdout.contains(command), "{}", out.stdout);
        assert_eq!(out.stderr, "");
    }
}

#[test]
fn version_names_the_version_and_the_security_key_support() {
    let expected = format!(
        "dds-node {} (security keys: {})\n",
        env!("DDS_VERSION"),
        if cfg!(feature = "fido2") { "yes" } else { "no" }
    );
    for arg in ["--version", "-V"] {
        assert_eq!(run(&[arg]).ok().stdout, expected);
    }
}
