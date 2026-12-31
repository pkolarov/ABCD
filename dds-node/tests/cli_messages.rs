//! Every failure an operator can cause is one readable sentence: the
//! command line exits with 2, everything else with 1, and no message is a
//! dump of a Rust value.

mod cli_support;

use cli_support::*;

#[test]
fn failures_are_sentences() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "secret");
    let bundle = lab.bundle(&domain, "secret");
    let (key, file) = (domain.join("domain_key.bin"), domain.join("domain.toml"));
    let other = lab.domain("other", "other.com", "");
    let node = lab.node("n1", &lab.bundle(&other, ""));
    let peer_id = node.peer_id();
    let junk = lab.path("junk");
    std::fs::write(&junk, "this is not CBOR").unwrap();
    let nowhere = lab.path("nowhere");
    // A directory cannot be made below a file.
    let blocked = junk.join("below");
    let data = node.data();
    let (other_key, secret) = (other.join("domain_key.bin"), blocked.join("key"));

    let nothing_to_resume = if cfg!(windows) {
        "On Windows, finish setup with Enroll-DdsDevice.ps1."
    } else {
        "There is nothing to resume: this machine has not joined a domain yet ("
    };

    /// Arguments, environment, and a part of the message.
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a str);
    let cases: &[Case] = &[
        (
            &[
                "admit",
                "--domain-key",
                s(&key),
                "--domain",
                s(&file),
                "--peer-id",
                &peer_id,
            ],
            &[],
            "is protected by a passphrase. Run the command in a terminal, or set DDS_DOMAIN_PASSPHRASE.",
        ),
        (
            &[
                "admit",
                "--domain-key",
                s(&key),
                "--domain",
                s(&file),
                "--peer-id",
                &peer_id,
            ],
            &[("DDS_DOMAIN_PASSPHRASE", "wrong")],
            "passphrase",
        ),
        (
            &[
                "admit",
                "--domain-key",
                s(&nowhere),
                "--domain",
                s(&file),
                "--peer-id",
                &peer_id,
            ],
            &[],
            "nowhere: ",
        ),
        (
            &[
                "admit",
                "--domain-key",
                s(&junk),
                "--domain",
                s(&file),
                "--peer-id",
                &peer_id,
            ],
            &[],
            "junk",
        ),
        (
            &[
                "admit",
                "--domain-key",
                s(&key),
                "--domain",
                s(&junk),
                "--peer-id",
                &peer_id,
            ],
            &[],
            "junk",
        ),
        (
            &[
                "revoke-admission",
                "--domain-key",
                s(&other_key),
                "--domain",
                s(&file),
                "--peer-id",
                &peer_id,
            ],
            &[],
            "belong to different domains. Use the two files of one domain.",
        ),
        (
            &[
                "import-revocation",
                "--data-dir",
                s(&data),
                "--in",
                s(&junk),
            ],
            &[],
            "Cannot import ",
        ),
        (
            &[
                "import-revocation",
                "--data-dir",
                s(&nowhere),
                "--in",
                s(&junk),
            ],
            &[],
            "Cannot find this node's configuration. Looked for ",
        ),
        (
            &["gen-node-key", "--data-dir", s(&blocked)],
            &[],
            "Cannot create ",
        ),
        (
            &["init-domain", "--name", "x.com", "--dir", s(&blocked)],
            &[],
            "Cannot create ",
        ),
        (
            &["gen-hmac-secret", "--out", s(&secret)],
            &[],
            "Cannot create ",
        ),
        (
            &[
                "provision",
                s(&junk),
                "--no-start",
                "--data-dir",
                s(&nowhere),
            ],
            &[],
            "is not a join file, or not a complete one. The join file is called provision.dds.",
        ),
        (
            &[
                "provision",
                s(&nowhere),
                "--no-start",
                "--data-dir",
                s(&nowhere),
            ],
            &[],
            "Cannot read ",
        ),
        (
            &[
                "provision",
                s(&bundle),
                "--no-start",
                "--data-dir",
                s(&data),
            ],
            &[],
            "This machine already belongs to a domain (",
        ),
        (
            &["provision", "--resume", "--data-dir", s(&nowhere)],
            &[],
            nothing_to_resume,
        ),
        (
            &["provision", "--renew", s(&bundle), "--data-dir", s(&data)],
            &[],
            "This bundle is for the domain \"acme.com\", but this machine belongs to \"other.com\".",
        ),
        (
            &["rewrap-identity", "--data-dir", s(&nowhere)],
            &[],
            "nowhere does not exist",
        ),
        (
            &[
                "create-provision-bundle",
                "--dir",
                s(&nowhere),
                "--org",
                "acme",
            ],
            &[],
            "domain.toml",
        ),
    ];
    for (args, env, expected) in cases {
        let error = run_env(args, env).error(1);
        assert!(error.contains(expected), "{args:?}: {error}");
        for dump in [
            "Crypto(", "Io(", "Cbor(", "Format(", "Error {", "os error", "Phase", "H-1",
        ] {
            assert!(!error.contains(dump), "{args:?}: {error}");
        }
    }
}

#[test]
fn results_on_stdout_are_free_of_log_lines() {
    let lab = Lab::new();
    let domain = lab.domain("acme", "acme.com", "");
    let node = lab.node("n1", &lab.bundle(&domain, ""));
    let revocation = lab.path("rev.cbor");
    run(&[
        "revoke-admission",
        "--domain-key",
        s(&domain.join("domain_key.bin")),
        "--domain",
        s(&domain.join("domain.toml")),
        "--peer-id",
        &libp2p::PeerId::random().to_string(),
        "--out",
        s(&revocation),
    ])
    .ok();
    let data = node.data();
    run(&[
        "import-revocation",
        "--data-dir",
        s(&data),
        "--in",
        s(&revocation),
    ])
    .ok();
    let out = run_env(
        &["list-revocations", "--json", "--data-dir", s(&data)],
        &[("RUST_LOG", "trace")],
    )
    .ok();
    let lines: Vec<_> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{}", out.stdout);
    serde_json::from_str::<serde_json::Value>(lines[0]).unwrap();
}
