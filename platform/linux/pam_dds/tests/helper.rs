// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs `dds-pam-helper` against a stand-in node on a Unix socket, with
//! stand-ins for the libfido2 tools.
#![cfg(unix)]

use pam_dds::{HelperOutcome, Problem, TOUCH_LINE, TOUCH_LINE_ENV};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        // Short: a socket path has room for about 100 characters.
        let path = std::env::temp_dir().join(format!("dph{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const TWO_KEYS: &str = "/dev/key1: vendor=0x1, product=0x1 (One)\n\
                        /dev/key2: vendor=0x1, product=0x1 (Two)";

/// Only /dev/key2 knows the credential "cred2".
const ASSERT: &str = r#"for device; do :; done
read hash; read rp; read cred
echo "$* $cred" >> "$TEST_LOG"
if [ "$device" != /dev/key2 ] || [ "$cred" != Y3JlZDI= ]; then
  echo 'fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS' >&2
  exit 1
fi
printf '%s\n%s\nQQE=\nc2ln\n' "$hash" "$rp""#;

/// The folder with the stand-in tools. All tests share it, because macOS
/// examines every new program for seconds before it starts.
fn tools() -> &'static Path {
    static TOOLS: OnceLock<PathBuf> = OnceLock::new();
    TOOLS.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("dph{}-tools", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, script) in [
            ("fido2-token", r#"echo "$TEST_KEYS""#),
            ("fido2-assert", ASSERT),
        ] {
            // Written by a child process, see the note in login.rs.
            let made = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"printf '#!/bin/sh\n%s\n' "$1" > "$0"; chmod 700 "$0""#,
                ])
                .arg(dir.join(name))
                .arg(script)
                .status()
                .unwrap();
            assert!(made.success());
        }
        dir
    })
}

/// Answers like dds-node; alice is mapped to the credentials `known`.
fn node(sock: &Path, known: &[&str], authorize: (u16, &'static str)) {
    let candidates: Vec<_> = known
        .iter()
        .map(|c| {
            serde_json::json!({"subject_urn": "urn:a", "credential_id": c,
                "rp_id": "dds.local", "display_name": "Alice"})
        })
        .collect();
    let options = serde_json::json!({"username": "alice", "candidates": candidates}).to_string();
    let listener = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut head = Vec::new();
            let mut byte = [0u8];
            while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |n| n.trim().parse().unwrap());
            stream.read_exact(&mut vec![0; length]).unwrap();
            let (status, body) = match head.split(' ').nth(1).unwrap() {
                "/v1/session/challenge" => {
                    (200, r#"{"challenge_id":"c","challenge_b64url":"AAAA"}"#)
                }
                "/v1/session/assert" => (
                    200,
                    r#"{"session_id":"s","expires_at":1,"token_cbor_b64":"AA=="}"#,
                ),
                "/v1/linux/account/authorize" => authorize,
                p if p.starts_with("/v1/linux/account/login-options?") => (200, &*options),
                p => panic!("unexpected request {p}"),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
}

fn helper(dir: &Path, keys: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dds-pam-helper"));
    c.env_remove(TOUCH_LINE_ENV)
        .env("PATH", format!("{}:/usr/bin:/bin", tools().display()))
        .env("TEST_KEYS", keys)
        .env("TEST_LOG", dir.join("assert.log"))
        .args(["--user", "alice", "--device-urn", "urn:d", "--node-sock"])
        .arg(dir.join("n.sock"));
    c
}

/// What the PAM module sees: whether a touch was asked for, and the answer.
fn run(dir: &Path, keys: &str) -> (bool, HelperOutcome) {
    let out = helper(dir, keys).env(TOUCH_LINE_ENV, "1").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let (touch, answer) = match text.strip_prefix(&format!("{TOUCH_LINE}\n")) {
        Some(rest) => (true, rest),
        None => (false, &*text),
    };
    let outcome = HelperOutcome::from_stdout(answer.as_bytes()).unwrap_or_else(|| panic!("{text}"));
    assert_eq!(out.status.success(), outcome.ok);
    (touch, outcome)
}

const OK: (u16, &str) = (
    200,
    r#"{"subject_urn":"urn:a","username":"alice","policy_id":"p"}"#,
);

/// The registered key is the second one, and it knows only the second of
/// alice's registrations.
#[test]
fn the_right_key_of_two_is_found_and_only_it_is_touched() {
    let dir = Dir::new();
    node(&dir.0.join("n.sock"), &["Y3JlZDE", "Y3JlZDI"], OK);
    let (touch, outcome) = run(&dir.0, TWO_KEYS);
    assert!(touch);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.authorized_user.as_deref(), Some("alice"));
    let log = std::fs::read_to_string(dir.0.join("assert.log")).unwrap();
    let touched: Vec<_> = log.lines().filter(|l| l.starts_with("-G -p ")).collect();
    assert_eq!(touched, ["-G -p /dev/key2 Y3JlZDI="], "{log}");
}

/// The SSH wrapper in the Developer Guide parses the whole output as JSON.
#[test]
fn the_output_for_scripts_is_one_json_object() {
    let dir = Dir::new();
    node(&dir.0.join("n.sock"), &["Y3JlZDI"], OK);
    let out = helper(&dir.0, TWO_KEYS).output().unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["ok"], true);
    assert!(String::from_utf8_lossy(&out.stderr).contains("Touch your security key"));
}

#[test]
fn every_refusal_has_its_reason() {
    let refused = (403, "no matching account policy");
    for (known, keys, authorize, touch, problem) in [
        (&["Y3JlZDE"][..], TWO_KEYS, OK, false, Problem::WrongKey),
        (&["Y3JlZDI"], "", OK, false, Problem::NoKey),
        (&[], TWO_KEYS, OK, false, Problem::NotSetUp),
        (&["Y3JlZDI"], TWO_KEYS, refused, true, Problem::NotSetUp),
        (&["Y3JlZDI"], TWO_KEYS, (500, "x"), true, Problem::Other),
    ] {
        let dir = Dir::new();
        node(&dir.0.join("n.sock"), known, authorize);
        let (touched, outcome) = run(&dir.0, keys);
        assert!(!outcome.ok);
        assert_eq!(outcome.problem, Some(problem), "{outcome:?}");
        assert_eq!(touched, touch, "{outcome:?}");
        assert!(outcome.authorized_user.is_none());
        assert!(!outcome.error.unwrap().is_empty());
    }
}

#[test]
fn a_stopped_node_is_reported_without_asking_for_a_touch() {
    let dir = Dir::new();
    let (touch, outcome) = run(&dir.0, TWO_KEYS);
    assert!(!touch);
    assert_eq!(outcome.problem, Some(Problem::NodeDown), "{outcome:?}");
}

/// A screen lock often runs as the person. The node is fine then, so nobody
/// should look for a stopped service.
#[test]
fn a_program_without_rights_is_not_told_that_the_node_is_down() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new();
    let sock = dir.0.join("n.sock");
    node(&sock, &[], OK);
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
        return; // Root may use every socket.
    }
    let (touch, outcome) = run(&dir.0, TWO_KEYS);
    assert!(!touch);
    assert_eq!(outcome.problem, Some(Problem::NoAccess), "{outcome:?}");
}
