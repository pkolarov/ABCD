// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! DDS PAM authentication module (`pam_dds.so`).
//!
//! ## Overview
//!
//! This crate is compiled as a `cdylib` and loaded by the Linux-PAM
//! framework when a service is configured to use `pam_dds`.  The module:
//!
//! 1. Reads the username from the PAM stack (`pam_get_item(PAM_USER)`).
//! 2. Spawns [`dds-pam-helper`] as a subprocess, passing the username and
//!    the dds-node socket path as arguments.
//! 3. The helper performs the FIDO2 challenge/response flow against the
//!    local `dds-node` HTTP API and writes a JSON result object to stdout.
//! 4. If the helper exits with code 0 and the stdout is valid JSON, the
//!    module returns `PAM_SUCCESS`; otherwise `PAM_AUTH_ERR`.
//! 5. While this runs, the person sees when to touch the key and, if it did
//!    not work, why. The detail goes to the system log (`authpriv`).
//!
//! ## PAM configuration snippet
//!
//! ```text
//! auth sufficient pam_dds.so node_sock=/var/lib/dds/dds.sock helper=/usr/lib/dds/dds-pam-helper
//! ```
//!
//! `sufficient`, in front of the password module: with `required` nobody can
//! log in, not even an administrator to repair it, while the DDS service is
//! stopped.
//!
//! Supported module arguments:
//!
//! | Argument | Default | Description |
//! |---|---|---|
//! | `node_sock=PATH` | `/var/lib/dds/dds.sock` | Path to the dds-node Unix socket |
//! | `helper=PATH` | auto-detected | Path to `dds-pam-helper` binary |
//! | `device_urn=URN` | `DeviceUrn` from `/etc/dds/policy-agent.json` | Device URN for the node's account-authorization check (F4) |
//! | `debug` | off | Also log starts and successful logins via `syslog(3)`; failures are always logged |

#[cfg(unix)]
pub mod conversation;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(unix)]
pub mod login;

// Re-export the PAM entry points so they appear at the crate root.
#[cfg(target_os = "linux")]
pub use linux::{pam_sm_acct_mgmt, pam_sm_authenticate, pam_sm_setcred};

// ─── shared helpers (compile on all platforms for `cargo test`) ───────────────

/// Candidate directories searched for `dds-pam-helper` when the `helper=`
/// module argument is not provided.
pub const HELPER_SEARCH_PATHS: &[&str] = &[
    "/usr/lib/dds/dds-pam-helper",
    "/usr/local/lib/dds/dds-pam-helper",
    "/usr/libexec/dds-pam-helper",
    "/usr/local/libexec/dds-pam-helper",
];

/// Default dds-node Unix socket path.
pub const DEFAULT_NODE_SOCK: &str = "/var/lib/dds/dds.sock";

/// Parse module arguments (`argc`/`argv` pairs forwarded by the PAM
/// framework) into a typed [`ModuleArgs`] struct.
///
/// The slice entries are expected to have the form `key=value` or bare
/// flags like `debug`.
pub fn parse_module_args(args: &[&str]) -> ModuleArgs {
    let mut out = ModuleArgs::default();
    for arg in args {
        if let Some(v) = arg.strip_prefix("node_sock=") {
            out.node_sock = v.to_owned();
        } else if let Some(v) = arg.strip_prefix("helper=") {
            out.helper_path = Some(v.to_owned());
        } else if let Some(v) = arg.strip_prefix("device_urn=") {
            out.device_urn = Some(v.to_owned());
        } else if *arg == "debug" {
            out.debug = true;
        }
    }
    out
}

/// Resolved module arguments after parsing the PAM config line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ModuleArgs {
    /// Path to the dds-node Unix socket.
    pub node_sock: String,
    /// Explicit path to `dds-pam-helper`, or `None` to auto-detect.
    pub helper_path: Option<String>,
    /// **F4 (2026-09-07 security review)**: device URN the node
    /// authorizes the (subject, account) tuple against. When unset the
    /// helper reads `DeviceUrn` from `/etc/dds/policy-agent.json`.
    pub device_urn: Option<String>,
    /// Whether verbose debug logging is enabled.
    pub debug: bool,
}

impl ModuleArgs {
    /// Return the `node_sock` path, falling back to [`DEFAULT_NODE_SOCK`].
    pub fn resolved_node_sock(&self) -> &str {
        if self.node_sock.is_empty() {
            DEFAULT_NODE_SOCK
        } else {
            &self.node_sock
        }
    }

    /// Find the `dds-pam-helper` binary to execute.
    ///
    /// Returns the explicit path if one was supplied, otherwise searches
    /// [`HELPER_SEARCH_PATHS`] and returns the first match that exists.
    pub fn resolve_helper(&self) -> Option<std::path::PathBuf> {
        if let Some(explicit) = &self.helper_path {
            return Some(std::path::PathBuf::from(explicit));
        }
        for candidate in HELPER_SEARCH_PATHS {
            let p = std::path::Path::new(candidate);
            if p.exists() {
                return Some(p.to_owned());
            }
        }
        None
    }
}

/// With [`TOUCH_LINE_ENV`] set, the helper prints this line before its outcome
/// when it waits for a touch.
pub const TOUCH_LINE: &str = "touch";

/// Set by the PAM module. Without it stdout stays a single JSON object, which
/// SSH wrapper scripts parse as a whole. A variable and not an option, because
/// an older helper refuses options that it does not know.
pub const TOUCH_LINE_ENV: &str = "DDS_PAM_TOUCH_LINE";

/// Why a login did not work, for the person in front of the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    NoKey,
    WrongKey,
    NotTouched,
    NodeDown,
    NodeSilent,
    /// The program does not run as root, for example a screen lock.
    NoAccess,
    /// The account is not mapped to a registered person.
    NotSetUp,
    /// Something is missing on this machine.
    Incomplete,
    /// Also anything a newer helper reports.
    #[serde(other)]
    Other,
}

impl Problem {
    pub fn text(self, user: &str) -> String {
        match self {
            Problem::NoKey => "No security key found. Plug it in and try again.".into(),
            Problem::WrongKey => format!("That security key is not registered for {user}."),
            Problem::NotTouched => "The security key was not touched in time. Try again.".into(),
            Problem::NodeDown => "The DDS service on this machine is not running. Contact your \
                 administrator."
                .into(),
            Problem::NodeSilent => {
                "The DDS service on this machine does not answer. Try again; if \
                 it stays like this, contact your administrator."
                    .into()
            }
            Problem::NoAccess => "This program may not use the DDS service on this machine. \
                 Contact your administrator."
                .into(),
            Problem::NotSetUp => format!(
                "{user} is not set up for security-key login on this machine. Contact your \
                 administrator."
            ),
            Problem::Incomplete => "Security-key login is not installed completely on this \
                 machine. Contact your administrator."
                .into(),
            Problem::Other => "Security-key login did not work. Try again; if it stays like this, \
                 contact your administrator."
                .into(),
        }
    }
}

/// Outcome returned by the helper subprocess, serialised as JSON on stdout.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct HelperOutcome {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// **F4 (2026-09-07 security review)**: the Unix account the node
    /// authorized the authenticated DDS subject for. The PAM module
    /// returns `PAM_SUCCESS` only when this equals `PAM_USER`; a helper
    /// outcome without it is treated as a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_user: Option<String>,
    /// What to tell the person; `error` is the detail for the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
}

impl HelperOutcome {
    /// Try to parse helper stdout as a [`HelperOutcome`].  Returns `None`
    /// when the bytes are not valid UTF-8 or not valid JSON.
    pub fn from_stdout(bytes: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(bytes).ok()?;
        serde_json::from_str(s).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_empty() {
        let a = parse_module_args(&[]);
        assert_eq!(a, ModuleArgs::default());
        assert_eq!(a.resolved_node_sock(), DEFAULT_NODE_SOCK);
    }

    #[test]
    fn parse_args_node_sock() {
        let a = parse_module_args(&["node_sock=/tmp/test.sock"]);
        assert_eq!(a.node_sock, "/tmp/test.sock");
        assert_eq!(a.resolved_node_sock(), "/tmp/test.sock");
    }

    #[test]
    fn parse_args_device_urn() {
        let a = parse_module_args(&["device_urn=urn:vouchsafe:device.abc"]);
        assert_eq!(a.device_urn.as_deref(), Some("urn:vouchsafe:device.abc"));
    }

    #[test]
    fn helper_outcome_carries_authorized_user() {
        let json = r#"{"ok":true,"session_id":"sess-1","authorized_user":"alice"}"#;
        let out = HelperOutcome::from_stdout(json.as_bytes()).unwrap();
        assert_eq!(out.authorized_user.as_deref(), Some("alice"));
        // An older helper without the field parses, but carries no authorization.
        let legacy = HelperOutcome::from_stdout(br#"{"ok":true,"session_id":"sess-1"}"#).unwrap();
        assert!(legacy.ok);
        assert!(legacy.authorized_user.is_none());
    }

    #[test]
    fn parse_args_helper_and_debug() {
        let a = parse_module_args(&["helper=/usr/bin/my-helper", "debug"]);
        assert_eq!(a.helper_path.as_deref(), Some("/usr/bin/my-helper"));
        assert!(a.debug);
    }

    #[test]
    fn parse_args_unknown_flags_are_ignored() {
        let a = parse_module_args(&["unknown_flag", "future_option=42"]);
        assert_eq!(a, ModuleArgs::default());
    }

    #[test]
    fn resolve_helper_explicit_path() {
        let a = ModuleArgs {
            helper_path: Some("/custom/helper".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            a.resolve_helper(),
            Some(std::path::PathBuf::from("/custom/helper"))
        );
    }

    #[test]
    fn helper_outcome_parse_success() {
        let json = r#"{"ok":true,"session_id":"sess-abc123"}"#;
        let out = HelperOutcome::from_stdout(json.as_bytes()).unwrap();
        assert!(out.ok);
        assert_eq!(out.session_id.as_deref(), Some("sess-abc123"));
    }

    #[test]
    fn helper_outcome_parse_failure() {
        let json = r#"{"ok":false,"error":"no enrolled credential for user"}"#;
        let out = HelperOutcome::from_stdout(json.as_bytes()).unwrap();
        assert!(!out.ok);
        assert!(out.error.is_some());
    }

    #[test]
    fn helper_outcome_parse_invalid_returns_none() {
        assert!(HelperOutcome::from_stdout(b"not json").is_none());
        assert!(HelperOutcome::from_stdout(b"").is_none());
    }

    #[test]
    fn resolved_node_sock_default() {
        let a = ModuleArgs::default();
        assert_eq!(a.resolved_node_sock(), DEFAULT_NODE_SOCK);
    }
}
