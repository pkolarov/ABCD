// SPDX-License-Identifier: MIT OR Apache-2.0
//! One login: runs `dds-pam-helper`, tells the person what to do and why it
//! did not work, and decides. The PAM entry points only pass this on.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::{HelperOutcome, ModuleArgs, Problem, TOUCH_LINE, TOUCH_LINE_ENV};

/// Longer than the helper needs with its own limits, so this only ends a
/// helper that hangs.
pub const HELPER_LIMIT: Duration = Duration::from_secs(150);

/// The helper's answer is one short JSON object.
const MAX_OUTPUT: usize = 64 * 1024;

/// Something to show to the person who is logging in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    Info(String),
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginResult {
    Allowed,
    Denied,
    /// The module cannot work on this machine at all.
    Broken,
}

/// Log `user` in. `show` puts a line on the login screen, `log` writes the
/// detail for the administrator. `remote`: the person is at another machine.
pub fn log_in(
    args: &ModuleArgs,
    user: &str,
    remote: bool,
    limit: Duration,
    show: &mut dyn FnMut(Notice),
    log: &mut dyn FnMut(&str),
) -> LoginResult {
    let name = printable(user);
    // Nobody has proved anything yet. The reason, and also that a touch is
    // awaited, would tell everybody on the network which accounts exist here
    // and use a security key, so it goes only to the log.
    let mut show = |notice| match notice {
        Notice::Error(_) if remote => show(Notice::Error(Problem::Other.text(&name))),
        Notice::Info(_) if remote => {}
        notice => show(notice),
    };
    let Some(helper) = args.resolve_helper() else {
        // Fail closed rather than open.
        show(Notice::Error(Problem::Incomplete.text(&name)));
        log("dds-pam-helper is not installed; set helper=PATH in the PAM configuration");
        return LoginResult::Broken;
    };

    let mut cmd = Command::new(&helper);
    // `su` and `sudo` pass on the environment of an ordinary user. The helper
    // looks up tools in PATH and runs as root, so it must not see that one.
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env(TOUCH_LINE_ENV, "1")
        .arg("--node-sock")
        .arg(args.resolved_node_sock())
        .arg("--user")
        .arg(user);
    if let Some(device_urn) = &args.device_urn {
        cmd.arg("--device-urn").arg(device_urn);
    }
    if args.debug {
        log(&format!("login of {name}: starting {}", helper.display()));
    }

    let mut on_touch = || show(Notice::Info("Touch your security key to log in.".into()));
    let (problem, detail) = match run_helper(cmd, limit, &mut on_touch) {
        Ok((true, Some(outcome))) if outcome_authorizes(&outcome, user) => {
            if args.debug {
                log(&format!("login of {name}: allowed"));
            }
            return LoginResult::Allowed;
        }
        Ok((_, Some(outcome))) => (
            outcome.problem.unwrap_or(Problem::Other),
            outcome
                .error
                .unwrap_or_else(|| "the helper did not confirm this account".into()),
        ),
        Ok((_, None)) => (Problem::Other, "the helper gave no answer".into()),
        Err(e) => (Problem::Other, format!("{}: {e}", helper.display())),
    };
    show(Notice::Error(problem.text(&name)));
    log(&format!("login of {name} failed: {}", printable(&detail)));
    LoginResult::Denied
}

/// **F4 (2026-09-07 security review).** A helper outcome authenticates
/// `pam_user` only when the helper succeeded *and* the node authorized the
/// DDS subject for exactly that Unix account. A success without an
/// `authorized_user`, or for a different account, is a failure.
pub fn outcome_authorizes(outcome: &HelperOutcome, pam_user: &str) -> bool {
    outcome.ok && outcome.authorized_user.as_deref() == Some(pam_user)
}

/// Names and node answers end up on a terminal and in the system log, where
/// control characters, line separators and direction marks could fake other
/// lines or names. The same characters as `dds_core::text::can_forge`; this
/// module links nothing of DDS.
fn printable(s: &str) -> String {
    let can_forge = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{2028}' | '\u{2029}'
                | '\u{061C}' | '\u{200E}' | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}')
    };
    s.chars()
        .map(|c| if can_forge(c) { '?' } else { c })
        .collect()
}

/// Runs the helper and calls `on_touch` when it waits for a touch. Returns
/// whether it exited with success, and its answer.
fn run_helper(
    mut cmd: Command,
    limit: Duration,
    on_touch: &mut dyn FnMut(),
) -> Result<(bool, Option<HelperOutcome>), String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not be started: {e}"))?;
    let deadline = Instant::now() + limit;
    let ended = read_output(&mut child, deadline, on_touch)
        .and_then(|out| Ok((out, wait_until(&mut child, deadline)?)));
    if ended.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let (out, status) = ended?;
    let answer = out
        .split(|b| *b == b'\n')
        .rfind(|line| !line.is_empty())
        .and_then(HelperOutcome::from_stdout);
    Ok((status.success(), answer))
}

const TOO_LATE: &str = "did not finish in time and was stopped";

/// The helper ends right after its answer; one that does not must not hold up
/// the login either.
fn wait_until(child: &mut Child, deadline: Instant) -> Result<ExitStatus, String> {
    loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("wait: {e}"))? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(TOO_LATE.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Reads until the helper closes its output. `poll(2)` and not a thread,
/// because this runs inside programs like `sshd` and `su`.
fn read_output(
    child: &mut Child,
    deadline: Instant,
    on_touch: &mut dyn FnMut(),
) -> Result<Vec<u8>, String> {
    let mut stdout = child.stdout.take().ok_or("no output pipe")?;
    let mut out = Vec::new();
    let mut touch_shown = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut fd = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd that lives across the call.
        match unsafe { libc::poll(&mut fd, 1, left.as_millis().min(60_000) as libc::c_int) } {
            0 if left > Duration::from_secs(60) => continue,
            0 => return Err(TOO_LATE.into()),
            n if n < 0 => {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll: {e}"));
            }
            _ => {}
        }
        let mut buf = [0u8; 4096];
        match stdout.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("read: {e}")),
        }
        if out.len() > MAX_OUTPUT {
            return Err("wrote too much output".into());
        }
        if !touch_shown && out.starts_with(format!("{TOUCH_LINE}\n").as_bytes()) {
            touch_shown = true;
            on_touch();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A stand-in for the helper: a shell script. Returns what the module
    /// decides, what the person sees and what is logged.
    fn log_in_with(script: &str, user: &str) -> (LoginResult, Vec<Notice>, Vec<String>) {
        log_in_within(Duration::from_secs(60), script, user)
    }

    fn log_in_within(
        limit: Duration,
        script: &str,
        user: &str,
    ) -> (LoginResult, Vec<Notice>, Vec<String>) {
        log_in_args(limit, &stub(script), user, false)
    }

    /// The module arguments that make it run `script`.
    fn stub(script: &str) -> ModuleArgs {
        // One file for all tests, which runs what it gets as --node-sock: macOS
        // examines every new program for seconds before it starts.
        static STUB: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let stub = STUB.get_or_init(|| {
            let path = std::env::temp_dir().join(format!("pam-dds-{}.sh", std::process::id()));
            // Written by a child process: a file that this process has open for
            // writing could be inherited by another test's child, and then it
            // cannot be started ("text file busy").
            let made = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"printf '#!/bin/sh\neval "$2"\n' > "$0"; chmod 700 "$0""#,
                ])
                .arg(&path)
                .status()
                .unwrap();
            assert!(made.success());
            path
        });
        ModuleArgs {
            helper_path: Some(stub.display().to_string()),
            node_sock: script.into(),
            ..Default::default()
        }
    }

    fn log_in_args(
        limit: Duration,
        args: &ModuleArgs,
        user: &str,
        remote: bool,
    ) -> (LoginResult, Vec<Notice>, Vec<String>) {
        let (mut shown, mut logged) = (Vec::new(), Vec::new());
        let result = log_in(
            args,
            user,
            remote,
            limit,
            &mut |n| shown.push(n),
            &mut |l| logged.push(l.to_string()),
        );
        (result, shown, logged)
    }

    #[test]
    fn a_name_cannot_fake_other_text_on_the_login_screen() {
        assert_eq!(printable("Zo\u{eb} \u{674e}"), "Zo\u{eb} \u{674e}");
        for c in [
            '\n', '\u{1b}', '\u{2028}', '\u{202e}', '\u{2066}', '\u{200e}',
        ] {
            assert_eq!(printable(&format!("a{c}b")), "a?b", "{c:?}");
        }
    }

    #[test]
    fn the_person_is_asked_to_touch_the_key() {
        let (result, shown, logged) = log_in_with(
            r#"[ "$DDS_PAM_TOUCH_LINE" = 1 ] && echo touch
               echo '{"ok":true,"authorized_user":"alice"}'"#,
            "alice",
        );
        assert_eq!(result, LoginResult::Allowed, "{logged:?}");
        assert_eq!(
            shown,
            [Notice::Info("Touch your security key to log in.".into())]
        );
    }

    #[test]
    fn a_refused_login_says_why_and_logs_the_detail() {
        for (problem, says) in [
            ("no_key", "No security key found. Plug it in and try again."),
            (
                "wrong_key",
                "That security key is not registered for alice.",
            ),
            (
                "node_down",
                "The DDS service on this machine is not running. Contact your administrator.",
            ),
            (
                "no_access",
                "This program may not use the DDS service on this machine.",
            ),
            (
                "not_set_up",
                "alice is not set up for security-key login on this machine.",
            ),
            ("not_touched", "was not touched in time. Try again."),
            // From a newer helper.
            ("something_new", "Security-key login did not work."),
        ] {
            let (result, shown, logged) = log_in_with(
                &format!(
                    r#"echo '{{"ok":false,"error":"the detail","problem":"{problem}"}}'; exit 1"#
                ),
                "alice",
            );
            assert_eq!(result, LoginResult::Denied, "{problem}");
            let [Notice::Error(text)] = &shown[..] else {
                panic!("{problem}: {shown:?}");
            };
            assert!(text.contains(says), "{problem}: {text}");
            assert_eq!(logged, ["login of alice failed: the detail"], "{problem}");
        }
    }

    /// F4: no answer other than a success for exactly this account logs in.
    #[test]
    fn only_a_success_for_this_account_logs_in() {
        for script in [
            r#"echo '{"ok":true,"authorized_user":"bob"}'"#,
            r#"echo '{"ok":true}'"#,
            r#"echo '{"ok":true,"authorized_user":"alice"}'; exit 1"#,
            r#"echo '{"ok":true,"authorized_user":"alice"}'; echo no"#,
            "true",
            "echo touch",
            "kill -9 $$",
        ] {
            let (result, shown, logged) = log_in_with(script, "alice");
            assert_eq!(result, LoginResult::Denied, "{script}");
            assert!(matches!(shown.last(), Some(Notice::Error(_))), "{script}");
            assert_eq!(logged.len(), 1, "{script}");
        }
    }

    #[test]
    fn a_helper_that_hangs_is_stopped() {
        let start = Instant::now();
        let (result, shown, logged) = log_in_within(
            Duration::from_secs(1),
            "echo touch; exec sleep 100",
            "alice",
        );
        assert!(start.elapsed() < Duration::from_secs(50));
        assert_eq!(result, LoginResult::Denied);
        assert!(matches!(shown.last(), Some(Notice::Error(_))), "{shown:?}");
        assert!(logged[0].contains("did not finish in time"), "{logged:?}");
    }

    /// It has answered, but its process does not end.
    #[test]
    fn a_helper_that_does_not_end_is_stopped() {
        let start = Instant::now();
        let (result, _, logged) = log_in_within(
            Duration::from_secs(2),
            r#"echo '{"ok":true,"authorized_user":"alice"}'; exec sleep 100 >&-"#,
            "alice",
        );
        assert!(start.elapsed() < Duration::from_secs(50));
        assert_eq!(result, LoginResult::Denied);
        assert!(logged[0].contains("did not finish in time"), "{logged:?}");
    }

    /// Whoever tries names over SSH must not learn which ones are set up.
    #[test]
    fn a_person_at_another_machine_learns_no_reason() {
        let answer = |problem: &str| {
            format!(r#"echo touch; echo '{{"ok":false,"error":"why","problem":"{problem}"}}'"#)
        };
        for problem in ["not_set_up", "no_key", "wrong_key", "node_down"] {
            let limit = Duration::from_secs(60);
            let (result, shown, logged) =
                log_in_args(limit, &stub(&answer(problem)), "alice", true);
            assert_eq!(result, LoginResult::Denied);
            assert_eq!(shown, [Notice::Error(Problem::Other.text(""))], "{problem}");
            assert_eq!(logged, ["login of alice failed: why"], "{problem}");
        }
    }

    #[test]
    fn a_missing_helper_is_reported() {
        let args = ModuleArgs {
            helper_path: Some("/nonexistent/dds-pam-helper".into()),
            ..Default::default()
        };
        let (result, shown, logged) = log_in_args(Duration::from_secs(5), &args, "alice", false);
        assert_ne!(result, LoginResult::Allowed);
        assert!(matches!(&shown[..], [Notice::Error(_)]));
        assert!(
            logged[0].contains("/nonexistent/dds-pam-helper"),
            "{logged:?}"
        );
        assert!(logged[0].contains("could not be started"), "{logged:?}");
    }

    /// The helper runs as root and looks up tools in PATH.
    #[test]
    fn the_helper_does_not_get_the_users_environment() {
        let (_, _, logged) = log_in_with(
            r#"echo "{\"ok\":false,\"error\":\"$PATH $HOME\"}""#,
            "alice",
        );
        assert_eq!(
            logged,
            ["login of alice failed: /usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "]
        );
    }

    #[test]
    fn a_name_cannot_fake_lines_in_the_log() {
        let (_, shown, logged) = log_in_with(
            r#"printf '%s\n' '{"ok":false,"error":"a\nb","problem":"not_set_up"}'"#,
            "x\nroot logged in\u{1b}[2J",
        );
        assert_eq!(logged, ["login of x?root logged in?[2J failed: a?b"]);
        assert!(matches!(&shown[..], [Notice::Error(t)] if !t.contains(char::is_control)));
    }
}

#[cfg(test)]
mod authz_tests {
    use super::*;

    fn outcome(ok: bool, user: Option<&str>) -> HelperOutcome {
        HelperOutcome {
            ok,
            session_id: Some("sess-1".into()),
            error: None,
            authorized_user: user.map(str::to_owned),
            problem: None,
        }
    }

    #[test]
    fn success_requires_the_requested_account() {
        assert!(outcome_authorizes(&outcome(true, Some("alice")), "alice"));
        assert!(!outcome_authorizes(&outcome(true, Some("alice")), "root"));
        assert!(!outcome_authorizes(&outcome(true, None), "alice"));
        assert!(!outcome_authorizes(&outcome(false, Some("alice")), "alice"));
    }
}
