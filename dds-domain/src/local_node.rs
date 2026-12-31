//! What a command-line tool needs to know about the `dds-node` it talks
//! to: where the installed node listens, and how to tell a person in plain
//! words why the node could not be reached or why it said no.
//!
//! Shared by `dds` and `dds-fido2` so both find the same node and explain
//! the same problem in the same way. Everything here is a pure function of
//! its arguments (the operating system included), so the texts are tested
//! for every platform on any build machine.

use std::path::Path;

/// Environment variable that names the node to talk to.
pub const NODE_URL_ENV: &str = "DDS_NODE_URL";

/// Where a node listens when its config does not say otherwise.
const LOOPBACK_URL: &str = "http://127.0.0.1:5551";

/// Operating system a message or a default is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl HostOs {
    /// The system this program was built for.
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            HostOs::MacOs
        } else if cfg!(target_os = "linux") {
            HostOs::Linux
        } else if cfg!(windows) {
            HostOs::Windows
        } else {
            HostOs::Other
        }
    }

    /// Unix socket the package configures as `network.api_addr`.
    pub const fn packaged_socket(self) -> Option<&'static str> {
        match self {
            HostOs::MacOs => Some("/Library/Application Support/DDS/dds.sock"),
            HostOs::Linux => Some("/var/lib/dds/dds.sock"),
            HostOs::Windows | HostOs::Other => None,
        }
    }

    /// Folder where the package keeps the node's keys and store.
    pub const fn packaged_data_dir(self) -> Option<&'static str> {
        match self {
            HostOs::MacOs => Some("/Library/Application Support/DDS/node-data"),
            HostOs::Linux => Some("/var/lib/dds/node"),
            HostOs::Windows => Some("C:\\ProgramData\\DDS\\node-data"),
            HostOs::Other => None,
        }
    }

    /// Address used when nothing else is known. The MSI configures
    /// `pipe:dds-api`; elsewhere this is the node's own default.
    const fn fallback_url(self) -> &'static str {
        match self {
            HostOs::Windows => "pipe:dds-api",
            _ => LOOPBACK_URL,
        }
    }

    /// How to repeat a command with the rights the node asks for.
    pub const fn elevate(self) -> &'static str {
        match self {
            HostOs::Windows => "Open a terminal as Administrator and run the command again.",
            _ => "Run the command again with sudo.",
        }
    }

    /// How the first administrator of a domain is set up.
    pub const fn first_admin_setup(self) -> &'static str {
        match self {
            HostOs::Windows => {
                "On the PC where the domain was created, choose Admin Setup in the DDS tray menu."
            }
            _ => "Run `sudo dds-enroll-admin` on the machine where the domain was created.",
        }
    }

    /// How this machine gets the key of an administrator of its own.
    pub const fn approve_here(self) -> &'static str {
        match self {
            HostOs::Windows => {
                "open the DDS Console, choose \"Manage people & admins\" and then \"Make THIS PC \
                 able to approve\""
            }
            _ => "run `sudo dds-user` and choose \"Make THIS machine able to approve things\"",
        }
    }

    /// How a machine of a domain that has an administrator gets one, too.
    pub const fn next_admin_setup(self) -> &'static str {
        match self {
            HostOs::Windows => {
                "On another PC of the domain, open the DDS Console, choose \"Manage people & \
                 admins\" and then \"Make THIS PC able to approve\"."
            }
            _ => {
                "To create one on this machine, too, run `sudo dds-user` and choose \"Make THIS \
                 machine able to approve things\"."
            }
        }
    }

    /// Command that shows whether the node is healthy.
    pub const fn check_node(self) -> &'static str {
        match self {
            HostOs::Windows => "`Get-Service DdsNode`",
            _ => "`sudo dds-status`",
        }
    }

    /// Command that stops the installed node.
    pub const fn stop_node(self) -> &'static str {
        match self {
            HostOs::MacOs => "sudo launchctl bootout system/com.dds.node",
            HostOs::Linux | HostOs::Other => "sudo systemctl stop dds-node",
            HostOs::Windows => "Stop-Service DdsNode",
        }
    }

    /// Command that starts the installed node.
    pub const fn start_node(self) -> &'static str {
        match self {
            HostOs::MacOs => {
                "sudo launchctl bootstrap system /Library/LaunchDaemons/com.dds.node.plist"
            }
            HostOs::Linux | HostOs::Other => "sudo systemctl start dds-node",
            HostOs::Windows => "Start-Service DdsNode",
        }
    }
}

/// Decide which node to talk to: the `--node-url` flag, then
/// `DDS_NODE_URL`, then the installed node's socket when it is there, then
/// the node's default address. `present` is [`present_or_hidden`] outside
/// tests.
pub fn resolve_node_url(
    flag: Option<&str>,
    env: Option<&str>,
    os: HostOs,
    present: impl Fn(&str) -> bool,
) -> String {
    let given = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if let Some(url) = given(flag).or_else(|| given(env)) {
        return url;
    }
    match os.packaged_socket() {
        Some(sock) if present(sock) => format!("unix:{sock}"),
        _ => os.fallback_url().to_string(),
    }
}

/// True when `path` exists, and also when its folder may not be read: an
/// installed node keeps its folder private, and picking the socket is what
/// lets the person be told to use sudo.
pub fn present_or_hidden(path: &str) -> bool {
    match std::fs::symlink_metadata(Path::new(path)) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// Refuse addresses that would send requests unencrypted to another
/// computer, and explain addresses that cannot work at all.
///
/// L-6: requests carry session tokens and admin ceremonies, so plain
/// `http://` is only allowed to this machine. The host is taken from the
/// authority part, and user info (`http://127.0.0.1@elsewhere/`) is
/// refused, so a crafted address cannot pass as loopback.
pub fn check_node_url(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("unix:") || lower.starts_with("pipe:") {
        return Ok(());
    }
    let Some(rest) = lower.strip_prefix("http://") else {
        if url.starts_with('/') {
            return Err(format!(
                "\"{url}\" is a file path, not a node address. \
                 Did you mean --node-url \"unix:{url}\"?"
            ));
        }
        if url.starts_with("\\\\") {
            return Err(format!(
                "\"{url}\" is a pipe path, not a node address. \
                 Did you mean --node-url \"pipe:{url}\"?"
            ));
        }
        return Err(format!(
            "\"{url}\" is not a node address. It must start with http://, https://, unix: or pipe:."
        ));
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    let host = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => &authority[..=end],
            None => authority,
        }
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    if !authority.contains('@') && matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Ok(());
    }
    let shown = authority.rsplit('@').next().unwrap_or(authority);
    Err(format!(
        "Refusing to send data unencrypted to '{shown}'. \
         Use https://, or run the command on the node itself."
    ))
}

/// Why no answer came back from the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReachProblem {
    /// The operating system refused access to the socket or pipe.
    PermissionDenied,
    /// Nothing is listening at the address.
    NotRunning,
    /// Connected, but no answer within this many seconds.
    TimedOut(u64),
    /// The Windows pipe stayed occupied for this many seconds.
    Busy(u64),
    /// Anything else, with the short technical reason.
    Other(String),
}

impl ReachProblem {
    /// Classify the I/O error of a failed connection.
    pub fn from_io(e: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        match e.kind() {
            ErrorKind::PermissionDenied => ReachProblem::PermissionDenied,
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => ReachProblem::NotRunning,
            _ => ReachProblem::Other(e.to_string()),
        }
    }

    /// Whether trying again later can help without the person doing anything.
    pub fn is_temporary(&self) -> bool {
        !matches!(self, ReachProblem::PermissionDenied)
    }
}

/// Say why the node at `url` could not be used and what to do about it.
pub fn reach_message(problem: &ReachProblem, url: &str, os: HostOs) -> String {
    let check = os.check_node();
    match problem {
        ReachProblem::PermissionDenied => format!(
            "You do not have permission to use the DDS node at {url}. {}",
            os.elevate()
        ),
        ReachProblem::NotRunning => format!(
            "The DDS node is not running, or is not listening at {url}. Check it with {check}. \
             If it uses another address, pass --node-url with the api_addr value from dds.toml."
        ),
        ReachProblem::TimedOut(secs) => format!(
            "The DDS node at {url} did not answer within {secs} seconds. It may be busy or stuck. \
             Check it with {check}, then restart the service if this keeps happening."
        ),
        ReachProblem::Busy(secs) => format!(
            "The DDS node at {url} is busy and did not accept a connection within {secs} seconds. \
             Try again."
        ),
        ReachProblem::Other(detail) => format!(
            "The connection to the DDS node at {url} failed. Check it with {check}. ({detail})"
        ),
    }
}

/// A refusal or failure reported by the node.
#[derive(Debug, Clone)]
pub struct NodeError {
    pub status: u16,
    /// Short machine-readable code, when the node sent one.
    pub code: Option<String>,
    /// Sentence for the person, when the node sent one.
    pub message: Option<String>,
    /// The whole answer, for fields such as `existing_urn`.
    pub body: serde_json::Value,
}

impl NodeError {
    /// Read an error answer. Nodes up to 1.8.4 send only `error`, which is
    /// either a code or already a sentence; some answers have no body.
    pub fn parse(status: u16, body: &[u8]) -> Self {
        let json: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let field = |name: &str| {
            json.get(name)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let mut message = field("message");
        let mut code = field("error");
        if code.as_deref().is_some_and(|c| c.contains(' ')) {
            let sentence = code.take();
            message = message.or(sentence);
        }
        Self {
            status,
            code,
            message,
            body: json,
        }
    }

    pub fn is(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }

    /// Text field of the answer, e.g. `existing_urn`.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.body.get(name).and_then(|v| v.as_str())
    }

    /// The sentence to show: the node's own, else one for the code, else one
    /// for the kind of failure. The code follows in brackets for support.
    pub fn text(&self, os: HostOs) -> String {
        let sentence = self.message.clone().unwrap_or_else(|| {
            self.code
                .as_deref()
                .and_then(|c| code_sentence(c, os))
                .unwrap_or_else(|| status_sentence(self.status, os))
        });
        match &self.code {
            Some(code) => format!("{} (code: {code})", end_sentence(&sentence)),
            None if self.message.is_some() => end_sentence(&sentence),
            None => format!("{} (HTTP {})", end_sentence(&sentence), self.status),
        }
    }
}

fn end_sentence(s: &str) -> String {
    let s = s.trim_end();
    if s.ends_with(['.', '!', '?']) {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// Fallback sentences for the node's error codes. A current node sends its
/// own `message`; these cover older nodes and codes without one.
fn code_sentence(code: &str, os: HostOs) -> Option<String> {
    let elevate = os.elevate();
    let logs = match os {
        HostOs::Linux => "See `sudo journalctl -u dds-node -n 20` for the reason.",
        HostOs::MacOs => "See the end of /var/log/dds/dds-node.out for the reason.",
        _ => "See the DDS node log for the reason.",
    };
    Some(match code {
        "not_authorized" => {
            format!("This action needs administrator rights on this machine. {elevate}")
        }
        "auth_failed" => "The node did not accept the security-key response. Start the step again \
             and use the key that was registered."
            .to_string(),
        "permission_denied" => format!(
            "The node refused. Usually this admin is not trusted on this machine yet ({}), may \
             not approve this kind of access, or there is nothing to revoke. {logs}",
            os.approve_here()
        ),
        "invalid_input" | "invalid_request" => {
            "The node could not use the request: a value is missing or malformed.".to_string()
        }
        "invalid_label" => {
            "The name is not usable. Use letters, digits, dots, dashes or underscores.".to_string()
        }
        "subject_not_found" => "The node does not know this person or machine. Check the URN: \
             `dds cp enrolled-users` lists people, `dds platform devices` lists machines."
            .to_string(),
        "not_a_domain_admin" => format!(
            "This security key belongs to an admin this machine does not trust. To set one up \
             here, {}; then ask a trusted admin to promote it.",
            os.approve_here()
        ),
        "approval_right_missing" => "This admin may not give this kind of approval. Ask the first \
             admin of the domain to do it."
            .to_string(),
        "admin_key_not_on_this_machine" => format!(
            "The security key is right, but this admin's signing key is on another machine. \
             Approve from the machine where the admin was set up, or set one up here: {}.",
            os.approve_here()
        ),
        "nothing_to_revoke" => {
            "This person has no active approval from this admin, so there is nothing to revoke."
                .to_string()
        }
        "pin_required" => "The node needs proof that it is really you: use the key's PIN or \
             fingerprint, not only a touch."
            .to_string(),
        "admin_exists" => format!(
            "This domain already has an administrator. {}",
            os.next_admin_setup()
        ),
        "setup_not_opened" => format!(
            "Admin setup was not opened on this machine. {}",
            os.first_admin_setup()
        ),
        "setup_not_saved" => format!(
            "The node could not save the new admin, so nothing was changed. Check free disk space \
             and try again. {logs}"
        ),
        "unknown_purpose" => "The node does not know this kind of approval. Common ones are \
             dds:session (sign in) and dds:admin (administrator)."
            .to_string(),
        "already_enrolled" => "This security key is already registered.".to_string(),
        "not_approved" => {
            "The security key is right, but nobody has approved this person yet.".to_string()
        }
        "challenge_expired" => "This step took too long. Start it again.".to_string(),
        "no_account_policy" => {
            "No policy gives this person an account on this machine.".to_string()
        }
        "account_policy_conflict" => "More than one policy gives this person an account on this \
             machine. Keep only one of them."
            .to_string(),
        "publisher_not_authorized" => {
            "This node is not allowed to publish this kind of policy yet.".to_string()
        }
        "unknown_field" => {
            "The document has a setting DDS does not know. Nothing was published.".to_string()
        }
        "empty_policy" => {
            "The document would do nothing: it has no policy_id, or no section for this platform. \
             Nothing was published."
                .to_string()
        }
        "version_not_newer" => "This version is not newer than the published one, so devices \
             would ignore it. Raise \"version\" and publish again."
            .to_string(),
        "publish_failed" => format!("The node could not publish the change. {logs}"),
        "publish_timeout" => "The node did not confirm the change in time. Check whether it \
             arrived before you repeat the command."
            .to_string(),
        "network_part_down" => format!(
            "The part of the node that talks to other machines is not running. Restart the DDS \
             node. {logs}"
        ),
        "response_too_large" => {
            "The answer is too large for one request. Ask for fewer entries.".to_string()
        }
        "records_unreadable" | "nothing_known_yet" => format!(
            "The node does not know all policies right now, so it gives out no list. Policies that \
             are applied stay as they are. {logs}"
        ),
        "busy" => "The node is busy. Try again in a moment.".to_string(),
        "internal_error" => format!("The node hit an internal error. {logs}"),
        _ => return None,
    })
}

fn status_sentence(status: u16, os: HostOs) -> String {
    match status {
        401 => code_sentence("auth_failed", os),
        403 => code_sentence("permission_denied", os),
        404 | 405 => Some(
            "The node does not know this request. It is probably older than this tool. Update DDS \
             on this machine"
                .to_string(),
        ),
        400 | 415 | 422 => Some(
            "The node could not read the request. The tool and the node may be different \
             versions. Update DDS on this machine"
                .to_string(),
        ),
        413 => code_sentence("response_too_large", os),
        500 => code_sentence("internal_error", os),
        503 => Some(format!(
            "The node cannot do this right now. Check it with {}",
            os.check_node()
        )),
        _ => None,
    }
    .unwrap_or_else(|| "The node refused the request".to_string())
}

/// Names of people and devices come from other machines. A line break, a
/// terminal code or a direction mark in one could fake other lines or other
/// names, so each is shown as `?`.
pub fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if dds_core::text::can_forge(c) { '?' } else { c })
        .collect()
}

/// `YYYY-MM-DD` in UTC. Howard Hinnant's `civil_from_days`.
pub fn utc_date(epoch_secs: u64) -> String {
    let z = (epoch_secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// What happened with a change that other machines need to hear about.
///
/// `None` means there is nothing to warn about: the change was sent, or an
/// older node did not say how many machines it reached.
pub fn sharing_note(published: bool, peers_reached: Option<u64>, revoked: bool) -> Option<String> {
    let mut note = match (published, peers_reached) {
        (false, _) => "Saved on this machine, but it could not be shared with other machines. \
                       Run `sudo dds-verify-replication`."
            .to_string(),
        (true, Some(0)) => "Saved on this machine. No other machine is connected right now; they \
                            will receive it when they reconnect."
            .to_string(),
        (true, _) => return None,
    };
    if revoked {
        note.push_str(" Until then other machines may still accept this person.");
    }
    Some(note)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [HostOs; 4] = [HostOs::MacOs, HostOs::Linux, HostOs::Windows, HostOs::Other];

    #[test]
    fn a_name_cannot_start_a_line_or_send_terminal_codes() {
        assert_eq!(
            one_line("pc\r\n  urn:x   <- THIS\u{1b}[2J\u{9b}1m"),
            "pc??  urn:x   <- THIS?[2J?1m"
        );
        assert_eq!(one_line("a\u{202e}b\u{2028}c"), "a?b?c");
        assert_eq!(one_line("Zoë Müller 李"), "Zoë Müller 李");
    }

    #[test]
    fn flag_wins_then_environment_then_packaged_socket_then_default() {
        let there = |_: &str| true;
        let absent = |_: &str| false;
        let r = |f, e, os, p: fn(&str) -> bool| resolve_node_url(f, e, os, p);
        assert_eq!(
            r(
                Some("http://localhost:1"),
                Some("unix:/e"),
                HostOs::Linux,
                there
            ),
            "http://localhost:1"
        );
        assert_eq!(r(None, Some("unix:/e"), HostOs::Linux, there), "unix:/e");
        // An empty variable is the same as none.
        assert_eq!(
            r(None, Some("  "), HostOs::Linux, there),
            "unix:/var/lib/dds/dds.sock"
        );
        assert_eq!(
            r(None, None, HostOs::MacOs, there),
            "unix:/Library/Application Support/DDS/dds.sock"
        );
        assert_eq!(r(None, None, HostOs::Linux, absent), LOOPBACK_URL);
        assert_eq!(r(None, None, HostOs::MacOs, absent), LOOPBACK_URL);
        assert_eq!(r(None, None, HostOs::Windows, absent), "pipe:dds-api");
    }

    #[test]
    fn a_missing_file_is_absent_and_an_unreadable_folder_counts_as_present() {
        assert!(!present_or_hidden("/nonexistent-dds-test/dds.sock"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("dds-hidden-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            let hidden = present_or_hidden(dir.join("dds.sock").to_str().unwrap());
            // Root can read every folder, so the file is simply missing for it.
            let readable = std::fs::read_dir(&dir).is_ok();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(hidden, !readable);
        }
    }

    #[test]
    fn only_this_machine_may_be_reached_without_encryption() {
        for ok in [
            "http://127.0.0.1:5551",
            "http://localhost:5551/",
            "http://LOCALHOST",
            "http://[::1]:5551",
            "https://node.example:443",
            "unix:/var/lib/dds/dds.sock",
            "pipe:dds-api",
        ] {
            assert!(check_node_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://10.0.0.1:5551",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1@evil.example",
            "http://127.0.0.1:80@evil.example/",
            "http://[::2]:5551",
            "http://[::1",
        ] {
            let e = check_node_url(bad).unwrap_err();
            assert!(
                e.contains("Refusing to send data unencrypted"),
                "{bad}: {e}"
            );
            assert!(!e.contains("L-6"), "{e}");
        }
    }

    #[test]
    fn a_bare_path_gets_the_right_spelling() {
        let e = check_node_url("/var/lib/dds/dds.sock").unwrap_err();
        assert!(
            e.contains("Did you mean --node-url \"unix:/var/lib/dds/dds.sock\"?"),
            "{e}"
        );
        assert!(
            check_node_url("\\\\.\\pipe\\dds-api")
                .unwrap_err()
                .contains("pipe:\\\\.\\pipe\\dds-api")
        );
        assert!(
            check_node_url("dds.local:5551")
                .unwrap_err()
                .contains("must start with")
        );
    }

    #[test]
    fn reach_messages_say_what_to_do() {
        let url = "unix:/var/lib/dds/dds.sock";
        let denied = reach_message(&ReachProblem::PermissionDenied, url, HostOs::Linux);
        assert!(denied.contains("permission") && denied.contains("sudo"));
        let denied = reach_message(&ReachProblem::PermissionDenied, url, HostOs::Windows);
        assert!(denied.contains("as Administrator") && !denied.contains("sudo"));
        let down = reach_message(&ReachProblem::NotRunning, url, HostOs::Linux);
        assert!(down.contains("not running") && down.contains(url) && down.contains("dds-status"));
        let stuck = reach_message(&ReachProblem::TimedOut(15), url, HostOs::MacOs);
        assert!(stuck.contains("did not answer within 15 seconds") && stuck.contains("stuck"));
        assert!(reach_message(&ReachProblem::Busy(5), url, HostOs::Windows).contains("busy"));
    }

    #[test]
    fn io_errors_are_sorted_into_what_a_person_can_act_on() {
        use std::io::{Error, ErrorKind};
        let of = |k: ErrorKind| ReachProblem::from_io(&Error::from(k));
        assert_eq!(
            of(ErrorKind::PermissionDenied),
            ReachProblem::PermissionDenied
        );
        assert_eq!(of(ErrorKind::NotFound), ReachProblem::NotRunning);
        assert_eq!(of(ErrorKind::ConnectionRefused), ReachProblem::NotRunning);
        assert!(matches!(
            of(ErrorKind::ConnectionReset),
            ReachProblem::Other(_)
        ));
        assert!(of(ErrorKind::NotFound).is_temporary());
        assert!(!of(ErrorKind::PermissionDenied).is_temporary());
    }

    #[test]
    fn node_errors_become_sentences() {
        let t = |s: u16, b: &str| NodeError::parse(s, b.as_bytes()).text(HostOs::Linux);
        // Current node: its own sentence, plus the code for support.
        assert_eq!(
            t(
                409,
                r#"{"error":"nothing_to_revoke","message":"Nothing to do"}"#
            ),
            "Nothing to do. (code: nothing_to_revoke)"
        );
        // Older node: only the code.
        let e = t(403, r#"{"error":"not_authorized"}"#);
        assert!(
            e.starts_with("This action needs administrator rights"),
            "{e}"
        );
        assert!(e.contains("sudo"), "{e}");
        assert!(t(401, r#"{"error":"auth_failed"}"#).contains("Start the step again"));
        assert!(t(403, r#"{"error":"permission_denied"}"#).contains("sudo dds-user"));
        assert!(t(500, r#"{"error":"internal_error"}"#).contains("journalctl -u dds-node"));
        // Windows has no `sudo` and no `dds-user`.
        for code in [
            "permission_denied",
            "not_a_domain_admin",
            "admin_key_not_on_this_machine",
        ] {
            let body = format!(r#"{{"error":"{code}"}}"#);
            let said = NodeError::parse(403, body.as_bytes()).text(HostOs::Windows);
            assert!(said.contains("Make THIS PC able to approve"), "{said}");
            assert!(!said.contains("sudo"), "{said}");
        }
        // Older node: a sentence in `error`.
        assert_eq!(
            t(400, r#"{"error":"device_urn is required"}"#),
            "device_urn is required."
        );
        // An unknown code never stands alone.
        assert_eq!(
            t(418, r#"{"error":"teapot"}"#),
            "The node refused the request. (code: teapot)"
        );
        // No body, plain text, HTML.
        assert!(t(503, "").contains("cannot do this right now"));
        assert!(t(422, "Failed to deserialize the JSON body").contains("different versions"));
        assert!(t(404, "").contains("older than this tool"));
        assert!(t(502, "<html>").starts_with("The node refused the request. (HTTP 502)"));
    }

    #[test]
    fn every_contract_code_has_a_sentence_on_every_system() {
        for code in [
            "not_authorized",
            "invalid_request",
            "subject_not_found",
            "not_a_domain_admin",
            "approval_right_missing",
            "admin_key_not_on_this_machine",
            "nothing_to_revoke",
            "pin_required",
            "admin_exists",
            "setup_not_opened",
            "setup_not_saved",
            "unknown_purpose",
            "invalid_label",
            "already_enrolled",
            "not_approved",
            "challenge_expired",
            "no_account_policy",
            "account_policy_conflict",
            "publisher_not_authorized",
            "unknown_field",
            "empty_policy",
            "version_not_newer",
            "publish_failed",
            "publish_timeout",
            "network_part_down",
            "response_too_large",
            "busy",
            "records_unreadable",
            "nothing_known_yet",
            "internal_error",
        ] {
            for os in ALL {
                let s = code_sentence(code, os).unwrap_or_else(|| panic!("{code}"));
                assert!(s.len() > 20 && !s.contains("  "), "{code}: {s}");
                assert!(!code.contains('_') || !s.contains(code), "{code}: {s}");
            }
        }
    }

    #[test]
    fn a_locked_admin_setup_names_what_to_do_on_that_system() {
        let s = |os| code_sentence("setup_not_opened", os).unwrap();
        assert!(s(HostOs::Linux).contains("Run `sudo dds-enroll-admin`"));
        assert!(s(HostOs::MacOs).contains("Run `sudo dds-enroll-admin`"));
        assert!(s(HostOs::Windows).contains("Admin Setup in the DDS tray menu"));
        assert!(!s(HostOs::Windows).contains("sudo"));

        let s = |os| code_sentence("admin_exists", os).unwrap();
        assert!(s(HostOs::Windows).contains("\"Make THIS PC able to approve\""));
        for os in [HostOs::Linux, HostOs::MacOs] {
            assert!(s(os).contains("Make THIS machine able to approve things"));
        }
    }

    #[test]
    fn sharing_note_covers_the_four_cases() {
        assert_eq!(sharing_note(true, Some(3), true), None);
        assert_eq!(sharing_note(true, None, true), None);
        let alone = sharing_note(true, Some(0), false).unwrap();
        assert!(alone.contains("No other machine is connected right now"));
        assert!(!alone.contains("may still accept"));
        let failed = sharing_note(false, None, true).unwrap();
        assert!(failed.contains("could not be shared"));
        assert!(failed.contains("other machines may still accept this person"));
    }
}
