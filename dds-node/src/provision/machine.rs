//! The machine side of provisioning: where the packages keep their files,
//! how their services are started, and the calls to the local API.
//!
//! Everything that touches the machine goes through [`System`], and the
//! operating system is a parameter, so every branch is tested on any host.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;

use crate::http::DevicesResponse;
use crate::service::EnrolledDevice;

/// The operating systems DDS is packaged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Linux,
    Windows,
}

impl Os {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Os::MacOs
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Linux
        }
    }

    fn label(self) -> &'static str {
        match self {
            Os::MacOs => "macOS",
            Os::Linux => "Linux",
            Os::Windows => "Windows",
        }
    }
}

/// Result of a program that was run.
#[derive(Debug, Clone, Default)]
pub struct Ran {
    pub ok: bool,
    /// stdout, or the reason when it failed.
    pub text: String,
}

/// Everything the start and registration steps do to the machine.
pub trait System {
    fn run(&self, program: &str, args: &[&str]) -> Ran;
    fn exists(&self, path: &str) -> bool;
    /// One request to the local API: status code and body.
    fn http(
        &self,
        api: &ApiAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> std::io::Result<(u16, String)>;
    /// Wait before asking again.
    fn pause(&self);
    fn hostname(&self) -> String;
    /// As people know it, e.g. "15.6" or "Debian GNU/Linux 12 (bookworm)".
    fn os_version(&self) -> String;
}

/// The machine this program runs on.
pub struct ThisMachine;

impl System for ThisMachine {
    fn run(&self, program: &str, args: &[&str]) -> Ran {
        match std::process::Command::new(program).args(args).output() {
            Ok(out) => {
                let text = if out.status.success() {
                    out.stdout
                } else {
                    out.stderr
                };
                Ran {
                    ok: out.status.success(),
                    text: String::from_utf8_lossy(&text).trim().to_string(),
                }
            }
            Err(e) => Ran {
                ok: false,
                text: format!("{program}: {}", crate::config::io_reason(&e)),
            },
        }
    }

    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn http(
        &self,
        api: &ApiAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> std::io::Result<(u16, String)> {
        // Registering a device writes to disk and talks to the swarm; a
        // busy small machine may take a while.
        let patience = Some(Duration::from_secs(30));
        match api {
            #[cfg(unix)]
            ApiAddr::Unix(socket) => {
                let stream = std::os::unix::net::UnixStream::connect(socket)?;
                stream.set_read_timeout(patience)?;
                stream.set_write_timeout(patience)?;
                exchange(stream, "localhost", method, path, body)
            }
            #[cfg(not(unix))]
            ApiAddr::Unix(_) => Err(std::io::ErrorKind::Unsupported.into()),
            ApiAddr::Tcp(addr) => {
                let stream = std::net::TcpStream::connect(addr)?;
                stream.set_read_timeout(patience)?;
                stream.set_write_timeout(patience)?;
                exchange(stream, addr, method, path, body)
            }
        }
    }

    fn pause(&self) {
        std::thread::sleep(Duration::from_secs(1));
    }

    fn hostname(&self) -> String {
        short_hostname(&own_hostname().unwrap_or_default())
    }

    fn os_version(&self) -> String {
        let found = if cfg!(target_os = "macos") {
            let ran = self.run("sw_vers", &["-productVersion"]);
            ran.ok.then_some(ran.text)
        } else {
            std::fs::read_to_string("/etc/os-release")
                .ok()
                .and_then(|text| pretty_name(&text))
        };
        found
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "unknown".into())
    }
}

/// The name of a Linux system, from its `/etc/os-release`.
fn pretty_name(os_release: &str) -> Option<String> {
    let value = os_release
        .lines()
        .find_map(|l| l.trim().strip_prefix("PRETTY_NAME="))?;
    Some(value.trim_matches(['"', '\'']).to_string())
}

/// One HTTP exchange on an open connection. HTTP/1.0 on purpose: the server
/// closes the connection after the answer and never sends it in chunks, so
/// no HTTP client is needed for three small local requests.
fn exchange(
    mut stream: impl Read + Write,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> std::io::Result<(u16, String)> {
    let mut request = format!("{method} {path} HTTP/1.0\r\nHost: {host}\r\n");
    if let Some(body) = body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or_default());
    stream.write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    let answer = String::from_utf8_lossy(&answer);
    let bad = || std::io::Error::other("the answer is not HTTP");
    let (head, body) = answer.split_once("\r\n\r\n").ok_or_else(bad)?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    Ok((status, body.to_string()))
}

/// Address of the local API as written in `api_addr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiAddr {
    /// `unix:/path/to/sock`
    Unix(PathBuf),
    /// `host:port`
    Tcp(String),
}

impl From<&str> for ApiAddr {
    fn from(addr: &str) -> Self {
        match addr.strip_prefix("unix:") {
            Some(path) => ApiAddr::Unix(path.into()),
            None => ApiAddr::Tcp(addr.to_string()),
        }
    }
}

/// The full name of this machine, as the system has it.
#[cfg(unix)]
pub fn own_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for its whole length; the last byte is never
    // overwritten, so the result is always terminated.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0)?;
    Some(String::from_utf8_lossy(&buf[..end]).into_owned()).filter(|n| !n.is_empty())
}

/// The full name of this machine, as the system has it.
#[cfg(not(unix))]
pub fn own_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok().filter(|n| !n.is_empty())
}

/// The first part of the host name. Never empty: the device list shows it.
fn short_hostname(full: &str) -> String {
    match full.trim().split('.').next().unwrap_or_default().trim() {
        "" => "unknown".into(),
        name => name.into(),
    }
}

/// Where the packages keep the node's files.
pub struct Packaged {
    pub data_dir: PathBuf,
    /// Holds `dds.toml` and the API socket. The packaged service reads the
    /// config from here and nowhere else.
    pub config_dir: PathBuf,
}

pub fn packaged(os: Os) -> Packaged {
    match os {
        Os::MacOs => Packaged {
            data_dir: "/Library/Application Support/DDS/node-data".into(),
            config_dir: "/Library/Application Support/DDS".into(),
        },
        Os::Linux => Packaged {
            data_dir: "/var/lib/dds/node".into(),
            config_dir: "/var/lib/dds".into(),
        },
        Os::Windows => {
            let dds = PathBuf::from(
                std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()),
            )
            .join("DDS");
            Packaged {
                data_dir: dds.join("node-data"),
                config_dir: dds,
            }
        }
    }
}

/// The policy agent's settings files, in the order to look for them, and
/// the example to create the first one from.
pub struct AgentFiles {
    pub candidates: Vec<PathBuf>,
    pub example: Option<PathBuf>,
}

pub fn agent_files(os: Os, config_dir: &Path) -> AgentFiles {
    let mut candidates = Vec::new();
    let mut example = None;
    if os == Os::Linux && config_dir == packaged(Os::Linux).config_dir {
        candidates.push("/etc/dds/policy-agent.json".into());
        example = Some("/usr/share/doc/dds-linux/examples/policy-agent.json".into());
    }
    candidates.push(config_dir.join("appsettings.json"));
    if os == Os::Linux {
        candidates.push(config_dir.join("policy-agent.json"));
    }
    // The installed agent belongs to the node in the standard place.
    if os == Os::Windows && config_dir == packaged(Os::Windows).config_dir {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            // The MSI keeps it apart from the data in %ProgramData%.
            candidates.push(
                PathBuf::from(pf)
                    .join("DDS")
                    .join("config")
                    .join("appsettings.json"),
            );
        }
    }
    AgentFiles {
        candidates,
        example,
    }
}

/// How services are managed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manager {
    Launchd,
    Systemd,
    OpenRc,
    Missing,
}

fn manager(os: Os, sys: &dyn System) -> Manager {
    match os {
        Os::MacOs => Manager::Launchd,
        // Present exactly when systemd is running, not merely installed.
        Os::Linux if sys.exists("/run/systemd/system") => Manager::Systemd,
        Os::Linux if sys.exists("/run/openrc") || sys.exists("/sbin/openrc-run") => Manager::OpenRc,
        Os::Linux | Os::Windows => Manager::Missing,
    }
}

/// Why the node was not started. Both hold a sentence without a remedy.
#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    /// There is no service to start; a person has to run the node.
    NoService(String),
    Failed(String),
}

/// Enable and (re)start the packaged node service, and the helper that
/// restarts a stuck node.
pub fn start_node(os: Os, sys: &dyn System) -> Result<(), StartError> {
    let not_installed = |service: &str| {
        Err(StartError::NoService(format!(
            "The service {service} is not installed."
        )))
    };
    match manager(os, sys) {
        Manager::Launchd => {
            if !sys.exists(&launchd_plist("com.dds.node")) {
                return not_installed("com.dds.node");
            }
            launchd_start(sys, "com.dds.node").map_err(StartError::Failed)?;
            // Best effort, as in the first machine's setup: the node works
            // without its watchdog.
            if sys.exists(&launchd_plist("com.dds.watchdog")) {
                let _ = launchd_start(sys, "com.dds.watchdog");
            }
            Ok(())
        }
        Manager::Systemd => {
            sys.run("systemctl", &["daemon-reload"]);
            if !sys.run("systemctl", &["cat", "dds-node.service"]).ok {
                return not_installed("dds-node.service");
            }
            systemd_start(sys, "dds-node.service").map_err(StartError::Failed)?;
            sys.run("systemctl", &["enable", "--now", "dds-watchdog.timer"]);
            Ok(())
        }
        Manager::OpenRc => {
            if !sys.exists("/etc/init.d/dds-node") {
                return not_installed("dds-node");
            }
            openrc_start(sys, "dds-node").map_err(StartError::Failed)
        }
        Manager::Missing => Err(StartError::NoService(
            "This system has no systemd or OpenRC.".into(),
        )),
    }
}

/// Is the policy agent's service installed on this machine?
pub fn agent_installed(os: Os, sys: &dyn System) -> bool {
    match manager(os, sys) {
        Manager::Launchd => sys.exists(&launchd_plist("com.dds.policyagent")),
        Manager::Systemd => {
            sys.run("systemctl", &["cat", "dds-policy-agent.service"])
                .ok
        }
        Manager::OpenRc => sys.exists("/etc/init.d/dds-policy-agent"),
        Manager::Missing => false,
    }
}

/// Enable and (re)start the policy agent. `Ok(false)` when it is not
/// installed on this machine.
pub fn start_agent(os: Os, sys: &dyn System) -> Result<bool, String> {
    if !agent_installed(os, sys) {
        return Ok(false);
    }
    match manager(os, sys) {
        Manager::Launchd => launchd_start(sys, "com.dds.policyagent")?,
        Manager::Systemd => {
            systemd_start(sys, "dds-policy-agent.service")?;
            // A start of a simple service succeeds even when the program
            // ends right away, e.g. over a bad setting. Look again.
            sys.pause();
            sys.pause();
            let active = sys.run("systemctl", &["is-active", "dds-policy-agent.service"]);
            if !active.ok {
                return Err("dds-policy-agent.service stopped again".into());
            }
        }
        Manager::OpenRc => {
            openrc_start(sys, "dds-policy-agent")?;
            sys.pause();
            sys.pause();
            if !openrc_runs(sys, "dds-policy-agent") {
                return Err("dds-policy-agent stopped again".into());
            }
        }
        Manager::Missing => return Ok(false),
    }
    Ok(true)
}

fn launchd_plist(label: &str) -> String {
    format!("/Library/LaunchDaemons/{label}.plist")
}

fn launchd_start(sys: &dyn System, label: &str) -> Result<(), String> {
    let plist = launchd_plist(label);
    let service = format!("system/{label}");
    sys.run("launchctl", &["enable", &service]);
    if sys.run("launchctl", &["bootstrap", "system", &plist]).ok {
        return Ok(());
    }
    // `bootstrap` also fails when the service is loaded already; then it
    // has to be restarted to read the new files.
    let restarted = sys.run("launchctl", &["kickstart", "-k", &service]);
    if restarted.ok {
        return Ok(());
    }
    Err(refused(label, &restarted))
}

fn systemd_start(sys: &dyn System, unit: &str) -> Result<(), String> {
    let enabled = sys.run("systemctl", &["enable", unit]);
    let started = sys.run("systemctl", &["restart", unit]);
    if !started.ok {
        return Err(refused(unit, &started));
    }
    if !enabled.ok {
        return Err(format!(
            "{unit} runs, but will not start after a reboot: {}.",
            first_line(&enabled.text)
        ));
    }
    Ok(())
}

fn openrc_start(sys: &dyn System, service: &str) -> Result<(), String> {
    // Reports success when it was added before.
    let added = sys.run("rc-update", &["add", service, "default"]);
    let started = sys.run("rc-service", &[service, "restart"]);
    if !started.ok {
        return Err(refused(service, &started));
    }
    if !added.ok {
        return Err(format!(
            "{service} runs, but will not start after a reboot: {}.",
            first_line(&added.text)
        ));
    }
    Ok(())
}

/// OpenRC says "started" also while a program that ended waits for its next
/// start. supervise-daemon notes the program's process ID here.
fn openrc_runs(sys: &dyn System, service: &str) -> bool {
    if !sys.run("rc-service", &[service, "status"]).ok {
        return false;
    }
    let noted = sys.run(
        "cat",
        &[&format!("/run/openrc/options/{service}/child_pid")],
    );
    match noted.text.trim().parse::<u32>() {
        Ok(pid) if noted.ok => sys.exists(&format!("/proc/{pid}")),
        // Not noted: go by the status alone.
        _ => true,
    }
}

fn refused(service: &str, ran: &Ran) -> String {
    match first_line(&ran.text) {
        "" => format!("The service {service} did not start."),
        reason => format!("The service {service} did not start: {reason}."),
    }
}

fn first_line(text: &str) -> &str {
    text.lines()
        .next()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.')
}

/// Where to read why the node does not work.
pub fn log_place(os: Os, sys: &dyn System) -> &'static str {
    match (os, manager(os, sys)) {
        (Os::Linux, Manager::Systemd) => "journalctl -u dds-node",
        (Os::Windows, _) => "%ProgramData%\\DDS\\logs\\dds-node.log",
        _ => "/var/log/dds/dds-node.err",
    }
}

/// The command that shows why the policy agent does not run.
pub fn agent_status_command(os: Os, sys: &dyn System) -> &'static str {
    match manager(os, sys) {
        Manager::Launchd => "sudo launchctl print system/com.dds.policyagent",
        Manager::OpenRc => "sudo rc-service dds-policy-agent status",
        _ => "sudo systemctl status dds-policy-agent",
    }
}

/// Is the node answering?
pub fn api_answers(sys: &dyn System, api: &ApiAddr) -> bool {
    matches!(sys.http(api, "GET", "/v1/status", None), Ok((200, _)))
}

/// Give a starting node up to 30 seconds to answer.
pub fn wait_for_api(sys: &dyn System, api: &ApiAddr) -> bool {
    for _ in 0..30 {
        if api_answers(sys, api) {
            return true;
        }
        sys.pause();
    }
    false
}

/// The identity this machine registered earlier, if its node knows it:
/// either marked by the node itself, or `configured` in the policy agent's
/// settings and still on the node's list. Each registration creates a new
/// identity, so an existing one has to be found first.
pub fn registered_device(
    sys: &dyn System,
    api: &ApiAddr,
    configured: Option<&str>,
) -> Result<Option<EnrolledDevice>, String> {
    let mut all: DevicesResponse = get_json(sys, api, "/v1/devices")?;
    let position = |test: &dyn Fn(&EnrolledDevice) -> bool| all.devices.iter().position(test);
    let found = position(&|d| d.is_self)
        .or_else(|| position(&|d| Some(d.device_urn.as_str()) == configured));
    Ok(found.map(|i| all.devices.swap_remove(i)))
}

/// Names of the policies and software assignments that name this device by
/// its ID, not by a tag or an organization unit.
pub fn policies_naming(
    sys: &dyn System,
    os: Os,
    api: &ApiAddr,
    device_urn: &str,
) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for list in ["policies", "software"] {
        let path = format!(
            "/v1/{}/{list}?device_urn={}",
            os.label().to_lowercase(),
            query_value(device_urn)
        );
        let signed: serde_json::Value = get_json(sys, api, &path)?;
        let payload = signed["payload_b64"]
            .as_str()
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            .and_then(|json| serde_json::from_slice::<serde_json::Value>(&json).ok())
            .ok_or(UNREADABLE)?;
        for entry in payload[list].as_array().ok_or(UNREADABLE)? {
            let document = &entry["document"];
            let named = document["scope"]["identity_urns"].as_array();
            if named.is_some_and(|urns| urns.iter().any(|u| u == device_urn)) {
                let name = document["display_name"].as_str().unwrap_or("(no name)");
                names.push(format!("\"{name}\""));
            }
        }
    }
    Ok(names)
}

const UNREADABLE: &str = "the node's answer cannot be read";

fn get_json<T: serde::de::DeserializeOwned>(
    sys: &dyn System,
    api: &ApiAddr,
    path: &str,
) -> Result<T, String> {
    let (status, body) = sys
        .http(api, "GET", path, None)
        .map_err(|e| crate::config::io_reason(&e))?;
    if status != 200 {
        return Err(api_refusal(status, &body));
    }
    serde_json::from_str(&body).map_err(|_| UNREADABLE.to_string())
}

fn query_value(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' | b'~' | b':' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Register this machine with its own node. Returns the device's identity.
pub fn register_device(
    sys: &dyn System,
    os: Os,
    api: &ApiAddr,
    org_unit: Option<&str>,
    tags: &[String],
) -> Result<String, String> {
    let hostname = sys.hostname();
    let body = serde_json::json!({
        "label": hostname,
        "device_id": format!(
            "DDS-{}-{}",
            os.label().to_uppercase(),
            hostname.to_uppercase()
        ),
        "hostname": hostname,
        "os": os.label(),
        "os_version": sys.os_version(),
        "tpm_ek_hash": null,
        "org_unit": org_unit,
        "tags": tags,
    });
    let (status, answer) = sys
        .http(api, "POST", "/v1/enroll/device", Some(&body.to_string()))
        .map_err(|e| crate::config::io_reason(&e))?;
    if !(200..300).contains(&status) {
        return Err(api_refusal(status, &answer));
    }
    serde_json::from_str::<serde_json::Value>(&answer)
        .ok()
        .and_then(|v| v["urn"].as_str().map(str::to_string))
        .ok_or_else(|| "the node's answer names no device".to_string())
}

/// What the node said when it refused, as text for a person.
fn api_refusal(status: u16, body: &str) -> String {
    let json = serde_json::from_str::<serde_json::Value>(body).ok();
    let field = |name: &str| {
        json.as_ref()
            .and_then(|v| v[name].as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('.').to_string())
    };
    if let Some(message) = field("message") {
        return message;
    }
    // Nodes without `message`: 403 is the one refusal a person can fix.
    if status == 403 {
        return "this action needs administrator rights on this machine".into();
    }
    let detail = field("error").unwrap_or_else(|| first_line(body).chars().take(200).collect());
    if detail.is_empty() {
        format!("the node refused with code {status}")
    } else {
        format!("the node refused with code {status}: {detail}")
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A made-up machine. Programs succeed unless listed in `failing`.
    #[derive(Default)]
    pub(crate) struct FakeMachine {
        pub files: Vec<String>,
        /// Start of the command line -> reason.
        pub failing: Vec<(String, String)>,
        /// Start of the command line -> what it prints.
        pub printing: Vec<(String, String)>,
        /// API answers by path without the query; a path without one
        /// refuses the connection.
        pub answers: Vec<(String, u16, String)>,
        pub commands: RefCell<Vec<String>>,
        pub requests: RefCell<Vec<(String, String)>>,
        pub pauses: Cell<u32>,
        /// The API answers only after this many pauses.
        pub api_ready_after: u32,
    }

    impl FakeMachine {
        pub(crate) fn with_files(files: &[&str]) -> Self {
            Self {
                files: files.iter().map(|s| s.to_string()).collect(),
                ..Self::default()
            }
        }

        pub(crate) fn failing(mut self, command: &str, reason: &str) -> Self {
            self.failing.push((command.into(), reason.into()));
            self
        }

        pub(crate) fn answering(mut self, path: &str, status: u16, body: &str) -> Self {
            self.answers.push((path.into(), status, body.into()));
            self
        }

        pub(crate) fn commands(&self) -> String {
            self.commands.borrow().join("\n")
        }
    }

    impl System for FakeMachine {
        fn run(&self, program: &str, args: &[&str]) -> Ran {
            let line = format!("{program} {}", args.join(" "));
            self.commands.borrow_mut().push(line.clone());
            match self.failing.iter().find(|(c, _)| line.starts_with(c)) {
                Some((_, reason)) => Ran {
                    ok: false,
                    text: reason.clone(),
                },
                None => Ran {
                    ok: true,
                    text: self
                        .printing
                        .iter()
                        .find(|(c, _)| line.starts_with(c))
                        .map(|(_, text)| text.clone())
                        .unwrap_or_default(),
                },
            }
        }
        fn exists(&self, path: &str) -> bool {
            self.files.iter().any(|f| f == path)
        }
        fn http(
            &self,
            _: &ApiAddr,
            method: &str,
            path: &str,
            body: Option<&str>,
        ) -> std::io::Result<(u16, String)> {
            self.requests.borrow_mut().push((
                format!("{method} {path}"),
                body.unwrap_or_default().to_string(),
            ));
            if self.pauses.get() < self.api_ready_after {
                return Err(std::io::ErrorKind::ConnectionRefused.into());
            }
            self.answers
                .iter()
                .find(|(p, _, _)| p == path.split('?').next().unwrap())
                .map(|(_, s, b)| (*s, b.clone()))
                .ok_or_else(|| std::io::ErrorKind::ConnectionRefused.into())
        }
        fn pause(&self) {
            self.pauses.set(self.pauses.get() + 1);
        }
        fn hostname(&self) -> String {
            "test-host".into()
        }
        fn os_version(&self) -> String {
            "Debian GNU/Linux 12 (bookworm)".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeMachine;
    use super::*;

    const PLIST_NODE: &str = "/Library/LaunchDaemons/com.dds.node.plist";
    const PLIST_AGENT: &str = "/Library/LaunchDaemons/com.dds.policyagent.plist";
    const PLIST_WATCHDOG: &str = "/Library/LaunchDaemons/com.dds.watchdog.plist";

    #[test]
    fn linux_default_dirs_match_packaged_layout() {
        let p = packaged(Os::Linux);
        assert_eq!(p.data_dir, Path::new("/var/lib/dds/node"));
        assert_eq!(p.config_dir, Path::new("/var/lib/dds"));
        // The packaged services have to read the very file provision writes.
        let platform = Path::new(env!("CARGO_MANIFEST_DIR")).join("../platform");
        let unit =
            std::fs::read_to_string(platform.join("linux/packaging/systemd/dds-node.service"))
                .unwrap();
        assert!(unit.contains("dds-node run /var/lib/dds/dds.toml"));
        let openrc =
            std::fs::read_to_string(platform.join("linux/packaging/openrc/dds-node")).unwrap();
        assert!(openrc.contains("run /var/lib/dds/dds.toml"));
    }

    #[test]
    fn the_name_of_a_linux_system_is_read_from_os_release() {
        let text = "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\n";
        assert_eq!(pretty_name(text).unwrap(), "Debian GNU/Linux 12 (bookworm)");
        assert_eq!(pretty_name("PRETTY_NAME=Arch\n").unwrap(), "Arch");
        assert_eq!(pretty_name("ID=x\n"), None);
        assert_ne!(ThisMachine.os_version(), std::env::consts::ARCH);
    }

    #[test]
    fn linux_start_uses_service_manager() {
        let systemd = FakeMachine::with_files(&["/run/systemd/system"]);
        start_node(Os::Linux, &systemd).unwrap();
        assert_eq!(
            systemd.commands(),
            "systemctl daemon-reload\n\
             systemctl cat dds-node.service\n\
             systemctl enable dds-node.service\n\
             systemctl restart dds-node.service\n\
             systemctl enable --now dds-watchdog.timer"
        );

        let openrc = FakeMachine::with_files(&["/run/openrc", "/etc/init.d/dds-node"]);
        start_node(Os::Linux, &openrc).unwrap();
        assert_eq!(
            openrc.commands(),
            "rc-update add dds-node default\nrc-service dds-node restart"
        );

        let neither = FakeMachine::default();
        assert_eq!(
            start_node(Os::Linux, &neither),
            Err(StartError::NoService(
                "This system has no systemd or OpenRC.".into()
            ))
        );
        assert_eq!(neither.commands(), "", "nothing is started by hand");
    }

    #[test]
    fn a_service_that_does_not_start_is_an_error_with_the_reason() {
        let m = FakeMachine::with_files(&["/run/systemd/system"]).failing(
            "systemctl restart",
            "Job for dds-node.service failed.\nSee x",
        );
        assert_eq!(
            start_node(Os::Linux, &m),
            Err(StartError::Failed(
                "The service dds-node.service did not start: Job for dds-node.service failed."
                    .into()
            ))
        );
        let m = FakeMachine::with_files(&["/run/systemd/system"]).failing("systemctl cat", "none");
        assert_eq!(
            start_node(Os::Linux, &m),
            Err(StartError::NoService(
                "The service dds-node.service is not installed.".into()
            ))
        );
        let m = FakeMachine::with_files(&[PLIST_NODE])
            .failing("launchctl bootstrap", "Bootstrap failed: 5")
            .failing("launchctl kickstart", "");
        assert_eq!(
            start_node(Os::MacOs, &m),
            Err(StartError::Failed(
                "The service com.dds.node did not start.".into()
            ))
        );
        assert_eq!(
            start_node(Os::MacOs, &FakeMachine::default()),
            Err(StartError::NoService(
                "The service com.dds.node is not installed.".into()
            ))
        );
    }

    #[test]
    fn macos_starts_the_node_and_its_watchdog() {
        let m = FakeMachine::with_files(&[PLIST_NODE, PLIST_WATCHDOG]);
        start_node(Os::MacOs, &m).unwrap();
        let ran = m.commands();
        assert!(ran.contains(&format!("launchctl bootstrap system {PLIST_NODE}")));
        assert!(ran.contains(&format!("launchctl bootstrap system {PLIST_WATCHDOG}")));

        // Already loaded: restarted instead.
        let m = FakeMachine::with_files(&[PLIST_NODE]).failing("launchctl bootstrap", "loaded");
        start_node(Os::MacOs, &m).unwrap();
        assert!(
            m.commands()
                .contains("launchctl kickstart -k system/com.dds.node")
        );
    }

    #[test]
    fn the_agent_is_started_where_it_is_installed() {
        assert_eq!(start_agent(Os::MacOs, &FakeMachine::default()), Ok(false));
        let m = FakeMachine::with_files(&[PLIST_AGENT]);
        assert_eq!(start_agent(Os::MacOs, &m), Ok(true));

        let m = FakeMachine::with_files(&["/run/systemd/system"]);
        assert_eq!(start_agent(Os::Linux, &m), Ok(true));
        assert!(
            m.commands()
                .contains("systemctl enable dds-policy-agent.service")
        );
        let m = FakeMachine::with_files(&["/run/systemd/system"]).failing("systemctl cat", "none");
        assert_eq!(start_agent(Os::Linux, &m), Ok(false));
        // Started, but gone two seconds later.
        let m =
            FakeMachine::with_files(&["/run/systemd/system"]).failing("systemctl is-active", "");
        assert!(start_agent(Os::Linux, &m).is_err());

        let alpine = |files: &[&str]| {
            let mut m = FakeMachine::with_files(files);
            m.files
                .extend(["/run/openrc", "/etc/init.d/dds-policy-agent"].map(String::from));
            m
        };
        let noted = "cat /run/openrc/options/dds-policy-agent/child_pid".to_string();
        assert_eq!(start_agent(Os::Linux, &alpine(&[])), Ok(true));
        let mut m = alpine(&["/proc/4711"]);
        m.printing.push((noted.clone(), "4711\n".into()));
        assert_eq!(start_agent(Os::Linux, &m), Ok(true));
        assert_eq!(m.pauses.get(), 2);
        // It ended and waits for the next start: OpenRC says "started".
        let mut m = alpine(&[]);
        m.printing.push((noted, "4711\n".into()));
        assert!(start_agent(Os::Linux, &m).is_err());
        // It was given up.
        let m = alpine(&[]).failing("rc-service dds-policy-agent status", "");
        assert!(start_agent(Os::Linux, &m).is_err());
    }

    /// A second or test node pinned its own key in the installed agent's
    /// settings, and that agent then refused the real node's answers.
    #[test]
    fn another_node_leaves_the_installed_windows_agent_alone() {
        let _g = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let before = std::env::var_os("ProgramFiles");
        // SAFETY: TEST_ENV_LOCK is held.
        unsafe { std::env::set_var("ProgramFiles", "installed") };
        let of = |dir: &Path| agent_files(Os::Windows, dir).candidates.len();
        let found = (of(&packaged(Os::Windows).config_dir), of(Path::new("test")));
        match before {
            Some(old) => unsafe { std::env::set_var("ProgramFiles", old) },
            None => unsafe { std::env::remove_var("ProgramFiles") },
        }
        assert_eq!(found, (2, 1));
    }

    #[test]
    fn hostname_is_never_empty() {
        assert_eq!(short_hostname("pc-1.example.com\n"), "pc-1");
        assert_eq!(short_hostname("PC-1"), "PC-1");
        for empty in ["", "  \n", ".local"] {
            assert_eq!(short_hostname(empty), "unknown", "{empty:?}");
        }
        assert!(!ThisMachine.hostname().is_empty());
    }

    #[test]
    fn refusals_are_shown_as_text() {
        assert_eq!(
            api_refusal(
                400,
                r#"{"error":"invalid_label","message":"The name is empty."}"#
            ),
            "The name is empty"
        );
        assert_eq!(
            api_refusal(403, r#"{"error":"forbidden"}"#),
            "this action needs administrator rights on this machine"
        );
        assert_eq!(
            api_refusal(500, r#"{"error":"store is full"}"#),
            "the node refused with code 500: store is full"
        );
        assert_eq!(api_refusal(502, ""), "the node refused with code 502");
    }

    #[test]
    fn only_a_device_marked_as_this_machine_counts_as_registered() {
        let api = ApiAddr::from("unix:/x");
        let listing = |devices: &[(&str, bool)]| {
            let list: Vec<_> = devices
                .iter()
                .map(|(urn, is_self)| {
                    serde_json::json!({ "device_urn": urn, "is_self": is_self, "device_id": "x",
                        "hostname": "x", "os": "Linux", "os_version": "1" })
                })
                .collect();
            let body = serde_json::json!({ "devices": list }).to_string();
            FakeMachine::default().answering("/v1/devices", 200, &body)
        };
        let found = |m: &FakeMachine, configured: Option<&str>| {
            registered_device(m, &api, configured).map(|d| d.map(|d| d.device_urn))
        };
        let m = listing(&[("urn:other", false), ("urn:me", true)]);
        assert_eq!(found(&m, None).unwrap().unwrap(), "urn:me");
        // After an interrupted new registration the settings are older.
        assert_eq!(found(&m, Some("urn:other")).unwrap().unwrap(), "urn:me");
        let m = listing(&[("urn:other", false)]);
        assert_eq!(found(&m, None), Ok(None));
        // The policy agent's settings name it, and the node knows it.
        assert!(found(&m, Some("urn:other")).unwrap().is_some());
        // Left over from an earlier domain.
        assert_eq!(found(&m, Some("urn:old")), Ok(None));
        assert!(found(&FakeMachine::default(), None).is_err());
    }

    #[test]
    fn a_device_id_is_safe_in_an_address() {
        assert_eq!(
            query_value("urn:vouchsafe:Lab-1.ab"),
            "urn:vouchsafe:Lab-1.ab"
        );
        assert_eq!(query_value("a&b=%\u{e9}"), "a%26b%3D%25%C3%A9");
    }

    /// The real HTTP code, against a server on a socket.
    #[test]
    fn the_local_api_is_reached_over_tcp_and_unix_sockets() {
        fn answer_once(mut stream: impl Read + Write, expect: &str) {
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !String::from_utf8_lossy(&seen).contains(expect) {
                let n = stream.read(&mut buf).unwrap();
                assert_ne!(n, 0, "request ended early");
                seen.extend_from_slice(&buf[..n]);
            }
            let body = r#"{"urn":"urn:me"}"#;
            write!(
                stream,
                "HTTP/1.0 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server =
            std::thread::spawn(move || answer_once(listener.accept().unwrap().0, "auto-prov"));
        let api = ApiAddr::from(addr.as_str());
        assert_eq!(
            register_device(
                &ThisMachine,
                Os::Linux,
                &api,
                Some("org"),
                &["auto-provisioned".into()]
            )
            .unwrap(),
            "urn:me"
        );
        server.join().unwrap();

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("s");
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let server =
                std::thread::spawn(move || answer_once(listener.accept().unwrap().0, "\r\n\r\n"));
            let api = ApiAddr::from(format!("unix:{}", socket.display()).as_str());
            assert!(api_answers(&ThisMachine, &api));
            server.join().unwrap();
        }
    }
}
