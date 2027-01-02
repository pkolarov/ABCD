//! Shared by the CLI tests: run the real `dds-node` binary in a temporary
//! directory and look at what a person would see.
#![allow(dead_code)] // each test file uses its own selection

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Opening a key with a passphrase takes seconds in a debug build, and a
/// node opens several.
const PATIENCE: Duration = Duration::from_secs(120);

pub struct Ran {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl From<Output> for Ran {
    fn from(out: Output) -> Self {
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

impl Ran {
    #[track_caller]
    pub fn ok(self) -> Self {
        assert_eq!(
            self.code,
            Some(0),
            "stdout: {}\nstderr: {}",
            self.stdout,
            self.stderr
        );
        self
    }

    /// The command failed with `code` and said exactly one `Error:` line,
    /// which is returned without its prefix.
    #[track_caller]
    pub fn error(&self, code: i32) -> String {
        assert_eq!(
            self.code,
            Some(code),
            "stdout: {}\nstderr: {}",
            self.stdout,
            self.stderr
        );
        let errors: Vec<_> = self
            .stderr
            .lines()
            .filter_map(|l| l.strip_prefix("Error: "))
            .collect();
        assert_eq!(errors.len(), 1, "stderr: {}", self.stderr);
        errors[0].to_string()
    }
}

/// `dds-node` without anything from the environment that changes keys or
/// logs. stdin is empty, so nothing can wait for an answer.
pub fn dds_node(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dds-node"));
    cmd.args(args).stdin(Stdio::null());
    for name in [
        "DDS_DOMAIN_PASSPHRASE",
        "DDS_NODE_PASSPHRASE",
        "DDS_NODE_PASSPHRASE_OLD",
        "DDS_REQUIRE_ENCRYPTED_KEYS",
        "RUST_LOG",
    ] {
        cmd.env_remove(name);
    }
    cmd
}

pub fn run(args: &[&str]) -> Ran {
    dds_node(args).output().unwrap().into()
}

pub fn run_env(args: &[&str], env: &[(&str, &str)]) -> Ran {
    dds_node(args)
        .envs(env.iter().copied())
        .output()
        .unwrap()
        .into()
}

pub fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A domain directory and a node directory with one node's files, made the
/// way an admin makes them.
pub struct Lab {
    pub tmp: tempfile::TempDir,
}

impl Lab {
    pub fn new() -> Self {
        Lab {
            tmp: tempfile::tempdir().unwrap(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    pub fn domain(&self, dir: &str, name: &str, passphrase: &str) -> PathBuf {
        let dir = self.path(dir);
        run_env(
            &["init-domain", "--name", name, "--dir", s(&dir)],
            &[("DDS_DOMAIN_PASSPHRASE", passphrase)],
        )
        .ok();
        dir
    }

    /// Returns the bundle of the domain in `dir`.
    pub fn bundle(&self, dir: &Path, passphrase: &str) -> PathBuf {
        let out = dir.with_extension("dds");
        run_env(
            &[
                "create-provision-bundle",
                "--dir",
                s(dir),
                "--org",
                "acme",
                "--out",
                s(&out),
            ],
            &[("DDS_DOMAIN_PASSPHRASE", passphrase)],
        )
        .ok();
        out
    }

    /// A joined but not started node: `<name>/node` and `<name>/dds.toml`.
    /// It listens on free ports of this machine only, without mDNS.
    pub fn node(&self, name: &str, bundle: &Path) -> Node {
        self.node_with(name, bundle, &[])
    }

    /// Like [`Lab::node`], with `env` set while it joins.
    pub fn node_with(&self, name: &str, bundle: &Path, env: &[(&str, &str)]) -> Node {
        let node = Node {
            dir: self.path(name),
        };
        run_env(
            &[
                "provision",
                s(bundle),
                "--no-start",
                "--data-dir",
                s(&node.data()),
            ],
            env,
        )
        .ok();
        node.edit_config(|c| {
            c.lines()
                .map(|l| match l.split_once(" = ") {
                    Some(("listen_addr", _)) => "listen_addr = \"/ip4/127.0.0.1/tcp/0\"".into(),
                    Some(("api_addr", _)) => {
                        format!("api_addr = \"127.0.0.1:{}\"", free_port())
                    }
                    Some(("mdns_enabled", _)) => "mdns_enabled = false".into(),
                    _ => l.to_string(),
                })
                .collect::<Vec<_>>()
                .join("\n")
        });
        node
    }
}

pub struct Node {
    pub dir: PathBuf,
}

impl Node {
    pub fn data(&self) -> PathBuf {
        self.dir.join("node")
    }

    pub fn config(&self) -> PathBuf {
        self.dir.join("dds.toml")
    }

    pub fn edit_config(&self, edit: impl Fn(&str) -> String) {
        let old = std::fs::read_to_string(self.config()).unwrap();
        std::fs::write(self.config(), edit(&old)).unwrap();
    }

    pub fn peer_id(&self) -> String {
        let out = run(&["gen-node-key", "--data-dir", s(&self.data())]).ok();
        value(&out.stdout, "peer_id:")
    }

    /// Start the node and wait for its end, which must come by itself.
    pub fn run_to_end(&self, env: &[(&str, &str)]) -> Ran {
        let running = Running::start(self, env);
        running.wait()
    }
}

/// A running node, killed at the latest when the test ends.
pub struct Running {
    child: Option<std::process::Child>,
}

impl Running {
    pub fn start(node: &Node, env: &[(&str, &str)]) -> Self {
        let child = dds_node(&["run", s(&node.config())])
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Running { child: Some(child) }
    }

    pub fn wait(mut self) -> Ran {
        let mut child = self.child.take().unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > PATIENCE {
                child.kill().unwrap();
                let out: Ran = child.wait_with_output().unwrap().into();
                panic!("the node did not end by itself; it said: {}", out.stdout);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        child.wait_with_output().unwrap().into()
    }

    /// Wait until the node accepts API connections at `addr`.
    pub fn wait_for_api(&mut self, addr: &str) {
        let start = Instant::now();
        while std::net::TcpStream::connect(addr).is_err() {
            let child = self.child.as_mut().unwrap();
            if child.try_wait().unwrap().is_some() || start.elapsed() > PATIENCE {
                let _ = child.kill();
                let out: Ran = self
                    .child
                    .take()
                    .unwrap()
                    .wait_with_output()
                    .unwrap()
                    .into();
                panic!("no API at {addr}: {} {}", out.stdout, out.stderr);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The process ID of the node.
    pub fn id(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    /// Stop the node and return what it said.
    pub fn stop(mut self) -> Ran {
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        child.wait_with_output().unwrap().into()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The rest of the first line that starts with `label`.
#[track_caller]
pub fn value(text: &str, label: &str) -> String {
    text.lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in {text}"))
        .trim()
        .to_string()
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
