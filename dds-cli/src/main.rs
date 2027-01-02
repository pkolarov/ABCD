//! DDS command-line interface.
//!
//! Provides subcommands for identity management, group operations,
//! policy evaluation, enrollment, admin bootstrap, platform applier
//! queries, audit-log inspection, and diagnostics.
//!
//! Commands that need a running `dds-node` share the top-level
//! `--node-url` flag; without it `dds_domain::local_node` finds the
//! installed node.

mod audit;
mod audit_format;
mod client;
mod config_check;
mod dump;
mod publish;

use clap::{Args, Parser, Subcommand};
use client::{
    ClientError, Node, fail, get_json, or_exit, post_json, post_no_body, try_get, try_get_raw,
    usage,
};
use dds_core::identity::Identity;
use dds_domain::local_node::{
    HostOs, NODE_URL_ENV, NodeError, one_line, present_or_hidden, resolve_node_url, sharing_note,
};
use dds_node::config::NodeConfig;
use dds_store::RedbBackend;
use dds_store::traits::*;
use dump::{DUMP_VERSION, DdsDump};
/// **Z-5** — magic prefix for hybrid-KEM-encrypted export files.
/// Distinct from the CBOR dump so `handle_import` can detect the
/// encrypted format without ambiguity.
const EXPORT_ENC_MAGIC: &[u8] = b"DDSDUMP_ENC_V1\0";
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "dds", version = env!("DDS_VERSION"), about = "Decentralized Directory Service CLI")]
struct Cli {
    /// Folder with the node's keys and data, for commands that read files.
    /// Without it: the installed node's folder, else `.dds`.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Address of the DDS node: unix:<socket>, pipe:<name>, or http(s)://….
    /// Without it: $DDS_NODE_URL, else the node installed on this machine.
    #[arg(long, global = true)]
    node_url: Option<String>,

    /// Give up when the node has not answered after this many seconds.
    #[arg(long, global = true, default_value_t = 15, value_name = "SECONDS",
          value_parser = clap::value_parser!(u64).range(1..))]
    timeout: u64,

    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    fn node(&self, override_url: Option<&str>) -> Node {
        let flag = override_url.or(self.node_url.as_deref());
        Node {
            url: resolve_node_url(
                flag,
                std::env::var(NODE_URL_ENV).ok().as_deref(),
                HostOs::current(),
                present_or_hidden,
            ),
            timeout: std::time::Duration::from_secs(self.timeout),
        }
    }

    /// Folder for the commands that read the node's files.
    fn data_dir(&self) -> PathBuf {
        resolve_data_dir(
            self.data_dir.as_deref(),
            HostOs::current(),
            present_or_hidden,
        )
    }
}

fn resolve_data_dir(flag: Option<&Path>, os: HostOs, present: impl Fn(&str) -> bool) -> PathBuf {
    match (flag, os.packaged_data_dir()) {
        (Some(dir), _) => dir.to_path_buf(),
        (None, Some(dir)) if present(dir) => PathBuf::from(dir),
        _ => PathBuf::from(".dds"),
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Identity management.
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
    },
    /// Test data only: add or revoke approvals in a local store (--demo).
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// Publish and look up policies, and see who may publish them.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Show the state of the running node: machines connected, trusted
    /// admins and what needs attention.
    Status {
        /// Read the node's files instead of asking the running node. The
        /// node must be stopped. Giving --data-dir does the same.
        #[arg(long, conflicts_with = "remote")]
        local: bool,
        /// Ask the running node. This is the default.
        #[arg(long)]
        remote: bool,
    },
    /// Enrollment — register a user (FIDO2) or device.
    Enroll {
        #[command(subcommand)]
        action: EnrollAction,
    },
    /// List the trusted admins; approve or remove people (for tools that
    /// handle the security key themselves — people use dds-fido2).
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Read, follow, check and export the audit log.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Devices, and the policies that apply to them (Windows, macOS, Linux).
    Platform {
        #[command(subcommand)]
        action: PlatformAction,
    },
    /// People who can sign in, and sign-in sessions.
    Cp {
        #[command(subcommand)]
        action: CpAction,
        /// Override the top-level --node-url (kept for back-compat).
        #[arg(long)]
        node_url: Option<String>,
    },
    /// Debugging / diagnostic helpers.
    Debug {
        #[command(subcommand)]
        action: DebugAction,
    },
    /// Show peers, store size and audit log at a glance.
    Stats {
        /// Output format: `text` (pretty, default) or `json`.
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Check whether the node is ready (exit 0 = ready, 1 = not ready).
    Health {
        /// Output format: `text` (pretty, default) or `json`.
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Write everything this node knows to one file, for a node that is
    /// never connected.
    ///
    /// Run it on the machine that holds the domain key, with the DDS node
    /// stopped.
    Export {
        /// Destination path for the dump file.
        #[arg(long)]
        out: PathBuf,
        /// Encrypt the file so only one machine can read it. Get the value
        /// on that machine with `dds pq status` ("KEM pubkey (hex)").
        #[arg(long, value_name = "HEX")]
        encrypt_to: Option<String>,
    },
    /// Read a file made by `dds export` into this node's data.
    ///
    /// Run it with the DDS node stopped. Importing the same file twice
    /// changes nothing.
    Import {
        /// Source path of the dump file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Parse and validate the file but make no store writes.
        #[arg(long)]
        dry_run: bool,
        /// Accept a file from a very old version, which carries no
        /// signature. Nobody can tell whether such a file was changed, so
        /// use this only when you know where it has been.
        // M-16 (security review): a v2 signature can be stripped, so an
        // unsigned v1 dump must never be accepted silently.
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Show or rotate this node's post-quantum encryption keys.
    Pq {
        #[command(subcommand)]
        action: PqAction,
    },
}

// ---- Identity ----

#[derive(Subcommand)]
enum IdentityAction {
    /// Generate a new identity.
    Create {
        /// Human-readable label.
        label: String,
        /// Use hybrid (quantum-resistant) keys.
        #[arg(long)]
        hybrid: bool,
    },
    /// Show identity info from a URN.
    Show {
        /// Identity URN.
        urn: String,
    },
}

// ---- Group ----

#[derive(Subcommand)]
enum GroupAction {
    /// Make a test approval. It gives nobody access.
    Vouch {
        /// Required: confirms that this is test data no node will honour.
        #[arg(long)]
        demo: bool,
        #[arg(long)]
        as_label: String,
        #[arg(long)]
        user: String,
        #[arg(long)]
        purpose: String,
    },
    /// Revoke a test approval by its JTI. It removes nobody's access.
    Revoke {
        /// Required: confirms that this is test data no node will honour.
        #[arg(long)]
        demo: bool,
        #[arg(long)]
        as_label: String,
        #[arg(long)]
        jti: String,
    },
}

// ---- Policy ----

#[derive(Args)]
struct PublishArgs {
    /// JSON file with the document.
    #[arg(long)]
    from_file: PathBuf,
    /// Let the node pick the next version and ignore the one in the file.
    #[arg(long)]
    auto_version: bool,
    /// Print the node's answer as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct PublisherArgs {
    /// What should be published: windows, macos, linux or software.
    #[arg(long, default_value = publish::default_platform(), ignore_case = true,
          value_parser = publish::PLATFORMS)]
    platform: String,
    /// Print the node's answer as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Ask the node whether a person may do something to a resource
    /// (application rules only, not device policy).
    Check {
        #[arg(long)]
        user: String,
        #[arg(long)]
        resource: String,
        #[arg(long)]
        action: String,
        /// Ask the running node. Required: only the node knows the rules.
        #[arg(long)]
        remote: bool,
    },
    /// Show the published version of a policy.
    Current {
        /// windows, macos, linux or software.
        #[arg(long, default_value = publish::default_platform(), ignore_case = true,
              value_parser = publish::PLATFORMS)]
        platform: String,
        /// The "policy_id" of the document ("package_id" for software).
        #[arg(long)]
        policy_id: String,
        /// Print the node's answer, with the complete document, as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Publish a policy for Windows devices.
    ///
    /// The node signs it and shares it with the other machines. The node
    /// must be allowed to publish, see `dds policy publisher-status`.
    PublishWindows(PublishArgs),
    /// Publish a policy for Mac devices.
    PublishMacos(PublishArgs),
    /// Publish a policy for Linux devices.
    PublishLinux(PublishArgs),
    /// Publish a software assignment: a package devices must install or
    /// remove.
    PublishSoftware(PublishArgs),
    /// Show whether this node may publish, and how to allow it.
    PublisherStatus(PublisherArgs),
    /// Make this node known to the domain, so that an admin can allow it to
    /// publish. Needed once per node.
    PublisherInit(PublisherArgs),
}

// ---- Enroll ----

#[derive(Subcommand)]
enum EnrollAction {
    /// Register a user with raw security-key data (POST /v1/enroll/user).
    ///
    /// For tools that talk to the security key themselves; people use
    /// `dds-fido2 new-user`. To bind the registration to a challenge of the
    /// node, run `enroll challenge` first and pass `--challenge-id` together
    /// with `--client-data-json`.
    User {
        #[arg(long)]
        label: String,
        #[arg(long)]
        credential_id: String,
        /// Base64 WebAuthn attestation object.
        #[arg(long)]
        attestation_object: String,
        /// Base64 SHA-256(clientDataJSON).
        #[arg(long)]
        client_data_hash: String,
        #[arg(long)]
        rp_id: String,
        #[arg(long)]
        display_name: String,
        #[arg(long, default_value = "platform")]
        authenticator_type: String,
        /// Base64 of the raw clientDataJSON. With --challenge-id the node
        /// also checks type, origin and challenge.
        #[arg(long)]
        client_data_json: Option<String>,
        /// Challenge ID from `enroll challenge`.
        #[arg(long)]
        challenge_id: Option<String>,
    },
    /// Register a device (POST /v1/enroll/device).
    Device {
        #[arg(long)]
        label: String,
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        os: String,
        #[arg(long)]
        os_version: String,
        #[arg(long)]
        tpm_ek_hash: Option<String>,
        #[arg(long)]
        org_unit: Option<String>,
        /// Repeatable.
        #[arg(long)]
        tag: Vec<String>,
    },
    /// Fetch a fresh FIDO2 challenge for an enrollment ceremony (GET /v1/enroll/challenge).
    /// Returns the challenge_id and challenge_b64url needed as inputs to `enroll user`.
    Challenge,
}

// ---- Admin ----

#[derive(Subcommand)]
enum AdminAction {
    /// List the admins this node trusts.
    List {
        /// Print the node's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Set up the first admin with raw security-key data
    /// (POST /v1/admin/setup). People use `dds-fido2 admin-setup`.
    ///
    /// Takes the same optional `--challenge-id` and `--client-data-json` as
    /// `enroll user`.
    Setup {
        #[arg(long)]
        label: String,
        #[arg(long)]
        credential_id: String,
        #[arg(long)]
        attestation_object: String,
        #[arg(long)]
        client_data_hash: String,
        #[arg(long)]
        rp_id: String,
        #[arg(long)]
        display_name: String,
        #[arg(long, default_value = "platform")]
        authenticator_type: String,
        /// Base64 of the raw clientDataJSON.
        #[arg(long)]
        client_data_json: Option<String>,
        /// Challenge ID from `enroll challenge`.
        #[arg(long)]
        challenge_id: Option<String>,
    },
    /// Approve a person with raw security-key data (POST /v1/admin/vouch).
    /// People use `dds-fido2 vouch`.
    ///
    /// First run `admin challenge`, have the security key sign that
    /// challenge, then pass `--challenge-id` and the outputs here. The admin
    /// must prove who they are with a PIN or fingerprint, so a plain touch
    /// is refused.
    // AUDIT-2026-06-12 R2: the node requires user verification here.
    Vouch {
        #[arg(long)]
        subject_urn: String,
        #[arg(long)]
        credential_id: String,
        /// Challenge ID from `dds admin challenge`.
        #[arg(long)]
        challenge_id: String,
        #[arg(long)]
        authenticator_data: String,
        #[arg(long)]
        client_data_hash: String,
        /// Base64 of the exact clientDataJSON the key signed. Include it
        /// whenever you have it, so the node can check the hash.
        #[arg(long)]
        client_data_json: Option<String>,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        purpose: Option<String>,
    },
    /// Take approvals back with raw security-key data
    /// (POST /v1/admin/revoke-vouch). People use `dds-fido2 revoke-vouch`.
    ///
    /// Same steps as `vouch`. Without `--purpose` every approval this admin
    /// gave the person is taken back; `--purpose dds:admin` only removes the
    /// admin role.
    RevokeVouch {
        #[arg(long)]
        subject_urn: String,
        #[arg(long)]
        credential_id: String,
        /// Challenge ID from `dds admin challenge`.
        #[arg(long)]
        challenge_id: String,
        #[arg(long)]
        authenticator_data: String,
        #[arg(long)]
        client_data_hash: String,
        #[arg(long)]
        client_data_json: Option<String>,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        purpose: Option<String>,
    },
    /// Fetch a fresh FIDO2 challenge for an admin ceremony (GET /v1/admin/challenge).
    /// Returns the challenge_id and challenge_b64url needed as inputs to `admin vouch`.
    Challenge,
}

// ---- Audit ----

#[derive(Subcommand)]
enum AuditAction {
    /// Show the latest events, newest first.
    List {
        /// Only this kind of event (e.g. attest, vouch, revoke).
        #[arg(long)]
        action: Option<String>,
        /// How many events to show.
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..))]
        limit: u32,
    },
    /// Print events for a log collector (SIEM), oldest first, and keep
    /// following the log with --follow-interval.
    Tail {
        /// Start with events from this time on (Unix seconds).
        #[arg(long, default_value_t = 0)]
        since: u64,
        /// Output format: `jsonl` (one JSON object per line with ts,
        /// action, reason, node_urn, chain_hash, prev_hash, sig_ok and
        /// token_cbor_b64), `cef` (ArcSight / Splunk Common Event Format)
        /// or `syslog` (RFC 5424, fields in STRUCTURED-DATA `dds@32473`).
        #[arg(long, default_value = "jsonl")]
        format: String,
        /// Keep running and look for new events every so many seconds. It
        /// keeps trying while the node restarts. 0 = print once and exit.
        #[arg(long, default_value_t = 0)]
        follow_interval: u64,
        /// Only this kind of event.
        #[arg(long)]
        action: Option<String>,
        /// Remember in this file which events were printed, and continue
        /// there on the next start. When the file exists, --since is not
        /// used.
        #[arg(long, value_name = "FILE")]
        state_file: Option<PathBuf>,
    },
    /// Check that nobody changed or removed events: every signature and
    /// the links between the entries.
    Verify {
        /// Also count the events of this kind. The whole log is checked.
        #[arg(long)]
        action: Option<String>,
    },
    /// Write the events of a period to the screen or to a file. A changed
    /// event is marked `sig_ok=false`.
    Export {
        /// Start time (Unix seconds). 0 = from the beginning.
        #[arg(long, default_value_t = 0)]
        since: u64,
        /// End time (Unix seconds). Without it: up to now.
        #[arg(long)]
        until: Option<u64>,
        /// Only this kind of event.
        #[arg(long)]
        action: Option<String>,
        /// Output format: `jsonl`, `cef` (ArcSight / Splunk) or `syslog`
        /// (RFC 5424).
        #[arg(long, default_value = "jsonl")]
        format: String,
        /// File path to write to. If omitted, writes to stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

// ---- Platform ----

#[derive(Subcommand)]
enum PlatformAction {
    /// Windows applier queries.
    Windows {
        #[command(subcommand)]
        action: WindowsAction,
    },
    /// macOS applier queries.
    Macos {
        #[command(subcommand)]
        action: MacosAction,
    },
    /// Linux applier queries.
    Linux {
        #[command(subcommand)]
        action: LinuxAction,
    },
    /// List every device enrolled in the domain (GET /v1/devices).
    ///
    /// Use this to find the `device_urn` values that policy scoping
    /// needs, instead of reading them off each machine by hand. A URN
    /// that matches no device produces a policy that publishes fine and
    /// is then never applied, so copying it correctly matters.
    Devices {
        /// Emit JSON instead of a table (for scripting).
        #[arg(long)]
        json: bool,
    },
    /// Tell the node which account on this machine may act for a device.
    ///
    /// The policy agent of the device runs under that account. Needed only
    /// when the binding was not made automatically.
    #[command(group = clap::ArgGroup::new("account").required(true))]
    BindDevice {
        /// The device, see `dds platform devices`.
        #[arg(long)]
        device_urn: String,
        /// Account on macOS or Linux, as a number (root is 0).
        #[arg(long, group = "account")]
        uid: Option<u32>,
        /// Account on Windows (the policy agent service is S-1-5-18).
        #[arg(long, group = "account")]
        sid: Option<String>,
        /// Move a device that belongs to another account to this one.
        #[arg(long)]
        replace: bool,
        /// Print the node's answer as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WindowsAction {
    /// Show the policies a device receives.
    ///
    /// Set DDS_NODE_PUBKEY to the node's public key (`dds debug node-info`)
    /// to have the signature of the answer checked too.
    Policies {
        #[arg(long)]
        device_urn: String,
        /// Print a JSON array with policy_id, version, display_name,
        /// enforcement, jti, issuer and iat.
        #[arg(long)]
        json: bool,
    },
    /// Show the software a device must have.
    Software {
        #[arg(long)]
        device_urn: String,
    },
    /// Report what a device applied (used by the policy agent).
    Applied {
        /// Path to an AppliedReport JSON file.
        #[arg(long)]
        from_file: PathBuf,
    },
    /// Ask which local account a signed-in person gets (used by the logon).
    ClaimAccount {
        #[arg(long)]
        device_urn: String,
        /// Base64 CBOR-encoded session token.
        #[arg(long)]
        session_token_b64: String,
    },
}

#[derive(Subcommand)]
enum MacosAction {
    /// Show the policies a device receives.
    ///
    /// Set DDS_NODE_PUBKEY to the node's public key (`dds debug node-info`)
    /// to have the signature of the answer checked too.
    Policies {
        #[arg(long)]
        device_urn: String,
        /// Print a JSON array with policy_id, version, display_name,
        /// enforcement, jti, issuer and iat.
        #[arg(long)]
        json: bool,
    },
    /// Show the software a device must have.
    Software {
        #[arg(long)]
        device_urn: String,
    },
    /// Report what a device applied (used by the policy agent).
    Applied {
        #[arg(long)]
        from_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum LinuxAction {
    /// Show the policies a device receives.
    ///
    /// Set DDS_NODE_PUBKEY to the node's public key (`dds debug node-info`)
    /// to have the signature of the answer checked too.
    Policies {
        #[arg(long)]
        device_urn: String,
        /// Print a JSON array with policy_id, version, display_name,
        /// enforcement, jti, issuer and iat.
        #[arg(long)]
        json: bool,
    },
    /// Show the software a device must have.
    Software {
        #[arg(long)]
        device_urn: String,
    },
    /// Report what a device applied (used by the policy agent).
    Applied {
        #[arg(long)]
        from_file: PathBuf,
    },
}

// ---- CP (existing) ----

#[derive(Subcommand)]
enum CpAction {
    /// List the people the domain knows and whether they may sign in.
    EnrolledUsers {
        #[arg(long, default_value = "", hide = true)]
        device_urn: String,
        /// Also list people whose access was removed.
        #[arg(long)]
        all: bool,
        /// Print the node's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Fetch a fresh single-use FIDO2 challenge for a session ceremony (GET /v1/session/challenge).
    /// Returns the challenge_id and challenge_b64url needed as inputs to `cp session-assert`.
    SessionChallenge,
    /// Sign in with raw security-key data (used by the logon).
    ///
    /// Same steps as `admin vouch`: run `cp session-challenge` first, have
    /// the security key sign that challenge, then pass `--challenge-id`.
    SessionAssert {
        #[arg(long)]
        credential_id: String,
        /// Challenge ID from `dds cp session-challenge`.
        #[arg(long)]
        challenge_id: String,
        #[arg(long)]
        authenticator_data: String,
        #[arg(long)]
        client_data_hash: String,
        /// Base64 of the exact clientDataJSON the key signed. Include it
        /// whenever you have it, so the node can check it.
        #[arg(long)]
        client_data_json: Option<String>,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        subject_urn: Option<String>,
        #[arg(long, default_value = "3600")]
        duration_secs: u64,
    },
}

// ---- Debug ----

#[derive(Subcommand)]
enum DebugAction {
    /// Ping the node's /v1/status endpoint to check reachability.
    Ping,
    /// Fetch and pretty-print full node statistics.
    Stats,
    /// Check a node config file (dds.toml) without starting the node: finds
    /// misspelled settings and everything the node would refuse.
    Config {
        /// Path of the dds.toml to check.
        file: PathBuf,
    },
    /// Show the node's URN, public signing key and peer ID, and whether the
    /// one-time admin setup is open.
    NodeInfo,
    /// Ask the connected machines whether a change has reached them.
    ConfirmReplication {
        /// ID (JTI) of the change. Repeat it for several changes.
        #[arg(long, required = true)]
        jti: Vec<String>,
        /// Print the node's answer as JSON.
        #[arg(long)]
        json: bool,
    },
}

// ---- Pq (Z-1 Phase B operator surface: Status, ListPubkeys and Rotate) ----

#[derive(Subcommand)]
enum PqAction {
    /// Show this node's encryption key and how many known machines have one.
    Status,
    /// List the known machines and their encryption keys. Every machine
    /// needs one before encrypted traffic ("enc-v3") can be required.
    ListPubkeys,
    /// Make the running node change its encryption key now and send the new
    /// one to the other machines.
    Rotate,
}

// ================================================================
// entry point
// ================================================================

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    let node = cli.node(match &cli.command {
        Commands::Cp { node_url, .. } => node_url.as_deref(),
        _ => None,
    });
    let data_dir = cli.data_dir();

    match cli.command {
        Commands::Identity { action } => handle_identity(action),
        Commands::Group { action } => {
            // Test data never goes into an installed node's store by default.
            let dir = cli.data_dir.unwrap_or_else(|| PathBuf::from(".dds"));
            handle_group(action, &dir)
        }
        Commands::Policy { action } => handle_policy(action, &node).await,
        Commands::Status { local, remote } => {
            if local || (cli.data_dir.is_some() && !remote) {
                handle_status_local(&data_dir);
            } else {
                handle_status_remote(&node).await;
            }
        }
        Commands::Enroll { action } => handle_enroll(action, &node).await,
        Commands::Admin { action } => handle_admin(action, &node).await,
        Commands::Audit { action } => handle_audit(action, &node).await,
        Commands::Platform { action } => handle_platform(action, &node).await,
        Commands::Cp { action, .. } => handle_cp(action, &node).await,
        Commands::Debug { action } => handle_debug(action, &node).await,
        Commands::Stats { format } => handle_stats(&node, &format).await,
        Commands::Health { format } => handle_health(&node, &format).await,
        Commands::Export { out, encrypt_to } => {
            handle_export(&data_dir, &out, encrypt_to.as_deref())
        }
        Commands::Import {
            input,
            dry_run,
            allow_unsigned,
        } => handle_import(&data_dir, &input, dry_run, allow_unsigned),
        Commands::Pq { action } => handle_pq(action, &data_dir, &node).await,
    }
}

// ================================================================
// identity
// ================================================================

fn handle_identity(action: IdentityAction) {
    match action {
        IdentityAction::Create { label, hybrid } => {
            if hybrid {
                #[cfg(feature = "pq")]
                {
                    let ident = Identity::generate_hybrid(&label, &mut OsRng);
                    println!("Generated hybrid (Ed25519+ML-DSA-65) identity:");
                    println!("  URN:    {}", ident.id.to_urn());
                    println!("  Scheme: {}", ident.public_key.scheme);
                    println!("  PubKey: {} bytes", ident.public_key.bytes.len());
                }
                #[cfg(not(feature = "pq"))]
                {
                    eprintln!("Error: hybrid crypto requires the 'pq' feature");
                    std::process::exit(1);
                }
            } else {
                let ident = Identity::generate(&label, &mut OsRng);
                println!("Generated classical (Ed25519) identity:");
                println!("  URN:    {}", ident.id.to_urn());
                println!("  Scheme: {}", ident.public_key.scheme);
                println!("  PubKey: {} bytes", ident.public_key.bytes.len());
            }
        }
        IdentityAction::Show { urn } => match dds_core::identity::VouchsafeId::from_urn(&urn) {
            Ok(id) => {
                println!("Identity:");
                println!("  Label: {}", id.label());
                println!("  Hash:  {}", id.hash());
                println!("  URN:   {}", id.to_urn());
            }
            Err(e) => {
                eprintln!("Error: Invalid URN: {e}");
                std::process::exit(1);
            }
        },
    }
}

// ================================================================
// group (local store)
// ================================================================

/// Where people are approved and removed; `command` is for dds-fido2, which
/// Windows does not have.
fn people_tool(os: HostOs, command: &str) -> String {
    match os {
        HostOs::Windows => "the DDS Console (Start menu)".to_string(),
        _ => format!("`sudo dds-user` or `sudo dds-fido2 {command}`"),
    }
}

fn handle_group(action: GroupAction, data_dir: &PathBuf) {
    // Each run signs with a new key that no node trusts, so these commands
    // cannot give or take access. Saying "Revoked" would be dangerous.
    let os = HostOs::current();
    match &action {
        GroupAction::Vouch { demo: false, .. } => usage(&format!(
            "`dds group vouch` cannot give anybody access: it has no admin key to sign with. To \
             approve a person, use {} with your admin security key. To make test data, add --demo.",
            people_tool(os, "vouch --subject-urn <urn> --purpose <purpose>")
        )),
        GroupAction::Revoke { demo: false, .. } => usage(&format!(
            "`dds group revoke` cannot remove anybody's access: it has no admin key to sign with. \
             To remove a person, use {} with your admin security key. To make test data, add \
             --demo.",
            people_tool(os, "revoke-vouch --subject-urn <urn>")
        )),
        _ => eprintln!("Test data only: no node will honour this, and nobody's access changes."),
    }
    std::fs::create_dir_all(data_dir).unwrap_or_else(|e| {
        eprintln!("Error: Cannot create data dir {}: {e}", data_dir.display());
        std::process::exit(1);
    });
    let db_path = data_dir.join("directory.redb");
    let mut store = match RedbBackend::open(&db_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: Cannot open store at {}: {e}", db_path.display());
            std::process::exit(1);
        }
    };

    match action {
        GroupAction::Vouch {
            demo: _,
            as_label,
            user,
            purpose,
        } => {
            if let Err(e) = dds_core::identity::VouchsafeId::from_urn(&user) {
                fail(&format!(
                    "--user \"{user}\" is not a URN like urn:vouchsafe:name.hash ({e})."
                ));
            }
            let voucher = Identity::generate(&as_label, &mut OsRng);
            let payload = dds_core::token::TokenPayload {
                iss: voucher.id.to_urn(),
                iss_key: voucher.public_key.clone(),
                jti: format!("vouch-{}-{}", as_label, uuid_v4()),
                sub: user.clone(),
                kind: dds_core::token::TokenKind::Vouch,
                purpose: Some(purpose.clone()),
                vch_iss: Some(user.clone()),
                vch_sum: Some(format!("cli-vouch-{}", uuid_v4())),
                revokes: None,
                iat: now_epoch(),
                exp: Some(now_epoch() + 365 * 86400),
                body_type: None,
                body_cbor: None,
            };
            let token =
                dds_core::token::Token::sign(payload, &voucher.signing_key).unwrap_or_else(|e| {
                    eprintln!("Error: failed to sign vouch token: {e}");
                    std::process::exit(1);
                });
            store.put_token(&token).unwrap_or_else(|e| {
                eprintln!("Error: failed to save vouch token: {e}");
                std::process::exit(1);
            });
            println!("Vouch created:");
            println!("  JTI:     {}", token.payload.jti);
            println!("  Purpose: {purpose}");
            println!("  Voucher: {}", voucher.id.to_urn());
        }
        GroupAction::Revoke {
            demo: _,
            as_label,
            jti,
        } => {
            if !store.has_token(&jti) {
                fail(&format!(
                    "There is no approval with the ID {jti} in this store."
                ));
            }
            let revoker = Identity::generate(&as_label, &mut OsRng);
            let payload = dds_core::token::TokenPayload {
                iss: revoker.id.to_urn(),
                iss_key: revoker.public_key.clone(),
                jti: format!("revoke-{}", uuid_v4()),
                sub: "revocation".to_string(),
                kind: dds_core::token::TokenKind::Revoke,
                purpose: None,
                vch_iss: None,
                vch_sum: None,
                revokes: Some(jti.clone()),
                iat: now_epoch(),
                exp: None,
                body_type: None,
                body_cbor: None,
            };
            let token =
                dds_core::token::Token::sign(payload, &revoker.signing_key).unwrap_or_else(|e| {
                    eprintln!("Error: failed to sign revocation token: {e}");
                    std::process::exit(1);
                });
            store.put_token(&token).unwrap_or_else(|e| {
                eprintln!("Error: failed to save revocation token: {e}");
                std::process::exit(1);
            });
            store.revoke(&jti).unwrap_or_else(|e| {
                eprintln!("Error: failed to revoke JTI {jti}: {e}");
                std::process::exit(1);
            });
            println!("Revoked JTI: {jti}");
        }
    }
}

// ================================================================
// policy
// ================================================================

async fn handle_policy(action: PolicyAction, node: &Node) {
    match action {
        PolicyAction::Check {
            user,
            resource,
            action,
            remote,
        } => {
            if !remote {
                usage(
                    "This check needs the running node: add --remote. Without it there are no \
                     rules or people to check against, so the answer would always be DENY.",
                );
            }
            let req = PolicyRequest {
                subject_urn: user,
                resource,
                action,
            };
            let r: PolicyResult = post_json(node, "/v1/policy/evaluate", &req).await;
            println!("{}", policy_check_text(&req, &r));
        }
        PolicyAction::Current {
            platform,
            policy_id,
            json,
        } => publish::current(node, &platform.to_ascii_lowercase(), &policy_id, json).await,
        PolicyAction::PublishWindows(a) => {
            publish::publish(node, "windows", &a.from_file, a.auto_version, a.json).await
        }
        PolicyAction::PublishMacos(a) => {
            publish::publish(node, "macos", &a.from_file, a.auto_version, a.json).await
        }
        PolicyAction::PublishLinux(a) => {
            publish::publish(node, "linux", &a.from_file, a.auto_version, a.json).await
        }
        PolicyAction::PublishSoftware(a) => {
            publish::publish(node, "software", &a.from_file, a.auto_version, a.json).await
        }
        PolicyAction::PublisherStatus(a) => {
            publish::publisher_status(node, &a.platform.to_ascii_lowercase(), a.json).await
        }
        PolicyAction::PublisherInit(a) => {
            publish::publisher_init(node, &a.platform.to_ascii_lowercase(), a.json).await
        }
    }
}

fn policy_check_text(req: &PolicyRequest, r: &PolicyResult) -> String {
    if r.allowed {
        return format!("Policy decision: ALLOW\n  Reason: {}", r.reason);
    }
    let no_rule = r.reason.contains("no matching policy rule");
    let mut out = "Policy decision: DENY\n".to_string();
    if no_rule {
        out.push_str(&format!(
            "  Reason: this node has no rule for resource '{}' and action '{}'.\n",
            req.resource, req.action
        ));
    } else {
        out.push_str(&format!("  Reason: {}\n", r.reason));
    }
    out.push_str(
        "This checks application rules only. For the policies a device receives use \
         `dds platform <windows|macos|linux> policies --device-urn <urn>`.",
    );
    out
}

// ================================================================
// status
// ================================================================

fn handle_status_local(data_dir: &Path) {
    let first_run = "when it runs for the first time";
    need_data_file(data_dir, "directory.redb", first_run).unwrap_or_else(|e| {
        fail(&format!(
            "{e} To ask the running node instead, use `dds status` without --data-dir and --local."
        ))
    });
    let store = open_store_or_exit(data_dir, false);
    let db_path = data_dir.join("directory.redb");
    let total = store.count_tokens(None).unwrap_or(0);
    let attests = store
        .count_tokens(Some(dds_core::token::TokenKind::Attest))
        .unwrap_or(0);
    let vouches = store
        .count_tokens(Some(dds_core::token::TokenKind::Vouch))
        .unwrap_or(0);
    let revoked = store.revoked_set().map(|s| s.len()).unwrap_or(0);
    let burned = store.burned_set().map(|s| s.len()).unwrap_or(0);

    println!("DDS Store Status (local)");
    println!("  Path:         {}", db_path.display());
    println!("  Tokens:       {total}");
    println!("    Attestations: {attests}");
    println!("    Vouches:      {vouches}");
    println!("  Revocations:  {revoked}");
    println!("  Burns:        {burned}");
}

async fn handle_status_remote(node: &Node) {
    let s: NodeStatusJson = get_json(node, "/v1/status", &[]).await;
    print_status(&s);
}

fn print_status(s: &NodeStatusJson) {
    println!("DDS Node Status");
    println!("  Peer ID:          {}", s.peer_id);
    println!("  Uptime (secs):    {}", s.uptime_secs);
    println!("  Connected peers:  {}", s.connected_peers);
    println!("  Admitted peers:   {}", s.admitted_peers);
    println!("  DAG operations:   {}", s.dag_operations);
    println!("  Trust tokens:     {}", s.trust_graph_tokens);
    println!("  Trusted roots:    {}", s.trusted_roots);
    println!("  Store tokens:     {}", s.store_tokens);
    println!("  Store revoked:    {}", s.store_revoked);
    println!("  Store burned:     {}", s.store_burned);
    if let Some(ts) = s.admission_expires_at {
        println!("  Membership until: {}", format_epoch(ts));
    }
    for w in &s.warnings {
        println!("Warning: {w}");
    }
}

// ================================================================
// enroll
// ================================================================

async fn handle_enroll(action: EnrollAction, node: &Node) {
    match action {
        EnrollAction::User {
            label,
            credential_id,
            attestation_object,
            client_data_hash,
            rp_id,
            display_name,
            authenticator_type,
            client_data_json,
            challenge_id,
        } => {
            let req = EnrollUserRequest {
                label,
                credential_id,
                attestation_object_b64: attestation_object,
                client_data_hash_b64: client_data_hash,
                rp_id,
                display_name,
                authenticator_type,
                client_data_json_b64: client_data_json,
                challenge_id,
            };
            let r: EnrollmentResponse = post_json(node, "/v1/enroll/user", &req).await;
            print_enrollment(&r);
            println!("This person cannot sign in until an admin approves them.");
        }
        EnrollAction::Device {
            label,
            device_id,
            hostname,
            os,
            os_version,
            tpm_ek_hash,
            org_unit,
            tag,
        } => {
            let req = EnrollDeviceRequest {
                label,
                device_id,
                hostname,
                os,
                os_version,
                tpm_ek_hash,
                org_unit,
                tags: tag,
            };
            let r: EnrollmentResponse = post_json(node, "/v1/enroll/device", &req).await;
            print_enrollment(&r);
        }
        EnrollAction::Challenge => {
            let r: ChallengeResponseJson = get_json(node, "/v1/enroll/challenge", &[]).await;
            print_challenge(&r);
        }
    }
}

fn print_enrollment(r: &EnrollmentResponse) {
    println!("Enrolled:");
    println!("  URN:   {}", r.urn);
    println!("  JTI:   {}", r.jti);
    println!(
        "  Token: {}...",
        &r.token_cbor_b64[..64.min(r.token_cbor_b64.len())]
    );
    warn_if_not_shared(r.published, r.peers_reached, false);
}

fn print_challenge(r: &ChallengeResponseJson) {
    println!("FIDO2 Challenge:");
    println!("  challenge_id:     {}", r.challenge_id);
    println!("  challenge_b64url: {}", r.challenge_b64url);
    println!("  expires_at:       {}", r.expires_at);
}

/// Say it when a change has not left this machine. Success text alone would
/// make an administrator believe that every machine knows about it.
fn warn_if_not_shared(published: bool, peers_reached: Option<u64>, revoked: bool) {
    if let Some(note) = sharing_note(published, peers_reached, revoked) {
        eprintln!("Warning: {note}");
    }
}

/// `dds:session` in brackets, or that everything is covered.
fn purpose_text(purpose: Option<&str>) -> &str {
    purpose.unwrap_or("any purpose")
}

// ================================================================
// admin
// ================================================================

async fn handle_admin(action: AdminAction, node: &Node) {
    match action {
        AdminAction::Setup {
            label,
            credential_id,
            attestation_object,
            client_data_hash,
            rp_id,
            display_name,
            authenticator_type,
            client_data_json,
            challenge_id,
        } => {
            let req = EnrollUserRequest {
                label,
                credential_id,
                attestation_object_b64: attestation_object,
                client_data_hash_b64: client_data_hash,
                rp_id,
                display_name,
                authenticator_type,
                client_data_json_b64: client_data_json,
                challenge_id,
            };
            let r: EnrollmentResponse = post_json(node, "/v1/admin/setup", &req).await;
            println!("Admin provisioned:");
            print_enrollment(&r);
        }
        AdminAction::Vouch {
            subject_urn,
            credential_id,
            challenge_id,
            authenticator_data,
            client_data_hash,
            client_data_json,
            signature,
            purpose,
        } => {
            let req = AdminVouchRequest {
                subject_urn,
                credential_id,
                challenge_id,
                authenticator_data,
                client_data_hash,
                client_data_json_b64: client_data_json,
                signature,
                purpose,
            };
            let r: AdminVouchResponse = post_json(node, "/v1/admin/vouch", &req).await;
            println!("Approved for {}:", purpose_text(req.purpose.as_deref()));
            println!("  Subject URN: {}", r.subject_urn);
            println!("  Admin URN:   {}", r.admin_urn);
            println!("  Vouch JTI:   {}", r.vouch_jti);
            warn_if_not_shared(r.published, r.peers_reached, false);
        }
        AdminAction::RevokeVouch {
            subject_urn,
            credential_id,
            challenge_id,
            authenticator_data,
            client_data_hash,
            client_data_json,
            signature,
            purpose,
        } => {
            let req = AdminRevokeVouchRequest {
                subject_urn,
                credential_id,
                challenge_id,
                authenticator_data,
                client_data_hash,
                client_data_json_b64: client_data_json,
                signature,
                purpose,
            };
            let r: AdminRevokeVouchResponse = post_json(node, "/v1/admin/revoke-vouch", &req).await;
            let (text, revoked) = revoke_text(&r);
            if !revoked {
                fail(&text);
            }
            println!("{text}");
            for w in &r.warnings {
                eprintln!("Warning: {w}");
            }
            warn_if_not_shared(r.published, r.peers_reached, true);
        }
        AdminAction::List { json } => {
            let answer: serde_json::Value = get_json(node, "/v1/admin/roots", &[]).await;
            if json {
                println!("{answer}");
                return;
            }
            let r = or_exit(
                node,
                AdminRootsResponse::deserialize(&answer)
                    .map_err(|e| ClientError::BadAnswer(e.to_string())),
            );
            println!("{}", admin_list_text(&r.roots));
        }
        AdminAction::Challenge => {
            let r: ChallengeResponseJson = get_json(node, "/v1/admin/challenge", &[]).await;
            print_challenge(&r);
        }
    }
}

/// The result in words, and whether anything was taken back.
fn revoke_text(r: &AdminRevokeVouchResponse) -> (String, bool) {
    let mut out = String::new();
    if !r.revoked.is_empty() {
        out.push_str(&format!("Taken back from {}:\n", r.subject_urn));
        for rv in &r.revoked {
            out.push_str(&format!(
                "  approval for {}  (id {}, revocation {})\n",
                purpose_text(rv.purpose.as_deref()),
                rv.target_jti,
                rv.revoke_jti
            ));
        }
        if r.demoted_from_trusted_roots {
            out.push_str("  This person is no longer an admin on this node.\n");
        }
    } else if r.foreign.is_empty() {
        out.push_str(&format!(
            "Nothing was taken back: this admin has not approved {}.",
            r.subject_urn
        ));
    } else {
        out.push_str(
            "Nothing was taken back. These approvals came from other admins; ask them to take \
             them back:\n",
        );
    }
    if !r.revoked.is_empty() && !r.foreign.is_empty() {
        out.push_str(
            "Still valid, because other admins gave these approvals. Ask them to take them \
             back:\n",
        );
    }
    for fv in &r.foreign {
        out.push_str(&format!(
            "  approval for {}  given by {}  (id {})\n",
            purpose_text(fv.purpose.as_deref()),
            fv.issuer,
            fv.target_jti
        ));
    }
    (out.trim_end().to_string(), !r.revoked.is_empty())
}

fn admin_list_text(roots: &[AdminRootJson]) -> String {
    if roots.is_empty() {
        return format!(
            "This node trusts no admin yet. Set up the first one with {}.",
            match HostOs::current() {
                HostOs::Windows => "the DDS Console (Start menu)",
                _ => "`sudo dds-enroll-admin`",
            }
        );
    }
    let mut out = format!("Admins this node trusts ({}):", roots.len());
    for r in roots {
        let name = match r.display_name.as_deref() {
            Some(n) if !n.is_empty() => one_line(n),
            _ => "(no name)".to_string(),
        };
        let role = match (r.is_bootstrap, r.has_active_admin_vouch) {
            (true, _) => "first admin of the domain",
            (false, true) => "approved by another admin",
            (false, false) => "no valid approval",
        };
        out.push_str(&format!("\n  {name}  -  {role}"));
        if let Some(ts) = r.expires_at {
            out.push_str(&format!(", valid until {}", format_epoch(ts)));
        }
        out.push_str(&format!("\n      {}", one_line(&r.urn)));
    }
    out
}

// ================================================================
// audit
// ================================================================

async fn handle_audit(action: AuditAction, node: &Node) {
    match action {
        AuditAction::List { action, limit } => {
            audit::list(node, action.as_deref(), limit as usize).await
        }
        AuditAction::Tail {
            since,
            format,
            follow_interval,
            action,
            state_file,
        } => {
            let opts = audit::TailOptions {
                since,
                format: audit::parse_format(&format),
                follow_interval,
                action: action.as_deref(),
                state_file: state_file.as_deref(),
            };
            audit::tail(node, opts).await;
        }
        AuditAction::Verify { action } => audit::verify(node, action.as_deref()).await,
        AuditAction::Export {
            since,
            until,
            action,
            format,
            out,
        } => {
            let opts = audit::ExportOptions {
                since,
                until,
                format: audit::parse_format(&format),
                action: action.as_deref(),
                out: out.as_deref(),
            };
            audit::export(node, opts).await;
        }
    }
}

/// **observability-plan.md Phase F.** Probe the node's `/healthz` (liveness) and
/// `/readyz` (readiness) endpoints and summarize. Exits 0 when ready, 1 otherwise —
/// so `dds-cli health && deploy.sh` works as the natural gate. We use
/// `get_with_status` rather than `get_json` because `/readyz` returns
/// HTTP 503 with a JSON body when not ready and that body is the
/// expected output, not an error to propagate.
async fn handle_health(node: &Node, format: &str) {
    if !matches!(format, "text" | "json") {
        usage(&format!("Unknown --format \"{format}\". Use text or json."));
    }
    let (live_status, _) = or_exit(node, try_get_raw(node, "/healthz", &[]).await);
    let alive = (200..300).contains(&live_status);

    let (status, body) = or_exit(node, try_get_raw(node, "/readyz", &[]).await);
    let parsed: serde_json::Value = or_exit(
        node,
        serde_json::from_slice(&body)
            .map_err(|e| ClientError::BadAnswer(format!("/readyz, HTTP {status}: {e}"))),
    );
    let ready = parsed
        .get("ready")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    match format {
        "json" => {
            let mut envelope = serde_json::Map::new();
            envelope.insert(
                "liveness_http_status".to_string(),
                serde_json::Value::from(live_status),
            );
            envelope.insert("alive".to_string(), serde_json::Value::Bool(alive));
            envelope.insert(
                "readiness_http_status".to_string(),
                serde_json::Value::from(status),
            );
            envelope.insert("ready".to_string(), serde_json::Value::Bool(ready));
            if let Some(checks) = parsed.get("checks") {
                envelope.insert("checks".to_string(), checks.clone());
            }
            println!("{}", serde_json::Value::Object(envelope));
        }
        _ => {
            println!(
                "Liveness (/healthz):  {} (HTTP {})",
                if alive { "ALIVE" } else { "UNREACHABLE" },
                live_status
            );
            println!(
                "Readiness (/readyz):  {} (HTTP {})",
                if ready { "READY" } else { "NOT READY" },
                status
            );
            if let Some(checks) = parsed.get("checks").and_then(|v| v.as_object()) {
                println!("  Checks:");
                for (name, value) in checks {
                    let v = match value {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    println!("    {name}: {v}");
                }
            }
        }
    }

    if !ready {
        std::process::exit(1);
    }
}

/// **observability-plan.md Phase F.** One-shot snapshot of the most-
/// asked operational metrics. Composes `/v1/status` (peer count,
/// trust-graph + store sizes, uptime) with a single
/// `/v1/audit/entries` call to derive audit chain length and head age.
/// Pretty-prints by default; `--format json` emits a single JSON
/// object suitable for piping into `jq` or Prometheus textfile
/// scrapers that have not been migrated to the future `/metrics`
/// endpoint (Phase C).
async fn handle_stats(node: &Node, format: &str) {
    if !matches!(format, "text" | "json") {
        usage(&format!("Unknown --format \"{format}\". Use text or json."));
    }
    let status: NodeStatusJson = get_json(node, "/v1/status", &[]).await;
    // The audit part is extra information. A problem with it must not hide
    // the rest: the Windows watchdog reads the peer counts from here.
    let audit = audit::summary(node).await.map_err(|e| e.text(node));
    let (audit, audit_error) = match audit {
        Ok(a) => (a, None),
        Err(e) => (Default::default(), Some(e)),
    };
    let chain_length = audit.chain_length;
    let head_ts = audit.newest.as_ref().map(|e| e.timestamp);
    let head_action = audit.newest.as_ref().map(|e| e.action.clone());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let head_age_secs = head_ts.map(|ts| now.saturating_sub(ts));
    // observability-plan.md Phase F closure for the deferred
    // `last admission failure` row. Older nodes (and freshly booted
    // ones with no failure yet) omit the timestamp; we render it as
    // "(none since boot)" so an operator can distinguish "no failures"
    // from "field unsupported".
    let last_admission_failure_age_secs = status
        .last_admission_failure_ts
        .map(|ts| now.saturating_sub(ts));

    match format {
        "json" => {
            let mut store = serde_json::json!({
                "tokens": status.store_tokens,
                "revoked": status.store_revoked,
                "burned": status.store_burned,
            });
            // observability-plan.md Phase F closure for the deferred
            // store-bytes row. Older nodes omit the field; we keep the
            // JSON shape the same in that case so existing scripts still
            // parse (the `bytes` key is simply absent rather than
            // `null`). Newer nodes serving an empty map ship `bytes:
            // {}`, mirroring the "family present, no series" Prometheus
            // semantics — operators can tell "backend doesn't report"
            // (missing key) from "backend reports zero" (empty object).
            if let Some(bytes) = status.store_bytes.as_ref() {
                store["bytes"] = serde_json::to_value(bytes).unwrap_or(serde_json::Value::Null);
            }
            // Admission section mirrors the
            // `dds_admission_handshake_last_failure_seconds` Prometheus
            // gauge. Older nodes omit `last_failure_ts`; the JSON shape
            // simply leaves the keys absent (no `null`) so existing
            // scripts pinning the older shape keep parsing.
            let mut admission = serde_json::Map::new();
            if let Some(ts) = status.last_admission_failure_ts {
                admission.insert("last_failure_ts".into(), serde_json::Value::from(ts));
                if let Some(age) = last_admission_failure_age_secs {
                    admission.insert("last_failure_age_secs".into(), serde_json::Value::from(age));
                }
            }
            if let Some(ts) = status.admission_expires_at {
                admission.insert("expires_at".into(), serde_json::Value::from(ts));
            }
            let mut body = serde_json::json!({
                "node": {
                    "peer_id": status.peer_id,
                    "uptime_secs": status.uptime_secs,
                    "connected_peers": status.connected_peers,
                    "admitted_peers": status.admitted_peers,
                },
                "trust_graph": {
                    "tokens": status.trust_graph_tokens,
                    "trusted_roots": status.trusted_roots,
                    "dag_operations": status.dag_operations,
                },
                "store": store,
                "admission": admission,
                "audit": {
                    "chain_length": chain_length,
                    "head_ts": head_ts,
                    "head_action": head_action,
                    "head_age_secs": head_age_secs,
                },
                "warnings": status.warnings,
            });
            if let Some(on) = audit.enabled {
                body["audit"]["enabled"] = serde_json::Value::from(on);
            }
            if let Some(e) = &audit_error {
                body["audit"]["error"] = serde_json::Value::from(e.as_str());
            }
            println!("{body}");
        }
        _ => {
            println!("DDS Node Stats");
            println!("  Peer ID:          {}", status.peer_id);
            println!("  Uptime:           {}s", status.uptime_secs);
            println!("  Connected peers:  {}", status.connected_peers);
            println!("  Admitted peers:   {}", status.admitted_peers);
            println!("  Trust graph:");
            println!("    Tokens:         {}", status.trust_graph_tokens);
            println!("    Trusted roots:  {}", status.trusted_roots);
            println!("    DAG operations: {}", status.dag_operations);
            println!("  Store:");
            println!("    Tokens:         {}", status.store_tokens);
            println!("    Revocations:    {}", status.store_revoked);
            println!("    Burned:         {}", status.store_burned);
            // observability-plan.md Phase F closure for the deferred
            // store-bytes row. Pretty-print one indented line per redb
            // table, sorted by table name (BTreeMap iteration is
            // already alphabetical) so the output is stable across
            // runs. `(unsupported)` distinguishes "older node /
            // MemoryBackend, no snapshot available" from "backend
            // reports zero tables" (an empty map prints just the
            // header with no children).
            match status.store_bytes.as_ref() {
                Some(bytes) if !bytes.is_empty() => {
                    println!("    Bytes per table:");
                    for (table, n) in bytes {
                        println!("      {table:<18} {n}");
                    }
                }
                Some(_) => {
                    println!("    Bytes per table: (none)");
                }
                None => {
                    println!("    Bytes per table: (unsupported)");
                }
            }
            // observability-plan.md Phase F closure for the deferred
            // `last admission failure` row. Pretty-print the unix-seconds
            // timestamp + a "Xs ago" age so the operator does not need
            // to subtract the current time. `(none since boot)`
            // distinguishes "no failures since this process started"
            // from `(unsupported)` ("older node, field absent on the
            // wire") — mirrors the store-bytes pretty-printing
            // semantics above.
            println!("  Admission:");
            match (
                status.last_admission_failure_ts,
                last_admission_failure_age_secs,
            ) {
                (Some(ts), Some(age)) => {
                    println!("    Last failure ts:  {ts}");
                    println!("    Last failure age: {age}s");
                }
                _ => {
                    // `last_admission_failure_ts` is `None` either
                    // because telemetry has not stamped a failure yet
                    // (fresh process, no rejected peer) or because the
                    // node predates the field. Both reduce to the same
                    // operator signal: there is nothing to act on.
                    println!("    Last failure:     (none since boot)");
                }
            }
            println!("  Audit:");
            if let Some(e) = &audit_error {
                println!("    Not available:  {e}");
            } else if audit.enabled == Some(false) {
                println!(
                    "    Old entries:    never removed (audit_log_enabled = false in dds.toml)"
                );
            }
            if let Some(n) = chain_length {
                println!("    Chain length:   {n}");
            }
            match (head_ts, head_action.as_deref(), head_age_secs) {
                (Some(ts), Some(act), Some(age)) => {
                    println!("    Head ts:        {ts}");
                    println!("    Head action:    {act}");
                    println!("    Head age:       {age}s");
                }
                _ if chain_length.is_some() => println!("    (chain empty)"),
                _ => {}
            }
            for w in &status.warnings {
                println!("Warning: {w}");
            }
        }
    }
}

// ================================================================
// platform
// ================================================================

async fn handle_platform(action: PlatformAction, node: &Node) {
    match action {
        PlatformAction::Windows { action } => match action {
            WindowsAction::Policies { device_urn, json } => {
                let kind = dds_core::envelope::kind::WINDOWS_POLICIES;
                show_policies(node, "windows", "Windows", kind, &device_urn, json).await;
            }
            WindowsAction::Software { device_urn } => {
                let kind = dds_core::envelope::kind::WINDOWS_SOFTWARE;
                show_software(node, "windows", "Windows", kind, &device_urn).await;
            }
            WindowsAction::Applied { from_file } => {
                let report = load_applied_report(&from_file);
                post_no_body(node, "/v1/windows/applied", &report).await;
                println!("Applied report accepted.");
            }
            WindowsAction::ClaimAccount {
                device_urn,
                session_token_b64,
            } => {
                let req = ClaimAccountRequest {
                    device_urn,
                    session_token_cbor_b64: session_token_b64,
                };
                let r: ClaimAccountResponse =
                    post_json(node, "/v1/windows/claim-account", &req).await;
                println!("Windows account claim:");
                println!("  Subject:  {}", r.subject_urn);
                println!("  Username: {}", r.username);
                if let Some(fullname) = &r.full_name {
                    println!("  Full name: {fullname}");
                }
                if !r.groups.is_empty() {
                    println!("  Groups:   {}", r.groups.join(", "));
                }
            }
        },
        PlatformAction::Macos { action } => match action {
            MacosAction::Policies { device_urn, json } => {
                let kind = dds_core::envelope::kind::MACOS_POLICIES;
                show_policies(node, "macos", "macOS", kind, &device_urn, json).await;
            }
            MacosAction::Software { device_urn } => {
                let kind = dds_core::envelope::kind::MACOS_SOFTWARE;
                show_software(node, "macos", "macOS", kind, &device_urn).await;
            }
            MacosAction::Applied { from_file } => {
                let report = load_applied_report(&from_file);
                post_no_body(node, "/v1/macos/applied", &report).await;
                println!("Applied report accepted.");
            }
        },
        PlatformAction::Linux { action } => match action {
            LinuxAction::Policies { device_urn, json } => {
                let kind = dds_core::envelope::kind::LINUX_POLICIES;
                show_policies(node, "linux", "Linux", kind, &device_urn, json).await;
            }
            LinuxAction::Software { device_urn } => {
                let kind = dds_core::envelope::kind::LINUX_SOFTWARE;
                show_software(node, "linux", "Linux", kind, &device_urn).await;
            }
            LinuxAction::Applied { from_file } => {
                let report = load_applied_report(&from_file);
                post_no_body(node, "/v1/linux/applied", &report).await;
                println!("Applied report accepted.");
            }
        },
        PlatformAction::Devices { json } => {
            let r: DevicesResponseJson = get_json(node, "/v1/devices", &[]).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&r.devices).unwrap_or_else(|_| "[]".to_string())
                );
                return;
            }
            if r.devices.is_empty() {
                println!("No devices enrolled in this domain yet.");
                return;
            }
            println!("Enrolled devices ({}):", r.devices.len());
            // Count identities per hostname so shared-hostname cases can be
            // called out inline rather than left for the reader to notice.
            let mut per_host: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for d in &r.devices {
                *per_host.entry(d.hostname.as_str()).or_default() += 1;
            }
            let mut shared_hostnames = false;
            for d in &r.devices {
                let dup = per_host.get(d.hostname.as_str()).copied().unwrap_or(1) > 1;
                shared_hostnames |= dup;
                println!(
                    "  {}{}",
                    one_line(&d.device_urn),
                    if d.is_self { "   <- THIS MACHINE" } else { "" }
                );
                print!("      {} — {}", one_line(&d.hostname), one_line(&d.os));
                if !d.os_version.is_empty() {
                    print!(" {}", one_line(&d.os_version));
                }
                if d.enrolled_at > 0 {
                    print!("   enrolled {}", format_epoch(d.enrolled_at));
                }
                println!();
                if let Some(ou) = &d.org_unit {
                    print!("      org unit: {}", one_line(ou));
                } else {
                    print!("      ");
                }
                if !d.tags.is_empty() {
                    print!("  tags: {}", one_line(&d.tags.join(", ")));
                }
                println!();
            }
            if shared_hostnames {
                println!();
                println!("{SHARED_HOSTNAME_NOTE}");
            }
        }
        PlatformAction::BindDevice {
            device_urn,
            uid,
            sid,
            replace,
            json,
        } => {
            let req = DeviceBindingRequest {
                device_urn,
                uid,
                sid,
                replace,
            };
            let answer = client::try_post(node, "/v1/admin/device-binding", &req).await;
            if let Err(ClientError::Http(e)) = &answer
                && e.status == 409
            {
                fail(&bound_elsewhere_text(e));
            }
            let answer: serde_json::Value = or_exit(node, answer);
            if json {
                println!("{answer}");
            } else {
                println!("{}", device_binding_text(&req, &answer));
            }
            warn_if_unknown_device(node, &req.device_urn).await;
        }
    }
}

fn bound_elsewhere_text(e: &NodeError) -> String {
    // Nodes up to 1.8.4 send no code, and refuse to replace too.
    if !e.is("device_already_bound") {
        return "This device already belongs to another account, and the DDS node on this machine \
                is too old to move it. Nothing was changed. Update DDS on this machine, then run \
                this with --replace."
            .to_string();
    }
    // The node's first sentence names the other account. The one after it is
    // about the request, not about this command.
    let first = e
        .message
        .as_deref()
        .and_then(|m| m.split_once(". "))
        .map_or("This device already belongs to another account", |m| m.0);
    format!("{first}. Nothing was changed. To move it to this account, add --replace.")
}

/// The policy agent keeps its device URN in its settings; the node's own URN
/// is a different one and never appears in the device list.
const SHARED_HOSTNAME_NOTE: &str = "\
Note: more than one device above has the same hostname. Copied virtual machines
share one, and joining a machine again gives it a new device URN while the old
one stays in the list. To see which one a machine is, run this ON that machine
and look for the DeviceUrn in the list:
  Windows:  reg query HKLM\\SOFTWARE\\DDS\\AuthBridge /v DeviceUrn
  macOS:    sudo grep DeviceUrn '/Library/Application Support/DDS/appsettings.json'
  Linux:    sudo grep DeviceUrn /etc/dds/policy-agent.json";

fn device_binding_text(req: &DeviceBindingRequest, answer: &serde_json::Value) -> String {
    let account = match (&req.uid, &req.sid) {
        (Some(uid), _) => format!("the account with UID {uid}"),
        (_, Some(sid)) => format!("the account {sid}"),
        _ => "the account".to_string(),
    };
    if answer.get("outcome").and_then(|v| v.as_str()) == Some("unchanged") {
        format!(
            "Nothing to do: {account} already acts for device {}.",
            req.device_urn
        )
    } else {
        format!("From now on {account} acts for device {}.", req.device_urn)
    }
}

/// Fetch one of the signed per-device answers and return its content.
async fn device_answer(node: &Node, path: &str, kind: &str, device_urn: &str) -> Vec<u8> {
    let env: dds_core::envelope::SignedPolicyEnvelope =
        get_json(node, path, &[("device_urn", device_urn)]).await;
    unwrap_envelope(env, kind)
}

fn parse_payload<T: serde::de::DeserializeOwned>(node: &Node, bytes: &[u8]) -> T {
    or_exit(
        node,
        serde_json::from_slice(bytes).map_err(|e| ClientError::BadAnswer(e.to_string())),
    )
}

async fn show_policies(node: &Node, os: &str, name: &str, kind: &str, urn: &str, json: bool) {
    let bytes = device_answer(node, &format!("/v1/{os}/policies"), kind, urn).await;
    if json {
        print_policy_versions_json(&bytes, &format!("{os}/policies"));
        return;
    }
    let r: PoliciesDetailPayload = parse_payload(node, &bytes);
    println!("{name} policies for {urn} ({}):", r.policies.len());
    for p in &r.policies {
        println!("  {}", policy_line(p));
    }
    warn_if_unknown_device(node, urn).await;
}

async fn show_software(node: &Node, os: &str, name: &str, kind: &str, urn: &str) {
    let bytes = device_answer(node, &format!("/v1/{os}/software"), kind, urn).await;
    let r: SoftwarePayload = parse_payload(node, &bytes);
    println!("{name} software for {urn} ({}):", r.software.len());
    for s in &r.software {
        println!("  {}", software_line(s));
    }
    warn_if_unknown_device(node, urn).await;
}

fn policy_line(p: &ApplicablePolicyDetailJson) -> String {
    let d = &p.document;
    let mut line = format!(
        "{}   v{}   {}   published {}",
        d.policy_id,
        d.version,
        d.enforcement,
        format_epoch(p.iat)
    );
    if !d.display_name.is_empty() {
        line.push_str(&format!("   {}", d.display_name));
    }
    one_line(&line)
}

fn software_line(s: &ApplicableSoftwareJson) -> String {
    let d = &s.document;
    one_line(&format!(
        "{}   {}   {}   published {}   {}",
        d.package_id,
        d.version,
        d.action,
        format_epoch(s.iat),
        d.display_name
    ))
}

/// A policy for the whole domain is also returned for a URN nobody has, and
/// a mistyped URN otherwise looks like a device without policies.
async fn warn_if_unknown_device(node: &Node, urn: &str) {
    // The list may be refused or missing on an old node; then say nothing.
    if let Ok(r) = try_get::<DevicesResponseJson>(node, "/v1/devices", &[]).await
        && !r.devices.iter().any(|d| d.device_urn == urn)
    {
        eprintln!(
            "Warning: no enrolled device has this URN. Run `dds platform devices` to see the list."
        );
    }
}

/// Format a Unix timestamp as `YYYY-MM-DD` (UTC).
///
/// Hand-rolled rather than pulling in a date crate for one cosmetic
/// field. Howard Hinnant's `civil_from_days`: shift the epoch to
/// 0000-03-01 so leap days land at the end of the 400-year era and the
/// month arithmetic stays branch-free.
fn format_epoch(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March-based
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Mirrors `dds_node::http::DevicesResponse` / `service::EnrolledDevice`.
#[derive(Deserialize)]
struct DevicesResponseJson {
    devices: Vec<EnrolledDeviceJson>,
}

#[derive(Deserialize, Serialize)]
struct EnrolledDeviceJson {
    device_urn: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    os_version: String,
    #[serde(default)]
    org_unit: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    enrolled_at: u64,
    #[serde(default)]
    is_self: bool,
}

fn load_applied_report(path: &Path) -> serde_json::Value {
    let body = std::fs::read_to_string(path)
        .unwrap_or_else(|e| fail(&format!("Cannot read {}: {e}", path.display())));
    serde_json::from_str(&body)
        .unwrap_or_else(|e| fail(&format!("{} is not valid JSON: {e}", path.display())))
}

// ================================================================
// cp (existing)
// ================================================================

async fn handle_cp(action: CpAction, node: &Node) {
    match action {
        CpAction::EnrolledUsers {
            device_urn,
            all,
            json,
        } => {
            // Nodes up to 1.8.4 require `device_urn`, even empty.
            let mut query = vec![("device_urn", device_urn.as_str())];
            if all {
                query.push(("include_revoked", "1"));
            }
            let answer: serde_json::Value = get_json(node, "/v1/enrolled-users", &query).await;
            if json {
                println!("{answer}");
                return;
            }
            let mut r = or_exit(
                node,
                EnrolledUsersResponse::deserialize(&answer)
                    .map_err(|e| ClientError::BadAnswer(e.to_string())),
            );
            mark_admins(node, &mut r.users).await;
            println!("{}", enrolled_users_text(&r.users, all, now_epoch()));
        }
        CpAction::SessionChallenge => {
            let r: ChallengeResponseJson = get_json(node, "/v1/session/challenge", &[]).await;
            print_challenge(&r);
        }
        CpAction::SessionAssert {
            credential_id,
            challenge_id,
            authenticator_data,
            client_data_hash,
            client_data_json,
            signature,
            subject_urn,
            duration_secs,
        } => {
            let req = SessionAssertRequest {
                subject_urn,
                credential_id,
                challenge_id,
                client_data_hash,
                client_data_json_b64: client_data_json,
                authenticator_data,
                signature,
                duration_secs: Some(duration_secs),
            };
            let answer = client::try_post(node, "/v1/session/assert", &req).await;
            // Nodes up to 1.8.4 give no reason; their usual one is this.
            if let Err(ClientError::Http(e)) = &answer
                && e.is("permission_denied")
                && e.message.is_none()
            {
                fail(
                    "The node did not sign this person in. Usually nobody has approved them yet: \
                     see STATUS in `dds cp enrolled-users`. (code: permission_denied)",
                );
            }
            let r: SessionResponse = or_exit(node, answer);
            println!("Session issued:");
            println!("  session_id:  {}", r.session_id);
            println!("  expires_at:  {}", r.expires_at);
            println!(
                "  token (b64): {}...",
                &r.token_cbor_b64[..64.min(r.token_cbor_b64.len())]
            );
        }
    }
}

/// Nodes up to 1.8.4 do not say here who is an admin, and an admin would be
/// shown as waiting for approval. Their list of admins tells.
async fn mark_admins(node: &Node, users: &mut [EnrolledUser]) {
    if users.iter().all(|u| u.is_admin.is_some()) {
        return;
    }
    if let Ok(r) = try_get::<AdminRootsResponse>(node, "/v1/admin/roots", &[]).await {
        for u in users {
            let listed = r.roots.iter().any(|root| root.urn == u.subject_urn);
            u.is_admin.get_or_insert(listed);
        }
    }
}

const WAITING: &str = "Waiting for approval";

/// Also says when the person's access ends, once that is near or over.
fn user_status(u: &EnrolledUser, now: u64) -> String {
    let status = if u.revoked {
        return "Removed".into();
    } else if u.is_admin == Some(true) {
        "Admin"
    } else if u.vouched {
        "Approved"
    } else {
        return WAITING.into();
    };
    match u.expires_at {
        Some(end) if end <= now => format!("{status}, ended {}", format_epoch(end)),
        Some(end) if end - now <= ENDS_SOON_SECS => {
            format!("{status}, until {}", format_epoch(end))
        }
        _ => status.into(),
    }
}

/// The node starts to warn at the same time.
const ENDS_SOON_SECS: u64 = 60 * 86_400;

fn enrolled_users_text(users: &[EnrolledUser], all: bool, now: u64) -> String {
    if users.is_empty() {
        return "Nobody is enrolled yet.".to_string();
    }
    let names: Vec<String> = users.iter().map(|u| one_line(&u.display_name)).collect();
    let width = names
        .iter()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0)
        .max(4);
    let states: Vec<String> = users.iter().map(|u| user_status(u, now)).collect();
    let wide = states.iter().map(String::len).max().unwrap_or(0).max(20);
    let mut out = format!("{:<width$}  {:<wide$}  URN", "NAME", "STATUS");
    for ((name, status), u) in names.iter().zip(&states).zip(users) {
        out.push_str(&format!(
            "\n{name:<width$}  {status:<wide$}  {}",
            one_line(&u.subject_urn)
        ));
    }
    if states.iter().any(|s| s.contains(',')) {
        out.push_str(
            "\n\nAfter the date shown, that person can no longer sign in or approve anybody. \
             Before then, register them again with the same security key and approve them again. \
             Instead of an admin whose time runs out, set up another admin.",
        );
    }
    if states.iter().any(|s| s == WAITING) {
        out.push_str(&format!(
            "\n\nPeople who wait cannot sign in yet. Approve them with {}.",
            people_tool(
                HostOs::current(),
                "vouch --subject-urn <urn> --purpose dds:session"
            )
        ));
    }
    if !all {
        out.push_str("\n\nPeople whose access was removed are not listed; add --all to see them.");
    }
    out
}

// ================================================================
// debug
// ================================================================

async fn handle_debug(action: DebugAction, node: &Node) {
    match action {
        DebugAction::Ping => {
            let s: NodeStatusJson = get_json(node, "/v1/status", &[]).await;
            println!(
                "OK — node {} reachable (peer_id={}, uptime={}s)",
                node.url, s.peer_id, s.uptime_secs
            );
        }
        DebugAction::Stats => {
            let s: NodeStatusJson = get_json(node, "/v1/status", &[]).await;
            print_status(&s);
        }
        DebugAction::NodeInfo => {
            let info: NodeInfoJson = get_json(node, "/v1/node/info", &[]).await;
            println!("DDS Node Identity");
            println!("  node_urn:            {}", info.node_urn);
            println!("  peer_id:             {}", info.peer_id);
            println!("  node_pubkey_b64:     {}", info.node_pubkey_b64);
            println!(
                "  admin_setup_open:    {}",
                if info.admin_setup_available {
                    "yes (bootstrap gate open)"
                } else {
                    "no"
                }
            );
        }
        DebugAction::Config { file } => {
            let body = std::fs::read_to_string(&file).unwrap_or_else(|e| {
                fail(&match e.kind() {
                    std::io::ErrorKind::PermissionDenied => format!(
                        "You do not have permission to read {}. {}",
                        file.display(),
                        HostOs::current().elevate()
                    ),
                    _ => format!("Cannot read {}: {e}", file.display()),
                })
            });
            println!("Config file: {}", file.display());
            match NodeConfig::from_str(&body) {
                Ok(cfg) => {
                    println!("  org_hash: {}", cfg.org_hash);
                    println!("  data_dir: {}", cfg.data_dir.display());
                    println!(
                        "  expiry_scan_interval_secs: {}",
                        cfg.expiry_scan_interval_secs
                    );
                    println!("\n[domain]");
                    println!("  name: {}", cfg.domain.name);
                    println!("  id: {}", cfg.domain.id);
                    let pubkey_preview = &cfg.domain.pubkey[..cfg.domain.pubkey.len().min(16)];
                    println!("  pubkey: {}…", pubkey_preview);
                    println!(
                        "  pq_pubkey: {}",
                        if cfg.domain.pq_pubkey.as_deref().unwrap_or("").is_empty() {
                            "absent (only the Ed25519 signatures are checked)"
                        } else {
                            "present (hybrid domain)"
                        }
                    );
                    println!(
                        "  max_delegation_depth: {}",
                        cfg.domain.max_delegation_depth
                    );
                    println!("  audit_log_enabled: {}", cfg.domain.audit_log_enabled);
                    if cfg.domain.audit_log_max_entries > 0 {
                        println!(
                            "  audit_log_max_entries: {}",
                            cfg.domain.audit_log_max_entries
                        );
                    }
                    if cfg.domain.audit_log_retention_days > 0 {
                        println!(
                            "  audit_log_retention_days: {}",
                            cfg.domain.audit_log_retention_days
                        );
                    }
                    println!(
                        "  enforce_device_scope_vouch: {}",
                        cfg.domain.enforce_device_scope_vouch
                    );
                    println!(
                        "  allow_unattested_credentials: {}",
                        cfg.domain.allow_unattested_credentials
                    );
                    if !cfg.domain.fido2_allowed_aaguids.is_empty() {
                        println!(
                            "  fido2_allowed_aaguids: {} entries",
                            cfg.domain.fido2_allowed_aaguids.len()
                        );
                    }
                    if !cfg.domain.fido2_attestation_roots.is_empty() {
                        println!(
                            "  fido2_attestation_roots: {} entries",
                            cfg.domain.fido2_attestation_roots.len()
                        );
                    }
                    println!("\n[network]");
                    println!("  listen_addr: {}", cfg.network.listen_addr);
                    for (name, list) in [
                        ("extra_listen_addrs", &cfg.network.extra_listen_addrs),
                        ("advertise_addrs", &cfg.network.advertise_addrs),
                    ] {
                        if !list.is_empty() {
                            println!("  {name}: {}", list.join(", "));
                        }
                    }
                    for (name, path) in [
                        ("tls_cert_path", &cfg.network.tls_cert_path),
                        ("tls_key_path", &cfg.network.tls_key_path),
                        ("tls_extra_ca_path", &cfg.network.tls_extra_ca_path),
                    ] {
                        if let Some(path) = path {
                            println!("  {name}: {}", path.display());
                        }
                    }
                    println!("  api_addr: {}", cfg.network.api_addr);
                    println!("  mdns_enabled: {}", cfg.network.mdns_enabled);
                    println!(
                        "  bootstrap_peers: {} configured",
                        cfg.network.bootstrap_peers.len()
                    );
                    if let Some(m) = &cfg.network.metrics_addr {
                        println!("  metrics_addr: {m}");
                    }
                    println!(
                        "\n  trusted_roots: {} configured\n",
                        cfg.trusted_roots.len()
                    );
                    let found = config_check::check(&body, &cfg, &file);
                    for w in &found.warnings {
                        eprintln!("Warning: {w}");
                    }
                    for p in &found.problems {
                        eprintln!("Problem: {p}");
                    }
                    if !found.problems.is_empty() {
                        fail(&format!(
                            "The node will not start with this file ({} problem{}).",
                            found.problems.len(),
                            if found.problems.len() == 1 { "" } else { "s" }
                        ));
                    }
                    println!("Result: OK, the node can start with this file.");
                }
                Err(e) => fail(&format!(
                    "The node will not start with this file, because it cannot be read as a \
                     node config: {e}"
                )),
            }
        }
        DebugAction::ConfirmReplication { jti, json } => {
            // The node itself waits up to 12 seconds for the other machines.
            let answer: serde_json::Value = get_json(
                node,
                "/v1/replication/confirm",
                &[("jtis", jti.join(",").as_str())],
            )
            .await;
            let (text, confirmed) = replication_text(&jti, &answer);
            if json {
                println!("{answer}");
            } else if confirmed {
                println!("{text}");
            }
            if !confirmed {
                fail(&text);
            }
        }
    }
}

/// Whether every change was found on at least one other machine.
fn replication_text(asked: &[String], answer: &serde_json::Value) -> (String, bool) {
    let machines = answer
        .get("admitted_connected")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if machines == 0 {
        return (
            "No other machine is connected right now, so nobody can confirm it. The change is \
             saved here and is sent when another machine connects."
                .to_string(),
            false,
        );
    }
    let confirmed: Vec<&str> = answer
        .get("confirmed_jtis")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let missing: Vec<&str> = asked
        .iter()
        .map(String::as_str)
        .filter(|j| !confirmed.contains(j))
        .collect();
    if missing.is_empty() {
        (
            "Confirmed: at least one other machine has it.".to_string(),
            true,
        )
    } else {
        (
            format!(
                "Not confirmed yet by any of the {machines} connected machine(s): {}. This \
                 usually takes less than a minute; run the command again.",
                missing.join(", ")
            ),
            false,
        )
    }
}

// ================================================================
// export / import (air-gapped sync)
// ================================================================

/// Explain why a file of the node cannot be used, before anything is done.
/// `made_when` says when the node creates it, if that helps the person.
fn need_data_file(data_dir: &Path, name: &str, made_when: &str) -> Result<(), String> {
    let os = HostOs::current();
    match std::fs::metadata(data_dir.join(name)) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "You do not have permission to read the DDS data in {}. {}",
            data_dir.display(),
            os.elevate()
        )),
        Err(_) => {
            let mut text = format!(
                "There is no {name} in {}. Pass --data-dir with the folder of the node's data",
                data_dir.display()
            );
            if let Some(usual) = os.packaged_data_dir()
                && data_dir != Path::new(usual)
            {
                text.push_str(&format!(" (usually \"{usual}\")"));
            }
            text.push('.');
            if !made_when.is_empty() {
                text.push_str(&format!(" The node writes this file {made_when}."));
            }
            Err(text)
        }
    }
}

/// The node keeps its store locked while it runs.
fn store_error_text(detail: &str, db_path: &Path, os: HostOs) -> String {
    if detail.contains("Cannot acquire lock") {
        return format!(
            "The DDS node is running and has the data locked. Stop it, run this again, then start \
             it:\n  stop:   {}\n  start:  {}",
            os.stop_node(),
            os.start_node()
        );
    }
    if detail.contains("ermission denied") {
        return format!(
            "You do not have permission to open {}. {}",
            db_path.display(),
            os.elevate()
        );
    }
    format!(
        "Cannot open the DDS data in {}: {detail}",
        db_path.display()
    )
}

/// Open the key that signs an export. At a terminal the library asks for the
/// passphrase or the security key.
fn open_domain_key(path: &Path) -> Result<dds_domain::DomainKey, String> {
    use dds_node::domain_store::{read_domain_key_file, unlock};
    let file = path.display().to_string();
    read_domain_key_file(path)
        .and_then(|bytes| unlock::unlock_domain_key(&bytes, &file, &unlock::Terminal))
        .map_err(|e| e.to_string())
}

/// Read the `domain.toml` next to the store and return its `id` field.
/// Returns `None` if the file doesn't exist; errors out on parse failure.
fn read_domain_id(data_dir: &Path) -> Option<String> {
    let path = data_dir.join("domain.toml");
    if !path.exists() {
        return None;
    }
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("Error: Cannot read {}: {e}", path.display());
        std::process::exit(1);
    });
    #[derive(Deserialize)]
    struct DomainToml {
        id: String,
    }
    let d: DomainToml = toml::from_str(&body).unwrap_or_else(|e| {
        eprintln!("Error: Cannot parse {}: {e}", path.display());
        std::process::exit(1);
    });
    Some(d.id)
}

/// Read the `pubkey` field from the local `domain.toml`, hex-decoded.
/// Returns `None` when the file is absent. Exits on parse failure.
fn read_domain_pubkey(data_dir: &Path) -> Option<Vec<u8>> {
    let path = data_dir.join("domain.toml");
    if !path.exists() {
        return None;
    }
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("Error: Cannot read {}: {e}", path.display());
        std::process::exit(1);
    });
    #[derive(Deserialize)]
    struct DomainToml {
        pubkey: String,
    }
    let d: DomainToml = toml::from_str(&body).unwrap_or_else(|e| {
        eprintln!("Error: Cannot parse {}: {e}", path.display());
        std::process::exit(1);
    });
    let bytes = dds_domain::domain::from_hex(&d.pubkey).unwrap_or_else(|e| {
        eprintln!("Error: The pubkey in domain.toml is not valid: {e}");
        std::process::exit(1);
    });
    if bytes.len() != 32 {
        eprintln!("Error: The pubkey in domain.toml is not valid: it must be 32 bytes.");
        std::process::exit(1);
    }
    Some(bytes)
}

fn open_store_or_exit(data_dir: &Path, create: bool) -> RedbBackend {
    if create {
        std::fs::create_dir_all(data_dir).unwrap_or_else(|e| {
            eprintln!("Error: Cannot create data dir {}: {e}", data_dir.display());
            std::process::exit(1);
        });
    }
    if !create {
        let first_run = "when it runs for the first time";
        need_data_file(data_dir, "directory.redb", first_run).unwrap_or_else(|e| fail(&e));
    }
    let db_path = data_dir.join("directory.redb");
    RedbBackend::open(&db_path).unwrap_or_else(|e| {
        fail(&store_error_text(
            &e.to_string(),
            &db_path,
            HostOs::current(),
        ))
    })
}

/// Where the value for `--encrypt-to` comes from.
const GET_KEM_KEY: &str =
    "Copy the line \"KEM pubkey (hex)\" from `dds pq status` on the machine that will import it.";

fn handle_export(data_dir: &Path, out: &Path, encrypt_to: Option<&str>) {
    // Look for everything that is needed first: reading a large store or
    // asking for a passphrase and then failing helps nobody.
    need_data_file(data_dir, "domain.toml", "").unwrap_or_else(|e| fail(&e));
    need_data_file(data_dir, "domain_key.bin", "").unwrap_or_else(|e| {
        fail(&format!(
            "The export must be signed with the domain key, and it is not on this machine. Run \
             `dds export` on the machine that created the domain. ({e})"
        ))
    });
    let store = open_store_or_exit(data_dir, false);
    let domain_id = read_domain_id(data_dir).unwrap_or_else(|| {
        fail(&format!(
            "There is no domain.toml in {}.",
            data_dir.display()
        ))
    });
    let domain_key_path = data_dir.join("domain_key.bin");
    let signer = open_domain_key(&domain_key_path).unwrap_or_else(|e| fail(&e));

    // Collect tokens.
    let jtis = store.list_tokens(None).unwrap_or_else(|e| {
        eprintln!("Error: Cannot list tokens: {e}");
        std::process::exit(1);
    });
    let mut tokens: Vec<Vec<u8>> = Vec::with_capacity(jtis.len());
    for jti in &jtis {
        let token = store.get_token(jti).unwrap_or_else(|e| {
            eprintln!("Error: Cannot read token {jti}: {e}");
            std::process::exit(1);
        });
        let bytes = token.to_cbor().unwrap_or_else(|e| {
            eprintln!("Error: Cannot encode token {jti}: {e}");
            std::process::exit(1);
        });
        tokens.push(bytes);
    }

    // Collect operations.
    let op_ids = store.operation_ids().unwrap_or_else(|e| {
        eprintln!("Error: Cannot list operations: {e}");
        std::process::exit(1);
    });
    let mut operations: Vec<Vec<u8>> = Vec::with_capacity(op_ids.len());
    for id in &op_ids {
        let op = store.get_operation(id).unwrap_or_else(|e| {
            eprintln!("Error: Cannot read operation {id}: {e}");
            std::process::exit(1);
        });
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&op, &mut bytes).unwrap_or_else(|e| {
            eprintln!("Error: Cannot encode operation {id}: {e}");
            std::process::exit(1);
        });
        operations.push(bytes);
    }

    // Revoked + burned sets.
    let revoked: Vec<String> = store
        .revoked_set()
        .unwrap_or_else(|e| {
            eprintln!("Error: Cannot read revoked set: {e}");
            std::process::exit(1);
        })
        .into_iter()
        .collect();
    let burned: Vec<String> = store
        .burned_set()
        .unwrap_or_else(|e| {
            eprintln!("Error: Cannot read burned set: {e}");
            std::process::exit(1);
        })
        .into_iter()
        .collect();

    let mut dump = DdsDump {
        version: DUMP_VERSION,
        domain_id: domain_id.clone(),
        exported_at: now_epoch(),
        tokens,
        operations,
        revoked,
        burned,
        signature: Vec::new(),
    };

    // **M-16 (security review)**: sign the canonical digest of the
    // dump with the domain signing key so the importer can reject
    // a tampered file.
    use ed25519_dalek::Signer;
    dump.signature = signer
        .signing_key
        .sign(&dump.signing_bytes())
        .to_bytes()
        .to_vec();

    let signed_cbor = dump.to_cbor().unwrap_or_else(|e| {
        eprintln!("Error: Cannot encode dump: {e}");
        std::process::exit(1);
    });

    // **Z-5 (security review)**: if `--encrypt-to` is set, wrap the signed
    // CBOR in a hybrid-KEM AEAD envelope (X25519 + ML-KEM-768 key agreement,
    // ChaCha20-Poly1305 bulk encryption). The recipient decrypts with
    // `dds import --in <file>` after presenting the matching KEM secret key
    // (from their `epoch_keys.cbor`).
    let (write_bytes, encrypted) = if let Some(pubkey_hex) = encrypt_to {
        use dds_core::crypto::{epoch_key, kem};

        let pk_bytes = hex::decode(pubkey_hex).unwrap_or_else(|e| {
            eprintln!("Error: The value of --encrypt-to is not valid: {e}. {GET_KEM_KEY}");
            std::process::exit(1);
        });
        let recipient_pk = kem::HybridKemPublicKey::from_bytes(&pk_bytes).unwrap_or_else(|_| {
            eprintln!(
                "Error: The value of --encrypt-to is not complete: expected {} characters, got {}. \
                 {GET_KEM_KEY}",
                2 * kem::HYBRID_KEM_PUBKEY_LEN,
                pubkey_hex.len()
            );
            std::process::exit(1);
        });

        let mut rng = OsRng;
        let (kem_ct, shared) = kem::encap(&mut rng, &recipient_pk, b"dds-export-v1")
            .unwrap_or_else(|_| {
                eprintln!("Error: Cannot encrypt the file (key agreement failed).");
                std::process::exit(1);
            });
        let (aead_nonce, aead_ct) = epoch_key::encrypt_export(&mut rng, &shared, &signed_cbor)
            .unwrap_or_else(|_| {
                eprintln!("Error: Cannot encrypt the file.");
                std::process::exit(1);
            });

        // Wire format: MAGIC ∥ kem_ct (1120 B) ∥ aead_nonce (12 B) ∥ aead_ct
        let kem_ct_bytes = kem_ct.to_bytes();
        let mut enc = Vec::with_capacity(
            EXPORT_ENC_MAGIC.len() + kem_ct_bytes.len() + aead_nonce.len() + aead_ct.len(),
        );
        enc.extend_from_slice(EXPORT_ENC_MAGIC);
        enc.extend_from_slice(&kem_ct_bytes);
        enc.extend_from_slice(&aead_nonce);
        enc.extend_from_slice(&aead_ct);
        (enc, true)
    } else {
        (signed_cbor, false)
    };

    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).unwrap_or_else(|e| {
            eprintln!("Error: Cannot create {}: {e}", parent.display());
            std::process::exit(1);
        });
    }
    std::fs::write(out, &write_bytes).unwrap_or_else(|e| {
        eprintln!("Error: Cannot write {}: {e}", out.display());
        std::process::exit(1);
    });
    // L-5 (security review): restrict dump file to owner-only read.
    // **M-4 (pre-prod review 2026-07-24)**: extended from the Unix-only
    // chmod to the cross-platform helper — `--out` is operator-chosen
    // and typically outside any DDS-hardened directory on Windows.
    dds_node::file_acl::restrict_to_owner(out);

    println!("Exported to {}", out.display());
    println!("  Domain:     {domain_id}");
    println!("  Tokens:     {}", dump.tokens.len());
    println!("  Operations: {}", dump.operations.len());
    println!("  Revoked:    {}", dump.revoked.len());
    println!("  Burned:     {}", dump.burned.len());
    println!("  Size:       {} bytes", write_bytes.len());
    println!(
        "If you stopped the DDS node for this, start it again: {}",
        HostOs::current().start_node()
    );
    if encrypted {
        eprintln!();
        eprintln!("The file is hybrid-KEM encrypted (X25519 + ML-KEM-768 + ChaCha20-Poly1305).");
        eprintln!("Only the machine you gave with --encrypt-to can import it.");
    } else {
        // Z-5 (security review) — the dump is signed for integrity but is
        // NOT encrypted for confidentiality. Treat it as Restricted material
        // in transit: it contains every signed token (credential IDs, device
        // tags, attestations), every CRDT operation, and the revoked / burned
        // sets — i.e. a complete snapshot of directory state. Operators
        // shipping it through couriers or USB sticks must add their own
        // confidentiality layer (FDE, GPG, age, etc.) until the encrypted
        // export variant lands, or use `--encrypt-to <kem-pubkey>`.
        eprintln!();
        eprintln!("WARNING: The file is signed, so changes are noticed, but it is NOT encrypted.");
        eprintln!("         Whoever has it can read all people, devices and policies in it.");
        eprintln!(
            "         Use --encrypt-to, or encrypt it yourself before you send it (GPG, age)."
        );
    }
}

const WRONG_RECIPIENT: &str = "This file was encrypted for another machine, or it was changed or \
     damaged. Nothing was imported. Export it again for this machine.";

fn handle_import(data_dir: &Path, input: &Path, dry_run: bool, allow_unsigned: bool) {
    // Parse dump first — validating the file before opening the store means
    // a bad file never perturbs on-disk state.
    let raw_bytes = std::fs::read(input).unwrap_or_else(|e| {
        eprintln!("Error: Cannot read {}: {e}", input.display());
        std::process::exit(1);
    });

    // **Z-5 (security review)**: detect and decrypt a hybrid-KEM-encrypted
    // dump. The encrypted format starts with `EXPORT_ENC_MAGIC`; plaintext
    // CBOR dumps start with 0xa4..0xa7 (CBOR map headers).
    let bytes: Vec<u8> = if raw_bytes.starts_with(EXPORT_ENC_MAGIC) {
        use dds_core::crypto::{epoch_key, kem};

        let rest = &raw_bytes[EXPORT_ENC_MAGIC.len()..];
        let ct_len = kem::HYBRID_KEM_CT_LEN;
        if rest.len() < ct_len + epoch_key::AEAD_NONCE_LEN {
            eprintln!(
                "Error: {} is incomplete. Copy it again from the machine that made it. Nothing was \
                 imported.",
                input.display()
            );
            std::process::exit(1);
        }
        let (kem_ct_bytes, rest) = rest.split_at(ct_len);
        let (nonce_bytes, aead_ct) = rest.split_at(epoch_key::AEAD_NONCE_LEN);

        let kem_ct = kem::KemCiphertext::from_bytes(kem_ct_bytes).unwrap_or_else(|_| {
            eprintln!(
                "Error: {} is damaged. Nothing was imported.",
                input.display()
            );
            std::process::exit(1);
        });
        let mut nonce = [0u8; epoch_key::AEAD_NONCE_LEN];
        nonce.copy_from_slice(nonce_bytes);

        // Load the local node's KEM secret key from epoch_keys.cbor.
        let epoch_path = data_dir.join("epoch_keys.cbor");
        if !epoch_path.exists() {
            eprintln!(
                "Error: This file is encrypted, and the key to read it is not in {}. Pass \
                 --data-dir with the folder of the node's data. If this node never ran, start it \
                 once, then export again for it. {GET_KEM_KEY}",
                data_dir.display()
            );
            std::process::exit(1);
        }
        let epoch_store =
            dds_node::epoch_key_store::EpochKeyStore::load_or_create(&epoch_path, &mut OsRng)
                .unwrap_or_else(|e| {
                    eprintln!(
                        "Error: Cannot load the encryption key {}: {e}",
                        epoch_path.display()
                    );
                    std::process::exit(1);
                });

        let shared = kem::decap(epoch_store.kem_secret(), &kem_ct, b"dds-export-v1")
            .unwrap_or_else(|_| {
                eprintln!("Error: {WRONG_RECIPIENT} {GET_KEM_KEY}");
                std::process::exit(1);
            });

        let plaintext = epoch_key::decrypt_export(&shared, &nonce, aead_ct).unwrap_or_else(|_| {
            eprintln!("Error: {WRONG_RECIPIENT} {GET_KEM_KEY}");
            std::process::exit(1);
        });

        eprintln!(
            "The file was encrypted for this machine and could be read ({} bytes).",
            raw_bytes.len()
        );
        plaintext
    } else {
        raw_bytes
    };

    let dump = DdsDump::from_cbor(&bytes).unwrap_or_else(|_| {
        fail(&format!(
            "{} is not a DDS export file, or it is damaged. Copy it again from the machine that \
             made it. Nothing was imported.",
            input.display()
        ))
    });

    use dump::DUMP_MIN_READ_VERSION;
    if dump.version < DUMP_MIN_READ_VERSION || dump.version > DUMP_VERSION {
        eprintln!(
            "Error: The file has format version {}, and this dds reads {DUMP_MIN_READ_VERSION} to \
             {DUMP_VERSION}. Update DDS on this machine. Nothing was imported.",
            dump.version
        );
        std::process::exit(1);
    }

    // Domain-id check — refuse to cross-pollinate stores from different
    // domains. If the local node hasn't been provisioned yet, accept the
    // dump (the caller is bootstrapping from the dump itself).
    let local_domain_id = read_domain_id(data_dir);
    if let Some(ref local_id) = local_domain_id
        && local_id != &dump.domain_id
    {
        eprintln!(
            "Error: domain mismatch: the file belongs to domain {}, this machine to {}. Nothing \
             was imported.",
            dump.domain_id, local_id
        );
        std::process::exit(1);
    }

    // **M-16 (security review)**: verify the dump signature before
    // applying anything. v2+ dumps MUST be signed; v1 dumps are
    // accepted with a loud warning because they pre-date signing.
    //
    // The verifying key is the local domain pubkey when we have one
    // (the common "import into a provisioned node" case). If we're
    // bootstrapping a fresh node from the dump, there is no local
    // pubkey yet — we refuse to proceed without a sibling `domain.toml`
    // so the importer cannot be tricked by an unsigned dump from an
    // unknown domain. Operators who really want to bootstrap from an
    // unsigned dump must first write a legitimate `domain.toml` by
    // another means (provisioning bundle, manual copy, etc.).
    if dump.version >= 2 {
        let pubkey_bytes = match read_domain_pubkey(data_dir) {
            Some(pk) => pk,
            None => {
                eprintln!(
                    "Error: The signature of the file cannot be checked, because there is no \
                     domain.toml in {}. Join this machine to the domain first, or pass --data-dir \
                     with the folder of the node's data. Nothing was imported.",
                    data_dir.display()
                );
                std::process::exit(1);
            }
        };
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        if dump.signature.len() != 64 {
            eprintln!(
                "Error: The signature of the file has the wrong length ({} bytes), so the file was \
                 changed or is damaged. Nothing was imported.",
                dump.signature.len()
            );
            std::process::exit(1);
        }
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pubkey_bytes);
        let vk = VerifyingKey::from_bytes(&pk_arr).unwrap_or_else(|e| {
            eprintln!("Error: The pubkey in domain.toml is not valid: {e}");
            std::process::exit(1);
        });
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&dump.signature);
        let sig = Signature::from_bytes(&sig_arr);
        let msg = dump.signing_bytes();
        if vk.verify(&msg, &sig).is_err() {
            eprintln!(
                "Error: The signature of the file is wrong: it was changed after the export, or it \
                 was made for another domain. Nothing was imported."
            );
            std::process::exit(1);
        }
    } else if allow_unsigned {
        // Operator has explicitly opted in to loading a legacy unsigned
        // dump (e.g. one-time migration from a pre-M-16 export). The
        // integrity of the payload depends entirely on the operator's
        // out-of-band chain of custody — there is no cryptographic
        // check after this point.
        eprintln!(
            "WARNING: this file has no signature (old format {}), so nobody can tell whether it was \
             changed. Continue only if you know where it has been.",
            dump.version
        );
    } else {
        // **M-16 downgrade defense**: a v2 dump carries the signature
        // INSIDE the file, so a tamper that strips the signature and
        // rewrites `version` to 1 would bypass verification. Refuse
        // v1 by default; require an explicit `--allow-unsigned` flag
        // to proceed.
        eprintln!(
            "Error: This file has no signature (old format {}), so it could have been changed. \
             Nothing was imported. Export it again with a current dds, or add --allow-unsigned if \
             you know where the file has been.",
            dump.version
        );
        std::process::exit(1);
    }

    println!("Dump:");
    println!("  Domain:      {}", dump.domain_id);
    println!(
        "  Exported at: {}",
        audit_format::format_iso8601_utc(dump.exported_at)
    );
    println!("  Tokens:      {}", dump.tokens.len());
    println!("  Operations:  {}", dump.operations.len());
    println!("  Revoked:     {}", dump.revoked.len());
    println!("  Burned:      {}", dump.burned.len());

    if dry_run {
        println!("(dry run: the file is good, nothing was imported)");
        return;
    }

    let mut store = open_store_or_exit(data_dir, true);

    let mut new_tokens = 0usize;
    let mut dup_tokens = 0usize;
    for (i, raw) in dump.tokens.iter().enumerate() {
        let token = dds_core::token::Token::from_cbor(raw).unwrap_or_else(|e| {
            eprintln!("Error: Cannot decode token #{i}: {e}");
            std::process::exit(1);
        });
        let jti = token.payload.jti.clone();
        if store.has_token(&jti) {
            dup_tokens += 1;
        } else {
            new_tokens += 1;
        }
        store.put_token(&token).unwrap_or_else(|e| {
            eprintln!("Error: Cannot write token {jti}: {e}");
            std::process::exit(1);
        });
    }

    let mut new_ops = 0usize;
    let mut dup_ops = 0usize;
    for (i, raw) in dump.operations.iter().enumerate() {
        let op: dds_core::crdt::causal_dag::Operation = ciborium::de::from_reader(raw.as_slice())
            .unwrap_or_else(|e| {
                eprintln!("Error: Cannot decode operation #{i}: {e}");
                std::process::exit(1);
            });
        let inserted = store.put_operation(&op).unwrap_or_else(|e| {
            eprintln!("Error: Cannot write operation {}: {e}", op.id);
            std::process::exit(1);
        });
        if inserted {
            new_ops += 1;
        } else {
            dup_ops += 1;
        }
    }

    for jti in &dump.revoked {
        store.revoke(jti).unwrap_or_else(|e| {
            eprintln!("Error: Cannot revoke {jti}: {e}");
            std::process::exit(1);
        });
    }
    for urn in &dump.burned {
        store.burn(urn).unwrap_or_else(|e| {
            eprintln!("Error: Cannot burn {urn}: {e}");
            std::process::exit(1);
        });
    }

    println!("Imported:");
    println!("  Tokens:     {new_tokens} new, {dup_tokens} already present");
    println!("  Operations: {new_ops} new, {dup_ops} already present");
    println!("  Revoked:    {} applied", dump.revoked.len());
    println!("  Burned:     {} applied", dump.burned.len());
    println!(
        "The node reads its data only when it starts. Start it now ({}), or restart it if it is \
         running.",
        HostOs::current().start_node()
    );
}

// ================================================================
// pq (Z-1 Phase B operator surface)
// ================================================================

async fn handle_pq(action: PqAction, data_dir: &Path, node: &Node) {
    match action {
        PqAction::Status => handle_pq_status(data_dir),
        PqAction::ListPubkeys => handle_pq_list_pubkeys(data_dir),
        PqAction::Rotate => handle_pq_rotate(node).await,
    }
}

async fn handle_pq_rotate(node: &Node) {
    client::post_no_body(node, "/v1/pq/rotate", &()).await;
    println!("The encryption key was changed. The other machines receive the new one now.");
}

/// Hex-encode the first 8 bytes of `sha256(bytes)` (16 lowercase hex
/// chars) — a stable short fingerprint suitable for human comparison.
fn pq_pubkey_short_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..8])
}

fn handle_pq_status(data_dir: &Path) {
    let epoch_path = data_dir.join("epoch_keys.cbor");
    let cert_path = data_dir.join("peer_certs.cbor");
    let first_run = "when it runs for the first time";
    if !cert_path.exists() {
        need_data_file(data_dir, "epoch_keys.cbor", first_run).unwrap_or_else(|e| fail(&e));
    }
    println!("DDS PQ Status");
    println!("  Data dir:                 {}", data_dir.display());
    if epoch_path.exists() {
        match dds_node::epoch_key_store::EpochKeyStore::load_or_create(&epoch_path, &mut OsRng) {
            Ok(store) => {
                let pk_bytes = store.kem_public().to_bytes();
                let (epoch_id, _) = store.my_current_epoch();
                println!(
                    "  KEM pubkey hash (sha256:8): {}",
                    pq_pubkey_short_hash(&pk_bytes)
                );
                println!("  KEM pubkey size:          {} bytes", pk_bytes.len());
                println!("  KEM pubkey (hex):         {}", hex::encode(&pk_bytes));
                println!("  Current epoch_id:         {}", epoch_id);
                println!("  Cached peer releases:     {}", store.peer_release_count());
            }
            Err(e) => {
                eprintln!("Error: Cannot load {}: {e}", epoch_path.display());
                std::process::exit(1);
            }
        }
    } else {
        println!(
            "  Epoch key store:          not initialized ({} missing)",
            epoch_path.display()
        );
    }
    if cert_path.exists() {
        match dds_node::peer_cert_store::load_or_empty(&cert_path) {
            Ok(certs) => {
                let total = certs.len();
                let kem_capable = certs.iter_kem_pubkeys().count();
                println!("  Cached peer certs:        {total}");
                println!("    With pq_kem_pubkey:     {kem_capable}");
                if total > 0 {
                    let pct = (kem_capable as f64 / total as f64) * 100.0;
                    println!("    v3 coverage:            {pct:.1}%");
                }
            }
            Err(e) => {
                eprintln!("Error: Cannot load {}: {e}", cert_path.display());
                std::process::exit(1);
            }
        }
    } else {
        println!(
            "  Peer cert cache:          not initialized ({} missing)",
            cert_path.display()
        );
    }
}

fn handle_pq_list_pubkeys(data_dir: &Path) {
    let cert_path = data_dir.join("peer_certs.cbor");
    let first_peer = "after it connected to another machine for the first time";
    need_data_file(data_dir, "peer_certs.cbor", first_peer).unwrap_or_else(|e| fail(&e));
    let certs = match dds_node::peer_cert_store::load_or_empty(&cert_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Cannot load {}: {e}", cert_path.display());
            std::process::exit(1);
        }
    };
    if certs.is_empty() {
        println!("No cached peer certs (cache file is empty).");
        return;
    }
    println!("Cached peer admission certs ({} total)", certs.len());
    println!("{:<60} {:>6}  KEM_HASH (sha256:8)", "PEER_ID", "KEM");
    for (peer_id, cert) in certs.iter() {
        match &cert.pq_kem_pubkey {
            Some(pk) => {
                println!(
                    "{peer_id:<60} {:>6}  {}",
                    pk.len(),
                    pq_pubkey_short_hash(pk),
                );
            }
            None => {
                println!("{peer_id:<60} {:>6}  -", "none");
            }
        }
    }
}

// ================================================================
// helpers + wire types
// ================================================================

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn uuid_v4() -> String {
    use rand::Rng;
    let mut rng = OsRng;
    let bytes: [u8; 16] = rng.r#gen();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        (bytes[6] & 0x0f) | 0x40,
        bytes[7],
        (bytes[8] & 0x3f) | 0x80,
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

// ---- Wire types (mirror dds-node::http shapes, but defined locally so
// the CLI doesn't depend on the full dds-node crate) ----

/// Wire-compatible with `dds_node::http::EnrollUserRequestJson` — pinned by
/// `enroll_user_request_matches_server_contract` below. Used for both
/// `POST /v1/enroll/user` and `POST /v1/admin/setup`. Unlike admin-vouch /
/// session-assert, `challenge_id` here is OPTIONAL on the server (A-1
/// challenge-bound enrollment): omitting both `challenge_id` and
/// `client_data_json_b64` runs the legacy no-challenge path; supplying them
/// together closes WebAuthn §7.1 step 9 at enrollment. `skip_serializing_if`
/// keeps the legacy shape byte-identical (no key, not `null`).
#[derive(Serialize)]
struct EnrollUserRequest {
    label: String,
    credential_id: String,
    attestation_object_b64: String,
    client_data_hash_b64: String,
    rp_id: String,
    display_name: String,
    authenticator_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_data_json_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge_id: Option<String>,
}

#[derive(Serialize)]
struct EnrollDeviceRequest {
    label: String,
    device_id: String,
    hostname: String,
    os: String,
    os_version: String,
    tpm_ek_hash: Option<String>,
    org_unit: Option<String>,
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct EnrollmentResponse {
    urn: String,
    jti: String,
    token_cbor_b64: String,
    /// False when the node could not hand the change to other machines.
    #[serde(default = "default_true")]
    published: bool,
    /// Machines connected at that moment; missing on nodes up to 1.8.4.
    #[serde(default)]
    peers_reached: Option<u64>,
}

fn default_true() -> bool {
    true
}

/// Wire-compatible with `dds_node::http::AdminVouchRequestJson` — the
/// round-trip is pinned by `admin_vouch_request_matches_server_contract`
/// below. `challenge_id` is required by the server (a POST without it
/// fails axum Json deserialization with HTTP 422 before any
/// verification runs — the pre-1.4.1 CLI shipped exactly that bug).
#[derive(Serialize)]
struct AdminVouchRequest {
    subject_urn: String,
    credential_id: String,
    challenge_id: String,
    authenticator_data: String,
    client_data_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_data_json_b64: Option<String>,
    signature: String,
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct AdminVouchResponse {
    vouch_jti: String,
    subject_urn: String,
    admin_urn: String,
    #[serde(default = "default_true")]
    published: bool,
    #[serde(default)]
    peers_reached: Option<u64>,
}

/// Wire-compatible with `dds_node::http::AdminRevokeVouchRequestJson` —
/// identical FIDO2 ceremony fields to `AdminVouchRequest`; `purpose`
/// restricts which of the admin's vouches for the subject are revoked
/// (`None` revokes all of them).
#[derive(Serialize)]
struct AdminRevokeVouchRequest {
    subject_urn: String,
    credential_id: String,
    challenge_id: String,
    authenticator_data: String,
    client_data_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_data_json_b64: Option<String>,
    signature: String,
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct RevokedVouchInfo {
    revoke_jti: String,
    target_jti: String,
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct ForeignVouchInfo {
    target_jti: String,
    issuer: String,
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct AdminRevokeVouchResponse {
    subject_urn: String,
    revoked: Vec<RevokedVouchInfo>,
    #[serde(default)]
    foreign: Vec<ForeignVouchInfo>,
    #[serde(default)]
    demoted_from_trusted_roots: bool,
    /// What is still open, in sentences.
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default = "default_true")]
    published: bool,
    #[serde(default)]
    peers_reached: Option<u64>,
}

#[derive(Deserialize)]
struct AdminRootsResponse {
    roots: Vec<AdminRootJson>,
}

#[derive(Deserialize)]
struct AdminRootJson {
    urn: String,
    #[serde(default)]
    is_bootstrap: bool,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    has_active_admin_vouch: bool,
    #[serde(default)]
    expires_at: Option<u64>,
}

#[derive(Serialize)]
struct DeviceBindingRequest {
    device_urn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    replace: bool,
}

#[derive(Serialize)]
struct PolicyRequest {
    subject_urn: String,
    resource: String,
    action: String,
}

#[derive(Deserialize)]
struct PolicyResult {
    allowed: bool,
    reason: String,
}

#[derive(Deserialize)]
struct NodeStatusJson {
    peer_id: String,
    connected_peers: usize,
    /// Count of `connected_peers` that have completed the H-12
    /// admission handshake. Absent (deserialised via `#[serde(default)]`
    /// as `0`) on older nodes that predate the field — indistinguishable
    /// from a genuine zero, but those are also nodes with no
    /// `admitted_peers` reporting at all, so callers already treat `0`
    /// as "unknown/none" for this field.
    #[serde(default)]
    admitted_peers: usize,
    dag_operations: usize,
    trust_graph_tokens: usize,
    trusted_roots: usize,
    store_tokens: usize,
    store_revoked: usize,
    store_burned: usize,
    uptime_secs: u64,
    /// Per-redb-table stored-byte snapshot. Mirrors the
    /// `dds_store_bytes{table=...}` Prometheus gauge from
    /// observability-plan.md Phase C, surfaced via `/v1/status` so
    /// `dds-cli stats` does not have to scrape `/metrics` to show
    /// on-disk usage. Absent (deserialised as `None`) when the node
    /// runs an older build that predates the field, *or* when the
    /// backend does not implement `StoreSizeStats` (in-memory test
    /// fixtures); empty (`Some({})`) when the backend supports the
    /// snapshot but has zero tables of interest, mirroring the
    /// "family present, no series" semantics of the Prometheus gauge.
    #[serde(default)]
    store_bytes: Option<std::collections::BTreeMap<String, u64>>,
    /// Unix-seconds timestamp of the most recent non-`ok` inbound H-12
    /// admission handshake. Mirrors the
    /// `dds_admission_handshake_last_failure_seconds` Prometheus
    /// gauge surfaced via `/v1/status`, closing the Phase F
    /// `last admission failure` deferred row. Absent (deserialised
    /// as `None`) on older nodes that predate the field and before
    /// the first non-`ok` admission outcome lands.
    #[serde(default)]
    last_admission_failure_ts: Option<u64>,
    /// When this machine's membership in the domain ends. Missing on nodes
    /// up to 1.8.4, like `warnings`.
    #[serde(default)]
    admission_expires_at: Option<u64>,
    /// What needs attention, in sentences.
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Deserialize)]
struct NodeInfoJson {
    node_urn: String,
    node_pubkey_b64: String,
    peer_id: String,
    #[serde(default)]
    admin_setup_available: bool,
}

#[derive(Deserialize)]
struct ChallengeResponseJson {
    challenge_id: String,
    challenge_b64url: String,
    expires_at: u64,
}

/// Wire-compatible with `dds_node::http::AssertionSessionRequestJson` —
/// pinned by `session_assert_request_matches_server_contract` below.
/// `challenge_id` is required by the server (a POST without it fails axum
/// Json deserialization with HTTP 422 before any verification runs — the
/// pre-1.4.1 CLI shipped exactly that bug, the sibling of the admin-vouch
/// one).
#[derive(Serialize)]
struct SessionAssertRequest {
    subject_urn: Option<String>,
    credential_id: String,
    challenge_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_data_json_b64: Option<String>,
    client_data_hash: String,
    authenticator_data: String,
    signature: String,
    duration_secs: Option<u64>,
}

#[derive(Deserialize)]
struct SessionResponse {
    session_id: String,
    token_cbor_b64: String,
    expires_at: u64,
}

#[derive(Deserialize)]
struct EnrolledUser {
    subject_urn: String,
    display_name: String,
    #[serde(default)]
    vouched: bool,
    #[serde(default)]
    revoked: bool,
    /// Missing on nodes up to 1.8.4.
    #[serde(default)]
    is_admin: Option<bool>,
    #[serde(default)]
    expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct EnrolledUsersResponse {
    users: Vec<EnrolledUser>,
}

/// The fields every platform's policy document has. A software assignment
/// is a different document (`SoftwareSummary`): its `version` is a text and
/// it has no `policy_id`.
#[derive(Deserialize)]
struct PolicyDocumentSummary {
    policy_id: String,
    display_name: String,
    version: u64,
    /// Bare-string enum representation (`"Enforce"`/`"Audit"`/etc.) —
    /// read as a plain `String` here since this CLI only displays it,
    /// it doesn't need `dds_domain::Enforcement`'s own type.
    enforcement: String,
}

#[derive(Deserialize)]
struct ApplicablePolicyDetailJson {
    jti: String,
    issuer: String,
    iat: u64,
    document: PolicyDocumentSummary,
}

#[derive(Deserialize)]
struct PoliciesDetailPayload {
    policies: Vec<ApplicablePolicyDetailJson>,
}

#[derive(Deserialize)]
struct SoftwareSummary {
    package_id: String,
    #[serde(default)]
    display_name: String,
    version: String,
    #[serde(default)]
    action: String,
}

#[derive(Deserialize)]
struct ApplicableSoftwareJson {
    iat: u64,
    document: SoftwareSummary,
}

#[derive(Deserialize)]
struct SoftwarePayload {
    software: Vec<ApplicableSoftwareJson>,
}

/// Flat (non-nested) shape for `--json` output — easy to `jq` without
/// reaching into `.document`: `dds platform macos policies --json |
/// jq '.[] | select(.policy_id=="...") | .version'`.
#[derive(Serialize)]
struct PolicyVersionJson {
    jti: String,
    issuer: String,
    iat: u64,
    policy_id: String,
    display_name: String,
    version: u64,
    enforcement: String,
}

/// Parse already-envelope-unwrapped `bytes` as a `*PoliciesDetailPayload`
/// and print the flattened `PolicyVersionJson` array to stdout. Shared by
/// `platform macos policies --json` and `platform linux policies --json`
/// — both wrap the same `{policies: [{jti, issuer, iat, document}]}`
/// shape, just with a different nested document type server-side; since
/// this reads it as `PolicyDocumentSummary` (the four fields common to
/// every platform's policy document), one parser serves both.
fn print_policy_versions_json(bytes: &[u8], context: &str) {
    let payload: PoliciesDetailPayload = serde_json::from_slice(bytes).unwrap_or_else(|e| {
        eprintln!("Error: failed to parse {context} payload: {e}");
        std::process::exit(1);
    });
    let out: Vec<PolicyVersionJson> = payload
        .policies
        .into_iter()
        .map(|p| PolicyVersionJson {
            jti: p.jti,
            issuer: p.issuer,
            iat: p.iat,
            policy_id: p.document.policy_id,
            display_name: p.document.display_name,
            version: p.document.version,
            enforcement: p.document.enforcement,
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string(&out).unwrap_or_else(|e| {
            eprintln!("Error: failed to serialize policy version list: {e}");
            std::process::exit(1);
        })
    );
}

/// **H-2 / H-3 (security review)**: policy/software endpoints now
/// return a `SignedPolicyEnvelope`. The CLI is a diagnostic tool so
/// it only parses — real enforcement happens in the Policy Agents,
/// which pin the node pubkey and verify the signature before
/// dispatch. If `DDS_NODE_PUBKEY` is set, the CLI verifies too.
fn unwrap_envelope(env: dds_core::envelope::SignedPolicyEnvelope, expected_kind: &str) -> Vec<u8> {
    use base64::Engine as _;
    if env.kind != expected_kind {
        eprintln!(
            "Error: The node answered with {:?} instead of {:?}. The tool and the node may be \
             different versions; update DDS on this machine.",
            env.kind, expected_kind
        );
        std::process::exit(1);
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let payload = b64.decode(&env.payload_b64).unwrap_or_else(|e| {
        eprintln!("Error: The answer of the node is damaged: {e}");
        std::process::exit(1);
    });
    if let Ok(pinned_b64) = std::env::var("DDS_NODE_PUBKEY") {
        let pinned = b64.decode(pinned_b64.trim()).unwrap_or_else(|e| {
            eprintln!("Error: DDS_NODE_PUBKEY is not valid base64: {e}");
            std::process::exit(1);
        });
        let pinned: [u8; 32] = pinned.as_slice().try_into().unwrap_or_else(|_| {
            eprintln!("Error: DDS_NODE_PUBKEY is not a public key of a node.");
            std::process::exit(1);
        });
        let sig = b64.decode(&env.signature_b64).unwrap_or_else(|e| {
            eprintln!("Error: The signature of the answer is damaged: {e}");
            std::process::exit(1);
        });
        let sig: [u8; 64] = sig.as_slice().try_into().unwrap_or_else(|_| {
            eprintln!("Error: The signature of the answer is damaged.");
            std::process::exit(1);
        });
        if dds_core::envelope::verify_envelope(
            &pinned,
            &env.device_urn,
            &env.kind,
            env.issued_at,
            &payload,
            &sig,
        )
        .is_err()
        {
            eprintln!(
                "Error: The answer was not signed by the node in DDS_NODE_PUBKEY. Do not trust it."
            );
            std::process::exit(1);
        }
    }
    payload
}

#[derive(Serialize)]
struct ClaimAccountRequest {
    device_urn: String,
    session_token_cbor_b64: String,
}

#[derive(Deserialize)]
struct ClaimAccountResponse {
    subject_urn: String,
    username: String,
    full_name: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

#[cfg(test)]
mod admin_vouch_contract_tests {
    //! **AUDIT-2026-06-12 R2 follow-up** — the CLI's `AdminVouchRequest`
    //! must stay wire-compatible with the server's
    //! `dds_node::http::AdminVouchRequestJson`. The pre-1.4.1 CLI lacked
    //! `challenge_id` entirely, so every `dds admin vouch` POST failed
    //! axum Json deserialization (HTTP 422) before any verification ran.
    //! These tests deserialize the CLI's serialized JSON into the actual
    //! server struct, so a future field drift on either side fails here
    //! instead of at runtime.

    use super::{
        AdminRevokeVouchRequest, AdminVouchRequest, DeviceBindingRequest, EnrollUserRequest,
        SessionAssertRequest,
    };
    use dds_node::http::{
        AdminDeviceBindingRequest, AdminRevokeVouchRequestJson, AdminVouchRequestJson,
        AssertionSessionRequestJson, EnrollUserRequestJson,
    };

    #[test]
    fn device_binding_request_matches_server_contract() {
        let value = serde_json::to_value(DeviceBindingRequest {
            device_urn: "urn:vouchsafe:pc.7k3mf9".into(),
            uid: None,
            sid: Some("S-1-5-18".into()),
            replace: false,
        })
        .unwrap();
        let server: AdminDeviceBindingRequest = serde_json::from_value(value).unwrap();
        assert_eq!(server.device_urn, "urn:vouchsafe:pc.7k3mf9");
        assert_eq!(
            (server.uid, server.sid.as_deref()),
            (None, Some("S-1-5-18"))
        );
    }

    fn sample(client_data_json_b64: Option<String>) -> AdminVouchRequest {
        AdminVouchRequest {
            subject_urn: "urn:vouchsafe:bob.7k3mf9".into(),
            credential_id: "Y3JlZA".into(),
            challenge_id: "chal-123".into(),
            authenticator_data: "YXV0aA".into(),
            client_data_hash: "aGFzaA".into(),
            client_data_json_b64,
            signature: "c2ln".into(),
            purpose: Some("group:admins".into()),
        }
    }

    #[test]
    fn admin_vouch_request_matches_server_contract() {
        let value =
            serde_json::to_value(sample(Some("e30".into()))).expect("CLI request serializes");
        let server: AdminVouchRequestJson =
            serde_json::from_value(value).expect("server must accept the CLI's request shape");
        assert_eq!(server.subject_urn, "urn:vouchsafe:bob.7k3mf9");
        assert_eq!(server.credential_id, "Y3JlZA");
        assert_eq!(server.challenge_id, "chal-123");
        assert_eq!(server.authenticator_data, "YXV0aA");
        assert_eq!(server.client_data_hash, "aGFzaA");
        assert_eq!(server.client_data_json_b64.as_deref(), Some("e30"));
        assert_eq!(server.signature, "c2ln");
        assert_eq!(server.purpose.as_deref(), Some("group:admins"));
    }

    #[test]
    fn omitted_client_data_json_round_trips_as_none() {
        // M-12 field is optional on the server (`#[serde(default)]`); the
        // CLI omits the key entirely when the operator doesn't pass
        // `--client-data-json`.
        let value = serde_json::to_value(sample(None)).expect("CLI request serializes");
        assert!(
            value.get("client_data_json_b64").is_none(),
            "None must omit the key, not send null"
        );
        let server: AdminVouchRequestJson =
            serde_json::from_value(value).expect("server must accept the CLI's request shape");
        assert!(server.client_data_json_b64.is_none());
    }

    #[test]
    fn server_rejects_request_without_challenge_id() {
        // Pins the original bug: a request shaped like the pre-1.4.1 CLI's
        // (no challenge_id) must NOT deserialize on the server side.
        let mut value = serde_json::to_value(sample(None)).expect("CLI request serializes");
        value
            .as_object_mut()
            .expect("request is a JSON object")
            .remove("challenge_id")
            .expect("challenge_id is serialized");
        assert!(
            serde_json::from_value::<AdminVouchRequestJson>(value).is_err(),
            "challenge_id is a required server field; its absence was the pre-1.4.1 422"
        );
    }

    fn revoke_sample(purpose: Option<String>) -> AdminRevokeVouchRequest {
        AdminRevokeVouchRequest {
            subject_urn: "urn:vouchsafe:bob.7k3mf9".into(),
            credential_id: "Y3JlZA".into(),
            challenge_id: "chal-123".into(),
            authenticator_data: "YXV0aA".into(),
            client_data_hash: "aGFzaA".into(),
            client_data_json_b64: Some("e30".into()),
            signature: "c2ln".into(),
            purpose,
        }
    }

    #[test]
    fn admin_revoke_vouch_request_matches_server_contract() {
        let value = serde_json::to_value(revoke_sample(Some("dds:admin".into())))
            .expect("CLI request serializes");
        let server: AdminRevokeVouchRequestJson =
            serde_json::from_value(value).expect("server must accept the CLI's request shape");
        assert_eq!(server.subject_urn, "urn:vouchsafe:bob.7k3mf9");
        assert_eq!(server.credential_id, "Y3JlZA");
        assert_eq!(server.challenge_id, "chal-123");
        assert_eq!(server.authenticator_data, "YXV0aA");
        assert_eq!(server.client_data_hash, "aGFzaA");
        assert_eq!(server.client_data_json_b64.as_deref(), Some("e30"));
        assert_eq!(server.signature, "c2ln");
        assert_eq!(server.purpose.as_deref(), Some("dds:admin"));
    }

    #[test]
    fn admin_revoke_vouch_null_purpose_means_revoke_all() {
        // `purpose: None` is meaningful (not merely absent) — it means
        // "revoke every vouch this admin issued for the subject", so it
        // must serialize as JSON `null`, not be omitted like
        // `client_data_json_b64` is.
        let value = serde_json::to_value(revoke_sample(None)).expect("CLI request serializes");
        assert!(
            value.get("purpose").is_some_and(|v| v.is_null()),
            "purpose: None must serialize as JSON null, not be omitted"
        );
        let server: AdminRevokeVouchRequestJson =
            serde_json::from_value(value).expect("server must accept the CLI's request shape");
        assert!(server.purpose.is_none());
    }

    fn session_sample(client_data_json_b64: Option<String>) -> SessionAssertRequest {
        SessionAssertRequest {
            subject_urn: Some("urn:vouchsafe:bob.7k3mf9".into()),
            credential_id: "Y3JlZA".into(),
            challenge_id: "chal-123".into(),
            client_data_json_b64,
            client_data_hash: "aGFzaA".into(),
            authenticator_data: "YXV0aA".into(),
            signature: "c2ln".into(),
            duration_secs: Some(3600),
        }
    }

    #[test]
    fn session_assert_request_matches_server_contract() {
        // Sibling of admin vouch: `dds cp session-assert` -> POST
        // /v1/session/assert. Same challenge_id requirement, same 422 class
        // of bug if the CLI omits it.
        let value = serde_json::to_value(session_sample(Some("e30".into())))
            .expect("CLI request serializes");
        let server: AssertionSessionRequestJson =
            serde_json::from_value(value).expect("server must accept the CLI's request shape");
        assert_eq!(
            server.subject_urn.as_deref(),
            Some("urn:vouchsafe:bob.7k3mf9")
        );
        assert_eq!(server.credential_id, "Y3JlZA");
        assert_eq!(server.challenge_id, "chal-123");
        assert_eq!(server.client_data_json_b64.as_deref(), Some("e30"));
        assert_eq!(server.client_data_hash, "aGFzaA");
        assert_eq!(server.authenticator_data, "YXV0aA");
        assert_eq!(server.signature, "c2ln");
        assert_eq!(server.duration_secs, Some(3600));
    }

    #[test]
    fn session_assert_omitted_client_data_json_round_trips_as_none() {
        let value = serde_json::to_value(session_sample(None)).expect("CLI request serializes");
        assert!(
            value.get("client_data_json_b64").is_none(),
            "None must omit the key, not send null"
        );
        let server: AssertionSessionRequestJson =
            serde_json::from_value(value).expect("server must accept the CLI's request shape");
        assert!(server.client_data_json_b64.is_none());
    }

    #[test]
    fn session_assert_server_rejects_request_without_challenge_id() {
        let mut value = serde_json::to_value(session_sample(None)).expect("CLI request serializes");
        value
            .as_object_mut()
            .expect("request is a JSON object")
            .remove("challenge_id")
            .expect("challenge_id is serialized");
        assert!(
            serde_json::from_value::<AssertionSessionRequestJson>(value).is_err(),
            "challenge_id is a required server field; its absence was the pre-1.4.1 422"
        );
    }

    fn enroll_sample(
        client_data_json_b64: Option<String>,
        challenge_id: Option<String>,
    ) -> EnrollUserRequest {
        EnrollUserRequest {
            label: "alice".into(),
            credential_id: "Y3JlZA".into(),
            attestation_object_b64: "YXR0".into(),
            client_data_hash_b64: "aGFzaA".into(),
            rp_id: "dds.local".into(),
            display_name: "Alice".into(),
            authenticator_type: "platform".into(),
            client_data_json_b64,
            challenge_id,
        }
    }

    // Unlike admin-vouch / session-assert, enrollment's challenge_id is
    // OPTIONAL on the server (A-1 challenge-bound enrollment is opt-in), so
    // BOTH shapes must deserialize — the legacy path is not a bug.
    #[test]
    fn enroll_user_request_challenge_bound_matches_server_contract() {
        let value =
            serde_json::to_value(enroll_sample(Some("e30".into()), Some("chal-123".into())))
                .expect("CLI request serializes");
        let server: EnrollUserRequestJson =
            serde_json::from_value(value).expect("server must accept the challenge-bound shape");
        assert_eq!(server.label, "alice");
        assert_eq!(server.credential_id, "Y3JlZA");
        assert_eq!(server.attestation_object_b64, "YXR0");
        assert_eq!(server.client_data_hash_b64, "aGFzaA");
        assert_eq!(server.rp_id, "dds.local");
        assert_eq!(server.display_name, "Alice");
        assert_eq!(server.authenticator_type, "platform");
        assert_eq!(server.client_data_json_b64.as_deref(), Some("e30"));
        assert_eq!(server.challenge_id.as_deref(), Some("chal-123"));
    }

    #[test]
    fn enroll_user_request_legacy_shape_matches_server_contract() {
        let value =
            serde_json::to_value(enroll_sample(None, None)).expect("CLI request serializes");
        // Both optional fields omit their key (not null) on the legacy path,
        // keeping the wire shape byte-identical to the pre-A-1 CLI.
        assert!(value.get("client_data_json_b64").is_none());
        assert!(value.get("challenge_id").is_none());
        let server: EnrollUserRequestJson = serde_json::from_value(value)
            .expect("server must accept the legacy no-challenge shape");
        assert!(server.client_data_json_b64.is_none());
        assert!(server.challenge_id.is_none());
    }
}

#[cfg(test)]
mod device_listing_tests {
    //! `format_epoch` is hand-rolled to avoid adding a date dependency for
    //! one display field, so it gets its own checks — including the leap
    //! cases the March-shifted algorithm exists to handle.
    use super::{DevicesResponseJson, format_epoch};

    #[test]
    fn format_epoch_matches_known_dates() {
        assert_eq!(format_epoch(0), "1970-01-01");
        assert_eq!(format_epoch(86_399), "1970-01-01");
        assert_eq!(format_epoch(86_400), "1970-01-02");
        // 2000-02-29 — a leap year divisible by 400.
        assert_eq!(format_epoch(951_782_400), "2000-02-29");
        // 2100 is NOT a leap year (divisible by 100, not 400), so Feb 28
        // is followed directly by Mar 1 — the case the century rule exists
        // for, and the one a naive /4 leap test gets wrong.
        assert_eq!(format_epoch(4_107_456_000), "2100-02-28");
        assert_eq!(format_epoch(4_107_542_400), "2100-03-01");
        // The timestamps this actually renders: device join `iat` values.
        assert_eq!(format_epoch(1_700_000_000), "2023-11-14");
        assert_eq!(format_epoch(1_785_000_000), "2026-07-25");
    }

    /// The listing must tolerate a server that predates `enrolled_at` /
    /// `is_self` — a mixed-version domain is normal during a rollout, and
    /// the CLI degrading to "no date shown" beats failing to parse.
    #[test]
    fn devices_response_tolerates_older_server_without_new_fields() {
        let json = r#"{"devices":[{
            "device_urn":"urn:vouchsafe:WIN-1.abc",
            "device_id":"DDS-WIN-1",
            "hostname":"WIN-1",
            "os":"Windows",
            "os_version":"10.0.26200"
        }]}"#;
        let r: DevicesResponseJson = serde_json::from_str(json).unwrap();
        assert_eq!(r.devices.len(), 1);
        assert_eq!(r.devices[0].enrolled_at, 0);
        assert!(!r.devices[0].is_self);
        assert!(r.devices[0].tags.is_empty());
        assert!(r.devices[0].org_unit.is_none());
    }
}

#[cfg(test)]
mod policy_version_json_tests {
    //! Proves `PolicyDocumentSummary`/`ApplicablePolicyDetailJson` (hand
    //! -written to avoid pulling `dds_domain`'s full policy-document
    //! type graph into the CLI's `--json` path) actually deserialize
    //! the server's real wire shape — constructed here from the actual
    //! `dds_node::service::ApplicableMacOsPolicy` /
    //! `dds_domain::MacOsPolicyDocument` types, not hand-typed JSON.
    use super::{PoliciesDetailPayload, PolicyVersionJson};
    use dds_domain::{
        AccountAction, Enforcement, LinuxPolicyDocument, MacOsPolicyDocument, PolicyScope,
        WindowsPolicyDocument,
    };
    use dds_node::service::ApplicableMacOsPolicy;

    #[test]
    fn policies_detail_payload_matches_real_server_type() {
        let applicable = ApplicableMacOsPolicy {
            jti: "jti-abc".into(),
            issuer: "urn:vouchsafe:admin.xyz".into(),
            iat: 1_700_000_000,
            document: MacOsPolicyDocument {
                published_at: None,
                policy_id: "accounts/engineering-laptops".into(),
                display_name: "Engineering laptop local accounts".into(),
                version: 3,
                scope: PolicyScope {
                    device_tags: vec!["mac-eng".into()],
                    org_units: vec![],
                    identity_urns: vec![],
                },
                settings: vec![],
                enforcement: Enforcement::Enforce,
                macos: None,
            },
        };
        let wire = serde_json::json!({ "policies": [applicable] });

        let payload: PoliciesDetailPayload =
            serde_json::from_value(wire).expect("CLI must parse the real server payload shape");
        assert_eq!(payload.policies.len(), 1);
        let p = &payload.policies[0];
        assert_eq!(p.jti, "jti-abc");
        assert_eq!(p.issuer, "urn:vouchsafe:admin.xyz");
        assert_eq!(p.iat, 1_700_000_000);
        assert_eq!(p.document.policy_id, "accounts/engineering-laptops");
        assert_eq!(p.document.display_name, "Engineering laptop local accounts");
        assert_eq!(p.document.version, 3);
        assert_eq!(p.document.enforcement, "Enforce");
    }

    #[test]
    fn policy_version_json_flattens_document_fields() {
        // The --json output is deliberately flat (no `.document` nesting)
        // so `jq '.[] | select(.policy_id=="...") | .version'` works
        // without reaching into a sub-object.
        let flat = PolicyVersionJson {
            jti: "jti-abc".into(),
            issuer: "urn:vouchsafe:admin.xyz".into(),
            iat: 1_700_000_000,
            policy_id: "accounts/engineering-laptops".into(),
            display_name: "Engineering laptop local accounts".into(),
            version: 3,
            enforcement: "Enforce".into(),
        };
        let value = serde_json::to_value(&flat).unwrap();
        assert!(
            value.get("document").is_none(),
            "output must be flat, not nested"
        );
        assert_eq!(value["policy_id"], "accounts/engineering-laptops");
        assert_eq!(value["version"], 3);
    }

    /// The Phase-9 account-create example files are the first
    /// macOS/Linux policy-publish JSON examples in the repo — nothing
    /// enforced they actually match `MacOsPolicyDocument`/
    /// `LinuxPolicyDocument`'s real schema until this test. Catches
    /// schema drift (a renamed field, a type change) the moment either
    /// side changes.
    #[test]
    fn macos_account_create_example_matches_real_schema() {
        let raw = include_str!("../../platform/macos/packaging/examples/account-create.json");
        let doc: MacOsPolicyDocument =
            serde_json::from_str(raw).expect("example must deserialize as MacOsPolicyDocument");
        assert_eq!(doc.policy_id, "accounts/engineering-laptops");
        let macos = doc
            .macos
            .expect("example must set the macos directive block");
        assert_eq!(macos.local_accounts.len(), 1);
        assert_eq!(macos.local_accounts[0].username, "jsmith");
    }

    #[test]
    fn linux_account_create_example_matches_real_schema() {
        let raw = include_str!("../../platform/linux/packaging/examples/account-create.json");
        let doc: LinuxPolicyDocument =
            serde_json::from_str(raw).expect("example must deserialize as LinuxPolicyDocument");
        assert_eq!(doc.policy_id, "accounts/engineering-workstations");
        let linux = doc
            .linux
            .expect("example must set the linux directive block");
        assert_eq!(linux.local_users.len(), 1);
        assert_eq!(linux.local_users[0].username, "jsmith");
        assert_eq!(linux.local_users[0].groups, vec!["sudo".to_string()]);
    }

    /// The tag-scoped Windows claim example from the Start-Here guide's
    /// "grows by itself" recipe. Two things worth pinning:
    ///
    /// 1. It carries a `_comment` array explaining the scope choice.
    ///    That only works because the policy types don't
    ///    `deny_unknown_fields`; if that ever changes, this example
    ///    becomes a file that fails to publish, and the guide would be
    ///    telling people to run something broken.
    /// 2. The scope must stay **tag**-based with `identity_urns` empty —
    ///    that is the entire point of the recipe. A well-meaning edit to
    ///    "just pin it to our machines" silently breaks the property the
    ///    example exists to demonstrate.
    #[test]
    fn windows_tag_scoped_claim_example_matches_real_schema() {
        let raw = include_str!("../../platform/windows/examples/account-claim-by-tag.json");
        let doc: WindowsPolicyDocument =
            serde_json::from_str(raw).expect("example must deserialize as WindowsPolicyDocument");
        assert_eq!(doc.policy_id, "accounts/staff");
        assert!(
            doc.scope.identity_urns.is_empty(),
            "the example must stay tag-scoped — pinning device URNs would \
             stop it covering machines that join later, which is the point"
        );
        assert!(
            doc.scope.device_tags.iter().any(|t| t == "joined-node"),
            "must match the tag Enroll-DdsDevice.ps1 self-attests"
        );
        assert!(
            doc.scope
                .device_tags
                .iter()
                .any(|t| t == "auto-provisioned"),
            "must match the tag `dds-node provision` self-attests"
        );
        let win = doc
            .windows
            .expect("example must set the windows directive block");
        assert_eq!(win.local_accounts.len(), 1);
        assert_eq!(win.local_accounts[0].action, AccountAction::Create);
        assert!(
            win.local_accounts[0].claim_subject_urn.is_some(),
            "a first-logon claim is identified by claim_subject_urn"
        );
    }
}
