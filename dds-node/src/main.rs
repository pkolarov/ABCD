//! DDS node entry point — starts the P2P node, storage, and local API.
//!
//! Subcommands (hand-rolled, no clap dependency; options and help text live
//! in `cli_args.rs`):
//!
//! - `dds-node init-domain --name <NAME> --dir <DIR> [--fido2 | --legacy]`
//!   Genesis ceremony. Creates a fresh domain keypair, writes
//!   `<DIR>/domain.toml` (public — share with siblings) and
//!   `<DIR>/domain_key.bin` (secret — keep safe; encrypted with
//!   `DDS_DOMAIN_PASSPHRASE` if set). **Defaults to hybrid** (Ed25519 +
//!   ML-DSA-65 / FIPS 204) so the resulting `Domain` advertises a
//!   `pq_pubkey` and every `AdmissionCert` / `AdmissionRevocation`
//!   minted under it carries a PQ signature alongside the Ed25519 one
//!   (v4/v5 on-disk format). Pass `--legacy` only for benchmark or
//!   regression-test fixtures that explicitly need the v1/v2 Ed25519-only
//!   path; production deployments should never use it. `--fido2` selects
//!   the FIDO2-protected v3 format, which is Ed25519-only; a hybrid
//!   one does not exist yet. `--fido2`, `--legacy` are mutually
//!   exclusive.
//!
//! - `dds-node gen-node-key --data-dir <DIR>`
//!   Generates the persistent libp2p keypair and prints the resulting
//!   `PeerId`. Run this on a sibling machine to discover the peer id
//!   that the admin needs in order to issue an admission cert.
//!
//! - `dds-node rewrap-identity --data-dir <DIR> [--no-backup]`
//!   Re-encrypts every secret file of the node (`node_key.bin`,
//!   `p2p_key.bin`, and `admission_key.bin` and `epoch_keys.cbor` when
//!   present) with the passphrase in `DDS_NODE_PASSPHRASE` without
//!   changing any key or the libp2p PeerId.  This is the safe path for
//!   sealing a node that was provisioned with plaintext keys: seal the
//!   passphrase first (`dds-tpm-seal` / `dds-keychain-seal`), then run
//!   `DDS_NODE_PASSPHRASE=<sealed_value> dds-node rewrap-identity`.
//!
//!   If the keys are already encrypted under a *different* old
//!   passphrase, put that old value in `DDS_NODE_PASSPHRASE_OLD` and the
//!   desired new value in `DDS_NODE_PASSPHRASE` — the command will load
//!   with the old one and save with the new one.
//!
//!   The admission cert and PeerId are unchanged — no admin involvement
//!   is required after this command.  Backs up each original file as
//!   `<file>.bak` (--no-backup to skip); if one file cannot be written,
//!   all of them are put back.
//!
//! - `dds-node rotate-identity --data-dir <DIR> [--no-backup]`
//!   Threat-model §2 recommendation #3 / §8 open item #9. Generates a
//!   fresh libp2p Ed25519 keypair, atomically replaces
//!   `<DIR>/p2p_key.bin` with it (encrypted under `DDS_NODE_PASSPHRASE`
//!   if set), backs up the previous file as
//!   `p2p_key.bin.rotated.<unix_seconds>` unless `--no-backup` is
//!   passed, and prints both the old and new PeerIds along with the
//!   admin / operator next-step commands required to resume the node
//!   on its new identity (issue a fresh admission cert against the new
//!   PeerId, optionally revoke the old one, then restart). The
//!   command refuses to run if `<DIR>/p2p_key.bin` is missing — use
//!   `gen-node-key` for first-time provisioning.
//!
//! - `dds-node admit --domain-key <FILE> --domain <FILE> --peer-id <ID> [--out FILE] [--ttl-days N] [--kem-pubkey <HEX> | --kem-pubkey-path <FILE>] [--admission-pubkey <HEX>]`
//!   The admin signs an admission cert for a sibling node's peer id.
//!   Pass `--kem-pubkey <HEX>` (from the peer's `gen-node-key` output) to
//!   embed the peer's hybrid KEM pubkey so enc-v3 encrypted gossip works on
//!   first connect. Ship the resulting cert to the sibling and place it at
//!   `<data_dir>/admission.cbor`.
//!
//! - `dds-node revoke-admission --domain-key <FILE> --domain <FILE> --peer-id <ID> [--reason <STR>] [--out FILE]`
//!   Threat-model §1 / open item #4. The admin issues a domain-signed
//!   admission revocation for `peer_id`. Ship the resulting CBOR file
//!   to one node and import it with `import-revocation`; the others get
//!   it in the admission handshake. Each node then refuses to admit (or,
//!   on its own peer id, refuses to start) the revoked peer.
//!
//! - `dds-node import-revocation --data-dir <DIR> --in <FILE> [--config <PATH>]`
//!   Append a revocation file to the local
//!   `<data_dir>/admission_revocations.cbor`. Idempotent. Restart the
//!   node so the new entry takes effect on the next admission
//!   handshake. Pass `--config <PATH>` to point at the node's config;
//!   without the flag the command looks for `dds.toml` in the data
//!   directory and next to it, where `provision` puts it.
//!
//! - `dds-node list-revocations --data-dir <DIR> [--json] [--config <PATH>]`
//!   Print the current contents of the on-disk admission revocation
//!   list. Useful for verifying that an `import-revocation` (or an
//!   H-12 piggy-back gossip merge — see
//!   `dds_net::admission::AdmissionResponse.revocations`) actually
//!   landed. Read-only; safe to run while a node is live. `--json`
//!   emits one object per entry on stdout for scripting. `--config`
//!   has the same semantics as `import-revocation`.
//!
//! - `dds-node restrict-data-dir-acl --data-dir <DIR>`
//!   Threat-model §3 / open item #8. On Windows, applies an explicit,
//!   non-inherited DACL to `<DIR>` granting `FullControl` only to
//!   `LocalSystem` and `BUILTIN\Administrators`, with `OI`+`CI`
//!   inheritance so files created later (vault, HMAC secret, applied
//!   state, audit logs) pick up the same restriction without per-file
//!   work. Mirrors the L-16 helper in `AppliedStateStore` and the C++
//!   `FileLog::Init` self-heal. The MSI custom action
//!   `CA_RestrictDataDirAcl` invokes this immediately after
//!   `InstallFiles` and before `CA_GenHmacSecret` so the per-install
//!   `node-hmac.key` is created underneath the already-restricted DACL.
//!   No-op on non-Windows: Unix path security is enforced via per-file
//!   `0o600` / per-dir `0o700` modes set elsewhere (L-2/L-3/L-4/M-20).
//!
//! - `dds-node self-admit --data-dir <DIR> [--domain-key <FILE>] [--domain <FILE>] [--ttl-days <N>] [--force]`
//!   Genesis convenience command. Issues a domain-signed admission cert for
//!   *this* node without requiring a separate admin machine. The domain key
//!   must be present in `<DIR>/domain_key.bin` (or the path given by
//!   `--domain-key`). Run after `init-domain` and `gen-node-key` on the
//!   anchor node. Refuses to overwrite an existing `admission.cbor` unless
//!   `--force` is passed.
//!
//! - `dds-node provision <BUNDLE.dds> [--data-dir D] [--no-start] [--yes] [--fingerprint HEX]`
//!   Join this machine to a domain. `--resume` finishes an interrupted
//!   setup, `--renew <BUNDLE.dds>` only reissues `admission.cbor`.
//!
//! - `dds-node run [config.toml]`
//!   Default action. Loads config, verifies admission cert, runs the
//!   P2P node.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::EnvFilter;

use dds_domain::domain::to_hex;
use dds_domain::{Domain, DomainKey};
use dds_node::config::{self, NodeConfig, io_reason};
use dds_node::domain_store;
use dds_node::domain_store::unlock::{Terminal, unlock_domain_key};
use dds_node::http;
use dds_node::identity_store;
use dds_node::node::DdsNode;
use dds_node::p2p_identity;
use dds_node::provision;
use dds_node::run_checks;
use dds_node::service::LocalService;

mod cli_args;
#[cfg(any(windows, test))]
mod service_loop;
#[cfg(windows)]
mod win_service;

use cli_args::{Invocation, UsageError, flag, has_flag, positional, require_flag};

/// Every failure ends here: one sentence on stderr, never a Rust debug
/// dump. Exit code 2 means the command line itself was wrong, 1 everything
/// else.
fn main() -> std::process::ExitCode {
    match real_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::ExitCode::from(if e.is::<UsageError>() { 2 } else { 1 })
        }
    }
}

/// Log lines of `run` go to stdout, where the service managers collect
/// them. For every other command stdout is its result, so logs go to
/// stderr, and only warnings unless RUST_LOG asks for more.
fn init_logging(running_node: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(if running_node { "info" } else { "warn" }));
    let builder = dds_node::log_text::subscriber().with_env_filter(filter);
    if running_node {
        builder.init();
    } else {
        use std::io::IsTerminal as _;
        builder
            .with_ansi(std::io::stderr().is_terminal())
            .with_writer(std::io::stderr)
            .init();
    }
}

fn real_main() -> Result<(), Box<dyn std::error::Error>> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    // Windows Service Control Manager dispatch path. Registered by the
    // MSI as `dds-node.exe service-run --config <path>`. Must NOT be
    // wrapped in a tokio runtime — `service_dispatcher::start` blocks
    // synchronously waiting for SCM and spins up tokio inside the
    // service handler. Using `#[tokio::main]` here would panic when the
    // dispatcher tries to build its own runtime.
    #[cfg(windows)]
    if raw_args.first().map(String::as_str) == Some("service-run") {
        return win_service::run();
    }

    let (command, args) = match cli_args::parse(&raw_args)? {
        Invocation::Version => {
            println!(
                "dds-node {} (security keys: {})",
                env!("DDS_VERSION"),
                if domain_store::SECURITY_KEY_SUPPORT {
                    "yes"
                } else {
                    "no"
                }
            );
            return Ok(());
        }
        Invocation::Help(None) => {
            print!("{}", cli_args::help_text());
            return Ok(());
        }
        Invocation::Help(Some(command)) => {
            print!("{}", cli_args::command_help_text(command));
            return Ok(());
        }
        Invocation::Run { command, args } => (command.name, args),
    };
    init_logging(command == "run");

    // CLI / interactive path — build a tokio runtime ourselves so the
    // service-mode early-return above can stay synchronous.
    //
    // The `run` subcommand starts a full P2P node and needs the multi-thread
    // executor (libp2p swarm + gossip tasks run concurrently). Every other
    // subcommand is a short-lived synchronous operation (key generation,
    // cert signing, file manipulation) that doesn't need a thread pool.
    // Using `new_current_thread` for CLI commands avoids spawning dozens of
    // OS threads per invocation — this matters when many CLI test binaries
    // run concurrently (workspace `cargo test`) and would otherwise exhaust
    // macOS thread limits, causing random runtime-build failures.
    let rt = if command == "run" {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
    };
    rt.block_on(async_main(command, &args))
}

async fn async_main(command: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        "init-domain" => cmd_init_domain(args),
        "gen-node-key" => cmd_gen_node_key(args),
        "self-admit" => cmd_self_admit(args),
        "rewrap-identity" => cmd_rewrap_identity(args),
        "rotate-identity" => cmd_rotate_identity(args),
        "gen-hmac-secret" => cmd_gen_hmac_secret(args),
        "admit" => cmd_admit(args),
        "revoke-admission" => cmd_revoke_admission(args),
        "import-revocation" => cmd_import_revocation(args),
        "list-revocations" => cmd_list_revocations(args),
        "drop-unreadable-records" => cmd_drop_unreadable_records(args),
        "restrict-data-dir-acl" => cmd_restrict_data_dir_acl(args),
        "create-provision-bundle" => cmd_create_bundle(args),
        "provision" => cmd_provision(args),
        "provision-admission-key" => cmd_provision_admission_key(args),
        "rotate-admission-key" => cmd_rotate_admission_key(args),
        "stamp-agent-pubkey" => cmd_stamp_agent_pubkey(args),
        #[cfg(windows)]
        "seal-passphrase" => cmd_seal_passphrase(args),
        #[cfg(windows)]
        "uninstall-cleanup" => cmd_uninstall_cleanup(args),
        "run" => cmd_run(args).await,
        other => Err(format!("\"{other}\" is listed as a command but does nothing.").into()),
    }
}

/// `Cannot create <path>: permission denied. ...` for a failed file
/// operation.
fn cannot(verb: &str, path: &Path, e: &std::io::Error) -> String {
    format!("Cannot {verb} {}: {}", path.display(), io_reason(e))
}

fn create_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| cannot("create", dir, &e))
}

fn now_epoch() -> Result<u64, Box<dyn std::error::Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

/// Longest validity that can be asked for, 100 years.
const MAX_TTL_DAYS: u64 = 36_500;

/// The end of a certificate issued at `now`, from `--ttl-days`.
fn parse_expiry(args: &[String], now: u64) -> Result<Option<u64>, UsageError> {
    let days = parse_ttl_days(args, "for a certificate that never expires")?;
    Ok(days.map(|days| now + days * 86_400))
}

/// `without_it` ends the sentence "Leave it out ...".
fn parse_ttl_days(args: &[String], without_it: &str) -> Result<Option<u64>, UsageError> {
    let Some(text) = flag(args, "--ttl-days") else {
        return Ok(None);
    };
    match text.parse::<u64>() {
        Ok(days) if (1..=MAX_TTL_DAYS).contains(&days) => Ok(Some(days)),
        _ => Err(UsageError(format!(
            "--ttl-days must be a whole number of days from 1 to {MAX_TTL_DAYS} (got \"{text}\"). \
             Leave it out {without_it}."
        ))),
    }
}

fn expiry_text(expires_at: Option<u64>) -> String {
    match expires_at {
        Some(at) => format!("{at} ({})", domain_store::utc_date(at)),
        None => "never".into(),
    }
}

/// A certificate or revocation for a mistyped peer ID would look fine and
/// have no effect.
fn parse_peer_id(args: &[String]) -> Result<String, UsageError> {
    let text = require_flag(args, "--peer-id")?;
    text.parse::<libp2p::PeerId>()
        .map(|id| id.to_string())
        .map_err(|_| {
            UsageError(format!(
                "\"{text}\" is not a valid peer ID. Copy the whole peer_id line printed by \
                 gen-node-key on the other machine; it starts with 12D3KooW."
            ))
        })
}

/// Open the domain's signing key and check that it belongs to the domain
/// file. The domain file is read first: it costs neither a touch nor a
/// passphrase.
fn open_domain(
    domain_key_path: &Path,
    domain_path: &Path,
) -> Result<(DomainKey, Domain), Box<dyn std::error::Error>> {
    let domain = domain_store::load_domain_file(domain_path)?;
    let bytes = domain_store::read_domain_key_file(domain_key_path)?;
    let file = domain_key_path.display().to_string();
    let key = unlock_domain_key(&bytes, &file, &Terminal)?;
    if key.id() != domain.id {
        return Err(format!(
            "{file} and {} belong to different domains. Use the two files of one domain.",
            domain_path.display()
        )
        .into());
    }
    Ok((key, domain))
}

/// Parse the optional `--admission-pubkey <HEX>` flag.
///
/// The value is a hex-encoded Ed25519 public key (32 bytes / 64 hex chars)
/// produced by `dds-node provision-admission-key` on the target node.
/// Returns `None` when the flag is absent (v1 cert will be issued).
fn parse_admission_pubkey_flag(
    args: &[String],
) -> Result<Option<dds_core::key_provider::AdmissionPublicKey>, Box<dyn std::error::Error>> {
    let Some(hex) = flag(args, "--admission-pubkey") else {
        return Ok(None);
    };
    let bytes =
        dds_domain::domain::from_hex(hex).map_err(|e| format!("--admission-pubkey: {e}"))?;
    match bytes.len() {
        32 => Ok(Some(dds_core::key_provider::AdmissionPublicKey::Ed25519(
            bytes,
        ))),
        33 => Ok(Some(dds_core::key_provider::AdmissionPublicKey::EcdsaP256(
            bytes,
        ))),
        n => Err(format!(
            "--admission-pubkey: expected 32 (Ed25519) or 33 (ECDSA-P256) bytes, got {n}"
        )
        .into()),
    }
}

fn cmd_init_domain(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let name = require_flag(args, "--name")?;
    let dir = PathBuf::from(require_flag(args, "--dir")?);
    let use_fido2 = has_flag(args, "--fido2");
    // PQ-by-default: hybrid (Ed25519 + ML-DSA-65) is now the default for
    // new domains. `--legacy` opts back into v1/v2 Ed25519-only and is
    // intended only for benchmarks and regression-test fixtures that
    // explicitly need the legacy path. Production deployments should
    // never pass `--legacy`. `--fido2` keeps the v3 path, which is
    // Ed25519-only.
    let use_legacy = has_flag(args, "--legacy");
    if use_legacy && use_fido2 {
        return Err(UsageError(
            "--legacy and --fido2 are mutually exclusive. Use --fido2 to protect the key \
             with a security key, or neither for the standard domain key."
                .into(),
        )
        .into());
    }
    let use_hybrid = !use_legacy && !use_fido2;
    if use_fido2 && !domain_store::SECURITY_KEY_SUPPORT {
        return Err(
            "This dds-node was built without security key support. Use the official package, \
             or leave out --fido2 and set DDS_DOMAIN_PASSPHRASE."
                .into(),
        );
    }

    let domain_path = dir.join("domain.toml");
    let key_path = dir.join("domain_key.bin");
    if [&domain_path, &key_path]
        .iter()
        .any(|p| p.symlink_metadata().is_ok())
    {
        return Err(format!(
            "{} already contains a domain. Creating a new one here would permanently destroy \
             its signing key. Choose an empty directory, or move domain_key.bin and domain.toml \
             somewhere safe first.",
            dir.display()
        )
        .into());
    }
    let new_dir = !dir.exists();
    create_dir(&dir)?;

    let mut rng = rand::rngs::OsRng;
    let key = if use_hybrid {
        DomainKey::generate_hybrid(name, &mut rng)
    } else {
        DomainKey::generate(name, &mut rng)
    };
    let domain = key.domain();

    // The key first: without it domain.toml is worthless, and its presence
    // would block the next attempt.
    let saved = if use_fido2 {
        save_key_on_security_key(&key_path, &key)
    } else {
        // `save_domain_key` picks the right on-disk version (v1 plain,
        // v2 encrypted, v4 plain hybrid, v5 encrypted hybrid) based on
        // `key.is_hybrid()` and `DDS_DOMAIN_PASSPHRASE`.
        domain_store::save_domain_key(&key_path, &key)
    }
    // `save_domain_file` writes the optional `pq_pubkey` automatically
    // when the underlying `Domain` carries one (DomainFile field is
    // `#[serde(default, skip_serializing_if = "Option::is_none")]`).
    .and_then(|()| domain_store::save_domain_file(&domain_path, &domain));
    if let Err(e) = saved {
        // The checks above made sure that none of these existed before.
        let mut marker = key_path.clone().into_os_string();
        marker.push(".encrypted-marker");
        for file in [&domain_path, &key_path, &PathBuf::from(marker)] {
            let _ = std::fs::remove_file(file);
        }
        if new_dir {
            let _ = std::fs::remove_dir(&dir);
        }
        let reason = e.to_string();
        return Err(format!("{}. Nothing was created.", reason.trim_end_matches('.')).into());
    }
    let protection = domain_store::key_protection(&domain_store::read_domain_key_file(&key_path)?)?;

    println!("Domain created:");
    println!("  name:        {}", domain.name);
    println!("  id:          {}", domain.id);
    println!("  pubkey:      {}", to_hex(&domain.pubkey));
    if let Some(pq) = &domain.pq_pubkey {
        // Nearly 4,000 characters would push everything else off the screen.
        use sha2::Digest as _;
        println!(
            "  pq_pubkey:   SHA-256 {}... ({} bytes ML-DSA-65; the whole key is in domain.toml)",
            &to_hex(&sha2::Sha256::digest(pq))[..16],
            pq.len()
        );
    }
    println!(
        "  domain.toml: {} (share with siblings)",
        domain_path.display()
    );
    println!("  domain_key:  {} (keep secret)", key_path.display());
    if use_hybrid {
        println!("  scheme:      v2 hybrid (Ed25519 + ML-DSA-65), the default");
    } else if use_legacy {
        println!(
            "  scheme:      v1 legacy (Ed25519 only) — for tests/benchmarks; do NOT use in production"
        );
    }
    println!(
        "  protection:  {}",
        match protection {
            domain_store::KeyProtection::SecurityKey => "FIDO2 hardware key (touch to unlock)",
            domain_store::KeyProtection::Passphrase =>
                "passphrase (the value of DDS_DOMAIN_PASSPHRASE; without it the key is lost)",
            domain_store::KeyProtection::None =>
                "NONE - anyone who copies domain_key.bin controls this domain",
        }
    );
    Ok(())
}

#[cfg(feature = "fido2")]
fn save_key_on_security_key(
    path: &Path,
    key: &DomainKey,
) -> Result<(), domain_store::DomainStoreError> {
    domain_store::save_domain_key_fido2(path, key, &Terminal).map(|_| ())
}

#[cfg(not(feature = "fido2"))]
fn save_key_on_security_key(_: &Path, _: &DomainKey) -> Result<(), domain_store::DomainStoreError> {
    unreachable!("refused before anything is created")
}

fn cmd_gen_node_key(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    create_dir(&data_dir)?;

    // p2p identity
    let p2p_path = data_dir.join("p2p_key.bin");
    let kp = p2p_identity::load_or_create(&p2p_path)
        .map_err(|e| identity_store::key_file_error(&p2p_path, &e))?;
    let peer_id = libp2p::PeerId::from(kp.public());

    // Hybrid KEM keypair — generate (or reload) early so the admin can
    // pass pq_kem_pubkey to `admit` at provisioning time rather than
    // waiting for the node's first run. (PQ-DEFAULT-2 fix.)
    let epoch_keys_path = data_dir.join("epoch_keys.cbor");
    let needs_save = !epoch_keys_path.exists();
    let mut rng = rand::thread_rng();
    let epoch_keys =
        dds_node::epoch_key_store::EpochKeyStore::load_or_create(&epoch_keys_path, &mut rng)
            .map_err(|e| identity_store::key_file_error(&epoch_keys_path, &e))?;
    if needs_save {
        epoch_keys
            .save(&epoch_keys_path)
            .map_err(|e| identity_store::key_file_error(&epoch_keys_path, &e))?;
    }
    let kem_pubkey_hex = to_hex(&epoch_keys.kem_public().to_bytes());

    println!("Node libp2p identity:");
    println!("  data_dir:       {}", data_dir.display());
    println!("  p2p_key:        {}", p2p_path.display());
    println!("  peer_id:        {peer_id}");
    println!("  kem_pubkey_hex: {kem_pubkey_hex}");
    println!();
    println!("Send the peer_id and kem_pubkey_hex to the domain admin to obtain an");
    println!("admission cert.  The admin should pass --kem-pubkey <HEX> to `admit`");
    println!("so that messages to this node are encrypted from the first connection on.");
    Ok(())
}

/// Genesis convenience: issue a domain-signed admission cert for *this* node
/// without a separate admin machine.  Designed for Option B (anchor genesis)
/// where `init-domain` and `gen-node-key` have already been run in the same
/// `--data-dir`.
///
/// The domain key is loaded from `<data_dir>/domain_key.bin` by default
/// (override with `--domain-key`); the domain file from
/// `<data_dir>/domain.toml` (override with `--domain`). The p2p keypair and
/// epoch KEM keys must already exist (created by `gen-node-key`).
///
/// Refuses to overwrite an existing `admission.cbor` unless `--force` is
/// passed, so accidental re-issuance on a running node is not destructive.
fn cmd_self_admit(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let domain_key_path = PathBuf::from(
        flag(args, "--domain-key")
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                data_dir
                    .join("domain_key.bin")
                    .to_string_lossy()
                    .into_owned()
            }),
    );
    let domain_path = PathBuf::from(
        flag(args, "--domain")
            .map(|s| s.to_string())
            .unwrap_or_else(|| data_dir.join("domain.toml").to_string_lossy().into_owned()),
    );
    let now = now_epoch()?;
    let expires_at = parse_expiry(args, now)?;
    let force = has_flag(args, "--force");

    // p2p keypair must already exist (created by gen-node-key).
    let p2p_path = data_dir.join("p2p_key.bin");
    if !p2p_path.exists() {
        return Err(format!(
            "p2p key not found: {}. Run this first: dds-node gen-node-key --data-dir {}",
            p2p_path.display(),
            provision::shell_word(&data_dir)
        )
        .into());
    }
    let p2p_kp = p2p_identity::load_or_create(&p2p_path)
        .map_err(|e| identity_store::key_file_error(&p2p_path, &e))?;
    let peer_id = libp2p::PeerId::from(p2p_kp.public());

    // Hybrid KEM pubkey — present when gen-node-key ran on a hybrid domain.
    let epoch_keys_path = data_dir.join("epoch_keys.cbor");
    let kem_pubkey_bytes: Option<Vec<u8>> = if epoch_keys_path.exists() {
        let mut rng = rand::thread_rng();
        let epoch_keys =
            dds_node::epoch_key_store::EpochKeyStore::load_or_create(&epoch_keys_path, &mut rng)
                .map_err(|e| identity_store::key_file_error(&epoch_keys_path, &e))?;
        Some(epoch_keys.kem_public().to_bytes())
    } else {
        None
    };

    // Refuse to silently clobber an existing cert (the node may be live).
    let out = data_dir.join("admission.cbor");
    if out.exists() && !force {
        return Err(format!(
            "admission cert already exists at {}. Add --force to replace it.",
            out.display()
        )
        .into());
    }

    let (key, domain) = open_domain(&domain_key_path, &domain_path)?;

    if kem_pubkey_bytes.is_none() && domain.pq_pubkey.is_some() {
        eprintln!("WARNING: domain is hybrid but epoch_keys.cbor is missing.");
        eprintln!(
            "  Run `gen-node-key --data-dir {}` first to generate the KEM keypair.",
            provision::shell_word(&data_dir)
        );
        eprintln!("  Going on without it: messages to this node stay unencrypted until");
        eprintln!("  the admission cert is issued again with the KEM key.");
    }

    // Include the node's own admission public key in the cert so
    // peers can verify challenge-response proof of possession. Load it from
    // `admission_key.bin` in the data dir (created by `gen-node-key` or the
    // first node start). Falls back to None (v1 cert) if not present.
    let admission_pubkey: Option<dds_core::key_provider::AdmissionPublicKey> = {
        let admission_key_path = data_dir.join("admission_key.bin");
        if admission_key_path.exists() {
            match dds_node::key_provider::SoftwareKeyfile::load_or_create(&admission_key_path) {
                Ok(kp) => {
                    use dds_core::key_provider::KeyProvider;
                    Some(kp.public_key())
                }
                Err(e) => {
                    eprintln!("WARNING: could not load admission key: {e}; issuing v1 cert");
                    None
                }
            }
        } else {
            None
        }
    };

    let cert = key.issue_admission_v2(
        peer_id.to_string(),
        now,
        expires_at,
        kem_pubkey_bytes,
        admission_pubkey,
    );
    domain_store::save_admission_cert(&out, &cert)?;

    println!("Self-admission cert issued:");
    println!("  domain:     {} ({})", domain.name, domain.id);
    println!("  peer_id:    {peer_id}");
    println!("  issued_at:  {now}");
    println!("  expires:    {}", expiry_text(expires_at));
    if cert.pq_kem_pubkey.is_some() {
        println!("  kem_pubkey: set");
    } else {
        println!("  kem_pubkey: not set");
    }
    if cert.body.admission_pubkey.is_some() {
        println!("  cert_version: v2 (hardware-bound admission key embedded)");
    } else {
        println!(
            "  cert_version: v1 (no admission key — run provision-admission-key first for v2)"
        );
    }
    println!("  out:        {}", out.display());
    Ok(())
}

/// Re-encrypt the node's identity files under a new passphrase without
/// changing the Ed25519 signing key or libp2p PeerId.
///
/// Typical workflow (sealing a plaintext-provisioned node):
/// ```sh
/// pass="$(dds-keychain-seal)"        # or dds-tpm-seal <data_dir>
/// DDS_NODE_PASSPHRASE="$pass" \
///   dds-node rewrap-identity --data-dir <DIR>
/// unset pass
/// ```
///
/// To rotate an already-encrypted passphrase:
/// ```sh
/// export DDS_NODE_PASSPHRASE_OLD=<old_passphrase>
/// export DDS_NODE_PASSPHRASE=<new_passphrase>
/// dds-node rewrap-identity --data-dir <DIR>
/// unset DDS_NODE_PASSPHRASE_OLD DDS_NODE_PASSPHRASE
/// ```
///
/// The PeerId and admission cert are unchanged; no admin involvement
/// is required after running this command.
///
/// Covers every file that `DDS_NODE_PASSPHRASE` protects. A node whose
/// files need different passphrases does not start.
fn cmd_rewrap_identity(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let no_backup = has_flag(args, "--no-backup");

    if !data_dir.exists() {
        return Err(format!("data_dir {} does not exist", data_dir.display()).into());
    }

    let node_path = data_dir.join("node_key.bin");
    let p2p_path = data_dir.join("p2p_key.bin");
    for p in [&node_path, &p2p_path] {
        if !p.exists() {
            return Err(format!(
                "key file not found: {}. Use `provision` or `gen-node-key` first.",
                p.display()
            )
            .into());
        }
    }

    // New passphrase (target): from DDS_NODE_PASSPHRASE.
    let from_env = |name: &str| std::env::var(name).ok().filter(|p| !p.is_empty());
    let new_pass = from_env(identity_store::PASSPHRASE_ENV);
    if new_pass.is_none() {
        eprintln!(
            "WARNING: DDS_NODE_PASSPHRASE is not set — rewrap will write PLAINTEXT keys. \
             Set DDS_NODE_PASSPHRASE to the sealed passphrase before running this command."
        );
    }

    // Old passphrase (current on-disk encryption): from
    // DDS_NODE_PASSPHRASE_OLD if set, otherwise the keys are plaintext or
    // already use the new one. The new one is also tried after the old one:
    // it repairs a node where only some files were changed before.
    let old_pass = from_env("DDS_NODE_PASSPHRASE_OLD");
    let candidates: Vec<Option<&str>> = match (&old_pass, &new_pass) {
        (Some(old), Some(new)) => vec![Some(old), Some(new)],
        (old, new) => vec![old.as_deref().or(new.as_deref())],
    };

    // Open everything before changing anything.
    let ident = open_with_any(&node_path, &candidates, |p, pass| {
        identity_store::load_with_passphrase(p, pass)
    })?;
    let p2p_kp = open_with_any(&p2p_path, &candidates, |p, pass| {
        p2p_identity::load_with_passphrase(p, pass)
    })?;
    let peer_id = libp2p::PeerId::from(p2p_kp.public());
    let mut files = vec![
        SecretFile::new(node_path, move |p| identity_store::save(p, &ident)),
        SecretFile::new(p2p_path, move |p| p2p_identity::save(p, &p2p_kp)),
    ];
    let admission_path = data_dir.join("admission_key.bin");
    if admission_path.exists() {
        let key = open_with_any(&admission_path, &candidates, |p, pass| {
            p2p_identity::load_with_passphrase(p, pass)
        })?;
        files.push(SecretFile::new(admission_path, move |p| {
            p2p_identity::save(p, &key)
        }));
    }
    let epoch_path = data_dir.join("epoch_keys.cbor");
    if epoch_path.exists() {
        let keys = open_with_any(&epoch_path, &candidates, |p, pass| {
            dds_node::epoch_key_store::EpochKeyStore::load_with_passphrase(p, pass)
        })?;
        files.push(SecretFile::new(epoch_path, move |p| keys.save(p)));
    }

    rewrite_all(&files, !no_backup)?;

    let names = |suffix: &str| {
        files
            .iter()
            .map(|f| {
                format!(
                    "{}{suffix}",
                    f.path.file_name().unwrap_or_default().to_string_lossy()
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!("rewrap-identity complete:");
    println!("  data_dir:     {}", data_dir.display());
    println!("  peer_id:      {peer_id}  (unchanged)");
    println!("  files:        {}", names(""));
    println!(
        "  encryption:   {}",
        if new_pass.is_none() {
            "PLAINTEXT (DDS_NODE_PASSPHRASE not set)"
        } else {
            "encrypted (v=3 Argon2id)"
        }
    );
    if !no_backup {
        println!("  backups:      {}", names(".bak"));
    }
    println!();
    println!("The node's PeerId and admission cert are unchanged.");
    println!("Restart dds-node now. Until then it may still write files with the old passphrase.");
    if !no_backup {
        println!("The .bak files still open with the old passphrase (or no passphrase).");
        println!("Delete them once the node has started.");
    }
    Ok(())
}

/// Open a key file with the first passphrase that fits. The error is that
/// of the first one, which is the passphrase the file should have.
fn open_with_any<T, E: std::fmt::Display>(
    path: &Path,
    passphrases: &[Option<&str>],
    open: impl Fn(&Path, Option<&str>) -> Result<T, E>,
) -> Result<T, String> {
    let mut first_error = None;
    for pass in passphrases {
        match open(path, *pass) {
            Ok(key) => return Ok(key),
            Err(e) => first_error = first_error.or(Some(e.to_string())),
        }
    }
    Err(format!(
        "{} Nothing was changed. If the current passphrase is another one, \
         set DDS_NODE_PASSPHRASE_OLD to it.",
        identity_store::key_file_error(path, &first_error.unwrap_or_default())
    ))
}

/// A key file together with the way to write its opened content again.
struct SecretFile {
    path: PathBuf,
    save: SaveFn,
}

type SaveFn = Box<dyn Fn(&Path) -> Result<(), String>>;

impl SecretFile {
    fn new<E: std::fmt::Display>(
        path: PathBuf,
        save: impl Fn(&Path) -> Result<(), E> + 'static,
    ) -> Self {
        SecretFile {
            path,
            save: Box::new(move |p| save(p).map_err(|e| e.to_string())),
        }
    }

    /// The side file that forbids writing this key unencrypted again.
    fn marker(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(".encrypted-marker");
        name.into()
    }
}

/// Write all files again or none: if one fails, every file gets its old
/// content back.
fn rewrite_all(files: &[SecretFile], backup: bool) -> Result<(), String> {
    let mut originals = Vec::with_capacity(files.len());
    for f in files {
        let bytes = std::fs::read(&f.path).map_err(|e| cannot("read", &f.path, &e))?;
        originals.push((zeroize::Zeroizing::new(bytes), f.marker().exists()));
    }
    if backup {
        for f in files {
            let mut bak = f.path.clone().into_os_string();
            bak.push(".bak");
            let bak = PathBuf::from(bak);
            std::fs::copy(&f.path, &bak)
                .map_err(|e| format!("Nothing was changed. {}.", cannot("write", &bak, &e)))?;
        }
    }
    for (done, f) in files.iter().enumerate() {
        let Err(reason) = (f.save)(&f.path) else {
            continue;
        };
        for (old, (bytes, had_marker)) in files.iter().zip(&originals).take(done + 1) {
            if let Err(e) = write_secret(&old.path, bytes) {
                return Err(format!(
                    "{} could not be rewritten: {reason}. {} could not be put back either: {e}. \
                     Do not restart the node. Copy each .bak file over the file of the same \
                     name first.",
                    f.path.display(),
                    old.path.display()
                ));
            }
            // Left behind, it would forbid the old, unencrypted content.
            if !had_marker {
                let _ = std::fs::remove_file(old.marker());
            }
        }
        return Err(format!(
            "Nothing was changed. {} could not be rewritten: {}.",
            f.path.display(),
            reason.trim_end_matches('.')
        ));
    }
    Ok(())
}

fn write_secret(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    dds_node::file_acl::restrict_to_owner(tmp.path());
    tmp.persist(path).map_err(|e| e.error)?;
    dds_node::file_acl::restrict_to_owner(path);
    Ok(())
}

/// Threat-model §2 recommendation #3 / §8 open item #9: rotate the
/// node's libp2p identity in place.
///
/// Reads the existing `<data_dir>/p2p_key.bin` to record the old
/// PeerId, generates a fresh Ed25519 keypair, atomically replaces the
/// file with the new key (preserving on-disk encryption based on
/// `DDS_NODE_PASSPHRASE`), and — unless `--no-backup` — renames the
/// previous file to `p2p_key.bin.rotated.<unix_seconds>` first so
/// recovery is possible if the operator botches the restart.
///
/// The new PeerId invalidates the existing admission cert (which is
/// bound to the old PeerId via `AdmissionCert.body.peer_id`), so the
/// command prints the explicit follow-up commands the admin and
/// operator must run before the node will start again. The command
/// itself is purely local — it never contacts the admin, never
/// touches the admission cert, and never touches the running node.
///
/// Refuses to run if `<data_dir>/p2p_key.bin` does not exist; first-
/// time provisioning should use `gen-node-key` instead. Refuses to
/// load (and thus refuses to rotate) if the existing file is
/// encrypted but `DDS_NODE_PASSPHRASE` is unset — the operator must
/// supply the passphrase so we can read the old PeerId before
/// overwriting; otherwise the rotation would silently lose track of
/// the cert that needs to be revoked.
fn cmd_rotate_identity(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let no_backup = has_flag(args, "--no-backup");

    if !data_dir.exists() {
        return Err(format!(
            "data_dir {} does not exist — use `gen-node-key` for first-time provisioning",
            data_dir.display()
        )
        .into());
    }

    let p2p_path = data_dir.join("p2p_key.bin");
    if !p2p_path.exists() {
        return Err(format!(
            "no existing p2p_key.bin at {} — use `gen-node-key --data-dir {}` for first-time \
             provisioning (rotate-identity refuses to run without a prior key so the old PeerId \
             can be reported)",
            p2p_path.display(),
            provision::shell_word(&data_dir)
        )
        .into());
    }

    // Decrypt + parse the old key so we can report the OLD PeerId. If
    // this fails (wrong passphrase, corrupt blob), abort BEFORE
    // touching the file — the operator needs the old PeerId in order
    // to issue a revocation, so silently rotating without it would be
    // worse than refusing.
    let old_kp = p2p_identity::load(&p2p_path).map_err(|e| {
        format!(
            "failed to load existing p2p_key.bin at {}: {e} — rotate-identity refuses to \
             overwrite a key it cannot read; if the file is encrypted, set DDS_NODE_PASSPHRASE \
             to the same value the running node uses",
            p2p_path.display()
        )
    })?;
    let old_peer_id = libp2p::PeerId::from(old_kp.public());

    let backup_path = if no_backup {
        None
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let candidate = data_dir.join(format!("p2p_key.bin.rotated.{now}"));
        // Refuse to clobber an existing backup at the exact same
        // second. Bumping the suffix is simpler than overwriting a
        // file the operator may need.
        let mut final_path = candidate.clone();
        let mut suffix = 1u32;
        while final_path.exists() {
            final_path = data_dir.join(format!("p2p_key.bin.rotated.{now}.{suffix}"));
            suffix += 1;
        }
        std::fs::rename(&p2p_path, &final_path).map_err(|e| {
            format!(
                "failed to back up existing p2p_key.bin to {}: {e}",
                final_path.display()
            )
        })?;
        Some(final_path)
    };

    // Generate the new keypair via the same path as gen-node-key /
    // load_or_create so the on-disk encryption schema stays
    // consistent (v=3 ChaCha20-Poly1305 + Argon2id under
    // DDS_NODE_PASSPHRASE; v=1 plaintext otherwise). We do NOT use
    // load_or_create here because, if --no-backup left the file in
    // place, load_or_create would return the OLD key.
    let new_kp = libp2p::identity::Keypair::generate_ed25519();
    if let Err(e) = p2p_identity::save(&p2p_path, &new_kp) {
        // Best-effort recovery: if we have a backup, try to put it
        // back. Failure to restore is non-fatal — the operator still
        // has the named backup file and can rename manually.
        if let Some(ref bak) = backup_path
            && let Err(restore_err) = std::fs::rename(bak, &p2p_path)
        {
            return Err(format!(
                "failed to save new p2p_key.bin: {e}; tried to restore backup from {} but \
                 rename failed: {restore_err}. Manually rename {} back to {} to recover.",
                bak.display(),
                bak.display(),
                p2p_path.display()
            )
            .into());
        }
        return Err(format!(
            "failed to save new p2p_key.bin at {}: {e}",
            p2p_path.display()
        )
        .into());
    }
    let new_peer_id = libp2p::PeerId::from(new_kp.public());

    // Try to read the existing epoch KEM pubkey — unchanged by rotation.
    let epoch_keys_path = data_dir.join("epoch_keys.cbor");
    let kem_pubkey_hex: Option<String> = if epoch_keys_path.exists() {
        let mut rng = rand::thread_rng();
        dds_node::epoch_key_store::EpochKeyStore::load_or_create(&epoch_keys_path, &mut rng)
            .ok()
            .map(|ek| to_hex(&ek.kem_public().to_bytes()))
    } else {
        None
    };

    println!("Rotated node libp2p identity:");
    println!("  data_dir:    {}", data_dir.display());
    println!("  p2p_key:     {}", p2p_path.display());
    println!("  old_peer_id: {old_peer_id}");
    println!("  new_peer_id: {new_peer_id}");
    if let Some(ref hex) = kem_pubkey_hex {
        println!("  kem_pubkey_hex: {hex}");
    }
    if let Some(ref bak) = backup_path {
        println!("  backup:      {}", bak.display());
    } else {
        println!("  backup:      (skipped — --no-backup)");
    }
    println!();
    println!("The existing admission cert is now invalid (it was bound to the old peer id).");
    println!("Before restarting the node, the admin must:");
    println!();
    println!("  1. Issue a fresh admission cert for the new peer id and ship it to this node:");
    if let Some(ref hex) = kem_pubkey_hex {
        println!(
            "       dds-node admit --domain-key <FILE> --domain <FILE> \\\n         --peer-id {new_peer_id} --kem-pubkey {hex} --out admission.cbor"
        );
    } else {
        println!(
            "       # The epoch (KEM) key is unchanged by rotation — get kem_pubkey_hex by running:"
        );
        println!(
            "       #   dds-node gen-node-key --data-dir {}",
            provision::shell_word(&data_dir)
        );
        println!(
            "       dds-node admit --domain-key <FILE> --domain <FILE> \\\n         --peer-id {new_peer_id} --kem-pubkey <HEX> --out admission.cbor"
        );
    }
    println!(
        "     Then place admission.cbor at {}.",
        data_dir.join("admission.cbor").display()
    );
    println!();
    println!(
        "  2. (Recommended) Revoke the old peer id so a stolen copy of the old keypair cannot rejoin:"
    );
    println!(
        "       dds-node revoke-admission --domain-key <FILE> --domain <FILE> \\\n         --peer-id {old_peer_id} --reason \"identity rotated\" --out old_revocation.cbor"
    );
    println!(
        "     Import old_revocation.cbor with `import-revocation` on one machine and restart DDS there;"
    );
    println!("     the others get it when they next connect to a machine that has it.");
    println!();
    println!("  3. Restart the node so the new identity takes effect.");
    Ok(())
}

/// Generate or load the admission key for this node and print
/// the public key hex that the domain admin needs to issue a v2 admission cert.
///
/// `--backend software` (default): Ed25519 key at `<data_dir>/admission_key.bin`.
/// `--backend secure-enclave` (macOS only): ECDSA-P256 key in the system keychain.
/// `--backend tpm2`: not yet implemented.
///
/// The command is idempotent — running it again with the same backend and
/// data_dir loads and re-prints the existing key rather than generating a new one.
fn cmd_provision_admission_key(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let backend = flag(args, "--backend").unwrap_or("software");
    create_dir(&data_dir)?;

    use dds_core::key_provider::{AdmissionPublicKey, KeyProvider};

    let (pubkey_hex, backend_label) = match backend {
        "software" => {
            let key_path = data_dir.join("admission_key.bin");
            let kp = dds_node::key_provider::SoftwareKeyfile::load_or_create(&key_path)
                .map_err(|e| identity_store::key_file_error(&key_path, &e))?;
            let hex = match kp.public_key() {
                AdmissionPublicKey::Ed25519(b) => to_hex(&b),
                AdmissionPublicKey::EcdsaP256(b) => to_hex(&b),
            };
            (hex, format!("software ({})", key_path.display()))
        }
        "secure-enclave" => {
            #[cfg(target_os = "macos")]
            {
                let kp =
                    dds_node::apple_secure_enclave::AppleSecureEnclaveKeyProvider::load_or_create(
                        "dds-node-admission",
                    )
                    .map_err(|e| format!("Secure Enclave admission key: {e}"))?;
                let hex = match kp.public_key() {
                    AdmissionPublicKey::EcdsaP256(b) => to_hex(&b),
                    _ => unreachable!("Apple SE always returns EcdsaP256"),
                };
                (
                    hex,
                    "secure-enclave (system keychain label: dds-node-admission)".to_string(),
                )
            }
            #[cfg(not(target_os = "macos"))]
            return Err("--backend secure-enclave is only available on macOS".into());
        }
        "tpm2" => {
            return Err("The tpm2 backend is not available yet. Use --backend software.".into());
        }
        other => {
            return Err(format!(
                "unknown backend {other:?}. Use software, or secure-enclave on macOS."
            )
            .into());
        }
    };

    println!("Admission key provisioned:");
    println!("  data_dir:   {}", data_dir.display());
    println!("  backend:    {backend_label}");
    println!("  pubkey_hex: {pubkey_hex}");
    println!();
    println!("Send the pubkey_hex to the domain admin to obtain a v2 admission cert:");
    println!("  dds-node admit --domain-key <FILE> --domain <FILE> \\");
    println!("    --peer-id <PEER_ID> --admission-pubkey {pubkey_hex} --out admission.cbor");
    println!();
    if backend == "secure-enclave" {
        println!("Because you used --backend secure-enclave, also add to dds.toml:");
        println!("  [network]");
        println!("  admission_key_backend = \"secure-enclave\"");
        println!();
        println!("Without this config change the node will fall back to the software backend");
        println!("on startup and sign with a different key than what was provisioned.");
        println!();
    }
    println!("(Omit --admission-pubkey to issue a v1 cert; v1 certs skip hardware attestation)");
    Ok(())
}

/// Rotate the software admission key.
///
/// Replaces `<data_dir>/admission_key.bin` with a freshly generated Ed25519
/// key. The old key is backed up to `admission_key.bin.rotated.<timestamp>`
/// unless `--no-backup` is passed.
///
/// After rotating, the admin must issue a new v2 admission cert bound to the
/// new pubkey and restart the node.
///
/// Only the `software` backend is supported by this command. To rotate a
/// Secure Enclave key, delete the old key from the system keychain and re-run
/// `provision-admission-key --backend secure-enclave`. TPM 2.0 rotation is
/// not implemented yet.
fn cmd_rotate_admission_key(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let no_backup = has_flag(args, "--no-backup");

    if !data_dir.exists() {
        return Err(format!(
            "data_dir {} does not exist — run provision-admission-key first",
            data_dir.display()
        )
        .into());
    }

    let key_path = data_dir.join("admission_key.bin");
    if !key_path.exists() {
        return Err(format!(
            "no admission_key.bin at {} — run provision-admission-key --data-dir {} --backend software first",
            key_path.display(),
            provision::shell_word(&data_dir)
        )
        .into());
    }

    use dds_core::key_provider::{AdmissionPublicKey, KeyProvider};

    // Load the old key to capture the old pubkey for the report.
    let old_kp = dds_node::key_provider::SoftwareKeyfile::load_or_create(&key_path)
        .map_err(|e| identity_store::key_file_error(&key_path, &e))?;
    let old_pubkey_hex = match old_kp.public_key() {
        AdmissionPublicKey::Ed25519(b) => to_hex(&b),
        AdmissionPublicKey::EcdsaP256(b) => to_hex(&b),
    };

    // Back up or remove the old key file.
    let backup_path = if no_backup {
        std::fs::remove_file(&key_path)
            .map_err(|e| format!("failed to remove old admission_key.bin for rotation: {e}"))?;
        None
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut final_path = data_dir.join(format!("admission_key.bin.rotated.{now}"));
        let mut suffix = 1u32;
        while final_path.exists() {
            final_path = data_dir.join(format!("admission_key.bin.rotated.{now}.{suffix}"));
            suffix += 1;
        }
        std::fs::rename(&key_path, &final_path).map_err(|e| {
            format!(
                "failed to back up admission_key.bin to {}: {e}",
                final_path.display()
            )
        })?;
        Some(final_path)
    };

    // Create a fresh key (file is gone so load_or_create generates a new one).
    let new_kp = dds_node::key_provider::SoftwareKeyfile::load_or_create(&key_path)
        .map_err(|e| identity_store::key_file_error(&key_path, &e))?;
    let new_pubkey_hex = match new_kp.public_key() {
        AdmissionPublicKey::Ed25519(b) => to_hex(&b),
        AdmissionPublicKey::EcdsaP256(b) => to_hex(&b),
    };

    println!("Rotated software admission key:");
    println!("  data_dir:       {}", data_dir.display());
    println!("  old_pubkey_hex: {old_pubkey_hex}");
    println!("  new_pubkey_hex: {new_pubkey_hex}");
    if let Some(ref bak) = backup_path {
        println!("  backup:         {}", bak.display());
    } else {
        println!("  backup:         (skipped — --no-backup)");
    }
    println!();
    println!("The existing admission cert is now invalid (it was bound to the old pubkey).");
    println!("Before restarting the node, the admin must:");
    println!();
    println!("  1. Issue a new v2 admission cert for the new admission pubkey:");
    println!("       dds-node admit --domain-key <FILE> --domain <FILE> \\");
    println!(
        "         --peer-id <PEER_ID> --admission-pubkey {new_pubkey_hex} --out admission.cbor"
    );
    println!(
        "     Then place admission.cbor at {}.",
        data_dir.join("admission.cbor").display()
    );
    println!();
    println!("  2. Restart the node so the new admission key takes effect.");
    println!();
    println!("  3. (Optional — if the old key may have been compromised) Revoke the current");
    println!("     PeerId admission so all peers flush their cached cert and re-verify against");
    println!("     the new pubkey on next reconnect:");
    println!("       dds-node revoke-admission --domain-key <FILE> --domain <FILE> \\");
    println!(
        "         --peer-id <PEER_ID> --reason \"admission key rotated\" --out revocation.cbor"
    );
    println!("     Import revocation.cbor with `import-revocation`; connected nodes pass it on.");
    Ok(())
}

/// **H-6 step-2 (security review)**: generate a 32-byte random HMAC
/// secret suitable for use as `NetworkConfig.api_auth.node_hmac_secret_path`
/// on the node side and as the matching verification key on the C++
/// Auth Bridge side. The MSI installs this at first run so the
/// per-install secret is unique to each deployment and fresh on every
/// clean install.
///
/// By default refuses to overwrite an existing file — pass `--force`
/// to replace. On Unix the file is written via atomic rename with
/// `0o600`. On Windows the default ACL applied by `std::fs::write` is
/// inherited from `ProgramData\DDS`, which the MSI restricts to
/// `LocalSystem` + `BUILTIN\Administrators` via the
/// `CA_RestrictDataDirAcl` custom action (see `restrict-data-dir-acl`,
/// scheduled to run *before* `CA_GenHmacSecret`); we don't re-apply
/// the DACL here to avoid drifting from the MSI-installed permissions.
fn cmd_gen_hmac_secret(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use rand::RngCore;
    let out = PathBuf::from(require_flag(args, "--out")?);
    let force = has_flag(args, "--force");
    // The MSI custom action passes --keep-existing so reinstalls/repairs/upgrades
    // do not rotate the secret (which would desynchronise dds-node from the
    // Windows Auth Bridge — see DdsBundle.wxs CA_GenHmacSecret). Humans running
    // the command directly still get the refuse-to-overwrite safety net.
    let keep_existing = has_flag(args, "--keep-existing");
    if out.exists() {
        if keep_existing {
            println!(
                "HMAC secret already exists at {} — keeping it (--keep-existing)",
                out.display()
            );
            return Ok(());
        }
        if !force {
            return Err(format!(
                "refusing to overwrite existing HMAC secret at {} (pass --force to replace)",
                out.display()
            )
            .into());
        }
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            create_dir(parent)?;
        }
    }
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);

    // Atomic write via tempfile in the target directory so a crash
    // mid-write can't leave a torn file.
    let parent = out.parent().unwrap_or_else(|| std::path::Path::new("."));
    use std::io::Write as _;
    let failed = |e: std::io::Error| cannot("write", &out, &e);
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(failed)?;
    tmp.write_all(&secret).map_err(failed)?;
    tmp.flush().map_err(failed)?;
    // **M-4 (pre-prod review 2026-07-24)** — same Unix-only gap as the
    // provision bundle: `--out` is an operator-chosen path (it has to be
    // readable by the Windows Auth Bridge service, so it frequently
    // lives outside `%ProgramData%\DDS`), and this file is a raw 32-byte
    // HMAC secret. Harden on both platforms.
    dds_node::file_acl::restrict_to_owner(tmp.path());
    tmp.persist(&out).map_err(|e| failed(e.error))?;
    dds_node::file_acl::restrict_to_owner(&out);

    println!("Wrote 32-byte HMAC secret to {}", out.display());
    println!("Configure dds-node's network.api_auth.node_hmac_secret_path");
    println!("to this path, and distribute the same file to the Windows");
    println!("Auth Bridge service (it reads it from its HmacSecretPath");
    println!("registry value).");
    Ok(())
}

fn cmd_admit(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let domain_key_path = PathBuf::from(require_flag(args, "--domain-key")?);
    let domain_path = PathBuf::from(require_flag(args, "--domain")?);
    let peer_id = parse_peer_id(args)?;
    let out = PathBuf::from(flag(args, "--out").unwrap_or("admission.cbor"));
    let now = now_epoch()?;
    let expires_at = parse_expiry(args, now)?;

    // PQ-DEFAULT-2: accept the peer's hybrid KEM pubkey so enc-v3 encrypted
    // gossip can start immediately after admission. The peer obtains the hex
    // from `gen-node-key` output (printed as `kem_pubkey_hex`).
    // `--kem-pubkey-path <FILE>` is an alternative for scripted workflows.
    let kem_pubkey_hex: Option<String> = if let Some(hex) = flag(args, "--kem-pubkey") {
        Some(hex.to_string())
    } else if let Some(path) = flag(args, "--kem-pubkey-path") {
        Some(
            std::fs::read_to_string(path)
                .map_err(|e| format!("--kem-pubkey-path: {}", cannot("read", Path::new(path), &e)))?
                .trim()
                .to_string(),
        )
    } else {
        None
    };

    let kem_pubkey_bytes: Option<Vec<u8>> = match kem_pubkey_hex.as_deref() {
        Some(hex) if !hex.is_empty() => {
            let bytes =
                dds_domain::domain::from_hex(hex).map_err(|e| format!("--kem-pubkey: {e}"))?;
            if bytes.len() != dds_domain::HYBRID_KEM_PUBKEY_LEN {
                return Err(format!(
                    "--kem-pubkey: expected {} bytes, got {}",
                    dds_domain::HYBRID_KEM_PUBKEY_LEN,
                    bytes.len()
                )
                .into());
            }
            Some(bytes)
        }
        _ => None,
    };

    // Accept the peer's admission public key (hex) so the
    // issued cert binds the hardware-key public half. The peer obtains this
    // from `dds-node provision-admission-key` output. When absent the cert is
    // issued as a v1 cert (no `admission_pubkey`); the peer will still be
    // admitted during the migration window (allow_v1_certs=true).
    let admission_pubkey = parse_admission_pubkey_flag(args)?;

    let (key, domain) = open_domain(&domain_key_path, &domain_path)?;

    // Warn when admitting onto a hybrid enc-v3 domain without a KEM pubkey
    // — the peer will fall back to the EpochKeyRequest recovery path and
    // coverage stays at 0% until the cert is re-issued.
    if kem_pubkey_bytes.is_none() && domain.pq_pubkey.is_some() {
        eprintln!("WARNING: domain is hybrid but --kem-pubkey was not supplied.");
        eprintln!("  The peer will still be admitted, but messages to it stay unencrypted");
        eprintln!("  until the admission cert is issued again with --kem-pubkey.");
        eprintln!("  Run `gen-node-key --data-dir <DIR>` on the peer to get kem_pubkey_hex.");
    }

    let cert = key.issue_admission_v2(
        peer_id.clone(),
        now,
        expires_at,
        kem_pubkey_bytes,
        admission_pubkey,
    );
    domain_store::save_admission_cert(&out, &cert)?;

    println!("Admission cert issued:");
    println!("  domain:      {} ({})", domain.name, domain.id);
    println!("  peer_id:     {peer_id}");
    println!("  issued_at:   {now}");
    println!("  expires:     {}", expiry_text(expires_at));
    if cert.pq_kem_pubkey.is_some() {
        println!(
            "  kem_pubkey:  set ({} bytes)",
            dds_domain::HYBRID_KEM_PUBKEY_LEN
        );
    } else {
        println!("  kem_pubkey:  not set");
    }
    if cert.body.admission_pubkey.is_some() {
        println!("  cert_version: v2 (hardware-bound admission key embedded)");
    } else {
        println!(
            "  cert_version: v1 (no admission key — run provision-admission-key on the node first for v2)"
        );
    }
    println!("  out:         {}", out.display());
    Ok(())
}

/// Threat-model §1 / open item #4: issue a domain-signed admission
/// revocation. Import the resulting CBOR file on one node with
/// `import-revocation`; the others get it in the admission handshake
/// (`tests/h12_revocation_piggyback.rs`). Revocations are permanent — to
/// re-admit the peer, generate a new libp2p keypair on the target
/// machine and issue a fresh admission cert for the new PeerId.
fn cmd_revoke_admission(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use dds_node::admission_revocation_store;

    let domain_key_path = PathBuf::from(require_flag(args, "--domain-key")?);
    let domain_path = PathBuf::from(require_flag(args, "--domain")?);
    let peer_id = parse_peer_id(args)?;
    let reason = flag(args, "--reason").map(|s| s.to_string());
    let out = PathBuf::from(flag(args, "--out").unwrap_or("admission_revocation.cbor"));

    let (key, domain) = open_domain(&domain_key_path, &domain_path)?;

    let now = now_epoch()?;
    let rev = key.revoke_admission(peer_id.clone(), now, reason.clone());
    admission_revocation_store::save_revocation_file(&out, &rev)
        .map_err(|e| format!("Cannot write {}: {e}", out.display()))?;

    println!("Admission revocation issued:");
    println!("  domain:     {} ({})", domain.name, domain.id);
    println!("  peer_id:    {peer_id}");
    println!("  revoked_at: {now}");
    if let Some(r) = reason {
        println!("  reason:     {r}");
    }
    println!("  out:        {}", out.display());
    println!();
    println!("Nothing has changed yet. Import this file on one machine that stays in the");
    println!("domain, and restart DDS there:");
    println!(
        "  dds-node import-revocation --data-dir <DIR> --in {}",
        provision::shell_word(&out)
    );
    println!("Every other machine gets the revocation by itself when it next connects to a");
    println!("machine that has it. Where that would take too long, import the file there, too.");
    Ok(())
}

/// Load the [`NodeConfig`] for a revocation command: the file named with
/// `--config`, or `dds.toml` in the data directory or next to it, where
/// `provision` and the packages put it.
fn load_revocation_config(
    args: &[String],
    data_dir: &Path,
) -> Result<(PathBuf, NodeConfig), Box<dyn std::error::Error>> {
    let path = if let Some(explicit) = flag(args, "--config") {
        let p = PathBuf::from(explicit);
        if !p.exists() {
            return Err(format!("--config {}: file does not exist", p.display()).into());
        }
        p
    } else {
        let inside = data_dir.join("dds.toml");
        let beside = std::path::absolute(data_dir)
            .ok()
            .and_then(|d| Some(d.parent()?.join("dds.toml")))
            .unwrap_or_else(|| data_dir.join("..").join("dds.toml"));
        if inside.exists() {
            inside
        } else if beside.exists() {
            beside
        } else {
            return Err(format!(
                "Cannot find this node's configuration. Looked for {} and {}. \
                 Add --config <path to dds.toml>.",
                inside.display(),
                beside.display()
            )
            .into());
        }
    };
    let config = NodeConfig::from_file(&path)?;
    Ok((path, config))
}

/// Append a revocation file produced by `revoke-admission` into the
/// node's local revocation list at
/// `<data_dir>/admission_revocations.cbor`. Idempotent. The new entry
/// only takes effect at the next node restart, since the H-12
/// admission handshake is a per-connection event and the loaded list
/// is cached for the lifetime of the running process.
fn cmd_import_revocation(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use dds_node::admission_revocation_store;

    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let in_path = PathBuf::from(require_flag(args, "--in")?);

    // We need the domain pubkey + id to verify the revocation on
    // import. Read them from the node's config.
    let (config_path, cfg) = load_revocation_config(args, &data_dir)?;
    // When the configured domain is v2-hybrid,
    // route through the hybrid-aware import + load so the imported
    // revocation must carry a valid ML-DSA-65 `pq_signature`.
    let domain = run_checks::configured_domain(&cfg, &config_path)?;

    let list_path = cfg.admission_revocations_path();
    let (added, _) = admission_revocation_store::import_into_with_pq(
        &list_path,
        &in_path,
        domain.id,
        domain.pubkey,
        domain.pq_pubkey.clone(),
    )
    .map_err(|e| format!("Cannot import {}: {e}", in_path.display()))?;

    let store = admission_revocation_store::load_or_empty_with_pq(
        &list_path,
        domain.id,
        domain.pubkey,
        domain.pq_pubkey,
    )
    .map_err(|e| format!("Cannot read {}: {e}", list_path.display()))?;
    if added {
        println!("Imported revocation into {}", list_path.display());
    } else {
        println!(
            "Revocation already present in {} (idempotent no-op)",
            list_path.display()
        );
    }
    println!("  total entries: {}", store.len());
    println!();
    println!("Restart DDS on this machine now: it reads the list when it starts. After that");
    println!("the other machines of the domain get the new entry when they connect to it.");
    Ok(())
}

/// The way out of [`LocalService::unreadable_records`] for a machine that
/// no other machine can send the records again. Only ever run by a person:
/// what is removed may be a policy, and the policy agents then undo it.
fn cmd_drop_unreadable_records(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use dds_node::log_text::log_safe;
    use dds_store::traits::TokenStore;

    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let path = data_dir.join("directory.redb");
    if !path.exists() {
        return Err(format!("There is no DDS data at {}.", path.display()).into());
    }
    run_checks::read_whole_store(&path).map_err(|reason| {
        if reason.contains("Cannot acquire lock") {
            "DDS is running on this machine. Stop it first.".to_string()
        } else {
            format!("Cannot read {}: {reason}", path.display())
        }
    })?;
    let mut store = dds_store::RedbBackend::open(&path)?;
    let unreadable = dds_node::service::unreadable_rows(&store)?;
    if unreadable.is_empty() {
        println!("Every record in {} can be read.", path.display());
        return Ok(());
    }
    println!("This version of DDS cannot read these records:");
    for jti in &unreadable {
        println!("  {}", log_safe(jti));
    }
    if !has_flag(args, "--yes") {
        println!();
        println!("Nothing was changed. If one of them was a policy or a permission to publish");
        println!("policies, removing it undoes those policies on this machine.");
        println!("To remove them for good, run the same command with --yes.");
        return Ok(());
    }
    for jti in &unreadable {
        store
            .delete_token(jti)
            .map_err(|e| format!("Cannot change {}: {e}", path.display()))?;
    }
    println!("Removed. Start DDS again.");
    Ok(())
}

/// Read-only inspection of `<data_dir>/admission_revocations.cbor`.
/// Used by operators to verify which peers have been revoked locally
/// — both via manual `import-revocation` and via H-12 piggy-back gossip
/// (`AdmissionResponse.revocations`). The store is loaded under the
/// same domain-pubkey verification gate as the runtime path, so any
/// entries that fail to verify (corrupt file, foreign-domain
/// contamination) are dropped before they appear in the output.
///
/// Default output is human-readable; `--json` emits one JSON object
/// per revocation on stdout for scripting (e.g. piping into `jq`).
/// Always returns exit 0 if the store loads cleanly, even when empty
/// — callers can branch on `total_entries`.
fn cmd_list_revocations(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use dds_node::admission_revocation_store;

    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let json = has_flag(args, "--json");

    let (config_path, cfg) = load_revocation_config(args, &data_dir)?;
    let domain = run_checks::configured_domain(&cfg, &config_path)?;

    let list_path = cfg.admission_revocations_path();
    let store = admission_revocation_store::load_or_empty_with_pq(
        &list_path,
        domain.id,
        domain.pubkey,
        domain.pq_pubkey,
    )
    .map_err(|e| format!("Cannot read {}: {e}", list_path.display()))?;
    let entries = store.entries();

    if json {
        for rev in entries {
            // Hand-rolled JSON object so we don't take a serde_json dep
            // for one read-only command. Field order matches the body
            // struct; `reason` is omitted when None to mirror CBOR.
            print!(
                "{{\"peer_id\":\"{peer}\",\"revoked_at\":{at}",
                peer = json_escape(&rev.body.peer_id),
                at = rev.body.revoked_at,
            );
            if let Some(r) = &rev.body.reason {
                print!(",\"reason\":\"{}\"", json_escape(r));
            }
            println!("}}");
        }
    } else {
        println!("Admission revocation list:");
        println!("  data_dir: {}", data_dir.display());
        println!("  file:     {}", list_path.display());
        println!("  domain:   {} ({})", cfg.domain.name, cfg.domain.id);
        println!("  entries:  {}", entries.len());
        if entries.is_empty() {
            println!();
            println!("  (no revocations on file)");
        } else {
            println!();
            for (i, rev) in entries.iter().enumerate() {
                println!("  [{i}] peer_id:    {}", rev.body.peer_id);
                println!("      revoked_at: {}", rev.body.revoked_at);
                if let Some(r) = &rev.body.reason {
                    println!("      reason:     {r}");
                }
            }
        }
    }
    Ok(())
}

/// Threat-model §3 / open item #8: apply a restrictive DACL to the
/// node data directory so child files (vault, HMAC secret, applied
/// state, audit logs) inherit `LocalSystem` + `BUILTIN\Administrators`
/// — only — full control instead of inheriting the wide-open
/// `%ProgramData%` parent ACL (which by default grants `BUILTIN\Users`
/// read on most Windows SKUs).
///
/// Mirrors the L-16 helper in `AppliedStateStore.SetWindowsDacl` and
/// the C++ `FileLog::Init` self-heal. Idempotent — re-applying the
/// same DACL is a no-op. Fails loudly so the MSI custom action
/// (`CA_RestrictDataDirAcl`) aborts the install if the call fails.
///
/// On non-Windows this is a friendly no-op: directory and file
/// security on Unix is enforced via `0o700`/`0o600` modes set in
/// `identity_store`, `domain_store`, and the redb backend (see
/// L-2/L-3/L-4/M-20). The subcommand still exists so the MSI custom
/// action can be exercised on cross-built test hosts.
fn cmd_restrict_data_dir_acl(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    if !data_dir.exists() {
        return Err(format!("data dir does not exist: {}", data_dir.display()).into());
    }
    if !data_dir.is_dir() {
        return Err(format!("not a directory: {}", data_dir.display()).into());
    }

    #[cfg(windows)]
    {
        apply_windows_data_dir_dacl(&data_dir)?;
        println!("Applied restricted DACL to {}", data_dir.display());
        println!(
            "  Grants: NT AUTHORITY\\SYSTEM (FullControl, OI+CI), \
             BUILTIN\\Administrators (FullControl, OI+CI)"
        );
        println!("  Inheritance from parent: disabled (PROTECTED)");
    }
    #[cfg(not(windows))]
    {
        println!(
            "restrict-data-dir-acl is a no-op on non-Windows: {} is \
             secured via per-file 0o600 + per-dir 0o700 modes set in \
             identity_store / domain_store / redb_backend.",
            data_dir.display()
        );
    }

    Ok(())
}

/// Apply the `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` SDDL via
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW` +
/// `SetNamedSecurityInfoW` against the supplied directory. Pulls the
/// DACL out of the descriptor and writes it back with
/// `PROTECTED_DACL_SECURITY_INFORMATION` so inheritance from the
/// `%ProgramData%` parent is severed — children of `<data_dir>` then
/// inherit from this DACL only.
#[cfg(windows)]
fn apply_windows_data_dir_dacl(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    // SDDL identical to FileLog::Init (DdsAuthBridge) and
    // AppliedStateStore.SetWindowsDacl (DdsPolicyAgent):
    //   D:PAI               -> protected DACL, auto-inherited (drop parent ACEs)
    //   (A;OICI;FA;;;SY)   -> Allow, ObjectInherit+ContainerInherit, FileAll, LocalSystem
    //   (A;OICI;FA;;;BA)   -> Allow, OI+CI, FileAll, BUILTIN\Administrators
    let sddl: Vec<u16> = std::ffi::OsStr::new("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut psd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    let got = unsafe {
        GetSecurityDescriptorDacl(psd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got == 0 || dacl_present == 0 || dacl.is_null() {
        unsafe { LocalFree(psd as *mut _) };
        return Err("SDDL produced no DACL — refusing to widen ACL".into());
    }

    let path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };

    unsafe { LocalFree(psd as *mut _) };

    // SetNamedSecurityInfoW returns ERROR_SUCCESS (0) on success.
    if rc != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW failed (Win32 err = {rc}): {}",
            std::io::Error::from_raw_os_error(rc as i32)
        )
        .into());
    }
    Ok(())
}

/// **Native-uninstall wiring** — Windows MSI uninstall-time helper,
/// invoked by `DdsBundle.wxs`'s `CA_UninstallCleanup` custom action when
/// the product is genuinely being removed (Settings > Uninstall,
/// Programs and Features, or `msiexec /x`) — never during a version
/// upgrade's internal `RemoveExistingProducts` step, which the WiX
/// condition on that action excludes via `NOT UPGRADINGPRODUCTCODE`.
///
/// Removes everything MSI's own uninstall deliberately leaves behind,
/// mirroring `Uninstall-Dds.ps1 -Force`:
/// - the two `Permanent="yes"` config files (`node.toml`,
///   `appsettings.json`) under `<install-root>\config` — MSI's own file
///   removal skips them by design so an *upgrade* preserves operator
///   config; a real uninstall must still clear them so a later fresh
///   install/join isn't blocked by "already part of a domain".
/// - the Credential Provider DLL + its two registry locations
///   (`Permanent="yes"` for the same "logonui.exe may have it mapped"
///   reason `Uninstall-Dds.ps1` documents) — deleted immediately, or
///   scheduled for delete-on-reboot via `MoveFileExW` if locked.
/// - the `DdsAuthBridge` Event Log source (registered at runtime by the
///   C++ binary itself, so MSI has no File/Registry row tracking it).
/// - the entire `HKLM\SOFTWARE\DDS` registry subtree.
/// - `<data-root>` (node identity, vault, FIDO2 state, audit logs) —
///   entirely untracked by MSI, written by services/custom actions at
///   runtime rather than the File table. A domain signing key in it is
///   kept: see [`dds_node::uninstall`].
/// - `AppData\Local\DDS` under every real user profile in `C:\Users` — a
///   deferred custom action runs as SYSTEM with no user-session context,
///   so `%LOCALAPPDATA%` can't be resolved the way an interactive script
///   would; profile-directory enumeration is the SYSTEM-context
///   equivalent (and is actually more thorough than a single-user
///   script, which only ever reaches the invoking user's profile).
/// - the per-user `DdsTrayAgent.exe` process (launched from an `HKLM
///   Run` key, not a service, so nothing else stops it — a live
///   instance holds `<install-root>\bin\DdsTrayAgent.exe` open, which
///   would otherwise sharing-violation-block the standard `RemoveFiles`
///   step).
///
/// Deliberately does **not** touch `<install-root>\bin\dds-node.exe`
/// (this process's own backing file) or attempt to remove
/// `<install-root>` itself: a process cannot reliably delete the
/// directory containing its own currently-executing image. That is left
/// to two things that already run after this custom action: MSI's
/// standard `RemoveFiles` action (which reliably deletes `dds-node.exe`
/// once this process has exited — the same mechanism that already
/// removes it on every uninstall today), and the sibling
/// `CA_UninstallRemoveInstallDir` custom action (`cmd.exe /c rmdir /s
/// /q`, wired in `DdsBundle.wxs` to run *after* `RemoveFiles`), which
/// mops up the now-near-empty `<install-root>` tree.
///
/// Every step is best-effort and only logs a warning on failure — a
/// locked file or missing path must never abort the rest of the cleanup
/// or fail the custom action (`Return="ignore"` on the WiX side expects
/// this), exactly matching `Uninstall-Dds.ps1`'s own tolerance for a
/// locked Credential Provider DLL.
#[cfg(windows)]
fn cmd_uninstall_cleanup(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let install_root = PathBuf::from(require_flag(args, "--install-root")?);
    let data_root = PathBuf::from(require_flag(args, "--data-root")?);

    println!("DDS uninstall cleanup starting.");
    kill_tray_agent();
    remove_permanent_config_files(&install_root);
    remove_credential_provider_residue();
    remove_event_log_source();
    reg_delete_tree_best_effort(
        windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE,
        r"SOFTWARE\DDS",
    );
    dds_node::uninstall::remove_data_root(&data_root);
    remove_per_user_local_app_data();
    println!("DDS uninstall cleanup finished.");

    Ok(())
}

/// `DdsTrayAgent.exe` is launched per-user from an `HKLM Run` key, not a
/// Windows service, so nothing else in the uninstall sequence stops it.
/// A live instance holds `<install-root>\bin\DdsTrayAgent.exe` open,
/// which would otherwise block the standard `RemoveFiles` action with a
/// sharing violation.
#[cfg(windows)]
fn kill_tray_agent() {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::new());
    let mut killed = 0usize;
    for process in sys.processes().values() {
        if process
            .name()
            .to_string_lossy()
            .eq_ignore_ascii_case("DdsTrayAgent.exe")
            && process.kill()
        {
            killed += 1;
        }
    }
    if killed > 0 {
        println!("  Stopped {killed} DdsTrayAgent.exe process(es).");
    }
}

/// Remove the two `Permanent="yes"` + `NeverOverwrite="yes"` config files
/// MSI's own `RemoveFiles` deliberately leaves behind so an *upgrade*
/// preserves operator config, plus their `.bak` siblings. A real
/// uninstall must still clear them — otherwise `DdsConsole.ps1`'s
/// `Run-JoinUnseal` sees a surviving `node.toml` and refuses to
/// join/bootstrap a fresh domain on the next install.
///
/// The `.bak` files are `C_ConfigBackup`'s pre-upgrade snapshots
/// (`DdsBundle.wxs`, written via `<CopyFile Delete="no">` on a
/// `WIX_UPGRADE_DETECTED` major upgrade). `CopyFile` is a standard-action
/// side effect, not a tracked File-table row, so — like `node.toml` and
/// `appsettings.json` themselves — MSI's `RemoveFiles` has no component
/// resource to remove them by and leaves them on disk indefinitely.
#[cfg(windows)]
fn remove_permanent_config_files(install_root: &Path) {
    let config_dir = install_root.join("config");
    for name in [
        "node.toml",
        "appsettings.json",
        "node.toml.bak",
        "appsettings.json.bak",
    ] {
        let p = config_dir.join(name);
        if p.exists() {
            match std::fs::remove_file(&p) {
                Ok(()) => println!("  Removed {}", p.display()),
                Err(e) => println!("  WARNING: failed to remove {}: {e}", p.display()),
            }
        }
    }
}

/// Strip the Credential Provider COM registration and delete the DLL
/// from `System32`. The component is `Permanent="yes"` in
/// `DdsBundle.wxs` specifically so `logonui.exe` never sees the file
/// vanish mid-session on an ordinary MSI uninstall; a real uninstall
/// must remove it by hand. `logonui.exe` may have the DLL mapped at
/// LSA-logon time, so a live delete can fail with a sharing violation —
/// in that case schedule `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)`
/// instead, matching `Uninstall-Dds.ps1`'s fallback.
#[cfg(windows)]
fn remove_credential_provider_residue() {
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    const CLSID: &str = "{a7f3b2c1-9d4e-4f8a-b6c5-2e1d0a3f7b9c}";
    reg_delete_tree_best_effort(
        HKEY_LOCAL_MACHINE,
        &format!(r"SOFTWARE\Classes\CLSID\{CLSID}"),
    );
    reg_delete_tree_best_effort(
        HKEY_LOCAL_MACHINE,
        &format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CLSID}"
        ),
    );

    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let dll = PathBuf::from(system_root).join(r"System32\DdsCredentialProvider.dll");
    if !dll.exists() {
        return;
    }
    match std::fs::remove_file(&dll) {
        Ok(()) => println!("  Removed {}", dll.display()),
        Err(e) => {
            if schedule_delete_on_reboot(&dll) {
                println!(
                    "  {} is in use; scheduled for delete on reboot.",
                    dll.display()
                );
            } else {
                println!(
                    "  WARNING: failed to remove or schedule for deletion {}: {e}",
                    dll.display()
                );
            }
        }
    }
}

/// `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` — the standard
/// Win32 idiom for deleting a currently-locked file on next boot, before
/// any other process (here: a future `logonui.exe`) can re-lock it.
#[cfg(windows)]
fn schedule_delete_on_reboot(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

/// The `DdsAuthBridge` Windows Event Log source is registered at
/// runtime by the C++ binary itself (`EventLogger.cpp`), so MSI has no
/// File/Registry row tracking it and never removes it on uninstall.
#[cfg(windows)]
fn remove_event_log_source() {
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    reg_delete_tree_best_effort(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\EventLog\Application\DdsAuthBridge",
    );
}

/// `RegDeleteTreeW` — recursively delete `subkey` (and everything under
/// it) from `hive`. A missing key is not a failure (every call site here
/// targets a path that may legitimately not exist, e.g. a fresh install
/// that never wrote a Credential Provider registration); any other
/// error only logs a warning, matching the best-effort contract of the
/// whole cleanup pass.
#[cfg(windows)]
fn reg_delete_tree_best_effort(hive: windows_sys::Win32::System::Registry::HKEY, subkey: &str) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::RegDeleteTreeW;

    let wide: Vec<u16> = std::ffi::OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe { RegDeleteTreeW(hive, wide.as_ptr()) };
    if rc == 0 {
        println!("  Removed registry key HKLM\\{subkey}");
    } else if rc != ERROR_FILE_NOT_FOUND {
        println!("  WARNING: failed to remove registry key HKLM\\{subkey} (Win32 err {rc})");
    }
}

/// Remove `AppData\Local\DDS` under every real user profile in
/// `C:\Users`. A deferred MSI custom action runs as SYSTEM with no
/// interactive-user session context, so `%LOCALAPPDATA%` resolves to
/// SYSTEM's own (irrelevant) profile rather than the person who clicked
/// Uninstall — enumerating `C:\Users\*` directly is the SYSTEM-context
/// equivalent, and incidentally more thorough than a single-user
/// interactive script (which only ever reaches the invoking user).
#[cfg(windows)]
fn remove_per_user_local_app_data() {
    let users_root = std::env::var("SystemDrive")
        .map(|d| PathBuf::from(format!("{d}\\Users")))
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users"));
    let Ok(entries) = std::fs::read_dir(&users_root) else {
        return;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let candidate = entry.path().join(r"AppData\Local\DDS");
        if candidate.exists() {
            match std::fs::remove_dir_all(&candidate) {
                Ok(()) => removed += 1,
                Err(e) => {
                    println!("  WARNING: failed to remove {}: {e}", candidate.display())
                }
            }
        }
    }
    if removed > 0 {
        println!("  Removed AppData\\Local\\DDS for {removed} user profile(s).");
    }
}

/// Minimal JSON string escape — covers the characters that can appear
/// in a libp2p peer id (alphanumerics; never a quote or backslash) and
/// in operator-supplied `reason` strings (free-form, so we must escape
/// `"`, `\`, and control chars).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn cmd_create_bundle(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(require_flag(args, "--dir")?);
    let org = require_flag(args, "--org")?;
    let out = PathBuf::from(flag(args, "--out").unwrap_or("provision.dds"));
    // **C-4** — optional trust-anchor seed. Pass the domain's bootstrap
    // admin URN (e.g. read back from node.toml's `bootstrap_admin_urn`
    // after `admin_setup` has run) so nodes provisioned from this
    // bundle start with a working `trusted_roots` instead of the
    // permanent `[]` every node used to get regardless of bundle
    // contents. Omit when no admin exists yet — re-run this command
    // with the flag once one does, if you intend to onboard more nodes.
    let bootstrap_admin_urn = flag(args, "--bootstrap-admin-urn");
    // **C-4 / config fallback** — when --bootstrap-admin-urn isn't passed
    // explicitly, --config <PATH> lets create_bundle read it back out of
    // the node's own config file (populated by `admin_setup`), mirroring
    // `load_revocation_config`'s --config handling.
    let config_path = flag(args, "--config").map(Path::new);

    let given: Vec<String> = flag(args, "--peer-address")
        .map(|list| list.split(',').map(|a| a.trim().to_string()).collect())
        .unwrap_or_default();
    let addresses = if has_flag(args, "--no-address") {
        if !given.is_empty() {
            return Err(UsageError(
                "--peer-address and --no-address cannot be used together.".into(),
            )
            .into());
        }
        provision::BundleAddresses::Leave
    } else if given.is_empty() {
        provision::BundleAddresses::FromConfig
    } else {
        provision::BundleAddresses::These(&given)
    };

    provision::create_bundle(&dir, org, &out, bootstrap_admin_urn, config_path, addresses)?;
    println!("Provision bundle created:");
    println!("  file: {}", out.display());
    println!("  Copy to USB stick, then on a new machine:");
    println!("  sudo dds-node provision {}", provision::shell_word(&out));
    Ok(())
}

fn cmd_provision(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let bundle_path = positional(args).map(PathBuf::from);
    let data_dir = flag(args, "--data-dir").map(PathBuf::from);
    let start = !has_flag(args, "--no-start");
    let resume = has_flag(args, "--resume");
    let renew = has_flag(args, "--renew");
    let options = provision::ProvisionOptions {
        data_dir: data_dir.as_deref(),
        start,
        yes: has_flag(args, "--yes"),
        fingerprint: flag(args, "--fingerprint"),
    };
    let host = provision::Host::this_machine();

    if resume && (renew || !start) {
        return Err(UsageError(format!(
            "--resume starts and registers this machine; it cannot be combined with {}.",
            if renew { "--renew" } else { "--no-start" }
        ))
        .into());
    }
    let ttl_days = parse_ttl_days(args, "for 365 days")?;
    if ttl_days.is_some() && !renew {
        return Err(UsageError("--ttl-days works only together with --renew.".into()).into());
    }
    if resume {
        return show_provisioned(provision::resume(bundle_path.as_deref(), &options, &host)?);
    }
    let Some(bundle_path) = bundle_path else {
        return Err(UsageError(
            "provision needs the bundle file, for example: sudo dds-node provision provision.dds"
                .into(),
        )
        .into());
    };
    if renew {
        return show_renewed(provision::renew(&bundle_path, ttl_days, &options, &host)?);
    }
    show_provisioned(provision::provision(&bundle_path, &options, &host)?)
}

/// What to do when the new machine does not find the others. Machines do
/// not always find each other, so nothing here promises that they do.
/// `peer` is the address the bundle told this machine to connect to.
fn no_connection_advice(windows: bool, peer: Option<&str>) -> String {
    let (look, file) = if windows {
        (
            "no other machine is connected after a minute (DDS Console, Service status)",
            "node.toml",
        )
    } else {
        (
            "`sudo dds-status` shows no connected machine after a minute",
            "dds.toml",
        )
    };
    match peer {
        Some(peer) => format!(
            "  This machine connects to {peer}\n  (from the bundle). If {look},\n  \
             check that DDS runs on that machine and that the TCP port in the address is open\n  \
             in its firewall. If the address has changed, change bootstrap_peers in {file}."
        ),
        None => format!(
            "  If {look},\n  set bootstrap_peers in {file} on this machine to the address of \
             another machine,\n  and open TCP port 4001 in the firewall of that one."
        ),
    }
}

fn show_provisioned(
    summary: provision::ProvisionSummary,
) -> Result<(), Box<dyn std::error::Error>> {
    use provision::Outcome;

    println!();
    if !matches!(summary.outcome, Outcome::NotFinished(_)) {
        println!("============================================================");
        println!("  Node Provisioned");
        println!("============================================================");
        println!();
    }
    println!(
        "  Domain:     {} ({})",
        summary.domain_name, summary.domain_id
    );
    println!("  Peer ID:    {}", summary.peer_id);
    println!("              Write it down: it is needed to block this machine if it is lost.");
    if let Some(urn) = &summary.device_urn {
        println!("  Device URN: {urn}");
    }
    println!("  Data dir:   {}", summary.data_dir.display());
    println!("  Config:     {}", summary.config_path.display());
    println!();
    match summary.outcome {
        Outcome::Complete => {
            let peers = dds_node::config::NodeConfig::from_file(&summary.config_path)
                .map(|c| c.network.bootstrap_peers)
                .unwrap_or_default();
            let peer = peers.first().map(String::as_str);
            println!("{}", no_connection_advice(cfg!(windows), peer));
            println!("  People who are already approved appear here within about a minute.");
        }
        Outcome::FilesOnly(next) => println!("  {next}"),
        Outcome::NotFinished(what) => {
            for warning in &summary.warnings {
                eprintln!("{warning}");
            }
            return Err(what.into());
        }
    }
    for warning in &summary.warnings {
        eprintln!("{warning}");
    }
    Ok(())
}

fn show_renewed(renewal: provision::Renewal) -> Result<(), Box<dyn std::error::Error>> {
    use provision::Outcome;

    println!();
    println!("Admission certificate renewed:");
    println!("  Domain:      {}", renewal.domain_name);
    println!("  Peer ID:     {} (unchanged)", renewal.peer_id);
    println!(
        "  Valid until: {}{}",
        provision::end_date(renewal.valid_until),
        if renewal.kept_end {
            " (the same as before, because the old certificate lasts longer than 365 days)"
        } else {
            ""
        }
    );
    println!("  File:        {}", renewal.path.display());
    println!();
    if let Some(note) = &renewal.note {
        eprintln!("{note}");
    }
    match renewal.outcome {
        Outcome::Complete => println!("The node was restarted and uses the new certificate."),
        Outcome::FilesOnly(next) => println!("{next}"),
        Outcome::NotFinished(what) => return Err(what.into()),
    }
    Ok(())
}

/// **SC-3-W** — Windows MSI install-time helper. Loads (or creates) the
/// node Ed25519 identity and stamps `PinnedNodePubkeyB64` into the Policy
/// Agent's `appsettings.json` *before* the agent service first starts.
/// The agent fails closed on an empty pubkey (see
/// `platform/windows/DdsPolicyAgent/Program.cs`), so without this stamp
/// the SCM auto-start would crash-loop on a fresh MSI install. Wired
/// from `DdsBundle.wxs`'s `CA_StampAgentPubkey` custom action; safe to
/// run on hosts without the agent installed (returns success with a
/// notice if `appsettings.json` is absent).
fn cmd_stamp_agent_pubkey(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(require_flag(args, "--data-dir")?);
    let config_dir = PathBuf::from(require_flag(args, "--config-dir")?);
    // The MSI custom action passes --keep-existing so an UPGRADE/repair does
    // NOT re-derive and overwrite an already-populated PinnedNodePubkeyB64.
    // Re-deriving reads <data_dir>\node_key.bin, which on Windows can drift
    // between %ProgramData%\DDS and ...\node-data (the two-locations issue),
    // and would stamp the WRONG key into the operator's preserved
    // appsettings.json — which MSI otherwise preserves untouched on upgrade.
    // A fresh install ships the field empty so the stamp still runs there, and
    // a repair that finds the field emptied re-populates it. Mirrors
    // `gen-hmac-secret --keep-existing`.
    let keep_existing = has_flag(args, "--keep-existing");
    if let Some(addr) = provision::follow_node_address(&config_dir)? {
        println!("The policy agent now talks to the node at {addr}");
    }
    if keep_existing {
        if let Some(pin) = provision::agent_pinned_pubkey(&config_dir)? {
            let shown = &pin[..pin.len().min(12)];
            println!(
                "Policy Agent PinnedNodePubkeyB64 already set ({shown}…) — keeping it (--keep-existing)"
            );
            return Ok(());
        }
    }
    match provision::stamp_pubkey(&data_dir, &config_dir)? {
        true => {
            println!(
                "Stamped Policy Agent PinnedNodePubkeyB64 from {} into appsettings.json (config_dir={})",
                data_dir.join("node_key.bin").display(),
                config_dir.display()
            );
        }
        false => {
            println!(
                "No Policy Agent appsettings.json found under {} (or %ProgramFiles%\\DDS\\config\\); \
                 nothing to stamp",
                config_dir.display()
            );
        }
    }
    Ok(())
}

async fn cmd_run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let named = positional(args).or_else(|| flag(args, "--config"));
    let config_path = PathBuf::from(named.unwrap_or("dds.toml"));

    if !config_path.exists() {
        return Err(format!(
            "There is no configuration file at {}. Run: dds-node run <path to dds.toml>. \
             To join this machine to a domain, run: sudo dds-node provision <bundle.dds>. \
             For all commands: dds-node --help",
            config_path.display()
        )
        .into());
    }
    info!(path = %config_path.display(), "loading config");
    let config = NodeConfig::from_file(&config_path)?;
    // Ignored settings are easy to miss: the node runs, but not as meant.
    for unknown in config::unknown_settings(&std::fs::read_to_string(&config_path)?) {
        tracing::warn!("{}", unknown.warning(&config_path));
    }
    create_dir(&config.data_dir)?;

    // Load (or generate) the persistent libp2p keypair before init so the
    // admission cert can be verified against a stable peer_id.
    let p2p_path = config.p2p_key_path();
    let p2p_keypair = p2p_identity::load_or_create(&p2p_path)
        .map_err(|e| identity_store::key_file_error(&p2p_path, &e))?;
    let peer_id = libp2p::PeerId::from(p2p_keypair.public());
    info!(%peer_id, p2p_key = %p2p_path.display(), "loaded libp2p identity");

    let peer_id = peer_id.to_string();
    run_checks::admission(&config, &config_path, &peer_id, now_epoch()?)?;
    let pq_not_checked = run_checks::pq_not_checked(&config, &config_path);
    if let Some(warning) = &pq_not_checked {
        tracing::warn!("{warning}");
    }
    run_checks::store(&config)?;
    let mut node = DdsNode::init(config.clone(), p2p_keypair)
        .map_err(|e| run_checks::start_error(&config, &e.to_string()))?;
    run_checks::peer_port(&config.network.listen_addr, &config_path)?;
    node.start()?;
    spawn_expiry_reminder(config.admission_path());

    // Long-lived node signing identity (Vouchsafe-shaped, separate from libp2p).
    let identity_path = node.config.identity_key_path();
    let node_identity = identity_store::load_or_create(&identity_path, "dds-node")
        .map_err(|e| identity_store::key_file_error(&identity_path, &e))?;
    info!(urn = %node_identity.id.to_urn(), path = %identity_path.display(), "loaded node identity");

    // Hand the same identity
    // to the swarm event loop so gossip-ingest paths can stamp signed
    // audit-log entries on the local chain. `Identity` is not Clone
    // by design (single-copy invariant in security review L-1) — load
    // it a second time from the on-disk identity store. The store is
    // idempotent so we get the same Ed25519 keypair both times.
    let node_identity_for_swarm = identity_store::load_or_create(&identity_path, "dds-node")
        .map_err(|e| identity_store::key_file_error(&identity_path, &e))?;
    node.set_node_identity(node_identity_for_swarm);

    // Start the local HTTP API server alongside the P2P node. Share the
    // trust graph handle (Arc clone) so the swarm event loop and the
    // HTTP service observe the same in-memory state — fixes B5b.
    let api_addr = config.network.api_addr.clone();
    let trusted_roots = config.trusted_roots.iter().cloned().collect();
    let api_store = node.store.clone();
    let api_trust_graph = std::sync::Arc::clone(&node.trust_graph);
    // Seed the in-memory DAG and sync-payload cache from any operations
    // persisted in prior runs. Must run before the HTTP service starts
    // so sync responders can answer requests from the first peer contact.
    node.seed_dag_from_store();
    let mut svc = LocalService::try_new(node_identity, api_trust_graph, trusted_roots, api_store)
        .map_err(|e| run_checks::store_error(&config, &e.to_string()))?;
    node.set_unreadable_records(svc.unreadable_records());
    svc.set_data_dir(config.data_dir.clone());
    svc.set_config_path(config_path.clone());
    if let Some(name) = provision::machine::own_hostname() {
        svc.recognise_self_device(&name);
    }
    // H-8 (security review): restore bootstrap admin identity from
    // durable config so the constraint survives restart.
    svc.set_bootstrap_admin_urn(config.bootstrap_admin_urn.clone());
    svc.set_promoted_roots(config.promoted_roots.iter().cloned().collect());
    // Before anything is served: an admin whose approval ran out while the
    // node was off is not one any more.
    svc.reconcile_trusted_roots();
    let (roots, promoted) = svc.root_sets();
    node.adopt_roots(roots, promoted);
    // M-7 (security review): apply device-scope vouch enforcement.
    svc.set_enforce_device_scope_vouch(config.domain.enforce_device_scope_vouch);
    // A-1 step-1: opt into unattested-credential enrollment iff the
    // operator set the flag explicitly in node.toml. Default is
    // `false` so production deployments require real attestation.
    svc.set_allow_unattested_credentials(config.domain.allow_unattested_credentials);
    // 2026-09-07 review: optional server-side UV policy for account claims.
    svc.set_require_uv_for_account_claim(config.domain.require_user_verification_for_account_claim);
    // Reported by `/v1/status` and `/v1/audit/entries`.
    svc.set_admission_expires_at(node.admission_expires_at());
    svc.set_config_warning(pq_not_checked);
    svc.set_audit_log_enabled(config.domain.audit_log_enabled);
    // FIDO2 AAGUID allow-list, see
    // docs/fido2-attestation-allowlist.md. Refuse to start when the
    // operator wrote unparseable entries — silent fallback to "any
    // AAGUID" would be a foot-gun for hardened deployments that meant
    // to restrict enrollment.
    svc.set_fido2_allowed_aaguids(&config.domain.fido2_allowed_aaguids)
        .map_err(|e| format!("invalid fido2_allowed_aaguids: {e}"))?;
    if !config.domain.fido2_allowed_aaguids.is_empty() {
        info!(
            count = config.domain.fido2_allowed_aaguids.len(),
            "FIDO2 AAGUID allow-list enabled — enrollment restricted to listed authenticators"
        );
    }
    // FIDO2 attestation trust roots, see
    // docs/fido2-attestation-allowlist.md. Same fail-closed posture:
    // any I/O or parse error here aborts startup so the operator never
    // ends up with strict-mode silently disabled.
    svc.set_fido2_attestation_roots(&config.domain.fido2_attestation_roots)
        .map_err(|e| format!("invalid fido2_attestation_roots: {e}"))?;
    if !config.domain.fido2_attestation_roots.is_empty() {
        info!(
            count = config.domain.fido2_attestation_roots.len(),
            "FIDO2 attestation roots configured — listed AAGUIDs require chain to vendor CA"
        );
    }
    let shared_svc = Arc::new(tokio::sync::Mutex::new(svc));
    let node_info = http::NodeInfo {
        peer_id: node.peer_id.to_string(),
        // Share the swarm's "have we
        // ever connected to a peer" flag with the `/readyz` handler.
        peer_seen: node.peer_seen_handle(),
        bootstrap_empty: config.network.bootstrap_peers.is_empty(),
        // Same snapshot the Prometheus scrape reads for
        // `dds_peers_connected`; lets `/v1/status.connected_peers`
        // report a live count instead of the placeholder 0.
        peer_counts: Some(node.peer_counts_handle()),
    };
    let admin_policy = http::AdminPolicy::from_config(&config.network.api_auth);
    let response_mac_key = match &config.network.api_auth.node_hmac_secret_path {
        Some(path) => {
            let key = http::ResponseMacKey::from_file(path).map_err(|e| {
                format!(
                    "failed to load node HMAC secret from {}: {e}",
                    path.display()
                )
            })?;
            info!(path = %path.display(), "loaded node HMAC secret");
            Some(key)
        }
        None => None,
    };
    // M-8: node-local device-caller binding store.
    let binding_path = dds_node::device_binding::DeviceBindingStore::default_path(&config.data_dir);
    let device_binding = Some(Arc::new(
        dds_node::device_binding::DeviceBindingStore::load_or_empty(binding_path.clone()).map_err(
            |e| {
                format!(
                    "failed to load device-binding store at {}: {e}",
                    binding_path.display()
                )
            },
        )?,
    ));
    // Install the process-global
    // telemetry handle before any audit emission can fire (admin or
    // gossip). The `record_audit_entry` helper is a no-op until this
    // call lands; calling here keeps test fixtures (which never reach
    // `cmd_run`) telemetry-free.
    let telemetry_handle = dds_node::telemetry::install();
    if let Some(metrics_addr) = config.network.metrics_addr.clone() {
        let svc_for_metrics = Arc::clone(&shared_svc);
        let handle_for_metrics = Arc::clone(&telemetry_handle);
        // Share the swarm-task peer
        // count snapshot with the metrics scrape so dds_peers_admitted
        // / dds_peers_connected report live values without reaching
        // into the swarm.
        let peer_counts_for_metrics = Some(node.peer_counts_handle());
        tokio::spawn(async move {
            if let Err(e) = dds_node::telemetry::serve(
                &metrics_addr,
                svc_for_metrics,
                handle_for_metrics,
                peer_counts_for_metrics,
            )
            .await
            {
                tracing::error!(addr = %metrics_addr, "metrics endpoint server error: {e}");
            }
        });
    }
    let manual_rotate = Some(node.manual_rotate.clone());
    // Local policy-publish channel sender for the Users & Policy console
    // (`POST /v1/policy/publish`). The receiver lives in the node's `run()`
    // loop; this sender lets the HTTP task apply + gossip signed policy.
    let publish_tx = Some(node.publish_sender());
    // Replication-probe channel for GET /v1/replication/confirm — the
    // lifecycle wizards' peer-confirmation check.
    let probe_tx = Some(node.probe_sender());
    let mut api = tokio::spawn({
        let api_addr = api_addr.clone();
        async move {
            http::serve(
                &api_addr,
                shared_svc,
                node_info,
                admin_policy,
                response_mac_key,
                device_binding,
                manual_rotate,
                publish_tx,
                probe_tx,
            )
            .await
        }
    });

    info!(peer_id = %node.peer_id, "DDS node running — press Ctrl+C to stop");
    tokio::select! {
        // Without its API the node is of no use to anyone on this machine,
        // yet it would look healthy to the service manager. End it, so the
        // failure is visible and the service manager can try again.
        ended = &mut api => {
            let error: Box<dyn std::error::Error + Send + Sync> = match ended {
                Ok(Err(e)) => e,
                Ok(Ok(())) => "it stopped".into(),
                Err(e) => e.into(),
            };
            Err(run_checks::api_error(&api_addr, &config_path, error.as_ref()).into())
        }
        ended = node.run() => match ended {
            Ok(()) => Ok(()),
            // The usual reason to end by itself is a certificate that ran
            // out or was revoked; say it as at the start.
            Err(e) => {
                run_checks::admission(&config, &config_path, &peer_id, now_epoch()?)?;
                Err(e)
            }
        },
    }
}

/// Log a reminder at the start and then every day while the admission
/// certificate is close to its end. Reads the file each time, so it stops
/// once the certificate was renewed.
fn spawn_expiry_reminder(admission_path: PathBuf) {
    tokio::spawn(async move {
        let mut every_day = tokio::time::interval(std::time::Duration::from_secs(86_400));
        loop {
            every_day.tick().await;
            let expires_at = domain_store::load_admission_cert(&admission_path)
                .ok()
                .and_then(|cert| cert.body.expires_at);
            let now = now_epoch().unwrap_or(0);
            if let Some(warning) = run_checks::expiry_warning(expires_at, now) {
                tracing::warn!("{warning}");
            }
        }
    });
}

/// Seal a random `DDS_NODE_PASSPHRASE` with DPAPI machine scope and write
/// the blob to `%ProgramData%\DDS\node-passphrase.dpapi` (or `--out <PATH>`).
///
/// **Windows only.** Used during provisioning so node identity lands
/// encrypted at rest. The MSI registers the service with
/// `--unseal-passphrase-from <PATH>` pointing at the same file, so the
/// passphrase is automatically unsealed at every service start.
///
/// Typical workflow (run as admin):
/// ```powershell
/// # 1. Seal the passphrase.
/// $pass = & dds-node.exe seal-passphrase
/// # 2. Set it so provisioning writes encrypted keys.
/// $env:DDS_NODE_PASSPHRASE = $pass
/// # 3. Provision.
/// & dds-node.exe provision C:\path\to\bundle.dds --data-dir C:\ProgramData\DDS\node
/// Remove-Item Env:\DDS_NODE_PASSPHRASE
/// ```
///
/// If a blob already exists at the target path the command refuses to
/// overwrite it (use `--force` to overwrite). This prevents accidental
/// re-sealing that would make the stored encrypted keys unreadable.
#[cfg(windows)]
fn cmd_seal_passphrase(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use rand::RngCore;

    let default_out = {
        let mut p = std::path::PathBuf::from(
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string()),
        );
        p.push("DDS");
        p.push("node-passphrase.dpapi");
        p
    };

    let out_path = match flag(args, "--out") {
        Some(p) => std::path::PathBuf::from(p),
        None => default_out,
    };
    let force = has_flag(args, "--force");

    if out_path.exists() && !force {
        return Err(format!(
            "sealed passphrase blob already exists at {}.\n\
             Use --force to overwrite (this will make previously encrypted \
             node keys unreadable unless you also run rewrap-identity).",
            out_path.display()
        )
        .into());
    }

    // Generate 32 random bytes and hex-encode as the passphrase.
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let passphrase = hex::encode(raw);

    // DPAPI-seal the passphrase bytes.
    let blob = dds_node::win_dpapi::seal(passphrase.as_bytes())
        .map_err(|e| format!("DPAPI seal failed: {e}"))?;

    // Create the directory if needed (e.g. %ProgramData%\DDS may not exist).
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&out_path, &blob)?;

    // AUDIT-2026-06-11 #28: the DPAPI blob is machine-scoped, so any local
    // process can unprotect it once it can read the file. Default file
    // perms leave it world-readable, so apply an owner-only restriction
    // (Unix 0o600 + Windows protected DACL) immediately after writing.
    dds_node::file_acl::restrict_to_owner(&out_path);

    // Print the plaintext passphrase so the caller can set DDS_NODE_PASSPHRASE.
    println!("{passphrase}");
    eprintln!(
        "Sealed passphrase written to {}. \
         Set DDS_NODE_PASSPHRASE to the value above before provisioning.",
        out_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod rewrap_tests {
    use super::*;

    fn write(text: &'static str) -> impl Fn(&Path) -> Result<(), String> {
        move |p: &Path| std::fs::write(p, text).map_err(|e| e.to_string())
    }

    #[test]
    fn a_failed_rewrap_puts_every_file_back() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = |name: &str| dir.path().join(name);
        for name in ["one", "two", "three"] {
            std::fs::write(path(name), format!("old {name}")).unwrap();
        }
        // One was encrypted before, so its marker has to stay.
        std::fs::write(path("one.encrypted-marker"), "").unwrap();

        let files = [
            SecretFile::new(path("one"), write("new")),
            SecretFile::new(path("two"), |p: &Path| {
                // Fails half-way, with traces.
                std::fs::write(p, "half").unwrap();
                std::fs::write(format!("{}.encrypted-marker", p.display()), "").unwrap();
                Err("the disk is full".to_string())
            }),
            SecretFile::new(path("three"), write("new")),
        ];
        let err = rewrite_all(&files, true).unwrap_err();
        assert_eq!(
            err,
            format!(
                "Nothing was changed. {} could not be rewritten: the disk is full.",
                path("two").display()
            )
        );
        for name in ["one", "two", "three"] {
            let now = std::fs::read_to_string(path(name)).unwrap();
            assert_eq!(now, format!("old {name}"));
        }
        assert!(path("one.encrypted-marker").exists());
        assert!(!path("two.encrypted-marker").exists());
    }

    #[test]
    fn a_rewrap_keeps_backups_only_when_asked() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = dir.path().join("key");
        let bak = dir.path().join("key.bak");
        std::fs::write(&key, "old").unwrap();
        rewrite_all(&[SecretFile::new(key.clone(), write("new"))], false).unwrap();
        assert!(!bak.exists());
        rewrite_all(&[SecretFile::new(key.clone(), write("newer"))], true).unwrap();
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "newer");
    }
}

#[cfg(test)]
mod admission_key_cmd_tests {
    use super::*;
    use dds_core::key_provider::{AdmissionPublicKey, KeyProvider};

    // Serialize tests that clear DDS_NODE_PASSPHRASE against parallel lib
    // tests that may also read it.  This binary runs in its own process so
    // the mutex only needs to cover in-process parallelism.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn str_args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn clear_passphrase() {
        unsafe { std::env::remove_var("DDS_NODE_PASSPHRASE") };
    }

    #[test]
    fn provision_admission_key_software_creates_file_and_returns_pubkey() {
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        clear_passphrase();

        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();
        let args = str_args(&["--data-dir", &data_dir, "--backend", "software"]);

        cmd_provision_admission_key(&args).expect("provision should succeed");

        let key_file = dir.path().join("admission_key.bin");
        assert!(key_file.exists(), "admission_key.bin must be created");
    }

    #[test]
    fn provision_admission_key_is_idempotent() {
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        clear_passphrase();

        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();
        let args = str_args(&["--data-dir", &data_dir, "--backend", "software"]);

        cmd_provision_admission_key(&args).expect("first provision should succeed");
        let kp1 = dds_node::key_provider::SoftwareKeyfile::load_or_create(
            &dir.path().join("admission_key.bin"),
        )
        .unwrap();
        let pubkey1 = match kp1.public_key() {
            AdmissionPublicKey::Ed25519(b) => b,
            _ => panic!("expected Ed25519"),
        };

        cmd_provision_admission_key(&args).expect("second provision should succeed");
        let kp2 = dds_node::key_provider::SoftwareKeyfile::load_or_create(
            &dir.path().join("admission_key.bin"),
        )
        .unwrap();
        let pubkey2 = match kp2.public_key() {
            AdmissionPublicKey::Ed25519(b) => b,
            _ => panic!("expected Ed25519"),
        };

        assert_eq!(
            pubkey1, pubkey2,
            "repeated provision must not change the key"
        );
    }

    #[test]
    fn provision_admission_key_tpm2_returns_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();
        let args = str_args(&["--data-dir", &data_dir, "--backend", "tpm2"]);
        let err = cmd_provision_admission_key(&args).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not available yet. Use --backend software"),
            "tpm2 error must name what works: {msg}"
        );
    }

    #[test]
    fn rotate_admission_key_generates_different_key() {
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        clear_passphrase();

        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();

        // First provision to create the initial key.
        cmd_provision_admission_key(&str_args(&[
            "--data-dir",
            &data_dir,
            "--backend",
            "software",
        ]))
        .expect("provision should succeed");
        let old_pubkey = match dds_node::key_provider::SoftwareKeyfile::load_or_create(
            &dir.path().join("admission_key.bin"),
        )
        .unwrap()
        .public_key()
        {
            AdmissionPublicKey::Ed25519(b) => b,
            _ => panic!("expected Ed25519"),
        };

        // Rotate with --no-backup for simplicity.
        cmd_rotate_admission_key(&str_args(&["--data-dir", &data_dir, "--no-backup"]))
            .expect("rotate should succeed");
        let new_pubkey = match dds_node::key_provider::SoftwareKeyfile::load_or_create(
            &dir.path().join("admission_key.bin"),
        )
        .unwrap()
        .public_key()
        {
            AdmissionPublicKey::Ed25519(b) => b,
            _ => panic!("expected Ed25519"),
        };

        assert_ne!(
            old_pubkey, new_pubkey,
            "rotation must produce a different key"
        );
    }

    #[test]
    fn rotate_admission_key_backup_is_created() {
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        clear_passphrase();

        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();

        cmd_provision_admission_key(&str_args(&[
            "--data-dir",
            &data_dir,
            "--backend",
            "software",
        ]))
        .expect("provision should succeed");

        // Rotate without --no-backup.
        cmd_rotate_admission_key(&str_args(&["--data-dir", &data_dir]))
            .expect("rotate should succeed");

        // New key file must exist.
        assert!(
            dir.path().join("admission_key.bin").exists(),
            "new admission_key.bin must exist after rotation"
        );

        // A backup file with the `.rotated.` infix must exist.
        let has_backup = std::fs::read_dir(dir.path()).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .contains("admission_key.bin.rotated.")
        });
        assert!(has_backup, "a .rotated. backup file must be present");
    }

    #[test]
    fn rotate_admission_key_no_backup_removes_old_file_temporarily() {
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        clear_passphrase();

        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();

        cmd_provision_admission_key(&str_args(&[
            "--data-dir",
            &data_dir,
            "--backend",
            "software",
        ]))
        .expect("provision should succeed");

        cmd_rotate_admission_key(&str_args(&["--data-dir", &data_dir, "--no-backup"]))
            .expect("rotate --no-backup should succeed");

        // No backup file.
        let has_backup = std::fs::read_dir(dir.path()).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .contains("admission_key.bin.rotated.")
        });
        assert!(!has_backup, "no backup file with --no-backup");

        // New key still exists.
        assert!(
            dir.path().join("admission_key.bin").exists(),
            "new admission_key.bin must exist after --no-backup rotation"
        );
    }

    #[test]
    fn rotate_admission_key_fails_without_existing_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();
        let err = cmd_rotate_admission_key(&str_args(&["--data-dir", &data_dir])).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("provision-admission-key"),
            "error must hint at provision-admission-key: {msg}"
        );
    }

    #[test]
    fn provision_admission_key_unknown_backend_returns_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();
        let args = str_args(&["--data-dir", &data_dir, "--backend", "hsm"]);
        let err = cmd_provision_admission_key(&args).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unknown backend"),
            "error must mention unknown backend: {msg}"
        );
        assert!(
            msg.contains("software"),
            "error must list valid options including software: {msg}"
        );
    }

    #[test]
    fn provision_admission_key_missing_data_dir_returns_error() {
        let err = cmd_provision_admission_key(&[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("--data-dir"),
            "error must mention missing --data-dir flag: {msg}"
        );
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn provision_admission_key_secure_enclave_non_macos_returns_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().to_str().unwrap().to_string();
        let args = str_args(&["--data-dir", &data_dir, "--backend", "secure-enclave"]);
        let err = cmd_provision_admission_key(&args).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("macOS"),
            "error must mention macOS restriction: {msg}"
        );
    }
}

#[cfg(all(test, windows))]
mod uninstall_cleanup_tests {
    //! Covers only the parts of `cmd_uninstall_cleanup` safe to exercise
    //! in a `cargo test` process: argument validation and the
    //! directory-scoped file helpers. The registry/System32/process-kill
    //! helpers (`reg_delete_tree_best_effort`, `remove_credential_provider_residue`,
    //! `remove_event_log_source`, `kill_tray_agent`,
    //! `remove_per_user_local_app_data`) touch real machine-wide state
    //! (HKLM, System32, every user profile, real processes by name) and
    //! are — like the pre-existing MSI custom actions in this file
    //! (`restrict-data-dir-acl`, `stamp-agent-pubkey`) — verified by
    //! actually running the installer, not by unit test.
    use super::*;

    fn str_args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn uninstall_cleanup_requires_install_root_flag() {
        let args = str_args(&["--data-root", r"C:\ProgramData\DDS"]);
        let err = cmd_uninstall_cleanup(&args).unwrap_err();
        assert!(err.to_string().contains("--install-root"));
    }

    #[test]
    fn uninstall_cleanup_requires_data_root_flag() {
        let args = str_args(&["--install-root", r"C:\Program Files\DDS"]);
        let err = cmd_uninstall_cleanup(&args).unwrap_err();
        assert!(err.to_string().contains("--data-root"));
    }

    #[test]
    fn remove_permanent_config_files_removes_config_and_bak_siblings_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let config_dir = dir.path().join("config");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("node.toml"), b"trusted_roots = []").unwrap();
        std::fs::write(config_dir.join("appsettings.json"), b"{}").unwrap();
        std::fs::write(config_dir.join("node.toml.bak"), b"trusted_roots = []").unwrap();
        std::fs::write(config_dir.join("appsettings.json.bak"), b"{}").unwrap();
        std::fs::write(config_dir.join("unrelated.txt"), b"leave me alone").unwrap();

        remove_permanent_config_files(dir.path());

        assert!(!config_dir.join("node.toml").exists());
        assert!(!config_dir.join("appsettings.json").exists());
        assert!(!config_dir.join("node.toml.bak").exists());
        assert!(!config_dir.join("appsettings.json.bak").exists());
        assert!(
            config_dir.join("unrelated.txt").exists(),
            "must not remove files it doesn't own"
        );
    }

    #[test]
    fn remove_permanent_config_files_is_a_noop_when_config_dir_is_absent() {
        let dir = tempfile::TempDir::new().unwrap();
        // No config\ subdirectory at all — must not panic or error.
        remove_permanent_config_files(dir.path());
    }
}

#[cfg(test)]
mod no_connection_advice_tests {
    #[test]
    fn a_new_machine_is_told_what_to_do_in_its_own_system() {
        let windows = super::no_connection_advice(true, None);
        let unix = super::no_connection_advice(false, None);
        for text in [&windows, &unix] {
            assert!(text.contains("bootstrap_peers"), "{text}");
            assert!(text.contains("4001"), "{text}");
        }
        assert!(
            windows.contains("node.toml") && !windows.contains("sudo"),
            "{windows}"
        );
        assert!(unix.contains("sudo dds-status"), "{unix}");

        let told = super::no_connection_advice(false, Some("/ip4/192.0.2.7/tcp/4001/p2p/x"));
        assert!(
            told.contains("connects to /ip4/192.0.2.7/tcp/4001/p2p/x"),
            "{told}"
        );
    }
}
