//! DDS node library — config, event loop, local authority service.

// Shared mutex for tests that mutate process environment variables
// (e.g. DDS_DOMAIN_PASSPHRASE).  All test modules that call set_var /
// remove_var must hold this guard so they don't race each other.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub mod admission_revocation_store;
#[cfg(target_os = "macos")]
pub mod apple_secure_enclave;
pub mod config;
mod connection_log;
pub mod device_binding;
pub mod domain_store;
pub mod embed;
pub mod epoch_key_store;
pub mod expiry;
// AUDIT-2026-06-11 #28: `pub` (was `pub(crate)`) so the `dds-node`
// binary can apply the owner-only restriction to the DPAPI seal blob.
pub mod file_acl;
pub mod http;
pub mod identity_flood;
pub mod identity_store;
pub mod join;
pub mod key_provider;
pub mod log_text;
pub mod node;
pub mod p2p_identity;
pub mod peer_cert_store;
pub mod provision;
pub mod run_checks;
pub mod self_update;
pub mod service;
pub mod telemetry;
#[cfg(any(windows, test))]
pub mod uninstall;
#[cfg(windows)]
pub mod win_dpapi;
