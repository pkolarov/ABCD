//! Typed domain documents — each serializes to CBOR for `TokenPayload::body_cbor`.

use crate::{DomainDocument, body_types};
use serde::{Deserialize, Serialize};

// ============================================================
// 1. UserAuthAttestation — FIDO2/passkey enrollment
// ============================================================

/// Wraps a FIDO2/WebAuthn attestation for user enrollment.
/// The actual FIDO2 attestation object is stored as raw bytes
/// (the signed token envelope provides the DDS-layer signature).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UserAuthAttestation {
    /// FIDO2 credential ID (base64url).
    pub credential_id: String,
    /// FIDO2 attestation object (raw bytes from navigator.credentials.create).
    #[serde(with = "serde_bytes")]
    pub attestation_object: Vec<u8>,
    /// Client data JSON hash (SHA-256).
    #[serde(with = "serde_bytes")]
    pub client_data_hash: Vec<u8>,
    /// Relying party ID (e.g. "login.example.com").
    pub rp_id: String,
    /// User display name.
    pub user_display_name: String,
    /// Authenticator type: "platform" | "cross-platform".
    pub authenticator_type: String,
}

impl DomainDocument for UserAuthAttestation {
    const BODY_TYPE: &'static str = body_types::USER_AUTH_ATTESTATION;
}

/// **F1 (2026-09-07 security review).** A [`UserAuthAttestation`] binds a
/// FIDO2 credential to the token's `sub`. The only party entitled to make
/// that binding is the subject itself, so a legitimate enrollment is always
/// *self-issued* (`iss == sub`; see `LocalService::enroll_user`). A token
/// whose issuer differs from its subject is a forged credential mapping:
/// whoever signed it could authenticate as `sub` with their own
/// authenticator. Returns `true` for every token that is not a user-auth
/// attestation, so callers can apply it unconditionally on ingest.
pub fn user_auth_attestation_is_self_issued(payload: &dds_core::token::TokenPayload) -> bool {
    if payload.kind != dds_core::token::TokenKind::Attest {
        return true;
    }
    match payload.body_type.as_deref() {
        Some(body_types::USER_AUTH_ATTESTATION) => payload.iss == payload.sub,
        _ => true,
    }
}

// ============================================================
// 2. DeviceJoinDocument — device enrollment
// ============================================================

/// Device enrollment request — binds a device identity to the directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceJoinDocument {
    /// Device hardware identifier (e.g. TPM EK hash, serial number).
    pub device_id: String,
    /// Device hostname.
    pub hostname: String,
    /// Operating system (e.g. "Windows 11 24H2", "macOS 15.4").
    pub os: String,
    /// OS version string.
    pub os_version: String,
    /// Device TPM attestation key hash (if available).
    pub tpm_ek_hash: Option<String>,
    /// Organizational unit for this device.
    pub org_unit: Option<String>,
    /// Device tags for policy targeting.
    #[serde(default)]
    pub tags: Vec<String>,
}

impl DomainDocument for DeviceJoinDocument {
    const BODY_TYPE: &'static str = body_types::DEVICE_JOIN;
}

// ============================================================
// 3. WindowsPolicyDocument — GPO-equivalent
// ============================================================

/// A policy document distributed to managed devices (GPO replacement).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WindowsPolicyDocument {
    /// Policy identifier (e.g. "security/password-policy").
    pub policy_id: String,
    /// Policy display name.
    pub display_name: String,
    /// Policy version (monotonically increasing).
    pub version: u64,
    /// Target scope: device tags, org units, or identity URNs.
    pub scope: PolicyScope,
    /// Free-form policy settings as key-value pairs. Forward-compatible
    /// escape hatch — appliers fall back to this for any directive not
    /// covered by the typed `windows` bundle below.
    pub settings: Vec<PolicySetting>,
    /// Enforcement mode.
    pub enforcement: Enforcement,
    /// Strongly-typed Windows-specific directives. The Windows policy
    /// applier reads this for known directives (registry, accounts,
    /// password policy, services); unknown settings still flow through
    /// `settings`. Backward-compatible: pre-existing tokens without
    /// this field deserialize as `None` thanks to `serde(default)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsSettings>,
    /// When this content was really published, in Unix seconds. The node
    /// sets it: a renewal is signed again, with a new issue time, but keeps
    /// this value, so that it does not count as a newer policy than the ones
    /// published since. Absent in documents of DDS 1.8.4 and older; the
    /// issue time of the token counts then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<u64>,
}

/// Who this policy targets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyScope {
    /// Apply to devices with these tags.
    #[serde(default)]
    pub device_tags: Vec<String>,
    /// Apply to devices in these org units.
    #[serde(default)]
    pub org_units: Vec<String>,
    /// Apply to specific identity URNs.
    #[serde(default)]
    pub identity_urns: Vec<String>,
}

/// A single policy setting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicySetting {
    /// Setting key (e.g. "password.min_length").
    pub key: String,
    /// Setting value (JSON-compatible).
    pub value: SettingValue,
}

/// Typed policy setting value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SettingValue {
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<String>),
}

/// Policy enforcement mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Enforcement {
    /// Log violations but don't enforce.
    Audit,
    /// Enforce the policy.
    Enforce,
    /// Disabled (policy exists but is not applied).
    Disabled,
}

// ----------------------------------------------------------------
// Strongly-typed Windows directives (for `WindowsPolicyDocument::windows`).
//
// These are the inputs the Windows policy applier (`DdsPolicyAgent`)
// consumes. They live in dds-domain rather than the agent so that:
//   1. The wire shape is locked at the directory layer — admin tools
//      (`dds-cli`, future web UI) and the agent share one definition.
//   2. Non-Windows nodes can still gossip and store the documents
//      without pulling in any Win32 dependency.
// The applier itself is .NET; it consumes these via the `dds-node`
// HTTP API as JSON, so every variant must serialize cleanly to both
// CBOR (for the trust graph) and JSON (for the API). All variants
// here are flat enums or plain structs — no untagged or transparent
// representations.
// ----------------------------------------------------------------

/// Strongly-typed Windows policy directives. Lives alongside the
/// free-form `WindowsPolicyDocument::settings` list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct WindowsSettings {
    /// Registry directives, applied in document order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry: Vec<RegistryDirective>,
    /// Local Windows account directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_accounts: Vec<AccountDirective>,
    /// Local password policy. `None` = leave existing policy unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<PasswordPolicy>,
    /// Windows service directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceDirective>,
}

/// Registry hive (mirrors Win32 `HKEY_*` predefined handles).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RegistryHive {
    /// `HKEY_LOCAL_MACHINE`.
    LocalMachine,
    /// `HKEY_CURRENT_USER` — note: a `LocalSystem` applier writes its
    /// own profile here, not the interactive user's. Use sparingly.
    CurrentUser,
    /// `HKEY_USERS`.
    Users,
    /// `HKEY_CLASSES_ROOT`.
    ClassesRoot,
}

/// Registry value type (subset of Win32 `REG_*`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RegistryValue {
    /// `REG_SZ`.
    String(String),
    /// `REG_EXPAND_SZ`.
    ExpandString(String),
    /// `REG_DWORD` (32-bit unsigned).
    Dword(u32),
    /// `REG_QWORD` (64-bit unsigned).
    Qword(u64),
    /// `REG_MULTI_SZ`.
    MultiString(Vec<String>),
    /// `REG_BINARY`.
    Binary(#[serde(with = "serde_bytes")] Vec<u8>),
}

/// What to do with a registry entry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RegistryAction {
    /// Create or overwrite the named value.
    Set,
    /// Remove the value. If `name` is `None`, remove the entire key
    /// (and the agent should refuse if the key has subkeys, to avoid
    /// accidental wide-blast deletes).
    Delete,
}

/// One registry directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegistryDirective {
    pub hive: RegistryHive,
    /// Subkey path under `hive`, e.g.
    /// `SOFTWARE\Policies\Microsoft\Windows\System`. No leading
    /// backslash, no hive prefix.
    pub key: String,
    /// Value name. `None` means the `(Default)` value of the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Value to set. Required for `Action::Set`, ignored for `Delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<RegistryValue>,
    pub action: RegistryAction,
}

/// What to do with a local Windows account.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AccountAction {
    /// Create the account if it does not exist (idempotent).
    Create,
    /// Delete the account if it exists.
    Delete,
    /// Disable the account but keep its profile.
    Disable,
    /// Re-enable a previously disabled account.
    Enable,
}

/// Local Windows account directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AccountDirective {
    /// SAM account name (e.g. `"alice"`). Length and character rules
    /// are enforced by the applier, not the document.
    pub username: String,
    pub action: AccountAction,
    /// Optional DDS subject URN authorized to claim this local account
    /// on matching Windows endpoints. When absent, the directive is
    /// still valid for the policy agent but cannot drive the native
    /// pre-logon claim flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_subject_urn: Option<String>,
    /// Display name shown in `lusrmgr.msc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    /// Description / comment shown in `lusrmgr.msc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Local groups the account should be a member of. The applier
    /// is responsible for adding-without-removing existing memberships
    /// the directive does not name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// If `Some(true)`, set `PASSWORD_NEVER_EXPIRES`. `None` = leave
    /// existing flag unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_never_expires: Option<bool>,
}

/// Local password policy directive. All fields optional — `None` =
/// leave that knob untouched. Empty `PasswordPolicy{}` is a no-op.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PasswordPolicy {
    /// Minimum password length, characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u32>,
    /// Maximum password age, days. `0` = passwords never expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_days: Option<u32>,
    /// Minimum password age, days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_age_days: Option<u32>,
    /// Number of remembered previous passwords (history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_size: Option<u32>,
    /// Require Windows complexity rules (upper + lower + digit + symbol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity_required: Option<bool>,
    /// Failed-attempt threshold before lockout. `0` = lockout disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockout_threshold: Option<u32>,
    /// Lockout duration, minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockout_duration_minutes: Option<u32>,
}

/// Service start type (mirrors `SC_START_TYPE`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ServiceStartType {
    /// `SERVICE_BOOT_START`.
    Boot,
    /// `SERVICE_SYSTEM_START`.
    System,
    /// `SERVICE_AUTO_START`.
    Automatic,
    /// `SERVICE_DEMAND_START`.
    Manual,
    /// `SERVICE_DISABLED`.
    Disabled,
}

/// What to do with a Windows service.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ServiceAction {
    /// Configure the service (start type / display name) but don't
    /// touch its current run state.
    Configure,
    /// Configure + ensure the service is running.
    Start,
    /// Configure + ensure the service is stopped.
    Stop,
}

/// Windows service directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceDirective {
    /// Service short name (e.g. `"wuauserv"`).
    pub name: String,
    /// Optional display name to set on the service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Start type to set. `None` = leave existing start type unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_type: Option<ServiceStartType>,
    pub action: ServiceAction,
}

impl DomainDocument for WindowsPolicyDocument {
    const BODY_TYPE: &'static str = body_types::WINDOWS_POLICY;
}

// ============================================================
// 4. MacOsPolicyDocument — macOS managed-device policy
// ============================================================

/// A policy document distributed to managed macOS devices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MacOsPolicyDocument {
    /// Policy identifier (e.g. "security/screensaver").
    pub policy_id: String,
    /// Policy display name.
    pub display_name: String,
    /// Policy version (monotonically increasing).
    pub version: u64,
    /// Target scope: device tags, org units, or identity URNs.
    pub scope: PolicyScope,
    /// Free-form policy settings as key-value pairs. Forward-compatible
    /// escape hatch for directives not yet represented in `macos`.
    pub settings: Vec<PolicySetting>,
    /// Enforcement mode.
    pub enforcement: Enforcement,
    /// Strongly-typed macOS-specific directives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos: Option<MacOsSettings>,
    /// When this content was really published, in Unix seconds. The node
    /// sets it: a renewal is signed again, with a new issue time, but keeps
    /// this value, so that it does not count as a newer policy than the ones
    /// published since. Absent in documents of DDS 1.8.4 and older; the
    /// issue time of the token counts then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<u64>,
}

/// Strongly-typed macOS policy directives.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MacOsSettings {
    /// Managed preference writes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferences: Vec<PreferenceDirective>,
    /// Local account directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_accounts: Vec<MacAccountDirective>,
    /// launchd job directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launchd: Vec<LaunchdDirective>,
    /// Configuration profile directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<ProfileDirective>,
}

/// Where a preference should be applied.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PreferenceScope {
    /// System-wide managed preference.
    System,
    /// New-user template preference.
    UserTemplate,
}

/// What to do with a managed preference.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PreferenceAction {
    /// Create or overwrite the key.
    Set,
    /// Remove the key.
    Delete,
}

/// One macOS managed preference directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreferenceDirective {
    /// Preference domain, e.g. `com.apple.screensaver`.
    pub domain: String,
    /// Preference key inside the domain.
    pub key: String,
    /// Arbitrary JSON-compatible value. Required for `Set`, ignored for `Delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    /// Target preference scope.
    pub scope: PreferenceScope,
    /// Set or delete.
    pub action: PreferenceAction,
}

/// What to do with a local macOS account.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MacAccountAction {
    Create,
    Delete,
    Disable,
    Enable,
    Modify,
}

/// Local macOS account directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MacAccountDirective {
    pub username: String,
    pub action: MacAccountAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// Local groups the account must be a member of, e.g.
    /// `com.apple.access_ssh`. Additive: other memberships are left alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// What to do with a launchd job.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LaunchdAction {
    Load,
    Unload,
    Kickstart,
    Configure,
}

/// One launchd directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LaunchdDirective {
    /// launchd label (e.g. `com.dds.policyagent`).
    pub label: String,
    /// Path to the plist defining the job.
    pub plist_path: String,
    /// Desired enablement state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub action: LaunchdAction,
}

/// What to do with a configuration profile.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProfileAction {
    Install,
    Remove,
}

/// One configuration profile directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileDirective {
    /// Payload identifier, e.g. `com.example.screensaver`.
    pub identifier: String,
    /// Human-readable profile name.
    pub display_name: String,
    /// SHA-256 of the raw `.mobileconfig` payload.
    pub payload_sha256: String,
    /// Base64-encoded `.mobileconfig` bytes.
    pub mobileconfig_b64: String,
    pub action: ProfileAction,
}

impl DomainDocument for MacOsPolicyDocument {
    const BODY_TYPE: &'static str = body_types::MACOS_POLICY;
}

// ============================================================
// 5. LinuxPolicyDocument — Linux managed-device policy
// ============================================================

/// A policy document distributed to managed Linux devices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinuxPolicyDocument {
    /// Policy identifier (e.g. "security/sudoers").
    pub policy_id: String,
    /// Policy display name.
    pub display_name: String,
    /// Policy version (monotonically increasing).
    pub version: u64,
    /// Target scope: device tags, org units, or identity URNs.
    pub scope: PolicyScope,
    /// Free-form policy settings as key-value pairs. Forward-compatible
    /// escape hatch for directives not yet represented in `linux`.
    pub settings: Vec<PolicySetting>,
    /// Enforcement mode.
    pub enforcement: Enforcement,
    /// Strongly-typed Linux-specific directives. L-1 keeps this empty;
    /// L-2 adds users/groups, sudoers, systemd, files, and package
    /// directives behind this field without changing the document wrapper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxSettings>,
    /// When this content was really published, in Unix seconds. The node
    /// sets it: a renewal is signed again, with a new issue time, but keeps
    /// this value, so that it does not count as a newer policy than the ones
    /// published since. Absent in documents of DDS 1.8.4 and older; the
    /// issue time of the token counts then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<u64>,
}

/// Strongly-typed Linux policy directives (L-2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LinuxSettings {
    /// Local user and group directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_users: Vec<LinuxUserDirective>,
    /// Sudoers drop-in directives (files written under `/etc/sudoers.d/`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sudoers: Vec<LinuxSudoersDirective>,
    /// Managed file and directory directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<LinuxFileDirective>,
    /// Systemd unit directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub systemd: Vec<LinuxSystemdDirective>,
    /// Package install / remove directives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<LinuxPackageDirective>,
    /// Kernel parameter directives persisted to `/etc/sysctl.d/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sysctl: Vec<SysctlDirective>,
    /// SSH daemon configuration applied via drop-ins under `/etc/ssh/sshd_config.d/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshdPolicy>,
}

/// What to do with a local Linux user account.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LinuxUserAction {
    /// Create the account if it does not exist (idempotent).
    Create,
    /// Remove the account. The applier must refuse unless the account
    /// is DDS-managed in local applied state.
    Delete,
    /// Lock the password and expire the account (`usermod -L -e 1`); home
    /// and files stay.
    Disable,
    /// Remove the expiry and unlock the password if there is one.
    Enable,
    /// Modify mutable fields (shell, groups) on an existing account.
    Modify,
}

/// Local Linux user / group directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinuxUserDirective {
    /// Unix username. The applier enforces safe character rules and
    /// refuses UIDs below a configured threshold (default 1000).
    pub username: String,
    pub action: LinuxUserAction,
    /// Explicit UID. When `None`, the OS assigns one on create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Login shell, e.g. `/bin/bash`. `None` = OS default on create,
    /// unchanged on modify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// Supplementary groups the user must be a member of. Applied as
    /// additive — the applier does not remove groups not in this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// GECOS comment / full name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    /// **F4 (2026-09-07 security review).** DDS subject URN allowed to
    /// authenticate as this Unix account through `pam_dds`. The node's
    /// `POST /v1/linux/account/authorize` resolves the tuple
    /// (device, session subject, username) against applicable policies
    /// and refuses everything else, so a valid DDS credential can never
    /// satisfy PAM for an account it was not explicitly mapped to.
    /// Mirrors `AccountDirective::claim_subject_urn` on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_subject_urn: Option<String>,
}

/// A DDS-managed sudoers drop-in file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinuxSudoersDirective {
    /// File stem written under `/etc/sudoers.d/`, e.g. `dds-ops`.
    /// The applier prefixes with a numeric priority if needed and
    /// runs `visudo -cf` before activating.
    pub filename: String,
    /// Raw sudoers fragment (validated by `visudo -cf` before apply).
    /// Set to empty string to delete the drop-in.
    pub content: String,
    /// SHA-256 hex of `content` for integrity verification by the
    /// applier.
    pub content_sha256: String,
}

/// What to do with a managed file or directory.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LinuxFileAction {
    /// Create or overwrite the file with the provided content.
    Set,
    /// Delete the file. Refused if not DDS-managed.
    Delete,
    /// Ensure the directory exists with the given owner/mode.
    EnsureDir,
}

/// A managed file or directory directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinuxFileDirective {
    /// Absolute path of the target file or directory.
    pub path: String,
    pub action: LinuxFileAction,
    /// File content (base64-encoded). Required for `Set`, ignored
    /// for `Delete`/`EnsureDir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_b64: Option<String>,
    /// SHA-256 hex of the raw (pre-base64) content for integrity
    /// verification by the applier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// Unix owner (user:group, e.g. `root:sudo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Unix file mode in octal representation (e.g. `"0640"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// What to do with a systemd unit.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LinuxSystemdAction {
    Enable,
    Disable,
    Start,
    Stop,
    Restart,
    /// Mask the unit so it cannot be started (links to `/dev/null`).
    Mask,
    /// Unmask a previously masked unit.
    Unmask,
    /// Install a drop-in file under `/etc/systemd/system/<unit>.d/`
    /// and reload the daemon.
    ConfigureDropin,
    /// Remove a previously installed drop-in file.
    RemoveDropin,
}

/// A systemd unit directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinuxSystemdDirective {
    /// Unit name with suffix, e.g. `sshd.service` or `cron.timer`.
    pub unit: String,
    pub action: LinuxSystemdAction,
    /// Drop-in filename stem, e.g. `dds-override`. Required for
    /// `ConfigureDropin` / `RemoveDropin`, ignored for other actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropin_name: Option<String>,
    /// Drop-in content (INI fragment). Required for `ConfigureDropin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropin_content: Option<String>,
}

/// What to do with a managed package.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LinuxPackageAction {
    /// Install the package via the host's native package manager
    /// (apt, dnf, or rpm). Idempotent if already present.
    Install,
    /// Remove the package. Refused if not DDS-managed.
    Remove,
}

/// A package directive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinuxPackageDirective {
    /// Package name as known to the native package manager.
    pub name: String,
    pub action: LinuxPackageAction,
    /// Specific version to pin, e.g. `"2.3.1"`. `None` = latest
    /// available in configured repositories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// What to do with a kernel parameter.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SysctlAction {
    /// Write the value to `/etc/sysctl.d/60-dds-managed.conf` and apply via
    /// `sysctl --system`.
    Set,
    /// Remove the key from the DDS-managed drop-in and reload.
    Delete,
}

/// A kernel parameter directive.  Values are persisted in a DDS-managed
/// drop-in file (`/etc/sysctl.d/60-dds-managed.conf`) so they survive
/// reboots, rather than written ephemerally to `/proc/sys`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SysctlDirective {
    /// Dotted kernel parameter key, e.g. `"net.ipv4.ip_forward"`.
    pub key: String,
    /// String value to write (e.g. `"1"`, `"0"`, `"65536"`).
    /// Ignored when `action` is `Delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub action: SysctlAction,
}

/// SSH daemon hardening policy applied via a DDS-managed drop-in under
/// `/etc/ssh/sshd_config.d/60-dds.conf`.  Only the fields present in
/// the policy are written; absent fields are not touched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SshdPolicy {
    /// Whether password authentication is permitted (`PasswordAuthentication yes/no`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_authentication: Option<bool>,
    /// `PermitRootLogin` value, e.g. `"no"`, `"prohibit-password"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_root_login: Option<String>,
    /// Whether public-key authentication is permitted (`PubkeyAuthentication yes/no`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_authentication: Option<bool>,
    /// `AllowUsers` list.  Empty vec = directive omitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_users: Vec<String>,
    /// `AllowGroups` list.  Empty vec = directive omitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_groups: Vec<String>,
}

impl DomainDocument for LinuxPolicyDocument {
    const BODY_TYPE: &'static str = body_types::LINUX_POLICY;
}

// ============================================================
// 6. MacAccountBindingDocument — subject/device/account binding
// ============================================================

/// How macOS login and account lifecycle are owned on a device.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MacJoinState {
    /// No external directory or IdP owns the login window.
    Standalone,
    /// Active Directory, Open Directory, LDAP, or similar owns sign-in.
    DirectoryBound,
    /// An IdP + MDM Platform SSO flow owns sign-in and local account creation.
    PlatformSsoManaged,
    /// DDS couldn't determine ownership safely.
    Unknown,
}

/// Which authority owns the macOS account bound to a DDS subject.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MacAccountAuthority {
    /// DDS creates and mutates the local account lifecycle.
    DdsLocal,
    /// The local account exists, but DDS does not own its lifecycle.
    LocalOnly,
    /// An external directory owns who may authenticate as the account.
    ExternalDirectory,
    /// Platform SSO / IdP owns sign-in and account synchronization.
    PlatformSso,
}

/// Binds a DDS subject on a specific device to the macOS local account
/// that hosts their home folder and login session.
///
/// This is intentionally separate from `MacOsPolicyDocument`: policy says
/// what the host should enforce, while this document records who a login
/// identity maps to on a given Mac and who owns that account lifecycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MacAccountBindingDocument {
    /// Stable binding identifier.
    pub binding_id: String,
    /// DDS subject identity URN.
    pub subject_urn: String,
    /// DDS device identity URN.
    pub device_urn: String,
    /// The macOS short name (`/Users/<short_name>`).
    pub local_short_name: String,
    /// Human-readable account name shown in the login window or System Settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_display_name: Option<String>,
    /// Host join state at the time the binding was recorded.
    pub join_state: MacJoinState,
    /// Which authority owns the account lifecycle.
    pub authority: MacAccountAuthority,
    /// Local administrative groups/roles this binding expects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admin_groups: Vec<String>,
    /// Optional link to an enterprise SSO identity record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_link_id: Option<String>,
    /// Unix seconds when the binding was established.
    pub created_at: u64,
}

impl DomainDocument for MacAccountBindingDocument {
    const BODY_TYPE: &'static str = body_types::MACOS_ACCOUNT_BINDING;
}

// ============================================================
// 7. SsoIdentityLinkDocument — enterprise identity mapping
// ============================================================

/// Links an enterprise IdP identity to a DDS subject URN.
///
/// This is not an authorization grant. Group membership and privileges
/// still come from DDS vouches and policy evaluation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SsoIdentityLinkDocument {
    /// Stable link identifier.
    pub link_id: String,
    /// DDS subject identity URN.
    pub subject_urn: String,
    /// Provider kind, e.g. `entra`, `okta`, `ad`, `openidc`.
    pub provider: String,
    /// Provider-specific immutable subject/object identifier.
    pub provider_subject: String,
    /// Optional issuer / tenant / realm identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Human sign-in name, e.g. UPN or email-like principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_name: Option<String>,
    /// Optional contact email published by the IdP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional display name copied from the IdP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Unix seconds when the mapping was established.
    pub created_at: u64,
}

impl DomainDocument for SsoIdentityLinkDocument {
    const BODY_TYPE: &'static str = body_types::SSO_IDENTITY_LINK;
}

// ============================================================
// 8. SoftwareAssignment — app/package deployment manifest
// ============================================================

/// A software package assignment for managed devices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SoftwareAssignment {
    /// Package identifier (e.g. "com.example.editor").
    pub package_id: String,
    /// Package display name.
    pub display_name: String,
    /// Package version.
    pub version: String,
    /// Download URL or content hash.
    pub source: String,
    /// SHA-256 hash of the package binary.
    pub sha256: String,
    /// Install action.
    pub action: InstallAction,
    /// Target scope (same as policy).
    pub scope: PolicyScope,
    /// Whether to install silently.
    pub silent: bool,
    /// Pre/post install scripts (optional).
    pub pre_install_script: Option<String>,
    pub post_install_script: Option<String>,
    /// Platform-specific removal recipe for macOS. Because macOS does not
    /// have a universal package-removal primitive, admins supply an inline
    /// shell script that the macOS agent runs (via `/bin/zsh -lc`) when
    /// the directive `action` is `Uninstall`. Required on macOS for any
    /// `Uninstall` assignment; ignored by the Windows agent (which uses
    /// MSI product-code uninstall instead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_script: Option<String>,
    /// Required OS-vendor-rooted signer identity on the package blob, in
    /// addition to the SHA-256 hash. When set, the agent must verify the
    /// platform signature on the downloaded artifact and refuse the
    /// install if either the OS-vendor signature is invalid or the
    /// signer subject does not match this value. `None` preserves v1
    /// hash-only behaviour for legacy publishers; new publishers should
    /// always supply this field. Closes the schema half of Z-7
    /// ([docs/supply-chain-plan.md](../../docs/supply-chain-plan.md)
    /// Phase B.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_identity: Option<PublisherIdentity>,
    /// Per-assignment enforcement mode. Defaults to `Enforce` when absent
    /// so legacy tokens without this field continue to behave as before.
    /// Set to `Audit` to make the agent log what it *would* install/uninstall
    /// without performing any actual package operations.
    #[serde(default = "default_software_enforcement")]
    pub enforcement: Enforcement,
    /// When this content was really published, in Unix seconds. The node
    /// sets it: a renewal is signed again, with a new issue time, but keeps
    /// this value, so that it does not count as a newer policy than the ones
    /// published since. Absent in documents of DDS 1.8.4 and older; the
    /// issue time of the token counts then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<u64>,
}

fn default_software_enforcement() -> Enforcement {
    Enforcement::Enforce
}

/// Software install action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum InstallAction {
    Install,
    Uninstall,
    Update,
}

/// Required signer identity that an agent must observe on the
/// downloaded package blob, in addition to the SHA-256 check. This is
/// the schema-level surface of the supply-chain Phase B "two-signature
/// gate" (DDS document signature + OS-vendor signature on the blob).
/// The variant tells the agent which native verifier to use; the inner
/// fields tell it what signer to insist on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PublisherIdentity {
    /// Windows Authenticode. The Windows agent must call
    /// `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` on the
    /// staged file and compare the certificate subject string against
    /// `subject` (case-sensitive exact match against
    /// `CertGetNameString(CERT_NAME_SIMPLE_DISPLAY_TYPE)`).
    /// `root_thumbprint`, when set, additionally pins the chain root —
    /// the agent walks the chain and refuses the install if no
    /// certificate in the chain has the given SHA-1 thumbprint
    /// (40 lowercase hex chars).
    Authenticode {
        /// Authenticode signer subject as reported by
        /// `CertGetNameString(CERT_NAME_SIMPLE_DISPLAY_TYPE)`.
        subject: String,
        /// Optional SHA-1 thumbprint (40 lowercase hex chars) of a
        /// certificate that must appear in the trust chain.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_thumbprint: Option<String>,
    },
    /// macOS Developer ID. The macOS agent must call
    /// `pkgutil --check-signature` (or `codesign --verify` for app
    /// bundles) and compare the parsed Team ID against `team_id`
    /// (case-sensitive exact match — Apple Team IDs are 10
    /// uppercase alphanumerics).
    AppleDeveloperId {
        /// Apple Developer Team ID (10 alphanumerics, e.g.
        /// "ABCDE12345").
        team_id: String,
    },
}

/// Validation outcome for a [`PublisherIdentity`] value, surfaced as a
/// distinct error type so the trust-graph admission path can reject
/// malformed publisher metadata at ingest time without needing to
/// thread `Result<_, String>` through the document layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublisherIdentityError {
    /// Authenticode `subject` was empty.
    EmptyAuthenticodeSubject,
    /// Authenticode `root_thumbprint` was not a 40-char lowercase hex
    /// string.
    InvalidRootThumbprint,
    /// `team_id` was not exactly 10 uppercase alphanumerics.
    InvalidAppleTeamId,
}

impl core::fmt::Display for PublisherIdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EmptyAuthenticodeSubject => f.write_str("authenticode subject is empty"),
            Self::InvalidRootThumbprint => {
                f.write_str("authenticode root_thumbprint must be 40 lowercase hex chars")
            }
            Self::InvalidAppleTeamId => {
                f.write_str("apple team_id must be 10 uppercase alphanumerics")
            }
        }
    }
}

impl std::error::Error for PublisherIdentityError {}

impl PublisherIdentity {
    /// Validate the field-level invariants documented on each variant.
    /// Empty / wrong-shape values would silently match nothing on the
    /// agent and be observationally indistinguishable from "no
    /// publisher pinning" — fail closed at the schema layer instead.
    pub fn validate(&self) -> Result<(), PublisherIdentityError> {
        match self {
            Self::Authenticode {
                subject,
                root_thumbprint,
            } => {
                if subject.trim().is_empty() {
                    return Err(PublisherIdentityError::EmptyAuthenticodeSubject);
                }
                if let Some(tp) = root_thumbprint {
                    let ok = tp.len() == 40
                        && tp
                            .chars()
                            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
                    if !ok {
                        return Err(PublisherIdentityError::InvalidRootThumbprint);
                    }
                }
                Ok(())
            }
            Self::AppleDeveloperId { team_id } => {
                let ok = team_id.len() == 10
                    && team_id
                        .chars()
                        .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
                if !ok {
                    return Err(PublisherIdentityError::InvalidAppleTeamId);
                }
                Ok(())
            }
        }
    }
}

impl DomainDocument for SoftwareAssignment {
    const BODY_TYPE: &'static str = body_types::SOFTWARE_ASSIGNMENT;
}

// ============================================================
// 9. ServicePrincipalDocument — machine/service identity
// ============================================================

/// A service principal (machine identity) registration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServicePrincipalDocument {
    /// Service principal name (e.g. "HTTP/api.example.com").
    pub spn: String,
    /// Service display name.
    pub display_name: String,
    /// Service type (e.g. "web-server", "database", "api-gateway").
    pub service_type: String,
    /// Allowed authentication methods.
    #[serde(default)]
    pub auth_methods: Vec<String>,
    /// Service endpoint URLs.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Maximum session duration in seconds.
    pub max_session_secs: Option<u64>,
    /// Tags for policy targeting.
    #[serde(default)]
    pub tags: Vec<String>,
}

impl DomainDocument for ServicePrincipalDocument {
    const BODY_TYPE: &'static str = body_types::SERVICE_PRINCIPAL;
}

// ============================================================
// 10. SessionDocument — short-lived auth session
// ============================================================

/// A short-lived session token for < 1ms local validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionDocument {
    /// Session identifier.
    pub session_id: String,
    /// Subject identity URN.
    pub subject_urn: String,
    /// Device identity URN (if device-bound).
    pub device_urn: Option<String>,
    /// Granted purposes/roles.
    #[serde(default)]
    pub granted_purposes: Vec<String>,
    /// Authorized resources (empty = all per policy).
    #[serde(default)]
    pub authorized_resources: Vec<String>,
    /// Session start time (Unix seconds).
    pub session_start: u64,
    /// Session duration in seconds (typically 300-3600).
    pub duration_secs: u64,
    /// Whether MFA was verified.
    pub mfa_verified: bool,
    /// TLS channel binding hash (optional).
    pub tls_binding: Option<String>,
}

impl DomainDocument for SessionDocument {
    const BODY_TYPE: &'static str = body_types::SESSION;
}

// ============================================================
// 11. DdsSelfUpdateDocument — fleet DDS self-update manifest
// ============================================================

/// Release channel for a `DdsSelfUpdateDocument`. Agents only apply
/// updates whose channel matches their configured channel (or a more
/// stable one). `Canary` ⊆ `Beta` ⊆ `Stable` from a stability
/// guarantee standpoint; a `Stable` node does not apply `Beta` or
/// `Canary` documents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReleaseChannel {
    Stable,
    Beta,
    Canary,
}

/// Semantic version triple. Used instead of a bare `String` so that
/// the `min_supported_from` field can be compared without parsing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

/// Target platform for an [`UpdateArtifact`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Platform {
    WinX64,
    WinArm64,
    MacosX64,
    MacosArm64,
    LinuxX64,
    LinuxArm64,
}

/// Reference to the SLSA Level 3 provenance attestation (`.intoto.jsonl`)
/// for a release artifact. Lets a node or an operator verify the build
/// chain before applying the update.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceRef {
    /// URL of the `.intoto.jsonl` attestation file.
    pub attestation_url: String,
    /// Lowercase hex SHA-256 of the attestation file itself, so the
    /// node can verify the provenance document was not swapped in
    /// transit.
    pub attestation_sha256_hex: String,
}

/// Per-platform artifact descriptor inside a [`DdsSelfUpdateDocument`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateArtifact {
    /// Target platform.
    pub platform: Platform,
    /// Download URL (HTTPS only; agents must refuse non-HTTPS URLs).
    pub url: String,
    /// SHA-256 of the artifact binary, as 64 lowercase hex chars.
    pub sha256_hex: String,
    /// Required OS-vendor-rooted signer identity. Agents run the
    /// same two-signature gate as `SoftwareAssignment`: DDS document
    /// signature (already verified at trust-graph admission) **and**
    /// OS-vendor signature on the downloaded blob (supply-chain Phase
    /// B, closes Z-7 for fleet updates too).
    pub publisher_identity: PublisherIdentity,
}

/// Rollout policy for a [`DdsSelfUpdateDocument`]. Each node evaluates
/// the policy against its own `PeerId` to decide whether to apply
/// immediately, wait for the canary soak, or skip entirely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RolloutPolicy {
    /// Apply only if the node's installed version is in
    /// `allow_versions`. Useful for targeted hot-patches to a known
    /// broken version without touching the wider fleet.
    Pinned { allow_versions: Vec<SemVer> },
    /// Staged rollout: a `canary_pct`% cohort applies immediately;
    /// the rest wait until the canary has soaked for
    /// `promote_to_full_after_secs` seconds without a health
    /// regression. The cohort is chosen by hashing
    /// `PeerId || document_jti` mod 100, so it re-randomises on
    /// every update (no permanently-canary nodes).
    Staged {
        /// Fraction of the fleet that applies immediately (0–100).
        canary_pct: u8,
        /// Minimum age (seconds) the canary must run before the
        /// rest of the fleet is eligible.
        promote_to_full_after_secs: u64,
        /// When `true`, a liveness regression (node stop responding
        /// to `/healthz`) in the canary cohort halts the rollout for
        /// the non-canary fleet automatically.
        halt_on_health_regression: bool,
    },
    /// Emergency lever: all pending updates are halted. A subsequent
    /// `DdsSelfUpdateDocument` with a non-`Halt` policy re-enables
    /// normal rollout.
    Halt,
}

/// The outcome of evaluating a [`RolloutPolicy`] for a specific node.
/// Returned by [`RolloutPolicy::evaluate`].
#[derive(Debug, Clone, PartialEq)]
pub enum RolloutDecision {
    /// This node is in the canary cohort (or meets `Pinned` criteria);
    /// the apply path (Phase D.4) may proceed.
    ApplyNow,
    /// This node is outside the canary cohort; it should wait until the
    /// canary has soaked for `promote_to_full_after_secs` seconds.
    WaitForCanary {
        /// Seconds the canary must run before this node becomes eligible.
        promote_to_full_after_secs: u64,
    },
    /// The rollout policy is [`RolloutPolicy::Halt`]; do not apply.
    Halted,
    /// The `Pinned` policy lists specific versions but the node's
    /// installed version was not among them (or is unknown).
    Skipped,
    /// The node's installed version predates `min_supported_from`; a
    /// step-upgrade is required before this manifest can be applied.
    StepUpgradeRequired,
    /// **AUDIT-2026-06-11 C1** — the manifest's `version` is strictly older
    /// than the version already installed on this node. Applying it would be
    /// a downgrade (a replayed, genuinely-signed older manifest is the
    /// rollback-attack vector), so it is refused regardless of rollout policy.
    RollbackRefused,
}

impl RolloutPolicy {
    /// Evaluate whether this node should apply a self-update described by
    /// `jti`. `peer_id_bytes` is the node's stable identity (e.g. the
    /// multihash bytes of the libp2p `PeerId`). `installed_version` is the
    /// version currently running on this node, if known.
    ///
    /// The caller is responsible for also checking
    /// [`DdsSelfUpdateDocument::min_supported_from`] against
    /// `installed_version` *before* calling this method; the helper
    /// [`DdsSelfUpdateDocument::evaluate`] does both checks in one call.
    pub fn evaluate(
        &self,
        peer_id_bytes: &[u8],
        jti: &str,
        installed_version: Option<&SemVer>,
    ) -> RolloutDecision {
        match self {
            RolloutPolicy::Halt => RolloutDecision::Halted,
            RolloutPolicy::Pinned { allow_versions } => match installed_version {
                Some(v) if allow_versions.contains(v) => RolloutDecision::ApplyNow,
                _ => RolloutDecision::Skipped,
            },
            RolloutPolicy::Staged {
                canary_pct,
                promote_to_full_after_secs,
                ..
            } => {
                if is_in_canary_cohort(peer_id_bytes, jti, *canary_pct) {
                    RolloutDecision::ApplyNow
                } else {
                    RolloutDecision::WaitForCanary {
                        promote_to_full_after_secs: *promote_to_full_after_secs,
                    }
                }
            }
        }
    }
}

/// Determines whether a node falls in the canary cohort for a given update.
///
/// Computes `SHA-256(peer_id_bytes || jti) mod 100` and returns `true` when
/// the result is strictly less than `canary_pct`. The cohort re-randomises on
/// every new JTI, so no node is permanently in the canary.
fn is_in_canary_cohort(peer_id_bytes: &[u8], jti: &str, canary_pct: u8) -> bool {
    if canary_pct == 0 {
        return false;
    }
    // AUDIT-2026-06-11 #32: `canary_pct` is documented 0–100. Treat
    // exactly 100 as fleet-wide, but values 101–255 as out-of-range and
    // fail CLOSED (not in cohort) rather than silently 100%. The primary
    // defence is rejecting such manifests at decode in
    // `DdsSelfUpdateDocument::validate` / `from_cbor`; this clamp is the
    // belt-and-braces for any path that constructs a policy in-process.
    if canary_pct > 100 {
        return false;
    }
    if canary_pct == 100 {
        return true;
    }
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(peer_id_bytes);
    h.update(jti.as_bytes());
    let digest = h.finalize();
    let value = u64::from_le_bytes(digest[..8].try_into().unwrap()) % 100;
    value < u64::from(canary_pct)
}

impl DdsSelfUpdateDocument {
    /// Evaluate the full rollout decision for this node, checking both the
    /// `min_supported_from` version floor and the [`RolloutPolicy`].
    ///
    /// Returns [`RolloutDecision::StepUpgradeRequired`] when `installed_version`
    /// is known and older than `min_supported_from`, taking precedence over
    /// the policy check.
    pub fn evaluate(
        &self,
        peer_id_bytes: &[u8],
        jti: &str,
        installed_version: Option<&SemVer>,
    ) -> RolloutDecision {
        // AUDIT-2026-06-11 C1 — anti-rollback gate. Refuse any manifest whose
        // `version` is strictly older than the locally-observed installed
        // version, regardless of rollout policy or the publisher-asserted
        // `min_supported_from` floor (which an attacker-replayed old manifest
        // sets to `None`/low). Without this, a single admitted peer replays the
        // K genuinely-signed publisher tokens for an older, known-vulnerable
        // release and forces a fleet-wide signed downgrade — the installer runs
        // as LocalSystem/root. `installed_version` is read locally from the
        // running binary, so the manifest cannot spoof it. Equal versions are
        // permitted (a no-op re-install / repair, not a downgrade).
        if let Some(installed) = installed_version
            && self.version < *installed
        {
            return RolloutDecision::RollbackRefused;
        }
        if let (Some(floor), Some(installed)) = (&self.min_supported_from, installed_version)
            && installed < floor
        {
            return RolloutDecision::StepUpgradeRequired;
        }
        self.rollout.evaluate(peer_id_bytes, jti, installed_version)
    }
}

/// Fleet-wide DDS self-update manifest. Published by admins holding the
/// `dds:dds-self-update-publisher` capability (see
/// `dds_core::token::purpose::SELF_UPDATE_PUBLISHER`). Trust-graph
/// admission requires **K-of-M** admin signatures where
/// `K = max(2, ceil(M / 2))` and M is the number of admins in the
/// graph at admission time — supply-chain Phase D.2.
///
/// Intentionally separate from `SoftwareAssignment`: the capability
/// gate, staging behaviour, and multi-sig trust model are different.
/// A compromised `dds:software-publisher` key cannot produce a valid
/// `DdsSelfUpdateDocument`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DdsSelfUpdateDocument {
    /// Release channel. Agents only apply updates on their configured
    /// channel or a more stable one.
    pub channel: ReleaseChannel,
    /// Version being distributed.
    pub version: SemVer,
    /// Per-platform artifact descriptors. An agent skips platforms it
    /// does not recognise; a node whose platform has no entry logs
    /// "no artifact for this platform" and takes no action.
    pub artifacts: Vec<UpdateArtifact>,
    /// Minimum installed version from which this update may be applied.
    /// A node whose installed version is older than `min_supported_from`
    /// must step-upgrade rather than skip versions. `None` means no
    /// minimum (applies from any prior version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_supported_from: Option<SemVer>,
    /// Rollout policy.
    pub rollout: RolloutPolicy,
    /// SLSA Level 3 provenance attestation reference, carried in the manifest
    /// for out-of-band / operator verification.
    ///
    /// **AUDIT-2026-06-11 #10:** apply-time provenance *enforcement* is NOT yet
    /// implemented — `dds-node`'s `apply_update` does not fetch or verify this
    /// reference, and there is no `verify_provenance` config flag (the previous
    /// docstring claimed one, which did not exist). The integrity anchors that
    /// ARE enforced today are the manifest's K-of-M publisher quorum, the
    /// per-artifact SHA-256, and the OS-vendor code signature (Authenticode /
    /// Apple Developer ID). Wiring `provenance` into the apply path (fetch the
    /// `.intoto.jsonl`, verify the Sigstore/Rekor bundle and the builder
    /// identity, bind it to the artifact digest) behind a real config flag is
    /// tracked as follow-up work; until then this field is advisory only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ProvenanceRef>,
}

impl DdsSelfUpdateDocument {
    /// AUDIT-2026-06-11 #32: validate field-level invariants on the
    /// manifest. Rejects a `Staged` rollout whose `canary_pct` is outside
    /// the documented 0–100 range. Without this, `canary_pct` values
    /// 101–255 were silently treated as 100% (instant fleet-wide apply) by
    /// `is_in_canary_cohort`, so a malformed (or maliciously crafted)
    /// manifest could skip the staged-canary soak entirely. Fail closed at
    /// the schema layer instead.
    pub fn validate(&self) -> Result<(), crate::DomainError> {
        if let RolloutPolicy::Staged { canary_pct, .. } = &self.rollout
            && *canary_pct > 100
        {
            return Err(crate::DomainError::Deserialize(format!(
                "DdsSelfUpdateDocument: Staged canary_pct must be 0..=100, got {canary_pct}"
            )));
        }
        Ok(())
    }
}

impl DomainDocument for DdsSelfUpdateDocument {
    const BODY_TYPE: &'static str = body_types::DDS_SELF_UPDATE;

    /// AUDIT-2026-06-11 #32: reject out-of-range `canary_pct` at the
    /// decode/ingest boundary. `extract` calls `from_cbor`, so every
    /// ingest path (gossip / sync) that turns a token body into a
    /// `DdsSelfUpdateDocument` now refuses an out-of-range manifest with a
    /// parse error rather than silently treating it as 100%.
    fn from_cbor(bytes: &[u8]) -> Result<Self, crate::DomainError> {
        let doc: Self = dds_core::cbor_bounded::from_reader(bytes)
            .map_err(|e| crate::DomainError::Deserialize(e.to_string()))?;
        doc.validate()?;
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DomainDocument;
    use dds_core::token::TokenPayload;
    use serde_json::json;

    fn empty_payload() -> TokenPayload {
        TokenPayload {
            iss: "urn:vouchsafe:test.abc".into(),
            iss_key: dds_core::crypto::PublicKeyBundle {
                scheme: dds_core::crypto::SchemeId::Ed25519,
                bytes: vec![0u8; 32],
            },
            jti: "test-jti".into(),
            sub: "urn:vouchsafe:test.abc".into(),
            kind: dds_core::token::TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1,
            exp: Some(2),
            body_type: None,
            body_cbor: None,
        }
    }

    #[test]
    fn macos_policy_embed_extract_round_trip() {
        let doc = MacOsPolicyDocument {
            published_at: None,
            policy_id: "security/screensaver".into(),
            display_name: "Screensaver".into(),
            version: 7,
            scope: PolicyScope {
                device_tags: vec!["mac-laptop".into()],
                org_units: vec!["engineering".into()],
                identity_urns: vec![],
            },
            settings: vec![],
            enforcement: Enforcement::Audit,
            macos: Some(MacOsSettings {
                preferences: vec![PreferenceDirective {
                    domain: "com.apple.screensaver".into(),
                    key: "idleTime".into(),
                    value: Some(json!(600)),
                    scope: PreferenceScope::System,
                    action: PreferenceAction::Set,
                }],
                launchd: vec![LaunchdDirective {
                    label: "com.dds.policyagent".into(),
                    plist_path: "/Library/LaunchDaemons/com.dds.policyagent.plist".into(),
                    enabled: Some(true),
                    action: LaunchdAction::Configure,
                }],
                ..Default::default()
            }),
        };

        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();

        let extracted = MacOsPolicyDocument::extract(&payload).unwrap().unwrap();
        assert_eq!(extracted, doc);
    }

    #[test]
    fn macos_policy_extract_returns_none_for_other_body_type() {
        let doc = WindowsPolicyDocument {
            published_at: None,
            policy_id: "win".into(),
            display_name: "Windows".into(),
            version: 1,
            scope: PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
            settings: vec![],
            enforcement: Enforcement::Enforce,
            windows: None,
        };
        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();
        assert!(MacOsPolicyDocument::extract(&payload).unwrap().is_none());
    }

    #[test]
    fn macos_account_binding_embed_extract_round_trip() {
        let doc = MacAccountBindingDocument {
            binding_id: "bind-mac-alice".into(),
            subject_urn: "urn:vouchsafe:alice.abc".into(),
            device_urn: "urn:vouchsafe:macbook.def".into(),
            local_short_name: "alice".into(),
            local_display_name: Some("Alice Example".into()),
            join_state: MacJoinState::PlatformSsoManaged,
            authority: MacAccountAuthority::PlatformSso,
            admin_groups: vec!["admin".into()],
            sso_link_id: Some("sso-alice".into()),
            created_at: 1_712_956_800,
        };

        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();

        let extracted = MacAccountBindingDocument::extract(&payload)
            .unwrap()
            .unwrap();
        assert_eq!(extracted, doc);
    }

    #[test]
    fn macos_account_binding_extract_returns_none_for_other_body_type() {
        let doc = SessionDocument {
            session_id: "sess-1".into(),
            subject_urn: "urn:vouchsafe:alice.abc".into(),
            device_urn: Some("urn:vouchsafe:macbook.def".into()),
            granted_purposes: vec![],
            authorized_resources: vec![],
            session_start: 1,
            duration_secs: 300,
            mfa_verified: true,
            tls_binding: None,
        };
        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();
        assert!(
            MacAccountBindingDocument::extract(&payload)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn sso_identity_link_embed_extract_round_trip() {
        let doc = SsoIdentityLinkDocument {
            link_id: "sso-alice".into(),
            subject_urn: "urn:vouchsafe:alice.abc".into(),
            provider: "entra".into(),
            provider_subject: "00000000-1111-2222-3333-444444444444".into(),
            issuer: Some("contoso.onmicrosoft.com".into()),
            principal_name: Some("alice@contoso.com".into()),
            email: Some("alice@contoso.com".into()),
            display_name: Some("Alice Example".into()),
            created_at: 1_712_956_800,
        };

        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();

        let extracted = SsoIdentityLinkDocument::extract(&payload).unwrap().unwrap();
        assert_eq!(extracted, doc);
    }

    #[test]
    fn software_assignment_round_trip_with_uninstall_script() {
        let doc = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.app".into(),
            display_name: "Example App".into(),
            version: "2.0".into(),
            source: "https://example.com/app-2.0.pkg".into(),
            sha256: "abc123".into(),
            action: InstallAction::Uninstall,
            scope: PolicyScope {
                device_tags: vec!["mac".into()],
                org_units: vec![],
                identity_urns: vec![],
            },
            silent: true,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: Some("rm -rf /Applications/Example.app".into()),
            publisher_identity: None,
            enforcement: Enforcement::Enforce,
        };

        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();

        let extracted = SoftwareAssignment::extract(&payload).unwrap().unwrap();
        assert_eq!(extracted, doc);
    }

    #[test]
    fn software_assignment_uninstall_script_absent_on_legacy_wire() {
        // A SoftwareAssignment serialised without uninstall_script (legacy
        // publishers) must deserialise with uninstall_script = None so
        // the field is backward-compatible.
        let doc_no_script = SoftwareAssignment {
            published_at: None,
            package_id: "com.example.legacy".into(),
            display_name: "Legacy App".into(),
            version: "1.0".into(),
            source: "https://example.com/app-1.0.pkg".into(),
            sha256: "def456".into(),
            action: InstallAction::Install,
            scope: PolicyScope {
                device_tags: vec![],
                org_units: vec![],
                identity_urns: vec![],
            },
            silent: false,
            pre_install_script: None,
            post_install_script: None,
            uninstall_script: None,
            publisher_identity: None,
            enforcement: Enforcement::Enforce,
        };

        let mut payload = empty_payload();
        doc_no_script.embed(&mut payload).unwrap();

        let extracted = SoftwareAssignment::extract(&payload).unwrap().unwrap();
        assert_eq!(extracted.uninstall_script, None);
    }

    #[test]
    fn sso_identity_link_extract_returns_none_for_other_body_type() {
        let doc = DeviceJoinDocument {
            device_id: "mac-001".into(),
            hostname: "mbp-001".into(),
            os: "macOS".into(),
            os_version: "15.4".into(),
            tpm_ek_hash: None,
            org_unit: Some("engineering".into()),
            tags: vec!["mac".into()],
        };
        let mut payload = empty_payload();
        doc.embed(&mut payload).unwrap();
        assert!(
            SsoIdentityLinkDocument::extract(&payload)
                .unwrap()
                .is_none()
        );
    }

    // ---- Phase D.3: RolloutPolicy::evaluate + is_in_canary_cohort ----

    #[test]
    fn rollout_halt_always_halts() {
        assert_eq!(
            RolloutPolicy::Halt.evaluate(b"peer1", "jti-1", None),
            RolloutDecision::Halted
        );
    }

    #[test]
    fn rollout_pinned_matches_installed_version() {
        let v1 = SemVer {
            major: 1,
            minor: 0,
            patch: 0,
        };
        let v2 = SemVer {
            major: 2,
            minor: 0,
            patch: 0,
        };
        let policy = RolloutPolicy::Pinned {
            allow_versions: vec![v1.clone()],
        };
        assert_eq!(
            policy.evaluate(b"peer1", "jti-1", Some(&v1)),
            RolloutDecision::ApplyNow
        );
        assert_eq!(
            policy.evaluate(b"peer1", "jti-1", Some(&v2)),
            RolloutDecision::Skipped
        );
        assert_eq!(
            policy.evaluate(b"peer1", "jti-1", None),
            RolloutDecision::Skipped
        );
    }

    #[test]
    fn rollout_staged_canary_pct_zero_never_applies() {
        let policy = RolloutPolicy::Staged {
            canary_pct: 0,
            promote_to_full_after_secs: 3600,
            halt_on_health_regression: false,
        };
        // With canary_pct=0 no node is ever in the cohort.
        assert!(matches!(
            policy.evaluate(b"peer1", "jti-1", None),
            RolloutDecision::WaitForCanary { .. }
        ));
    }

    #[test]
    fn rollout_staged_canary_pct_100_always_applies() {
        let policy = RolloutPolicy::Staged {
            canary_pct: 100,
            promote_to_full_after_secs: 3600,
            halt_on_health_regression: false,
        };
        assert_eq!(
            policy.evaluate(b"peer1", "jti-1", None),
            RolloutDecision::ApplyNow
        );
    }

    /// **AUDIT-2026-06-11 #32**: an out-of-range `canary_pct` (101–255)
    /// must NOT silently behave as 100% (instant fleet-wide apply). The
    /// cohort function fails closed (treats the node as not-in-cohort), so
    /// in-process evaluation waits rather than applying everywhere.
    #[test]
    fn rollout_staged_canary_pct_over_100_fails_closed() {
        let policy = RolloutPolicy::Staged {
            canary_pct: 101,
            promote_to_full_after_secs: 3600,
            halt_on_health_regression: false,
        };
        assert!(
            matches!(
                policy.evaluate(b"peer1", "jti-1", None),
                RolloutDecision::WaitForCanary { .. }
            ),
            "canary_pct > 100 must not be treated as 100%"
        );
    }

    fn doc_with_canary(canary_pct: u8) -> DdsSelfUpdateDocument {
        DdsSelfUpdateDocument {
            channel: ReleaseChannel::Stable,
            version: SemVer {
                major: 1,
                minor: 0,
                patch: 0,
            },
            artifacts: vec![],
            min_supported_from: None,
            rollout: RolloutPolicy::Staged {
                canary_pct,
                promote_to_full_after_secs: 3600,
                halt_on_health_regression: false,
            },
            provenance: None,
        }
    }

    /// **AUDIT-2026-06-11 #32**: `validate()` rejects an out-of-range
    /// `canary_pct` and accepts in-range values.
    #[test]
    fn dds_self_update_validate_rejects_out_of_range_canary() {
        assert!(doc_with_canary(100).validate().is_ok());
        assert!(doc_with_canary(0).validate().is_ok());
        assert!(doc_with_canary(50).validate().is_ok());
        assert!(doc_with_canary(101).validate().is_err());
        assert!(doc_with_canary(255).validate().is_err());
    }

    /// **AUDIT-2026-06-11 #32**: the decode boundary (`from_cbor`, used by
    /// `extract`) refuses an out-of-range manifest with a parse error
    /// rather than silently accepting it. We hand-encode the CBOR with the
    /// default serializer (which does not validate) and confirm
    /// `from_cbor` rejects it while accepting an in-range manifest.
    #[test]
    fn dds_self_update_from_cbor_rejects_out_of_range_canary() {
        // `to_cbor` is the default trait method (no validation), so it
        // serializes the bad doc fine; `from_cbor` must reject it.
        let bad_bytes = doc_with_canary(200).to_cbor().expect("serialize");
        assert!(
            DdsSelfUpdateDocument::from_cbor(&bad_bytes).is_err(),
            "from_cbor must reject canary_pct > 100"
        );
        let good_bytes = doc_with_canary(25).to_cbor().expect("serialize");
        assert!(DdsSelfUpdateDocument::from_cbor(&good_bytes).is_ok());
    }

    #[test]
    fn rollout_staged_cohort_is_deterministic() {
        let policy = RolloutPolicy::Staged {
            canary_pct: 50,
            promote_to_full_after_secs: 7200,
            halt_on_health_regression: true,
        };
        let d1 = policy.evaluate(b"fixed-peer", "fixed-jti", None);
        let d2 = policy.evaluate(b"fixed-peer", "fixed-jti", None);
        assert_eq!(d1, d2, "cohort selection must be deterministic");
    }

    #[test]
    fn rollout_staged_cohort_rerandomises_on_new_jti() {
        // With 50% canary, we should see both outcomes across different JTIs
        // for the same peer. Try 20 JTIs; statistically the chance of all being
        // the same outcome is 2 * (0.5^20) < 0.000002.
        let policy = RolloutPolicy::Staged {
            canary_pct: 50,
            promote_to_full_after_secs: 3600,
            halt_on_health_regression: false,
        };
        let decisions: Vec<_> = (0..20)
            .map(|i| policy.evaluate(b"stable-peer", &format!("jti-{i}"), None))
            .collect();
        let has_apply = decisions.contains(&RolloutDecision::ApplyNow);
        let has_wait = decisions
            .iter()
            .any(|d| matches!(d, RolloutDecision::WaitForCanary { .. }));
        assert!(
            has_apply && has_wait,
            "cohort should vary across JTIs with 50% canary_pct"
        );
    }

    #[test]
    fn rollout_staged_wait_carries_soak_duration() {
        let policy = RolloutPolicy::Staged {
            canary_pct: 0,
            promote_to_full_after_secs: 7200,
            halt_on_health_regression: false,
        };
        match policy.evaluate(b"peer1", "jti-1", None) {
            RolloutDecision::WaitForCanary {
                promote_to_full_after_secs,
            } => {
                assert_eq!(promote_to_full_after_secs, 7200);
            }
            other => panic!("expected WaitForCanary, got {other:?}"),
        }
    }

    #[test]
    fn dds_self_update_evaluate_step_upgrade_required() {
        let v100 = SemVer {
            major: 1,
            minor: 0,
            patch: 0,
        };
        let v200 = SemVer {
            major: 2,
            minor: 0,
            patch: 0,
        };
        let doc = DdsSelfUpdateDocument {
            channel: ReleaseChannel::Stable,
            version: v200.clone(),
            artifacts: vec![],
            min_supported_from: Some(v200.clone()),
            rollout: RolloutPolicy::Staged {
                canary_pct: 100,
                promote_to_full_after_secs: 0,
                halt_on_health_regression: false,
            },
            provenance: None,
        };
        // installed v1.0.0 < floor v2.0.0 → step-upgrade required even though
        // canary_pct is 100 (would otherwise be ApplyNow).
        assert_eq!(
            doc.evaluate(b"peer1", "jti-1", Some(&v100)),
            RolloutDecision::StepUpgradeRequired
        );
        // installed v2.0.0 == floor → proceed to policy evaluation.
        assert_eq!(
            doc.evaluate(b"peer1", "jti-1", Some(&v200)),
            RolloutDecision::ApplyNow
        );
    }

    /// AUDIT-2026-06-11 C1 — a manifest whose version is strictly older than
    /// the installed version is refused as a rollback, regardless of rollout
    /// policy or `min_supported_from`. Equal versions remain applicable.
    #[test]
    fn dds_self_update_evaluate_refuses_rollback() {
        let v1 = SemVer {
            major: 1,
            minor: 0,
            patch: 0,
        };
        let v2 = SemVer {
            major: 2,
            minor: 0,
            patch: 0,
        };
        // Manifest for the OLDER v1.0.0; node is already on v2.0.0.
        let doc = DdsSelfUpdateDocument {
            channel: ReleaseChannel::Stable,
            version: v1.clone(),
            artifacts: vec![],
            // A replayed/forged old manifest typically has no floor; even with
            // a high floor the rollback gate must win.
            min_supported_from: None,
            rollout: RolloutPolicy::Staged {
                canary_pct: 100,
                promote_to_full_after_secs: 0,
                halt_on_health_regression: false,
            },
            provenance: None,
        };
        // Installed v2.0.0 > manifest v1.0.0 → refuse the downgrade even though
        // canary_pct=100 would otherwise be ApplyNow.
        assert_eq!(
            doc.evaluate(b"peer1", "jti-1", Some(&v2)),
            RolloutDecision::RollbackRefused
        );
        // Same version is a no-op re-install, not a downgrade → allowed.
        assert_eq!(
            doc.evaluate(b"peer1", "jti-1", Some(&v1)),
            RolloutDecision::ApplyNow
        );
        // Unknown installed version → cannot gate; fall through to policy.
        assert_eq!(
            doc.evaluate(b"peer1", "jti-1", None),
            RolloutDecision::ApplyNow
        );
    }

    #[test]
    fn user_auth_attestation_must_be_self_issued() {
        use dds_core::crypto::{PublicKeyBundle, SchemeId};
        use dds_core::token::{TokenKind, TokenPayload};
        let mut payload = TokenPayload {
            iss: "urn:vouchsafe:alice".into(),
            iss_key: PublicKeyBundle {
                scheme: SchemeId::Ed25519,
                bytes: vec![0u8; 32],
            },
            jti: "attest-1".into(),
            sub: "urn:vouchsafe:alice".into(),
            kind: TokenKind::Attest,
            purpose: None,
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1,
            exp: None,
            body_type: Some(body_types::USER_AUTH_ATTESTATION.to_string()),
            body_cbor: None,
        };
        assert!(user_auth_attestation_is_self_issued(&payload));
        payload.sub = "urn:vouchsafe:victim".into();
        assert!(
            !user_auth_attestation_is_self_issued(&payload),
            "iss != sub on a user-auth attestation is a forged credential mapping"
        );
        // Other body types and token kinds are not subject to the rule.
        payload.body_type = Some(body_types::WINDOWS_POLICY.to_string());
        assert!(user_auth_attestation_is_self_issued(&payload));
        payload.body_type = Some(body_types::USER_AUTH_ATTESTATION.to_string());
        payload.kind = TokenKind::Vouch;
        assert!(user_auth_attestation_is_self_issued(&payload));
    }
}
