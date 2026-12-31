//! Publishing policies and software assignments through the local API.
//!
//! The file a person publishes is checked here, before anything is signed:
//! once a token is gossiped it cannot be taken back, only superseded. The
//! checks are deliberately not on the document types, which must keep
//! accepting whatever a newer peer sends.

use axum::{Json, extract::State, http::StatusCode};
use dds_core::identity::VouchsafeId;
use dds_core::token::Token;
use dds_domain::{
    Enforcement, LinuxPolicyDocument, MacOsPolicyDocument, PolicyScope, RegistryHive,
    SoftwareAssignment, WindowsPolicyDocument,
};
use dds_store::traits::{
    AuditStore, ChallengeStore, CredentialStateStore, RevocationStore, TokenStore,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

use super::error::{ApiJson, ApiQuery, HttpError};
use super::{AppState, PublishSender, strict_json};
use crate::service::{
    CurrentPolicy, EnrolledDevice, LocalService, PolicyPlatform, PublisherStatus, RefusalCode,
    ServiceError, did_you_mean, names_linux, now_epoch, utc_date,
};

/// How long the network task gets to apply and announce a document.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

/// Most hostnames listed in a publish response.
const MAX_LISTED_HOSTNAMES: usize = 20;

/// Most refused entries named in one warning.
const MAX_LISTED_PLACES: usize = 5;

/// What the agents let a policy change. They decide; this is a copy, so
/// that the person who publishes hears about it (`RegistryEnforcer.cs`,
/// `FileEnforcer.cs`).
pub(super) const REGISTRY_KEYS: [&str; 3] = [
    r"SOFTWARE\Policies\",
    r"SOFTWARE\DDS\",
    r"SYSTEM\CurrentControlSet\Services\",
];
pub(super) const LINUX_FILES: [&str; 5] = [
    "/etc/dds/",
    "/etc/ssh/sshd_config.d/",
    "/etc/sysctl.d/",
    "/etc/systemd/system/",
    "/usr/local/lib/dds/",
];

/// `POST /v1/policy/publish` request. `document` is the platform policy
/// document as JSON (e.g. a `WindowsPolicyDocument`), authored by the
/// Users & Policy console. The node signs it with its own identity and
/// gossips it so peers replicate — no pre-signed token or publisher key
/// is required from the caller.
#[derive(Debug, Deserialize)]
pub struct PolicyPublishRequestJson {
    /// `"windows" | "macos" | "linux" | "software"`.
    pub platform: String,
    /// The policy document JSON; for `software` a `SoftwareAssignment`.
    pub document: Value,
    /// Publish as the version after the current one (1 for a new policy),
    /// whatever version the document names. Not for software, whose
    /// version belongs to the vendor.
    #[serde(default)]
    pub auto_version: bool,
}

/// `POST /v1/policy/publish` response.
#[derive(Debug, Serialize)]
pub struct PolicyPublishResponseJson {
    /// `policy_id` of the published document (`package_id` for software).
    pub policy_id: String,
    /// JTI of the signed policy attestation token.
    pub jti: String,
    /// The issuing node URN (policy provenance).
    pub issuer_urn: String,
    /// Tokens applied + gossiped: `1` normally, or `3` when the node
    /// bootstrapped its own publisher capability inline (self-attest +
    /// self-vouch + policy) on a trusted-root node's first publish. `0`
    /// when nothing had to be published.
    pub tokens_published: usize,
    /// True when this publish also bootstrapped the publisher capability.
    pub bootstrapped_capability: bool,
    /// The version that is live now: a number, or text for software.
    pub version: Value,
    /// The version that was live before; null for a new policy.
    pub previous_version: Option<Value>,
    /// `"published"`, or `"unchanged"` when exactly this was live already.
    pub outcome: &'static str,
    /// Enrolled machines the scope reaches today.
    pub matching_devices: usize,
    /// Their hostnames, at most [`MAX_LISTED_HOSTNAMES`].
    pub matching_hostnames: Vec<String>,
    /// Sentences for the person who published.
    pub warnings: Vec<String>,
}

/// `GET /v1/policy/publisher-status` and `POST /v1/policy/publisher-init`
/// query.
#[derive(Debug, Deserialize)]
pub struct PublisherStatusQuery {
    /// `"windows"` (default) | `"macos"` | `"linux"` | `"software"`.
    #[serde(default)]
    pub platform: Option<String>,
}

/// `GET /v1/policy/current` query.
#[derive(Debug, Deserialize)]
pub struct CurrentPolicyQuery {
    pub platform: String,
    /// The `package_id` for `software`.
    pub policy_id: String,
}

/// `GET /v1/policy/current` response. Everything after `policy_id` is
/// present only when `found`.
#[derive(Debug, Serialize)]
pub struct CurrentPolicyResponse {
    pub found: bool,
    pub platform: &'static str,
    pub policy_id: String,
    #[serde(flatten)]
    pub policy: Option<CurrentPolicyDetails>,
}

#[derive(Debug, Serialize)]
pub struct CurrentPolicyDetails {
    pub version: Value,
    pub enforcement: Enforcement,
    pub issuer_urn: String,
    /// Unix seconds; a renewal does not change it.
    pub published_at: u64,
    /// As its author wrote it, so it can be edited and published again.
    pub document: Value,
}

/// `POST /v1/policy/publisher-init` response.
#[derive(Debug, Serialize)]
pub struct PublisherInitResponseJson {
    /// The node's own URN (the subject an admin must vouch).
    pub node_urn: String,
    /// JTI of the published self-attestation (empty when already authorized).
    pub attestation_jti: String,
    /// The one-time admin command that finishes authorization.
    pub grant_command: String,
    /// True when the node can already publish (no init was needed).
    pub already_authorized: bool,
}

fn parse_platform(name: &str) -> Result<PolicyPlatform, HttpError> {
    PolicyPlatform::parse(name).ok_or_else(|| {
        HttpError::bad_request(format!(
            "DDS does not know the platform '{name}'. Use windows, macos, linux or software."
        ))
    })
}

/// A document of any kind the API can publish.
#[derive(Debug, Clone, PartialEq)]
enum Document {
    Windows(WindowsPolicyDocument),
    MacOs(MacOsPolicyDocument),
    Linux(LinuxPolicyDocument),
    Software(SoftwareAssignment),
}

macro_rules! each {
    ($document:expr, $d:ident => $result:expr) => {
        match $document {
            Document::Windows($d) => $result,
            Document::MacOs($d) => $result,
            Document::Linux($d) => $result,
            Document::Software($d) => $result,
        }
    };
}

impl Document {
    fn read(
        platform: PolicyPlatform,
        value: &Value,
    ) -> Result<(Self, Vec<strict_json::UnknownKey>), strict_json::Unreadable> {
        Ok(match platform {
            PolicyPlatform::Windows => {
                let (d, unknown) = strict_json::from_value(value)?;
                (Document::Windows(d), unknown)
            }
            PolicyPlatform::MacOs => {
                let (d, unknown) = strict_json::from_value(value)?;
                (Document::MacOs(d), unknown)
            }
            PolicyPlatform::Linux => {
                let (d, unknown) = strict_json::from_value(value)?;
                (Document::Linux(d), unknown)
            }
            PolicyPlatform::Software => {
                let (d, unknown) = strict_json::from_value(value)?;
                (Document::Software(d), unknown)
            }
        })
    }

    fn id(&self) -> &str {
        match self {
            Document::Windows(d) => &d.policy_id,
            Document::MacOs(d) => &d.policy_id,
            Document::Linux(d) => &d.policy_id,
            Document::Software(d) => &d.package_id,
        }
    }

    fn version(&self) -> Value {
        match self {
            Document::Windows(d) => d.version.into(),
            Document::MacOs(d) => d.version.into(),
            Document::Linux(d) => d.version.into(),
            Document::Software(d) => d.version.as_str().into(),
        }
    }

    fn set_version(&mut self, version: u64) {
        match self {
            Document::Windows(d) => d.version = version,
            Document::MacOs(d) => d.version = version,
            Document::Linux(d) => d.version = version,
            Document::Software(_) => {}
        }
    }

    fn scope(&self) -> &PolicyScope {
        each!(self, d => &d.scope)
    }

    fn enforcement(&self) -> &Enforcement {
        each!(self, d => &d.enforcement)
    }

    fn to_json(&self) -> Result<Value, HttpError> {
        each!(self, d => serde_json::to_value(d))
            .map_err(|e| HttpError::internal(format!("policy to JSON: {e}")))
    }

    /// Neither a section for its platform nor a free-form setting.
    fn says_nothing(&self) -> bool {
        match self {
            Document::Windows(d) => d.windows.is_none() && d.settings.is_empty(),
            Document::MacOs(d) => d.macos.is_none() && d.settings.is_empty(),
            Document::Linux(d) => d.linux.is_none() && d.settings.is_empty(),
            Document::Software(_) => false,
        }
    }

    /// `(place, URN)` of every person an account is reserved for.
    fn claims(&self) -> Vec<(String, &str)> {
        let place = |section: &str, i: usize| format!("{section}[{i}].claim_subject_urn");
        match self {
            Document::Windows(d) => d
                .windows
                .iter()
                .flat_map(|w| w.local_accounts.iter().enumerate())
                .filter_map(|(i, a)| {
                    let urn = a.claim_subject_urn.as_deref()?;
                    Some((place("windows.local_accounts", i), urn))
                })
                .collect(),
            Document::Linux(d) => d
                .linux
                .iter()
                .flat_map(|l| l.local_users.iter().enumerate())
                .filter_map(|(i, u)| {
                    let urn = u.claim_subject_urn.as_deref()?;
                    Some((place("linux.local_users", i), urn))
                })
                .collect(),
            Document::MacOs(_) | Document::Software(_) => Vec::new(),
        }
    }

    /// What the agents will refuse, as one sentence for the publisher.
    fn refused_by_agents(&self) -> Option<String> {
        let (who, refused, rule) = match self {
            Document::Windows(d) => {
                let entries = d.windows.iter().flat_map(|w| w.registry.iter().enumerate());
                let refused: Vec<String> = entries
                    .filter(|(_, r)| {
                        r.hive != RegistryHive::LocalMachine || !is_managed_registry_key(&r.key)
                    })
                    .map(|(i, r)| format!("windows.registry[{i}] ({:?}\\{})", r.hive, r.key))
                    .collect();
                let rule = format!(
                    "DDS changes only registry keys in the hive LocalMachine below {}",
                    REGISTRY_KEYS.join(", ")
                );
                ("Windows", refused, rule)
            }
            Document::Linux(d) => {
                let entries = d.linux.iter().flat_map(|l| l.files.iter().enumerate());
                let refused: Vec<String> = entries
                    .filter(|(_, f)| !is_managed_linux_path(&f.path))
                    .map(|(i, f)| format!("linux.files[{i}] ({})", f.path))
                    .collect();
                let rule = format!(
                    "DDS manages only files below {}, and the path may not contain '..' or end \
                     with '/'",
                    LINUX_FILES.join(", ")
                );
                ("Linux", refused, rule)
            }
            Document::MacOs(_) | Document::Software(_) => return None,
        };
        if refused.is_empty() {
            return None;
        }
        let mut list = refused[..refused.len().min(MAX_LISTED_PLACES)].join(", ");
        if refused.len() > MAX_LISTED_PLACES {
            list += &format!(" and {} more", refused.len() - MAX_LISTED_PLACES);
        }
        Some(format!(
            "{who} machines will refuse {list}: {rule}. Correct it and publish a new version."
        ))
    }

    fn set_published_at(&mut self, at: u64) {
        each!(self, d => d.published_at = Some(at))
    }

    fn sign<S>(&self, svc: &LocalService<S>, previous_iat: u64) -> Result<Token, ServiceError>
    where
        S: TokenStore + RevocationStore + AuditStore + ChallengeStore + CredentialStateStore,
    {
        each!(self, d => svc.build_attestation_after(d, previous_iat))
    }
}

/// Registry keys are compared without regard to case.
fn is_managed_registry_key(key: &str) -> bool {
    REGISTRY_KEYS.iter().any(|allowed| {
        key.get(..allowed.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(allowed))
    })
}

fn is_managed_linux_path(path: &str) -> bool {
    LINUX_FILES.iter().any(|allowed| path.starts_with(allowed))
        && path[1..].split('/').all(|p| !matches!(p, "" | "." | ".."))
}

/// What the person called the thing they are publishing.
fn kind_of_file(platform: PolicyPlatform) -> String {
    match platform {
        PolicyPlatform::Software => "software assignment".to_string(),
        PolicyPlatform::Windows => "Windows policy".to_string(),
        PolicyPlatform::MacOs => "macOS policy".to_string(),
        PolicyPlatform::Linux => "Linux policy".to_string(),
    }
}

fn refuse(code: RefusalCode, message: String) -> HttpError {
    HttpError::new(
        StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::BAD_REQUEST),
        code.as_str(),
        message,
    )
}

/// Read and check a document by itself, without looking at what is live.
fn check_document(
    platform: PolicyPlatform,
    mut value: Value,
    auto_version: bool,
) -> Result<Document, HttpError> {
    let kind = kind_of_file(platform);
    let Some(fields) = value.as_object_mut() else {
        return Err(HttpError::bad_request(format!(
            "This is not a {kind}: a JSON object is expected. Nothing was published."
        )));
    };

    let id_field = match platform {
        PolicyPlatform::Software => "package_id",
        _ => "policy_id",
    };
    let filled = |name: &str| {
        fields
            .get(name)
            .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()))
    };
    // A file for something else has several wrong and missing keys. Name
    // the mistake, not the first of its symptoms.
    let other = PolicyPlatform::ALL.into_iter().find(|p| {
        *p != platform
            && match p {
                PolicyPlatform::Software => filled("package_id") && !filled("policy_id"),
                _ => fields.contains_key(p.as_str()),
            }
    });
    let own_section =
        platform == PolicyPlatform::Software || fields.contains_key(platform.as_str());
    if let Some(other) = other
        && !(own_section && filled(id_field))
    {
        return Err(refuse(
            RefusalCode::EmptyPolicy,
            format!(
                "This file is a {}, not a {kind}. Publish it with: dds policy publish-{}. \
                 Nothing was published.",
                kind_of_file(other),
                other.as_str(),
            ),
        ));
    }
    if !filled(id_field) {
        return Err(refuse(
            RefusalCode::EmptyPolicy,
            format!(
                "The {kind} has no {id_field}. Give it a name in \"{id_field}\", the same one \
                 each time you change it. Nothing was published."
            ),
        ));
    }
    if auto_version {
        if platform == PolicyPlatform::Software {
            return Err(HttpError::bad_request(
                "The version of a software assignment is the vendor's version number, so DDS \
                 cannot choose it. Write it in the file. Nothing was published.",
            ));
        }
        // Filled in once the current version is known.
        fields.insert("version".to_string(), 0.into());
    }

    // Which of two policies wins can depend on it, so it is not for the
    // author of a file to choose.
    if fields.contains_key("published_at") {
        return Err(refuse(
            RefusalCode::UnknownField,
            format!(
                "DDS itself writes \"published_at\" when it publishes the {kind}. Remove it from \
                 the file. Nothing was published."
            ),
        ));
    }

    let (document, unknown) = Document::read(platform, &value).map_err(|e| {
        let place = if e.path.is_empty() {
            String::new()
        } else {
            format!(" in {}", e.path)
        };
        HttpError::bad_request(format!(
            "The {kind} cannot be read{place}: {}. Nothing was published.",
            e.reason.replace('`', "'").trim_end_matches('.')
        ))
    })?;
    if !unknown.is_empty() {
        return Err(unknown_settings(&kind, &unknown));
    }
    // Disabled is how a policy is withdrawn, and then it need not say more.
    if document.says_nothing() && !matches!(document.enforcement(), Enforcement::Disabled) {
        return Err(refuse(
            RefusalCode::EmptyPolicy,
            format!(
                "The {kind} contains no settings: it has no \"{}\" section. Machines that use an \
                 earlier version of it would drop everything it set. Nothing was published.",
                platform.as_str()
            ),
        ));
    }
    for (place, urn) in document.claims() {
        if VouchsafeId::from_urn(urn).is_err() {
            return Err(HttpError::bad_request(format!(
                "{place} is '{urn}', which is not a person's URN. Copy the right one from: dds \
                 cp enrolled-users. Nothing was published."
            )));
        }
    }
    if let Document::Software(SoftwareAssignment {
        publisher_identity: Some(identity),
        ..
    }) = &document
        && let Err(e) = identity.validate()
    {
        return Err(HttpError::bad_request(format!(
            "The publisher_identity cannot be used: {e}. Nothing was published."
        )));
    }
    Ok(document)
}

/// Whether an author may write this key; see [`check_document`].
fn settable(key: &&str) -> bool {
    *key != "published_at"
}

fn unknown_settings(kind: &str, unknown: &[strict_json::UnknownKey]) -> HttpError {
    let list: Vec<String> = unknown
        .iter()
        .map(
            |u| match did_you_mean(&u.key, u.known.iter().copied().filter(settable)) {
                Some(known) => format!("{} (did you mean \"{known}\"?)", u.path),
                None => u.path.clone(),
            },
        )
        .collect();
    let mut e = refuse(
        RefusalCode::UnknownField,
        format!(
            "The {kind} has settings DDS does not know: {}. Correct or remove them; a name \
             starting with _ is treated as a comment. Nothing was published.",
            list.join(", ")
        ),
    );
    e.facts.push((
        "unknown_fields",
        unknown.iter().map(|u| u.path.as_str()).collect(),
    ));
    e
}

/// The document to sign, given what is live now, with its version and its
/// date filled in. `None` when exactly this is live already; with `renew` it
/// is signed again nevertheless, and keeps its date.
fn next_step(
    mut document: Document,
    current: Option<&CurrentPolicy>,
    auto_version: bool,
    renew: bool,
) -> Result<Option<Document>, HttpError> {
    let dated = |mut document: Document, at: u64| {
        document.set_published_at(at);
        document
    };
    let renewed =
        |document: Document, c: &CurrentPolicy| renew.then(|| dated(document, c.published_at));
    if let Document::Software(_) = &document {
        // The vendor's version is text without an order, and the newest
        // assignment wins, so any change can be published.
        return Ok(match current {
            Some(c) if c.document == document.to_json()? => renewed(document, c),
            // Same as the issue time of the token, see `Document::sign`.
            Some(c) => Some(dated(document, now_epoch().max(c.iat.saturating_add(1)))),
            None => Some(dated(document, now_epoch())),
        });
    }
    let live = current.and_then(|c| c.version.as_u64());
    if auto_version {
        document.set_version(match live {
            None => 1,
            Some(v) => v.saturating_add(1),
        });
    }
    let version = document.version().as_u64().unwrap_or(0);
    if version == u64::MAX {
        return Err(HttpError::bad_request(
            "This version number is so large that no later version could ever replace it. Use \
             a smaller one. Nothing was published.",
        ));
    }
    let (Some(live), Some(current)) = (live, current) else {
        return Ok(Some(dated(document, now_epoch())));
    };
    if version > live {
        return Ok(Some(dated(document, now_epoch())));
    }
    if version == live && current.document == document.to_json()? {
        return Ok(renewed(document, current));
    }
    let state = match current.enforcement {
        Enforcement::Enforce => "",
        Enforcement::Audit => ", in Audit mode",
        Enforcement::Disabled => ", switched off (Disabled)",
    };
    let problem = if version == live {
        format!("version {live} with different content")
    } else {
        format!("version {live}, which is newer than version {version} in your file")
    };
    let mut e = refuse(
        RefusalCode::VersionNotNewer,
        format!(
            "'{}' is already published as {problem} (published {}{state}). Set \"version\" to {} \
             or more, or let DDS choose it with --auto-version. Nothing was published.",
            document.id(),
            utc_date(current.published_at),
            live.saturating_add(1),
        ),
    );
    e.facts.push(("current_version", live.into()));
    Err(e)
}

/// Sentences about consequences the person may not have intended.
fn warnings_for(
    platform: PolicyPlatform,
    document: &Document,
    matching: &[EnrolledDevice],
    is_enrolled: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let this = match platform {
        PolicyPlatform::Software => "This software assignment",
        _ => "This policy",
    };
    let scope = document.scope();
    let everywhere = scope.device_tags.is_empty()
        && scope.org_units.is_empty()
        && scope.identity_urns.is_empty();
    match document.enforcement() {
        Enforcement::Disabled => {
            out.push(match document {
                Document::Software(_) => {
                    "This software assignment is switched off (Disabled): the machines in its \
                     scope will not install it, and Windows machines uninstall it if DDS \
                     installed it. Machines that still run DDS 1.8.4 or older do not know this \
                     and install it."
                        .to_string()
                }
                _ => "This policy is switched off (Disabled): machines will not apply it."
                    .to_string(),
            });
            // Who would have been reached no longer matters.
            return out;
        }
        Enforcement::Audit => out.push(format!(
            "{this} is in Audit mode: machines report what they would change, but change nothing."
        )),
        Enforcement::Enforce => {}
    }
    if everywhere {
        out.push(format!("{this} applies to ALL devices."));
    } else if matching.is_empty() {
        out.push(
            "No machine enrolled today matches this scope. It will apply when a matching machine \
             joins. Check the tag or device URN if you expected one."
                .to_string(),
        );
    }
    if platform == PolicyPlatform::Software && matching.iter().any(|d| names_linux(&d.os)) {
        out.push(
            "The Linux machines in this scope will not install it: DDS installs software \
             assignments on Windows and macOS only. For Linux, list the package under \
             \"packages\" in a Linux policy."
                .to_string(),
        );
    }
    out.extend(document.refused_by_agents());
    let mut unknown: Vec<&str> = document
        .claims()
        .into_iter()
        .map(|(_, urn)| urn)
        .filter(|urn| !is_enrolled(urn))
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    for urn in unknown {
        out.push(format!(
            "Nobody with the URN {urn} is enrolled here yet, so that person cannot use the \
             account. Compare it with: dds cp enrolled-users"
        ));
    }
    out
}

/// Hand locally signed tokens to the network task and wait until they are
/// live there.
async fn send_to_network(
    network: &PublishSender,
    tokens: Vec<Token>,
    timeout: Duration,
) -> Result<(), HttpError> {
    let (respond_tx, respond_rx) = tokio::sync::oneshot::channel();
    let exchange = async {
        network
            .send(crate::node::PublishCommand {
                tokens,
                seed_roots: Vec::new(),
                respond: respond_tx,
            })
            .await
            .map_err(|_| HttpError::network_part_down())?;
        // On failure the detail is only logged: it can carry trust-graph
        // or store internals (L-9).
        let failure = match respond_rx.await {
            Ok(Ok(_count)) => return Ok(()),
            Ok(Err(detail)) => detail,
            Err(_) => "publish response channel dropped".to_string(),
        };
        tracing::warn!(detail = %failure, "publish failed in the network task");
        Err(HttpError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "publish_failed",
            "It could not be published. Check the DDS node's log, then try again.",
        ))
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(outcome) => outcome,
        Err(_) => Err(HttpError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "publish_timeout",
            "The DDS node did not answer in time, so it is not known whether this was \
             published. Check with: dds policy current. If it was not, restart the DDS node \
             and try again.",
        )),
    }
}

/// Sign a locally-authored policy document with the node identity and
/// publish it into the domain (apply to graph+store, then gossip).
///
/// Authorization is by C-3 publisher capability on the node URN: the node
/// self-signs, and if it lacks the capability it either bootstraps it
/// inline (when the node is a trusted root) or answers 403 with the
/// one-time command that grants it.
///
/// Versions: machines use the highest version of a policy that any
/// authorised publisher ever signed, so a lower or a reused number would
/// be published without effect and is refused.
pub(super) async fn publish_policy<S>(
    State(state): State<AppState<S>>,
    ApiJson(req): ApiJson<PolicyPublishRequestJson>,
) -> Result<Json<PolicyPublishResponseJson>, HttpError>
where
    S: TokenStore
        + RevocationStore
        + AuditStore
        + ChallengeStore
        + CredentialStateStore
        + Send
        + Sync
        + 'static,
{
    let platform = parse_platform(&req.platform)?;
    let network = state
        .publish_tx
        .clone()
        .ok_or_else(HttpError::network_part_down)?;
    // Before the document: nothing about it helps a machine that may not
    // publish at all.
    state
        .svc
        .lock()
        .await
        .require_publisher(platform.purpose())?;
    let document = check_document(platform, req.document, req.auto_version)?;

    let _one_at_a_time = state.publish_gate.lock().await;
    // Everything that needs the service lock comes first; it is released
    // before waiting for the network task, which takes it too.
    let (response, tokens) = {
        let svc = state.svc.lock().await;
        let current = svc.current_policy(platform, document.id())?;
        let ends = svc.publishing_ends(platform.purpose());
        let renew = current.as_ref().is_some_and(|c| c.worth_renewing(ends));
        let new = next_step(document.clone(), current.as_ref(), req.auto_version, renew)?;
        let document = new.as_ref().unwrap_or(&document);
        let matching = svc.devices_in_scope(platform, document.scope())?;
        let mut response = PolicyPublishResponseJson {
            policy_id: document.id().to_string(),
            jti: String::new(),
            issuer_urn: svc.node_urn(),
            tokens_published: 0,
            bootstrapped_capability: false,
            version: document.version(),
            previous_version: current.as_ref().map(|c| c.version.clone()),
            outcome: "unchanged",
            matching_devices: matching.len(),
            matching_hostnames: matching
                .iter()
                .take(MAX_LISTED_HOSTNAMES)
                .map(|d| d.hostname.clone())
                .collect(),
            warnings: warnings_for(platform, document, &matching, |urn| {
                svc.is_enrolled_user(urn)
            }),
        };
        response
            .warnings
            .extend(svc.warning_after_publishing(platform));
        let tokens = match (&new, &current) {
            (None, Some(current)) => {
                response.jti = current.jti.clone();
                response.issuer_urn = current.issuer_urn.clone();
                Vec::new()
            }
            _ => {
                // Policies are ordered by version, software by issue time.
                let previous_iat = match (document, &current) {
                    (Document::Software(_), Some(c)) => c.iat,
                    _ => 0,
                };
                let token = document.sign(&svc, previous_iat)?;
                response.jti = token.payload.jti.clone();
                response.outcome = "published";
                let batch = svc.plan_policy_publish(token, platform.purpose())?;
                response.tokens_published = batch.len();
                response.bootstrapped_capability = batch.len() > 1;
                batch
            }
        };
        (response, tokens)
    };
    if !tokens.is_empty() {
        send_to_network(&network, tokens, PUBLISH_TIMEOUT).await?;
    }
    Ok(Json(response))
}

/// `GET /v1/policy/current?platform=P&policy_id=ID` — the revision of a
/// policy that machines use today, whoever published it. Backs editing an
/// existing policy: fetch it, change it, publish it again.
pub(super) async fn current_policy<S>(
    State(state): State<AppState<S>>,
    ApiQuery(q): ApiQuery<CurrentPolicyQuery>,
) -> Result<Json<CurrentPolicyResponse>, HttpError>
where
    S: TokenStore
        + RevocationStore
        + AuditStore
        + ChallengeStore
        + CredentialStateStore
        + Send
        + Sync
        + 'static,
{
    let platform = parse_platform(&q.platform)?;
    if q.policy_id.trim().is_empty() {
        return Err(HttpError::bad_request("Missing field policy_id."));
    }
    let found = state
        .svc
        .lock()
        .await
        .current_policy(platform, &q.policy_id)?;
    Ok(Json(CurrentPolicyResponse {
        found: found.is_some(),
        platform: platform.as_str(),
        policy_id: q.policy_id,
        policy: found.map(|c| CurrentPolicyDetails {
            version: c.version,
            enforcement: c.enforcement,
            issuer_urn: c.issuer_urn,
            published_at: c.published_at,
            document: c.document,
        }),
    }))
}

/// Publish the node's own identity self-attestation so that an admin's
/// subsequent grant (see `grant_command`) can bind to it: `admin_vouch`
/// requires a live target attestation for the subject. No-op when the node
/// can already publish. This is the first step of the one-time
/// authorization for a non-root publishing node.
pub(super) async fn publisher_init<S>(
    State(state): State<AppState<S>>,
    ApiQuery(q): ApiQuery<PublisherStatusQuery>,
) -> Result<Json<PublisherInitResponseJson>, HttpError>
where
    S: TokenStore
        + RevocationStore
        + AuditStore
        + ChallengeStore
        + CredentialStateStore
        + Send
        + Sync
        + 'static,
{
    let purpose = parse_platform(q.platform.as_deref().unwrap_or("windows"))?.purpose();
    let network = state
        .publish_tx
        .clone()
        .ok_or_else(HttpError::network_part_down)?;

    let (maybe_attest, status) = {
        let svc = state.svc.lock().await;
        let status = svc.publisher_status(purpose);
        // Only seed an identity when the node genuinely needs an external
        // grant (non-root, no capability). A root bootstraps inline; a node
        // that already holds the capability needs nothing.
        let attest = if status.can_publish {
            None
        } else {
            Some(svc.build_node_self_attestation()?)
        };
        (attest, status)
    };

    let attestation_jti = match maybe_attest {
        None => String::new(),
        Some(attest) => {
            let jti = attest.payload.jti.clone();
            send_to_network(&network, vec![attest], PUBLISH_TIMEOUT).await?;
            jti
        }
    };

    Ok(Json(PublisherInitResponseJson {
        node_urn: status.node_urn,
        attestation_jti,
        grant_command: status.grant_command,
        already_authorized: status.can_publish,
    }))
}

/// Report whether this node can publish a class of managed policy, and
/// the one-time grant command when it cannot. Backs the console's
/// "authorized to publish" banner.
pub(super) async fn publisher_status<S>(
    State(state): State<AppState<S>>,
    ApiQuery(q): ApiQuery<PublisherStatusQuery>,
) -> Result<Json<PublisherStatus>, HttpError>
where
    S: TokenStore
        + RevocationStore
        + AuditStore
        + ChallengeStore
        + CredentialStateStore
        + Send
        + Sync
        + 'static,
{
    let purpose = parse_platform(q.platform.as_deref().unwrap_or("windows"))?.purpose();
    let svc = state.svc.lock().await;
    Ok(Json(svc.publisher_status(purpose)))
}
