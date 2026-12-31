//! `dds policy publish-…`, `current` and `publisher-…`: change what devices
//! must do, and say plainly what will happen because of it.

use crate::client::{ClientError, Node, fail, get_json, or_exit, try_get, try_post, usage};
use dds_domain::local_node::{HostOs, NodeError, one_line};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// What can be published. `software` is a package to install, the others
/// are the policy documents of one operating system.
pub const PLATFORMS: [&str; 4] = ["windows", "macos", "linux", "software"];

#[derive(Serialize)]
struct PolicyPublishRequest<'a> {
    platform: &'a str,
    document: &'a Value,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    auto_version: bool,
}

/// The fields from `version` on are missing on nodes up to 1.8.4.
#[derive(Debug, Default, Deserialize)]
struct PolicyPublishResponse {
    policy_id: String,
    #[serde(default)]
    version: Option<Value>,
    #[serde(default)]
    previous_version: Option<Value>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    matching_devices: Option<u64>,
    #[serde(default)]
    matching_hostnames: Vec<String>,
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PublisherStatusJson {
    node_urn: String,
    purpose: String,
    has_capability: bool,
    is_trusted_root: bool,
    can_publish: bool,
    grant_command: String,
}

#[derive(Debug, Deserialize)]
struct PublisherInitResponse {
    node_urn: String,
    grant_command: String,
    already_authorized: bool,
}

/// This computer's platform, the usual answer to "which policy?".
pub fn default_platform() -> &'static str {
    match HostOs::current() {
        HostOs::Windows => "windows",
        HostOs::MacOs => "macos",
        HostOs::Linux | HostOs::Other => "linux",
    }
}

fn os_name(platform: &str) -> &str {
    match platform {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        other => other,
    }
}

fn kind_name(platform: &str) -> String {
    match platform {
        "software" => "software assignment".to_string(),
        os => format!("{} policy", os_name(os)),
    }
}

// ------------------------------------------------------------- publish

pub async fn publish(
    node: &Node,
    platform: &str,
    from_file: &Path,
    auto_version: bool,
    json: bool,
) {
    let raw = std::fs::read_to_string(from_file)
        .unwrap_or_else(|e| fail(&format!("Cannot read {}: {e}", from_file.display())));
    // Editors on Windows put a byte order mark in front of the text.
    let document: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .unwrap_or_else(|e| fail(&format!("{} is not valid JSON: {e}", from_file.display())));
    if let Some(reason) = wrong_document(platform, &document) {
        fail(&format!("{reason} Nothing was published."));
    }
    let req = PolicyPublishRequest {
        platform,
        document: &document,
        auto_version,
    };
    let answer: Value = match try_post(node, "/v1/policy/publish", &req).await {
        Ok(v) => v,
        Err(ClientError::Http(e)) => fail(&refusal(&e, platform, HostOs::current())),
        Err(e) => fail(&e.text(node)),
    };
    if json {
        println!("{answer}");
        return;
    }
    let r = PolicyPublishResponse::deserialize(&answer).unwrap_or_else(|e| {
        fail(&format!(
            "The policy was sent, but the answer of the node could not be read ({e}). Check it \
             with `dds policy current`."
        ))
    });
    let (text, warnings) = published_text(platform, &document, &r, auto_version);
    println!("{text}");
    for w in warnings {
        eprintln!("Warning: {w}");
    }
}

/// A document of another kind has no part this platform reads, so devices
/// would receive a policy that does nothing.
fn wrong_document(platform: &str, document: &Value) -> Option<String> {
    let Some(doc) = document.as_object() else {
        return Some("The file does not hold a policy: it must be one JSON object.".to_string());
    };
    let has = |key: &str| doc.get(key).is_some_and(|v| !v.is_null());
    if platform == "software" {
        return (has("policy_id") && !has("package_id")).then(|| {
            "This is a policy, not a software assignment. Use `dds policy publish-windows`, \
             `publish-macos` or `publish-linux`."
                .to_string()
        });
    }
    if has("package_id") && !has("policy_id") {
        return Some(
            "This is a software assignment, not a policy. Use `dds policy publish-software`."
                .to_string(),
        );
    }
    if has(platform)
        || doc
            .get("settings")
            .and_then(Value::as_array)
            .is_some_and(|s| !s.is_empty())
    {
        return None;
    }
    let other = PLATFORMS.iter().find(|p| has(p))?;
    Some(format!(
        "This document has no \"{platform}\" section, so it would do nothing. It has a \
         \"{other}\" section: did you mean `dds policy publish-{other}`?"
    ))
}

fn refusal(e: &NodeError, platform: &str, os: HostOs) -> String {
    let about_right = e.is("publisher_not_authorized")
        || (e.status == 403
            && e.message
                .as_deref()
                .is_some_and(|m| m.contains("publisher")));
    if about_right {
        // The approval alone is refused for a node the domain has never heard
        // of, so the announcement comes first. Repeating it does no harm.
        let direct = match e.field("grant_command") {
            Some(cmd) => format!(
                "  or directly:    1) {}\n                  2) {cmd}\n                     (on the \
                 machine where the admin was made)",
                announce_command(platform, os)
            ),
            None => format!("  or see:         dds policy publisher-status --platform {platform}"),
        };
        let wizard = match os {
            HostOs::Windows => "  Windows:        open the DDS Console, page Users & Policy",
            _ => "  macOS / Linux:  sudo dds-account   (\"Check / authorize this node\")",
        };
        return format!(
            "This node may not publish a {} yet. Nothing was published.\nAn admin with a security \
             key must allow it once:\n{wizard}\n{direct}\nThen run the publish command again.",
            kind_name(platform)
        );
    }
    if let Some(text) = too_old_for(e, platform) {
        return format!("{text} Nothing was published.");
    }
    let mut text = e.text(os);
    if e.is("version_not_newer") && !text.contains("--auto-version") {
        text.push_str(" To let the node choose the next version, add --auto-version.");
    }
    text
}

/// Makes the node known to the domain, so that an admin can approve it.
fn announce_command(platform: &str, os: HostOs) -> String {
    let sudo = match os {
        HostOs::Windows => "",
        _ => "sudo ",
    };
    format!("{sudo}dds policy publisher-init --platform {platform}")
}

/// Nodes up to 1.8.4 cannot publish software and call it an unknown platform.
fn too_old_for(e: &NodeError, platform: &str) -> Option<String> {
    let unknown = format!("unknown platform '{platform}'");
    e.message
        .as_deref()
        .is_some_and(|m| m.contains(&unknown))
        .then(|| {
            format!(
                "The DDS node on this machine is older than this tool and cannot publish a {}. \
                 Update DDS on this machine.",
                kind_name(platform)
            )
        })
}

fn published_text(
    platform: &str,
    document: &Value,
    r: &PolicyPublishResponse,
    auto_version: bool,
) -> (String, Vec<String>) {
    let kind = kind_name(platform);
    let id = one_line(&r.policy_id);
    let version = plain(r.version.as_ref().or(document.get("version")));
    let mut warnings = r.warnings.clone();
    let mut out = if r.outcome.as_deref() == Some("unchanged") {
        format!(
            "Nothing to do: {kind} '{id}' version {version} is already published with this content.\n"
        )
    } else {
        let before = match (&r.previous_version, &r.version) {
            (Some(Value::Null) | None, Some(_)) => " (new)".to_string(),
            (Some(v), _) if !v.is_null() => format!(" (was {})", plain(Some(v))),
            _ => String::new(),
        };
        format!("Published {kind} '{id}' version {version}{before}.\n")
    };
    if r.version.is_none() {
        let what = if auto_version {
            format!(
                "this node is too old to choose the version itself, so version {version} from the \
                 file was used."
            )
        } else {
            "this node is too old to compare versions.".to_string()
        };
        warnings.push(format!(
            "{what} If a higher version is already published, devices ignore this one. Update DDS \
             on this machine."
        ));
    }
    match document.get("enforcement").and_then(Value::as_str) {
        Some("Audit") => out.push_str("Mode: report only. Devices change nothing.\n"),
        Some("Disabled") => out.push_str("This version turns it off.\n"),
        _ => {}
    }
    out.push_str(&format!(
        "Applies to: {}\n",
        scope_text(document.get("scope"))
    ));
    if let Some(n) = r.matching_devices {
        let hosts = one_line(&r.matching_hostnames.join(", "));
        let names = match (r.matching_hostnames.len() as u64, n) {
            (0, _) => String::new(),
            (shown, n) if shown < n => format!(": {hosts} and {} more", n - shown),
            _ => format!(": {hosts}"),
        };
        out.push_str(&format!("Matching devices now: {n}{names}\n"));
        if n == 0 && !warnings.iter().any(|w| w.contains("match")) {
            warnings.push(
                "no enrolled device matches this yet, so nothing happens until one does. \
                 `dds platform devices` lists the devices and their tags."
                    .to_string(),
            );
        }
    }
    out.push_str("Devices usually apply it within about 2 minutes.\n");
    let (os, what) = match platform {
        "software" => (default_platform(), "software"),
        os => (os, "policies"),
    };
    out.push_str(&format!(
        "Check one device:  dds platform {os} {what} --device-urn <urn>"
    ));
    (out, warnings)
}

/// A version is a number in a policy and a text in a software assignment.
fn plain(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "?".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    }
}

/// The devices a scope selects. An empty scope selects every device, which
/// is easy to get by mistake and must be said clearly.
pub fn scope_text(scope: Option<&Value>) -> String {
    let list = |key: &str| -> Vec<&str> {
        scope
            .and_then(|s| s.get(key))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    };
    let mut parts = Vec::new();
    let tags = list("device_tags");
    if !tags.is_empty() {
        parts.push(format!("devices tagged {}", one_line(&tags.join(" or "))));
    }
    let units = list("org_units");
    if !units.is_empty() {
        parts.push(format!(
            "devices in org unit {}",
            one_line(&units.join(" or "))
        ));
    }
    match list("identity_urns").len() {
        0 => {}
        1 => parts.push("1 device named by its URN".to_string()),
        n => parts.push(format!("{n} devices named by their URN")),
    }
    if parts.is_empty() {
        "ALL devices in this domain".to_string()
    } else {
        parts.join(", and ")
    }
}

// ------------------------------------------------------------- current

pub async fn current(node: &Node, platform: &str, policy_id: &str, json: bool) {
    let query = [("platform", platform), ("policy_id", policy_id)];
    let answer: Value = get_json(node, "/v1/policy/current", &query).await;
    if json {
        println!("{answer}");
    } else {
        println!("{}", current_text(platform, policy_id, &answer));
    }
}

fn current_text(platform: &str, policy_id: &str, r: &Value) -> String {
    let kind = kind_name(platform);
    if r.get("found").and_then(Value::as_bool) != Some(true) {
        return format!("No {kind} with the id '{policy_id}' is published.");
    }
    let doc = r.get("document");
    let text = |key: &str| r.get(key).and_then(Value::as_str);
    let mut out = format!("{kind} '{policy_id}' version {}\n", plain(r.get("version")));
    if let Some(name) = doc
        .and_then(|d| d.get("display_name"))
        .and_then(Value::as_str)
    {
        out.push_str(&format!("  Name:       {}\n", one_line(name)));
    }
    out.push_str(&format!(
        "  Mode:       {}\n",
        text("enforcement").unwrap_or("Enforce")
    ));
    out.push_str(&format!(
        "  Applies to: {}\n",
        scope_text(doc.and_then(|d| d.get("scope")))
    ));
    if let Some(at) = r.get("published_at").and_then(Value::as_u64) {
        out.push_str(&format!(
            "  Published:  {}\n",
            crate::audit_format::format_iso8601_utc(at)
        ));
    }
    out.push_str(&format!(
        "  Issued by:  {}\n",
        text("issuer_urn").unwrap_or("unknown")
    ));
    out.push_str("Add --json to see the complete document.");
    out
}

// ----------------------------------------------------- publisher rights

pub async fn publisher_status(node: &Node, platform: &str, json: bool) {
    let query = [("platform", platform)];
    let answer = try_get(node, "/v1/policy/publisher-status", &query).await;
    let answer: Value = publisher_answer(node, platform, answer);
    if json {
        println!("{answer}");
        return;
    }
    let s = or_exit(
        node,
        PublisherStatusJson::deserialize(&answer)
            .map_err(|e| ClientError::BadAnswer(e.to_string())),
    );
    println!("{}", publisher_status_text(platform, &s, HostOs::current()));
}

fn publisher_answer(node: &Node, platform: &str, answer: Result<Value, ClientError>) -> Value {
    if let Err(ClientError::Http(e)) = &answer
        && let Some(text) = too_old_for(e, platform)
    {
        fail(&text);
    }
    or_exit(node, answer)
}

/// Scripts read the `Node URN:` and `Can publish:` lines.
fn publisher_status_text(platform: &str, s: &PublisherStatusJson, os: HostOs) -> String {
    let yes = |b: bool| if b { "YES" } else { "NO" };
    let mut out = format!(
        "May this node publish a {}?\n  Node URN:        {}\n  Trusted admin:   {}\n  \
         Has permission:  {} ({})\n  Can publish:     {}",
        kind_name(platform),
        s.node_urn,
        yes(s.is_trusted_root),
        yes(s.has_capability),
        s.purpose,
        yes(s.can_publish)
    );
    if !s.can_publish {
        out.push_str(&format!(
            "\n\nTo allow it, once:\n  1) {}\n  2) {}\n     ({WHERE_TO_GRANT})",
            announce_command(platform, os),
            grant_command(&s.grant_command, &s.node_urn, &s.purpose, os)
        ));
    }
    out
}

pub async fn publisher_init(node: &Node, platform: &str, json: bool) {
    if !PLATFORMS.contains(&platform) {
        usage(&format!("Unknown platform '{platform}'."));
    }
    let path = format!("/v1/policy/publisher-init?platform={platform}");
    let answer = try_post(node, &path, &serde_json::json!({})).await;
    let answer: Value = publisher_answer(node, platform, answer);
    if json {
        println!("{answer}");
        return;
    }
    let r = or_exit(
        node,
        PublisherInitResponse::deserialize(&answer)
            .map_err(|e| ClientError::BadAnswer(e.to_string())),
    );
    println!("{}", publisher_init_text(platform, &r, HostOs::current()));
}

/// The key that signs an approval stays on the machine where the admin was
/// made; elsewhere the node refuses with `admin_key_not_on_this_machine`.
const WHERE_TO_GRANT: &str = "Run this on the machine where the admin was made, which can be \
     another one. The admin touches their security key.";

fn publisher_init_text(platform: &str, r: &PublisherInitResponse, os: HostOs) -> String {
    let kind = kind_name(platform);
    if r.already_authorized {
        return format!("This node may already publish a {kind}. Nothing to do.");
    }
    let purpose = match platform {
        "software" => "dds:software-publisher".to_string(),
        p => format!("dds:policy-publisher-{p}"),
    };
    format!(
        "This node is now known to the domain as {}.\nNext, an admin allows it to publish a \
         {kind}:\n  {}\n({WHERE_TO_GRANT})",
        r.node_urn,
        grant_command(&r.grant_command, &r.node_urn, &purpose, os)
    )
}

/// Nodes up to 1.8.4 name `dds admin vouch`, which needs raw security-key
/// data and cannot be run by a person. Name the tool that asks for a touch.
fn grant_command(from_node: &str, node_urn: &str, purpose: &str, os: HostOs) -> String {
    if !from_node.is_empty() && !from_node.starts_with("dds admin vouch") {
        return from_node.to_string();
    }
    match os {
        HostOs::Windows => {
            format!("dds-enroll-user.exe --vouch --subject-urn {node_urn} --purpose {purpose}")
        }
        _ => format!("sudo dds-fido2 vouch --subject-urn {node_urn} --purpose {purpose}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn response(v: Value) -> PolicyPublishResponse {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn a_published_policy_says_what_happens_next() {
        let doc = json!({"policy_id": "accounts/x", "version": 6, "linux": {},
                         "scope": {"device_tags": ["linux-eng"]}});
        let r = response(
            json!({"policy_id": "accounts/x", "version": 6, "previous_version": 5,
            "outcome": "published", "matching_devices": 3, "matching_hostnames": ["a", "b"]}),
        );
        let (text, warnings) = published_text("linux", &doc, &r, false);
        assert!(
            text.starts_with("Published Linux policy 'accounts/x' version 6 (was 5).\n"),
            "{text}"
        );
        assert!(
            text.contains("Applies to: devices tagged linux-eng\n"),
            "{text}"
        );
        assert!(
            text.contains("Matching devices now: 3: a, b and 1 more\n"),
            "{text}"
        );
        assert!(text.contains("within about 2 minutes"), "{text}");
        assert!(
            text.contains("dds platform linux policies --device-urn <urn>"),
            "{text}"
        );
        assert!(!text.contains("JTI") && warnings.is_empty());
    }

    #[test]
    fn an_empty_scope_and_no_matching_device_are_pointed_out() {
        let doc =
            json!({"policy_id": "x", "version": 1, "macos": {}, "scope": {"device_tags": []}});
        let r = response(
            json!({"policy_id": "x", "version": 1, "previous_version": null,
            "outcome": "published", "matching_devices": 0}),
        );
        let (text, warnings) = published_text("macos", &doc, &r, false);
        assert!(text.contains("version 1 (new)."), "{text}");
        assert!(
            text.contains("Applies to: ALL devices in this domain"),
            "{text}"
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("no enrolled device matches"));
        // The node may say it itself; do not say it twice.
        let r = response(
            json!({"policy_id": "x", "version": 1, "matching_devices": 0,
            "warnings": ["No enrolled device matches this policy yet."]}),
        );
        assert_eq!(published_text("macos", &doc, &r, false).1.len(), 1);
    }

    #[test]
    fn an_older_node_answer_is_still_readable() {
        let doc = json!({"policy_id": "x", "version": 4, "linux": {}});
        let r = response(json!({"policy_id": "x", "jti": "j", "issuer_urn": "u",
            "tokens_published": 1, "bootstrapped_capability": false}));
        let (text, warnings) = published_text("linux", &doc, &r, true);
        assert!(
            text.starts_with("Published Linux policy 'x' version 4.\n"),
            "{text}"
        );
        assert!(!text.contains("Matching"), "{text}");
        assert!(warnings[0].contains("too old to choose the version"));
        // It does not refuse an old version either, so "Published" is not
        // the same as "devices apply it".
        let (_, warnings) = published_text("linux", &doc, &r, false);
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].contains("too old to compare versions")
                && warnings[0].contains("devices ignore this one"),
            "{warnings:?}"
        );
    }

    #[test]
    fn publishing_the_same_again_is_not_called_published() {
        let doc = json!({"policy_id": "x", "version": 4, "linux": {}});
        let r = response(
            json!({"policy_id": "x", "version": 4, "previous_version": 4,
            "outcome": "unchanged"}),
        );
        let (text, _) = published_text("linux", &doc, &r, false);
        assert!(
            text.starts_with("Nothing to do: Linux policy 'x' version 4"),
            "{text}"
        );
    }

    #[test]
    fn a_document_for_another_platform_is_caught_before_sending() {
        let mac = json!({"policy_id": "x", "macos": {"local_users": []}, "settings": []});
        let e = wrong_document("linux", &mac).unwrap();
        assert!(
            e.contains("no \"linux\" section") && e.contains("publish-macos"),
            "{e}"
        );
        assert_eq!(wrong_document("macos", &mac), None);
        let pkg = json!({"package_id": "com.example"});
        assert!(
            wrong_document("linux", &pkg)
                .unwrap()
                .contains("publish-software")
        );
        assert_eq!(wrong_document("software", &pkg), None);
        assert!(
            wrong_document("software", &mac)
                .unwrap()
                .contains("not a software")
        );
        assert!(wrong_document("linux", &json!([1])).is_some());
        // Settings alone are a valid policy on every platform.
        assert_eq!(
            wrong_document("linux", &json!({"settings": [{"key": 1}]})),
            None
        );
    }

    #[test]
    fn a_missing_right_names_a_way_that_works() {
        let e = NodeError::parse(
            403,
            br#"{"error":"publisher_not_authorized","message":"No.","grant_command":"sudo dds-fido2 vouch --subject-urn u --purpose p"}"#,
        );
        let text = refusal(&e, "linux", HostOs::Linux);
        assert!(text.contains("sudo dds-account"), "{text}");
        // The second step is refused for a node that skipped the first.
        assert!(
            text.contains(
                "1) sudo dds policy publisher-init --platform linux\n                  2) sudo \
                 dds-fido2 vouch --subject-urn u --purpose p\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("(on the machine where the admin was made)\n"),
            "{text}"
        );
        let windows = refusal(&e, "windows", HostOs::Windows);
        assert!(windows.contains("DDS Console"), "{windows}");
        assert!(windows.contains("1) dds policy publisher-init --platform windows"));
        // Older node: a sentence with a command that cannot be run.
        let old = NodeError::parse(
            403,
            br#"{"error":"this node lacks dds:policy-publisher-linux: run `dds admin vouch`"}"#,
        );
        let text = refusal(&old, "linux", HostOs::Linux);
        assert!(!text.contains("admin vouch"), "{text}");
        assert!(text.contains("publisher-status --platform linux"), "{text}");
    }

    #[test]
    fn a_node_that_cannot_publish_software_is_called_old() {
        let e = NodeError::parse(
            400,
            br#"{"error":"unknown platform 'software' (expected windows|macos|linux)"}"#,
        );
        let text = refusal(&e, "software", HostOs::Linux);
        assert!(
            text.contains("older than this tool and cannot publish a software assignment")
                && text.contains("Update DDS")
                && text.ends_with("Nothing was published."),
            "{text}"
        );
        assert_eq!(too_old_for(&e, "linux"), None);
    }

    #[test]
    fn a_stale_version_offers_the_automatic_one() {
        let e = NodeError::parse(
            409,
            br#"{"error":"version_not_newer","message":"Version 3 is not newer than 5.","current_version":5}"#,
        );
        let text = refusal(&e, "linux", HostOs::Linux);
        assert!(
            text.contains("not newer than 5") && text.contains("--auto-version"),
            "{text}"
        );
    }

    #[test]
    fn publisher_status_keeps_the_lines_scripts_read_and_names_the_platform() {
        let mut s = PublisherStatusJson {
            node_urn: "urn:vouchsafe:n.x".into(),
            purpose: "dds:policy-publisher-linux".into(),
            has_capability: false,
            is_trusted_root: false,
            can_publish: false,
            grant_command: "dds admin vouch --subject-urn urn:vouchsafe:n.x --purpose x".into(),
        };
        let text = publisher_status_text("linux", &s, HostOs::Linux);
        let urn = text.lines().find(|l| l.contains("Node URN:")).unwrap();
        assert_eq!(urn.split_whitespace().nth(2), Some("urn:vouchsafe:n.x"));
        assert!(text.contains("Can publish:     NO"), "{text}");
        assert!(
            text.contains("1) sudo dds policy publisher-init --platform linux"),
            "{text}"
        );
        assert!(
            text.contains("sudo dds-fido2 vouch --subject-urn urn:vouchsafe:n.x --purpose dds:policy-publisher-linux"),
            "{text}"
        );
        s.can_publish = true;
        let text = publisher_status_text("linux", &s, HostOs::Linux);
        assert!(text.contains("Can publish:     YES") && !text.contains("publisher-init"));
    }

    #[test]
    fn publisher_init_uses_the_right_permission() {
        let r = PublisherInitResponse {
            node_urn: "u".into(),
            grant_command: String::new(),
            already_authorized: false,
        };
        let text = publisher_init_text("software", &r, HostOs::Windows);
        assert!(text.contains(
            "dds-enroll-user.exe --vouch --subject-urn u --purpose dds:software-publisher"
        ));
        assert!(
            text.contains("on the machine where the admin was made"),
            "{text}"
        );
    }

    #[test]
    fn current_policy_text() {
        let r = json!({"found": true, "version": 5, "enforcement": "Audit", "issuer_urn": "u",
            "published_at": 0, "document": {"display_name": "Staff", "scope": {"org_units": ["hq"]}}});
        let text = current_text("linux", "accounts/x", &r);
        assert!(
            text.starts_with("Linux policy 'accounts/x' version 5\n"),
            "{text}"
        );
        assert!(text.contains("Staff") && text.contains("org unit hq") && text.contains("Audit"));
        assert_eq!(
            current_text("linux", "y", &json!({"found": false})),
            "No Linux policy with the id 'y' is published."
        );
    }

    #[test]
    fn scope_text_joins_the_parts() {
        let s = json!({"device_tags": ["a", "b"], "org_units": [], "identity_urns": ["u"]});
        assert_eq!(
            scope_text(Some(&s)),
            "devices tagged a or b, and 1 device named by its URN"
        );
        assert_eq!(scope_text(None), "ALL devices in this domain");
    }
}
