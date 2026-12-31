//! The documents the policy agents receive, as this crate writes them.
//!
//! One fully populated document per platform and one software assignment
//! are committed under `platform/testdata/`. The C# agent tests read the
//! same files, so a field renamed or added here cannot go unnoticed there.
//! Every struct is written out without `..`: a new field does not compile
//! until it is added here too.
//!
//! After a deliberate change: `UPDATE_FIXTURES=1 cargo test -p dds-domain
//! --test agent_fixtures`, then extend the agents' tests.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dds_domain::types::*;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const PERSON: &str = "urn:vouchsafe:alice.examplehash";

fn hex_sha256(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn scope() -> PolicyScope {
    PolicyScope {
        device_tags: vec!["lab".into(), "joined-node".into()],
        org_units: vec!["engineering".into()],
        identity_urns: vec!["urn:vouchsafe:pc-1.examplehash".into()],
    }
}

/// One of each kind of value.
fn settings() -> Vec<PolicySetting> {
    [
        ("example.bool", SettingValue::Bool(true)),
        ("example.int", SettingValue::Int(-5)),
        ("example.str", SettingValue::Str("text".into())),
        (
            "example.list",
            SettingValue::List(vec!["a".into(), "b".into()]),
        ),
    ]
    .map(|(key, value)| PolicySetting {
        key: key.into(),
        value,
    })
    .to_vec()
}

fn windows_policy() -> WindowsPolicyDocument {
    let registry = |hive, name: Option<&str>, value, action| RegistryDirective {
        hive,
        key: r"SOFTWARE\Policies\DDS\Example".into(),
        name: name.map(Into::into),
        value,
        action,
    };
    let account = |username: &str, action| AccountDirective {
        username: username.into(),
        action,
        claim_subject_urn: None,
        full_name: None,
        description: None,
        groups: vec![],
        password_never_expires: None,
    };
    let service = |action, start_type| ServiceDirective {
        name: "ExampleSvc".into(),
        display_name: Some("Example Service".into()),
        start_type,
        action,
    };
    WindowsPolicyDocument {
        published_at: Some(1_798_600_000),
        policy_id: "testdata/windows".into(),
        display_name: "Every Windows setting".into(),
        version: 7,
        scope: scope(),
        settings: settings(),
        enforcement: Enforcement::Enforce,
        windows: Some(WindowsSettings {
            registry: vec![
                registry(
                    RegistryHive::LocalMachine,
                    Some("String"),
                    Some(RegistryValue::String("text".into())),
                    RegistryAction::Set,
                ),
                registry(
                    RegistryHive::CurrentUser,
                    Some("ExpandString"),
                    Some(RegistryValue::ExpandString("%SystemRoot%".into())),
                    RegistryAction::Set,
                ),
                registry(
                    RegistryHive::Users,
                    Some("Dword"),
                    Some(RegistryValue::Dword(u32::MAX)),
                    RegistryAction::Set,
                ),
                registry(
                    RegistryHive::ClassesRoot,
                    Some("Qword"),
                    Some(RegistryValue::Qword(1 << 40)),
                    RegistryAction::Set,
                ),
                registry(
                    RegistryHive::LocalMachine,
                    Some("MultiString"),
                    Some(RegistryValue::MultiString(vec!["a".into(), "b".into()])),
                    RegistryAction::Set,
                ),
                registry(
                    RegistryHive::LocalMachine,
                    Some("Binary"),
                    Some(RegistryValue::Binary(vec![0, 1, 255])),
                    RegistryAction::Set,
                ),
                // No name: the default value of the key.
                registry(
                    RegistryHive::LocalMachine,
                    None,
                    Some(RegistryValue::String("default".into())),
                    RegistryAction::Set,
                ),
                registry(
                    RegistryHive::LocalMachine,
                    Some("Old"),
                    None,
                    RegistryAction::Delete,
                ),
            ],
            local_accounts: vec![
                AccountDirective {
                    username: "alice".into(),
                    action: AccountAction::Create,
                    claim_subject_urn: Some(PERSON.into()),
                    full_name: Some("Alice Example".into()),
                    description: Some("Created by DDS".into()),
                    groups: vec!["Users".into(), "Remote Desktop Users".into()],
                    password_never_expires: Some(true),
                },
                account("bob", AccountAction::Delete),
                account("carol", AccountAction::Disable),
                account("dave", AccountAction::Enable),
            ],
            password_policy: Some(PasswordPolicy {
                min_length: Some(12),
                max_age_days: Some(90),
                min_age_days: Some(0),
                history_size: Some(5),
                complexity_required: Some(true),
                lockout_threshold: Some(10),
                lockout_duration_minutes: Some(15),
            }),
            services: vec![
                service(ServiceAction::Configure, Some(ServiceStartType::Boot)),
                service(ServiceAction::Configure, Some(ServiceStartType::System)),
                service(ServiceAction::Configure, Some(ServiceStartType::Automatic)),
                service(ServiceAction::Configure, Some(ServiceStartType::Manual)),
                service(ServiceAction::Configure, Some(ServiceStartType::Disabled)),
                service(ServiceAction::Start, None),
                service(ServiceAction::Stop, None),
            ],
        }),
    }
}

fn macos_policy() -> MacOsPolicyDocument {
    let account = |username: &str, action| MacAccountDirective {
        username: username.into(),
        action,
        full_name: None,
        shell: None,
        admin: None,
        hidden: None,
        groups: vec![],
    };
    let launchd = |action| LaunchdDirective {
        label: "com.example.agent".into(),
        plist_path: "/Library/LaunchDaemons/com.example.agent.plist".into(),
        enabled: Some(true),
        action,
    };
    let profile = "<plist version=\"1.0\"><dict/></plist>";
    MacOsPolicyDocument {
        published_at: Some(1_798_600_000),
        policy_id: "testdata/macos".into(),
        display_name: "Every macOS setting".into(),
        version: 7,
        scope: scope(),
        settings: settings(),
        enforcement: Enforcement::Enforce,
        macos: Some(MacOsSettings {
            preferences: vec![
                PreferenceDirective {
                    domain: "com.apple.screensaver".into(),
                    key: "idleTime".into(),
                    value: Some(serde_json::json!(300)),
                    scope: PreferenceScope::System,
                    action: PreferenceAction::Set,
                },
                PreferenceDirective {
                    domain: "com.example.app".into(),
                    key: "Old".into(),
                    value: None,
                    scope: PreferenceScope::UserTemplate,
                    action: PreferenceAction::Delete,
                },
            ],
            local_accounts: vec![
                MacAccountDirective {
                    username: "alice".into(),
                    action: MacAccountAction::Create,
                    full_name: Some("Alice Example".into()),
                    shell: Some("/bin/zsh".into()),
                    admin: Some(false),
                    hidden: Some(false),
                    groups: vec!["staff".into(), "com.apple.access_ssh".into()],
                },
                account("bob", MacAccountAction::Delete),
                account("carol", MacAccountAction::Disable),
                account("dave", MacAccountAction::Enable),
                account("erin", MacAccountAction::Modify),
            ],
            launchd: vec![
                launchd(LaunchdAction::Load),
                launchd(LaunchdAction::Unload),
                launchd(LaunchdAction::Kickstart),
                launchd(LaunchdAction::Configure),
            ],
            profiles: [ProfileAction::Install, ProfileAction::Remove]
                .map(|action| ProfileDirective {
                    identifier: "com.example.profile".into(),
                    display_name: "Example profile".into(),
                    payload_sha256: hex_sha256(profile),
                    mobileconfig_b64: STANDARD.encode(profile),
                    action,
                })
                .to_vec(),
        }),
    }
}

fn linux_policy() -> LinuxPolicyDocument {
    let user = |username: &str, action| LinuxUserDirective {
        username: username.into(),
        action,
        uid: None,
        shell: None,
        groups: vec![],
        full_name: None,
        claim_subject_urn: None,
    };
    let unit = |action, dropin: Option<(&str, Option<&str>)>| LinuxSystemdDirective {
        unit: "example.service".into(),
        action,
        dropin_name: dropin.map(|(name, _)| name.into()),
        dropin_content: dropin.and_then(|(_, content)| content.map(Into::into)),
    };
    let sudoers = "%lab ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n";
    let file = "managed by DDS\n";
    LinuxPolicyDocument {
        published_at: Some(1_798_600_000),
        policy_id: "testdata/linux".into(),
        display_name: "Every Linux setting".into(),
        version: 7,
        scope: scope(),
        settings: settings(),
        enforcement: Enforcement::Enforce,
        linux: Some(LinuxSettings {
            local_users: vec![
                LinuxUserDirective {
                    username: "dds-alice".into(),
                    action: LinuxUserAction::Create,
                    uid: Some(2001),
                    shell: Some("/bin/bash".into()),
                    groups: vec!["sudo".into()],
                    full_name: Some("Alice Example".into()),
                    claim_subject_urn: Some(PERSON.into()),
                },
                user("dds-bob", LinuxUserAction::Delete),
                user("dds-carol", LinuxUserAction::Disable),
                user("dds-dave", LinuxUserAction::Enable),
                user("dds-erin", LinuxUserAction::Modify),
            ],
            // Empty content removes the file.
            sudoers: [("dds-lab", sudoers), ("dds-old", "")]
                .map(|(filename, content)| LinuxSudoersDirective {
                    filename: filename.into(),
                    content: content.into(),
                    content_sha256: hex_sha256(content),
                })
                .to_vec(),
            // The agent writes only under a few prefixes, /etc/dds/ among them.
            files: vec![
                LinuxFileDirective {
                    path: "/etc/dds/example/motd".into(),
                    action: LinuxFileAction::Set,
                    content_b64: Some(STANDARD.encode(file)),
                    content_sha256: Some(hex_sha256(file)),
                    owner: Some("root:root".into()),
                    mode: Some("0640".into()),
                },
                LinuxFileDirective {
                    path: "/etc/dds/example/old".into(),
                    action: LinuxFileAction::Delete,
                    content_b64: None,
                    content_sha256: None,
                    owner: None,
                    mode: None,
                },
                LinuxFileDirective {
                    path: "/etc/dds/example/conf.d".into(),
                    action: LinuxFileAction::EnsureDir,
                    content_b64: None,
                    content_sha256: None,
                    owner: Some("root:root".into()),
                    mode: Some("0755".into()),
                },
            ],
            systemd: vec![
                unit(LinuxSystemdAction::Enable, None),
                unit(LinuxSystemdAction::Disable, None),
                unit(LinuxSystemdAction::Start, None),
                unit(LinuxSystemdAction::Stop, None),
                unit(LinuxSystemdAction::Restart, None),
                unit(LinuxSystemdAction::Mask, None),
                unit(LinuxSystemdAction::Unmask, None),
                unit(
                    LinuxSystemdAction::ConfigureDropin,
                    Some(("50-dds", Some("[Service]\nRestart=always\n"))),
                ),
                unit(LinuxSystemdAction::RemoveDropin, Some(("50-dds", None))),
            ],
            packages: vec![
                LinuxPackageDirective {
                    name: "curl".into(),
                    action: LinuxPackageAction::Install,
                    version: Some("8.5.0".into()),
                },
                LinuxPackageDirective {
                    name: "telnet".into(),
                    action: LinuxPackageAction::Remove,
                    version: None,
                },
            ],
            sysctl: vec![
                SysctlDirective {
                    key: "net.ipv4.ip_forward".into(),
                    value: Some("0".into()),
                    action: SysctlAction::Set,
                },
                SysctlDirective {
                    key: "net.ipv4.tcp_syncookies".into(),
                    value: None,
                    action: SysctlAction::Delete,
                },
            ],
            ssh: Some(SshdPolicy {
                password_authentication: Some(false),
                permit_root_login: Some("no".into()),
                pubkey_authentication: Some(true),
                allow_users: vec!["dds-alice".into()],
                allow_groups: vec!["sudo".into()],
            }),
        }),
    }
}

fn software_assignment() -> SoftwareAssignment {
    SoftwareAssignment {
        published_at: Some(1_798_600_000),
        package_id: "com.example.editor".into(),
        display_name: "Example Editor".into(),
        version: "5.2.1".into(),
        source: "https://downloads.example.com/editor-5.2.1.msi".into(),
        sha256: hex_sha256("editor"),
        action: InstallAction::Install,
        scope: scope(),
        silent: true,
        pre_install_script: Some("echo before".into()),
        post_install_script: Some("echo after".into()),
        uninstall_script: Some("echo remove".into()),
        publisher_identity: Some(PublisherIdentity::Authenticode {
            subject: "CN=Example Ltd".into(),
            root_thumbprint: Some("ab".repeat(20)),
        }),
        enforcement: Enforcement::Enforce,
    }
}

/// `document` is what the committed file says, and the file reads back.
#[track_caller]
fn check<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(file: &str, document: T) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../platform/testdata")
        .join(file);
    let ours = serde_json::to_value(&document).unwrap();
    // On purpose only; an ordinary run never writes.
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        let text = serde_json::to_string_pretty(&ours).unwrap() + "\n";
        std::fs::write(&path, text).unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let committed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        committed, ours,
        "\n{file} no longer matches the Rust type. If the change is intended, see the top of \
         dds-domain/tests/agent_fixtures.rs."
    );
    assert_eq!(serde_json::from_value::<T>(committed).unwrap(), document);
}

#[test]
fn windows_policy_matches_the_committed_file() {
    check("windows-policy.json", windows_policy());
}

#[test]
fn macos_policy_matches_the_committed_file() {
    check("macos-policy.json", macos_policy());
}

#[test]
fn linux_policy_matches_the_committed_file() {
    check("linux-policy.json", linux_policy());
}

#[test]
fn software_assignment_matches_the_committed_file() {
    check("software-assignment.json", software_assignment());
}
