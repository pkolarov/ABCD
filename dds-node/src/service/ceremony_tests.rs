//! The administrator's journeys through [`LocalService`]: first setup,
//! enrolling, approving, offboarding, and what the node reports about
//! them. Every ceremony here is a real one, signed by a software key.

use super::*;
use dds_domain::fido2::{build_assertion_auth_data, build_packed_self_attestation};
use dds_store::MemoryBackend;
use ed25519_dalek::{Signer, SigningKey};
use rand::SeedableRng;
use rand::rngs::{OsRng, StdRng};
use sha2::Digest;
use std::sync::{Arc, RwLock};

const RP: &str = "dds.local";
/// User-verified flag of the authenticator data.
const UV: u8 = 0x04;

/// A person's security key.
struct Key {
    sk: SigningKey,
    id: Vec<u8>,
    uses: u32,
}

impl Key {
    fn new(id: &str) -> Self {
        Self {
            sk: SigningKey::generate(&mut OsRng),
            id: id.as_bytes().to_vec(),
            uses: 0,
        }
    }

    fn credential_id(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.id)
    }

    fn registration(&self, name: &str) -> EnrollUserRequest {
        EnrollUserRequest {
            label: name.to_lowercase().replace(' ', "-"),
            credential_id: self.credential_id(),
            attestation_object: build_packed_self_attestation(RP, &self.id, &self.sk, &[0u8; 32]),
            client_data_hash: vec![0u8; 32],
            rp_id: RP.into(),
            display_name: name.into(),
            authenticator_type: "cross-platform".into(),
            challenge_id: None,
            client_data_json: None,
        }
    }

    /// Touch the key; without `pin` only presence is proven.
    fn sign(&mut self, svc: &mut LocalService<MemoryBackend>, pin: bool) -> Touch {
        self.uses += 1;
        let challenge_id = format!("ch-{}-{}", self.credential_id(), self.uses);
        let challenge: [u8; 32] = sha2::Sha256::digest(challenge_id.as_bytes()).into();
        svc.store_mut()
            .put_challenge(&challenge_id, &challenge, now_epoch() + 600)
            .unwrap();
        let client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{RP}"}}"#,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge)
        );
        let mut auth_data = build_assertion_auth_data(RP, self.uses);
        if !pin {
            auth_data[32] &= !UV;
        }
        let hash = sha2::Sha256::digest(client_data.as_bytes()).to_vec();
        let signed = [auth_data.as_slice(), &hash].concat();
        Touch {
            credential_id: self.credential_id(),
            challenge_id,
            client_data_hash: hash,
            client_data_json: client_data.into_bytes(),
            signature: self.sk.sign(&signed).to_bytes().to_vec(),
            authenticator_data: auth_data,
        }
    }
}

struct Touch {
    credential_id: String,
    challenge_id: String,
    client_data_hash: Vec<u8>,
    client_data_json: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
}

/// A machine with its data directory and config file.
struct Machine {
    svc: LocalService<MemoryBackend>,
    dir: tempfile::TempDir,
}

impl Machine {
    /// Fresh: no administrator, setup unlocked.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dds.toml"), "[domain]\nname = \"acme\"\n").unwrap();
        std::fs::write(dir.path().join(".bootstrap"), "").unwrap();
        let svc = Self::start(&dir, BTreeSet::new());
        Self { svc, dir }
    }

    fn start(dir: &tempfile::TempDir, roots: BTreeSet<String>) -> LocalService<MemoryBackend> {
        let mut svc = LocalService::new(
            // The same on every start: it encrypts the admin's key.
            Identity::generate("node", &mut StdRng::seed_from_u64(1)),
            Arc::new(RwLock::new(TrustGraph::new())),
            roots,
            MemoryBackend::new(),
        );
        svc.set_verify_fido2(true);
        svc.set_data_dir(dir.path().to_path_buf());
        svc.set_config_path(dir.path().join("dds.toml"));
        svc
    }

    /// With an administrator set up the normal way.
    fn with_admin() -> (Self, Key, String) {
        let mut m = Self::new();
        let key = Key::new("admin-key");
        let urn = m
            .svc
            .admin_setup(key.registration("Ada Admin"))
            .unwrap()
            .urn;
        (m, key, urn)
    }

    fn config(&self) -> toml_edit::DocumentMut {
        std::fs::read_to_string(self.dir.path().join("dds.toml"))
            .unwrap()
            .parse()
            .unwrap()
    }

    fn configured_roots(&self) -> BTreeSet<String> {
        self.configured("trusted_roots")
    }

    fn configured(&self, setting: &str) -> BTreeSet<String> {
        self.config()
            .get(setting)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().map(|u| u.as_str().unwrap().to_string()).collect())
            .unwrap_or_default()
    }

    /// Make the config file impossible to save.
    fn break_config(&mut self) {
        self.svc
            .set_config_path(self.dir.path().join("missing").join("dds.toml"));
    }

    fn repair_config(&mut self) {
        self.svc.set_config_path(self.dir.path().join("dds.toml"));
    }

    fn enroll(&mut self, key: &Key, name: &str) -> String {
        self.svc.enroll_user(key.registration(name)).unwrap().urn
    }

    fn vouch(
        &mut self,
        key: &mut Key,
        subject: &str,
        purpose: Option<&str>,
    ) -> Result<AdminVouchResult, ServiceError> {
        let t = key.sign(&mut self.svc, true);
        self.vouch_with(t, subject, purpose)
    }

    fn vouch_with(
        &mut self,
        t: Touch,
        subject: &str,
        purpose: Option<&str>,
    ) -> Result<AdminVouchResult, ServiceError> {
        self.svc.admin_vouch(AdminVouchRequest {
            subject_urn: subject.into(),
            credential_id: t.credential_id,
            challenge_id: t.challenge_id,
            client_data_hash: t.client_data_hash,
            client_data_json: Some(t.client_data_json),
            authenticator_data: t.authenticator_data,
            signature: t.signature,
            purpose: purpose.map(str::to_string),
        })
    }

    fn revoke(
        &mut self,
        key: &mut Key,
        subject: &str,
        purpose: Option<&str>,
    ) -> Result<AdminRevokeVouchResult, ServiceError> {
        let t = key.sign(&mut self.svc, true);
        self.revoke_with(t, subject, purpose)
    }

    fn revoke_with(
        &mut self,
        t: Touch,
        subject: &str,
        purpose: Option<&str>,
    ) -> Result<AdminRevokeVouchResult, ServiceError> {
        self.svc.admin_revoke_vouch(AdminRevokeVouchRequest {
            subject_urn: subject.into(),
            credential_id: t.credential_id,
            challenge_id: t.challenge_id,
            client_data_hash: t.client_data_hash,
            client_data_json: Some(t.client_data_json),
            authenticator_data: t.authenticator_data,
            signature: t.signature,
            purpose: purpose.map(str::to_string),
        })
    }

    fn sign_in(&mut self, key: &mut Key) -> Result<SessionResult, ServiceError> {
        let t = key.sign(&mut self.svc, true);
        self.svc
            .issue_session_from_assertion(AssertionSessionRequest {
                subject_urn: None,
                credential_id: t.credential_id,
                challenge_id: t.challenge_id,
                client_data_hash: t.client_data_hash,
                client_data_json: Some(t.client_data_json),
                authenticator_data: t.authenticator_data,
                signature: t.signature,
                duration_secs: None,
            })
    }

    fn tokens(&self) -> usize {
        self.svc.store.count_tokens(None).unwrap()
    }

    fn warnings(&self) -> Vec<String> {
        self.svc.status("peer", 0, 0, 0).unwrap().warnings
    }

    /// A user-auth registration that expires at `exp`, as if it had been
    /// made on another machine long ago.
    fn foreign_user(&mut self, name: &str, key: &Key, exp: u64) -> Identity {
        let who = Identity::generate(name, &mut OsRng);
        let r = key.registration(name);
        let mut payload = self.svc.make_attest_payload(&who);
        payload.exp = Some(exp);
        UserAuthAttestation {
            credential_id: r.credential_id,
            attestation_object: r.attestation_object,
            client_data_hash: r.client_data_hash,
            rp_id: r.rp_id,
            user_display_name: r.display_name,
            authenticator_type: r.authenticator_type,
        }
        .embed(&mut payload)
        .unwrap();
        self.replicate(Token::sign(payload, &who.signing_key).unwrap());
        who
    }

    fn replicate(&mut self, token: Token) {
        self.svc
            .trust_graph
            .write()
            .unwrap()
            .add_token(token)
            .unwrap();
    }

    /// An approval by an administrator who works on another machine.
    fn foreign_vouch(&mut self, by: &Identity, subject: &str, purpose: &str, exp: u64) {
        let hash = {
            let g = self.svc.trust_graph.read().unwrap();
            g.tokens_issued_by(subject)[0].payload_hash()
        };
        let payload = TokenPayload {
            iss: by.id.to_urn(),
            iss_key: by.public_key.clone(),
            jti: format!("vouch-{}", Uuid::new_v4().simple()),
            sub: subject.into(),
            kind: TokenKind::Vouch,
            purpose: Some(purpose.into()),
            vch_iss: Some(subject.into()),
            vch_sum: Some(hash),
            revokes: None,
            iat: now_epoch(),
            exp: Some(exp),
            body_type: None,
            body_cbor: None,
        };
        self.replicate(Token::sign(payload, &by.signing_key).unwrap());
    }
}

fn refusal(e: ServiceError) -> Refusal {
    match e {
        ServiceError::Refused(r) => *r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(r: Result<T, ServiceError>, code: RefusalCode) -> Refusal {
    let r = refusal(r.expect_err("must be refused"));
    assert_eq!(r.code, code, "{}", r.detail);
    // Shown to people: a sentence, without the vocabulary of the log.
    assert!(r.message.ends_with('.'), "{}", r.message);
    let words = r.message.replace("urn:vouchsafe", "");
    for jargon in ["trust graph", "vouch", "attestation", "UV", "ServiceError"] {
        assert!(!words.contains(jargon), "{jargon}: {}", r.message);
    }
    r
}

const YEAR: u64 = 365 * 86_400;

// ---------- admin setup ----------

#[test]
fn admin_setup_survives_a_restart_and_closes_itself() {
    let (mut m, mut key, urn) = Machine::with_admin();
    assert_eq!(m.configured_roots(), [urn.clone()].into());
    assert_eq!(
        m.config()["bootstrap_admin_urn"].as_str(),
        Some(urn.as_str())
    );
    assert!(!m.dir.path().join(".bootstrap").exists());

    // The administrator's token is what a restart reloads from the store.
    let token = m
        .svc
        .store
        .get_token(
            &m.svc.trust_graph.read().unwrap().tokens_issued_by(&urn)[0]
                .payload
                .jti,
        )
        .unwrap();
    m.svc = Machine::start(&m.dir, m.configured_roots());
    m.svc.set_bootstrap_admin_urn(Some(urn.clone()));
    m.replicate(token);
    let user = m.enroll(&Key::new("user"), "Bob");
    assert_eq!(m.vouch(&mut key, &user, None).unwrap().admin_urn, urn);

    std::fs::write(m.dir.path().join(".bootstrap"), "").unwrap();
    let r = assert_refused(
        m.svc.admin_setup(Key::new("k2").registration("Eve")),
        RefusalCode::AdminExists,
    );
    assert!(
        r.message.contains("already has an administrator")
            && r.message.ends_with(HostOs::current().next_admin_setup()),
        "{}",
        r.message
    );
}

#[test]
fn admin_setup_needs_to_be_unlocked_first() {
    let mut m = Machine::new();
    std::fs::remove_file(m.dir.path().join(".bootstrap")).unwrap();
    let r = assert_refused(
        m.svc.admin_setup(Key::new("k").registration("Ada")),
        RefusalCode::SetupNotOpened,
    );
    assert_eq!(
        r.message,
        format!(
            "Admin setup is locked on this machine. {}",
            HostOs::current().first_admin_setup()
        )
    );
    assert_eq!(m.tokens(), 0);
}

#[test]
fn admin_setup_with_a_bad_key_changes_nothing() {
    let mut m = Machine::new();
    let mut req = Key::new("k").registration("Ada");
    req.attestation_object = vec![1, 2, 3];
    assert!(matches!(
        m.svc.admin_setup(req),
        Err(ServiceError::Fido2(_))
    ));
    assert!(m.svc.admin_setup_available());
    assert_eq!((m.tokens(), m.configured_roots().len()), (0, 0));
}

#[test]
fn admin_setup_that_cannot_be_saved_is_undone_and_can_be_repeated() {
    let mut m = Machine::new();
    let key = Key::new("k");
    m.break_config();
    let r = assert_refused(
        m.svc.admin_setup(key.registration("Ada")),
        RefusalCode::SetupNotSaved,
    );
    assert!(r.message.contains("Nothing was changed"), "{}", r.message);
    assert!(m.svc.admin_setup_available(), "setup must still be open");
    assert_eq!(m.tokens(), 0);
    assert_eq!(m.svc.trust_graph.read().unwrap().token_count(), 0);
    let keys = std::fs::read_dir(m.dir.path().join("admin_keys")).unwrap();
    assert_eq!(keys.count(), 0, "the unused signing key must not stay");

    m.repair_config();
    let urn = m.svc.admin_setup(key.registration("Ada")).unwrap().urn;
    assert_eq!(m.configured_roots(), [urn].into());
}

// ---------- enrolling ----------

#[test]
fn labels_that_break_the_identity_are_refused() {
    let mut m = Machine::new();
    for label in ["", " ", "jane smith", "jane\n", "a\tb", &"x".repeat(254)] {
        let mut req = Key::new("k").registration("Jane");
        req.label = label.into();
        let r = assert_refused(m.svc.enroll_user(req), RefusalCode::InvalidLabel);
        assert!(
            r.message.contains("for example 'jane-smith'"),
            "{}",
            r.message
        );
    }
    assert_eq!(m.tokens(), 0);
    // What the shipped scripts and people send.
    for label in ["mac-01.corp.example.com", "DESKTOP-7Q2", "zoë", "a_b"] {
        let mut req = Key::new(label).registration("Jane");
        req.label = label.into();
        let urn = m.svc.enroll_user(req).unwrap().urn;
        assert!(m.svc.is_enrolled_user(&urn), "{label} must be listed");
    }
    for name in ["", "  ", "Jane\r\nSmith"] {
        let mut req = Key::new("k").registration("Jane");
        req.display_name = name.into();
        assert_refused(m.svc.enroll_user(req), RefusalCode::InvalidRequest);
    }
}

#[test]
fn device_enrolment_checks_label_and_names() {
    let mut m = Machine::new();
    let req = |label: &str, hostname: &str| EnrollDeviceRequest {
        label: label.into(),
        device_id: "DDS-MACOS-LAB1".into(),
        hostname: hostname.into(),
        os: "macOS".into(),
        os_version: "26".into(),
        tpm_ek_hash: None,
        org_unit: None,
        tags: vec![],
    };
    assert_refused(
        m.svc.enroll_device(req("lab 1", "lab1")),
        RefusalCode::InvalidLabel,
    );
    assert_refused(
        m.svc.enroll_device(req("lab1", " ")),
        RefusalCode::InvalidRequest,
    );
    assert_eq!(m.tokens(), 0);
    assert!(m.svc.enroll_device(req("lab1.corp", "lab1.corp")).is_ok());
}

/// Before, a token the trust graph refused was still written to the store
/// and reported as success.
#[test]
fn a_token_the_graph_refuses_is_not_stored() {
    let mut m = Machine::new();
    let who = Identity::generate("mallory", &mut OsRng);
    let mut token = Token::sign(m.svc.make_attest_payload(&who), &who.signing_key).unwrap();
    token.payload.sub = "urn:vouchsafe:someone.else".into();
    assert!(m.svc.admit_local_token(&token).is_err());
    assert_eq!(m.tokens(), 0);
    assert_eq!(m.svc.trust_graph.read().unwrap().token_count(), 0);
}

#[test]
fn enrolling_the_same_key_again_names_the_existing_entry() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let key = Key::new("bob");
    let first = m.enroll(&key, "Bob Novak");

    // Waiting for approval, on this machine: a retry.
    let r = assert_refused(
        m.svc.enroll_user(key.registration("Bob Novak")),
        RefusalCode::AlreadyEnrolled,
    );
    assert_eq!(r.facts, [("existing_urn", first.clone().into())]);
    assert!(
        r.message.contains("'Bob Novak'") && r.message.contains("waiting for approval"),
        "{}",
        r.message
    );

    m.vouch(&mut admin, &first, None).unwrap();
    let r = assert_refused(
        m.svc.enroll_user(key.registration("Robert")),
        RefusalCode::AlreadyEnrolled,
    );
    assert!(r.message.contains(", approved)"), "{}", r.message);

    // On purpose.
    let second = m
        .svc
        .enroll_user_allowing_duplicate(key.registration("Robert"))
        .unwrap()
        .urn;
    assert_ne!(first, second);

    // The administrator's own key is taken too.
    assert_refused(
        m.svc.enroll_user(admin.registration("Ada Again")),
        RefusalCode::AlreadyEnrolled,
    );
}

#[test]
fn an_offboarded_person_can_register_the_same_key_again() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let mut key = Key::new("bob");
    let first = m.enroll(&key, "Bob");
    m.vouch(&mut admin, &first, None).unwrap();
    m.revoke(&mut admin, &first, None).unwrap();

    let second = m.enroll(&key, "Bob");
    assert_refused(m.sign_in(&mut key), RefusalCode::NotApproved);
    m.vouch(&mut admin, &second, None).unwrap();
    m.sign_in(&mut key).expect("approved again");
}

/// The status report asks people whose registration runs out to register
/// again before that. They have to be able to do so while they still have
/// access.
#[test]
fn a_registration_about_to_run_out_can_be_renewed() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let mut key = Key::new("bob");
    let soon = now_epoch() + 30 * 86_400;
    let old = m.foreign_user("bob", &key, soon).id.to_urn();
    m.vouch(&mut admin, &old, None).unwrap();
    assert!(
        m.warnings()[0].contains("Register and approve them again before then"),
        "{:?}",
        m.warnings()
    );

    let new = m.enroll(&key, "Bob");
    m.sign_in(&mut key).expect("still in with the old one");
    m.vouch(&mut admin, &new, None).unwrap();
    assert_refused(
        m.svc.enroll_user(key.registration("Bob")),
        RefusalCode::AlreadyEnrolled,
    );
}

/// The node's own permission to publish, made a while ago.
fn publishing_right(m: &mut Machine, purpose: &str, exp: u64) {
    let mut attest = m.svc.make_attest_payload(&m.svc.node_identity);
    attest.exp = Some(exp);
    let key = m.svc.node_identity.signing_key.clone();
    let attest = Token::sign(attest, &key).unwrap();
    let mut vouch = m
        .svc
        .build_node_self_vouch(&attest.payload_hash(), purpose)
        .unwrap()
        .payload;
    vouch.exp = Some(exp + 86_400);
    m.replicate(attest);
    m.replicate(Token::sign(vouch, &key).unwrap());
}

fn windows_policy(id: &str) -> WindowsPolicyDocument {
    serde_json::from_value(serde_json::json!({
        "policy_id": id, "display_name": "Passwords", "version": 1, "scope": {},
        "settings": [], "enforcement": "Enforce",
        "windows": { "password_policy": { "min_length": 12 } },
    }))
    .unwrap()
}

/// Everything a machine published stops applying when its permission runs
/// out, however new it is. Publishing has to renew the permission in time,
/// and until then somebody has to be told.
#[test]
fn a_permission_to_publish_about_to_run_out_is_announced_and_renewed() {
    let purpose = dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS;
    let mut m = Machine::new();
    let urn = m.svc.node_urn();
    m.svc.trusted_roots.insert(urn);
    let soon = now_epoch() + 20 * 86_400;
    publishing_right(&mut m, purpose, soon);
    assert_eq!(m.warnings(), [""; 0], "nothing is published yet");

    let policy = m
        .svc
        .build_policy_attestation(&windows_policy("p"))
        .unwrap();
    m.replicate(policy);
    let w = m.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("permission to publish Windows policies runs out on")
            && w[0].contains(&utc_date(soon))
            && w[0].contains("Publish one of them again on this machine"),
        "{w:?}"
    );

    let next = m
        .svc
        .build_policy_attestation(&windows_policy("q"))
        .unwrap();
    let batch = m.svc.plan_policy_publish(next, purpose).unwrap();
    assert_eq!(batch.len(), 3, "with a new permission");
    for token in batch {
        m.replicate(token);
    }
    assert_eq!(m.warnings(), [""; 0]);
    let next = m
        .svc
        .build_policy_attestation(&windows_policy("r"))
        .unwrap();
    assert_eq!(m.svc.plan_policy_publish(next, purpose).unwrap().len(), 1);
}

/// Most machines get that permission from an administrator, who then has
/// to approve them again.
#[test]
fn an_administrator_can_renew_a_permission_to_publish_in_time() {
    let purpose = dds_core::token::purpose::POLICY_PUBLISHER_WINDOWS;
    let (mut m, mut admin, _) = Machine::with_admin();
    let urn = m.svc.node_urn();
    let soon = now_epoch() + 20 * 86_400;
    let mut attest = m.svc.make_attest_payload(&m.svc.node_identity);
    // Sorts before every other registration of this machine.
    attest.jti = "a".into();
    attest.exp = Some(soon);
    let key = m.svc.node_identity.signing_key.clone();
    m.replicate(Token::sign(attest, &key).unwrap());
    m.vouch(&mut admin, &urn, Some(purpose)).unwrap();
    let policy = m
        .svc
        .build_policy_attestation(&windows_policy("p"))
        .unwrap();
    m.replicate(policy);

    let w = m.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    let command = format!("--subject-urn {urn} --purpose {purpose}");
    assert!(
        w[0].contains(&utc_date(soon)) && w[0].contains(&command),
        "{w:?}"
    );
    m.vouch(&mut admin, &urn, Some(purpose)).unwrap();
    assert_eq!(m.warnings(), [""; 0], "bound to the newer registration");
}

#[test]
fn a_machine_that_was_registered_again_is_not_announced() {
    let (mut m, _, _) = Machine::with_admin();
    let register = |m: &mut Machine, hostname: &str, days: u64| {
        let ident = Identity::generate("lab-1", &mut rand::rngs::OsRng);
        let mut payload = m.svc.make_attest_payload(&ident);
        let r = device("lab-1");
        DeviceJoinDocument {
            device_id: r.device_id,
            hostname: hostname.into(),
            os: r.os,
            os_version: r.os_version,
            tpm_ek_hash: None,
            org_unit: None,
            tags: r.tags,
        }
        .embed(&mut payload)
        .unwrap();
        payload.exp = Some(now_epoch() + days * 86_400);
        m.replicate(Token::sign(payload, &ident.signing_key).unwrap());
    };
    register(&mut m, "Lab-1.local", 20);
    let w = m.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("registration of 1 machine")
            && w[0].contains("`sudo dds-node provision --resume`"),
        "{w:?}"
    );
    register(&mut m, "lab-1", 365);
    assert_eq!(m.warnings(), [""; 0]);
}

/// Without an assignment, Windows machines uninstall what DDS installed.
#[test]
fn software_about_to_run_out_is_announced() {
    let purpose = dds_core::token::purpose::SOFTWARE_PUBLISHER;
    let mut m = Machine::new();
    let urn = m.svc.node_urn();
    m.svc.trusted_roots.insert(urn);
    publishing_right(&mut m, purpose, now_epoch() + YEAR);
    let mut assign = |tag: &str, enforcement: &str, age: u64, exp: u64| {
        let doc: SoftwareAssignment = serde_json::from_value(serde_json::json!({
            "package_id": "com.example.editor", "display_name": "Editor", "version": "1",
            "source": "https://example.com/editor.msi", "sha256": "ab".repeat(32),
            "action": "Install", "scope": { "device_tags": [tag] }, "silent": true,
            "enforcement": enforcement,
        }))
        .unwrap();
        let mut payload = m.svc.build_policy_attestation(&doc).unwrap().payload;
        payload.iat = now_epoch() - age;
        payload.exp = Some(now_epoch() + exp);
        let token = Token::sign(payload, &m.svc.node_identity.signing_key).unwrap();
        m.replicate(token);
        m.warnings()
    };
    let w = assign("lab", "Enforce", 300, 20 * 86_400);
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].starts_with("1 software assignment runs out from")
            && w[0].contains("uninstall")
            && w[0].contains("Publish it again before then"),
        "{w:?}"
    );
    let w = assign("office", "Enforce", 300, 25 * 86_400);
    assert!(w[0].starts_with("2 software assignments run out"), "{w:?}");
    // Renewed, and withdrawn.
    let w = assign("lab", "Enforce", 200, YEAR);
    assert!(w[0].starts_with("1 software assignment runs"), "{w:?}");
    assert_eq!(assign("office", "Disabled", 200, 25 * 86_400), [""; 0]);
}

/// Any admitted peer can publish a copy of somebody's public credential
/// ID. It must not stop that person from enrolling.
#[test]
fn an_unapproved_copy_from_a_peer_does_not_block_enrolment() {
    let (mut m, _, _) = Machine::with_admin();
    let key = Key::new("bob");
    m.foreign_user("squatter", &key, now_epoch() + YEAR);
    m.enroll(&key, "Bob");
}

// ---------- approving ----------

#[test]
fn unknown_purposes_are_refused_before_the_key_is_used() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");
    for (typed, meant) in [
        ("dds:sesion", Some("'dds:session'")),
        ("dds:Admin", Some("'dds:admin'")),
        (
            "dds:admin-vouch:dds:sesion",
            Some("'dds:admin-vouch:dds:session'"),
        ),
        ("sign-in please", None),
        ("", None),
    ] {
        let touch = admin.sign(&mut m.svc, true);
        let challenge = touch.challenge_id.clone();
        let r = assert_refused_naming_purposes(m.vouch_with(touch, &user, Some(typed)));
        match meant {
            Some(s) => assert!(
                r.message.contains(&format!("Did you mean {s}?")),
                "{}",
                r.message
            ),
            None => assert!(r.message.contains("dds:session"), "{}", r.message),
        }
        assert!(
            m.svc
                .store_mut()
                .consume_challenge(&challenge, now_epoch())
                .is_ok(),
            "the ceremony must not be spent on a typing mistake"
        );
    }
    // Still unapproved: any purpose at all would have let Bob sign in.
    let g = m.svc.trust_graph.read().unwrap();
    assert!(g.vouch_summaries_for_subject(&user).is_empty());
}

/// Purposes contain words that are otherwise kept from people.
fn assert_refused_naming_purposes(r: Result<AdminVouchResult, ServiceError>) -> Refusal {
    let r = refusal(r.expect_err("must be refused"));
    assert_eq!(r.code, RefusalCode::UnknownPurpose);
    assert!(
        r.message.ends_with("Nothing was approved."),
        "{}",
        r.message
    );
    r
}

#[test]
fn every_purpose_the_docs_name_can_be_granted() {
    let (mut m, mut admin, _) = Machine::with_admin();
    for (i, purpose) in [
        "dds:session",
        "dds:policy-publisher-windows",
        "dds:policy-publisher-macos",
        "dds:policy-publisher-linux",
        "dds:software-publisher",
        "dds:dds-self-update-publisher",
        "dds:device-scope",
        "dds:group:backend",
        "dds:admin-vouch:dds:session",
        "dds:admin",
    ]
    .into_iter()
    .enumerate()
    {
        let user = m.enroll(&Key::new(&format!("k{i}")), &format!("User {i}"));
        m.vouch(&mut admin, &user, Some(purpose))
            .unwrap_or_else(|e| panic!("{purpose}: {e}"));
    }
}

#[test]
fn approving_without_a_pin_says_so() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");
    let touch = admin.sign(&mut m.svc, false);
    let r = assert_refused(m.vouch_with(touch, &user, None), RefusalCode::PinRequired);
    assert!(
        r.message.contains("needs your PIN or fingerprint"),
        "{}",
        r.message
    );
    let touch = admin.sign(&mut m.svc, false);
    assert_refused(m.revoke_with(touch, &user, None), RefusalCode::PinRequired);
}

#[test]
fn approving_with_the_wrong_key_or_for_nobody_is_explained() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let mut bob = Key::new("bob");
    let user = m.enroll(&bob, "Bob");
    assert_refused(m.vouch(&mut bob, &user, None), RefusalCode::NotADomainAdmin);
    assert_refused(
        m.revoke(&mut bob, &user, None),
        RefusalCode::NotADomainAdmin,
    );
    for unknown in ["urn:vouchsafe:nobody.abc", "bob"] {
        assert_refused(
            m.vouch(&mut admin, unknown, None),
            RefusalCode::SubjectNotFound,
        );
        assert_refused(
            m.revoke(&mut admin, unknown, None),
            RefusalCode::SubjectNotFound,
        );
    }
}

#[test]
fn an_expired_or_reused_challenge_asks_to_start_again() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");
    let mut touch = admin.sign(&mut m.svc, true);
    touch.challenge_id = "never-issued".into();
    let r = assert_refused(
        m.vouch_with(touch, &user, None),
        RefusalCode::ChallengeExpired,
    );
    assert!(r.message.contains("Start again"), "{}", r.message);

    let touch = admin.sign(&mut m.svc, true);
    m.svc
        .store_mut()
        .put_challenge(&touch.challenge_id, &[7; 32], 1)
        .unwrap();
    assert_refused(
        m.vouch_with(touch, &user, None),
        RefusalCode::ChallengeExpired,
    );
}

#[test]
fn an_admin_key_kept_on_another_machine_is_not_an_internal_error() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");
    std::fs::remove_dir_all(m.dir.path().join("admin_keys")).unwrap();
    let r = assert_refused(
        m.vouch(&mut admin, &user, None),
        RefusalCode::AdminKeyNotOnThisMachine,
    );
    assert!(
        r.message
            .contains("Do this on the machine where you were set up"),
        "{}",
        r.message
    );
    assert!(!r.message.contains(".key"), "no paths: {}", r.message);
}

#[test]
fn a_second_admin_needs_the_right_to_approve() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let mut second = Key::new("second");
    let second_urn = m.enroll(&second, "Sam Second");
    let user = m.enroll(&Key::new("bob"), "Bob");
    m.vouch(&mut admin, &second_urn, Some("dds:admin")).unwrap();
    assert!(
        m.configured_roots().contains(&second_urn),
        "survives a restart"
    );
    assert!(
        m.svc
            .list_enrolled_users("", false)
            .unwrap()
            .iter()
            .any(|u| u.subject_urn == second_urn && u.is_admin)
    );

    let r = refusal(m.vouch(&mut second, &user, None).unwrap_err());
    assert_eq!(r.code, RefusalCode::ApprovalRightMissing);
    assert!(
        r.message.contains("may not grant 'dds:session'")
            && r.message.contains("'dds:admin-vouch:dds:session'"),
        "{}",
        r.message
    );

    // With the right, only the signing key is missing here: it was never
    // on this machine, because Sam did not set this machine up.
    m.vouch(&mut admin, &second_urn, Some("dds:admin-vouch:dds:session"))
        .unwrap();
    assert_refused(
        m.vouch(&mut second, &user, None),
        RefusalCode::AdminKeyNotOnThisMachine,
    );

    // Handing that right on is a right of its own. The answer names it, so
    // it has to be possible to grant what is named.
    let hand_on = Some("dds:admin-vouch:dds:session");
    let r = refusal(m.vouch(&mut second, &user, hand_on).unwrap_err());
    assert_eq!(r.code, RefusalCode::ApprovalRightMissing);
    let named = "dds:admin-vouch:dds:admin-vouch:dds:session";
    assert!(r.message.contains(&format!("'{named}'")), "{}", r.message);
    m.vouch(&mut admin, &second_urn, Some(named)).unwrap();
    assert_refused(
        m.vouch(&mut second, &user, hand_on),
        RefusalCode::AdminKeyNotOnThisMachine,
    );
}

/// A credential ID is public, so any admitted machine can publish one under
/// an identity of its own. That must not decide whose key is being checked
/// when the administrator approves or removes somebody.
#[test]
fn a_copy_of_the_administrators_credential_id_does_not_lock_them_out() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");
    // Sorts before the administrator's own registration.
    m.foreign_user("aaa", &Key::new("admin-key"), now_epoch() + YEAR);

    m.vouch(&mut admin, &user, None).expect("still approves");
    m.revoke(&mut admin, &user, None).expect("still removes");
}

/// One key for two entries: approving the second must not take the rights
/// of the first away.
#[test]
fn an_administrator_may_also_have_an_ordinary_entry_with_the_same_key() {
    let (mut m, mut admin, admin_urn) = Machine::with_admin();
    let own = m
        .svc
        .enroll_user_allowing_duplicate(admin.registration("Ada User"))
        .unwrap()
        .urn;
    m.vouch(&mut admin, &own, None).unwrap();
    m.sign_in(&mut admin)
        .expect("signs in with the approved entry");

    let user = m.enroll(&Key::new("bob"), "Bob");
    let r = m.vouch(&mut admin, &user, None).expect("still approves");
    assert_eq!(r.admin_urn, admin_urn);

    // Also when that entry is promoted: only the first one may approve
    // everything and has its signing key on this machine.
    m.vouch(&mut admin, &own, Some("dds:admin")).unwrap();
    m.revoke(&mut admin, &user, None).expect("still removes");
}

#[test]
fn a_promotion_that_cannot_be_saved_is_undone() {
    let (mut m, mut admin, admin_urn) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");
    m.break_config();
    let r = assert_refused(
        m.vouch(&mut admin, &user, Some("dds:admin")),
        RefusalCode::SetupNotSaved,
    );
    assert!(r.message.contains("Nothing was changed"), "{}", r.message);
    assert_eq!(m.svc.trusted_roots, [admin_urn].into());
    let g = m.svc.trust_graph.read().unwrap();
    assert!(g.vouch_summaries_for_subject(&user).is_empty());
}

/// The approval follows whoever issued the registration it pins, so one
/// that names the victim but was issued by somebody else must not be used.
#[test]
fn an_approval_is_never_pinned_to_somebody_elses_token() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let mallory = Identity::generate("mallory", &mut OsRng);
    let victim = "urn:vouchsafe:victim.abc".to_string();
    let mut payload = m.svc.make_attest_payload(&mallory);
    payload.sub = victim.clone();
    let token = Token::sign(payload, &mallory.signing_key).unwrap();
    m.replicate(token);
    assert_refused(
        m.vouch(&mut admin, &victim, None),
        RefusalCode::SubjectNotFound,
    );
}

// ---------- offboarding ----------

#[test]
fn revoking_says_when_there_was_nothing_to_revoke() {
    let (mut m, mut admin, admin_urn) = Machine::with_admin();
    let user = m.enroll(&Key::new("bob"), "Bob");

    let r = assert_refused(
        m.revoke(&mut admin, &user, None),
        RefusalCode::NothingToRevoke,
    );
    assert!(
        r.message.contains("has no active approval"),
        "{}",
        r.message
    );

    m.vouch(&mut admin, &user, None).unwrap();
    let r = assert_refused(
        m.revoke(&mut admin, &user, Some("dds:admin")),
        RefusalCode::NothingToRevoke,
    );
    assert!(r.message.contains("for 'dds:admin'"), "{}", r.message);

    let done = m.revoke(&mut admin, &user, None).unwrap();
    assert_eq!(done.revoked.len(), 1);
    assert_refused(
        m.revoke(&mut admin, &user, None),
        RefusalCode::NothingToRevoke,
    );

    let r = assert_refused(
        m.revoke(&mut admin, &admin_urn, None),
        RefusalCode::NothingToRevoke,
    );
    assert!(r.message.contains("first administrator"), "{}", r.message);
}

#[test]
fn an_approval_by_somebody_else_is_left_and_named() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let other = m.foreign_user("Olga Other", &Key::new("olga"), now_epoch() + YEAR);
    let other_urn = other.id.to_urn();
    m.svc.trusted_roots.insert(other_urn.clone());
    let user = m.enroll(&Key::new("bob"), "Bob");
    m.foreign_vouch(&other, &user, "dds:session", now_epoch() + YEAR);

    let r = assert_refused(
        m.revoke(&mut admin, &user, None),
        RefusalCode::NothingToRevoke,
    );
    assert!(
        r.message.contains("Olga Other") && r.message.contains("still works"),
        "{}",
        r.message
    );
    assert_eq!(r.facts[0].0, "foreign");
    assert_eq!(r.facts[0].1[0]["issuer"], other_urn);

    // Both approved: mine goes, the other one is reported.
    m.vouch(&mut admin, &user, None).unwrap();
    let done = m.revoke(&mut admin, &user, None).unwrap();
    assert_eq!((done.revoked.len(), done.foreign.len()), (1, 1));
}

/// Anybody can sign a vouch about themselves or others and revoke it
/// again. Neither may hide somebody who waits for approval, bring back
/// somebody who was offboarded, or be reported as another admin's work.
#[test]
fn only_real_approvals_decide_who_was_offboarded() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let end = now_epoch() + YEAR;
    let state = |m: &Machine, urn: &str| {
        let users = m.svc.list_enrolled_users("", true).unwrap();
        let u = users.into_iter().find(|u| u.subject_urn == urn).unwrap();
        (u.vouched, u.revoked)
    };
    let revoke_own = |m: &mut Machine, who: &Identity, about: &str| {
        let mut payload = m.svc.make_attest_payload(who);
        payload.kind = TokenKind::Revoke;
        payload.exp = None;
        payload.revokes = {
            let g = m.svc.trust_graph.read().unwrap();
            let all = g.vouch_summaries_for_subject(about);
            let own = all.into_iter().find(|v| v.issuer == who.id.to_urn());
            Some(own.unwrap().jti)
        };
        m.replicate(Token::sign(payload, &who.signing_key).unwrap());
    };

    // Waiting for approval, whatever they or a stranger sign.
    let eve = m.foreign_user("Eve", &Key::new("eve"), end);
    let eve_urn = eve.id.to_urn();
    let stranger = m.foreign_user("Sam", &Key::new("sam"), end);
    for signer in [&eve, &stranger] {
        m.foreign_vouch(signer, &eve_urn, "dds:session", end);
        assert_eq!(state(&m, &eve_urn), (false, false));
        revoke_own(&mut m, signer, &eve_urn);
        assert_eq!(state(&m, &eve_urn), (false, false), "still listed");
    }

    // Offboarded for good, although vouches of no value stay behind.
    m.vouch(&mut admin, &eve_urn, None).unwrap();
    assert_eq!(state(&m, &eve_urn), (true, false));
    m.foreign_vouch(&eve, &eve_urn, "dds:session", end);
    m.foreign_vouch(&stranger, &eve_urn, "dds:session", end);
    let done = m.revoke(&mut admin, &eve_urn, None).unwrap();
    assert_eq!((done.revoked.len(), done.foreign.len()), (1, 0));
    assert_eq!(state(&m, &eve_urn), (false, true));
    let again = assert_refused(
        m.revoke(&mut admin, &eve_urn, None),
        RefusalCode::NothingToRevoke,
    );
    assert!(again.message.contains("no active approval"), "{again:?}");

    // Who was offboarded by an admin stays so when that admin leaves.
    let olga = m.foreign_user("Olga", &Key::new("olga"), end);
    let olga_urn = olga.id.to_urn();
    m.vouch(&mut admin, &olga_urn, Some("dds:admin")).unwrap();
    assert!(m.svc.trusted_roots.contains(&olga_urn));
    let bob = m.foreign_user("Bob", &Key::new("bob"), end).id.to_urn();
    m.foreign_vouch(&olga, &bob, "dds:session", end);
    assert_eq!(state(&m, &bob), (true, false));
    revoke_own(&mut m, &olga, &bob);
    m.revoke(&mut admin, &olga_urn, None).unwrap();
    assert!(!m.svc.trusted_roots.contains(&olga_urn));
    assert_eq!(state(&m, &bob), (false, true));
}

#[test]
fn offboarding_warns_when_the_same_key_is_still_approved_elsewhere() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let key = Key::new("bob");
    let first = m.enroll(&key, "Bob");
    m.vouch(&mut admin, &first, None).unwrap();
    let second = m
        .svc
        .enroll_user_allowing_duplicate(key.registration("Robert"))
        .unwrap()
        .urn;
    let done = m.revoke(&mut admin, &first, None).unwrap();
    assert!(done.same_key_still_approved.is_empty(), "not approved yet");

    m.vouch(&mut admin, &second, None).unwrap();
    m.vouch(&mut admin, &first, None).unwrap();
    let done = m.revoke(&mut admin, &first, None).unwrap();
    assert_eq!(done.same_key_still_approved.len(), 1);
    assert_eq!(done.same_key_still_approved[0].subject_urn, second);
    assert_eq!(done.same_key_still_approved[0].display_name, "Robert");
}

#[test]
fn a_verified_key_without_approval_is_told_to_ask_for_it() {
    let (mut m, mut admin, _) = Machine::with_admin();
    let mut key = Key::new("bob");
    let user = m.enroll(&key, "Bob");
    let r = assert_refused(m.sign_in(&mut key), RefusalCode::NotApproved);
    assert!(r.message.contains("administrator"), "{}", r.message);

    m.vouch(&mut admin, &user, None).unwrap();
    m.sign_in(&mut key).unwrap();
    m.revoke(&mut admin, &user, None).unwrap();
    assert_refused(m.sign_in(&mut key), RefusalCode::NotApproved);

    // Before the signature is checked nothing about the person is said.
    let mut stranger = Key::new("bob");
    assert!(matches!(
        m.sign_in(&mut stranger),
        Err(ServiceError::Fido2(_))
    ));
}

// ---------- what the node reports ----------

#[test]
fn a_node_without_an_administrator_warns() {
    let m = Machine::new();
    let w = m.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("trusts no administrator yet"), "{w:?}");
    assert!(
        w[0].ends_with(HostOs::current().first_admin_setup()),
        "names what to do: {w:?}"
    );

    let (m, _, _) = Machine::with_admin();
    assert_eq!(m.warnings(), [""; 0]);
}

#[test]
fn an_expiring_membership_is_announced_and_then_reported() {
    let (mut m, _, _) = Machine::with_admin();
    let now = now_epoch();
    m.svc.set_admission_expires_at(Some(now + YEAR));
    assert_eq!(m.warnings(), [""; 0]);

    m.svc.set_admission_expires_at(Some(now + 59 * 86_400));
    let status = m.svc.status("peer", 0, 0, 0).unwrap();
    assert_eq!(status.admission_expires_at, Some(now + 59 * 86_400));
    assert!(
        status.warnings[0].contains(&format!("runs out on {}", utc_date(now + 59 * 86_400)))
            && status.warnings[0].ends_with(crate::provision::RENEW_COMMAND),
        "{:?}",
        status.warnings
    );

    m.svc.set_admission_expires_at(Some(now - 86_400));
    assert!(m.warnings()[0].contains("ran out on"), "{:?}", m.warnings());
}

#[test]
fn people_and_admins_about_to_expire_are_announced_without_names() {
    let (mut m, mut admin, admin_urn) = Machine::with_admin();
    let now = now_epoch();
    let soon = now + 30 * 86_400;
    let user = m.foreign_user("Bob Novak", &Key::new("bob"), soon);
    assert_eq!(m.warnings(), [""; 0], "not approved, so nothing is lost");

    m.vouch(&mut admin, &user.id.to_urn(), None).unwrap();
    let w = m.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].starts_with("1 approved person loses access by"),
        "{w:?}"
    );
    assert!(w[0].contains(&utc_date(soon)), "{w:?}");
    // /v1/status is public.
    assert!(!w[0].contains("Bob") && !w[0].contains("urn:"), "{w:?}");

    // An approval that ends before the registration does counts as well.
    let other = m.foreign_user("Olga", &Key::new("olga"), now + YEAR);
    m.svc.trusted_roots.insert(other.id.to_urn());
    let kim = m.foreign_user("Kim", &Key::new("kim"), now + YEAR);
    m.foreign_vouch(&other, &kim.id.to_urn(), "dds:session", soon - 86_400);
    // Somebody without authority cannot hide that by "approving" for longer.
    let stranger = m.foreign_user("Zed", &Key::new("zed"), now + YEAR);
    m.foreign_vouch(&stranger, &kim.id.to_urn(), "dds:session", now + 9 * YEAR);
    let w = m.warnings();
    assert!(
        w[0].starts_with("2 approved people lose access by"),
        "{w:?}"
    );
    assert!(w[0].contains(&utc_date(soon - 86_400)), "{w:?}");

    let second = m.foreign_user("Sam", &Key::new("sam"), now + YEAR);
    let second_urn = second.id.to_urn();
    m.vouch(&mut admin, &second_urn, Some("dds:admin")).unwrap();
    let (roots, _) = m.svc.list_admin_roots().unwrap();
    let expiry = |urn: &str| roots.iter().find(|r| r.urn == urn).unwrap().expires_at;
    let expected = now + YEAR;
    for urn in [&admin_urn, &second_urn] {
        let at = expiry(urn).expect("known");
        assert!(at.abs_diff(expected) < 60, "{at}");
    }
}

#[test]
fn dates_are_written_out() {
    for (secs, date) in [
        (0, "1970-01-01"),
        (951_782_400, "2000-02-29"),
        (1_767_225_599, "2025-12-31"),
        (1_767_225_600, "2026-01-01"),
        (4_102_444_800, "2100-01-01"),
    ] {
        assert_eq!(utc_date(secs), date);
    }
}

fn device(hostname: &str) -> EnrollDeviceRequest {
    EnrollDeviceRequest {
        label: hostname.into(),
        device_id: format!("DDS-{hostname}"),
        hostname: hostname.into(),
        os: "Linux".into(),
        os_version: "6".into(),
        tpm_ek_hash: None,
        org_unit: None,
        tags: vec!["lab".into()],
    }
}

#[test]
fn a_damaged_record_of_local_identities_is_replaced() {
    let mut m = Machine::new();
    let own = m.svc.enroll_device(device("lab-1")).unwrap().urn;
    let path = m.dir.path().join("local_identities.json");
    for damaged in ["", "{\"device_urn\": 7}", "not json"] {
        std::fs::write(&path, damaged).unwrap();
        m.svc.set_data_dir(m.dir.path().to_path_buf());
        assert!(m.svc.list_devices().unwrap().iter().all(|d| !d.is_self));
        m.svc.recognise_self_device("lab-1");
        let saved = LocalIdentities::load(m.dir.path());
        assert_eq!(saved.device_urn.as_ref(), Some(&own), "{damaged:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// Version 1.8.4 kept no record of the machine's own registration, so
/// `provision --resume` registered it a second time.
#[test]
fn a_registration_made_here_by_an_older_version_is_recognised() {
    let marked = |m: &Machine| -> Vec<String> {
        let all = m.svc.list_devices().unwrap();
        all.into_iter()
            .filter(|d| d.is_self)
            .map(|d| d.device_urn)
            .collect()
    };
    // Somebody else's device with this machine's name, and a test device.
    let mut m = Machine::new();
    let foreign = Machine::new().svc.enroll_device(device("lab-1")).unwrap();
    m.replicate(Token::from_cbor(&foreign.token_cbor).unwrap());
    let mut test = device("lab-1");
    test.device_id = "repltest-1".into();
    m.svc.enroll_device(test).unwrap();
    m.svc.enroll_device(device("lab-2")).unwrap();
    m.svc.recognise_self_device("lab-1.corp.example");
    assert_eq!(marked(&m), [""; 0]);

    let own = m.svc.enroll_device(device("lab-1")).unwrap().urn;
    m.svc.recognise_self_device("lab-1.corp.example");
    assert_eq!(marked(&m), [own.as_str()]);

    // Registered twice: do not guess.
    let mut m = Machine::new();
    m.svc.enroll_device(device("lab-1")).unwrap();
    m.svc.enroll_device(device("lab-1")).unwrap();
    m.svc.recognise_self_device("lab-1");
    assert_eq!(marked(&m), [""; 0]);
}

#[test]
fn this_machine_is_marked_in_the_device_list_also_after_a_restart() {
    let mut m = Machine::new();
    let own = m.svc.enroll_device(device("own")).unwrap().urn;
    let other = m.svc.enroll_device(device("other")).unwrap().urn;
    let marked = |m: &Machine| -> Vec<String> {
        let all = m.svc.list_devices().unwrap();
        all.into_iter()
            .filter(|d| d.is_self)
            .map(|d| d.device_urn)
            .collect()
    };
    assert_eq!(marked(&m), [""; 0]);
    m.svc.remember_self_device(&own);
    assert_eq!(marked(&m), [own.as_str()]);

    // A later report does not change what is known.
    m.svc.note_reporting_device(&other);
    assert_eq!(marked(&m), [own.as_str()]);

    let tokens: Vec<Token> = {
        let g = m.svc.trust_graph.read().unwrap();
        g.attestations_iter().cloned().collect()
    };
    m.svc = Machine::start(&m.dir, BTreeSet::new());
    for t in tokens.clone() {
        m.replicate(t);
    }
    assert_eq!(marked(&m), [own.as_str()]);

    // Enrolled by an earlier version: the agent's report identifies it,
    // an unknown URN does not.
    let mut old = Machine::new();
    for t in tokens {
        old.replicate(t);
    }
    old.svc.note_reporting_device("urn:vouchsafe:made-up.abc");
    assert_eq!(marked(&old), [""; 0]);
    old.svc.note_reporting_device(&other);
    assert_eq!(marked(&old), [other]);
}

#[test]
fn a_check_without_rules_does_not_look_like_an_answer() {
    let m = Machine::new();
    let r = m.svc.evaluate_policy("urn:x", "db", "read").unwrap();
    assert!(!r.allowed);
    assert!(
        r.reason.contains("no access rules configured"),
        "{}",
        r.reason
    );
}

// ---------- audit log ----------

#[test]
fn the_audit_log_can_be_read_in_pages() {
    let mut m = Machine::new();
    for i in 0..7 {
        let action = if i % 2 == 0 {
            "enroll.user"
        } else {
            "apply.applied"
        };
        m.svc.emit_local_audit(action, vec![i], None);
    }
    let page = |q: AuditQuery<'_>| m.svc.audit_page(&q).unwrap();
    let bodies =
        |p: &AuditPage| -> Vec<u8> { p.entries.iter().map(|e| e.token_bytes[0]).collect() };

    let all = page(AuditQuery::default());
    assert_eq!(bodies(&all), [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(all.chain_length, 7);

    // "The last three": newest first, and the length says there is more.
    let last = page(AuditQuery {
        limit: Some(3),
        ..Default::default()
    });
    assert_eq!((bodies(&last), last.chain_length), (vec![6, 5, 4], 7));

    // Everything, three at a time, and the chain still links up.
    let (mut after, mut read) = (String::new(), Vec::new());
    loop {
        let p = page(AuditQuery {
            after: Some(&after),
            limit: Some(3),
            ..Default::default()
        });
        let Some(e) = p.entries.last() else { break };
        assert_eq!(hex::encode(&p.entries[0].prev_hash), after);
        after = hex::encode(e.chain_hash().unwrap());
        read.extend(bodies(&p));
    }
    assert_eq!(read, [0, 1, 2, 3, 4, 5, 6]);

    // Filters come before the limit; they used to come after it.
    let filtered = page(AuditQuery {
        action: Some("apply.applied"),
        limit: Some(2),
        ..Default::default()
    });
    assert_eq!(bodies(&filtered), [5, 3]);
    let since = page(AuditQuery {
        since: Some(0),
        limit: Some(2),
        ..Default::default()
    });
    assert_eq!(bodies(&since), [0, 1], "since reads forward");

    // `dds` 1.8.4 asks once, without `limit` or `after`, and prints
    // "verified" for whatever it gets.
    for i in 7..AUDIT_PAGE_DEFAULT + 5 {
        m.svc
            .emit_local_audit("attest", i.to_le_bytes().to_vec(), None);
    }
    let count = |q: AuditQuery<'_>| {
        let p = m.svc.audit_page(&q).unwrap();
        (p.entries.len(), p.chain_length)
    };
    let everything = AUDIT_PAGE_DEFAULT + 5;
    assert_eq!(count(AuditQuery::default()), (everything, everything));
    assert_eq!(
        count(AuditQuery {
            since: Some(0),
            ..Default::default()
        }),
        (everything, everything)
    );
    assert_eq!(
        count(AuditQuery {
            after: Some(""),
            ..Default::default()
        }),
        (AUDIT_PAGE_DEFAULT, everything)
    );

    let r = assert_refused(
        m.svc.audit_page(&AuditQuery {
            after: Some("beef"),
            ..Default::default()
        }),
        RefusalCode::InvalidRequest,
    );
    assert!(
        r.message.contains("Read the log again from the start"),
        "{}",
        r.message
    );
}

impl Machine {
    /// Another machine of the domain whose first administrator was set up
    /// on `first`: it trusts that one, knows their records, and somebody
    /// started "another administrator" there.
    fn joined(first: &Machine, first_urn: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dds.toml"), "[domain]\nname = \"acme\"\n").unwrap();
        std::fs::write(dir.path().join(".bootstrap"), "").unwrap();
        let mut svc = Self::start(&dir, [first_urn.to_string()].into());
        svc.set_bootstrap_admin_urn(Some(first_urn.to_string()));
        let mut m = Self { svc, dir };
        m.receive(first);
        m
    }

    /// What replication brings: every token `from` has that this one lacks.
    fn receive(&mut self, from: &Machine) {
        let theirs = from.svc.trust_graph.read().unwrap();
        let mut mine = self.svc.trust_graph.write().unwrap();
        let tokens = theirs
            .attestations_iter()
            .chain(theirs.vouches_iter())
            .cloned()
            .collect::<Vec<_>>();
        for t in tokens {
            // Refused only when it is there already.
            let _ = mine.add_token(t);
        }
        drop(mine);
        // Revocations are not listed by the graph; the store has them.
        for jti in from.svc.store.revoked_set().unwrap() {
            let by = theirs.revocation_token_jtis(&jti);
            for revocation in by {
                let t = from.svc.store.get_token(&revocation).unwrap();
                self.svc.trust_graph.write().unwrap().add_token(t).unwrap();
            }
        }
    }
}

#[test]
fn a_second_machine_gets_its_own_administrator() {
    let (mut first, mut ada, ada_urn) = Machine::with_admin();
    let mut second = Machine::joined(&first, &ada_urn);
    let mut sam = Key::new("sam-key");

    let asked = second
        .svc
        .admin_request(sam.registration("Sam Second"))
        .unwrap();
    let sam_urn = asked.registration.urn.clone();
    assert_eq!(
        asked.rights_cbor.len(),
        dds_core::token::purpose::KNOWN.len()
    );
    assert!(!second.dir.path().join(".bootstrap").exists());

    // Asking gives nothing: no root here or there, and no approving.
    assert!(!second.svc.trusted_roots.contains(&sam_urn));
    assert!(!second.configured_roots().contains(&sam_urn));
    let user = first.enroll(&Key::new("bob"), "Bob");
    second.receive(&first);
    assert_refused(
        second.vouch(&mut sam, &user, None),
        RefusalCode::NotADomainAdmin,
    );

    // The first administrator sees them waiting and approves.
    first.receive(&second);
    let listed = first.svc.list_enrolled_users("", false).unwrap();
    let entry = listed.iter().find(|u| u.subject_urn == sam_urn).unwrap();
    assert!(!entry.is_admin && !entry.vouched, "{entry:?}");
    first.vouch(&mut ada, &sam_urn, Some("dds:admin")).unwrap();
    assert!(first.configured_roots().contains(&sam_urn));

    // Once that arrives, Sam approves on their own machine, with every
    // right the first administrator has.
    second.receive(&first);
    for purpose in dds_core::token::purpose::KNOWN {
        let subject = match *purpose {
            "dds:admin" => {
                // Somebody else, so that the check is about the right.
                second.enroll(&Key::new("third"), "Third")
            }
            _ => user.clone(),
        };
        second
            .vouch(&mut sam, &subject, Some(purpose))
            .unwrap_or_else(|e| panic!("{purpose}: {e}"));
    }

    // Demoted, the rights written down for themselves count for nothing.
    first.revoke(&mut ada, &sam_urn, Some("dds:admin")).unwrap();
    second.receive(&first);
    assert_refused(
        second.vouch(&mut sam, &user, None),
        RefusalCode::NotADomainAdmin,
    );
}

#[test]
fn asking_to_be_another_administrator_is_refused_where_it_cannot_work() {
    let key = Key::new("sam-key");

    let mut fresh = Machine::new();
    let r = assert_refused(
        fresh.svc.admin_request(key.registration("Sam")),
        RefusalCode::NoAdminYet,
    );
    assert!(
        r.message.ends_with(HostOs::current().first_admin_setup()),
        "{}",
        r.message
    );
    assert!(fresh.dir.path().join(".bootstrap").exists());

    // The first administrator's own machine: its tools remember one key.
    let (mut first, _, ada_urn) = Machine::with_admin();
    std::fs::write(first.dir.path().join(".bootstrap"), "").unwrap();
    let before = first.tokens();
    let r = assert_refused(
        first.svc.admin_request(key.registration("Sam")),
        RefusalCode::AdminExists,
    );
    assert!(r.message.contains("another machine"), "{}", r.message);
    assert_eq!(first.tokens(), before);

    // Once that registration has run out and was swept, it may.
    let jti = first
        .svc
        .trust_graph
        .read()
        .unwrap()
        .tokens_issued_by(&ada_urn)[0]
        .payload
        .jti
        .clone();
    first.svc.trust_graph.write().unwrap().remove_token(&jti);
    first
        .svc
        .admin_request(key.registration("Sam"))
        .expect("the successor");

    let (first, _, ada_urn) = Machine::with_admin();
    let mut second = Machine::joined(&first, &ada_urn);
    std::fs::remove_file(second.dir.path().join(".bootstrap")).unwrap();
    assert_refused(
        second.svc.admin_request(key.registration("Sam")),
        RefusalCode::SetupNotOpened,
    );
}

#[test]
fn another_administrator_that_cannot_be_saved_leaves_no_key() {
    let (first, _, ada_urn) = Machine::with_admin();
    let mut second = Machine::joined(&first, &ada_urn);
    // A file where the key folder belongs.
    std::fs::write(second.dir.path().join("admin_keys"), "").unwrap();

    let before = second.tokens();
    assert_refused(
        second
            .svc
            .admin_request(Key::new("sam").registration("Sam")),
        RefusalCode::SetupNotSaved,
    );
    assert_eq!(second.tokens(), before);
    assert!(
        second.dir.path().join(".bootstrap").exists(),
        "it can be tried again"
    );
}

/// An approval leaves the graph when it runs out, and with it the only sign
/// that its subject was ever promoted. The config file keeps that sign.
#[test]
fn an_admin_whose_approval_ran_out_and_was_swept_is_not_one_any_more() {
    let (mut first, mut ada, ada_urn) = Machine::with_admin();
    let sam = first
        .foreign_user("sam", &Key::new("sam"), now_epoch() + YEAR)
        .id
        .to_urn();
    let vouch = first.vouch(&mut ada, &sam, Some("dds:admin")).unwrap();
    assert_eq!(first.configured("promoted_roots"), [sam.clone()].into());

    // What the sweep does with an approval that has run out.
    first
        .svc
        .trust_graph
        .write()
        .unwrap()
        .remove_token(&vouch.vouch_jti);
    first.svc.reconcile_trusted_roots();

    assert_eq!(first.configured_roots(), [ada_urn].into());
    assert!(first.config().get("promoted_roots").is_none());
}

/// A node upgraded from 1.8.4 has no `promoted_roots` yet. An approval that
/// ran out while it was off is still on disk, and the sweep at the start
/// must not remove it unseen.
#[test]
fn an_approval_that_ran_out_while_the_node_was_off_demotes_too() {
    let boss = Identity::generate("boss", &mut OsRng);
    let sam = Identity::generate("sam", &mut OsRng);
    let approval = TokenPayload {
        iss: boss.id.to_urn(),
        iss_key: boss.public_key.clone(),
        jti: "vouch-ran-out".into(),
        sub: sam.id.to_urn(),
        kind: TokenKind::Vouch,
        purpose: Some(dds_core::token::purpose::ADMIN.into()),
        vch_iss: Some(sam.id.to_urn()),
        vch_sum: Some("registration".into()),
        revokes: None,
        iat: now_epoch() - YEAR,
        exp: Some(now_epoch() - 60),
        body_type: None,
        body_cbor: None,
    };
    let mut store = MemoryBackend::new();
    store
        .put_token(&Token::sign(approval, &boss.signing_key).unwrap())
        .unwrap();
    let mut svc = LocalService::new(
        Identity::generate("node", &mut OsRng),
        Arc::new(RwLock::new(TrustGraph::new())),
        [boss.id.to_urn(), sam.id.to_urn()].into(),
        store,
    );
    svc.set_bootstrap_admin_urn(Some(boss.id.to_urn()));
    svc.reconcile_trusted_roots();

    let (roots, promoted) = svc.root_sets();
    assert_eq!(roots, [boss.id.to_urn()].into());
    assert!(promoted.is_empty());
}

impl Machine {
    fn renew(&mut self, key: &mut Key) -> Result<AdminRenewResult, ServiceError> {
        let t = key.sign(&mut self.svc, true);
        self.renew_with(t)
    }

    fn renew_with(&mut self, t: Touch) -> Result<AdminRenewResult, ServiceError> {
        self.svc.admin_renew(AdminRenewRequest {
            credential_id: t.credential_id,
            challenge_id: t.challenge_id,
            client_data_hash: t.client_data_hash,
            client_data_json: Some(t.client_data_json),
            authenticator_data: t.authenticator_data,
            signature: t.signature,
        })
    }

    /// The registration of `urn` that runs out first.
    fn oldest_registration(&self, urn: &str) -> Token {
        let g = self.svc.trust_graph.read().unwrap();
        g.tokens_issued_by(urn)
            .into_iter()
            .filter(|t| t.payload.kind == TokenKind::Attest)
            .min_by_key(|t| t.payload.exp)
            .unwrap()
            .clone()
    }

    /// What the sweep does with a registration that has run out.
    fn drop_registration(&mut self, jti: &str) {
        self.svc.trust_graph.write().unwrap().remove_token(jti);
    }

    /// Make the administrator's registration end at `exp`, as if they had
    /// been set up long ago.
    fn age_registration(&mut self, urn: &str, exp: u64) {
        let old = self.oldest_registration(urn);
        let key = self.svc.load_admin_key(urn).unwrap();
        self.drop_registration(&old.payload.jti);
        let mut payload = old.payload;
        payload.jti.push_str("-aged");
        payload.exp = Some(exp);
        self.replicate(Token::sign(payload, &key).unwrap());
    }
}

#[test]
fn the_first_administrator_renews_and_goes_on_approving() {
    let (mut m, mut ada, ada_urn) = Machine::with_admin();
    let soon = now_epoch() + 30 * 86_400;
    m.age_registration(&ada_urn, soon);
    let w = m.warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains(&utc_date(soon)) && w[0].contains("Renew my administrator rights"),
        "{w:?}"
    );
    let old = m.oldest_registration(&ada_urn);

    let renewed = m.renew(&mut ada).unwrap();
    assert_eq!(renewed.admin_urn, ada_urn);
    assert!(renewed.registration_expires_at >= now_epoch() + YEAR - 60);
    assert_eq!(renewed.can_approve_until, renewed.registration_expires_at);
    assert!(renewed.approvals_to_repeat.is_empty());
    assert_eq!(renewed.tokens_cbor.len(), 1 + renewed.renewed_rights.len());
    assert_eq!(m.warnings(), [""; 0]);
    let rows = m.svc.list_enrolled_users("", false).unwrap();
    assert_eq!(rows.iter().filter(|u| u.subject_urn == ada_urn).count(), 1);

    // The old registration runs out. Everything still works.
    m.drop_registration(&old.payload.jti);
    let bob = m.enroll(&Key::new("bob"), "Bob");
    m.vouch(&mut ada, &bob, None).unwrap();
    m.vouch(&mut ada, &bob, Some("dds:admin")).unwrap();
}

#[test]
fn a_second_administrator_renews_their_own_rights() {
    let (mut first, mut ada, ada_urn) = Machine::with_admin();
    let mut second = Machine::joined(&first, &ada_urn);
    let mut sam = Key::new("sam-key");
    let sam_urn = second
        .svc
        .admin_request(sam.registration("Sam Second"))
        .unwrap()
        .registration
        .urn;
    first.receive(&second);
    first.vouch(&mut ada, &sam_urn, Some("dds:admin")).unwrap();
    second.receive(&first);
    let old = second.oldest_registration(&sam_urn);

    let renewed = second.renew(&mut sam).unwrap();
    let all_rights: BTreeSet<String> = dds_core::token::purpose::KNOWN
        .iter()
        .map(|p| format!("{}{p}", dds_core::token::purpose::ADMIN_VOUCH_PREFIX))
        .collect();
    assert_eq!(
        renewed.renewed_rights,
        all_rights.into_iter().collect::<Vec<_>>()
    );
    let repeat = &renewed.approvals_to_repeat;
    assert_eq!(repeat.len(), 1, "{repeat:?}");
    assert_eq!(
        (repeat[0].purpose.as_str(), repeat[0].approved_by.as_str()),
        ("dds:admin", ada_urn.as_str())
    );
    // Ada's approval ends before the new registration does.
    assert_eq!(renewed.can_approve_until, repeat[0].ends_at);
    assert!(renewed.can_approve_until <= renewed.registration_expires_at);
    // Sam cannot give that approval to themselves.
    assert_refused(
        second.vouch(&mut sam, &sam_urn, Some("dds:admin")),
        RefusalCode::ApprovalRightMissing,
    );

    second.drop_registration(&old.payload.jti);
    let bob = second.enroll(&Key::new("bob"), "Bob");
    second.vouch(&mut sam, &bob, None).unwrap();

    // The first administrator sees one Sam and approves them again, for
    // the new registration.
    first.receive(&second);
    let rows = first.svc.list_enrolled_users("", false).unwrap();
    assert_eq!(rows.iter().filter(|u| u.subject_urn == sam_urn).count(), 1);
    first.drop_registration(&old.payload.jti);
    first.vouch(&mut ada, &sam_urn, Some("dds:admin")).unwrap();
    let again = second.receive_and_renew(&first, &mut sam);
    assert!(
        again
            .approvals_to_repeat
            .iter()
            .all(|a| a.purpose == "dds:admin")
    );
}

impl Machine {
    fn receive_and_renew(&mut self, from: &Machine, key: &mut Key) -> AdminRenewResult {
        self.receive(from);
        self.renew(key).unwrap()
    }
}

#[test]
fn renewing_is_for_an_administrator_with_pin_on_their_own_machine() {
    let (mut first, mut ada, ada_urn) = Machine::with_admin();
    let before = first.tokens();
    let t = ada.sign(&mut first.svc, false);
    assert_refused(first.renew_with(t), RefusalCode::PinRequired);
    let mut bob = Key::new("bob");
    let bob_urn = first.enroll(&bob, "Bob");
    first.vouch(&mut ada, &bob_urn, None).unwrap();
    assert_refused(first.renew(&mut bob), RefusalCode::NotADomainAdmin);
    assert_eq!(first.tokens(), before + 2);

    // Ada is trusted on the second machine, but her key file is not there.
    let mut second = Machine::joined(&first, &ada_urn);
    assert_refused(
        second.renew(&mut ada),
        RefusalCode::AdminKeyNotOnThisMachine,
    );

    // Somebody whose rights were removed cannot renew them.
    let mut sam = Key::new("sam-key");
    let sam_urn = second
        .svc
        .admin_request(sam.registration("Sam Second"))
        .unwrap()
        .registration
        .urn;
    first.receive(&second);
    first.vouch(&mut ada, &sam_urn, Some("dds:admin")).unwrap();
    first.revoke(&mut ada, &sam_urn, Some("dds:admin")).unwrap();
    second.receive(&first);
    assert_refused(second.renew(&mut sam), RefusalCode::NotADomainAdmin);
}
