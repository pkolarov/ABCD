//! `dds-fido2` — production FIDO2 ceremony tool for macOS/Linux DDS admin
//! operations. Cross-platform counterpart to Windows' native
//! `DdsEnrollUser.exe`: mirrors its four ceremonies (bare enrollment,
//! bootstrap-admin setup, admin vouch, admin revoke-vouch) using raw
//! CTAP2 (`ctap-hid-fido2`) instead of the Windows WebAuthn API.
//!
//! Exit codes: `0` success, `1` failed, `2` used the wrong way. (Windows'
//! `DdsEnrollUser.exe` also has a `3` "user cancelled" code sourced from the
//! OS WebAuthn API's explicit Cancel button; raw CTAP2 has no equivalent
//! UI-level cancellation — a key that's never touched just times out as an
//! ordinary error — so that code is not used here.)

mod api;
mod ceremony;
mod fido2;
mod store;

use api::{ApiError, Sharing};
use ceremony::PinEntry;
use clap::{Parser, Subcommand};
use dds_domain::local_node::{
    HostOs, NODE_URL_ENV, present_or_hidden, resolve_node_url, sharing_note, utc_date,
};
use fido2::Key as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "dds-fido2",
    about = "Register people and approve them with a security key (macOS and Linux)"
)]
struct Cli {
    /// Address of the DDS node: unix:<socket> or http(s)://…. Without it:
    /// $DDS_NODE_URL, else the node installed on this machine.
    #[arg(long, global = true)]
    node_url: Option<String>,

    /// Domain name the security keys are registered for. All machines of a
    /// domain use the same one.
    #[arg(long, global = true, default_value = "dds.local")]
    rp_id: String,

    /// File with the admins saved on this machine. Without it: the usual
    /// place of an installed node.
    #[arg(long, global = true)]
    credential_store: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a new person's security key. They touch their own key once;
    /// an admin approves them afterwards with `vouch`.
    NewUser {
        /// Short name, e.g. bob.
        #[arg(long)]
        label: String,
        /// Full name, e.g. "Bob Novak".
        #[arg(long)]
        display_name: String,
        /// Register the key although it is registered already.
        #[arg(long)]
        allow_duplicate: bool,
    },

    /// Create the very first admin of a new domain. Works only once; more
    /// admins are added with `vouch --purpose dds:admin`.
    AdminSetup {
        /// Name under which this machine saves the admin, to tell several
        /// admins apart.
        #[arg(long, default_value = "admin")]
        label: String,
        /// Replace the admin saved under this name.
        #[arg(long)]
        force: bool,
    },

    /// Approve a person or a node. The admin needs their security key and
    /// its PIN or fingerprint.
    Vouch {
        /// Whom to approve, see `dds cp enrolled-users`.
        #[arg(long)]
        subject_urn: String,
        /// For what: dds:session (sign in), dds:admin (be an admin), or
        /// dds:policy-publisher-<platform> (a node may publish policies).
        #[arg(long)]
        purpose: String,
        /// Which admin you are, when this machine has several, see
        /// `dds-fido2 list-admins`.
        #[arg(long)]
        label: Option<String>,
        /// Use this credential ID instead of an admin saved on this machine.
        #[arg(long)]
        credential_id: Option<String>,
        /// Read the PIN from standard input, for scripts. Do not put a PIN
        /// into a command line: it stays in the shell history.
        #[arg(long)]
        pin_stdin: bool,
    },

    /// Take back the approvals this admin gave to a person or node.
    RevokeVouch {
        /// Whose approvals to take back.
        #[arg(long)]
        subject_urn: String,
        /// Only this one, e.g. dds:admin. Without it: all of them, so the
        /// person can no longer sign in.
        #[arg(long)]
        purpose: Option<String>,
        /// Which admin you are, when this machine has several, see
        /// `dds-fido2 list-admins`.
        #[arg(long)]
        label: Option<String>,
        /// Use this credential ID instead of an admin saved on this machine.
        #[arg(long)]
        credential_id: Option<String>,
        /// Read the PIN from standard input, for scripts. Do not put a PIN
        /// into a command line: it stays in the shell history.
        #[arg(long)]
        pin_stdin: bool,
    },

    /// Give yourself, as an admin, another year. Do it before the old one
    /// ends; afterwards it cannot be renewed.
    RenewAdmin {
        /// Which admin you are, when this machine has several, see
        /// `dds-fido2 list-admins`.
        #[arg(long)]
        label: Option<String>,
        /// Use this credential ID instead of an admin saved on this machine.
        #[arg(long)]
        credential_id: Option<String>,
        /// Read the PIN from standard input, for scripts. Do not put a PIN
        /// into a command line: it stays in the shell history.
        #[arg(long)]
        pin_stdin: bool,
    },

    /// List the admins saved on this machine.
    ListAdmins {
        /// Print JSON. Scripts must use this and not the file itself, whose
        /// format may change.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    let store_path = cli
        .credential_store
        .clone()
        .unwrap_or_else(store::default_store_path);

    let node = api::Node {
        url: resolve_node_url(
            cli.node_url.as_deref(),
            std::env::var(NODE_URL_ENV).ok().as_deref(),
            HostOs::current(),
            present_or_hidden,
        ),
    };
    let ctx = Context {
        node,
        rp_id: cli.rp_id,
        store_path,
    };

    let result = match cli.command {
        Command::NewUser {
            label,
            display_name,
            allow_duplicate,
        } => cmd_new_user(&ctx, &label, &display_name, allow_duplicate).await,
        Command::AdminSetup { label, force } => cmd_admin_setup(&ctx, &label, force).await,
        Command::Vouch {
            subject_urn,
            purpose,
            label,
            credential_id,
            pin_stdin,
        } => {
            let auth = AdminAuth {
                label,
                credential_id,
                pin_stdin,
            };
            cmd_vouch(&ctx, auth, &subject_urn, &purpose).await
        }
        Command::RevokeVouch {
            subject_urn,
            purpose,
            label,
            credential_id,
            pin_stdin,
        } => {
            let auth = AdminAuth {
                label,
                credential_id,
                pin_stdin,
            };
            cmd_revoke_vouch(&ctx, auth, &subject_urn, purpose).await
        }
        Command::RenewAdmin {
            label,
            credential_id,
            pin_stdin,
        } => {
            let auth = AdminAuth {
                label,
                credential_id,
                pin_stdin,
            };
            cmd_renew_admin(&ctx, auth).await
        }
        Command::ListAdmins { json } => cmd_list_admins(&ctx.store_path, json),
    };

    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

struct Context {
    node: api::Node,
    rp_id: String,
    store_path: PathBuf,
}

fn open_key() -> Result<fido2::Device, String> {
    fido2::Device::open().map_err(|p| p.text(None))
}

/// Warn when other machines do not know about a change yet.
fn warn_if_not_shared(sharing: &Sharing, revoked: bool) {
    if let Some(note) = sharing_note(sharing.published, sharing.peers_reached, revoked) {
        eprintln!("Warning: {note}");
    }
}

/// After this time a node drops a registration nobody approved:
/// `unanchored_identity_ttl_days` in dds.toml, which hardly anybody changes.
const UNAPPROVED_DAYS: u32 = 30;

async fn cmd_new_user(
    ctx: &Context,
    label: &str,
    display_name: &str,
    allow_duplicate: bool,
) -> Result<(), String> {
    // Ask the node before the key: a touch leaves a registration on the key
    // even when nobody can save it.
    let _: api::NodeInfoResponse = ctx.node.get("/v1/node/info").await?;
    let device = open_key()?;
    // hmac-secret = true: this person may later log in to a Windows node,
    // whose credential vault is sealed with the assertion-time HMAC output.
    // It cannot be added to the credential afterwards. See
    // `fido2::Device::make_credential`.
    let user = fido2::UserEntity {
        id: label.as_bytes(),
        name: label,
        display_name,
    };
    let outcome = ceremony::register(&device, &ctx.rp_id, user, true, typed_pin())?;

    let req = api::EnrollUserRequest {
        label: label.to_string(),
        credential_id: fido2::b64url(&outcome.credential_id),
        attestation_object_b64: fido2::b64(&outcome.attestation_object),
        client_data_hash_b64: fido2::b64(&outcome.client_data_hash),
        rp_id: ctx.rp_id.clone(),
        display_name: display_name.to_string(),
        authenticator_type: "cross-platform".to_string(),
        client_data_json_b64: None,
        challenge_id: None,
        allow_duplicate,
    };
    let resp: api::EnrollmentResponse = ctx
        .node
        .post("/v1/enroll/user", &req)
        .await
        .map_err(enroll_refusal)?;

    println!("Enrolled.");
    println!("  urn:           {}", resp.urn);
    println!("  jti:           {}", resp.jti);
    println!("  credential_id: {}", fido2::b64url(&outcome.credential_id));
    println!("  published:     {}", resp.sharing.published);
    // Scripts read the URN from the last line with "urn:", so none may follow.
    println!(
        "{display_name} is registered, but cannot sign in until an admin approves them: run \
         `sudo dds-user`, or `sudo dds-fido2 vouch --subject-urn <the one above> --purpose \
         dds:session`. A person whom nobody approves within {UNAPPROVED_DAYS} days is removed \
         again and must be registered anew."
    );
    warn_if_not_shared(&resp.sharing, false);
    Ok(())
}

fn enroll_refusal(e: ApiError) -> String {
    let ApiError::Refused(refused) = &e else {
        return e.into();
    };
    if !refused.is("already_enrolled") {
        return e.into();
    }
    let owner = match refused.field("existing_urn") {
        Some(urn) => format!(" as {urn}"),
        None => String::new(),
    };
    format!(
        "This security key is already registered{owner}. Nothing was changed. If this person only \
         waits for approval, approve them; to register the key a second time anyway, add \
         --allow-duplicate."
    )
}

async fn cmd_admin_setup(ctx: &Context, label: &str, force: bool) -> Result<(), String> {
    // The node accepts the first admin only once. Everything that could
    // fail afterwards on this machine is checked before.
    store::check_label(&store::load(&ctx.store_path)?, label, force)?;
    store::check_writable(&ctx.store_path)?;
    let info: api::NodeInfoResponse = ctx.node.get("/v1/node/info").await?;
    if !info.admin_setup_available {
        return Err(
            "Admin setup is not open on this machine. If this domain already has an admin, run \
             `sudo dds-user` and choose \"Make THIS machine able to approve things\" to create \
             one here. To create the first admin of a new domain, run `sudo dds-enroll-admin`."
                .to_string(),
        );
    }

    let device = open_key()?;
    let new_pin = prepare_admin_key(&device)?;
    let display_name = admin_display_name(label);

    // hmac-secret = false: admins vouch, they never unseal a credential
    // vault. Mirrors DdsTrayAgent/AdminFlow.cpp:186.
    let user = fido2::UserEntity {
        id: label.as_bytes(),
        name: label,
        display_name: &display_name,
    };
    let outcome = ceremony::register(&device, &ctx.rp_id, user, false, pin_or_typed(new_pin))?;

    let req = api::EnrollUserRequest {
        label: "admin".to_string(),
        credential_id: fido2::b64url(&outcome.credential_id),
        attestation_object_b64: fido2::b64(&outcome.attestation_object),
        client_data_hash_b64: fido2::b64(&outcome.client_data_hash),
        rp_id: ctx.rp_id.clone(),
        display_name: display_name.clone(),
        authenticator_type: "cross-platform".to_string(),
        client_data_json_b64: None,
        challenge_id: None,
        allow_duplicate: false,
    };
    let resp: api::EnrollmentResponse = ctx.node.post("/v1/admin/setup", &req).await?;

    let admin = store::AdminCredential {
        label: label.to_string(),
        credential_id: fido2::b64url(&outcome.credential_id),
        created_at: now_epoch(),
        urn: Some(resp.urn.clone()),
    };
    println!("Admin created.");
    println!("  urn:           {}", resp.urn);
    println!("  jti:           {}", resp.jti);
    println!("  credential_id: {}", admin.credential_id);
    println!("  published:     {}", resp.sharing.published);
    save_admin(&ctx.store_path, admin, force)?;
    println!("  saved as \"{label}\" in {}", ctx.store_path.display());
    println!("This security key is now an administrator's key on this machine.");
    println!(
        "If the domain already had an administrator, they must still promote this one (sudo \
         dds-user, \"Promote a person to admin\") before the other machines accept its approvals."
    );
    warn_if_not_shared(&resp.sharing, false);
    Ok(())
}

/// The node has the admin already and will not create it again, so when
/// saving fails the person needs everything to go on without it.
fn save_admin(path: &Path, admin: store::AdminCredential, force: bool) -> Result<(), String> {
    let credential_id = admin.credential_id.clone();
    store::load(path)
        .and_then(|mut s| {
            store::add(&mut s, admin, force)?;
            store::save(path, &s)
        })
        .map_err(|e| {
            format!(
                "The admin was created, but could not be saved on this machine. {e}\nWrite the \
                 credential ID down now; without it this admin cannot approve anybody:\n  \
                 {credential_id}\nTo approve people, add this to the command:\n  \
                 --credential-id {credential_id}"
            )
        })
}

/// Which stored admin credential to authenticate with, and how. Shared
/// by `vouch`/`revoke-vouch`.
struct AdminAuth {
    label: Option<String>,
    credential_id: Option<String>,
    pin_stdin: bool,
}

async fn cmd_vouch(
    ctx: &Context,
    auth: AdminAuth,
    subject_urn: &str,
    purpose: &str,
) -> Result<(), String> {
    let c = admin_confirms(ctx, auth, "approve").await?;

    let req = api::AdminVouchRequest {
        subject_urn: subject_urn.to_string(),
        credential_id: c.credential_id_b64url,
        challenge_id: c.challenge_id,
        authenticator_data: c.authenticator_data_b64,
        client_data_hash: c.client_data_hash_b64,
        client_data_json_b64: None,
        signature: c.signature_b64,
        purpose: Some(purpose.to_string()),
    };
    let resp: api::AdminVouchResponse = ctx.node.post("/v1/admin/vouch", &req).await?;

    println!("Vouch result:");
    println!("  subject_urn: {subject_urn}");
    println!("  purpose:     {purpose}");
    println!("  jti:         {}", resp.vouch_jti);
    println!("  published:   {}", resp.sharing.published);
    println!("{}", approved_text(purpose));
    warn_if_not_shared(&resp.sharing, false);
    Ok(())
}

async fn cmd_renew_admin(ctx: &Context, auth: AdminAuth) -> Result<(), String> {
    let c = admin_confirms(ctx, auth, "renew your administrator rights").await?;

    let req = api::AdminRenewRequest {
        credential_id: c.credential_id_b64url,
        challenge_id: c.challenge_id,
        authenticator_data: c.authenticator_data_b64,
        client_data_hash: c.client_data_hash_b64,
        client_data_json_b64: None,
        signature: c.signature_b64,
    };
    let resp: api::AdminRenewResponse = ctx.node.post("/v1/admin/renew", &req).await?;

    println!("{}", renewed_text(&resp));
    warn_if_not_shared(&resp.sharing, false);
    Ok(())
}

/// What is now true after a renewal, and what somebody else has to do.
fn renewed_text(resp: &api::AdminRenewResponse) -> String {
    let mut text = format!(
        "Renewed: {}\nYour registration is now valid until {}.",
        resp.admin_urn,
        utc_date(resp.registration_expires_at)
    );
    if resp.can_approve_until < resp.registration_expires_at {
        text.push_str(&format!(
            "\nBut you can approve others only until {}, when the approval that made you an \
             admin ends. Before then another admin has to make you an admin again (sudo \
             dds-user, \"Promote a person to admin\"; Windows: DDS Console, \"Make this person \
             an admin\").",
            utc_date(resp.can_approve_until)
        ));
    }
    if !resp.approvals_to_repeat.is_empty() {
        text.push_str("\nThese approvals were given to your old registration. Ask for them again:");
        for a in &resp.approvals_to_repeat {
            text.push_str(&format!(
                "\n  {}  approved by {}, ends {}",
                a.purpose,
                a.approved_by,
                utc_date(a.ends_at)
            ));
        }
    }
    text
}

/// The name of an admin in lists. Until they are promoted, the tools know
/// an admin by the end of it.
fn admin_display_name(label: &str) -> String {
    match label.trim() {
        "" | "admin" => "DDS Administrator".to_string(),
        name => format!("{name} (DDS Administrator)"),
    }
}

/// What is now true after an approval.
fn approved_text(purpose: &str) -> String {
    match purpose {
        // What the approval opens differs by system; the wizards say it.
        "dds:session" => "Approved. All machines of the domain learn this.".into(),
        "dds:admin" => "Approved: this person is now an admin and may approve others.".into(),
        "dds:software-publisher" => {
            "Approved: this node may now publish software assignments.".into()
        }
        _ => match purpose.strip_prefix("dds:policy-publisher-") {
            Some("macos") => "Approved: this node may now publish macOS policies.".into(),
            Some("linux") => "Approved: this node may now publish Linux policies.".into(),
            Some("windows") => "Approved: this node may now publish Windows policies.".into(),
            _ => match purpose.strip_prefix("dds:admin-vouch:") {
                // Also written before that admin is one.
                Some(what) => format!(
                    "Written down: this admin may approve others for {what}, as long as another \
                     admin approves this admin."
                ),
                None => format!("Approved for {purpose}."),
            },
        },
    }
}

async fn cmd_revoke_vouch(
    ctx: &Context,
    auth: AdminAuth,
    subject_urn: &str,
    purpose: Option<String>,
) -> Result<(), String> {
    let c = admin_confirms(ctx, auth, "take back the approval").await?;

    let req = api::AdminRevokeVouchRequest {
        subject_urn: subject_urn.to_string(),
        credential_id: c.credential_id_b64url,
        challenge_id: c.challenge_id,
        authenticator_data: c.authenticator_data_b64,
        client_data_hash: c.client_data_hash_b64,
        client_data_json_b64: None,
        signature: c.signature_b64,
        purpose: purpose.clone(),
    };
    let resp: api::AdminRevokeVouchResponse = ctx.node.post("/v1/admin/revoke-vouch", &req).await?;

    let text = revoked_text(purpose.as_deref(), &resp)?;
    println!("Revoke-vouch result:");
    println!("  subject_urn: {subject_urn}");
    for r in &resp.revoked {
        println!(
            "  taken back:  {}  (jti {}, target {})",
            any_purpose(&r.purpose),
            r.revoke_jti,
            r.target_jti
        );
    }
    println!("  published:   {}", resp.sharing.published);
    println!("{text}");
    for w in &resp.warnings {
        eprintln!("Warning: {w}");
    }
    warn_if_not_shared(&resp.sharing, true);
    Ok(())
}

fn any_purpose(purpose: &Option<String>) -> &str {
    purpose.as_deref().unwrap_or("any purpose")
}

/// What is now true after taking back approvals; an error when nothing was
/// taken back, because then the person still has what they had.
fn revoked_text(
    purpose: Option<&str>,
    resp: &api::AdminRevokeVouchResponse,
) -> Result<String, String> {
    let others: Vec<String> = resp
        .foreign
        .iter()
        .map(|f| {
            format!(
                "\n  {}  approved by {}  (target {})",
                any_purpose(&f.purpose),
                f.issuer,
                f.target_jti
            )
        })
        .collect();
    let others = others.concat();
    match (resp.revoked.is_empty(), others.is_empty()) {
        (true, true) => Err(
            "Nothing was taken back: this person has no active approval from this admin."
                .to_string(),
        ),
        (true, false) => Err(format!(
            "Nothing was taken back. These approvals were given by other admins; ask them to take \
             them back:{others}"
        )),
        (false, false) => Ok(format!(
            "Your approvals are taken back, but this person STILL HAS approvals from other \
             admins. Ask them to take them back:{others}"
        )),
        (false, true) => Ok(match purpose {
            None if resp.demoted_from_trusted_roots => "This person has no approval left: they \
                 are no longer an admin."
                .to_string(),
            None => "This person has no approval left.".to_string(),
            Some("dds:session") => "This person's approval to sign in is taken back.".to_string(),
            Some("dds:admin") => "This person is no longer an admin. Their other approvals are \
                 unchanged."
                .to_string(),
            Some(p) => format!("The approval for {p} is taken back."),
        }),
    }
}

fn cmd_list_admins(store_path: &Path, json: bool) -> Result<(), String> {
    let store = store::load(store_path)?;
    if json {
        let out = serde_json::to_string_pretty(&store.admins).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }
    if store.admins.is_empty() {
        println!(
            "No admin is saved on this machine ({}).",
            store_path.display()
        );
        return Ok(());
    }
    println!("Admins saved on this machine ({}):", store_path.display());
    for a in &store.admins {
        println!("  {}", a.label);
        println!(
            "      urn:           {}",
            a.urn.as_deref().unwrap_or("(not saved by older versions)")
        );
        println!("      credential_id: {}", a.credential_id);
    }
    Ok(())
}

/// What an admin's security key signed for one request.
struct Confirmation {
    credential_id_b64url: String,
    challenge_id: String,
    authenticator_data_b64: String,
    client_data_hash_b64: String,
    signature_b64: String,
}

async fn admin_confirms(
    ctx: &Context,
    auth: AdminAuth,
    what: &str,
) -> Result<Confirmation, String> {
    let (credential_id_b64url, admin) = match auth.credential_id {
        Some(id) => (id, None),
        None => {
            let store = store::load(&ctx.store_path)?;
            let admin = store::resolve(&store, auth.label.as_deref())?;
            (admin.credential_id.clone(), Some(admin.label.clone()))
        }
    };
    let credential_id = fido2::b64url_decode(&credential_id_b64url)?;

    // First the node, so that nobody types a PIN for a node that is down.
    let challenge: api::ChallengeResponse = ctx.node.get("/v1/admin/challenge").await?;
    let device = open_key()?;
    let pins = if auth.pin_stdin {
        PinEntry {
            ask: Box::new(pin_from_stdin),
            interactive: false,
        }
    } else {
        typed_pin()
    };
    let assertion = ceremony::confirm(
        &device,
        &ctx.rp_id,
        &credential_id,
        &challenge.challenge_b64url,
        admin.as_deref(),
        what,
        pins,
    )?;

    Ok(Confirmation {
        credential_id_b64url,
        challenge_id: challenge.challenge_id,
        authenticator_data_b64: fido2::b64(&assertion.authenticator_data),
        client_data_hash_b64: fido2::b64(&assertion.client_data_hash),
        signature_b64: fido2::b64(&assertion.signature),
    })
}

fn typed_pin() -> PinEntry<'static> {
    pin_or_typed(None)
}

/// Start with a PIN that was set a moment ago instead of asking for it.
fn pin_or_typed(mut known: Option<Zeroizing<String>>) -> PinEntry<'static> {
    PinEntry {
        ask: Box::new(move || match known.take() {
            Some(pin) => Ok(pin),
            None => prompt_pin("PIN of the security key: "),
        }),
        interactive: true,
    }
}

fn prompt_pin(text: &str) -> Result<Zeroizing<String>, String> {
    rpassword::prompt_password(text)
        .map(Zeroizing::new)
        .map_err(|e| format!("The PIN could not be read from the terminal: {e}"))
}

fn pin_from_stdin() -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("The PIN could not be read from standard input: {e}"))?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_string(),
    ))
}

/// Make sure this key can approve people later. The first admin can be
/// created only once, so a key that never will is refused before that.
/// Returns the PIN if one was set just now.
fn prepare_admin_key(device: &fido2::Device) -> Result<Option<Zeroizing<String>>, String> {
    match device.uv_capability().map_err(|p| p.text(None))? {
        fido2::UvCapability::BuiltIn | fido2::UvCapability::Pin => Ok(None),
        fido2::UvCapability::Unavailable => Err(ceremony::CANNOT_APPROVE.to_string()),
        fido2::UvCapability::PinNotSet => {
            println!("This security key has no PIN yet. An admin needs one to approve people.");
            print!("Set a PIN now? [Y/n]: ");
            use std::io::Write;
            std::io::stdout().flush().ok();
            let mut resp = String::new();
            std::io::stdin()
                .read_line(&mut resp)
                .map_err(|e| format!("The answer could not be read: {e}"))?;
            if matches!(resp.trim().to_ascii_lowercase().as_str(), "n" | "no") {
                eprintln!(
                    "Warning: this admin cannot approve anybody until the key has a PIN. {}",
                    fido2::NEEDS_PIN
                );
                return Ok(None);
            }
            loop {
                let pin = prompt_pin("New PIN (at least 4 characters): ")?;
                if pin != prompt_pin("The same PIN again: ")? {
                    eprintln!("The two PINs are different. Try again.");
                    continue;
                }
                match device.set_new_pin(&pin) {
                    Err(p @ fido2::KeyProblem::PinTooShort) => eprintln!("{}", p.text(None)),
                    r => {
                        r.map_err(|p| p.text(None))?;
                        println!("PIN set.");
                        return Ok(Some(pin));
                    }
                }
            }
        }
    }
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn revoke_answer(revoked: bool, foreign: bool) -> api::AdminRevokeVouchResponse {
        let mine = serde_json::json!([{"revoke_jti": "r", "target_jti": "t", "purpose": null}]);
        let other = serde_json::json!([
            {"target_jti": "t2", "issuer": "urn:vouchsafe:jane.x", "purpose": "dds:session"}]);
        let none = serde_json::json!([]);
        serde_json::from_value(serde_json::json!({
            "subject_urn": "s", "admin_urn": "a", "demoted_from_trusted_roots": false,
            "revoked": if revoked { &mine } else { &none },
            "foreign": if foreign { &other } else { &none },
        }))
        .unwrap()
    }

    #[test]
    fn taking_back_ends_with_what_is_now_true() {
        let all = revoked_text(None, &revoke_answer(true, false)).unwrap();
        assert!(all.contains("has no approval left"), "{all}");
        let admin = revoked_text(Some("dds:admin"), &revoke_answer(true, false)).unwrap();
        assert!(admin.contains("no longer an admin"), "{admin}");
        assert!(!admin.contains("sign in"), "{admin}");
        let part = revoked_text(None, &revoke_answer(true, true)).unwrap();
        assert!(part.contains("STILL HAS approvals"), "{part}");
        assert!(part.contains("jane"), "{part}");
        assert!(!part.contains("no longer"), "{part}");
    }

    /// The person still has access, so this must not look like success.
    #[test]
    fn taking_back_nothing_is_a_failure() {
        let none = revoked_text(None, &revoke_answer(false, false)).unwrap_err();
        assert!(none.contains("Nothing was taken back"), "{none}");
        let foreign = revoked_text(None, &revoke_answer(false, true)).unwrap_err();
        assert!(foreign.contains("Nothing was taken back"), "{foreign}");
        assert!(
            foreign.contains("approved by urn:vouchsafe:jane.x"),
            "{foreign}"
        );
    }

    #[test]
    fn approving_ends_with_what_is_now_true() {
        for (purpose, says) in [
            ("dds:session", "All machines of the domain learn this"),
            ("dds:admin", "is now an admin"),
            (
                "dds:policy-publisher-linux",
                "may now publish Linux policies",
            ),
            ("dds:software-publisher", "publish software"),
            (
                "dds:admin-vouch:dds:session",
                "may approve others for dds:session, as long as another admin",
            ),
            ("group:x", "Approved for group:x."),
        ] {
            assert!(approved_text(purpose).contains(says), "{purpose}");
        }
    }

    #[test]
    fn renewing_says_until_when_and_what_somebody_else_has_to_do() {
        let answer = |until: u64, repeat: serde_json::Value| {
            serde_json::from_value::<api::AdminRenewResponse>(serde_json::json!({
                "admin_urn": "urn:vouchsafe:admin.a", "registration_expires_at": 1_830_000_000u64,
                "can_approve_until": until, "approvals_to_repeat": repeat,
                "published": true,
            }))
            .unwrap()
        };
        let first = renewed_text(&answer(1_830_000_000, serde_json::json!([])));
        assert!(first.contains("valid until 2027-12-28"), "{first}");
        assert!(!first.contains("another admin"), "{first}");

        let other = renewed_text(&answer(
            1_800_000_000,
            serde_json::json!([{
                "purpose": "dds:admin", "approved_by": "urn:vouchsafe:ada.x",
                "ends_at": 1_800_000_000u64,
            }]),
        ));
        assert!(other.contains("only until 2027-01-15"), "{other}");
        assert!(
            other.contains("dds:admin  approved by urn:vouchsafe:ada.x"),
            "{other}"
        );
    }

    #[test]
    fn an_admin_has_a_name_in_lists() {
        for (label, name) in [
            ("ann", "ann (DDS Administrator)"),
            ("admin", "DDS Administrator"),
            (" ", "DDS Administrator"),
        ] {
            assert_eq!(admin_display_name(label), name);
        }
    }

    /// Asked for, asked again, and then a third time to create the admin.
    #[test]
    fn a_pin_that_was_just_set_is_not_asked_for() {
        let mut pins = pin_or_typed(Some(Zeroizing::new("1234".to_string())));
        assert_eq!((pins.ask)().unwrap().as_str(), "1234");
        assert!(pins.interactive, "after that it is typed");
    }

    #[test]
    fn a_key_that_is_registered_already_names_its_owner_and_the_way_out() {
        let refused = |body: &str| {
            enroll_refusal(ApiError::Refused(dds_domain::local_node::NodeError::parse(
                409,
                body.as_bytes(),
            )))
        };
        let text = refused(
            r#"{"error":"already_enrolled","message":"x","existing_urn":"urn:vouchsafe:bob.x"}"#,
        );
        assert!(
            text.contains("already registered as urn:vouchsafe:bob.x"),
            "{text}"
        );
        assert!(text.contains("--allow-duplicate"), "{text}");
        let other = refused(r#"{"error":"invalid_label","message":"Bad name."}"#);
        assert!(other.starts_with("Bad name."), "{other}");
    }

    #[test]
    fn older_nodes_that_do_not_tell_are_not_warned_about() {
        let r = revoke_answer(true, false);
        assert!(r.sharing.published);
        assert_eq!(
            sharing_note(r.sharing.published, r.sharing.peers_reached, true),
            None
        );
    }

    #[test]
    fn a_failed_save_gives_the_credential_id_to_go_on_with() {
        let dir = tempfile::tempdir().unwrap();
        let admin = store::AdminCredential {
            label: "ann".into(),
            credential_id: "Q1JFRA".into(),
            created_at: 1,
            urn: None,
        };
        // A folder where the file should be.
        let err = save_admin(dir.path(), admin, false).unwrap_err();
        assert!(err.contains("The admin was created"), "{err}");
        assert!(err.contains("--credential-id Q1JFRA"), "{err}");
    }

    /// The node and `dds` print these commands for people to paste.
    #[test]
    fn printed_commands_can_be_run() {
        for command in [
            "dds-fido2 vouch --subject-urn urn:vouchsafe:n.x --purpose dds:policy-publisher-linux",
            "dds-fido2 vouch --subject-urn urn:vouchsafe:n.x --purpose dds:software-publisher",
            "dds-fido2 --node-url unix:/a.sock vouch --subject-urn u --purpose dds:session",
            "dds-fido2 vouch --node-url unix:/a.sock --subject-urn u --purpose dds:session",
            "dds-fido2 revoke-vouch --subject-urn u",
            "dds-fido2 revoke-vouch --subject-urn u --label ann --purpose dds:admin",
            "dds-fido2 new-user --label bob --display-name Bob --allow-duplicate",
            "dds-fido2 list-admins --json",
        ] {
            if let Err(e) = Cli::try_parse_from(command.split(' ')) {
                panic!("{command}: {e}");
            }
        }
    }
}
