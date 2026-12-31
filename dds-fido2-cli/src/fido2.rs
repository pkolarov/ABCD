//! FIDO2 ceremony helpers — raw CTAP2 via `ctap-hid-fido2`, replicating
//! the manual clientDataJSON construction already proven in
//! `dds-fido2-test/src/main.rs` (that tool talks to the same server
//! verification code: `verify_assertion_common` / `verify_enrollment_client_data`
//! in `dds-node/src/service.rs`).
//!
//! Two ceremonies:
//! - `make_credential` (registration) — used by `new-user` and
//!   `admin-setup`. No PIN/UV needed; the server does not gate
//!   registration on UV (only `admin_vouch`/`admin_revoke_vouch` do).
//! - `get_assertion` (authentication) — used by `vouch`/`revoke-vouch`.
//!   MUST achieve User Verification (UV, CTAP2 flags bit 0x04) via a
//!   FIDO2 PIN, or the server hard-rejects it ("AUDIT-2026-06-12 R2").

use base64::Engine;
use ctap_hid_fido2::{
    Cfg, FidoKeyHid, FidoKeyHidFactory,
    fidokey::{
        GetAssertionArgsBuilder, MakeCredentialArgsBuilder,
        make_credential::make_credential_params::Extension as MakeCredentialExtension,
    },
    public_key_credential_user_entity::PublicKeyCredentialUserEntity,
    verifier,
};
use sha2::{Digest, Sha256};

pub fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| "The credential ID is not valid. Copy it again.".to_string())
}

/// How (or whether) this authenticator can achieve **User Verification**.
///
/// The server requires UV for `admin_vouch` / `admin_revoke_vouch`
/// (`service.rs`, AUDIT-2026-06-12 R2), and CTAP2 offers two routes to it.
/// Reading only `clientPin` gets biometric keys wrong: e.g. a Crayonic
/// KeyVault reports `uv = true` + `bioEnroll = true` with `clientPin`
/// **absent** — it has no PIN at all and verifies on-device instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UvCapability {
    /// `options.uv == true` — the authenticator verifies the user itself
    /// (fingerprint / on-device). Request `uv: true`; no PIN is involved.
    /// Preferred when offered, since it needs no secret from us.
    BuiltIn,
    /// `clientPin` present and `true` — a PIN is set; UV via the PIN
    /// protocol.
    Pin,
    /// `clientPin` present and `false` — the authenticator supports a PIN
    /// but none has been set yet, and it offers no built-in UV.
    PinNotSet,
    /// Neither route available — this authenticator cannot reach UV, so
    /// vouch ceremonies will be rejected server-side.
    Unavailable,
}

/// Which UV route to actually exercise for one ceremony.
///
/// Maps onto the `ctap-hid-fido2` builders, whose defaults are easy to get
/// wrong: a fresh builder already carries `uv: Some(true)`, and **both**
/// `.pin()` and `.without_pin_and_uv()` reset it to `None`. So the
/// built-in-UV route is expressed by calling *neither*.
pub enum UvMethod<'a> {
    /// Leave the builder's `uv: Some(true)` in place.
    BuiltIn,
    /// PIN-protocol UV.
    Pin(&'a str),
    /// Explicitly no UV (`without_pin_and_uv`). Registration-only; a
    /// vouch assertion made this way is rejected by the server.
    None,
}

pub struct Device {
    inner: FidoKeyHid,
}

/// What went wrong with the security key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyProblem {
    NoKey,
    SeveralKeys,
    CannotOpen,
    Unplugged,
    /// The key does not hold the registration that was asked for.
    WrongKey,
    WrongPin,
    /// Too many wrong PINs in a row; the key wants to be plugged in again.
    Replug,
    PinLocked,
    PinMissing,
    PinTooShort,
    /// Nobody touched the key, or it did not recognise the finger. Keys
    /// report both the same way.
    TimedOut,
    FingerNotRecognised,
    Declined,
    Full,
    AlreadyRegistered,
    /// The key did what it should, but the result does not check out.
    BadAnswer,
    Other(String),
}

impl KeyProblem {
    /// Sort the text of a `ctap-hid-fido2` error, which carries the CTAP
    /// status as `0x..`.
    pub fn from_text(err: &str) -> Self {
        // Not a status of the key: the library could not talk to it.
        if err.contains("read err") || err.contains("write err") {
            return Self::Unplugged;
        }
        if err.contains("Multiple FIDO devices") {
            return Self::SeveralKeys;
        }
        if err.contains("device not found") {
            return Self::NoKey;
        }
        if err.contains("Failed to open device") {
            return Self::CannotOpen;
        }
        match ctap_status(err) {
            Some(0x19) => Self::AlreadyRegistered,
            Some(0x22 | 0x2E) => Self::WrongKey,
            Some(0x27 | 0x2D) => Self::Declined,
            Some(0x28) => Self::Full,
            Some(0x05 | 0x2F | 0x3A) => Self::TimedOut,
            Some(0x31) => Self::WrongPin,
            Some(0x32) => Self::PinLocked,
            Some(0x34 | 0x3C) => Self::Replug,
            Some(0x35 | 0x36) => Self::PinMissing,
            Some(0x37) => Self::PinTooShort,
            Some(0x3F) => Self::FingerNotRecognised,
            _ => Self::Other(err.to_string()),
        }
    }

    /// What to tell the person. `admin` is the name of the admin whose key
    /// is needed, when it is known.
    pub fn text(&self, admin: Option<&str>) -> String {
        match self {
            Self::NoKey => "No security key found. Plug it in and try again.".to_string(),
            Self::SeveralKeys => {
                "More than one security key is plugged in. Leave only the one you \
                 want to use, then try again."
                    .to_string()
            }
            Self::CannotOpen => "The security key is plugged in but cannot be used. Run the \
                 command with sudo, and close other programs that may be using the key."
                .to_string(),
            Self::Unplugged => "The security key stopped answering. Leave it plugged in until the \
                 command is done, then try again."
                .to_string(),
            Self::WrongKey => format!(
                "This security key is not the one registered for {}. Plug in the right key and \
                 try again.",
                match admin {
                    Some(name) => format!("admin \"{name}\""),
                    None => "this admin".to_string(),
                }
            ),
            Self::WrongPin => "Wrong PIN.".to_string(),
            Self::Replug => {
                "The security key wants a break after several failed tries. Unplug it, \
                 plug it in again and try once more."
                    .to_string()
            }
            Self::PinLocked => "This key's PIN is locked after too many wrong tries. Unplug it, \
                 plug it in and try again. If it stays locked, the key must be reset, which \
                 erases everything registered on it."
                .to_string(),
            Self::PinMissing => format!("This security key has no PIN. {NEEDS_PIN}"),
            Self::PinTooShort => {
                "The security key did not accept this PIN. Use at least 4 characters.".to_string()
            }
            Self::TimedOut => "The security key waited too long. When it blinks, touch it; with a \
                 fingerprint key, hold a registered finger flat on the sensor. If it does not \
                 blink, unplug it, plug it in and try again."
                .to_string(),
            Self::FingerNotRecognised => "The security key did not recognise the finger. Try \
                 again with a finger that is registered on this key."
                .to_string(),
            Self::Declined => "The request was declined on the security key.".to_string(),
            Self::Full => "This security key has no room for another registration. Remove one \
                 with the key vendor's tool, or use another key."
                .to_string(),
            Self::AlreadyRegistered => "This security key is already registered.".to_string(),
            Self::BadAnswer => "The security key gave an answer that does not check out. Unplug \
                 it, plug it in and try again; if this repeats, use another key."
                .to_string(),
            Self::Other(detail) => format!(
                "The security key reported a problem. Unplug it, plug it in and try again. \
                 (key said: {detail})"
            ),
        }
    }
}

/// Why a PIN matters, and how to get one.
pub const NEEDS_PIN: &str = "Approving people needs one. Set a PIN with the key vendor's tool (for \
     a YubiKey: ykman fido access change-pin), then try again.";

/// The CTAP status in a library error, e.g. 0x2E in "… err = 0x2E CTAP2_…".
fn ctap_status(err: &str) -> Option<u8> {
    let (_, rest) = err.split_once("0x")?;
    let digits: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
    u8::from_str_radix(&digits, 16).ok()
}

/// Result of a successful `MakeCredential` ceremony.
pub struct EnrollmentOutcome {
    pub credential_id: Vec<u8>,
    /// CBOR attestation object, ready for `attestation_object_b64`.
    pub attestation_object: Vec<u8>,
    /// The value to send as `client_data_hash_b64`: **`SHA-256(challenge)`,
    /// not the challenge itself**.
    ///
    /// `ctap-hid-fido2` hashes the challenge for us before putting it in
    /// the CTAP2 command (`Params::new` →
    /// `util::create_clientdata_hash` → `SHA256`), so the authenticator
    /// signs over `authData ‖ SHA-256(challenge)`. The server treats the
    /// bytes we send as the hash *verbatim* — `verify_packed` computes
    /// `signed = auth_data ‖ client_data_hash` with no re-hashing — so
    /// sending the raw challenge makes every full attestation fail with
    /// `bad attestation signature` (surfacing as HTTP 401 `auth_failed`).
    ///
    /// Note this differs from the crate's *own* verifier
    /// (`verifier::verify_attestation`), which takes the raw challenge
    /// and hashes internally — so local verification passes while the
    /// server rejects, which is what made this confusing to track down.
    pub client_data_hash: Vec<u8>,
}

/// Result of a successful `GetAssertion` ceremony.
pub struct AssertionOutcome {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// SHA-256 of the clientDataJSON this tool constructed — must match
    /// what `verify_assertion_common` reconstructs server-side byte for
    /// byte, or verification fails.
    pub client_data_hash: Vec<u8>,
}

/// What the ceremonies need from a security key. A trait so that their
/// decisions can be tested without one.
pub trait Key {
    fn uv_capability(&self) -> Result<UvCapability, KeyProblem>;
    /// Tries left before the PIN locks, when the key tells.
    fn pin_tries_left(&self) -> Option<i32>;
    fn set_new_pin(&self, pin: &str) -> Result<(), KeyProblem>;
    fn make_credential(
        &self,
        rp_id: &str,
        user: UserEntity<'_>,
        request_hmac_secret: bool,
        uv: UvMethod<'_>,
    ) -> Result<EnrollmentOutcome, KeyProblem>;
    fn get_assertion(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        challenge_b64url: &str,
        uv: UvMethod<'_>,
    ) -> Result<AssertionOutcome, KeyProblem>;
}

/// Whom a new credential is for. Keys with a display show it.
#[derive(Clone, Copy)]
pub struct UserEntity<'a> {
    pub id: &'a [u8],
    pub name: &'a str,
    pub display_name: &'a str,
}

impl Device {
    pub fn open() -> Result<Self, KeyProblem> {
        FidoKeyHidFactory::create(&Cfg::init())
            .map(|inner| Self { inner })
            .map_err(|e| KeyProblem::from_text(&e.to_string()))
    }
}

impl Key for Device {
    /// Determine how this authenticator can achieve User Verification, by
    /// reading `authenticatorGetInfo`'s `options` map (no touch required).
    ///
    /// `uv == true` is checked **first**: an authenticator that verifies
    /// on-device (biometric) needs no PIN from us, and some such keys do
    /// not implement `clientPin` at all. Only if built-in UV is absent do
    /// we fall back to interpreting `clientPin`.
    fn uv_capability(&self) -> Result<UvCapability, KeyProblem> {
        let info = self
            .inner
            .get_info()
            .map_err(|e| KeyProblem::from_text(&e.to_string()))?;
        let builtin_uv = info.options.iter().any(|(k, v)| k == "uv" && *v);
        if builtin_uv {
            // NB: do *not* gate this on `get_uv_retries()`. It is tempting
            // to read a `0` as "UV locked out", but the counter is
            // unreliable in practice — a Crayonic KeyVault reports
            // `uv_retries = 0` permanently (unchanged by a power cycle)
            // while performing UV perfectly well, and simultaneously
            // reports `pin_retries = 8` despite exposing no `clientPin` at
            // all. Blocking on that reading locks out a working key, which
            // is a far worse failure than the timeout it was meant to
            // explain. If UV genuinely can't proceed the ceremony returns
            // CTAP2_ERR_USER_ACTION_TIMEOUT, and `KeyProblem::TimedOut`
            // turns that into guidance after the fact.
            return Ok(UvCapability::BuiltIn);
        }
        Ok(match info.options.iter().find(|(k, _)| k == "clientPin") {
            Some((_, true)) => UvCapability::Pin,
            Some((_, false)) => UvCapability::PinNotSet,
            None => UvCapability::Unavailable,
        })
    }

    fn pin_tries_left(&self) -> Option<i32> {
        self.inner.get_pin_retries().ok()
    }

    /// Set a PIN on an authenticator that doesn't have one yet. Without
    /// this, such a key could never produce a UV-capable assertion,
    /// permanently blocking `vouch`/`revoke-vouch` for that admin. Only
    /// valid when `uv_capability()` returned `PinNotSet` — calling this on
    /// a key that already has a PIN set fails; use `change_pin` instead
    /// (not exposed here — out of scope, changing an existing PIN isn't
    /// part of any ceremony this tool drives). Not needed at all on a
    /// `BuiltIn` (biometric) authenticator.
    fn set_new_pin(&self, pin: &str) -> Result<(), KeyProblem> {
        self.inner
            .set_new_pin(pin)
            .map_err(|e| KeyProblem::from_text(&e.to_string()))
    }

    /// Registration ceremony. The server does not gate
    /// `enroll_user`/`admin_setup` on UV, so `uv` may be
    /// [`UvMethod::None`]; pass a real method on a UV-capable key so the
    /// resulting credential is registered as user-verified (this is what
    /// Windows' admin flow does with `requireUserVerification=true`).
    ///
    /// `request_hmac_secret` mirrors the Windows enrollment flow's
    /// `hmacSecret` argument (`platform/windows/native/DdsTrayAgent/
    /// EnrollmentFlow.cpp:372` — "must be enabled at create time"):
    ///
    /// - **`true` for people who will log in to a machine.** The CTAP2
    ///   `hmac-secret` extension makes the authenticator derive a
    ///   per-credential `CredRandom` *at registration*, and the Windows
    ///   logon path uses the assertion-time HMAC output as the raw
    ///   AES-256-GCM key for the credential vault
    ///   (`DdsAuthBridge/CredentialVault.cpp` — the 32-byte output is
    ///   the key, no KDF). It cannot be retrofitted onto an existing
    ///   credential: without it the Auth Bridge hard-rejects the logon
    ///   with "Authenticator did not return hmac-secret output"
    ///   (`DdsAuthBridgeMain.cpp:1688`), *after* DDS-level
    ///   authentication already succeeded — so the failure looks like a
    ///   Windows bug rather than a registration mistake. Requesting it
    ///   here is what lets a key registered on macOS complete a
    ///   first-logon account claim on a Windows node.
    /// - **`false` for admin credentials.** Matches
    ///   `DdsTrayAgent/AdminFlow.cpp:186` (`false /*no hmac-secret*/`):
    ///   admins vouch, they never unseal a vault.
    fn make_credential(
        &self,
        rp_id: &str,
        user: UserEntity<'_>,
        request_hmac_secret: bool,
        uv: UvMethod<'_>,
    ) -> Result<EnrollmentOutcome, KeyProblem> {
        let challenge = verifier::create_challenge();
        let user_entity = PublicKeyCredentialUserEntity::new(
            Some(user.id),
            Some(user.name),
            Some(user.display_name),
        );
        let mut builder =
            MakeCredentialArgsBuilder::new(rp_id, &challenge).user_entity(&user_entity);
        // The builder starts at `uv: Some(true)`; BuiltIn means "leave it".
        builder = match uv {
            UvMethod::BuiltIn => builder,
            UvMethod::Pin(p) => builder.pin(p),
            UvMethod::None => builder.without_pin_and_uv(),
        };
        if request_hmac_secret {
            // Encodes as `{"hmac-secret": true}` in the CTAP2 extensions
            // map. Must be `Some(_)` — the crate unwraps it.
            builder = builder.extensions(&[MakeCredentialExtension::HmacSecret(Some(true))]);
        }
        let args = builder.build();

        let attestation = self
            .inner
            .make_credential_with_args(&args)
            .map_err(|e| KeyProblem::from_text(&e.to_string()))?;

        let verify_result = verifier::verify_attestation(rp_id, &challenge, &attestation);
        if !verify_result.is_success {
            return Err(KeyProblem::BadAnswer);
        }

        let attestation_object = rebuild_attestation_cbor(
            &attestation.fmt,
            &attestation.auth_data,
            attestation.attstmt_alg,
            &attestation.attstmt_sig,
            &attestation.attstmt_x5c,
        );

        Ok(EnrollmentOutcome {
            credential_id: verify_result.credential_id,
            attestation_object,
            // SHA-256, matching what the crate actually put in the CTAP2
            // command — see the field docs on `client_data_hash`.
            client_data_hash: Sha256::digest(challenge).to_vec(),
        })
    }

    /// Authentication ceremony. `uv` must be [`UvMethod::BuiltIn`] or
    /// [`UvMethod::Pin`] for the assertion to carry the UV flag that
    /// `admin_vouch`/`admin_revoke_vouch` require; [`UvMethod::None`]
    /// only makes sense on an authenticator that reports neither route
    /// ([`UvCapability::Unavailable`]), where the server will reject the
    /// result — a real hardware limitation, not a bug in this tool.
    fn get_assertion(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        challenge_b64url: &str,
        uv: UvMethod<'_>,
    ) -> Result<AssertionOutcome, KeyProblem> {
        // Must match `expected_origin = format!("https://{rp_id}")` and
        // the exact field order in `verify_assertion_common`
        // (dds-node/src/service.rs) byte for byte — this JSON's SHA-256
        // is what the authenticator ultimately signs over.
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"https://{rp_id}"}}"#
        );
        let cdj_bytes = client_data_json.as_bytes();
        let client_data_hash = Sha256::digest(cdj_bytes).to_vec();

        let mut builder =
            GetAssertionArgsBuilder::new(rp_id, cdj_bytes).credential_id(credential_id);
        // The builder starts at `uv: Some(true)`; BuiltIn means "leave it"
        // so the authenticator performs UV itself (fingerprint/on-device).
        builder = match uv {
            UvMethod::BuiltIn => builder,
            UvMethod::Pin(p) => builder.pin(p),
            UvMethod::None => builder.without_pin_and_uv(),
        };
        let args = builder.build();

        let assertions = self
            .inner
            .get_assertion_with_args(&args)
            .map_err(|e| KeyProblem::from_text(&e.to_string()))?;
        let assertion = assertions.into_iter().next().ok_or(KeyProblem::BadAnswer)?;

        Ok(AssertionOutcome {
            authenticator_data: assertion.auth_data,
            signature: assertion.signature,
            client_data_hash,
        })
    }
}

/// Rebuild a CBOR attestation object (`{fmt, attStmt, authData}`) from
/// the parsed `Attestation` struct, so it can be posted to the node.
///
/// **`x5c` must be carried through when the authenticator supplies it.**
/// `packed` attestation has two sub-modes and the server picks between
/// them by presence of `x5c` (`dds-domain/src/fido2.rs`, `verify_packed`):
/// with a chain it verifies `sig` against the **leaf certificate's**
/// public key; without one it treats the statement as self-attestation
/// and verifies against the *credential* key. Dropping the chain
/// therefore doesn't merely lose metadata — it sends the server down the
/// wrong branch, and a perfectly valid full attestation is rejected as
/// `bad attestation signature` (surfacing to the client as HTTP 401
/// `auth_failed`). Any authenticator doing full attestation — e.g. a
/// Crayonic KeyVault — hits this.
///
/// The server's parser matches map keys by name, so key order is free.
fn rebuild_attestation_cbor(
    fmt: &str,
    auth_data: &[u8],
    attstmt_alg: i32,
    attstmt_sig: &[u8],
    attstmt_x5c: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0xa3); // map(3): fmt, attStmt, authData

    cbor_text(&mut out, "fmt");
    cbor_text(&mut out, fmt);

    cbor_text(&mut out, "attStmt");
    if fmt == "none" || attstmt_sig.is_empty() {
        out.push(0xa0); // empty map
    } else {
        if attstmt_x5c.is_empty() {
            out.push(0xa2); // map(2): alg, sig  (self-attestation)
        } else {
            out.push(0xa3); // map(3): alg, sig, x5c  (full attestation)
        }
        cbor_text(&mut out, "alg");
        cbor_int(&mut out, attstmt_alg as i64);
        cbor_text(&mut out, "sig");
        cbor_bytes(&mut out, attstmt_sig);
        if !attstmt_x5c.is_empty() {
            cbor_text(&mut out, "x5c");
            cbor_array_header(&mut out, attstmt_x5c.len());
            for cert in attstmt_x5c {
                cbor_bytes(&mut out, cert);
            }
        }
    }

    cbor_text(&mut out, "authData");
    cbor_bytes(&mut out, auth_data);

    out
}

/// CBOR array header (major type 4). Certificate chains are short, but
/// individual certs are not — the element encoder handles their length.
fn cbor_array_header(out: &mut Vec<u8>, len: usize) {
    if len < 24 {
        out.push(0x80 | len as u8);
    } else if len < 256 {
        out.push(0x98);
        out.push(len as u8);
    } else {
        out.push(0x99);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    let len = s.len();
    if len < 24 {
        out.push(0x60 | len as u8);
    } else if len < 256 {
        out.push(0x78);
        out.push(len as u8);
    } else {
        out.push(0x79);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(s.as_bytes());
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let len = b.len();
    if len < 24 {
        out.push(0x40 | len as u8);
    } else if len < 256 {
        out.push(0x58);
        out.push(len as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(b);
}

fn cbor_int(out: &mut Vec<u8>, val: i64) {
    if val >= 0 {
        let v = val as u64;
        if v < 24 {
            out.push(v as u8);
        } else if v < 256 {
            out.push(0x18);
            out.push(v as u8);
        } else {
            out.push(0x19);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
    } else {
        let v = (-1 - val) as u64;
        if v < 24 {
            out.push(0x20 | v as u8);
        } else if v < 256 {
            out.push(0x38);
            out.push(v as u8);
        } else {
            out.push(0x39);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    //! The attestation object is hand-rolled CBOR, so these decode it
    //! back with a real CBOR reader rather than trusting the byte
    //! arithmetic by eye. The `x5c` case is a regression guard: dropping
    //! that field made the node verify a full attestation against the
    //! credential key instead of the leaf cert, rejecting valid keys with
    //! "bad attestation signature" (HTTP 401 `auth_failed`).
    use super::*;
    use ciborium::value::Value;

    #[test]
    fn every_key_error_becomes_a_sentence_that_says_what_to_do() {
        let ctap = |status: &str| format!("response_status err = {status} CTAP2_ERR_X  Text.");
        for (err, problem, says) in [
            (
                ctap("0x2E"),
                KeyProblem::WrongKey,
                "not the one registered for admin \"ann\"",
            ),
            (ctap("0x31"), KeyProblem::WrongPin, "Wrong PIN"),
            (ctap("0x32"), KeyProblem::PinLocked, "erases everything"),
            (
                ctap("0x34"),
                KeyProblem::Replug,
                "Unplug it, plug it in again",
            ),
            (
                ctap("0x36"),
                KeyProblem::PinMissing,
                "ykman fido access change-pin",
            ),
            (ctap("0x2F"), KeyProblem::TimedOut, "touch it"),
            (ctap("0x3A"), KeyProblem::TimedOut, "touch it"),
            (ctap("0x27"), KeyProblem::Declined, "declined"),
            (ctap("0x28"), KeyProblem::Full, "another key"),
            (
                ctap("0x19"),
                KeyProblem::AlreadyRegistered,
                "already registered",
            ),
            (
                "FIDO device not found.".into(),
                KeyProblem::NoKey,
                "Plug it in",
            ),
            (
                "Multiple FIDO devices found.".into(),
                KeyProblem::SeveralKeys,
                "Leave only the one you want to use",
            ),
            (
                "Failed to open device.".into(),
                KeyProblem::CannotOpen,
                "sudo",
            ),
            (
                "read err = 0xFE".into(),
                KeyProblem::Unplugged,
                "Leave it plugged in",
            ),
        ] {
            let found = KeyProblem::from_text(&err);
            assert_eq!(found, problem, "{err}");
            let text = found.text(Some("ann"));
            assert!(text.contains(says), "{err}: {text}");
            assert!(!text.contains("CTAP") && !text.contains("0x"), "{text}");
        }
        // Something new is still shown, so support can tell what it was.
        let text = KeyProblem::from_text(&ctap("0x7F")).text(None);
        assert!(
            text.contains("0x7F") && text.contains("try again"),
            "{text}"
        );
        assert!(!KeyProblem::SeveralKeys.text(None).contains("Plug in a"));
    }

    fn decode(bytes: &[u8]) -> Value {
        ciborium::de::from_reader(bytes).expect("rebuilt attestation must be valid CBOR")
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        v.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, val)| val)
    }

    #[test]
    fn packed_with_x5c_preserves_the_certificate_chain() {
        let leaf = vec![0xAAu8; 300]; // cert-sized: exercises the 16-bit length path
        let intermediate = vec![0xBBu8; 20]; // and the short path
        let obj = rebuild_attestation_cbor(
            "packed",
            &[0x01, 0x02, 0x03],
            -7,
            &[0x99; 64],
            &[leaf.clone(), intermediate.clone()],
        );

        let v = decode(&obj);
        assert_eq!(get(&v, "fmt").unwrap().as_text(), Some("packed"));

        let att = get(&v, "attStmt").expect("attStmt present");
        assert_eq!(
            att.as_map().unwrap().len(),
            3,
            "attStmt must carry alg, sig AND x5c"
        );
        assert_eq!(
            get(att, "alg").unwrap().as_integer().unwrap(),
            (-7i64).into()
        );
        assert_eq!(get(att, "sig").unwrap().as_bytes().unwrap().len(), 64);

        let x5c = get(att, "x5c").expect("x5c must survive the rebuild");
        let arr = x5c.as_array().expect("x5c is an array");
        assert_eq!(arr.len(), 2, "both chain elements present, in order");
        assert_eq!(arr[0].as_bytes().unwrap(), &leaf);
        assert_eq!(arr[1].as_bytes().unwrap(), &intermediate);
    }

    #[test]
    fn packed_self_attestation_omits_x5c() {
        // No chain supplied => self-attestation sub-mode; emitting an
        // empty x5c array would flip the server to the leaf-cert branch
        // and fail, so the key must be absent entirely.
        let obj = rebuild_attestation_cbor("packed", &[0x01], -7, &[0x42; 64], &[]);
        let v = decode(&obj);
        let att = get(&v, "attStmt").unwrap();
        assert_eq!(att.as_map().unwrap().len(), 2);
        assert!(get(att, "x5c").is_none(), "must not emit an empty x5c");
    }

    #[test]
    fn fmt_none_has_empty_attstmt() {
        let obj = rebuild_attestation_cbor("none", &[0x01], -7, &[], &[]);
        let v = decode(&obj);
        assert_eq!(get(&v, "fmt").unwrap().as_text(), Some("none"));
        assert!(get(&v, "attStmt").unwrap().as_map().unwrap().is_empty());
    }

    #[test]
    fn auth_data_round_trips_verbatim() {
        // authData carries the credential public key and the UV flag the
        // server checks — any corruption here breaks enrollment silently.
        let auth: Vec<u8> = (0..=255u8).cycle().take(500).collect();
        let obj = rebuild_attestation_cbor("packed", &auth, -7, &[0x11; 64], &[]);
        let v = decode(&obj);
        assert_eq!(get(&v, "authData").unwrap().as_bytes().unwrap(), &auth);
    }
}
