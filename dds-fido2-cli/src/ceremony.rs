//! The steps with the security key: which kind of proof to ask it for,
//! when to ask for a PIN, and what to do when it does not work out.

use crate::fido2::{
    AssertionOutcome, EnrollmentOutcome, Key, KeyProblem, UserEntity, UvCapability, UvMethod,
};
use zeroize::Zeroizing;

/// Where a PIN comes from.
pub struct PinEntry<'a> {
    pub ask: Box<dyn FnMut() -> Result<Zeroizing<String>, String> + 'a>,
    /// Whether a person is there to try again after a typing mistake.
    pub interactive: bool,
}

/// How a key proves that its owner is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// Fingerprint, or a PIN typed on the key itself.
    OnKey,
    Pin,
    /// Only that somebody touched the key.
    Touch,
}

/// The server does not ask for more than a touch when a key is registered,
/// so a new key without a PIN must not be an obstacle.
///
/// A key that can verify its owner is still asked to do so: some of them
/// (a Crayonic KeyVault) never react to a request for a plain touch.
fn registration_proof(cap: UvCapability) -> Proof {
    match cap {
        UvCapability::BuiltIn => Proof::OnKey,
        UvCapability::Pin => Proof::Pin,
        UvCapability::PinNotSet | UvCapability::Unavailable => Proof::Touch,
    }
}

/// The server refuses an approval made with only a touch (AUDIT-2026-06-12
/// R2), so say what is missing before anybody touches the key.
fn approval_proof(cap: UvCapability) -> Result<Proof, String> {
    match cap {
        UvCapability::BuiltIn => Ok(Proof::OnKey),
        UvCapability::Pin => Ok(Proof::Pin),
        UvCapability::PinNotSet => Err(KeyProblem::PinMissing.text(None)),
        UvCapability::Unavailable => Err(CANNOT_APPROVE.to_string()),
    }
}

pub const CANNOT_APPROVE: &str = "This security key has neither a PIN nor a registered \
     fingerprint, so it cannot approve people. Use another key, or register a fingerprint on it \
     with the key vendor's tool.";

/// Register a key for `user`.
pub fn register(
    key: &impl Key,
    rp_id: &str,
    user: UserEntity<'_>,
    request_hmac_secret: bool,
    pins: PinEntry<'_>,
) -> Result<EnrollmentOutcome, String> {
    let make = |uv: UvMethod<'_>| key.make_credential(rp_id, user, request_hmac_secret, uv);
    let who = user.name;
    match registration_proof(key.uv_capability().map_err(|p| p.text(None))?) {
        Proof::Touch => {
            println!("Touch your security key to register {who}...");
            make(UvMethod::None).map_err(|p| p.text(None))
        }
        Proof::Pin => with_pin(key, pins, None, |pin| {
            println!("Touch your security key to register {who}...");
            make(UvMethod::Pin(pin))
        }),
        Proof::OnKey => {
            println!("Confirm on your security key (fingerprint) to register {who}...");
            match make(UvMethod::BuiltIn) {
                // A fingerprint fails for many reasons, and keys report all of
                // them as a timeout. A touch is enough to register.
                Err(p @ (KeyProblem::TimedOut | KeyProblem::FingerNotRecognised)) => {
                    eprintln!("{}", p.text(None));
                    eprintln!(
                        "Trying again without the fingerprint; it is not needed to register. \
                         (It is needed to approve people.)"
                    );
                    println!("Touch your security key...");
                    make(UvMethod::None).map_err(|p| p.text(None))
                }
                r => r.map_err(|p| p.text(None)),
            }
        }
    }
}

/// An admin confirms something ("approve", "take back an approval").
pub fn confirm(
    key: &impl Key,
    rp_id: &str,
    credential_id: &[u8],
    challenge_b64url: &str,
    admin: Option<&str>,
    what: &str,
    pins: PinEntry<'_>,
) -> Result<AssertionOutcome, String> {
    let get = |uv: UvMethod<'_>| key.get_assertion(rp_id, credential_id, challenge_b64url, uv);
    match approval_proof(key.uv_capability().map_err(|p| p.text(admin))?)? {
        Proof::Pin => with_pin(key, pins, admin, |pin| {
            println!("Touch your security key to {what}...");
            get(UvMethod::Pin(pin))
        }),
        _ => {
            println!("Confirm on your security key (fingerprint) to {what}...");
            get(UvMethod::BuiltIn).map_err(|p| p.text(admin))
        }
    }
}

/// Ask for the PIN and run a step with it; after a typing mistake say how
/// many tries are left and ask again.
fn with_pin<T>(
    key: &impl Key,
    mut pins: PinEntry<'_>,
    admin: Option<&str>,
    mut step: impl FnMut(&str) -> Result<T, KeyProblem>,
) -> Result<T, String> {
    loop {
        let pin = (pins.ask)()?;
        if pin.is_empty() {
            // Sending it would cost one of the few tries.
            return Err("No PIN was entered, so nothing was done.".to_string());
        }
        match step(&pin) {
            Err(KeyProblem::WrongPin) => {
                let left = key.pin_tries_left();
                let text = wrong_pin_text(left);
                if !pins.interactive || left == Some(0) {
                    return Err(text);
                }
                eprintln!("{text} Try again, or press Enter to stop.");
            }
            r => return r.map_err(|p| p.text(admin)),
        }
    }
}

fn wrong_pin_text(tries_left: Option<i32>) -> String {
    match tries_left {
        Some(0) => KeyProblem::PinLocked.text(None),
        Some(1) => "Wrong PIN. 1 try left before the key locks.".to_string(),
        Some(n) => format!("Wrong PIN. {n} tries left before the key locks."),
        None => KeyProblem::WrongPin.text(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A key with a PIN of "1234", or without one.
    struct FakeKey {
        cap: UvCapability,
        tries: Cell<i32>,
        /// What happens instead of success, first entry first.
        problems: RefCell<Vec<KeyProblem>>,
        used: RefCell<Vec<Proof>>,
    }

    impl FakeKey {
        fn new(cap: UvCapability) -> Self {
            Self {
                cap,
                tries: Cell::new(8),
                problems: RefCell::default(),
                used: RefCell::default(),
            }
        }

        fn with(self, problems: &[KeyProblem]) -> Self {
            *self.problems.borrow_mut() = problems.to_vec();
            self
        }

        fn react(&self, uv: UvMethod<'_>) -> Result<(), KeyProblem> {
            self.used.borrow_mut().push(match uv {
                UvMethod::BuiltIn => Proof::OnKey,
                UvMethod::Pin(_) => Proof::Pin,
                UvMethod::None => Proof::Touch,
            });
            if let UvMethod::Pin(pin) = uv
                && pin != "1234"
            {
                self.tries.set(self.tries.get() - 1);
                return Err(KeyProblem::WrongPin);
            }
            if self.problems.borrow().is_empty() {
                Ok(())
            } else {
                Err(self.problems.borrow_mut().remove(0))
            }
        }
    }

    impl Key for FakeKey {
        fn uv_capability(&self) -> Result<UvCapability, KeyProblem> {
            Ok(self.cap)
        }
        fn pin_tries_left(&self) -> Option<i32> {
            Some(self.tries.get())
        }
        fn set_new_pin(&self, _: &str) -> Result<(), KeyProblem> {
            unreachable!()
        }
        fn make_credential(
            &self,
            _: &str,
            _: UserEntity<'_>,
            _: bool,
            uv: UvMethod<'_>,
        ) -> Result<EnrollmentOutcome, KeyProblem> {
            self.react(uv).map(|_| EnrollmentOutcome {
                credential_id: vec![1],
                attestation_object: vec![],
                client_data_hash: vec![],
            })
        }
        fn get_assertion(
            &self,
            _: &str,
            _: &[u8],
            _: &str,
            uv: UvMethod<'_>,
        ) -> Result<AssertionOutcome, KeyProblem> {
            self.react(uv).map(|_| AssertionOutcome {
                authenticator_data: vec![],
                signature: vec![],
                client_data_hash: vec![],
            })
        }
    }

    /// Runs a ceremony with these PINs typed; also returns how often a PIN
    /// was asked for.
    fn typed<T>(
        pins: &[&str],
        interactive: bool,
        run: impl FnOnce(PinEntry<'_>) -> Result<T, String>,
    ) -> (Result<(), String>, usize) {
        let mut asked = 0;
        let ask = Box::new(|| {
            asked += 1;
            Ok(Zeroizing::new(
                pins.get(asked - 1).copied().unwrap_or_default().to_string(),
            ))
        });
        let result = run(PinEntry { ask, interactive }).map(|_| ());
        (result, asked)
    }

    fn register_with(key: &FakeKey, pins: &[&str]) -> (Result<(), String>, usize) {
        let user = UserEntity {
            id: b"bob",
            name: "bob",
            display_name: "Bob",
        };
        typed(pins, true, |p| register(key, "dds.local", user, true, p))
    }

    fn approve_with(
        key: &FakeKey,
        pins: &[&str],
        interactive: bool,
    ) -> (Result<(), String>, usize) {
        typed(pins, interactive, |p| {
            confirm(key, "dds.local", &[1], "c", Some("ann"), "approve", p)
        })
    }

    /// A key fresh from the shop has no PIN; one touch must register it.
    #[test]
    fn a_new_key_without_a_pin_is_registered_with_one_touch() {
        for cap in [UvCapability::PinNotSet, UvCapability::Unavailable] {
            let key = FakeKey::new(cap);
            assert_eq!(register_with(&key, &[]), (Ok(()), 0), "{cap:?}");
            assert_eq!(*key.used.borrow(), [Proof::Touch]);
        }
    }

    #[test]
    fn registering_uses_the_pin_or_fingerprint_a_key_has() {
        let key = FakeKey::new(UvCapability::Pin);
        assert_eq!(register_with(&key, &["1234"]), (Ok(()), 1));
        assert_eq!(*key.used.borrow(), [Proof::Pin]);
        let key = FakeKey::new(UvCapability::BuiltIn);
        assert_eq!(register_with(&key, &[]), (Ok(()), 0));
        assert_eq!(*key.used.borrow(), [Proof::OnKey]);
    }

    #[test]
    fn registering_falls_back_to_a_touch_when_the_fingerprint_fails() {
        let key = FakeKey::new(UvCapability::BuiltIn).with(&[KeyProblem::TimedOut]);
        assert_eq!(register_with(&key, &[]).0, Ok(()));
        assert_eq!(*key.used.borrow(), [Proof::OnKey, Proof::Touch]);
        // Any other problem is reported, not retried.
        let key = FakeKey::new(UvCapability::BuiltIn).with(&[KeyProblem::Full]);
        assert!(register_with(&key, &[]).0.unwrap_err().contains("no room"));
        assert_eq!(key.used.borrow().len(), 1);
    }

    /// Approvals never fall back to a plain touch.
    #[test]
    fn approving_needs_a_pin_or_fingerprint() {
        let key = FakeKey::new(UvCapability::PinNotSet);
        let err = approve_with(&key, &[], true).0.unwrap_err();
        assert!(
            err.contains("has no PIN. Approving people needs one."),
            "{err}"
        );
        assert!(err.contains("ykman fido access change-pin"), "{err}");
        assert!(key.used.borrow().is_empty(), "nobody has to touch the key");
        let key = FakeKey::new(UvCapability::Unavailable);
        let err = approve_with(&key, &[], true).0.unwrap_err();
        assert!(err.contains("cannot approve people"), "{err}");
        let key = FakeKey::new(UvCapability::BuiltIn).with(&[KeyProblem::TimedOut]);
        assert!(approve_with(&key, &[], true).0.is_err());
        assert_eq!(*key.used.borrow(), [Proof::OnKey]);
    }

    #[test]
    fn a_wrong_pin_is_asked_for_again() {
        let key = FakeKey::new(UvCapability::Pin);
        assert_eq!(approve_with(&key, &["1111", "1234"], true), (Ok(()), 2));
        // From a script there is nobody to ask.
        let (result, asked) = approve_with(&key, &["1111", "1234"], false);
        assert_eq!(asked, 1);
        let err = result.unwrap_err();
        assert_eq!(err, "Wrong PIN. 6 tries left before the key locks.");
    }

    #[test]
    fn the_last_wrong_pin_and_a_locked_key_stop_the_questions() {
        let key = FakeKey::new(UvCapability::Pin);
        key.tries.set(1);
        let (result, asked) = approve_with(&key, &["1", "2", "3"], true);
        assert_eq!(asked, 1);
        assert!(result.unwrap_err().contains("PIN is locked"));
        let key = FakeKey::new(UvCapability::Pin).with(&[KeyProblem::Replug]);
        let (result, asked) = approve_with(&key, &["1234", "1234"], true);
        assert_eq!(asked, 1);
        assert!(result.unwrap_err().contains("plug it in again"));
        assert!(wrong_pin_text(Some(1)).contains("1 try left"));
    }

    #[test]
    fn pressing_enter_costs_no_try() {
        let key = FakeKey::new(UvCapability::Pin);
        let (result, _) = approve_with(&key, &["1111", ""], true);
        assert!(result.unwrap_err().contains("No PIN was entered"));
        assert_eq!(key.tries.get(), 7);
    }

    #[test]
    fn the_wrong_key_names_the_admin() {
        let key = FakeKey::new(UvCapability::Pin).with(&[KeyProblem::WrongKey]);
        let err = approve_with(&key, &["1234"], true).0.unwrap_err();
        assert!(
            err.contains("not the one registered for admin \"ann\""),
            "{err}"
        );
    }
}
