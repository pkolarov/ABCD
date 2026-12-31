//! Opening a domain key with a person at the keyboard: ask for the
//! passphrase or the security key's PIN when one is needed, and say
//! "touch your key" only when there is a key to touch.
//!
//! `provision`, `create-provision-bundle`, `admit`, `self-admit` and
//! `revoke-admission` all go through [`unlock_domain_key`].

use std::io::IsTerminal;

use dds_domain::DomainKey;

use super::{DOMAIN_PASSPHRASE_ENV, DomainStoreError, KeyProtection};

/// Nobody can be asked. `sudo` drops the environment; `sudo NAME=value` would
/// get through, but it shows the value in the process list and in the log.
const PASSPHRASE_NEEDED: &str = if cfg!(windows) {
    "is protected by a passphrase. \
     Run the command in a terminal, or set DDS_DOMAIN_PASSPHRASE."
} else {
    "is protected by a passphrase. \
     Run the command in a terminal, or set DDS_DOMAIN_PASSPHRASE. \
     With sudo, write: sudo --preserve-env=DDS_DOMAIN_PASSPHRASE <command>"
};

/// How often a wrong passphrase may be corrected before giving up.
const PASSPHRASE_TRIES: usize = 3;

/// The person running the command. A trait so the prompts can be tested
/// without a terminal.
pub trait Operator {
    /// True when questions can be answered (a terminal, not a script).
    fn is_interactive(&self) -> bool;
    /// Ask for a secret; the answer is not shown.
    fn secret(&self, prompt: &str) -> std::io::Result<String>;
    /// Ask a question and return the answer, one line.
    fn ask(&self, question: &str) -> std::io::Result<String>;
    /// Tell the person something. Not part of the command's result, so it
    /// does not go to stdout.
    fn say(&self, text: &str);
}

/// The real terminal.
pub struct Terminal;

impl Operator for Terminal {
    fn is_interactive(&self) -> bool {
        // Both: with stderr in a log file the question would be invisible
        // and the command would seem to hang.
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }

    fn secret(&self, prompt: &str) -> std::io::Result<String> {
        rpassword::prompt_password(prompt)
    }

    fn ask(&self, question: &str) -> std::io::Result<String> {
        eprint!("{question}");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(line.trim().to_string())
    }

    fn say(&self, text: &str) {
        eprintln!("{text}");
    }
}

/// Open a domain key.
///
/// `file` names the file in messages.
pub fn unlock_domain_key(
    bytes: &[u8],
    file: &str,
    operator: &dyn Operator,
) -> Result<DomainKey, DomainStoreError> {
    let env = std::env::var(DOMAIN_PASSPHRASE_ENV)
        .ok()
        .filter(|p| !p.is_empty())
        .map(zeroize::Zeroizing::new);
    let env = env.as_deref().map(String::as_str);
    let opened = match super::key_protection(bytes) {
        Err(e) => Err(e),
        Ok(KeyProtection::None) => super::open_domain_key(bytes, None, operator),
        Ok(KeyProtection::SecurityKey) => {
            super::require_security_key_support()?;
            operator.say("Touch your security key to unlock the domain key.");
            return super::open_domain_key(bytes, None, operator);
        }
        Ok(KeyProtection::Passphrase) if env.is_some() || !operator.is_interactive() => {
            super::open_domain_key(bytes, env, operator)
        }
        Ok(KeyProtection::Passphrase) => ask_passphrase(operator, |pass| {
            super::open_domain_key(bytes, Some(pass), operator)
        }),
    };
    opened.map_err(|e| match e {
        DomainStoreError::PassphraseNotSet => {
            DomainStoreError::Crypto(format!("{file} {PASSPHRASE_NEEDED}"))
        }
        DomainStoreError::WrongPassphrase if env.is_some() => DomainStoreError::Crypto(format!(
            "Wrong passphrase, or {file} is damaged. \
             The passphrase came from {DOMAIN_PASSPHRASE_ENV}."
        )),
        DomainStoreError::WrongPassphrase => {
            DomainStoreError::Crypto(format!("Wrong passphrase, or {file} is damaged."))
        }
        DomainStoreError::Cbor(_) | DomainStoreError::Format(_) => {
            DomainStoreError::Crypto(format!("{file} does not hold a usable domain key: {e}."))
        }
        other => other,
    })
}

/// Ask for the passphrase until `open` accepts it, at most
/// [`PASSPHRASE_TRIES`] times. Errors other than a wrong passphrase end the
/// loop at once.
fn ask_passphrase<T>(
    operator: &dyn Operator,
    mut open: impl FnMut(&str) -> Result<T, DomainStoreError>,
) -> Result<T, DomainStoreError> {
    for attempt in 1..=PASSPHRASE_TRIES {
        let pass = operator
            .secret("Domain key passphrase: ")
            .map(zeroize::Zeroizing::new)
            .map_err(|_| DomainStoreError::Crypto("No passphrase was entered.".into()))?;
        match open(&pass) {
            Err(DomainStoreError::WrongPassphrase) if attempt < PASSPHRASE_TRIES => {
                operator.say("Wrong passphrase, try again.");
            }
            other => return other,
        }
    }
    Err(DomainStoreError::WrongPassphrase)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::Operator;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    /// Plays back prepared answers and records everything shown.
    #[derive(Default)]
    pub(crate) struct FakeOperator {
        pub interactive: bool,
        pub answers: RefCell<VecDeque<String>>,
        pub shown: RefCell<Vec<String>>,
    }

    impl FakeOperator {
        pub(crate) fn at_terminal(answers: &[&str]) -> Self {
            Self {
                interactive: true,
                answers: RefCell::new(answers.iter().map(|s| s.to_string()).collect()),
                shown: RefCell::default(),
            }
        }

        pub(crate) fn in_script() -> Self {
            Self::default()
        }

        pub(crate) fn shown(&self) -> String {
            self.shown.borrow().join("\n")
        }

        fn answer(&self, prompt: &str) -> std::io::Result<String> {
            assert!(self.interactive, "asked {prompt:?} without a terminal");
            self.shown.borrow_mut().push(prompt.to_string());
            self.answers
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| std::io::ErrorKind::UnexpectedEof.into())
        }
    }

    impl Operator for FakeOperator {
        fn is_interactive(&self) -> bool {
            self.interactive
        }
        fn secret(&self, prompt: &str) -> std::io::Result<String> {
            self.answer(prompt)
        }
        fn ask(&self, question: &str) -> std::io::Result<String> {
            self.answer(question)
        }
        fn say(&self, text: &str) {
            self.shown.borrow_mut().push(text.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeOperator;
    use super::*;
    use crate::TEST_ENV_LOCK;
    use rand::rngs::OsRng;

    fn key_file(passphrase: Option<&str>) -> (DomainKey, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("domain_key.bin");
        let key = DomainKey::generate("acme.test", &mut OsRng);
        // SAFETY: callers hold TEST_ENV_LOCK.
        unsafe {
            match passphrase {
                Some(p) => std::env::set_var(DOMAIN_PASSPHRASE_ENV, p),
                None => std::env::remove_var(DOMAIN_PASSPHRASE_ENV),
            }
        }
        super::super::save_domain_key(&path, &key).unwrap();
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        (key, std::fs::read(path).unwrap())
    }

    #[test]
    fn passphrase_is_asked_for_and_a_typo_can_be_corrected() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (key, bytes) = key_file(Some("right"));
        let op = FakeOperator::at_terminal(&["wrong", "right"]);
        let opened = unlock_domain_key(&bytes, "x.dds", &op).unwrap();
        assert_eq!(opened.pubkey(), key.pubkey());
        assert_eq!(
            op.shown(),
            "Domain key passphrase: \nWrong passphrase, try again.\nDomain key passphrase: "
        );
    }

    #[test]
    fn three_wrong_passphrases_end_with_one_plain_sentence() {
        let op = FakeOperator::at_terminal(&["a", "b", "c", "d"]);
        let mut tries = 0;
        let err = ask_passphrase::<()>(&op, |_| {
            tries += 1;
            Err(DomainStoreError::WrongPassphrase)
        })
        .unwrap_err();
        assert_eq!(tries, 3);
        assert!(matches!(err, DomainStoreError::WrongPassphrase));
        // "try again" is only said when there is another try.
        assert_eq!(op.shown().matches("try again").count(), 2);
    }

    #[test]
    fn without_a_terminal_nobody_is_asked() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (_, bytes) = key_file(Some("right"));
        let op = FakeOperator::in_script();
        let err = unlock_domain_key(&bytes, "x.dds", &op).err().unwrap();
        assert_eq!(err.to_string(), format!("x.dds {PASSPHRASE_NEEDED}"));
        // A passphrase after `sudo` ends up in the system log.
        assert!(!err.to_string().contains("PASSPHRASE=."), "{err}");

        // SAFETY: TEST_ENV_LOCK is held.
        unsafe { std::env::set_var(DOMAIN_PASSPHRASE_ENV, "wrong") };
        let err = unlock_domain_key(&bytes, "x.dds", &op).err().unwrap();
        unsafe { std::env::remove_var(DOMAIN_PASSPHRASE_ENV) };
        assert_eq!(
            err.to_string(),
            "Wrong passphrase, or x.dds is damaged. The passphrase came from DDS_DOMAIN_PASSPHRASE."
        );
        assert_eq!(op.shown(), "");
    }

    #[test]
    fn an_unprotected_key_opens_without_any_prompt_or_touch_line() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (key, bytes) = key_file(None);
        let op = FakeOperator::at_terminal(&[]);
        let opened = unlock_domain_key(&bytes, "x.dds", &op).unwrap();
        assert_eq!(opened.pubkey(), key.pubkey());
        assert_eq!(op.shown(), "");
    }

    #[test]
    fn damaged_key_material_names_the_file() {
        let op = FakeOperator::in_script();
        let err = unlock_domain_key(b"\xa1\x61v", "x.dds", &op)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(
            err,
            "x.dds does not hold a usable domain key: the file is damaged or incomplete."
        );
    }
}
