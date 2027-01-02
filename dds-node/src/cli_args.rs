//! The command line of `dds-node`: which commands and options exist, how
//! they are read, and the help text. Everything is checked against
//! [`COMMANDS`] before a command does any work, so a typo such as
//! `--ttl-day 30` stops the command instead of being ignored.

use std::path::Path;

use dds_node::config::nearest;

/// A mistake in the command line itself. The process exits with 2, so
/// scripts can tell it from a command that ran and failed (1).
#[derive(Debug)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for UsageError {}

pub struct Opt {
    pub name: &'static str,
    /// What to put after it, e.g. `DIR`; `None` for an on/off option.
    pub value: Option<&'static str>,
    pub required: bool,
    pub help: &'static str,
}

const fn required(name: &'static str, value: &'static str, help: &'static str) -> Opt {
    Opt {
        name,
        value: Some(value),
        required: true,
        help,
    }
}

const fn optional(name: &'static str, value: &'static str, help: &'static str) -> Opt {
    Opt {
        name,
        value: Some(value),
        required: false,
        help,
    }
}

const fn switch(name: &'static str, help: &'static str) -> Opt {
    Opt {
        name,
        value: None,
        required: false,
        help,
    }
}

pub struct Command {
    pub name: &'static str,
    pub summary: &'static str,
    /// The argument without a name, and what it is called in messages.
    pub positional: Option<(&'static str, &'static str)>,
    pub options: &'static [Opt],
    pub example: &'static str,
    pub windows_only: bool,
}

const DATA_DIR: Opt = required("--data-dir", "DIR", "the node's data directory");
const DOMAIN_KEY: Opt = required(
    "--domain-key",
    "FILE",
    "the domain's signing key (domain_key.bin)",
);
const DOMAIN: Opt = required("--domain", "FILE", "the domain file (domain.toml)");
const PEER_ID: Opt = required(
    "--peer-id",
    "ID",
    "the machine, as printed by gen-node-key on it",
);
const TTL_DAYS: Opt = optional(
    "--ttl-days",
    "N",
    "how long the certificate is valid; never expires without it",
);
const CONFIG: Opt = optional("--config", "FILE", "the node's dds.toml");
const NO_BACKUP: Opt = switch("--no-backup", "do not keep a copy of the old key file");

pub const COMMANDS: &[Command] = &[
    Command {
        name: "provision",
        summary: "Join this machine to a domain with a bundle file",
        positional: Some(("<BUNDLE.dds>", "bundle file")),
        options: &[
            optional(
                "--data-dir",
                "DIR",
                "where to keep the node's data (default: the packaged place)",
            ),
            switch(
                "--yes",
                "do not ask to confirm the bundle's fingerprint or, with --resume, a new ID for this \
                 machine",
            ),
            optional(
                "--fingerprint",
                "HEX",
                "continue only if the bundle has this fingerprint",
            ),
            switch("--no-start", "only write the files, start nothing"),
            switch(
                "--resume",
                "finish a setup that was interrupted, or register this machine again in the last \
                 60 days of its registration",
            ),
            switch(
                "--renew",
                "renew this machine's admission certificate, and its registration when that ends, \
                 too",
            ),
            optional(
                "--ttl-days",
                "N",
                "with --renew: how long the new certificate is valid (default: 365, or longer \
                 when the old one is)",
            ),
        ],
        example: "sudo dds-node provision provision.dds",
        windows_only: false,
    },
    Command {
        name: "run",
        summary: "Run the node",
        positional: Some(("[CONFIG.toml]", "configuration file")),
        options: &[optional(
            "--config",
            "FILE",
            "same as naming the file directly",
        )],
        example: "dds-node run dds.toml",
        windows_only: false,
    },
    Command {
        name: "init-domain",
        summary: "Create a new domain and its signing key",
        positional: None,
        options: &[
            required("--name", "NAME", "the domain's name, e.g. acme.com"),
            required("--dir", "DIR", "an empty directory for the new files"),
            switch("--fido2", "protect the signing key with a security key"),
            switch("--legacy", "for tests only: no post-quantum key"),
        ],
        example: "dds-node init-domain --name acme.com --dir ./acme --fido2",
        windows_only: false,
    },
    Command {
        name: "create-provision-bundle",
        summary: "Write the bundle file that lets other machines join",
        positional: None,
        options: &[
            required("--dir", "DIR", "the directory made by init-domain"),
            required("--org", "ORG", "the organisation hash from dds.toml"),
            optional("--out", "FILE", "the bundle (default: provision.dds)"),
            optional("--bootstrap-admin-urn", "URN", "the first admin"),
            optional(
                "--config",
                "FILE",
                "the first machine's dds.toml, to read the first admin and its address \
                 (advertise_addrs if set) from it",
            ),
            optional(
                "--peer-address",
                "ADDRESSES",
                "where new machines connect to, instead of the address of this machine; several \
                 with commas, each like /ip4/192.0.2.10/tcp/4001/p2p/<peer ID> or, over HTTPS, \
                 /dns4/dds.example.com/tcp/443/wss/p2p/<peer ID>",
            ),
            switch(
                "--no-address",
                "name no address, for machines with DDS 1.8.4 or older",
            ),
        ],
        example: "dds-node create-provision-bundle --dir ./acme --org acme \
                  --config dds.toml --out provision.dds",
        windows_only: false,
    },
    Command {
        name: "gen-node-key",
        summary: "Create this machine's keys and print its peer ID",
        positional: None,
        options: &[DATA_DIR],
        example: "dds-node gen-node-key --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "admit",
        summary: "Issue the certificate that lets a machine join",
        positional: None,
        options: &[
            DOMAIN_KEY,
            DOMAIN,
            PEER_ID,
            optional(
                "--kem-pubkey",
                "HEX",
                "the machine's kem_pubkey_hex, for encrypted messages",
            ),
            optional("--kem-pubkey-path", "FILE", "the same, read from a file"),
            optional(
                "--admission-pubkey",
                "HEX",
                "the machine's pubkey_hex from provision-admission-key",
            ),
            optional("--out", "FILE", "the certificate (default: admission.cbor)"),
            TTL_DAYS,
        ],
        example: "dds-node admit --domain-key domain_key.bin --domain domain.toml \
                  --peer-id 12D3KooW... --kem-pubkey <HEX> --out admission.cbor",
        windows_only: false,
    },
    Command {
        name: "admit-device",
        summary: "Answer a phone's join request with the file that lets it join",
        positional: Some(("<PHONE.ddsreq>", "join request")),
        options: &[
            required("--config", "FILE", "the dds.toml of this computer's node"),
            required(
                "--out",
                "FILE",
                "the join file for the phone, e.g. phone.ddsjoin",
            ),
            optional(
                "--peer-id",
                "ID",
                "the peer ID the phone shows below its request file; without it the command \
                 shows the one in the file and asks",
            ),
            optional(
                "--peer-address",
                "ADDRESSES",
                "where the phone connects to, besides advertise_addrs of the config; may be given \
                 more than once, or several with commas, each like \
                 /ip4/192.0.2.10/tcp/4001/p2p/<peer ID> or, over HTTPS, \
                 /dns4/dds.example.com/tcp/443/wss/p2p/<peer ID>",
            ),
            optional(
                "--domain-key",
                "FILE",
                "default: domain_key.bin in the node's data directory",
            ),
            optional(
                "--domain",
                "FILE",
                "default: domain.toml in the node's data directory",
            ),
            TTL_DAYS,
        ],
        example: "dds-node admit-device phone.ddsreq --config dds.toml --out phone.ddsjoin",
        windows_only: false,
    },
    Command {
        name: "self-admit",
        summary: "Issue the certificate for this machine itself",
        positional: None,
        options: &[
            DATA_DIR,
            optional(
                "--domain-key",
                "FILE",
                "default: domain_key.bin in the data directory",
            ),
            optional(
                "--domain",
                "FILE",
                "default: domain.toml in the data directory",
            ),
            TTL_DAYS,
            switch("--force", "replace an existing certificate"),
        ],
        example: "dds-node self-admit --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "revoke-admission",
        summary: "Lock a machine out of the domain for good",
        positional: None,
        options: &[
            DOMAIN_KEY,
            DOMAIN,
            PEER_ID,
            optional(
                "--reason",
                "TEXT",
                "kept in the revocation list, which anyone who can connect can read",
            ),
            optional(
                "--out",
                "FILE",
                "the revocation (default: admission_revocation.cbor)",
            ),
        ],
        example: "dds-node revoke-admission --domain-key domain_key.bin \
                  --domain domain.toml --peer-id 12D3KooW... --reason stolen",
        windows_only: false,
    },
    Command {
        name: "import-revocation",
        summary: "Make this node refuse a revoked machine",
        positional: None,
        options: &[
            DATA_DIR,
            required("--in", "FILE", "the file made by revoke-admission"),
            CONFIG,
        ],
        example: "dds-node import-revocation --data-dir ./node --in admission_revocation.cbor",
        windows_only: false,
    },
    Command {
        name: "list-revocations",
        summary: "Show the machines this node refuses",
        positional: None,
        options: &[
            DATA_DIR,
            switch("--json", "one JSON object per line"),
            CONFIG,
        ],
        example: "dds-node list-revocations --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "drop-unreadable-records",
        summary: "Remove damaged records from this machine's data",
        positional: None,
        options: &[
            DATA_DIR,
            switch("--yes", "remove them; without it they are only listed"),
        ],
        example: "dds-node drop-unreadable-records --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "rewrap-identity",
        summary: "Change the passphrase that protects the node's keys",
        positional: None,
        options: &[DATA_DIR, switch("--no-backup", "do not keep .bak copies")],
        example: "DDS_NODE_PASSPHRASE_OLD=... DDS_NODE_PASSPHRASE=... \
                  dds-node rewrap-identity --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "rotate-identity",
        summary: "Give this machine a new peer ID",
        positional: None,
        options: &[DATA_DIR, NO_BACKUP],
        example: "dds-node rotate-identity --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "provision-admission-key",
        summary: "Create the key that proves this machine's certificate is its own",
        positional: None,
        options: &[
            DATA_DIR,
            optional(
                "--backend",
                "NAME",
                "software (default) or secure-enclave (macOS)",
            ),
        ],
        example: "dds-node provision-admission-key --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "rotate-admission-key",
        summary: "Replace the key made by provision-admission-key",
        positional: None,
        options: &[DATA_DIR, NO_BACKUP],
        example: "dds-node rotate-admission-key --data-dir ./node",
        windows_only: false,
    },
    Command {
        name: "gen-hmac-secret",
        summary: "Create the secret shared with the Windows login service",
        positional: None,
        options: &[
            required("--out", "FILE", "where to write the secret"),
            switch("--force", "replace an existing secret"),
            switch("--keep-existing", "keep an existing secret, without error"),
        ],
        example: "dds-node gen-hmac-secret --out node-hmac.key",
        windows_only: false,
    },
    Command {
        name: "stamp-agent-pubkey",
        summary: "Write this node's public key into the policy agent's settings",
        positional: None,
        options: &[
            DATA_DIR,
            required("--config-dir", "DIR", "the directory with appsettings.json"),
            switch("--keep-existing", "keep a key that is already set"),
        ],
        example: "dds-node stamp-agent-pubkey --data-dir ./node --config-dir ./config",
        windows_only: false,
    },
    Command {
        name: "restrict-data-dir-acl",
        summary: "Windows: let only administrators open the data directory",
        positional: None,
        options: &[DATA_DIR],
        example: "dds-node restrict-data-dir-acl --data-dir C:\\ProgramData\\DDS",
        windows_only: false,
    },
    Command {
        name: "seal-passphrase",
        summary: "Create and seal the passphrase that protects the node's keys",
        positional: None,
        options: &[
            optional("--out", "FILE", "where to write the sealed passphrase"),
            switch(
                "--force",
                "replace an existing one; keys protected by it become unreadable",
            ),
        ],
        example: "dds-node seal-passphrase",
        windows_only: true,
    },
    Command {
        name: "uninstall-cleanup",
        summary: "Remove what the installer left behind; run by the uninstaller",
        positional: None,
        options: &[
            required("--install-root", "DIR", "the program directory"),
            required("--data-root", "DIR", "the data directory, deleted for good"),
        ],
        example: "dds-node uninstall-cleanup --install-root \"C:\\Program Files\\DDS\" \
                  --data-root C:\\ProgramData\\DDS",
        windows_only: true,
    },
    Command {
        name: "service-run",
        summary: "Run the node as the Windows service; started by Windows",
        positional: None,
        options: &[
            optional("--config", "FILE", "the node's configuration"),
            optional(
                "--unseal-passphrase-from",
                "FILE",
                "the sealed node passphrase",
            ),
        ],
        example: "Start-Service DdsNode",
        windows_only: true,
    },
];

/// What the command line asks for.
pub enum Invocation {
    Version,
    /// The general help, or one command's.
    Help(Option<&'static Command>),
    Run {
        command: &'static Command,
        /// Checked options, `--name=value` already split in two.
        args: Vec<String>,
    },
}

/// Read and check a whole command line (without the program name).
pub fn parse(args: &[String]) -> Result<Invocation, UsageError> {
    let Some(first) = args.first().map(String::as_str) else {
        // A bare `dds-node` runs the node with ./dds.toml.
        return check(command("run"), &[]);
    };
    match first {
        "--version" | "-V" | "version" => return Ok(Invocation::Version),
        "--help" | "-h" => return Ok(Invocation::Help(None)),
        "help" => {
            return match args.get(1) {
                None => Ok(Invocation::Help(None)),
                Some(name) => find(name).map(|c| Invocation::Help(Some(c))),
            };
        }
        _ => {}
    }
    if first.starts_with('-') {
        return Err(UsageError(format!(
            "Unknown option {first}. Run dds-node --help for the list."
        )));
    }
    if COMMANDS.iter().any(|c| c.name == first) {
        return check(find(first)?, &args[1..]);
    }
    // Shortcuts: `dds-node x.dds` joins with that bundle, `dds-node x.toml`
    // runs with that configuration. Any other word is a mistyped command,
    // unless a file of that name exists.
    if first.ends_with(".dds") {
        return check(command("provision"), args);
    }
    if first.ends_with(".toml") || Path::new(first).is_file() {
        return check(command("run"), args);
    }
    find(first).map(|c| Invocation::Help(Some(c)))
}

fn command(name: &str) -> &'static Command {
    COMMANDS
        .iter()
        .find(|c| c.name == name)
        .expect("a name from COMMANDS")
}

fn find(name: &str) -> Result<&'static Command, UsageError> {
    if let Some(c) = COMMANDS.iter().find(|c| c.name == name) {
        return Ok(c);
    }
    let hint = nearest(name, COMMANDS.iter().map(|c| c.name))
        .map(|n| format!(" Did you mean \"{n}\"?"))
        .unwrap_or_default();
    Err(UsageError(format!(
        "Unknown command \"{name}\".{hint} Run dds-node --help for the list."
    )))
}

fn check(command: &'static Command, args: &[String]) -> Result<Invocation, UsageError> {
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut positionals: Vec<&str> = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(Invocation::Help(Some(command)));
        }
        if !arg.starts_with('-') || arg == "-" {
            positionals.push(arg);
            out.push(arg.clone());
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (arg.as_str(), None),
        };
        let Some(opt) = command.options.iter().find(|o| o.name == name) else {
            let hint = nearest(name, command.options.iter().map(|o| o.name))
                .map(|n| format!("Did you mean {n}?"))
                .unwrap_or_else(|| format!("Run dds-node {} --help for the list.", command.name));
            return Err(UsageError(format!(
                "Unknown option {name} for \"{}\". {hint}",
                command.name
            )));
        };
        out.push(name.to_string());
        match (opt.value, inline) {
            (None, None) => {}
            (None, Some(_)) => return Err(UsageError(format!("{name} does not take a value."))),
            (Some(_), Some(v)) => out.push(v),
            // A following option means the value was forgotten, not that
            // the value is "--out".
            (Some(_), None) => match rest.next() {
                Some(v) if v == "--help" => return Ok(Invocation::Help(Some(command))),
                Some(v) if !v.starts_with("--") => out.push(v.clone()),
                _ => return Err(UsageError(format!("{name} needs a value."))),
            },
        }
    }
    if command.windows_only && !cfg!(windows) {
        return Err(UsageError(format!(
            "\"{}\" works only on Windows.",
            command.name
        )));
    }
    match command.positional {
        Some((_, what)) if positionals.len() > 1 => {
            return Err(UsageError(format!(
                "{} takes one {what}, got: {}",
                command.name,
                positionals.join(" ")
            )));
        }
        None if !positionals.is_empty() => {
            return Err(UsageError(format!(
                "\"{}\" does not understand \"{}\". Run dds-node {} --help.",
                command.name, positionals[0], command.name
            )));
        }
        _ => {}
    }
    if let Some(missing) = command
        .options
        .iter()
        .find(|o| o.required && flag(&out, o.name).is_none())
    {
        return Err(UsageError(format!(
            "\"{}\" needs {} <{}> ({}). Run dds-node {} --help for an example.",
            command.name,
            missing.name,
            missing.value.unwrap_or_default(),
            missing.help,
            command.name
        )));
    }
    Ok(Invocation::Run { command, args: out })
}

/// True when some command has this option with a value after it. An option
/// name means the same everywhere, see `options_mean_the_same_everywhere`.
fn takes_value(name: &str) -> bool {
    COMMANDS
        .iter()
        .flat_map(|c| c.options)
        .any(|o| o.name == name && o.value.is_some())
}

/// Walk over the arguments: `(name, value)` for options, `(argument, None)`
/// for the rest. A value is never mistaken for an option.
fn walk(args: &[String]) -> impl Iterator<Item = (&str, Option<&str>)> {
    let mut rest = args.iter();
    std::iter::from_fn(move || {
        let arg = rest.next()?;
        let value = if takes_value(arg) {
            rest.next().map(String::as_str)
        } else {
            None
        };
        Some((arg.as_str(), value))
    })
}

/// The value of `--name value`.
pub fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    walk(args).find(|(n, _)| *n == name).and_then(|(_, v)| v)
}

/// Every value of an option that may be given more than once.
pub fn flags<'a>(args: &'a [String], name: &'a str) -> impl Iterator<Item = &'a str> {
    walk(args).filter_map(move |(n, v)| v.filter(|_| n == name))
}

/// The value of an option the command cannot do without. The parser has
/// checked this already; the error is for callers that skip it.
pub fn require_flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, UsageError> {
    flag(args, name).ok_or_else(|| UsageError(format!("{name} is missing.")))
}

/// Is the on/off option present?
pub fn has_flag(args: &[String], name: &str) -> bool {
    walk(args).any(|(n, _)| n == name)
}

/// The argument without a name.
pub fn positional(args: &[String]) -> Option<&str> {
    walk(args)
        .map(|(n, _)| n)
        .find(|n| !n.starts_with('-') || *n == "-")
}

fn usage_line(c: &Command) -> String {
    let mut line = format!("dds-node {}", c.name);
    if let Some((placeholder, _)) = c.positional {
        line.push_str(&format!(" {placeholder}"));
    }
    for o in c.options {
        let one = match o.value {
            Some(v) => format!("{} <{v}>", o.name),
            None => o.name.to_string(),
        };
        if o.required {
            line.push_str(&format!(" {one}"));
        } else {
            line.push_str(&format!(" [{one}]"));
        }
    }
    line
}

/// The text of `dds-node --help`.
pub fn help_text() -> String {
    let width = COMMANDS.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let mut out = String::from("Usage: dds-node <command> [options]\n\nCommands:\n");
    for c in COMMANDS.iter().filter(|c| !c.windows_only) {
        out.push_str(&format!("  {:width$}  {}\n", c.name, c.summary));
    }
    out.push_str("\nWindows only:\n");
    for c in COMMANDS.iter().filter(|c| c.windows_only) {
        out.push_str(&format!("  {:width$}  {}\n", c.name, c.summary));
    }
    out.push_str(
        "\nRun dds-node <command> --help for its options and an example.\n\
         dds-node --version prints the version.\n",
    );
    out
}

/// The text of `dds-node <command> --help`.
pub fn command_help_text(c: &Command) -> String {
    let mut out = format!("{}.\n\nUsage: {}\n", c.summary, usage_line(c));
    let left = |o: &Opt| match o.value {
        Some(v) => format!("{} <{v}>", o.name),
        None => o.name.to_string(),
    };
    let width = c.options.iter().map(|o| left(o).len()).max().unwrap_or(0);
    if width > 0 {
        out.push_str("\nOptions:\n");
        for o in c.options {
            out.push_str(&format!("  {:width$}  {}\n", left(o), o.help));
        }
    }
    out.push_str(&format!("\nExample: {}\n", c.example));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn parsed(v: &[&str]) -> (&'static str, Vec<String>) {
        match parse(&args(v)) {
            Ok(Invocation::Run { command, args }) => (command.name, args),
            Ok(_) => panic!("{v:?} is not a command run"),
            Err(e) => panic!("{v:?}: {e}"),
        }
    }

    fn refused(v: &[&str]) -> String {
        match parse(&args(v)) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{v:?} was accepted"),
        }
    }

    /// `flag`, `has_flag` and `positional` skip values by option name alone,
    /// which only works while a name takes a value everywhere or nowhere.
    #[test]
    fn options_mean_the_same_everywhere() {
        for a in COMMANDS.iter().flat_map(|c| c.options) {
            for b in COMMANDS.iter().flat_map(|c| c.options) {
                if a.name == b.name {
                    assert_eq!(a.value.is_some(), b.value.is_some(), "{}", a.name);
                }
            }
        }
    }

    #[test]
    fn bundle_and_config_files_work_without_a_command() {
        assert_eq!(parsed(&["x.dds", "--no-start"]).0, "provision");
        assert_eq!(parsed(&["x.toml"]).0, "run");
        assert_eq!(parsed(&[]).0, "run");
    }

    #[test]
    fn a_value_is_never_taken_for_an_option_or_a_file() {
        let (_, a) = parsed(&["provision", "--data-dir", "dir", "x.dds", "--no-start"]);
        assert_eq!(positional(&a), Some("x.dds"));
        assert_eq!(flag(&a, "--data-dir"), Some("dir"));
        assert!(has_flag(&a, "--no-start"));

        let (_, a) = parsed(&[
            "revoke-admission",
            "--domain-key=k",
            "--domain=d",
            "--peer-id=p",
            "--reason=--out",
        ]);
        assert_eq!(flag(&a, "--reason"), Some("--out"));
        assert_eq!(flag(&a, "--out"), None);
    }

    #[test]
    fn an_option_given_twice_keeps_both_values() {
        let (_, a) = parsed(&[
            "admit-device",
            "x.ddsreq",
            "--config=c",
            "--out=o",
            "--peer-address",
            "a",
            "--peer-address=b,c",
        ]);
        assert_eq!(positional(&a), Some("x.ddsreq"));
        assert_eq!(
            flags(&a, "--peer-address").collect::<Vec<_>>(),
            ["a", "b,c"]
        );
        assert_eq!(flags(&a, "--ttl-days").count(), 0);
    }

    #[test]
    fn mistakes_name_what_was_typed() {
        assert_eq!(
            refused(&["provision", "a.dds", "b.dds"]),
            "provision takes one bundle file, got: a.dds b.dds"
        );
        assert_eq!(
            refused(&["provision", "a.dds", "--no-start=1"]),
            "--no-start does not take a value."
        );
        assert_eq!(
            refused(&["gen-node-key"]),
            "\"gen-node-key\" needs --data-dir <DIR> (the node's data directory). \
             Run dds-node gen-node-key --help for an example."
        );
        assert_eq!(
            refused(&["--config", "x.toml"]),
            "Unknown option --config. Run dds-node --help for the list."
        );
        assert_eq!(
            refused(&["gen-node-key", "./node"]),
            "\"gen-node-key\" does not understand \"./node\". Run dds-node gen-node-key --help."
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_commands_say_so_elsewhere() {
        assert_eq!(
            refused(&["seal-passphrase"]),
            "\"seal-passphrase\" works only on Windows."
        );
    }
}
