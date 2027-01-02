//! What `dds-node run` checks and says around the start of the node.
//! `dds debug config` makes the same checks before a start.
//!
//! The node itself refuses the same situations; these checks run first so
//! the person reads one sentence with the remedy. They are never the only
//! gate.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use dds_domain::domain::from_hex;
use dds_domain::{AdmissionCert, Domain, DomainId};
use dds_store::RedbBackend;
use dds_store::traits::{OperationStore, RevocationStore, StoreResult, TokenStore};

use crate::config::{NetworkConfig, NodeConfig, io_reason};
use crate::domain_store::{self, utc_date};
use crate::provision::RENEW_COMMAND;
use crate::{admission_revocation_store, identity_store};

/// From when on the log asks for a renewal, every day.
const EXPIRY_WARNING_DAYS: u64 = 30;

/// Read the domain from the config, naming the setting that is wrong.
pub fn configured_domain(config: &NodeConfig, config_path: &Path) -> Result<Domain, String> {
    let file = config_path.display();
    let hex = |name: &str, value: &str| {
        from_hex(value).map_err(|_| format!("{file}: [domain] {name} is not valid hex."))
    };
    let id = DomainId::parse(&config.domain.id).map_err(|_| {
        format!("{file}: [domain] id is not valid. Copy the id line from domain.toml.")
    })?;
    let pubkey: [u8; 32] = hex("pubkey", &config.domain.pubkey)?
        .try_into()
        .map_err(|_| {
            format!("{file}: [domain] pubkey has the wrong length. Copy it from domain.toml.")
        })?;
    let pq_pubkey = match config.domain.pq_pubkey.as_deref() {
        Some(v) if !v.is_empty() => Some(hex("pq_pubkey", v)?),
        _ => None,
    };
    let domain = Domain {
        name: config.domain.name.clone(),
        id,
        pubkey,
        pq_pubkey,
        capabilities: config.domain.capabilities.clone(),
    };
    domain.verify_self_consistent().map_err(|_| {
        format!(
            "{file}: the [domain] id, pubkey and pq_pubkey do not belong together. \
             Copy all of them from domain.toml."
        )
    })?;
    Ok(domain)
}

/// Is this machine allowed to run in the domain? Returns its certificate.
pub fn admission(
    config: &NodeConfig,
    config_path: &Path,
    peer_id: &str,
    now: u64,
) -> Result<AdmissionCert, String> {
    let domain = configured_domain(config, config_path)?;
    let path = config.admission_path();
    let file = path.display();
    if !path.exists() {
        return Err(format!(
            "This machine is not part of a domain yet: {file} is missing. \
             Join with: sudo dds-node provision <bundle.dds>, \
             or ask your admin for an admission.cbor and put it there."
        ));
    }
    let cert = domain_store::load_admission_cert(&path).map_err(|e| match e {
        domain_store::DomainStoreError::Io(reason) => format!("{reason}."),
        _ => format!("{file} is damaged or incomplete. Ask your admin for a new admission.cbor."),
    })?;
    // The same test the node makes; the certificate's own fields are only
    // used to explain a refusal, never to accept.
    if let Err(e) = cert.verify_with_domain(&domain, peer_id, now) {
        return Err(if cert.body.domain_id != domain.id {
            format!(
                "{file} is for another domain than the one in {}. \
                 Ask the admin of \"{}\" for an admission.cbor.",
                config_path.display(),
                domain.name
            )
        } else if cert.body.peer_id != peer_id {
            format!(
                "{file} was made for another machine. \
                 Ask your admin for an admission.cbor for this machine's peer ID: {peer_id}"
            )
        } else if let Some(at) = cert.body.expires_at.filter(|at| *at <= now) {
            format!(
                "This node's admission certificate expired on {}. \
                 Renew it with: {RENEW_COMMAND}, \
                 or ask your admin for a new admission.cbor.",
                utc_date(at)
            )
        } else {
            tracing::debug!("admission certificate refused: {e}");
            format!(
                "{file} is not signed by the domain \"{}\". \
                 Ask your admin for a new admission.cbor.",
                domain.name
            )
        });
    }
    // An unreadable list is left to the node, which refuses it by name.
    let revoked = admission_revocation_store::load_or_empty_with_pq(
        &config.admission_revocations_path(),
        domain.id,
        domain.pubkey,
        domain.pq_pubkey.clone(),
    )
    .is_ok_and(|list| list.is_revoked(peer_id));
    if revoked {
        return Err(format!(
            "This machine was removed from the domain \"{}\": its peer ID {peer_id} is revoked. \
             To let it join again, run: dds-node rotate-identity --data-dir {}, \
             then ask your admin for a new admission.cbor.",
            domain.name,
            crate::provision::shell_word(&config.data_dir)
        ));
    }
    Ok(cert)
}

/// A post-quantum domain whose second signature this node does not check,
/// because the config lacks the key for it. The node runs, and nothing else
/// tells.
pub fn pq_not_checked(config: &NodeConfig, config_path: &Path) -> Option<String> {
    if config
        .domain
        .pq_pubkey
        .as_deref()
        .is_some_and(|k| !k.is_empty())
    {
        return None;
    }
    let beside_config = config_path.parent().unwrap_or(Path::new(""));
    let file = [config.data_dir.as_path(), beside_config]
        .map(|dir| dir.join("domain.toml"))
        .into_iter()
        .find(|file| {
            domain_store::load_domain_file(file)
                .is_ok_and(|d| d.pq_pubkey.is_some() && d.id.to_string() == config.domain.id.trim())
        })?;
    Some(format!(
        "This domain signs with two kinds of keys, but {config} has no pq_pubkey, so this node \
         does not check the post-quantum signatures. Copy the pq_pubkey line from {domain} into \
         the [domain] section of {config}, then restart dds-node.",
        config = config_path.display(),
        domain = file.display(),
    ))
}

/// The daily reminder, once the certificate is close to its end.
pub fn expiry_warning(expires_at: Option<u64>, now: u64) -> Option<String> {
    let at = expires_at?;
    let left = at.checked_sub(now)?;
    let days = left / 86_400;
    if days >= EXPIRY_WARNING_DAYS {
        return None;
    }
    let when = match days {
        0 => "in less than a day".to_string(),
        1 => "in 1 day".to_string(),
        n => format!("in {n} days"),
    };
    Some(format!(
        "This node's admission certificate expires on {} ({when}); the node stops then. \
         Renew it with: {RENEW_COMMAND}, \
         or ask your admin for a new admission.cbor.",
        utc_date(at)
    ))
}

/// `/wss` (or `/tls/ws`) listeners end TLS in the node, which needs a
/// certificate of its own.
pub fn listen_tls(
    setting: &str,
    addr: &libp2p::Multiaddr,
    network: &NetworkConfig,
) -> Result<(), String> {
    use libp2p::multiaddr::Protocol;
    let tls = addr
        .iter()
        .any(|p| matches!(p, Protocol::Wss(_) | Protocol::Tls));
    if tls && (network.tls_cert_path.is_none() || network.tls_key_path.is_none()) {
        return Err(format!(
            "{setting} \"{addr}\" needs tls_cert_path and tls_key_path. \
             Behind an HTTPS tunnel or proxy, listen with /ws instead."
        ));
    }
    Ok(())
}

/// An address with a name (`/dns4/...`) and no WebSocket in it. Names are
/// looked up only below WebSocket, so the node cannot use such an address.
pub fn name_without_websocket(address: &str) -> bool {
    use libp2p::multiaddr::Protocol;
    address.parse::<libp2p::Multiaddr>().is_ok_and(|addr| {
        let mut name = false;
        let mut websocket = false;
        for part in addr.iter() {
            match part {
                Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                    name = true
                }
                Protocol::Ws(_) | Protocol::Wss(_) => websocket = true,
                _ => {}
            }
        }
        name && !websocket
    })
}

/// [`peer_port`] for every listen address. Also refuses two of them on one
/// port, which the system would not report either.
pub fn peer_ports(network: &NetworkConfig, config_path: &Path) -> Result<(), String> {
    let mut taken: Vec<(SocketAddr, &str)> = Vec::new();
    for (setting, address) in network.listen_addrs() {
        peer_port_of(setting, address, config_path)?;
        let Ok(addr) = address.parse::<libp2p::Multiaddr>() else {
            continue;
        };
        listen_tls(setting, &addr, network)
            .map_err(|e| format!("{e} The settings are in {}.", config_path.display()))?;
        let Some(socket) = tcp_socket(&addr) else {
            continue;
        };
        let same = |other: &SocketAddr| {
            other.port() == socket.port()
                && other.is_ipv4() == socket.is_ipv4()
                && (other.ip() == socket.ip()
                    || other.ip().is_unspecified()
                    || socket.ip().is_unspecified())
        };
        if let Some((_, first)) = taken.iter().find(|(other, _)| same(other)) {
            return Err(format!(
                "Two listen addresses use port {}: {first} and {address}. \
                 Give each its own port, in {}.",
                socket.port(),
                config_path.display()
            ));
        }
        taken.push((socket, address));
    }
    Ok(())
}

/// Refuse a peer port that is already taken. The network library shares
/// ports, so a second node would start without any error and the two would
/// steal each other's connections.
pub fn peer_port(listen_addr: &str, config_path: &Path) -> Result<(), String> {
    peer_port_of("listen_addr", listen_addr, config_path)
}

fn peer_port_of(setting: &str, listen_addr: &str, config_path: &Path) -> Result<(), String> {
    let addr: libp2p::Multiaddr = listen_addr.parse().map_err(|_| {
        let example = match listen_addr.parse::<SocketAddr>() {
            Ok(SocketAddr::V4(a)) => format!("/ip4/{}/tcp/{}", a.ip(), a.port()),
            Ok(SocketAddr::V6(a)) => format!("/ip6/{}/tcp/{}", a.ip(), a.port()),
            Err(_) => "/ip4/0.0.0.0/tcp/4001".into(),
        };
        format!(
            "{setting} \"{listen_addr}\" is not valid. Use {example}. \
             The setting is in {}.",
            config_path.display()
        )
    })?;
    let Some(socket) = tcp_socket(&addr) else {
        return Ok(());
    };
    match std::net::TcpListener::bind(socket) {
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(format!(
            "Port {} is already in use, probably by another dds-node. \
             Stop it, or change {setting} in {}.",
            socket.port(),
            config_path.display()
        )),
        // Anything else is reported by the node when it really listens.
        _ => Ok(()),
    }
}

fn tcp_socket(addr: &libp2p::Multiaddr) -> Option<SocketAddr> {
    use libp2p::multiaddr::Protocol;
    let mut parts = addr.iter();
    let ip: IpAddr = match parts.next()? {
        Protocol::Ip4(ip) => ip.into(),
        Protocol::Ip6(ip) => ip.into(),
        _ => return None,
    };
    match parts.next()? {
        // Port 0 lets the system choose a free one.
        Protocol::Tcp(port) if port != 0 => Some(SocketAddr::new(ip, port)),
        _ => None,
    }
}

/// Explain why the local API could not be opened.
pub fn api_error(
    api_addr: &str,
    config_path: &Path,
    error: &(dyn std::error::Error + 'static),
) -> String {
    let reason = match error.downcast_ref::<std::io::Error>() {
        Some(e) => io_reason(e),
        // The socket's errors come as text that repeats the path.
        None => {
            let text = error.to_string();
            let path = api_addr.strip_prefix("unix:").unwrap_or(api_addr);
            text.rsplit(&format!("{path}: "))
                .next()
                .and_then(|t| t.split(" (os error").next())
                .unwrap_or(&text)
                .to_string()
        }
    };
    // The wording of the standard library, the same on every Unix.
    if reason.contains("SUN_LEN") {
        return format!(
            "Cannot open the local DDS API at {api_addr}: the path is too long, \
             about 100 characters are allowed. Choose a shorter api_addr in {}.",
            config_path.display()
        );
    }
    format!(
        "Cannot open the local DDS API at {api_addr}: {reason}. \
         If another dds-node is running, stop it first. \
         Otherwise change api_addr in {}.",
        config_path.display()
    )
}

/// Read the whole store once before the node uses it.
pub fn store(config: &NodeConfig) -> Result<(), String> {
    let path = config.db_path();
    if !path.exists() {
        return Ok(());
    }
    read_whole_store(&path)
        .map_err(|e| start_error(config, &format!("{}{e}", crate::node::STORE_OPEN_ERROR)))
}

/// Whether the store file is in order; single records that cannot be
/// decoded do not count. The database library panics on a damaged page
/// instead of returning an error, so this has to run before anything else
/// that could need the panic hook.
pub fn read_whole_store(path: &Path) -> Result<(), String> {
    let read = || -> StoreResult<()> {
        let store = RedbBackend::open(path)?;
        for jti in store.list_tokens(None)? {
            let _ = store.get_token(&jti);
        }
        for id in store.operation_ids()? {
            let _ = store.get_operation(&id);
        }
        store.revoked_set()?;
        store.burned_set()?;
        Ok(())
    };
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = std::panic::catch_unwind(read);
    std::panic::set_hook(hook);
    match outcome {
        Ok(read) => read.map_err(|e| e.to_string()),
        Err(_) => Err("the file is damaged".into()),
    }
}

/// The node does not run with a store it cannot read: it would tell the
/// policy agents that no policy applies here, and they would undo them all.
pub fn store_error(config: &NodeConfig, reason: &str) -> String {
    let file = config.db_path();
    format!(
        "Cannot read the node's data in {}: {}. DDS does not start, so that the policies on this \
         machine stay as they are. Restore the file from a backup. If other machines of the domain \
         are running, you can also move it away and start DDS again: they send the data again, \
         and policies may be applied anew meanwhile.",
        file.display(),
        reason.trim_end_matches('.')
    )
}

/// Translate the start errors of the node that the checks above cannot see
/// coming.
pub fn start_error(config: &NodeConfig, error: &str) -> String {
    if error.contains("Cannot acquire lock") {
        return format!(
            "Another dds-node is already using {}. Stop it first.",
            config.data_dir.display()
        );
    }
    if let Some(reason) = error.strip_prefix(crate::node::STORE_OPEN_ERROR) {
        return store_error(config, reason);
    }
    let epoch_keys = config.epoch_keys_path();
    let prefix = format!(
        "failed to load epoch-key store from {}: ",
        epoch_keys.display()
    );
    if let Some(reason) = error.strip_prefix(&prefix) {
        return identity_store::key_file_error(&epoch_keys, &reason);
    }
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const NOW: u64 = 1_798_675_200; // 2026-12-31

    #[test]
    fn admission_expiry_warns_30_days_before() {
        assert_eq!(expiry_warning(None, NOW), None, "never expires");
        assert_eq!(expiry_warning(Some(NOW + 30 * DAY), NOW), None);
        assert_eq!(
            expiry_warning(Some(NOW + 30 * DAY - 1), NOW).unwrap(),
            format!(
                "This node's admission certificate expires on 2027-01-29 (in 29 days); \
                 the node stops then. Renew it with: {RENEW_COMMAND}, \
                 or ask your admin for a new admission.cbor."
            )
        );
        assert!(
            expiry_warning(Some(NOW + DAY), NOW)
                .unwrap()
                .contains("(in 1 day)")
        );
        assert!(
            expiry_warning(Some(NOW + 5), NOW)
                .unwrap()
                .contains("(in less than a day)")
        );
        assert_eq!(expiry_warning(Some(NOW - 1), NOW), None, "already expired");
    }

    #[test]
    fn listen_addr_mistakes_get_a_working_example() {
        let config = Path::new("/x/dds.toml");
        assert_eq!(
            peer_port("0.0.0.0:4001", config).unwrap_err(),
            "listen_addr \"0.0.0.0:4001\" is not valid. Use /ip4/0.0.0.0/tcp/4001. \
             The setting is in /x/dds.toml."
        );
        assert!(
            peer_port("[::]:4100", config)
                .unwrap_err()
                .contains("Use /ip6/::/tcp/4100.")
        );
        assert!(
            peer_port("banana", config)
                .unwrap_err()
                .contains("Use /ip4/0.0.0.0/tcp/4001.")
        );
    }

    #[test]
    fn a_taken_peer_port_is_refused_and_a_free_one_is_not() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let addr = format!("/ip4/127.0.0.1/tcp/{port}");
        let config = Path::new("/x/dds.toml");
        assert_eq!(
            peer_port(&addr, config).unwrap_err(),
            format!(
                "Port {port} is already in use, probably by another dds-node. \
                 Stop it, or change listen_addr in /x/dds.toml."
            )
        );
        drop(taken);
        assert_eq!(peer_port(&addr, config), Ok(()));
        // Nothing to test: the system picks the port, or it is not TCP.
        assert_eq!(peer_port("/ip4/127.0.0.1/tcp/0", config), Ok(()));
        assert_eq!(peer_port("/ip4/127.0.0.1/udp/4001/quic-v1", config), Ok(()));
    }

    #[test]
    fn every_listen_address_is_checked() {
        let config = Path::new("/x/dds.toml");
        let mut network = NetworkConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".into(),
            extra_listen_addrs: vec!["/ip4/127.0.0.1/tcp/0/ws".into()],
            ..NetworkConfig::default()
        };
        assert_eq!(peer_ports(&network, config), Ok(()));

        network.extra_listen_addrs = vec!["127.0.0.1:8443".into()];
        assert_eq!(
            peer_ports(&network, config).unwrap_err(),
            "extra_listen_addrs \"127.0.0.1:8443\" is not valid. Use /ip4/127.0.0.1/tcp/8443. \
             The setting is in /x/dds.toml."
        );

        network.extra_listen_addrs = vec!["/ip4/0.0.0.0/tcp/0/wss".into()];
        assert_eq!(
            peer_ports(&network, config).unwrap_err(),
            "extra_listen_addrs \"/ip4/0.0.0.0/tcp/0/wss\" needs tls_cert_path and \
             tls_key_path. Behind an HTTPS tunnel or proxy, listen with /ws instead. \
             The settings are in /x/dds.toml."
        );
        network.tls_cert_path = Some("/x/cert.pem".into());
        network.tls_key_path = Some("/x/key.pem".into());
        assert_eq!(peer_ports(&network, config), Ok(()));

        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        network.listen_addr = format!("/ip4/0.0.0.0/tcp/{port}");
        network.extra_listen_addrs = vec![format!("/ip4/127.0.0.1/tcp/{port}/ws")];
        assert_eq!(
            peer_ports(&network, config).unwrap_err(),
            format!(
                "Two listen addresses use port {port}: /ip4/0.0.0.0/tcp/{port} and \
                 /ip4/127.0.0.1/tcp/{port}/ws. Give each its own port, in /x/dds.toml."
            )
        );
    }

    #[test]
    fn api_errors_name_the_address_and_the_setting() {
        let config = Path::new("/x/dds.toml");
        let in_use = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        assert_eq!(
            api_error("127.0.0.1:5551", config, &in_use),
            "Cannot open the local DDS API at 127.0.0.1:5551: the address is already in use. \
             If another dds-node is running, stop it first. \
             Otherwise change api_addr in /x/dds.toml."
        );
        // As the API server reports it.
        let server = |text: &str| {
            std::io::Error::other(text.to_string())
                .into_inner()
                .unwrap()
        };
        let too_long = server("failed to bind UDS /long: path must be shorter than SUN_LEN");
        assert_eq!(
            api_error("unix:/long", config, too_long.as_ref()),
            "Cannot open the local DDS API at unix:/long: the path is too long, \
             about 100 characters are allowed. Choose a shorter api_addr in /x/dds.toml."
        );
        let denied = server("failed to bind UDS /s: Read-only file system (os error 30)");
        assert_eq!(
            api_error("unix:/s", config, denied.as_ref()),
            "Cannot open the local DDS API at unix:/s: Read-only file system. \
             If another dds-node is running, stop it first. \
             Otherwise change api_addr in /x/dds.toml."
        );
    }
}
