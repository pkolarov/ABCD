//! WebSocket addresses (`/ws`, `/wss`, `/tls/ws`): nodes talking over HTTPS.
//!
//! libp2p's own DNS transport is not used: its resolver panics on Android.
//! Names are resolved by the operating system here, below the WebSocket
//! layer, so that TLS and the `Host` header still carry the name.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::{BoxFuture, FutureExt};
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, Transport, tcp, websocket};
use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// The largest WebSocket message a listener takes. Noise writes pieces of at
/// most 64 KiB, a few at a time. The library's own limit is 256 MiB, and a
/// caller reaches it before it has proven anything.
pub(crate) const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// How long one address of a name may take to connect before the next one is
/// tried.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(8);

/// TLS files (PEM) for WebSocket addresses. All of them are optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsFiles {
    /// Certificate chain of this node, when it ends TLS itself (`/wss`).
    pub cert_path: Option<PathBuf>,
    /// The key of that certificate.
    pub key_path: Option<PathBuf>,
    /// A certificate authority to trust when dialing, besides the public ones.
    pub extra_ca_path: Option<PathBuf>,
}

/// Read the TLS files, so that a mistake is found before the node starts.
pub fn check_tls_files(files: &TlsFiles) -> Result<(), String> {
    tls_config(files).map(|_| ())
}

/// The certificates in `pem`, as DER, each one usable as an authority. Keys
/// and any other text in it are left out. For a join file, which carries an
/// authority to another machine.
pub fn authority_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let found = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "is not a valid PEM text".to_string())?;
    if found.is_empty() {
        return Err("holds no certificate in PEM form".into());
    }
    let mut builder = websocket::tls::Config::builder();
    for cert in &found {
        builder
            .add_trust(&websocket::tls::Certificate::new(cert.to_vec()))
            .map_err(|_| "holds a certificate that cannot be used as an authority".to_string())?;
    }
    Ok(found.into_iter().map(|c| c.to_vec()).collect())
}

/// The TLS settings of the WebSocket transport. It always trusts the public
/// authorities built into the program.
pub(crate) fn tls_config(files: &TlsFiles) -> Result<websocket::tls::Config, String> {
    let mut builder = websocket::tls::Config::builder();
    if let Some(path) = &files.extra_ca_path {
        for cert in certificates(path, "tls_extra_ca_path")? {
            builder
                .add_trust(&websocket::tls::Certificate::new(cert.to_vec()))
                .map_err(|_| {
                    format!(
                        "tls_extra_ca_path {} holds a certificate that cannot be used as an \
                         authority.",
                        path.display()
                    )
                })?;
        }
    }
    match (&files.cert_path, &files.key_path) {
        (None, None) => {}
        (Some(cert_path), Some(key_path)) => {
            let chain = certificates(cert_path, "tls_cert_path")?
                .into_iter()
                .map(|c| websocket::tls::Certificate::new(c.to_vec()));
            builder.server(private_key(key_path)?, chain).map_err(|_| {
                format!(
                    "The certificate in {} and the key in {} cannot be used together.",
                    cert_path.display(),
                    key_path.display()
                )
            })?;
        }
        _ => return Err("tls_cert_path and tls_key_path belong together: set both.".into()),
    }
    Ok(builder.finish())
}

fn certificates(path: &Path, setting: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|found| found.collect::<Result<Vec<_>, _>>())
        .map_err(|e| pem_error(path, setting, &e))?;
    if certs.is_empty() {
        return Err(format!(
            "{setting} {} holds no certificate in PEM form.",
            path.display()
        ));
    }
    Ok(certs)
}

fn private_key(path: &Path) -> Result<websocket::tls::PrivateKey, String> {
    let unusable = || {
        format!(
            "tls_key_path {} holds no private key in PEM form. A key with a passphrase cannot \
             be used.",
            path.display()
        )
    };
    let key = PrivateKeyDer::from_pem_file(path).map_err(|e| match e {
        pem::Error::Io(_) => pem_error(path, "tls_key_path", &e),
        _ => unusable(),
    })?;
    let der = key.secret_der().to_vec();
    // `PrivateKey::new` panics on bytes it does not recognise.
    PrivateKeyDer::try_from(der.as_slice()).map_err(|_| unusable())?;
    Ok(websocket::tls::PrivateKey::new(der))
}

/// Never repeats what is in the file: it may be a key.
fn pem_error(path: &Path, setting: &str, error: &pem::Error) -> String {
    match error {
        pem::Error::Io(e) => {
            // Without the number the standard library adds: "(os error 2)".
            let text = e.to_string();
            let reason = text.split(" (os error").next().unwrap_or(&text);
            format!("{setting} {} could not be read: {reason}.", path.display())
        }
        _ => format!("{setting} {} is not a valid PEM file.", path.display()),
    }
}

/// TCP below the WebSocket layer, looking names up with the operating system.
pub(crate) struct OsResolve {
    tcp: Arc<Mutex<tcp::tokio::Transport>>,
}

impl OsResolve {
    pub(crate) fn new() -> Self {
        Self {
            tcp: Arc::new(Mutex::new(tcp::tokio::Transport::new(
                tcp::Config::default(),
            ))),
        }
    }

    fn tcp(&self) -> MutexGuard<'_, tcp::tokio::Transport> {
        self.tcp.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Which addresses of a name may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Any,
    V4,
    V6,
}

/// `/dns/<name>`, `/dns4/<name>` or `/dns6/<name>` at the start of an address.
fn name_of(addr: &Multiaddr) -> Option<(String, Family)> {
    match addr.iter().next()? {
        Protocol::Dns(name) => Some((name.into_owned(), Family::Any)),
        Protocol::Dns4(name) => Some((name.into_owned(), Family::V4)),
        Protocol::Dns6(name) => Some((name.into_owned(), Family::V6)),
        _ => None,
    }
}

/// The addresses to try, in order. The two kinds of address take turns, so
/// that a kind that does not work here costs one try, not all of them.
fn in_order(found: impl IntoIterator<Item = IpAddr>, family: Family) -> Vec<IpAddr> {
    let mut first = Vec::new();
    let mut other = Vec::new();
    for ip in found {
        let wanted = match family {
            Family::Any => true,
            Family::V4 => ip.is_ipv4(),
            Family::V6 => ip.is_ipv6(),
        };
        if !wanted {
            continue;
        }
        if first
            .first()
            .is_none_or(|f: &IpAddr| f.is_ipv4() == ip.is_ipv4())
        {
            first.push(ip);
        } else {
            other.push(ip);
        }
    }
    let mut first = first.into_iter();
    let mut other = other.into_iter();
    let mut ordered = Vec::new();
    loop {
        let (a, b) = (first.next(), other.next());
        if a.is_none() && b.is_none() {
            return ordered;
        }
        ordered.extend(a);
        ordered.extend(b);
    }
}

type Tcp = tcp::tokio::Transport;

impl Transport for OsResolve {
    type Output = <Tcp as Transport>::Output;
    type Error = io::Error;
    type ListenerUpgrade = <Tcp as Transport>::ListenerUpgrade;
    type Dial = BoxFuture<'static, Result<Self::Output, io::Error>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<io::Error>> {
        self.tcp().listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.tcp().remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        let Some((name, family)) = name_of(&addr) else {
            return Ok(self.tcp().dial(addr, opts)?.boxed());
        };
        let Some(Protocol::Tcp(port)) = addr.iter().nth(1) else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        let tcp = self.tcp.clone();
        Ok(async move {
            let found = tokio::net::lookup_host((name.as_str(), port))
                .await
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("cannot look up the name {name}: {e}"))
                })?;
            let ips = in_order(found.map(|a| a.ip()), family);
            let mut last = None;
            for (i, ip) in ips.iter().enumerate() {
                let Some(resolved) = addr.replace(0, |_| Some(Protocol::from(*ip))) else {
                    break;
                };
                let dial = tcp
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .dial(resolved, opts);
                let dial = match dial {
                    Ok(dial) => dial,
                    Err(TransportError::Other(e)) => {
                        last = Some(e);
                        continue;
                    }
                    Err(TransportError::MultiaddrNotSupported(_)) => continue,
                };
                // The last one has until the connection's own time limit.
                let result = if i + 1 == ips.len() {
                    dial.await
                } else {
                    tokio::time::timeout(ATTEMPT_TIMEOUT, dial)
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                };
                match result {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the name {name} has no address that can be used"),
                )
            }))
        }
        .boxed())
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, io::Error>> {
        Pin::new(&mut *self.tcp()).poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn names_are_recognised_only_at_the_start() {
        let name = |a: &str| name_of(&a.parse().unwrap());
        assert_eq!(
            name("/dns/dds.example.com/tcp/443"),
            Some(("dds.example.com".into(), Family::Any))
        );
        assert_eq!(
            name("/dns4/localhost/tcp/1"),
            Some(("localhost".into(), Family::V4))
        );
        assert_eq!(
            name("/dns6/localhost/tcp/1"),
            Some(("localhost".into(), Family::V6))
        );
        assert_eq!(name("/ip4/127.0.0.1/tcp/1"), None);
    }

    #[test]
    fn the_address_kinds_take_turns_and_the_asked_kind_is_kept() {
        let found = ["::1", "::2", "::3", "192.0.2.1"].map(ip);
        assert_eq!(
            in_order(found, Family::Any),
            ["::1", "192.0.2.1", "::2", "::3"].map(ip)
        );
        assert_eq!(in_order(found, Family::V4), [ip("192.0.2.1")]);
        assert_eq!(in_order(found, Family::V6), ["::1", "::2", "::3"].map(ip));
        assert_eq!(in_order([ip("::1")], Family::V4), [] as [IpAddr; 0]);
    }

    #[test]
    fn tls_mistakes_name_the_setting() {
        assert!(check_tls_files(&TlsFiles::default()).is_ok());
        let half = TlsFiles {
            cert_path: Some("cert.pem".into()),
            ..TlsFiles::default()
        };
        assert_eq!(
            check_tls_files(&half).unwrap_err(),
            "tls_cert_path and tls_key_path belong together: set both."
        );
        let dir = std::env::temp_dir().join(format!("dds-net-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = TlsFiles {
            extra_ca_path: Some(dir.join("missing.pem")),
            ..TlsFiles::default()
        };
        let error = check_tls_files(&missing).unwrap_err();
        assert!(
            error.starts_with("tls_extra_ca_path") && error.contains("could not be read"),
            "{error}"
        );
        let text = dir.join("text.pem");
        std::fs::write(&text, "not a certificate\n").unwrap();
        let empty = TlsFiles {
            extra_ca_path: Some(text.clone()),
            ..TlsFiles::default()
        };
        let error = check_tls_files(&empty).unwrap_err();
        assert!(error.contains("holds no certificate"), "{error}");
        // A key file that is not a key: said without repeating its content.
        let cert = dir.join("cert.pem");
        std::fs::write(
            &cert,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let bad_key = dir.join("key.pem");
        std::fs::write(
            &bad_key,
            "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let bad = TlsFiles {
            cert_path: Some(cert),
            key_path: Some(bad_key),
            extra_ca_path: None,
        };
        let error = check_tls_files(&bad).unwrap_err();
        assert!(error.contains("holds no private key"), "{error}");
        assert!(!error.contains("c2VjcmV0"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
