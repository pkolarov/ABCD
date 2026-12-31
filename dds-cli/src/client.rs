//! Shared HTTP client helpers for CLI subcommands that call `dds-node`.
//!
//! Three transports are supported:
//! - `http://host:port` / `https://host:port` — normal TCP, via reqwest.
//! - `unix:/path/to/dds.sock` — Unix domain socket (H-7 step-2), served
//!   by `dds-node` when `network.api_addr = "unix:/..."` in the node's
//!   TOML config.
//! - `pipe:<name>` — Windows named pipe (H-7 step-2b), served by
//!   `dds-node` when `network.api_addr = "pipe:..."`. `<name>` is
//!   either a bare name (`pipe:dds-api`, expanded to
//!   `\\.\pipe\dds-api`) or a full path (`pipe:\\.\pipe\...`).
//!
//! For UDS / named-pipe transports the CLI runs an HTTP/1 client
//! directly over the connection using hyper + hyper-util so reqwest's
//! TCP-only connector doesn't get in the way.

use bytes::Bytes;
use dds_domain::local_node::{HostOs, NodeError, ReachProblem, check_node_url, reach_message};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// How long a Windows pipe may stay occupied before giving up.
#[cfg_attr(not(windows), allow(dead_code))]
const PIPE_WAIT: Duration = Duration::from_secs(5);

/// The node a command talks to.
#[derive(Debug, Clone)]
pub struct Node {
    pub url: String,
    /// Limit for one complete request. A stuck node still accepts
    /// connections, so without it the diagnostic commands would hang in
    /// exactly the case they exist to detect.
    pub timeout: Duration,
}

/// Why a request did not produce a usable answer.
#[derive(Debug)]
pub enum ClientError {
    /// The address itself cannot be used.
    Address(String),
    /// No answer came back.
    Reach(ReachProblem),
    /// The node answered with an error.
    Http(NodeError),
    /// The node answered with something this tool cannot read.
    BadAnswer(String),
}

impl ClientError {
    /// Whether the same request may succeed later on its own, so a
    /// following command should keep trying.
    pub fn is_temporary(&self) -> bool {
        match self {
            ClientError::Reach(p) => p.is_temporary(),
            ClientError::Http(e) => e.status >= 500,
            ClientError::Address(_) | ClientError::BadAnswer(_) => false,
        }
    }

    pub fn text(&self, node: &Node) -> String {
        let os = HostOs::current();
        match self {
            ClientError::Address(m) => m.clone(),
            ClientError::Reach(p) => reach_message(p, &node.url, os),
            ClientError::Http(e) => e.text(os),
            ClientError::BadAnswer(detail) => format!(
                "The answer from the DDS node at {} could not be read. The tool and the node may \
                 be different versions; update DDS on this machine. ({detail})",
                node.url
            ),
        }
    }
}

/// `GET {node}{path}` returning the status and the raw body, whatever the
/// status is. `dds health` needs this because `/readyz` answers 503 with a
/// JSON body when the node is not ready.
pub async fn try_get_raw(
    node: &Node,
    path: &str,
    query: &[(&str, &str)],
) -> Result<(u16, Bytes), ClientError> {
    request(node, "GET", &build_path_with_query(path, query), None).await
}

pub async fn try_get<T: DeserializeOwned>(
    node: &Node,
    path: &str,
    query: &[(&str, &str)],
) -> Result<T, ClientError> {
    read_json(try_get_raw(node, path, query).await?)
}

pub async fn try_post<Req: Serialize, T: DeserializeOwned>(
    node: &Node,
    path: &str,
    body: &Req,
) -> Result<T, ClientError> {
    let json = serde_json::to_vec(body).map_err(|e| ClientError::BadAnswer(e.to_string()))?;
    read_json(request(node, "POST", path, Some(Bytes::from(json))).await?)
}

pub async fn try_post_no_body<Req: Serialize>(
    node: &Node,
    path: &str,
    body: &Req,
) -> Result<(), ClientError> {
    let json = serde_json::to_vec(body).map_err(|e| ClientError::BadAnswer(e.to_string()))?;
    let answer = request(node, "POST", path, Some(Bytes::from(json))).await?;
    check_status(answer).map(|_| ())
}

/// `GET` that ends the program with a message when it fails.
pub async fn get_json<T: DeserializeOwned>(node: &Node, path: &str, query: &[(&str, &str)]) -> T {
    or_exit(node, try_get(node, path, query).await)
}

/// `POST` that ends the program with a message when it fails.
pub async fn post_json<Req: Serialize, T: DeserializeOwned>(
    node: &Node,
    path: &str,
    body: &Req,
) -> T {
    or_exit(node, try_post(node, path, body).await)
}

/// `POST` whose success answer carries nothing to read.
pub async fn post_no_body<Req: Serialize>(node: &Node, path: &str, body: &Req) {
    or_exit(node, try_post_no_body(node, path, body).await)
}

pub fn or_exit<T>(node: &Node, r: Result<T, ClientError>) -> T {
    r.unwrap_or_else(|e| fail(&e.text(node)))
}

/// Print `Error: <msg>` and end with exit code 1 (failed).
pub fn fail(msg: &str) -> ! {
    eprintln!("Error: {msg}");
    std::process::exit(1);
}

/// Print `Error: <msg>` and end with exit code 2 (used the wrong way).
pub fn usage(msg: &str) -> ! {
    eprintln!("Error: {msg}");
    std::process::exit(2);
}

fn check_status((status, body): (u16, Bytes)) -> Result<Bytes, ClientError> {
    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(ClientError::Http(NodeError::parse(status, &body)))
    }
}

fn read_json<T: DeserializeOwned>(answer: (u16, Bytes)) -> Result<T, ClientError> {
    let body = check_status(answer)?;
    serde_json::from_slice(&body).map_err(|e| ClientError::BadAnswer(e.to_string()))
}

async fn request(
    node: &Node,
    method: &str,
    path_and_query: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError> {
    // L-6: requests carry session tokens and admin ceremonies, so a plain
    // http:// address of another computer is refused before connecting.
    check_node_url(&node.url).map_err(ClientError::Address)?;
    let exchange = async {
        if let Some(sock) = node.url.strip_prefix("unix:") {
            uds_request(sock, method, path_and_query, json).await
        } else if let Some(pipe) = node.url.strip_prefix("pipe:") {
            pipe_request(pipe, method, path_and_query, json).await
        } else {
            tcp_request(&node.url, method, path_and_query, json).await
        }
    };
    match tokio::time::timeout(node.timeout, exchange).await {
        Ok(answer) => answer,
        Err(_) => Err(ClientError::Reach(ReachProblem::TimedOut(
            node.timeout.as_secs(),
        ))),
    }
}

async fn tcp_request(
    base: &str,
    method: &str,
    path_and_query: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError> {
    let reach = |e: reqwest::Error| ClientError::Reach(classify_tcp(&e));
    let url = format!("{}{path_and_query}", base.trim_end_matches('/'));
    let mut client = reqwest::Client::builder();
    // Plain http is only for this machine. A proxy from the environment is
    // often another one, and would get session tokens unencrypted.
    if !base.starts_with("https://") {
        client = client.no_proxy();
    }
    let client = client.build().map_err(reach)?;
    let mut req = if method == "POST" {
        client.post(url)
    } else {
        client.get(url)
    };
    if let Some(body) = json {
        req = req.header("content-type", "application/json").body(body);
    }
    let resp = req.send().await.map_err(reach)?;
    let status = resp.status().as_u16();
    Ok((status, resp.bytes().await.map_err(reach)?))
}

/// reqwest hides the reason ("connection refused") in its source chain.
fn classify_tcp(e: &reqwest::Error) -> ReachProblem {
    let mut deepest = e.to_string();
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(c) = cause {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            return ReachProblem::from_io(io);
        }
        deepest = c.to_string();
        cause = c.source();
    }
    ReachProblem::Other(deepest)
}

/// Unix domain socket: a fresh HTTP/1 connection per call.
#[cfg(unix)]
async fn uds_request(
    sock_path: &str,
    method: &str,
    path_and_query: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError> {
    let stream = tokio::net::UnixStream::connect(sock_path)
        .await
        .map_err(|e| ClientError::Reach(ReachProblem::from_io(&e)))?;
    http1_exchange(stream, method, path_and_query, json).await
}

#[cfg(not(unix))]
async fn uds_request(
    _sock_path: &str,
    _method: &str,
    _path_and_query: &str,
    _json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError> {
    Err(ClientError::Address(
        "unix: addresses work only on macOS and Linux. On Windows use pipe:dds-api.".to_string(),
    ))
}

/// Windows named pipe: a fresh HTTP/1 connection per call. The pipe path is
/// expanded by [`normalize_pipe_name`], so both `dds-api` and
/// `\\.\pipe\dds-api` work.
#[cfg(windows)]
async fn pipe_request(
    pipe_spec: &str,
    method: &str,
    path_and_query: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError> {
    let path = normalize_pipe_name(pipe_spec);
    let stream = open_when_free(PIPE_WAIT, || {
        tokio::net::windows::named_pipe::ClientOptions::new().open(&path)
    })
    .await
    .map_err(ClientError::Reach)?;
    http1_exchange(stream, method, path_and_query, json).await
}

#[cfg(not(windows))]
async fn pipe_request(
    _pipe_spec: &str,
    _method: &str,
    _path_and_query: &str,
    _json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError> {
    Err(ClientError::Address(
        "pipe: addresses work only on Windows. On macOS and Linux use unix:<path>.".to_string(),
    ))
}

/// The node creates its next pipe instance only after a client connects, so
/// two tools opening the pipe at the same moment is normal: the second gets
/// ERROR_PIPE_BUSY and has to wait its turn.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
async fn open_when_free<T>(
    limit: Duration,
    mut open: impl FnMut() -> std::io::Result<T>,
) -> Result<T, ReachProblem> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match open() {
            Ok(stream) => return Ok(stream),
            Err(e) if e.raw_os_error() != Some(ERROR_PIPE_BUSY) => {
                return Err(ReachProblem::from_io(&e));
            }
            Err(_) if tokio::time::Instant::now() >= deadline => {
                return Err(ReachProblem::Busy(limit.as_secs()));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// One HTTP/1 request over an already open local connection.
async fn http1_exchange<S>(
    stream: S,
    method: &str,
    path_and_query: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let reach = |e: hyper::Error| ClientError::Reach(ReachProblem::Other(e.to_string()));
    let (mut sender, conn) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(reach)?;
    tokio::spawn(async move {
        // Drives the I/O for this one request; errors come back through
        // `send_request`, so they can be dropped here.
        let _ = conn.await;
    });

    let mut req = hyper::Request::builder()
        .method(method)
        .uri(path_and_query)
        .header("host", "localhost");
    if json.is_some() {
        req = req.header("content-type", "application/json");
    }
    let body = json.unwrap_or_default();
    let req = req
        .header("content-length", body.len().to_string())
        .body(Full::new(body))
        .map_err(|e| ClientError::Address(e.to_string()))?;

    let resp = sender.send_request(req).await.map_err(reach)?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.map_err(reach)?.to_bytes();
    Ok((status, body))
}

/// Expand a `pipe:` URL's body to a full Win32 pipe path. Mirrors the
/// server-side helper in `dds-node::http::normalize_pipe_name` so a
/// `pipe:dds-api` URL on the CLI side resolves to the same
/// `\\.\pipe\dds-api` the node bound to.
#[cfg(windows)]
fn normalize_pipe_name(spec: &str) -> String {
    if spec.starts_with(r"\\") {
        spec.to_string()
    } else {
        format!(r"\\.\pipe\{spec}")
    }
}

fn build_path_with_query(path: &str, query: &[(&str, &str)]) -> String {
    if query.is_empty() {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len() + 32);
    out.push_str(path);
    out.push('?');
    for (i, (k, v)) in query.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        push_form_encoded(&mut out, k);
        out.push('=');
        push_form_encoded(&mut out, v);
    }
    out
}

/// Minimal application/x-www-form-urlencoded encoder for path-query
/// keys and values. Keeps unreserved chars as-is, percent-encodes
/// everything else. Matches the subset reqwest emits for our callers
/// (only ASCII keys/values in practice).
fn push_form_encoded(out: &mut String, s: &str) {
    for b in s.as_bytes() {
        let c = *b;
        let unreserved = c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(c as char);
        } else {
            out.push('%');
            out.push_str(&format!("{c:02X}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_path_with_query_empty() {
        assert_eq!(build_path_with_query("/v1/x", &[]), "/v1/x");
    }

    #[test]
    fn build_path_with_query_encodes_reserved() {
        let got = build_path_with_query("/v1/x", &[("device_urn", "urn:vch:ab cd")]);
        assert_eq!(got, "/v1/x?device_urn=urn%3Avch%3Aab%20cd");
    }

    #[test]
    fn build_path_with_query_multi() {
        let got =
            build_path_with_query("/v1/audit/entries", &[("action", "vouch"), ("limit", "10")]);
        assert_eq!(got, "/v1/audit/entries?action=vouch&limit=10");
    }

    fn node(url: &str) -> Node {
        Node {
            url: url.to_string(),
            timeout: Duration::from_secs(15),
        }
    }

    #[tokio::test]
    async fn plain_http_to_another_computer_is_refused_before_connecting() {
        let e = try_get_raw(&node("http://10.0.0.1:5551"), "/v1/status", &[])
            .await
            .unwrap_err();
        let text = e.text(&node("http://10.0.0.1:5551"));
        assert!(
            text.starts_with("Refusing to send data unencrypted to"),
            "{text}"
        );
        assert!(!e.is_temporary());
    }

    #[tokio::test]
    async fn a_busy_pipe_is_waited_for() {
        let mut tries = 0;
        let got = open_when_free(Duration::from_secs(5), || {
            tries += 1;
            if tries < 4 {
                Err(std::io::Error::from_raw_os_error(231))
            } else {
                Ok("open")
            }
        })
        .await;
        assert_eq!(got, Ok("open"));
        assert_eq!(tries, 4);
    }

    #[tokio::test]
    async fn a_pipe_that_stays_busy_is_reported_as_busy_not_as_missing() {
        let got = open_when_free::<()>(Duration::from_millis(120), || {
            Err(std::io::Error::from_raw_os_error(231))
        })
        .await;
        assert_eq!(got, Err(ReachProblem::Busy(0)));
        let got = open_when_free::<()>(Duration::from_secs(5), || {
            Err(std::io::ErrorKind::NotFound.into())
        })
        .await;
        assert_eq!(got, Err(ReachProblem::NotRunning));
    }

    #[test]
    fn only_failures_that_can_pass_are_retried() {
        let http = |s| ClientError::Http(NodeError::parse(s, b""));
        assert!(http(503).is_temporary());
        assert!(!http(403).is_temporary());
        assert!(ClientError::Reach(ReachProblem::NotRunning).is_temporary());
        assert!(!ClientError::Reach(ReachProblem::PermissionDenied).is_temporary());
    }

    #[cfg(windows)]
    #[test]
    fn normalize_pipe_name_bare() {
        assert_eq!(normalize_pipe_name("dds-api"), r"\\.\pipe\dds-api");
    }

    #[cfg(windows)]
    #[test]
    fn normalize_pipe_name_full_path_passthrough() {
        assert_eq!(normalize_pipe_name(r"\\.\pipe\custom"), r"\\.\pipe\custom");
    }
}
