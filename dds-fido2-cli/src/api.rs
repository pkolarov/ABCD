//! HTTP client for the `dds-node` endpoints this tool drives.
//!
//! Two transports, matching `dds-node`'s `network.api_addr` config:
//! `http(s)://host:port` (reqwest) and `unix:/path/to/dds.sock` (HTTP/1
//! over a `UnixStream`, since reqwest has no connector for that). Windows
//! keeps its own native `DdsEnrollUser.exe`, so there is no pipe support.

use bytes::Bytes;
use dds_domain::local_node::{HostOs, NodeError, ReachProblem, check_node_url, reach_message};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Limit for one complete request. A stuck node still accepts connections.
const TIMEOUT: Duration = Duration::from_secs(15);

/// The node this tool talks to.
pub struct Node {
    pub url: String,
}

#[derive(Debug)]
pub enum ApiError {
    /// The node answered with an error.
    Refused(NodeError),
    /// No usable answer; the text is complete.
    Failed(String),
}

impl From<ApiError> for String {
    fn from(e: ApiError) -> Self {
        match e {
            ApiError::Refused(e) => e.text(HostOs::current()),
            ApiError::Failed(text) => text,
        }
    }
}

impl Node {
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.read(self.request("GET", path, None).await?)
    }

    pub async fn post<Req: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
    ) -> Result<T, ApiError> {
        let json = serde_json::to_vec(req).map_err(|e| ApiError::Failed(e.to_string()))?;
        self.read(self.request("POST", path, Some(json.into())).await?)
    }

    fn read<T: DeserializeOwned>(&self, (status, body): (u16, Bytes)) -> Result<T, ApiError> {
        if !(200..300).contains(&status) {
            return Err(ApiError::Refused(NodeError::parse(status, &body)));
        }
        serde_json::from_slice(&body).map_err(|e| {
            ApiError::Failed(format!(
                "The answer from the DDS node at {} could not be read. The tool and the node may \
                 be different versions; update DDS on this machine. ({e})",
                self.url
            ))
        })
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        json: Option<Bytes>,
    ) -> Result<(u16, Bytes), ApiError> {
        // L-6: an approval must not travel unencrypted to another computer.
        check_node_url(&self.url).map_err(ApiError::Failed)?;
        let exchange = async {
            match self.url.strip_prefix("unix:") {
                Some(sock) => uds_request(sock, method, path, json).await,
                None => tcp_request(&self.url, method, path, json).await,
            }
        };
        tokio::time::timeout(TIMEOUT, exchange)
            .await
            .unwrap_or(Err(ReachProblem::TimedOut(TIMEOUT.as_secs())))
            .map_err(|p| ApiError::Failed(reach_message(&p, &self.url, HostOs::current())))
    }
}

async fn tcp_request(
    base: &str,
    method: &str,
    path: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ReachProblem> {
    let url = format!("{}{path}", base.trim_end_matches('/'));
    let mut client = reqwest::Client::builder();
    // Plain http is only for this machine. A proxy from the environment is
    // often another one, and would get the ceremony unencrypted.
    if !base.starts_with("https://") {
        client = client.no_proxy();
    }
    let client = client.build().map_err(classify_tcp)?;
    let mut req = if method == "POST" {
        client.post(url)
    } else {
        client.get(url)
    };
    if let Some(body) = json {
        req = req.header("content-type", "application/json").body(body);
    }
    let resp = req.send().await.map_err(classify_tcp)?;
    let status = resp.status().as_u16();
    Ok((status, resp.bytes().await.map_err(classify_tcp)?))
}

/// reqwest hides the reason ("connection refused") in its source chain.
fn classify_tcp(e: reqwest::Error) -> ReachProblem {
    let mut deepest = e.to_string();
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&e);
    while let Some(c) = cause {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            return ReachProblem::from_io(io);
        }
        deepest = c.to_string();
        cause = c.source();
    }
    ReachProblem::Other(deepest)
}

#[cfg(unix)]
async fn uds_request(
    sock_path: &str,
    method: &str,
    path: &str,
    json: Option<Bytes>,
) -> Result<(u16, Bytes), ReachProblem> {
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;

    let other = |e: hyper::Error| ReachProblem::Other(e.to_string());
    let stream = tokio::net::UnixStream::connect(sock_path)
        .await
        .map_err(|e| ReachProblem::from_io(&e))?;
    let (mut sender, conn) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(other)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut req = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    if json.is_some() {
        req = req.header("content-type", "application/json");
    }
    let req = req
        .body(Full::new(json.unwrap_or_default()))
        .map_err(|e| ReachProblem::Other(e.to_string()))?;
    let resp = sender.send_request(req).await.map_err(other)?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.map_err(other)?;
    Ok((status, body.to_bytes()))
}

// Windows CI type-checks this crate as a workspace member.
#[cfg(not(unix))]
async fn uds_request(
    _sock_path: &str,
    _method: &str,
    _path: &str,
    _json: Option<Bytes>,
) -> Result<(u16, Bytes), ReachProblem> {
    Err(ReachProblem::Other(
        "unix: addresses work only on macOS and Linux".to_string(),
    ))
}

// ---- Wire types — mirror dds-node/src/http.rs byte-for-byte. ----

#[derive(Deserialize)]
pub struct NodeInfoResponse {
    #[allow(dead_code)]
    pub node_urn: String,
    #[allow(dead_code)]
    pub node_pubkey_b64: String,
    #[allow(dead_code)]
    pub peer_id: String,
    pub admin_setup_available: bool,
}

/// Shared request shape for both `POST /v1/enroll/user` and
/// `POST /v1/admin/setup` — the server's `EnrollUserRequestJson`.
#[derive(Serialize)]
pub struct EnrollUserRequest {
    pub label: String,
    pub credential_id: String,
    pub attestation_object_b64: String,
    pub client_data_hash_b64: String,
    pub rp_id: String,
    pub display_name: String,
    pub authenticator_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_data_json_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    /// Register a key that is registered already.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_duplicate: bool,
}

/// Whether other machines heard about a change. Part of every answer to one.
#[derive(Deserialize)]
pub struct Sharing {
    /// False when the node could not hand the change to other machines.
    #[serde(default = "default_true")]
    pub published: bool,
    /// Machines connected at that moment; missing on nodes up to 1.8.4.
    #[serde(default)]
    pub peers_reached: Option<u64>,
}

fn default_true() -> bool {
    true
}

/// Shared response shape for both endpoints above — the server's
/// `EnrollmentResponse`.
#[derive(Deserialize)]
pub struct EnrollmentResponse {
    pub urn: String,
    pub jti: String,
    #[allow(dead_code)]
    pub token_cbor_b64: String,
    #[serde(flatten)]
    pub sharing: Sharing,
}

/// `GET /v1/admin/challenge` response — the server's `ChallengeResponse`.
#[derive(Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub challenge_b64url: String,
    #[allow(dead_code)]
    pub expires_at: u64,
}

#[derive(Serialize)]
pub struct AdminVouchRequest {
    pub subject_urn: String,
    pub credential_id: String,
    pub challenge_id: String,
    pub authenticator_data: String,
    pub client_data_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_data_json_b64: Option<String>,
    pub signature: String,
    pub purpose: Option<String>,
}

#[derive(Deserialize)]
pub struct AdminVouchResponse {
    pub vouch_jti: String,
    #[allow(dead_code)]
    pub subject_urn: String,
    #[allow(dead_code)]
    pub admin_urn: String,
    #[serde(flatten)]
    pub sharing: Sharing,
}

#[derive(Serialize)]
pub struct AdminRenewRequest {
    pub credential_id: String,
    pub challenge_id: String,
    pub authenticator_data: String,
    pub client_data_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_data_json_b64: Option<String>,
    pub signature: String,
}

#[derive(Deserialize)]
pub struct ApprovalToRepeat {
    pub purpose: String,
    pub approved_by: String,
    pub ends_at: u64,
}

#[derive(Deserialize)]
pub struct AdminRenewResponse {
    pub admin_urn: String,
    pub registration_expires_at: u64,
    pub can_approve_until: u64,
    #[serde(default)]
    pub approvals_to_repeat: Vec<ApprovalToRepeat>,
    #[serde(flatten)]
    pub sharing: Sharing,
}

#[derive(Serialize)]
pub struct AdminRevokeVouchRequest {
    pub subject_urn: String,
    pub credential_id: String,
    pub challenge_id: String,
    pub authenticator_data: String,
    pub client_data_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_data_json_b64: Option<String>,
    pub signature: String,
    pub purpose: Option<String>,
}

#[derive(Deserialize)]
pub struct RevokedVouchInfo {
    pub revoke_jti: String,
    pub target_jti: String,
    pub purpose: Option<String>,
}

#[derive(Deserialize)]
pub struct ForeignVouchInfo {
    pub target_jti: String,
    pub issuer: String,
    pub purpose: Option<String>,
}

#[derive(Deserialize)]
pub struct AdminRevokeVouchResponse {
    #[allow(dead_code)]
    pub subject_urn: String,
    #[allow(dead_code)]
    pub admin_urn: String,
    pub revoked: Vec<RevokedVouchInfo>,
    #[serde(default)]
    pub foreign: Vec<ForeignVouchInfo>,
    #[serde(default)]
    pub demoted_from_trusted_roots: bool,
    /// What is still open, in sentences.
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(flatten)]
    pub sharing: Sharing,
}
