//! Starting a node, from its configuration file to a running node with its
//! HTTP API. `dds-node run` and the Android app (`platform/android/rust`) both
//! come through [`prepare`], so there is one way to start a node.
//!
//! The app then uses [`EmbeddedNode`]: the node on a thread of its own, and
//! its API answered in memory, without a socket or a port.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, header};
use dds_store::RedbBackend;
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tracing::info;
use zeroize::Zeroizing;

use crate::config::{self, NodeConfig, io_reason};
use crate::device_binding::DeviceBindingStore;
use crate::domain_store;
use crate::http::{self, CallerIdentity};
use crate::identity_store;
use crate::node::{DdsNode, ProbeCommand, PublishCommand};
use crate::p2p_identity;
use crate::provision;
use crate::run_checks;
use crate::service::LocalService;

/// A node that is listening and ready to run.
pub struct Prepared {
    node: DdsNode,
    api: Api,
    config: NodeConfig,
    config_path: PathBuf,
    peer_id: String,
}

/// What the HTTP API of a prepared node is made of.
#[derive(Clone)]
pub struct Api {
    svc: http::SharedService<RedbBackend>,
    info: http::NodeInfo,
    admin_policy: http::AdminPolicy,
    response_mac_key: Option<http::ResponseMacKey>,
    device_binding: Arc<DeviceBindingStore>,
    manual_rotate: Arc<tokio::sync::Notify>,
    publish_tx: tokio::sync::mpsc::Sender<PublishCommand>,
    probe_tx: tokio::sync::mpsc::Sender<ProbeCommand>,
}

impl Api {
    /// Serve the API at `addr`, as `api_addr` writes it. Ends only when the
    /// server does.
    pub async fn serve(self, addr: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        http::serve(
            addr,
            self.svc,
            self.info,
            self.admin_policy,
            self.response_mac_key,
            Some(self.device_binding),
            Some(self.manual_rotate),
            Some(self.publish_tx),
            Some(self.probe_tx),
        )
        .await
    }

    /// The same API without anything to listen on.
    pub fn router(self) -> Router {
        http::router(
            self.svc,
            self.info,
            self.admin_policy,
            self.response_mac_key,
            Some(self.device_binding),
            Some(self.manual_rotate),
            Some(self.publish_tx),
            Some(self.probe_tx),
        )
    }
}

impl Prepared {
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    pub fn api(&self) -> Api {
        self.api.clone()
    }

    /// Run the node until it fails.
    pub async fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        match self.node.run().await {
            Ok(()) => Ok(()),
            // The usual reason to end by itself is a certificate that ran
            // out or was revoked; say it as at the start.
            Err(e) => {
                run_checks::admission(
                    &self.config,
                    &self.config_path,
                    &self.peer_id,
                    now_epoch()?,
                )?;
                Err(e)
            }
        }
    }
}

/// Load the configuration at `config_path`, check it, open the store and the
/// keys, and start listening to other nodes. Call it inside a Tokio runtime:
/// the node and its reminders run on it.
pub async fn prepare(config_path: &Path) -> Result<Prepared, Box<dyn std::error::Error>> {
    info!(path = %config_path.display(), "loading config");
    let config = NodeConfig::from_file(config_path)?;
    // Ignored settings are easy to miss: the node runs, but not as meant.
    for unknown in config::unknown_settings(&std::fs::read_to_string(config_path)?) {
        tracing::warn!("{}", unknown.warning(config_path));
    }
    std::fs::create_dir_all(&config.data_dir).map_err(|e| {
        format!(
            "Cannot create {}: {}",
            config.data_dir.display(),
            io_reason(&e)
        )
    })?;

    // Load (or generate) the persistent libp2p keypair before init so the
    // admission cert can be verified against a stable peer_id.
    let p2p_path = config.p2p_key_path();
    let p2p_keypair = p2p_identity::load_or_create(&p2p_path)
        .map_err(|e| identity_store::key_file_error(&p2p_path, &e))?;
    let peer_id = libp2p::PeerId::from(p2p_keypair.public());
    info!(%peer_id, p2p_key = %p2p_path.display(), "loaded libp2p identity");

    let peer_id = peer_id.to_string();
    run_checks::admission(&config, config_path, &peer_id, now_epoch()?)?;
    let pq_not_checked = run_checks::pq_not_checked(&config, config_path);
    if let Some(warning) = &pq_not_checked {
        tracing::warn!("{warning}");
    }
    run_checks::store(&config)?;
    let mut node = DdsNode::init(config.clone(), p2p_keypair)
        .map_err(|e| run_checks::start_error(&config, &e.to_string()))?;
    run_checks::peer_ports(&config.network, config_path)?;
    node.start()?;
    spawn_expiry_reminder(config.admission_path());

    // Long-lived node signing identity (Vouchsafe-shaped, separate from libp2p).
    let identity_path = node.config.identity_key_path();
    let node_identity = identity_store::load_or_create(&identity_path, "dds-node")
        .map_err(|e| identity_store::key_file_error(&identity_path, &e))?;
    info!(urn = %node_identity.id.to_urn(), path = %identity_path.display(), "loaded node identity");

    // Hand the same identity
    // to the swarm event loop so gossip-ingest paths can stamp signed
    // audit-log entries on the local chain. `Identity` is not Clone
    // by design (single-copy invariant in security review L-1) — load
    // it a second time from the on-disk identity store. The store is
    // idempotent so we get the same Ed25519 keypair both times.
    let node_identity_for_swarm = identity_store::load_or_create(&identity_path, "dds-node")
        .map_err(|e| identity_store::key_file_error(&identity_path, &e))?;
    node.set_node_identity(node_identity_for_swarm);

    // The local HTTP API runs alongside the P2P node. Share the
    // trust graph handle (Arc clone) so the swarm event loop and the
    // HTTP service observe the same in-memory state — fixes B5b.
    let trusted_roots = config.trusted_roots.iter().cloned().collect();
    let api_store = node.store.clone();
    let api_trust_graph = Arc::clone(&node.trust_graph);
    // Seed the in-memory DAG and sync-payload cache from any operations
    // persisted in prior runs. Must run before the HTTP service starts
    // so sync responders can answer requests from the first peer contact.
    node.seed_dag_from_store();
    let mut svc = LocalService::try_new(node_identity, api_trust_graph, trusted_roots, api_store)
        .map_err(|e| run_checks::store_error(&config, &e.to_string()))?;
    node.set_unreadable_records(svc.unreadable_records());
    svc.set_data_dir(config.data_dir.clone());
    svc.set_config_path(config_path.to_path_buf());
    if let Some(name) = provision::machine::own_hostname() {
        svc.recognise_self_device(&name);
    }
    // H-8 (security review): restore bootstrap admin identity from
    // durable config so the constraint survives restart.
    svc.set_bootstrap_admin_urn(config.bootstrap_admin_urn.clone());
    svc.set_promoted_roots(config.promoted_roots.iter().cloned().collect());
    // Before anything is served: an admin whose approval ran out while the
    // node was off is not one any more.
    svc.reconcile_trusted_roots();
    let (roots, promoted) = svc.root_sets();
    node.adopt_roots(roots, promoted);
    // M-7 (security review): apply device-scope vouch enforcement.
    svc.set_enforce_device_scope_vouch(config.domain.enforce_device_scope_vouch);
    // A-1 step-1: opt into unattested-credential enrollment iff the
    // operator set the flag explicitly in node.toml. Default is
    // `false` so production deployments require real attestation.
    svc.set_allow_unattested_credentials(config.domain.allow_unattested_credentials);
    // 2026-09-07 review: optional server-side UV policy for account claims.
    svc.set_require_uv_for_account_claim(config.domain.require_user_verification_for_account_claim);
    // Reported by `/v1/status` and `/v1/audit/entries`.
    svc.set_admission_expires_at(node.admission_expires_at());
    svc.set_config_warning(pq_not_checked);
    svc.set_audit_log_enabled(config.domain.audit_log_enabled);
    // FIDO2 AAGUID allow-list, see
    // docs/fido2-attestation-allowlist.md. Refuse to start when the
    // operator wrote unparseable entries — silent fallback to "any
    // AAGUID" would be a foot-gun for hardened deployments that meant
    // to restrict enrollment.
    svc.set_fido2_allowed_aaguids(&config.domain.fido2_allowed_aaguids)
        .map_err(|e| format!("invalid fido2_allowed_aaguids: {e}"))?;
    if !config.domain.fido2_allowed_aaguids.is_empty() {
        info!(
            count = config.domain.fido2_allowed_aaguids.len(),
            "FIDO2 AAGUID allow-list enabled — enrollment restricted to listed authenticators"
        );
    }
    // FIDO2 attestation trust roots, see
    // docs/fido2-attestation-allowlist.md. Same fail-closed posture:
    // any I/O or parse error here aborts startup so the operator never
    // ends up with strict-mode silently disabled.
    svc.set_fido2_attestation_roots(&config.domain.fido2_attestation_roots)
        .map_err(|e| format!("invalid fido2_attestation_roots: {e}"))?;
    if !config.domain.fido2_attestation_roots.is_empty() {
        info!(
            count = config.domain.fido2_attestation_roots.len(),
            "FIDO2 attestation roots configured — listed AAGUIDs require chain to vendor CA"
        );
    }
    let shared_svc = Arc::new(tokio::sync::Mutex::new(svc));
    let node_info = http::NodeInfo {
        peer_id: node.peer_id.to_string(),
        // Share the swarm's "have we
        // ever connected to a peer" flag with the `/readyz` handler.
        peer_seen: node.peer_seen_handle(),
        bootstrap_empty: config.network.bootstrap_peers.is_empty(),
        // Same snapshot the Prometheus scrape reads for
        // `dds_peers_connected`; lets `/v1/status.connected_peers`
        // report a live count instead of the placeholder 0.
        peer_counts: Some(node.peer_counts_handle()),
    };
    let admin_policy = http::AdminPolicy::from_config(&config.network.api_auth);
    let response_mac_key = match &config.network.api_auth.node_hmac_secret_path {
        Some(path) => {
            let key = http::ResponseMacKey::from_file(path).map_err(|e| {
                format!(
                    "failed to load node HMAC secret from {}: {e}",
                    path.display()
                )
            })?;
            info!(path = %path.display(), "loaded node HMAC secret");
            Some(key)
        }
        None => None,
    };
    // M-8: node-local device-caller binding store.
    let binding_path = DeviceBindingStore::default_path(&config.data_dir);
    let device_binding = Arc::new(
        DeviceBindingStore::load_or_empty(binding_path.clone()).map_err(|e| {
            format!(
                "failed to load device-binding store at {}: {e}",
                binding_path.display()
            )
        })?,
    );
    // Install the process-global
    // telemetry handle before any audit emission can fire (admin or
    // gossip). The `record_audit_entry` helper is a no-op until this
    // call lands; calling here keeps test fixtures (which never come
    // here) telemetry-free.
    let telemetry_handle = crate::telemetry::install();
    if let Some(metrics_addr) = config.network.metrics_addr.clone() {
        let svc_for_metrics = Arc::clone(&shared_svc);
        let handle_for_metrics = Arc::clone(&telemetry_handle);
        // Share the swarm-task peer
        // count snapshot with the metrics scrape so dds_peers_admitted
        // / dds_peers_connected report live values without reaching
        // into the swarm.
        let peer_counts_for_metrics = Some(node.peer_counts_handle());
        tokio::spawn(async move {
            if let Err(e) = crate::telemetry::serve(
                &metrics_addr,
                svc_for_metrics,
                handle_for_metrics,
                peer_counts_for_metrics,
            )
            .await
            {
                tracing::error!(addr = %metrics_addr, "metrics endpoint server error: {e}");
            }
        });
    }
    let api = Api {
        svc: shared_svc,
        info: node_info,
        admin_policy,
        response_mac_key,
        device_binding,
        manual_rotate: node.manual_rotate.clone(),
        // Local policy-publish channel sender for the Users & Policy console
        // (`POST /v1/policy/publish`). The receiver lives in the node's `run()`
        // loop; this sender lets the HTTP task apply + gossip signed policy.
        publish_tx: node.publish_sender(),
        // Replication-probe channel for GET /v1/replication/confirm — the
        // lifecycle wizards' peer-confirmation check.
        probe_tx: node.probe_sender(),
    };
    Ok(Prepared {
        node,
        api,
        config,
        config_path: config_path.to_path_buf(),
        peer_id,
    })
}

fn now_epoch() -> Result<u64, std::time::SystemTimeError> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

/// Log a reminder at the start and then every day while the admission
/// certificate is close to its end. Reads the file each time, so it stops
/// once the certificate was renewed.
fn spawn_expiry_reminder(admission_path: PathBuf) {
    tokio::spawn(async move {
        let mut every_day = tokio::time::interval(Duration::from_secs(86_400));
        loop {
            every_day.tick().await;
            let expires_at = domain_store::load_admission_cert(&admission_path)
                .ok()
                .and_then(|cert| cert.body.expires_at);
            let now = now_epoch().unwrap_or(0);
            if let Some(warning) = run_checks::expiry_warning(expires_at, now) {
                tracing::warn!("{warning}");
            }
        }
    });
}

// ---- The node inside another program ----

/// How long a request may take before the caller is told so.
const REQUEST_LIMIT: Duration = Duration::from_secs(120);
/// The longest answer handed back.
const MAX_REPLY: usize = 32 * 1024 * 1024;
/// How long [`EmbeddedNode::stop`] waits for work that is under way.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

/// A node that runs inside this program, on a thread of its own. Dropping it
/// stops it. Only one node at a time can hold a data directory; it can be
/// started again as often as wanted once it has stopped.
pub struct EmbeddedNode {
    peer_id: String,
    runtime: tokio::runtime::Handle,
    shared: Arc<Shared>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
struct Shared {
    /// `None` once the node has stopped. The router holds the store, so it
    /// must go before the node can be started again.
    router: RwLock<Option<Router>>,
    /// Why the node stopped by itself.
    exit: Mutex<Option<String>>,
}

impl Shared {
    fn take_router(&self) {
        let router = self
            .router
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(router);
    }

    fn exit_reason(&self) -> Option<String> {
        self.exit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_exit_reason(&self, reason: String) {
        *self.exit.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason);
    }
}

/// Marks the node as stopped however its thread ends, a panic included.
struct Ending(Arc<Shared>);

impl Drop for Ending {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0
                .set_exit_reason("The node stopped because of an internal error.".into());
        }
        self.0.take_router();
    }
}

/// An answer of the HTTP API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

impl EmbeddedNode {
    /// Start the node that the configuration file describes. `passphrase`
    /// protects its key files; without one the environment variable counts,
    /// as for `dds-node run`. It is one setting of the whole process (see
    /// [`identity_store::set_passphrase`]). Returns once the node is
    /// listening.
    pub fn start(
        config_path: &Path,
        passphrase: Option<Zeroizing<String>>,
    ) -> Result<Self, String> {
        identity_store::set_passphrase(passphrase);
        let shared = Arc::new(Shared::default());
        let (ready_tx, ready_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("dds-node".into())
            .stack_size(8 * 1024 * 1024)
            .spawn({
                let shared = Arc::clone(&shared);
                let config_path = config_path.to_path_buf();
                move || node_thread(&config_path, shared, ready_tx, stop_rx)
            })
            .map_err(|e| format!("Cannot start the node: {}", io_reason(&e)))?;

        match ready_rx.recv() {
            Ok(Ok((peer_id, runtime))) => Ok(EmbeddedNode {
                peer_id,
                runtime,
                shared,
                stop: Mutex::new(Some(stop_tx)),
                thread: Mutex::new(Some(thread)),
            }),
            failed => {
                // Wait until it let go of the data directory.
                let _ = thread.join();
                Err(match failed {
                    Ok(Err(reason)) => reason,
                    _ => "The node stopped because of an internal error.".into(),
                })
            }
        }
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn is_running(&self) -> bool {
        self.shared
            .router
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Why the node stopped by itself, if it did.
    pub fn exit_reason(&self) -> Option<String> {
        self.shared.exit_reason()
    }

    /// Ask the HTTP API, as an administrator of this node. `path` may carry a
    /// query; `body` is JSON.
    pub fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<Reply, String> {
        let router = self
            .shared
            .router
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                self.exit_reason()
                    .unwrap_or_else(|| "The node is not running.".into())
            })?;
        let method = Method::from_bytes(method.as_bytes())
            .map_err(|_| "This is not an HTTP method.".to_string())?;
        if !path.starts_with('/') {
            return Err("The path must start with \"/\".".into());
        }
        let mut request = Request::builder().method(method).uri(path);
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let mut request = request
            .body(Body::from(body.unwrap_or_default().to_string()))
            .map_err(|_| "This is not a usable path.".to_string())?;
        request.extensions_mut().insert(own_identity());

        let (reply_tx, reply_rx) = mpsc::channel();
        self.runtime.spawn(async move {
            let response = match router.oneshot(request).await {
                Ok(response) => response,
                Err(never) => match never {},
            };
            let status = response.status().as_u16();
            let reply = axum::body::to_bytes(response.into_body(), MAX_REPLY)
                .await
                .map(|bytes| Reply {
                    status,
                    body: String::from_utf8_lossy(&bytes).into_owned(),
                })
                .map_err(|_| "The answer is too long.".to_string());
            let _ = reply_tx.send(reply);
        });
        match reply_rx.recv_timeout(REQUEST_LIMIT) {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Timeout) => Err("The node did not answer in time.".into()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("The node stopped.".into()),
        }
    }

    /// Stop the node and wait until it has let go of its data directory.
    /// Requests that are under way end with an answer or an error.
    pub fn stop(&self) {
        if let Some(stop) = self
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = stop.send(());
        }
        // Held while waiting, so that a second caller waits too.
        let mut thread = self.thread.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(thread) = thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for EmbeddedNode {
    fn drop(&mut self) {
        self.stop();
    }
}

type Ready = Result<(String, tokio::runtime::Handle), String>;

fn node_thread(
    config_path: &Path,
    shared: Arc<Shared>,
    ready: mpsc::Sender<Ready>,
    stop: oneshot::Receiver<()>,
) {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = ready.send(Err(format!("Cannot start the node: {}", io_reason(&e))));
            return;
        }
    };
    let ending = Ending(Arc::clone(&shared));
    runtime.block_on(async {
        let mut prepared = match prepare(config_path).await {
            Ok(prepared) => prepared,
            Err(e) => {
                let _ = ready.send(Err(e.to_string()));
                return;
            }
        };
        *shared
            .router
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(prepared.api().router());
        info!(peer_id = %prepared.peer_id(), "DDS node running");
        let _ = ready.send(Ok((
            prepared.peer_id().to_string(),
            tokio::runtime::Handle::current(),
        )));
        tokio::select! {
            _ = stop => info!("DDS node stopping"),
            ended = prepared.run() => {
                let reason = match ended {
                    Ok(()) => "The node stopped.".to_string(),
                    Err(e) => e.to_string(),
                };
                tracing::error!("DDS node stopped: {reason}");
                shared.set_exit_reason(reason);
            }
        }
    });
    drop(ending);
    // Ends the tasks that still hold the store.
    runtime.shutdown_timeout(SHUTDOWN_LIMIT);
}

/// The caller of a request made in memory: this process itself, which the API
/// counts as an administrator.
fn own_identity() -> CallerIdentity {
    #[cfg(unix)]
    {
        CallerIdentity::Uds {
            // SAFETY: neither call has preconditions or can fail.
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: std::process::id().cast_signed(),
        }
    }
    #[cfg(not(unix))]
    {
        CallerIdentity::Anonymous
    }
}
