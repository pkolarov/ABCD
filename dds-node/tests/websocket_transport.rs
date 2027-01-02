//! Nodes talking over WebSocket and over WebSocket on TLS (HTTPS).
//!
//! The certificates come from a test authority made here. Everything stays on
//! the loopback address.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use dds_core::crdt::causal_dag::Operation;
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenKind, TokenPayload};
use dds_net::sync::{SyncPayload, SyncRequest, SyncResponse};
use dds_net::transport::{
    DdsBehaviour, DdsBehaviourEvent, SwarmConfig, TlsFiles, WEBSOCKET_CONNECTION_TIMEOUT,
    build_swarm,
};
use dds_node::config::{DomainConfig, NetworkConfig, NodeConfig};
use dds_node::node::DdsNode;
use dds_store::traits::TokenStore;
use futures::StreamExt;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{Event as RrEvent, Message as RrMessage};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm};
use rand::rngs::OsRng;
use tempfile::TempDir;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(20);

/// Like the other multi-node tests: do not wait for the network library's
/// background tasks when the test is over.
fn run_in_bounded_rt<F>(test: F)
where
    F: std::future::Future<Output = ()>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(test);
    }));
    rt.shutdown_timeout(Duration::from_secs(5));
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

/// A test authority and a server certificate it signed for `name`, as PEM
/// files.
struct Certificates {
    _dir: TempDir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

impl Certificates {
    fn for_name(name: &str) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.distinguished_name
            .push(DnType::CommonName, "DDS test authority");
        let ca = ca.self_signed(&ca_key).unwrap();

        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec![name.to_string()]).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.distinguished_name.push(DnType::CommonName, name);
        let leaf = leaf.signed_by(&key, &ca, &ca_key).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let file = |n: &str, text: String| {
            let path = dir.path().join(n);
            std::fs::write(&path, text).unwrap();
            path
        };
        Self {
            ca: file("ca.pem", ca.pem()),
            cert: file("cert.pem", leaf.pem()),
            key: file("key.pem", key.serialize_pem()),
            _dir: dir,
        }
    }

    fn server(&self) -> TlsFiles {
        TlsFiles {
            cert_path: Some(self.cert.clone()),
            key_path: Some(self.key.clone()),
            extra_ca_path: None,
        }
    }

    fn client(&self) -> TlsFiles {
        TlsFiles {
            extra_ca_path: Some(self.ca.clone()),
            ..TlsFiles::default()
        }
    }
}

fn swarm(tls: TlsFiles) -> (Swarm<DdsBehaviour>, PeerId) {
    build_swarm(
        SwarmConfig {
            domain_tag: "websocket-test".into(),
            mdns_enabled: false,
            tls,
            connection_timeout: WEBSOCKET_CONNECTION_TIMEOUT,
            ..SwarmConfig::default()
        },
        libp2p::identity::Keypair::generate_ed25519(),
    )
    .expect("build swarm")
}

/// Listen on `address` and return the port the system chose.
async fn listen(swarm: &mut Swarm<DdsBehaviour>, address: &str) -> u16 {
    swarm.listen_on(address.parse().unwrap()).unwrap();
    let heard = timeout(LIMIT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    })
    .await
    .expect("listen address");
    // It is reported with the same ending it was asked with.
    assert_eq!(
        heard.iter().skip(2).collect::<Multiaddr>(),
        address
            .parse::<Multiaddr>()
            .unwrap()
            .iter()
            .skip(2)
            .collect::<Multiaddr>()
    );
    port_of(&heard)
}

fn port_of(address: &Multiaddr) -> u16 {
    address
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("a TCP port")
}

/// Dial from `client` and drive both until it is connected or has failed.
async fn dial(
    server: &mut Swarm<DdsBehaviour>,
    client: &mut Swarm<DdsBehaviour>,
    address: &str,
) -> Result<(), String> {
    client
        .dial(address.parse::<Multiaddr>().unwrap())
        .map_err(|e| format!("{e:?}"))?;
    timeout(LIMIT, async {
        let (mut accepted, mut connected) = (false, false);
        loop {
            tokio::select! {
                event = server.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { .. } = event {
                        accepted = true;
                    }
                }
                event = client.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { .. } => connected = true,
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        return Err(format!("{error:?}"));
                    }
                    _ => {}
                },
            }
            if accepted && connected {
                return Ok(());
            }
        }
    })
    .await
    .expect("neither connected nor failed")
}

#[test]
fn ws_connects_and_carries_messages_larger_than_one_frame() {
    run_in_bounded_rt(async {
        let (mut server, server_id) = swarm(TlsFiles::default());
        let (mut client, _) = swarm(TlsFiles::default());
        let port = listen(&mut server, "/ip4/127.0.0.1/tcp/0/ws").await;
        dial(
            &mut server,
            &mut client,
            &format!("/ip4/127.0.0.1/tcp/{port}/ws/p2p/{server_id}"),
        )
        .await
        .unwrap();

        // A listener takes WebSocket messages of at most 1 MiB; requests and
        // answers larger than that still arrive, in pieces.
        let ids: BTreeSet<String> = (0..60_000)
            .map(|i| format!("op-0123456789abcdef-0123456789abcdef-{i:08}"))
            .collect();
        client.behaviour_mut().sync.send_request(
            &server_id,
            SyncRequest {
                known_op_ids: ids.clone(),
                heads: BTreeSet::new(),
            },
        );
        let answer = vec![7u8; 2 * 1024 * 1024];
        timeout(LIMIT, async {
            loop {
                tokio::select! {
                    event = server.select_next_some() => {
                        if let SwarmEvent::Behaviour(DdsBehaviourEvent::Sync(RrEvent::Message {
                            message: RrMessage::Request { request, channel, .. },
                            ..
                        })) = event
                        {
                            assert_eq!(request.known_op_ids, ids);
                            server
                                .behaviour_mut()
                                .sync
                                .send_response(
                                    channel,
                                    SyncResponse {
                                        payloads: vec![SyncPayload {
                                            op_bytes: answer.clone(),
                                            token_bytes: Vec::new(),
                                        }],
                                        complete: true,
                                        enc_payloads: Vec::new(),
                                    },
                                )
                                .unwrap();
                        }
                    }
                    event = client.select_next_some() => {
                        if let SwarmEvent::Behaviour(DdsBehaviourEvent::Sync(RrEvent::Message {
                            message: RrMessage::Response { response, .. },
                            ..
                        })) = event
                        {
                            assert_eq!(response.payloads[0].op_bytes, answer);
                            return;
                        }
                    }
                }
            }
        })
        .await
        .expect("request and answer");
    });
}

#[test]
fn wss_connects_by_name() {
    run_in_bounded_rt(async {
        let certificates = Certificates::for_name("localhost");
        let (mut server, server_id) = swarm(certificates.server());
        let port = listen(&mut server, "/ip4/127.0.0.1/tcp/0/wss").await;

        // `/dns4` and `/dns` (which may give ::1 first, where nothing
        // listens), written both ways.
        for address in [
            format!("/dns4/localhost/tcp/{port}/wss/p2p/{server_id}"),
            format!("/dns/localhost/tcp/{port}/tls/ws/p2p/{server_id}"),
        ] {
            let (mut client, _) = swarm(certificates.client());
            dial(&mut server, &mut client, &address)
                .await
                .unwrap_or_else(|e| panic!("{address}: {e}"));
        }
    });
}

#[test]
fn a_tls_wss_listener_takes_wss_dials() {
    run_in_bounded_rt(async {
        let certificates = Certificates::for_name("localhost");
        let (mut server, server_id) = swarm(certificates.server());
        let port = listen(&mut server, "/ip4/127.0.0.1/tcp/0/tls/ws").await;
        let (mut client, _) = swarm(certificates.client());
        dial(
            &mut server,
            &mut client,
            &format!("/dns4/localhost/tcp/{port}/wss/p2p/{server_id}"),
        )
        .await
        .unwrap();
    });
}

#[test]
fn wss_needs_a_known_authority_and_the_right_name() {
    run_in_bounded_rt(async {
        let certificates = Certificates::for_name("localhost");
        let (mut server, server_id) = swarm(certificates.server());
        let port = listen(&mut server, "/ip4/127.0.0.1/tcp/0/wss").await;
        let address = format!("/dns4/localhost/tcp/{port}/wss/p2p/{server_id}");

        // The test authority is not one of the public ones.
        let (mut stranger, _) = swarm(TlsFiles::default());
        let error = dial(&mut server, &mut stranger, &address)
            .await
            .unwrap_err();
        assert!(error.contains("UnknownIssuer"), "{error}");

        // A certificate for another name is refused, so the name in the
        // address is the one that is checked.
        let other = Certificates::for_name("dds.test");
        let (mut server, server_id) = swarm(other.server());
        let port = listen(&mut server, "/ip4/127.0.0.1/tcp/0/wss").await;
        let (mut client, _) = swarm(other.client());
        let error = dial(
            &mut server,
            &mut client,
            &format!("/dns4/localhost/tcp/{port}/wss/p2p/{server_id}"),
        )
        .await
        .unwrap_err();
        assert!(error.contains("NotValidForName"), "{error}");
    });
}

#[test]
fn a_name_that_does_not_exist_is_said() {
    run_in_bounded_rt(async {
        let (mut server, _) = swarm(TlsFiles::default());
        let (mut client, _) = swarm(TlsFiles::default());
        // `.invalid` is reserved: no such name exists.
        let address = format!("/dns4/nowhere.invalid/tcp/443/wss/p2p/{}", PeerId::random());
        let error = dial(&mut server, &mut client, &address).await.unwrap_err();
        assert!(
            error.contains("cannot look up the name nowhere.invalid"),
            "{error}"
        );
    });
}

#[test]
fn a_wss_listener_without_a_certificate_does_not_start() {
    run_in_bounded_rt(async {
        let domain = dds_domain::DomainKey::from_secret_bytes("test.local", [43u8; 32]);
        let mut node = node(
            &domain,
            NetworkConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0/wss".into(),
                ..quiet_network()
            },
        );
        let error = node.0.start().unwrap_err().to_string();
        assert!(error.contains("needs tls_cert_path"), "{error}");
    });
}

fn quiet_network() -> NetworkConfig {
    NetworkConfig {
        mdns_enabled: false,
        heartbeat_secs: 1,
        api_addr: "127.0.0.1:0".to_string(),
        ..NetworkConfig::default()
    }
}

/// A node of the domain with an admission certificate of its own.
fn node(domain_key: &dds_domain::DomainKey, network: NetworkConfig) -> (DdsNode, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();
    let domain = domain_key.domain();
    let keypair = libp2p::identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(keypair.public());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = domain_key.issue_admission(peer_id.to_string(), now, None);
    dds_node::domain_store::save_admission_cert(&data_dir.join("admission.cbor"), &cert).unwrap();

    let config = NodeConfig {
        data_dir,
        network,
        org_hash: "websocket-org".to_string(),
        domain: DomainConfig {
            name: domain.name.clone(),
            id: domain.id.to_string(),
            pubkey: dds_domain::domain::to_hex(&domain.pubkey),
            pq_pubkey: None,
            capabilities: Vec::new(),
            admission_path: None,
            audit_log_enabled: false,
            max_delegation_depth: 5,
            audit_log_max_entries: 0,
            audit_log_retention_days: 0,
            enforce_device_scope_vouch: false,
            allow_unattested_credentials: false,
            require_user_verification_for_account_claim: false,
            fido2_allowed_aaguids: Vec::new(),
            fido2_attestation_roots: Vec::new(),
            epoch_rotation_secs: 86_400,
        },
        trusted_roots: Vec::new(),
        bootstrap_admin_urn: None,
        promoted_roots: Vec::new(),
        identity_path: None,
        expiry_scan_interval_secs: 60,
        unanchored_identity_ttl_days: 0,
        self_update_apply: true,
    };
    (DdsNode::init(config, keypair).expect("init node"), dir)
}

/// A token the node holds and offers to whoever asks for what they miss.
fn give_token(node: &mut DdsNode, jti: &str) {
    let issuer = Identity::generate("someone", &mut OsRng);
    let token = Token::sign(
        TokenPayload {
            iss: issuer.id.to_urn(),
            iss_key: issuer.public_key.clone(),
            jti: jti.to_string(),
            sub: issuer.id.to_urn(),
            kind: TokenKind::Attest,
            purpose: Some("dds:directory-entry".into()),
            vch_iss: None,
            vch_sum: None,
            revokes: None,
            iat: 1_000,
            exp: Some(4_102_444_800),
            body_type: None,
            body_cbor: None,
        },
        &issuer.signing_key,
    )
    .unwrap();
    let op = Operation {
        id: format!("op-{jti}"),
        author: token.payload.iss.clone(),
        deps: Vec::new(),
        data: vec![0],
        timestamp: 0,
    };
    node.trust_graph
        .write()
        .unwrap()
        .add_token(token.clone())
        .unwrap();
    node.store.put_token(&token).unwrap();
    node.dag.insert(op.clone()).unwrap();
    node.cache_sync_payload(&op.id, &op, &token.to_cbor().unwrap());
}

/// Two whole nodes, run the way `dds-node run` runs them: admission and
/// catching up, with WebSocket on TLS as the only way between them.
#[test]
fn nodes_admit_each_other_and_sync_over_wss() {
    run_in_bounded_rt(async {
        let certificates = Certificates::for_name("localhost");
        let domain = dds_domain::DomainKey::from_secret_bytes("test.local", [43u8; 32]);

        let (mut first, _first_dir) = node(
            &domain,
            NetworkConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0/wss".into(),
                tls_cert_path: Some(certificates.cert.clone()),
                tls_key_path: Some(certificates.key.clone()),
                ..quiet_network()
            },
        );
        first.start().unwrap();
        give_token(&mut first, "over-https");
        let port = timeout(LIMIT, async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    first.swarm.select_next_some().await
                {
                    return port_of(&address);
                }
            }
        })
        .await
        .expect("listen address");

        let first_id = first.peer_id;
        let (mut second, _second_dir) = node(
            &domain,
            NetworkConfig {
                // It only dials; a listener must be named all the same.
                listen_addr: "/ip4/127.0.0.1/tcp/0/ws".into(),
                bootstrap_peers: vec![format!("/dns4/localhost/tcp/{port}/wss/p2p/{first_id}")],
                tls_extra_ca_path: Some(certificates.ca.clone()),
                ..quiet_network()
            },
        );
        second.start().unwrap();
        second.try_bootstrap_redial();

        let second_id = second.peer_id;
        let mut remotes = Vec::new();
        timeout(LIMIT, async {
            loop {
                tokio::select! {
                    event = first.swarm.select_next_some() => first.handle_swarm_event(event),
                    event = second.swarm.select_next_some() => {
                        if let SwarmEvent::ConnectionEstablished { endpoint, .. } = &event {
                            remotes.push(endpoint.get_remote_address().to_string());
                        }
                        second.handle_swarm_event(event);
                    }
                }
                if first.admitted_peers().contains(&second_id)
                    && second.admitted_peers().contains(&first_id)
                    && second.store.get_token("over-https").is_ok()
                {
                    return;
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "admitted: {} and {}; token arrived: {}; connections: {remotes:?}",
                first.admitted_peers().contains(&second_id),
                second.admitted_peers().contains(&first_id),
                second.store.get_token("over-https").is_ok(),
            )
        });
        assert!(!remotes.is_empty());
        assert!(remotes.iter().all(|a| a.contains("/wss/")), "{remotes:?}");
    });
}
