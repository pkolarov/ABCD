//! What a stranger can make a node hold, and what it is told.
//!
//! The stranger is a plain libp2p client with the library's own limits, so
//! only the node's limits are tested. Everything stays on the loopback
//! address.

use std::time::Duration;

use dds_net::admission::{AdmissionRequest, AdmissionResponse};
use dds_net::pq_envelope::{EpochKeyRequest, EpochKeyResponse};
use dds_net::sync::{SyncRequest, SyncResponse};
use dds_net::transport::{
    ADMISSION_MAX_STREAMS, DdsBehaviour, DdsBehaviourEvent, EPOCH_KEYS_MAX_STREAMS,
    SYNC_MAX_STREAMS, SwarmConfig, build_swarm,
};
use futures::StreamExt;
use libp2p::request_response::{self, ProtocolSupport, cbor};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, PeerId, StreamProtocol, Swarm, identify, noise, tcp, yamux};

#[derive(NetworkBehaviour)]
struct Stranger {
    identify: identify::Behaviour,
    admission: cbor::Behaviour<AdmissionRequest, AdmissionResponse>,
    sync: cbor::Behaviour<SyncRequest, SyncResponse>,
    epoch_keys: cbor::Behaviour<EpochKeyRequest, EpochKeyResponse>,
}

/// Every request the node was given, by protocol.
#[derive(Default)]
struct Seen {
    admission: Vec<request_response::ResponseChannel<AdmissionResponse>>,
    sync: Vec<request_response::ResponseChannel<SyncResponse>>,
    epoch_keys: Vec<request_response::ResponseChannel<EpochKeyResponse>>,
    listen_addrs_told: Option<Vec<Multiaddr>>,
}

fn config(hide_listen_addrs: bool) -> SwarmConfig {
    SwarmConfig {
        domain_tag: "stranger-test".into(),
        mdns_enabled: false,
        hide_listen_addrs,
        ..SwarmConfig::default()
    }
}

fn stranger(config: &SwarmConfig) -> Swarm<Stranger> {
    let full = |name: String| {
        [(
            StreamProtocol::try_from_owned(name).unwrap(),
            ProtocolSupport::Full,
        )]
    };
    let identify_protocol = format!("/dds/id/1.0.0/{}", config.domain_tag);
    libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|key| Stranger {
            identify: identify::Behaviour::new(identify::Config::new(
                identify_protocol,
                key.public(),
            )),
            // Longer than the node, so that the node's own limit shows.
            admission: cbor::Behaviour::new(
                full(config.admission_protocol()),
                request_response::Config::default().with_request_timeout(Duration::from_secs(60)),
            ),
            sync: cbor::Behaviour::new(full(config.sync_protocol()), Default::default()),
            epoch_keys: cbor::Behaviour::new(
                full(config.epoch_keys_protocol()),
                Default::default(),
            ),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

/// A node and a stranger connected to it.
async fn connected(hide: bool) -> (Swarm<DdsBehaviour>, Swarm<Stranger>, PeerId) {
    let (mut node, node_id) =
        build_swarm(config(hide), libp2p::identity::Keypair::generate_ed25519()).unwrap();
    node.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
            break address;
        }
    };
    let mut client = stranger(&config(hide));
    client.dial(address).unwrap();
    let mut seen = Seen::default();
    let mut up = (false, false);
    tokio::time::timeout(Duration::from_secs(10), async {
        while up != (true, true) {
            tokio::select! {
                e = node.select_next_some() => {
                    up.0 |= matches!(e, SwarmEvent::ConnectionEstablished { .. });
                    keep(e, &mut seen);
                }
                e = client.select_next_some() => {
                    up.1 |= matches!(e, SwarmEvent::ConnectionEstablished { .. });
                }
            }
        }
    })
    .await
    .expect("connect");
    (node, client, node_id)
}

fn keep(event: SwarmEvent<DdsBehaviourEvent>, seen: &mut Seen) {
    use request_response::{Event, Message};
    match event {
        SwarmEvent::Behaviour(DdsBehaviourEvent::Admission(Event::Message {
            message: Message::Request { channel, .. },
            ..
        })) => seen.admission.push(channel),
        SwarmEvent::Behaviour(DdsBehaviourEvent::Sync(Event::Message {
            message: Message::Request { channel, .. },
            ..
        })) => seen.sync.push(channel),
        SwarmEvent::Behaviour(DdsBehaviourEvent::EpochKeys(Event::Message {
            message: Message::Request { channel, .. },
            ..
        })) => seen.epoch_keys.push(channel),
        _ => {}
    }
}

/// Drive both for `time`. Requests are not answered, so their streams stay
/// open.
async fn run(node: &mut Swarm<DdsBehaviour>, client: &mut Swarm<Stranger>, time: Duration) -> Seen {
    let mut seen = Seen::default();
    let _ = tokio::time::timeout(time, async {
        loop {
            tokio::select! {
                e = node.select_next_some() => keep(e, &mut seen),
                e = client.select_next_some() => {
                    if let SwarmEvent::Behaviour(StrangerEvent::Identify(
                        identify::Event::Received { info, .. },
                    )) = e
                    {
                        seen.listen_addrs_told = Some(info.listen_addrs);
                    }
                }
            }
        }
    })
    .await;
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_holds_only_a_few_requests_open() {
    let (mut node, mut client, node_id) = connected(false).await;
    let behaviour = client.behaviour_mut();
    for _ in 0..40 {
        behaviour
            .admission
            .send_request(&node_id, AdmissionRequest { challenge: None });
        behaviour.sync.send_request(
            &node_id,
            SyncRequest {
                known_op_ids: Default::default(),
                heads: Default::default(),
            },
        );
        behaviour
            .epoch_keys
            .send_request(&node_id, EpochKeyRequest::default());
    }
    let seen = run(&mut node, &mut client, Duration::from_secs(3)).await;
    // At least one of each, so the limit did not close the protocol.
    assert!(
        (1..=ADMISSION_MAX_STREAMS).contains(&seen.admission.len()),
        "admission requests held: {}",
        seen.admission.len()
    );
    assert!(
        (1..=SYNC_MAX_STREAMS).contains(&seen.sync.len()),
        "sync requests held: {}",
        seen.sync.len()
    );
    assert!(
        (1..=EPOCH_KEYS_MAX_STREAMS).contains(&seen.epoch_keys.len()),
        "epoch-key requests held: {}",
        seen.epoch_keys.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_admission_and_epoch_key_requests_are_not_read() {
    let (mut node, mut client, node_id) = connected(false).await;
    let behaviour = client.behaviour_mut();
    behaviour.admission.send_request(
        &node_id,
        AdmissionRequest {
            challenge: Some(vec![200; 8 * 1024]),
        },
    );
    behaviour.epoch_keys.send_request(
        &node_id,
        EpochKeyRequest {
            publishers: vec!["x".repeat(300 * 1024)],
            outbound_releases: Vec::new(),
        },
    );
    let seen = run(&mut node, &mut client, Duration::from_secs(2)).await;
    assert_eq!(seen.admission.len(), 0, "an 8 KiB challenge was read");
    assert_eq!(seen.epoch_keys.len(), 0, "a 300 KiB request was read");
}

#[tokio::test(flavor = "multi_thread")]
async fn identify_can_leave_out_the_listen_addresses() {
    let (mut node, mut client, _) = connected(false).await;
    let seen = run(&mut node, &mut client, Duration::from_secs(2)).await;
    assert!(
        !seen.listen_addrs_told.expect("identify").is_empty(),
        "by default identify names the listen addresses"
    );

    let (mut node, mut client, _) = connected(true).await;
    let seen = run(&mut node, &mut client, Duration::from_secs(2)).await;
    assert_eq!(seen.listen_addrs_told.expect("identify"), Vec::new());
}

/// An admission answer with a long revocation list on a slow line takes more
/// than libp2p's 10 s. Takes about 12 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_admission_answer_still_arrives() {
    let (mut node, mut client, _) = connected(false).await;
    let client_id = *client.local_peer_id();
    node.behaviour_mut()
        .admission
        .send_request(&client_id, AdmissionRequest { challenge: None });
    let mut pending = None;
    let late = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(late);
    let outcome = tokio::time::timeout(Duration::from_secs(25), async {
        use request_response::{Event, Message};
        loop {
            tokio::select! {
                e = node.select_next_some() => match e {
                    SwarmEvent::Behaviour(DdsBehaviourEvent::Admission(Event::Message {
                        message: Message::Response { .. },
                        ..
                    })) => return Ok(()),
                    SwarmEvent::Behaviour(DdsBehaviourEvent::Admission(
                        Event::OutboundFailure { error, .. },
                    )) => return Err(error.to_string()),
                    _ => {}
                },
                e = client.select_next_some() => {
                    if let SwarmEvent::Behaviour(StrangerEvent::Admission(Event::Message {
                        message: Message::Request { channel, .. },
                        ..
                    })) = e
                    {
                        pending = Some(channel);
                        late.as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(12));
                    }
                }
                () = &mut late, if pending.is_some() => {
                    let answer = AdmissionResponse {
                        cert_cbor: None,
                        revocations: Vec::new(),
                        epoch_key_releases: Vec::new(),
                        challenge_signature: None,
                    };
                    let _ = client
                        .behaviour_mut()
                        .admission
                        .send_response(pending.take().unwrap(), answer);
                }
            }
        }
    })
    .await
    .expect("neither an answer nor a failure");
    assert_eq!(outcome, Ok(()));
}
