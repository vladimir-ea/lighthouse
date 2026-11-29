use crate::common::{fork_context, spec_with_all_forks_enabled};
use lighthouse_network::{
    Context, GossipTopic, MessageAcceptance, NetworkConfig, NetworkEvent, PubsubMessage, TopicHash,
    service::{GossipOrigin, Network},
    types::{GossipEncoding, GossipKind},
};
use std::{
    net::Ipv4Addr,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use task_executor::test_utils::TestRuntime;
use types::{
    AggregateAndProofPq, Attestation, ChainSpec, EnrForkId, ExecutionPayloadEnvelopePq, ForkName,
    PayloadAttestationData, PayloadAttestationMessagePq, SignedAggregateAndProof,
    SignedAggregateAndProofPq, SignedExecutionPayloadEnvelopePq, Slot, Spec, XmssSignature,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Legacy,
    PreferSegments,
    SeacastOnly,
}

async fn node(
    runtime: &TestRuntime,
    path: &Path,
    spec: Arc<ChainSpec>,
    mode: Mode,
) -> Network<Spec> {
    let forks = Arc::new(fork_context(ForkName::Pq, &spec));
    let mut config = NetworkConfig::default();
    config.network_dir = path.to_path_buf();
    config.disable_discovery = true;
    config.segmented_payloads = mode == Mode::PreferSegments;
    config.segmented_aggregates = mode == Mode::PreferSegments;
    config.seacast_payload_only = mode == Mode::PreferSegments;
    config.seacast_only = mode == Mode::SeacastOnly;
    config.seacast_uplink_mbps = Some(50);
    config.set_ipv4_listening_address(Ipv4Addr::LOCALHOST, 0, 0, 0);
    Network::new(
        runtime.task_executor.clone(),
        Context {
            genesis_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            config: Arc::new(config),
            enr_fork_id: EnrForkId {
                fork_digest: forks.current_fork_digest(),
                ..Default::default()
            },
            fork_context: forks,
            chain_spec: spec.clone(),
            libp2p_registry: None,
        },
        spec.custody_requirement,
        lighthouse_network::identity::Keypair::generate_secp256k1(),
    )
    .await
    .unwrap()
    .0
}

fn topic(kind: GossipKind, digest: [u8; 4]) -> TopicHash {
    TopicHash::from_raw(GossipTopic::new(kind, GossipEncoding::default(), digest).to_string())
}

async fn connect(sender: &mut Network<Spec>, receiver: &mut Network<Spec>, quic: bool) {
    let addr = loop {
        if let NetworkEvent::NewListenAddr(addr) = receiver.next_event().await
            && addr.iter().any(|p| {
                matches!(
                    (quic, p),
                    (false, libp2p::multiaddr::Protocol::Tcp(_))
                        | (true, libp2p::multiaddr::Protocol::QuicV1)
                )
            })
        {
            break addr;
        }
    };
    sender.testing_dial(addr).unwrap();
}

fn messages(spec: &ChainSpec) -> Vec<PubsubMessage<Spec>> {
    let payload = PubsubMessage::ExecutionPayloadPq(Box::new(SignedExecutionPayloadEnvelopePq {
        signature: XmssSignature::empty(),
        message: ExecutionPayloadEnvelopePq {
            payload: Default::default(),
            execution_requests: Default::default(),
            builder_index: 17,
            beacon_block_root: Default::default(),
            parent_beacon_block_root: Default::default(),
        },
    }));
    let Attestation::Pq(aggregate) = Attestation::empty_for_signing(
        0,
        8,
        Slot::new(0),
        Default::default(),
        Default::default(),
        Default::default(),
        false,
        spec,
    )
    .unwrap() else {
        panic!("expected PQ")
    };
    let aggregate = PubsubMessage::AggregateAndProofAttestation(Box::new(
        SignedAggregateAndProof::Pq(SignedAggregateAndProofPq {
            signature: XmssSignature::empty(),
            message: AggregateAndProofPq {
                aggregator_index: 2,
                aggregate,
                proof: vec![9; 40_000].try_into().unwrap(),
            },
        }),
    ));
    vec![payload, aggregate]
}

async fn exchange(sender_mode: Mode, receiver_mode: Mode) {
    let runtime = TestRuntime::default();
    let spec = Arc::new(ForkName::Pq.make_genesis_spec(spec_with_all_forks_enabled()));
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut sender = node(&runtime, a.path(), spec.clone(), sender_mode).await;
    let mut receiver = node(&runtime, b.path(), spec.clone(), receiver_mode).await;
    let digest = fork_context(ForkName::Pq, &spec).current_fork_digest();
    for (node, mode) in [(&mut sender, sender_mode), (&mut receiver, receiver_mode)] {
        node.subscribe_new_fork_topics(ForkName::Pq, digest);
        for whole in [
            GossipKind::ExecutionPayload,
            GossipKind::BeaconAggregateAndProof,
        ] {
            if mode == Mode::SeacastOnly {
                assert!(!node.subscribe_kind(whole.clone()));
            }
            let hash = topic(whole, digest);
            assert_eq!(
                node.gossipsub().topics().any(|t| t == &hash),
                mode != Mode::SeacastOnly
            );
        }
        for segment in [
            GossipKind::ExecutionPayloadSegment,
            GossipKind::BeaconAggregateAndProofSegment,
        ] {
            let t = GossipTopic::new(segment, GossipEncoding::default(), digest);
            let hash = TopicHash::from_raw(t.to_string());
            assert!(!node.gossipsub().topics().any(|s| s == &hash));
            assert_eq!(node.is_subscribed(&t), mode != Mode::Legacy);
        }
    }
    connect(&mut sender, &mut receiver, sender_mode == Mode::SeacastOnly).await;
    let peer = receiver.local_peer_id;
    let segmented_receiver = receiver_mode != Mode::Legacy;
    let whole = topic(GossipKind::ExecutionPayload, digest);
    let segments = [
        GossipKind::ExecutionPayloadSegment,
        GossipKind::BeaconAggregateAndProofSegment,
    ]
    .map(|k| GossipTopic::new(k, GossipEncoding::default(), digest));
    while if segmented_receiver {
        !segments.iter().all(|t| {
            sender.waggle_peer_joined(peer, t)
                && receiver.waggle_peer_joined(sender.local_peer_id, t)
        })
    } else {
        !sender.gossipsub().mesh_peers(&whole).any(|p| *p == peer)
    } {
        tokio::select! { _ = sender.next_event() => {}, _ = receiver.next_event() => {}, _ = tokio::time::sleep(Duration::from_millis(50)) => {} }
    }
    if sender_mode == Mode::SeacastOnly && segmented_receiver {
        // With the QUIC connection still live, retire and rejoin just the envelope topic.
        let payload = &segments[0];
        assert!(receiver.unsubscribe(payload.clone()));
        while sender.waggle_peer_joined(peer, payload) {
            tokio::select! { _ = sender.next_event() => {}, _ = receiver.next_event() => {}, _ = tokio::time::sleep(Duration::from_millis(10)) => {} }
        }
        assert!(sender.waggle_peer_joined(peer, &segments[1]));
        assert!(receiver.subscribe(payload.clone()));
        while !sender.waggle_peer_joined(peer, payload)
            || !receiver.waggle_peer_joined(sender.local_peer_id, payload)
        {
            tokio::select! { _ = sender.next_event() => {}, _ = receiver.next_event() => {}, _ = tokio::time::sleep(Duration::from_millis(10)) => {} }
        }
    }
    let mut messages = messages(&spec);
    if !segmented_receiver {
        messages.truncate(1);
    }
    sender.publish(messages.clone());
    while !messages.is_empty() {
        tokio::select! {
            _ = sender.next_event() => {},
            event = receiver.next_event() => if let NetworkEvent::PubsubMessage { origin, message, id, .. } = event {
                assert_eq!(matches!(origin, GossipOrigin::Reconstructed), segmented_receiver);
                assert_eq!(id.0.len(), 20);
                if segmented_receiver {
                    receiver.reconstructed_verdict(id, MessageAcceptance::Accept, origin);
                }
                let index = messages.iter().position(|expected| expected == &message).expect("original object exactly once");
                messages.remove(index);
            }
        }
    }
}

#[tokio::test]
async fn reconstructs_envelope_and_aggregate() {
    tokio::time::timeout(
        Duration::from_secs(30),
        exchange(Mode::PreferSegments, Mode::PreferSegments),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn payload_only_falls_back_to_whole_for_legacy_peer() {
    tokio::time::timeout(
        Duration::from_secs(30),
        exchange(Mode::PreferSegments, Mode::Legacy),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn seacast_only_reconstructs_envelope_and_aggregate() {
    tokio::time::timeout(
        Duration::from_secs(30),
        exchange(Mode::SeacastOnly, Mode::SeacastOnly),
    )
    .await
    .unwrap();
}

async fn next_message(
    sender: &mut Network<Spec>,
    receiver: &mut Network<Spec>,
) -> PubsubMessage<Spec> {
    loop {
        tokio::select! {
            _ = sender.next_event() => {},
            event = receiver.next_event() => if let NetworkEvent::PubsubMessage { message, .. } = event {
                return message;
            }
        }
    }
}

async fn exchange_with_legacy_peer() {
    let runtime = TestRuntime::default();
    let spec = Arc::new(ForkName::Pq.make_genesis_spec(spec_with_all_forks_enabled()));
    let digest = fork_context(ForkName::Pq, &spec).current_fork_digest();
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut strict = node(&runtime, a.path(), spec.clone(), Mode::SeacastOnly).await;
    let mut legacy = node(&runtime, b.path(), spec.clone(), Mode::Legacy).await;
    legacy.subscribe_new_fork_topics(ForkName::Pq, digest);
    strict.subscribe_kind(GossipKind::PayloadAttestation);
    connect(&mut strict, &mut legacy, false).await;

    let whole = [
        GossipKind::ExecutionPayload,
        GossipKind::BeaconAggregateAndProof,
    ]
    .map(|kind| topic(kind, digest));
    let attestation_topic = topic(GossipKind::PayloadAttestation, digest);
    while !(strict
        .gossipsub()
        .all_peers()
        .any(|(id, subs)| *id == legacy.local_peer_id && whole.iter().all(|t| subs.contains(&t)))
        && strict
            .gossipsub()
            .mesh_peers(&attestation_topic)
            .any(|id| *id == legacy.local_peer_id))
    {
        tokio::select! {
            _ = strict.next_event() => {},
            _ = legacy.next_event() => {},
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    // Exercise publication both before the segment workers start and with no capable peers.
    strict.publish(messages(&spec));
    strict.subscribe_new_fork_topics(ForkName::Pq, digest);
    strict.publish(messages(&spec));
    let attestation = PubsubMessage::PayloadAttestationPq(Box::new(PayloadAttestationMessagePq {
        validator_index: 3,
        data: PayloadAttestationData {
            beacon_block_root: Default::default(),
            slot: Slot::new(0),
            payload_present: true,
            blob_data_available: true,
        },
        signature: XmssSignature::empty(),
    }));
    strict.publish(vec![attestation.clone()]);
    assert_eq!(next_message(&mut strict, &mut legacy).await, attestation);
    // Keep driving both swarms so a deferred fallback would also reach the legacy peer.
    if let Ok(extra) = tokio::time::timeout(
        Duration::from_secs(1),
        next_message(&mut strict, &mut legacy),
    )
    .await
    {
        panic!("unexpected gossip to legacy peer: {}", extra.kind());
    }
    // Check the reverse direction at the transport. The legacy peer has no whole subscribers.
    for message in messages(&spec) {
        let result = legacy.gossipsub_mut().publish(
            topic(message.kind(), digest),
            message.encode(GossipEncoding::default()),
        );
        assert!(matches!(
            result,
            Err(libp2p::gossipsub::PublishError::NoPeersSubscribedToTopic)
        ));
    }
}

#[tokio::test]
async fn seacast_only_skips_whole_publication_to_a_legacy_peer() {
    tokio::time::timeout(Duration::from_secs(30), exchange_with_legacy_peer())
        .await
        .unwrap();
}

#[tokio::test]
async fn waggle_fork_overlap_retires_only_the_old_digest() {
    let runtime = TestRuntime::default();
    let spec = Arc::new(spec_with_all_forks_enabled());
    let forks = fork_context(ForkName::Pq, &spec);
    let gloas = forks.context_bytes(spec.gloas_fork_epoch.unwrap());
    let pq = forks.current_fork_digest();
    assert_ne!(gloas, pq);
    let path = tempfile::tempdir().unwrap();
    let mut bn = node(&runtime, path.path(), spec, Mode::SeacastOnly).await;
    let payload = |digest| {
        GossipTopic::new(
            GossipKind::ExecutionPayloadSegment,
            GossipEncoding::default(),
            digest,
        )
    };
    let aggregates = |digest| {
        GossipTopic::new(
            GossipKind::BeaconAggregateAndProofSegment,
            GossipEncoding::default(),
            digest,
        )
    };
    bn.subscribe_new_fork_topics(ForkName::Gloas, gloas);
    bn.subscribe_new_fork_topics(ForkName::Pq, pq);
    assert!(bn.is_subscribed(&payload(gloas)));
    assert!(!bn.subscribe(aggregates(gloas)));
    assert!(bn.is_subscribed(&payload(pq)));
    assert!(bn.is_subscribed(&aggregates(pq)));
    bn.unsubscribe_from_fork_topics_except(&[pq]);
    assert!(!bn.is_subscribed(&payload(gloas)));
    assert!(bn.is_subscribed(&payload(pq)));
    assert!(bn.is_subscribed(&aggregates(pq)));
}
