//! The beacon node's host for the SEACAST Waggle binding. A worker owns the
//! state machine and codecs for both object types at each subscribed digest.
pub(super) mod behaviour;
mod ranking;
mod receipts;
mod session;
mod streams;
pub(super) use receipts::{Receipts, Whole};

use super::PubsubMessage;
use crate::{
    GossipTopic, MessageAcceptance, NetworkConfig, TopicHash,
    types::{GossipEncoding, GossipKind},
};
use behaviour::Control;
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use libp2p::{
    PeerId,
    gossipsub::{IdentTopic, MessageId},
};
use seacast_codec::MAX_PLAIN_BODY;
use seacast_gossipsub::Layout;
use ssz::Encode;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use streams::Endpoint;
use tokio::sync::mpsc as tokio_mpsc;
use tokio::sync::{Semaphore, watch};
use types::{EthSpec, ForkContext, SignedAggregateAndProof};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Payload,
    Aggregate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WholeGossip {
    Publish,
    Fallback,
    Disabled,
}

impl Kind {
    pub(super) fn whole_gossip(self, config: &NetworkConfig) -> WholeGossip {
        if config.seacast_only || self == Self::Aggregate {
            WholeGossip::Disabled
        } else if config.seacast_payload_only {
            WholeGossip::Fallback
        } else {
            WholeGossip::Publish
        }
    }

    pub(super) fn from_segment(topic: &GossipKind) -> Option<Self> {
        match topic {
            GossipKind::ExecutionPayloadSegment => Some(Self::Payload),
            GossipKind::BeaconAggregateAndProofSegment => Some(Self::Aggregate),
            _ => None,
        }
    }
    fn segment(self) -> GossipKind {
        match self {
            Self::Payload => GossipKind::ExecutionPayloadSegment,
            Self::Aggregate => GossipKind::BeaconAggregateAndProofSegment,
        }
    }
    fn whole(self) -> GossipKind {
        match self {
            Self::Payload => GossipKind::ExecutionPayload,
            Self::Aggregate => GossipKind::BeaconAggregateAndProof,
        }
    }
    fn layout(self) -> Layout {
        match self {
            Self::Payload => Layout::Payload,
            Self::Aggregate => Layout::Attached,
        }
    }
    fn index(self) -> usize {
        self as usize
    }
    fn topic(self, digest: [u8; 4]) -> TopicHash {
        topic(self.segment(), digest)
    }
    fn enabled(self, config: &NetworkConfig) -> bool {
        match self {
            Self::Payload => config.use_segmented_payloads(),
            Self::Aggregate => config.use_segmented_aggregates(),
        }
    }
}

fn topic(kind: GossipKind, digest: [u8; 4]) -> TopicHash {
    IdentTopic::from(GossipTopic::new(kind, GossipEncoding::SSZSnappy, digest)).hash()
}

fn whole_id(domain: [u8; 4], topic: &TopicHash, bytes: &[u8]) -> MessageId {
    let mut hash = seacast_codec::Sha256::new();
    hash.update(&domain);
    hash.update(&(topic.as_str().len() as u64).to_le_bytes());
    hash.update(topic.as_str().as_bytes());
    hash.update(bytes);
    MessageId::from(&hash.finalize()[..20])
}

fn record_publication<E: EthSpec>(
    msg: &PubsubMessage<E>,
    bytes: &[u8],
    digest: [u8; 4],
    forks: &ForkContext,
    requested: &pq_measurement::Point,
    accepted: bool,
    reason: &str,
) {
    let Some(returned) = pq_measurement::point() else {
        return;
    };
    let topic = GossipTopic::new(
        GossipKind::BeaconAggregateAndProof,
        GossipEncoding::default(),
        digest,
    );
    let id = whole_id(
        forks.spec.message_domain_valid_snappy,
        &IdentTopic::from(topic.clone()).hash(),
        bytes,
    );
    super::Network::record_pq_publication(
        msg,
        &topic,
        requested,
        &returned,
        Some(&format!("0x{}", hex::encode(id.0))),
        reason,
        bytes.len(),
        accepted,
    );
}

// The v1 claim uses a padded SSZ bitlist for a single committee, including its delimiter.
const VOTES: usize = 257;
const DATA: usize = 128;
fn committee_bytes<E: EthSpec>() -> usize {
    E::max_committees_per_slot_pq().div_ceil(8)
}
fn claim_len<E: EthSpec>() -> usize {
    1 + 8 + DATA + committee_bytes::<E>() + VOTES + types::consts::pq::XMSS_SIGNATURE_SIZE as usize
}

fn object_context<E: EthSpec>(msg: &PubsubMessage<E>) -> Option<(Kind, Vec<u8>)> {
    let payload = |slot: u64, root: types::Hash256| {
        let mut context = slot.to_le_bytes().to_vec();
        context.extend_from_slice(root.as_slice());
        (Kind::Payload, context)
    };
    match msg {
        PubsubMessage::ExecutionPayload(s) => Some(payload(
            s.message.payload.slot_number.as_u64(),
            s.message.beacon_block_root,
        )),
        PubsubMessage::ExecutionPayloadPq(s) => Some(payload(
            s.message.payload.slot_number.as_u64(),
            s.message.beacon_block_root,
        )),
        PubsubMessage::AggregateAndProofAttestation(s) => {
            let SignedAggregateAndProof::Pq(s) = s.as_ref() else {
                return None;
            };
            let a = &s.message.aggregate;
            let bits = a.aggregation_bits.as_ssz_bytes();
            if bits.len() > VOTES {
                return None;
            }
            let mut claim = Vec::with_capacity(claim_len::<E>());
            claim.push(1);
            s.message.aggregator_index.ssz_append(&mut claim);
            a.data.ssz_append(&mut claim);
            a.committee_bits.ssz_append(&mut claim);
            let padded = claim.len() + VOTES;
            claim.extend_from_slice(&bits);
            claim.resize(padded, 0);
            s.signature.ssz_append(&mut claim);
            (claim.len() == claim_len::<E>()).then_some((Kind::Aggregate, claim))
        }
        _ => None,
    }
}

type Peers = HashMap<PeerId, [Option<Arc<Endpoint>>; 2]>;
struct Publication {
    kind: Kind,
    ssz: Arc<[u8]>,
    context: Vec<u8>,
    whole_gossip: WholeGossip,
    requested: Option<pq_measurement::Point>,
}
enum Command {
    Receive(Arc<Endpoint>, bool, bool, Vec<u8>),
    Leave(Arc<Endpoint>),
    Reset(Arc<Endpoint>),
    Invalid(Arc<Endpoint>),
    Publish(Publication),
    /// The consensus verdict on a whole message: whether it was accepted.
    Verdict(MessageId, bool),
}

pub(super) enum Action<E: EthSpec> {
    Deliver {
        msg: PubsubMessage<E>,
        source: PeerId,
        topic: TopicHash,
        id: MessageId,
        bytes: Arc<[u8]>,
    },
    Fallback {
        topic: TopicHash,
        bytes: Arc<[u8]>,
    },
    Penalize(PeerId),
}

struct Worker {
    commands: tokio_mpsc::Sender<Command>,
    peers: watch::Sender<Peers>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        for endpoint in self.peers.borrow().values().flatten().flatten() {
            endpoint.close();
        }
    }
}

type Subscription = (
    PeerId,
    Arc<Semaphore>,
    libp2p::Stream,
    Option<streams::Topic>,
);

pub(super) struct Router<E: EthSpec> {
    // Only forks to which the node is actively subscribed have workers.
    pub(super) receipts: Receipts<E>,
    workers: HashMap<[u8; 4], Worker>,
    connected: HashMap<PeerId, Arc<Semaphore>>,
    control: Control,
    handshakes: FuturesUnordered<BoxFuture<'static, Subscription>>,
    streams: streams::StreamTasks,
    traffic: Option<Arc<pq_measurement::traffic::Collector>>,
    pub(super) subscribed: HashSet<([u8; 4], Kind)>,
    output: tokio_mpsc::Sender<Action<E>>,
    input: tokio_mpsc::Receiver<Action<E>>,
    genesis: u64,
    slot_duration: Duration,
    max_body: usize,
    config: Arc<NetworkConfig>,
    forks: Arc<ForkContext>,
    pub(super) refresh: tokio::time::Interval,
}

impl<E: EthSpec> Router<E> {
    pub(super) fn new(
        config: Arc<NetworkConfig>,
        forks: Arc<ForkContext>,
        genesis: u64,
        slot_duration: Duration,
        max_body: usize,
        control: Control,
        traffic: Option<Arc<pq_measurement::traffic::Collector>>,
    ) -> Self {
        let (output, input) = tokio_mpsc::channel(64);
        let mut refresh = tokio::time::interval(Duration::from_millis(100));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self {
            connected: HashMap::new(),
            control,
            traffic,
            handshakes: FuturesUnordered::new(),
            streams: streams::StreamTasks::new(),
            receipts: Receipts::new(slot_duration),
            workers: HashMap::new(),
            subscribed: HashSet::new(),
            output,
            input,
            genesis,
            slot_duration,
            max_body,
            config,
            forks,
            refresh,
        }
    }

    pub(super) fn subscribe(&mut self, digest: [u8; 4], kind: Kind) -> bool {
        let fork = self.forks.get_fork_from_context_bytes(digest);
        if !kind.enabled(&self.config)
            || !fork.is_some_and(|fork| match kind {
                Kind::Payload => fork.gloas_enabled(),
                Kind::Aggregate => *fork == types::ForkName::Pq,
            })
        {
            return false;
        }
        if self.subscribed.contains(&(digest, kind)) {
            return true;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = self.workers.entry(digest) {
            let (tx, rx) = tokio_mpsc::channel(64);
            let (peers, snapshots) = watch::channel(Peers::new());
            let (output, forks) = (self.output.clone(), self.forks.clone());
            let (genesis, duration, limit) = (self.genesis, self.slot_duration, self.max_body);
            let uplink = self.config.seacast_uplink_mbps.unwrap_or(50);
            let runtime = tokio::runtime::Handle::current();
            if let Err(error) = std::thread::Builder::new()
                .name("seacast".into())
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    session::Session::<E>::new(
                        digest,
                        genesis,
                        duration,
                        limit,
                        uplink,
                        forks.spec.message_domain_valid_snappy,
                    )
                    .run(rx, snapshots, runtime, output, forks)
                })
            {
                tracing::error!(%error, "Could not start Waggle worker");
                return false;
            }
            slot.insert(Worker {
                commands: tx,
                peers,
            });
        }
        self.subscribed.insert((digest, kind));
        for peer in self.connected.keys() {
            self.open(*peer, digest, kind);
        }
        true
    }

    fn traffic_for(&self, digest: [u8; 4], kind: Kind) -> Option<super::pq_traffic::WaggleTraffic> {
        let collector = self.traffic.as_ref()?;
        (kind == Kind::Aggregate)
            .then(|| super::pq_traffic::WaggleTraffic::new(collector.clone(), kind.topic(digest)))
    }

    fn open(&self, peer: PeerId, digest: [u8; 4], kind: Kind) {
        if let Some(worker) = self.workers.get(&digest) {
            let ep = Endpoint::open(
                peer,
                kind,
                digest,
                &self.control,
                &worker.commands,
                self.traffic_for(digest, kind),
                &self.streams,
                !self.config.seacast_waggle_control_stream,
            );
            worker
                .peers
                .send_modify(|peers| peers.entry(peer).or_default()[kind.index()] = Some(ep));
        }
    }

    pub(super) fn retain_digests(&mut self, keep: &[[u8; 4]]) {
        self.subscribed.retain(|(digest, _)| keep.contains(digest));
        self.workers.retain(|digest, _| keep.contains(digest));
    }
    pub(super) fn unsubscribe(&mut self, digest: [u8; 4], kind: Kind) -> bool {
        if !self.subscribed.remove(&(digest, kind)) {
            return false;
        }
        if !self.subscribed.iter().any(|(d, _)| *d == digest) {
            self.workers.remove(&digest);
        } else if let Some(w) = self.workers.get(&digest) {
            w.peers.send_modify(|peers| {
                for lanes in peers.values_mut() {
                    if let Some(ep) = lanes[kind.index()].take() {
                        ep.close()
                    }
                }
            });
        }
        true
    }
    pub(super) fn connected(&mut self, peer: PeerId) {
        if self.connected.contains_key(&peer) {
            return;
        }
        // Two lanes for each of two kinds across overlapping forks.
        self.connected.insert(peer, Arc::new(Semaphore::new(8)));
        for &(digest, kind) in &self.subscribed {
            self.open(peer, digest, kind);
        }
    }
    pub(super) fn disconnected(&mut self, peer: PeerId) {
        self.connected.remove(&peer);
        for worker in self.workers.values() {
            worker.peers.send_modify(|peers| {
                if let Some(lanes) = peers.remove(&peer) {
                    for ep in lanes.into_iter().flatten() {
                        ep.close();
                    }
                }
            });
        }
    }
    pub(super) fn joined(&self, peer: PeerId, digest: [u8; 4], kind: Kind) -> bool {
        self.workers.get(&digest).is_some_and(|w| {
            w.peers
                .borrow()
                .get(&peer)
                .and_then(|eps| eps[kind.index()].as_ref())
                .is_some_and(|ep| ep.is_joined())
        })
    }

    pub(super) fn incoming_stream(&mut self, peer: PeerId, mut stream: libp2p::Stream) {
        let Some(connection) = self.connected.get(&peer).cloned() else {
            return;
        };
        let Ok(permit) = connection.clone().try_acquire_owned() else {
            return;
        };
        self.handshakes.push(
            async move {
                let _permit = permit;
                let topic = streams::subscription(&mut stream).await;
                (peer, connection, stream, topic)
            }
            .boxed(),
        );
    }

    fn accept(&self, (peer, connection, stream, topic): Subscription) {
        let Some(topic) = topic else { return };
        if !self
            .connected
            .get(&peer)
            .is_some_and(|current| Arc::ptr_eq(current, &connection))
        {
            return;
        }
        if let Some(w) = self.workers.get(&topic.digest)
            && let Some(ep) = w
                .peers
                .borrow()
                .get(&peer)
                .and_then(|eps| eps[topic.kind.index()].as_ref())
        {
            ep.read::<E>(stream, topic, w.commands.clone(), &self.streams);
        }
    }

    /// The consensus verdict on the whole message `id`, for the group decoded
    /// to it.
    pub(super) fn verdict(&self, id: &MessageId, verdict: MessageAcceptance) {
        let passed = verdict == MessageAcceptance::Accept;
        for worker in self.workers.values() {
            let command = Command::Verdict(id.clone(), passed);
            if worker.commands.try_send(command).is_err() {
                tracing::warn!(%id, "SEACAST verdict was not queued");
            }
        }
    }

    /// The verdict on a whole copy stands for a reconstruction of it.
    pub(super) fn whole_verdict(&mut self, id: &MessageId, verdict: MessageAcceptance) {
        if self.receipts.whole_validated(id, verdict) {
            self.verdict(id, verdict);
        }
    }

    pub(super) fn subscribed_kind(&self, msg: &PubsubMessage<E>, digest: [u8; 4]) -> Option<Kind> {
        let expected = match msg {
            PubsubMessage::AggregateAndProofAttestation(s)
                if matches!(s.as_ref(), SignedAggregateAndProof::Pq(_)) =>
            {
                Kind::Aggregate
            }
            PubsubMessage::ExecutionPayload(_) | PubsubMessage::ExecutionPayloadPq(_) => {
                Kind::Payload
            }
            _ => return None,
        };
        (expected.enabled(&self.config) && self.subscribed.contains(&(digest, expected)))
            .then_some(expected)
    }

    /// Returns true when the publication policy suppresses the ordinary whole publish.
    pub(super) fn publish(&self, msg: &PubsubMessage<E>, bytes: &[u8], digest: [u8; 4]) -> bool {
        let Some(expected) = self.subscribed_kind(msg, digest) else {
            // Includes startup, fork transitions, and aggregates with no segment representation.
            return self.config.seacast_only && msg.kind().is_whole_payload_or_aggregate();
        };
        let whole_gossip = expected.whole_gossip(&self.config);
        let requested = (expected == Kind::Aggregate)
            .then(pq_measurement::point)
            .flatten();
        let failed = || {
            if let Some(stamp) = &requested {
                record_publication(msg, bytes, digest, &self.forks, stamp, false, "other");
            }
        };
        let Some((kind, context)) = object_context(msg) else {
            failed();
            return whole_gossip == WholeGossip::Disabled;
        };

        let Some(worker) = self.workers.get(&digest) else {
            failed();
            return whole_gossip == WholeGossip::Disabled;
        };
        let accepted = !bytes.is_empty()
            && bytes.len() <= self.max_body.min(MAX_PLAIN_BODY)
            && worker
                .commands
                .try_send(Command::Publish(Publication {
                    kind,
                    ssz: Arc::from(bytes),
                    context,
                    whole_gossip,
                    requested: requested.clone(),
                }))
                .is_ok();
        if !accepted {
            failed();
            tracing::warn!(?kind, "SEACAST publication was not queued");
        }
        whole_gossip == WholeGossip::Disabled || (whole_gossip == WholeGossip::Fallback && accepted)
    }
}

pub(super) enum Wake<E: EthSpec> {
    Refresh,
    Action(Action<E>),
}
pub(super) async fn poll<E: EthSpec>(router: &mut Option<Router<E>>) -> Wake<E> {
    let Some(router) = router else {
        return std::future::pending().await;
    };
    loop {
        tokio::select! {
            Some(()) = router.streams.next(), if !router.streams.is_empty() => {},
            Some(result) = router.handshakes.next(), if !router.handshakes.is_empty() => router.accept(result),
            _ = router.refresh.tick() => return Wake::Refresh,
            Some(action) = router.input.recv() => return Wake::Action(action),
        }
    }
}
