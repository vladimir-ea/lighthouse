//! The beacon node's host for the SEACAST GossipSub binding. A worker owns the
//! state machine and codecs for both object types at each subscribed digest.
mod ranking;
mod receipts;
mod session;
pub(super) use receipts::{Receipts, Whole};

use super::{Gossipsub, PubsubMessage};
use crate::{
    GossipTopic, NetworkConfig, TopicHash,
    types::{GossipEncoding, GossipKind},
};
use libp2p::{
    PeerId,
    gossipsub::{IdentTopic, MessageId, RoutedOutput, RoutedRpc},
};
use seacast_codec::MAX_PLAIN_BODY;
use seacast_gossipsub::Layout;
use ssz::Encode;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, mpsc},
    time::Duration,
};
use tokio::sync::mpsc as tokio_mpsc;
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

type Peers = [Vec<(PeerId, bool)>; 2];
struct Publication {
    kind: Kind,
    ssz: Arc<[u8]>,
    context: Vec<u8>,
    whole_gossip: WholeGossip,
    requested: Option<pq_measurement::Point>,
}
enum Command {
    Peers(Peers),
    Receive(PeerId, RoutedRpc),
    Publish(Publication),
}
/// The chunks of a batch the gossip layer refused: their peers are not told
/// their groups' claims.
pub(super) struct Refused {
    pub(super) peer: PeerId,
    pub(super) groups: Vec<seacast_core::GroupId>,
}

pub(super) enum Action<E: EthSpec> {
    Write {
        peer: PeerId,
        topic: TopicHash,
        item: RoutedOutput,
        reply: mpsc::SyncSender<bool>,
    },
    /// Writes to one peer, in order, in one pass. Nothing waits on it: the
    /// chunks refused, if any, come back on `refused`.
    WriteBatch {
        peer: PeerId,
        items: Vec<(TopicHash, RoutedOutput)>,
        /// The item index and group of each chunk among `items`.
        chunks: Vec<(usize, seacast_core::GroupId)>,
        refused: mpsc::Sender<Refused>,
    },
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

pub(super) struct Router<E: EthSpec> {
    // Only forks to which the node is actively subscribed have workers.
    pub(super) receipts: Receipts<E>,
    workers: HashMap<[u8; 4], (mpsc::SyncSender<Command>, Option<Peers>)>,
    subscribed: HashSet<([u8; 4], Kind)>,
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
    ) -> Option<Self> {
        if !config.use_segmented_aggregates() && !config.use_segmented_payloads() {
            return None;
        }
        let (output, input) = tokio_mpsc::channel(64);
        let mut refresh = tokio::time::interval(Duration::from_millis(100));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Some(Self {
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
        })
    }

    pub(super) fn update(&mut self, gs: &Gossipsub) {
        self.subscribed.clear();
        let mut snapshots = HashMap::<[u8; 4], Peers>::new();
        for t in gs.topics() {
            let Ok(decoded) = GossipTopic::decode(t.as_str()) else {
                continue;
            };
            let kind = match decoded.kind() {
                GossipKind::ExecutionPayloadSegment => Kind::Payload,
                GossipKind::BeaconAggregateAndProofSegment => Kind::Aggregate,
                _ => continue,
            };
            self.subscribed.insert((decoded.fork_digest, kind));
            snapshots.entry(decoded.fork_digest).or_default()[kind.index()] =
                gs.routed_peers(t).collect();
        }
        self.workers
            .retain(|digest, _| snapshots.contains_key(digest));
        for (digest, peers) in snapshots {
            if !self.workers.contains_key(&digest) {
                let (tx, rx) = mpsc::sync_channel(64);
                let (output, forks) = (self.output.clone(), self.forks.clone());
                let (genesis, slot, max_body) = (self.genesis, self.slot_duration, self.max_body);
                let uplink = self.config.seacast_uplink_mbps.unwrap_or(50);
                if let Err(e) = std::thread::Builder::new()
                    .stack_size(16 * 1024 * 1024)
                    .name("seacast".into())
                    .spawn(move || {
                        session::Session::<E>::new(
                            digest,
                            genesis,
                            slot,
                            max_body,
                            uplink,
                            forks.spec.message_domain_valid_snappy,
                        )
                        .run(rx, output, forks);
                    })
                {
                    tracing::error!(%e, "Unable to start SEACAST worker");
                    continue;
                }
                self.workers.insert(digest, (tx, None));
            }
            if let Some((worker, last)) = self.workers.get_mut(&digest)
                && last.as_ref() != Some(&peers)
            {
                match worker.try_send(Command::Peers(peers.clone())) {
                    Ok(()) => *last = Some(peers),
                    Err(mpsc::TrySendError::Full(_)) => {}
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        self.workers.remove(&digest);
                    }
                }
            }
        }
    }

    pub(super) fn receive(&self, peer: PeerId, rpc: RoutedRpc) {
        let mut frames = HashMap::new();
        for m in rpc.messages {
            if let Ok(topic) = GossipTopic::decode(m.topic.as_str()) {
                frames
                    .entry(topic.fork_digest)
                    .or_insert_with(RoutedRpc::default)
                    .messages
                    .push(m);
            }
        }
        for (t, ids) in rpc.ihave {
            if let Ok(topic) = GossipTopic::decode(t.as_str()) {
                frames
                    .entry(topic.fork_digest)
                    .or_default()
                    .ihave
                    .push((t, ids));
            }
        }
        for (digest, (worker, _)) in &self.workers {
            let received = frames.remove(digest);
            if received.is_none() && rpc.iwant.is_empty() && rpc.idontwant.is_empty() {
                continue;
            }
            let mut frame = received.unwrap_or_default();
            frame.iwant.clone_from(&rpc.iwant);
            frame.idontwant.clone_from(&rpc.idontwant);
            let _ = worker.try_send(Command::Receive(peer, frame));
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

        let Some((worker, _)) = self.workers.get(&digest) else {
            failed();
            return whole_gossip == WholeGossip::Disabled;
        };
        let accepted = !bytes.is_empty()
            && bytes.len() <= self.max_body.min(MAX_PLAIN_BODY)
            && worker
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
    tokio::select! {
        _ = router.refresh.tick() => Wake::Refresh,
        Some(action) = router.input.recv() => Wake::Action(action),
    }
}
