//! Adapter between a fork's GossipSub subscriptions and the SEACAST state machine.
use super::*;
use seacast_codec::{ArcBufferPool, Sha256, SnappyBlockCompressor, build_group, snappy};
use seacast_core::{
    Ask, BoundedDeferredStore, Bytes32, ChunkMsg, DecodeJob, DispatchOutcome, GroupId, NodeConfig,
    NodeId, PeerId as Link, PenaltyReason, PreallocVec, RuntimeEnv, SeacastNode, Shape,
    SourceOffers, SplitMix64, TimerEvent, TypeCodec, TypeId, ValidationResult, Want,
};
use seacast_gossipsub::{
    Inbound, MAX_HAVE_STRING, PayloadCatalog, PayloadCodec, PayloadHost, TopicCatalogs, attach,
    chunk_id_on, holding_string, message_id_of, offer_string, read_holding, read_offer, read_want,
    split_attached, topic_group, topic_join, want_strings,
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet, VecDeque},
    marker::PhantomData,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Body = Arc<[u8]>;
type Chunk = ChunkMsg<Body>;
type Catalog = TopicCatalogs<Host, PayloadCodec<ArcBufferPool, Body>>;
const KINDS: [Kind; 2] = [Kind::Payload, Kind::Aggregate];

struct Group {
    context: Vec<u8>,
    source: Option<PeerId>,
    published: bool,
    told: HashSet<PeerId>,
    slot: u64,
}
/// Group keys remembered past their slot end, per kind.
const DROPPED_KEYS: usize = 256;

struct Host {
    groups: HashMap<GroupId, Group>,
    /// The groups dropped at the last slot ends, oldest first. A chunk of one
    /// is late: it is not admitted again, which would take a slot's quota.
    dropped: VecDeque<Bytes32>,
    ids: HashMap<Link, NodeId>,
    deadline: f64,
}

// The experimental beacon forks carry no descriptor commitment in the block.
// Use the same bounded, first-seen admission as the other devnet clients.
impl PayloadHost for Host {
    fn authenticate(&mut self, group: &GroupId, _: &Bytes32, _: &[u8]) -> ValidationResult {
        if self.groups.contains_key(group) {
            ValidationResult::Accept
        } else {
            ValidationResult::Ignore
        }
    }
    fn authenticable(&self, group: &GroupId) -> bool {
        self.groups.contains_key(group)
    }
    fn deadline(&self, _: &GroupId, _: &[u8]) -> Option<f64> {
        Some(self.deadline)
    }
    fn node_id(&self, peer: Link) -> NodeId {
        self.ids.get(&peer).copied().unwrap_or_default()
    }
}

struct Env {
    start: Instant,
    timers: BinaryHeap<Reverse<(Instant, u64, TimerEvent)>>,
    sequence: u64,
    jobs: Vec<(GroupId, Shape, Vec<Chunk>)>,
    delivered: Vec<(GroupId, Body)>,
    penalties: HashSet<Link>,
}
impl RuntimeEnv<Body> for Env {
    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }
    fn schedule_after(&mut self, delay: f64, event: TimerEvent) {
        let Ok(delay) = Duration::try_from_secs_f64(delay.max(0.0)) else {
            return;
        };
        if let Some(due) = Instant::now().checked_add(delay) {
            self.sequence = self.sequence.wrapping_add(1);
            self.timers.push(Reverse((due, self.sequence, event)));
        }
    }
    fn start_decode(&mut self, group: GroupId, job: DecodeJob<'_, Body>) {
        self.jobs.push((group, *job.shape, job.chunks.to_vec()));
    }
    fn deliver(&mut self, group: GroupId, bytes: Body) {
        self.delivered.push((group, bytes));
    }
    fn penalise(&mut self, peer: Link, reason: PenaltyReason) {
        tracing::warn!(link = ?peer, ?reason, "SEACAST penalty");
        // An ask overtaken by the asker's own holding: logged at receipt,
        // not scored, as Prysm's binding does.
        if reason == PenaltyReason::AskedForClaimedChunk {
            return;
        }
        self.penalties.insert(peer);
    }
}

struct Peer {
    id: PeerId,
    // None is unsubscribed. Some(true) is in the mesh.
    subscriptions: [Option<bool>; 2],
}

pub(super) struct Session<E: EthSpec> {
    node: SeacastNode<Body>,
    ranking: ranking::Ranking,
    deferred_writes: HashMap<GroupId, Vec<(PeerId, u32)>>,
    catalog: Catalog,
    env: Env,
    rng: SplitMix64,
    deferred: BoundedDeferredStore,
    peers: HashMap<Link, Peer>,
    topics: [TopicHash; 2],
    digest: [u8; 4],
    message_domain: [u8; 4],
    genesis: u64,
    slot_duration: Duration,
    wall_slot: u64,
    max_body: usize,
    max_peers: usize,
    heartbeat: f64,
    /// Where the network service returns the chunks it refused.
    refused_tx: mpsc::Sender<Refused>,
    refused_rx: mpsc::Receiver<Refused>,
    _spec: PhantomData<E>,
}
impl<E: EthSpec> Session<E> {
    pub(super) fn new(
        digest: [u8; 4],
        genesis: u64,
        slot_duration: Duration,
        max_body: usize,
        uplink: u32,
        message_domain: [u8; 4],
    ) -> Self {
        let config = NodeConfig {
            uplink_bps: f64::from(uplink) * 1e6,
            source_offers: SourceOffers::Publish,
            order_key: rand::random(),
            ..NodeConfig::default()
        };
        let topics = KINDS.map(|kind| kind.topic(digest));
        let types = KINDS
            .into_iter()
            .zip(&topics)
            .map(|(kind, topic)| {
                let object_type = TypeId(kind as u8);
                let host = Host {
                    groups: HashMap::new(),
                    dropped: VecDeque::with_capacity(DROPPED_KEYS),
                    ids: HashMap::new(),
                    deadline: 0.0,
                };
                let codec = PayloadCodec::with_layout(
                    object_type,
                    kind.layout(),
                    ArcBufferPool,
                    topic.as_str().as_bytes(),
                );
                PayloadCatalog::of(object_type, host, codec, digest)
            })
            .collect();
        let mut env = Env {
            start: Instant::now(),
            timers: BinaryHeap::new(),
            sequence: 0,
            jobs: vec![],
            delivered: vec![],
            penalties: HashSet::new(),
        };
        env.schedule_after(config.heartbeat, TimerEvent::Heartbeat);
        let (refused_tx, refused_rx) = mpsc::channel();
        Self {
            refused_tx,
            refused_rx,
            ranking: Default::default(),
            deferred_writes: HashMap::new(),
            max_peers: config.capacities.max_peers,
            heartbeat: config.heartbeat,
            node: SeacastNode::new(config),
            catalog: TopicCatalogs::new(types),
            env,
            rng: SplitMix64::new(rand::random()),
            deferred: BoundedDeferredStore::default(),
            peers: HashMap::new(),
            topics,
            digest,
            message_domain,
            genesis,
            slot_duration,
            wall_slot: 0,
            max_body,
            _spec: PhantomData,
        }
    }

    fn tick(&mut self) {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(Duration::from_secs(self.genesis));
        let duration = self.slot_duration.as_millis().max(1);
        let slot = (elapsed.as_millis() / duration) as u64;
        let remaining = duration - elapsed.as_millis() % duration;
        let deadline = self.env.now() + remaining as f64 / 1000.0;
        for of in &mut self.catalog.types {
            if slot != self.wall_slot {
                let node = &self.node;
                let dropped = &mut of.host.dropped;
                of.host.groups.retain(|g, group| {
                    let keep = group.slot == slot;
                    if !keep {
                        if dropped.len() == DROPPED_KEYS {
                            dropped.pop_front();
                        }
                        dropped.push_back(g.key);
                    }
                    if !keep && group.source.is_some() {
                        tracing::info!(
                            t = g.type_id.0,
                            group = %format_args!("{:016x}", key8(&g.key)),
                            slot = group.slot,
                            state = ?node.group_state(g),
                            told = group.told.len(),
                            "SEACAST group dropped at slot end"
                        );
                    }
                    keep
                });
            }
            of.host.deadline = deadline;
        }
        if slot != self.wall_slot {
            self.ranking.clear();
            self.deferred_writes.clear();
        }
        self.wall_slot = slot;
        while self
            .env
            .timers
            .peek()
            .is_some_and(|Reverse((at, ..))| *at <= Instant::now())
        {
            let Some(Reverse((_, _, event))) = self.env.timers.pop() else {
                break;
            };
            if event == TimerEvent::Heartbeat {
                self.env
                    .schedule_after(self.heartbeat, TimerEvent::Heartbeat);
            }
            self.node.on_timer(
                event,
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
    }

    fn subscriptions(&mut self, peers: Peers) {
        let mut wanted = HashMap::<PeerId, [Option<bool>; 2]>::new();
        for (kind, peers) in KINDS.into_iter().zip(peers) {
            for (peer, mesh) in peers {
                wanted.entry(peer).or_default()[kind.index()] = Some(mesh);
            }
        }
        // Keep the mesh first when more subscribers qualify than the node's peer table holds.
        if wanted.len() > self.max_peers {
            let present: HashSet<_> = self.peers.values().map(|p| p.id).collect();
            let mut priority: Vec<_> = wanted
                .iter()
                .map(|(&peer, topics)| {
                    (
                        !topics.contains(&Some(true)),
                        !present.contains(&peer),
                        peer,
                    )
                })
                .collect();
            priority.sort_unstable();
            for (_, _, peer) in priority.into_iter().skip(self.max_peers) {
                wanted.remove(&peer);
            }
        }
        self.peers.retain(|id, peer| {
            if wanted.contains_key(&peer.id) {
                return true;
            }
            for writes in self.deferred_writes.values_mut() {
                writes.retain(|(recipient, _)| *recipient != peer.id);
            }
            self.node
                .disconnect_peer(*id, &mut self.env, &mut self.deferred);
            for of in &mut self.catalog.types {
                of.host.ids.remove(id);
                for group in of.host.groups.values_mut() {
                    group.told.remove(&peer.id);
                }
            }
            false
        });
        for (peer, subscriptions) in wanted {
            let link = self
                .peers
                .iter()
                .find_map(|(id, p)| (p.id == peer).then_some(*id));
            let link = match link {
                Some(link) => link,
                None => {
                    let Some(link) =
                        (0..self.max_peers as Link).find(|i| !self.peers.contains_key(i))
                    else {
                        continue;
                    };
                    let mut hash = Sha256::new();
                    hash.update(&peer.to_bytes());
                    let node_id = hash.finalize();
                    for of in &mut self.catalog.types {
                        of.host.ids.insert(link, node_id);
                    }
                    self.node
                        .connect_peer(link, true, &mut self.env, &self.catalog);
                    self.peers.insert(
                        link,
                        Peer {
                            id: peer,
                            subscriptions: [None; 2],
                        },
                    );
                    link
                }
            };
            let Some(record) = self.peers.get_mut(&link) else {
                continue;
            };
            for (i, &new) in subscriptions.iter().enumerate() {
                let old = record.subscriptions[i];
                let t = TypeId(i as u8);
                if old.is_none() && new.is_some() {
                    self.node.on_join(
                        link,
                        topic_join(t, self.digest),
                        &mut self.env,
                        &self.catalog,
                    );
                }
                if new == Some(true) && (old != new || !self.node.is_linked(link, t)) {
                    self.node
                        .relation_added(link, t, 0, 0, &mut self.env, &self.catalog);
                }
                if old == Some(true) && new != old {
                    self.node.relation_removed(link, t, 0, 0);
                }
                if new.is_none() && old.is_some() {
                    self.node.on_leave(link, t);
                }
            }
            record.subscriptions = subscriptions;
        }
    }

    /// Logs each index of `want` that the asker's own holding names: on record
    /// from an earlier RPC (`before`), or in this RPC (`same`), whose holdings
    /// the core applies before its asks. Either is penalised by the core.
    fn log_claimed_asks(
        &self,
        peer: PeerId,
        link: Link,
        want: &Want,
        in_rpc: impl Fn(&GroupId, u32) -> bool,
    ) {
        let record = self.node.pairs.peer_has(&(link, want.group));
        for i in want.bits.iter() {
            let before = record.is_some_and(|e| e.has(i));
            let same = in_rpc(&want.group, i);
            if !before && !same {
                continue;
            }
            let key = u64::from_be_bytes(want.group.key[..8].try_into().unwrap_or_default());
            tracing::warn!(
                %peer,
                t = want.group.type_id.0,
                group = %format_args!("{key:016x}"),
                index = i,
                before,
                same,
                held = self.node.held(Ask::new(want.group, i)),
                claim_all = record.is_some_and(|e| e.claim_all),
                complete = record.is_some_and(|e| e.complete),
                ttl = record.map_or(0, |e| e.ttl),
                standing = want.standing,
                hops = want.hops,
                "SEACAST ask for claimed chunk"
            );
        }
    }

    /// `Err`: the step the chunk failed at.
    fn read_chunk(
        &mut self,
        kind: Kind,
        peer: PeerId,
        wire: &[u8],
    ) -> Result<Option<Chunk>, &'static str> {
        let layout = kind.layout();
        let max_size = layout.max_frame()
            + if kind == Kind::Aggregate {
                2 + claim_len::<E>()
            } else {
                0
            };
        if wire.len() > snap::raw::max_compress_len(max_size) {
            return Err("wire length");
        }
        let bytes = snappy::decompress(wire, max_size).ok_or("snappy")?;
        let (claim, frame) = match layout {
            Layout::Payload => (&[][..], bytes.as_slice()),
            Layout::Attached => split_attached(&bytes).ok_or("attachment")?,
        };
        let of = &mut self.catalog.types[kind.index()];
        let chunk = of
            .codec
            .read_frame(Arc::from(frame), wire.len() as u32)
            .ok_or("frame")?;
        if !of.codec.check(&chunk) {
            return Err("check");
        }
        if PayloadCodec::check_proof(&of.codec, &chunk) != ValidationResult::Accept {
            return Err("proof");
        }
        let limit = if kind == Kind::Aggregate {
            self.max_body
                .min(E::max_signed_aggregate_and_proof_size_pq())
        } else {
            self.max_body
        };
        let descriptor = layout.split(frame, &[]).ok_or("descriptor")?.descriptor;
        if descriptor.total_length > snap::raw::max_compress_len(limit) as u64 {
            return Ok(None);
        }
        let context = if kind == Kind::Payload {
            of.codec.context(&chunk)
        } else {
            claim
        };
        if !of.host.groups.contains_key(&chunk.group) {
            if of.host.dropped.contains(&chunk.group.key) {
                return Ok(None);
            }
            if kind == Kind::Aggregate
                && (context.first() != Some(&1) || context.len() != claim_len::<E>())
            {
                return Ok(None);
            }
            let quota = if kind == Kind::Payload { 2 } else { 64 };
            if of
                .host
                .groups
                .values()
                .filter(|g| g.source.is_some())
                .count()
                >= quota
            {
                tracing::warn!(
                    %peer,
                    ?kind,
                    group = %format_args!("{:016x}", key8(&chunk.group.key)),
                    quota,
                    "SEACAST group refused: quota"
                );
                return Ok(None);
            }
            tracing::info!(
                %peer,
                ?kind,
                group = %format_args!("{:016x}", key8(&chunk.group.key)),
                slot = self.wall_slot,
                index = chunk.index,
                "SEACAST group admitted"
            );
            if kind == Kind::Aggregate {
                self.ranking.insert::<E>(chunk.group, context, false);
            }
            of.host.groups.insert(
                chunk.group,
                Group {
                    context: context.to_vec(),
                    source: Some(peer),
                    published: false,
                    told: HashSet::new(),
                    slot: self.wall_slot,
                },
            );
        }
        let Some(group) = of.host.groups.get_mut(&chunk.group) else {
            return Ok(None);
        };
        if !context.is_empty() && group.context != context {
            return Ok(None);
        }
        group.told.insert(peer);
        Ok(Some(chunk))
    }

    fn known(&self, peer: Link, key: Bytes32) -> Option<GroupId> {
        let subscriptions = &self.peers.get(&peer)?.subscriptions;
        KINDS.into_iter().find_map(|kind| {
            let group = topic_group(TypeId(kind as u8), key);
            (subscriptions[kind.index()].is_some()
                && self.catalog.types[kind.index()]
                    .host
                    .groups
                    .contains_key(&group))
            .then_some(group)
        })
    }

    fn receive(&mut self, peer: PeerId, rpc: RoutedRpc) {
        let Some((link, subscriptions)) = self
            .peers
            .iter()
            .find_map(|(&id, p)| (p.id == peer).then_some((id, p.subscriptions)))
        else {
            return;
        };
        let mut frame = Inbound::new();
        macro_rules! sink {
            () => {
                |rpc, offered| {
                    self.node.on_frame_part(
                        link,
                        rpc,
                        offered,
                        &mut self.env,
                        &mut self.catalog,
                        &mut self.rng,
                        &mut self.deferred,
                    )
                }
            };
        }
        for message in rpc.messages {
            let Some(kind) = KINDS.into_iter().find(|k| {
                self.topics[k.index()] == message.topic && subscriptions[k.index()].is_some()
            }) else {
                continue;
            };
            match self.read_chunk(kind, peer, &message.data) {
                Ok(Some(chunk)) => frame.chunk(chunk, &mut sink!()),
                Ok(None) => {}
                Err(step) => {
                    tracing::warn!(%peer, ?kind, step, len = message.data.len(), "Invalid SEACAST chunk");
                    self.env.penalties.insert(link);
                }
            }
        }
        for (topic, ids) in rpc.ihave {
            let Some(kind) = KINDS
                .into_iter()
                .find(|k| self.topics[k.index()] == topic && subscriptions[k.index()].is_some())
            else {
                continue;
            };
            for id in ids {
                if let Some(mut offer) = read_offer(&id.0) {
                    offer.group.type_id = TypeId(kind as u8);
                    frame.offer(offer, &mut sink!());
                }
            }
        }
        for id in rpc.iwant {
            let hops = self.catalog.types[0].params.route_hops;
            if let Some(mut want) = read_want(&id.0, hops)
                && let Some(group) = self.known(link, want.group.key)
            {
                want.group = group;
                if !want.probe {
                    let in_rpc = |g: &GroupId, i: u32| {
                        rpc.idontwant
                            .iter()
                            .filter_map(|id| read_holding(&id.0))
                            .any(|h| h.group.key == g.key && h.bits.has(i))
                    };
                    self.log_claimed_asks(peer, link, &want, in_rpc);
                }
                frame.want(want, &mut sink!());
            }
        }
        let mut unwanted = Vec::new();
        for id in rpc.idontwant {
            if let Some(mut holding) = read_holding(&id.0) {
                if let Some(group) = self.known(link, holding.group.key) {
                    holding.group = group;
                    if let Some(g) = self.catalog.types[group.type_id.0 as usize]
                        .host
                        .groups
                        .get_mut(&group)
                    {
                        g.told.insert(peer);
                    }
                    frame.holding(holding, &mut sink!());
                }
            } else if let Some(key) = id.0.first_chunk()
                && let Some(group) = self.known(link, *key)
                && let Some(id) = chunk_id_on(group.type_id, &id.0)
            {
                unwanted.push(id);
            }
        }
        frame.finish(&mut sink!());
        for id in unwanted {
            self.node.note_unwanted(link, id);
        }
    }

    fn publish(&mut self, p: &Publication) -> Option<GroupId> {
        if (p.kind == Kind::Aggregate && p.ssz.len() > E::max_signed_aggregate_and_proof_size_pq())
            || p.ssz.is_empty()
            || p.ssz.len() > self.max_body.min(MAX_PLAIN_BODY)
        {
            return None;
        }
        let kind = p.kind;
        let of = &mut self.catalog.types[kind.index()];
        let context = p.context.get(..kind.layout().context_len())?;
        let (descriptor, shards) = build_group(&p.ssz, &mut ArcBufferPool, &SnappyBlockCompressor);
        let chunks = of.codec.build_chunks(context, &descriptor, &shards);
        let group = chunks.first()?.group;
        if of.host.groups.get(&group).is_some_and(|g| g.published) {
            return Some(group);
        }
        // Reserve capacity for local proposals even when the inbound quota is full.
        if of.host.groups.len() >= (if kind == Kind::Payload { 4 } else { 128 }) {
            return None;
        }
        if kind == Kind::Aggregate {
            self.ranking.insert::<E>(group, &p.context, true);
        }
        of.host.groups.insert(
            group,
            Group {
                context: p.context.clone(),
                source: None,
                published: false,
                told: HashSet::new(),
                slot: self.wall_slot,
            },
        );
        self.node.publish(
            group,
            Shape {
                n: descriptor.n(),
                k: descriptor.k(),
            },
            &chunks,
            &mut self.env,
            &self.catalog,
            &mut self.rng,
        );
        Some(group)
    }

    fn validate(&mut self, output: &tokio_mpsc::Sender<Action<E>>, forks: &ForkContext) {
        // All inbound chunks were proof-checked before reserving group metadata.
        while let Some((link, chunk)) = self.node.pop_unverified() {
            self.node.on_validated(
                link,
                chunk,
                ValidationResult::Accept,
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
        for (group, shape, available) in std::mem::take(&mut self.env.jobs) {
            let mut rebuilt = PreallocVec::with_capacity(shape.n as usize);
            let body = self
                .catalog
                .decode(&group, &available, &shape, &mut rebuilt);
            if body.is_none() {
                self.ranking.settle(group, false);
            }
            tracing::info!(
                t = group.type_id.0,
                group = %format_args!("{:016x}", key8(&group.key)),
                chunks = available.len(),
                ok = body.is_some(),
                "SEACAST group decoded"
            );
            self.node.on_decoded(
                group,
                body,
                rebuilt.as_slice(),
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
            );
        }
        for (group, body) in self.env.delivered.drain(..) {
            let Some(kind) = KINDS.get(group.type_id.0 as usize).copied() else {
                continue;
            };
            let Some(record) = self.catalog.types[kind.index()].host.groups.get(&group) else {
                continue;
            };
            let Some(source) = record.source else {
                continue;
            };
            let topic = topic(kind.whole(), self.digest);
            let msg = (body.len() <= self.max_body)
                .then(|| PubsubMessage::decode(&topic, &body, forks).ok())
                .flatten()
                .filter(|msg| {
                    object_context(msg).is_some_and(|(_, context)| context == record.context)
                });
            self.ranking.settle(group, msg.is_some());
            let Some(msg) = msg else { continue };
            let id = whole_id(self.message_domain, &topic, &body);
            let _ = output.blocking_send(Action::Deliver {
                msg,
                source,
                topic,
                id,
                bytes: body,
            });
        }
        for link in self.env.penalties.drain() {
            if let Some(peer) = self.peers.get(&link) {
                tracing::warn!(link = ?link, peer = %peer.id, "Reporting SEACAST peer");
                let _ = output.blocking_send(Action::Penalize(peer.id));
            }
        }
    }

    fn write(&mut self, output: &tokio_mpsc::Sender<Action<E>>, track: Option<GroupId>) -> bool {
        let mut sent = false;
        self.deferred_writes.retain(|group, writes| {
            if self.ranking.held(group) {
                return !self.ranking.settled(group);
            }
            for &(peer, index) in writes.iter() {
                if let Some(chunk) = self.node.resolve_chunk(group, index) {
                    write_chunk(&mut self.catalog, &self.topics, peer, &chunk, output);
                }
            }
            false
        });
        // A chunk the gossip layer refused leaves its peer not told the claim.
        while let Ok(Refused { peer, groups }) = self.refused_rx.try_recv() {
            for group in groups {
                if let Some(record) = self
                    .catalog
                    .types
                    .get_mut(group.type_id.0 as usize)
                    .and_then(|of| of.host.groups.get_mut(&group))
                {
                    record.told.remove(&peer);
                }
            }
        }
        // A peer's writes of one pass go as one batch, and nothing waits on
        // it. A chunk counts as written, and its peer as told the claim, once
        // queued; a refusal undoes the latter.
        let mut items = Vec::new();
        let mut chunks = Vec::new();
        for (&link, peer) in &self.peers {
            while let DispatchOutcome::Send(entry) =
                self.node.next_to_send(link, &mut self.env, &self.catalog)
            {
                if let Some(chunk) = entry.chunk {
                    let group = chunk.group;
                    if self.ranking.held(&group) {
                        let writes = self.deferred_writes.entry(group).or_default();
                        if !self.ranking.settled(&group) && writes.len() < 1024 {
                            writes.push((peer.id, chunk.index));
                        }
                    } else if let Some(item) =
                        chunk_item(&self.catalog, &self.topics, peer.id, &chunk)
                    {
                        chunks.push((items.len(), group));
                        items.push(item);
                        if let Some(record) = self
                            .catalog
                            .types
                            .get_mut(group.type_id.0 as usize)
                            .and_then(|of| of.host.groups.get_mut(&group))
                        {
                            record.told.insert(peer.id);
                        }
                        sent |= Some(group) == track;
                    }
                }
                let mut send = |group: GroupId, item| {
                    let Some(topic) = self.topics.get(group.type_id.0 as usize) else {
                        return;
                    };
                    // An offer alone cannot bootstrap a peer using first-seen admission.
                    items.push((topic.clone(), item));
                };
                let mut buf = [0; MAX_HAVE_STRING];
                for h in &entry.haves {
                    if h.offer && self.ranking.held(&h.group) {
                        continue;
                    }
                    let item = if h.offer {
                        let n = offer_string(h, &mut buf);
                        RoutedOutput::IHave(vec![MessageId::from(&buf[..n])])
                    } else {
                        let n = holding_string(h, &mut buf);
                        RoutedOutput::IDontWant(vec![MessageId::from(&buf[..n])])
                    };
                    send(h.group, item);
                }
                for w in &entry.wants {
                    let mut ids = Vec::new();
                    want_strings(w, |id| ids.push(MessageId::from(id.as_slice())));
                    send(w.group, RoutedOutput::IWant(ids));
                }
            }
            if items.is_empty() {
                continue;
            }
            let batch = Action::WriteBatch {
                peer: peer.id,
                items: std::mem::take(&mut items),
                chunks: std::mem::take(&mut chunks),
                refused: self.refused_tx.clone(),
            };
            let _ = output.blocking_send(batch);
        }
        sent
    }

    pub(super) fn run(
        mut self,
        rx: mpsc::Receiver<Command>,
        output: tokio_mpsc::Sender<Action<E>>,
        forks: Arc<ForkContext>,
    ) {
        loop {
            let timeout = self
                .env
                .timers
                .peek()
                .map_or(Duration::from_millis(100), |Reverse((due, ..))| {
                    due.saturating_duration_since(Instant::now())
                });
            let mut publication = None;
            let mut covered = false;
            let mut track = None;
            let command = rx.recv_timeout(timeout);
            self.tick();
            match command {
                Ok(Command::Peers(peers)) => self.subscriptions(peers),
                Ok(Command::Receive(peer, rpc)) => self.receive(peer, rpc),
                Ok(Command::Publish(p)) => {
                    covered =
                        p.kind == Kind::Aggregate && self.ranking.local_is_covered::<E>(&p.context);
                    if !covered {
                        track = self.publish(&p);
                    }
                    publication = Some(p);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            self.validate(&output, &forks);
            let sent = self.write(&output, track);
            let sent = track
                .and_then(|id| {
                    self.catalog
                        .types
                        .get_mut(id.type_id.0 as usize)?
                        .host
                        .groups
                        .get_mut(&id)
                })
                .is_some_and(|g| {
                    g.published |= sent;
                    g.published
                });
            if !sent && let Some(group) = track {
                self.ranking.forget(&group);
            }
            if let Some(p) = publication {
                if let Some(requested) = p.requested
                    && let Ok(msg) = PubsubMessage::<E>::decode(
                        &topic(p.kind.whole(), self.digest),
                        &p.ssz,
                        &forks,
                    )
                {
                    let reason = if covered {
                        "duplicate_suppressed"
                    } else if sent {
                        "none"
                    } else {
                        "other"
                    };
                    record_publication(&msg, &p.ssz, self.digest, &forks, &requested, sent, reason);
                }
                if !sent && !covered && p.whole_gossip == WholeGossip::Disabled {
                    tracing::warn!(kind = ?p.kind, "No SEACAST peer accepted the publication");
                }
                if !sent && p.whole_gossip == WholeGossip::Fallback {
                    let _ = output.blocking_send(Action::Fallback {
                        topic: topic(p.kind.whole(), self.digest),
                        bytes: p.ssz,
                    });
                }
            }
            if output.is_closed() {
                break;
            }
        }
    }
}

fn write_to<E: EthSpec>(
    output: &tokio_mpsc::Sender<Action<E>>,
    peer: PeerId,
    topic: &TopicHash,
    item: RoutedOutput,
) -> bool {
    let (reply, result) = mpsc::sync_channel(1);
    output
        .blocking_send(Action::Write {
            peer,
            topic: topic.clone(),
            item,
            reply,
        })
        .is_ok()
        && result.recv().unwrap_or(false)
}

/// The message of `chunk` to `peer`. An aggregate's carries its claim to a
/// peer not told it.
fn chunk_item(
    catalog: &Catalog,
    topics: &[TopicHash; 2],
    peer: PeerId,
    chunk: &Chunk,
) -> Option<(TopicHash, RoutedOutput)> {
    let group = chunk.group;
    let index = group.type_id.0 as usize;
    let topic = topics.get(index)?;
    let record = catalog.types.get(index)?.host.groups.get(&group)?;
    let data = if index == Kind::Aggregate.index() {
        let mut message = Vec::new();
        let told = record.told.contains(&peer);
        attach(if told { &[] } else { &record.context }, &mut message);
        message.extend_from_slice(&chunk.frame);
        snappy::compress(&message)
    } else {
        snappy::compress(&chunk.frame)
    };
    let id = MessageId::from(message_id_of(&chunk.cached_id).as_slice());
    Some((
        topic.clone(),
        RoutedOutput::Publish {
            id,
            wire_data: data,
        },
    ))
}

fn write_chunk<E: EthSpec>(
    catalog: &mut Catalog,
    topics: &[TopicHash; 2],
    peer: PeerId,
    chunk: &Chunk,
    output: &tokio_mpsc::Sender<Action<E>>,
) -> bool {
    let group = chunk.group;
    let index = group.type_id.0 as usize;
    let Some(topic) = topics.get(index) else {
        return false;
    };
    let Some(record) = catalog
        .types
        .get_mut(index)
        .and_then(|of| of.host.groups.get_mut(&group))
    else {
        return false;
    };
    let data = if index == Kind::Aggregate.index() {
        let mut message = Vec::new();
        attach(
            if record.told.contains(&peer) {
                &[]
            } else {
                &record.context
            },
            &mut message,
        );
        message.extend_from_slice(&chunk.frame);
        snappy::compress(&message)
    } else {
        snappy::compress(&chunk.frame)
    };
    let accepted = write_to(
        output,
        peer,
        topic,
        RoutedOutput::Publish {
            id: MessageId::from(message_id_of(&chunk.cached_id).as_slice()),
            wire_data: data,
        },
    );
    if accepted {
        record.told.insert(peer);
    }
    accepted
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::gossipsub::RawMessage;
    use types::{ForkName, Hash256, MainnetEthSpec, Slot};

    // Prysm fb0c6d39e, segmentgossip.signedAggregate(7, 4), mainnet preset.
    // Each entry is a little-endian uint32 length followed by PrepareWrite's
    // exact Snappy bytes. Only parity shards were exported, in index order.
    #[test]
    fn reconstructs_prysm_aggregate_from_parity() {
        let spec = ForkName::Pq.make_genesis_spec(MainnetEthSpec::default_spec());
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        let digest = forks.current_fork_digest();
        let mut host = Session::<MainnetEthSpec>::new(
            digest,
            0,
            Duration::from_secs(12),
            spec.max_payload_size as usize,
            100,
            spec.message_domain_valid_snappy,
        );
        let peer = PeerId::random();
        host.tick();
        host.subscriptions([vec![], vec![(peer, true)]]);
        let topic = Kind::Aggregate.topic(digest);
        let input = include_bytes!("../../../tests/fixtures/prysm_aggregate_parity.bin");
        let mut bytes = &input[..];
        let (tx, mut rx) = tokio_mpsc::channel(8);
        while !bytes.is_empty() {
            let (len, rest) = bytes.split_first_chunk::<4>().unwrap();
            let (wire, next) = rest.split_at(u32::from_le_bytes(*len) as usize);
            bytes = next;
            host.receive(
                peer,
                RoutedRpc {
                    messages: vec![RawMessage {
                        topic: topic.clone(),
                        data: wire.to_vec(),
                        source: None,
                        sequence_number: None,
                        signature: None,
                        key: None,
                        validated: false,
                    }],
                    ..Default::default()
                },
            );
            host.validate(&tx, &forks);
        }
        let Action::Deliver { msg, bytes, .. } = rx.try_recv().expect("reconstructed") else {
            panic!("expected whole aggregate")
        };
        assert!(matches!(
            msg,
            PubsubMessage::AggregateAndProofAttestation(_)
        ));
        assert_eq!(bytes.as_ref(), msg.encode(GossipEncoding::default()));
        assert_eq!(
            hex::encode(seacast_codec::sha256(&bytes)),
            "2046372c40830fe8998f9ae1bfe372957f2ffd0270de3190cf0dad31fd9f0b17"
        );
        assert!(rx.try_recv().is_err());
    }
}

/// For the logs: the first 8 bytes of a group key, as the other clients print them.
fn key8(key: &Bytes32) -> u64 {
    u64::from_be_bytes(key[..8].try_into().unwrap_or_default())
}
