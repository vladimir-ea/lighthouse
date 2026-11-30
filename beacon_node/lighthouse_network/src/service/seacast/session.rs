//! Adapter between a fork's Waggle streams and the SEACAST state machine.
use super::streams::WIRE;
use super::*;
use seacast_codec::{ArcBufferPool, SnappyBlockCompressor, build_group, snappy};
use seacast_core::{
    Ask, BoundedDeferredStore, Bytes32, ChunkMsg, DecodeJob, DispatchOutcome, GroupId, NodeConfig,
    NodeId, PeerId as Link, PenaltyReason, PreallocVec, RuntimeEnv, SeacastNode, Shape,
    SourceOffers, SplitMix64, TimerEvent, TypeCodec, TypeId, ValidationResult, Want,
};
use seacast_gossipsub::{PayloadCatalog, PayloadCodec, PayloadHost, TopicCatalogs};
use seacast_waggle::{ControlMessage, FrameOut, Inbound, Message, write_entry};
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
    // A body is handed on at its decode, before the node is told of it.
    fn deliver(&mut self, _: GroupId, _: Body) {}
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
    routes: [Option<Arc<Endpoint>>; 2],
}

/// A group decoded and handed on, until the consensus verdict on its body.
struct Awaiting {
    group: GroupId,
    body: Body,
    rebuilt: PreallocVec<Chunk>,
}

pub(super) struct Session<E: EthSpec> {
    node: SeacastNode<Body>,
    ranking: ranking::Ranking,
    deferred_writes: HashMap<GroupId, Vec<(PeerId, u32)>>,
    /// By the id of the whole message each was handed on as.
    awaiting: HashMap<MessageId, Awaiting>,
    catalog: Catalog,
    env: Env,
    rng: SplitMix64,
    deferred: BoundedDeferredStore,
    peers: HashMap<Link, Peer>,
    digest: [u8; 4],
    message_domain: [u8; 4],
    genesis: u64,
    slot_duration: Duration,
    wall_slot: u64,
    max_body: usize,
    max_peers: usize,
    heartbeat: f64,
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
                let mut catalog = PayloadCatalog::of(object_type, host, codec, digest);
                catalog.params.host_relations = false;
                catalog
            })
            .collect();
        let mut env = Env {
            start: Instant::now(),
            timers: BinaryHeap::new(),
            sequence: 0,
            jobs: vec![],
            penalties: HashSet::new(),
        };
        env.schedule_after(config.heartbeat, TimerEvent::Heartbeat);
        Self {
            ranking: Default::default(),
            deferred_writes: HashMap::new(),
            awaiting: HashMap::new(),
            max_peers: config.capacities.max_peers,
            heartbeat: config.heartbeat,
            node: SeacastNode::new(config),
            catalog: TopicCatalogs::new(types),
            env,
            rng: SplitMix64::new(rand::random()),
            deferred: BoundedDeferredStore::default(),
            peers: HashMap::new(),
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
            self.awaiting.clear();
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

    fn subscriptions(&mut self, routes: &Peers) {
        self.peers.retain(|link, peer| {
            // A disconnect followed by a reconnect can be coalesced into one snapshot.
            if routes.get(&peer.id).is_some_and(|current| {
                peer.routes.iter().zip(current).any(|(old, new)| {
                    old.as_ref()
                        .zip(new.as_ref())
                        .is_some_and(|(old, new)| Arc::ptr_eq(old, new))
                })
            }) {
                return true;
            }
            self.node
                .disconnect_peer(*link, &mut self.env, &mut self.deferred);
            for of in &mut self.catalog.types {
                of.host.ids.remove(link);
                for g in of.host.groups.values_mut() {
                    g.told.remove(&peer.id);
                }
            }
            for pending in self.deferred_writes.values_mut() {
                pending.retain(|(id, _)| *id != peer.id);
            }
            false
        });
        for (&id, lanes) in routes {
            let link = match self
                .peers
                .iter()
                .find_map(|(&link, p)| (p.id == id).then_some(link))
            {
                Some(link) => link,
                None => {
                    let Some(link) =
                        (0..self.max_peers as Link).find(|link| !self.peers.contains_key(link))
                    else {
                        continue;
                    };
                    let node_id = seacast_codec::sha256(&id.to_bytes());
                    for of in &mut self.catalog.types {
                        of.host.ids.insert(link, node_id);
                    }
                    self.node
                        .connect_peer(link, true, &mut self.env, &self.catalog);
                    self.peers.insert(
                        link,
                        Peer {
                            id,
                            routes: Default::default(),
                        },
                    );
                    link
                }
            };
            if let Some(peer) = self.peers.get_mut(&link) {
                for kind in KINDS {
                    let idx = kind.index();
                    if let Some(old) = &peer.routes[idx]
                        && !lanes[idx].as_ref().is_some_and(|new| Arc::ptr_eq(old, new))
                    {
                        self.node.on_leave(link, TypeId(kind as u8));
                        for g in self.catalog.types[idx].host.groups.values_mut() {
                            g.told.remove(&id);
                        }
                    }
                }
                peer.routes.clone_from(lanes);
            }
        }
    }

    fn link(&self, ep: &Arc<Endpoint>) -> Option<Link> {
        self.peers.iter().find_map(|(&link, p)| {
            p.routes[ep.kind.index()]
                .as_ref()
                .is_some_and(|route| Arc::ptr_eq(route, ep))
                .then_some(link)
        })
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
        expected: GroupId,
        claim: &[u8],
        wire: &[u8],
    ) -> Result<Option<Chunk>, &'static str> {
        let layout = kind.layout();
        if (!claim.is_empty()
            && (kind != Kind::Aggregate
                || claim.len() != claim_len::<E>()
                || claim.first() != Some(&1)))
            || wire.len() > snap::raw::max_compress_len(layout.max_frame())
        {
            return Err("wire length or attachment");
        }
        let bytes = snappy::decompress(wire, layout.max_frame()).ok_or("snappy")?;
        let frame = bytes.as_slice();
        let of = &mut self.catalog.types[kind.index()];
        let chunk = of
            .codec
            .read_frame(Arc::from(frame), wire.len() as u32)
            .ok_or("frame")?;
        if chunk.group != expected || !of.codec.check(&chunk) {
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

    fn receive(&mut self, ep: &Arc<Endpoint>, control: bool, first: bool, bytes: &[u8]) {
        let Some(link) = self.link(ep) else { return };
        let msg = streams::pieces(bytes).and_then(|p| seacast_waggle::decode(p, &WIRE).ok());
        let mut inbound = Inbound::new();
        let mut admitted = None;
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
        match msg {
            Some(Message::Skipped) => return,
            Some(Message::Chunk {
                group,
                attachment,
                body,
            }) if !control && group.type_id.0 as usize == ep.kind.index() => {
                let known = self.catalog.types[ep.kind.index()]
                    .host
                    .groups
                    .contains_key(&group);
                match self.read_chunk(ep.kind, ep.peer(), group, attachment, body) {
                    Ok(Some(chunk)) => {
                        admitted = (!known).then_some(group);
                        inbound.chunk(chunk, &mut sink!());
                    }
                    Ok(None) => return,
                    Err(reason) => {
                        tracing::debug!(%reason, "Invalid Waggle chunk");
                        self.env.penalties.insert(link);
                        return;
                    }
                }
            }
            Some(Message::Control(c))
                if (control || ep.single) && c.object_type().0 as usize == ep.kind.index() =>
            {
                match &c {
                    ControlMessage::Have(h) if !h.offer => {
                        if let Some(g) = self.catalog.types[ep.kind.index()]
                            .host
                            .groups
                            .get_mut(&h.group)
                        {
                            g.told.insert(ep.peer());
                        }
                    }
                    ControlMessage::Want(w) if !w.probe => {
                        self.log_claimed_asks(ep.peer(), link, w, |_, _| false)
                    }
                    _ => {}
                }
                inbound.control(c, &mut sink!());
                if first && matches!(c, ControlMessage::Join(_)) {
                    ep.send_control(streams::join_frame(ep.kind, self.digest));
                }
            }
            _ => {
                self.env.penalties.insert(link);
                return;
            }
        }
        inbound.finish(&mut sink!());
        if let Some(group) = admitted {
            // The control stream can offer indices before the first proof-checked chunk
            // makes the group authenticable. Retry those recorded offers now.
            self.node.on_groups_authenticated(
                &[group],
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
        ep.joined.store(
            self.node.is_linked(link, TypeId(ep.kind as u8)),
            std::sync::atomic::Ordering::Release,
        );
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
            tracing::info!(
                t = group.type_id.0,
                group = %format_args!("{:016x}", key8(&group.key)),
                chunks = available.len(),
                ok = body.is_some(),
                "SEACAST group decoded"
            );
            let handed =
                body.and_then(|body| Some((self.hand_on(group, &body, output, forks)?, body)));
            match handed {
                Some((id, body)) => {
                    let awaiting = Awaiting {
                        group,
                        body,
                        rebuilt,
                    };
                    self.awaiting.insert(id, awaiting);
                }
                None => self.conclude(group, None),
            }
        }
        for link in self.env.penalties.drain() {
            if let Some(peer) = self.peers.get(&link) {
                tracing::warn!(link = ?link, peer = %peer.id, "Reporting SEACAST peer");
                let _ = output.blocking_send(Action::Penalize(peer.id));
            }
        }
    }

    /// Hands a decoded body on for consensus validation, as the whole message
    /// `id` it is. `None`: it is not a message of its group.
    fn hand_on(
        &self,
        group: GroupId,
        body: &Body,
        output: &tokio_mpsc::Sender<Action<E>>,
        forks: &ForkContext,
    ) -> Option<MessageId> {
        let kind = KINDS.get(group.type_id.0 as usize).copied()?;
        let record = self.catalog.types[kind.index()].host.groups.get(&group)?;
        let source = record.source?;
        let topic = topic(kind.whole(), self.digest);
        let msg = (body.len() <= self.max_body)
            .then(|| PubsubMessage::decode(&topic, body, forks).ok())
            .flatten()
            .filter(|msg| {
                object_context(msg).is_some_and(|(_, context)| context == record.context)
            })?;
        let id = whole_id(self.message_domain, &topic, body);
        let deliver = Action::Deliver {
            msg,
            source,
            topic,
            id: id.clone(),
            bytes: body.clone(),
        };
        output.blocking_send(deliver).ok()?;
        Some(id)
    }

    fn verdict(&mut self, id: &MessageId, passed: bool) {
        if let Some(awaiting) = self.awaiting.remove(id) {
            let decoded = passed.then_some((awaiting.body, awaiting.rebuilt));
            self.conclude(awaiting.group, decoded);
        }
    }

    /// Ends level 2 of `group`. `decoded`: its body and chunks, once consensus
    /// accepted the body. `None`: the group failed.
    fn conclude(&mut self, group: GroupId, decoded: Option<(Body, PreallocVec<Chunk>)>) {
        let passed = decoded.is_some();
        let (body, rebuilt) = decoded.unzip();
        self.node.on_decoded(
            group,
            body,
            rebuilt
                .as_ref()
                .map_or(&[][..], |rebuilt| rebuilt.as_slice()),
            &mut self.env,
            &mut self.catalog,
            &mut self.rng,
        );
        self.ranking.settle(group, passed);
    }

    fn write(&mut self, track: Option<GroupId>) -> bool {
        let mut sent = false;
        self.deferred_writes.retain(|group, writes| {
            if self.ranking.held(group) {
                return !self.ranking.settled(group);
            }
            for &(peer, index) in writes.iter() {
                if let Some(chunk) = self.node.resolve_chunk(group, index)
                    && let Some(ep) = self
                        .peers
                        .values()
                        .find(|p| p.id == peer)
                        .and_then(|p| p.routes.get(group.type_id.0 as usize)?.as_ref())
                {
                    send_chunk(&mut self.catalog, ep, &chunk);
                }
            }
            false
        });
        for (&link, peer) in &self.peers {
            while let DispatchOutcome::Send(entry) =
                self.node.next_to_send(link, &mut self.env, &self.catalog)
            {
                let mut out = Out {
                    peer,
                    catalog: &mut self.catalog,
                    ranking: &self.ranking,
                    deferred: &mut self.deferred_writes,
                    track,
                    sent: false,
                };
                write_entry(&entry, &WIRE, &mut out);
                sent |= out.sent;
            }
        }
        sent
    }

    pub(super) fn run(
        mut self,
        mut rx: tokio_mpsc::Receiver<Command>,
        mut routes: watch::Receiver<Peers>,
        runtime: tokio::runtime::Handle,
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
            let command =
                runtime.block_on(async { tokio::time::timeout(timeout, rx.recv()).await });
            if routes.has_changed().unwrap_or(false) {
                self.subscriptions(&routes.borrow_and_update());
            }
            if routes.has_changed().is_err() {
                break;
            }
            self.tick();
            match command {
                Ok(Some(Command::Receive(ep, control, first, bytes))) => {
                    self.receive(&ep, control, first, &bytes)
                }
                Ok(Some(Command::Invalid(ep))) => {
                    if let Some(link) = self.link(&ep) {
                        self.env.penalties.insert(link);
                    }
                }
                Ok(Some(Command::Leave(ep))) => {
                    if let Some(link) = self.link(&ep) {
                        self.node.on_leave(link, TypeId(ep.kind as u8));
                        ep.joined.store(false, std::sync::atomic::Ordering::Release);
                        for g in self.catalog.types[ep.kind.index()].host.groups.values_mut() {
                            g.told.remove(&ep.peer());
                        }
                    }
                }
                Ok(Some(Command::Reset(ep))) => {
                    if self.link(&ep).is_some() {
                        for g in self.catalog.types[ep.kind.index()].host.groups.values_mut() {
                            g.told.remove(&ep.peer());
                        }
                    }
                }
                Ok(Some(Command::Verdict(id, passed))) => self.verdict(&id, passed),
                Ok(Some(Command::Publish(p))) => {
                    covered =
                        p.kind == Kind::Aggregate && self.ranking.local_is_covered::<E>(&p.context);
                    if !covered {
                        track = self.publish(&p);
                    }
                    publication = Some(p);
                }
                Ok(None) => break,
                Err(_) => {}
            }
            self.validate(&output, &forks);
            let sent = self.write(track);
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

struct Out<'a> {
    peer: &'a Peer,
    catalog: &'a mut Catalog,
    ranking: &'a ranking::Ranking,
    deferred: &'a mut HashMap<GroupId, Vec<(PeerId, u32)>>,
    track: Option<GroupId>,
    sent: bool,
}

impl FrameOut<Body> for Out<'_> {
    fn control(&mut self, msg: &ControlMessage, frame: &[u8]) {
        // The stream writer sends our JOIN immediately after each subscription.
        if matches!(msg, ControlMessage::Join(_))
            || matches!(msg,ControlMessage::Have(h) if h.offer && self.ranking.held(&h.group))
        {
            return;
        }
        if let Some(Some(ep)) = self.peer.routes.get(msg.object_type().0 as usize) {
            ep.send_control(frame.to_vec());
        }
    }
    fn chunk(&mut self, chunk: &Chunk) {
        let group = chunk.group;
        let Some(Some(ep)) = self.peer.routes.get(group.type_id.0 as usize) else {
            return;
        };
        if self.ranking.held(&group) {
            let writes = self.deferred.entry(group).or_default();
            if !self.ranking.settled(&group) && writes.len() < 1024 {
                writes.push((self.peer.id, chunk.index));
            }
        } else if send_chunk(self.catalog, ep, chunk) {
            self.sent |= Some(group) == self.track;
        }
    }
}

fn send_chunk(catalog: &mut Catalog, ep: &Endpoint, chunk: &Chunk) -> bool {
    let Some(g) = catalog.types[ep.kind.index()]
        .host
        .groups
        .get_mut(&chunk.group)
    else {
        return false;
    };
    let claim = if ep.kind == Kind::Aggregate && !g.told.contains(&ep.peer()) {
        g.context.as_slice()
    } else {
        &[]
    };
    let data = snappy::compress(&chunk.frame);
    let mut buf = vec![0; seacast_waggle::chunk_frame_len(claim.len(), data.len())];
    seacast_waggle::write_chunk(&chunk.group, &WIRE, claim, &data, &mut buf);
    if ep.send_chunk(buf, data.len()) {
        g.told.insert(ep.peer());
        true
    } else {
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use seacast_core::GroupState;
    use seacast_gossipsub::split_attached;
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
        let kind = Kind::Aggregate;
        let (_, control) = behaviour::Behaviour::new();
        let (worker, _commands) = tokio_mpsc::channel(8);
        let tasks = streams::StreamTasks::new();
        let endpoint = Endpoint::open(peer, kind, digest, &control, &worker, None, &tasks, false);
        let mut peers = Peers::new();
        peers.insert(peer, [None, Some(endpoint.clone())]);
        host.subscriptions(&peers);
        host.node.on_join(
            0,
            seacast_gossipsub::topic_join(TypeId(kind as u8), digest),
            &mut host.env,
            &host.catalog,
        );
        host.tick();
        let input = include_bytes!("../../../tests/fixtures/prysm_aggregate_parity.bin");
        let mut bytes = &input[..];
        let (tx, mut rx) = tokio_mpsc::channel(8);
        let mut decoded = None;
        while !bytes.is_empty() {
            let (len, rest) = bytes.split_first_chunk::<4>().unwrap();
            let (wire, next) = rest.split_at(u32::from_le_bytes(*len) as usize);
            bytes = next;
            // Extract the reference shards from the archived Prysm fixture.
            let plain = snappy::decompress(wire, 1 << 20).unwrap();
            let (claim, frame) = split_attached(&plain).unwrap();
            let group = seacast_gossipsub::topic_group(
                TypeId(1),
                Kind::Aggregate.layout().split(frame, &[]).unwrap().group,
            );
            let first = !host.catalog.types[kind.index()]
                .host
                .groups
                .contains_key(&group);
            let ask = Ask::new(group, 0);
            if first {
                // The control stream offers a systematic shard before any parity shard
                // arrives on the chunk stream. The host admits the group on its first proof.
                let offer = seacast_core::Have::offer(group, seacast_core::Bitmap::singleton(0));
                let asks =
                    host.node
                        .on_offer(0, &offer, &mut host.env, &host.catalog, &mut host.rng);
                assert!(asks.is_empty());
                assert!(!host.node.outstanding(0, ask));
            }
            let body = snappy::compress(frame);
            let mut bytes = vec![0; seacast_waggle::chunk_frame_len(claim.len(), body.len())];
            seacast_waggle::write_chunk(&group, &WIRE, claim, &body, &mut bytes);
            let (message, _) = seacast_waggle::split_frame(&bytes, bytes.len())
                .unwrap()
                .unwrap();
            host.receive(&endpoint, false, first, message);
            if first {
                assert!(
                    host.node.outstanding(0, ask),
                    "admission retries the early offer"
                );
            }
            host.validate(&tx, &forks);
            decoded = Some(group);
        }
        let group = decoded.expect("chunks");
        let Action::Deliver { msg, bytes, id, .. } = rx.try_recv().expect("reconstructed") else {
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

        // The group stays in its decode until the consensus verdict.
        assert_eq!(host.node.group_state(&group), Some(GroupState::Decoding));
        assert!(!host.ranking.settled(&group));
        host.verdict(&id, true);
        assert_eq!(host.node.group_state(&group), Some(GroupState::Complete));
        assert!(host.ranking.settled(&group));
        assert!(rx.try_recv().is_err());
    }

    /// With one stream a type, a control message on the chunk stream is taken;
    /// with two, it is a violation.
    #[test]
    fn control_on_the_chunk_stream_follows_the_mode() {
        let spec = ForkName::Pq.make_genesis_spec(MainnetEthSpec::default_spec());
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        let digest = forks.current_fork_digest();
        for single in [false, true] {
            let mut host = Session::<MainnetEthSpec>::new(
                digest,
                0,
                Duration::from_secs(12),
                spec.max_payload_size as usize,
                100,
                spec.message_domain_valid_snappy,
            );
            let (peer, kind) = (PeerId::random(), Kind::Payload);
            let (_, control) = behaviour::Behaviour::new();
            let (worker, _commands) = tokio_mpsc::channel(8);
            let tasks = streams::StreamTasks::new();
            let endpoint =
                Endpoint::open(peer, kind, digest, &control, &worker, None, &tasks, single);
            let mut peers = Peers::new();
            peers.insert(peer, [Some(endpoint.clone()), None]);
            host.subscriptions(&peers);
            let frame = streams::join_frame(kind, digest);
            let (message, _) = seacast_waggle::split_frame(&frame, frame.len())
                .unwrap()
                .unwrap();
            host.receive(&endpoint, false, true, message);
            assert_eq!(host.env.penalties.is_empty(), single, "single = {single}");
        }
    }
}

/// For the logs: the first 8 bytes of a group key, as the other clients print them.
fn key8(key: &Bytes32) -> u64 {
    u64::from_be_bytes(key[..8].try_into().unwrap_or_default())
}
