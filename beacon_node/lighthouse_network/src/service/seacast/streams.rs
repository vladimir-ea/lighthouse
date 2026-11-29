//! Per-peer Waggle streams. Only the opener writes, beginning with the raw topic ID.
use super::super::pq_traffic::WaggleTraffic;
use super::behaviour::Control;
use super::{Command, Kind};
use futures::{
    AsyncRead, AsyncReadExt, AsyncWriteExt, FutureExt, future::BoxFuture, stream::FuturesUnordered,
};
use libp2p::{PeerId, Stream, swarm::StreamUpgradeError};
use seacast_core::TypeId;
use seacast_gossipsub::topic_join;
use seacast_waggle::{encode_object_pieces, encode_subscription};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use types::EthSpec;

pub(super) const WIRE: seacast_waggle::WireTypes =
    seacast_waggle::WireTypes::identity().with(TypeId(Kind::Aggregate as u8), 3);
pub(super) const SETUP: Duration = Duration::from_secs(10);

// Poll all stream I/O alongside the swarm. The aggregate traffic observer and its
// window timer must run on the same network task.
pub(super) type StreamTasks = FuturesUnordered<BoxFuture<'static, ()>>;

struct Outbound {
    bytes: Vec<u8>,
    compressed_len: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Topic {
    pub digest: [u8; 4],
    pub kind: Kind,
    pub control: bool,
}

impl Topic {
    fn id(self) -> Vec<u8> {
        let segment = self.kind.segment();
        let mut id = self.digest.to_vec();
        id.extend_from_slice(segment.as_ref().as_bytes());
        if self.control {
            id.extend_from_slice(b"_control");
        }
        id
    }
    fn parse(id: &[u8]) -> Option<Self> {
        let (digest, name) = id.split_first_chunk::<4>()?;
        let (control, name) = name
            .strip_suffix(b"_control")
            .map_or((false, name), |name| (true, name));
        let kind = [Kind::Payload, Kind::Aggregate]
            .into_iter()
            .find(|k| k.segment().as_ref().as_bytes() == name)?;
        Some(Self {
            digest: *digest,
            kind,
            control,
        })
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Check the length before allocating. A partial frame stays on this reader until complete.
async fn read_frame(reader: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<Vec<u8>> {
    let mut prefix = unsigned_varint::encode::usize_buffer();
    for i in 0..prefix.len() {
        reader.read_exact(&mut prefix[i..=i]).await?;
        if prefix[i] & 0x80 == 0 {
            let (len, _) = unsigned_varint::decode::usize(&prefix[..=i]).map_err(|_| invalid())?;
            if len == 0 || len > max {
                return Err(invalid());
            }
            let mut frame = vec![0; len];
            reader.read_exact(&mut frame).await?;
            return Ok(frame);
        }
    }
    Err(invalid())
}

// Validate field lengths against the remaining slice before the binding adds offsets.
fn bounded_fields(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        let Ok((key, rest)) = unsigned_varint::decode::u64(bytes) else {
            return false;
        };
        let next = match key & 7 {
            0 => unsigned_varint::decode::u64(rest).ok().map(|(_, s)| s),
            1 => rest.get(8..),
            2 => unsigned_varint::decode::usize(rest)
                .ok()
                .and_then(|(len, s)| s.get(len..)),
            5 => rest.get(4..),
            _ => None,
        };
        let Some(rest) = next else { return false };
        bytes = rest;
    }
    true
}

pub(super) fn pieces(bytes: &[u8]) -> Option<seacast_waggle::ObjectPieces<'_>> {
    bounded_fields(bytes)
        .then(|| seacast_waggle::decode_object_pieces(bytes).ok())
        .flatten()
}

pub(super) async fn subscription(stream: &mut Stream) -> Option<Topic> {
    let msg = timeout(SETUP, read_frame(stream, 64)).await.ok()?.ok()?;
    if !bounded_fields(&msg) {
        return None;
    }
    Topic::parse(seacast_waggle::decode_subscription(&msg).ok()?)
}

pub(super) fn join_frame(kind: Kind, digest: [u8; 4]) -> Vec<u8> {
    let mut join = Vec::new();
    let mut metadata = [0; seacast_waggle::MAX_CONTROL];
    let t = TypeId(kind as u8);
    let n = seacast_waggle::message::encode_join(
        &topic_join(t, digest),
        WIRE.to_wire(t),
        &mut metadata,
    );
    encode_object_pieces(&seacast_waggle::NO_GROUP, &metadata[..n], &[], &mut join);
    join
}

pub(super) struct Endpoint {
    peer: PeerId,
    pub kind: Kind,
    queues: [mpsc::Sender<Outbound>; 2],
    readers: [Arc<Semaphore>; 2],
    pub joined: AtomicBool,
    /// Control messages go on the chunk stream: no control stream is opened.
    pub single: bool,
    cancel: CancellationToken,
    metrics: Option<WaggleTraffic>,
}

impl Endpoint {
    pub fn open(
        peer: PeerId,
        kind: Kind,
        digest: [u8; 4],
        ctl: &Control,
        worker: &mpsc::Sender<Command>,
        metrics: Option<WaggleTraffic>,
        tasks: &StreamTasks,
        single: bool,
    ) -> Arc<Self> {
        let (data, chunks) = mpsc::channel(64);
        let (control, controls) = mpsc::channel(64);
        let endpoint = Arc::new(Self {
            peer,
            kind,
            queues: [data, control],
            readers: [Arc::new(Semaphore::new(1)), Arc::new(Semaphore::new(1))],
            joined: AtomicBool::new(false),
            single,
            cancel: CancellationToken::new(),
            metrics,
        });
        for (urgent, rx) in [(false, chunks), (true, controls)] {
            if urgent && single {
                continue;
            }
            let ep = endpoint.clone();
            let ctl = ctl.clone();
            let worker = worker.clone();
            let topic = Topic {
                digest,
                kind,
                control: urgent,
            };
            tasks.push(
                async move {
                    tokio::select! {
                        _ = ep.cancel.cancelled() => {},
                        _ = ep.writer(ctl, topic, rx, worker) => {},
                    }
                }
                .boxed(),
            );
        }
        endpoint
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
    pub fn send_control(&self, bytes: Vec<u8>) -> bool {
        self.enqueue(
            true,
            Outbound {
                bytes,
                compressed_len: 0,
            },
        )
    }

    pub fn send_chunk(&self, bytes: Vec<u8>, compressed_len: usize) -> bool {
        self.enqueue(
            false,
            Outbound {
                bytes,
                compressed_len,
            },
        )
    }

    fn enqueue(&self, control: bool, frame: Outbound) -> bool {
        let lane = usize::from(control && !self.single);
        !self.cancel.is_cancelled() && self.queues[lane].try_send(frame).is_ok()
    }

    async fn writer(
        self: &Arc<Self>,
        ctl: Control,
        topic: Topic,
        mut rx: mpsc::Receiver<Outbound>,
        worker: mpsc::Sender<Command>,
    ) {
        let mut subscription = Vec::new();
        encode_subscription(&topic.id(), &mut subscription);
        let join = join_frame(topic.kind, topic.digest);
        let mut retry = Duration::from_secs(1);
        loop {
            match timeout(SETUP, ctl.open(self.peer)).await {
                Ok(Ok(mut stream)) => {
                    stream.ignore_for_keep_alive();
                    // The JOIN opens the stream that carries the control messages.
                    let initial_join = (topic.control || self.single).then_some(join.as_slice());
                    let metrics = self.metrics.as_ref().filter(|_| !topic.control);
                    if let Err(e) = write_frames(
                        stream,
                        &subscription,
                        initial_join,
                        &mut rx,
                        &mut retry,
                        metrics,
                    )
                    .await
                    {
                        tracing::debug!(peer=%self.peer, ?topic, %e, "Waggle stream ended");
                    }
                    while rx.try_recv().is_ok() {}
                    if worker.send(Command::Reset(self.clone())).await.is_err() {
                        return;
                    }
                    if !topic.control && !self.single {
                        self.send_control(join.clone());
                    }
                }
                Ok(Err(StreamUpgradeError::NegotiationFailed)) => return,
                _ => {}
            }
            sleep(retry).await;
            retry = (retry * 2).min(Duration::from_secs(30));
        }
    }

    pub fn read<E: EthSpec>(
        self: &Arc<Self>,
        mut stream: Stream,
        topic: Topic,
        tx: mpsc::Sender<Command>,
        tasks: &StreamTasks,
    ) {
        let Ok(permit) = self.readers[usize::from(topic.control)]
            .clone()
            .try_acquire_owned()
        else {
            return;
        };
        let ep = self.clone();
        stream.ignore_for_keep_alive();
        tasks.push(
            async move {
                let _permit = permit;
                let max = if topic.control {
                    seacast_waggle::MAX_CONTROL_FRAME
                } else {
                    seacast_waggle::max_frame(
                        1 + super::claim_len::<E>(),
                        snap::raw::max_compress_len(topic.kind.layout().max_frame()),
                    )
                };
                tokio::select! {
                    _ = ep.cancel.cancelled() => {},
                    _ = ep.read_frames(&mut stream, topic.control, max, tx) => {}
                }
            }
            .boxed(),
        );
    }
    async fn read_frames(
        self: &Arc<Self>,
        stream: &mut Stream,
        control: bool,
        max: usize,
        tx: mpsc::Sender<Command>,
    ) {
        let mut first = true;
        loop {
            match read_frame(stream, max).await {
                Ok(bytes) => {
                    if !control
                        && let Some(metrics) = &self.metrics
                        && let Some(object) = pieces(&bytes)
                        && object.metadata.first() == Some(&seacast_waggle::KIND_CHUNK)
                    {
                        metrics.received(object.pieces.len());
                    }
                    if tx
                        .send(Command::Receive(self.clone(), control, first, bytes))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    first = false;
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::InvalidData {
                        let _ = tx.send(Command::Invalid(self.clone())).await;
                    }
                    break;
                }
            }
        }
        let _ = tx.send(Command::Leave(self.clone())).await;
    }
    pub fn peer(&self) -> PeerId {
        self.peer
    }
    pub fn is_joined(&self) -> bool {
        self.joined.load(Ordering::Acquire)
    }
}

async fn write_frames(
    mut stream: Stream,
    subscription: &[u8],
    join: Option<&[u8]>,
    rx: &mut mpsc::Receiver<Outbound>,
    retry: &mut Duration,
    metrics: Option<&WaggleTraffic>,
) -> io::Result<()> {
    timeout(SETUP, async {
        stream.write_all(subscription).await?;
        if let Some(join) = join {
            stream.write_all(join).await?;
        }
        stream.flush().await
    })
    .await??;
    let (mut reader, mut writer) = stream.split();
    let mut eof = [0; 1];
    loop {
        let frame = tokio::select! {
            _ = reader.read(&mut eof) => return Err(io::ErrorKind::ConnectionReset.into()),
            msg = rx.recv() => msg.ok_or(io::ErrorKind::BrokenPipe)?,
        };
        timeout(SETUP, async {
            writer.write_all(&frame.bytes).await?;
            writer.flush().await
        })
        .await??;
        if let Some(metrics) = metrics {
            metrics.sent(frame.compressed_len);
        }
        *retry = Duration::from_secs(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::io::Cursor;

    #[tokio::test]
    async fn wire_topics_and_joins_match_silver() {
        let digest = [0xff, 0x00, 0x80, 0x01];
        for (kind, name, wire_type) in [
            (Kind::Payload, "execution_payload_segment", 0),
            (Kind::Aggregate, "beacon_aggregate_and_proof_segment", 3),
        ] {
            for control in [false, true] {
                let topic = Topic {
                    digest,
                    kind,
                    control,
                };
                let suffix = if control { "_control" } else { "" };
                let id = [digest.as_slice(), name.as_bytes(), suffix.as_bytes()].concat();
                assert_eq!(topic.id(), id);
                assert_eq!(Topic::parse(&id), Some(topic));
            }
            let mut reader = Cursor::new(join_frame(kind, digest));
            let bytes = read_frame(&mut reader, seacast_waggle::MAX_CONTROL_FRAME)
                .await
                .unwrap();
            let object = pieces(&bytes).unwrap();
            assert_eq!(object.metadata[0], seacast_waggle::KIND_JOIN);
            assert_eq!(object.metadata[1], wire_type);
            assert!(matches!(
                seacast_waggle::decode(object, &WIRE).unwrap(),
                seacast_waggle::Message::Control(seacast_waggle::ControlMessage::Join(join))
                    if join == topic_join(TypeId(kind as u8), digest)
            ));
        }
    }

    #[tokio::test]
    async fn rejects_oversized_frame_before_reading_body() {
        let mut input = Cursor::new([0x81, 0x01, 0x11]);
        assert_eq!(
            read_frame(&mut input, 128).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(input.position(), 2);
        // A delimited field can claim more bytes than remain in a valid-sized frame.
        let mut field = vec![0x22];
        field.extend(unsigned_varint::encode::usize(
            usize::MAX,
            &mut unsigned_varint::encode::usize_buffer(),
        ));
        assert!(pieces(&field).is_none());
    }
}
