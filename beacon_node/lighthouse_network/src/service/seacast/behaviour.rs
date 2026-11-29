//! Negotiate Waggle on existing swarm connections. A peer can open the control and chunk
//! streams for multiple types in a single swarm poll.
use libp2p::{
    Multiaddr, PeerId, Stream, StreamProtocol,
    core::{Endpoint, transport::PortUse, upgrade::ReadyUpgrade},
    swarm::{
        ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm,
        NetworkBehaviour, NotifyHandler, StreamUpgradeError, SubstreamProtocol, ToSwarm,
        handler::ConnectionEvent,
    },
};
use std::{
    collections::VecDeque,
    convert::Infallible,
    io,
    task::{Context, Poll},
};
use tokio::sync::{mpsc, oneshot};

type Upgrade = ReadyUpgrade<StreamProtocol>;
type OpenResult = Result<Stream, StreamUpgradeError<Infallible>>;
type Reply = oneshot::Sender<OpenResult>;
type Request = (PeerId, Reply);

fn upgrade() -> Upgrade {
    ReadyUpgrade::new(StreamProtocol::new(seacast_waggle::PROTOCOL_ID))
}

#[derive(Clone)]
pub(crate) struct Control(mpsc::Sender<Request>);

impl Control {
    pub(super) async fn open(&self, peer: PeerId) -> OpenResult {
        let closed = || StreamUpgradeError::Io(io::ErrorKind::NotConnected.into());
        let (reply, stream) = oneshot::channel();
        self.0.send((peer, reply)).await.map_err(|_| closed())?;
        stream.await.map_err(|_| closed())?
    }
}

pub(crate) struct Behaviour {
    requests: mpsc::Receiver<Request>,
    incoming: VecDeque<(PeerId, Stream)>,
}

impl Behaviour {
    pub(crate) fn new() -> (Self, Control) {
        let (tx, requests) = mpsc::channel(64);
        (
            Self {
                requests,
                incoming: VecDeque::new(),
            },
            Control(tx),
        )
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = (PeerId, Stream);
    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(Handler::default())
    }
    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(Handler::default())
    }
    fn on_swarm_event(&mut self, _: FromSwarm) {}
    fn on_connection_handler_event(&mut self, peer: PeerId, _: ConnectionId, stream: Stream) {
        self.incoming.push_back((peer, stream));
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, Reply>> {
        if let Some(stream) = self.incoming.pop_front() {
            return Poll::Ready(ToSwarm::GenerateEvent(stream));
        }
        while let Poll::Ready(Some((peer_id, reply))) = self.requests.poll_recv(cx) {
            if !reply.is_closed() {
                return Poll::Ready(ToSwarm::NotifyHandler {
                    peer_id,
                    handler: NotifyHandler::Any,
                    event: reply,
                });
            }
        }
        Poll::Pending
    }
}

#[derive(Default)]
pub(crate) struct Handler {
    outbound: VecDeque<Reply>,
    inbound: VecDeque<Stream>,
}

impl ConnectionHandler for Handler {
    type FromBehaviour = Reply;
    type ToBehaviour = Stream;
    type InboundProtocol = Upgrade;
    type OutboundProtocol = Upgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = Reply;
    fn listen_protocol(&self) -> SubstreamProtocol<Upgrade> {
        SubstreamProtocol::new(upgrade(), ())
    }
    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Upgrade, Reply, Stream>> {
        if let Some(stream) = self.inbound.pop_front() {
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(stream));
        }
        while let Some(reply) = self.outbound.pop_front() {
            if !reply.is_closed() {
                return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                    protocol: SubstreamProtocol::new(upgrade(), reply)
                        .with_timeout(super::streams::SETUP),
                });
            }
        }
        Poll::Pending
    }
    fn on_behaviour_event(&mut self, reply: Reply) {
        self.outbound.push_back(reply);
    }
    fn on_connection_event(&mut self, event: ConnectionEvent<Upgrade, Upgrade, (), Reply>) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(e) => self.inbound.push_back(e.protocol),
            ConnectionEvent::FullyNegotiatedOutbound(e) => {
                let _ = e.info.send(Ok(e.protocol));
            }
            ConnectionEvent::DialUpgradeError(e) => {
                let _ = e.info.send(Err(e.error));
            }
            _ => {}
        }
    }
}
