//! A whole copy and a reconstruction can reach validation in either order. Only
//! the whole copy has a GossipSub cache entry and a propagation source to score.
use super::super::NetworkEvent;
use crate::{MessageAcceptance, MessageId, PeerId};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use types::EthSpec;

enum State<E: EthSpec> {
    Whole,
    Reconstructed { whole: Option<Box<NetworkEvent<E>>> },
    Accepted,
}
pub(in crate::service) enum Whole<E: EthSpec> {
    Deliver(NetworkEvent<E>),
    Waiting,
    Accept(MessageId, PeerId),
}
pub(in crate::service) struct Receipts<E: EthSpec> {
    live: HashMap<MessageId, (Instant, State<E>)>,
    lifetime: Duration,
    buffered: usize,
}
impl<E: EthSpec> Receipts<E> {
    pub(in crate::service) fn new(slot: Duration) -> Self {
        Self {
            live: HashMap::new(),
            lifetime: slot.saturating_mul(2),
            buffered: 0,
        }
    }
    pub(in crate::service) fn reconstructed(&mut self, id: &MessageId) -> bool {
        if self.live.contains_key(id) || self.live.len() >= 512 {
            return false;
        }
        // When consensus drops a job or defers it, let a waiting whole copy
        // enter regular processing before the GossipSub validation cache expires.
        self.live.insert(
            id.clone(),
            (
                Instant::now() + Duration::from_secs(1),
                State::Reconstructed { whole: None },
            ),
        );
        true
    }
    pub(in crate::service) fn whole(&mut self, event: NetworkEvent<E>) -> Whole<E> {
        let NetworkEvent::PubsubMessage {
            ref id,
            source,
            decoded_bytes,
            ..
        } = event
        else {
            return Whole::Deliver(event);
        };
        match self.live.get_mut(id) {
            Some((_, State::Accepted)) => return Whole::Accept(id.clone(), source),
            Some((_, State::Reconstructed { whole }))
                if self.buffered.saturating_add(decoded_bytes) <= 16 * 1024 * 1024 =>
            {
                if whole.is_none() {
                    self.buffered += decoded_bytes;
                    *whole = Some(Box::new(event));
                }
                return Whole::Waiting;
            }
            _ => {}
        }
        if self.live.len() < 512 {
            self.live
                .insert(id.clone(), (Instant::now() + self.lifetime, State::Whole));
        }
        Whole::Deliver(event)
    }
    /// Return the actual whole sender when its cache entry needs the verdict.
    pub(in crate::service) fn validated(
        &mut self,
        id: &MessageId,
        verdict: MessageAcceptance,
    ) -> Option<PeerId> {
        if !matches!(self.live.get(id), Some((_, State::Reconstructed { .. }))) {
            return None;
        }
        let (_, State::Reconstructed { whole }) = self.live.remove(id)? else {
            return None;
        };
        if verdict == MessageAcceptance::Accept {
            self.live.insert(
                id.clone(),
                (Instant::now() + self.lifetime, State::Accepted),
            );
        }
        match whole.as_deref() {
            Some(NetworkEvent::PubsubMessage {
                source,
                decoded_bytes,
                ..
            }) => {
                self.buffered = self.buffered.saturating_sub(*decoded_bytes);
                Some(*source)
            }
            _ => None,
        }
    }
    /// The verdict on a whole copy. `true`: the copy is on record, so a
    /// reconstruction may be waiting on its verdict.
    pub(in crate::service) fn whole_validated(
        &mut self,
        id: &MessageId,
        verdict: MessageAcceptance,
    ) -> bool {
        let Some((until, state @ State::Whole)) = self.live.get_mut(id) else {
            return false;
        };
        if verdict == MessageAcceptance::Accept {
            *state = State::Accepted;
            *until = Instant::now() + self.lifetime;
        }
        true
    }
    pub(in crate::service) fn accepted(&self, id: &MessageId) -> bool {
        matches!(self.live.get(id), Some((_, State::Accepted)))
    }
    pub(in crate::service) fn expire(&mut self) -> Option<NetworkEvent<E>> {
        let now = Instant::now();
        let mut retry = None;
        self.live.retain(|_, (until, state)| {
            if now < *until {
                return true;
            }
            if let State::Reconstructed { whole: Some(_) } = state {
                if retry.is_none() {
                    if let State::Reconstructed { whole: Some(event) } =
                        std::mem::replace(state, State::Whole)
                    {
                        if let NetworkEvent::PubsubMessage { decoded_bytes, .. } = &*event {
                            self.buffered = self.buffered.saturating_sub(*decoded_bytes);
                        }
                        retry = Some(*event);
                    }
                    *until = now + self.lifetime;
                }
                return true;
            }
            false
        });
        retry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PubsubMessage, TopicHash, service::GossipOrigin};
    use std::time::SystemTime;
    use types::{
        ExecutionPayloadEnvelopeGloas, MainnetEthSpec, SignedExecutionPayloadEnvelopeGloas,
    };

    fn whole(id: &MessageId, source: PeerId) -> NetworkEvent<MainnetEthSpec> {
        NetworkEvent::PubsubMessage {
            origin: GossipOrigin::Whole,
            id: id.clone(),
            source,
            topic: TopicHash::from_raw("whole"),
            received_at: Instant::now(),
            received_wall: SystemTime::now(),
            decoded_bytes: 512,
            message: PubsubMessage::ExecutionPayload(Box::new(
                SignedExecutionPayloadEnvelopeGloas {
                    signature: bls::Signature::empty(),
                    message: ExecutionPayloadEnvelopeGloas::empty(),
                },
            )),
        }
    }
    #[test]
    fn reconciles_both_arrival_orders_and_returns_whole_sender() {
        let mut receipts = Receipts::new(Duration::from_secs(12));
        let a = MessageId::from(vec![0; 20]);
        let b = MessageId::from(vec![1; 20]);
        let peer = PeerId::random();
        assert!(matches!(receipts.whole(whole(&a, peer)), Whole::Deliver(_)));
        assert!(!receipts.reconstructed(&a));
        assert!(receipts.reconstructed(&b));
        assert!(matches!(receipts.whole(whole(&b, peer)), Whole::Waiting));
        assert_eq!(
            receipts.validated(&b, MessageAcceptance::Accept),
            Some(peer)
        );
        assert_eq!(receipts.buffered, 0);
        assert!(matches!(receipts.whole(whole(&b, peer)), Whole::Accept(..)));
    }
    #[test]
    fn whole_copy_verdict_stands_for_a_later_reconstruction() {
        let mut receipts = Receipts::new(Duration::from_secs(12));
        let (a, b) = (MessageId::from(vec![0; 20]), MessageId::from(vec![1; 20]));
        let peer = PeerId::random();
        assert!(!receipts.whole_validated(&a, MessageAcceptance::Accept));
        for (id, verdict) in [
            (&a, MessageAcceptance::Accept),
            (&b, MessageAcceptance::Reject),
        ] {
            assert!(matches!(receipts.whole(whole(id, peer)), Whole::Deliver(_)));
            assert!(receipts.whole_validated(id, verdict));
            assert!(!receipts.reconstructed(id));
            assert_eq!(receipts.accepted(id), verdict == MessageAcceptance::Accept);
        }
    }
    #[test]
    fn retries_whole_copy_if_consensus_drops_reconstruction() {
        let mut receipts = Receipts::new(Duration::from_secs(12));
        let id = MessageId::from(vec![0; 20]);
        let peer = PeerId::random();
        assert!(receipts.reconstructed(&id));
        assert!(matches!(receipts.whole(whole(&id, peer)), Whole::Waiting));
        receipts.live.get_mut(&id).unwrap().0 = Instant::now();
        assert!(
            matches!(receipts.expire(), Some(NetworkEvent::PubsubMessage { source, .. }) if source == peer)
        );
        assert_eq!(receipts.buffered, 0);
        assert!(receipts.expire().is_none());
    }
}
