//! Complete aggregate payload-copy accounting. GossipSub and Waggle observe actual per-peer copies.

use crate::types::{GossipEncoding, GossipKind, GossipTopic};
use libp2p::gossipsub::{PayloadDirection, TopicHash};
use pq_measurement::traffic::{Collector, CopyBasis, Direction, Encoding, Limits, Scope, Topic};
use std::sync::Arc;
use std::time::Duration;
use types::{ChainSpec, ForkContext, ForkName};

pub(super) struct PqTraffic {
    pub(super) collector: Arc<Collector>,
    interval: tokio::time::Interval,
}

#[derive(Clone)]
pub(super) struct WaggleTraffic {
    collector: Arc<Collector>,
    topic: TopicHash,
}
impl WaggleTraffic {
    pub(super) fn new(collector: Arc<Collector>, topic: TopicHash) -> Self {
        Self { collector, topic }
    }
    pub(super) fn sent(&self, bytes: usize) {
        self.collector
            .observe(Direction::Tx, self.topic.as_str(), bytes);
    }
    pub(super) fn received(&self, bytes: usize) {
        self.collector
            .observe(Direction::Rx, self.topic.as_str(), bytes);
    }
}
impl PqTraffic {
    pub(super) fn new(
        spec: &ChainSpec,
        forks: &ForkContext,
        segmented: bool,
    ) -> Result<Option<Self>, String> {
        let Some(recorder) = pq_measurement::global() else {
            return Ok(None);
        };
        // Include configured PQ digests, never arbitrary topics supplied by a remote peer.
        let names = configured_topics(spec, forks, segmented);
        if names.is_empty() {
            return Ok(None);
        }
        let topics = names
            .into_iter()
            .map(|name| {
                let (rx, tx) = if name.contains("/beacon_aggregate_and_proof_segment/") {
                    ("Waggle decoded inbound chunk pieces before validation",
                     "Waggle per-recipient compressed chunk pieces after stream flush")
                } else {
                    ("gossipsub::Behaviour::on_connection_handler_event Message entry, both decoded lists before filtering",
                     "gossipsub::Behaviour::send_message after peer.messages.try_push succeeds")
                };
                Topic {
                    name,
                    rx_scope: Scope {
                        code_location: rx.into(),
                        payload_encoding: Encoding::Compressed,
                        copy_basis: CopyBasis::AllReceivedCopies,
                    },
                    tx_scope: Scope {
                        code_location: tx.into(),
                        payload_encoding: Encoding::Compressed,
                        copy_basis: CopyBasis::PerRecipient,
                    },
                }
            })
            .collect();
        let collector = Collector::new(recorder.clone(), topics, Limits::default())?;
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Ok(Some(Self {
            collector,
            interval,
        }))
    }

    pub(super) fn observer(
        &self,
    ) -> impl Fn(PayloadDirection, &TopicHash, usize) + Send + Sync + 'static {
        let collector = self.collector.clone();
        move |direction, topic, bytes| {
            if !topic
                .as_str()
                .ends_with("/beacon_aggregate_and_proof/ssz_snappy")
            {
                return;
            }
            collector.observe(
                match direction {
                    PayloadDirection::Inbound => Direction::Rx,
                    PayloadDirection::Outbound => Direction::Tx,
                },
                topic.as_str(),
                bytes,
            );
        }
    }

    pub(super) fn flush(&self) {
        self.collector.tick();
    }
}

fn configured_topics(spec: &ChainSpec, forks: &ForkContext, segmented: bool) -> Vec<String> {
    let mut names = spec
        .all_digest_epochs()
        .filter(|epoch| spec.fork_name_at_epoch(*epoch) == ForkName::Pq)
        .flat_map(|epoch| {
            let digest = forks.context_bytes(epoch);
            std::iter::once(GossipKind::BeaconAggregateAndProof)
                .chain(segmented.then_some(GossipKind::BeaconAggregateAndProofSegment))
                .map(move |kind| {
                    GossipTopic::new(kind, GossipEncoding::default(), digest).to_string()
                })
        })
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    names
}

impl Drop for PqTraffic {
    fn drop(&mut self) {
        // Queue only windows whose nominal close has passed. Partial shutdown windows stay unknown.
        self.collector.shutdown();
    }
}

pub(super) async fn wait_tick(traffic: &mut Option<PqTraffic>) {
    match traffic {
        Some(traffic) => {
            traffic.interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Epoch, Hash256, MainnetEthSpec, Slot};

    #[test]
    fn aggregate_traffic_allowlist_uses_configured_pq_digest_only() {
        let mut spec = ChainSpec::mainnet();
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        assert!(configured_topics(&spec, &forks, false).is_empty());
        spec.pq_fork_epoch = Some(Epoch::new(0));
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        let topics = configured_topics(&spec, &forks, false);
        assert!(!topics.is_empty());
        assert!(
            configured_topics(&spec, &forks, true)
                .iter()
                .any(|t| t.contains("/beacon_aggregate_and_proof_segment/"))
        );
        assert!(topics.iter().all(|topic| {
            topic.contains("/beacon_aggregate_and_proof/") && topic.ends_with("/ssz_snappy")
        }));
        let mut unique = topics.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique, topics);
        // A different genesis root has a different valid topic set: arbitrary remote topics
        // cannot extend this allowlist or allocate measurement state.
        let other =
            ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::repeat_byte(1), &spec);
        assert!(
            topics
                .iter()
                .all(|topic| !configured_topics(&spec, &other, false).contains(topic))
        );
    }
}
