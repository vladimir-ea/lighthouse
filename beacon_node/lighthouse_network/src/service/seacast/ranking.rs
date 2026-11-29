//! Forwarding preference among competing PQ aggregates for one slot and committee.
//! The v1 attachment is a claim until it matches the decoded aggregate.
use super::{DATA, VOTES, committee_bytes};
use seacast_core::GroupId;
use std::collections::HashMap;
use types::EthSpec;

#[derive(Default)]
pub(super) struct Ranking {
    groups: HashMap<GroupId, Candidate>,
    sequence: u64,
}

#[derive(PartialEq, Eq)]
struct Votes {
    slot: [u8; 8],
    committees: Vec<u8>,
    bits: Vec<u8>,
    count: u32,
}
impl Votes {
    fn read<E: EthSpec>(claim: &[u8]) -> Option<Self> {
        let committee = 9 + DATA;
        let votes = committee + committee_bytes::<E>();
        let bits = claim.get(votes..votes + VOTES)?;
        let count = bits.iter().map(|b| b.count_ones()).sum();
        Some(Self {
            slot: claim.get(9..17)?.try_into().ok()?,
            committees: claim.get(committee..votes)?.into(),
            bits: bits.into(),
            count,
        })
    }
    fn competes(&self, other: &Self) -> bool {
        self.count > 0
            && other.count > 0
            && self.slot == other.slot
            && self.committees == other.committees
    }
    fn covers(&self, other: &Self) -> bool {
        self.competes(other) && self.bits.iter().zip(&other.bits).all(|(a, b)| b & !a == 0)
    }
}

struct Candidate {
    votes: Votes,
    held: bool,
    settled: bool,
    order: u64,
}

impl Ranking {
    pub(super) fn forget(&mut self, group: &GroupId) {
        self.groups.remove(group);
    }
    pub(super) fn clear(&mut self) {
        self.groups.clear();
    }
    fn covered(&self, votes: &Votes) -> bool {
        self.groups
            .values()
            .any(|g| g.settled && !g.held && g.votes.covers(votes))
    }
    pub(super) fn local_is_covered<E: EthSpec>(&self, claim: &[u8]) -> bool {
        Votes::read::<E>(claim).is_some_and(|v| self.covered(&v))
    }
    pub(super) fn insert<E: EthSpec>(&mut self, id: GroupId, claim: &[u8], local: bool) {
        let Some(votes) = Votes::read::<E>(claim) else {
            return;
        };
        let mut held = false;
        if !local {
            if let Some(primary) = self
                .groups
                .values_mut()
                .find(|g| !g.settled && !g.held && votes.competes(&g.votes))
            {
                if votes.count > primary.votes.count && votes.covers(&primary.votes) {
                    primary.held = true
                } else {
                    held = true
                }
            } else {
                held = self.covered(&votes);
            }
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.groups.insert(
            id,
            Candidate {
                votes,
                held,
                settled: local,
                order: self.sequence,
            },
        );
    }
    pub(super) fn held(&self, id: &GroupId) -> bool {
        self.groups.get(id).is_some_and(|c| c.held)
    }
    pub(super) fn settled(&self, id: &GroupId) -> bool {
        self.groups.get(id).is_some_and(|c| c.settled)
    }
    pub(super) fn settle(&mut self, id: GroupId, passed: bool) {
        let Some(mut candidate) = self.groups.remove(&id) else {
            return;
        };
        candidate.held = !passed || self.covered(&candidate.votes);
        candidate.settled = true;
        if !passed
            && !self
                .groups
                .values()
                .any(|g| !g.held && !g.settled && g.votes.competes(&candidate.votes))
        {
            let best = self
                .groups
                .iter()
                .filter(|(_, g)| {
                    !g.settled && g.votes.competes(&candidate.votes) && !self.covered(&g.votes)
                })
                .max_by_key(|(_, g)| (g.votes.count, g.order))
                .map(|(&id, _)| id);
            if let Some(next) = best.and_then(|id| self.groups.get_mut(&id)) {
                next.held = false;
            }
        }
        self.groups.insert(id, candidate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::MainnetEthSpec;
    #[test]
    fn promotion_and_coverage() {
        let mut rank = Ranking::default();
        let base = GroupId::default();
        let id = |v| GroupId {
            key: [v; 32],
            ..base
        };
        let claim = |v| {
            let mut c = vec![0; super::super::claim_len::<MainnetEthSpec>()];
            c[9 + DATA + committee_bytes::<MainnetEthSpec>()] = v;
            c
        };
        for (n, bits) in [(1, 3), (2, 7), (3, 9)] {
            rank.insert::<MainnetEthSpec>(id(n), &claim(bits), false);
        }
        assert!(rank.held(&id(1)) && !rank.held(&id(2)) && rank.held(&id(3)));
        rank.settle(id(2), false);
        assert!(!rank.held(&id(3)));
        rank.settle(id(3), true);
        assert!(rank.local_is_covered::<MainnetEthSpec>(&claim(1)));
        assert!(!rank.local_is_covered::<MainnetEthSpec>(&claim(3)));
    }
}
