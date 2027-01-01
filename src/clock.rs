use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// A vector clock: one counter per agent.
///
/// Wall-clock timestamps cannot tell "B read the file because A wrote it"
/// apart from "B happened to run 0.05s later". A vector clock can: event X
/// happens-before event Y iff every counter in X is <= the matching counter
/// in Y and at least one is strictly less. If neither direction holds, the
/// events are concurrent and replay must not invent an order between them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorClock {
    counters: BTreeMap<String, u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CausalRelation {
    Before,
    After,
    Equal,
    Concurrent,
}

impl VectorClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counts(&self) -> &BTreeMap<String, u64> {
        &self.counters
    }

    pub fn tick(&mut self, agent: &str) {
        let counter = self.counters.entry(agent.to_string()).or_insert(0);
        *counter = counter.saturating_add(1);
    }

    pub fn get(&self, agent: &str) -> u64 {
        self.counters.get(agent).copied().unwrap_or(0)
    }

    /// Merge another clock into this one (element-wise max). This is the
    /// "causal sync" step when an agent receives a message or reads a
    /// resource another agent wrote.
    pub fn merge(&mut self, other: &VectorClock) {
        for (agent, value) in &other.counters {
            let entry = self.counters.entry(agent.clone()).or_insert(0);
            *entry = (*entry).max(*value);
        }
    }

    pub fn relation(&self, other: &VectorClock) -> CausalRelation {
        let mut less = false;
        let mut greater = false;
        let agents: std::collections::BTreeSet<&String> =
            self.counters.keys().chain(other.counters.keys()).collect();
        for agent in agents {
            match self.get(agent).cmp(&other.get(agent)) {
                Ordering::Less => less = true,
                Ordering::Greater => greater = true,
                Ordering::Equal => {}
            }
        }
        match (less, greater) {
            (false, false) => CausalRelation::Equal,
            (true, false) => CausalRelation::Before,
            (false, true) => CausalRelation::After,
            (true, true) => CausalRelation::Concurrent,
        }
    }

    pub fn happens_before(&self, other: &VectorClock) -> bool {
        self.relation(other) == CausalRelation::Before
    }

    pub fn happens_before_or_equal(&self, other: &VectorClock) -> bool {
        matches!(
            self.relation(other),
            CausalRelation::Before | CausalRelation::Equal
        )
    }

    /// Lamport-style scalar summary. Useful for display ordering only;
    /// it cannot distinguish concurrency from causality, so it is never
    /// used to decide correctness.
    pub fn lamport_sum(&self) -> u64 {
        self.counters
            .values()
            .fold(0u64, |a, b| a.saturating_add(*b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_agents_are_not_ordered() {
        let mut a = VectorClock::new();
        a.tick("A");
        let mut b = VectorClock::new();
        b.tick("B");
        assert_eq!(a.relation(&b), CausalRelation::Concurrent);
    }

    #[test]
    fn merge_creates_causal_edge() {
        let mut a = VectorClock::new();
        a.tick("A");
        let mut b = VectorClock::new();
        b.merge(&a);
        b.tick("B");
        assert!(a.happens_before(&b));
    }
}
