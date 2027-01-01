use crate::clock::VectorClock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub type EventId = u64;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub agent: String,
    pub kind: String,
    pub parents: Vec<EventId>,
    pub clock: VectorClock,
    pub payload: Value,
}

/// The causal DAG of everything the interception layer observed.
///
/// Parents are the events this event causally depends on (a message
/// received, a resource version read, the agent's own previous step).
/// Because parents must already exist, cycles are impossible by
/// construction.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Dag {
    events: Vec<Event>,
}

impl Dag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        agent: &str,
        kind: &str,
        parents: &[EventId],
        payload: Value,
    ) -> EventId {
        // Duplicate parents carry no extra causality; storing
        // them would inflate indegrees and ancestor walks.
        let mut unique_parents: Vec<EventId> = Vec::with_capacity(parents.len());
        for parent in parents {
            if !unique_parents.contains(parent) {
                unique_parents.push(*parent);
            }
        }
        let parents = &unique_parents[..];
        let mut clock = VectorClock::new();
        for parent in parents {
            let parent_event = self
                .get(*parent)
                .unwrap_or_else(|| panic!("parent event {parent} does not exist"));
            clock.merge(&parent_event.clock);
        }
        clock.tick(agent);
        let id = self.events.len() as EventId;
        self.events.push(Event {
            id,
            agent: agent.to_string(),
            kind: kind.to_string(),
            parents: parents.to_vec(),
            clock,
            payload,
        });
        id
    }

    /// Rebuild a DAG from stored events (debug capsule loading).
    /// Events must be in id order with parents before children.
    pub fn from_events(events: Vec<Event>) -> Self {
        Self { events }
    }

    pub fn get(&self, id: EventId) -> Option<&Event> {
        self.events.get(id as usize)
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// All ancestors of an event, including itself: the exact set of
    /// events that must be replayed to reach this point in history.
    /// This is the fork point for a new timeline branch.
    pub fn ancestors(&self, id: EventId) -> BTreeSet<EventId> {
        // Only events that exist: a crafted/deserialized DAG
        // can name parents (or a fork point) that are not in
        // the graph, and replaying a phantom id is never right.
        let by_id: BTreeMap<EventId, &Event> =
            self.events.iter().map(|event| (event.id, event)).collect();
        let mut seen = BTreeSet::new();
        if !by_id.contains_key(&id) {
            return seen;
        }
        let mut stack = vec![id];
        while let Some(current) = stack.pop() {
            if seen.insert(current) {
                if let Some(event) = by_id.get(&current) {
                    stack.extend(
                        event
                            .parents
                            .iter()
                            .copied()
                            .filter(|parent| by_id.contains_key(parent)),
                    );
                }
            }
        }
        seen
    }

    /// A deterministic replay schedule: topological order over causal
    /// edges, with a stable tie-break (clock sum, agent, id) for
    /// concurrent events. Running this any number of times over the
    /// same DAG always yields the same schedule, so a race that was
    /// recorded once replays identically forever.
    pub fn deterministic_order(&self) -> Vec<EventId> {
        // Kahn's algorithm with a min-heap keyed by
        // (lamport sum, agent, id). The previous implementation
        // re-sorted the whole ready set on every step: O(n^2 log n),
        // which measured 166ms at 5k independent events and would
        // take ~16s at 50k. Heap version is O((n+e) log n) with
        // identical tie-breaking.
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;
        // Index by id, not position: a deserialized/crafted DAG
        // may have non-sequential or duplicate ids, parents
        // that do not exist, self-parents, or even a cycle.
        // The schedule must still contain every unique event
        // exactly once instead of silently dropping the ones
        // Kahn's algorithm could not reach.
        let mut by_id: BTreeMap<EventId, &Event> = BTreeMap::new();
        for event in &self.events {
            by_id.entry(event.id).or_insert(event);
        }
        let mut indegree: BTreeMap<EventId, usize> = BTreeMap::new();
        let mut children: BTreeMap<EventId, Vec<EventId>> = BTreeMap::new();
        for event in by_id.values() {
            let mut parents: Vec<EventId> = event
                .parents
                .iter()
                .copied()
                .filter(|parent| *parent != event.id && by_id.contains_key(parent))
                .collect();
            parents.sort_unstable();
            parents.dedup();
            indegree.insert(event.id, parents.len());
            for parent in parents {
                children.entry(parent).or_default().push(event.id);
            }
        }
        let key = |id: EventId| {
            let event = by_id[&id];
            Reverse((event.clock.lamport_sum(), event.agent.clone(), id))
        };
        let mut ready: BinaryHeap<_> = indegree
            .iter()
            .filter(|(_, degree)| **degree == 0)
            .map(|(id, _)| key(*id))
            .collect();
        let mut order = Vec::with_capacity(by_id.len());
        let mut scheduled: BTreeSet<EventId> = BTreeSet::new();
        while let Some(Reverse((_, _, next))) = ready.pop() {
            order.push(next);
            scheduled.insert(next);
            if let Some(kids) = children.get(&next) {
                for kid in kids {
                    let degree = indegree.get_mut(kid).expect("child tracked");
                    *degree -= 1;
                    if *degree == 0 {
                        ready.push(key(*kid));
                    }
                }
            }
        }
        if order.len() < by_id.len() {
            // Cycle in a crafted graph: append the unreachable
            // remainder in the same deterministic key order
            // rather than losing those events from replay.
            let mut rest: Vec<EventId> = by_id
                .keys()
                .copied()
                .filter(|id| !scheduled.contains(id))
                .collect();
            rest.sort_by_key(|id| {
                let event = by_id[id];
                (event.clock.lamport_sum(), event.agent.clone(), *id)
            });
            order.extend(rest);
        }
        debug_assert_eq!(order.len(), by_id.len());
        order
    }
}

/// Versioned shared resources (files, keys, documents).
///
/// Every write creates an immutable version stamped with the writer's
/// clock. A read is pinned to the newest version that causally
/// happens-before the reader. If B never synced with A's write, B
/// deterministically reads the older version — in the original run and
/// in every replay — instead of racing the wall clock.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SharedStore {
    versions: BTreeMap<String, Vec<ResourceVersion>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResourceVersion {
    pub writer_event: EventId,
    pub clock: VectorClock,
    pub value: Value,
}

impl SharedStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn write(&mut self, resource: &str, writer: &Event, value: Value) -> usize {
        let entry = self.versions.entry(resource.to_string()).or_default();
        entry.push(ResourceVersion {
            writer_event: writer.id,
            clock: writer.clock.clone(),
            value,
        });
        entry.len() - 1
    }

    /// The version a reader with this clock must see. Returns the
    /// version index and value, or None if no write is causally
    /// visible to the reader yet.
    pub fn read_as_of(
        &self,
        resource: &str,
        reader_clock: &VectorClock,
    ) -> Option<(usize, &Value)> {
        let versions = self.versions.get(resource)?;
        versions
            .iter()
            .enumerate()
            .filter(|(_, version)| version.clock.happens_before_or_equal(reader_clock))
            .max_by(|(ia, a), (ib, b)| {
                a.clock
                    .lamport_sum()
                    .cmp(&b.clock.lamport_sum())
                    .then_with(|| ia.cmp(ib))
            })
            .map(|(index, version)| (index, &version.value))
    }

    pub fn version_count(&self, resource: &str) -> usize {
        self.versions.get(resource).map_or(0, |v| v.len())
    }
}
