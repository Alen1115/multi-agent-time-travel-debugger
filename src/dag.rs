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
        let mut seen = BTreeSet::new();
        let mut stack = vec![id];
        while let Some(current) = stack.pop() {
            if seen.insert(current) {
                if let Some(event) = self.get(current) {
                    stack.extend(event.parents.iter().copied());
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
        let mut indegree: BTreeMap<EventId, usize> = BTreeMap::new();
        let mut children: BTreeMap<EventId, Vec<EventId>> = BTreeMap::new();
        for event in &self.events {
            indegree.insert(event.id, event.parents.len());
            for parent in &event.parents {
                children.entry(*parent).or_default().push(event.id);
            }
        }
        let key = |dag: &Dag, id: EventId| {
            let event = dag.get(id).expect("ready event exists");
            Reverse((event.clock.lamport_sum(), event.agent.clone(), id))
        };
        let mut ready: BinaryHeap<_> = indegree
            .iter()
            .filter(|(_, degree)| **degree == 0)
            .map(|(id, _)| key(self, *id))
            .collect();
        let mut order = Vec::with_capacity(self.events.len());
        while let Some(Reverse((_, _, next))) = ready.pop() {
            order.push(next);
            if let Some(kids) = children.get(&next) {
                for kid in kids {
                    let degree = indegree.get_mut(kid).expect("child tracked");
                    *degree -= 1;
                    if *degree == 0 {
                        ready.push(key(self, *kid));
                    }
                }
            }
        }
        debug_assert_eq!(order.len(), self.events.len(), "DAG must be acyclic");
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
