use crate::dag::{Dag, EventId};
use std::collections::BTreeSet;
use std::sync::{Condvar, Mutex};

/// Deterministic replay scheduler: the enforcement half of causal
/// ordering.
///
/// A vector clock *records* the order events caused each other; it
/// does not make replay happen in that order. This scheduler is the
/// gate: during replay, an agent thread must acquire its event's
/// turn before executing it, and turns are granted strictly in the
/// DAG's deterministic order. Concurrent agents racing on threads
/// therefore replay in exactly the recorded causal order, every
/// time, instead of whichever thread the OS happens to wake first.
///
/// Usage per event:
/// ```ignore
/// scheduler.wait_turn(event_id);   // blocks until it is this event's turn
/// run_the_event();
/// scheduler.complete(event_id);    // releases the next event
/// ```
pub struct ReplayScheduler {
    order: Vec<EventId>,
    state: Mutex<SchedulerState>,
    turn_changed: Condvar,
}

struct SchedulerState {
    /// Index into `order` of the event currently allowed to run.
    cursor: usize,
    completed: BTreeSet<EventId>,
    /// Event whose turn has been claimed by exactly one waiter.
    /// Without this, two threads waiting on the same event would
    /// both wake and execute it twice.
    claimed: Option<EventId>,
}

impl ReplayScheduler {
    /// Schedule a whole session.
    pub fn new(dag: &Dag) -> Self {
        Self::from_order(dag.deterministic_order())
    }

    /// Schedule only the fork set of `event_id`: the event and its
    /// ancestors. Rewinding to a point and branching replays exactly
    /// the history that caused that point — nothing after it, and
    /// nothing concurrent that never influenced it.
    pub fn for_fork(dag: &Dag, event_id: EventId) -> Self {
        let fork_set = dag.ancestors(event_id);
        let order = dag
            .deterministic_order()
            .into_iter()
            .filter(|id| fork_set.contains(id))
            .collect();
        Self::from_order(order)
    }

    pub fn from_order(order: Vec<EventId>) -> Self {
        // A duplicated id (crafted capsule, caller bug) could
        // never complete twice: the second occurrence's waiter
        // sees the id already completed and returns false, so
        // the schedule deadlocks unfinished. Keep first only.
        let mut seen = BTreeSet::new();
        let order: Vec<EventId> = order.into_iter().filter(|id| seen.insert(*id)).collect();
        Self {
            order,
            state: Mutex::new(SchedulerState {
                cursor: 0,
                completed: BTreeSet::new(),
                claimed: None,
            }),
            turn_changed: Condvar::new(),
        }
    }

    pub fn order(&self) -> &[EventId] {
        &self.order
    }

    pub fn total(&self) -> usize {
        self.order.len()
    }

    pub fn completed_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .completed
            .len()
    }

    pub fn is_finished(&self) -> bool {
        self.completed_count() == self.order.len()
    }

    /// Non-blocking: is it this event's turn right now?
    pub fn is_turn(&self, event_id: EventId) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.order.get(state.cursor) == Some(&event_id)
    }

    /// Block until it is this event's turn and claim it. Returns
    /// true for the one waiter that claimed the turn; duplicate
    /// waiters for the same event return false after it completes,
    /// so an event never executes twice. Events not in the
    /// schedule return true immediately (they are not gated).
    pub fn wait_turn(&self, event_id: EventId) -> bool {
        if !self.order.contains(&event_id) {
            return true;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.completed.contains(&event_id) {
                return false;
            }
            if self.order.get(state.cursor) == Some(&event_id) && state.claimed.is_none() {
                state.claimed = Some(event_id);
                return true;
            }
            state = self
                .turn_changed
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Block up to `timeout` for this event's turn. Returns false
    /// on timeout instead of deadlocking forever when the agent
    /// that owned an earlier event died.
    pub fn wait_turn_timeout(&self, event_id: EventId, timeout: std::time::Duration) -> bool {
        if !self.order.contains(&event_id) {
            return true;
        }
        // checked_add: `Instant + Duration::MAX` panics.
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(|| {
                std::time::Instant::now() + std::time::Duration::from_secs(86_400 * 365)
            });
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.completed.contains(&event_id) {
                return false;
            }
            if self.order.get(state.cursor) == Some(&event_id) && state.claimed.is_none() {
                state.claimed = Some(event_id);
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next_state, timed_out) = self
                .turn_changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner());
            state = next_state;
            if timed_out.timed_out() {
                return false;
            }
        }
    }

    /// Skip the current event (its agent died) and release the next.
    pub fn abandon_current(&self) -> Option<EventId> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.order.get(state.cursor).copied()?;
        // Mark abandoned as completed so existing/future waiters
        // for it return false instead of blocking forever.
        state.completed.insert(current);
        state.claimed = None;
        state.cursor += 1;
        self.turn_changed.notify_all();
        Some(current)
    }

    /// Mark an event executed and release the next one. Completing
    /// out of turn is ignored rather than corrupting the schedule:
    /// the gate, not the caller, owns the order.
    pub fn complete(&self, event_id: EventId) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.order.get(state.cursor) == Some(&event_id) {
            state.completed.insert(event_id);
            state.claimed = None;
            state.cursor += 1;
            self.turn_changed.notify_all();
        }
    }

    /// Run `work` for an event under the gate: wait, run, complete.
    /// Completion happens even if `work` panics, so one bad event
    /// cannot deadlock the whole replay.
    pub fn run_gated<T, F: FnOnce() -> T>(&self, event_id: EventId, work: F) -> Option<T> {
        if !self.wait_turn(event_id) {
            return None;
        }
        struct CompleteOnDrop<'a> {
            scheduler: &'a ReplayScheduler,
            event_id: EventId,
        }
        impl Drop for CompleteOnDrop<'_> {
            fn drop(&mut self) {
                self.scheduler.complete(self.event_id);
            }
        }
        let _guard = CompleteOnDrop {
            scheduler: self,
            event_id,
        };
        Some(work())
    }
}
