//! Async event ring buffer.
//!
//! Recording must not stall the agent: events land in a
//! bounded in-memory queue (microseconds) and a background
//! thread flushes them into the session. If the queue fills,
//! producers still never block on disk.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

pub struct RingBuffer<T> {
    inner: Arc<(Mutex<RingState<T>>, Condvar)>,
    capacity: usize,
}

struct RingState<T> {
    queue: VecDeque<T>,
    /// Events dropped because the ring was full. Recording loss
    /// must be observable, never silent: a capsule missing
    /// events while claiming full coverage is worse than a gap
    /// the developer can see and size the ring against.
    dropped: u64,
}

impl<T> Clone for RingBuffer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            capacity: self.capacity,
        }
    }
}

impl<T> RingBuffer<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(RingState {
                    queue: VecDeque::new(),
                    dropped: 0,
                }),
                Condvar::new(),
            )),
            capacity: capacity.max(1),
        }
    }

    /// Non-blocking push; drops oldest when full rather than
    /// stalling the agent's tool call. Drops are counted in
    /// [`RingBuffer::dropped`].
    pub fn push(&self, item: T) {
        let (lock, ready) = &*self.inner;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if state.queue.len() >= self.capacity {
            state.queue.pop_front();
            state.dropped = state.dropped.saturating_add(1);
        }
        state.queue.push_back(item);
        ready.notify_one();
    }

    /// Total events dropped because the ring was full.
    pub fn dropped(&self) -> u64 {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped
    }

    pub fn drain(&self) -> Vec<T> {
        let (lock, _) = &*self.inner;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.queue.drain(..).collect()
    }

    /// Wait up to `timeout` for one event. This is what the
    /// condvar is for: a flusher thread that sleeps until work
    /// arrives instead of polling `drain` in a busy loop.
    pub fn pop_timeout(&self, timeout: std::time::Duration) -> Option<T> {
        let (lock, ready) = &*self.inner;
        let deadline = std::time::Instant::now().checked_add(timeout);
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(item) = state.queue.pop_front() {
                return Some(item);
            }
            let remaining = match deadline {
                Some(deadline) => deadline.saturating_duration_since(std::time::Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                return None;
            }
            let (next, timed_out) = ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner());
            state = next;
            if timed_out.timed_out() && state.queue.is_empty() {
                return None;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queue
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
