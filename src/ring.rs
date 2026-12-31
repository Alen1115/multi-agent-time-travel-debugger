//! Async event ring buffer.
//!
//! Recording must not stall the agent: events land in a
//! bounded in-memory queue (microseconds) and a background
//! thread flushes them into the session. If the queue fills,
//! producers still never block on disk.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

pub struct RingBuffer<T> {
    inner: Arc<(Mutex<VecDeque<T>>, Condvar)>,
    capacity: usize,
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
            inner: Arc::new((Mutex::new(VecDeque::new()), Condvar::new())),
            capacity: capacity.max(1),
        }
    }

    /// Non-blocking push; drops oldest when full rather than
    /// stalling the agent's tool call.
    pub fn push(&self, item: T) {
        let (lock, ready) = &*self.inner;
        let mut queue = lock.lock().unwrap_or_else(|e| e.into_inner());
        if queue.len() >= self.capacity {
            queue.pop_front();
        }
        queue.push_back(item);
        ready.notify_one();
    }

    pub fn drain(&self) -> Vec<T> {
        let (lock, _) = &*self.inner;
        let mut queue = lock.lock().unwrap_or_else(|e| e.into_inner());
        queue.drain(..).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
