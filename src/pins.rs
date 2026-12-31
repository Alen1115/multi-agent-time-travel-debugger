//! Pin & Assert: lock expected downstream behavior.
//!
//! A developer pins a node they are happy with ("Agent C must
//! call send_report"). After an upstream prompt change and safe
//! re-run, MATD asserts every pin still holds in the new
//! branch; a missing or changed pinned behavior is a regression,
//! reported immediately instead of discovered in production.

use crate::dag::Event;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pin {
    pub agent: String,
    pub kind: String,
    /// Payload subset that must still match (empty = any).
    #[serde(default)]
    pub payload_subset: Value,
    #[serde(default)]
    pub note: String,
}

impl Pin {
    pub fn from_event(event: &Event, note: &str) -> Self {
        Self {
            agent: event.agent.clone(),
            kind: event.kind.clone(),
            payload_subset: event.payload.clone(),
            note: note.to_string(),
        }
    }

    fn matches(&self, event: &Event) -> bool {
        event.agent == self.agent
            && event.kind == self.kind
            && subset_matches(&self.payload_subset, &event.payload)
    }

    pub fn describe(&self) -> String {
        if self.note.is_empty() {
            format!("{}:{}", self.agent, self.kind)
        } else {
            format!("{}:{} ({})", self.agent, self.kind, self.note)
        }
    }
}

fn subset_matches(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => expected.iter().all(|(key, value)| {
            actual
                .get(key)
                .is_some_and(|found| subset_matches(value, found))
        }),
        _ => expected == actual,
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PinSet {
    pub pins: Vec<Pin>,
}

impl PinSet {
    pub fn path(workspace: &Path) -> PathBuf {
        workspace.join(".matd/pins.json")
    }

    pub fn load(workspace: &Path) -> io::Result<Self> {
        let path = Self::path(workspace);
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path)?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self, workspace: &Path) -> io::Result<()> {
        let path = Self::path(workspace);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &path,
            serde_json::to_vec_pretty(self)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        )
    }

    pub fn add(&mut self, pin: Pin) {
        if !self.pins.iter().any(|existing| {
            existing.agent == pin.agent
                && existing.kind == pin.kind
                && existing.payload_subset == pin.payload_subset
        }) {
            self.pins.push(pin);
        }
    }

    /// Assert every pin holds somewhere in this branch.
    /// Returns the pins that broke.
    pub fn assert_branch(&self, events: &[Event]) -> Vec<Pin> {
        self.pins
            .iter()
            .filter(|pin| !events.iter().any(|event| pin.matches(event)))
            .cloned()
            .collect()
    }
}
