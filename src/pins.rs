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
    #[serde(default = "empty_object")]
    pub payload_subset: Value,
    #[serde(default)]
    pub note: String,
}

fn empty_object() -> Value {
    Value::Object(Default::default())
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
        // An empty object is the documented "any payload" subset
        // (and the serde default when the field is omitted); it
        // must match non-object payloads too, not only objects.
        (Value::Object(expected), _) if expected.is_empty() => true,
        // Legacy/hand-written pins that omitted the subset
        // deserialized as Null: that means "any payload".
        (Value::Null, _) => true,
        (Value::Object(expected), Value::Object(actual)) => expected.iter().all(|(key, value)| {
            actual
                .get(key)
                .is_some_and(|found| subset_matches(value, found))
        }),
        (Value::Array(expected), Value::Array(actual)) => {
            expected.len() == actual.len()
                && expected
                    .iter()
                    .zip(actual.iter())
                    .all(|(value, found)| subset_matches(value, found))
        }
        // `1500` pinned from one producer must still match `1500.0`
        // recorded by another; see diff::payload_equal.
        _ => crate::diff::payload_equal(expected, actual),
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
        // symlink_metadata, not exists(): a dangling symlink is a
        // planted path, not "no pins yet".
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink()
            || path
                .parent()
                .and_then(|parent| fs::symlink_metadata(parent).ok())
                .is_some_and(|parent| parent.file_type().is_symlink())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "refusing to load pins through a symlink",
            ));
        }
        // A pins file is a handful of assertions; an unbounded
        // read lets a crafted workspace OOM the assert path.
        const MAX_PINS_BYTES: u64 = 16 * 1024 * 1024;
        if metadata.len() > MAX_PINS_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pins file too large (16MB cap)",
            ));
        }
        let bytes = fs::read(&path)?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self, workspace: &Path) -> io::Result<()> {
        let path = Self::path(workspace);
        let parent = path.parent().expect("pins path always has a parent");
        // Never write through a planted symlink: a cloned repo
        // with `.matd -> /home/user` or `pins.json -> ~/.bashrc`
        // must not turn `matd pin` into an arbitrary overwrite.
        for candidate in [parent, path.as_path()] {
            if let Ok(metadata) = fs::symlink_metadata(candidate) {
                if metadata.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to save pins through symlink {}",
                            candidate.display()
                        ),
                    ));
                }
            }
        }
        fs::create_dir_all(parent)?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        // Atomic replace via a unique create_new temp file: a
        // crash mid-write must not truncate pins.json into a
        // file that load() rejects and callers silently treat
        // as "no pins" (vacuous assert pass).
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let temp = parent.join(format!(
            ".pins.json.tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let write_result = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &path)
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_result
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
