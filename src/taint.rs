//! External-state taint tracking.
//!
//! MATD cannot rewind a cloud database, and pretending
//! otherwise corrupts replay logic. Instead: writes to the
//! outside world taint the timeline from that step on. Reads
//! after a taint point may observe mutated external state, so
//! replay warns and offers the recorded cache instead.

use crate::effects::EffectClass;
use crate::storage::Session;

#[derive(Clone, Debug)]
pub struct TaintWarning {
    pub write_step: u64,
    pub read_step: u64,
    pub message: String,
}

/// Steps whose recorded effect mutated external state.
pub fn tainted_steps(session: &Session) -> Vec<u64> {
    session
        .dag
        .events()
        .iter()
        .filter(|event| {
            !event.kind.contains("shield-freeze")
                && (event.payload.get("class").and_then(|v| v.as_str()) == Some("dangerous")
                    || event.payload.get("class").and_then(|v| v.as_str())
                        == Some("idempotent-write")
                    || matches!(
                        event.payload.get("method").and_then(|v| v.as_str()),
                        Some("POST" | "PUT" | "PATCH" | "DELETE")
                    ))
        })
        .map(|event| event.id)
        .collect()
}

/// Warn when replaying past `fork_at` crosses a tainted write:
/// later reads may not match the recording.
pub fn warnings_after(session: &Session, fork_at: u64) -> Vec<TaintWarning> {
    let tainted = tainted_steps(session);
    let mut warnings = Vec::new();
    for write_step in tainted {
        if write_step < fork_at {
            warnings.push(TaintWarning {
                write_step,
                read_step: fork_at,
                message: format!(
                    "step {write_step} mutated external state; reads from step {fork_at} may differ from the recording. Use the recorded cache or force fresh cloud reads."
                ),
            });
        }
    }
    warnings
}

pub fn class_name(class: EffectClass) -> &'static str {
    match class {
        EffectClass::ReadOnly => "read-only",
        EffectClass::Idempotent => "idempotent-write",
        EffectClass::Dangerous => "dangerous",
    }
}
