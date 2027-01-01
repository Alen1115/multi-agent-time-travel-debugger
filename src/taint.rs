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
            // Replay/breakpoint/freeze events describe a write
            // that was served from tape or blocked: it did NOT
            // mutate anything this time, so it must not taint.
            let kind = event.kind.to_ascii_lowercase();
            if kind.contains("shield-freeze")
                || kind.contains("breakpoint")
                || kind.contains("replay")
            {
                return false;
            }
            let class = event
                .payload
                .get("class")
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase);
            match class.as_deref() {
                // An explicit classification wins over the
                // method heuristic (a read-only POST, e.g. a
                // search/LLM call, is not an external write).
                Some("dangerous" | "idempotent-write" | "idempotent") => true,
                Some("read-only" | "readonly" | "read_only") => false,
                _ => matches!(
                    event
                        .payload
                        .get("method")
                        .and_then(|v| v.as_str())
                        .map(str::to_ascii_uppercase)
                        .as_deref(),
                    Some("POST" | "PUT" | "PATCH" | "DELETE")
                ),
            }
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

/// Warnings for a full replay from the start. Every recorded
/// external write already happened in the real world, while
/// replay serves it from tape instead of re-executing it, so
/// any live read during replay may observe state the recording
/// did not (or vice versa). `warnings_after(session, 0)` can
/// never express this: no write step is `< 0`.
pub fn warnings_for_replay(session: &Session) -> Vec<TaintWarning> {
    tainted_steps(session)
        .into_iter()
        .map(|write_step| TaintWarning {
            write_step,
            read_step: write_step,
            message: format!(
                "step {write_step} mutated external state during recording; replay serves it from tape, so live reads may differ from the recording. Use the recorded cache or force fresh cloud reads."
            ),
        })
        .collect()
}

pub fn class_name(class: EffectClass) -> &'static str {
    match class {
        EffectClass::ReadOnly => "read-only",
        EffectClass::Idempotent => "idempotent-write",
        EffectClass::Dangerous => "dangerous",
    }
}
