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
            // Replay/breakpoint/freeze/chaos/blocked events
            // describe a write that was served from tape,
            // blocked, or replaced by an injected fault: it
            // did NOT mutate anything this time, so it must
            // not taint. The source field matters too: an
            // "mcp:tools/call" event with source=replay is a
            // tape hit, not a live write.
            let kind = event.kind.to_ascii_lowercase();
            if kind.contains("shield-freeze")
                || kind.contains("breakpoint")
                || kind.contains("replay")
                || kind.contains("chaos")
                || kind.contains("blocked")
                || kind.contains("mock")
            {
                return false;
            }
            if matches!(
                event
                    .payload
                    .get("source")
                    .and_then(|v| v.as_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("replay" | "tape" | "mock" | "breakpoint" | "chaos-fault")
            ) {
                return false;
            }
            let class = event
                .payload
                .get("class")
                .and_then(|v| v.as_str())
                .map(|c| {
                    c.to_ascii_lowercase()
                        .chars()
                        .filter(|ch| ch.is_ascii_alphanumeric())
                        .collect::<String>()
                });
            match class.as_deref() {
                // An explicit classification wins over the
                // method heuristic (a read-only POST, e.g. a
                // search/LLM call, is not an external write).
                // Producers emit class_name() values; accept
                // the debug/serde spellings too.
                Some(
                    "dangerous" | "idempotentwrite" | "idempotent" | "write" | "mutating"
                    | "mutation",
                ) => true,
                Some("readonly" | "read") => false,
                _ => {
                    // Older capsules have no class field.
                    // MCP tool calls classify by tool name +
                    // arguments; HTTP by method + target (a
                    // GET /charge taints, a GET /status does
                    // not). Bare method is the last resort.
                    if let Some(tool) = event.payload.get("tool").and_then(|v| v.as_str()) {
                        let arguments = event
                            .payload
                            .get("arguments")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null);
                        return crate::mcp::classify_tool_call(tool, &arguments)
                            != EffectClass::ReadOnly;
                    }
                    let method = event
                        .payload
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Some(target) = event.payload.get("target").and_then(|v| v.as_str()) {
                        return crate::proxy::classify_http_target(method, target, false)
                            != EffectClass::ReadOnly;
                    }
                    matches!(
                        method.to_ascii_uppercase().as_str(),
                        "POST" | "PUT" | "PATCH" | "DELETE"
                    )
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn class_emission_and_fallbacks_taint_correctly() {
        let mut session = Session::default();
        // Explicit class: GET charge taints, POST search does not.
        session.dag.record(
            "a",
            "http:record",
            &[],
            json!({"method": "GET", "target": "https://x/charge", "class": "dangerous"}),
        );
        session.dag.record(
            "a",
            "http:record",
            &[],
            json!({"method": "POST", "target": "https://x/search", "class": "read-only"}),
        );
        // MCP live write taints; replay of the same call does not.
        session.dag.record(
            "a",
            "mcp:tools/call",
            &[],
            json!({"tool": "charge_card", "source": "live", "class": "dangerous"}),
        );
        session.dag.record(
            "a",
            "mcp:tools/call",
            &[],
            json!({"tool": "charge_card", "source": "replay", "class": "dangerous"}),
        );
        // Old capsule, no class: tool + target fallbacks.
        session.dag.record(
            "a",
            "mcp:tools/call",
            &[],
            json!({"tool": "run_query", "arguments": {"sql": "DELETE FROM t"}}),
        );
        session.dag.record(
            "a",
            "http:record",
            &[],
            json!({"method": "GET", "target": "https://x/charges"}),
        );
        session.dag.record(
            "a",
            "http:record",
            &[],
            json!({"method": "GET", "target": "https://x/status"}),
        );
        // Chaos fault never reached the upstream.
        session.dag.record(
            "a",
            "http:chaos-fault",
            &[],
            json!({"method": "POST", "target": "https://x/charge", "class": "dangerous"}),
        );
        assert_eq!(tainted_steps(&session), vec![0, 2, 4, 5]);
    }
}
