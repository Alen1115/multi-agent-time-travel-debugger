//! Agent identity inference.
//!
//! Standard OpenAI packets do not say "I am Agent A". Three
//! layers, zero code changes required:
//! 1. X-Agent-Name header when the developer opts in.
//! 2. System-prompt fingerprint: hash of the first 100 chars,
//!    named after the role it declares.
//! 3. Fallback lane name.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn infer_agent(header_name: Option<&str>, body: &Value, fallback: &str) -> String {
    if let Some(name) = header_name.map(str::trim).filter(|name| !name.is_empty()) {
        // Header is caller-controlled: cap length and strip
        // control chars so it cannot inject into logs/UI.
        let clean: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
        if !clean.trim().is_empty() {
            return clean.trim().to_string();
        }
    }
    if let Some(system) = system_prompt(body) {
        let head: String = system.chars().take(100).collect();
        let digest = Sha256::digest(head.as_bytes());
        let short: String = digest.iter().take(3).map(|b| format!("{b:02x}")).collect();
        let role = role_hint(&head);
        return match role {
            Some(role) => format!("Agent-{short} ({role})"),
            None => format!("Agent-{short}"),
        };
    }
    fallback.to_string()
}

fn system_prompt(body: &Value) -> Option<String> {
    // Anthropic-style bodies carry top-level "system" and may
    // have no messages array at all; check both shapes.
    let empty = Vec::new();
    let messages = body
        .get("messages")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty);
    for message in messages {
        if message.get("role").and_then(Value::as_str) == Some("system") {
            if let Some(content) = message.get("content").and_then(Value::as_str) {
                return Some(content.to_string());
            }
        }
    }
    body.get("system")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn role_hint(head: &str) -> Option<String> {
    let lowered = head.to_lowercase();
    for (needle, role) in [
        ("engineer", "engineer"),
        ("coder", "coder"),
        ("reviewer", "reviewer"),
        ("tester", "tester"),
        ("planner", "planner"),
        ("工程師", "工程師"),
        ("測試", "測試員"),
        ("規劃", "規劃者"),
        ("審查", "審查員"),
    ] {
        if lowered.contains(needle) {
            return Some(role.to_string());
        }
    }
    None
}
