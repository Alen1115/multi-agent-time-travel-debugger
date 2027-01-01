//! Agent identity inference.
//!
//! Standard OpenAI packets do not say "I am Agent A". Three
//! layers, zero code changes required:
//! 1. X-Agent-Name header when the developer opts in.
//! 2. System-prompt fingerprint: hash of the first 512 chars,
//!    named after the role it declares.
//! 3. Fallback lane name.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn infer_agent(header_name: Option<&str>, body: &Value, fallback: &str) -> String {
    if let Some(name) = header_name.map(str::trim).filter(|name| !name.is_empty()) {
        // Header is caller-controlled: cap length and strip
        // control/format chars (incl. bidi overrides that can
        // visually spoof another agent's lane) so it cannot
        // inject into logs/UI.
        let clean: String = name
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
            })
            .take(64)
            .collect();
        if !clean.trim().is_empty() {
            return clean.trim().to_string();
        }
    }
    if let Some(system) = system_prompt(body) {
        // 512 chars / 48 hash bits: agents sharing a boilerplate
        // opening ("You are an AI assistant...") and differing
        // later must not merge into one lane, and a 24-bit hash
        // collides by birthday around a few thousand agents.
        let head: String = system.chars().take(512).collect();
        // Hash the FULL prompt: agents sharing a boilerplate
        // opening and diverging after char 512 are different
        // lanes. Only the role hint reads the head.
        let digest = Sha256::digest(system.as_bytes());
        let short: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        let role = role_hint(&head);
        return match role {
            Some(role) => format!("Agent-{short} ({role})"),
            None => format!("Agent-{short}"),
        };
    }
    fallback.to_string()
}

/// Text of a message/system field in any shape providers use:
/// a plain string, or an array of content blocks
/// (`[{"type":"text","text":...}]`, OpenAI and Anthropic).
fn content_text(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    let blocks = value.as_array()?;
    let mut out = String::new();
    for block in blocks {
        if let Some(text) = block
            .get("text")
            .and_then(Value::as_str)
            .or_else(|| block.as_str())
        {
            if !out.is_empty() {
                out.push('\n');
            }
            // Cap the copy: identity needs the prompt, not a
            // second full copy of a multi-MB content array.
            let remaining = 64 * 1024usize.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            let mut end = remaining.min(text.len());
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            out.push_str(&text[..end]);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn system_prompt(body: &Value) -> Option<String> {
    // Anthropic-style bodies carry top-level "system" and may
    // have no messages array at all; check both shapes. Newer
    // OpenAI bodies use role "developer" for the same slot.
    let empty = Vec::new();
    let messages = body
        .get("messages")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty);
    for message in messages {
        if matches!(
            message.get("role").and_then(Value::as_str),
            Some("system" | "developer")
        ) {
            if let Some(content) = message.get("content").and_then(content_text) {
                return Some(content);
            }
        }
    }
    body.get("system").and_then(content_text)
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
        // ASCII roles need word boundaries: "protester" is not
        // a tester and "engineering" alone is not a role claim
        // either way; CJK needles have no word boundaries.
        let hit = if needle.is_ascii() {
            lowered
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word == needle)
        } else {
            lowered.contains(needle)
        };
        if hit {
            return Some(role.to_string());
        }
    }
    None
}
