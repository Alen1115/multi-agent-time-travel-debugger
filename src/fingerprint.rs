//! Tool & environment fingerprint.
//!
//! Yesterday's timeline breaks when today's tool signatures
//! changed. Record the git commit and tool schemas with the
//! capsule; before replay, compare and warn with the exact
//! drift instead of crashing mid-run.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Fingerprint {
    pub git_commit: Option<String>,
    /// tool name -> parameter names at record time
    pub tools: BTreeMap<String, Vec<String>>,
}

impl Fingerprint {
    pub fn capture(workspace: &std::path::Path) -> Self {
        let git_commit = crate::util::resolve_program("git", Some(workspace)).and_then(|git| {
            std::process::Command::new(git)
                .args(["rev-parse", "HEAD"])
                .current_dir(workspace)
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
                // Only a real commit hash is stored/printed later.
                .filter(|hash| {
                    (7..=64).contains(&hash.len()) && hash.bytes().all(|b| b.is_ascii_hexdigit())
                })
        });
        Self {
            git_commit,
            tools: BTreeMap::new(),
        }
    }

    /// Extract tool schemas from recorded MCP initialize /
    /// tools/list style payloads and tool-call arguments.
    pub fn observe_payload(&mut self, payload: &serde_json::Value) {
        if let Some(tools) = payload.get("tools").and_then(|v| v.as_array()) {
            for tool in tools {
                if let Some(name) = tool.get("name").and_then(|v| v.as_str()) {
                    let name = crate::util::clean_label(name, "");
                    if name.is_empty() {
                        continue;
                    }
                    let params: Vec<String> = tool
                        .get("inputSchema")
                        .and_then(|schema| schema.get("properties"))
                        .and_then(|props| props.as_object())
                        .map(|props| {
                            props
                                .keys()
                                .map(|k| crate::util::clean_label(k, ""))
                                .collect()
                        })
                        .unwrap_or_default();
                    // A later schema-less mention of the tool
                    // must not erase the recorded parameter list
                    // (that manufactured false drift / hid real
                    // drift depending on observation order).
                    match self.tools.get(&name) {
                        Some(existing) if !existing.is_empty() && params.is_empty() => {}
                        _ => {
                            self.tools.insert(name, params);
                        }
                    }
                }
            }
        }
        if let (Some(name), Some(arguments)) = (
            payload.get("name").and_then(|v| v.as_str()),
            payload.get("arguments").and_then(|v| v.as_object()),
        ) {
            let name = crate::util::clean_label(name, "");
            if !name.is_empty() {
                // Union across calls: the first call may pass a
                // subset of optional parameters.
                let entry = self.tools.entry(name).or_default();
                for key in arguments.keys() {
                    let key = crate::util::clean_label(key, "");
                    if !key.is_empty() && !entry.contains(&key) {
                        entry.push(key);
                    }
                }
                entry.sort();
            }
        }
    }

    /// Human-readable drift lines; empty means identical.
    pub fn drift_against(&self, current: &Fingerprint) -> Vec<String> {
        let mut lines = Vec::new();
        if self.git_commit != current.git_commit {
            lines.push(format!(
                "git commit changed: {} -> {}",
                self.git_commit.as_deref().unwrap_or("none"),
                current.git_commit.as_deref().unwrap_or("none")
            ));
        }
        // An empty current tool set means "not observed yet"
        // (replay checks drift before the program runs, so it
        // cannot know today's tools), not "every tool was
        // deleted". Claiming deletion manufactured a false
        // alarm for every recorded tool on every replay.
        if current.tools.is_empty() {
            return lines;
        }
        for (tool, params) in &self.tools {
            match current.tools.get(tool) {
                None => lines.push(format!("tool {tool} no longer exists")),
                Some(now) if now != params => lines.push(format!(
                    "tool {tool} parameters changed: [{}] -> [{}]",
                    params.join(", "),
                    now.join(", ")
                )),
                _ => {}
            }
        }
        lines
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        // Capsule attachments are untrusted input and these
        // strings are printed to the terminal during replay:
        // bound counts/lengths and strip control characters
        // (terminal escape injection via a crafted capsule).
        if bytes.len() > 1024 * 1024 {
            return None;
        }
        let mut parsed: Self = serde_json::from_slice(bytes).ok()?;
        parsed.git_commit = parsed.git_commit.filter(|hash| {
            (7..=64).contains(&hash.len()) && hash.bytes().all(|b| b.is_ascii_hexdigit())
        });
        parsed.tools = parsed
            .tools
            .into_iter()
            .take(1000)
            .filter_map(|(name, params)| {
                let name = crate::util::clean_label(&name, "");
                if name.is_empty() {
                    return None;
                }
                let params = params
                    .into_iter()
                    .take(256)
                    .map(|param| crate::util::clean_label(&param, ""))
                    .filter(|param| !param.is_empty())
                    .collect();
                Some((name, params))
            })
            .collect();
        Some(parsed)
    }
}
