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
        let git_commit = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(workspace)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string());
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
                    let params = tool
                        .get("inputSchema")
                        .and_then(|schema| schema.get("properties"))
                        .and_then(|props| props.as_object())
                        .map(|props| props.keys().cloned().collect())
                        .unwrap_or_default();
                    self.tools.insert(name.to_string(), params);
                }
            }
        }
        if let (Some(name), Some(arguments)) = (
            payload.get("name").and_then(|v| v.as_str()),
            payload.get("arguments").and_then(|v| v.as_object()),
        ) {
            self.tools
                .entry(name.to_string())
                .or_insert_with(|| arguments.keys().cloned().collect());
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
        serde_json::from_slice(bytes).ok()
    }
}
