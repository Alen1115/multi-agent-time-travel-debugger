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

/// Resolve a helper program (`git`, `curl`) to an absolute
/// path without ever searching the current/workspace
/// directory. On Windows, `Command::new("git")` searches the
/// current directory before PATH, so a `git.exe`/`curl.exe`
/// planted in an untrusted project folder would execute when
/// the developer merely runs `matd run`/`matd update` there.
/// Relative and empty PATH entries (empty means cwd) are
/// skipped for the same reason.
pub(crate) fn resolve_program(
    name: &str,
    avoid_dir: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    let avoid = avoid_dir.and_then(|dir| std::fs::canonicalize(dir).ok());
    // System directories first: a writable PATH entry placed
    // ahead of System32//usr/bin must not shadow curl/git for
    // update/fingerprint. PATH is only a fallback.
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    #[cfg(unix)]
    dirs.extend(["/usr/bin", "/bin", "/usr/local/bin"].map(std::path::PathBuf::from));
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        dirs.push(std::path::PathBuf::from(system_root).join("System32"));
    }
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    for dir in dirs {
        if !dir.is_absolute() {
            continue;
        }
        if let Some(avoid) = &avoid {
            if std::fs::canonicalize(&dir).ok().as_ref() == Some(avoid) {
                continue;
            }
        }
        let candidates: Vec<std::path::PathBuf> = if cfg!(windows) {
            vec![dir.join(format!("{name}.exe"))]
        } else {
            vec![dir.join(name)]
        };
        for candidate in candidates {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let executable = std::fs::metadata(&candidate)
                    .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false);
                if executable {
                    return Some(candidate);
                }
            }
            #[cfg(not(unix))]
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn clean_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

impl Fingerprint {
    pub fn capture(workspace: &std::path::Path) -> Self {
        let git_commit = resolve_program("git", Some(workspace)).and_then(|git| {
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
                    let name = clean_label(name);
                    if name.is_empty() {
                        continue;
                    }
                    let params: Vec<String> = tool
                        .get("inputSchema")
                        .and_then(|schema| schema.get("properties"))
                        .and_then(|props| props.as_object())
                        .map(|props| props.keys().map(|k| clean_label(k)).collect())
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
            let name = clean_label(name);
            if !name.is_empty() {
                // Union across calls: the first call may pass a
                // subset of optional parameters.
                let entry = self.tools.entry(name).or_default();
                for key in arguments.keys() {
                    let key = clean_label(key);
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
                let name = clean_label(&name);
                if name.is_empty() {
                    return None;
                }
                let params = params
                    .into_iter()
                    .take(256)
                    .map(|param| clean_label(&param))
                    .filter(|param| !param.is_empty())
                    .collect();
                Some((name, params))
            })
            .collect();
        Some(parsed)
    }
}
