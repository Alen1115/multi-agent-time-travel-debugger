//! Prompt origin + apply-to-code patch.
//!
//! A fixed prompt in the browser is useless if the developer
//! cannot find the line it came from. Search the workspace
//! for the original prompt text and emit a unified diff they
//! can apply, instead of manual copy-paste hunting.

use std::path::Path;

#[derive(Clone, Debug)]
pub struct PromptOrigin {
    pub file: String,
    pub line: usize,
}

/// Find where a prompt (or its first distinctive line) lives.
pub fn find_origin(workspace: &Path, prompt: &str) -> Option<PromptOrigin> {
    let needle = prompt
        .lines()
        .map(str::trim)
        .find(|line| line.len() >= 12)?;
    let mut stack = vec![workspace.to_path_buf()];
    // Bound the walk: a huge tree (or bind-mount loop, which
    // symlink checks cannot see) must not hang the CLI forever.
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > 20_000 {
            return None;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            // Never follow symlinks out of the workspace.
            if entry.file_type().map(|t| t.is_symlink()).unwrap_or(true) {
                continue;
            }
            if path.is_dir() {
                if !matches!(
                    name.as_str(),
                    ".git" | "node_modules" | ".venv" | "target" | ".matd" | "dist"
                ) {
                    stack.push(path);
                }
            } else if matches!(
                path.extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("py" | "ts" | "js" | "tsx" | "rs" | "md" | "txt" | "json" | "yaml" | "yml")
            ) {
                // Skip huge files: prompts do not live in 10MB blobs.
                if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > 10 * 1024 * 1024 {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    for (index, line) in text.lines().enumerate() {
                        if line.contains(needle) {
                            return Some(PromptOrigin {
                                file: path
                                    .strip_prefix(workspace)
                                    .unwrap_or(&path)
                                    .to_string_lossy()
                                    .replace('\\', "/"),
                                line: index + 1,
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

/// Unified diff replacing the old prompt line with the new one.
/// Every old line is `-`-prefixed and every new line
/// `+`-prefixed (a multi-line prompt previously emitted its
/// tail lines bare, corrupting the patch and letting prompt
/// text forge diff headers), with a real hunk header.
pub fn make_patch(origin: &PromptOrigin, old_line: &str, new_prompt: &str) -> String {
    // A filename may legally contain newlines on Unix; it must
    // not forge extra diff headers.
    let file: String = origin.file.chars().filter(|c| !c.is_control()).collect();
    let old_lines: Vec<&str> = if old_line.is_empty() {
        vec![""]
    } else {
        old_line.lines().collect()
    };
    let new_lines: Vec<&str> = new_prompt.lines().collect();
    let mut out = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{},{} +{},{} @@\n",
        origin.line,
        old_lines.len(),
        origin.line,
        new_lines.len()
    );
    for line in &old_lines {
        out.push_str(&format!("-{line}\n"));
    }
    for line in &new_lines {
        out.push_str(&format!("+{line}\n"));
    }
    out
}
