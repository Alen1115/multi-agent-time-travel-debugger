//! Shared low-level helpers used across modules: hex encoding,
//! display-safe label cleaning, and safe helper-program lookup.
//! Kept dependency-free so any module can use it without
//! creating dependency cycles. Written by Muse.

/// Lowercase hex encoding (hashes, tokens, fingerprints).
pub fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strip terminal control and bidi/format characters from
/// untrusted text before printing or storing it as a label
/// (escape-sequence / Trojan-Source style injection via a
/// shared capsule, tool name, or span attribute).
pub fn strip_unsafe_display(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .collect()
}

/// A display label: unsafe characters stripped, capped at 128
/// chars, trimmed; `fallback` when nothing printable remains.
pub fn clean_label(raw: &str, fallback: &str) -> String {
    let clean: String = strip_unsafe_display(raw).chars().take(128).collect();
    let clean = clean.trim().to_string();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_labels() {
        assert_eq!(hex_lower(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(clean_label("  a\u{202e}b\u{1b}[31m  ", "x"), "ab[31m");
        assert_eq!(clean_label("\u{200b}", "fallback"), "fallback");
        assert_eq!(clean_label("\u{200b}", ""), "");
        assert_eq!(strip_unsafe_display("a\nb"), "ab");
    }
}
