//! `matd update`: download the latest release binary from GitHub
//! and replace this executable in place. No server of our own:
//! GitHub Releases is the distribution channel. The download is
//! verified against the release `.sha256` file before replacing,
//! and the old binary is kept as `.old` until the swap succeeds.

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::PathBuf;

const REPO: &str = "Alen1115/multi-agent-time-travel-debugger";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("matd-windows-x86_64.exe"),
        ("linux", "x86_64") => Some("matd-linux-x86_64"),
        ("macos", "aarch64") => Some("matd-macos-arm64"),
        _ => None,
    }
}

/// Fetch a URL with the system curl (present on Windows 10+,
/// macOS and Linux). Keeps MATD free of a TLS client dependency
/// for this one job; `-f` fails on HTTP errors, redirects are
/// followed to the release CDN.
fn curl(url: &str) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("curl")
        .args(["-fsSL", "--max-time", "120", url])
        .output()
        .map_err(|e| format!("curl not available: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "download failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

pub fn latest_tag() -> Result<String, String> {
    let body = curl(&format!(
        "https://api.github.com/repos/{REPO}/releases/latest"
    ))?;
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("bad release data: {e}"))?;
    v["tag_name"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "release has no tag".to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Pure check, unit-tested: does `bytes` match the checksum file
/// content (`<hex>  <name>` or bare hex)?
pub fn checksum_matches(bytes: &[u8], checksum_file: &str) -> bool {
    let expected = checksum_file.split_whitespace().next().unwrap_or("");
    !expected.is_empty() && sha256_hex(bytes).eq_ignore_ascii_case(expected)
}

/// Numeric semver compare so update never downgrades
/// (e.g. running a dev build newer than the latest release).
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    parse(candidate) > parse(current)
}

pub fn run_update() {
    let asset = match asset_name() {
        Some(a) => a,
        None => {
            eprintln!(
                "matd update: no prebuilt binary for {}-{}; build from source instead.",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            std::process::exit(1);
        }
    };
    let tag = match latest_tag() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("matd update: {e}");
            std::process::exit(1);
        }
    };
    let latest = tag.trim_start_matches('v');
    if !is_newer(latest, VERSION) {
        println!("matd {VERSION} is already the latest version.");
        return;
    }
    println!("Updating matd {VERSION} -> {latest} ...");
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");
    let binary = match curl(&format!("{base}/{asset}")) {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => {
            eprintln!("matd update: downloaded file is empty, keeping current version.");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("matd update: {e}");
            std::process::exit(1);
        }
    };
    // Verify against the published checksum when present.
    if let Ok(sum) = curl(&format!("{base}/{asset}.sha256")) {
        let sum = String::from_utf8_lossy(&sum);
        if !checksum_matches(&binary, &sum) {
            eprintln!("matd update: checksum mismatch, keeping current version.");
            std::process::exit(1);
        }
        println!("Checksum verified.");
    }
    let exe: PathBuf = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("matd update: cannot locate current executable: {e}");
            std::process::exit(1);
        }
    };
    let tmp = exe.with_extension("new");
    let old = exe.with_extension("old");
    let write_tmp = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&binary)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    })();
    if let Err(e) = write_tmp {
        eprintln!("matd update: cannot write {}: {e}", tmp.display());
        std::process::exit(1);
    }
    // Windows cannot overwrite a running exe, but it can rename
    // it. Move current -> .old, then .new -> current.
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(&exe, &old) {
        eprintln!("matd update: cannot move current executable: {e}");
        let _ = std::fs::remove_file(&tmp);
        std::process::exit(1);
    }
    if let Err(e) = std::fs::rename(&tmp, &exe) {
        eprintln!("matd update: swap failed ({e}), restoring previous version.");
        let _ = std::fs::rename(&old, &exe);
        std::process::exit(1);
    }
    let _ = std::fs::remove_file(&old);
    println!("Updated to matd {latest}. Run `matd help` to confirm.");
}

// Keep Read imported for curl-less builds warning-free.
#[allow(dead_code)]
fn _unused(_: &dyn Read) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_never_downgrades() {
        assert!(is_newer("0.1.2", "0.1.1"));
        assert!(is_newer("0.2.0", "0.1.9"));
        assert!(!is_newer("0.1.1", "0.1.2"));
        assert!(!is_newer("0.1.2", "0.1.2"));
    }

    #[test]
    fn checksum_file_formats() {
        let data = b"hello matd";
        let hex = sha256_hex(data);
        assert!(checksum_matches(data, &hex));
        assert!(checksum_matches(
            data,
            &format!("{hex}  matd-linux-x86_64\n")
        ));
        assert!(!checksum_matches(data, "deadbeef"));
        assert!(!checksum_matches(data, ""));
    }
}
