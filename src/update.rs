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
const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;

fn curl(url: &str) -> Result<Vec<u8>, String> {
    // Absolute resolution, never the current directory: on
    // Windows a planted curl.exe in the project folder would
    // otherwise run (and "verify" its own payload) when the
    // developer runs `matd update` there.
    let curl = crate::fingerprint::resolve_program("curl", Some(std::path::Path::new(".")))
        .ok_or_else(|| "curl not available".to_string())?;
    let mut child = std::process::Command::new(curl)
        .args([
            // -q first: ignore ~/.curlrc, which could add
            // insecure/output options to the update download.
            "-q",
            "-fsSL",
            "--max-time",
            "120",
            // HTTPS only, including redirects: an update binary
            // must never arrive over plaintext.
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-filesize",
            "104857600",
            "--",
            url,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl not available: {e}"))?;
    // --max-filesize only applies when the server sends a
    // Content-Length; a chunked response could stream without
    // bound into memory. Read with a hard cap and kill past it.
    let mut stdout = child.stdout.take().expect("piped stdout");
    // Drain stderr concurrently: a full stderr pipe would
    // otherwise block curl while we block reading stdout.
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let stderr_thread = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stderr_pipe.by_ref().take(64 * 1024).read_to_end(&mut text);
        text
    });
    let mut body = Vec::new();
    let read_result = stdout
        .by_ref()
        .take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut body);
    if body.len() as u64 > MAX_DOWNLOAD_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stderr_thread.join();
        return Err("download too large, keeping current version".to_string());
    }
    read_result.map_err(|e| format!("download failed: {e}"))?;
    let status = child.wait().map_err(|e| format!("download failed: {e}"))?;
    let stderr = stderr_thread.join().unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "download failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    Ok(body)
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
    // Exactly one SHA-256 hex digest: anything else (truncated
    // file, HTML error page, other hash algorithm) fails closed.
    expected.len() == 64
        && expected.bytes().all(|b| b.is_ascii_hexdigit())
        && sha256_hex(bytes).eq_ignore_ascii_case(expected)
}

/// Numeric semver compare so update never downgrades
/// (e.g. running a dev build newer than the latest release).
pub fn is_newer(candidate: &str, current: &str) -> bool {
    // A prerelease (0.1.3-beta) is not newer than its release
    // line for update purposes; never auto-install one.
    if candidate.contains('-') {
        return false;
    }
    // Strip prerelease/build suffixes per component and
    // saturate absurd numbers instead of wrapping to 0 (a
    // huge component parsing as 0 could hide a newer release
    // or, for `current`, manufacture a downgrade).
    let parse = |s: &str| -> Vec<u64> {
        s.split('.')
            .map(|p| {
                let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
                digits
                    .parse()
                    .unwrap_or(if digits.is_empty() { 0 } else { u64::MAX })
            })
            .collect()
    };
    let (mut a, mut b) = (parse(candidate), parse(current));
    // 1.0 and 1.0.0 are the same version.
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a > b
}

/// Release tags we will put in a download URL: exactly vX.Y.Z.
/// Anything else from the API is refused, so a compromised or
/// malformed tag cannot steer the URL elsewhere.
pub fn valid_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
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
    if !valid_tag(&tag) {
        eprintln!("matd update: refusing unexpected release tag {tag:?}");
        std::process::exit(1);
    }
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
    // Fail closed: no checksum, no install. Proceeding
    // unverified would make the checksum decorative.
    match curl(&format!("{base}/{asset}.sha256")) {
        Ok(sum) => {
            let sum = String::from_utf8_lossy(&sum);
            if !checksum_matches(&binary, &sum) {
                eprintln!("matd update: checksum mismatch, keeping current version.");
                std::process::exit(1);
            }
            println!("Checksum verified.");
        }
        Err(e) => {
            eprintln!("matd update: cannot fetch checksum ({e}), keeping current version.");
            std::process::exit(1);
        }
    }
    let exe: PathBuf = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("matd update: cannot locate current executable: {e}");
            std::process::exit(1);
        }
    };
    // Unique sibling names: fixed matd.new/matd.old deleted a
    // user's pre-existing matd.old and let concurrent updates
    // clobber each other.
    let stamp = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp = exe.with_extension(format!("new-{stamp}"));
    let old = exe.with_extension(format!("old-{stamp}"));
    let write_tmp = (|| -> std::io::Result<()> {
        // create_new after removing any stale file: never write
        // through a pre-planted symlink at the temp path.
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&binary)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Preserve the current exe's mode (a 0700 install
            // must not become world-executable after update).
            let mode = std::fs::metadata(&exe)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o755);
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_never_downgrades() {
        assert!(is_newer("0.1.2", "0.1.1"));
        assert!(is_newer("0.2.0", "0.1.9"));
        assert!(!is_newer("0.1.1", "0.1.2"));
        assert!(!is_newer("0.1.2", "0.1.2"));
        assert!(!is_newer("0.1.3-beta", "0.1.2"));
        assert!(!is_newer("1.0.0", "1.0"));
        assert!(valid_tag("v0.1.2"));
        assert!(!valid_tag("v0.1.2/../../evil"));
        assert!(!valid_tag("0.1.2"));
        assert!(!valid_tag("v0.1"));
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
