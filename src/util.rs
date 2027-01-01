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

/// Standard base64 (RFC 4648, padded). Used by SCRAM auth and
/// optimizer payloads; small enough not to need a dependency.
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 0xf) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Result<u32, String> {
        match byte {
            b'A'..=b'Z' => Ok(u32::from(byte - b'A')),
            b'a'..=b'z' => Ok(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Ok(u32::from(byte - b'0') + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".to_string()),
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let padding = chunk.iter().filter(|&&b| b == b'=').count();
        if padding > 2 || (padding > 0 && chunk[4 - padding..].iter().any(|&b| b != b'=')) {
            return Err("invalid base64 padding".to_string());
        }
        let mut acc: u32 = 0;
        for &byte in chunk {
            acc = (acc << 6) | if byte == b'=' { 0 } else { value(byte)? };
        }
        out.push((acc >> 16) as u8);
        if padding < 2 {
            out.push((acc >> 8) as u8);
        }
        if padding < 1 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

/// Percent-decode a URL component (connection-string userinfo,
/// database names). `+` is literal here, not a space: this is
/// not form encoding.
pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        } else {
            None
        };
        if let Some(byte) = decoded {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split a user-supplied command line (`python "my opt.py"`)
/// into argv without invoking a shell: whitespace separates,
/// single/double quotes group, backslash escapes the next
/// character inside double quotes and outside quotes. This is
/// for the owner's own optimizer command, so the goal is
/// predictable argv, not shell features (no pipes/expansion).
pub fn split_command(text: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    let mut started = false;
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some('"') if ch == '\\' => match chars.next() {
                Some(next) => current.push(next),
                None => return Err("trailing backslash in command".to_string()),
            },
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                started = true;
            }
            None if ch == '\\' => match chars.next() {
                Some(next) => {
                    current.push(next);
                    started = true;
                }
                None => return Err("trailing backslash in command".to_string()),
            },
            None if ch.is_whitespace() => {
                if started || !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            None => {
                current.push(ch);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in command".to_string());
    }
    if started || !current.is_empty() {
        args.push(current);
    }
    if args.is_empty() {
        return Err("empty command".to_string());
    }
    Ok(args)
}

/// A TCP stream that may have been upgraded to TLS. Shared by
/// the Postgres/Redis wire clients and the optimizer HTTP
/// client so none of them needs a TLS dependency of its own
/// (rustls arrives via hudsucker; roots are the Mozilla set,
/// plus `MATD_UPSTREAM_CA` when set, same rule as the proxy).
pub enum MaybeTls {
    Plain(std::net::TcpStream),
    Tls(
        Box<
            hudsucker::rustls::StreamOwned<
                hudsucker::rustls::ClientConnection,
                std::net::TcpStream,
            >,
        >,
    ),
}

impl std::io::Read for MaybeTls {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            MaybeTls::Plain(stream) => stream.read(buf),
            MaybeTls::Tls(stream) => stream.read(buf),
        }
    }
}

impl std::io::Write for MaybeTls {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            MaybeTls::Plain(stream) => stream.write(buf),
            MaybeTls::Tls(stream) => stream.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            MaybeTls::Plain(stream) => stream.flush(),
            MaybeTls::Tls(stream) => stream.flush(),
        }
    }
}

impl MaybeTls {
    pub fn set_timeouts(&self, timeout: std::time::Duration) {
        let stream = match self {
            MaybeTls::Plain(stream) => stream,
            MaybeTls::Tls(stream) => stream.get_ref(),
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_nodelay(true);
    }
}

/// Upgrade a connected TCP stream to TLS, verifying the
/// certificate chain and hostname. Self-signed server
/// certificates fail unless their CA is provided via
/// `MATD_UPSTREAM_CA` (added to, never replacing, public
/// roots).
pub fn tls_upgrade(stream: std::net::TcpStream, server_name: &str) -> Result<MaybeTls, String> {
    use hudsucker::rustls::pki_types::pem::PemObject;
    let mut roots = hudsucker::rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let extra_ca = std::env::var("MATD_UPSTREAM_CA")
        .ok()
        .filter(|path| !path.trim().is_empty());
    if let Some(extra_ca_path) = extra_ca {
        let pem = std::fs::read(&extra_ca_path)
            .map_err(|e| format!("cannot read MATD_UPSTREAM_CA: {e}"))?;
        let certs: Vec<_> = hudsucker::rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("MATD_UPSTREAM_CA is not valid PEM: {e}"))?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("MATD_UPSTREAM_CA rejected: {e}"))?;
        }
    }
    let config = hudsucker::rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        hudsucker::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = hudsucker::rustls::pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|_| format!("invalid TLS server name: {server_name}"))?;
    let connection = hudsucker::rustls::ClientConnection::new(std::sync::Arc::new(config), name)
        .map_err(|e| e.to_string())?;
    let mut tls = hudsucker::rustls::StreamOwned::new(connection, stream);
    // Drive the handshake now so certificate errors surface at
    // connect time, not mid-protocol.
    use std::io::Write;
    tls.flush()
        .map_err(|e| format!("TLS handshake with {server_name} failed: {e}"))?;
    Ok(MaybeTls::Tls(Box::new(tls)))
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
