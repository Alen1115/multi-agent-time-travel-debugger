//! Binary-only local HTTP servers: the timeline UI server and
//! the OpenTelemetry receiver. Split out of main.rs so the CLI
//! dispatch file stays dispatch + command handlers; the shared
//! loopback/token guards for both servers live here too.
//! Written by Muse.

use crate::*;
use std::io::{BufReader, Read, Write};

fn embedded_asset(relative: &str) -> Option<&'static [u8]> {
    match relative {
        "index.html" => Some(include_bytes!("../assets/index.html")),
        "assets/ui.js" => Some(include_bytes!("../assets/ui.js")),
        "assets/ui.css" => Some(include_bytes!("../assets/ui.css")),
        "favicon.svg" => Some(include_bytes!("../assets/favicon.svg")),
        _ => None,
    }
}

/// Local servers bind 127.0.0.1, but a malicious website can
/// still reach them via DNS rebinding if we trust any Host.
/// Only loopback Host headers are served.
fn host_is_loopback(headers: &str) -> bool {
    // Exactly one Host header, exactly a loopback name with an
    // optional numeric port. The previous any-line/split(':')
    // check accepted a second forged Host line, accepted
    // "127.0.0.1:bad:port", and never matched "[::1]:1421"
    // (split(':') yields "[").
    let mut hosts = headers.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case("host") {
            Some(value.trim())
        } else {
            None
        }
    });
    let Some(value) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, port)) => match port.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return false,
            },
            None => return false,
        }
    } else {
        match value.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (value, None),
        }
    };
    if let Some(port) = port {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
    }
    matches!(
        host.to_ascii_lowercase().trim_end_matches('.'),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// Percent-decode a URL path. Invalid escapes/UTF-8/control
/// characters are rejected rather than guessed at.
fn percent_decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.chars().any(char::is_control) {
        return None;
    }
    Some(decoded)
}

pub(crate) fn run_ui(args: &[String]) {
    const USAGE: &str = "matd ui --capsule <file> [--port 1421] [--dist ui/dist]";
    let mut capsule: Option<PathBuf> = None;
    let mut port: u16 = 1421;
    let mut dist = PathBuf::from("ui/dist");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--capsule" => {
                capsule = Some(PathBuf::from(flag_value(args, i, USAGE)));
                i += 2;
            }
            "--port" => {
                port = flag_port(args, i, USAGE);
                i += 2;
            }
            "--dist" => {
                dist = PathBuf::from(flag_value(args, i, USAGE));
                i += 2;
            }
            _ => usage_exit(USAGE),
        }
    }
    let capsule = capsule.or_else(|| {
        matd::progress::load()
            .last_capsule
            .map(PathBuf::from)
            .filter(|p| p.exists())
    });
    if let Some(path) = &capsule {
        matd::progress::remember(Some(&path.to_string_lossy()), None, None);
    }
    let session_json = match &capsule {
        Some(path) => {
            let session = load_capsule(path).unwrap_or_else(|e| {
                eprintln!("failed to load capsule {}: {e}", path.display());
                std::process::exit(1);
            });
            session_to_json(&session, &format!("capsule: {}", path.display())).to_string()
        }
        None => session_to_json(&Session::default(), "empty session").to_string(),
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("cannot listen on 127.0.0.1:{port}: {e}");
        std::process::exit(1);
    });
    // Per-run token: the session JSON is the whole recording;
    // loopback alone would let any local process (or a website
    // via rebinding) read it. The printed URL carries the
    // token once, then an HttpOnly cookie carries it.
    let ui_token = std::sync::Arc::new(matd::token::token_from_env_or_generate("MATD_UI_TOKEN"));
    println!("MATD timeline UI: http://127.0.0.1:{port}/?token={ui_token}  (Ctrl-C to stop)");
    let session_json = std::sync::Arc::new(session_json);
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        // One slow client must not block everyone else.
        let session_json = std::sync::Arc::clone(&session_json);
        let ui_token = std::sync::Arc::clone(&ui_token);
        let dist = dist.clone();
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(cloned);
            let Some(request_line) = read_line_capped(&mut reader, 8192) else {
                return;
            };
            let mut headers = String::new();
            loop {
                let Some(line) = read_line_capped(&mut reader, 8192) else {
                    return;
                };
                if line == "\r\n" || line == "\n" {
                    break;
                }
                headers.push_str(&line);
                if headers.len() > 64 * 1024 {
                    return;
                }
            }
            if !host_is_loopback(&headers) {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
                return;
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            let head_only = method == "HEAD";
            let query = raw_path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let query_token = query.split('&').find_map(|pair| {
                pair.split_once('=')
                    .filter(|(key, _)| *key == "token")
                    .map(|(_, value)| value)
            });
            let cookie_token = headers.lines().find_map(|line| {
                let (key, cookies) = line.split_once(':')?;
                if !key.trim().eq_ignore_ascii_case("cookie") {
                    return None;
                }
                cookies.split(';').find_map(|pair| {
                    pair.trim()
                        .split_once('=')
                        .filter(|(name, _)| *name == "matd_token")
                        .map(|(_, value)| value)
                })
            });
            let authed = query_token.is_some_and(|v| matd::token::token_matches(v, &ui_token))
                || cookie_token.is_some_and(|v| matd::token::token_matches(v, &ui_token));
            if !authed {
                let body =
                    b"MATD: open the URL printed by `matd ui` (it contains the access token)";
                let header = format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: text/plain\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                if !head_only {
                    let _ = stream.write_all(body);
                }
                return;
            }
            let (status, content_type, body): (&str, &str, Vec<u8>) =
                if method != "GET" && !head_only {
                    (
                        "405 Method Not Allowed",
                        "text/plain",
                        b"method not allowed".to_vec(),
                    )
                } else {
                    let raw_path = raw_path.split('?').next().unwrap_or("/");
                    match percent_decode_path(raw_path) {
                        None => ("400 Bad Request", "text/plain", b"bad path".to_vec()),
                        Some(path) if path == "/api/session" => (
                            "200 OK",
                            "application/json",
                            session_json.as_bytes().to_vec(),
                        ),
                        Some(path) => {
                            let relative = if path == "/" {
                                "index.html".to_string()
                            } else {
                                path.trim_start_matches('/').to_string()
                            };
                            serve_ui_asset(&dist, &relative)
                        }
                    }
                };
            let header = format!(
                "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nx-content-type-options: nosniff\r\ncache-control: no-store\r\nset-cookie: matd_token={ui_token}; HttpOnly; SameSite=Strict; Path=/\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            if !head_only {
                let _ = stream.write_all(&body);
            }
        });
    }
}

/// Serve one static UI asset from `dist`, falling back to the
/// embedded copy. The on-disk path must stay inside the
/// canonical dist directory: `..`, absolute paths, Windows
/// drive paths (`/C:/...`, where Path::join discards dist),
/// and symlinks pointing outside are all refused.
fn serve_ui_asset(dist: &std::path::Path, relative: &str) -> (&'static str, &'static str, Vec<u8>) {
    let content_type = |name: &str| {
        if name.ends_with(".html") {
            "text/html; charset=utf-8"
        } else if name.ends_with(".js") {
            "text/javascript"
        } else if name.ends_with(".css") {
            "text/css"
        } else if name.ends_with(".svg") {
            "image/svg+xml"
        } else {
            "application/octet-stream"
        }
    };
    let relative_path = std::path::Path::new(relative);
    let unsafe_path = relative.is_empty()
        || relative.contains('\\')
        || relative_path.is_absolute()
        || relative_path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        });
    if unsafe_path {
        return ("400 Bad Request", "text/plain", b"bad path".to_vec());
    }
    // Embedded assets win: a stale ui/dist folder next to the
    // binary must never shadow the shipped UI (it once served an
    // old index.html without the favicon). Dist only fills gaps.
    if let Some(bytes) = embedded_asset(relative) {
        return ("200 OK", content_type(relative), bytes.to_vec());
    }
    if let (Ok(dist_canonical), Ok(target_canonical)) = (
        std::fs::canonicalize(dist),
        std::fs::canonicalize(dist.join(relative_path)),
    ) {
        if target_canonical.starts_with(&dist_canonical) && target_canonical.is_file() {
            if let Ok(bytes) = std::fs::read(&target_canonical) {
                return ("200 OK", content_type(relative), bytes);
            }
        } else if target_canonical.exists() {
            return ("400 Bad Request", "text/plain", b"bad path".to_vec());
        }
    }
    (
        "404 Not Found",
        "text/plain",
        format!("not found: {}", sanitize_terminal(relative)).into_bytes(),
    )
}

pub(crate) fn run_otel(args: &[String]) {
    const USAGE: &str = "matd otel [--port 4318] [--capsule <file>]";
    let mut port: u16 = 4318;
    let mut capsule = PathBuf::from("otel.matd");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                port = flag_port(args, i, USAGE);
                i += 2;
            }
            "--capsule" => {
                capsule = PathBuf::from(flag_value(args, i, USAGE));
                i += 2;
            }
            _ => usage_exit(USAGE),
        }
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("cannot bind 127.0.0.1:{port}: {e}");
        std::process::exit(1);
    });
    let otel_token =
        std::sync::Arc::new(matd::token::token_from_env_or_generate("MATD_OTEL_TOKEN"));
    eprintln!(
        "MATD OTel receiver on 127.0.0.1:{port} (OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:{port} OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20{otel_token})"
    );
    let session = std::sync::Arc::new(std::sync::Mutex::new(Session::default()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let session = session.clone();
        let capsule = capsule.clone();
        let otel_token = otel_token.clone();
        std::thread::spawn(move || handle_otel_connection(stream, session, capsule, &otel_token));
    }
}

/// One header value by exact name (case-insensitive), parsed
/// per line. Substring search over the header block both
/// missed `content-type:application/json` (no space, legal)
/// and matched the text inside unrelated headers.
fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

fn handle_otel_connection(
    mut stream: std::net::TcpStream,
    session: std::sync::Arc<std::sync::Mutex<Session>>,
    capsule: PathBuf,
    token: &str,
) {
    const MAX_BODY: usize = 16 * 1024 * 1024;
    let respond = |stream: &mut std::net::TcpStream, status: &str| {
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 {status}\r\ncontent-length: 2\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{{}}"
            )
            .as_bytes(),
        );
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let Some(request_line) = read_line_capped(&mut reader, 8192) else {
        return;
    };
    let mut headers = request_line;
    loop {
        let Some(line) = read_line_capped(&mut reader, 8192) else {
            return;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        headers.push_str(&line);
        if headers.len() > 64 * 1024 {
            respond(&mut stream, "431 Request Header Fields Too Large");
            return;
        }
    }
    // Block DNS-rebinding (non-loopback Host) and cross-site
    // form POSTs (which cannot set application/json).
    let content_type = header_value(&headers, "content-type").unwrap_or("");
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !host_is_loopback(&headers) || media_type != "application/json" {
        respond(&mut stream, "403 Forbidden");
        return;
    }
    // Loopback is not authentication: without the per-run
    // token any local process could poison the capsule.
    let presented = header_value(&headers, "authorization")
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .or_else(|| header_value(&headers, "x-matd-token"));
    if !presented.is_some_and(|v| matd::token::token_matches(v.trim(), token)) {
        respond(&mut stream, "401 Unauthorized");
        return;
    }
    if header_value(&headers, "expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false)
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let chunked = header_value(&headers, "transfer-encoding")
        .map(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false);
    let body: Vec<u8> = if chunked {
        // Frame by chunk sizes directly; guessing completeness
        // by re-parsing the whole buffer is O(n^2) and breaks
        // on bodies that are valid JSON prefixes.
        let mut decoded = Vec::new();
        loop {
            let Some(size_line) = read_line_capped(&mut reader, 8192) else {
                respond(&mut stream, "400 Bad Request");
                return;
            };
            let size_text = size_line.trim().split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(size_text, 16) else {
                respond(&mut stream, "400 Bad Request");
                return;
            };
            if size == 0 {
                // Trailer headers end with a blank line.
                loop {
                    match read_line_capped(&mut reader, 8192) {
                        Some(line) if line != "\r\n" && line != "\n" => continue,
                        _ => break,
                    }
                }
                break decoded;
            }
            if decoded.len() + size > MAX_BODY {
                respond(&mut stream, "413 Payload Too Large");
                return;
            }
            let start = decoded.len();
            decoded.resize(start + size, 0);
            if reader.read_exact(&mut decoded[start..]).is_err() {
                respond(&mut stream, "400 Bad Request");
                return;
            }
            // Chunk-terminating CRLF (tolerate bare LF).
            let mut terminator = [0u8; 1];
            if reader.read_exact(&mut terminator).is_err() {
                respond(&mut stream, "400 Bad Request");
                return;
            }
            if terminator[0] == b'\r' {
                if reader.read_exact(&mut terminator).is_err() || terminator[0] != b'\n' {
                    respond(&mut stream, "400 Bad Request");
                    return;
                }
            } else if terminator[0] != b'\n' {
                respond(&mut stream, "400 Bad Request");
                return;
            }
        }
    } else {
        let Some(length) =
            header_value(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
        else {
            respond(&mut stream, "411 Length Required");
            return;
        };
        if length > MAX_BODY {
            respond(&mut stream, "413 Payload Too Large");
            return;
        }
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            respond(&mut stream, "400 Bad Request");
            return;
        }
        body
    };
    if body.len() > MAX_BODY {
        respond(&mut stream, "413 Payload Too Large");
        return;
    }
    // Honest status: invalid JSON is a 400, not a 200 that
    // makes the exporter believe spans were delivered.
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => {
            respond(&mut stream, "400 Bad Request");
            return;
        }
    };
    {
        let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
        let added = matd::otel::ingest_otlp(&mut guard, &payload);
        eprintln!("otel: +{added} spans");
        if let Err(e) = save_capsule(&guard, &capsule, true) {
            eprintln!("otel: failed to save capsule: {e}");
            respond(&mut stream, "500 Internal Server Error");
            return;
        }
    }
    respond(&mut stream, "200 OK");
}
