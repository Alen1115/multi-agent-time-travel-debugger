//! Pluggable meta-optimizer for dream variant generation.
//!
//! MATD ships no model and no API key. The owner may plug in
//! their own optimizer, two ways:
//!
//! 1. **LLM endpoint** — any OpenAI-compatible chat-completions
//!    URL (OpenAI, a local Ollama/LM Studio server, a gateway):
//!    `MATD_OPTIMIZER_URL`, `MATD_OPTIMIZER_MODEL`, and
//!    optionally `MATD_OPTIMIZER_API_KEY` (the owner's own key,
//!    sent only to that endpoint, never logged or stored).
//!    Plain `http://` is accepted only for loopback hosts, so a
//!    key can never cross the network in cleartext by accident.
//! 2. **Local command** — `MATD_OPTIMIZER_COMMAND`, run without
//!    a shell. It receives JSON on stdin
//!    (`{"base_prompt": ..., "count": n, "seed": s}`) and must
//!    print a JSON array of variant prompts (strings, or
//!    `{"prompt": ..., "strategy": ...}` objects), or
//!    `{"variants": [...]}`.
//!
//! Whatever the optimizer returns is treated as untrusted
//! text: count, per-variant size, emptiness and duplicates are
//! enforced here, and any shortfall (or total failure) is
//! filled with the deterministic fixed strategies from
//! [`crate::dream::generate_variants`]. The returned note says
//! plainly which source produced the variants — a fallback is
//! never presented as an LLM result.

use crate::dream::{generate_variants, Variant};
use std::io::{Read, Write};
use std::time::Duration;

const MAX_OPTIMIZER_OUTPUT: u64 = 4 * 1024 * 1024;
const MAX_VARIANT_PROMPT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default)]
pub struct OptimizerConfig {
    pub url: Option<String>,
    pub model: Option<String>,
    /// Owner's own key. Deliberately not `Debug`-printed by
    /// callers; only ever placed in the Authorization header
    /// of the request to `url`.
    pub api_key: Option<String>,
    pub command: Option<Vec<String>>,
    pub timeout_secs: u64,
}

impl OptimizerConfig {
    pub fn from_env() -> Self {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            url: var("MATD_OPTIMIZER_URL"),
            model: var("MATD_OPTIMIZER_MODEL"),
            api_key: var("MATD_OPTIMIZER_API_KEY"),
            command: var("MATD_OPTIMIZER_COMMAND")
                .and_then(|text| crate::util::split_command(&text).ok()),
            timeout_secs: var("MATD_OPTIMIZER_TIMEOUT")
                .and_then(|v| v.parse().ok())
                .unwrap_or(120)
                .clamp(1, 3600),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.command.is_some() || (self.url.is_some() && self.model.is_some())
    }
}

/// Generate `count` variants, using the configured optimizer
/// when available and filling any shortfall with fixed
/// strategies. Returns the variants plus a one-line,
/// user-facing note about where they came from.
pub fn generate_variants_pluggable(
    base_prompt: &str,
    count: usize,
    seed: u64,
    config: &OptimizerConfig,
) -> (Vec<Variant>, String) {
    // One cap for every path: fixed strategies, optimizer
    // command stdin, and the LLM request body.
    let capped = crate::dream::cap_base_prompt(base_prompt);
    let base_prompt = capped.as_str();
    if count == 0 {
        return (Vec::new(), "no variants requested".to_string());
    }
    if !config.is_configured() {
        return (
            generate_variants(base_prompt, count, seed),
            "variant generation: fixed strategies (no meta-optimizer configured; \
             set MATD_OPTIMIZER_URL + MATD_OPTIMIZER_MODEL, or MATD_OPTIMIZER_COMMAND)"
                .to_string(),
        );
    }
    let (attempt, source) = if let Some(command) = &config.command {
        (
            run_optimizer_command(command, base_prompt, count, seed, config.timeout_secs),
            "meta-optimizer command".to_string(),
        )
    } else {
        let url = config.url.clone().unwrap_or_default();
        let model = config.model.clone().unwrap_or_default();
        (
            run_optimizer_llm(config, &url, &model, base_prompt, count),
            format!("meta-optimizer LLM ({model} via your endpoint)"),
        )
    };
    match attempt {
        Ok(raw) => {
            let mut variants = sanitize_variants(raw, count);
            let from_optimizer = variants.len();
            if from_optimizer < count {
                // Fill the shortfall with fixed strategies,
                // skipping prompts the optimizer already gave.
                let seen: std::collections::HashSet<String> =
                    variants.iter().map(|v| v.prompt.clone()).collect();
                for filler in generate_variants(base_prompt, count, seed) {
                    if variants.len() >= count {
                        break;
                    }
                    if !seen.contains(&filler.prompt) {
                        variants.push(filler);
                    }
                }
            }
            for (index, variant) in variants.iter_mut().enumerate() {
                variant.index = index;
            }
            let note = if from_optimizer >= count {
                format!("variant generation: {source}, {from_optimizer}/{count} variants")
            } else {
                format!(
                    "variant generation: {source} gave {from_optimizer}/{count} usable \
                     variants, rest filled with fixed strategies"
                )
            };
            (variants, note)
        }
        Err(reason) => (
            generate_variants(base_prompt, count, seed),
            format!(
                "variant generation: {source} failed ({reason}); \
                 fell back to fixed strategies"
            ),
        ),
    }
}

/// Enforce count/size/emptiness/dedup on untrusted optimizer
/// output. Strategy labels are display-cleaned and capped.
fn sanitize_variants(raw: Vec<(String, String)>, count: usize) -> Vec<Variant> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (prompt, strategy) in raw {
        if out.len() >= count {
            break;
        }
        let prompt = prompt.trim().to_string();
        if prompt.is_empty() || prompt.len() > MAX_VARIANT_PROMPT_BYTES {
            continue;
        }
        if !seen.insert(prompt.clone()) {
            continue;
        }
        out.push(Variant {
            index: out.len(),
            strategy: crate::util::clean_label(&strategy, "meta-optimizer variant"),
            prompt,
        });
    }
    out
}

/// Parse optimizer output text: a JSON array of strings /
/// `{prompt, strategy}` objects, `{"variants": [...]}`, or
/// the same wrapped in a Markdown code fence (LLMs do that).
pub fn parse_variant_list(text: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = text.trim();
    let json_text = match (trimmed.find(['[', '{']), trimmed.rfind([']', '}'])) {
        (Some(start), Some(end)) if end > start => &trimmed[start..=end],
        _ => return Err("optimizer output contains no JSON array/object".to_string()),
    };
    let value: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|e| format!("optimizer output is not JSON: {e}"))?;
    let items = match &value {
        serde_json::Value::Array(items) => items.clone(),
        serde_json::Value::Object(map) => match map.get("variants") {
            Some(serde_json::Value::Array(items)) => items.clone(),
            _ => return Err("optimizer JSON object has no \"variants\" array".to_string()),
        },
        _ => return Err("optimizer output is not a JSON array".to_string()),
    };
    let mut out = Vec::new();
    for item in items {
        if out.len() >= 10_000 {
            break;
        }
        match item {
            serde_json::Value::String(prompt) => {
                out.push((prompt, "meta-optimizer variant".to_string()))
            }
            serde_json::Value::Object(map) => {
                if let Some(prompt) = map.get("prompt").and_then(|v| v.as_str()) {
                    let strategy = map
                        .get("strategy")
                        .and_then(|v| v.as_str())
                        .unwrap_or("meta-optimizer variant")
                        .to_string();
                    out.push((prompt.to_string(), strategy));
                }
            }
            _ => {}
        }
    }
    if out.is_empty() {
        return Err("optimizer returned no usable variants".to_string());
    }
    Ok(out)
}

fn run_optimizer_command(
    command: &[String],
    base_prompt: &str,
    count: usize,
    seed: u64,
    timeout_secs: u64,
) -> Result<Vec<(String, String)>, String> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| "empty optimizer command".to_string())?;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start optimizer command: {e}"))?;
    let request = serde_json::json!({
        "base_prompt": crate::dream::cap_base_prompt(base_prompt),
        "count": count,
        "seed": seed,
    })
    .to_string();
    // All three pipes move concurrently. Writing stdin on this
    // thread deadlocks against a child that fills its stdout or
    // stderr pipe before reading stdin; leaving stderr undrained
    // deadlocks against any chatty child. Readers keep draining
    // past their caps (discarding) so an over-cap child finishes
    // and is reported, instead of blocking until the timeout.
    // Completion is reported over channels, not join(): a
    // grandchild inheriting a pipe would keep join() blocked
    // long after the child itself exited or was killed.
    let (stdin_tx, stdin_done) = std::sync::mpsc::channel::<()>();
    if let Some(mut stdin) = child.stdin.take() {
        std::thread::spawn(move || {
            let _ = stdin.write_all(request.as_bytes());
            // Dropping stdin signals EOF to the child.
            let _ = stdin_tx.send(());
        });
    }
    let (stdout_tx, stdout_done) = std::sync::mpsc::channel::<Vec<u8>>();
    if let Some(mut pipe) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if (kept.len() as u64) <= MAX_OPTIMIZER_OUTPUT {
                            let room = (MAX_OPTIMIZER_OUTPUT + 1).saturating_sub(kept.len() as u64);
                            kept.extend_from_slice(&chunk[..n.min(room as usize)]);
                        }
                    }
                }
            }
            let _ = stdout_tx.send(kept);
        });
    }
    let (stderr_tx, stderr_done) = std::sync::mpsc::channel::<()>();
    if let Some(mut pipe) = child.stderr.take() {
        std::thread::spawn(move || {
            // Drain and discard; stderr is diagnostics, never
            // parsed, and never echoed (it may contain the
            // prompt or a key the child printed).
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = stderr_tx.send(());
        });
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let grace = Duration::from_secs(2);
                    let _ = stdin_done.recv_timeout(grace);
                    let _ = stdout_done.recv_timeout(grace);
                    let _ = stderr_done.recv_timeout(grace);
                    return Err(format!("optimizer command timed out after {timeout_secs}s"));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("optimizer command failed: {e}")),
        }
    };
    let grace = Duration::from_secs(2);
    let _ = stdin_done.recv_timeout(grace);
    let output = stdout_done
        .recv_timeout(grace)
        .map_err(|_| "optimizer command exited but its output pipe stayed open".to_string())?;
    let _ = stderr_done.recv_timeout(grace);
    if output.len() as u64 > MAX_OPTIMIZER_OUTPUT {
        return Err("optimizer output too large".to_string());
    }
    if !status.success() {
        return Err(format!(
            "optimizer command exited with {}",
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ));
    }
    parse_variant_list(&String::from_utf8_lossy(&output))
}

/// Parsed endpoint URL. Only http/https; the path is sent
/// verbatim (query included, so gateways that need one work).
#[derive(Debug, PartialEq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_endpoint(url: &str) -> Result<Endpoint, String> {
    // The path and host go into a hand-written HTTP request
    // line/Host header: whitespace or control characters there
    // would be request smuggling, so reject them up front.
    if url.len() > 8192 || url.chars().any(|c| c.is_control() || c == ' ') {
        return Err("optimizer URL too long or contains whitespace/control characters".into());
    }
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("optimizer URL must start with https:// (or http:// for localhost)".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    // Userinfo in the URL would be a credential in a place we
    // might print; keys belong in MATD_OPTIMIZER_API_KEY.
    if authority.contains('@') {
        return Err("optimizer URL must not contain userinfo; use MATD_OPTIMIZER_API_KEY".into());
    }
    let (host, port) = parse_host_port(authority, if tls { 443 } else { 80 })?;
    if host.is_empty()
        || host.len() > 512
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err("optimizer URL has an invalid host".into());
    }
    if !tls && !is_loopback_host(&host) {
        return Err(
            "plain http:// optimizer URL is only allowed for localhost; use https://".into(),
        );
    }
    Ok(Endpoint {
        tls,
        host,
        port,
        path: if path.is_empty() {
            "/".into()
        } else {
            path.into()
        },
    })
}

pub fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        // [::1] or [::1]:8080
        let Some(end) = rest.find(']') else {
            return Err(format!("invalid host: {authority}"));
        };
        let host = rest[..end].to_string();
        let port = match rest[end + 1..].strip_prefix(':') {
            Some(text) => text
                .parse()
                .map_err(|_| format!("invalid port in {authority}"))?,
            None if rest.len() == end + 1 => default_port,
            None => return Err(format!("invalid host: {authority}")),
        };
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, text)) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => Ok((
            host.to_string(),
            text.parse()
                .map_err(|_| format!("invalid port in {authority}"))?,
        )),
        _ => Ok((authority.to_string(), default_port)),
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn run_optimizer_llm(
    config: &OptimizerConfig,
    url: &str,
    model: &str,
    base_prompt: &str,
    count: usize,
) -> Result<Vec<(String, String)>, String> {
    let endpoint = parse_endpoint(url)?;
    let instruction = format!(
        "You are a prompt meta-optimizer. Rewrite the agent prompt below into \
         {count} distinct improved variants that fix likely failure modes \
         (unclear output format, missing self-check, ambiguous scope, tool \
         ordering). Keep the original task and facts; change only how the \
         prompt instructs. Reply with ONLY a JSON array of {count} objects \
         {{\"prompt\": \"<full rewritten prompt>\", \"strategy\": \"<short label>\"}}. \
         No Markdown fences, no commentary.\n\nOriginal prompt:\n{base_prompt}"
    );
    let body = serde_json::json!({
        "model": model,
        "messages": [{"role": "user", "content": instruction}],
        "temperature": 0.7,
    })
    .to_string();
    let response = http_post_json(&endpoint, &body, config)?;
    let value: serde_json::Value = serde_json::from_str(&response)
        .map_err(|e| format!("optimizer endpoint returned non-JSON: {e}"))?;
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        return Err(format!(
            "optimizer endpoint error: {}",
            crate::util::clean_label(message, "unknown error")
        ));
    }
    let content = value
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "optimizer response has no choices[0].message.content".to_string())?;
    parse_variant_list(content)
}

/// Minimal HTTP/1.1 POST for the optimizer endpoint. Written
/// by hand (like the wire clients) so MATD needs no HTTP
/// client dependency and the API key never appears in a child
/// process argument list. Redirects are not followed: point
/// the URL at the real endpoint.
fn http_post_json(
    endpoint: &Endpoint,
    body: &str,
    config: &OptimizerConfig,
) -> Result<String, String> {
    use std::net::ToSocketAddrs;
    let timeout = Duration::from_secs(config.timeout_secs.clamp(1, 3600));
    let addresses: Vec<_> = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve optimizer host: {e}"))?
        .collect();
    if addresses.is_empty() {
        return Err("cannot resolve optimizer host".into());
    }
    let mut last_error = String::new();
    let mut stream = None;
    for address in addresses {
        match std::net::TcpStream::connect_timeout(&address, timeout) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(e) => last_error = e.to_string(),
        }
    }
    let tcp =
        stream.ok_or_else(|| format!("cannot connect to optimizer endpoint: {last_error}"))?;
    let mut stream = if endpoint.tls {
        crate::util::tls_upgrade(tcp, &endpoint.host)?
    } else {
        crate::util::MaybeTls::Plain(tcp)
    };
    stream.set_timeouts(timeout);
    let host_header = if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        body.len()
    );
    if let Some(key) = &config.api_key {
        // Header value comes from the owner's environment; a
        // CR/LF in it would be request smuggling, so refuse.
        if key.contains(['\r', '\n']) {
            return Err("MATD_OPTIMIZER_API_KEY contains CR/LF".into());
        }
        request.push_str(&format!("Authorization: Bearer {key}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()))
        .map_err(|e| format!("optimizer request failed: {e}"))?;
    let mut raw = Vec::new();
    std::io::Read::by_ref(&mut stream)
        .take(MAX_OPTIMIZER_OUTPUT + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("optimizer response read failed: {e}"))?;
    if raw.len() as u64 > MAX_OPTIMIZER_OUTPUT {
        return Err("optimizer response too large".into());
    }
    parse_http_response(&raw)
}

pub fn parse_http_response(raw: &[u8]) -> Result<String, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "optimizer response is not HTTP".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "optimizer response has no HTTP status".to_string())?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "content-length" => content_length = value.trim().parse().ok(),
                _ => {}
            }
        }
    }
    let body = &raw[split + 4..];
    let decoded = if chunked {
        decode_chunked(body)?
    } else if let Some(length) = content_length {
        body.get(..length.min(body.len())).unwrap_or(body).to_vec()
    } else {
        body.to_vec()
    };
    let text = String::from_utf8_lossy(&decoded).into_owned();
    if !(200..300).contains(&status) {
        // Surface the endpoint's own error message when it sent
        // JSON; never echo the request (it may hold the key in
        // headers, which we do not print anyway).
        let endpoint_message = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|value| {
                value
                    .pointer("/error/message")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
        if let Some(message) = endpoint_message {
            return Err(format!(
                "optimizer endpoint HTTP {status}: {}",
                crate::util::clean_label(&message, "error")
            ));
        }
        return Err(format!("optimizer endpoint HTTP {status}"));
    }
    Ok(text)
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked optimizer response".to_string())?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "malformed chunk size in optimizer response".to_string())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size {
            return Err("truncated chunked optimizer response".into());
        }
        out.extend_from_slice(&rest[..size]);
        if out.len() as u64 > MAX_OPTIMIZER_OUTPUT {
            return Err("optimizer response too large".into());
        }
        rest = rest.get(size + 2..).unwrap_or(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn python() -> Option<String> {
        ["python3", "python"]
            .iter()
            .find(|name| {
                std::process::Command::new(name)
                    .arg("--version")
                    .output()
                    .map(|out| out.status.success())
                    .unwrap_or(false)
            })
            .map(|name| name.to_string())
    }

    #[test]
    fn optimizer_command_stderr_flood_does_not_deadlock() {
        let Some(python) = python() else { return };
        // Child writes 2 MiB to stderr before reading stdin,
        // while the request (capped 64 KiB base prompt) exceeds
        // the stdin pipe buffer: synchronous stdin writing or an
        // undrained stderr pipe deadlocks until the timeout.
        let script = "import sys, json\n\
                      sys.stderr.write('x' * 2_000_000); sys.stderr.flush()\n\
                      req = json.load(sys.stdin)\n\
                      print(json.dumps(['variant for ' + req['base_prompt'][:4]]))\n";
        let config = OptimizerConfig {
            command: Some(vec![python, "-c".to_string(), script.to_string()]),
            timeout_secs: 10,
            ..Default::default()
        };
        let (variants, note) = generate_variants_pluggable(&"base".repeat(100_000), 1, 42, &config);
        assert_eq!(variants.len(), 1);
        assert!(variants[0].prompt.starts_with("variant for base"), "{note}");
        assert!(note.contains("1/1"), "{note}");
    }

    #[test]
    fn optimizer_command_stdout_flood_is_reported_not_hung() {
        let Some(python) = python() else { return };
        let script = "import sys; sys.stdin.read(); sys.stdout.write('x' * 8_000_000)";
        let config = OptimizerConfig {
            command: Some(vec![python, "-c".to_string(), script.to_string()]),
            timeout_secs: 10,
            ..Default::default()
        };
        let (variants, note) = generate_variants_pluggable("base", 2, 42, &config);
        assert_eq!(variants.len(), 2, "fallback fills in");
        assert!(note.contains("too large"), "{note}");
    }

    #[test]
    fn endpoint_rejects_smuggling_characters() {
        assert!(parse_endpoint("https://example.com/v1\r\nX: y").is_err());
        assert!(parse_endpoint("https://example.com/a b").is_err());
        assert!(parse_endpoint("https://exa mple.com/").is_err());
        assert!(parse_endpoint("http://127.0.0.1:11434/v1/chat").is_ok());
    }
}
