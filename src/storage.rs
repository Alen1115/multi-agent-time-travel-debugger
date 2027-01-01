use crate::coverage::{ChannelStatus, CoverageMap};
use crate::dag::{Dag, Event};
use crate::effects::{EffectGateway, EffectResponse};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// One recorded multi-agent session: the causal DAG, the effect
/// recordings needed to replay it, and the coverage map that says
/// how much of it was actually observed.
#[derive(Clone, Debug, Default)]
pub struct Session {
    pub dag: Dag,
    pub gateway: EffectGateway,
    pub coverage: CoverageMap,
    /// Bundled incident-scene files (CAS objects, snapshot
    /// manifests, pins) so one .matd file carries the whole
    /// scene across teams: no API keys, no intranet, no setup.
    pub attachments: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CapsuleHeader {
    version: u32,
    /// SHA-256 of the uncompressed SQLite bytes. Verified on load so
    /// a tampered or truncated capsule fails loudly instead of
    /// replaying a silently altered history.
    sha256: String,
    events: usize,
    recordings: usize,
    redactions: usize,
}

/// JSON view of a session for the timeline UI.
pub fn session_to_json(session: &Session, source: &str) -> Value {
    serde_json::json!({
        "source": source,
        "confidence": session.coverage.confidence(),
        "coverage": session.coverage.entries()
            .map(|(channel, status)| serde_json::json!({"channel": channel, "status": format!("{status:?}")}))
            .collect::<Vec<_>>(),
        "recordings": session.gateway.recordings().iter()
            .map(|(hash, response)| serde_json::json!({"hash": hash, "status": response.status, "body": response.body}))
            .collect::<Vec<_>>(),
        "events": session.dag.events().iter()
            .map(|event| serde_json::json!({
                "id": event.id,
                "agent": event.agent,
                "kind": event.kind,
                "parents": event.parents,
                "clock": event.clock.counts(),
                "payload": event.payload,
            }))
            .collect::<Vec<_>>(),
    })
}

#[derive(Clone, Debug)]
pub struct SaveReport {
    pub path: PathBuf,
    pub capsule_bytes: u64,
    pub redactions: usize,
}

const MAGIC: &[u8] = b"MATD1\n";
/// Load-time ceilings. A capsule is a debug artifact, not a
/// database dump: beyond these counts/sizes it is treated as
/// a memory-exhaustion attempt, however valid its hash is.
const MAX_CAPSULE_EVENTS: usize = 1_000_000;
const MAX_CAPSULE_RECORDINGS: usize = 100_000;
const MAX_CAPSULE_ATTACHMENT_BYTES: i64 = 256 * 1024 * 1024;
const MAX_CAPSULE_ROW_BYTES: i64 = 64 * 1024 * 1024;
const SECRET_KEY_PARTS: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "authorization",
    "password",
    "passwd",
    "secret",
    "token",
    "private_key",
    "privatekey",
    "cookie",
    "credential",
    "session_id",
    "credit_card",
    "creditcard",
    "card_number",
    "sessionid",
    "auth_token",
    "x-auth",
];

/// `name=value` secret assignment in a URL query / log token.
/// The name must start at a boundary so "monkey=banana" does
/// not trip the "key=" rule.
fn contains_secret_assignment(lowered: &str) -> bool {
    const NAMES: &[&str] = &[
        "api_key=",
        "api-key=",
        "apikey=",
        "access_token=",
        "refresh_token=",
        "auth_token=",
        "token=",
        "password=",
        "passwd=",
        "secret=",
        "client_secret=",
        "private_key=",
        "authorization=",
        "auth=",
        "session_id=",
        "cookie=",
        "access-key=",
        "key=",
    ];
    NAMES.iter().any(|name| {
        lowered.match_indices(name).any(|(index, _)| {
            index == 0
                || matches!(
                    lowered.as_bytes()[index - 1],
                    b'?' | b'&' | b';' | b',' | b'\'' | b'"' | b'(' | b'[' | b'{' | b' '
                )
        })
    })
}

/// Recursively redact secret-looking fields. A debug capsule is meant
/// to be handed to another developer; it must never carry live keys.
/// Returns the number of fields redacted.
pub fn redact_value(value: &mut Value) -> usize {
    match value {
        Value::Object(map) => {
            let mut count = 0;
            // Keys are free text too: {"user@example.com": ...}
            // or a token used as a map key must not survive.
            let taken = std::mem::take(map);
            for (key, mut child) in taken {
                let (scrubbed_key, key_hits) = scrub_text(&key);
                count += key_hits;
                let key = scrubbed_key;
                let lowered = key.to_lowercase();
                // Whole-segment matches for short words that
                // would false-positive as substrings: "auth"
                // is a credential field, "author" is not;
                // "session"/"private"/"bearer" likewise.
                let segment_secret =
                    lowered
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|segment| {
                            matches!(
                                segment,
                                "auth"
                                    | "bearer"
                                    | "private"
                                    | "session"
                                    | "credential"
                                    | "credentials"
                                    | "pwd"
                                    | "passphrase"
                                    | "otp"
                                    | "pin"
                                    | "ssn"
                                    | "cvv"
                                    | "cvc"
                            )
                        });
                if segment_secret || SECRET_KEY_PARTS.iter().any(|part| lowered.contains(part)) {
                    child = Value::String("[REDACTED]".to_string());
                    count += 1;
                } else {
                    count += redact_value(&mut child);
                }
                if map.insert(key, child).is_some() {
                    // Two keys scrubbed to the same name.
                    count += 1;
                }
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(redact_value).sum(),
        Value::Number(number) => {
            // A card number as a JSON number, not a string:
            // 13-19 digits passing Luhn is a card, not an id.
            let digits = number.to_string();
            if (13..=19).contains(&digits.len())
                && digits.bytes().all(|b| b.is_ascii_digit())
                && luhn_ok(&digits)
            {
                *value = Value::String("[REDACTED]".to_string());
                1
            } else {
                0
            }
        }
        Value::String(text) => {
            // A PEM private key embedded in a payload string:
            // token scrubbing would leave the header and any
            // low-entropy key lines behind. Replace the whole
            // string. (Text attachments keep the stricter
            // refuse-to-save path in save_capsule.)
            if scan_binary_for_secrets(text.as_bytes()) == Some("PEM private key") {
                *text = "[REDACTED]".to_string();
                return 1;
            }
            let lowered = text.to_lowercase();
            let looks_like_key = lowered.starts_with("bearer ")
                || text.starts_with("sk-")
                || text.starts_with("ghp_")
                || text.starts_with("gho_")
                || text.starts_with("AKIA")
                || text.starts_with("xoxb-")
                || text.starts_with("xoxp-")
                || (text.starts_with("eyJ") && text.matches('.').count() == 2);
            if looks_like_key {
                *text = "[REDACTED]".to_string();
                1
            } else if contains_secret_assignment(&lowered) {
                // Secret embedded in a URL query string.
                *text = "[REDACTED URL]".to_string();
                1
            } else {
                // Embedded secrets/PII inside free text: emails,
                // credit cards (Luhn-checked), phone numbers,
                // known key prefixes anywhere, high-entropy tokens.
                let (scrubbed, hits) = scrub_text(text);
                if hits > 0 {
                    *text = scrubbed;
                }
                hits
            }
        }
        _ => 0,
    }
}

fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(mut digit) = ch.to_digit(10) else {
            return false;
        };
        if double {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += digit;
        double = !double;
    }
    sum % 10 == 0
}

fn shannon_entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0usize) += 1;
    }
    let len = text.len() as f64;
    counts
        .values()
        .map(|count| {
            let p = *count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Scrub secrets and PII embedded in free text. Returns the
/// scrubbed text and how many replacements were made.
/// Replace card numbers written with spaces/dashes between
/// digit groups ("4111 1111 1111 1111"), which token-by-token
/// scrubbing misses because each group alone looks harmless.
fn scrub_spaced_cards(text: &str) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut hits = 0;
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            let mut j = i;
            let mut digits = String::new();
            while j < chars.len() {
                if chars[j].is_ascii_digit() {
                    digits.push(chars[j]);
                    j += 1;
                } else if (chars[j] == ' ' || chars[j] == '-')
                    && j + 1 < chars.len()
                    && chars[j + 1].is_ascii_digit()
                    && !digits.is_empty()
                {
                    j += 1;
                } else {
                    break;
                }
            }
            if (13..=19).contains(&digits.len()) && luhn_ok(&digits) {
                out.push_str("[REDACTED]");
                hits += 1;
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    (out, hits)
}

pub fn scrub_text(text: &str) -> (String, usize) {
    let (text_owned, card_hits) = scrub_spaced_cards(text);
    let text = &text_owned;
    let mut hits = card_hits;
    let mut out = String::with_capacity(text.len());
    let mut previous_was_bearer = false;
    let mut previous_was_authorization = false;
    for token in text.split_inclusive(|c: char| c.is_whitespace()) {
        let core = token.trim();
        let digits: String = core.chars().filter(|c| c.is_ascii_digit()).collect();
        let is_card = (13..=19).contains(&digits.len())
            && core
                .chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == ' ')
            && luhn_ok(&digits);
        let is_email =
            core.contains('@') && core.rsplit('@').next().is_some_and(|d| d.contains('.'));
        // Boundary-aware: "task-force" contains "sk-" but is
        // not a key; "key=sk-..." and "\"sk-...\"" are.
        let is_key = [
            "sk-", "sk-proj-", "ghp_", "gho_", "AKIA", "xoxb-", "xoxp-", "AIza",
        ]
        .iter()
        .any(|prefix| {
            core.match_indices(prefix).any(|(index, _)| {
                index == 0
                    || !core.as_bytes()[index - 1].is_ascii_alphanumeric()
                        && core.as_bytes()[index - 1] != b'-'
                        && core.as_bytes()[index - 1] != b'_'
            })
        })
            // Every pattern the binary scanner knows (GitHub
            // fine-grained PATs, GitLab, Slack xoxa/xoxr/xoxs,
            // AWS ASIA, embedded JWTs, ...) must also be
            // scrubbed from free text: event payloads and
            // recording bodies only pass through here, never
            // through the fail-closed attachment scan.
            || scan_binary_for_secrets(core.as_bytes()).is_some()
            // "secret=...", "api-key=..." and friends embedded
            // in a token (URL query, log line, header dump).
            || contains_secret_assignment(&core.to_lowercase())
            // "Bearer <token>" / "Basic <base64>": the token
            // itself may be short, dotted, or slash-bearing,
            // so shape checks alone miss it.
            || (previous_was_bearer && core.len() >= 4);
        let is_high_entropy = core.len() >= 32
            && core
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && shannon_entropy(core) > 4.2;
        let bare = core.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        previous_was_bearer = bare.eq_ignore_ascii_case("bearer")
            || (previous_was_authorization && bare.eq_ignore_ascii_case("basic"));
        previous_was_authorization = bare.eq_ignore_ascii_case("authorization");
        if is_card || is_email || is_key || is_high_entropy {
            hits += 1;
            out.push_str("[REDACTED]");
            if token.ends_with(|c: char| c.is_whitespace()) {
                out.push(' ');
            }
        } else {
            out.push_str(token);
        }
    }
    (out, hits)
}

/// Scrub a text attachment (manifests, pins, frozen-env and
/// fingerprint JSON, notes) before it enters a shareable
/// capsule. Binary attachments are returned untouched here:
/// rewriting bytes inside a zstd CAS object would break its
/// content hash and silently corrupt restore. Instead,
/// `save_capsule` scans binary attachments (decompressing
/// zstd CAS objects) and refuses to save when a known secret
/// pattern is found — fail-closed, never silent corruption.
/// Returns (bytes, redactions).
pub fn scrub_attachment(bytes: &[u8]) -> (Vec<u8>, usize) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (bytes.to_vec(), 0);
    };
    // JSON attachments get structural redaction (secret-named
    // fields) plus free-text scrubbing inside string values.
    if let Ok(mut value) = serde_json::from_str::<Value>(text) {
        let hits = redact_value(&mut value);
        if hits > 0 {
            if let Ok(encoded) = serde_json::to_vec(&value) {
                return (encoded, hits);
            }
        }
        return (bytes.to_vec(), 0);
    }
    let (scrubbed, hits) = scrub_text(text);
    if hits > 0 {
        (scrubbed.into_bytes(), hits)
    } else {
        (bytes.to_vec(), 0)
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    let last = haystack.len() - needle.len();
    let mut i = from;
    while i <= last {
        // Skip to the next candidate first byte.
        i += haystack[i..=last].iter().position(|&b| b == needle[0])?;
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// A secret prefix only counts at a token boundary, so ordinary
/// words that merely contain the letters (e.g. "task-force"
/// contains "sk-") do not trip the scanner.
fn at_boundary(bytes: &[u8], index: usize) -> bool {
    index == 0 || !is_token_byte(bytes[index - 1])
}

fn token_run(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .take_while(|&&b| is_token_byte(b))
        .count()
}

/// Scan raw bytes for known secret/PII patterns. Returns a
/// human-readable kind label (never the secret itself) for the
/// first hit. Used on binary attachments and on decompressed
/// CAS object contents, where text scrubbing cannot rewrite
/// bytes without corrupting the object.
pub fn scan_binary_for_secrets(bytes: &[u8]) -> Option<&'static str> {
    // PEM private keys.
    let mut from = 0;
    while let Some(i) = find_subslice(bytes, b"-----BEGIN ", from) {
        let window_end = (i + 80).min(bytes.len());
        if find_subslice(&bytes[i..window_end], b"PRIVATE KEY-----", 0).is_some() {
            return Some("PEM private key");
        }
        from = i + 1;
    }
    // Known API-key prefixes followed by a plausible token.
    const PREFIXES: &[(&[u8], usize, &str)] = &[
        (b"sk-proj-", 10, "OpenAI-style API key (sk-proj-)"),
        (b"sk-ant-", 10, "Anthropic-style API key (sk-ant-)"),
        (b"sk-", 16, "API key (sk-)"),
        (b"ghp_", 10, "GitHub token (ghp_)"),
        (b"gho_", 10, "GitHub token (gho_)"),
        (b"ghu_", 10, "GitHub token (ghu_)"),
        (b"ghs_", 10, "GitHub token (ghs_)"),
        (b"ghr_", 10, "GitHub token (ghr_)"),
        (b"github_pat_", 20, "GitHub token (github_pat_)"),
        (b"glpat-", 10, "GitLab token (glpat-)"),
        (b"xoxb-", 10, "Slack token (xoxb-)"),
        (b"xoxp-", 10, "Slack token (xoxp-)"),
        (b"xoxa-", 10, "Slack token (xoxa-)"),
        (b"xoxr-", 10, "Slack token (xoxr-)"),
        (b"xoxs-", 10, "Slack token (xoxs-)"),
        (b"AIza", 20, "Google API key (AIza)"),
    ];
    for (prefix, min_token, kind) in PREFIXES {
        let mut from = 0;
        while let Some(i) = find_subslice(bytes, prefix, from) {
            if at_boundary(bytes, i) && token_run(bytes, i + prefix.len()) >= *min_token {
                return Some(kind);
            }
            from = i + 1;
        }
    }
    // AWS access key ids: AKIA/ASIA + 16 uppercase/digits.
    for prefix in [b"AKIA".as_slice(), b"ASIA".as_slice()] {
        let mut from = 0;
        while let Some(i) = find_subslice(bytes, prefix, from) {
            let rest = &bytes[i + 4..];
            if at_boundary(bytes, i)
                && rest.len() >= 16
                && rest[..16]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some("AWS access key id (AKIA/ASIA)");
            }
            from = i + 1;
        }
    }
    // JWTs: eyJ<header>.<payload>.<signature>, base64url segments.
    let mut from = 0;
    while let Some(i) = find_subslice(bytes, b"eyJ", from) {
        if at_boundary(bytes, i) {
            let mut end = i;
            while end < bytes.len()
                && end - i < 8192
                && (is_token_byte(bytes[end]) || bytes[end] == b'.')
            {
                end += 1;
            }
            let mut token = &bytes[i..end];
            while token.last() == Some(&b'.') {
                token = &token[..token.len() - 1];
            }
            let segments: Vec<&[u8]> = token.split(|&b| b == b'.').collect();
            if segments.len() == 3 && segments.iter().all(|s| s.len() >= 4) && token.len() >= 20 {
                return Some("JWT");
            }
        }
        from = i + 1;
    }
    // Email addresses.
    let mut from = 0;
    while let Some(at) = find_subslice(bytes, b"@", from) {
        let mut start = at;
        while start > 0
            && (is_token_byte(bytes[start - 1])
                || bytes[start - 1] == b'.'
                || bytes[start - 1] == b'%')
        {
            start -= 1;
        }
        let mut end = at + 1;
        while end < bytes.len() && (is_token_byte(bytes[end]) || bytes[end] == b'.') {
            end += 1;
        }
        let local = &bytes[start..at];
        let domain = &bytes[at + 1..end];
        let domain = match domain.iter().rposition(|&b| b != b'.') {
            Some(last) => &domain[..=last],
            None => domain,
        };
        if !local.is_empty()
            && local.len() <= 64
            && domain.len() >= 4
            && domain.contains(&b'.')
            && !domain.starts_with(b".")
            && domain
                .rsplit(|&b| b == b'.')
                .next()
                .is_some_and(|tld| tld.len() >= 2 && tld.iter().all(|b| b.is_ascii_alphabetic()))
        {
            return Some("email address");
        }
        from = at + 1;
    }
    // Credit-card numbers (13-19 digits, optional space/dash
    // grouping), Luhn-checked so ordinary long numbers pass.
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut j = i;
            let mut digits = String::new();
            while j < bytes.len() {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j] as char);
                    j += 1;
                } else if (bytes[j] == b' ' || bytes[j] == b'-')
                    && j + 1 < bytes.len()
                    && bytes[j + 1].is_ascii_digit()
                    && !digits.is_empty()
                {
                    j += 1;
                } else {
                    break;
                }
            }
            if (13..=19).contains(&digits.len())
                && luhn_ok(&digits)
                && (j >= bytes.len() || !bytes[j].is_ascii_alphanumeric())
            {
                return Some("credit card number");
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
/// Overlap kept between decompression chunks so a secret that
/// straddles a chunk boundary is still seen whole.
const SCAN_OVERLAP: usize = 8192;
/// Refuse (fail-closed) rather than scan unbounded output from
/// a crafted zstd stream.
const MAX_DECOMPRESSED_SCAN: u64 = 2 * 1024 * 1024 * 1024;

fn scan_zstd_stream(bytes: &[u8], depth: usize) -> Option<&'static str> {
    let mut decoder = match zstd::stream::read::Decoder::new(bytes) {
        Ok(d) => d,
        Err(_) => return Some("unreadable zstd attachment (cannot scan)"),
    };
    let mut tail: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut first = true;
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > MAX_DECOMPRESSED_SCAN {
                    return Some("oversized decompressed attachment (cannot fully scan)");
                }
                if first && archive_magic(&chunk[..n]) {
                    return Some("compressed/archive attachment (cannot scan)");
                }
                // A CAS object wrapping another zstd file: scan
                // the inner stream too (bounded depth and
                // buffer; oversized nested streams fail closed
                // instead of being buffered into memory).
                if first && chunk[..n].starts_with(ZSTD_MAGIC) {
                    if depth >= 3 {
                        // Too deeply nested to scan: fail
                        // closed instead of scanning the inner
                        // compressed bytes and calling it clean.
                        return Some("deeply nested zstd attachment (cannot fully scan)");
                    }
                    const MAX_NESTED_BUFFER: u64 = 256 * 1024 * 1024;
                    let mut inner = chunk[..n].to_vec();
                    let mut rest = Vec::new();
                    if decoder
                        .by_ref()
                        .take(MAX_NESTED_BUFFER + 1)
                        .read_to_end(&mut rest)
                        .is_err()
                    {
                        return Some("unreadable zstd attachment (cannot scan)");
                    }
                    if inner.len() as u64 + rest.len() as u64 > MAX_NESTED_BUFFER {
                        return Some("oversized nested zstd attachment (cannot fully scan)");
                    }
                    inner.extend_from_slice(&rest);
                    if let Some(kind) = scan_attachment_for_secrets_depth(&inner, depth + 1) {
                        return Some(kind);
                    }
                    return scan_binary_for_secrets(&inner);
                }
                first = false;
                let mut window = std::mem::take(&mut tail);
                window.extend_from_slice(&chunk[..n]);
                if let Some(kind) = scan_binary_for_secrets(&window) {
                    return Some(kind);
                }
                let keep = SCAN_OVERLAP.min(window.len());
                tail = window[window.len() - keep..].to_vec();
            }
            Err(_) => return Some("unreadable zstd attachment (cannot scan)"),
        }
    }
    None
}

/// Compressed/archive containers whose contents this scanner
/// cannot see into. A secret inside a zip/gzip attachment is
/// invisible to a raw byte scan, so these fail closed (the
/// owner can still override with --allow-binary-secrets)
/// instead of being waved through as "clean".
fn archive_magic(bytes: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        &[0x1f, 0x8b],                         // gzip
        b"PK\x03\x04",                         // zip
        b"PK\x05\x06",                         // empty zip
        b"PK\x07\x08",                         // spanned zip
        &[0xfd, b'7', b'z', b'X', b'Z', 0x00], // xz
        b"BZh",                                // bzip2
        &[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], // 7z
        b"Rar!\x1a\x07",                       // rar
    ];
    MAGICS.iter().any(|magic| bytes.starts_with(magic))
}

fn scan_attachment_for_secrets_depth(bytes: &[u8], depth: usize) -> Option<&'static str> {
    if archive_magic(bytes) {
        return Some("compressed/archive attachment (cannot scan)");
    }
    if bytes.starts_with(ZSTD_MAGIC) {
        // Compressed bytes hide plaintext patterns; the
        // decompressed scan is the one that matters. (A raw
        // scan of compressed data only adds false positives.)
        scan_zstd_stream(bytes, depth)
    } else {
        scan_binary_for_secrets(bytes)
    }
}

/// Scan one binary attachment for secrets. zstd attachments
/// (CAS objects) are decompressed and scanned in a streaming
/// fashion; other binary data is scanned as-is. Returns the
/// kind of the first hit, never the secret value.
pub fn scan_attachment_for_secrets(bytes: &[u8]) -> Option<&'static str> {
    scan_attachment_for_secrets_depth(bytes, 0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn status_name(status: ChannelStatus) -> &'static str {
    match status {
        ChannelStatus::Intercepted => "intercepted",
        ChannelStatus::Mocked => "mocked",
        ChannelStatus::Bypassed => "bypassed",
        ChannelStatus::Unknown => "unknown",
    }
}

fn status_from_name(name: &str) -> ChannelStatus {
    match name {
        "intercepted" => ChannelStatus::Intercepted,
        "mocked" => ChannelStatus::Mocked,
        "bypassed" => ChannelStatus::Bypassed,
        _ => ChannelStatus::Unknown,
    }
}

fn temp_db_path(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("matd-{tag}-{}-{unique}.db", std::process::id()))
}

/// Create the temp DB file exclusively. A predictable path in a
/// shared temp dir could be pre-planted as a symlink, redirecting
/// SQLite writes onto an unrelated file.
fn create_temp_db(tag: &str) -> io::Result<PathBuf> {
    for _ in 0..100 {
        let path = temp_db_path(tag);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                // Plaintext session copy in a shared temp dir:
                // owner-only from creation.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                }
                drop(file);
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temp db",
    ))
}

fn cleanup_db(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(path.with_extension("db-wal"));
    let _ = fs::remove_file(path.with_extension("db-shm"));
}

/// Removes a temp DB (and WAL sidecars) on every exit path.
/// The save/load bodies use `?` freely; without a guard, any
/// error after the temp DB is created leaks a plaintext copy
/// of the session into the shared temp directory.
struct TempDbGuard(PathBuf);

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        cleanup_db(&self.0);
    }
}

/// Options for `save_capsule_with_options`.
#[derive(Clone, Copy, Debug)]
pub struct SaveOptions {
    /// Redact secrets from events/recordings/text attachments
    /// and scan binary attachments. Only disable for a capsule
    /// that never leaves the owner's machine.
    pub redact: bool,
    /// Explicit override: save even when a binary attachment
    /// (or a decompressed CAS object inside it) contains a
    /// known secret pattern. Binary bytes are never rewritten
    /// — that would corrupt CAS content hashes — so the safe
    /// default is to refuse the save; this flag is the owner
    /// saying "I checked, share it anyway".
    pub allow_binary_secrets: bool,
}

impl Default for SaveOptions {
    fn default() -> Self {
        SaveOptions {
            redact: true,
            allow_binary_secrets: false,
        }
    }
}

/// Save a session as a single portable `.matd` capsule:
/// SQLite (WAL while writing, checkpointed before export) compressed
/// with zstd, with an integrity header. Secrets are redacted by
/// default; pass `redact = false` only for a capsule that never
/// leaves the owner's machine.
pub fn save_capsule(session: &Session, path: &Path, redact: bool) -> io::Result<SaveReport> {
    save_capsule_with_options(
        session,
        path,
        SaveOptions {
            redact,
            allow_binary_secrets: false,
        },
    )
}

pub fn save_capsule_with_options(
    session: &Session,
    path: &Path,
    options: SaveOptions,
) -> io::Result<SaveReport> {
    let redact = options.redact;
    let mut events: Vec<Event> = session.dag.events().to_vec();
    let mut recordings: BTreeMap<String, EffectResponse> = session.gateway.recordings().clone();
    let mut redactions = 0;
    // Coverage channel names are written verbatim; scrub them
    // like every other free-text field when redacting.
    let mut coverage: Vec<(String, ChannelStatus)> = session
        .coverage
        .entries()
        .map(|(channel, status)| (channel.clone(), *status))
        .collect();
    if redact {
        for event in &mut events {
            redactions += redact_value(&mut event.payload);
            // Agent/kind are free text too: an agent named by
            // email address or a kind carrying a token would
            // otherwise ride into a shareable capsule.
            let (agent, hits) = scrub_text(&event.agent);
            event.agent = agent;
            redactions += hits;
            let (kind, hits) = scrub_text(&event.kind);
            event.kind = kind;
            redactions += hits;
        }
        for (channel, _) in &mut coverage {
            let (scrubbed, hits) = scrub_text(channel);
            *channel = scrubbed;
            redactions += hits;
        }
        for response in recordings.values_mut() {
            redactions += redact_value(&mut response.body);
            for (name, value) in response.headers.iter_mut() {
                let lowered = name.to_lowercase();
                if [
                    "cookie",
                    "authorization",
                    "token",
                    "api-key",
                    "apikey",
                    "api_key",
                    "secret",
                    "password",
                    "credential",
                    "session",
                    "private",
                ]
                .iter()
                .any(|part| lowered.contains(part))
                {
                    *value = "[REDACTED]".to_string();
                    redactions += 1;
                } else {
                    let (scrubbed, hits) = scrub_text(value);
                    *value = scrubbed;
                    redactions += hits;
                }
            }
            // The exact-bytes body bypasses JSON redaction: a
            // non-UTF8 response carrying a key would otherwise
            // be shared base64-encoded. Recordings are not
            // content-addressed, so they can be rewritten.
            if let Some(encoded) = &response.body_base64 {
                match crate::proxy::base64_decode(encoded) {
                    Some(bytes) if scan_attachment_for_secrets(&bytes).is_some() => {
                        response.body_base64 = Some(crate::proxy::base64_encode(b"[REDACTED]"));
                        redactions += 1;
                    }
                    Some(_) => {}
                    None => {
                        // Undecodable bytes cannot be scanned;
                        // fail closed and drop them.
                        response.body_base64 = None;
                        redactions += 1;
                    }
                }
            }
        }
    }

    // Prepare attachments before touching disk: text is
    // scrubbed; binary data is scanned (zstd CAS objects are
    // decompressed for the scan) and the save is refused
    // fail-closed when a known secret pattern is inside,
    // because rewriting those bytes would corrupt the CAS
    // content hash. The error names the attachment and the
    // pattern kind, never the secret value.
    let mut prepared_attachments: Vec<(String, Vec<u8>)> =
        Vec::with_capacity(session.attachments.len());
    for (name, bytes) in &session.attachments {
        // Attachment names are free text too (a file named by
        // email or token); scrub before they enter the capsule.
        let stored_name = if redact {
            let (scrubbed, hits) = scrub_text(name);
            redactions += hits;
            scrubbed
        } else {
            name.clone()
        };
        if prepared_attachments
            .iter()
            .any(|(existing, _)| *existing == stored_name)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "attachment names collide after redaction; refusing to save",
            ));
        }
        if !redact {
            prepared_attachments.push((stored_name, bytes.clone()));
            continue;
        }
        let refuse = |kind: &str| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "refusing to save: attachment {name:?} contains a {kind}; \
                     attachments are never rewritten byte-wise (that would corrupt CAS \
                     hashes), so remove/rotate the secret and re-snapshot, or pass \
                     --allow-binary-secrets to bundle anyway (only if you checked it \
                     is not a live secret)"
                ),
            )
        };
        if std::str::from_utf8(bytes).is_ok() {
            let (scrubbed, hits) = scrub_attachment(bytes);
            redactions += hits;
            // Text scrubbing cannot safely rewrite everything
            // (e.g. a PEM private key block); if a known pattern
            // survives scrubbing, fail closed like binary data.
            if !options.allow_binary_secrets {
                if let Some(kind) = scan_binary_for_secrets(&scrubbed) {
                    return Err(refuse(kind));
                }
            }
            prepared_attachments.push((stored_name, scrubbed));
            continue;
        }
        if !options.allow_binary_secrets {
            if let Some(kind) = scan_attachment_for_secrets(bytes) {
                return Err(refuse(kind));
            }
        }
        prepared_attachments.push((stored_name, bytes.clone()));
    }

    let db_path = create_temp_db("save")?;
    let _db_guard = TempDbGuard(db_path.clone());
    let db_bytes = {
        let conn = Connection::open(&db_path).map_err(io::Error::other)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(io::Error::other)?;
        conn.execute_batch(
            "CREATE TABLE events (
                id INTEGER PRIMARY KEY,
                agent TEXT NOT NULL,
                kind TEXT NOT NULL,
                parents TEXT NOT NULL,
                clock TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE recordings (
                semantic_hash TEXT PRIMARY KEY,
                response TEXT NOT NULL
            );
            CREATE TABLE coverage (
                channel TEXT PRIMARY KEY,
                status TEXT NOT NULL
            );
            CREATE TABLE attachments (
                name TEXT PRIMARY KEY,
                bytes BLOB NOT NULL
            );",
        )
        .map_err(io::Error::other)?;
        for event in &events {
            conn.execute(
                "INSERT INTO events (id, agent, kind, parents, clock, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    event.id as i64,
                    event.agent,
                    event.kind,
                    serde_json::to_string(&event.parents).unwrap(),
                    serde_json::to_string(&event.clock).unwrap(),
                    serde_json::to_string(&event.payload).unwrap(),
                ],
            )
            .map_err(io::Error::other)?;
        }
        for (hash, response) in &recordings {
            conn.execute(
                "INSERT INTO recordings (semantic_hash, response) VALUES (?1, ?2)",
                params![hash, serde_json::to_string(response).unwrap()],
            )
            .map_err(io::Error::other)?;
        }
        for (channel, status) in &coverage {
            conn.execute(
                "INSERT INTO coverage (channel, status) VALUES (?1, ?2)",
                params![channel, status_name(*status)],
            )
            .map_err(io::Error::other)?;
        }
        for (name, bytes) in &prepared_attachments {
            conn.execute(
                "INSERT INTO attachments (name, bytes) VALUES (?1, ?2)",
                params![name, bytes],
            )
            .map_err(io::Error::other)?;
        }
        // Checkpoint so the main file holds everything; only then is
        // it a true single file with no -wal sidecar left behind.
        conn.pragma_update(None, "wal_checkpoint", "TRUNCATE")
            .map_err(io::Error::other)?;
        drop(conn);
        let bytes = fs::read(&db_path)?;
        cleanup_db(&db_path);
        bytes
    };

    let header = CapsuleHeader {
        version: 1,
        sha256: sha256_hex(&db_bytes),
        events: events.len(),
        recordings: recordings.len(),
        redactions,
    };
    let header_json = serde_json::to_vec(&header).unwrap();
    let compressed = zstd::encode_all(&db_bytes[..], 3)?;

    // Atomic publish: write a sibling temp file, fsync, rename.
    // A crash mid-save must not corrupt the previous capsule.
    // Unique temp name + create_new: a pre-planted symlink at a
    // predictable .tmp path must not redirect the capsule write.
    let temp_path = {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        path.with_extension(format!("matd.tmp-{}-{unique}", std::process::id()))
    };
    let capsule_bytes = {
        let write = (|| -> io::Result<u64> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            file.write_all(MAGIC)?;
            file.write_all(&(header_json.len() as u32).to_le_bytes())?;
            file.write_all(&header_json)?;
            file.write_all(&compressed)?;
            file.sync_all()?;
            Ok(file.metadata()?.len())
        })();
        match write {
            Ok(bytes) => bytes,
            Err(e) => {
                let _ = fs::remove_file(&temp_path);
                return Err(e);
            }
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }

    Ok(SaveReport {
        path: path.to_path_buf(),
        capsule_bytes,
        redactions,
    })
}

/// Load a capsule, verifying integrity before trusting its history.
pub fn load_capsule(path: &Path) -> io::Result<Session> {
    // Stream the capsule: the previous loader held the whole
    // compressed file (up to 640 MiB) AND the whole decompressed
    // DB (up to 512 MiB) in RAM at once, so a crafted capsule
    // could force >1 GiB before any validation ran. Now the
    // header is read first, then zstd decompresses straight to
    // the temp DB file while hashing, with a hard cap.
    const MAX_CAPSULE_BYTES: u64 = 640 * 1024 * 1024;
    const MAX_DB_BYTES: u64 = 512 * 1024 * 1024;
    if fs::metadata(path)?.len() > MAX_CAPSULE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capsule file exceeds maximum size",
        ));
    }
    let mut file = io::BufReader::new(fs::File::open(path)?);
    let mut magic = [0u8; 6];
    file.read_exact(&mut magic)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not a MATD capsule"))?;
    if magic != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a MATD capsule",
        ));
    }
    let mut len_bytes = [0u8; 4];
    file.read_exact(&mut len_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "truncated header"))?;
    let header_len = u32::from_le_bytes(len_bytes) as usize;
    if header_len > 1_000_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capsule header length out of bounds",
        ));
    }
    let mut header_bytes = vec![0u8; header_len];
    file.read_exact(&mut header_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "truncated header"))?;
    let header: CapsuleHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if header.version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported capsule version {}", header.version),
        ));
    }
    // Header counts are attacker-controlled until verified, but
    // absurd counts can be refused before decompressing at all.
    if header.events > MAX_CAPSULE_EVENTS || header.recordings > MAX_CAPSULE_RECORDINGS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capsule declares too many events/recordings",
        ));
    }
    let db_path = create_temp_db("load")?;
    let _db_guard = TempDbGuard(db_path.clone());
    {
        let mut decoder = zstd::stream::read::Decoder::new(file)?;
        let mut out = fs::OpenOptions::new().write(true).open(&db_path)?;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = decoder.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            total += read as u64;
            if total > MAX_DB_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "capsule decompressed size exceeds maximum",
                ));
            }
            hasher.update(&buffer[..read]);
            out.write_all(&buffer[..read])?;
        }
        out.flush()?;
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if digest != header.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capsule integrity check failed: contents were altered",
            ));
        }
    }

    let session = {
        let conn = Connection::open(&db_path).map_err(io::Error::other)?;
        // Keep SQLite's own footprint small on a crafted DB and
        // preflight row counts/sizes BEFORE collecting rows:
        // header counts were previously checked only after every
        // event/recording/attachment was already in RAM.
        let _ = conn
            .execute_batch("PRAGMA mmap_size=0; PRAGMA cache_size=-2000; PRAGMA query_only=ON;");
        let preflight = |sql: &str| -> io::Result<(i64, i64, i64)> {
            conn.query_row(sql, [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(io::Error::other)
        };
        let (event_rows, event_bytes, event_max_row) = preflight(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(agent)+LENGTH(kind)+LENGTH(parents)+LENGTH(clock)+LENGTH(payload)),0), COALESCE(MAX(LENGTH(payload)),0) FROM events",
        )?;
        let (recording_rows, recording_bytes, recording_max_row) = preflight(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(semantic_hash)+LENGTH(response)),0), COALESCE(MAX(LENGTH(response)),0) FROM recordings",
        )?;
        if event_rows < 0
            || recording_rows < 0
            || event_rows as usize != header.events
            || recording_rows as usize != header.recordings
            || event_rows as usize > MAX_CAPSULE_EVENTS
            || recording_rows as usize > MAX_CAPSULE_RECORDINGS
            || event_max_row > MAX_CAPSULE_ROW_BYTES
            || recording_max_row > MAX_CAPSULE_ROW_BYTES
            || event_bytes > MAX_DB_BYTES as i64
            || recording_bytes > MAX_DB_BYTES as i64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capsule contents exceed load limits",
            ));
        }
        // Attachments are copied wholesale into RAM; cap their
        // total before reading any of them.
        if let Ok((count, total, max_row)) = preflight(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(name)+LENGTH(bytes)),0), COALESCE(MAX(LENGTH(bytes)),0) FROM attachments",
        ) {
            if count > 100_000
                || total > MAX_CAPSULE_ATTACHMENT_BYTES
                || max_row > MAX_CAPSULE_ATTACHMENT_BYTES
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "capsule attachments exceed load limits",
                ));
            }
        }
        let mut stmt = conn
            .prepare("SELECT id, agent, kind, parents, clock, payload FROM events ORDER BY id")
            .map_err(io::Error::other)?;
        let events = stmt
            .query_map([], |row| {
                let parents: String = row.get(3)?;
                let clock: String = row.get(4)?;
                let payload: String = row.get(5)?;
                let invalid = |e: serde_json::Error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                };
                Ok(Event {
                    id: row.get::<_, i64>(0)? as u64,
                    agent: row.get(1)?,
                    kind: row.get(2)?,
                    parents: serde_json::from_str(&parents).map_err(invalid)?,
                    clock: serde_json::from_str(&clock).map_err(invalid)?,
                    payload: serde_json::from_str(&payload).map_err(invalid)?,
                })
            })
            .map_err(io::Error::other)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        drop(stmt);

        let mut stmt = conn
            .prepare("SELECT semantic_hash, response FROM recordings")
            .map_err(io::Error::other)?;
        let recordings = stmt
            .query_map([], |row| {
                let hash: String = row.get(0)?;
                let response: String = row.get(1)?;
                let parsed = serde_json::from_str::<EffectResponse>(&response).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok((hash, parsed))
            })
            .map_err(io::Error::other)?
            .collect::<Result<BTreeMap<_, _>, _>>()
            .map_err(io::Error::other)?;
        drop(stmt);

        let mut coverage = CoverageMap::new();
        let mut stmt = conn
            .prepare("SELECT channel, status FROM coverage")
            .map_err(io::Error::other)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(io::Error::other)?;
        for row in rows {
            let (channel, status) = row.map_err(io::Error::other)?;
            coverage.set(&channel, status_from_name(&status));
        }
        drop(stmt);
        // Attachments table exists in newer capsules; older ones
        // simply have none.
        let mut attachments = BTreeMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT name, bytes FROM attachments") {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            }) {
                for row in rows {
                    let (name, bytes) = row.map_err(io::Error::other)?;
                    attachments.insert(name, bytes);
                }
            }
        }
        drop(conn);

        if events.len() != header.events || recordings.len() != header.recordings {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capsule header counts do not match contents",
            ));
        }
        // A crafted capsule must not smuggle in a broken DAG:
        // ids sequential from 0, every parent strictly earlier.
        for (index, event) in events.iter().enumerate() {
            if event.id != index as u64 || event.parents.iter().any(|parent| *parent >= event.id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "capsule event graph is invalid",
                ));
            }
        }
        Session {
            dag: Dag::from_events(events),
            gateway: EffectGateway::from_recordings(recordings),
            coverage,
            attachments,
        }
    };
    cleanup_db(&db_path);
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db_files() -> usize {
        let prefix = format!("matd-load-{}-", std::process::id());
        fs::read_dir(std::env::temp_dir())
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
                    .count()
            })
            .unwrap_or(0)
    }

    /// A capsule that fails validation after the temp DB is
    /// created must not leak a plaintext DB into the shared
    /// temp directory.
    #[test]
    fn failed_load_does_not_leak_temp_db() {
        let dir = std::env::temp_dir().join(format!("matd-storage-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.matd");
        save_capsule(&Session::default(), &path, true).unwrap();
        // Tamper with the header event count: integrity of the
        // DB still checks out, so load proceeds to the count
        // validation that runs after temp DB creation.
        let raw = fs::read(&path).unwrap();
        let header_len =
            u32::from_le_bytes(raw[MAGIC.len()..MAGIC.len() + 4].try_into().unwrap()) as usize;
        let mut header: Value =
            serde_json::from_slice(&raw[MAGIC.len() + 4..MAGIC.len() + 4 + header_len]).unwrap();
        header["events"] = serde_json::json!(999);
        let header_json = serde_json::to_vec(&header).unwrap();
        let mut tampered = Vec::new();
        tampered.extend_from_slice(MAGIC);
        tampered.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        tampered.extend_from_slice(&header_json);
        tampered.extend_from_slice(&raw[MAGIC.len() + 4 + header_len..]);
        fs::write(&path, &tampered).unwrap();

        let before = temp_db_files();
        assert!(load_capsule(&path).is_err());
        assert_eq!(temp_db_files(), before, "temp DB leaked on failed load");
        let _ = fs::remove_dir_all(&dir);
    }
}
