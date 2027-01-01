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
    "sessionid",
    "auth_token",
    "x-auth",
];

/// Recursively redact secret-looking fields. A debug capsule is meant
/// to be handed to another developer; it must never carry live keys.
/// Returns the number of fields redacted.
pub fn redact_value(value: &mut Value) -> usize {
    match value {
        Value::Object(map) => {
            let mut count = 0;
            for (key, child) in map.iter_mut() {
                let lowered = key.to_lowercase();
                if SECRET_KEY_PARTS.iter().any(|part| lowered.contains(part)) {
                    *child = Value::String("[REDACTED]".to_string());
                    count += 1;
                } else {
                    count += redact_value(child);
                }
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(redact_value).sum(),
        Value::String(text) => {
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
            } else if lowered.contains("api_key=")
                || lowered.contains("apikey=")
                || lowered.contains("access_token=")
                || lowered.contains("token=")
                || lowered.contains("password=")
            {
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
        let is_key = [
            "sk-", "sk-proj-", "ghp_", "gho_", "AKIA", "xoxb-", "xoxp-", "AIza",
        ]
        .iter()
        .any(|prefix| core.contains(prefix));
        let is_high_entropy = core.len() >= 32
            && core
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && shannon_entropy(core) > 4.2;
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
/// capsule. Binary attachments (zstd CAS objects) are not
/// valid UTF-8 and pass through untouched — scrubbing them
/// would corrupt the object; secret files are already kept
/// out of snapshots, so objects should not carry keys.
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

/// Save a session as a single portable `.matd` capsule:
/// SQLite (WAL while writing, checkpointed before export) compressed
/// with zstd, with an integrity header. Secrets are redacted by
/// default; pass `redact = false` only for a capsule that never
/// leaves the owner's machine.
pub fn save_capsule(session: &Session, path: &Path, redact: bool) -> io::Result<SaveReport> {
    let mut events: Vec<Event> = session.dag.events().to_vec();
    let mut recordings: BTreeMap<String, EffectResponse> = session.gateway.recordings().clone();
    let mut redactions = 0;
    if redact {
        for event in &mut events {
            redactions += redact_value(&mut event.payload);
        }
        for response in recordings.values_mut() {
            redactions += redact_value(&mut response.body);
            for (name, value) in response.headers.iter_mut() {
                let lowered = name.to_lowercase();
                if lowered.contains("cookie")
                    || lowered.contains("authorization")
                    || lowered.contains("token")
                {
                    *value = "[REDACTED]".to_string();
                    redactions += 1;
                }
            }
        }
    }

    let db_path = create_temp_db("save")?;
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
        for (channel, status) in session.coverage.entries() {
            conn.execute(
                "INSERT INTO coverage (channel, status) VALUES (?1, ?2)",
                params![channel, status_name(*status)],
            )
            .map_err(io::Error::other)?;
        }
        for (name, bytes) in &session.attachments {
            let (bytes, hits) = if redact {
                scrub_attachment(bytes)
            } else {
                (bytes.clone(), 0)
            };
            redactions += hits;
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
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(MAGIC)?;
        file.write_all(&(header_json.len() as u32).to_le_bytes())?;
        file.write_all(&header_json)?;
        file.write_all(&compressed)?;
        file.sync_all()?;
        file.metadata()?.len()
    };
    fs::rename(&temp_path, path)?;

    Ok(SaveReport {
        path: path.to_path_buf(),
        capsule_bytes,
        redactions,
    })
}

/// Load a capsule, verifying integrity before trusting its history.
pub fn load_capsule(path: &Path) -> io::Result<Session> {
    let mut raw = Vec::new();
    fs::File::open(path)?.read_to_end(&mut raw)?;
    if !raw.starts_with(MAGIC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a MATD capsule",
        ));
    }
    let rest = &raw[MAGIC.len()..];
    if rest.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated header",
        ));
    }
    let header_len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    if header_len > 1_000_000 || 4 + header_len > rest.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capsule header length out of bounds",
        ));
    }
    let header: CapsuleHeader = serde_json::from_slice(&rest[4..4 + header_len])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if header.version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported capsule version {}", header.version),
        ));
    }
    // Cap decompression so a crafted capsule cannot expand into a
    // memory-exhaustion bomb. 512 MiB is far beyond any real session.
    let mut db_bytes = Vec::new();
    zstd::stream::read::Decoder::new(&rest[4 + header_len..])?
        .take(512 * 1024 * 1024)
        .read_to_end(&mut db_bytes)?;
    if sha256_hex(&db_bytes) != header.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capsule integrity check failed: contents were altered",
        ));
    }

    let db_path = create_temp_db("load")?;
    fs::write(&db_path, &db_bytes)?;
    let session = {
        let conn = Connection::open(&db_path).map_err(io::Error::other)?;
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
