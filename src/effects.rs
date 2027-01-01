use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// How dangerous it is to execute an external effect again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectClass {
    /// Reading only; safe to run live again.
    ReadOnly,
    /// Safe to retry because the provider deduplicates (idempotency key).
    Idempotent,
    /// Must never silently happen twice: charges, sends, deletes.
    Dangerous,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EffectRequest {
    pub method: String,
    pub target: String,
    pub body: Value,
    pub class: EffectClass,
    /// Hash of the caller's credentials (never the raw values).
    /// The same URL under a different account is a different
    /// request and must not replay the first account's response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_fingerprint: Option<String>,
}

impl Default for EffectRequest {
    fn default() -> Self {
        Self {
            method: String::new(),
            target: String::new(),
            body: Value::Null,
            class: EffectClass::Dangerous,
            auth_fingerprint: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EffectResponse {
    pub status: u16,
    pub body: Value,
    /// Recorded response headers (proxy recordings), replayed
    /// faithfully instead of inventing a content type.
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    /// Exact response bytes, base64, when the body is not JSON/text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

impl Default for EffectResponse {
    fn default() -> Self {
        Self {
            status: 200,
            body: Value::Null,
            headers: Default::default(),
            body_base64: None,
        }
    }
}

impl EffectResponse {
    pub fn new(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayMode {
    Record,
    Replay,
}

#[derive(Clone, Debug, PartialEq)]
pub enum EffectOutcome {
    /// Executed against the real world just now.
    Live(EffectResponse),
    /// Served from the recording; the real world was not touched.
    Replayed(EffectResponse),
    /// Skeleton matched but prose wording differed (~ Matched):
    /// served from the recording, flagged for the developer.
    FuzzyReplayed(EffectResponse),
    /// Replay hit a request that does not match the recording.
    /// Nothing was executed. A human must choose: allow the real
    /// request, or supply a mock response.
    Breakpoint { semantic_hash: String },
}

#[derive(Clone, Debug)]
pub enum BreakpointDecision {
    AllowLive,
    Mock(EffectResponse),
}

/// Fields that change on every attempt without changing meaning.
/// Stripping them is what makes the hash *semantic* instead of a raw
/// byte hash. Anything not listed here — amounts, recipients,
/// idempotency keys — stays in the hash, so a changed charge can
/// never accidentally match an old recording.
const VOLATILE_FIELDS: &[&str] = &["timestamp", "nonce", "request_id", "trace_id"];

/// Natural-language fields whose wording changes whenever an
/// LLM rephrases. Structural skeleton matching ignores them:
/// tool name + entity parameters (IDs, paths, amounts) decide
/// the match, prose does not. Only string values are stripped;
/// an object hiding under "reason" is payload, not prose.
const PROSE_FIELDS: &[&str] = &[
    "reason",
    "summary",
    "comment",
    "description",
    "message",
    "explanation",
    "note",
];

fn canonicalize(value: &Value) -> Value {
    canonicalize_inner(value, true)
}

fn canonicalize_inner(value: &Value, top_level: bool) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            // Volatile fields are stripped only at the top level of
            // the body. Stripping them at any depth would let a
            // changed request hide inside a nested "timestamp"
            // object and replay the wrong recorded response.
            let mut keys: Vec<&String> = map
                .keys()
                .filter(|key| {
                    // Strip only scalar volatile values: an object
                    // hiding under "timestamp" is payload, not noise.
                    !(top_level
                        && VOLATILE_FIELDS.contains(&key.as_str())
                        && !map[*key].is_object()
                        && !map[*key].is_array())
                        && !(PROSE_FIELDS.contains(&key.as_str()) && map[*key].is_string())
                })
                .collect();
            keys.sort();
            for key in keys {
                sorted.insert(key.clone(), canonicalize_inner(&map[key], false));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| canonicalize_inner(item, false))
                .collect(),
        ),
        Value::Number(number) => {
            // 2000, 2000.0 and 2e3 are the same amount; without
            // normalization they hash differently and replay
            // breakpoint-spams on a request that did not change.
            // Integers must NOT round-trip through f64: 2^53+1
            // rounds to 2^53, so two different amounts/ids would
            // collide into one semantic hash and replay each
            // other's recorded response.
            if number.is_i64() || number.is_u64() {
                return Value::Number(number.clone());
            }
            if let Some(float) = number.as_f64() {
                if float.fract() == 0.0 && float.abs() <= 9_007_199_254_740_992.0 {
                    return Value::Number((float as i64).into());
                }
            }
            Value::Number(number.clone())
        }
        other => other.clone(),
    }
}

/// Detect a dangerous verb glued to another word with no
/// separator or camelCase hump: "chargecard", "deleteuser",
/// "paynow", "getchargecard". Segment matching alone misses
/// these, and a read-only classification means replay executes
/// the request live. The verb must sit at a word edge next to
/// a known noun/adverb, or after a read verb, so innocent
/// words that merely contain a verb ("payload", "paycheck",
/// "address", "settings", "poster", "locker") stay clean.
pub fn segment_has_glued_dangerous(segment: &str, dangerous_words: &[&str]) -> bool {
    const NOUNS: &[&str] = &[
        "card",
        "now",
        "user",
        "users",
        "account",
        "accounts",
        "order",
        "orders",
        "email",
        "mail",
        "message",
        "messages",
        "file",
        "files",
        "data",
        "record",
        "records",
        "item",
        "items",
        "product",
        "products",
        "customer",
        "customers",
        "subscription",
        "subscriptions",
        "payment",
        "payments",
        "invoice",
        "invoices",
        "money",
        "funds",
        "all",
        "by",
        "id",
        "info",
        "details",
        "status",
        "list",
        "channel",
        "group",
        "team",
        "member",
        "members",
        "token",
        "key",
        "password",
        "session",
        "cache",
        "table",
        "database",
        "row",
        "rows",
        "entry",
        "entries",
        "post",
        "comment",
        "ticket",
    ];
    const READ_VERBS: &[&str] = &[
        "read", "get", "list", "search", "fetch", "query", "view", "describe", "check", "find",
        "show", "inspect", "load",
    ];
    const SAFE_SEGMENTS: &[&str] = &[
        "payload",
        "paycheck",
        "postcard",
        "address",
        "settings",
        "poster",
        "locker",
        "bookstore",
        "signage",
        "droplet",
        "clearance",
        "recharge",
        "discharge",
    ];
    if SAFE_SEGMENTS.contains(&segment) {
        return false;
    }
    dangerous_words.iter().any(|word| {
        if segment.len() <= word.len() {
            return false;
        }
        // Verb first: chargecard, deleteuser, paynow, sendemail.
        if let Some(rest) = segment.strip_prefix(word) {
            if NOUNS.contains(&rest) {
                return true;
            }
        }
        // Verb last after a read verb or noun: getcharge,
        // cardcharge. A bare suffix after an unknown prefix
        // ("recharge", "discharge") is not flagged.
        if let Some(prefix) = segment.strip_suffix(word) {
            if READ_VERBS.contains(&prefix) || NOUNS.contains(&prefix) {
                return true;
            }
        }
        // Read verb laundering a glued action in the middle:
        // getchargecard, readdeletefile.
        READ_VERBS.iter().any(|read| {
            segment
                .strip_prefix(read)
                .is_some_and(|rest| rest.starts_with(word))
        })
    })
}

/// Normalize a target so the same request written two ways hashes
/// the same: query parameters sorted. Without this, `?a=1&b=2` vs
/// `?b=2&a=1` breakpoint-spams replay even though nothing changed.
/// Decode %XX for unreserved characters and uppercase remaining
/// escapes, so /%63harge and /charge are the same target.
pub fn normalize_percent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"),
                16,
            ) {
                let ch = value as char;
                if ch.is_ascii_alphanumeric() || "-._~".contains(ch) {
                    out.push(ch);
                } else {
                    out.push_str(&format!("%{value:02X}"));
                }
                i += 3;
                continue;
            }
        }
        // Copy one UTF-8 char, not one byte, so non-ASCII
        // targets are not corrupted.
        let rest = &text[i..];
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn normalize_target(target: &str) -> String {
    let target = normalize_percent(target);
    // For http(s) URLs, scheme and host are case-insensitive,
    // the default port is implicit, and the fragment is never
    // sent to the server. Without folding those, the same
    // request written two ways breakpoint-spams replay. The
    // path stays case-sensitive, and userinfo (which may carry
    // a case-sensitive password) is left untouched.
    let target = match target.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            let scheme = scheme.to_lowercase();
            let rest = rest.split('#').next().unwrap_or(rest);
            let (authority, path) = match rest.find('/') {
                Some(index) => (&rest[..index], &rest[index..]),
                None => match rest.find('?') {
                    Some(index) => (&rest[..index], &rest[index..]),
                    None => (rest, ""),
                },
            };
            let (userinfo, host_port) = match authority.rsplit_once('@') {
                Some((user, host)) => (Some(user), host),
                None => (None, authority),
            };
            let default_port = if scheme == "https" { ":443" } else { ":80" };
            let host_port = host_port
                .strip_suffix(default_port)
                .unwrap_or(host_port)
                .to_lowercase();
            match userinfo {
                Some(user) => format!("{scheme}://{user}@{host_port}{path}"),
                None => format!("{scheme}://{host_port}{path}"),
            }
        }
        _ => target,
    };
    match target.split_once('?') {
        Some((base, query)) => {
            let mut params: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).collect();
            params.sort();
            format!("{base}?{}", params.join("&"))
        }
        None => target,
    }
}

pub fn semantic_hash(request: &EffectRequest) -> String {
    let canonical = serde_json::json!({
        "method": request.method.to_uppercase(),
        "target": normalize_target(&request.target),
        "body": canonicalize(&request.body),
        "auth": request.auth_fingerprint,
    });
    let bytes = serde_json::to_vec(&canonical).expect("canonical JSON serializes");
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The record/replay proxy core.
///
/// Record mode: pass the request to the real world, store the
/// response under its semantic hash.
/// Replay mode: if the hash matches a recording, return the recorded
/// response without touching the real world. If it does not match —
/// because the developer changed a prompt and the agent now wants to
/// do something different — stop at a breakpoint instead of guessing.
/// Dangerous effects are never executed live in replay mode without
/// an explicit human decision.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EffectGateway {
    recordings: BTreeMap<String, EffectResponse>,
    /// skeleton hash -> exact body hash, to detect fuzzy hits
    #[serde(default)]
    exact_hashes: BTreeMap<String, String>,
}

fn exact_body_hash(request: &EffectRequest) -> String {
    // Exact except volatile fields: a fresh timestamp is not a
    // fuzzy hit, reworded prose is.
    let mut body = request.body.clone();
    if let Value::Object(map) = &mut body {
        for field in VOLATILE_FIELDS {
            map.remove(*field);
        }
    }
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl EffectGateway {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_count(&self) -> usize {
        self.recordings.len()
    }

    pub fn recordings(&self) -> &BTreeMap<String, EffectResponse> {
        &self.recordings
    }

    pub fn from_recordings(recordings: BTreeMap<String, EffectResponse>) -> Self {
        Self {
            recordings,
            exact_hashes: BTreeMap::new(),
        }
    }

    pub fn lookup(&self, request: &EffectRequest) -> Option<&EffectResponse> {
        self.recordings.get(&semantic_hash(request))
    }

    pub fn record_response(&mut self, request: &EffectRequest, response: EffectResponse) {
        // First recording wins, same rule as gateway execute.
        let hash = semantic_hash(request);
        self.exact_hashes
            .entry(hash.clone())
            .or_insert_with(|| exact_body_hash(request));
        self.recordings.entry(hash).or_insert(response);
    }

    pub fn execute<F>(
        &mut self,
        mode: GatewayMode,
        request: &EffectRequest,
        live: F,
    ) -> EffectOutcome
    where
        F: FnOnce(&EffectRequest) -> EffectResponse,
    {
        let hash = semantic_hash(request);
        match mode {
            GatewayMode::Record => {
                let response = live(request);
                // Keep the FIRST recording for a hash. A second live
                // call with the same semantics but a different
                // response (clock, randomness, server state) must
                // not silently rewrite history replay will trust.
                self.exact_hashes
                    .entry(hash.clone())
                    .or_insert_with(|| exact_body_hash(request));
                self.recordings
                    .entry(hash)
                    .or_insert_with(|| response.clone());
                EffectOutcome::Live(response)
            }
            GatewayMode::Replay => match self.recordings.get(&hash) {
                Some(response) => {
                    let fuzzy = self
                        .exact_hashes
                        .get(&hash)
                        .is_some_and(|exact| *exact != exact_body_hash(request));
                    if fuzzy {
                        EffectOutcome::FuzzyReplayed(response.clone())
                    } else {
                        EffectOutcome::Replayed(response.clone())
                    }
                }
                None => {
                    if request.class == EffectClass::ReadOnly {
                        // Reads cannot hurt anyone; running them live
                        // keeps replay useful instead of breakpoint spam.
                        EffectOutcome::Live(live(request))
                    } else {
                        EffectOutcome::Breakpoint {
                            semantic_hash: hash,
                        }
                    }
                }
            },
        }
    }

    pub fn resolve_breakpoint<F>(
        &mut self,
        request: &EffectRequest,
        decision: BreakpointDecision,
        live: F,
    ) -> EffectOutcome
    where
        F: FnOnce(&EffectRequest) -> EffectResponse,
    {
        match decision {
            BreakpointDecision::AllowLive => {
                let response = live(request);
                let hash = semantic_hash(request);
                // Keep the exact-hash side table in step, or
                // the next replay of this very request is
                // misreported as a fuzzy match.
                self.exact_hashes
                    .insert(hash.clone(), exact_body_hash(request));
                self.recordings.insert(hash, response.clone());
                EffectOutcome::Live(response)
            }
            BreakpointDecision::Mock(response) => EffectOutcome::Replayed(response),
        }
    }
}
