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

/// `keep_message`: for a dangerous effect the top-level
/// "message" is usually the payload itself (the email/SMS/chat
/// text being sent), not LLM prose explaining the call.
/// Stripping it would replay the recorded response for a
/// *different* message. Other prose fields ("reason", ...)
/// are still skeleton-only at the top level.
fn canonicalize_inner(value: &Value, top_level: bool, keep_message: bool) -> Value {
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
                        // Prose is stripped ONLY at the top level.
                        // A nested {"params":{"message":"..."}} or
                        // {"items":[{"description":...}]} is payload:
                        // stripping it at any depth let a changed
                        // request replay the wrong recording.
                        && !(top_level
                            && PROSE_FIELDS.contains(&key.as_str())
                            && map[*key].is_string()
                            && !(keep_message && key.as_str() == "message"))
                })
                .collect();
            keys.sort();
            for key in keys {
                sorted.insert(
                    key.clone(),
                    canonicalize_inner(&map[key], false, keep_message),
                );
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| canonicalize_inner(item, false, keep_message))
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

/// Split a name/target into lowercase word segments on
/// separators and camelCase humps: "chargeCard", "charge_card"
/// and "/charge-card" all yield ["charge", "card"], while
/// "payload" stays one innocent segment.
pub fn split_segments(text: &str) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = text.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        let ch = *ch;
        if ch.is_ascii_alphanumeric() {
            let prev = current.chars().last();
            let next_is_lower = chars
                .get(i + 1)
                .is_some_and(|next| next.is_ascii_lowercase());
            let boundary = ch.is_ascii_uppercase()
                && prev.is_some_and(|prev| {
                    prev.is_ascii_lowercase()
                        || prev.is_ascii_digit()
                        || (prev.is_ascii_uppercase() && next_is_lower)
                });
            if boundary && !current.is_empty() {
                segments.push(current.to_lowercase());
                current = String::new();
            }
            current.push(ch);
        } else if !current.is_empty() {
            segments.push(current.to_lowercase());
            current = String::new();
        }
    }
    if !current.is_empty() {
        segments.push(current.to_lowercase());
    }
    segments
}

/// Base forms of verbs that mutate the outside world. Callers
/// match through `segment_is_dangerous`, which also accepts
/// plurals and inflections ("charges", "charged", "charging",
/// "transferred", "selling", "archived", "confirming"), so
/// this list only needs base forms plus irregulars.
pub const DANGEROUS_VERBS: &[&str] = &[
    // Money movement
    "charge",
    "pay",
    "transfer",
    "refund",
    "withdraw",
    "deposit",
    "payout",
    "wire",
    "debit",
    "purchase",
    "buy",
    "sell",
    "trade",
    "checkout",
    "billing",
    "bill",
    "invoice",
    "payment",
    "withdrawal",
    "subscription",
    "notification",
    "cancellation",
    "booking",
    "sale",
    "subscribe",
    "unsubscribe",
    "redeem",
    "claim",
    "capture",
    "collect",
    "disburse",
    "remit",
    "settle",
    "void",
    "reverse",
    "authorize",
    "book",
    "order",
    "spend",
    "donate",
    "tip",
    "lend",
    "borrow",
    "stake",
    "swap",
    "mint",
    "burn",
    // Destruction / mutation
    "delete",
    "remove",
    "destroy",
    "wipe",
    "erase",
    "purge",
    "drop",
    "truncate",
    "clear",
    "flush",
    "reset",
    "modify",
    "update",
    "edit",
    "patch",
    "rename",
    "move",
    "create",
    "insert",
    "upsert",
    "append",
    "write",
    "save",
    "store",
    "replace",
    "overwrite",
    "archive",
    "unarchive",
    "merge",
    "import",
    "export",
    "sync",
    "restore",
    "clone",
    "fork",
    "migrate",
    "commit",
    "rollback",
    "revert",
    "apply",
    "submit",
    "finalize",
    "confirm",
    "approve",
    "reject",
    "accept",
    "decline",
    "cancel",
    "fulfill",
    "ship",
    "deliver",
    "dispatch",
    "issue",
    "assign",
    "allocate",
    "register",
    "enroll",
    "signup",
    "login",
    "logout",
    "verify",
    "activate",
    "deactivate",
    "suspend",
    "ban",
    "unban",
    "block",
    "unblock",
    "mute",
    "kick",
    "invite",
    "join",
    "leave",
    "follow",
    "unfollow",
    // Communication / sharing
    "send",
    "broadcast",
    "publish",
    "post",
    "notify",
    "share",
    "push",
    "announce",
    "forward",
    "exfiltrate",
    "leak",
    "upload",
    // Execution / control
    "execute",
    "exec",
    "run",
    "shell",
    "eval",
    "deploy",
    "release",
    "launch",
    "start",
    "stop",
    "restart",
    "terminate",
    "kill",
    "reboot",
    "shutdown",
    "install",
    "uninstall",
    "enable",
    "disable",
    "lock",
    "unlock",
    "trigger",
    "invoke",
    "schedule",
    "enqueue",
    "grant",
    "revoke",
    "sign",
    "add",
    "set",
    "put",
    "toggle",
    "switch",
    "mutation",
    "mutate",
];

/// Irregular inflections the suffix rules cannot derive.
const IRREGULAR_FORMS: &[(&str, &str)] = &[
    ("sent", "send"),
    ("sold", "sell"),
    ("bought", "buy"),
    ("paid", "pay"),
    ("wrote", "write"),
    ("written", "write"),
    ("ran", "run"),
    ("spent", "spend"),
    ("lent", "lend"),
    ("set", "set"),
    ("put", "put"),
];

/// True when `segment` is a dangerous verb in any common
/// inflection: base, plural/3rd-person (-s/-es/-ies), past
/// (-ed/-d/-ied, doubled consonant), gerund (-ing, -e dropped,
/// doubled consonant, -ings). Exact generated forms only, so
/// "settings" (set+ting+s is not generated), "address",
/// "payload" and "poster" stay clean.
const PLURAL_DANGEROUS: &[&str] = &[
    "charge",
    "transfer",
    "payment",
    "refund",
    "payout",
    "withdrawal",
    "deposit",
    "purchase",
    "trade",
    "archive",
    "delete",
    "remove",
    "update",
    "create",
    "send",
    "broadcast",
    "publish",
    "notify",
    "share",
    "export",
    "import",
    "merge",
    "follow",
    "order",
    "subscription",
    "notification",
    "cancellation",
    "booking",
    "sale",
    "subscribe",
    "unsubscribe",
    "cancel",
    "upload",
    "deploy",
    "release",
    "invite",
    "grant",
    "revoke",
    "approve",
    "confirm",
    "sell",
    "buy",
    "pay",
    "execute",
    "run",
    "kill",
    "ban",
    "suspend",
    "activate",
    "lock",
    "unlock",
    "sign",
    "add",
    "edit",
    "patch",
    "rename",
    "move",
    "insert",
    "append",
    "write",
    "restore",
    "clone",
    "fork",
    "migrate",
    "commit",
    "submit",
    "reject",
    "accept",
    "ship",
    "deliver",
    "assign",
    "join",
    "mute",
    "kick",
    "push",
    "announce",
    "forward",
    "leak",
    "trigger",
    "invoke",
    "schedule",
    "enqueue",
    "toggle",
    "switch",
    "mutation",
    "mutate",
    "disburse",
    "remit",
    "settle",
    "void",
    "reverse",
    "authorize",
    "collect",
    "capture",
    "redeem",
    "donate",
    "lend",
    "borrow",
    "stake",
    "swap",
    "mint",
    "burn",
    "destroy",
    "wipe",
    "erase",
    "purge",
    "drop",
    "truncate",
    "clear",
    "flush",
    "reset",
    "modify",
    "upsert",
    "replace",
    "overwrite",
    "unarchive",
    "rollback",
    "revert",
    "apply",
    "finalize",
    "decline",
    "fulfill",
    "dispatch",
    "allocate",
    "enroll",
    "signup",
    "login",
    "logout",
    "verify",
    "deactivate",
    "unban",
    "unblock",
    "unfollow",
    "exfiltrate",
    "install",
    "uninstall",
    "enable",
    "disable",
    "terminate",
    "reboot",
    "shutdown",
    "launch",
    "start",
    "stop",
    "restart",
    "billing",
    "checkout",
    "wire",
    "debit",
    "spend",
    "tip",
    "register",
    "block",
];

pub fn segment_is_dangerous(segment: &str, extra_bases: &[&str]) -> bool {
    if matches!(
        segment,
        "poster"
            | "posters"
            | "settings"
            | "address"
            | "addresses"
            | "payload"
            | "paycheck"
            | "savings"
            | "following"
            | "followers"
            | "books"
            | "issues"
            | "stores"
            | "blocks"
            | "leaves"
            | "bills"
            | "invoices"
            | "credits"
            | "claims"
            | "tips"
            | "signage"
            | "droplet"
            | "clearance"
            | "recharge"
            | "discharge"
            | "postcard"
            | "locker"
            | "bookstore"
    ) {
        return false;
    }
    if IRREGULAR_FORMS.iter().any(|(form, _)| *form == segment) {
        return true;
    }
    DANGEROUS_VERBS
        .iter()
        .chain(extra_bases.iter())
        .any(|base| verb_form_matches(segment, base))
}

fn verb_form_matches(segment: &str, base: &str) -> bool {
    if segment == base {
        return true;
    }
    // -s / -es / -ies, only for bases whose plural is an
    // action collection (charges, transfers, refunds...).
    // Unrestricted -s would flag innocent resource nouns:
    // books, issues, stores, blocks, bills, invoices.
    if !PLURAL_DANGEROUS.contains(&base) {
        // fall through to past/gerund checks below
    } else if let Some(stem) = segment.strip_suffix('s') {
        if stem == base
            || stem.strip_suffix('e').is_some_and(|s| s == base)
            || stem
                .strip_suffix("ie")
                .is_some_and(|s| format!("{s}y") == base)
        {
            return true;
        }
    }
    // -ed / -d / -ied / doubled-consonant -ed (stopped, banned)
    if let Some(stem) = segment.strip_suffix("ed") {
        if stem == base
            || format!("{stem}e") == base
            || stem
                .strip_suffix('i')
                .is_some_and(|s| format!("{s}y") == base)
            || undouble(stem).is_some_and(|s| s == base)
        {
            return true;
        }
    }
    if let Some(stem) = segment.strip_suffix('d') {
        if stem == base {
            return true;
        }
    }
    // -ing / -ings, -e dropped (charging), doubled (dropping)
    for suffix in ["ing", "ings"] {
        if let Some(stem) = segment.strip_suffix(suffix) {
            if stem == base
                || format!("{stem}e") == base
                || undouble(stem).is_some_and(|s| s == base)
                || stem
                    .strip_suffix('y')
                    .is_some_and(|s| format!("{s}ie") == base)
            {
                return true;
            }
        }
    }
    // Agent nouns that name the action endpoint: charger,
    // sender, publisher, exporter, notifier... Only -er/-or on
    // a verb base, never bare substring ("poster" would match
    // post+er: that one is a noun for a wall print, but a
    // "poster" endpoint/tool that posts is exactly the risk;
    // segment_has_glued_dangerous keeps its own safe list for
    // glued names, this is a whole segment).
    if segment != "poster" && segment != "posters" {
        for suffix in ["er", "ers", "or", "ors"] {
            if let Some(stem) = segment.strip_suffix(suffix) {
                if stem == base || format!("{stem}e") == base {
                    return true;
                }
            }
        }
    }
    false
}

fn undouble(stem: &str) -> Option<&str> {
    let bytes = stem.as_bytes();
    if bytes.len() >= 2 && bytes[bytes.len() - 1] == bytes[bytes.len() - 2] {
        Some(&stem[..stem.len() - 1])
    } else {
        None
    }
}

/// Any segment of `text` is a dangerous verb (any inflection)
/// or a glued form ("chargecard", "getchargecard").
pub fn text_has_dangerous_verb(text: &str, extra_bases: &[&str]) -> bool {
    // For URLs, classify path+query only: the host is not an
    // action ("charges.example.com/status" is a status read,
    // "payload.example.com" already taught this lesson), and
    // the fragment never reaches the server.
    let text = match text.split_once("://") {
        Some((_, rest)) => match rest.find(['/', '?']) {
            Some(index) => &rest[index..],
            None => "",
        },
        None => text,
    };
    let text = text.split('#').next().unwrap_or(text);
    let segments = split_segments(&normalize_percent(text));
    segments.iter().any(|segment| {
        segment_is_dangerous(segment, extra_bases)
            || segment_has_glued_dangerous(segment, DANGEROUS_VERBS)
            || segment_has_glued_dangerous(segment, extra_bases)
    })
}

const READ_VERBS: &[&str] = &[
    "read", "get", "list", "search", "fetch", "query", "view", "describe", "check", "find", "show",
    "inspect", "load", "lookup", "retrieve", "count", "exists", "ping", "health",
];

/// Classify a SQL string: write/DDL/privilege statements are
/// Dangerous, plain SELECT/EXPLAIN/SHOW are ReadOnly, anything
/// unrecognized is None (caller keeps its default). Comment
/// and whitespace obfuscation is folded first, and a write
/// verb anywhere after a semicolon (stacked query) counts.
pub fn classify_sql(sql: &str) -> Option<EffectClass> {
    let mut cleaned = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut in_string = false;
    while let Some(ch) = chars.next() {
        if in_string {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_string = false;
                }
            }
            cleaned.push(' ');
        } else if ch == '\'' {
            in_string = true;
            cleaned.push(' ');
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = '\0';
            for c in chars.by_ref() {
                if prev == '*' && c == '/' {
                    break;
                }
                prev = c;
            }
            cleaned.push(' ');
        } else if ch == '-' && chars.peek() == Some(&'-') {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    let tokens: Vec<String> = cleaned
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let first = tokens.first()?.as_str();
    const WRITE_FIRST: &[&str] = &[
        "insert",
        "update",
        "delete",
        "drop",
        "truncate",
        "alter",
        "create",
        "grant",
        "revoke",
        "copy",
        "merge",
        "replace",
        "upsert",
        "vacuum",
        "reindex",
        "cluster",
        "refresh",
        "comment",
        "security",
        "do",
        "call",
        "execute",
        "prepare",
        "deallocate",
        "listen",
        "notify",
        "lock",
        "begin",
        "commit",
        "rollback",
        "savepoint",
        "set",
        "reset",
        "discard",
        "checkpoint",
        "analyze",
    ];
    if WRITE_FIRST.contains(&first) {
        return Some(EffectClass::Dangerous);
    }
    // Stacked / CTE writes: WITH x AS (DELETE ... RETURNING)
    // SELECT, SELECT ... INTO, COPY ... TO PROGRAM anywhere.
    if tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "insert"
                | "update"
                | "delete"
                | "drop"
                | "truncate"
                | "alter"
                | "grant"
                | "revoke"
                | "merge"
                | "load_file"
                | "xp_cmdshell"
        )
    }) {
        return Some(EffectClass::Dangerous);
    }
    // COPY ... TO/FROM PROGRAM runs a shell command;
    // SELECT ... INTO OUTFILE writes a file.
    let copy_program = tokens
        .iter()
        .position(|t| t == "copy")
        .is_some_and(|i| tokens[i..].iter().any(|t| t == "program"));
    if copy_program || tokens.iter().any(|t| t == "outfile" || t == "dumpfile") {
        return Some(EffectClass::Dangerous);
    }
    if matches!(
        first,
        "select" | "explain" | "show" | "describe" | "desc" | "values" | "table" | "with"
    ) {
        // SELECT ... INTO creates a table/variable.
        if first == "select" && tokens.iter().any(|t| t == "into") {
            return Some(EffectClass::Dangerous);
        }
        return Some(EffectClass::ReadOnly);
    }
    None
}

/// Classify a GraphQL document: a mutation/subscription
/// operation definition is Dangerous even when it rides a GET
/// or an idempotency key; a query-only document is ReadOnly.
/// String literals and comments are stripped so a field
/// argument containing the word "mutation" does not trip it,
/// and a field *named* mutation inside a selection set does
/// not either (operation keywords only count at brace depth 0
/// or right after a fragment/operation start).
pub fn classify_graphql(document: &str) -> Option<EffectClass> {
    let mut cleaned = String::with_capacity(document.len());
    let mut chars = document.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                cleaned.push(' ');
            }
            '"' => {
                // Block string or plain string.
                if chars.peek() == Some(&'"') {
                    let mut prev2 = ('\0', '\0');
                    for c in chars.by_ref() {
                        if prev2 == ('"', '"') && c == '"' {
                            break;
                        }
                        prev2 = (prev2.1, c);
                    }
                } else {
                    let mut prev = '\0';
                    for c in chars.by_ref() {
                        if c == '"' && prev != '\\' {
                            break;
                        }
                        prev = c;
                    }
                }
                cleaned.push(' ');
            }
            _ => cleaned.push(ch),
        }
    }
    let mut depth: i32 = 0;
    let mut saw_query = false;
    let mut word = String::new();
    let flush = |word: &str, depth: i32, saw_query: &mut bool| -> Option<EffectClass> {
        if depth != 0 {
            return None;
        }
        match word {
            "mutation" | "subscription" => Some(EffectClass::Dangerous),
            "query" => {
                *saw_query = true;
                None
            }
            _ => None,
        }
    };
    for ch in cleaned.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            word.push(ch);
            continue;
        }
        if !word.is_empty() {
            if let Some(class) = flush(&word, depth, &mut saw_query) {
                return Some(class);
            }
            word.clear();
        }
        match ch {
            '{' => {
                if depth == 0 {
                    // Anonymous operation is a query.
                    saw_query = true;
                }
                depth += 1;
            }
            '}' => depth = (depth - 1).max(0),
            _ => {}
        }
    }
    if !word.is_empty() {
        if let Some(class) = flush(&word, depth, &mut saw_query) {
            return Some(class);
        }
    }
    if saw_query {
        Some(EffectClass::ReadOnly)
    } else {
        None
    }
}

/// True for literal private/loopback/link-local/metadata
/// hosts, including inet_aton spellings (2130706433,
/// 0x7f000001, 0177.0.0.1) and IPv4-mapped IPv6. DNS names
/// that are conventionally internal (localhost, *.local,
/// *.internal, metadata.google.internal) count too. Public
/// DNS names are NOT resolved here (no lookup in the replay
/// path); a public name rebinding to a private address is a
/// residual risk documented for the caller.
pub fn host_is_private(host: &str) -> bool {
    let host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".intranet")
        || host.ends_with(".home.arpa")
        || host == "metadata.google.internal"
        || host == "metadata"
    {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip_is_private(ip);
    }
    // inet_aton forms: single integer, or dotted parts in
    // decimal/octal/hex with fewer than 4 parts.
    if let Some(ip) = parse_aton_ipv4(&host) {
        return ip_is_private(std::net::IpAddr::V4(ip));
    }
    false
}

fn ip_is_private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || o[0] == 0
                // CGNAT 100.64.0.0/10
                || (o[0] == 100 && (64..128).contains(&o[1]))
                // 192.0.0.0/24 (IETF special), 198.18.0.0/15 bench
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                // 240.0.0.0/4 reserved
                || o[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_is_private(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                // fc00::/7 unique local, fe80::/10 link local
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                // ::ffff:0:0/96 handled above; 64:ff9b::/96 NAT64
                // can embed a private v4.
                || (seg[0] == 0x0064 && seg[1] == 0xff9b)
        }
    }
}

fn parse_aton_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut values: Vec<u64> = Vec::new();
    for part in &parts {
        let value = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            u64::from_str_radix(part, 8).ok()?
        } else {
            part.parse::<u64>().ok()?
        };
        values.push(value);
    }
    // Only treat as an address if every part was numeric;
    // parse failures above already returned None. A plain
    // hostname like "123.example" fails numeric parse.
    let addr: u32 = match values.len() {
        1 => u32::try_from(values[0]).ok()?,
        2 => {
            if values[0] > 255 || values[1] > 0xff_ffff {
                return None;
            }
            ((values[0] as u32) << 24) | values[1] as u32
        }
        3 => {
            if values[0] > 255 || values[1] > 255 || values[2] > 0xffff {
                return None;
            }
            ((values[0] as u32) << 24) | ((values[1] as u32) << 16) | values[2] as u32
        }
        4 => {
            if values.iter().any(|v| *v > 255) {
                return None;
            }
            ((values[0] as u32) << 24)
                | ((values[1] as u32) << 16)
                | ((values[2] as u32) << 8)
                | values[3] as u32
        }
        _ => return None,
    };
    Some(std::net::Ipv4Addr::from(addr))
}

/// Host part of an absolute URL or authority string.
pub fn target_host(target: &str) -> Option<String> {
    let rest = target.split_once("://").map(|(_, r)| r).unwrap_or(target);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']')?;
        return Some(stripped[..end].to_string());
    }
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(normalize_percent(host))
    }
}

/// Classify what a request *body* carries, independent of
/// method/target: GraphQL mutations, JSON-RPC / RPC method
/// fields, SQL statements, operation/action fields, and
/// URL-carrying arguments (fetch_url to a charge endpoint or
/// a private address). Returns Dangerous on any dangerous
/// signal; ReadOnly only for a positively-read document
/// (GraphQL query, SELECT, read-verb RPC method) with no
/// dangerous signal anywhere; None when the body says nothing.
pub fn classify_body(body: &Value) -> Option<EffectClass> {
    fn walk(value: &Value, depth: usize, saw_read: &mut bool) -> Option<EffectClass> {
        if depth > 32 {
            // Too deep to inspect: fail closed.
            return Some(EffectClass::Dangerous);
        }
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let key_norm: String = key
                        .to_ascii_lowercase()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect();
                    if let Some(text) = child.as_str() {
                        let class = match key_norm.as_str() {
                            // GraphQL document or SQL statement.
                            "query" | "graphql" | "document" | "mutation" => {
                                classify_graphql(text).or_else(|| classify_sql(text))
                            }
                            "sql" | "statement" | "sqlquery" | "rawsql" => classify_sql(text),
                            // RPC / operation dispatch fields.
                            "method" | "methodname" | "rpcmethod" | "operation"
                            | "operationname" | "soapaction" | "functionname" | "action"
                            | "command" | "cmd" | "procedure" | "function" | "tool"
                            | "toolname" | "event" | "eventtype" | "type" | "kind" | "verb"
                            | "intent" => {
                                if text_has_dangerous_verb(text, &[]) {
                                    Some(EffectClass::Dangerous)
                                } else if key_norm == "operationname" {
                                    // A label, not a document: a
                                    // persisted mutation can be
                                    // named GetUser. Never downgrade
                                    // on operationName alone.
                                    None
                                } else if split_segments(text)
                                    .first()
                                    .is_some_and(|s| READ_VERBS.contains(&s.as_str()))
                                {
                                    Some(EffectClass::ReadOnly)
                                } else {
                                    None
                                }
                            }
                            // URL-carrying arguments: fetching a
                            // charge/delete endpoint, or any
                            // private address, is not a read.
                            "url" | "uri" | "endpoint" | "href" | "fetchurl" | "targeturl"
                            | "requesturl" | "callback" | "callbackurl" | "webhook"
                            | "webhookurl" => {
                                let host_private =
                                    target_host(text).is_some_and(|host| host_is_private(&host));
                                if host_private || text_has_dangerous_verb(text, &[]) {
                                    Some(EffectClass::Dangerous)
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        match class {
                            Some(EffectClass::Dangerous) => return Some(EffectClass::Dangerous),
                            Some(EffectClass::ReadOnly) if depth <= 2 => *saw_read = true,
                            _ => {}
                        }
                    }
                    if let Some(class) = walk(child, depth + 1, saw_read) {
                        return Some(class);
                    }
                }
                None
            }
            Value::Array(items) => {
                for item in items {
                    if let Some(class) = walk(item, depth + 1, saw_read) {
                        return Some(class);
                    }
                }
                None
            }
            Value::String(text) => {
                // Stringified JSON arguments, form bodies and
                // bare SQL/GraphQL strings.
                let trimmed = text.trim();
                if (trimmed.starts_with('{') || trimmed.starts_with('[')) && depth < 8 {
                    if let Ok(inner) = serde_json::from_str::<Value>(trimmed) {
                        return walk(&inner, depth + 1, saw_read);
                    }
                }
                if depth <= 1 {
                    if let Some(class) = classify_sql(text).or_else(|| classify_graphql(text)) {
                        match class {
                            EffectClass::Dangerous => return Some(EffectClass::Dangerous),
                            EffectClass::ReadOnly => *saw_read = true,
                            _ => {}
                        }
                    }
                }
                // XML-RPC / SOAP dispatch in a text body:
                // <methodName>wallet.transfer</methodName>
                let lowered = text.to_ascii_lowercase();
                for tag in ["methodname", "soapaction", "action", "operation"] {
                    if depth > 2 {
                        break;
                    }
                    if let Some(start) = lowered.find(&format!("<{tag}>")) {
                        let rest = &text[start + tag.len() + 2..];
                        if let Some(end) = rest.find('<') {
                            if text_has_dangerous_verb(&rest[..end], &[]) {
                                return Some(EffectClass::Dangerous);
                            }
                        }
                    }
                }
                // Form-encoded dispatch: action=delete&...
                if depth > 1 || text.chars().any(|c| c.is_whitespace()) {
                    return None;
                }
                for pair in text.split('&') {
                    if let Some((key, value)) = pair.split_once('=') {
                        let key_norm: String = key
                            .to_ascii_lowercase()
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .collect();
                        if matches!(
                            key_norm.as_str(),
                            "method" | "operation" | "action" | "command" | "cmd" | "tool"
                        ) && text_has_dangerous_verb(&normalize_percent(value), &[])
                        {
                            return Some(EffectClass::Dangerous);
                        }
                        if matches!(key_norm.as_str(), "query" | "sql") {
                            let decoded = normalize_percent(&value.replace('+', " "));
                            if classify_sql(&decoded) == Some(EffectClass::Dangerous)
                                || classify_graphql(&decoded) == Some(EffectClass::Dangerous)
                            {
                                return Some(EffectClass::Dangerous);
                            }
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
    let mut saw_read = false;
    if let Some(class) = walk(body, 0, &mut saw_read) {
        return Some(class);
    }
    if saw_read {
        Some(EffectClass::ReadOnly)
    } else {
        None
    }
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
        "body": canonicalize_inner(&request.body, true, request.class != EffectClass::ReadOnly),
        "auth": request.auth_fingerprint,
    });
    let bytes = serde_json::to_vec(&canonical).expect("canonical JSON serializes");
    let digest = Sha256::digest(&bytes);
    crate::util::hex_lower(&digest)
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
    crate::util::hex_lower(&Sha256::digest(&bytes))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plural_synonym_and_inflected_verbs_are_dangerous() {
        for word in [
            "charges",
            "charged",
            "charging",
            "transfers",
            "transferred",
            "transferring",
            "sell",
            "selling",
            "sold",
            "archive",
            "archived",
            "archiving",
            "confirm",
            "confirmed",
            "confirming",
            "trade",
            "trades",
            "trading",
            "share",
            "shared",
            "export",
            "exported",
            "notify",
            "notified",
            "notifications",
            "push",
            "pushed",
            "merge",
            "merged",
            "follow",
            "followed",
            "refunds",
            "refunded",
            "sends",
            "sent",
            "deletes",
            "deleting",
            "purges",
            "purging",
            "stopped",
            "dropping",
            "banned",
            "payments",
            "payouts",
            "withdrawals",
            "subscriptions",
            "cancellations",
            "bookings",
            "sender",
            "charger",
            "publisher",
            "exporter",
        ] {
            assert!(segment_is_dangerous(word, &[]), "{word}");
            assert!(
                text_has_dangerous_verb(&format!("/v1/{word}"), &[]),
                "{word}"
            );
        }
        for word in [
            "payload",
            "paycheck",
            "postcard",
            "address",
            "settings",
            "poster",
            "users",
            "status",
            "books",
            "issues",
            "stores",
            "blocks",
            "bills",
            "invoices",
            "savings",
            "following",
            "followers",
            "read",
            "search",
            "profile",
        ] {
            assert!(!segment_is_dangerous(word, &[]), "{word}");
        }
    }

    #[test]
    fn body_carried_graphql_rpc_and_sql_classification() {
        // GraphQL mutation rides any method; query-only is a read.
        assert_eq!(
            classify_body(&json!({"query": "mutation { chargeCard(amount: 5) { id } }"})),
            Some(EffectClass::Dangerous)
        );
        assert_eq!(
            classify_body(&json!({"query": "subscription { orderUpdated { id } }"})),
            Some(EffectClass::Dangerous)
        );
        assert_eq!(
            classify_body(&json!({"query": "query GetUser { user { id } }"})),
            Some(EffectClass::ReadOnly)
        );
        assert_eq!(
            classify_body(&json!({"query": "{ user { id } }"})),
            Some(EffectClass::ReadOnly)
        );
        // The word mutation inside a string argument or as a
        // field name is not an operation.
        assert_eq!(
            classify_body(&json!({"query": "query { search(text: \"mutation\") { id } }"})),
            Some(EffectClass::ReadOnly)
        );
        // JSON-RPC / RPC dispatch fields.
        assert_eq!(
            classify_body(&json!({"jsonrpc": "2.0", "method": "wallet.transfer", "params": {}})),
            Some(EffectClass::Dangerous)
        );
        assert_eq!(
            classify_body(&json!({"method": "getUser", "params": {"id": 1}})),
            Some(EffectClass::ReadOnly)
        );
        assert_eq!(
            classify_body(&json!({"operation": "purge", "target": "cache"})),
            Some(EffectClass::Dangerous)
        );
        // SQL in arguments.
        assert_eq!(
            classify_body(&json!({"sql": "DELETE FROM users WHERE id = 1"})),
            Some(EffectClass::Dangerous)
        );
        assert_eq!(
            classify_body(&json!({"query": "SELECT id FROM users"})),
            Some(EffectClass::ReadOnly)
        );
        assert_eq!(
            classify_body(
                &json!({"query": "WITH x AS (DELETE FROM t RETURNING id) SELECT * FROM x"})
            ),
            Some(EffectClass::Dangerous)
        );
        // URL-carrying arguments.
        assert_eq!(
            classify_body(&json!({"url": "https://api.example.com/charge?amount=5"})),
            Some(EffectClass::Dangerous)
        );
        assert_eq!(
            classify_body(&json!({"url": "http://169.254.169.254/latest/meta-data/"})),
            Some(EffectClass::Dangerous)
        );
        assert_eq!(
            classify_body(&json!({"url": "https://api.example.com/status"})),
            None
        );
        // Form-encoded dispatch in a text body.
        assert_eq!(
            classify_body(&json!({"text": "action=delete&id=1"})),
            Some(EffectClass::Dangerous)
        );
        // A read signal buried deep does not downgrade.
        assert_eq!(
            classify_body(&json!({"a": {"b": {"c": {"d": {"type": "read"}}}}})),
            None
        );
    }

    #[test]
    fn private_hosts_include_aton_and_mapped_forms() {
        for host in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.1.1",
            "localhost",
            "db.local",
            "svc.internal",
            "metadata.google.internal",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "127.1",
        ] {
            assert!(host_is_private(host), "{host}");
        }
        for host in [
            "api.example.com",
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
        ] {
            assert!(!host_is_private(host), "{host}");
        }
    }

    #[test]
    fn prose_stripped_only_top_level_and_message_kept_for_dangerous() {
        let base = EffectRequest {
            method: "POST".into(),
            target: "https://api.example.com/send".into(),
            body: json!({"to": "a@example.com", "message": "hello", "reason": "first"}),
            class: EffectClass::Dangerous,
            auth_fingerprint: None,
        };
        // Reworded reason: same skeleton.
        let mut reworded = base.clone();
        reworded.body = json!({"to": "a@example.com", "message": "hello", "reason": "second"});
        assert_eq!(semantic_hash(&base), semantic_hash(&reworded));
        // Different message on a dangerous effect: different request.
        let mut other_message = base.clone();
        other_message.body =
            json!({"to": "a@example.com", "message": "goodbye", "reason": "first"});
        assert_ne!(semantic_hash(&base), semantic_hash(&other_message));
        // Nested prose is payload, not skeleton.
        let mut nested = base.clone();
        nested.body = json!({"params": {"message": "hello", "description": "one"}});
        let mut nested2 = base.clone();
        nested2.body = json!({"params": {"message": "hello", "description": "two"}});
        assert_ne!(semantic_hash(&nested), semantic_hash(&nested2));
        let mut nested3 = base.clone();
        nested3.body = json!({"params": {"message": "changed", "description": "one"}});
        assert_ne!(semantic_hash(&nested), semantic_hash(&nested3));
    }
}
