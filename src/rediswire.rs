//! Real Redis connection layer for the transaction sandbox,
//! speaking RESP directly so MATD needs no driver dependency.
//!
//! Sandbox semantics on Redis are `MULTI` semantics, stated
//! plainly because they differ from SQL:
//! - Agent commands are queued inside one `MULTI` block and
//!   nothing executes (or is visible to anyone) until commit.
//! - `.commit` is `EXEC` (everything applies atomically),
//!   `.discard` is `DISCARD`, `.rewind <step>` is `DISCARD`
//!   plus re-queueing the recorded commands up to that step.
//! - Reads queued inside `MULTI` cannot see queued writes;
//!   their real replies only arrive at `EXEC`. That is a
//!   Redis property, not a MATD choice, and the CLI says so.
//! - Transaction/admin commands from the agent (`MULTI`,
//!   `EXEC`, `DISCARD`, `FLUSHALL`, `SHUTDOWN`, `CONFIG`,
//!   `SELECT`, `AUTH`, scripts, ...) are blocked before they
//!   reach the server: one forwarded `EXEC` would make every
//!   queued write permanent and defeat the sandbox.
//! - Drop sends `DISCARD`; a disconnect also discards
//!   server-side, so queued writes never leak.
//!
//! `rediss://` upgrades to TLS with certificate verification
//! (Mozilla roots plus `MATD_UPSTREAM_CA` when set).

use crate::util::MaybeTls;
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;

/// Per-bulk-string cap.
const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
/// Whole-reply caps across all nesting levels: a hostile or
/// broken server must not OOM the sandbox with deeply nested
/// arrays or millions of tiny items.
const MAX_TOTAL_REPLY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARRAY_ITEMS: usize = 100_000;
const MAX_TOTAL_ITEMS: usize = 100_000;
const MAX_REPLY_DEPTH: usize = 64;
const MAX_LINE_BYTES: usize = 64 * 1024;
/// Agent command caps (recorded for rewind replay).
const MAX_COMMAND_ARGS: usize = 4096;
const MAX_COMMAND_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORDED_COMMANDS: usize = 100_000;

/// Commands an agent may never send through the sandbox:
/// transaction control (would break the sandbox), connection
/// state, server admin, and scripting (a script is a write
/// the recording cannot classify or replay statement-wise).
const BLOCKED_COMMANDS: &[&str] = &[
    "MULTI",
    "EXEC",
    "DISCARD",
    "WATCH",
    "UNWATCH",
    "AUTH",
    "SELECT",
    "QUIT",
    "RESET",
    "FLUSHALL",
    "FLUSHDB",
    "SHUTDOWN",
    "CONFIG",
    "DEBUG",
    "ACL",
    "CLIENT",
    "CLUSTER",
    "FAILOVER",
    "REPLICAOF",
    "SLAVEOF",
    "PSYNC",
    "SYNC",
    "MIGRATE",
    "EVAL",
    "EVALSHA",
    "EVAL_RO",
    "EVALSHA_RO",
    "SCRIPT",
    "FUNCTION",
    "FCALL",
    "FCALL_RO",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "MONITOR",
    "BGSAVE",
    "BGREWRITEAOF",
    "SAVE",
    "LASTSAVE",
    "SWAPDB",
    "MOVE",
    // Module loading is code execution on the server; HELLO
    // switches protocol/auth state mid-connection.
    "MODULE",
    "HELLO",
    // Server introspection/admin that has no place queued in a
    // sandbox transaction.
    "COMMAND",
    "INFO",
    "MEMORY",
    "LATENCY",
    "SLOWLOG",
    "ROLE",
    "KEYS",
    // Pub/sub state (unsubscribe family included).
    "UNSUBSCRIBE",
    "PUNSUBSCRIBE",
    "SUNSUBSCRIBE",
    "PUBLISH",
    "SPUBLISH",
    // Blocking commands would hang EXEC (and the commit path)
    // instead of executing as a queued write.
    "BLPOP",
    "BRPOP",
    "BLMOVE",
    "BRPOPLPUSH",
    "BZPOPMIN",
    "BZPOPMAX",
    "BLMPOP",
    "BZMPOP",
    "XREAD",
    "XREADGROUP",
    "WAIT",
    "WAITAOF",
];

/// Is this command name blocked from the sandbox? Names are
/// matched case-insensitively after trimming; anything with
/// embedded whitespace/control characters is not a command
/// name at all and is blocked rather than forwarded.
pub(crate) fn is_blocked_command(head: &str) -> bool {
    head.is_empty()
        || head != head.trim()
        || head.chars().any(|c| c.is_whitespace() || c.is_control())
        || BLOCKED_COMMANDS.contains(&head.to_ascii_uppercase().as_str())
}

#[derive(Clone, Debug)]
pub struct RedisConfig {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub database: u32,
    pub tls: bool,
}

/// Parse `redis://[user[:password]@]host[:port][/db]` or
/// `rediss://...` for TLS. Password falls back to
/// `REDISCLI_AUTH` so it need not sit in a shell argument.
pub fn parse_redis_url(url: &str) -> Result<RedisConfig, String> {
    if url.len() > 8192 || url.contains(['\0', '\r', '\n']) {
        return Err("redis URL too long or contains control characters".to_string());
    }
    let (tls, rest) = if let Some(rest) = url.strip_prefix("rediss://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("redis://") {
        (false, rest)
    } else {
        return Err("not a redis:// URL".to_string());
    };
    let (authority, database) = match rest.split_once('/') {
        Some((authority, db)) => {
            let db = db.trim_end_matches('/');
            let parsed = if db.is_empty() {
                0
            } else {
                db.parse()
                    .map_err(|_| format!("invalid Redis database index: {db}"))?
            };
            (authority, parsed)
        }
        None => (rest, 0),
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (Some(userinfo), host_port),
        None => (None, authority),
    };
    let (mut user, mut password) = (None, None);
    if let Some(userinfo) = userinfo {
        match userinfo.split_once(':') {
            Some((name, pass)) => {
                if !name.is_empty() {
                    user = Some(crate::util::percent_decode(name));
                }
                password = Some(crate::util::percent_decode(pass));
            }
            None => {
                // redis://password@host form.
                password = Some(crate::util::percent_decode(userinfo));
            }
        }
    }
    if password.is_none() {
        password = std::env::var("REDISCLI_AUTH")
            .ok()
            .filter(|v| !v.is_empty());
    }
    let (host, port) = if host_port.is_empty() {
        ("localhost".to_string(), 6379)
    } else {
        crate::optimizer::parse_host_port(host_port, 6379)?
    };
    Ok(RedisConfig {
        host,
        port,
        user,
        password,
        database,
        tls,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub enum RedisReply {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Option<String>),
    Array(Vec<RedisReply>),
}

impl RedisReply {
    /// One-line debugging rendering for the CLI.
    pub fn render(&self) -> String {
        self.render_depth(0)
    }

    fn render_depth(&self, depth: usize) -> String {
        match self {
            RedisReply::Simple(text) => text.clone(),
            RedisReply::Error(text) => format!("error: {text}"),
            RedisReply::Integer(n) => n.to_string(),
            RedisReply::Bulk(None) => "(nil)".to_string(),
            RedisReply::Bulk(Some(text)) => text.clone(),
            RedisReply::Array(items) => {
                if depth >= MAX_REPLY_DEPTH {
                    return "<nested reply truncated>".to_string();
                }
                items
                    .iter()
                    .map(|item| item.render_depth(depth + 1))
                    .collect::<Vec<_>>()
                    .join(" | ")
            }
        }
    }
}

pub struct RedisTxSandbox {
    reader: BufReader<MaybeTls>,
    recorded: Vec<Vec<String>>,
    in_multi: bool,
}

impl RedisTxSandbox {
    pub fn connect(config: &RedisConfig) -> Result<Self, String> {
        use std::net::ToSocketAddrs;
        let timeout = Duration::from_secs(15);
        let addresses: Vec<_> = (config.host.as_str(), config.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {}: {e}", config.host))?
            .collect();
        let mut last_error = String::new();
        let mut tcp = None;
        for address in addresses {
            match std::net::TcpStream::connect_timeout(&address, timeout) {
                Ok(connected) => {
                    tcp = Some(connected);
                    break;
                }
                Err(e) => last_error = e.to_string(),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            format!(
                "cannot connect to Redis at {}:{}: {last_error}",
                config.host, config.port
            )
        })?;
        let stream = if config.tls {
            crate::util::tls_upgrade(tcp, &config.host)?
        } else {
            MaybeTls::Plain(tcp)
        };
        stream.set_timeouts(Duration::from_secs(120));
        let mut sandbox = Self {
            reader: BufReader::new(stream),
            recorded: Vec::new(),
            in_multi: false,
        };
        if let Some(password) = &config.password {
            let reply = match &config.user {
                Some(user) => sandbox.raw_command(&["AUTH", user, password])?,
                None => sandbox.raw_command(&["AUTH", password])?,
            };
            expect_ok(reply, "AUTH")?;
        }
        if config.database != 0 {
            let db = config.database.to_string();
            expect_ok(sandbox.raw_command(&["SELECT", &db])?, "SELECT")?;
        }
        sandbox.begin()?;
        Ok(sandbox)
    }

    fn begin(&mut self) -> Result<(), String> {
        if self.in_multi {
            return Ok(());
        }
        expect_ok(self.raw_command(&["MULTI"])?, "MULTI")?;
        self.in_multi = true;
        Ok(())
    }

    fn raw_command(&mut self, args: &[&str]) -> Result<RedisReply, String> {
        let mut request = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            request.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            request.extend_from_slice(arg.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        let stream = self.reader.get_mut();
        stream
            .write_all(&request)
            .map_err(|e| format!("Redis write failed: {e}"))?;
        read_reply(&mut self.reader)
    }

    pub fn recorded(&self) -> &[Vec<String>] {
        &self.recorded
    }

    /// Queue one agent command inside the sandbox `MULTI`.
    /// Returns `Ok(None)` for blocked commands (never sent),
    /// `Ok(Some(reply))` otherwise — inside MULTI that reply
    /// is `QUEUED`; the real result arrives at commit.
    pub fn execute(&mut self, args: &[String]) -> Result<Option<RedisReply>, String> {
        let Some(head) = args.first() else {
            return Ok(None);
        };
        if is_blocked_command(head)
            || args.len() > MAX_COMMAND_ARGS
            || args.iter().map(String::len).sum::<usize>() > MAX_COMMAND_BYTES
            || self.recorded.len() >= MAX_RECORDED_COMMANDS
        {
            return Ok(None);
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let reply = self.raw_command(&refs)?;
        if let RedisReply::Error(message) = &reply {
            // A queue-time error (wrong arity, unknown
            // command) marks the transaction dirty server-side:
            // EXEC would abort. Surface it and do not record.
            return Err(message.clone());
        }
        self.recorded.push(args.to_vec());
        Ok(Some(reply))
    }

    /// DISCARD, then re-queue recorded commands `[0..step]`
    /// in a fresh MULTI. The abandoned future is forgotten.
    pub fn rewind_to(&mut self, step: usize) -> Result<(), String> {
        self.recorded.truncate(step);
        if self.in_multi {
            expect_ok(self.raw_command(&["DISCARD"])?, "DISCARD")?;
            self.in_multi = false;
        }
        self.begin()?;
        let replay = self.recorded.clone();
        for args in &replay {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let reply = self.raw_command(&refs)?;
            if let RedisReply::Error(message) = reply {
                return Err(format!("rewind replay failed: {message}"));
            }
        }
        Ok(())
    }

    /// DISCARD everything queued; a fresh MULTI opens so
    /// later agent commands stay sandboxed.
    pub fn discard(&mut self) -> Result<(), String> {
        self.recorded.clear();
        if self.in_multi {
            expect_ok(self.raw_command(&["DISCARD"])?, "DISCARD")?;
            self.in_multi = false;
        }
        self.begin()
    }

    /// EXEC: the only path that makes queued writes real.
    /// Returns the per-command replies; a fresh MULTI opens
    /// right after. `EXEC` returning nil means the
    /// transaction was aborted (queue-time error) and nothing
    /// applied — reported as an error, never as success.
    pub fn commit(&mut self) -> Result<Vec<RedisReply>, String> {
        self.recorded.clear();
        if !self.in_multi {
            self.begin()?;
            return Ok(Vec::new());
        }
        let reply = self.raw_command(&["EXEC"])?;
        self.in_multi = false;
        let replies = match reply {
            RedisReply::Array(items) => items,
            RedisReply::Bulk(None) => {
                self.begin()?;
                return Err(
                    "EXEC aborted: a queued command had an error, nothing was applied".to_string(),
                );
            }
            RedisReply::Error(message) => {
                self.begin()?;
                return Err(message);
            }
            other => vec![other],
        };
        self.begin()?;
        Ok(replies)
    }
}

impl Drop for RedisTxSandbox {
    fn drop(&mut self) {
        if self.in_multi {
            let _ = self.raw_command(&["DISCARD"]);
        }
        let _ = self.raw_command(&["QUIT"]);
    }
}

fn expect_ok(reply: RedisReply, what: &str) -> Result<(), String> {
    match reply {
        RedisReply::Simple(_) => Ok(()),
        RedisReply::Error(message) => Err(format!("Redis {what} failed: {message}")),
        other => Err(format!("Redis {what}: unexpected reply {}", other.render())),
    }
}

/// Read one RESP reply. Bulk strings are rendered lossy
/// UTF-8 (debugging view); depth, item count, line length and
/// total bytes are capped across the whole nested reply so a
/// hostile or broken server cannot OOM or stack-overflow the
/// sandbox. Aggregate counts use checked arithmetic: a map
/// header of `%9223372036854775807` must error, not overflow.
pub fn read_reply(reader: &mut impl BufRead) -> Result<RedisReply, String> {
    let mut budget = ReplyBudget { items: 0, bytes: 0 };
    read_reply_inner(reader, 0, &mut budget)
}

struct ReplyBudget {
    items: usize,
    bytes: usize,
}

impl ReplyBudget {
    fn charge(&mut self, items: usize, bytes: usize) -> Result<(), String> {
        self.items = self
            .items
            .checked_add(items)
            .filter(|total| *total <= MAX_TOTAL_ITEMS)
            .ok_or("Redis reply has too many items")?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|total| *total <= MAX_TOTAL_REPLY_BYTES)
            .ok_or("Redis reply too large")?;
        Ok(())
    }
}

fn read_reply_line(reader: &mut impl BufRead) -> Result<String, String> {
    let mut line = String::new();
    let read = reader
        .by_ref()
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_line(&mut line)
        .map_err(|e| format!("Redis read failed: {e}"))?;
    if read == 0 {
        return Err("Redis closed the connection".into());
    }
    // A line that filled the cap without a newline is overlong;
    // parsing the truncated prefix would desynchronize framing.
    if line.len() > MAX_LINE_BYTES && !line.ends_with('\n') {
        return Err("Redis reply line too long".into());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn read_bulk_body(reader: &mut impl BufRead, length: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; length + 2];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("Redis read failed: {e}"))?;
    if &buf[length..] != b"\r\n" {
        return Err("malformed Redis bulk string terminator".into());
    }
    buf.truncate(length);
    Ok(buf)
}

/// Parse a RESP length: `-1` is null, other negatives and
/// values over the cap are errors.
fn parse_length(rest: &str, cap: usize, what: &str) -> Result<Option<usize>, String> {
    let value: i64 = rest
        .parse()
        .map_err(|_| format!("malformed Redis {what} length"))?;
    if value == -1 {
        return Ok(None);
    }
    if value < 0 || value as u64 > cap as u64 {
        return Err(format!("Redis {what} reply too large"));
    }
    Ok(Some(value as usize))
}

fn read_reply_inner(
    reader: &mut impl BufRead,
    depth: usize,
    budget: &mut ReplyBudget,
) -> Result<RedisReply, String> {
    if depth > MAX_REPLY_DEPTH {
        return Err("Redis reply nested too deeply".into());
    }
    budget.charge(1, 0)?;
    let line = read_reply_line(reader)?;
    budget.charge(0, line.len())?;
    let (kind, rest) = line
        .split_at_checked(1)
        .ok_or_else(|| "empty Redis reply".to_string())?;
    match kind {
        "+" => Ok(RedisReply::Simple(rest.to_string())),
        "-" => Ok(RedisReply::Error(rest.to_string())),
        ":" => rest
            .parse::<i64>()
            .map(RedisReply::Integer)
            .map_err(|_| "malformed Redis integer reply".to_string()),
        "$" | "=" | "!" => {
            // Bulk string, RESP3 verbatim string, blob error.
            let Some(length) = parse_length(rest, MAX_REPLY_BYTES, "bulk")? else {
                return Ok(RedisReply::Bulk(None));
            };
            budget.charge(0, length)?;
            let buf = read_bulk_body(reader, length)?;
            let text = String::from_utf8_lossy(&buf).into_owned();
            Ok(match kind {
                "!" => RedisReply::Error(text),
                "=" => RedisReply::Bulk(Some(
                    // Verbatim strings carry a 3-char format + ':'
                    // prefix ("txt:..."); strip it for display.
                    text.get(4..).unwrap_or(&text).to_string(),
                )),
                _ => RedisReply::Bulk(Some(text)),
            })
        }
        "*" => {
            let Some(count) = parse_length(rest, MAX_ARRAY_ITEMS, "array")? else {
                return Ok(RedisReply::Bulk(None));
            };
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(read_reply_inner(reader, depth + 1, budget)?);
            }
            Ok(RedisReply::Array(items))
        }
        // RESP3 types a server might still send after HELLO;
        // we never send HELLO, but parse the common ones
        // instead of desynchronizing.
        "_" => Ok(RedisReply::Bulk(None)),
        "#" => match rest {
            "t" | "f" => Ok(RedisReply::Simple(rest.to_string())),
            _ => Err("malformed Redis boolean reply".into()),
        },
        "," => {
            // Double, including RESP3 inf/-inf/nan spellings.
            if matches!(rest, "inf" | "-inf" | "nan") || rest.parse::<f64>().is_ok() {
                Ok(RedisReply::Simple(rest.to_string()))
            } else {
                Err("malformed Redis double reply".into())
            }
        }
        "(" => {
            // Big number: digits with optional sign only.
            let digits = rest.strip_prefix('-').unwrap_or(rest);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                Ok(RedisReply::Simple(rest.to_string()))
            } else {
                Err("malformed Redis big-number reply".into())
            }
        }
        "%" | "~" | ">" => {
            let Some(count) = parse_length(rest, MAX_ARRAY_ITEMS, "aggregate")? else {
                return Ok(RedisReply::Bulk(None));
            };
            let pairs = if kind == "%" {
                count
                    .checked_mul(2)
                    .filter(|total| *total <= MAX_ARRAY_ITEMS)
                    .ok_or("Redis aggregate reply too large")?
            } else {
                count
            };
            let mut items = Vec::with_capacity(pairs.min(1024));
            for _ in 0..pairs {
                items.push(read_reply_inner(reader, depth + 1, budget)?);
            }
            Ok(RedisReply::Array(items))
        }
        other => Err(format!("unknown Redis reply type {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(bytes: &[u8]) -> Result<RedisReply, String> {
        read_reply(&mut Cursor::new(bytes.to_vec()))
    }

    #[test]
    fn dangerous_commands_are_blocked() {
        for command in [
            "MODULE",
            "module",
            "HELLO",
            "COMMAND",
            "INFO",
            "CLIENT",
            "BLPOP",
            "XREAD",
            "PUBLISH",
            "UNSUBSCRIBE",
            "EVAL",
            "FLUSHALL",
            "EXEC",
            "",
            " SET",
            "SE T",
        ] {
            assert!(is_blocked_command(command), "{command:?}");
        }
        for command in ["SET", "GET", "HSET", "INCR", "ZADD"] {
            assert!(!is_blocked_command(command), "{command}");
        }
    }

    #[test]
    fn reply_depth_and_totals_are_capped() {
        // 200 nested single-item arrays: depth cap, no overflow.
        let mut deep = Vec::new();
        for _ in 0..200 {
            deep.extend_from_slice(b"*1\r\n");
        }
        deep.extend_from_slice(b":1\r\n");
        assert!(parse(&deep).is_err());
        // Aggregate count overflow must error, not wrap/panic.
        assert!(parse(b"%9223372036854775807\r\n").is_err());
        assert!(parse(b"*999999999\r\n").is_err());
        assert!(parse(b"$999999999\r\n").is_err());
        assert!(parse(b"%-2\r\n").is_err());
        // Null aggregate is a null reply, not an error.
        assert_eq!(parse(b"%-1\r\n").unwrap(), RedisReply::Bulk(None));
        // Many small items: total item cap.
        let mut many = format!("*{}\r\n", MAX_TOTAL_ITEMS + 1).into_bytes();
        for _ in 0..=MAX_TOTAL_ITEMS {
            many.extend_from_slice(b":1\r\n");
        }
        assert!(parse(&many).is_err());
    }

    #[test]
    fn reply_framing_is_strict() {
        assert_eq!(
            parse(b"$3\r\nabc\r\n").unwrap(),
            RedisReply::Bulk(Some("abc".to_string()))
        );
        // Bad bulk terminator desynchronizes: error.
        assert!(parse(b"$3\r\nabcXX").is_err());
        // Overlong simple-string line: error, not truncation.
        let mut long = vec![b'+'];
        long.extend_from_slice(&[b'x'; MAX_LINE_BYTES + 10]);
        long.extend_from_slice(b"\r\n");
        assert!(parse(&long).is_err());
        // RESP3 verbatim / blob error / big number.
        assert_eq!(
            parse(b"=9\r\ntxt:hello\r\n").unwrap(),
            RedisReply::Bulk(Some("hello".to_string()))
        );
        assert_eq!(
            parse(b"!4\r\noops\r\n").unwrap(),
            RedisReply::Error("oops".to_string())
        );
        assert!(parse(b"(12x3\r\n").is_err());
        assert!(parse(b"#x\r\n").is_err());
    }
}
