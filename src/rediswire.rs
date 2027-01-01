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

const MAX_REPLY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARRAY_ITEMS: usize = 1_000_000;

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
];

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
        match self {
            RedisReply::Simple(text) => text.clone(),
            RedisReply::Error(text) => format!("error: {text}"),
            RedisReply::Integer(n) => n.to_string(),
            RedisReply::Bulk(None) => "(nil)".to_string(),
            RedisReply::Bulk(Some(text)) => text.clone(),
            RedisReply::Array(items) => items
                .iter()
                .map(|item| item.render())
                .collect::<Vec<_>>()
                .join(" | "),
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
        if BLOCKED_COMMANDS.contains(&head.to_ascii_uppercase().as_str()) {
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
/// UTF-8 (debugging view); lengths are capped so a hostile
/// or broken server cannot OOM the sandbox.
pub fn read_reply(reader: &mut impl BufRead) -> Result<RedisReply, String> {
    let mut line = String::new();
    let read = reader
        .by_ref()
        .take(64 * 1024)
        .read_line(&mut line)
        .map_err(|e| format!("Redis read failed: {e}"))?;
    if read == 0 {
        return Err("Redis closed the connection".into());
    }
    let line = line.trim_end_matches(['\r', '\n']);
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
        "$" => {
            let length: i64 = rest
                .parse()
                .map_err(|_| "malformed Redis bulk length".to_string())?;
            if length < 0 {
                return Ok(RedisReply::Bulk(None));
            }
            let length = length as usize;
            if length > MAX_REPLY_BYTES {
                return Err("Redis bulk reply too large".into());
            }
            let mut buf = vec![0u8; length + 2];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("Redis read failed: {e}"))?;
            buf.truncate(length);
            Ok(RedisReply::Bulk(Some(
                String::from_utf8_lossy(&buf).into_owned(),
            )))
        }
        "*" => {
            let count: i64 = rest
                .parse()
                .map_err(|_| "malformed Redis array length".to_string())?;
            if count < 0 {
                return Ok(RedisReply::Bulk(None));
            }
            let count = count as usize;
            if count > MAX_ARRAY_ITEMS {
                return Err("Redis array reply too large".into());
            }
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(read_reply(reader)?);
            }
            Ok(RedisReply::Array(items))
        }
        // RESP3 types a server might still send after HELLO;
        // we never send HELLO, but parse the common ones
        // instead of desynchronizing.
        "_" => Ok(RedisReply::Bulk(None)),
        "#" => Ok(RedisReply::Simple(rest.to_string())),
        "," => Ok(RedisReply::Simple(rest.to_string())),
        "%" | "~" | ">" => {
            let count: usize = rest
                .parse()
                .map_err(|_| "malformed Redis aggregate length".to_string())?;
            let pairs = if kind == "%" { count * 2 } else { count };
            if pairs > MAX_ARRAY_ITEMS {
                return Err("Redis aggregate reply too large".into());
            }
            let mut items = Vec::new();
            for _ in 0..pairs {
                items.push(read_reply(reader)?);
            }
            Ok(RedisReply::Array(items))
        }
        other => Err(format!("unknown Redis reply type {other:?}")),
    }
}
