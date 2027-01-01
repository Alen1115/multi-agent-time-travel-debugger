//! Real Postgres connection layer for the transaction
//! sandbox, speaking the frontend/backend wire protocol
//! directly (simple-query flow) so MATD needs no database
//! driver dependency.
//!
//! Supported, honestly: startup, cleartext / MD5 /
//! SCRAM-SHA-256 password auth (Postgres' default), optional
//! TLS (`sslmode=prefer|require|disable`; certificates are
//! verified against the Mozilla roots plus `MATD_UPSTREAM_CA`
//! when set), simple queries with text-format rows, and the
//! sandbox semantics of [`crate::txsandbox::TxSandbox`]
//! (agent transaction control and multi-statement input are
//! blocked before they reach the server; only an explicit
//! commit makes writes permanent; drop rolls back).
//!
//! Not supported: extended/prepared protocol, COPY,
//! LISTEN/NOTIFY, binary row formats, client certificates,
//! GSS/SSPI auth. A statement error puts the Postgres
//! transaction in aborted state; rewind (`.rewind`) is the
//! way out, exactly as with psql.

use crate::txsandbox::{TxSandbox, BLOCKED_STATEMENT};
use crate::util::MaybeTls;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::time::Duration;

const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ROWS: usize = 10_000;

#[derive(Clone, Debug, PartialEq)]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
}

#[derive(Clone, Debug)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub database: String,
    pub ssl_mode: SslMode,
}

/// Parse `postgres://[user[:password]@]host[:port][/db][?sslmode=...]`.
/// Password falls back to `PGPASSWORD`, user to `PGUSER`
/// (then `postgres`), database to the user name — the same
/// defaults libpq uses, so a password never has to sit in a
/// shell argument if the owner prefers the environment.
pub fn parse_pg_url(url: &str) -> Result<PgConfig, String> {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| "not a postgres:// URL".to_string())?;
    let (before_query, query) = match rest.split_once('?') {
        Some((before, query)) => (before, query),
        None => (rest, ""),
    };
    let (authority, database) = match before_query.split_once('/') {
        Some((authority, db)) => (authority, crate::util::percent_decode(db)),
        None => (before_query, String::new()),
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (Some(userinfo), host_port),
        None => (None, authority),
    };
    let (mut user, mut password) = (String::new(), None);
    if let Some(userinfo) = userinfo {
        match userinfo.split_once(':') {
            Some((name, pass)) => {
                user = crate::util::percent_decode(name);
                password = Some(crate::util::percent_decode(pass));
            }
            None => user = crate::util::percent_decode(userinfo),
        }
    }
    if user.is_empty() {
        user = std::env::var("PGUSER").unwrap_or_else(|_| "postgres".to_string());
    }
    if password.is_none() {
        password = std::env::var("PGPASSWORD").ok().filter(|v| !v.is_empty());
    }
    let (host, port) = if host_port.is_empty() {
        ("localhost".to_string(), 5432)
    } else {
        crate::optimizer::parse_host_port(host_port, 5432)?
    };
    let mut ssl_mode = SslMode::Prefer;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some((key, value)) = pair.split_once('=') {
            match (key, value) {
                ("sslmode", "disable") => ssl_mode = SslMode::Disable,
                ("sslmode", "prefer") => ssl_mode = SslMode::Prefer,
                // verify-ca / verify-full collapse to Require
                // here: rustls always verifies chain + hostname.
                ("sslmode", "require" | "verify-ca" | "verify-full") => ssl_mode = SslMode::Require,
                ("sslmode", other) => {
                    return Err(format!("unsupported sslmode={other}"));
                }
                _ => {}
            }
        }
    }
    Ok(PgConfig {
        host,
        port,
        database: if database.is_empty() {
            user.clone()
        } else {
            database
        },
        user,
        password,
        ssl_mode,
    })
}

pub struct PgTxSandbox {
    stream: MaybeTls,
    plan: TxSandbox,
    /// Server-reported transaction status from ReadyForQuery:
    /// 'I' idle, 'T' in transaction, 'E' aborted transaction.
    tx_status: u8,
}

struct QueryOutcome {
    rows: Vec<Vec<String>>,
    command_tag: Option<String>,
    error: Option<String>,
}

impl PgTxSandbox {
    pub fn connect(config: &PgConfig) -> Result<Self, String> {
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
                "cannot connect to Postgres at {}:{}: {last_error}",
                config.host, config.port
            )
        })?;
        let _ = tcp.set_nodelay(true);
        let mut stream = MaybeTls::Plain(tcp);
        stream.set_timeouts(Duration::from_secs(120));
        if config.ssl_mode != SslMode::Disable {
            // SSLRequest: length 8, code 80877103. Server
            // answers one byte: 'S' (TLS) or 'N' (plain).
            let mut request = Vec::with_capacity(8);
            request.extend_from_slice(&8u32.to_be_bytes());
            request.extend_from_slice(&80877103u32.to_be_bytes());
            stream
                .write_all(&request)
                .map_err(|e| format!("Postgres SSLRequest failed: {e}"))?;
            let mut answer = [0u8; 1];
            stream
                .read_exact(&mut answer)
                .map_err(|e| format!("Postgres SSLRequest failed: {e}"))?;
            match answer[0] {
                b'S' => {
                    let MaybeTls::Plain(tcp) = stream else {
                        unreachable!("stream starts plain")
                    };
                    stream = crate::util::tls_upgrade(tcp, &config.host)?;
                    stream.set_timeouts(Duration::from_secs(120));
                }
                b'N' if config.ssl_mode == SslMode::Prefer => {}
                b'N' => {
                    return Err(
                        "Postgres server refused TLS but sslmode=require was set".to_string()
                    );
                }
                other => {
                    return Err(format!(
                        "unexpected Postgres SSLRequest answer: {}",
                        other as char
                    ));
                }
            }
        }
        let mut sandbox = Self {
            stream,
            plan: TxSandbox::new(),
            tx_status: b'I',
        };
        sandbox.startup(config)?;
        let plan = sandbox.plan.begin();
        sandbox.run_plan(plan)?;
        Ok(sandbox)
    }

    fn startup(&mut self, config: &PgConfig) -> Result<(), String> {
        let mut body = Vec::new();
        body.extend_from_slice(&196608u32.to_be_bytes()); // protocol 3.0
        for (key, value) in [
            ("user", config.user.as_str()),
            ("database", config.database.as_str()),
            ("client_encoding", "UTF8"),
            ("application_name", "matd"),
        ] {
            body.extend_from_slice(key.as_bytes());
            body.push(0);
            body.extend_from_slice(value.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut message = Vec::with_capacity(body.len() + 4);
        message.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        message.extend_from_slice(&body);
        self.stream
            .write_all(&message)
            .map_err(|e| format!("Postgres startup failed: {e}"))?;
        // Auth exchange until ReadyForQuery.
        let mut scram: Option<ScramState> = None;
        loop {
            let (kind, payload) = self.read_message()?;
            match kind {
                b'R' => {
                    let code = read_u32(&payload, 0)?;
                    match code {
                        0 => {} // AuthenticationOk
                        3 => {
                            let password = require_password(config)?;
                            self.send_password(password)?;
                        }
                        5 => {
                            let password = require_password(config)?;
                            let salt = payload.get(4..8).ok_or("malformed MD5 auth request")?;
                            let inner = md5_hex(format!("{password}{}", config.user).as_bytes());
                            let mut outer_input = inner.into_bytes();
                            outer_input.extend_from_slice(salt);
                            self.send_password(&format!("md5{}", md5_hex(&outer_input)))?;
                        }
                        10 => {
                            // SASL: mechanism list, NUL-separated.
                            let mechanisms = String::from_utf8_lossy(&payload[4..]).into_owned();
                            if !mechanisms.split('\0').any(|m| m == "SCRAM-SHA-256") {
                                return Err(format!(
                                    "Postgres offers no SCRAM-SHA-256 (offered: {})",
                                    mechanisms.replace('\0', " ")
                                ));
                            }
                            let state = ScramState::new();
                            let initial = format!("n,,{}", state.client_first_bare);
                            let mut body = Vec::new();
                            body.extend_from_slice(b"SCRAM-SHA-256\0");
                            body.extend_from_slice(&(initial.len() as u32).to_be_bytes());
                            body.extend_from_slice(initial.as_bytes());
                            self.send_message(b'p', &body)?;
                            scram = Some(state);
                        }
                        11 => {
                            // SASLContinue: server-first message.
                            let state = scram
                                .as_mut()
                                .ok_or("SCRAM continue without initial response")?;
                            let password = require_password(config)?;
                            let server_first = String::from_utf8_lossy(&payload[4..]).into_owned();
                            let client_final = state.client_final(password, &server_first)?;
                            self.send_message(b'p', client_final.as_bytes())?;
                        }
                        12 => {
                            // SASLFinal: verify server signature.
                            let state = scram
                                .as_ref()
                                .ok_or("SCRAM final without initial response")?;
                            let server_final = String::from_utf8_lossy(&payload[4..]).into_owned();
                            state.verify_server_final(&server_final)?;
                        }
                        other => {
                            return Err(format!(
                                "unsupported Postgres auth method {other} \
                                 (cleartext, MD5 and SCRAM-SHA-256 are supported)"
                            ));
                        }
                    }
                }
                b'E' => return Err(format!("Postgres: {}", parse_error(&payload))),
                b'Z' => {
                    self.tx_status = payload.first().copied().unwrap_or(b'I');
                    return Ok(());
                }
                b'S' | b'K' | b'N' => {} // ParameterStatus / BackendKeyData / Notice
                _ => {}
            }
        }
    }

    fn send_password(&mut self, password: &str) -> Result<(), String> {
        let mut body = password.as_bytes().to_vec();
        body.push(0);
        self.send_message(b'p', &body)
    }

    fn send_message(&mut self, kind: u8, body: &[u8]) -> Result<(), String> {
        let mut message = Vec::with_capacity(body.len() + 5);
        message.push(kind);
        message.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        message.extend_from_slice(body);
        self.stream
            .write_all(&message)
            .map_err(|e| format!("Postgres write failed: {e}"))
    }

    fn read_message(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut header = [0u8; 5];
        self.stream
            .read_exact(&mut header)
            .map_err(|e| format!("Postgres read failed: {e}"))?;
        let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if !(4..=MAX_MESSAGE_BYTES).contains(&length) {
            return Err(format!("Postgres message length {length} out of bounds"));
        }
        let mut payload = vec![0u8; length - 4];
        self.stream
            .read_exact(&mut payload)
            .map_err(|e| format!("Postgres read failed: {e}"))?;
        Ok((header[0], payload))
    }

    /// One simple query; collects rows/tag/error until
    /// ReadyForQuery. The server is always left synchronized,
    /// even on error (the transaction may be aborted — check
    /// `tx_status`).
    fn simple_query(&mut self, sql: &str) -> Result<QueryOutcome, String> {
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        self.send_message(b'Q', &body)?;
        let mut outcome = QueryOutcome {
            rows: Vec::new(),
            command_tag: None,
            error: None,
        };
        loop {
            let (kind, payload) = self.read_message()?;
            match kind {
                b'D' => {
                    if outcome.rows.len() < MAX_ROWS {
                        outcome.rows.push(parse_data_row(&payload)?);
                    }
                }
                b'C' => {
                    outcome.command_tag = Some(
                        String::from_utf8_lossy(&payload)
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                }
                b'E' => outcome.error = Some(parse_error(&payload)),
                b'Z' => {
                    self.tx_status = payload.first().copied().unwrap_or(b'I');
                    return Ok(outcome);
                }
                b'G' | b'H' => {
                    // CopyIn/CopyOut: refuse and resync. The
                    // simple-query flow cannot carry COPY data
                    // safely inside the sandbox recording.
                    let _ = self.send_message(b'f', b"COPY not supported in matd db-sandbox\0");
                    outcome.error = Some("COPY is not supported in matd db-sandbox".to_string());
                }
                _ => {} // RowDescription, Notice, ParameterStatus, EmptyQueryResponse...
            }
        }
    }

    fn run_plan(&mut self, statements: Vec<String>) -> Result<(), String> {
        for statement in statements {
            let outcome = self.simple_query(&statement)?;
            if let Some(error) = outcome.error {
                return Err(format!("{statement}: {error}"));
            }
        }
        Ok(())
    }

    pub fn recorded(&self) -> &[String] {
        self.plan.recorded()
    }

    pub fn tx_aborted(&self) -> bool {
        self.tx_status == b'E'
    }

    /// Execute one agent statement inside the sandbox.
    /// Blocked input never reaches the server (`Ok(None)`).
    /// A failed write is un-recorded so rewind never replays
    /// it; the transaction is then aborted server-side until
    /// `.rewind`.
    pub fn execute(&mut self, sql: &str) -> Result<Option<usize>, String> {
        let before = self.plan.recorded().len();
        let forward = self.plan.record_write(sql);
        if forward == BLOCKED_STATEMENT {
            return Ok(None);
        }
        let outcome = self.simple_query(&forward)?;
        if let Some(error) = outcome.error {
            self.plan.truncate_recorded(before);
            return Err(error);
        }
        Ok(Some(rows_affected(outcome.command_tag.as_deref())))
    }

    /// Read query inside the sandbox transaction (sees
    /// uncommitted agent writes). Text-format cells, `NULL`
    /// for nulls — a debugging view, not a typed data API.
    pub fn query(&mut self, sql: &str) -> Result<Vec<Vec<String>>, String> {
        let before = self.plan.recorded().len();
        let forward = self.plan.record_write(sql);
        if forward == BLOCKED_STATEMENT {
            return Err("blocked statement (transaction control or multi-statement)".into());
        }
        let outcome = self.simple_query(&forward)?;
        if let Some(error) = outcome.error {
            self.plan.truncate_recorded(before);
            return Err(error);
        }
        Ok(outcome.rows)
    }

    pub fn rewind_to(&mut self, step: usize) -> Result<(), String> {
        let plan = self.plan.rewind_to(step);
        self.run_plan(plan)
    }

    /// Roll back, then immediately open a fresh sandbox
    /// transaction so later agent writes stay uncommitted.
    pub fn discard(&mut self) -> Result<(), String> {
        let mut plan = self.plan.discard();
        plan.extend(self.plan.begin());
        self.run_plan(plan)
    }

    /// The only path that makes agent writes permanent; a
    /// fresh sandbox transaction opens right after.
    pub fn commit(&mut self) -> Result<(), String> {
        let mut plan = self.plan.commit();
        plan.extend(self.plan.begin());
        self.run_plan(plan)
    }
}

impl Drop for PgTxSandbox {
    fn drop(&mut self) {
        // Best effort: roll back and say goodbye. If the
        // connection is already dead the server rolls back on
        // disconnect anyway.
        let mut body = b"ROLLBACK".to_vec();
        body.push(0);
        let _ = self.send_message(b'Q', &body);
        let _ = self.send_message(b'X', &[]);
    }
}

fn require_password(config: &PgConfig) -> Result<&str, String> {
    config.password.as_deref().ok_or_else(|| {
        "Postgres asks for a password: put it in the URL or set PGPASSWORD".to_string()
    })
}

fn read_u32(payload: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = payload
        .get(offset..offset + 4)
        .ok_or("malformed Postgres message")?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_error(payload: &[u8]) -> String {
    // Field-coded: 'S' severity, 'C' SQLSTATE, 'M' message...
    let mut severity = String::new();
    let mut code = String::new();
    let mut message = String::new();
    let mut rest = payload;
    while rest.len() > 1 && rest[0] != 0 {
        let field = rest[0];
        let Some(end) = rest[1..].iter().position(|&b| b == 0) else {
            break;
        };
        let value = String::from_utf8_lossy(&rest[1..1 + end]).into_owned();
        match field {
            b'S' | b'V' => severity = value,
            b'C' => code = value,
            b'M' => message = value,
            _ => {}
        }
        rest = &rest[1 + end + 1..];
    }
    if message.is_empty() {
        "unknown Postgres error".to_string()
    } else if code.is_empty() {
        format!("{severity}: {message}")
    } else {
        format!("{severity} {code}: {message}")
    }
}

fn parse_data_row(payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.len() < 2 {
        return Err("malformed DataRow".into());
    }
    let columns = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut offset = 2;
    let mut cells = Vec::with_capacity(columns);
    for _ in 0..columns {
        let length = read_u32(payload, offset)? as i32;
        offset += 4;
        if length < 0 {
            cells.push("NULL".to_string());
        } else {
            let end = offset + length as usize;
            let bytes = payload.get(offset..end).ok_or("malformed DataRow cell")?;
            cells.push(String::from_utf8_lossy(bytes).into_owned());
            offset = end;
        }
    }
    Ok(cells)
}

/// Rows affected from a CommandComplete tag: `INSERT 0 3`,
/// `UPDATE 2`, `DELETE 1`, `SELECT 5`, `CREATE TABLE`.
fn rows_affected(tag: Option<&str>) -> usize {
    tag.and_then(|tag| tag.rsplit(' ').next())
        .and_then(|last| last.parse().ok())
        .unwrap_or(0)
}

// --- SCRAM-SHA-256 (RFC 5802 / 7677) ---

struct ScramState {
    client_first_bare: String,
    expected_server_signature: Option<String>,
}

impl ScramState {
    fn new() -> Self {
        // 18 random bytes, base64 — same entropy source as
        // the local-server tokens.
        let token = crate::token::generate_token();
        let bytes: Vec<u8> = (0..18)
            .map(|i| {
                u8::from_str_radix(token.get(i * 2..i * 2 + 2).unwrap_or("00"), 16).unwrap_or(0)
            })
            .collect();
        let nonce = crate::util::base64_encode(&bytes);
        Self {
            // Postgres ignores the SASL username (the startup
            // message already carried it), so `n=` stays empty.
            client_first_bare: format!("n=,r={nonce}"),
            expected_server_signature: None,
        }
    }

    fn client_final(&mut self, password: &str, server_first: &str) -> Result<String, String> {
        let mut server_nonce = None;
        let mut salt = None;
        let mut iterations = None;
        for part in server_first.split(',') {
            match part.split_once('=') {
                Some(("r", value)) => server_nonce = Some(value.to_string()),
                Some(("s", value)) => salt = Some(value.to_string()),
                Some(("i", value)) => iterations = value.parse::<u32>().ok(),
                _ => {}
            }
        }
        let server_nonce = server_nonce.ok_or("SCRAM server-first missing nonce")?;
        let client_nonce = self
            .client_first_bare
            .rsplit("r=")
            .next()
            .unwrap_or_default();
        if !server_nonce.starts_with(client_nonce) || server_nonce.len() <= client_nonce.len() {
            return Err("SCRAM server nonce does not extend client nonce".into());
        }
        let salt = crate::util::base64_decode(&salt.ok_or("SCRAM server-first missing salt")?)?;
        let iterations = iterations.ok_or("SCRAM server-first missing iteration count")?;
        if iterations == 0 || iterations > 1_000_000 {
            return Err(format!("SCRAM iteration count {iterations} out of bounds"));
        }
        let client_final_without_proof = format!("c=biws,r={server_nonce}");
        let (proof, server_signature) = scram_proof(
            password,
            &salt,
            iterations,
            &self.client_first_bare,
            server_first,
            &client_final_without_proof,
        );
        self.expected_server_signature = Some(server_signature);
        Ok(format!("{client_final_without_proof},p={proof}"))
    }

    fn verify_server_final(&self, server_final: &str) -> Result<(), String> {
        for part in server_final.split(',') {
            match part.split_once('=') {
                Some(("v", verifier)) => {
                    return match &self.expected_server_signature {
                        Some(expected) if crate::token::token_matches(verifier, expected) => Ok(()),
                        _ => Err("SCRAM server signature mismatch".into()),
                    };
                }
                Some(("e", error)) => {
                    return Err(format!("SCRAM authentication failed: {error}"));
                }
                _ => {}
            }
        }
        Err("SCRAM server-final missing verifier".into())
    }
}

/// Pure SCRAM computation, split out for the RFC 7677 test
/// vector. Returns (client proof, expected server signature),
/// both base64.
pub fn scram_proof(
    password: &str,
    salt: &[u8],
    iterations: u32,
    client_first_bare: &str,
    server_first: &str,
    client_final_without_proof: &str,
) -> (String, String) {
    let salted = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = Sha256::digest(client_key);
    let auth_message = format!("{client_first_bare},{server_first},{client_final_without_proof}");
    let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(client_signature.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let server_key = hmac_sha256(&salted, b"Server Key");
    let server_signature = hmac_sha256(&server_key, auth_message.as_bytes());
    (
        crate::util::base64_encode(&proof),
        crate::util::base64_encode(&server_signature),
    )
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(key_block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(key_block.map(|b| b ^ 0x5c));
    outer.update(inner_hash);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut result = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (acc, byte) in result.iter_mut().zip(u.iter()) {
            *acc ^= byte;
        }
    }
    result
}

// --- MD5 (RFC 1321), only for Postgres MD5 password auth ---

pub fn md5_hex(data: &[u8]) -> String {
    crate::util::hex_lower(&md5(data))
}

fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k = md5_k();
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(words[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// K[i] = floor(abs(sin(i+1)) * 2^32), computed instead of
/// transcribed so a typo in 64 hex constants cannot silently
/// break MD5 auth. f64 sine is exact enough at this scale
/// (verified against RFC test vectors in the test suite).
fn md5_k() -> [u32; 64] {
    let mut k = [0u32; 64];
    for (i, slot) in k.iter_mut().enumerate() {
        *slot = (((i + 1) as f64).sin().abs() * 4294967296.0) as u32;
    }
    k
}
