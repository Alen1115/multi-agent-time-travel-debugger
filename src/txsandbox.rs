//! Transaction sandbox for standalone database services
//! (local Postgres / SQLite), where snapshotting the whole
//! database is the wrong tool.
//!
//! In debug mode every agent SQL write runs inside one
//! uncommitted transaction. Rewinding is `ROLLBACK`, then
//! replaying the recorded statements up to the target step.
//! The wrapper is transport-agnostic: it produces the exact
//! statement sequence to send over whatever connection the
//! developer already has, and never commits on its own.
//!
//! Safety rules enforced here, because the agent's SQL is
//! untrusted input to this wrapper:
//! - Transaction-control statements from the agent (`COMMIT`,
//!   `ROLLBACK`, `BEGIN`, `END`, `SAVEPOINT`, `RELEASE`, ...)
//!   are never forwarded: one forwarded `COMMIT` would make
//!   every sandboxed write permanent and defeat the sandbox.
//! - Multi-statement strings are never forwarded: drivers that
//!   execute them would run the tail (`SELECT 1; COMMIT`)
//!   unrecorded and outside the classification below.
//! - Writes hidden behind comments or a `WITH ...` clause are
//!   still classified as writes, so rewind replay does not
//!   silently lose them.
//!
//! Blocked statements are replaced with a harmless no-op query;
//! the caller can compare input/output to detect the block.

#[derive(Clone, Debug, Default)]
pub struct TxSandbox {
    statements: Vec<String>,
    begun: bool,
}

/// Returned instead of a blocked statement. Valid in Postgres
/// and SQLite, touches nothing.
pub const BLOCKED_STATEMENT: &str = "SELECT 1 WHERE 1 = 0";

impl TxSandbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Statements to send when the debug session starts.
    /// Idempotent: a second `begin` inside the transaction
    /// would error (SQLite) or warn (Postgres), so it is a no-op.
    pub fn begin(&mut self) -> Vec<String> {
        if self.begun {
            return Vec::new();
        }
        self.begun = true;
        vec!["BEGIN".to_string()]
    }

    /// Record one agent statement. Returns the statement to
    /// forward to the database inside the sandbox transaction.
    /// Read-only statements are forwarded but not recorded for
    /// replay; transaction control and multi-statement input
    /// are replaced with [`BLOCKED_STATEMENT`].
    pub fn record_write(&mut self, sql: &str) -> String {
        let trimmed = sql.trim().trim_end_matches(';').trim_end();
        if trimmed.is_empty() || is_transaction_control(trimmed) || has_multiple_statements(trimmed)
        {
            return BLOCKED_STATEMENT.to_string();
        }
        if is_write(trimmed) {
            self.statements.push(trimmed.to_string());
        }
        trimmed.to_string()
    }

    pub fn recorded(&self) -> &[String] {
        &self.statements
    }

    /// Forget recorded writes past `len` (a statement that
    /// failed on the server must not be replayed by rewind).
    pub(crate) fn truncate_recorded(&mut self, len: usize) {
        self.statements.truncate(len);
    }

    /// Rewind to `step` recorded writes: roll everything back,
    /// begin again, replay statements `[0..step]`. The recorded
    /// list is truncated to `step`: statements from the
    /// abandoned future must not be replayed by a later rewind
    /// or kept as if they were still in effect.
    pub fn rewind_to(&mut self, step: usize) -> Vec<String> {
        self.statements.truncate(step);
        self.begun = true;
        let mut plan = vec!["ROLLBACK".to_string(), "BEGIN".to_string()];
        plan.extend(self.statements.iter().cloned());
        plan
    }

    /// End the debug session without keeping any agent writes.
    pub fn discard(&mut self) -> Vec<String> {
        self.statements.clear();
        self.begun = false;
        vec!["ROLLBACK".to_string()]
    }

    /// The only path that makes writes permanent, and only when
    /// the developer explicitly asks for it.
    pub fn commit(&mut self) -> Vec<String> {
        self.statements.clear();
        self.begun = false;
        vec!["COMMIT".to_string()]
    }

    pub fn is_begun(&self) -> bool {
        self.begun
    }
}

/// SQL with comments and string/identifier literals blanked out,
/// so keyword and semicolon scans cannot be fooled by (or
/// misfire on) literal contents. Handles `'...'` (with `''`
/// escape), `"..."`, `` `...` ``, `--` line comments, `/* */`
/// block comments (nested, as Postgres allows), and Postgres
/// dollar-quoted strings `$tag$...$tag$`.
fn scrub_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        let rest = &sql[i..];
        if rest.starts_with("--") {
            let end = rest.find('\n').unwrap_or(rest.len());
            out.push(' ');
            i += end;
        } else if rest.starts_with("/*") {
            let mut depth = 1usize;
            let mut j = 2;
            while j < rest.len() && depth > 0 {
                if rest[j..].starts_with("/*") {
                    depth += 1;
                    j += 2;
                } else if rest[j..].starts_with("*/") {
                    depth -= 1;
                    j += 2;
                } else {
                    j += rest[j..].chars().next().map_or(1, char::len_utf8);
                }
            }
            out.push(' ');
            i += j.min(rest.len());
        } else if rest.starts_with('\'') || rest.starts_with('"') || rest.starts_with('`') {
            let quote = rest.as_bytes()[0];
            let mut j = 1;
            while j < rest.len() {
                if rest.as_bytes()[j] == quote {
                    // Doubled quote is an escaped quote, not the end.
                    if rest.as_bytes().get(j + 1) == Some(&quote) {
                        j += 2;
                        continue;
                    }
                    j += 1;
                    break;
                }
                // Backslash escapes apply in some dialects (MySQL,
                // Postgres E-strings); skipping the next byte can
                // only blank more, never expose a hidden keyword.
                if rest.as_bytes()[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            out.push_str("''");
            i += j.min(rest.len());
        } else if rest.starts_with('$') {
            // Dollar-quote opener: $tag$ where tag is an
            // unquoted identifier (possibly empty).
            let tag_end = rest
                .strip_prefix('$')
                .unwrap_or(rest)
                .find('$')
                .map(|pos| pos + 1)
                .filter(|&end| {
                    rest[1..end]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                });
            match tag_end {
                Some(end) => {
                    let tag = &rest[..=end];
                    match rest[end + 1..].find(tag) {
                        Some(close) => {
                            out.push_str("''");
                            i += end + 1 + close + tag.len();
                        }
                        None => {
                            out.push_str("''");
                            i = sql.len();
                        }
                    }
                }
                None => {
                    out.push('$');
                    i += 1;
                }
            }
        } else {
            let ch_len = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[..ch_len]);
            i += ch_len;
        }
    }
    out
}

fn keywords(sql: &str) -> Vec<String> {
    scrub_sql(sql)
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_uppercase)
        .collect()
}

fn is_transaction_control(sql: &str) -> bool {
    let words = keywords(sql);
    match words.first().map(String::as_str) {
        Some(
            "COMMIT" | "ROLLBACK" | "BEGIN" | "END" | "SAVEPOINT" | "RELEASE" | "START" | "VACUUM"
            | "ATTACH" | "DETACH",
        ) => true,
        // `SET TRANSACTION ...` / `SET SESSION ...` can change
        // isolation or make the session read-write; plain SET of
        // a GUC is left alone.
        Some("SET") => matches!(
            words.get(1).map(String::as_str),
            Some("TRANSACTION" | "SESSION" | "ROLE" | "LOCAL")
        ),
        _ => false,
    }
}

/// A semicolon outside literals/comments with anything after it
/// means a second statement the classifier never saw.
fn has_multiple_statements(sql: &str) -> bool {
    let scrubbed = scrub_sql(sql);
    match scrubbed.find(';') {
        Some(pos) => !scrubbed[pos + 1..].trim().is_empty(),
        None => false,
    }
}

fn is_write(sql: &str) -> bool {
    let words = keywords(sql);
    let Some(head) = words.first().map(String::as_str) else {
        return false;
    };
    match head {
        "INSERT" | "UPDATE" | "DELETE" | "CREATE" | "DROP" | "ALTER" | "TRUNCATE" | "REPLACE"
        | "MERGE" | "GRANT" | "REVOKE" | "COPY" | "CALL" | "DO" | "REINDEX" | "CLUSTER"
        | "REFRESH" | "COMMENT" | "SECURITY" => true,
        // `WITH x AS (...) INSERT/UPDATE/DELETE ...` and
        // data-modifying CTEs: any write verb after WITH counts.
        "WITH" => words.iter().any(|w| {
            matches!(
                w.as_str(),
                "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "REPLACE"
            )
        }),
        // `SELECT ... INTO new_table` creates a table.
        "SELECT" => words.iter().any(|w| w == "INTO"),
        _ => false,
    }
}

/// Real connection layer for SQLite: owns a live
/// `rusqlite::Connection`, executes agent statements inside
/// the sandbox transaction, and rewinds by actually rolling
/// back and replaying. This is the feasible local equivalent
/// of the Postgres plan above — no driver for Postgres/Redis
/// is bundled, so those stay statement-plan only (documented
/// in the README, never claimed as a live connection).
pub struct SqliteTxSandbox {
    conn: rusqlite::Connection,
    plan: TxSandbox,
}

impl SqliteTxSandbox {
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let conn = rusqlite::Connection::open(path).map_err(|e| e.to_string())?;
        Self::from_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = rusqlite::Connection::open_in_memory().map_err(|e| e.to_string())?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: rusqlite::Connection) -> Result<Self, String> {
        let mut sandbox = Self {
            conn,
            plan: TxSandbox::new(),
        };
        let plan = sandbox.plan.begin();
        sandbox.run_plan(plan)?;
        Ok(sandbox)
    }

    fn run_plan(&mut self, statements: Vec<String>) -> Result<(), String> {
        for statement in statements {
            self.conn
                .execute_batch(&statement)
                .map_err(|e| format!("{statement}: {e}"))?;
        }
        Ok(())
    }

    pub fn recorded(&self) -> &[String] {
        self.plan.recorded()
    }

    /// Execute one agent statement inside the sandbox.
    /// Blocked input (transaction control, multi-statement)
    /// is never sent to the database and returns
    /// `Ok(None)`. Writes return rows changed; a statement
    /// that fails is un-recorded so rewind never replays it.
    pub fn execute(&mut self, sql: &str) -> Result<Option<usize>, String> {
        let before = self.plan.recorded().len();
        let forward = self.plan.record_write(sql);
        if forward == BLOCKED_STATEMENT {
            return Ok(None);
        }
        match self.conn.execute(&forward, []) {
            Ok(changed) => Ok(Some(changed)),
            Err(e) => {
                self.plan.statements.truncate(before);
                Err(e.to_string())
            }
        }
    }

    /// Run a read query inside the sandbox transaction (sees
    /// uncommitted agent writes). Values are rendered as text;
    /// this is a debugging view, not a typed data API.
    pub fn query(&mut self, sql: &str) -> Result<Vec<Vec<String>>, String> {
        let forward = self.plan.record_write(sql);
        if forward == BLOCKED_STATEMENT {
            return Err("blocked statement (transaction control or multi-statement)".to_string());
        }
        let mut stmt = self.conn.prepare(&forward).map_err(|e| e.to_string())?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let mut cells = Vec::with_capacity(columns);
            for index in 0..columns {
                let value = row.get_ref(index).map_err(|e| e.to_string())?;
                cells.push(match value {
                    rusqlite::types::ValueRef::Null => "NULL".to_string(),
                    rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                    rusqlite::types::ValueRef::Real(n) => n.to_string(),
                    rusqlite::types::ValueRef::Text(bytes) => {
                        String::from_utf8_lossy(bytes).into_owned()
                    }
                    rusqlite::types::ValueRef::Blob(bytes) => {
                        format!("<blob {} bytes>", bytes.len())
                    }
                });
            }
            out.push(cells);
            if out.len() >= 10_000 {
                break; // debugging view cap, not a data export
            }
        }
        Ok(out)
    }

    /// Actually rewind the database to `step` recorded writes.
    pub fn rewind_to(&mut self, step: usize) -> Result<(), String> {
        let plan = self.plan.rewind_to(step);
        self.run_plan(plan)
    }

    /// Roll back everything; the database is untouched. A
    /// fresh sandbox transaction opens immediately, so later
    /// agent writes stay uncommitted instead of autocommitting.
    pub fn discard(&mut self) -> Result<(), String> {
        let mut plan = self.plan.discard();
        plan.extend(self.plan.begin());
        self.run_plan(plan)
    }

    /// The only path that makes agent writes permanent. A
    /// fresh sandbox transaction opens immediately after.
    pub fn commit(&mut self) -> Result<(), String> {
        let mut plan = self.plan.commit();
        plan.extend(self.plan.begin());
        self.run_plan(plan)
    }
}

impl Drop for SqliteTxSandbox {
    fn drop(&mut self) {
        // Never leave agent writes dangling: an uncommitted
        // transaction rolls back on close anyway, but say so
        // explicitly while the connection is still usable.
        if self.plan.is_begun() {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}
