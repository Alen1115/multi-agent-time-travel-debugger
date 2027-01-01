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
//! - Statements whose effects escape the transaction or cannot
//!   be replayed faithfully are blocked, not merely recorded:
//!   `ABORT`, `PREPARE`/`EXECUTE`, `EXPLAIN ANALYZE` (it really
//!   executes), `COPY` (file/program I/O), `ALTER SYSTEM`,
//!   `CREATE EXTENSION`, sequence `setval`/`nextval` (not
//!   transactional), dangerous server functions, and SQLite
//!   write `PRAGMA`s.
//!
//! Blocked statements are replaced with a harmless no-op query;
//! the caller can compare input/output to detect the block.

/// Lexical dialect for the scrubber. The differences matter:
/// treating a backslash, dollar quote, or nested block comment
/// the way the *other* database does can blank out a real
/// `; COMMIT` tail and smuggle it past the classifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SqlDialect {
    // The generic statement plan is the Postgres plan; the
    // SQLite connection layer selects its own dialect.
    #[default]
    Postgres,
    Sqlite,
}

/// One agent statement is a debugging input, not a bulk load:
/// cap it so recorded statements cannot grow memory without
/// bound (rewind replays every recorded byte).
pub(crate) const MAX_STATEMENT_BYTES: usize = 1024 * 1024;
const MAX_RECORDED_STATEMENTS: usize = 100_000;

#[derive(Clone, Debug, Default)]
pub struct TxSandbox {
    statements: Vec<String>,
    begun: bool,
    dialect: SqlDialect,
}

/// Returned instead of a blocked statement. Valid in Postgres
/// and SQLite, touches nothing.
pub const BLOCKED_STATEMENT: &str = "SELECT 1 WHERE 1 = 0";

impl TxSandbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_dialect(dialect: SqlDialect) -> Self {
        Self {
            dialect,
            ..Self::default()
        }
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
        // A NUL would truncate the statement at the wire/C-API
        // boundary while the classifier saw the whole string.
        if trimmed.is_empty()
            || trimmed.len() > MAX_STATEMENT_BYTES
            || trimmed.contains('\0')
            || keywords(trimmed, self.dialect).is_empty()
            || is_blocked(trimmed, self.dialect)
            || has_multiple_statements(trimmed, self.dialect)
        {
            return BLOCKED_STATEMENT.to_string();
        }
        if is_write(trimmed, self.dialect) {
            if self.statements.len() >= MAX_RECORDED_STATEMENTS {
                return BLOCKED_STATEMENT.to_string();
            }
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

/// SQL with comments and string literals blanked out, so keyword
/// and semicolon scans cannot be fooled by (or misfire on)
/// literal contents. Quoted *identifiers* keep their word
/// characters (semicolons and punctuation become spaces): a
/// quoted `"setval"(...)` call must still be recognized, while
/// an identifier like `"a;COMMIT"` must not fake a second
/// statement.
///
/// Dialect rules that are security-critical here:
/// - Backslash escapes exist only in Postgres `E'...'` strings.
///   In a standard `'...'` string (and in `"..."` identifiers)
///   a backslash is literal: `'\'; COMMIT` really ends the
///   string before the semicolon, and treating `\'` as escaped
///   would blank the `COMMIT` tail.
/// - Dollar-quoted strings exist only in Postgres, the tag must
///   be a valid unquoted identifier (not `$1$`), and a `$` glued
///   to a preceding identifier (`a$$; COMMIT; $$`) is part of
///   that identifier, not a quote opener.
/// - Block comments nest in Postgres but not in SQLite.
/// - SQLite also quotes identifiers with `[...]` and backticks.
fn scrub_sql(sql: &str, dialect: SqlDialect) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let prev_is_ident = |sql: &str, i: usize| {
        sql[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$')
    };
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
                if dialect == SqlDialect::Postgres && rest[j..].starts_with("/*") {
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
        } else if dialect == SqlDialect::Postgres
            && (rest.starts_with("E'") || rest.starts_with("e'"))
            && !prev_is_ident(sql, i)
        {
            // Postgres escape string: backslash escapes the next
            // character (including a quote), '' also escapes.
            let mut j = 2;
            while j < rest.len() {
                match rest.as_bytes()[j] {
                    b'\\' => j += 2,
                    b'\'' if rest.as_bytes().get(j + 1) == Some(&b'\'') => j += 2,
                    b'\'' => {
                        j += 1;
                        break;
                    }
                    _ => j += 1,
                }
            }
            out.push_str("''");
            i += j.min(rest.len());
        } else if rest.starts_with('\'') {
            // Standard string: '' is the only escape. A backslash
            // is an ordinary character in Postgres (standard-
            // conforming strings) and SQLite alike.
            let mut j = 1;
            while j < rest.len() {
                if rest.as_bytes()[j] == b'\'' {
                    if rest.as_bytes().get(j + 1) == Some(&b'\'') {
                        j += 2;
                        continue;
                    }
                    j += 1;
                    break;
                }
                j += 1;
            }
            out.push_str("''");
            i += j.min(rest.len());
        } else if rest.starts_with('"') || rest.starts_with('`') {
            // Quoted identifier: doubled quote escapes, backslash
            // does not. Keep word characters for classification.
            let quote = rest.as_bytes()[0];
            let mut j = 1;
            out.push(' ');
            while j < rest.len() {
                let byte = rest.as_bytes()[j];
                if byte == quote {
                    if rest.as_bytes().get(j + 1) == Some(&quote) {
                        out.push(' ');
                        j += 2;
                        continue;
                    }
                    j += 1;
                    break;
                }
                let ch_len = rest[j..].chars().next().map_or(1, char::len_utf8);
                let ch = &rest[j..j + ch_len];
                if ch.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    out.push_str(ch);
                } else {
                    out.push(' ');
                }
                j += ch_len;
            }
            out.push(' ');
            i += j.min(rest.len());
        } else if dialect == SqlDialect::Sqlite && rest.starts_with('[') {
            // SQLite bracket-quoted identifier; no escape inside.
            let end = rest.find(']').map(|pos| pos + 1).unwrap_or(rest.len());
            out.push(' ');
            let inner_end = if end > 1 && rest[..end].ends_with(']') {
                end - 1
            } else {
                end
            };
            for ch in rest[1..inner_end].chars() {
                out.push(if ch.is_alphanumeric() || ch == '_' {
                    ch
                } else {
                    ' '
                });
            }
            out.push(' ');
            i += end;
        } else if dialect == SqlDialect::Postgres && rest.starts_with('$') && !prev_is_ident(sql, i)
        {
            // Dollar-quote opener: $tag$ where tag is an unquoted
            // identifier (possibly empty, never starting with a
            // digit, so $1 stays a positional parameter).
            let tag_end = rest[1..].find('$').map(|pos| pos + 1).filter(|&end| {
                let tag = &rest[1..end];
                tag.chars()
                    .next()
                    .is_none_or(|c| c.is_alphabetic() || c == '_')
                    && tag.chars().all(|c| c.is_alphanumeric() || c == '_')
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

fn keywords(sql: &str, dialect: SqlDialect) -> Vec<String> {
    scrub_sql(sql, dialect)
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
        .map(str::to_uppercase)
        .collect()
}

/// Server functions whose effects escape the sandbox
/// transaction (sequence state is not transactional, backend
/// control and file/log access act on the whole server, session
/// advisory locks survive rollback). Matched anywhere in the
/// statement, quoted or schema-qualified included, because
/// `SELECT pg_catalog."setval"(...)` is still a setval call.
const BLOCKED_FUNCTIONS: &[&str] = &[
    "SETVAL",
    "NEXTVAL",
    "PG_TERMINATE_BACKEND",
    "PG_CANCEL_BACKEND",
    "PG_RELOAD_CONF",
    "PG_ROTATE_LOGFILE",
    "PG_SWITCH_WAL",
    "PG_CREATE_RESTORE_POINT",
    "PG_ADVISORY_LOCK",
    "PG_TRY_ADVISORY_LOCK",
    "PG_ADVISORY_UNLOCK",
    "PG_ADVISORY_UNLOCK_ALL",
    "LO_EXPORT",
    "LO_IMPORT",
    "DBLINK",
    "DBLINK_EXEC",
    "DBLINK_CONNECT",
];

/// SQLite PRAGMAs that only read. Anything else (assignment
/// form, journal_mode(WAL), wal_checkpoint, optimize, ...)
/// changes database/connection state outside the transaction
/// or performs maintenance, so it is blocked. The `*_info` /
/// `*_list` forms take a name argument; the rest are read only
/// with no argument at all (the same name with an argument or
/// `=` assignment is a setter).
const PRAGMA_WITH_ARG: &[&str] = &[
    "TABLE_INFO",
    "TABLE_XINFO",
    "INDEX_LIST",
    "INDEX_INFO",
    "INDEX_XINFO",
    "FOREIGN_KEY_LIST",
    "FOREIGN_KEY_CHECK",
    "INTEGRITY_CHECK",
    "QUICK_CHECK",
];
const PRAGMA_NO_ARG: &[&str] = &[
    "DATABASE_LIST",
    "FUNCTION_LIST",
    "MODULE_LIST",
    "PRAGMA_LIST",
    "COMPILE_OPTIONS",
    "COLLATION_LIST",
    "JOURNAL_MODE",
    "ENCODING",
    "USER_VERSION",
    "APPLICATION_ID",
    "SCHEMA_VERSION",
    "FOREIGN_KEYS",
    "SYNCHRONOUS",
    "PAGE_SIZE",
    "PAGE_COUNT",
    "FREELIST_COUNT",
    "AUTO_VACUUM",
    "DATA_VERSION",
    "CACHE_SIZE",
    "TEMP_STORE",
    "MMAP_SIZE",
    "JOURNAL_SIZE_LIMIT",
    "MAX_PAGE_COUNT",
    "BUSY_TIMEOUT",
    "WAL_AUTOCHECKPOINT",
    "RECURSIVE_TRIGGERS",
    "DEFER_FOREIGN_KEYS",
    "IGNORE_CHECK_CONSTRAINTS",
    "QUERY_ONLY",
    "TRUSTED_SCHEMA",
    "AUTOMATIC_INDEX",
    "READ_UNCOMMITTED",
    "THREADS",
    "ANALYSIS_LIMIT",
];

fn pragma_name_is_read_only(name: &str) -> bool {
    PRAGMA_WITH_ARG.contains(&name) || PRAGMA_NO_ARG.contains(&name)
}

fn pragma_is_read_only(sql: &str, words: &[String], dialect: SqlDialect) -> bool {
    let scrubbed = scrub_sql(sql, dialect);
    if scrubbed.contains('=') {
        return false;
    }
    // Schema-qualified form: PRAGMA main.table_info(t).
    let name = match (
        words.get(1).map(String::as_str),
        words.get(2).map(String::as_str),
    ) {
        (Some(_), Some(qualified)) if pragma_name_is_read_only(qualified) => qualified,
        (Some(name), _) => name,
        _ => return false,
    };
    if PRAGMA_WITH_ARG.contains(&name) {
        true
    } else if PRAGMA_NO_ARG.contains(&name) {
        // `PRAGMA journal_mode(WAL)` sets the mode without '='.
        !scrubbed.contains('(')
    } else {
        false
    }
}

fn is_blocked(sql: &str, dialect: SqlDialect) -> bool {
    let words = keywords(sql, dialect);
    let Some(head) = words.first().map(String::as_str) else {
        return true;
    };
    let second = words.get(1).map(String::as_str);
    // Dangerous functions can hide inside any statement shape.
    if words
        .iter()
        .any(|w| BLOCKED_FUNCTIONS.contains(&w.as_str()))
    {
        return true;
    }
    match head {
        // Transaction control, including the ABORT alias and
        // two-phase commit (PREPARE TRANSACTION / COMMIT
        // PREPARED / ROLLBACK PREPARED). One forwarded COMMIT
        // would make every sandboxed write permanent.
        "COMMIT" | "ROLLBACK" | "ABORT" | "BEGIN" | "END" | "SAVEPOINT" | "RELEASE" | "START"
        | "VACUUM" | "ATTACH" | "DETACH" => true,
        // Prepared statements: PREPARE ... AS <write> plus a
        // later EXECUTE would run a write the recording never
        // classified, and the prepared statement's lifetime does
        // not match rewind replay. Block the whole family.
        "PREPARE" | "EXECUTE" | "DEALLOCATE" => true,
        // COPY moves data to/from files or a shell program
        // (COPY ... TO PROGRAM '...') and needs copy protocol
        // framing the sandbox does not carry. Block all COPY.
        "COPY" => true,
        // EXPLAIN ANALYZE really executes the explained
        // statement, writes included. Plain EXPLAIN does not.
        "EXPLAIN" => words.iter().any(|w| w == "ANALYZE"),
        // Plain ANALYZE writes planner statistics outside the
        // recorded write set.
        "ANALYZE" => true,
        // Server/session state that escapes rollback or replay.
        "LISTEN" | "UNLISTEN" | "NOTIFY" | "DISCARD" | "CHECKPOINT" | "DECLARE" | "CLOSE" => true,
        "ALTER" => {
            // ALTER SYSTEM rewrites server configuration on disk;
            // ALTER SEQUENCE ... RESTART moves non-transactional
            // sequence state.
            second == Some("SYSTEM")
                || (second == Some("SEQUENCE") && words.iter().any(|w| w == "RESTART"))
        }
        "CREATE" | "DROP" => {
            // Extensions can run arbitrary install code and
            // databases/tablespaces live outside the transaction;
            // CONCURRENTLY forms refuse to run inside one and
            // commit piecemeal.
            matches!(second, Some("EXTENSION" | "DATABASE" | "TABLESPACE"))
                || words.iter().any(|w| w == "CONCURRENTLY")
        }
        "REINDEX" | "REFRESH" => words.iter().any(|w| w == "CONCURRENTLY"),
        // `SET TRANSACTION`/`SET SESSION`/`SET ROLE`/`SET LOCAL`
        // change isolation or identity; plain SET of a GUC is
        // recorded as a write instead (see is_write).
        "SET" => matches!(second, Some("TRANSACTION" | "SESSION" | "ROLE" | "LOCAL")),
        "PRAGMA" => !pragma_is_read_only(sql, &words, dialect),
        _ => false,
    }
}

/// A semicolon outside literals/comments with anything after it
/// means a second statement the classifier never saw.
fn has_multiple_statements(sql: &str, dialect: SqlDialect) -> bool {
    let scrubbed = scrub_sql(sql, dialect);
    match scrubbed.find(';') {
        Some(pos) => !scrubbed[pos + 1..].trim().is_empty(),
        None => false,
    }
}

fn is_write(sql: &str, dialect: SqlDialect) -> bool {
    let words = keywords(sql, dialect);
    let Some(head) = words.first().map(String::as_str) else {
        return false;
    };
    match head {
        "INSERT" | "UPDATE" | "DELETE" | "CREATE" | "DROP" | "ALTER" | "TRUNCATE" | "REPLACE"
        | "MERGE" | "GRANT" | "REVOKE" | "CALL" | "DO" | "REINDEX" | "CLUSTER" | "REFRESH"
        | "COMMENT" | "SECURITY" | "LOCK" | "SET" | "RESET" => true,
        // `WITH x AS (...) INSERT/UPDATE/DELETE ...`,
        // data-modifying CTEs, and `WITH ... SELECT ... INTO`
        // (creates a table): any write verb after WITH counts.
        "WITH" => words.iter().any(|w| {
            matches!(
                w.as_str(),
                "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "REPLACE" | "INTO"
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
            plan: TxSandbox::with_dialect(SqlDialect::Sqlite),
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
        let before = self.plan.recorded().len();
        let forward = self.plan.record_write(sql);
        if forward == BLOCKED_STATEMENT {
            return Err("blocked statement (transaction control, multi-statement, \
                        or an effect that escapes the sandbox)"
                .to_string());
        }
        // A statement that fails must not stay recorded for
        // rewind replay (same rule as execute()).
        let result = self.query_forward(&forward);
        if result.is_err() {
            self.plan.statements.truncate(before);
        }
        result
    }

    fn query_forward(&mut self, forward: &str) -> Result<Vec<Vec<String>>, String> {
        const MAX_ROWS: usize = 10_000;
        const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
        const MAX_CELL_BYTES: usize = 1024 * 1024;
        let mut stmt = self.conn.prepare(forward).map_err(|e| e.to_string())?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out: Vec<Vec<String>> = Vec::new();
        let mut total_bytes = 0usize;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let mut cells = Vec::with_capacity(columns.min(1024));
            for index in 0..columns {
                let value = row.get_ref(index).map_err(|e| e.to_string())?;
                let cell = match value {
                    rusqlite::types::ValueRef::Null => "NULL".to_string(),
                    rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                    rusqlite::types::ValueRef::Real(n) => n.to_string(),
                    rusqlite::types::ValueRef::Text(bytes) => {
                        if bytes.len() > MAX_CELL_BYTES {
                            format!(
                                "{}<truncated: {} bytes total>",
                                String::from_utf8_lossy(&bytes[..MAX_CELL_BYTES]),
                                bytes.len()
                            )
                        } else {
                            String::from_utf8_lossy(bytes).into_owned()
                        }
                    }
                    rusqlite::types::ValueRef::Blob(bytes) => {
                        format!("<blob {} bytes>", bytes.len())
                    }
                };
                total_bytes = total_bytes.saturating_add(cell.len());
                cells.push(cell);
            }
            out.push(cells);
            // Debugging view caps, not a data export: row count
            // and retained bytes both bound memory.
            if out.len() >= MAX_ROWS || total_bytes >= MAX_TOTAL_BYTES {
                break;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(sql: &str) {
        let mut sandbox = TxSandbox::new();
        assert_eq!(sandbox.record_write(sql), BLOCKED_STATEMENT, "{sql}");
        assert!(sandbox.recorded().is_empty(), "{sql}");
    }

    #[test]
    fn escapes_and_effects_that_escape_the_transaction_are_blocked() {
        for sql in [
            "ABORT",
            "abort transaction",
            "PREPARE TRANSACTION 'x'",
            "COMMIT PREPARED 'x'",
            "ROLLBACK PREPARED 'x'",
            "PREPARE p AS INSERT INTO t VALUES (1)",
            "EXECUTE p",
            "DEALLOCATE p",
            "EXPLAIN ANALYZE INSERT INTO t VALUES (1)",
            "EXPLAIN (ANALYZE, COSTS OFF) DELETE FROM t",
            "SELECT setval('seq', 100)",
            "SELECT pg_catalog.\"setval\"('seq', 100)",
            "SELECT nextval('seq')",
            "WITH x AS (SELECT setval('s', 1)) SELECT * FROM x",
            "COPY t TO PROGRAM 'cat > /tmp/x'",
            "COPY t FROM PROGRAM 'cat /etc/passwd'",
            "COPY t TO '/tmp/x.csv'",
            "ALTER SYSTEM SET shared_buffers = '1GB'",
            "CREATE EXTENSION dblink",
            "DROP EXTENSION hstore",
            "CREATE INDEX CONCURRENTLY i ON t (n)",
            "SELECT pg_terminate_backend(123)",
            "NOTIFY chan, 'hi'",
            "ANALYZE t",
        ] {
            blocked(sql);
        }
        // Plain EXPLAIN does not execute: forwarded, not recorded.
        let mut sandbox = TxSandbox::new();
        assert_eq!(
            sandbox.record_write("EXPLAIN INSERT INTO t VALUES (1)"),
            "EXPLAIN INSERT INTO t VALUES (1)"
        );
        assert!(sandbox.recorded().is_empty());
    }

    #[test]
    fn with_into_and_select_into_are_recorded_writes() {
        let mut sandbox = TxSandbox::new();
        sandbox.record_write("WITH x AS (SELECT 1) SELECT * INTO backup FROM x");
        sandbox.record_write("SELECT * INTO backup2 FROM t");
        sandbox.record_write("SELECT * FROM t");
        assert_eq!(sandbox.recorded().len(), 2);
    }

    #[test]
    fn scrubber_backslash_only_escapes_in_e_strings() {
        // Standard string: '\' ends at the quote, so the COMMIT
        // tail is a real second statement and must be blocked.
        blocked(r"SELECT '\'; COMMIT");
        blocked(r#"SELECT "\ "; COMMIT"#);
        // E-string: \' is escaped, one statement, forwarded.
        let mut sandbox = TxSandbox::new();
        assert_eq!(
            sandbox.record_write(r"SELECT E'\'; not a commit'"),
            r"SELECT E'\'; not a commit'"
        );
        // Doubled quote inside a standard string stays inside.
        assert_eq!(
            sandbox.record_write(r"SELECT 'a\''; still string'"),
            r"SELECT 'a\''; still string'"
        );
    }

    #[test]
    fn scrubber_dollar_quote_rules() {
        // $1 is a parameter, not a quote opener.
        let mut sandbox = TxSandbox::new();
        assert_eq!(sandbox.record_write("SELECT $1"), "SELECT $1");
        // A $ glued to an identifier is part of the identifier:
        // the COMMIT tail is real and must be blocked.
        blocked("SELECT a$$; COMMIT; SELECT $$x$$");
        blocked("SELECT x$tag$; COMMIT; SELECT $tag$y$tag$");
        // A real dollar-quoted string may contain semicolons and
        // quotes without splitting the statement.
        assert_eq!(
            sandbox.record_write("SELECT $$a; COMMIT; '$$"),
            "SELECT $$a; COMMIT; '$$"
        );
        assert_eq!(
            sandbox.record_write("SELECT $body$'; COMMIT$body$"),
            "SELECT $body$'; COMMIT$body$"
        );
    }

    #[test]
    fn sqlite_dialect_comments_brackets_and_pragma() {
        let mut sandbox = TxSandbox::with_dialect(SqlDialect::Sqlite);
        // SQLite block comments do not nest: the COMMIT after
        // the first */ is a real second statement.
        assert_eq!(
            sandbox.record_write("/* /* */ SELECT 1; COMMIT; /* */"),
            BLOCKED_STATEMENT
        );
        // Bracket-quoted identifier may contain a quote.
        assert_eq!(
            sandbox.record_write("SELECT [a'] FROM t"),
            "SELECT [a'] FROM t"
        );
        // Write PRAGMAs are blocked, read PRAGMAs forwarded.
        for sql in [
            "PRAGMA journal_mode=WAL",
            "PRAGMA journal_mode(WAL)",
            "PRAGMA foreign_keys=ON",
            "PRAGMA user_version=3",
            "PRAGMA writable_schema=ON",
            "PRAGMA wal_checkpoint(TRUNCATE)",
            "PRAGMA optimize",
            "PRAGMA shrink_memory",
        ] {
            assert_eq!(sandbox.record_write(sql), BLOCKED_STATEMENT, "{sql}");
        }
        for sql in [
            "PRAGMA table_info(t)",
            "PRAGMA integrity_check",
            "PRAGMA journal_mode",
            "PRAGMA foreign_keys",
            "PRAGMA database_list",
            "PRAGMA main.table_info(t)",
            "PRAGMA main.integrity_check",
        ] {
            assert_eq!(sandbox.record_write(sql), sql, "{sql}");
        }
        assert!(sandbox.recorded().is_empty());
    }

    #[test]
    fn comment_only_and_nul_and_oversize_are_blocked() {
        blocked("-- just a note");
        blocked("/* nothing */");
        blocked("SELECT 1\0; COMMIT");
        let big = format!("SELECT '{}'", "x".repeat(MAX_STATEMENT_BYTES));
        blocked(&big);
    }
}
