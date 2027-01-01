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
