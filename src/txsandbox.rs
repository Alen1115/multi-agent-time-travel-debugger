//! Transaction sandbox for standalone database services
//! (local Postgres / Redis), where snapshotting the whole
//! database is the wrong tool.
//!
//! In debug mode every agent SQL write runs inside one
//! uncommitted transaction. Rewinding is `ROLLBACK`, then
//! replaying the recorded statements up to the target step.
//! The wrapper is transport-agnostic: it produces the exact
//! statement sequence to send over whatever connection the
//! developer already has, and never commits on its own.

#[derive(Clone, Debug, Default)]
pub struct TxSandbox {
    statements: Vec<String>,
    begun: bool,
}

impl TxSandbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Statements to send when the debug session starts.
    pub fn begin(&mut self) -> Vec<String> {
        self.begun = true;
        vec!["BEGIN".to_string()]
    }

    /// Record one agent write. Returns the statement to forward
    /// to the database inside the sandbox transaction. Read-only
    /// statements are forwarded but not recorded for replay.
    pub fn record_write(&mut self, sql: &str) -> String {
        let trimmed = sql.trim().trim_end_matches(';');
        if is_write(trimmed) {
            self.statements.push(trimmed.to_string());
        }
        trimmed.to_string()
    }

    pub fn recorded(&self) -> &[String] {
        &self.statements
    }

    /// Rewind to `step` recorded writes: roll everything back,
    /// begin again, replay statements `[0..step]`.
    pub fn rewind_to(&self, step: usize) -> Vec<String> {
        let mut plan = vec!["ROLLBACK".to_string(), "BEGIN".to_string()];
        plan.extend(self.statements.iter().take(step).cloned());
        plan
    }

    /// End the debug session without keeping any agent writes.
    pub fn discard(&self) -> Vec<String> {
        vec!["ROLLBACK".to_string()]
    }

    /// The only path that makes writes permanent, and only when
    /// the developer explicitly asks for it.
    pub fn commit(&self) -> Vec<String> {
        vec!["COMMIT".to_string()]
    }

    pub fn is_begun(&self) -> bool {
        self.begun
    }
}

fn is_write(sql: &str) -> bool {
    let head = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(
        head.as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "CREATE" | "DROP" | "ALTER" | "TRUNCATE" | "REPLACE"
    )
}
