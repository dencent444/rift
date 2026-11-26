use super::*;

impl RiftDb {
    /// Begin a new scan session, marked incomplete until `mark_complete()` is called.
    pub fn new_session(
        &self,
        dc: &str,
        domain: &str,
        level: u8,
        duration_ms: i64,
        json_summary: &str,
    ) -> Result<i64> {
        let ts = Utc::now().to_rfc3339();
        self.conn.execute(
                "INSERT INTO sessions (id, ts, dc, domain, level, duration_ms, json_summary, complete, schema_ver)
                 VALUES (nextval('sessions_seq'), ?::TIMESTAMP, ?, ?, ?, ?, ?, FALSE, ?)",
                params![ts, dc, domain, level as i32, duration_ms, json_summary, SCHEMA_VERSION as i32],
            ).map_err(|e| anyhow!("Failed to insert session: {}", e))?;

        let id: i64 = self
            .conn
            .query_row("SELECT currval('sessions_seq')", [], |row| row.get(0))
            .map_err(|e| anyhow!("Failed to get session id: {}", e))?;

        Ok(id)
    }

    /// Mark a session as fully complete. Call this only after all data is stored.
    /// Sessions where this was never called (crashed / interrupted scan) remain
    /// visible with `complete = FALSE` for auditing.
    pub fn mark_complete(&self, session_id: i64, json_summary: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE sessions SET complete = TRUE, json_summary = ? WHERE id = ?",
                params![json_summary, session_id],
            )
            .map_err(|e| anyhow!("Failed to mark session {} complete: {}", session_id, e))
            .map(|_| ())
    }
}
