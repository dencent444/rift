use super::*;

impl RiftDb {
    /// Return findings from the previous session for diff comparison.
    pub fn prev_session_findings(
        &self,
        domain: &str,
        current_session_id: i64,
    ) -> Result<Vec<(String, String, String)>> {
        // Compare only against the most recent prior complete session run at the
        // SAME level, so an L3 baseline is never diffed against a later L2 scan
        // (which does not run the L3 checks) and reported as mass "RESOLVED".
        let mut stmt = self
            .conn
            .prepare(
                "SELECT f.category, f.id, f.severity
             FROM findings f
             JOIN sessions s ON s.id = f.session_id
             WHERE s.id = (
                 SELECT MAX(id) FROM sessions
                 WHERE domain = ?
                   AND complete = TRUE
                   AND level = (SELECT level FROM sessions WHERE id = ?)
                   AND id < ?
             )",
            )
            .map_err(|e| anyhow!("Query failed: {}", e))?;

        let rows = stmt
            .query_map(
                params![domain, current_session_id, current_session_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .map_err(|e| anyhow!("Query failed: {}", e))?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("Row collect failed: {}", e))
    }

    /// Print a brief comparison between current and previous session findings.
    pub fn print_diff(
        &self,
        domain: &str,
        current_session_id: i64,
        current_findings: &[(String, String)],
        out: &crate::output::Output,
    ) -> Result<()> {
        let prev = self.prev_session_findings(domain, current_session_id)?;
        if prev.is_empty() {
            return Ok(());
        }

        let prev_set: std::collections::HashSet<String> = prev
            .iter()
            .map(|(cat, id, _)| format!("{}:{}", cat, id))
            .collect();
        let curr_set: std::collections::HashSet<String> = current_findings
            .iter()
            .map(|(cat, id)| format!("{}:{}", cat, id))
            .collect();

        let new_findings: Vec<&String> = curr_set.difference(&prev_set).collect();
        let resolved: Vec<&String> = prev_set.difference(&curr_set).collect();

        if !new_findings.is_empty() || !resolved.is_empty() {
            out.section("Session Diff (vs previous scan)");
            for f in &new_findings {
                out.warn(&format!("NEW:      {}", f));
            }
            for f in &resolved {
                out.ok(&format!("RESOLVED: {}", f));
            }
            out.section_end();
        }

        Ok(())
    }
}
