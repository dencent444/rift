use super::*;

impl RiftDb {
    /// Store a generic finding with optional evidence and confidence.
    pub fn store_finding(
        &self,
        session_id: i64,
        category: &str,
        id: &str,
        severity: &str,
        target: &str,
        description: &str,
        attack_cmd: Option<&str>,
    ) -> Result<()> {
        self.store_finding_full(
            session_id,
            category,
            id,
            severity,
            target,
            description,
            attack_cmd,
            None,
            "POSSIBLE",
        )
    }

    /// Store a finding with evidence string and confidence level.
    pub fn store_finding_full(
        &self,
        session_id: i64,
        category: &str,
        id: &str,
        severity: &str,
        target: &str,
        description: &str,
        attack_cmd: Option<&str>,
        evidence: Option<&str>,
        confidence: &str,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    session_id,
                    category,
                    id,
                    severity,
                    target,
                    description,
                    attack_cmd.unwrap_or(""),
                    evidence.unwrap_or(""),
                    confidence
                ],
            )
            .map_err(|e| anyhow!("Failed to insert finding {}: {}", id, e))
            .map(|_| ())
    }

    /// Store a captured hash (AS-REP or TGS - no plaintext passwords).
    pub fn store_hash(
        &self,
        session_id: i64,
        hash_type: &str,
        account: &str,
        hash_line: &str,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO hashes VALUES (?, ?, ?, ?)",
                params![session_id, hash_type, account, hash_line],
            )
            .map_err(|e| anyhow!("Failed to insert hash for {}: {}", account, e))
            .map(|_| ())
    }
}
