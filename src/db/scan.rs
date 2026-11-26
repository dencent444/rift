use super::*;

impl RiftDb {
    /// Persist one scan as a unit. Any failed insert rolls back the session and
    /// its rows, so diff baselines never include partially saved scans.
    pub fn store_scan(&self, result: &crate::recon::ScanResult, duration_ms: i64) -> Result<i64> {
        self.conn
            .execute_batch("BEGIN")
            .map_err(|e| anyhow!("BEGIN scan failed: {}", e))?;
        let saved = (|| -> Result<i64> {
            let summary = serde_json::to_string(&result.summary)?;
            let id = self.new_session(
                &result.meta.dc,
                &result.meta.domain,
                result.meta.level,
                duration_ms,
                &summary,
            )?;
            let kerb_names: Vec<String> = result
                .kerberoastable_users
                .iter()
                .map(|u| u.sam_account_name.clone())
                .collect();
            let asrep_names: Vec<String> = result
                .asrep_roastable_users
                .iter()
                .map(|u| u.sam_account_name.clone())
                .collect();
            self.store_users(id, &result.users, &kerb_names, &asrep_names)?;
            self.store_computers(id, &result.computers)?;
            for f in &result.unified_findings {
                self.store_finding_full(
                    id,
                    &f.key.category,
                    &f.key.id,
                    f.severity.as_str(),
                    &f.target,
                    &f.description,
                    f.exploit_cmd.as_deref(),
                    Some(&f.evidence),
                    f.confidence.as_str(),
                )?;
            }
            for h in &result.asrep_hashes {
                let account = h
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .trim_start_matches("$krb5asrep$23$");
                self.store_hash(id, "asrep", account, h)?;
            }
            for h in &result.tgs_hashes {
                let account = h.split('$').nth(4).unwrap_or("?");
                self.store_hash(id, "tgs", account, h)?;
            }
            self.mark_complete(id, &summary)?;
            Ok(id)
        })();
        match saved {
            Ok(id) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| anyhow!("COMMIT scan failed: {}", e))?;
                Ok(id)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}
