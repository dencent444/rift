use super::*;

impl RiftDb {
    /// Store users from a scan session. `store_scan` wraps this in a transaction.
    pub fn store_users(
        &self,
        session_id: i64,
        users: &[crate::recon::l2::UserInfo],
        kerberoastable: &[String],
        asrep_roastable: &[String],
    ) -> Result<()> {
        let kerb_set: std::collections::HashSet<&str> =
            kerberoastable.iter().map(|s| s.as_str()).collect();
        let asrep_set: std::collections::HashSet<&str> =
            asrep_roastable.iter().map(|s| s.as_str()).collect();

        for u in users {
            let members_json = serde_json::to_string(&u.member_of).unwrap_or_default();
            self.conn
                .execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    params![
                        session_id,
                        u.sam_account_name,
                        u.enabled,
                        u.admin_count,
                        kerb_set.contains(u.sam_account_name.as_str()),
                        asrep_set.contains(u.sam_account_name.as_str()),
                        kerb_set.contains(u.sam_account_name.as_str()),
                        members_json,
                    ],
                )
                .map_err(|e| anyhow!("Failed to insert user '{}': {}", u.sam_account_name, e))?;
        }
        Ok(())
    }

    /// Store computers from a scan session.
    pub fn store_computers(
        &self,
        session_id: i64,
        computers: &[crate::recon::l2::ComputerInfo],
    ) -> Result<()> {
        for c in computers {
            self.conn
                .execute(
                    "INSERT INTO computers VALUES (?, ?, ?, ?, ?, ?)",
                    params![
                        session_id,
                        c.name,
                        c.os.as_deref().unwrap_or(""),
                        c.os_version.as_deref().unwrap_or(""),
                        c.enabled,
                        c.dns_name.as_deref().unwrap_or(""),
                    ],
                )
                .map_err(|e| anyhow!("Failed to insert computer '{}': {}", c.name, e))?;
        }
        Ok(())
    }
}
