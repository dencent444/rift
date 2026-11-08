use crate::recon::l3::CheckStatus;
use serde::Serialize;

#[derive(Debug, Serialize, Default)]
pub struct L5Result {
    pub dcsync_capable: Vec<DcSyncAccount>,
    pub unconstrained_deleg: Vec<DelegationFinding>,
    pub constrained_deleg: Vec<DelegationFinding>,
    pub adminsdholder: Vec<AdminSdHolderFinding>,
    pub protected_users: Vec<String>,
    pub machine_account_quota: Option<i32>,
    pub laps_deployed: bool,
    pub shadow_credentials: Vec<ShadowCredFinding>,
    pub rbcd_backdoors: Vec<RbcdBackdoor>,
    pub check_status: Vec<CheckStatus>,
}

#[derive(Debug, Serialize, Clone, Default)]
pub struct RbcdBackdoor {
    pub target: String, // account that has msDS-AllowedToActOnBehalfOfOtherIdentity set
    pub note: String,
}

/// Account with existing msDS-KeyCredentialLink entries (Shadow Credentials already planted).
#[derive(Debug, Serialize, Clone)]
pub struct ShadowCredFinding {
    pub account: String,
    pub link_count: usize,
    pub note: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct DcSyncAccount {
    pub account: String,
    pub note: String,
}

/// Account protected by AdminSDHolder (adminCount=1, potentially misused).
#[derive(Debug, Serialize, Clone)]
pub struct AdminSdHolderFinding {
    pub account: String,
    pub account_type: String,
    pub enabled: bool,
    pub note: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct DelegationFinding {
    pub account: String,
    pub account_type: String, // "user" or "computer"
    pub targets: Vec<String>,
}

impl L5Result {
    /// Merge findings from an additional credential into this result, deduplicating by account name.
    pub fn merge_from(&mut self, other: L5Result, label: &str) {
        self.check_status
            .extend(other.check_status.into_iter().map(|mut status| {
                status.note = format!("[{label}] {}", status.note);
                status
            }));
        let seen_dcsync: std::collections::HashSet<String> = self
            .dcsync_capable
            .iter()
            .map(|d| d.account.clone())
            .collect();
        for d in other.dcsync_capable {
            if !seen_dcsync.contains(&d.account) {
                self.dcsync_capable.push(DcSyncAccount {
                    account: d.account,
                    note: format!("[{}] {}", label, d.note),
                });
            }
        }
        let seen_uc: std::collections::HashSet<String> = self
            .unconstrained_deleg
            .iter()
            .map(|d| d.account.clone())
            .collect();
        for d in other.unconstrained_deleg {
            if !seen_uc.contains(&d.account) {
                self.unconstrained_deleg.push(d);
            }
        }
        let seen_cc: std::collections::HashSet<String> = self
            .constrained_deleg
            .iter()
            .map(|d| d.account.clone())
            .collect();
        for d in other.constrained_deleg {
            if !seen_cc.contains(&d.account) {
                self.constrained_deleg.push(d);
            }
        }
        let seen_sc: std::collections::HashSet<String> = self
            .shadow_credentials
            .iter()
            .map(|d| d.account.clone())
            .collect();
        for d in other.shadow_credentials {
            if !seen_sc.contains(&d.account) {
                self.shadow_credentials.push(d);
            }
        }
    }
}
