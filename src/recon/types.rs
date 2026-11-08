use super::*;

#[derive(Debug, Serialize, Default)]
pub struct ScanResult {
    pub meta: ScanMeta,
    pub ports: Vec<l1::PortFinding>,
    pub domain_info: Option<l1::DomainInfo>,
    pub users: Vec<l2::UserInfo>,
    pub groups: Vec<l2::GroupInfo>,
    pub computers: Vec<l2::ComputerInfo>,
    pub password_policy: Option<l2::PasswordPolicy>,
    pub domain_trusts: Vec<l2::DomainTrust>,
    pub kerberoastable_users: Vec<l3::SpnAccount>,
    pub asrep_roastable_users: Vec<l3::AsRepAccount>,
    pub asrep_hashes: Vec<String>,
    pub tgs_hashes: Vec<String>,
    pub acl_findings: Vec<l3::AclFinding>,
    pub gpos: Vec<l3::GpoInfo>,
    pub fgpps: Vec<l3::FgppInfo>, // fine-grained password policies (CA-P1)
    pub adcs: Option<adcs::AdcsResult>,
    pub signing: Option<signing::SigningStatus>,
    pub shares: Vec<l4::ShareInfo>,
    pub sessions: Vec<l4::SessionInfo>,
    pub bloodhound_zip_path: Option<String>,
    pub l5: Option<l5::L5Result>,
    pub summary: ScanSummary,
    pub attack_suggestions: Vec<chains::AttackSuggestion>,
    pub spray_safety: Option<spray::SpraySafetyReport>,
    pub cve_findings: Vec<cve::CveFinding>,
    pub machine_account_quota: Option<i32>,
    pub dangerous_rights: Vec<l3::DangerousRight>,
    pub dns_records: Vec<l3::DnsRecord>,
    pub sites: Vec<l3::SiteInfo>,
    pub sid_history: Vec<l3::SidHistoryFinding>,
    pub protected_users: Vec<String>,
    pub spooler_exposed: bool,
    pub webdav_hosts: Vec<String>,
    pub laps_deployed: bool,
    pub laps_readable: Vec<String>,
    pub shadow_cred_accounts: Vec<String>,
    pub dcsync_rights: Vec<l3::AclFinding>,
    pub unconstrained_deleg: Vec<l3::DelegationAccount>,
    pub constrained_deleg: Vec<l3::DelegationAccount>,
    pub adminsdholder_backdoors: Vec<l3::AclFinding>,
    pub gmsa_accounts: Vec<String>,
    pub gmsa_readable: Vec<l3::GmsaPassword>,
    pub cred_hunt_hits: Vec<crate::smb::cred_hunt::CredHit>,
    pub efs_coerce_possible: bool,
    pub check_status: Vec<l3::CheckStatus>,
    /// Unified findings - canonical cross-format representation for SARIF, DB, diff.
    pub unified_findings: Vec<crate::finding::UnifiedFinding>,
}

/// Top-level summary emitted after all levels complete.
#[derive(Debug, Serialize, Default)]
pub struct ScanSummary {
    pub users_total: usize,
    pub users_enabled: usize,
    pub computers_total: usize,
    pub kerberoastable: usize,
    pub asrep_roastable: usize,
    pub adcs_critical: usize,
    pub adcs_high: usize,
    pub unconstrained_deleg: usize,
    pub constrained_deleg: usize,
    pub domain_trusts: usize,
    pub relay_possible: bool,
    pub cve_critical: usize,
    pub dangerous_groups: usize, // members in privileged built-in groups
}

#[derive(Debug, Serialize, Default)]
pub struct ScanMeta {
    pub level: u8,
    pub dc: String,
    pub domain: String,
    pub timestamp: String,
    pub accounts_used: Vec<String>,
}
