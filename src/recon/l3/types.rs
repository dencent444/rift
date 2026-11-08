use serde::Serialize;

#[derive(Debug, Serialize, Default)]
pub struct L3Result {
    pub kerberoastable_users: Vec<SpnAccount>,
    pub asrep_roastable_users: Vec<AsRepAccount>,
    pub asrep_hashes: Vec<String>, // $krb5asrep$... for hashcat -m 18200
    pub tgs_hashes: Vec<String>,   // $krb5tgs$... for hashcat -m 13100
    pub acl_findings: Vec<AclFinding>,
    pub gpos: Vec<GpoInfo>,
    pub machine_account_quota: Option<i32>,
    pub fgpps: Vec<FgppInfo>,
    pub dangerous_rights: Vec<DangerousRight>,
    pub dns_records: Vec<DnsRecord>,
    pub sites: Vec<SiteInfo>,
    pub sid_history: Vec<SidHistoryFinding>,
    pub protected_users: Vec<String>, // sAMAccountNames in Protected Users group
    pub spooler_exposed: bool,        // DC Print Spooler RPC reachable
    pub webdav_hosts: Vec<String>,    // hosts with WebClient service (WebDAV on 80)
    pub laps_deployed: bool,          // at least one computer has LAPS ms-Mcs-AdmPwd attribute
    pub laps_readable: Vec<String>,   // computer names where current user can read LAPS password
    pub shadow_cred_accounts: Vec<String>, // accounts with msDS-KeyCredentialLink set (non-DC write = attack)
    pub dcsync_rights: Vec<AclFinding>,    // non-admin trustees with DCSync rights on domain NC
    pub unconstrained_deleg: Vec<DelegationAccount>, // non-DC accounts with unconstrained delegation
    pub constrained_deleg: Vec<DelegationAccount>, // accounts with constrained delegation (msDS-AllowedToDelegateTo)
    pub adminsdholder_backdoors: Vec<AclFinding>,  // unexpected ACEs on AdminSDHolder (persistence)
    pub gmsa_accounts: Vec<String>,                // gMSA account names in the domain
    pub gmsa_readable: Vec<GmsaPassword>, // gMSA accounts where msDS-ManagedPassword is readable
    pub cred_hunt_hits: Vec<crate::smb::cred_hunt::CredHit>, // sensitive files in SMB shares
    pub efs_coerce_possible: bool,
    /// Per-check status: "complete", "partial", "failed:<reason>", "skipped:<reason>"
    pub check_status: Vec<CheckStatus>,
}

/// Status of an individual recon check - surfaced in output and JSON for operator visibility.
#[derive(Debug, Serialize, Clone)]
pub struct CheckStatus {
    pub check: &'static str,
    pub status: CheckResult,
    pub note: String,
}

#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CheckResult {
    Complete,
    Partial,
    Failed,
    Skipped,
}

#[derive(Debug, Serialize, Clone, Default)]
pub struct GmsaPassword {
    pub sam_account_name: String,
    /// NT hash derived from the managed password blob (hex, 32 chars).
    /// Never log/serialize this - used for PTH.
    #[serde(skip_serializing)]
    pub nt_hash: String,
}

impl L3Result {
    /// Record a check completion.
    pub fn record(&mut self, check: &'static str, status: CheckResult, note: impl Into<String>) {
        self.check_status.push(CheckStatus {
            check,
            status,
            note: note.into(),
        });
    }

    pub fn ok(&mut self, check: &'static str) {
        self.check_status.push(CheckStatus {
            check,
            status: CheckResult::Complete,
            note: String::new(),
        });
    }

    pub fn failed(&mut self, check: &'static str, e: &dyn std::fmt::Display) {
        self.check_status.push(CheckStatus {
            check,
            status: CheckResult::Failed,
            note: e.to_string(),
        });
    }

    pub fn skipped(&mut self, check: &'static str, reason: &str) {
        self.check_status.push(CheckStatus {
            check,
            status: CheckResult::Skipped,
            note: reason.to_string(),
        });
    }
}

/// Account with Kerberos delegation configured.
#[derive(Debug, Serialize, Clone)]
pub struct DelegationAccount {
    pub name: String,
    pub sam_account_name: String,
    pub is_computer: bool,
    pub deleg_type: String, // "unconstrained", "constrained", "constrained-with-ptt"
    pub allowed_targets: Vec<String>, // constrained: msDS-AllowedToDelegateTo values
}

/// Account with sIDHistory set - may have inherited privileges from another domain.
#[derive(Debug, Serialize, Clone)]
pub struct SidHistoryFinding {
    pub account: String,
    pub sid_history: Vec<String>, // SID strings from sIDHistory attribute
}

#[derive(Debug, Serialize, Clone, Default)]
pub struct SiteInfo {
    pub name: String,
    pub subnets: Vec<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct DnsRecord {
    pub name: String,
    pub zone: String,
}

/// Account with at least one SPN - eligible for Kerberoasting.
#[derive(Debug, Serialize, Clone)]
pub struct SpnAccount {
    pub sam_account_name: String,
    pub spns: Vec<String>,
    pub enabled: bool,
    pub admin_count: bool, // adminCount=1 means previously in a privileged group
}

/// Account with DONT_REQUIRE_PREAUTH flag - eligible for AS-REP roasting.
#[derive(Debug, Serialize, Clone)]
pub struct AsRepAccount {
    pub sam_account_name: String,
    pub enabled: bool,
}

/// Fine-grained password policy (PSO) - alternative policies for specific accounts/groups.
#[derive(Debug, Serialize, Clone)]
pub struct FgppInfo {
    pub name: String,
    pub precedence: Option<u32>,
    pub min_length: Option<u32>,
    pub min_password_age: Option<String>,
    pub max_password_age: Option<String>,
    pub lockout_threshold: Option<u32>,
    pub applies_to: Vec<String>,
}

/// Account/group with dangerous rights that may allow privilege escalation.
/// Examples: GenericAll/GenericWrite on privileged accounts, WriteDACL on domain object.
#[derive(Debug, Serialize, Clone)]
pub struct DangerousRight {
    pub subject: String,
    pub target: String,
    pub right: String,
    pub note: String,
}

/// Notable ACL entry found during ACL scan.
#[derive(Debug, Serialize, Clone)]
pub struct AclFinding {
    pub object_dn: String,
    pub trustee: String,
    pub trustee_sid: String,
    pub right: String,
    pub note: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct GpoInfo {
    pub name: String,
    pub display_name: Option<String>,
    pub path: Option<String>,
    pub version: Option<String>,
}
