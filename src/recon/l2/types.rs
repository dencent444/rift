use serde::Serialize;

#[derive(Debug, Serialize, Default)]
pub struct L2Result {
    pub users: Vec<UserInfo>,
    pub groups: Vec<GroupInfo>,
    pub computers: Vec<ComputerInfo>,
    pub password_policy: Option<PasswordPolicy>,
    pub domain_trusts: Vec<DomainTrust>,
    pub query_errors: Vec<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct UserInfo {
    pub sam_account_name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub password_never_expires: bool,
    pub last_logon: Option<String>,
    pub member_of: Vec<String>,
    // Pre-spray intel fields
    pub bad_pwd_count: Option<u32>,
    pub last_bad_password: Option<String>,
    pub pwd_last_set: Option<String>,
    pub admin_count: bool, // adminCount=1 (previously/currently privileged)
}

#[derive(Debug, Serialize, Clone)]
pub struct GroupInfo {
    pub name: String,
    pub description: Option<String>,
    pub members: Vec<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct ComputerInfo {
    pub name: String,
    pub dns_name: Option<String>,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub last_logon: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Serialize, Clone, Default)]
pub struct PasswordPolicy {
    pub min_length: Option<u32>,
    pub complexity_enabled: bool,
    pub lockout_threshold: Option<String>,
    pub lockout_duration: Option<String>,
    /// lockoutObservationWindow: failure counter resets after this window.
    /// Spray timing must wait at least this long, NOT just lockoutDuration.
    pub lockout_observation_window: Option<String>,
    pub max_password_age: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct DomainTrust {
    pub trusted_domain: String,
    pub trust_type: String,
    pub trust_direction: String,
    pub sid_filtering: bool,
    pub forest_trust: bool,
    pub transitive: bool,
}

pub(super) const UAC_ACCOUNTDISABLE: u32 = 0x0002;
pub(super) const UAC_PASSWD_NOTREQD: u32 = 0x0020;
pub(super) const UAC_DONT_EXPIRE_PASS: u32 = 0x10000;
