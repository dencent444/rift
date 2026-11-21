use serde::Serialize;

// BloodHound CE (v5) ingest format.
// Reference: BloodHound CE documentation and SharpHound source.
// BH CE format may change between major versions.
// This targets version 5. If collection fails to import, check
// that the target BH instance accepts v5 ingest files.

#[derive(Serialize)]
pub struct BhFile<T: Serialize> {
    pub data: Vec<T>,
    pub meta: BhMeta,
}

impl<T: Serialize> BhFile<T> {
    pub fn new(obj_type: &str, data: Vec<T>) -> Self {
        let count = data.len();
        Self {
            data,
            meta: BhMeta {
                methods: 0,
                obj_type: obj_type.to_string(),
                count,
                version: 5,
            },
        }
    }
}

#[derive(Serialize)]
pub struct BhMeta {
    pub methods: u32,
    #[serde(rename = "type")]
    pub obj_type: String,
    pub count: usize,
    pub version: u32,
}

// Shared / common

#[derive(Serialize, Clone)]
pub struct BhTypedRef {
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
    #[serde(rename = "ObjectType")]
    pub obj_type: String,
}

#[derive(Serialize)]
pub struct BhCollectionResult<T: Serialize> {
    #[serde(rename = "Results")]
    pub results: Vec<T>,
    #[serde(rename = "Collected")]
    pub collected: bool,
    #[serde(rename = "FailureReason")]
    pub failure_reason: Option<String>,
}

impl<T: Serialize> BhCollectionResult<T> {
    pub fn not_collected() -> Self {
        Self {
            results: vec![],
            collected: false,
            failure_reason: None,
        }
    }
}

// Users

#[derive(Serialize)]
pub struct BhUser {
    #[serde(rename = "Properties")]
    pub props: BhUserProps,
    #[serde(rename = "PrimaryGroupSID")]
    pub primary_group_sid: Option<String>,
    #[serde(rename = "SPNTargets")]
    pub spn_targets: Vec<serde_json::Value>,
    #[serde(rename = "HasSIDHistory")]
    pub has_sid_history: Vec<serde_json::Value>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "Aces")]
    pub aces: Vec<serde_json::Value>,
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
    #[serde(rename = "AllowedToDelegate")]
    pub allowed_to_delegate: Vec<serde_json::Value>,
}

#[derive(Serialize)]
pub struct BhUserProps {
    pub domain: String,
    pub name: String, // "USER@DOMAIN"
    pub distinguishedname: String,
    pub enabled: bool,
    pub lastlogon: i64,
    pub lastlogontimestamp: i64,
    pub pwdlastset: i64,
    pub description: Option<String>,
    pub admincount: bool,
    pub dontreqpreauth: bool, // AS-REP roastable
    pub passwordnotreqd: bool,
    pub sensitive: bool,
    pub unconstraineddelegation: bool,
    pub trustedtoauth: bool, // constrained delegation w/ protocol transition
    pub hasspn: bool,
    pub serviceprincipalnames: Vec<String>,
    pub objectid: String,
}

// Groups

#[derive(Serialize)]
pub struct BhGroup {
    #[serde(rename = "Properties")]
    pub props: BhGroupProps,
    #[serde(rename = "Members")]
    pub members: Vec<BhTypedRef>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "Aces")]
    pub aces: Vec<serde_json::Value>,
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
}

#[derive(Serialize)]
pub struct BhGroupProps {
    pub domain: String,
    pub name: String,
    pub distinguishedname: String,
    pub description: Option<String>,
    pub admincount: bool,
    pub objectid: String,
}

// Computers

#[derive(Serialize)]
pub struct BhComputer {
    #[serde(rename = "Properties")]
    pub props: BhComputerProps,
    #[serde(rename = "PrimaryGroupSID")]
    pub primary_group_sid: Option<String>,
    #[serde(rename = "AllowedToDelegate")]
    pub allowed_to_delegate: Vec<serde_json::Value>,
    #[serde(rename = "Sessions")]
    pub sessions: BhCollectionResult<serde_json::Value>,
    #[serde(rename = "PrivilegedSessions")]
    pub privileged_sessions: BhCollectionResult<serde_json::Value>,
    #[serde(rename = "LocalAdmins")]
    pub local_admins: BhCollectionResult<serde_json::Value>,
    #[serde(rename = "RemoteDesktopUsers")]
    pub rdp_users: BhCollectionResult<serde_json::Value>,
    #[serde(rename = "DcomUsers")]
    pub dcom_users: BhCollectionResult<serde_json::Value>,
    #[serde(rename = "PSRemoteUsers")]
    pub ps_remote_users: BhCollectionResult<serde_json::Value>,
    #[serde(rename = "HasSIDHistory")]
    pub has_sid_history: Vec<serde_json::Value>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "Aces")]
    pub aces: Vec<serde_json::Value>,
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
    #[serde(rename = "Status")]
    pub status: Option<String>,
}

#[derive(Serialize)]
pub struct BhComputerProps {
    pub domain: String,
    pub name: String,
    pub distinguishedname: String,
    pub enabled: bool,
    pub operatingsystem: Option<String>,
    pub lastlogon: i64,
    pub lastlogontimestamp: i64,
    pub unconstraineddelegation: bool,
    pub trustedtoauth: bool,
    pub haslaps: bool,
    pub objectid: String,
}

// Domain

#[derive(Serialize, Clone)]
pub struct BhTrust {
    #[serde(rename = "TargetDomainSid")]
    pub target_domain_sid: String,
    #[serde(rename = "TargetDomainName")]
    pub target_domain_name: String,
    #[serde(rename = "IsTransitive")]
    pub is_transitive: bool,
    #[serde(rename = "SidFilteringEnabled")]
    pub sid_filtering_enabled: bool,
    #[serde(rename = "TrustDirection")]
    pub trust_direction: String,
    #[serde(rename = "TrustType")]
    pub trust_type: String,
}

#[derive(Serialize)]
pub struct BhDomain {
    #[serde(rename = "Properties")]
    pub props: BhDomainProps,
    #[serde(rename = "Trusts")]
    pub trusts: Vec<BhTrust>,
    #[serde(rename = "Links")]
    pub links: Vec<serde_json::Value>,
    #[serde(rename = "Aces")]
    pub aces: Vec<serde_json::Value>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
}

#[derive(Serialize)]
pub struct BhDomainProps {
    pub domain: String,
    pub name: String,
    pub distinguishedname: String,
    pub functionallevel: String,
    pub description: Option<String>,
    pub objectid: String,
}

// OU

#[derive(Serialize)]
pub struct BhOu {
    #[serde(rename = "Properties")]
    pub props: BhOuProps,
    #[serde(rename = "Links")]
    pub links: Vec<serde_json::Value>,
    #[serde(rename = "ChildObjects")]
    pub child_objects: Vec<BhChildRef>,
    #[serde(rename = "Aces")]
    pub aces: Vec<serde_json::Value>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
}

#[derive(Serialize)]
pub struct BhOuProps {
    pub domain: String,
    pub name: String,
    pub distinguishedname: String,
    pub description: Option<String>,
    pub objectid: String,
    pub blocksinheritance: bool,
}

#[derive(Serialize, Clone)]
pub struct BhChildRef {
    #[serde(rename = "ObjectIdentifier")]
    pub object_id: String,
    #[serde(rename = "ObjectType")]
    pub object_type: String,
}
