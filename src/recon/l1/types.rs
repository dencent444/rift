use serde::Serialize;

#[derive(Debug, Serialize, Clone)]
pub struct PortFinding {
    pub port: u16,
    pub service: String,
    pub open: bool,
}

#[derive(Debug, Serialize, Default, Clone)]
pub struct DomainInfo {
    pub dc_hostname: Option<String>,
    pub dns_domain: Option<String>,
    /// Detected domain name, e.g. "corp.local" - derived from defaultNamingContext.
    pub detected_domain: Option<String>,
    pub forest: Option<String>,
    pub domain_functional_level: Option<String>,
    pub forest_functional_level: Option<String>,
    pub dc_functional_level: Option<String>,
    pub schema_version: Option<String>,
    pub configuration_naming_context: Option<String>,
    pub server_name: Option<String>,
    pub ldap_service_name: Option<String>,
    pub sasl_mechanisms: Vec<String>,
    pub supported_capabilities: Vec<String>,
}
