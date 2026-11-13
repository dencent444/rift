use crate::ldap::{attr_all, attr_first, LdapClient};
use crate::output::Output;
/// AD Certificate Services enumeration.
/// Detects ESC1-ESC8 and CA misconfigurations via LDAP queries
/// against the Configuration naming context.
///
/// References:
/// - Certify / Certipy tooling by Will Schroeder / ly4k
/// - https://book.hacktricks.xyz/windows-hardening/active-directory-methodology/ad-certificates/domain-escalation
/// - https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc
use anyhow::Result;
use serde::Serialize;

mod ca;
mod esc13;
mod esc14;
mod esc4;
mod esc6;
mod esc8;
mod templates;

use esc13::check_esc13;
use esc14::check_esc14;

// msPKI-Certificate-Name-Flag bits
const CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT: u32 = 0x0000_0001;
const CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT: u32 = 0x0000_0002;

// msPKI-Enrollment-Flag bits
const CT_FLAG_PEND_ALL_REQUESTS: u32 = 0x0000_0002; // manager approval required
#[allow(dead_code)]
const CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS: u32 = 0x0000_0001;
const CT_FLAG_NO_SECURITY_EXTENSION: u32 = 0x0010_0000; // ESC9/ESC16

// EKU OIDs
const OID_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const OID_SMART_CARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";
const OID_PKINIT_CLIENT: &str = "1.3.6.1.5.2.3.4";
const OID_ANY_PURPOSE: &str = "2.5.29.37.0";
const OID_ENROLLMENT_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";
#[allow(dead_code)]
const OID_SUBCA: &str = ""; // no EKU = SubCA

// CA policy flag bits (msPKI-Private-Key-Flag / flags on CA object)
// EDITF_ATTRIBUTESUBJECTALTNAME2 bit in CA's Config flags
const EDITF_ATTRIBUTESUBJECTALTNAME2: u32 = 0x0004_0000;

#[derive(Debug, Serialize, Clone)]
pub struct AdcsResult {
    pub cas: Vec<CertAuthorityInfo>,
    pub esc1: Vec<EscFinding>,
    pub esc2: Vec<EscFinding>,
    pub esc3: Vec<EscFinding>,
    pub esc4: Vec<EscFinding>,
    pub esc6: Vec<EscFinding>,
    pub esc8: Vec<EscFinding>,
    pub esc9_esc16: Vec<EscFinding>,
    pub esc13: Vec<EscFinding>, // AMA: issuance policy linked to privileged group
    pub esc14: Vec<EscFinding>, // altSecurityIdentities explicit mapping abuse
    pub esc15: Vec<EscFinding>, // CVE-2024-49019 EKUwu: empty EKU = Any Purpose
    pub total_findings: usize,
}

#[derive(Debug, Serialize, Clone)]
pub struct CertAuthorityInfo {
    pub name: String,
    pub dns_name: Option<String>,
    pub dn: String,
    pub web_services: bool, // HTTP enrollment endpoint potentially present
    pub templates: Vec<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct EscFinding {
    pub esc: String, // "ESC1", "ESC2", etc.
    pub template: String,
    pub ca: Option<String>,
    pub severity: &'static str, // "CRITICAL" | "HIGH" | "MEDIUM"
    pub description: String,
    pub attack_cmd: Option<String>, // ready-to-use certipy command
}

pub async fn run(
    ldap: &mut LdapClient,
    domain: &str,
    dc: &str,
    out: &Output,
) -> Result<AdcsResult> {
    let mut result = AdcsResult {
        cas: vec![],
        esc1: vec![],
        esc2: vec![],
        esc3: vec![],
        esc4: vec![],
        esc6: vec![],
        esc8: vec![],
        esc9_esc16: vec![],
        esc13: vec![],
        esc14: vec![],
        esc15: vec![],
        total_findings: 0,
    };

    ca::enumerate(ldap, &mut result, out).await;
    if result.cas.is_empty() {
        out.info(
            "No Certificate Authorities found in this domain - AD CS not deployed or no access",
        );
        return Ok(result);
    }
    if !templates::check(ldap, &mut result, domain, dc, out).await {
        return Ok(result);
    }
    esc4::check(ldap, &mut result, domain, out).await;
    esc6::check(ldap, &mut result, domain, out).await;
    esc8::check(&mut result, out).await;
    // ESC13: Authentication Mechanism Assurance (AMA)
    // A template with an issuance policy whose OID is linked to a Universal group
    // via msDS-OIDToGroupLink grants group membership upon certificate enrollment.
    // If the linked group is privileged (Admins, etc.) this is a critical escalation.
    check_esc13(ldap, domain, dc, &result.cas, &mut result.esc13, out).await;

    // ESC14: altSecurityIdentities explicit mapping
    // If we have GenericWrite on a user, we can set altSecurityIdentities to
    // map our cert (e.g., via UPN or RFC822) to authenticate as that user.
    check_esc14(ldap, domain, dc, &result.cas, &mut result.esc14, out).await;

    result.total_findings = result.esc1.len()
        + result.esc2.len()
        + result.esc3.len()
        + result.esc4.len()
        + result.esc6.len()
        + result.esc8.len()
        + result.esc9_esc16.len()
        + result.esc13.len()
        + result.esc14.len()
        + result.esc15.len();

    if result.total_findings == 0 {
        out.info("AD CS: no exploitable template misconfigurations found");
    } else {
        out.critical(&format!(
            "AD CS: {} exploitable finding(s)",
            result.total_findings
        ));
    }

    Ok(result)
}
