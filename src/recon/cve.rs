// Active Directory CVE detection module.
// Detects common high-impact CVEs via LDAP and TCP probes.
//
// Covered:
// CVE-2020-1472  ZeroLogon (Netlogon privilege escalation)
// CVE-2021-42278 / CVE-2021-42287  noPac / Sam-The-Admin
// CVE-2022-26923 certifried (AD CS machine account ESC)
// CVE-2021-1675  PrintNightmare (Print Spooler RCE)
// CVE-2019-1040  NTLM relay without MIC drop
//
// References:
// - https://msrc.microsoft.com/update-guide/vulnerability/
// - https://github.com/fortra/impacket
// - SecureAuth: https://github.com/SecureAuthCorp/impacket/tree/master/examples

use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::time::Duration;
use tokio::net::TcpStream;

use crate::ldap::{attr_first, LdapClient};
use crate::output::Output;

mod applicability;
mod certifried;
mod cve_2025_21293;
mod cve_2025_21376;
mod cve_2025_26663;
mod cve_2025_53779;
mod cve_2025_54918;
mod esc15;
mod ldapnightmare;
mod loopy_ticket;
mod petitpotam;
mod printnightmare;
mod sam_the_admin;
mod types;
mod zerologon;

use applicability::{classify_dc_os, DcOs};
use certifried::check_certifried;
use cve_2025_21293::check_cve_2025_21293;
use cve_2025_21376::check_cve_2025_21376;
use cve_2025_26663::check_cve_2025_26663;
use cve_2025_53779::check_cve_2025_53779;
use cve_2025_54918::check_cve_2025_54918;
use esc15::check_esc15;
use ldapnightmare::check_ldapnightmare;
use loopy_ticket::check_cve_2025_33073;
use petitpotam::check_petitpotam;
use printnightmare::check_printnightmare;
use sam_the_admin::check_sam_the_admin;
pub use types::*;
use zerologon::check_zerologon;

pub async fn run_checks(ctx: &mut CveCheckContext<'_>) -> Vec<CveFinding> {
    let mut findings = Vec::new();

    // ZeroLogon
    findings.push(check_zerologon(ctx).await);
    // noPac/Sam-The-Admin checked below; removed duplicate check_nopac call
    // certifried - checked via AD CS module, here we just note prerequisites
    findings.push(check_certifried(ctx).await);
    // PrintNightmare - spooler reachability
    findings.push(check_printnightmare(ctx).await);
    // LDAPNightmare (2024)
    findings.push(check_ldapnightmare(ctx).await);
    // ESC15 (EKUwu - AD CS Application Policy template)
    findings.push(check_esc15(ctx).await);
    // PetitPotam / coercion via MS-EFSRPC - check EFS port
    findings.push(check_petitpotam(ctx).await);
    // CVE-2023-29357 - Microsoft SharePoint auth bypass (not direct AD but often in AD networks)
    // Skipped - requires HTTP check outside scope
    // Kerberos constrained delegation misconfiguration for coerced auth
    findings.push(check_sam_the_admin(ctx).await);

    // CVE-2025-54918: NTLM LDAP bypass (signing/channel-binding bypass)
    findings.push(check_cve_2025_54918(ctx).await);
    // CVE-2025-53779: dMSA Ouroboros - delegated MSA credential extraction (Server 2025)
    findings.push(check_cve_2025_53779(ctx).await);
    // CVE-2025-26663: Windows LDAP use-after-free RCE (unauthenticated, CVSS 8.1)
    findings.push(check_cve_2025_26663(ctx).await);
    // CVE-2025-21376: Wormable Windows LDAP RCE (critical)
    findings.push(check_cve_2025_21376(ctx).await);
    // CVE-2025-33073: LoopyTicket - Kerberos reflection attack (CVSS 9.8)
    findings.push(check_cve_2025_33073(ctx).await);
    // CVE-2025-21293: AD DS EoP via Network Configuration Operators group (CVSS 8.8)
    findings.push(check_cve_2025_21293(ctx).await);

    // Print findings
    let vulns: Vec<&CveFinding> = findings
        .iter()
        .filter(|f| f.potentially_vulnerable)
        .collect();
    if vulns.is_empty() {
        ctx.out
            .info("CVE checks: no vulnerabilities established by the available probes");
    } else {
        ctx.out.warn(&format!(
            "CVE checks: {} candidate(s) need verification",
            vulns.len()
        ));
        for f in &vulns {
            let message = format!("[{} / {}] {} - {}", f.cve, f.confidence, f.name, f.note);
            if f.severity == "CRITICAL" {
                ctx.out.critical(&message);
            } else {
                ctx.out.warn(&message);
            }
            if let Some(ref cmd) = f.exploit_cmd {
                ctx.out.finding("  Exploit:", cmd);
            }
        }
    }

    let mut to_verify: Vec<&CveFinding> = findings
        .iter()
        .filter(|f| !f.potentially_vulnerable && f.triage().score >= 60)
        .collect();
    to_verify.sort_by_key(|f| std::cmp::Reverse(f.triage().score));
    for f in to_verify {
        let triage = f.triage();
        ctx.out.warn(&format!(
            "[VERIFY {} / {}] {} - {}",
            triage.priority, triage.score, f.cve, f.note
        ));
        ctx.out.info(&format!("  Next: {}", triage.next_check));
    }

    findings
}

/// ZeroLogon (CVE-2020-1472) build-level detection.
///
/// Returns `(build_is_pre_update_candidate, needs_manual_check)`.
///
/// Logic:
/// - Empty OS / non-Windows -> (false, true)  vendor-specific manual check
/// - Windows but no parseable build -> (false, true)  manual check
/// - Build below RTM baseline for a supported OS line -> (true, false)  likely unpatched
/// - Build at RTM + sub-patch below threshold -> (true, false)  likely unpatched
/// - Build at RTM + sub-patch at or above threshold -> (false, false)  likely patched
/// - Build at RTM without sub-patch info -> (false, true)  manual check needed
///
/// First cumulative updates after the August 11, 2020 fix:
/// Server 2016: KB4571694 / 14393.3866
/// Server 2019: KB4565349 / 17763.1397
/// Other OS lines require a separate advisory check. LDAP OS attributes are
/// inventory hints and cannot prove the installed patch or Netlogon policy.
pub fn zerologon_vuln_for_build(os: &str, ver: &str) -> (bool, bool) {
    if os.is_empty() {
        return (false, true);
    }
    let os_lower = os.to_lowercase();
    if !os_lower.contains("windows") {
        return (false, true);
    }

    let Some(base) = zl_parse_base_build(ver) else {
        return (false, true);
    };

    // Match both the OS name and build family; a mismatch is inventory data to verify.
    let (rtm, patch_threshold): (u32, u32) = match base {
        14390..=14399 if os_lower.contains("2016") => (14393, 3866),
        17760..=17769 if os_lower.contains("2019") => (17763, 1397),
        _ => return (false, true),
    };

    if base < rtm {
        // Pre-RTM build: existed only in preview/RC; never received the patch
        return (true, false);
    }

    match zl_parse_sub_patch(ver) {
        Some(sub) if sub < patch_threshold => (true, false), // reported build predates update
        Some(_) => (false, false),                           // reported build meets threshold
        None => (false, true),                               // base RTM, no sub-patch -> manual
    }
}

/// Parse the base build number from "10.0 (14393)", "10.0 (14393.1234)", "10.0.14393.0"
fn zl_parse_base_build(ver: &str) -> Option<u32> {
    if let Some(s) = ver.find('(') {
        let inner = ver[s + 1..].split(')').next()?;
        return inner.trim().split('.').next()?.parse().ok();
    }
    ver.split('.').nth(2)?.parse().ok()
}

/// Parse the sub-patch from "10.0 (14393.3866)" or "10.0.14393.3866"
fn zl_parse_sub_patch(ver: &str) -> Option<u32> {
    if let Some(s) = ver.find('(') {
        let inner = ver[s + 1..].split(')').next()?;
        return inner.trim().split('.').nth(1)?.parse().ok();
    }
    ver.split('.').nth(3)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known positive: build below RTM baseline -> definitely unpatched
    #[test]
    fn zerologon_pre_rtm_build_is_vulnerable() {
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2016", "10.0 (14392)");
        assert!(vuln, "pre-RTM build must be flagged vulnerable");
        assert!(
            !manual,
            "pre-RTM build must not need manual check (already confirmed)"
        );
    }

    // Known positive: RTM base with sub-patch below threshold
    #[test]
    fn zerologon_rtm_unpatched_sub_is_vulnerable() {
        // Server 2016 RTM base with sub-patch 100 (< 3866)
        let (vuln, _) = zerologon_vuln_for_build("Windows Server 2016", "10.0 (14393.100)");
        assert!(
            vuln,
            "build 14393.100 must be flagged vulnerable (threshold 14393.3866)"
        );
    }

    // Known positive: Server 2019 unpatched
    #[test]
    fn zerologon_server_2019_unpatched() {
        let (vuln, _) = zerologon_vuln_for_build("Windows Server 2019", "10.0 (17763.100)");
        assert!(vuln, "17763.100 must be a candidate (threshold 17763.1397)");
    }

    // Known negative: RTM base with sub-patch at or above threshold
    #[test]
    fn zerologon_rtm_patched_sub_is_not_vulnerable() {
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2016", "10.0 (14393.3866)");
        assert!(!vuln, "patched build must NOT be flagged vulnerable");
        assert!(!manual, "patched build must NOT need manual check");
    }

    // Known negative: Server 2019 first August 2020 security update
    #[test]
    fn zerologon_server_2019_patched() {
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2019", "10.0 (17763.1397)");
        assert!(!vuln && !manual);
    }

    #[test]
    fn zerologon_server_2019_between_august_and_december_is_not_flagged() {
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2019", "10.0 (17763.1500)");
        assert!(!vuln && !manual);
    }

    // Manual check: Windows but no parseable build info
    #[test]
    fn zerologon_windows_base_rtm_no_subpatch_needs_manual() {
        // "10.0 (14393)" without sub-patch - cannot confirm patched/unpatched
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2016", "10.0 (14393)");
        assert!(!vuln, "base RTM must not be auto-confirmed vulnerable");
        assert!(manual, "base RTM without sub-patch must need manual check");
    }

    // Missing OS and Samba inventory require vendor-specific verification.
    #[test]
    fn zerologon_empty_os_is_not_vulnerable() {
        assert_eq!(zerologon_vuln_for_build("", ""), (false, true));
        assert_eq!(zerologon_vuln_for_build("Samba", ""), (false, true));
    }

    // Other OS lines need their own verified update baseline.
    #[test]
    fn zerologon_server_2008r2_needs_manual_check() {
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2008 R2", "6.1 (7601.24577)");
        assert!(!vuln && manual);
    }

    #[test]
    fn zerologon_server_2022_needs_manual_check() {
        let (vuln, manual) = zerologon_vuln_for_build("Windows Server 2022", "10.0 (20348.100)");
        assert!(!vuln && manual);
    }

    // --- GPP cpassword decrypt known vectors (positive/negative) ---

    #[test]
    fn gpp_decrypt_known_password() {
        // "Password1" encrypted with GPP AES key - from MS-GPPREF Appendix A reference impl
        let result =
            crate::smb::sysvol::decrypt_cpassword("VPe/o9YRyz2cksnYRbNeQlXPm1mAZWWDjcs8/GKk5xk=");
        assert!(result.is_ok(), "valid cpassword must decrypt");
        assert_eq!(result.unwrap(), "Password1");
    }

    #[test]
    fn gpp_decrypt_invalid_base64_is_err() {
        let result = crate::smb::sysvol::decrypt_cpassword("!!!notbase64!!!");
        assert!(result.is_err(), "invalid base64 must be Err, not panic");
    }

    #[test]
    fn gpp_no_cpassword_attr_is_negative() {
        let xml = r#"<Properties action="U" newName="" fullName="x" />"#;
        let hits = crate::smb::sysvol::extract_cpasswords(xml);
        assert!(
            hits.is_empty(),
            "XML without cpassword attr must produce no hits"
        );
    }
}
