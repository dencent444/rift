use super::*;

/// CVE-2025-26663: Windows LDAP use-after-free remote code execution.
/// Unauthenticated attacker can send malformed LDAP requests to trigger UAF in Windows LDAP.
/// Affects all Windows Server versions without April 2025 patches. CVSS 8.1.
pub(super) async fn check_cve_2025_26663(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    let dc_entries = ctx
        .ldap
        .search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=532480))",
            vec!["operatingSystem", "operatingSystemVersion", "cn"],
        )
        .await;
    // operatingSystemVersion commonly omits the cumulative-update revision. It
    // cannot prove either the presence or the absence of this security fix.
    let (note, confidence) = match dc_entries {
        Ok(entries) if classify_dc_os(&entries) == DcOs::NonWindowsOnly =>
            ("Only non-Windows DCs were identified; this Windows LDAP CVE is not applicable".into(), "NOT_APPLICABLE"),
        Ok(entries) if !entries.is_empty() => (format!(
            "Found {} DC(s); LDAP OS version does not establish the installed security update. Verify patch state on each DC.",
            entries.len()
        ), "UNKNOWN"),
        Ok(_) => ("No DC OS entries found; patch state is unknown".into(), "UNKNOWN"),
        Err(e) => (format!("DC OS query failed: {e}; patch state is unknown"), "UNKNOWN"),
    };

    CveFinding {
        cve: "CVE-2025-26663",
        name: "Windows LDAP Use-After-Free RCE (unauthenticated)",
        severity: "HIGH",
        potentially_vulnerable: false,
        note,
        exploit_cmd: None,
        confidence,
    }
}
