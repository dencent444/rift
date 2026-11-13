use super::*;

/// CVE-2025-54918: NTLM LDAP authentication bypass.
/// Strips signing flags while keeping LOCAL_CALL marker - bypasses LDAP signing
/// and channel binding even on hardened DCs. Patches shipped Q4 2025.
/// Detection: check DC OS / build; absence of Server 2025 patch is risky.
pub(super) async fn check_cve_2025_54918(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    let query = ctx
        .ldap
        .search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=532480))",
            vec!["operatingSystem", "operatingSystemVersion", "cn"],
        )
        .await;
    let (note, confidence) = match query {
        Ok(entries) if classify_dc_os(&entries) == DcOs::NonWindowsOnly =>
            ("Only non-Windows DCs were identified; this Windows LDAP CVE is not applicable".into(), "NOT_APPLICABLE"),
        Ok(entries) if !entries.is_empty() => (format!(
            "Found {} DC(s); OS family does not establish CVE-2025-54918 patch or enforcement state. Verify the installed security update and LDAP protection configuration on each DC.",
            entries.len()
        ), "UNKNOWN"),
        Ok(_) => ("No DC OS entries returned; patch and enforcement state unknown".into(), "UNKNOWN"),
        Err(e) => (format!("DC OS query failed: {e}; patch and enforcement state unknown"), "UNKNOWN"),
    };
    CveFinding {
        cve: "CVE-2025-54918",
        name: "NTLM LDAP Signing/Channel-Binding Bypass",
        severity: "CRITICAL",
        potentially_vulnerable: false,
        note,
        exploit_cmd: None,
        confidence,
    }
}
