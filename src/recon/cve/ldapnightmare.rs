use super::*;

/// LDAPNightmare (CVE-2024-49113): unauthenticated LDAP crash via malformed referral.
/// Affects Windows Server 2019/2022 without Dec 2024 patch.
/// Heuristic: LDAP port open -> potentially vulnerable without KB5048667.
pub(super) async fn check_ldapnightmare(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    // Check LDAP is open (necessary condition) and DC OS version
    let ldap_open = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(format!("{}:389", ctx.dc)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);

    let dc_os = ctx
        .ldap
        .search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=532480))",
            vec!["operatingSystem"],
        )
        .await
        .ok()
        .and_then(|entries| entries.into_iter().next())
        .and_then(|e| attr_first(&e, "operatingSystem"))
        .unwrap_or_default()
        .to_lowercase();

    // Affects Windows Server 2019/2022 without Dec 2024 patch (KB5048667)
    // dc_os.is_empty() means we could not read the OS -> do NOT assume vulnerable
    let affected_os = dc_os.contains("2019") || dc_os.contains("2022");
    let unknown_os = dc_os.is_empty();
    let vuln = ldap_open && affected_os;

    let note = if !ldap_open {
        "LDAP not reachable on port 389".into()
    } else if unknown_os {
        "LDAP open but DC OS version undetectable - verify KB5048667 (Dec 2024) manually if running Windows Server 2019/2022".into()
    } else if affected_os {
        "LDAP open + Windows Server 2019/2022 detected - verify KB5048667 (Dec 2024) is installed"
            .into()
    } else {
        format!(
            "LDAP open but OS '{}' not in CVE-2024-49113 affected range (2019/2022 only)",
            dc_os
        )
    };

    CveFinding {
        cve: "CVE-2024-49113",
        name: "LDAPNightmare (LDAP DoS)",
        severity: "HIGH",
        potentially_vulnerable: vuln,
        note,
        exploit_cmd: if vuln {
            Some(
                "# Verify: check if Dec 2024 patches applied\n\
             # PoC: github.com/SafeBreach-Labs/CVE-2024-49113\n\
             # Note: DoS only, not RCE - but causes DC crash/restart"
                    .into(),
            )
        } else {
            None
        },
        confidence: "POSSIBLE",
    }
}
