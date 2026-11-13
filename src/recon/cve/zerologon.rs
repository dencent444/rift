use super::*;

pub(super) async fn check_zerologon(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    let query = ctx
        .ldap
        .search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=532480))",
            vec!["operatingSystem", "operatingSystemVersion", "cn"],
        )
        .await;

    let entries = match query {
        Err(e) => {
            return CveFinding {
                cve: "CVE-2020-1472",
                name: "ZeroLogon (Netlogon)",
                severity: "CRITICAL",
                potentially_vulnerable: false,
                note: format!("DC OS query failed: {e}; ZeroLogon patch state is unknown"),
                exploit_cmd: None,
                confidence: "UNKNOWN",
            };
        }
        Ok(e) => e,
    };

    if entries.is_empty() {
        return CveFinding {
            cve: "CVE-2020-1472",
            name: "ZeroLogon (Netlogon)",
            severity: "CRITICAL",
            potentially_vulnerable: false,
            note: "No DC OS entries returned; ZeroLogon patch state is unknown".into(),
            exploit_cmd: None,
            confidence: "UNKNOWN",
        };
    }

    // Evaluate each DC individually using build-level detection.
    let mut vulnerable: Vec<String> = Vec::new();
    let mut manual_check: Vec<String> = Vec::new();
    let mut patched: Vec<String> = Vec::new();

    for entry in &entries {
        let cn = attr_first(entry, "cn").unwrap_or_else(|| "unknown".into());
        let os = attr_first(entry, "operatingSystem").unwrap_or_default();
        let ver = attr_first(entry, "operatingSystemVersion").unwrap_or_default();

        if os.trim().is_empty() {
            manual_check.push(format!("{cn} (OS attribute unavailable)"));
            continue;
        }
        if !os.to_lowercase().contains("windows") {
            manual_check.push(format!(
                "{cn} ({os}; verify vendor fix and Netlogon configuration)"
            ));
            continue;
        }

        let (vuln, needs_manual) = crate::recon::cve::zerologon_vuln_for_build(&os, &ver);
        if vuln {
            vulnerable.push(format!("{cn} ({os} {ver})"));
        } else if needs_manual {
            manual_check.push(format!("{cn} (ver={ver:?} - sub-patch unparseable)"));
        } else {
            patched.push(cn);
        }
    }

    let (potentially_vulnerable, note, confidence, exploit_cmd) = if !vulnerable.is_empty() {
        let hosts = vulnerable.join(", ");
        let cmd = Some(format!(
            "# Verify safely with a Netlogon tester before attempting exploitation:\n\
             python3 zerologon_tester.py <DC_NETBIOS_NAME> {dc}",
            dc = ctx.dc
        ));
        (
            true,
            format!(
                "ZeroLogon candidate: {hosts}. Reported OS build predates the August 11, 2020 \
                 security update. Verify the installed cumulative update and Netlogon behavior \
                 on each DC before treating this as exploitable."
            ),
            "LIKELY",
            cmd,
        )
    } else if !manual_check.is_empty() {
        let hosts = manual_check.join(", ");
        (
            false,
            format!(
                "ZeroLogon: unable to determine protection from LDAP inventory for: {hosts}. \
                 For Windows, verify cumulative updates and Netlogon policy. For Samba DCs, \
                 verify the Samba security release and server schannel setting."
            ),
            "UNKNOWN",
            None,
        )
    } else if !patched.is_empty() {
        (
            false,
            format!(
                "ZeroLogon: reported OS builds are at or above the August 2020 update threshold. \
                 Confirm installed updates and Netlogon policy; checked: {}.",
                patched.join(", ")
            ),
            "LIKELY",
            None,
        )
    } else {
        (
            false,
            "ZeroLogon protection could not be determined from LDAP inventory.".into(),
            "UNKNOWN",
            None,
        )
    };

    CveFinding {
        cve: "CVE-2020-1472",
        name: "ZeroLogon (Netlogon)",
        severity: "CRITICAL",
        potentially_vulnerable,
        note,
        exploit_cmd,
        confidence,
    }
}
