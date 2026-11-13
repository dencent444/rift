use super::*;

/// CVE-2025-21376: Wormable Windows LDAP RCE vulnerability.
/// Integer overflow in Windows LDAP server allowing unauthenticated RCE.
/// Rated CRITICAL by Microsoft, February 2025 Patch Tuesday.
pub(super) async fn check_cve_2025_21376(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    let dc_entries = ctx
        .ldap
        .search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=532480))",
            vec!["operatingSystem", "operatingSystemVersion", "cn"],
        )
        .await;
    let (note, confidence) = match dc_entries {
        Ok(entries) if classify_dc_os(&entries) == DcOs::NonWindowsOnly =>
            ("Only non-Windows DCs were identified; this Windows LDAP CVE is not applicable".into(), "NOT_APPLICABLE"),
        Ok(entries) if !entries.is_empty() => (format!(
            "Found {} DC(s); LDAP reachability and OS version do not establish patch state. Verify the installed security update on each DC.",
            entries.len()
        ), "UNKNOWN"),
        Ok(_) => ("No DC OS entries found; patch state is unknown".into(), "UNKNOWN"),
        Err(e) => (format!("DC OS query failed: {e}; patch state is unknown"), "UNKNOWN"),
    };

    CveFinding {
        cve: "CVE-2025-21376",
        name: "Windows LDAP Wormable RCE (integer overflow)",
        severity: "CRITICAL",
        potentially_vulnerable: false,
        note,
        exploit_cmd: None,
        confidence,
    }
}

#[cfg(test)]
mod triage_tests {
    use super::CveFinding;

    #[test]
    fn unknown_patch_state_is_high_priority_but_not_a_vulnerability() {
        let finding = CveFinding {
            cve: "CVE-2025-21376",
            name: "LDAP RCE",
            severity: "CRITICAL",
            potentially_vulnerable: false,
            note: "LDAP DC observed; patch unknown".into(),
            exploit_cmd: None,
            confidence: "UNKNOWN",
        };
        let triage = finding.triage();
        assert_eq!(triage.priority, "HIGH");
        assert!(triage.next_check.contains("KB/build revision"));
        let json = serde_json::to_value(&finding).unwrap();
        assert_eq!(json["potentially_vulnerable"], false);
        assert_eq!(json["triage"]["priority"], "HIGH");
    }
}
