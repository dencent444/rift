use super::*;

/// CVE-2021-42278/42287 needs a vulnerable DC, not merely permission to create
/// a machine account. LDAP inventory does not establish installed updates.
pub(super) async fn check_sam_the_admin(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    let quota = ctx
        .ldap
        .search("(objectClass=domain)", vec!["ms-DS-MachineAccountQuota"])
        .await
        .ok()
        .and_then(|entries| {
            entries
                .iter()
                .find_map(|e| attr_first(e, "ms-DS-MachineAccountQuota"))
        })
        .and_then(|value| value.parse::<i32>().ok());
    let dc_os = ctx
        .ldap
        .search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=532480))",
            vec!["operatingSystem"],
        )
        .await
        .map(|entries| classify_dc_os(&entries))
        .unwrap_or(DcOs::Unknown);

    let (note, confidence) = if dc_os == DcOs::NonWindowsOnly {
        (
            "Only non-Windows DCs identified; this Windows vulnerability is not applicable"
                .to_string(),
            "NOT_APPLICABLE",
        )
    } else {
        (
            match quota {
                Some(n) if n > 0 => format!(
                    "Machine Account Quota is {n}, but LDAP does not establish the CVE-2021-42278/42287 patch state; verify the installed security update on each Windows DC"
                ),
                Some(n) => format!(
                    "Machine Account Quota is {n}; this does not establish the DC patch state or all machine-account creation rights"
                ),
                None => "Machine Account Quota and DC patch state could not be established"
                    .to_string(),
            },
            "UNKNOWN",
        )
    };

    CveFinding {
        cve: "CVE-2021-42278",
        name: "noPac / Sam-The-Admin (sAMAccountName + PAC spoofing)",
        severity: "CRITICAL",
        potentially_vulnerable: false,
        note,
        exploit_cmd: None,
        confidence,
    }
}
