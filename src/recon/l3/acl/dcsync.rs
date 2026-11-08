use super::*;

/// DCSync rights detection: check for DS-Replication-Get-Changes + Get-Changes-All
/// granted to non-DC/non-admin trustees on the domain NC.
///
/// DCSync uses two extended rights; both must be held by the same account to work.
/// Legitimate holders: Domain Controllers (S-1-5-9), Domain Admins (-512),
/// Enterprise Admins (-519), Administrators (S-1-5-32-544).
pub async fn check_dcsync_rights(
    ldap: &mut LdapClient,
    domain: &str,
    out: &Output,
) -> Vec<AclFinding> {
    // Extended right GUIDs for replication (all lowercase, curly-brace-stripped)
    const GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    const GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";

    // Legitimate holders: skip these
    const SKIP: &[&str] = &[
        "S-1-5-32-544", // BUILTIN\Administrators
        "S-1-5-18",     // SYSTEM
        "S-1-5-9",      // Enterprise DCs
        "S-1-3-",       // Creator Owner
    ];

    // Build domain NC DN from domain string (corp.local -> DC=corp,DC=local)
    let base_dn: String = domain
        .split('.')
        .map(|part| format!("DC={}", part))
        .collect::<Vec<_>>()
        .join(",");

    let filter = format!("(distinguishedName={})", base_dn);
    let entries = ldap
        .search(&filter, vec!["nTSecurityDescriptor"])
        .await
        .unwrap_or_default();

    let mut get_changes_trustees: std::collections::HashSet<String> = Default::default();
    let mut get_changes_all_trustees: std::collections::HashSet<String> = Default::default();
    let mut findings = Vec::new();

    for e in &entries {
        let sd_bytes = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first());
        let Some(sd) = sd_bytes else {
            continue;
        };

        for ace in crate::recon::sddl::parse_dacl(sd) {
            if !matches!(
                ace.ace_type,
                crate::recon::sddl::AceType::Allow | crate::recon::sddl::AceType::AllowObject
            ) {
                continue;
            }
            // Must have DS_CONTROL_ACCESS (0x100)
            if ace.mask & crate::recon::sddl::RIGHT_DS_CONTROL_ACCESS == 0 {
                continue;
            }

            let is_skip = SKIP.iter().any(|s| ace.trustee_sid.starts_with(s));
            if is_skip {
                continue;
            }

            if let Some(ref guid) = ace.object_type_guid {
                let g = guid.to_lowercase();
                if g == GET_CHANGES {
                    get_changes_trustees.insert(ace.trustee_sid.clone());
                }
                if g == GET_CHANGES_ALL {
                    get_changes_all_trustees.insert(ace.trustee_sid.clone());
                }
            }
        }
    }

    // DCSync requires BOTH rights on the same account
    for sid in &get_changes_trustees {
        // also allow domain-relative RIDs for well-known groups (-512 DA, -519 EA, -526 KA, -527 EKA)
        let rid: Option<u32> = sid.rsplit('-').next().and_then(|r| r.parse().ok());
        if matches!(rid, Some(512) | Some(519) | Some(526) | Some(527)) {
            continue;
        }

        if get_changes_all_trustees.contains(sid) {
            let display = crate::recon::sddl::display_sid(sid);
            out.critical(&format!(
                "DCSync: {} has BOTH DS-Replication-Get-Changes + Get-Changes-All on domain NC - can replicate secrets",
                display
            ));
            out.finding(
                "  DCSync with:",
                &format!(
                    "secretsdump.py '{}/<user>:<pass>@<dc>' -just-dc-user Administrator",
                    domain
                ),
            );
            findings.push(AclFinding {
                object_dn: base_dn.clone(),
                trustee: display.clone(),
                trustee_sid: sid.clone(),
                right: "DCSync (DS-Replication-Get-Changes-All)".into(),
                note: "Account can replicate all domain secrets including NT hashes".into(),
            });
        }
    }

    if findings.is_empty() {
        out.ok("DCSync: no unexpected replication rights found");
    }

    findings
}
