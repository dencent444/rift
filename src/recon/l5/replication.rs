use super::DcSyncAccount;
use crate::ldap::LdapClient;
use crate::output::Output;
use anyhow::Result;

/// DCSync-capable accounts: group membership heuristic + ACL-level SDDL scan.
///
/// Two-pass approach:
/// 1. Fast: group membership in Domain Admins / Enterprise Admins / Administrators
/// 2. Deeper: query nTSecurityDescriptor on the domain NC head, parse SDDL string for
///    ACE rights containing the DS-Replication-Get-Changes GUIDs.
///
/// GUID (DS-Replication-Get-Changes):     1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
/// GUID (DS-Replication-Get-Changes-All): 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
pub(super) async fn find_dcsync_capable(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<DcSyncAccount>> {
    const PRIV_GROUPS: &[&str] = &["Domain Admins", "Enterprise Admins", "Administrators"];
    // DCSync Extended Right GUIDs (lowercase, no braces)
    const REPL_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    const REPL_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";

    let mut results: Vec<DcSyncAccount> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // Pass 1: group membership - use correct containers per group type.
    // Domain Admins / Enterprise Admins live in CN=Users; Administrators lives in CN=Builtin.
    for group in PRIV_GROUPS {
        let container = if *group == "Administrators" {
            "CN=Builtin"
        } else {
            "CN=Users"
        };
        let filter = format!(
            "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN={},{},{}))",
            group, container, ldap.base_dn
        );
        for e in ldap.search(&filter, vec!["sAMAccountName"]).await? {
            if let Some(sam) = crate::ldap::attr_first(&e, "sAMAccountName") {
                if seen.insert(sam.clone()) {
                    out.warn(&format!("[DCSync-grp] {} (member of {})", sam, group));
                    results.push(DcSyncAccount {
                        account: sam,
                        note: format!("Group: '{}'", group),
                    });
                }
            }
        }
    }

    // Pass 2: ACL scan on domain NC - request nTSecurityDescriptor as SDDL
    // LDAP returns nTSecurityDescriptor as binary; we request it via SD flags control.
    // Parse the SDDL text: each ACE with OA (object ACE) containing the replication GUIDs
    // grants DCSync. We look for ACEs like: (OA;;CR;1131f6aa-...;;S-1-5-21-...).
    let dn_entries = ldap
        .search_base(
            &ldap.base_dn.clone(),
            "(objectClass=domain)",
            vec!["nTSecurityDescriptor"],
        )
        .await?;
    for e in dn_entries {
        // nTSecurityDescriptor is binary (bin_attrs) in AD; text attr_first always misses it.
        let sd_opt = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first());
        let Some(sd) = sd_opt else {
            continue;
        };

        let aces = crate::recon::sddl::parse_dacl(sd);
        // Track which trustees have both replication GUIDs for the same trustee
        let mut get_changes_sids: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut get_changes_all_sids: std::collections::HashSet<String> =
            std::collections::HashSet::new();

        for ace in &aces {
            if !matches!(ace.ace_type, crate::recon::sddl::AceType::AllowObject) {
                continue;
            }
            if ace.mask & crate::recon::sddl::RIGHT_DS_CONTROL_ACCESS == 0 {
                continue;
            }
            let guid = ace.object_type_guid.as_deref().unwrap_or("");
            if guid == REPL_GET_CHANGES {
                get_changes_sids.insert(ace.trustee_sid.clone());
            }
            if guid == REPL_GET_CHANGES_ALL {
                get_changes_all_sids.insert(ace.trustee_sid.clone());
            }
        }

        // DCSync requires BOTH Get-Changes AND Get-Changes-All for the same trustee
        for sid in get_changes_sids.intersection(&get_changes_all_sids) {
            let is_skip = crate::recon::sddl::SKIP_SID_PREFIXES
                .iter()
                .any(|s| sid.starts_with(s));
            if is_skip {
                continue;
            }
            if seen.insert(sid.clone()) {
                out.critical(&format!(
                    "[DCSync-ACL] {} has both DS-Replication rights",
                    sid
                ));
                results.push(DcSyncAccount {
                    account: sid.clone(),
                    note: "ACL: Get-Changes + Get-Changes-All on domain NC".into(),
                });
            }
        }
    }

    if results.is_empty() {
        out.info("DCSync-capable: none found (use BloodHound for comprehensive ACL check)");
    } else {
        out.ok(&format!("DCSync-capable accounts: {}", results.len()));
    }

    Ok(results)
}
