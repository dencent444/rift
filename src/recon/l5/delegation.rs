use super::DelegationFinding;
use crate::ldap::{attr_first, LdapClient};
use crate::output::Output;
use anyhow::Result;

pub(super) async fn find_unconstrained_delegation(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<DelegationFinding>> {
    // Query all principals with TrustedForDelegation set (UAC 0x80000 = 524288).
    // Includes computers - member servers/workstations with unconstrained delegation are
    // significant attack targets, not just user accounts.
    // DCs always have this bit set by design; we distinguish them by primaryGroupID=516 (DC group).
    let attrs = vec![
        "sAMAccountName",
        "objectClass",
        "userAccountControl",
        "primaryGroupID",
    ];
    let entries = ldap
        .search("(userAccountControl:1.2.840.113556.1.4.803:=524288)", attrs)
        .await?;

    let mut findings: Vec<DelegationFinding> = Vec::new();
    let mut dc_count = 0usize;

    for e in &entries {
        let sam = attr_first(e, "sAMAccountName").unwrap_or_default();
        let pgid = attr_first(e, "primaryGroupID").unwrap_or_default();
        // primaryGroupID 516 = Domain Controllers, 521 = Read-Only Domain Controllers
        let is_dc = pgid == "516" || pgid == "521";
        if is_dc {
            dc_count += 1;
            continue;
        }

        let is_computer = attr_first(e, "objectClass")
            .map(|c| c.to_lowercase().contains("computer"))
            .unwrap_or(false)
            || sam.ends_with('$');

        findings.push(DelegationFinding {
            account: sam,
            account_type: if is_computer {
                "computer".into()
            } else {
                "user".into()
            },
            targets: vec!["any".into()],
        });
    }

    if findings.is_empty() {
        out.info(&format!(
            "Unconstrained delegation (non-DC): none found ({} DC(s) skipped)",
            dc_count
        ));
    } else {
        out.warn(&format!(
            "Unconstrained delegation accounts: {} (excludes {} DC(s))",
            findings.len(),
            dc_count
        ));
        for f in &findings {
            out.finding(&f.account, &format!("unconstrained [{}]", f.account_type));
        }
    }

    Ok(findings)
}

pub(super) async fn find_constrained_delegation(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<DelegationFinding>> {
    let attrs = vec!["sAMAccountName", "msDS-AllowedToDelegateTo", "objectClass"];
    let entries = ldap.search("(msDS-AllowedToDelegateTo=*)", attrs).await?;

    let findings: Vec<DelegationFinding> = entries
        .iter()
        .map(|e| {
            use crate::ldap::attr_all;
            DelegationFinding {
                account: attr_first(e, "sAMAccountName").unwrap_or_default(),
                account_type: if attr_first(e, "objectClass").as_deref() == Some("computer") {
                    "computer".into()
                } else {
                    "user".into()
                },
                targets: attr_all(e, "msDS-AllowedToDelegateTo"),
            }
        })
        .collect();

    if findings.is_empty() {
        out.info("Constrained delegation: none found");
    } else {
        out.ok(&format!(
            "Constrained delegation accounts: {}",
            findings.len()
        ));
        for f in &findings {
            out.finding(&f.account, &format!("{} target(s)", f.targets.len()));
        }
    }

    Ok(findings)
}
