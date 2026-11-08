use super::{RbcdBackdoor, ShadowCredFinding};
use crate::ldap::{attr_all, attr_first, LdapClient};
use crate::output::Output;
use anyhow::Result;

/// Shadow Credentials: accounts with pre-existing msDS-KeyCredentialLink entries.
/// An attacker with GenericWrite on an account can add their own key credential and authenticate
/// as that account using PKINIT (passwordless). Existing entries may indicate prior compromise.
pub(super) async fn find_shadow_credentials(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<ShadowCredFinding>> {
    let attrs = vec!["sAMAccountName", "msDS-KeyCredentialLink"];
    // Any user or computer with at least one KeyCredentialLink
    let entries = ldap
        .search("(&(objectCategory=*)(msDS-KeyCredentialLink=*))", attrs)
        .await?;

    let mut findings = Vec::new();
    for e in &entries {
        let account = attr_first(e, "sAMAccountName").unwrap_or_default();
        let links = attr_all(e, "msDS-KeyCredentialLink");
        let n = links.len();
        let note = if n > 0 {
            format!(
                "{} KeyCredentialLink(s) - may indicate Shadow Credentials attack",
                n
            )
        } else {
            continue;
        };
        out.warn(&format!("[Shadow Cred] {} - {}", account, note));
        findings.push(ShadowCredFinding {
            account,
            link_count: n,
            note,
        });
    }

    if findings.is_empty() {
        out.info("Shadow Credentials: no existing msDS-KeyCredentialLink found");
    } else {
        out.critical(&format!(
            "Shadow Credentials: {} account(s) with KeyCredentialLink",
            findings.len()
        ));
    }

    Ok(findings)
}

/// Detect existing RBCD (Resource-Based Constrained Delegation) backdoors.
/// If msDS-AllowedToActOnBehalfOfOtherIdentity is set on a computer account,
/// some principal already has RBCD rights over it - this may be a persistence backdoor.
pub(super) async fn find_rbcd_backdoors(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<RbcdBackdoor>> {
    let entries = ldap
        .search(
            "(&(objectClass=computer)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))",
            vec!["sAMAccountName"],
        )
        .await?;

    let backdoors: Vec<RbcdBackdoor> = entries.iter().map(|e| {
        let acct = attr_first(e, "sAMAccountName").unwrap_or_default();
        RbcdBackdoor {
            target: acct.clone(),
            note:   format!("'{}' has msDS-AllowedToActOnBehalfOfOtherIdentity set - RBCD backdoor possible", acct),
        }
    }).collect();

    if !backdoors.is_empty() {
        out.critical(&format!(
            "RBCD backdoor: {} computer account(s) have AllowedToActOnBehalf set",
            backdoors.len()
        ));
        for b in &backdoors {
            out.critical(&format!("  [RBCD] {}", b.target));
        }
        out.info("Use BloodHound to identify who has write rights to these accounts -> S4U2Proxy to any user");
    } else {
        out.info("RBCD backdoors: none detected");
    }

    Ok(backdoors)
}
