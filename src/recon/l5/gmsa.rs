use crate::ldap::{attr_all, attr_first, LdapClient};
use crate::output::Output;
use anyhow::Result;

/// gMSA (Group Managed Service Accounts) detection.
/// gMSAs have their passwords stored in msDS-ManagedPassword, readable only by
/// principals in msDS-GroupMSAMembership. If a compromised account is in that group,
/// the gMSA password can be retrieved and used for authentication.
pub(super) async fn check_gmsa(ldap: &mut LdapClient, out: &Output) -> Result<()> {
    let entries = ldap
        .search(
            "(objectClass=msDS-GroupManagedServiceAccount)",
            vec![
                "sAMAccountName",
                "msDS-GroupMSAMembership",
                "servicePrincipalName",
                "dNSHostName",
            ],
        )
        .await?;

    if entries.is_empty() {
        out.info("gMSA: no Group Managed Service Accounts found");
        return Ok(());
    }

    out.ok(&format!("gMSA accounts: {} found", entries.len()));
    for e in &entries {
        let name = attr_first(e, "sAMAccountName").unwrap_or_default();
        let spns = attr_all(e, "servicePrincipalName");
        let dns = attr_first(e, "dNSHostName").unwrap_or_default();

        out.finding("  [gMSA]", &format!("{} ({})", name, dns));
        if !spns.is_empty() {
            out.finding("    SPNs:", &spns.join(", "));
        }
        // Note: msDS-GroupMSAMembership is a binary ACL, we can't easily decode it here
        // but its existence means the account has a managed password readable by some principals
        out.info("    msDS-ManagedPassword readable by msDS-GroupMSAMembership principals");
        out.info(&format!(
            "    Use: bloodyAD --host {dc} get object {name} --attr msDS-ManagedPassword",
            dc = ldap.base_dn.split(',').next().unwrap_or(""),
            name = name
        ));
    }
    out.info("  Ref: https://www.dirkjanm.io/obtaining-domain-admin-from-azure-ad-ds-managed-service-accounts/");
    Ok(())
}
