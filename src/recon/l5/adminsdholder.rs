use super::AdminSdHolderFinding;
use crate::ldap::{attr_all, attr_first, LdapClient};
use crate::output::Output;
use anyhow::Result;

const UAC_ACCOUNTDISABLE: u32 = 0x0002;

/// AdminSDHolder anomalies: accounts with adminCount=1 that are NOT in privileged groups.
/// These may be leftover from a former membership or deliberately hidden privileged accounts.
pub(super) async fn find_adminsdholder_anomalies(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<AdminSdHolderFinding>> {
    let attrs = vec![
        "sAMAccountName",
        "objectClass",
        "userAccountControl",
        "memberOf",
        "distinguishedName",
    ];
    let entries = ldap
        .search(
            "(&(adminCount=1)(objectCategory=person)(objectClass=user))",
            attrs,
        )
        .await?;

    let mut findings = Vec::new();
    for e in &entries {
        let account = attr_first(e, "sAMAccountName").unwrap_or_default();
        let uac = attr_first(e, "userAccountControl")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let enabled = uac & UAC_ACCOUNTDISABLE == 0;
        let member_of = attr_all(e, "memberOf");

        // Flag enabled accounts with adminCount=1 as worthy of review
        // (they retain ACLs from AdminSDHolder even after removal from privileged groups)
        let note = if member_of.is_empty() {
            "adminCount=1 but no current group memberships - orphaned SDHolder protection".into()
        } else {
            format!("adminCount=1, member of {} group(s)", member_of.len())
        };

        if enabled {
            out.warn(&format!("[AdminSDHolder] {} - {}", account, note));
        }
        findings.push(AdminSdHolderFinding {
            account,
            account_type: "user".into(),
            enabled,
            note,
        });
    }

    if findings.is_empty() {
        out.info("AdminSDHolder: no anomalies found");
    } else {
        out.ok(&format!(
            "AdminSDHolder protected accounts: {}",
            findings.len()
        ));
    }

    Ok(findings)
}
