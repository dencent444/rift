use super::*;

pub(super) async fn find_kerberoastable(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<SpnAccount>> {
    // Any user (not computer) with at least one SPN is kerberoastable.
    // this returns ALL accounts with SPNs. Machine accounts (ending in $)
    // are included; callers may want to filter them out depending on use case.
    let attrs = vec![
        "sAMAccountName",
        "servicePrincipalName",
        "userAccountControl",
        "adminCount",
    ];
    let entries = ldap
        .search(
            "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))",
            attrs,
        )
        .await?;

    let accounts: Vec<SpnAccount> = entries
        .iter()
        .map(|e| {
            let uac = attr_first(e, "userAccountControl")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            SpnAccount {
                sam_account_name: attr_first(e, "sAMAccountName").unwrap_or_default(),
                spns: attr_all(e, "servicePrincipalName"),
                enabled: uac & UAC_ACCOUNTDISABLE == 0,
                admin_count: attr_first(e, "adminCount").as_deref() == Some("1"),
            }
        })
        .collect();

    if accounts.is_empty() {
        out.info("Kerberoastable accounts: none found");
    } else {
        out.ok(&format!("Kerberoastable accounts: {}", accounts.len()));
        for a in &accounts {
            let flags = format!(
                "{}{}",
                if !a.enabled { "  [disabled]" } else { "" },
                if a.admin_count {
                    "  [adminCount=1]"
                } else {
                    ""
                },
            );
            out.finding(
                &a.sam_account_name,
                &format!("{} SPN(s){}", a.spns.len(), flags),
            );
            for spn in &a.spns {
                out.finding("  ", spn);
            }
        }
    }

    Ok(accounts)
}

pub(super) async fn find_asrep_roastable(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<AsRepAccount>> {
    let attrs = vec!["sAMAccountName", "userAccountControl"];
    let entries = ldap.search(
        "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
        attrs,
    ).await?;

    let accounts: Vec<AsRepAccount> = entries
        .iter()
        .map(|e| {
            let uac = attr_first(e, "userAccountControl")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            AsRepAccount {
                sam_account_name: attr_first(e, "sAMAccountName").unwrap_or_default(),
                enabled: uac & UAC_ACCOUNTDISABLE == 0,
            }
        })
        .collect();

    if accounts.is_empty() {
        out.info("AS-REP roastable accounts: none found");
    } else {
        out.ok(&format!("AS-REP roastable accounts: {}", accounts.len()));
        for a in &accounts {
            let status = if a.enabled { "enabled" } else { "disabled" };
            out.finding(&a.sam_account_name, status);
        }
    }

    // Also check for DES-only accounts - vulnerable to downgrade
    let des_entries = ldap.search(
        "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2097152))",
        vec!["sAMAccountName", "userAccountControl"],
    ).await.unwrap_or_default();

    if !des_entries.is_empty() {
        out.warn(&format!(
            "DES-only accounts (USE_DES_KEY_ONLY): {} - vulnerable to downgrade attacks",
            des_entries.len()
        ));
        for e in &des_entries {
            let name = attr_first(e, "sAMAccountName").unwrap_or_default();
            let uac = attr_first(e, "userAccountControl")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let enabled = uac & UAC_ACCOUNTDISABLE == 0;
            if enabled {
                out.finding("  [DES-only]", &name);
            }
        }
    }

    Ok(accounts)
}
