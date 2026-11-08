use super::*;

/// ms-DS-MachineAccountQuota: how many computer accounts a regular user can create.
/// Default = 10. If > 0, any domain user can add computers, enabling resource-based
/// constrained delegation (RBCD) attacks.
pub(super) async fn check_machine_account_quota(
    ldap: &mut LdapClient,
    out: &Output,
) -> Option<i32> {
    let attrs = vec!["ms-DS-MachineAccountQuota"];
    let entries = ldap.search("(objectClass=domain)", attrs).await.ok()?;
    let quota = entries
        .first()
        .and_then(|e| attr_first(e, "ms-DS-MachineAccountQuota"))
        .and_then(|v| v.parse::<i32>().ok())?;

    if quota > 0 {
        out.warn(&format!(
            "Machine Account Quota (MAQ) = {} - any domain user can add up to {} computer accounts (RBCD attack possible)",
            quota, quota
        ));
    } else {
        out.ok("Machine Account Quota = 0 - domain users cannot create computer accounts");
    }

    Some(quota)
}

/// Fine-Grained Password Policies (PSOs) - may allow password spray with relaxed lockout.
pub(super) async fn enum_fgpps(ldap: &mut LdapClient, out: &Output) -> Result<Vec<FgppInfo>> {
    let attrs = vec![
        "cn",
        "msDS-PasswordSettingsPrecedence",
        "msDS-MinimumPasswordLength",
        "msDS-MinimumPasswordAge",
        "msDS-MaximumPasswordAge",
        "msDS-LockoutThreshold",
        "msDS-PSOAppliesTo",
    ];
    let entries = match ldap
        .search("(objectClass=msDS-PasswordSettings)", attrs)
        .await
    {
        Ok(e) => e,
        Err(_) => return Ok(vec![]), // PSO container may not exist
    };

    if entries.is_empty() {
        return Ok(vec![]);
    }

    out.ok(&format!(
        "Fine-grained password policies (PSOs) found: {}",
        entries.len()
    ));
    let mut fgpps = Vec::new();

    for e in &entries {
        let name = attr_first(e, "cn").unwrap_or_default();
        let precedence =
            attr_first(e, "msDS-PasswordSettingsPrecedence").and_then(|v| v.parse().ok());
        let min_length = attr_first(e, "msDS-MinimumPasswordLength").and_then(|v| v.parse().ok());
        let lockout = attr_first(e, "msDS-LockoutThreshold").and_then(|v| v.parse().ok());
        let applies_to = attr_all(e, "msDS-PSOAppliesTo");

        out.finding(
            &name,
            &format!(
                "precedence={} min_len={:?} lockout_thresh={:?}",
                precedence.unwrap_or(0),
                min_length,
                lockout
            ),
        );
        if let Some(0) = lockout {
            out.warn(&format!(
                "PSO '{}' has lockout threshold = 0 - no lockout on matching accounts!",
                name
            ));
        }

        fgpps.push(FgppInfo {
            name,
            precedence,
            min_length,
            min_password_age: attr_first(e, "msDS-MinimumPasswordAge"),
            max_password_age: attr_first(e, "msDS-MaximumPasswordAge"),
            lockout_threshold: lockout,
            applies_to,
        });
    }

    Ok(fgpps)
}
