use super::*;

pub(super) async fn enum_users(ldap: &mut LdapClient, out: &Output) -> Result<Vec<UserInfo>> {
    let attrs = vec![
        "sAMAccountName",
        "displayName",
        "mail",
        "description",
        "userAccountControl",
        "lastLogon",
        "memberOf",
        "badPwdCount",
        "badPasswordTime",
        "pwdLastSet",
        "adminCount",
    ];
    // Use paged search to handle large domains (50k+ users)
    let entries = ldap
        .search_paged("(&(objectCategory=person)(objectClass=user))", attrs)
        .await?;

    let users: Vec<UserInfo> = entries
        .iter()
        .map(|e| {
            let enabled = !uac_flag(e, UAC_ACCOUNTDISABLE);
            UserInfo {
                sam_account_name: attr_first(e, "sAMAccountName").unwrap_or_default(),
                display_name: attr_first(e, "displayName"),
                email: attr_first(e, "mail"),
                description: attr_first(e, "description"),
                enabled,
                password_never_expires: uac_flag(e, UAC_DONT_EXPIRE_PASS),
                last_logon: attr_first(e, "lastLogon"),
                member_of: attr_all(e, "memberOf"),
                bad_pwd_count: attr_first(e, "badPwdCount").and_then(|v| v.parse().ok()),
                last_bad_password: attr_first(e, "badPasswordTime"),
                pwd_last_set: attr_first(e, "pwdLastSet"),
                admin_count: attr_first(e, "adminCount").as_deref() == Some("1"),
            }
        })
        .collect();

    out.ok(&format!("Users found: {}", users.len()));

    // Check descriptions for potential passwords
    let mut interesting_descs: Vec<(&str, &str)> = Vec::new();
    for u in &users {
        if let Some(ref desc) = u.description {
            let d_low = desc.to_lowercase();
            if d_low.contains("pass")
                || d_low.contains("pwd")
                || d_low.contains("temp")
                || d_low.contains("initial")
                || d_low.contains("default")
                || d_low.contains("welcome")
                || d_low.contains("logon")
            {
                interesting_descs.push((&u.sam_account_name, desc));
            }
        }
    }
    if !interesting_descs.is_empty() {
        out.critical(&format!(
            "Potential passwords in {} user description(s):",
            interesting_descs.len()
        ));
        for (user, desc) in &interesting_descs {
            out.finding(user, desc);
        }
    }

    // Print summary: enabled admin-count users first
    let admin_users: Vec<&UserInfo> = users
        .iter()
        .filter(|u| u.admin_count && u.enabled)
        .collect();
    if !admin_users.is_empty() {
        out.warn(&format!(
            "{} enabled user(s) with adminCount=1 (privileged/ex-privileged):",
            admin_users.len()
        ));
        for u in &admin_users {
            out.finding("  [adminCount]", &u.sam_account_name);
        }
    }

    // Password hygiene: flag PASSWD_NOTREQD and DONT_EXPIRE_PASS on enabled accounts
    let no_pass_required: Vec<&str> = entries
        .iter()
        .zip(users.iter())
        .filter(|(e, u)| u.enabled && uac_flag(e, UAC_PASSWD_NOTREQD))
        .map(|(_, u)| u.sam_account_name.as_str())
        .collect();
    if !no_pass_required.is_empty() {
        out.critical(&format!(
            "{} enabled account(s) with PASSWD_NOTREQD (may authenticate with empty password):",
            no_pass_required.len()
        ));
        for name in &no_pass_required {
            out.finding("  [no-pass-reqd]", name);
        }
    }

    let never_expires_enabled: usize = users
        .iter()
        .filter(|u| u.enabled && u.password_never_expires)
        .count();
    if never_expires_enabled > 0 {
        out.warn(&format!(
            "{} enabled account(s) with password set to never expire",
            never_expires_enabled
        ));
    }

    for u in &users {
        let status = if u.enabled { "enabled" } else { "disabled" };
        let pwd_flag = if u.password_never_expires {
            "  [pwd-never-expires]"
        } else {
            ""
        };
        let admin_flag = if u.admin_count {
            "  [adminCount=1]"
        } else {
            ""
        };
        // Show first privileged group membership
        let group_note: String = u
            .member_of
            .iter()
            .map(|dn| cn_from_dn(dn))
            .find(|g| {
                let g_up = g.to_uppercase();
                g_up.contains("ADMIN") || g_up.contains("ENTERPRISE")
            })
            .map(|g| format!("  [{}]", g))
            .unwrap_or_default();
        out.finding(
            &u.sam_account_name,
            &format!("{}{}{}{}", status, pwd_flag, admin_flag, group_note),
        );
    }

    Ok(users)
}
