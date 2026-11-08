use super::*;

/// Enumerate accounts with `sIDHistory` attribute set.
/// sIDHistory carries SIDs from a previous domain/account merge - if any are DA SIDs,
/// the account has implicit DA-level access (without being a member of Domain Admins).
/// Used for stealthy persistence after domain merges or forest migrations.
pub(super) async fn check_sid_history(
    ldap: &mut LdapClient,
    out: &Output,
) -> Vec<SidHistoryFinding> {
    let entries = match ldap
        .search_paged(
            "(&(objectClass=user)(sIDHistory=*))",
            vec!["sAMAccountName", "sIDHistory"],
        )
        .await
    {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };

    if entries.is_empty() {
        out.info("SID History: no accounts with sIDHistory found");
        return Vec::new();
    }

    let mut findings = Vec::new();
    for entry in &entries {
        let account = attr_first(entry, "sAMAccountName").unwrap_or_default();
        let sids: Vec<String> = attr_all(entry, "sIDHistory");
        if !sids.is_empty() {
            out.warn(&format!("SID History: '{}' has {} historic SID(s) - may carry privileges from previous domain", account, sids.len()));
            findings.push(SidHistoryFinding {
                account,
                sid_history: sids,
            });
        }
    }

    if !findings.is_empty() {
        out.critical(&format!(
            "SID History: {} account(s) with sIDHistory - verify no DA/EA SIDs present (mimikatz: lsadump::trust or impacket-goldenpac)",
            findings.len()
        ));
    }
    findings
}

/// Enumerate accounts in the Protected Users security group.
/// Members of Protected Users cannot authenticate via NTLM, RC4, or DES,
/// cannot be delegated, and cannot use TGTs > 4 hours.
/// Non-members (esp. privileged accounts) are exposed to NTLM relay and AS-REP/Kerberoast.
pub(super) async fn enum_protected_users(ldap: &mut LdapClient, out: &Output) -> Vec<String> {
    let entries = ldap
        .search("(&(objectClass=group)(cn=Protected Users))", vec!["member"])
        .await
        .unwrap_or_default();

    let entry = match entries.first() {
        Some(e) => e,
        None => {
            out.warn("Protected Users group not found (domain may be functional level < 2012 R2)");
            return Vec::new();
        }
    };

    let members: Vec<String> = attr_all(entry, "member")
        .into_iter()
        .map(|dn| {
            dn.split(',')
                .next()
                .and_then(|part| part.strip_prefix("CN="))
                .map(str::to_string)
                .unwrap_or(dn)
        })
        .collect();

    if members.is_empty() {
        out.warn("Protected Users group is empty - privileged accounts exposed to NTLM/RC4/delegation attacks");
    } else {
        out.ok(&format!("Protected Users: {} member(s)", members.len()));
        for m in &members {
            out.finding("  protected:", m);
        }
        out.info("  Members cannot use NTLM, RC4, DES, or unconstrained delegation");
    }
    members
}
