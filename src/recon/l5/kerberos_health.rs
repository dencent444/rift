use crate::ldap::{attr_first, LdapClient};
use crate::output::Output;
use anyhow::Result;

/// Golden Ticket indicator: krbtgt password age.
/// If krbtgt pwdLastSet > 180 days, old Kerberos tickets may still be valid.
/// Microsoft recommends changing krbtgt password twice after any breach (or every ~180 days).
pub(super) async fn check_krbtgt_password_age(ldap: &mut LdapClient, out: &Output) -> Result<()> {
    let entries = ldap.search("(cn=krbtgt)", vec!["pwdLastSet", "cn"]).await?;

    for e in &entries {
        let pwd_last_set = attr_first(e, "pwdLastSet")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);

        if pwd_last_set <= 0 {
            out.warn("krbtgt: pwdLastSet is 0 or unset - password may never have been changed");
            return Ok(());
        }

        // Convert Windows FILETIME to Unix epoch
        let unix = (pwd_last_set / 10_000_000) - 11_644_473_600i64;
        let now = chrono::Utc::now().timestamp();
        let age_days = (now - unix) / 86400;

        if age_days > 365 {
            out.critical(&format!(
                "krbtgt password age: {}d (> 1 year!) - Golden Ticket from old dump may still work",
                age_days
            ));
        } else if age_days > 180 {
            out.warn(&format!(
                "krbtgt password age: {}d - recommend rotating (best practice: every 180 days)",
                age_days
            ));
        } else {
            out.ok(&format!(
                "krbtgt password age: {}d (within recommended 180-day window)",
                age_days
            ));
        }
    }
    Ok(())
}

/// Timeroasting candidate detection.
/// Computer accounts with PASSWD_NOTREQD (0x0020) or DONT_EXPIRE_PASSWORD (0x10000)
/// that also have SPNs can be "timeroasted" - the Netlogon RPC returns an NTLM hash
/// of the computer account's password derived only from the timestamp (nonce).
/// This allows offline cracking without credentials.
/// Reference: https://www.semperis.com/blog/timeroasting-attacking-trust-in-time/
pub(super) async fn check_timeroasting_candidates(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<()> {
    // Filter: computer accounts with no-password-required flag + SPN (meaning they can be targeted)
    let entries = ldap.search(
        "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=32)(servicePrincipalName=*))",
        vec!["sAMAccountName", "userAccountControl", "servicePrincipalName"],
    ).await?;

    if entries.is_empty() {
        // Also check for stale computer accounts (not logged in > 90 days)
        let stale = ldap
            .search(
                "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=65536))",
                vec!["sAMAccountName", "lastLogon"],
            )
            .await?;

        if !stale.is_empty() {
            out.warn(&format!(
                "Timeroasting: {} computer(s) with DONT_EXPIRE_PASSWORD - verify password age",
                stale.len()
            ));
        } else {
            out.info("Timeroasting: no PASSWD_NOTREQD computer accounts found");
        }
        return Ok(());
    }

    out.critical(&format!(
        "Timeroasting: {} computer account(s) with PASSWD_NOTREQD + SPN",
        entries.len()
    ));
    for e in &entries {
        let name = attr_first(e, "sAMAccountName").unwrap_or_default();
        out.critical(&format!(
            "  [TIMEROAST] {} - no password required, has SPN",
            name
        ));
    }
    out.info("  Tool: timeroast.py --dc <DC_IP> <domain> (no credentials needed)");
    out.info("  Crack: hashcat -m 31300 timeroast_hashes.txt rockyou.txt");
    out.info("  Ref: https://github.com/SecuraBV/Timeroast");
    Ok(())
}
