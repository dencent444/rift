#![allow(clippy::doc_lazy_continuation)]
use super::*;

/// Exchange Server detection + PrivExchange attack surface via LDAP.
/// Checks:
/// 1. Exchange Organization presence and server enumeration
/// 2. "Exchange Trusted Subsystem" group membership in Domain Admins (WriteDACL on domain)
/// 3. Exchange Windows Permissions group - can modify domain ACL -> DCSync possible
/// References: CVE-2018-8581 (PrivExchange), dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin
pub(in super::super) async fn check_exchange_ldap(ldap: &mut LdapClient, out: &Output) {
    // Exchange organization container is in the Configuration NC, not the domain
    // NC - search from there, derived from the base DN (single-domain forest).
    let config_nc = format!("CN=Configuration,{}", ldap.base_dn);
    let org_entries = ldap
        .search_base(
            &config_nc,
            "(objectClass=msExchOrganizationContainer)",
            vec!["cn", "serialNumber"],
        )
        .await
        .unwrap_or_default();

    if org_entries.is_empty() {
        out.info(
            "Exchange: no msExchOrganizationContainer found (no Exchange or insufficient perms)",
        );
        return;
    }

    let org_name = attr_first(org_entries.first().unwrap(), "cn").unwrap_or_default();
    out.warn(&format!("Exchange Organization detected: '{}'", org_name));

    // Find Exchange servers and their roles (also in the Configuration NC)
    let srv_entries = ldap
        .search_base(
            &config_nc,
            "(objectClass=msExchExchangeServer)",
            vec!["cn", "serialNumber", "msExchCurrentServerRoles"],
        )
        .await
        .unwrap_or_default();
    for e in &srv_entries {
        let srv_name = attr_first(e, "cn").unwrap_or_default();
        let serial = attr_first(e, "serialNumber").unwrap_or_default();
        let roles = attr_first(e, "msExchCurrentServerRoles")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        out.warn(&format!(
            "[Exchange] {} ({}) roles: {}",
            srv_name,
            serial,
            exchange_roles(roles)
        ));
    }

    // Check "Exchange Trusted Subsystem" - if it has WriteDACL on domain, PrivExchange works
    let ets_entries = ldap
        .search(
            "(&(objectClass=group)(cn=Exchange Trusted Subsystem))",
            vec!["member", "memberOf"],
        )
        .await
        .unwrap_or_default();

    if let Some(ets) = ets_entries.first() {
        let members = attr_all(ets, "member");
        let member_of = attr_all(ets, "memberOf");
        // Check if "Exchange Trusted Subsystem" is itself a member of a privileged group
        let in_priv_group = member_of.iter().any(|g| {
            let gl = g.to_lowercase();
            gl.contains("domain admins")
                || gl.contains("administrators")
                || gl.contains("exchange windows permissions")
        });
        if in_priv_group || !members.is_empty() {
            out.critical(&format!(
                "PrivExchange (CVE-2018-8581): Exchange Trusted Subsystem has {} member(s) and elevated group memberships",
                members.len()
            ));
            out.critical("  Relay Exchange NTLM auth (EWS PushSubscription) -> Exchange Trusted Subsystem WriteDACL on domain -> DCSync");
            out.finding(
                "  Exploit:",
                "privexchange.py -u lowpriv -p pass -d domain -t <EXCH_IP> exchange/domain",
            );
        }
    }

    // Check "Exchange Windows Permissions" group - GenericAll/WriteDACL on domain object
    let ewp_entries = ldap
        .search(
            "(&(objectClass=group)(cn=Exchange Windows Permissions))",
            vec!["member"],
        )
        .await
        .unwrap_or_default();
    if let Some(ewp) = ewp_entries.first() {
        let count = attr_all(ewp, "member").len();
        if count > 0 {
            out.warn(&format!(
                "Exchange Windows Permissions: {} member(s) - may have WriteDACL on domain object (DCSync path)",
                count
            ));
        }
    }

    out.info("  Ref: https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/");
}

pub(super) fn exchange_roles(roles: u32) -> String {
    let mut r = Vec::new();
    if roles & 0x01 != 0 {
        r.push("Mailbox");
    }
    if roles & 0x02 != 0 {
        r.push("ClientAccess");
    }
    if roles & 0x04 != 0 {
        r.push("UnifiedMessaging");
    }
    if roles & 0x10 != 0 {
        r.push("EdgeTransport");
    }
    if roles & 0x20 != 0 {
        r.push("HubTransport");
    }
    if roles & 0x40 != 0 {
        r.push("Bridgehead");
    }
    if r.is_empty() {
        "Unknown".into()
    } else {
        r.join("+")
    }
}
