use super::*;

pub(super) async fn collect_users(
    ldap: &mut LdapClient,
    domain: &str,
    dn_map: &HashMap<String, (String, String)>,
    out: &Output,
) -> Result<Vec<BhUser>> {
    let attrs = vec![
        "sAMAccountName",
        "distinguishedName",
        "userPrincipalName",
        "objectSid",
        "userAccountControl",
        "adminCount",
        "servicePrincipalName",
        "lastLogon",
        "lastLogonTimestamp",
        "pwdLastSet",
        "description",
        "primaryGroupID",
        "nTSecurityDescriptor",
    ];
    let entries = ldap
        .search("(&(objectCategory=person)(objectClass=user))", attrs)
        .await?;

    let mut users = Vec::new();
    for e in &entries {
        let sid = match e
            .bin_attrs
            .get("objectSid")
            .and_then(|v| v.first())
            .and_then(|b| sid::sid_from_bytes(b))
        {
            Some(s) => s,
            None => {
                out.warn(&format!(
                    "Skipping user (no parseable objectSid): {}",
                    attr_first(e, "distinguishedName").unwrap_or_default()
                ));
                continue;
            }
        };

        let dn = attr_first(e, "distinguishedName").unwrap_or_default();
        let sam = attr_first(e, "sAMAccountName").unwrap_or_default();
        let uac = attr_first(e, "userAccountControl")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let spns = attr_all(e, "servicePrincipalName");

        // Primary group SID = domain SID + primaryGroupID
        let primary_group_sid = {
            let domain_sid = sid::domain_sid_from_object_sid(&sid);
            let pgid = attr_first(e, "primaryGroupID");
            match (domain_sid, pgid) {
                (Some(ds), Some(pg)) => Some(format!("{}-{}", ds, pg)),
                _ => None,
            }
        };

        let name = format!("{}@{}", sam.to_uppercase(), domain);

        let aces = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|b| ace_helper::aces_from_sd(b, dn_map))
            .unwrap_or_default();

        users.push(BhUser {
            props: BhUserProps {
                domain: domain.to_string(),
                name: name.clone(),
                distinguishedname: dn,
                enabled: uac & UAC_ACCOUNTDISABLE == 0,
                lastlogon: filetime_to_unix(&attr_first(e, "lastLogon").unwrap_or_default()),
                lastlogontimestamp: filetime_to_unix(
                    &attr_first(e, "lastLogonTimestamp").unwrap_or_default(),
                ),
                pwdlastset: filetime_to_unix(&attr_first(e, "pwdLastSet").unwrap_or_default()),
                description: attr_first(e, "description"),
                admincount: attr_first(e, "adminCount").as_deref() == Some("1"),
                dontreqpreauth: uac & UAC_DONT_REQUIRE_PREAUTH != 0,
                passwordnotreqd: uac & UAC_PASSWD_NOTREQD != 0,
                sensitive: false,
                unconstraineddelegation: uac & UAC_TRUSTED_FOR_DELEG != 0,
                trustedtoauth: uac & UAC_TRUSTED_TO_AUTH_DELEG != 0,
                hasspn: !spns.is_empty(),
                serviceprincipalnames: spns,
                objectid: sid.clone(),
            },
            primary_group_sid,
            spn_targets: vec![],
            has_sid_history: vec![],
            is_deleted: false,
            is_acl_protected: false,
            aces,
            object_id: sid,
            allowed_to_delegate: vec![],
        });
    }

    Ok(users)
}
