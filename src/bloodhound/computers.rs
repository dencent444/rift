use super::*;

pub(super) async fn collect_computers(
    ldap: &mut LdapClient,
    domain: &str,
    dn_map: &HashMap<String, (String, String)>,
    _out: &Output,
) -> Result<Vec<BhComputer>> {
    let attrs = vec![
        "sAMAccountName",
        "distinguishedName",
        "dNSHostName",
        "objectSid",
        "userAccountControl",
        "operatingSystem",
        "lastLogon",
        "lastLogonTimestamp",
        "primaryGroupID",
        "ms-MCS-AdmPwd",
        "msDS-AllowedToDelegateTo",
        "nTSecurityDescriptor",
    ];
    let entries = ldap.search("(objectClass=computer)", attrs).await?;

    let mut computers = Vec::new();
    for e in &entries {
        let sid = match e
            .bin_attrs
            .get("objectSid")
            .and_then(|v| v.first())
            .and_then(|b| sid::sid_from_bytes(b))
        {
            Some(s) => s,
            None => continue,
        };

        let dn = attr_first(e, "distinguishedName").unwrap_or_default();
        let sam = attr_first(e, "sAMAccountName").unwrap_or_default();
        // Computer names in BH use DNS name (or SAM without trailing $)
        let name = attr_first(e, "dNSHostName")
            .unwrap_or_else(|| sam.trim_end_matches('$').to_uppercase() + "." + domain);

        let uac = attr_first(e, "userAccountControl")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);

        // LAPS is present if ms-MCS-AdmPwd attribute exists (readable)
        let has_laps =
            e.attrs.contains_key("ms-MCS-AdmPwd") || e.bin_attrs.contains_key("ms-MCS-AdmPwd");

        let primary_group_sid = {
            let domain_sid = sid::domain_sid_from_object_sid(&sid);
            let pgid = attr_first(e, "primaryGroupID");
            match (domain_sid, pgid) {
                (Some(ds), Some(pg)) => Some(format!("{}-{}", ds, pg)),
                _ => None,
            }
        };

        let aces = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|b| ace_helper::aces_from_sd(b, dn_map))
            .unwrap_or_default();

        computers.push(BhComputer {
            props: BhComputerProps {
                domain: domain.to_string(),
                name: name.to_uppercase(),
                distinguishedname: dn,
                enabled: uac & UAC_ACCOUNTDISABLE == 0,
                operatingsystem: attr_first(e, "operatingSystem"),
                lastlogon: filetime_to_unix(&attr_first(e, "lastLogon").unwrap_or_default()),
                lastlogontimestamp: filetime_to_unix(
                    &attr_first(e, "lastLogonTimestamp").unwrap_or_default(),
                ),
                unconstraineddelegation: uac & UAC_TRUSTED_FOR_DELEG != 0,
                trustedtoauth: uac & UAC_TRUSTED_TO_AUTH_DELEG != 0,
                haslaps: has_laps,
                objectid: sid.clone(),
            },
            primary_group_sid,
            allowed_to_delegate: vec![],
            sessions: BhCollectionResult::not_collected(),
            privileged_sessions: BhCollectionResult::not_collected(),
            local_admins: BhCollectionResult::not_collected(),
            rdp_users: BhCollectionResult::not_collected(),
            dcom_users: BhCollectionResult::not_collected(),
            ps_remote_users: BhCollectionResult::not_collected(),
            has_sid_history: vec![],
            is_deleted: false,
            is_acl_protected: false,
            aces,
            object_id: sid,
            status: None,
        });
    }

    Ok(computers)
}
