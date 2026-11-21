use super::*;

pub(super) async fn collect_groups(
    ldap: &mut LdapClient,
    domain: &str,
    dn_map: &HashMap<String, (String, String)>,
    _out: &Output,
) -> Result<Vec<BhGroup>> {
    let attrs = vec![
        "cn",
        "sAMAccountName",
        "distinguishedName",
        "objectSid",
        "adminCount",
        "description",
        "member",
        "nTSecurityDescriptor",
    ];
    let entries = ldap.search("(objectClass=group)", attrs).await?;

    let mut groups = Vec::new();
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
        let name = format!("{}@{}", sam.to_uppercase(), domain);

        // Resolve member DNs -> (SID, type) pairs
        let members: Vec<BhTypedRef> = attr_all(e, "member")
            .into_iter()
            .filter_map(|member_dn| {
                dn_map.get(&member_dn).map(|(msid, mtype)| BhTypedRef {
                    object_id: msid.clone(),
                    obj_type: mtype.clone(),
                })
            })
            .collect();

        let aces = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|b| ace_helper::aces_from_sd(b, dn_map))
            .unwrap_or_default();

        groups.push(BhGroup {
            props: BhGroupProps {
                domain: domain.to_string(),
                name,
                distinguishedname: dn,
                description: attr_first(e, "description"),
                admincount: attr_first(e, "adminCount").as_deref() == Some("1"),
                objectid: sid.clone(),
            },
            members,
            is_deleted: false,
            is_acl_protected: false,
            aces,
            object_id: sid,
        });
    }

    Ok(groups)
}
