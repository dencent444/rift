use super::*;

pub(super) async fn collect_ous(
    ldap: &mut LdapClient,
    domain: &str,
    dn_map: &HashMap<String, (String, String)>,
    out: &Output,
) -> Result<Vec<BhOu>> {
    let attrs = vec![
        "distinguishedName",
        "objectGUID",
        "name",
        "description",
        "gPLink",
        "gPOptions",
        "nTSecurityDescriptor",
    ];
    let entries = ldap
        .search("(objectClass=organizationalUnit)", attrs)
        .await?;

    let mut ous = Vec::new();
    for e in &entries {
        let dn = attr_first(e, "distinguishedName").unwrap_or_default();
        if dn.is_empty() {
            continue;
        }

        // Use objectGUID as the identifier (OUs don't always have SIDs)
        let guid = e
            .bin_attrs
            .get("objectGUID")
            .and_then(|v| v.first())
            .map(|b| format_guid(b))
            .unwrap_or_else(|| format!("OU-{}", dn.len()));

        let name = attr_first(e, "name").unwrap_or_default();
        // gPOptions bit 1 = block inheritance
        let gp_opts: u32 = attr_first(e, "gPOptions")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let blocks_inheritance = (gp_opts & 1) != 0;

        // Find child objects whose DN is directly under this OU
        let dn_prefix = format!(",{}", dn.to_uppercase());
        let children: Vec<BhChildRef> = dn_map
            .iter()
            .filter(|(child_dn, _)| {
                let upper = child_dn.to_uppercase();
                // Direct child: last part of DN matches this OU
                upper.ends_with(&dn_prefix) && {
                    // Count commas to ensure it's a direct child (one level)
                    let remainder = &upper[..upper.len() - dn_prefix.len()];
                    !remainder.contains(',')
                }
            })
            .map(|(_, (sid, obj_type))| BhChildRef {
                object_id: sid.clone(),
                object_type: obj_type.clone(),
            })
            .collect();

        let aces = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|b| ace_helper::aces_from_sd(b, dn_map))
            .unwrap_or_default();

        ous.push(BhOu {
            props: BhOuProps {
                domain: domain.to_string(),
                name: name.clone(),
                distinguishedname: dn,
                description: attr_first(e, "description"),
                objectid: guid.clone(),
                blocksinheritance: blocks_inheritance,
            },
            links: vec![],
            child_objects: children,
            aces,
            is_deleted: false,
            is_acl_protected: false,
            object_id: guid,
        });
    }

    out.ok(&format!("  OUs collected: {}", ous.len()));
    Ok(ous)
}
