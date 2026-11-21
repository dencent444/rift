use super::*;

pub(super) async fn build_dn_map(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<HashMap<String, (String, String)>> {
    let attrs = vec!["distinguishedName", "objectSid", "objectClass"];
    let entries = ldap
        .search_paged(
            "(|(objectClass=user)(objectClass=group)(objectClass=computer))",
            attrs,
        )
        .await?;

    let mut map = HashMap::new();
    for e in &entries {
        let dn = attr_first(e, "distinguishedName").unwrap_or_default();
        if dn.is_empty() {
            continue;
        }
        let sid = e
            .bin_attrs
            .get("objectSid")
            .and_then(|v| v.first())
            .and_then(|b| sid::sid_from_bytes(b));

        if let Some(sid) = sid {
            let classes = attr_all(e, "objectClass");
            let obj_type = if classes.iter().any(|c| c == "computer") {
                "Computer"
            } else if classes.iter().any(|c| c == "group") {
                "Group"
            } else {
                "User"
            };
            map.insert(dn, (sid, obj_type.to_string()));
        }
    }

    out.info(&format!("  DN map built: {} objects", map.len()));
    Ok(map)
}
