use super::*;

pub(super) async fn enum_groups(ldap: &mut LdapClient, out: &Output) -> Result<Vec<GroupInfo>> {
    // Paged: a domain can have well over 1000 groups, and a non-paged search is
    // silently capped at the server's MaxPageSize (1000). These are text-only
    // attributes, so paging has no bin_attrs tradeoff.
    let attrs = vec!["cn", "description", "member"];
    let entries = ldap.search_paged("(objectClass=group)", attrs).await?;

    let groups: Vec<GroupInfo> = entries
        .iter()
        .map(|e| GroupInfo {
            name: attr_first(e, "cn").unwrap_or_default(),
            description: attr_first(e, "description"),
            members: attr_all(e, "member"),
        })
        .collect();

    out.ok(&format!("Groups found: {}", groups.len()));
    Ok(groups)
}
