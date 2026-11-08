use super::*;

/// Sites & Subnets enumeration from CN=Sites,CN=Configuration NC.
/// Reveals AD network topology - different sites often imply separate network segments.
pub(in super::super) async fn enum_sites(ldap: &mut LdapClient, out: &Output) -> Vec<SiteInfo> {
    // Site and subnet objects live in the Configuration NC, not the domain NC.
    // Derive it from the base DN (correct for a single-domain forest).
    let config_nc = format!("CN=Configuration,{}", ldap.base_dn);

    // Query site objects
    let site_entries = ldap
        .search_base(&config_nc, "(objectClass=site)", vec!["cn", "description"])
        .await
        .unwrap_or_default();

    // Query subnet objects - each has siteObject link
    let subnet_entries = ldap
        .search_base(&config_nc, "(objectClass=subnet)", vec!["cn", "siteObject"])
        .await
        .unwrap_or_default();

    // Build site_dn -> subnets map
    let mut site_subnets: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for e in &subnet_entries {
        let cidr = attr_first(e, "cn").unwrap_or_default();
        let site_dn = attr_first(e, "siteObject").unwrap_or_default();
        if !site_dn.is_empty() && !cidr.is_empty() {
            site_subnets.entry(site_dn).or_default().push(cidr);
        }
    }

    let sites: Vec<SiteInfo> = site_entries
        .iter()
        .map(|e| {
            let name = attr_first(e, "cn").unwrap_or_default();
            // Reconstruct the site's DN to look up subnets
            let dn = format!("CN={},CN=Sites,CN=Configuration,{}", name, ldap.base_dn);
            let subnets = site_subnets.remove(&dn).unwrap_or_default();
            SiteInfo { name, subnets }
        })
        .collect();

    if sites.is_empty() {
        out.info(
            "Sites enumeration: none found (or insufficient permissions for Configuration NC)",
        );
    } else {
        out.ok(&format!("AD Sites: {} site(s) found", sites.len()));
        for s in &sites {
            if s.subnets.is_empty() {
                out.finding("  [site]", &s.name);
            } else {
                out.finding(
                    "  [site]",
                    &format!("{} (subnets: {})", s.name, s.subnets.join(", ")),
                );
            }
        }
    }

    sites
}
