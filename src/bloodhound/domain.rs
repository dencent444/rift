use super::*;

pub(super) async fn collect_domain(
    ldap: &mut LdapClient,
    domain: &str,
    dn_map: &HashMap<String, (String, String)>,
    out: &Output,
) -> Result<Vec<BhDomain>> {
    let attrs = vec![
        "distinguishedName",
        "objectSid",
        "description",
        "domainFunctionality",
        "nTSecurityDescriptor",
    ];
    let entries = ldap.search("(objectClass=domain)", attrs).await?;

    // Collect trusts from trustedDomain objects
    let trust_entries = ldap
        .search(
            "(objectClass=trustedDomain)",
            vec![
                "trustPartner",
                "trustType",
                "trustDirection",
                "trustAttributes",
                "objectSid",
                "securityIdentifier",
            ],
        )
        .await
        .unwrap_or_default();

    let trusts: Vec<BhTrust> = trust_entries
        .iter()
        .filter_map(|e| {
            let partner = attr_first(e, "trustPartner").unwrap_or_default();
            let direction = match attr_first(e, "trustDirection").as_deref() {
                Some("1") => "Inbound",
                Some("2") => "Outbound",
                Some("3") => "Bidirectional",
                _ => "Disabled",
            };
            let trust_type: u32 = attr_first(e, "trustType")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let attrs_val: u32 = attr_first(e, "trustAttributes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let (t_type, is_transitive, sid_filter_enabled) =
                trust_properties(trust_type, attrs_val);

            // Try to get the partner domain SID from securityIdentifier binary attr
            let partner_sid = e
                .bin_attrs
                .get("securityIdentifier")
                .and_then(|v| v.first())
                .and_then(|b| sid::sid_from_bytes(b))?;

            Some(BhTrust {
                target_domain_sid: partner_sid,
                target_domain_name: partner.to_uppercase(),
                is_transitive,
                sid_filtering_enabled: sid_filter_enabled,
                trust_direction: direction.to_string(),
                trust_type: t_type.to_string(),
            })
        })
        .collect();

    if !trusts.is_empty() {
        out.ok(&format!(
            "  {} domain trust(s) added to BloodHound output",
            trusts.len()
        ));
    }

    let mut domains = Vec::new();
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
        let level = attr_first(e, "domainFunctionality").unwrap_or_default();

        let aces = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|b| ace_helper::aces_from_sd(b, dn_map))
            .unwrap_or_default();

        domains.push(BhDomain {
            props: BhDomainProps {
                domain: domain.to_string(),
                name: domain.to_string(),
                distinguishedname: dn,
                functionallevel: functional_level(&level).to_string(),
                description: attr_first(e, "description"),
                objectid: sid.clone(),
            },
            trusts: trusts.clone(),
            links: vec![],
            aces,
            is_deleted: false,
            is_acl_protected: false,
            object_id: sid,
        });
    }

    if domains.is_empty() {
        out.warn("Could not find domain object in LDAP - domain entry in zip will be empty");
    }

    Ok(domains)
}

/// AD trustType describes protocol family, while trustAttributes describes
/// relationship. Do not infer parent/child direction from trustType alone.
fn trust_properties(trust_type: u32, attrs: u32) -> (&'static str, bool, bool) {
    const NON_TRANSITIVE: u32 = 0x1;
    const QUARANTINED: u32 = 0x4;
    const FOREST_TRANSITIVE: u32 = 0x8;
    const WITHIN_FOREST: u32 = 0x20;
    let kind = match trust_type {
        3 => "Realm",
        2 if attrs & FOREST_TRANSITIVE != 0 => "Forest",
        2 if attrs & WITHIN_FOREST != 0 => "Unknown",
        2 => "External",
        _ => "Unknown",
    };
    let transitive =
        attrs & NON_TRANSITIVE == 0 && attrs & (FOREST_TRANSITIVE | WITHIN_FOREST) != 0;
    (kind, transitive, attrs & QUARANTINED != 0)
}

#[cfg(test)]
mod trust_tests {
    use super::trust_properties;

    #[test]
    fn decodes_ad_trust_attributes_without_conflating_type() {
        assert_eq!(trust_properties(2, 0x8), ("Forest", true, false));
        assert_eq!(trust_properties(2, 0x4), ("External", false, true));
        assert_eq!(trust_properties(2, 0x20), ("Unknown", true, false));
        assert_eq!(trust_properties(3, 0), ("Realm", false, false));
    }
}
