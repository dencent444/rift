use super::*;

pub(super) async fn enum_trusts(ldap: &mut LdapClient, out: &Output) -> Result<Vec<DomainTrust>> {
    let attrs = vec![
        "trustPartner",
        "trustType",
        "trustDirection",
        "trustAttributes",
    ];
    let entries = ldap.search("(objectClass=trustedDomain)", attrs).await?;

    let trusts: Vec<DomainTrust> = entries
        .iter()
        .map(|e| {
            let direction = attr_first(e, "trustDirection")
                .and_then(|v| v.parse::<u32>().ok())
                .map(|d| match d {
                    1 => "inbound",
                    2 => "outbound",
                    3 => "bidirectional",
                    _ => "unknown",
                })
                .unwrap_or("unknown")
                .to_string();

            let trust_type = attr_first(e, "trustType")
                .and_then(|v| v.parse::<u32>().ok())
                .map(|t| match t {
                    1 => "downlevel",
                    2 => "uplevel",
                    3 => "kerberos",
                    4 => "dce",
                    _ => "unknown",
                })
                .unwrap_or("unknown")
                .to_string();

            let attrs_val: u32 = attr_first(e, "trustAttributes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);

            // Bit flags for trustAttributes:
            // 0x0004 = QUARANTINED_DOMAIN (SID filtering ON - SID history blocked)
            // 0x0008 = FOREST_TRANSITIVE (forest trust)
            // 0x0010 = CROSS_ORGANIZATION (selective auth)
            // 0x0020 = WITHIN_FOREST (same forest - SID filtering usually OFF)
            // 0x0040 = TREAT_AS_EXTERNAL
            let sid_filtering = (attrs_val & 0x0004) != 0;
            let forest_trust = (attrs_val & 0x0008) != 0;
            let transitive = (attrs_val & 0x0008) != 0 || (attrs_val & 0x0020) != 0;

            DomainTrust {
                trusted_domain: attr_first(e, "trustPartner").unwrap_or_default(),
                trust_type,
                trust_direction: direction,
                sid_filtering,
                forest_trust,
                transitive,
            }
        })
        .collect();

    if !trusts.is_empty() {
        out.ok(&format!("Domain trusts found: {}", trusts.len()));
        for t in &trusts {
            let flags = format!(
                "{} / {} / SID-filter:{} / forest:{}",
                t.trust_type,
                t.trust_direction,
                if t.sid_filtering { "ON" } else { "OFF" },
                if t.forest_trust { "yes" } else { "no" },
            );
            if !t.sid_filtering && t.trust_direction.contains("bidirectional") {
                out.warn(&format!("  [TRUST-ABUSE] {} - bidirectional, SID filtering OFF -> SID history injection possible", t.trusted_domain));
                out.info("    Tool: impacket-raiseChild or Rubeus /ptt with SID history");
            } else {
                out.finding(&t.trusted_domain, &flags);
            }
        }
    }

    Ok(trusts)
}
