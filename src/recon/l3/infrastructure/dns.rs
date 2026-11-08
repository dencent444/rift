#![allow(clippy::explicit_counter_loop)]
use super::*;

pub(in super::super) async fn enum_dns_records(
    ldap: &mut LdapClient,
    domain: &str,
    out: &Output,
) -> Vec<DnsRecord> {
    // Build the base DN for the DNS zones (default AD-integrated DNS path)
    let dc_parts: String = domain
        .split('.')
        .map(|p| format!("DC={}", p))
        .collect::<Vec<_>>()
        .join(",");
    let dns_base = format!("DC=DomainDnsZones,{}", dc_parts);

    let entries = ldap
        .search_base(
            &dns_base,
            "(objectClass=dnsNode)",
            vec!["name", "dNSTombstoned"],
        )
        .await
        .unwrap_or_default();

    // Check for ADIDNS wildcard: a record named "*" intercepts all unresolved names
    let wildcard_found = entries.iter().any(|e| {
        attr_first(e, "name").as_deref() == Some("*")
            && attr_first(e, "dNSTombstoned").as_deref() != Some("TRUE")
    });

    let records: Vec<DnsRecord> = entries
        .iter()
        .filter_map(|e| {
            let name = attr_first(e, "name")?;
            // Skip tombstoned (deleted) records
            if attr_first(e, "dNSTombstoned").as_deref() == Some("TRUE") {
                return None;
            }
            // Skip @ (zone apex) and _msdcs etc if not interesting
            if name.starts_with('@') || name.starts_with("_msdcs") {
                return None;
            }
            Some(DnsRecord {
                name: name.clone(),
                zone: domain.to_string(),
            })
        })
        .collect();

    if wildcard_found {
        out.critical(&format!(
            "ADIDNS wildcard record (*) detected in {domain} - all unresolved names resolve to attacker IP",
        ));
        out.info("  Ref: https://www.netspi.com/blog/technical/network-penetration-testing/adidns-revisited/");
        out.info("  To add wildcard (if you have permissions): Invoke-DNSUpdate -DnsName '*' -DnsData <ATTACKER_IP>");
    }

    // Check if any authenticated user can create DNS records (default in AD)
    // This is purely informational - actual write check requires ACL parse
    if !records.is_empty() {
        out.info("ADIDNS: by default, any domain user can create records -> WPAD/LLMNR poisoning");
    }

    if records.is_empty() {
        out.info("DNS zone enumeration: no records found (try ForestDnsZones partition manually)");
    } else {
        out.ok(&format!("DNS records found in AD: {}", records.len()));
        // Show first 10 unique names
        let mut shown = 0;
        for r in &records {
            if shown >= 10 {
                out.info("  ... (use --json for full list)");
                break;
            }
            out.finding("  DNS:", &format!("{}.{}", r.name, r.zone));
            shown += 1;
        }
    }

    records
}
