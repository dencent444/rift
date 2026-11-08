use super::*;

/// Build the unified finding list from all domain-specific finding types in the result.
/// Called once after all checks complete so every output format reads the same list.
pub fn build_unified_findings(result: &ScanResult) -> Vec<crate::finding::UnifiedFinding> {
    use crate::finding::{Confidence, FindingKey, Severity, UnifiedFinding};
    let mut findings: Vec<UnifiedFinding> = Vec::new();

    // CVE findings
    for f in &result.cve_findings {
        if let Some(u) = <Option<UnifiedFinding>>::from(f) {
            findings.push(u);
        }
    }

    // ESC findings
    if let Some(ref adcs) = result.adcs {
        let all_esc = adcs
            .esc1
            .iter()
            .chain(adcs.esc2.iter())
            .chain(adcs.esc3.iter())
            .chain(adcs.esc4.iter())
            .chain(adcs.esc6.iter())
            .chain(adcs.esc8.iter())
            .chain(adcs.esc13.iter())
            .chain(adcs.esc9_esc16.iter())
            .chain(adcs.esc14.iter())
            .chain(adcs.esc15.iter());
        for f in all_esc {
            findings.push(UnifiedFinding::from(f));
        }
    }

    // ACL findings
    for f in &result.acl_findings {
        findings.push(UnifiedFinding::from(f));
    }

    for u in result
        .kerberoastable_users
        .iter()
        .filter(|u| u.enabled && u.admin_count)
    {
        findings.push(UnifiedFinding {
            key: FindingKey::new("KERB", format!("ROASTABLE-ADMIN:{}", u.sam_account_name)),
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            target: u.sam_account_name.clone(),
            description: format!(
                "Enabled service account {} has SPN and adminCount=1",
                u.sam_account_name
            ),
            evidence: u.spns.join(", "),
            exploit_cmd: None,
        });
    }

    // Attack chain suggestions (only high/critical)
    for s in &result.attack_suggestions {
        if s.severity == "CRITICAL" || s.severity == "HIGH" {
            findings.push(UnifiedFinding::from(s));
        }
    }

    // Sort: Critical first, then by category
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.key.category.cmp(&b.key.category))
    });
    findings
}
