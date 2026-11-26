use super::*;

pub(super) fn build_executive_summary(result: &ScanResult) -> String {
    let s = &result.summary;
    let mut findings: Vec<String> = Vec::new();

    if s.cve_critical > 0 {
        findings.push(format!(
            "**{} critical CVE candidate(s)** need verification and patch review",
            s.cve_critical
        ));
    }
    if s.adcs_critical > 0 {
        findings.push(format!("**{} critical AD CS misconfiguration(s)** (ESC1/6/15) allow domain compromise via certificate abuse", s.adcs_critical));
    }
    if s.unconstrained_deleg > 0 {
        findings.push(format!("**{} account(s)** with unconstrained Kerberos delegation expose TGTs of authenticating users", s.unconstrained_deleg));
    }
    if s.kerberoastable > 0 {
        findings.push(format!(
            "**{} service account(s)** are vulnerable to Kerberoasting",
            s.kerberoastable
        ));
    }
    if s.asrep_roastable > 0 {
        findings.push(format!(
            "**{} account(s)** do not require Kerberos preauthentication (AS-REP roastable)",
            s.asrep_roastable
        ));
    }
    if s.relay_possible {
        findings.push(
            "**NTLM relay attacks are possible** - SMB or LDAP signing not enforced".to_string(),
        );
    }
    if s.dangerous_groups > 0 {
        findings.push(format!(
            "**{} dangerous ACL right(s)** found that allow privilege escalation",
            s.dangerous_groups
        ));
    }

    if findings.is_empty() {
        return format!(
            "Assessment of `{}` completed at Level {} with no critical issues identified.\n",
            result.meta.domain, result.meta.level
        );
    }

    let mut out = format!(
        "Assessment of `{}` completed at Level {}. The following **high-impact issues** were identified:\n\n",
        result.meta.domain, result.meta.level
    );
    for f in &findings {
        out.push_str(&format!("- {}\n", f));
    }
    out
}

pub(super) fn build_risk_table(s: &ScanSummary, result: &ScanResult) -> String {
    let mut rows: Vec<(&str, String, &str)> = Vec::new(); // (category, details, severity)

    if s.cve_critical > 0 {
        rows.push((
            "CVE / Patching",
            format!(
                "{} critical CVE candidate(s) need verification",
                s.cve_critical
            ),
            "CRITICAL",
        ));
    }
    if s.adcs_critical > 0 {
        rows.push((
            "AD Certificate Services",
            format!(
                "{} CRITICAL, {} HIGH ESC findings",
                s.adcs_critical, s.adcs_high
            ),
            "CRITICAL",
        ));
    }
    if s.unconstrained_deleg > 0 {
        rows.push((
            "Kerberos Delegation",
            format!(
                "{} unconstrained + {} constrained",
                s.unconstrained_deleg, s.constrained_deleg
            ),
            "CRITICAL",
        ));
    }
    if let Some(ref l5) = result.l5 {
        if !l5.dcsync_capable.is_empty() {
            rows.push((
                "DCSync Rights",
                format!(
                    "{} non-DC account(s) can replicate secrets",
                    l5.dcsync_capable.len()
                ),
                "CRITICAL",
            ));
        }
    }
    if s.relay_possible {
        rows.push((
            "NTLM Relay",
            "SMB/LDAP signing not enforced".to_string(),
            "HIGH",
        ));
    }
    if s.kerberoastable > 0 {
        rows.push((
            "Kerberoasting",
            format!("{} SPN account(s) crackable", s.kerberoastable),
            "HIGH",
        ));
    }
    if s.asrep_roastable > 0 {
        rows.push((
            "AS-REP Roasting",
            format!("{} account(s) without preauth", s.asrep_roastable),
            "HIGH",
        ));
    }
    if s.dangerous_groups > 0 {
        rows.push((
            "Dangerous ACL Rights",
            format!("{} risky right(s) found", s.dangerous_groups),
            "HIGH",
        ));
    }

    if rows.is_empty() {
        return "No critical or high risk findings identified at this scan level.\n".to_string();
    }

    let mut out = "| Category | Finding | Severity |\n".to_string();
    out.push_str("|----------|---------|----------|\n");
    for (cat, detail, sev) in &rows {
        let badge = match *sev {
            "CRITICAL" => "CRITICAL",
            "HIGH" => "HIGH",
            "MEDIUM" => "MEDIUM",
            _ => "INFO",
        };
        out.push_str(&format!("| {} | {} | {} |\n", cat, detail, badge));
    }
    out
}

pub(super) fn build_remediation_checklist(result: &ScanResult) -> String {
    struct Item {
        priority: u8,
        title: &'static str,
        detail: &'static str,
    }

    let s = &result.summary;
    let mut items: Vec<Item> = Vec::new();

    if s.cve_critical > 0 {
        items.push(Item { priority: 1, title: "Apply critical Windows patches", detail: "Install all pending Patch Tuesday updates on DCs, prioritizing LDAP and Kerberos patches" });
    }
    if s.adcs_critical > 0 {
        items.push(Item { priority: 1, title: "Remediate AD CS misconfigurations", detail: "Review certificate template enrollment ACLs, manager approval settings, and subject name flags" });
    }
    if s.unconstrained_deleg > 0 {
        items.push(Item { priority: 1, title: "Restrict Kerberos delegation", detail: "Replace unconstrained with resource-based constrained delegation (RBCD); enable 'Account is sensitive' on privileged accounts" });
    }
    if let Some(ref l5) = result.l5 {
        if !l5.dcsync_capable.is_empty() {
            items.push(Item { priority: 1, title: "Remove excessive replication rights", detail: "Revoke 'Replicating Directory Changes All' from non-DC accounts; audit the domain root ACL" });
        }
    }
    if s.relay_possible {
        items.push(Item { priority: 1, title: "Enforce SMB and LDAP signing", detail: "Enable SMB signing (Group Policy: 'Microsoft network server: Digitally sign communications'), enforce LDAP channel binding and signing" });
    }
    if s.kerberoastable > 0 {
        items.push(Item { priority: 2, title: "Rotate service account passwords", detail: "Use 128+ character random passwords for service accounts or migrate to Group Managed Service Accounts (gMSA)" });
    }
    if s.asrep_roastable > 0 {
        items.push(Item {
            priority: 2,
            title: "Enable Kerberos preauthentication",
            detail:
                "Remove DONT_REQUIRE_PREAUTH flag from all accounts unless operationally required",
        });
    }
    if s.dangerous_groups > 0 {
        items.push(Item { priority: 2, title: "Remediate dangerous ACL rights", detail: "Remove unnecessary GenericAll/WriteDACL/WriteOwner rights from non-admin accounts in AD" });
    }
    items.push(Item { priority: 3, title: "Enable Protected Users group", detail: "Add privileged accounts (DA, EA) to Protected Users to prevent credential caching and delegation abuse" });
    items.push(Item {
        priority: 3,
        title: "Deploy Microsoft Defender for Identity",
        detail: "MDI provides real-time detection of Kerberoasting, DCSync, and lateral movement",
    });
    items.push(Item { priority: 3, title: "Implement tiered admin model", detail: "Segregate Tier 0 (DCs), Tier 1 (servers), Tier 2 (workstations) accounts - never log Tier 0 creds on lower-tier systems" });

    let mut out = String::new();

    let p1: Vec<_> = items.iter().filter(|i| i.priority == 1).collect();
    let p2: Vec<_> = items.iter().filter(|i| i.priority == 2).collect();
    let p3: Vec<_> = items.iter().filter(|i| i.priority == 3).collect();

    if !p1.is_empty() {
        out.push_str("### Immediate (Priority 1)\n\n");
        for i in &p1 {
            out.push_str(&format!("- [ ] **{}** - {}\n", i.title, i.detail));
        }
        out.push('\n');
    }
    if !p2.is_empty() {
        out.push_str("### Short-term (Priority 2)\n\n");
        for i in &p2 {
            out.push_str(&format!("- [ ] **{}** - {}\n", i.title, i.detail));
        }
        out.push('\n');
    }
    if !p3.is_empty() {
        out.push_str("### Long-term / Hardening (Priority 3)\n\n");
        for i in &p3 {
            out.push_str(&format!("- [ ] **{}** - {}\n", i.title, i.detail));
        }
    }
    out
}
