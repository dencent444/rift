use super::*;

pub(super) fn append(result: &ScanResult, suggestions: &mut Vec<AttackSuggestion>) {
    // CVE-based suggestions - from automated CVE checks
    for cve in result
        .cve_findings
        .iter()
        .filter(|c| c.potentially_vulnerable)
    {
        if let Some(ref cmd) = cve.exploit_cmd {
            suggestions.push(AttackSuggestion {
                id: cve.cve,
                title: cve.name,
                severity: cve.severity,
                tool: "see command",
                command: cmd.clone(),
                why: cve.note.clone(),
            });
        }
    }
}
