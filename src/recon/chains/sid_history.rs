use super::*;

pub(super) fn append(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    suggestions: &mut Vec<AttackSuggestion>,
) {
    // SID History - if any accounts have sIDHistory, check if DA SID is included
    if !result.sid_history.is_empty() {
        let accounts: Vec<&str> = result
            .sid_history
            .iter()
            .map(|s| s.account.as_str())
            .collect();
        suggestions.push(AttackSuggestion {
            id:       "sid-history",
            title:    "SID History - potential hidden privilege escalation",
            severity: "HIGH",
            tool:     "impacket / mimikatz",
            command:  format!(
                "# Enumerate SID history:\nimpacket-lookupsid {domain}/user:pass@{dc}\n\
                 # Or via LDAP filter:\nGet-ADUser -Filter {{sIDHistory -like '*'}} -Properties sIDHistory\n\
                 # Check if DA SID (S-1-5-21-...-512) is in history",
                domain = domain, dc = dc
            ),
            why:      format!("{} account(s) have sIDHistory - may carry Domain Admin or Enterprise Admin SIDs from a previous domain/forest", accounts.len()),
        });
    }
}
