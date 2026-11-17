use super::*;

pub(super) fn append(result: &ScanResult, suggestions: &mut Vec<AttackSuggestion>) {
    // AS-REP roasting -> crack hashes
    if !result.asrep_hashes.is_empty() {
        suggestions.push(AttackSuggestion {
            id:       "asrep-crack",
            title:    "Crack AS-REP hashes",
            severity: "HIGH",
            tool:     "hashcat",
            command:  "hashcat -m 18200 asrep_hashes.txt /usr/share/wordlists/rockyou.txt --rules-file /usr/share/hashcat/rules/best64.rule".into(),
            why:      format!("{} account(s) have DONT_REQUIRE_PREAUTH", result.asrep_hashes.len()),
        });
    }
}
