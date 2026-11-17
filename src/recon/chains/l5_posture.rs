use super::*;

pub(super) fn append(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    suggestions: &mut Vec<AttackSuggestion>,
) {
    // LAPS not deployed
    if let Some(ref l5) = result.l5 {
        if !l5.laps_deployed {
            suggestions.push(AttackSuggestion {
                id: "laps-not-deployed",
                title: "No LAPS - local admin password reuse likely",
                severity: "MEDIUM",
                tool: "nxc (NetExec)",
                command: format!("nxc smb {dc} -u user -p pass --local-auth --sam", dc = dc),
                why: "LAPS not detected - same local admin password likely reused across hosts"
                    .into(),
            });
        }

        // Unconstrained delegation (non-DC)
        if !l5.unconstrained_deleg.is_empty() {
            suggestions.push(AttackSuggestion {
                id:       "unconstrained-deleg",
                title:    "Unconstrained delegation - printer bug / coercion",
                severity: "HIGH",
                tool:     "impacket / Rubeus",
                command:  format!(
                    "# Coerce auth from DC to unconstrained host, then extract TGT\nprinterbug.py {domain}/user:pass {dc} <UNCONSTRAINED_HOST>",
                    domain = domain, dc = dc
                ),
                why:      format!("{} host(s) with unconstrained delegation", l5.unconstrained_deleg.len()),
            });
        }

        // Protected Users empty
        if l5.protected_users.is_empty() {
            suggestions.push(AttackSuggestion {
                id:       "protected-users-empty",
                title:    "Protected Users group is empty",
                severity: "LOW",
                tool:     "recommendation",
                command:  "Add privileged accounts to Protected Users group to prevent NTLM/RC4 auth".into(),
                why:      "No accounts in Protected Users - privileged accounts vulnerable to NTLM relay and RC4 downgrade".into(),
            });
        }
    }
}
