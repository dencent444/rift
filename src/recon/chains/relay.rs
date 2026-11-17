use super::*;

pub(super) fn append(result: &ScanResult, dc: &str, suggestions: &mut Vec<AttackSuggestion>) {
    // Relay possible
    if result
        .signing
        .as_ref()
        .map(|s| s.relay_possible)
        .unwrap_or(false)
    {
        let notes = result
            .signing
            .as_ref()
            .map(|s| s.relay_notes.join("; "))
            .unwrap_or_default();

        // Build target list for ntlmrelayx
        let relay_targets = result
            .signing
            .as_ref()
            .map(|s| s.relay_targets.clone())
            .unwrap_or_default();

        let relay_target_arg = if !relay_targets.is_empty() {
            // Write targets.txt style list
            relay_targets
                .iter()
                .map(|t| format!("smb://{}", t))
                .collect::<Vec<_>>()
                .join(",")
        } else {
            format!("smb://{}", dc)
        };

        suggestions.push(AttackSuggestion {
            id:       "ntlm-relay",
            title:    "NTLM relay attack feasible",
            severity: "HIGH",
            tool:     "Responder + ntlmrelayx",
            command:  format!(
                "# Terminal 1: Responder -I eth0 -wd\n# Terminal 2:\nntlmrelayx.py -tf targets.txt -smb2support\n# Targets: {}",
                relay_target_arg
            ),
            why:      format!("{} (found {} relay targets)", notes, relay_targets.len()),
        });
    }
}
