use super::*;

pub(super) fn append(result: &ScanResult, dc: &str, suggestions: &mut Vec<AttackSuggestion>) {
    // WinRM open - suggest shell access
    let winrm_open = result.ports.iter().any(|p| p.port == 5985 && p.open)
        || result.ports.iter().any(|p| p.port == 5986 && p.open);
    if winrm_open {
        suggestions.push(AttackSuggestion {
            id: "winrm-shell",
            title: "WinRM open - remote shell possible",
            severity: "HIGH",
            tool: "evil-winrm / nxc",
            command: format!("evil-winrm -i {dc} -u user -p 'pass'", dc = dc),
            why:
                "WinRM (5985/5986) is open - if credentials are valid, PS remoting shell available"
                    .into(),
        });
    }
}
