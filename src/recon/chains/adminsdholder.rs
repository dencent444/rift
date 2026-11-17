use super::*;

pub(super) fn append(result: &ScanResult, suggestions: &mut Vec<AttackSuggestion>) {
    // AdminSDHolder anomalies - accounts with orphaned DA-level ACLs
    if let Some(ref l5) = result.l5 {
        let orphans: Vec<_> = l5
            .adminsdholder
            .iter()
            .filter(|f| f.note.contains("removed") || f.note.contains("orphan") || f.enabled)
            .collect();
        if !orphans.is_empty() {
            let first = &orphans[0];
            suggestions.push(AttackSuggestion {
                id:       "adminsdholder-orphan",
                title:    "AdminSDHolder orphan - may have inherited DA-level ACLs",
                severity: "HIGH",
                tool:     "BloodHound / PowerView",
                command:  format!(
                    "# Check effective permissions on this account\nGet-ObjectAcl -SamAccountName '{acct}' -ResolveGUIDs | Select IdentityReference,ActiveDirectoryRights\n\
                    # If WriteDACL/GenericAll -> escalate\nAdd-DomainObjectAcl -TargetIdentity '{acct}' -PrincipalIdentity attacker -Rights DCSync",
                    acct = first.account
                ),
                why:      format!("'{}' has adminCount=1 but isn't in a privileged group - may retain ACLs from prior DA membership", first.account),
            });
        }
    }
}
