use super::*;

/// Kerberos delegation detection: unconstrained and constrained.
///
/// Unconstrained (TRUSTED_FOR_DELEGATION 0x80000):
/// Any service ticket sent to this host includes the user's TGT - if attacker controls
/// the host, they capture TGTs from all authenticating users (PrinterBug/PetitPotam coerce).
///
/// Constrained (msDS-AllowedToDelegateTo set, optionally TRUSTED_TO_AUTH_FOR_DELEGATION):
/// Protocol transition (S4U2Self+S4U2Proxy) lets the service impersonate any user to
/// the listed target services without that user's password.
pub async fn check_delegation(
    ldap: &mut LdapClient,
    out: &Output,
) -> (Vec<DelegationAccount>, Vec<DelegationAccount>) {
    const UAC_TRUSTED_FOR_DELEG: u32 = 0x0008_0000;
    const UAC_TRUSTED_TO_AUTH_DELEG: u32 = 0x0100_0000;
    const UAC_ACCOUNTDISABLE: u32 = 0x0000_0002;
    const UAC_SERVER_TRUST: u32 = 0x0000_2000; // Domain Controller

    let entries = ldap
        .search_paged(
            "(|(objectClass=user)(objectClass=computer))",
            vec![
                "cn",
                "sAMAccountName",
                "objectClass",
                "userAccountControl",
                "msDS-AllowedToDelegateTo",
            ],
        )
        .await
        .unwrap_or_default();

    let mut unconstrained: Vec<DelegationAccount> = Vec::new();
    let mut constrained: Vec<DelegationAccount> = Vec::new();

    for e in &entries {
        let uac: u32 = attr_first(e, "userAccountControl")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        // Skip disabled accounts
        if uac & UAC_ACCOUNTDISABLE != 0 {
            continue;
        }
        // Skip Domain Controllers (expected to have unconstrained)
        if uac & UAC_SERVER_TRUST != 0 {
            continue;
        }

        let name = attr_first(e, "sAMAccountName")
            .or_else(|| attr_first(e, "cn"))
            .unwrap_or_default();
        let is_computer = attr_all(e, "objectClass").iter().any(|c| c == "computer");

        // Unconstrained delegation
        if uac & UAC_TRUSTED_FOR_DELEG != 0 {
            let dtype = "unconstrained";
            out.critical(&format!(
                "Unconstrained delegation: {} [{}] - any user authenticating here sends their TGT",
                name,
                if is_computer { "computer" } else { "user" }
            ));
            out.finding(
                "  Coerce auth:",
                "printerbug.py <cred> <dc> <this-host>  -> capture TGT with Rubeus/responder",
            );
            unconstrained.push(DelegationAccount {
                name: name.clone(),
                sam_account_name: name.clone(),
                is_computer,
                deleg_type: dtype.into(),
                allowed_targets: vec![],
            });
        }

        // Constrained delegation
        let targets = attr_all(e, "msDS-AllowedToDelegateTo");
        if !targets.is_empty() {
            let with_ptt = uac & UAC_TRUSTED_TO_AUTH_DELEG != 0;
            let dtype = if with_ptt {
                "constrained-with-ptt"
            } else {
                "constrained"
            };
            if with_ptt {
                out.critical(&format!(
                    "Constrained delegation (S4U2Self+S4U2Proxy): {} -> {} target(s) - can impersonate any user",
                    name, targets.len()
                ));
            } else {
                out.warn(&format!(
                    "Constrained delegation: {} -> {} target(s)",
                    name,
                    targets.len()
                ));
            }
            for t in &targets {
                out.finding("  -> target:", t);
            }
            constrained.push(DelegationAccount {
                name: name.clone(),
                sam_account_name: name.clone(),
                is_computer,
                deleg_type: dtype.into(),
                allowed_targets: targets,
            });
        }
    }

    if unconstrained.is_empty() && constrained.is_empty() {
        out.ok("Delegation: no non-DC accounts with unconstrained or constrained delegation found");
    } else {
        if !unconstrained.is_empty() {
            out.critical(&format!(
                "Delegation summary: {} unconstrained (TGT theft via coercion), {} constrained",
                unconstrained.len(),
                constrained.len()
            ));
        }
    }

    (unconstrained, constrained)
}
