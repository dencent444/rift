use super::*;

/// ACL abuse detection: scan high-value objects for non-admin write ACEs.
/// Checks nTSecurityDescriptor on: Domain Admins, Enterprise Admins, krbtgt, Domain NC head.
/// Looks for WriteDacl/WriteOwner/GenericAll/GenericWrite ACEs.
pub(in super::super) async fn check_acl_abuse(
    ldap: &mut LdapClient,
    _domain: &str,
    out: &Output,
) -> (Vec<AclFinding>, bool) {
    // Well-known SID prefixes for built-in admins (skip these as expected)
    const SKIP_TRUSTEES: &[&str] = crate::recon::sddl::SKIP_SID_PREFIXES;

    // High-value object filters to scan
    const HV_FILTERS: &[(&str, &str)] = &[
        ("(cn=Domain Admins)", "Domain Admins group"),
        ("(cn=Enterprise Admins)", "Enterprise Admins group"),
        ("(cn=krbtgt)", "krbtgt account"),
        ("(cn=Administrators)", "Administrators group"),
        ("(objectClass=domain)", "Domain NC"),
    ];

    let mut findings = Vec::new();
    let mut complete = true;

    for (filter, label) in HV_FILTERS {
        let entries = match ldap
            .search(filter, vec!["distinguishedName", "nTSecurityDescriptor"])
            .await
        {
            Ok(e) => e,
            Err(e) => {
                complete = false;
                out.warn(&format!(
                    "[acl-scan] LDAP search for {} failed: {} - ACL check incomplete",
                    label, e
                ));
                continue;
            }
        };

        for e in &entries {
            let dn = attr_first(e, "distinguishedName").unwrap_or_default();

            // nTSecurityDescriptor is a binary attribute (bin_attrs) in AD.
            // Text-only attr_first always returns nothing - use bin_attrs.
            let sd_bytes = e
                .bin_attrs
                .get("nTSecurityDescriptor")
                .and_then(|v| v.first());
            let Some(sd) = sd_bytes else {
                complete = false;
                out.warn(&format!(
                    "[acl-scan] {} has no readable security descriptor",
                    label
                ));
                continue;
            };

            let aces = crate::recon::sddl::parse_dacl(sd);
            for ace in &aces {
                if !matches!(
                    ace.ace_type,
                    crate::recon::sddl::AceType::Allow | crate::recon::sddl::AceType::AllowObject
                ) {
                    continue;
                }

                // ForceChangePassword: CONTROL_ACCESS on GUID 00299570-246d-11d0-a768-00aa006e0529
                const FORCE_CHANGE_PASS_GUID: &str = "00299570-246d-11d0-a768-00aa006e0529";
                let is_force_change = (ace.mask & crate::recon::sddl::RIGHT_DS_CONTROL_ACCESS != 0)
                    && ace.object_type_guid.as_deref() == Some(FORCE_CHANGE_PASS_GUID);

                if !is_force_change && !crate::recon::sddl::has_dangerous_rights(ace) {
                    continue;
                }

                // Skip well-known admin SIDs (absolute)
                let is_skip = SKIP_TRUSTEES.iter().any(|s| ace.trustee_sid.starts_with(s));
                if is_skip {
                    continue;
                }
                // Skip standard admin domain RIDs: -512 DA, -516 DC, -519 EA, -520 Group Policy Owners
                // -521 RODCs, -526 Key Admins, -527 Enterprise Key Admins
                let rid: Option<u32> = ace
                    .trustee_sid
                    .rsplit('-')
                    .next()
                    .and_then(|r| r.parse().ok());
                if matches!(
                    rid,
                    Some(512)
                        | Some(516)
                        | Some(519)
                        | Some(520)
                        | Some(521)
                        | Some(526)
                        | Some(527)
                ) {
                    continue;
                }
                // Skip S-1-5-10 (Self) - standard for all AD objects to modify their own properties
                if ace.trustee_sid == "S-1-5-10" {
                    continue;
                }

                let right_name = if is_force_change {
                    "ForceChangePassword"
                } else {
                    crate::recon::sddl::rights_name(ace.mask)
                };
                let trustee_display = crate::recon::sddl::display_sid(&ace.trustee_sid);
                if is_force_change {
                    out.critical(&format!("[ACL] {} has ForceChangePassword on {} - reset password without knowing current", trustee_display, label));
                    out.finding("  Exploit:", &format!("net rpc password <target_user> 'NewPass123!' -U '<domain>/{}'%'<pass>' -S {}", trustee_display, label));
                } else {
                    out.warn(&format!(
                        "[ACL] {} has {} on {}",
                        trustee_display, right_name, label
                    ));
                }
                findings.push(AclFinding {
                    object_dn: dn.clone(),
                    trustee: trustee_display,
                    trustee_sid: ace.trustee_sid.clone(),
                    right: right_name.into(),
                    note: format!("Non-admin write ACE on {}", label),
                });
            }
        }
    }

    if findings.is_empty() {
        out.info("ACL scan on high-value objects: no obvious non-admin write ACEs found");
    } else {
        out.critical(&format!(
            "ACL abuse: {} dangerous ACE(s) on high-value objects",
            findings.len()
        ));
        out.info("  Use BloodHound ACL analysis for comprehensive coverage");
    }

    (findings, complete)
}
