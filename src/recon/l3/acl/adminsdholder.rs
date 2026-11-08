use super::*;

/// AdminSDHolder backdoor detection.
///
/// AdminSDHolder (CN=AdminSDHolder,CN=System,DC=...) is the template whose DACL is propagated
/// to all protected group members every 60 minutes by SDProp. If an attacker adds themselves
/// to its DACL, they gain persistent rights on all DA/EA/etc. accounts even after removal.
///
/// We flag any trustee that is NOT:
/// - Domain Admins (RID 512), Enterprise Admins (519), Schema Admins (518)
/// - Domain Controllers group (516), SYSTEM (S-1-5-18), BUILTIN\Admins (S-1-5-32-544)
/// - Self (S-1-5-10), Creator Owner (S-1-3-0)
pub async fn check_adminsdholder(
    ldap: &mut LdapClient,
    domain: &str,
    out: &Output,
) -> Vec<AclFinding> {
    let adminsdholder_dn = {
        let dc_parts: String = domain
            .split('.')
            .map(|p| format!("DC={}", p))
            .collect::<Vec<_>>()
            .join(",");
        format!("CN=AdminSDHolder,CN=System,{}", dc_parts)
    };

    let entries = ldap
        .search_base(
            &adminsdholder_dn,
            "(objectClass=*)",
            vec!["nTSecurityDescriptor"],
        )
        .await
        .unwrap_or_default();

    if entries.is_empty() {
        out.info("AdminSDHolder: not found (unexpected - verify DN)");
        return vec![];
    }

    let mut backdoors: Vec<AclFinding> = Vec::new();

    for entry in &entries {
        let raw_sds = entry
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default();
        if raw_sds.is_empty() {
            continue;
        }

        let aces = crate::recon::sddl::parse_dacl(&raw_sds);

        for ace in &aces {
            if !matches!(
                ace.ace_type,
                crate::recon::sddl::AceType::Allow | crate::recon::sddl::AceType::AllowObject
            ) {
                continue;
            }
            if !crate::recon::sddl::has_dangerous_rights(ace) {
                continue;
            }

            let sid = &ace.trustee_sid;
            // Skip standard admin SIDs
            if sid == "S-1-5-18" || sid == "S-1-5-32-544" || sid == "S-1-5-10" || sid == "S-1-3-0" {
                continue;
            }
            let rid: Option<u32> = sid.rsplit('-').next().and_then(|r| r.parse().ok());
            if matches!(
                rid,
                Some(512) | Some(516) | Some(518) | Some(519) | Some(521) | Some(526) | Some(527)
            ) {
                continue;
            }

            let trustee_display = crate::recon::sddl::display_sid(sid);
            let right = crate::recon::sddl::rights_name(ace.mask);

            out.critical(&format!(
                "AdminSDHolder backdoor: {} has {} - will be propagated to all protected accounts every 60min",
                trustee_display, right
            ));
            out.finding("  Remove:", &format!(
                "dacledit.py -action remove -principal '{}' -target-dn '{}' '<domain>/<admin>:<pass>'",
                trustee_display, adminsdholder_dn
            ));

            backdoors.push(AclFinding {
                object_dn: adminsdholder_dn.clone(),
                trustee: trustee_display,
                trustee_sid: sid.clone(),
                right: right.into(),
                note: "AdminSDHolder DACL - propagated to all DA/EA/Schema Admin members".into(),
            });
        }
    }

    if backdoors.is_empty() {
        out.ok("AdminSDHolder: no unexpected ACEs found (no persistence backdoor detected)");
    } else {
        out.critical(&format!(
            "AdminSDHolder: {} suspicious ACE(s) - attacker has persistent rights on all protected accounts",
            backdoors.len()
        ));
    }

    backdoors
}
