use super::*;

/// ESC13: Check if any issuance policy OID is linked to a Universal group
/// via msDS-OIDToGroupLink. Enrollment yields group membership -> priv esc.
pub(super) async fn check_esc13(
    ldap: &mut LdapClient,
    domain: &str,
    _dc: &str,
    cas: &[CertAuthorityInfo],
    findings: &mut Vec<EscFinding>,
    out: &Output,
) {
    if cas.is_empty() {
        return;
    }

    // Query OID container for policies with msDS-OIDToGroupLink set
    let oid_base = format!(
        "CN=OID,CN=Public Key Services,CN=Services,{}",
        ldap.config_dn()
    );
    let oid_attrs = vec![
        "cn",
        "displayName",
        "msPKI-Cert-Template-OID",
        "msDS-OIDToGroupLink",
    ];

    let oid_entries = match ldap
        .search_base(&oid_base, "(msDS-OIDToGroupLink=*)", oid_attrs)
        .await
    {
        Ok(e) if !e.is_empty() => e,
        _ => return,
    };

    // Also enumerate templates to find which reference these OIDs
    let tmpl_base = format!("CN=Certificate Templates,{}", ldap.pki_dn());
    let tmpl_attrs = vec!["cn", "msPKI-Certificate-Policy", "msPKI-Enrollment-Flag"];
    let templates = ldap
        .search_base(
            &tmpl_base,
            "(objectClass=pKICertificateTemplate)",
            tmpl_attrs,
        )
        .await
        .unwrap_or_default();

    for oid_entry in &oid_entries {
        let policy_name = attr_first(oid_entry, "displayName")
            .or_else(|| attr_first(oid_entry, "cn"))
            .unwrap_or_default();
        let group_dn = attr_first(oid_entry, "msDS-OIDToGroupLink").unwrap_or_default();
        let oid_val = attr_first(oid_entry, "msPKI-Cert-Template-OID").unwrap_or_default();

        // Find templates referencing this OID that are also published by a CA and
        // not gated by manager approval. An unpublished template cannot be enrolled,
        // so it is not an ESC13 path.
        let linked_templates: Vec<String> = templates
            .iter()
            .filter(|t| {
                let manager_approval = attr_first(t, "msPKI-Enrollment-Flag")
                    .and_then(|v| v.parse::<u32>().ok())
                    .map(|f| f & CT_FLAG_PEND_ALL_REQUESTS != 0)
                    .unwrap_or(false);
                if manager_approval {
                    return false;
                }
                let references_oid = attr_all(t, "msPKI-Certificate-Policy")
                    .iter()
                    .any(|p| p == &oid_val);
                let published = attr_first(t, "cn")
                    .map(|cn| {
                        cas.iter()
                            .any(|ca| ca.templates.iter().any(|pt| pt.eq_ignore_ascii_case(&cn)))
                    })
                    .unwrap_or(false);
                references_oid && published
            })
            .filter_map(|t| attr_first(t, "cn"))
            .collect();

        if linked_templates.is_empty() {
            continue;
        }

        let group_cn = group_dn
            .split(',')
            .next()
            .unwrap_or(&group_dn)
            .trim_start_matches("CN=")
            .to_string();

        for tmpl_name in linked_templates {
            let finding = EscFinding {
                esc: "ESC13".into(),
                template: tmpl_name.clone(),
                ca: cas.first().map(|c| c.name.clone()),
                severity: "HIGH",
                description: format!(
                    "Template '{}' has issuance policy '{}' linked to group '{}' via AMA - enrollment yields group membership",
                    tmpl_name, policy_name, group_cn
                ),
                attack_cmd: Some(format!(
                    "# Enroll cert with this template, then use PKINIT/Schannel to authenticate\n\
                     certipy req -u user@{domain} -p pass -ca '<CA>' -template {tmpl}\n\
                     certipy auth -pfx user.pfx -dc-ip <DC_IP>",
                    domain = domain, tmpl = tmpl_name
                )),
            };
            out.warn(&format!(
                "[ESC13] Template '{}' - AMA policy links to group '{}'",
                tmpl_name, group_cn
            ));
            findings.push(finding);
        }
    }
}
