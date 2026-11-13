use super::*;

pub(super) async fn check(
    ldap: &mut LdapClient,
    result: &mut AdcsResult,
    domain: &str,
    dc: &str,
    out: &Output,
) -> bool {
    // Enumerate certificate templates
    let tmpl_base = format!("CN=Certificate Templates,{}", ldap.pki_dn());
    let tmpl_attrs = vec![
        "cn",
        "displayName",
        "msPKI-Certificate-Name-Flag",
        "msPKI-Enrollment-Flag",
        "pKIExtendedKeyUsage",
        "msPKI-RA-Signature",
        "nTSecurityDescriptor",
    ];

    let templates = match ldap
        .search_base(
            &tmpl_base,
            "(objectClass=pKICertificateTemplate)",
            tmpl_attrs,
        )
        .await
    {
        Ok(e) => e,
        Err(e) => {
            out.warn(&format!("Template enumeration failed: {}", e));
            return false;
        }
    };

    out.info(&format!("Certificate templates found: {}", templates.len()));

    for tmpl in &templates {
        let name_flag = attr_first(tmpl, "msPKI-Certificate-Name-Flag")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(0) as u32;
        let enroll_flag = attr_first(tmpl, "msPKI-Enrollment-Flag")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(0) as u32;
        let ekus = attr_all(tmpl, "pKIExtendedKeyUsage");
        let ra_sig = attr_first(tmpl, "msPKI-RA-Signature")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);

        let name = attr_first(tmpl, "cn").unwrap_or_default();
        let manager_approval = enroll_flag & CT_FLAG_PEND_ALL_REQUESTS != 0;
        let allows_subject = name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT != 0;
        let allows_san = name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT != 0;

        // A template can only be enrolled if a CA actually publishes it. If CA
        // enumeration returned nothing we cannot confirm publication, so ESC1/2/3
        // are not asserted - an unpublished template is not an attack path.
        let published = result
            .cas
            .iter()
            .any(|ca| ca.templates.iter().any(|t| t.eq_ignore_ascii_case(&name)));

        // Check enrollment permission: Authenticated Users (S-1-5-11) or Domain Users (S-1-5-21-...-513)
        // must have Certificate-Enrollment extended right (GUID 0e10c968-78fb-11d2-90d4-00c04f79dc55)
        // or GenericAll/WriteDacl for the template to be reachable.
        let low_priv_can_enroll = tmpl
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|sd| {
                let aces = crate::recon::sddl::parse_dacl(sd);
                aces.iter().any(|ace| {
                    // S-1-5-11 = Authenticated Users; check for enrollment CR or GenericAll
                    let is_auth_users = ace.trustee_sid == "S-1-5-11";
                    let is_domain_users = ace.trustee_sid.ends_with("-513"); // relative ID 513 = Domain Users
                    let is_everyone = ace.trustee_sid == "S-1-1-0";
                    let is_low_priv = is_auth_users || is_domain_users || is_everyone;
                    if !is_low_priv {
                        return false;
                    }
                    // Check: GenericAll, GenericWrite, or Certificate-Enrollment GUID
                    let has_generic = ace.mask
                        & (crate::recon::sddl::RIGHT_GENERIC_ALL
                            | crate::recon::sddl::RIGHT_GENERIC_WRITE)
                        != 0;
                    let has_enroll_guid = ace.object_type_guid.as_deref()
                        == Some("0e10c968-78fb-11d2-90d4-00c04f79dc55");
                    let has_cr = ace.mask & crate::recon::sddl::RIGHT_DS_CONTROL_ACCESS != 0
                        && has_enroll_guid;
                    has_generic || has_cr
                })
            })
            .unwrap_or(false); // SD not readable -> enrollability unconfirmed, do not assert

        let has_client_auth = ekus
            .iter()
            .any(|e| e == OID_CLIENT_AUTH || e == OID_SMART_CARD_LOGON || e == OID_PKINIT_CLIENT);
        let has_any_purpose = ekus.iter().any(|e| e == OID_ANY_PURPOSE);
        let no_eku = ekus.is_empty();
        let is_enroll_agent = ekus.iter().any(|e| e == OID_ENROLLMENT_AGENT);
        let no_sec_ext = enroll_flag & CT_FLAG_NO_SECURITY_EXTENSION != 0;

        // ESC1: Enrollee supplies subject + no approval + client auth EKU
        // Also requires that low-privilege principals (Authenticated Users / Domain Users) can enroll.
        if published
            && (allows_subject || allows_san)
            && !manager_approval
            && has_client_auth
            && ra_sig == 0
            && low_priv_can_enroll
        {
            let cmd = build_certipy_cmd(domain, dc, &name, "ESC1");
            let finding = EscFinding {
                esc: "ESC1".into(),
                template: name.clone(),
                ca: result.cas.first().map(|c| c.name.clone()),
                severity: "CRITICAL",
                description: format!(
                    "Template '{}' allows enrollee to specify SAN/Subject with client auth EKU and no manager approval - arbitrary certificate impersonation",
                    name
                ),
                attack_cmd: Some(cmd),
            };
            out.critical(&format!("[ESC1] {}", name));
            result.esc1.push(finding);
        }

        // ESC2: Any-purpose EKU or no EKU
        if published && (has_any_purpose || no_eku) && !manager_approval && low_priv_can_enroll {
            let finding = EscFinding {
                esc: "ESC2".into(),
                template: name.clone(),
                ca: result.cas.first().map(|c| c.name.clone()),
                severity: "HIGH",
                description: format!(
                    "Template '{}' has Any-Purpose EKU or no EKU - can be used for client auth",
                    name
                ),
                attack_cmd: Some(build_certipy_cmd(domain, dc, &name, "ESC2")),
            };
            out.warn(&format!("[ESC2] {}", name));
            result.esc2.push(finding);
        }

        // ESC3: Enrollment Agent template (can request on behalf of others)
        if published && is_enroll_agent && !manager_approval && ra_sig == 0 && low_priv_can_enroll {
            let finding = EscFinding {
                esc: "ESC3".into(),
                template: name.clone(),
                ca: result.cas.first().map(|c| c.name.clone()),
                severity: "HIGH",
                description: format!(
                    "Template '{}' is an Enrollment Agent template - can enroll on behalf of any user",
                    name
                ),
                attack_cmd: None,
            };
            out.warn(&format!("[ESC3] {}", name));
            result.esc3.push(finding);
        }

        // ESC9: template has CT_FLAG_NO_SECURITY_EXTENSION (no SID in cert)
        // This is a template-level flag. ESC16 is a separate CA-wide policy
        // (the CA disables the SID security extension for all requests) and is
        // not detectable from a template object, so it is not claimed here.
        if no_sec_ext && has_client_auth {
            let finding = EscFinding {
                esc: "ESC9".into(),
                template: name.clone(),
                ca: result.cas.first().map(|c| c.name.clone()),
                severity: "MEDIUM",
                description: format!(
                    "Template '{}' has CT_FLAG_NO_SECURITY_EXTENSION - issued certs lack the SID extension (GenericWrite on the target may allow UPN mapping)",
                    name
                ),
                attack_cmd: None,
            };
            out.warn(&format!("[ESC9] {}", name));
            result.esc9_esc16.push(finding);
        }

        // ESC15 / EKUwu (CVE-2024-49019) is detected in src/recon/cve/esc15.rs
        // against schema-version-1 templates. Empty / Any-Purpose EKU here is the
        // ESC2 case handled above - it is not ESC15.
    }

    true
}

fn build_certipy_cmd(domain: &str, dc: &str, template: &str, _esc: &str) -> String {
    format!(
        "certipy find -u user@{domain} -p pass -dc-ip {dc} -stdout -vulnerable\n\
         certipy req  -u user@{domain} -p pass -dc-ip {dc} -ca '<CA_NAME>' -template '{tmpl}'",
        domain = domain,
        dc = dc,
        tmpl = template
    )
}
