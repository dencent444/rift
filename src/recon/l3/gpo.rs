use super::*;

pub(super) async fn enum_gpos(ldap: &mut LdapClient, out: &Output) -> Result<Vec<GpoInfo>> {
    let attrs = vec!["cn", "displayName", "gPCFileSysPath", "versionNumber"];
    let entries = ldap
        .search("(objectClass=groupPolicyContainer)", attrs)
        .await?;

    let gpos: Vec<GpoInfo> = entries
        .iter()
        .map(|e| GpoInfo {
            name: attr_first(e, "cn").unwrap_or_default(),
            display_name: attr_first(e, "displayName"),
            path: attr_first(e, "gPCFileSysPath"),
            version: attr_first(e, "versionNumber"),
        })
        .collect();

    out.ok(&format!("GPOs found: {}", gpos.len()));
    for g in &gpos {
        let name = g.display_name.as_deref().unwrap_or(&g.name);
        if let Some(ref path) = g.path {
            // SYSVOL paths can be browsed anonymously from Linux via smbclient
            out.finding(name, &format!("SYSVOL: {}", path));
        }
    }
    out.info("GPO abuse: check write rights with 'bloodhound' or 'Get-GPOReport'; SYSVOL writable -> priv esc");
    Ok(gpos)
}

/// Locate Group Policy Preferences XML files that may contain cpassword,
/// then read their content to verify actual cpassword attributes are present.
pub(super) async fn check_gpp_xml_candidates(
    dc: &str,
    domain: &str,
    cred: &Credential,
    out: &Output,
) -> CheckResult {
    let result = crate::smb::sysvol::check_gpp_cpasswords(
        &crate::smb::sysvol::SmbclientSource,
        dc,
        domain,
        cred,
    )
    .await;

    // Log any read errors (access denied, etc.) as info
    for err in &result.read_errors {
        out.info(&format!("GPP: {}", err));
    }

    if result.candidates.is_empty() && !result.read_errors.is_empty() {
        out.warn("GPP cpassword: SYSVOL listing failed - status unknown");
        return CheckResult::Failed;
    }
    if result.candidates.is_empty() {
        out.ok("GPP cpassword (MS14-025): no GPP XML files found in SYSVOL");
        return CheckResult::Complete;
    }

    if result.cpassword_hits.is_empty() {
        if result.content_checked {
            // Read the files but found no cpassword - not vulnerable
            out.ok(&format!(
                "GPP cpassword: {} XML file(s) found, no cpassword attributes detected",
                result.candidates.len()
            ));
        } else {
            // Could not read content - honest about what we know
            out.warn(&format!(
                "GPP cpassword: {} XML candidate(s) found ({}) - content NOT verified (use gpp-decrypt to inspect manually)",
                result.candidates.len(),
                result.candidates.join(", ")
            ));
        }
    } else {
        // Actual cpassword attributes found
        out.critical(&format!(
            "GPP cpassword (MS14-025): {} hit(s) in {} file(s) - CONFIRMED VULNERABLE",
            result.cpassword_hits.len(),
            result.candidates.len()
        ));
        for hit in &result.cpassword_hits {
            let user_part = hit.username.as_deref().unwrap_or("(unknown)");
            out.finding("  File:", &hit.filename);
            out.finding("  Username:", user_part);
            if let Some(ref plain) = hit.plaintext_password {
                out.critical(&format!("  Cleartext password: {}", plain));
            } else {
                out.finding(
                    "  cpassword:",
                    &hit.cpassword[..hit.cpassword.len().min(48)],
                );
                out.finding(
                    "  Decrypt:",
                    &format!(
                        "gpp-decrypt '{}'",
                        &hit.cpassword[..hit.cpassword.len().min(64)]
                    ),
                );
            }
        }
        out.warn(
            "  Reference: MS14-025 / CVE-2014-1812 - Microsoft fixed this but GPP XML may persist",
        );
    }
    if result.content_checked {
        CheckResult::Complete
    } else {
        CheckResult::Partial
    }
}

/// GPO abuse detection:
/// - GPOs with broad edit rights (WriteDacl/WriteOwner/GenericWrite) for non-admin accounts
/// - Looks for GPOs where the gPCFileSysPath points to a SYSVOL location with potential misconfig
/// - Reports GPOs linked to Domain Controllers OU or domain root (high impact targets)
pub(super) async fn check_gpo_abuse(ldap: &mut LdapClient, _domain: &str, out: &Output) {
    // Query all GPOs with their link targets via gpLink attribute on domain/OU objects
    let domain_links = ldap
        .search("(gpLink=*)", vec!["distinguishedName", "gpLink", "name"])
        .await
        .unwrap_or_default();

    let mut dc_ou_gpos: Vec<String> = Vec::new();
    let mut domain_root_gpos: Vec<String> = Vec::new();

    for e in &domain_links {
        let dn = crate::ldap::attr_first(e, "distinguishedName").unwrap_or_default();
        let gp = crate::ldap::attr_first(e, "gpLink").unwrap_or_default();
        let name = crate::ldap::attr_first(e, "name").unwrap_or_default();

        let dn_lower = dn.to_lowercase();
        let is_dc_ou = dn_lower.contains("ou=domain controllers");
        let is_root = !dn_lower.contains("ou=") && dn_lower.starts_with("dc=");

        if !is_dc_ou && !is_root {
            continue;
        }

        // Parse gpLink: [{LDAP://CN={GUID},CN=Policies,CN=System,...;0}]
        for part in gp.split('[') {
            if let Some(guid_start) = part.find('{') {
                if let Some(guid_end) = part.find('}') {
                    let guid = &part[guid_start..=guid_end];
                    if is_dc_ou {
                        dc_ou_gpos.push(format!("{} (linked to '{}')", guid, name));
                    }
                    if is_root {
                        domain_root_gpos.push(format!("{} (linked to '{}')", guid, name));
                    }
                }
            }
        }
    }

    if !dc_ou_gpos.is_empty() {
        out.warn(&format!(
            "GPOs linked to Domain Controllers OU: {} GPO(s)",
            dc_ou_gpos.len()
        ));
        out.info("  If non-admins have GPO write rights -> escalation to DC via scheduled task/logon script");
        for g in &dc_ou_gpos {
            out.finding("  [DC-OU GPO]", g);
        }
    }

    if !domain_root_gpos.is_empty() {
        out.warn(&format!(
            "GPOs linked to domain root: {} GPO(s)",
            domain_root_gpos.len()
        ));
        out.info("  Domain-root GPOs apply to all computers - high-value target for GPO abuse");
        for g in &domain_root_gpos {
            out.finding("  [Root GPO]", g);
        }
    }

    // Check for GPOs where non-admins have modify rights (querying CN=Policies)
    let policy_entries = ldap
        .search(
            "(objectClass=groupPolicyContainer)",
            vec![
                "displayName",
                "cn",
                "gPCFileSysPath",
                "nTSecurityDescriptor",
            ],
        )
        .await
        .unwrap_or_default();

    let mut writable_gpos = 0usize;
    for e in &policy_entries {
        let display = crate::ldap::attr_first(e, "displayName").unwrap_or_default();
        // nTSecurityDescriptor is binary - decode the DACL from bin_attrs and look
        // for a dangerous write right held by a non-privileged trustee.
        let sd = match e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
        {
            Some(b) => b,
            None => continue, // ACL not readable -> cannot assert, stay silent
        };
        let aces = crate::recon::sddl::parse_dacl(sd);
        let denied: std::collections::HashSet<&str> = aces
            .iter()
            .filter(|a| {
                matches!(
                    a.ace_type,
                    crate::recon::sddl::AceType::Deny | crate::recon::sddl::AceType::DenyObject
                )
            })
            .filter(|a| crate::recon::sddl::has_dangerous_rights(a))
            .map(|a| a.trustee_sid.as_str())
            .collect();
        let has_nonadmin_write = aces.iter().any(|a| {
            matches!(
                a.ace_type,
                crate::recon::sddl::AceType::Allow | crate::recon::sddl::AceType::AllowObject
            ) && crate::recon::sddl::has_dangerous_rights(a)
                && !crate::recon::sddl::is_privileged_sid(&a.trustee_sid)
                && !denied.contains(a.trustee_sid.as_str())
        });
        if has_nonadmin_write {
            writable_gpos += 1;
            out.warn(&format!(
                "[GPO-write] '{}' - non-admin write ACE detected",
                display
            ));
        }
    }

    if writable_gpos > 0 {
        out.critical(&format!(
            "GPO write abuse: {} GPO(s) with potential non-admin modify rights",
            writable_gpos
        ));
        out.info("  Use SharpGPOAbuse or pyGPOAbuse to add scheduled task/computer startup script");
    } else {
        out.info(&format!(
            "GPO abuse check: {} GPOs scanned, no obvious write issues found",
            policy_entries.len()
        ));
    }
}
