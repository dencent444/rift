use super::*;

/// Certificate-Enrollment extended right GUID.
const ENROLL_GUID: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
/// CT_FLAG_PEND_ALL_REQUESTS - manager approval required.
const CT_FLAG_PEND_ALL_REQUESTS: u32 = 0x0000_0002;

/// Whether a low-privileged principal can enroll in this template, based on the
/// binary security descriptor. Returns None when the SD was not returned (ACL
/// not readable -> enrollability unknown).
fn low_priv_can_enroll(sd_bytes: Option<&Vec<u8>>) -> Option<bool> {
    let sd = sd_bytes?;
    let aces = crate::recon::sddl::parse_dacl(sd);
    Some(aces.iter().any(|ace| {
        let low = ace.trustee_sid == "S-1-5-11"      // Authenticated Users
            || ace.trustee_sid == "S-1-1-0"          // Everyone
            || ace.trustee_sid.ends_with("-513"); // Domain Users
        if !low {
            return false;
        }
        let generic = ace.mask
            & (crate::recon::sddl::RIGHT_GENERIC_ALL | crate::recon::sddl::RIGHT_GENERIC_WRITE)
            != 0;
        let enroll = ace.mask & crate::recon::sddl::RIGHT_DS_CONTROL_ACCESS != 0
            && ace.object_type_guid.as_deref() == Some(ENROLL_GUID);
        generic || enroll
    }))
}

/// ESC15 / EKUwu (CVE-2024-49019): on a CA that lacks the November 2024 fix, an
/// enrollee of a **schema version 1** template can inject arbitrary application
/// policies (e.g. Client Authentication) into the request, because V1 templates
/// carry no application-policy attribute for the CA to enforce. The template's
/// own EKU is irrelevant - the attacker supplies their own.
///
/// The CA patch state cannot be read over LDAP, so this is reported as a
/// candidate to verify, never a confirmed vulnerability.
/// Per-template ESC15 decision: a schema-version-1 template with no manager
/// approval that a low-priv principal can enroll in (or whose ACL is unreadable).
fn is_esc15_candidate(schema_ver: u32, enroll_flag: u32, sd: Option<&Vec<u8>>) -> bool {
    if schema_ver != 1 {
        return false; // EKUwu only applies to V1 templates
    }
    if enroll_flag & CT_FLAG_PEND_ALL_REQUESTS != 0 {
        return false; // manager approval blocks the path
    }
    low_priv_can_enroll(sd).unwrap_or(true) // SD unreadable -> unknown, treat as candidate
}

pub(super) async fn check_esc15(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    let entries = ctx
        .ldap
        .search(
            "(objectClass=pKICertificateTemplate)",
            vec![
                "cn",
                "msPKI-Template-Schema-Version",
                "msPKI-Enrollment-Flag",
                "nTSecurityDescriptor",
            ],
        )
        .await
        .unwrap_or_default();

    let mut candidates: Vec<String> = Vec::new();
    for e in &entries {
        let cn = match attr_first(e, "cn") {
            Some(c) => c,
            None => continue,
        };
        let schema_ver: u32 = attr_first(e, "msPKI-Template-Schema-Version")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let enroll_flag = attr_first(e, "msPKI-Enrollment-Flag")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0) as u32;
        let sd = e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first());
        if is_esc15_candidate(schema_ver, enroll_flag, sd) {
            candidates.push(cn);
        }
    }

    let vuln = !candidates.is_empty();
    CveFinding {
        cve: "CVE-2024-49019",
        name: "ESC15/EKUwu (AD CS V1 template application-policy injection)",
        severity: "HIGH",
        potentially_vulnerable: vuln,
        note: if vuln {
            format!(
                "Schema v1 template(s) enrollable without manager approval: {:?}. Exploitable only if the issuing CA lacks the Nov 2024 fix - verify the CA build before acting.",
                candidates
            )
        } else {
            "No enrollable schema v1 templates found".into()
        },
        exploit_cmd: if vuln {
            Some(format!(
                "certipy req -u user@{domain} -p <password> -dc-ip {dc} -ca '<CA>' -template '<V1_TEMPLATE>' -application-policies '1.3.6.1.5.5.7.3.2'",
                domain = ctx.domain, dc = ctx.dc
            ))
        } else {
            None
        },
        // CA patch state is unknown from LDAP, so never claim more than POSSIBLE.
        confidence: "POSSIBLE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_template_is_not_esc15() {
        // EKUwu does not apply to schema version 2+
        assert!(!is_esc15_candidate(2, 0, None));
    }

    #[test]
    fn v1_with_manager_approval_is_not_esc15() {
        assert!(!is_esc15_candidate(1, CT_FLAG_PEND_ALL_REQUESTS, None));
    }

    #[test]
    fn v1_no_approval_unreadable_acl_is_candidate() {
        // SD unreadable -> enrollability unknown -> treat as candidate to verify
        assert!(is_esc15_candidate(1, 0, None));
    }

    #[test]
    fn v1_enrollable_by_domain_users_is_candidate() {
        // SD granting Domain Users (RID 513) the enrollment extended right
        let sd = make_sd_with_enroll_ace("S-1-5-21-1-2-3-513");
        assert!(is_esc15_candidate(1, 0, Some(&sd)));
    }

    #[test]
    fn v1_enrollable_only_by_admins_is_not_candidate() {
        // SD granting only Domain Admins (RID 512) -> low-priv cannot enroll
        let sd = make_sd_with_enroll_ace("S-1-5-21-1-2-3-512");
        assert!(!is_esc15_candidate(1, 0, Some(&sd)));
    }

    /// Build a self-relative SD with one object-ACE granting the enrollment
    /// extended right (ControlAccess + enroll GUID) to the given SID string.
    fn make_sd_with_enroll_ace(sid_str: &str) -> Vec<u8> {
        let sid = sid_bytes(sid_str);
        let guid = guid_bytes(ENROLL_GUID);
        // Object ACE: header(4) + mask(4) + flags(4) + ObjectType GUID(16) + SID
        let ace_body_len = 4 + 4 + 16 + sid.len();
        let ace_size = 4 + ace_body_len;
        let mut ace = Vec::new();
        ace.push(0x05); // ACCESS_ALLOWED_OBJECT_ACE_TYPE
        ace.push(0x00); // flags
        ace.extend_from_slice(&(ace_size as u16).to_le_bytes());
        ace.extend_from_slice(&crate::recon::sddl::RIGHT_DS_CONTROL_ACCESS.to_le_bytes());
        ace.extend_from_slice(&1u32.to_le_bytes()); // ACE flags: object-type present
        ace.extend_from_slice(&guid);
        ace.extend_from_slice(&sid);

        let mut acl = vec![0x02, 0x00];
        let acl_size = 8 + ace.len();
        acl.extend_from_slice(&(acl_size as u16).to_le_bytes());
        acl.extend_from_slice(&1u16.to_le_bytes());
        acl.extend_from_slice(&[0, 0]);
        acl.extend_from_slice(&ace);

        let mut sd = vec![0x01, 0x00];
        sd.extend_from_slice(&0x8004u16.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&20u32.to_le_bytes());
        sd.extend_from_slice(&acl);
        sd
    }

    fn sid_bytes(s: &str) -> Vec<u8> {
        let parts: Vec<&str> = s.trim_start_matches("S-").split('-').collect();
        let rev: u8 = parts[0].parse().unwrap();
        let auth: u64 = parts[1].parse().unwrap();
        let subs: Vec<u32> = parts[2..].iter().map(|p| p.parse().unwrap()).collect();
        let mut out = vec![rev, subs.len() as u8];
        out.extend_from_slice(&auth.to_be_bytes()[2..]); // 6-byte authority
        for sub in subs {
            out.extend_from_slice(&sub.to_le_bytes());
        }
        out
    }

    fn guid_bytes(g: &str) -> Vec<u8> {
        let hex: String = g.chars().filter(|c| *c != '-').collect();
        let raw: Vec<u8> = (0..16)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        // format_guid reads bytes in mixed endianness; mirror its layout so the
        // GUID round-trips to ENROLL_GUID.
        vec![
            raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6], raw[8], raw[9],
            raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]
    }
}
