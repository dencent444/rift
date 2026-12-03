use super::*;
use crate::recon::sddl::{
    is_privileged_sid, parse_dacl, resolve_well_known_sid, rights_name, AceType, RIGHT_GENERIC_ALL,
    RIGHT_GENERIC_WRITE, RIGHT_WRITE_DACL, RIGHT_WRITE_OWNER,
};

/// Rights that let a trustee RECONFIGURE a certificate template into an ESC1
/// shape. Deliberately excludes the generic ADS WriteProperty right: default AD
/// CS templates grant Authenticated Users / Domain Users a property-write ACE as
/// part of normal (auto)enrollment, which is not ESC4 and was causing a flood of
/// false positives on built-in templates (User, Machine, EFS, ...).
const ESC4_RIGHTS: u32 =
    RIGHT_WRITE_DACL | RIGHT_WRITE_OWNER | RIGHT_GENERIC_ALL | RIGHT_GENERIC_WRITE;

fn esc4_dangerous(ace: &crate::recon::sddl::Ace) -> bool {
    ace.mask & ESC4_RIGHTS != 0
}

/// Pure decision: given a template's binary security descriptor, return the
/// first non-privileged trustee (SID) with a template-reconfiguration right and
/// the name of that right, or None. A Deny ACE on such a right for the same
/// trustee blocks the path. Kept separate from LDAP so it is unit-testable.
fn esc4_write_trustee(sd_bytes: &[u8]) -> Option<(String, &'static str)> {
    let aces = parse_dacl(sd_bytes);

    let denied: std::collections::HashSet<&str> = aces
        .iter()
        .filter(|a| matches!(a.ace_type, AceType::Deny | AceType::DenyObject))
        .filter(|a| esc4_dangerous(a))
        .map(|a| a.trustee_sid.as_str())
        .collect();

    for ace in &aces {
        if !matches!(ace.ace_type, AceType::Allow | AceType::AllowObject) {
            continue;
        }
        if !esc4_dangerous(ace) {
            continue;
        }
        let trustee = ace.trustee_sid.as_str();
        if is_privileged_sid(trustee) || denied.contains(trustee) {
            continue;
        }
        return Some((ace.trustee_sid.clone(), rights_name(ace.mask)));
    }
    None
}

pub(super) async fn check(
    ldap: &mut LdapClient,
    result: &mut AdcsResult,
    domain: &str,
    out: &Output,
) {
    // ESC4: Write permissions on certificate template
    // Any non-privileged principal with WriteDacl/WriteOwner/GenericWrite/
    // GenericAll on a template can rewrite it into an ESC1 config.
    let template_base = format!("CN=Certificate Templates,{}", ldap.pki_dn());
    let template_entries = match ldap
        .search_base(
            &template_base,
            "(objectClass=pKICertificateTemplate)",
            vec!["cn", "nTSecurityDescriptor"],
        )
        .await
    {
        Ok(e) => e,
        Err(_) => return,
    };

    for e in &template_entries {
        let tname = attr_first(e, "cn").unwrap_or_default();

        // nTSecurityDescriptor is binary - it lives in bin_attrs, never attr_first.
        let sd_bytes = match e
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
        {
            Some(b) => b,
            None => continue, // ACL not readable -> cannot assert ESC4, leave silent
        };

        let (trustee, right) = match esc4_write_trustee(sd_bytes) {
            Some(x) => x,
            None => continue,
        };

        let who = resolve_well_known_sid(&trustee).unwrap_or(&trustee);
        let finding = EscFinding {
            esc: "ESC4".into(),
            template: tname.clone(),
            ca: None,
            severity: "HIGH",
            description: format!(
                "Template '{}' grants {} to non-admin trustee {} - template can be rewritten into an ESC1 configuration",
                tname, right, who
            ),
            attack_cmd: Some(format!(
                "# As {who}: rewrite template to allow SAN + enroll, then request a cert as a privileged user\n\
                 certipy template -u user@{domain} -p <password> -template {tname} -save-old\n\
                 certipy req -u user@{domain} -p <password> -ca '<CA>' -template {tname} -upn admin@{domain}",
                who = who, domain = domain, tname = tname
            )),
        };
        out.warn(&format!(
            "[ESC4] Template '{}' - non-admin {} can write ({})",
            tname, who, right
        ));
        result.esc4.push(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a self-relative SECURITY_DESCRIPTOR with the given ACEs.
    /// Each ACE: (ace_type_byte, access_mask, sid_bytes).
    fn make_sd(aces: &[(u8, u32, Vec<u8>)]) -> Vec<u8> {
        let mut dacl = Vec::new();
        for (ty, mask, sid) in aces {
            let ace_size = 8 + sid.len(); // header(4) + mask(4) + sid
            dacl.push(*ty);
            dacl.push(0x00); // flags
            dacl.extend_from_slice(&(ace_size as u16).to_le_bytes());
            dacl.extend_from_slice(&mask.to_le_bytes());
            dacl.extend_from_slice(sid);
        }
        let mut acl = Vec::new();
        acl.push(0x02); // AclRevision
        acl.push(0x00); // Sbz1
        let acl_size = 8 + dacl.len();
        acl.extend_from_slice(&(acl_size as u16).to_le_bytes());
        acl.extend_from_slice(&(aces.len() as u16).to_le_bytes()); // AceCount
        acl.extend_from_slice(&[0, 0]); // Sbz2
        acl.extend_from_slice(&dacl);

        let mut sd = Vec::new();
        sd.push(0x01); // revision
        sd.push(0x00); // sbz1
        sd.extend_from_slice(&0x8004u16.to_le_bytes()); // control: self-relative + DACL present
        sd.extend_from_slice(&0u32.to_le_bytes()); // owner offset
        sd.extend_from_slice(&0u32.to_le_bytes()); // group offset
        sd.extend_from_slice(&0u32.to_le_bytes()); // sacl offset
        sd.extend_from_slice(&20u32.to_le_bytes()); // dacl offset
        sd.extend_from_slice(&acl);
        sd
    }

    /// S-1-5-21-1-2-3-<rid> as raw SID bytes.
    fn domain_sid(rid: u32) -> Vec<u8> {
        let mut s = vec![0x01, 0x05]; // rev, subauth count = 5
        s.extend_from_slice(&[0, 0, 0, 0, 0, 5]); // authority 5 (big-endian)
        for sub in [21u32, 1, 2, 3, rid] {
            s.extend_from_slice(&sub.to_le_bytes());
        }
        s
    }

    const WRITE_DACL: u32 = 0x0004_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const READ: u32 = 0x0002_0000; // not a write right

    #[test]
    fn non_admin_write_dacl_is_flagged() {
        let sd = make_sd(&[(0x00, WRITE_DACL, domain_sid(1105))]);
        let got = esc4_write_trustee(&sd).expect("should flag");
        assert_eq!(got.0, "S-1-5-21-1-2-3-1105");
        assert_eq!(got.1, "WriteDacl");
    }

    #[test]
    fn domain_admins_write_is_not_flagged() {
        // RID 512 = Domain Admins -> expected to control templates
        let sd = make_sd(&[(0x00, GENERIC_ALL, domain_sid(512))]);
        assert!(esc4_write_trustee(&sd).is_none());
    }

    #[test]
    fn deny_ace_blocks_the_path() {
        // Allow WriteDacl then Deny WriteDacl for the same non-admin trustee
        let sd = make_sd(&[
            (0x00, WRITE_DACL, domain_sid(1105)),
            (0x01, WRITE_DACL, domain_sid(1105)),
        ]);
        assert!(esc4_write_trustee(&sd).is_none());
    }

    #[test]
    fn read_only_ace_is_not_flagged() {
        let sd = make_sd(&[(0x00, READ, domain_sid(1105))]);
        assert!(esc4_write_trustee(&sd).is_none());
    }
}
