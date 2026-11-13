use super::*;

pub(super) async fn enumerate(ldap: &mut LdapClient, result: &mut AdcsResult, out: &Output) {
    // Enumerate CAs
    let ca_base = format!("CN=Enrollment Services,{}", ldap.pki_dn());
    let ca_attrs = vec!["cn", "dNSHostName", "cACertificate", "certificateTemplates"];

    match ldap
        .search_base(&ca_base, "(objectClass=pKIEnrollmentService)", ca_attrs)
        .await
    {
        Ok(entries) => {
            for e in &entries {
                let name = attr_first(e, "cn").unwrap_or_default();
                let dns_name = attr_first(e, "dNSHostName");
                let templates = attr_all(e, "certificateTemplates");
                result.cas.push(CertAuthorityInfo {
                    name: name.clone(),
                    dns_name: dns_name.clone(),
                    dn: attr_first(e, "distinguishedName").unwrap_or_default(),
                    web_services: false, // checked via ESC8 below
                    templates,
                });
                out.ok(&format!(
                    "CA found: {}  ({})",
                    name,
                    dns_name.as_deref().unwrap_or("?")
                ));
            }
        }
        Err(e) => out.warn(&format!("CA enumeration failed: {}", e)),
    }
}
