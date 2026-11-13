use super::*;

pub(super) async fn check(
    _ldap: &mut LdapClient,
    result: &mut AdcsResult,
    _domain: &str,
    out: &Output,
) {
    // ESC6: CA with EDITF_ATTRIBUTESUBJECTALTNAME2
    // This setting lives in the CA's policy registry (certutil -getreg
    // policy\EditFlags), not in an LDAP attribute. The pKIEnrollmentService
    // `flags` field is a different value, so reading it cannot confirm ESC6 and
    // produced false CRITICALs. We cannot read the registry over LDAP, so this
    // is reported as a manual check rather than asserted.
    for ca in &result.cas {
        out.info(&format!(
            "[ESC6] CA '{}' - verify on the CA host: certutil -getreg policy\\EditFlags (EDITF_ATTRIBUTESUBJECTALTNAME2). Not determinable from LDAP.",
            ca.name
        ));
    }
}
