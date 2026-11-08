use crate::ldap::{attr_all, LdapClient};
use crate::output::Output;
use anyhow::Result;

/// Protected Users group membership - these accounts cannot use NTLM, RC4, or unconstrained delegation.
/// Useful to know which accounts are immune to certain attacks.
pub(super) async fn find_protected_users(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<String>> {
    let attrs = vec!["member"];
    let entries = ldap.search("(cn=Protected Users)", attrs).await?;
    let members: Vec<String> = entries.iter().flat_map(|e| attr_all(e, "member")).collect();

    if members.is_empty() {
        out.warn(
            "Protected Users group is empty - no accounts are protected from NTLM/RC4 downgrade",
        );
    } else {
        out.ok(&format!(
            "Protected Users group: {} member(s) - immune to NTLM, RC4, unconstrained delegation",
            members.len()
        ));
    }

    Ok(members)
}
