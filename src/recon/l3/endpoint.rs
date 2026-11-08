use super::*;

/// LAPS (Local Administrator Password Solution) deployment and readability check.
///
/// Probes two attribute names:
/// - ms-Mcs-AdmPwd  (legacy LAPS, stored in cleartext)
/// - msLAPS-Password (Windows LAPS v2, encrypted)
///
/// Returns (deployed, readable_computers):
/// deployed=true if any computer has either attribute present in the schema.
/// readable contains computer names where the current credential can read the plaintext.
pub(super) async fn check_laps(ldap: &mut LdapClient, out: &Output) -> (bool, Vec<String>) {
    // Try to read LAPS v1 attribute from computer objects
    let entries_v1 = ldap
        .search_paged(
            "(objectClass=computer)",
            vec!["cn", "ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime"],
        )
        .await
        .unwrap_or_default();

    // Non-paged search: msLAPS-EncryptedPassword is binary and arrives in
    // bin_attrs, which the streaming paged search does not populate.
    let entries_v2 = ldap
        .search(
            "(objectClass=computer)",
            vec!["cn", "msLAPS-Password", "msLAPS-EncryptedPassword"],
        )
        .await
        .unwrap_or_default();

    let mut deployed = false;
    let mut readable: Vec<String> = Vec::new();

    // LAPS v1 - ms-Mcs-AdmPwd contains plaintext password if readable
    for e in &entries_v1 {
        let name = attr_first(e, "cn").unwrap_or_default();
        if let Some(expiry) = attr_first(e, "ms-Mcs-AdmPwdExpirationTime") {
            // Attribute present and readable -> LAPS deployed and we can see the value
            deployed = true;
            if !expiry.is_empty() {
                // We can read the expiry -> likely readable
                if let Some(_pwd) = attr_first(e, "ms-Mcs-AdmPwd") {
                    out.critical(&format!(
                        "LAPS v1 password readable on {}: current account has GenericRead/ReadProperty on ms-Mcs-AdmPwd",
                        name
                    ));
                    readable.push(name.clone());
                } else {
                    // Expiry readable but password not returned - LAPS deployed, restricted
                    deployed = true;
                }
            }
        }
    }

    // LAPS v2 - msLAPS-Password (cleartext, text) / msLAPS-EncryptedPassword (binary)
    for e in &entries_v2 {
        let name = attr_first(e, "cn").unwrap_or_default();
        let has_cleartext = attr_first(e, "msLAPS-Password").is_some();
        let has_encrypted = e
            .bin_attrs
            .get("msLAPS-EncryptedPassword")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if has_cleartext || has_encrypted {
            deployed = true;
            if has_cleartext {
                out.critical(&format!(
                    "LAPS v2 password readable (cleartext) on {} - current account has ms-LAPS-Password read access",
                    name
                ));
                readable.push(name.clone());
            }
        }
    }

    if !deployed {
        // Check if any computer exists but has no LAPS attributes at all
        let any_computers = ldap
            .search_paged("(objectClass=computer)", vec!["cn"])
            .await
            .unwrap_or_default();
        if !any_computers.is_empty() {
            out.warn(&format!(
                "LAPS not detected on any of {} computer object(s) - local admin passwords may not be managed",
                any_computers.len()
            ));
        }
    } else if readable.is_empty() {
        out.ok(
            "LAPS deployed - password attributes present but not readable with current credential",
        );
    } else {
        out.critical(&format!(
            "LAPS: {} computer(s) have readable admin password(s) - use: Get-LAPSPassword or CrackMapExec --laps",
            readable.len()
        ));
    }

    (deployed, readable)
}

/// Shadow credentials detection: check for non-DC-written msDS-KeyCredentialLink entries.
///
/// Any value in msDS-KeyCredentialLink that was not written by a DC (Device Identifier
/// not matching domain controller) indicates a shadow credential attack or backdoor.
/// This is the write-primitive used by tools like pywhisker/certifried.
pub(super) async fn check_shadow_credentials(ldap: &mut LdapClient, out: &Output) -> Vec<String> {
    // Search users and computers with msDS-KeyCredentialLink set
    let filter = "(&(|(objectClass=user)(objectClass=computer))(msDS-KeyCredentialLink=*))";
    let entries = ldap
        .search_paged(
            filter,
            vec!["cn", "sAMAccountName", "msDS-KeyCredentialLink"],
        )
        .await
        .unwrap_or_default();

    let mut flagged: Vec<String> = Vec::new();

    for e in &entries {
        let name = attr_first(e, "sAMAccountName")
            .or_else(|| attr_first(e, "cn"))
            .unwrap_or_default();
        let values = attr_all(e, "msDS-KeyCredentialLink");
        if !values.is_empty() {
            out.critical(&format!(
                "Shadow credential: {} has {} msDS-KeyCredentialLink value(s) - potential pywhisker/certifried backdoor",
                name, values.len()
            ));
            out.finding("  Inspect with:", &format!("python3 pywhisker.py -d <domain> -u <admin> -p <pass> --target {} --action list", name));
            flagged.push(name);
        }
    }

    if flagged.is_empty() {
        out.ok("Shadow credentials: no msDS-KeyCredentialLink entries found");
    } else {
        out.critical(&format!(
            "Shadow credentials: {} account(s) with key credentials - verify each was set by a DC (device registration), not attacker",
            flagged.len()
        ));
    }

    flagged
}
