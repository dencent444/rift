use crate::ldap::LdapClient;
use crate::output::Output;
use anyhow::Result;

/// LAPS deployment check: distinguishes Windows LAPS (Server 2019+/2022) from legacy LAPS (MCS).
/// Also checks partial deployment - computers without LAPS are spray targets.
pub(super) async fn check_laps(ldap: &mut LdapClient, out: &Output) -> Result<bool> {
    // Paged counts: a non-paged search caps at 1000, which would under-count
    // coverage in a large domain. Text-only attributes, so no bin_attrs tradeoff.
    let total_computers: usize = ldap
        .search_paged("(objectClass=computer)", vec!["sAMAccountName"])
        .await?
        .len();

    // Windows LAPS (ms-LAPS-Password, Server 2019+ built-in)
    let win_laps_count = ldap
        .search_paged(
            "(&(objectClass=computer)(msLAPS-PasswordExpirationTime=*))",
            vec!["sAMAccountName"],
        )
        .await?
        .len();

    // Legacy Microsoft LAPS (ms-Mcs-AdmPwd extension) - use the expiration time attribute
    // which is readable by all, not the password attribute which is confidential.
    let legacy_laps_count = ldap
        .search_paged(
            "(&(objectClass=computer)(ms-Mcs-AdmPwdExpirationTime=*))",
            vec!["sAMAccountName"],
        )
        .await?
        .len();

    let total_covered = win_laps_count + legacy_laps_count;
    let deployed = total_covered > 0;

    if deployed {
        if win_laps_count > 0 {
            out.ok(&format!(
                "Windows LAPS: {} computer(s) managed",
                win_laps_count
            ));
        }
        if legacy_laps_count > 0 {
            out.ok(&format!(
                "Legacy LAPS (ms-Mcs-AdmPwd): {} computer(s) managed",
                legacy_laps_count
            ));
        }
        if total_covered < total_computers {
            let uncovered = total_computers - total_covered;
            out.warn(&format!(
                "Partial LAPS: {}/{} computers lack LAPS - {} targets for local admin spray",
                uncovered, total_computers, uncovered
            ));
        }
    } else {
        out.warn(&format!(
            "LAPS not detected on any of {} computer(s) - local admin passwords likely reused",
            total_computers
        ));
        out.info(
            "  Lateral movement risk: 'pass-the-hash' or spray local admin across all machines",
        );
    }
    Ok(deployed)
}
