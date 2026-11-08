use super::*;

/// Run privilege-sensitive L3/L5 checks for all credentials after the first.
/// Global results (L2 user/group/computer, CVE, signing, AD CS) are not repeated -
/// only TGS hashes, ACL findings and L5 privilege checks differ per account.
pub(super) async fn multi_cred_per_account(
    result: &mut ScanResult,
    args: &crate::args::Args,
    creds: &[crate::creds::Credential],
    dc: &str,
    domain: &str,
    out: &Output,
) {
    if creds.len() <= 1 {
        return;
    }

    let existing_tgs: std::collections::HashSet<String> =
        result.tgs_hashes.iter().cloned().collect();
    let existing_acl: std::collections::HashSet<String> = result
        .acl_findings
        .iter()
        .map(|f| format!("{}:{}", f.trustee_sid, f.object_dn))
        .collect();

    for extra_cred in &creds[1..] {
        out.section(&format!("Multi-cred - {}", extra_cred.username));
        out.info(
            "Per-account checks only: TGS hashes + ACL findings (global enumeration from primary)",
        );

        if args.level >= 3 {
            match crate::ldap::connect_with_args(dc, extra_cred, domain, args).await {
                Ok(mut ldap_extra) => {
                    let extra_l3 =
                        l3::run_kerberoast_only(args, extra_cred, domain, dc, &mut ldap_extra, out)
                            .await;
                    for hash in extra_l3.tgs_hashes {
                        if !existing_tgs.contains(&hash) {
                            out.ok(&format!("  [{}] new TGS hash", extra_cred.username));
                            result.tgs_hashes.push(hash);
                        }
                    }
                    for acl in extra_l3.acl_findings {
                        let key = format!("{}:{}", acl.trustee_sid, acl.object_dn);
                        if !existing_acl.contains(&key) {
                            result.acl_findings.push(acl);
                        }
                    }
                    if !ldap_extra.query_errors.is_empty() {
                        result.check_status.push(l3::CheckStatus {
                            check: "multi-cred-ldap",
                            status: l3::CheckResult::Partial,
                            note: format!(
                                "{}: {}",
                                extra_cred.username,
                                ldap_extra.query_errors.join("; ")
                            ),
                        });
                    }
                    ldap_extra.unbind().await;
                }
                Err(e) => {
                    out.warn(&format!(
                        "  [{}] LDAP bind failed: {}",
                        extra_cred.username, e
                    ));
                    result.check_status.push(l3::CheckStatus {
                        check: "multi-cred-ldap",
                        status: l3::CheckResult::Failed,
                        note: format!("{}: {}", extra_cred.username, e),
                    });
                }
            }
        }

        if args.level >= 5 {
            match l5::run(args, extra_cred, domain, out).await {
                Ok(extra_l5) => {
                    if let Some(ref mut base_l5) = result.l5 {
                        base_l5.merge_from(extra_l5, &extra_cred.username);
                    }
                }
                Err(e) => out.warn(&format!("  [{}] L5 error: {}", extra_cred.username, e)),
            }
        }
        out.section_end();
    }
}
