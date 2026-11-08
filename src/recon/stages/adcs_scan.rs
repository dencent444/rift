use super::super::*;

pub(in super::super) async fn run(
    args: &Args,
    cred: &Credential,
    domain: &str,
    result: &mut ScanResult,
    out: &Output,
) {
    // AD CS enumeration (also at L3+ since it's LDAP-only)
    out.section("L3 - AD Certificate Services");
    let dc_for_adcs = args.dc.as_deref().unwrap_or(&result.meta.dc).to_string();
    match crate::ldap::connect_with_args(&dc_for_adcs, cred, domain, args).await {
        Ok(mut ldap_adcs) => {
            match adcs::run(&mut ldap_adcs, domain, &dc_for_adcs, out).await {
                Ok(r) => {
                    let (status, note) = if !ldap_adcs.query_errors.is_empty() {
                        (l3::CheckResult::Partial, "CA enumeration had LDAP errors")
                    } else if r.cas.is_empty() {
                        (l3::CheckResult::Skipped, "No Certificate Authority found")
                    } else {
                        (l3::CheckResult::Complete, "")
                    };
                    result.check_status.push(l3::CheckStatus {
                        check: "adcs",
                        status,
                        note: note.into(),
                    });
                    result.adcs = Some(r);
                }
                Err(e) => {
                    out.warn(&format!("AD CS scan error: {}", e));
                    result.check_status.push(l3::CheckStatus {
                        check: "adcs",
                        status: l3::CheckResult::Failed,
                        note: e.to_string(),
                    });
                }
            }
            if !ldap_adcs.query_errors.is_empty() {
                result.check_status.push(l3::CheckStatus {
                    check: "adcs-ldap",
                    status: l3::CheckResult::Partial,
                    note: ldap_adcs.query_errors.join("; "),
                });
            }
            ldap_adcs.unbind().await;
        }
        Err(e) => {
            out.warn(&format!("AD CS: LDAP connect failed - {}", e));
            result.check_status.push(l3::CheckStatus {
                check: "adcs",
                status: l3::CheckResult::Failed,
                note: e.to_string(),
            });
        }
    }
}
