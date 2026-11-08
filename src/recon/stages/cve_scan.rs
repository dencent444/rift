use super::super::*;

pub(in super::super) async fn run(
    args: &Args,
    cred: &Credential,
    domain: &str,
    dc: &str,
    result: &mut ScanResult,
    out: &Output,
) {
    // CVE checks (L3+: needs LDAP + SMB probe)
    if !dc.is_empty() {
        out.section("L3 - CVE Checks");
        match crate::ldap::connect_with_args(dc, cred, domain, args).await {
            Ok(mut ldap_cve) => {
                let mut ctx = cve::CveCheckContext {
                    dc,
                    domain,
                    ldap: &mut ldap_cve,
                    smb_port: args.smb_port,
                    _kerberos_port: args.kerberos_port,
                    out,
                };
                result.cve_findings = cve::run_checks(&mut ctx).await;
                if !ldap_cve.query_errors.is_empty() {
                    result.check_status.push(l3::CheckStatus {
                        check: "cve-ldap",
                        status: l3::CheckResult::Partial,
                        note: ldap_cve.query_errors.join("; "),
                    });
                }
                ldap_cve.unbind().await;
            }
            Err(e) => {
                out.warn(&format!("CVE checks: LDAP bind failed - {}", e));
                result.check_status.push(l3::CheckStatus {
                    check: "cve",
                    status: l3::CheckResult::Failed,
                    note: e.to_string(),
                });
            }
        }
        out.section_end();
    }
}
