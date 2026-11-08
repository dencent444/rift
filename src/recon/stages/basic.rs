use super::super::*;

pub(in super::super) async fn run(
    args: &Args,
    cred: &Credential,
    creds: &[Credential],
    domain: &str,
    dc: &str,
    result: &mut ScanResult,
    out: &Output,
) -> Result<()> {
    // L2
    out.section("L2 - Basic Enumeration");
    let l2 = l2::run(args, cred, domain, out).await?;
    result.users = l2.users;
    result.groups = l2.groups;
    result.computers = l2.computers;
    result.password_policy = l2.password_policy.clone();
    result.domain_trusts = l2.domain_trusts;
    if !l2.query_errors.is_empty() {
        result.check_status.push(l3::CheckStatus {
            check: "l2-ldap",
            status: l3::CheckResult::Partial,
            note: l2.query_errors.join("; "),
        });
    }

    out.section_end();

    // Spray safety analysis based on retrieved password policy
    if let (Some(cred), Some(ref pol)) = (creds.first(), &result.password_policy) {
        out.section("L2 - Password Spray Safety");
        let spray = spray::analyze(Some(pol), domain, dc, &cred.username, &cred.password, out);
        result.spray_safety = Some(spray);
        out.section_end();
    }

    Ok(())
}
