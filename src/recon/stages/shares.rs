use super::super::*;

pub(in super::super) async fn run(
    args: &Args,
    cred: &Credential,
    domain: &str,
    result: &mut ScanResult,
    out: &Output,
) -> Result<()> {
    // L4
    out.section("L4 - Shares & BloodHound");
    let l4 = l4::run(args, cred, domain, out).await?;
    result.shares = l4.shares;
    result.sessions = l4.sessions;
    result.bloodhound_zip_path = l4.bloodhound_zip_path;
    result.check_status.extend(l4.check_status);
    out.section_end();

    Ok(())
}
