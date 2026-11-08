use super::super::*;

pub(in super::super) async fn run(
    args: &Args,
    cred: &Credential,
    domain: &str,
    result: &mut ScanResult,
    out: &Output,
) -> Result<()> {
    // L5
    out.section("L5 - Advanced / Privilege Checks");
    let l5 = l5::run(args, cred, domain, out).await?;
    result.l5 = Some(l5);
    out.section_end();

    Ok(())
}
