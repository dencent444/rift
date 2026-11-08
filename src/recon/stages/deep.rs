use super::super::*;

pub(in super::super) async fn run(
    args: &Args,
    cred: &Credential,
    domain: &str,
    dc: &str,
    result: &mut ScanResult,
    out: &Output,
) -> Result<()> {
    // L3
    out.section("L3 - Deep LDAP / Kerberos / AD CS");
    let l3 = l3::run(args, cred, domain, out).await?;
    result.kerberoastable_users = l3.kerberoastable_users;
    result.asrep_roastable_users = l3.asrep_roastable_users;
    result.asrep_hashes = l3.asrep_hashes;
    result.tgs_hashes = l3.tgs_hashes;
    result.acl_findings = l3.acl_findings;
    result.gpos = l3.gpos;
    result.fgpps = l3.fgpps; // fine-grained password policies (CA-P1)
    result.machine_account_quota = l3.machine_account_quota;
    result.dangerous_rights = l3.dangerous_rights;
    result.dns_records = l3.dns_records;
    result.sites = l3.sites;
    result.sid_history = l3.sid_history;
    result.protected_users = l3.protected_users;
    result.spooler_exposed = l3.spooler_exposed;
    result.webdav_hosts = l3.webdav_hosts;
    result.laps_deployed = l3.laps_deployed;
    result.laps_readable = l3.laps_readable;
    result.shadow_cred_accounts = l3.shadow_cred_accounts;
    result.dcsync_rights = l3.dcsync_rights;
    result.unconstrained_deleg = l3.unconstrained_deleg;
    result.constrained_deleg = l3.constrained_deleg;
    result.adminsdholder_backdoors = l3.adminsdholder_backdoors;
    result.gmsa_accounts = l3.gmsa_accounts;
    result.gmsa_readable = l3.gmsa_readable;
    result.cred_hunt_hits = l3.cred_hunt_hits;
    result.efs_coerce_possible = l3.efs_coerce_possible;
    result.check_status.extend(l3.check_status);

    // Signing checks (L3+: LDAP port already open, SMB port known)
    if !dc.is_empty() {
        let mut sig = signing::check(dc, args.ldap_port, args.smb_port, out).await;

        // If relay looks possible, check a sample of computers for relay targets
        if sig.relay_possible && !result.computers.is_empty() {
            let hosts: Vec<String> = result
                .computers
                .iter()
                .filter(|c| c.enabled)
                .filter_map(|c| c.dns_name.clone())
                .take(20)
                .collect();
            sig.relay_targets = signing::find_relay_targets(&hosts, args.smb_port, out).await;
        }

        result.signing = Some(sig);
    }

    out.section_end();

    Ok(())
}
