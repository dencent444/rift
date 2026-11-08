#![allow(dead_code)]

use crate::args::Args;
use crate::creds::Credential;
use crate::output::Output;
use crate::recon::l3::{CheckResult, CheckStatus};
use anyhow::Result;

mod adminsdholder;
mod delegation;
mod gmsa;
mod kerberos_health;
mod laps;
mod protected_users;
mod replication;
mod shadow;
mod types;

use adminsdholder::find_adminsdholder_anomalies;
use delegation::{find_constrained_delegation, find_unconstrained_delegation};
use gmsa::check_gmsa;
use kerberos_health::{check_krbtgt_password_age, check_timeroasting_candidates};
use laps::check_laps;
use protected_users::find_protected_users;
use replication::find_dcsync_capable;
use shadow::{find_rbcd_backdoors, find_shadow_credentials};
pub use types::*;

pub async fn run(args: &Args, cred: &Credential, domain: &str, out: &Output) -> Result<L5Result> {
    let dc = args.dc.as_deref().unwrap_or("");

    let mut ldap = crate::ldap::connect_with_args(dc, cred, domain, args)
        .await
        .map_err(|e| {
            out.err(&format!("LDAP bind failed: {}", e));
            e
        })?;

    let mut result = L5Result::default();

    result.shadow_credentials = find_shadow_credentials(&mut ldap, out).await?;
    result.unconstrained_deleg = find_unconstrained_delegation(&mut ldap, out).await?;
    result.constrained_deleg = find_constrained_delegation(&mut ldap, out).await?;
    result.adminsdholder = find_adminsdholder_anomalies(&mut ldap, out).await?;
    result.protected_users = find_protected_users(&mut ldap, out).await?;
    match check_laps(&mut ldap, out).await {
        Ok(deployed) => result.laps_deployed = deployed,
        Err(e) => {
            out.warn(&format!("L5 LAPS check incomplete: {e}"));
            result.check_status.push(CheckStatus {
                check: "l5-laps",
                status: CheckResult::Failed,
                note: e.to_string(),
            });
        }
    }
    result.rbcd_backdoors = find_rbcd_backdoors(&mut ldap, out).await?;

    // DCSync rights: enumerate members of groups known to have replication rights
    result.dcsync_capable = find_dcsync_capable(&mut ldap, out).await?;

    // Golden Ticket indicators: krbtgt password age
    if let Err(e) = check_krbtgt_password_age(&mut ldap, out).await {
        out.warn(&format!("L5 krbtgt check incomplete: {e}"));
        result.check_status.push(CheckStatus {
            check: "l5-krbtgt",
            status: CheckResult::Failed,
            note: e.to_string(),
        });
    }

    // gMSA detection: group Managed Service Accounts and who can read their password
    if let Err(e) = check_gmsa(&mut ldap, out).await {
        out.warn(&format!("L5 gMSA check incomplete: {e}"));
        result.check_status.push(CheckStatus {
            check: "l5-gmsa",
            status: CheckResult::Failed,
            note: e.to_string(),
        });
    }

    // Timeroasting: computer accounts with PASSWD_NOTREQD flag - no password required
    if let Err(e) = check_timeroasting_candidates(&mut ldap, out).await {
        out.warn(&format!("L5 timeroasting check incomplete: {e}"));
        result.check_status.push(CheckStatus {
            check: "l5-timeroasting",
            status: CheckResult::Failed,
            note: e.to_string(),
        });
    }

    if !ldap.query_errors.is_empty() {
        result.check_status.push(CheckStatus {
            check: "l5-ldap",
            status: CheckResult::Partial,
            note: ldap.query_errors.join("; "),
        });
    }

    ldap.unbind().await;
    Ok(result)
}
