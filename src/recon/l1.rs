use crate::args::{Args, PortConfig};
use crate::ldap::base_dn_to_domain;
use crate::output::Output;
use anyhow::Result;
use std::time::Duration;

// Default probe timeout - overridden by --probe-timeout-ms
const PROBE_TIMEOUT_MS: u64 = 3000;

mod enumeration;
mod ports;
mod rootdse;
mod types;

use enumeration::{run_spray, run_user_enum};
use ports::probe_ports;
use rootdse::{query_rootdse, query_rootdse_anonymous};
pub use types::*;

pub async fn run(args: &Args, out: &Output) -> Result<(Vec<PortFinding>, Option<DomainInfo>)> {
    let dc = match &args.dc {
        Some(dc) => dc.clone(),
        None => {
            out.warn("No --dc specified - skipping port probes (use --dc <IP> to enable)");
            if let Some(ref domain) = args.domain {
                let di = query_rootdse_anonymous(domain, args.ldap_port, out).await;
                return Ok((vec![], di));
            }
            return Ok((vec![], None));
        }
    };

    let ports = PortConfig::from_args(args);

    out.info(&format!("Probing DC: {}", dc));

    let (_, probe_timeout_ms, _) = args.timing();
    let findings = probe_ports(&dc, &ports, probe_timeout_ms, out).await;

    let domain_info = match args.domain.as_deref() {
        Some(domain) => query_rootdse(&dc, args.ldap_port, domain, out).await,
        None => query_rootdse_anonymous(&dc, args.ldap_port, out).await,
    };

    // Username enumeration via Kerberos (--enum-users FILE), runs at L1 - no creds needed
    if let Some(ref path) = args.enum_users {
        if let Some(dom) = args.domain.as_ref().or_else(|| {
            domain_info
                .as_ref()
                .and_then(|d| d.detected_domain.as_ref())
        }) {
            run_user_enum(&dc, args.kerberos_port, dom, path, out).await;
        } else {
            out.warn("--enum-users requires --domain (or auto-detected domain from rootDSE)");
        }
    }

    // Password spray via Kerberos (--spray-users FILE --spray-password PASS)
    if let (Some(ref users_path), Some(ref password)) = (&args.spray_users, &args.spray_password) {
        let dom_opt = args
            .domain
            .clone()
            .or_else(|| domain_info.as_ref().and_then(|d| d.detected_domain.clone()));
        if let Some(dom) = dom_opt {
            run_spray(
                &dc,
                args.kerberos_port,
                &dom,
                users_path,
                password,
                args.spray_delay_secs,
                args.spray_dry_run,
                out,
            )
            .await;
        } else {
            out.warn("--spray-users requires --domain (or auto-detected domain from rootDSE)");
        }
    } else if args.spray_users.is_some() {
        out.warn("--spray-users requires --spray-password");
    }

    Ok((findings, domain_info))
}
