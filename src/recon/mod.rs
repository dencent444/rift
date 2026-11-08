use crate::args::Args;
use crate::creds::Credential;
use crate::output::Output;
use anyhow::Result;
use serde::Serialize;

pub mod adcs;
pub mod chains;
pub mod cve;
pub mod l1;
pub mod l2;
pub mod l3;
pub mod l4;
pub mod l5;
pub mod sddl;
pub mod signing;
pub mod spray;

mod anonymous;
mod findings;
mod multi_cred;
mod stages;
mod summary;
mod types;

use anonymous::asrep_roast_no_creds;
pub use findings::build_unified_findings;
use multi_cred::multi_cred_per_account;
use summary::{build_summary, print_summary};
pub use types::*;

pub async fn run(args: &Args, creds: &[Credential]) -> Result<ScanResult> {
    let out = Output::new_with_color(args.json, args.no_color);
    let dc = args.dc.as_deref().unwrap_or("").to_string();
    let dom = args.domain.as_deref().unwrap_or("").to_string();

    let mut result = ScanResult {
        meta: ScanMeta {
            level: args.level,
            dc: dc.clone(),
            domain: dom.clone(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            accounts_used: creds.iter().map(|c| c.username.clone()).collect(),
        },
        ..Default::default()
    };

    // Timing profile banner - shown at all levels so the user knows the scan speed
    {
        let (ldap_delay_ms, probe_timeout_ms, _) = args.timing();
        if args.stealth {
            out.warn("STEALTH MODE active: LDAP page size=100, query jitter 100-500ms, high-noise probes skipped");
        } else if let Some(ref t) = args.noise {
            out.info(&format!(
                "Timing profile {} - LDAP delay {}ms, probe timeout {}ms",
                t.to_uppercase(),
                ldap_delay_ms,
                probe_timeout_ms
            ));
        } else if args.rate_limit_ms > 0 {
            out.info(&format!(
                "Rate limit: {}ms between LDAP queries",
                args.rate_limit_ms
            ));
        }
    }

    // L1 - always
    out.section("L1 - Discovery");
    let (ports, domain_info) = l1::run(args, &out).await?;
    result.ports = ports;

    // Resolve effective domain: CLI arg takes priority, then auto-detected from rootDSE
    let effective_domain = args
        .domain
        .clone()
        .or_else(|| domain_info.as_ref().and_then(|d| d.detected_domain.clone()));

    if let Some(ref detected) = effective_domain {
        if args.domain.is_none() {
            out.ok(&format!("Auto-detected domain: {}", detected));
            result.meta.domain = detected.clone();
        }
    }
    result.domain_info = domain_info;
    out.section_end();

    // Unauthenticated AS-REP roasting (L1): try common usernames for DONT_REQUIRE_PREAUTH
    // No credentials needed - Kerberos protocol allows AS-REQ without pre-auth if flag is set.
    if !dc.is_empty() {
        if let Some(ref dom) = result
            .meta
            .domain
            .is_empty()
            .then_some(())
            .and(None::<String>)
            .or_else(|| Some(result.meta.domain.clone()).filter(|d| !d.is_empty()))
            .or_else(|| args.domain.clone())
        {
            asrep_roast_no_creds(&dc, args.kerberos_port, dom, &mut result, &out).await;
        }
    }

    if args.level < 2 {
        build_summary(&mut result);
        return Ok(result);
    }

    if creds.is_empty() {
        out.warn("L2+ requires credentials - use -u/-p, --u1/--p1, or --creds-file");
        return Ok(result);
    }

    // Additional stealth warning for L2+ (Kerberoast/AS-REP produce noisy events)
    if args.stealth {
        out.warn("Noisy operations still included: Kerberoast (EID 4769), AS-REP (EID 4768) - use -L2 to avoid");
    }

    let cred = &creds[0];

    // If domain still unknown after L1, we cannot do authenticated LDAP
    let effective_domain = match effective_domain {
        Some(d) => d,
        None => {
            out.warn("Domain unknown - provide --domain to continue past L1");
            return Ok(result);
        }
    };

    // Warn if using plaintext LDAP (port 389) - credentials sent in cleartext.
    if !args.use_ldaps {
        out.warn("Using plaintext LDAP (port 389) - credentials sent in cleartext. Use --use-ldaps for TLS.");
    }

    stages::basic::run(args, cred, creds, &effective_domain, &dc, &mut result, &out).await?;

    if args.level < 3 {
        build_summary(&mut result);
        return Ok(result);
    }

    stages::deep::run(args, cred, &effective_domain, &dc, &mut result, &out).await?;

    stages::adcs_scan::run(args, cred, &effective_domain, &mut result, &out).await;

    stages::cve_scan::run(args, cred, &effective_domain, &dc, &mut result, &out).await;

    if args.level < 4 {
        // Multi-cred: run TGS + ACL checks for additional accounts at L3
        multi_cred_per_account(&mut result, args, creds, &dc, &effective_domain, &out).await;
        build_summary(&mut result);
        print_summary(&result, &out);
        result.attack_suggestions = chains::generate(&result, &dc, &effective_domain, &out);
        result.unified_findings = build_unified_findings(&result);
        return Ok(result);
    }

    stages::shares::run(args, cred, &effective_domain, &mut result, &out).await?;

    if args.level < 5 {
        multi_cred_per_account(&mut result, args, creds, &dc, &effective_domain, &out).await;
        build_summary(&mut result);
        print_summary(&result, &out);
        result.attack_suggestions = chains::generate(&result, &dc, &effective_domain, &out);
        result.unified_findings = build_unified_findings(&result);
        return Ok(result);
    }

    stages::advanced::run(args, cred, &effective_domain, &mut result, &out).await?;

    // Multi-credential: run per-account privilege-sensitive checks for extra accounts
    multi_cred_per_account(&mut result, args, creds, &dc, &effective_domain, &out).await;
    if let Some(ref l5) = result.l5 {
        result.check_status.extend(l5.check_status.iter().cloned());
    }

    build_summary(&mut result);
    print_summary(&result, &out);
    result.attack_suggestions = chains::generate(&result, &dc, &effective_domain, &out);
    result.unified_findings = build_unified_findings(&result);

    Ok(result)
}
