use super::*;

pub(super) fn build_summary(r: &mut ScanResult) {
    r.summary.relay_possible = r
        .signing
        .as_ref()
        .map(|s| s.relay_possible)
        .unwrap_or(false);
    r.summary.users_total = r.users.len();
    r.summary.users_enabled = r.users.iter().filter(|u| u.enabled).count();
    r.summary.computers_total = r.computers.len();
    r.summary.kerberoastable = r.kerberoastable_users.len();
    r.summary.asrep_roastable = r.asrep_roastable_users.len();
    r.summary.domain_trusts = r.domain_trusts.len();
    if let Some(ref adcs) = r.adcs {
        r.summary.adcs_critical = adcs.esc1.len() + adcs.esc6.len() + adcs.esc15.len();
        r.summary.adcs_high = adcs.esc2.len() + adcs.esc3.len() + adcs.esc4.len() + adcs.esc8.len();
    }
    // L3 delegation takes priority over L5 (L3 runs first and covers more objects)
    if !r.unconstrained_deleg.is_empty() || !r.constrained_deleg.is_empty() {
        r.summary.unconstrained_deleg = r.unconstrained_deleg.len();
        r.summary.constrained_deleg = r.constrained_deleg.len();
    } else if let Some(ref l5) = r.l5 {
        r.summary.unconstrained_deleg = l5.unconstrained_deleg.len();
        r.summary.constrained_deleg = l5.constrained_deleg.len();
    }
    // Count only findings with CRITICAL severity, not all potentially_vulnerable (which includes HIGH). (CA-P1)
    r.summary.cve_critical = r
        .cve_findings
        .iter()
        .filter(|f| f.potentially_vulnerable && f.severity == "CRITICAL")
        .count();
    r.summary.dangerous_groups = r.dangerous_rights.len();
}

pub(super) fn print_summary(r: &ScanResult, out: &Output) {
    out.summary_start();

    out.summary_row(
        "Users (total / enabled):",
        &format!("{} / {}", r.summary.users_total, r.summary.users_enabled),
        false,
    );
    out.summary_row("Computers:", &r.summary.computers_total.to_string(), false);

    if r.summary.domain_trusts > 0 {
        out.summary_row("Domain trusts:", &r.summary.domain_trusts.to_string(), true);
    }

    let kerb_label = if !r.tgs_hashes.is_empty() {
        format!(
            "{} ({} hashes)",
            r.summary.kerberoastable,
            r.tgs_hashes.len()
        )
    } else {
        r.summary.kerberoastable.to_string()
    };
    if r.summary.kerberoastable > 0 {
        out.summary_divider();
        out.summary_row("Kerberoastable:", &kerb_label, true);
    }

    let asrep_label = if !r.asrep_hashes.is_empty() {
        format!(
            "{} ({} hashes)",
            r.summary.asrep_roastable,
            r.asrep_hashes.len()
        )
    } else {
        r.summary.asrep_roastable.to_string()
    };
    if r.summary.asrep_roastable > 0 {
        out.summary_row("AS-REP roastable:", &asrep_label, true);
    }

    if r.adcs.is_some() {
        let crit = r.summary.adcs_critical;
        let high = r.summary.adcs_high;
        if crit > 0 || high > 0 {
            out.summary_divider();
            out.summary_row(
                "AD CS  crit / high:",
                &format!("{} / {}", crit, high),
                crit > 0,
            );
        }
    }

    if r.summary.relay_possible {
        out.summary_divider();
        out.summary_row("NTLM/LDAP relay:", "POSSIBLE", true);
        if let Some(ref sig) = r.signing {
            if !sig.relay_targets.is_empty() {
                out.summary_row(
                    "  relay targets:",
                    &format!("{} host(s) no SMB signing", sig.relay_targets.len()),
                    true,
                );
            }
        }
    }

    if r.summary.cve_critical > 0 {
        out.summary_divider();
        out.summary_row(
            "CVE potential:",
            &format!("{} CRITICAL", r.summary.cve_critical),
            true,
        );
        for cve in r.cve_findings.iter().filter(|f| f.potentially_vulnerable) {
            out.summary_row(&format!("  {}", cve.cve), cve.severity, true);
        }
    }

    if r.summary.unconstrained_deleg > 0 || r.summary.constrained_deleg > 0 {
        out.summary_divider();
        if r.summary.unconstrained_deleg > 0 {
            out.summary_row(
                "Unconstrained deleg:",
                &r.summary.unconstrained_deleg.to_string(),
                true,
            );
        }
        if r.summary.constrained_deleg > 0 {
            out.summary_row(
                "Constrained deleg:",
                &r.summary.constrained_deleg.to_string(),
                false,
            );
        }
    }

    if r.summary.dangerous_groups > 0 {
        out.summary_divider();
        out.summary_row(
            "Privileged group paths:",
            &format!("{} member(s)", r.summary.dangerous_groups),
            true,
        );
    }

    if !r.dns_records.is_empty() {
        out.summary_row("AD DNS records:", &r.dns_records.len().to_string(), false);
    }

    out.summary_end();
}
