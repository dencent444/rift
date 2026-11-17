use super::ScanResult;
use crate::output::Output;
/// Attack chain suggestions: based on scan findings, suggest actionable next steps.
/// Each suggestion includes a tool name, description, and ready-to-use command line.
use serde::Serialize;

/// Shell-safe single-quote: wraps the value in single quotes and escapes embedded single quotes.
/// Prevents shell injection when LDAP-derived values (template names, CA names, SPNs) are
/// embedded in suggested command strings.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[derive(Debug, Serialize, Clone)]
pub struct AttackSuggestion {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub tool: &'static str,
    pub command: String,
    pub why: String,
}

mod adcs;
mod adminsdholder;
mod asrep;
mod coercion;
mod constrained;
mod cve;
mod dcsync;
mod delegation;
mod dns_admins;
mod exchange;
mod kerberoast;
mod l5_backdoors;
mod l5_posture;
mod laps;
mod legacy;
mod maq;
mod no_laps;
mod protected_users;
mod pth;
mod relay;
mod render;
mod shadow_creds;
mod sid_history;
mod spooler;
mod unconstrained;
mod webdav;
mod winrm;

pub fn generate(
    result: &ScanResult,
    dc: &str,
    domain: &str,
    out: &Output,
) -> Vec<AttackSuggestion> {
    let mut suggestions = Vec::new();
    asrep::append(result, &mut suggestions);
    kerberoast::append(result, dc, domain, &mut suggestions);
    adcs::append(result, dc, domain, &mut suggestions);
    l5_posture::append(result, dc, domain, &mut suggestions);
    relay::append(result, dc, &mut suggestions);
    delegation::append(result, dc, domain, &mut suggestions);
    exchange::append(result, dc, domain, &mut suggestions);
    dcsync::append(result, dc, domain, &mut suggestions);
    winrm::append(result, dc, &mut suggestions);
    maq::append(result, dc, domain, &mut suggestions);
    pth::append(result, dc, domain, &mut suggestions);
    legacy::append(result, dc, &mut suggestions);
    cve::append(result, &mut suggestions);
    coercion::append(result, dc, domain, &mut suggestions);
    dns_admins::append(result, dc, &mut suggestions);
    adminsdholder::append(result, &mut suggestions);
    l5_backdoors::append(result, dc, domain, &mut suggestions);
    sid_history::append(result, dc, domain, &mut suggestions);
    webdav::append(result, dc, &mut suggestions);
    spooler::append(result, dc, domain, &mut suggestions);
    protected_users::append(result, dc, &mut suggestions);
    unconstrained::append(result, dc, &mut suggestions);
    constrained::append(result, dc, domain, &mut suggestions);
    laps::append(result, dc, domain, &mut suggestions);
    shadow_creds::append(result, dc, domain, &mut suggestions);
    no_laps::append(result, dc, &mut suggestions);
    render::print(&suggestions, out);
    suggestions
}
