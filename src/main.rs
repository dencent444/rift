// Suppress lints that apply to generated/structural code patterns in this codebase.
// too_many_arguments: Kerberos ASN.1 constructors and LDAP queries require many params.
// type_complexity:    BloodHound archive type is intentionally complex.
// should_implement_trait: from_str helpers that are not FromStr impls by design.
// dead_code: many exploit-mode functions are defined but not yet wired to CLI args.
#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::should_implement_trait,
    dead_code
)]

mod args;
mod bloodhound;
mod creds;
mod db;
mod discovery;
mod exec;
mod finding;
mod hw;
mod kerberos;
mod ldap;
mod modes;
mod output;
mod recon;
mod report;
mod sarif;
mod smb;
#[cfg(test)]
mod tests;
mod ui;

use args::Args;
use clap::{CommandFactory, Parser};
use modes::{
    run_auto_mode, run_check_mode, run_enum_users_mode, run_exploit_mode, run_scan_mode,
    run_spray_mode,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Show help when invoked with no meaningful arguments (like nmap)
    if std::env::args().len() == 1 {
        let _ = Args::command().print_help();
        eprintln!();
        std::process::exit(0);
    }

    let args = Args::parse();
    let cli = output::Output::new(args.json);

    if args.show_banner {
        ui::print_banner(&args);
        return Ok(());
    }

    // Clear recovered secrets (ntds dumps, PFX, tool logs) left in /tmp by prior runs.
    exec::purge_stale_work_dirs();

    let mut args = args;

    // DC auto-discovery when --dc not provided
    if args.dc.is_none() {
        if let Some(ref domain) = args.domain.clone() {
            if !args.json && !args.quiet {
                cli.info(&format!("Resolving DC for {}...", domain));
            }
            if let Some(dc) = discovery::find_dc(domain).await {
                if !args.json && !args.quiet {
                    cli.ok(&format!("DC auto-discovered: {}", dc));
                }
                args.dc = Some(dc);
            }
        }
    }

    ui::print_start_line(&args);

    let creds = creds::load(&args)?;

    // --check: pre-flight connectivity and credential validation
    if args.check {
        return run_check_mode(&args, &creds).await;
    }

    // Kerberos password spray mode - standalone, does not run a full scan
    if args.spray_password.is_some() && args.spray_users.is_some() {
        return run_spray_mode(&args).await;
    }

    // Kerberos username enumeration mode (no credentials needed)
    if let Some(ref users_file) = args.enum_users.clone() {
        return run_enum_users_mode(&args, users_file).await;
    }

    // Auto mode: autonomous scan -> exploit -> re-scan loop
    if args.auto {
        let mut auto_creds = creds.clone();
        return run_auto_mode(&args, &mut auto_creds).await;
    }

    // Exploitation mode: run a specific technique after (or instead of) full scan
    if args.exploit {
        return run_exploit_mode(&args).await;
    }

    if creds.is_empty() && args.level >= 2 {
        cli.err("No credentials - L2+ requires auth. Use -u/-p or --creds-file <file>");
        std::process::exit(1);
    }

    run_scan_mode(&args, &creds, &cli).await
}
