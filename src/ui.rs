//! Minimal terminal output - nmap-style: one start line, no decorations, no colors.

use crate::args::Args;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Print "Starting rift vX.X on <dc> at <time>" - equivalent to nmap's first line.
pub fn print_start_line(args: &Args) {
    if args.json || args.quiet {
        return;
    }
    let dc = args.dc.as_deref().unwrap_or("?");
    let domain = args.domain.as_deref().unwrap_or("?");
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC");
    eprintln!(
        "\nStarting rift v{} at {} - DC: {}  domain: {}  level: L{}",
        VERSION, now, dc, domain, args.level
    );
}

/// Print the startup banner (name, version, one-line description) and return.
/// Used by `--show-banner`, which prints this and exits without scanning.
pub fn print_banner(_args: &Args) {
    println!(
        "rift v{} - Active Directory recon & exploitation\n\
         Level-based enumeration over LDAP/LDAPS and Kerberos. Authorized use only.",
        VERSION
    );
}
