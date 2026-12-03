use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Active Directory recon & pentest automation",
    version,
    long_about = "rift - automated AD enumeration and exploitation chain\n\
    \n\
    Levels:\n\
    -L 1  Unauthenticated: port probes, rootDSE, domain detection\n\
    -L 2  Authenticated: users, groups, computers, password policy, trusts\n\
    -L 3  Deep: Kerberoasting (native TGS), AS-REP, AD CS ESC1-8, signing\n\
    -L 4  BloodHound collection, SMB reachability\n\
    -L 5  Full: delegation abuse, AdminSDHolder, DCSync, LAPS, Protected Users"
)]
pub struct Args {
    // --- Target ---
    #[arg(long, help = "Domain controller IP or hostname")]
    pub dc: Option<String>,

    #[arg(long, short = 'd', help = "Domain name (e.g. corp.local)")]
    pub domain: Option<String>,

    // --- Recon depth ---
    #[arg(
        short = 'L',
        default_value = "2",
        value_parser = clap::value_parser!(u8).range(1..=5),
        help = "Recon depth: 1=unauthenticated  2=basic  3=deep LDAP  4=BloodHound  5=full"
    )]
    pub level: u8,

    // --- Primary credentials ---
    #[arg(short = 'u', long = "username", help = "Primary username")]
    pub username: Option<String>,

    #[arg(short = 'p', long = "password", help = "Primary password")]
    pub password: Option<String>,

    // --- Additional accounts (up to 5) ---
    #[arg(long = "u1", help = "Username 2")]
    pub u1: Option<String>,
    #[arg(long = "p1", help = "Password 2")]
    pub p1: Option<String>,
    #[arg(long = "u2", help = "Username 3")]
    pub u2: Option<String>,
    #[arg(long = "p2", help = "Password 3")]
    pub p2: Option<String>,
    #[arg(long = "u3", help = "Username 4")]
    pub u3: Option<String>,
    #[arg(long = "p3", help = "Password 4")]
    pub p3: Option<String>,
    #[arg(long = "u4", help = "Username 5")]
    pub u4: Option<String>,
    #[arg(long = "p4", help = "Password 5")]
    pub p4: Option<String>,
    #[arg(long = "u5", help = "Username 6")]
    pub u5: Option<String>,
    #[arg(long = "p5", help = "Password 6")]
    pub p5: Option<String>,

    // --- Credentials file ---
    #[arg(long, help = "File with credentials, one user:pass per line")]
    pub creds_file: Option<String>,

    // --- Auto-mode wordlist base ---
    #[arg(
        long,
        help = "Base wordlist for auto-mode AS-REP cracking; each word is expanded into AD-complexity candidates. Defaults to a built-in base set."
    )]
    pub wordlist: Option<String>,

    // --- Hash authentication (Pass-The-Hash) ---
    #[arg(
        long,
        value_name = "NTHASH",
        help = "NT hash for Pass-The-Hash (hex, 32 chars). Used with -u"
    )]
    pub hash: Option<String>,

    // --- Port overrides ---
    #[arg(long, default_value = "389", help = "LDAP port")]
    pub ldap_port: u16,
    #[arg(long, default_value = "636", help = "LDAPS port")]
    pub ldaps_port: u16,
    #[arg(long, default_value = "445", help = "SMB port")]
    pub smb_port: u16,
    #[arg(long, default_value = "88", help = "Kerberos port")]
    pub kerberos_port: u16,
    #[arg(long, default_value = "3268", help = "Global Catalog port")]
    pub gc_port: u16,
    #[arg(long, default_value = "5985", help = "WinRM HTTP port")]
    pub winrm_port: u16,

    // --- Output ---
    #[arg(long, help = "Collect BloodHound data and save as .zip")]
    pub bloodhound_zip: bool,

    #[arg(short = 'o', long, help = "Output directory for results")]
    pub output: Option<String>,

    #[arg(long, help = "Machine-readable JSON output only (no banner, no color)")]
    pub json: bool,

    #[arg(long, help = "Suppress all informational output (errors only)")]
    pub quiet: bool,

    #[arg(
        long,
        help = "Disable color output (auto-disabled when NO_COLOR env var is set or stderr is not a TTY)"
    )]
    pub no_color: bool,

    #[arg(
        long,
        conflicts_with = "json",
        help = "Output findings as SARIF 2.1 (GitHub Code Scanning / SAST CI integration)"
    )]
    pub sarif: bool,

    #[arg(
        long,
        help = "Export users/computers as CSV instead of plain text (with --dump-users / --dump-computers)"
    )]
    pub csv: bool,

    #[arg(
        long,
        help = "Print the selected startup banner and exit without scanning"
    )]
    pub show_banner: bool,

    #[arg(long, default_value = "3000", help = "TCP port probe timeout in ms")]
    pub probe_timeout_ms: u64,

    #[arg(
        long,
        help = "Export user list to users.txt in output dir (sAMAccountName, one per line)"
    )]
    pub dump_users: bool,

    #[arg(
        long,
        help = "Export computer list to computers.txt in output dir (hostname, one per line)"
    )]
    pub dump_computers: bool,

    #[arg(long, help = "Use LDAPS (port 636) instead of plaintext LDAP")]
    pub use_ldaps: bool,

    #[arg(
        long,
        short = 'k',
        help = "Skip TLS certificate verification (for self-signed certs, common in real AD)"
    )]
    pub insecure: bool,

    // --- Username enumeration ---
    #[arg(
        long,
        value_name = "FILE",
        help = "File with usernames to enumerate via Kerberos (one per line). Works without credentials."
    )]
    pub enum_users: Option<String>,

    // --- Password spray ---
    #[arg(
        long,
        value_name = "FILE",
        help = "Spray password against user list (one username per line) using Kerberos preauth"
    )]
    pub spray_users: Option<String>,

    #[arg(
        long,
        value_name = "PASSWORD",
        help = "Password to spray (use with --spray-users)"
    )]
    pub spray_password: Option<String>,

    #[arg(
        long,
        default_value = "0",
        help = "Override delay between spray attempts in seconds (0 = auto from lockout policy)"
    )]
    pub spray_delay_secs: u64,

    #[arg(
        long,
        default_value = "0",
        value_name = "MINUTES",
        help = "Override the observation window (minutes) used to calculate safe spray timing (0 = use policy)"
    )]
    pub spray_window: u64,

    #[arg(
        long,
        help = "Dry run: show spray plan without sending any Kerberos requests"
    )]
    pub spray_dry_run: bool,

    // --- Database ---
    #[arg(
        long,
        help = "Path to DuckDB database file for session persistence (default: ~/.local/share/rift/rift.duckdb)"
    )]
    pub db: Option<String>,

    #[arg(long, help = "Disable session persistence to DuckDB")]
    pub no_db: bool,

    // --- Stealth / OPSEC ---
    /// Reduce network noise to avoid MDI/ATA/SIEM detection:
    /// - LDAP page size reduced to 100 (vs 1000)
    /// - Random jitter 100-500ms between LDAP queries
    /// - Skip SMB enum (triggers Event IDs 5140/5145)
    /// - Skip SAMR/NetSESSION (high-noise, often monitored)
    /// - Warn before every high-noise operation
    #[arg(
        long,
        help = "OPSEC mode: add jitter, reduce LDAP page size, skip high-noise probes"
    )]
    pub stealth: bool,

    /// Fixed delay in milliseconds between LDAP queries (rate limiting).
    /// 0 = no delay (default). Useful for avoiding DC CPU overload and
    /// rate-limit-based detection. --stealth enables auto-jitter on top of this.
    #[arg(
        long,
        default_value = "0",
        value_name = "MS",
        help = "Fixed delay in ms between LDAP queries (rate limiting; 0 = off)"
    )]
    pub rate_limit_ms: u64,

    /// Timing profile (like nmap -T): controls scan aggressiveness / speed.
    /// Only active when --noise is not set; --stealth overrides to T1 behaviour.
    ///
    /// T1 (paranoid)  - 2000ms between LDAP queries, 10s probe timeout
    /// T2 (sneaky)    - 500ms between queries, 7s probe timeout
    /// T3 (normal)    - 100ms between queries, 5s probe timeout (default)
    /// T4 (aggressive)- 20ms between queries, 3s probe timeout
    /// T5 (insane)    - no delay, 1s probe timeout
    ///
    /// Example: --noise T2
    #[arg(
        long,
        value_name = "T1|T2|T3|T4|T5",
        help = "Timing profile T1-T5 (like nmap): T1=paranoid..T5=insane [default T3]"
    )]
    pub noise: Option<String>,

    // --- Quick check / pre-flight ---
    /// Fast connectivity and credential validation mode.
    /// Verifies DC reachability, LDAP bind success, and reports domain name
    /// without running full recon. Exits 0 on success, 1 on failure.
    #[arg(
        long,
        help = "Quick pre-flight: verify DC reachability and credential validity, then exit"
    )]
    pub check: bool,

    // --- Exploitation (read-only techniques only) ---
    #[arg(
        long,
        help = "Run an exploitation technique after scanning. Implies --exploit-type."
    )]
    pub exploit: bool,

    #[arg(
        long,
        value_name = "TYPE",
        help = "Exploitation type: kerberoast|asrep|timeroast|gpp|laps|dcsync|deleg|rbcd|nopac|spray|acl|cve|adcs"
    )]
    pub exploit_type: Option<String>,

    // --- Auto mode ---
    #[arg(
        long,
        help = "Autonomous mode: scan, exploit found vectors, re-scan with new creds (CTF/lab use)"
    )]
    pub auto: bool,
}

/// Resolved port configuration built from CLI args.
/// Passed down to modules instead of raw Args to avoid coupling.
#[derive(Debug, Clone, Copy)]
pub struct PortConfig {
    pub ldap: u16,
    pub ldaps: u16,
    pub smb: u16,
    pub kerberos: u16,
    pub gc: u16,     // Global Catalog LDAP
    pub gc_ssl: u16, // Global Catalog LDAPS (no CLI override yet, default 3269)
    pub winrm: u16,
    pub winrm_ssl: u16, // no CLI override yet, default 5986
    pub rpc: u16,       // RPC endpoint mapper, always 135
    pub netbios: u16,   // NetBIOS session, always 139
}

impl PortConfig {
    pub fn from_args(args: &Args) -> Self {
        Self {
            ldap: args.ldap_port,
            ldaps: args.ldaps_port,
            smb: args.smb_port,
            kerberos: args.kerberos_port,
            gc: args.gc_port,
            gc_ssl: 3269,
            winrm: args.winrm_port,
            winrm_ssl: 5986,
            rpc: 135,
            netbios: 139,
        }
    }

    /// All (port, service_name) pairs to probe in L1.
    pub fn probe_list(&self) -> Vec<(u16, &'static str)> {
        vec![
            (self.kerberos, "kerberos"),
            (self.ldap, "ldap"),
            (self.ldaps, "ldaps"),
            (self.smb, "smb"),
            (self.gc, "global-catalog"),
            (self.gc_ssl, "global-catalog-ssl"),
            (self.winrm, "winrm"),
            (self.winrm_ssl, "winrm-ssl"),
            (self.rpc, "rpc-endpoint-mapper"),
            (self.netbios, "netbios-ssn"),
            // Exchange / mail server ports
            (25, "smtp"),
            (443, "https"),
            (8443, "https-alt"),
        ]
    }

    /// Whether the port findings suggest an Exchange server is present.
    pub fn has_exchange(port_findings: &[crate::recon::l1::PortFinding]) -> bool {
        // Exchange exposes HTTPS on 443 (OWA/EWS/ECP) + SMTP on 25
        let has_443 = port_findings.iter().any(|p| p.port == 443 && p.open);
        let has_smtp = port_findings.iter().any(|p| p.port == 25 && p.open);
        has_443 && has_smtp
    }
}

impl Args {
    /// Effective timing profile from --noise / --stealth / defaults.
    /// Returns (ldap_delay_ms, probe_timeout_ms, ldap_page_size).
    pub fn timing(&self) -> (u64, u64, u32) {
        // --stealth always wins -> T1 behaviour
        if self.stealth {
            return (2000, 10_000, 100);
        }
        let profile = self.noise.as_deref().unwrap_or("T3").to_uppercase();
        let (ldap_ms, probe_ms, page_size): (u64, u64, u32) = match profile.as_str() {
            "T1" => (2000, 10_000, 100),
            "T2" => (500, 7_000, 200),
            "T4" => (20, 3_000, 1000),
            "T5" => (0, 1_000, 1000),
            _ => (100, 5_000, 1000), // T3 default
        };
        // --rate-limit-ms overrides the profile's LDAP delay when explicitly set
        let effective_ldap_ms = if self.rate_limit_ms > 0 {
            self.rate_limit_ms
        } else {
            ldap_ms
        };
        // --probe-timeout-ms overrides probe timeout when non-default
        let effective_probe_ms = if self.probe_timeout_ms != 3000 {
            self.probe_timeout_ms
        } else {
            probe_ms
        };
        (effective_ldap_ms, effective_probe_ms, page_size)
    }
}
