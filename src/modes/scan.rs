/// Scan mode: runs the full recon pipeline and handles all output/export/DB steps.
///
/// # Adding a new check
///
/// 1. Add your LDAP queries and logic in the appropriate `src/recon/l*/` module.
/// 2. Store results in `ScanResult` (a new field or inside an existing Vec).
/// 3. Add `From<&YourFinding> for UnifiedFinding` in `src/finding.rs`.
/// 4. Wire it up in `src/recon/findings.rs` -> `build_unified_findings()`.
///
/// That's it. Terminal, JSON, DB, SARIF, Markdown, and diff all pick up
/// `unified_findings` automatically - no edits to multiple exporters needed.
use std::path::Path;

use anyhow::Result;

use crate::{args::Args, creds::Credential, db, hw, output::Output, recon, report, sarif};

pub async fn run_scan_mode(args: &Args, creds: &[Credential], cli: &Output) -> Result<()> {
    let scan_start = std::time::Instant::now();
    let result = recon::run(args, creds).await?;
    let elapsed = scan_start.elapsed();

    // --- File exports ---
    if let Some(out_dir) = &args.output {
        let path = Path::new(out_dir);
        std::fs::create_dir_all(path)?;
        let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");

        let json_path = path.join(format!("rift_{}.json", ts));
        let json = serde_json::to_string_pretty(&result)?;
        std::fs::write(&json_path, &json)?;
        if !args.json && !args.quiet {
            cli.ok(&format!("Saved -> {}", json_path.display()));
        }

        let report_md = report::generate_markdown(&result);
        let report_html = report::generate_html(&result);
        let md_path = path.join("report.md");
        let html_path = path.join("report.html");
        std::fs::write(&md_path, &report_md)?;
        std::fs::write(&html_path, &report_html)?;
        if !args.json && !args.quiet {
            cli.ok(&format!(
                "Report -> {}  ({} bytes)",
                md_path.display(),
                report_md.len()
            ));
            cli.ok(&format!(
                "Report -> {}  ({} bytes)",
                html_path.display(),
                report_html.len()
            ));
        }
    }

    write_hash_file(
        args,
        cli,
        &result.asrep_hashes,
        "asrep_hashes.txt",
        "hashcat -m 18200",
    )?;
    write_hash_file(
        args,
        cli,
        &result.tgs_hashes,
        "tgs_hashes.txt",
        "hashcat -m 13100",
    )?;

    // Hardware hint: show optimal hashcat invocation for detected GPU/CPU
    if !args.json
        && !args.quiet
        && (!result.asrep_hashes.is_empty() || !result.tgs_hashes.is_empty())
    {
        let backend = hw::HashcatBackend::detect();
        cli.info(&format!("HW: {}", backend.description()));
        cli.info(&format!("    speed: {}", backend.speed_hint()));
        if !result.asrep_hashes.is_empty() {
            let f = args
                .output
                .as_deref()
                .map(|d| format!("{}/asrep_hashes.txt", d))
                .unwrap_or_else(|| "asrep_hashes.txt".into());
            cli.info(&format!(
                "    AS-REP: {}",
                backend.hashcat_asrep_cmd(&f, "/usr/share/wordlists/rockyou.txt")
            ));
        }
        if !result.tgs_hashes.is_empty() {
            let f = args
                .output
                .as_deref()
                .map(|d| format!("{}/tgs_hashes.txt", d))
                .unwrap_or_else(|| "tgs_hashes.txt".into());
            cli.info(&format!(
                "    TGS:    {}",
                backend.hashcat_tgs_cmd(&f, "/usr/share/wordlists/rockyou.txt")
            ));
        }
    }

    if !result.attack_suggestions.is_empty() {
        if let Some(ref out_dir) = args.output {
            let p = Path::new(out_dir).join("attack_chains.md");
            let mut md = String::from("# rift - Attack Chains\n\n");
            md.push_str(&format!(
                "Generated: {}\n\n",
                chrono::Utc::now().to_rfc3339()
            ));
            for (i, chain) in result.attack_suggestions.iter().enumerate() {
                md.push_str(&format!("## {} - {}\n\n", i + 1, chain.title));
                md.push_str(&format!(
                    "**Severity:** {}  |  **Tool:** {}\n\n",
                    chain.severity, chain.tool
                ));
                md.push_str(&format!("{}\n\n", chain.why));
                md.push_str(&format!("```bash\n{}\n```\n\n", chain.command));
            }
            std::fs::write(&p, &md)?;
            if !args.json && !args.quiet {
                cli.ok(&format!(
                    "Attack chains -> {}  ({} suggestion(s))",
                    p.display(),
                    result.attack_suggestions.len()
                ));
            }
        }
    }

    write_dump(args, cli, &result)?;

    if !result.kerberoastable_users.is_empty() {
        if let Some(ref out_dir) = args.output {
            let spns: Vec<String> = result
                .kerberoastable_users
                .iter()
                .flat_map(|u| u.spns.iter().cloned())
                .collect();
            let p = Path::new(out_dir).join("spns.txt");
            std::fs::write(&p, spns.join("\n"))?;
            if !args.json && !args.quiet {
                cli.ok(&format!(
                    "SPN list -> {}  ({} SPNs)",
                    p.display(),
                    spns.len()
                ));
            }
        }
    }

    // --- DB persistence ---
    if !args.no_db {
        let db_path = args
            .db
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                let p = db::RiftDb::default_path();
                let _ = std::fs::create_dir_all(&p);
                p.join("rift.duckdb")
            });
        match db::RiftDb::open(&db_path) {
            Ok(riftdb) => {
                let duration_ms = elapsed.as_millis() as i64;
                match riftdb.store_scan(&result, duration_ms) {
                    Ok(session_id) => {
                        let current: Vec<(String, String)> =
                            result.unified_findings.iter().map(|f| f.db_key()).collect();
                        if !args.json && !args.quiet {
                            let out = Output::new_with_color(false, args.no_color);
                            if let Err(e) =
                                riftdb.print_diff(&result.meta.domain, session_id, &current, &out)
                            {
                                cli.err(&format!("DB diff failed: {}", e));
                            }
                            cli.ok(&format!(
                                "DB session {} -> {}",
                                session_id,
                                db_path.display()
                            ));
                        }
                    }
                    Err(e) => cli.err(&format!("DB session save failed: {}", e)),
                }
            }
            Err(e) => {
                // Surface to stderr even in --json/--quiet - a failed DB open must
                // not be silent while the command reports success. (P2)
                cli.err(&format!("Cannot open database: {}", e));
            }
        }
    }

    // --- Terminal timing ---
    if !args.json && !args.quiet {
        let ms = elapsed.as_millis();
        let t = if ms >= 1000 {
            format!("{:.1}s", elapsed.as_secs_f64())
        } else {
            format!("{}ms", ms)
        };
        cli.ok(&format!("Scan completed in {}", t));
    }

    // --- Machine-readable outputs ---
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    }
    if args.sarif {
        let sarif_doc = sarif::build_sarif(&result, crate::VERSION);
        if let Some(ref out_dir) = args.output {
            let p = Path::new(out_dir).join("rift.sarif");
            std::fs::write(&p, serde_json::to_string_pretty(&sarif_doc)?)?;
            if !args.quiet {
                cli.ok(&format!("SARIF -> {}", p.display()));
            }
        } else {
            println!("{}", serde_json::to_string_pretty(&sarif_doc)?);
        }
    }

    Ok(())
}

fn write_hash_file(
    args: &Args,
    cli: &Output,
    hashes: &[String],
    fname: &str,
    hint: &str,
) -> Result<()> {
    if hashes.is_empty() {
        return Ok(());
    }
    let content = hashes.join("\n");
    if let Some(ref out_dir) = args.output {
        let p = Path::new(out_dir).join(fname);
        std::fs::write(&p, &content)?;
        if !args.json && !args.quiet {
            cli.ok(&format!("{} -> {}  ({})", fname, p.display(), hint));
        }
    } else if !args.json && !args.sarif {
        println!("# {} ({})", fname, hint);
        println!("{}", content);
    }
    Ok(())
}

fn write_dump(args: &Args, cli: &Output, result: &recon::ScanResult) -> Result<()> {
    if args.dump_users && !result.users.is_empty() {
        let enabled: Vec<_> = result.users.iter().filter(|u| u.enabled).collect();
        let (content, fname) = if args.csv {
            let mut csv =
                "sAMAccountName,displayName,email,adminCount,enabled,passwordNeverExpires\n"
                    .to_string();
            for u in &enabled {
                csv.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape(&u.sam_account_name),
                    csv_escape(u.display_name.as_deref().unwrap_or("")),
                    csv_escape(u.email.as_deref().unwrap_or("")),
                    u.admin_count,
                    u.enabled,
                    u.password_never_expires,
                ));
            }
            (csv, "users.csv")
        } else {
            (
                enabled
                    .iter()
                    .map(|u| u.sam_account_name.clone())
                    .collect::<Vec<_>>()
                    .join("\n"),
                "users.txt",
            )
        };
        if let Some(ref out_dir) = args.output {
            let p = Path::new(out_dir).join(fname);
            std::fs::write(&p, &content)?;
            if !args.json && !args.quiet {
                cli.ok(&format!(
                    "User list -> {}  ({} enabled users)",
                    p.display(),
                    enabled.len()
                ));
            }
        } else if !args.json && !args.sarif {
            println!("{}", content);
        }
    }

    if args.dump_computers && !result.computers.is_empty() {
        let enabled_c: Vec<_> = result.computers.iter().filter(|c| c.enabled).collect();
        let (content, fname) = if args.csv {
            let mut csv = "name,dnsName,os,osVersion,enabled\n".to_string();
            for c in &enabled_c {
                csv.push_str(&format!(
                    "{},{},{},{},{}\n",
                    csv_escape(&c.name),
                    csv_escape(c.dns_name.as_deref().unwrap_or("")),
                    csv_escape(c.os.as_deref().unwrap_or("")),
                    csv_escape(c.os_version.as_deref().unwrap_or("")),
                    c.enabled,
                ));
            }
            (csv, "computers.csv")
        } else {
            let hostnames: Vec<String> = enabled_c
                .iter()
                .filter_map(|c| c.dns_name.clone().or_else(|| Some(c.name.clone())))
                .collect();
            (hostnames.join("\n"), "computers.txt")
        };
        if let Some(ref out_dir) = args.output {
            let p = Path::new(out_dir).join(fname);
            std::fs::write(&p, &content)?;
            if !args.json && !args.quiet {
                cli.ok(&format!(
                    "Computer list -> {}  ({} enabled computers)",
                    p.display(),
                    enabled_c.len()
                ));
            }
        } else if !args.json && !args.sarif {
            println!("{}", content);
        }
    }
    Ok(())
}

fn csv_escape(s: &str) -> String {
    let safe = if matches!(s.chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r')) {
        format!("'{}", s)
    } else {
        s.to_string()
    };
    if safe.contains(',') || safe.contains('"') || safe.contains('\n') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}
