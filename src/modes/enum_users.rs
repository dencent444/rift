use crate::{args::Args, kerberos, output};

pub async fn run_enum_users_mode(args: &Args, users_file: &str) -> anyhow::Result<()> {
    let out = output::Output::new_with_color(false, args.no_color);
    let dc = match &args.dc {
        Some(dc) => dc.clone(),
        None => {
            out.err("--dc required for user enumeration");
            std::process::exit(1);
        }
    };
    let domain = match &args.domain {
        Some(d) => d.clone(),
        None => {
            out.err("--domain required for user enumeration");
            std::process::exit(1);
        }
    };

    let usernames: Vec<String> = std::fs::read_to_string(users_file)?
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    out.section(&format!(
        "Kerberos user enumeration: {} candidate(s) | DC: {}",
        usernames.len(),
        dc
    ));

    let refs: Vec<&str> = usernames.iter().map(|s| s.as_str()).collect();
    let results = kerberos::enumerate_users(&dc, args.kerberos_port, &domain, &refs).await;

    let mut valid = 0u32;
    for r in &results {
        if r.exists {
            if r.note.contains("DONT_REQUIRE")
                || r.note.contains("preauth") && r.note.contains("required")
            {
                // note check: "DONT_REQUIRE_PREAUTH" = AS-REP roastable
            }
            if r.note == "DONT_REQUIRE_PREAUTH" {
                out.ok(&format!("VALID (AS-REP roastable): {}", r.username));
            } else if r.note.contains("disabled") || r.note.contains("locked") {
                out.warn(&format!("DISABLED/LOCKED: {}", r.username));
            } else {
                out.ok(&format!("VALID: {}", r.username));
            }
            valid += 1;
        } else if r.note == "not found" {
            if args.level >= 3 {
                out.err(&format!("NOT FOUND: {}", r.username));
            }
        } else {
            if args.level >= 2 {
                out.warn(&format!("{}: {}", r.username, r.note));
            }
        }
    }

    out.info(&format!(
        "Enumeration done: {}/{} valid/existing users found",
        valid,
        usernames.len()
    ));

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &results
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "username": r.username,
                            "exists": r.exists,
                            "note": r.note,
                        })
                    })
                    .collect::<Vec<_>>()
            )?
        );
    }

    Ok(())
}
