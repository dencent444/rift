#![allow(dead_code)]

use crate::args::Args;
use crate::creds::Credential;
use crate::ldap::attr_first;
use crate::output::Output;
use crate::recon::l3::{CheckResult, CheckStatus};
use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Serialize, Default)]
pub struct L4Result {
    pub shares: Vec<ShareInfo>,
    pub sessions: Vec<SessionInfo>,
    pub bloodhound_zip_path: Option<String>,
    pub check_status: Vec<CheckStatus>,
}

#[derive(Debug, Serialize, Clone)]
pub struct ShareInfo {
    pub host: String,
    pub name: String,
    pub share_type: String,
    pub comment: Option<String>,
    pub readable: bool,
    pub writable: bool,
}

/// An observed logon/session datum. Two sources populate this:
/// - an SMB null-session probe against the DC (a real connection to `host`), and
/// - LDAP `lastLogon` (a logon TIME observed by the DC in `from`, not a live
///   session on `host`). It does not imply an active session on the DC.
#[derive(Debug, Serialize, Clone)]
pub struct SessionInfo {
    pub host: String,
    pub username: String,
    pub from: Option<String>,
}

pub async fn run(args: &Args, cred: &Credential, domain: &str, out: &Output) -> Result<L4Result> {
    let mut result = L4Result::default();

    // SMB reachability + SMBv1 probe
    if let Some(ref dc) = args.dc {
        let smb = crate::smb::check_host(dc, args.smb_port).await;
        if smb.smb_reachable {
            result.check_status.push(CheckStatus {
                check: "l4-smb-reachability",
                status: CheckResult::Complete,
                note: String::new(),
            });
            out.ok(&format!("SMB reachable on {}:{}", dc, args.smb_port));

            // Try anonymous SMBv1 probe - detects EternalBlue-eligible protocol
            let anonymous = match crate::smb::list_shares_anonymous(dc, args.smb_port).await {
                Ok(entries) => {
                    result.check_status.push(CheckStatus {
                        check: "l4-smb1",
                        status: CheckResult::Complete,
                        note: String::new(),
                    });
                    entries
                }
                Err(e) => {
                    result.check_status.push(CheckStatus {
                        check: "l4-smb1",
                        status: CheckResult::Partial,
                        note: e.to_string(),
                    });
                    out.warn(&format!("SMBv1 probe incomplete: {e}"));
                    Vec::new()
                }
            };
            if !anonymous.is_empty() && anonymous[0].name == "SMBv1" {
                out.critical("SMBv1 protocol detected! High risk of EternalBlue/WannaCry");
                result.shares.push(ShareInfo {
                    host: dc.clone(),
                    name: "SMBv1".into(),
                    share_type: "PROTOCOL".into(),
                    comment: Some(anonymous[0].comment.clone()),
                    readable: false,
                    writable: false,
                });
            }

            // SMB2 null-session probe - detects if anonymous sessions are accepted
            let null_sess = match crate::smb::list_shares_smb2_null(dc, args.smb_port).await {
                Ok(entries) => {
                    result.check_status.push(CheckStatus {
                        check: "l4-smb2-null",
                        status: CheckResult::Complete,
                        note: String::new(),
                    });
                    entries
                }
                Err(e) => {
                    result.check_status.push(CheckStatus {
                        check: "l4-smb2-null",
                        status: CheckResult::Partial,
                        note: e.to_string(),
                    });
                    out.warn(&format!("SMB2 null-session probe incomplete: {e}"));
                    Vec::new()
                }
            };
            for entry in &null_sess {
                match entry.name.as_str() {
                    "(null-session)" => {
                        out.warn("SMB2 null session accepted - anonymous enumeration possible");
                        result.shares.push(ShareInfo {
                            host: dc.clone(),
                            name: "(null-session)".into(),
                            share_type: "IPC".into(),
                            comment: Some(entry.comment.clone()),
                            readable: true,
                            writable: false,
                        });
                    }
                    "(anonymous-rejected)" => {
                        out.info("SMB2 anonymous session rejected (signing likely enforced)");
                    }
                    _ => {}
                }
            }

            out.info("Full share enumeration: use 'nxc smb <DC> -u user -p pass --shares'");
        } else {
            out.info(&format!("SMB not reachable on {}:{}", dc, args.smb_port));
            result.check_status.push(CheckStatus {
                check: "l4-smb-reachability",
                status: CheckResult::Failed,
                note: format!(
                    "SMB connection to {}:{} failed or timed out",
                    dc, args.smb_port
                ),
            });
        }
    } else {
        result.check_status.push(CheckStatus {
            check: "l4-smb-reachability",
            status: CheckResult::Skipped,
            note: "DC not provided".into(),
        });
    }

    // Session enumeration via LDAP lastLogon attribute.
    // This shows recently-logged-in accounts (not live sessions - for live sessions use nxc).
    if let Some(ref dc) = args.dc {
        out.info("Recent logons via LDAP lastLogon (times observed by this DC, not live sessions) - for live sessions use: nxc smb <dc> -u user -p pass --sessions");
        match enumerate_sessions_ldap(args, cred, domain, dc, out).await {
            Ok(sessions) => {
                let count = sessions.len();
                result.sessions = sessions;
                if count > 0 {
                    out.ok(&format!(
                        "  {} recently-active account(s) (lastLogon within 7 days)",
                        count
                    ));
                } else {
                    out.info("  No accounts with lastLogon within 7 days");
                }
                result.check_status.push(CheckStatus {
                    check: "l4-sessions",
                    status: CheckResult::Complete,
                    note: format!("{} recently-active account(s) via LDAP lastLogon", count),
                });
            }
            Err(e) => {
                out.warn(&format!("Session enumeration via LDAP failed: {}", e));
                result.check_status.push(CheckStatus {
                    check: "l4-sessions",
                    status: CheckResult::Failed,
                    note: e.to_string(),
                });
            }
        }
    } else {
        result.check_status.push(CheckStatus {
            check: "l4-sessions",
            status: CheckResult::Skipped,
            note: "DC not provided".into(),
        });
    }

    if args.bloodhound_zip {
        // Pass effective domain (auto-detected or CLI) to avoid empty domain in collection
        match crate::bloodhound::collect(args, cred, domain, out).await {
            Ok(path) => {
                out.ok(&format!("BloodHound zip: {}", path));
                result.bloodhound_zip_path = Some(path);
                result.check_status.push(CheckStatus {
                    check: "l4-bloodhound",
                    status: CheckResult::Complete,
                    note: String::new(),
                });
            }
            Err(e) => {
                out.err(&format!("BloodHound collection failed: {}", e));
                result.check_status.push(CheckStatus {
                    check: "l4-bloodhound",
                    status: CheckResult::Failed,
                    note: e.to_string(),
                });
            }
        }
    } else {
        result.check_status.push(CheckStatus {
            check: "l4-bloodhound",
            status: CheckResult::Skipped,
            note: "BloodHound collection not requested".into(),
        });
    }

    Ok(result)
}

/// Enumerate recently-active accounts via LDAP lastLogon attribute.
/// Windows FILETIME epoch: 100-ns intervals since 1601-01-01.
/// 7 days in FILETIME units: 7 * 24 * 3600 * 10_000_000
async fn enumerate_sessions_ldap(
    args: &Args,
    cred: &Credential,
    domain: &str,
    dc: &str,
    out: &Output,
) -> anyhow::Result<Vec<SessionInfo>> {
    use crate::ldap::connect_with_args;

    // 7 days ago in Windows FILETIME (100-ns ticks since 1601-01-01)
    // Unix epoch offset: 11644473600 seconds
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let seven_days_ago_unix = now_unix.saturating_sub(7 * 24 * 3600);
    let seven_days_ago_ft = (seven_days_ago_unix + 11_644_473_600) * 10_000_000;

    let mut ldap = connect_with_args(dc, cred, domain, args).await?;

    let filter = format!(
        "(&(objectClass=user)(!(objectClass=computer))(lastLogon>={}))",
        seven_days_ago_ft
    );
    let entries = ldap
        .search_paged(
            &filter,
            vec!["sAMAccountName", "lastLogon", "userAccountControl"],
        )
        .await?;
    ldap.unbind().await;

    let mut sessions = Vec::new();
    for e in &entries {
        // Skip disabled accounts
        let uac = attr_first(e, "userAccountControl")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if uac & 0x0002 != 0 {
            continue;
        }
        let sam = attr_first(e, "sAMAccountName").unwrap_or_default();
        let last_logon_ft: i64 = attr_first(e, "lastLogon")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        // Convert to Unix ts for display
        let last_logon_unix = if last_logon_ft > 0 {
            (last_logon_ft / 10_000_000) - 11_644_473_600
        } else {
            0
        };
        let ts = chrono::DateTime::<chrono::Utc>::from_timestamp(last_logon_unix, 0)
            .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|| "unknown".into());
        out.ok(&format!(
            "  Recent logon: {} (lastLogon observed by {}: {})",
            sam, dc, ts
        ));
        sessions.push(SessionInfo {
            host: dc.to_string(),
            username: sam,
            from: Some(ts),
        });
    }

    Ok(sessions)
}
