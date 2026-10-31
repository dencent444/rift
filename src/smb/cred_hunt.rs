/// SMB share credential hunting.
///
/// Scans accessible shares for files likely to contain cleartext credentials:
/// passwords.txt, *.xml (web.config, tomcat-users.xml), *.ini, *.cfg, *.config,
/// id_rsa / id_ecdsa, *.pem, *.pfx, unattend.xml, SAM backup files, etc.
///
/// This matches the #1 real-world pentest path identified by CrowdStrike (2024):
/// "Credentials in Shares/Repositories" - typically skipped by automated tools
/// but consistently found by manual pentesters.
use crate::output::Output;
use serde::Serialize;

/// A credential file found on a share.
#[derive(Debug, Clone, Serialize)]
pub struct CredHit {
    pub share: String,
    pub path: String,
    pub reason: String,
    /// True if the file was actually read and contained a credential pattern.
    pub confirmed: bool,
}

/// File patterns to look for - name contains or ends with one of these.
static SENSITIVE_NAMES: &[(&str, &str)] = &[
    // Windows/AD credential files
    (
        "unattend.xml",
        "Unattended install - may contain admin passwords",
    ),
    (
        "sysprep.xml",
        "Sysprep config - may contain admin passwords",
    ),
    (
        "sysprep.inf",
        "Sysprep config - may contain admin passwords",
    ),
    ("groups.xml", "GPP Groups.xml - cpassword (MS14-025)"),
    (
        "scheduledtasks.xml",
        "GPP ScheduledTasks.xml - cpassword (MS14-025)",
    ),
    ("services.xml", "GPP Services.xml - may contain credentials"),
    (
        "datasources.xml",
        "GPP DataSources.xml - may contain DB passwords",
    ),
    ("printers.xml", "GPP Printers.xml - may contain credentials"),
    ("drives.xml", "GPP Drives.xml - may contain credentials"),
    // Generic credential files
    ("passwords.txt", "Plaintext password file"),
    ("password.txt", "Plaintext password file"),
    ("creds.txt", "Credentials file"),
    ("credentials.txt", "Credentials file"),
    ("accounts.txt", "Account list"),
    // SSH / PKI
    ("id_rsa", "SSH private key"),
    ("id_ecdsa", "SSH private key"),
    ("id_ed25519", "SSH private key"),
    (".pem", "PEM encoded private key/cert"),
    (".pfx", "PKCS#12 certificate + private key"),
    (".p12", "PKCS#12 certificate + private key"),
    // Web/app config
    (
        "web.config",
        "ASP.NET config - may contain DB connection strings",
    ),
    (
        "tomcat-users.xml",
        "Tomcat users - cleartext manager password",
    ),
    ("context.xml", "Tomcat context - may contain DB credentials"),
    (
        "application.properties",
        "Spring config - may contain DB passwords",
    ),
    (
        "application.yml",
        "Spring config - may contain DB passwords",
    ),
    (
        "appsettings.json",
        "ASP.NET Core - may contain connection strings",
    ),
    (".env", ".env file - commonly contains API keys/passwords"),
    // AD backup / ntds
    ("ntds.dit", "Active Directory database - all domain hashes"),
    ("ntds.jfm", "Active Directory database journal"),
    ("sam", "SAM backup - local account hashes"),
    ("system.hive", "SYSTEM hive - needed to decrypt SAM/NTDS"),
    ("sam.hive", "SAM hive backup - local account hashes"),
    // VPN / RDP
    (
        ".rdp",
        "RDP connection file - may contain saved credentials",
    ),
    ("vpn.conf", "VPN config - may contain PSK/credentials"),
    // Scripts with hardcoded creds
    (
        "setup.ps1",
        "PowerShell setup script - often contains hardcoded creds",
    ),
    (
        "install.ps1",
        "PowerShell install script - may contain credentials",
    ),
    (
        "deploy.ps1",
        "PowerShell deploy script - may contain credentials",
    ),
    (
        "backup.ps1",
        "PowerShell backup script - may contain credentials",
    ),
    ("setup.bat", "Batch setup script - may contain credentials"),
    (
        "install.bat",
        "Batch install script - may contain credentials",
    ),
    (
        "deploy.bat",
        "Batch deploy script - may contain credentials",
    ),
];

/// Check if a filename matches any sensitive pattern (case-insensitive).
pub fn is_sensitive(filename: &str) -> Option<&'static str> {
    let lower = filename.to_lowercase();
    for (pattern, reason) in SENSITIVE_NAMES {
        if lower == *pattern || lower.ends_with(pattern) || lower.contains(pattern) {
            return Some(reason);
        }
    }
    None
}

/// Enumerate accessible shares then scan for credential files.
/// Returns found hits; actual file reading is left to the user (or --exploit cred-hunt).
pub async fn hunt_shares(
    dc: &str,
    domain: &str,
    username: &str,
    password: &str,
    out: &Output,
) -> Vec<CredHit> {
    let mut hits = Vec::new();

    // Determine which tool is available
    let tool = if crate::exec::tool_available("nxc") {
        "nxc"
    } else if crate::exec::tool_available("netexec") {
        "netexec"
    } else if crate::exec::tool_available("smbclient") {
        "smbclient"
    } else {
        ""
    };

    if tool.is_empty() {
        out.warn("cred-hunt: nxc/smbclient not available - skipping share credential scan");
        out.info(&format!(
            "  Install nxc: pip3 install netexec && nxc smb {dc} -u {user} -p <pass> -M spider_plus",
            user = username
        ));
        return hits;
    }

    // Step 1: Enumerate accessible shares
    let shares = enumerate_shares(tool, dc, username, password, out).await;

    let interesting_shares: Vec<String> = shares
        .into_iter()
        .filter(|s| {
            let sl = s.to_lowercase();
            !matches!(sl.as_str(), "ipc$" | "print$" | "netlogon" | "sysvol")
        })
        .collect();

    if interesting_shares.is_empty() {
        out.ok("cred-hunt: no non-default readable shares found");
        return hits;
    }

    out.info(&format!(
        "cred-hunt: scanning {} share(s) for credential files...",
        interesting_shares.len()
    ));

    for share in &interesting_shares {
        let share_hits = match tool {
            "nxc" | "netexec" => {
                hunt_with_nxc(tool, dc, domain, username, password, share, out).await
            }
            "smbclient" => hunt_with_smbclient(dc, domain, username, password, share, out).await,
            _ => vec![],
        };

        for hit in share_hits {
            out.critical(&format!(
                "[cred-hunt] {}/{}: {}",
                share, hit.path, hit.reason
            ));
            hits.push(CredHit {
                share: share.to_string(),
                ..hit
            });
        }
    }

    if hits.is_empty() {
        out.ok("cred-hunt: no sensitive files found in accessible shares");
    } else {
        out.critical(&format!(
            "cred-hunt: {} sensitive file(s) found!",
            hits.len()
        ));
        out.info("  Download and inspect these files for cleartext credentials");
        out.info(&format!(
            "  nxc smb {dc} -u {user} -p <pass> --get-file '<share>/<path>' /tmp/file",
            user = username
        ));
    }

    hits
}

/// Enumerate accessible shares using nxc or smbclient.
async fn enumerate_shares(
    tool: &str,
    dc: &str,
    username: &str,
    password: &str,
    out: &Output,
) -> Vec<String> {
    use std::process::Command;
    let output = match tool {
        "nxc" | "netexec" => Command::new(tool)
            .args(["smb", dc, "-u", username, "-p", password, "--shares"])
            .output(),
        _ => Command::new("smbclient")
            .args([
                "-L",
                &format!("//{}", dc),
                "-U",
                &format!("{}%{}", username, password),
            ])
            .output(),
    };

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => {
            out.warn(&format!("cred-hunt share enum failed: {}", e));
            return vec![];
        }
    };

    parse_share_names(&stdout)
}

fn parse_share_names(output: &str) -> Vec<String> {
    let mut shares = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        // nxc: "SHARE     Disk  Description"
        // smbclient: "  Sharename  Type  Comment"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let name = parts[0];
            let type_or_disk = parts[1].to_lowercase();
            if type_or_disk == "disk" || type_or_disk == "disktree" {
                shares.push(name.to_string());
            }
        }
    }
    shares
}

/// Hunt using nxc spider_plus module - returns recursive file list.
async fn hunt_with_nxc(
    tool: &str,
    dc: &str,
    _domain: &str,
    username: &str,
    password: &str,
    share: &str,
    out: &Output,
) -> Vec<CredHit> {
    use std::process::Command;
    let output = Command::new(tool)
        .args([
            "smb",
            dc,
            "-u",
            username,
            "-p",
            password,
            "--shares",
            "--spider",
            share,
            "--pattern",
            "password|cred|secret|key|ntds|unattend|web.config|appsettings|.env|id_rsa",
        ])
        .output();

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => {
            out.warn(&format!("nxc spider failed on {}: {}", share, e));
            return vec![];
        }
    };

    parse_nxc_spider_output(&stdout, share)
}

fn parse_nxc_spider_output(stdout: &str, share: &str) -> Vec<CredHit> {
    let mut hits = Vec::new();
    for line in stdout.lines() {
        // nxc spider_plus outputs lines like: //DC01/SHARE/path/to/file.txt
        // Extract the file name and check against sensitive patterns
        let path = if let Some(p) = extract_path_from_nxc_line(line) {
            p
        } else {
            continue;
        };
        let filename = path.rsplit('/').next().unwrap_or(&path);
        if let Some(reason) = is_sensitive(filename) {
            hits.push(CredHit {
                share: share.to_string(),
                path: path.to_string(),
                reason: reason.to_string(),
                confirmed: false,
            });
        }
    }
    hits
}

fn extract_path_from_nxc_line(line: &str) -> Option<String> {
    // nxc output: [+] DC/SHARE  <path>  <size>  <date>
    // or spider_plus JSON output
    let line = line.trim();
    // Skip non-file lines
    if line.is_empty() || line.starts_with('[') && !line.contains('/') {
        return None;
    }
    // Try to extract a path that looks like a file path
    let parts: Vec<&str> = line.split_whitespace().collect();
    for part in parts {
        if part.contains('/') && part.len() > 3 {
            return Some(part.to_string());
        }
        if part.contains('\\') && part.len() > 3 {
            return Some(part.replace('\\', "/"));
        }
    }
    None
}

/// Hunt using smbclient recursive ls.
async fn hunt_with_smbclient(
    dc: &str,
    _domain: &str,
    username: &str,
    password: &str,
    share: &str,
    out: &Output,
) -> Vec<CredHit> {
    use std::process::Command;
    let unc = format!("//{}/{}", dc, share);
    let output = Command::new("smbclient")
        .args([
            &unc,
            password,
            "-U",
            username,
            "-c",
            "recurse ON; ls",
            "--no-pass",
        ])
        .output();

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => {
            out.warn(&format!("smbclient ls failed on {}: {}", share, e));
            return vec![];
        }
    };

    parse_smbclient_ls_output(&stdout, share)
}

fn parse_smbclient_ls_output(stdout: &str, share: &str) -> Vec<CredHit> {
    let mut hits = Vec::new();
    let mut current_dir = String::new();

    for line in stdout.lines() {
        let line = line.trim();
        // Directory line: "  \\path\to\dir"
        if line.starts_with('\\') {
            current_dir = line.replace('\\', "/").trim_start_matches('/').to_string();
            continue;
        }
        // File line: "  filename.txt  A  12345  Mon Jan 1 00:00:00 2024"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let filename = parts[0];
        if filename == "." || filename == ".." {
            continue;
        }

        if let Some(reason) = is_sensitive(filename) {
            let path = if current_dir.is_empty() {
                filename.to_string()
            } else {
                format!("{}/{}", current_dir, filename)
            };
            hits.push(CredHit {
                share: share.to_string(),
                path,
                reason: reason.to_string(),
                confirmed: false,
            });
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_name_detection() {
        assert!(is_sensitive("passwords.txt").is_some());
        assert!(is_sensitive("PASSWORDS.TXT").is_some());
        assert!(is_sensitive("web.config").is_some());
        assert!(is_sensitive("appsettings.json").is_some());
        assert!(is_sensitive("id_rsa").is_some());
        assert!(is_sensitive("ntds.dit").is_some());
        assert!(is_sensitive("unattend.xml").is_some());
        assert!(is_sensitive("tomcat-users.xml").is_some());
    }

    #[test]
    fn non_sensitive_names_pass() {
        assert!(is_sensitive("readme.txt").is_none());
        assert!(is_sensitive("logo.png").is_none());
        assert!(is_sensitive("document.docx").is_none());
    }

    #[test]
    fn smbclient_output_parsing() {
        let output = "  \\configs\n  web.config  A  2048  Mon Nov 29 00:00:00 2024\n  readme.md  A  512  Mon Nov 29 00:00:00 2024\n";
        let hits = parse_smbclient_ls_output(output, "DATA");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "configs/web.config");
    }
}
