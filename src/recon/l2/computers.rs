#![allow(clippy::unnecessary_sort_by)]
use super::*;

pub(super) async fn enum_computers(
    ldap: &mut LdapClient,
    out: &Output,
) -> Result<Vec<ComputerInfo>> {
    let attrs = vec![
        "cn",
        "dNSHostName",
        "operatingSystem",
        "operatingSystemVersion",
        "lastLogon",
        "userAccountControl",
        "description", // may contain passwords set by admins
    ];
    let entries = ldap.search_paged("(objectClass=computer)", attrs).await?;

    let computers: Vec<ComputerInfo> = entries
        .iter()
        .map(|e| ComputerInfo {
            name: attr_first(e, "cn").unwrap_or_default(),
            dns_name: attr_first(e, "dNSHostName"),
            os: attr_first(e, "operatingSystem"),
            os_version: attr_first(e, "operatingSystemVersion"),
            last_logon: attr_first(e, "lastLogon"),
            enabled: !uac_flag(e, UAC_ACCOUNTDISABLE),
        })
        .collect();

    // Check computer descriptions for embedded passwords/credentials
    let mut desc_hits: Vec<(String, String)> = Vec::new();
    for e in &entries {
        if let Some(desc) = attr_first(e, "description") {
            let d_low = desc.to_lowercase();
            if d_low.contains("pass")
                || d_low.contains("pwd")
                || d_low.contains("cred")
                || d_low.contains("key")
                || d_low.contains("secret")
                || d_low.contains("token")
                || d_low.contains("admin")
                || d_low.contains("temp")
                || d_low.contains("setup")
            {
                let name = attr_first(e, "cn").unwrap_or_default();
                desc_hits.push((name, desc));
            }
        }
    }
    if !desc_hits.is_empty() {
        out.critical(&format!(
            "Potential credentials in {} computer description(s):",
            desc_hits.len()
        ));
        for (name, desc) in &desc_hits {
            out.finding(name, desc);
        }
    }

    out.ok(&format!("Computers found: {}", computers.len()));
    for c in &computers {
        let os = c.os.as_deref().unwrap_or("?");
        let ver = c.os_version.as_deref().unwrap_or("");
        let enabled = if c.enabled { "" } else { "  [disabled]" };
        out.finding(
            &c.name,
            &format!("{}{}{}", format!("{} {}", os, ver).trim(), enabled, ""),
        );
    }

    // Flag old OS versions (Windows 7, Server 2008, etc.)
    // Legacy OS: EOL / high CVE exposure
    let old_os: Vec<&ComputerInfo> = computers
        .iter()
        .filter(|c| c.enabled)
        .filter(|c| {
            let os = c.os.as_deref().unwrap_or("").to_lowercase();
            os.contains("windows 7")
                || os.contains("windows xp")
                || os.contains("2003")
                || os.contains("2008")
                || os.contains("vista")
                || os.contains("nt 6.1")
        })
        .collect();
    if !old_os.is_empty() {
        out.warn(&format!(
            "{} legacy/EOL OS computer(s) - EternalBlue/PrintNightmare risk:",
            old_os.len()
        ));
        for c in &old_os {
            out.finding(
                "  ",
                &format!("{} ({})", c.name, c.os.as_deref().unwrap_or("?")),
            );
        }
    }

    // Near-EOL: Server 2012/R2 (EOL Oct 2023), Server 2016 (mainstream support ends)
    let near_eol: Vec<&ComputerInfo> = computers
        .iter()
        .filter(|c| c.enabled)
        .filter(|c| {
            let os = c.os.as_deref().unwrap_or("").to_lowercase();
            (os.contains("2012") || os.contains("2016"))
                && !os.contains("2019")
                && !os.contains("2022")
        })
        .collect();
    if !near_eol.is_empty() {
        out.warn(&format!(
            "{} near-EOL computer(s) (Server 2012/2016) - PrintNightmare / noPac risk:",
            near_eol.len()
        ));
        for c in &near_eol {
            out.finding(
                "  ",
                &format!("{} ({})", c.name, c.os.as_deref().unwrap_or("?")),
            );
        }
    }

    // OS distribution summary
    let mut os_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for c in computers.iter().filter(|c| c.enabled) {
        let os = c.os.clone().unwrap_or_else(|| "Unknown".into());
        *os_counts.entry(os).or_insert(0) += 1;
    }
    let mut os_list: Vec<(String, usize)> = os_counts.into_iter().collect();
    os_list.sort_by(|a, b| b.1.cmp(&a.1));
    out.info("OS distribution (enabled computers):");
    for (os, count) in os_list.iter().take(8) {
        out.finding("  ", &format!("{:<40} x{}", os, count));
    }

    Ok(computers)
}
