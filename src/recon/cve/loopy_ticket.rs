#![allow(
    clippy::manual_unwrap_or_default,
    clippy::empty_line_after_doc_comments
)]
use super::*;

/// CVE-2025-33073: LoopyTicket - Kerberos reflection attack.
/// An attacker can relay Kerberos authentication back to the same host (loopback relay)
/// because Kerberos lacks the NTLM reflection protections added in MS08-068.
/// Requires: target has SPNs + SMB signing not enforced. CVSS 9.8 / CRITICAL.
pub(super) async fn check_cve_2025_33073(ctx: &mut CveCheckContext<'_>) -> CveFinding {
    // Check SMB signing status (from signing module probe result via tcp check)
    // and check whether machines have multiple SPNs (pre-condition for Kerberos reflection)
    let smb_unsigned = check_smb_signing_disabled(ctx.dc, ctx.smb_port)
        .await
        .unwrap_or(false);

    // Look for machine accounts with multiple SPNs (prerequisite for reflection)
    let spn_entries = ctx
        .ldap
        .search(
            "(&(objectCategory=computer)(servicePrincipalName=*))",
            vec!["cn", "servicePrincipalName"],
        )
        .await
        .unwrap_or_default();

    // Count machines with HOST+CIFS SPNs (typical workstations/servers, not DCs)
    let multi_spn_count = spn_entries
        .iter()
        .filter(|e| {
            let spns = crate::ldap::attr_all(e, "servicePrincipalName");
            let has_host = spns.iter().any(|s| s.to_lowercase().starts_with("host/"));
            let has_cifs = spns.iter().any(|s| s.to_lowercase().starts_with("cifs/"));
            has_host && has_cifs
        })
        .count();

    let (vuln, note) = match (smb_unsigned, multi_spn_count > 0) {
        (true, true) => (true, format!(
            "SMB signing not required + {} machine(s) with HOST+CIFS SPNs - \
             CVE-2025-33073 (LoopyTicket Kerberos reflection): attacker can coerce \
             Kerberos auth and relay it back to same host for SYSTEM-level code execution. \
             Affects all Windows 10/11 and Server versions without June 2025 patch.",
            multi_spn_count
        )),
        (false, true) => (false, format!(
            "SMB signing enforced - CVE-2025-33073 (LoopyTicket) primary attack vector mitigated. \
             {} machine(s) with HOST+CIFS SPNs present but reflection blocked by signing.", multi_spn_count
        )),
        _ => (false, "CVE-2025-33073: insufficient data to assess (no multi-SPN machines found)".into()),
    };

    CveFinding {
        cve: "CVE-2025-33073",
        name: "LoopyTicket - Kerberos Reflection Attack",
        severity: "CRITICAL",
        potentially_vulnerable: vuln,
        note,
        exploit_cmd: if vuln {
            Some(format!(
                "# CVE-2025-33073: Kerberos reflection attack (LoopyTicket)\n\
             # 1. Coerce Kerberos auth from target (PrinterBug/PetitPotam with --no-ntlm)\n\
             # 2. Relay via krbrelayx (modified to advertise no NTLM, force Kerberos)\n\
             # 3. Relay reflected ticket back to same host -> SYSTEM\n\
             # Reference: https://www.redteam-pentesting.de/advisories/rt-sa-2025-002/\n\
             # Reference: Synacktiv CVE-2025-33073 analysis (Jun 2025)\n\
             krbrelayx.py --target smb://{dc} --no-ntlm  # requires Jun 2025 krbrelayx fork",
                dc = ctx.dc
            ))
        } else {
            None
        },
        confidence: "POSSIBLE",
    }
}

/// Helper: check if SMB signing is not required (a pre-condition for CVE-2025-33073).
pub(super) async fn check_smb_signing_disabled(dc: &str, smb_port: u16) -> anyhow::Result<bool> {
    use std::net::ToSocketAddrs;
    let addr = format!("{}:{}", dc, smb_port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow::anyhow!("no addr"))?;
    let mut stream =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await??;
    // Send SMB2 Negotiate and check SecurityMode in response
    let negotiate = crate::smb::smb2_negotiate_packet();
    tokio::io::AsyncWriteExt::write_all(&mut stream, &negotiate).await?;
    let mut resp = vec![0u8; 256];
    let n = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read(&mut stream, &mut resp),
    )
    .await??;
    if n > 76 {
        // SecurityMode is at byte 70 in SMB2 Negotiate response
        let security_mode = resp[70];
        // Bit 0 = SMB2_NEGOTIATE_SIGNING_ENABLED, Bit 1 = SMB2_NEGOTIATE_SIGNING_REQUIRED
        return Ok(security_mode & 0x02 == 0); // not required
    }
    Ok(false)
}
