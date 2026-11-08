use serde::Serialize;
/// LDAP and SMB signing/channel-binding detection.
/// These checks determine whether NTLM relay attacks (KrbRelayUp, LDAP relay, etc.)
/// are feasible against this domain.
///
/// References:
/// - KrbRelayUp: https://github.com/Dec0ne/KrbRelayUp (requires LDAP signing NOT enforced)
/// - CVE-2025-24054: NTLM hash disclosure still exploited in 2025
/// - SMB signing disabled = NTLMRelay possible via Responder/ntlmrelayx
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::output::Output;

#[derive(Debug, Serialize, Default, Clone)]
pub struct SigningStatus {
    pub ldap_signing_required: Option<bool>,
    pub ldap_channel_binding: Option<bool>,
    pub smb_signing_required: Option<bool>,
    pub smb_signing_enabled: Option<bool>,
    pub relay_possible: bool,
    pub relay_notes: Vec<String>,
    /// Hosts (from computer list) where SMB signing is NOT required - relay targets.
    pub relay_targets: Vec<String>,
}

pub async fn check(dc: &str, ldap_port: u16, smb_port: u16, out: &Output) -> SigningStatus {
    let mut s = SigningStatus::default();

    out.info("Checking LDAP/SMB signing status ...");

    // SMB signing check
    // Send a minimal SMB2 NEGOTIATE request and read the response capabilities.
    // NegotiateCapabilities bit 0x8 = SMB2_GLOBAL_CAP_DFS; not what we want.
    // The SMB2 NEGOTIATE response has a SecurityMode field:
    // bit 0 = SMB2_NEGOTIATE_SIGNING_ENABLED
    // bit 1 = SMB2_NEGOTIATE_SIGNING_REQUIRED
    match check_smb_signing(dc, smb_port).await {
        Ok((enabled, required)) => {
            s.smb_signing_enabled = Some(enabled);
            s.smb_signing_required = Some(required);
            if !required {
                let note = format!(
                    "SMB signing NOT required on {} - NTLMRelay via Responder possible",
                    dc
                );
                out.warn(&note);
                s.relay_notes.push(note);
                s.relay_possible = true;
            } else {
                out.ok("SMB signing required");
            }
        }
        Err(e) => out.info(&format!("SMB signing check skipped: {}", e)),
    }

    // LDAP signing check
    // Heuristic: test if the DC accepts an anonymous LDAP bind on port 389.
    // Anonymous bind acceptance is a necessary but NOT sufficient condition for
    // LDAP signing not being enforced - an authenticated relay attempt is required
    // to confirm. Use ldap-signing-check or nxc with --ldap-secure for confirmation.
    //
    match check_ldap_anonymous(dc, ldap_port).await {
        Ok(responds_unsigned) => {
            s.ldap_signing_required = Some(!responds_unsigned);
            if responds_unsigned {
                let note = format!(
                    "LDAP on {} accepts anonymous binds (heuristic) - verify with: nxc ldap {} -u '' -p '' --no-sign",
                    dc, dc
                );
                out.warn(&note);
                s.relay_notes.push(note);
                // Don't set relay_possible here - anonymous bind does NOT confirm signing not enforced
            } else {
                out.ok("LDAP anonymous bind rejected (signing likely enforced)");
            }
        }
        Err(e) => out.info(&format!("LDAP signing check skipped: {}", e)),
    }

    s
}

async fn check_smb_signing(dc: &str, port: u16) -> anyhow::Result<(bool, bool)> {
    let addr = format!("{}:{}", dc, port);
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow::anyhow!("SMB connect timeout"))?
        .map_err(|e| anyhow::anyhow!("SMB connect: {}", e))?;

    // SMB2 NEGOTIATE packet (minimal, asks for SMB 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1)
    // Format: 4-byte NBT header + raw SMB2 NEGOTIATE
    let negotiate = build_smb2_negotiate();
    stream.write_all(&negotiate).await?;

    // Read response - just need bytes 72-73 (SecurityMode in SMB2 NEGOTIATE response)
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("SMB read timeout"))??;

    if n < 78 {
        return Err(anyhow::anyhow!("SMB response too short ({} bytes)", n));
    }

    // SMB2 NEGOTIATE response: 4 (NBT) + 4 (ProtocolId 0xFE534D42) + 2 (StructureSize 65) +
    // skip: dialect 2 + dialect_revision 2 + ... + SecurityMode at offset 70 (from start of NBT frame)
    // Actually: bytes 70-71 from start of packet = SecurityMode
    let security_mode = buf[70];
    let signing_enabled = security_mode & 0x01 != 0;
    let signing_required = security_mode & 0x02 != 0;

    Ok((signing_enabled, signing_required))
}

fn build_smb2_negotiate() -> Vec<u8> {
    // NBT Session Service header (4 bytes): type=0 (session message), length follows
    // SMB2 NEGOTIATE request
    let smb2_negotiate: &[u8] = &[
        // SMB2 header (64 bytes)
        0xFE, 0x53, 0x4D, 0x42, // ProtocolId "\xfeSMB"
        0x40, 0x00, // StructureSize = 64
        0x00, 0x00, // CreditCharge = 0
        0x00, 0x00, 0x00, 0x00, // Status = 0
        0x00, 0x00, // Command = 0 (NEGOTIATE)
        0x01, 0x00, // CreditRequest = 1
        0x00, 0x00, 0x00, 0x00, // Flags = 0
        0x00, 0x00, 0x00, 0x00, // NextCommand = 0
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MessageId = 0
        0x00, 0x00, 0x00, 0x00, // Reserved
        0x00, 0x00, 0x00, 0x00, // TreeId = 0
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SessionId = 0
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature (16 bytes)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SMB2 NEGOTIATE request body
        0x24, 0x00, // StructureSize = 36
        0x04, 0x00, // DialectCount = 4
        0x01, 0x00, // SecurityMode = SMB2_NEGOTIATE_SIGNING_ENABLED
        0x00, 0x00, // Reserved
        0x7F, 0x00, 0x00, 0x00, // Capabilities (all)
        // ClientGuid (16 bytes)
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientStartTime = 0
        // Dialects - deliberately up to 3.0.2 only. 3.1.1 requires a mandatory
        // preauth-integrity negotiate context; without it Windows rejects the
        // request with STATUS_INVALID_PARAMETER (a ~76-byte error), which broke
        // signing detection. SecurityMode is dialect-independent, so 3.0.2 is
        // enough to read it reliably.
        0x02, 0x02, // SMB 2.0.2
        0x10, 0x02, // SMB 2.1
        0x00, 0x03, // SMB 3.0
        0x02, 0x03, // SMB 3.0.2
    ];

    let len = smb2_negotiate.len() as u32;
    let mut pkt = vec![
        0x00, // NBT type = session message
        ((len >> 16) & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        (len & 0xFF) as u8,
    ];
    pkt.extend_from_slice(smb2_negotiate);
    pkt
}

/// Check a list of hosts for SMB signing - returns list of hosts where signing is NOT required.
/// Used to build the NTLM relay targets list.
pub async fn find_relay_targets(hosts: &[String], smb_port: u16, out: &Output) -> Vec<String> {
    if hosts.is_empty() {
        return vec![];
    }

    // Check up to 10 hosts concurrently to keep scan time reasonable
    let check_count = hosts.len().min(10);
    let mut handles = Vec::new();

    for host in hosts.iter().take(check_count) {
        let host = host.clone();
        handles.push(tokio::spawn(async move {
            match check_smb_signing(&host, smb_port).await {
                Ok((_, required)) => {
                    if !required {
                        Some(host)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            }
        }));
    }

    let mut targets = Vec::new();
    for h in handles {
        if let Ok(Some(host)) = h.await {
            targets.push(host);
        }
    }

    if !targets.is_empty() {
        out.warn(&format!(
            "NTLM relay targets ({} hosts without SMB signing):",
            targets.len()
        ));
        for t in &targets {
            out.finding("  Relay target:", t);
        }
    }

    targets
}

async fn check_ldap_anonymous(dc: &str, port: u16) -> anyhow::Result<bool> {
    use ldap3::{LdapConnAsync, LdapConnSettings};
    let url = format!("ldap://{}:{}", dc, port);
    let settings = LdapConnSettings::new().set_conn_timeout(Duration::from_secs(5));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| anyhow::anyhow!("LDAP connect: {}", e))?;
    ldap3::drive!(conn);

    // Attempt anonymous bind
    let res = tokio::time::timeout(Duration::from_secs(5), ldap.simple_bind("", "")).await;

    let _ = ldap.unbind().await;

    match res {
        Ok(Ok(r)) => {
            // LdapResult rc=0 means success - anonymous bind accepted
            Ok(r.rc == 0)
        }
        Ok(Err(_)) | Err(_) => Ok(false),
    }
}
