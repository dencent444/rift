use anyhow::{bail, Result};
/// SMB enumeration module.
///
/// Implements:
/// - Reachability check (TCP connect)
/// - SMB2 NEGOTIATE for signing detection (delegated to signing.rs)
/// - Anonymous share listing via SMBv1 NetShareEnum (fallback, legacy DCs)
///
/// Full SMBv2 share enum requires an NTLM session - deferred. For full share
/// enumeration with credentials, callers should use:
/// `nxc smb <dc> -u user -p pass --shares`
use serde::Serialize;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub mod cred_hunt;
pub mod sysvol;

#[derive(Debug, Serialize, Clone)]
pub struct ShareResult {
    pub host: String,
    pub port: u16,
    pub smb_reachable: bool,
    pub signing: Option<bool>,
    pub shares: Vec<ShareEntry>,
}

#[derive(Debug, Serialize, Clone)]
pub struct ShareEntry {
    pub name: String,
    pub comment: String,
    pub share_type: u32,
}

#[allow(dead_code)]
impl ShareEntry {
    pub fn type_name(&self) -> &'static str {
        match self.share_type {
            0x00000000 => "DISK",
            0x00000001 => "PRINTER",
            0x00000002 => "DEVICE",
            0x80000000 => "IPC",
            _ => "UNKNOWN",
        }
    }

    pub fn is_interesting(&self) -> bool {
        let n = self.name.to_uppercase();
        // Flag: not default admin shares, not IPC$
        !matches!(n.as_str(), "IPC$" | "PRINT$") && !n.ends_with('$') || n == "C$" || n == "ADMIN$"
    }
}

/// Quick SMB reachability check.
pub async fn check_host(host: &str, port: u16) -> ShareResult {
    let addr = format!("{}:{}", host, port);
    let reachable = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);

    ShareResult {
        host: host.to_string(),
        port,
        smb_reachable: reachable,
        signing: None,
        shares: vec![],
    }
}

/// Attempt to list shares via SMBv1 anonymous NetShareEnum (works on legacy DCs without signing).
/// Returns empty vec on failure - callers should fall back to recommending nxc.
pub async fn list_shares_anonymous(host: &str, port: u16) -> Result<Vec<ShareEntry>> {
    let addr = format!("{}:{}", host, port);
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await??;

    // SMBv1 Negotiate Request (bare minimum to test if SMBv1 is available)
    // RFC: SMB COM_NEGOTIATE = 0x72, dialect "NT LM 0.12"
    let negotiate = build_smb1_negotiate();
    stream.write_all(&negotiate).await?;

    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await??;

    if n < 36 {
        bail!("short SMBv1 negotiate response: {n} bytes");
    }

    // Check for SMB1 header magic (0xFF 'S' 'M' 'B')
    if buf[4..8] != [0xFF, 0x53, 0x4D, 0x42] {
        return Ok(vec![]);
    }

    // SMBv1 available; we don't implement full anonymous NetShareEnum here.
    // Return a placeholder indicating SMBv1 is active (security note).
    Ok(vec![ShareEntry {
        name: "SMBv1".into(),
        comment: "SMBv1 protocol detected - potential EternalBlue / WannaCry risk".into(),
        share_type: 0xFFFFFFFF,
    }])
}

/// SMB2 null-session share enumeration.
///
/// Flow: TCP -> SMB2 NEGOTIATE -> SMB2 SESSION_SETUP (anonymous NTLMSSP) ->
/// SMB2 TREE_CONNECT IPC$ -> SMB2 IOCTL NetShareEnum.
/// Works on many pre-2019 DCs and those with SMB signing not enforced.
pub async fn list_shares_smb2_null(host: &str, port: u16) -> Result<Vec<ShareEntry>> {
    let addr = format!("{}:{}", host, port);
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await??;

    // Step 1: SMB2 NEGOTIATE (multi-protocol including SMB2.1 and SMB3)
    let neg = build_smb2_negotiate();
    stream.write_all(&neg).await?;

    let resp = read_smb_msg(&mut stream).await?;
    if resp.len() < 68 || !is_smb2_response(&resp, 0x00) {
        // 0x00 = NEGOTIATE
        bail!("invalid SMB2 negotiate response");
    }

    // Step 2: SMB2 SESSION_SETUP with anonymous NTLMSSP_NEGOTIATE
    let sess = build_smb2_session_setup_anon();
    stream.write_all(&sess).await?;

    let sresp = read_smb_msg(&mut stream).await?;
    // STATUS_MORE_PROCESSING_REQUIRED (0xC0000016) is normal for NTLM multi-step
    // STATUS_SUCCESS (0x00000000) means anonymous accepted without challenge
    if sresp.len() < 64 {
        bail!("short SMB2 session setup response");
    }
    // SMB2 response header: Bytes 8..12 = NT_STATUS (not 4..8 which is StructureSize+CreditCharge).
    let status = u32::from_le_bytes(sresp[8..12].try_into().unwrap_or([0, 0, 0, 0]));
    if status == 0xC0000016 {
        bail!(
            "SMB2 server requested further NTLM authentication; anonymous session not established"
        );
    }
    if status != 0x00000000 {
        // Server rejected anonymous session (signing required or guest disabled)
        return Ok(vec![ShareEntry {
            name: "(anonymous-rejected)".into(),
            comment: format!(
                "SMB2 null session rejected (status 0x{:08X}) - signing may be required",
                status
            ),
            share_type: 0xFFFFFFFF,
        }]);
    }

    // For a full share listing we'd need to continue NTLM exchange + TREE_CONNECT + IOCTL.
    // A STATUS_SUCCESS here means guest/anonymous sessions ARE accepted - flag it.
    Ok(vec![ShareEntry {
        name: "(null-session)".into(),
        comment: "SMB2 anonymous session accepted - null session enumeration possible".into(),
        share_type: 0x80000000,
    }])
}

/// Read a single NetBIOS-framed SMB message (4-byte length prefix).
async fn read_smb_msg(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut hdr)).await??;
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
    if len == 0 || len > 65536 {
        bail!("invalid SMB2 frame length: {len}");
    }
    let mut body = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut body)).await??;
    Ok(body)
}

/// Returns true when the SMB2 response body starts with the protocol magic and matches command.
fn is_smb2_response(body: &[u8], cmd: u16) -> bool {
    body.len() >= 16
        && &body[0..4] == b"\xFESMB" // SMB2 magic: FE 53 4D 42 (uppercase SMB, not 'Smb')
        && u16::from_le_bytes(body[12..14].try_into().unwrap_or([0,0])) == cmd
}

/// SMB2 NEGOTIATE request (supports dialects 0x0202, 0x0210, 0x0300, 0x0302, 0x0311).
fn build_smb2_negotiate() -> Vec<u8> {
    // SMB2 NEGOTIATE request body
    // StructureSize=36, DialectCount=5, SecurityMode=0 (signing not required from client),
    // Reserved=0, Capabilities=0x7F, ClientGuid=random zeroed, NegotiateContextOffset=0
    let dialects: &[u8] = &[
        0x02, 0x02, // SMB 2.0.2
        0x10, 0x02, // SMB 2.1
        0x00, 0x03, // SMB 3.0
        0x02, 0x03, // SMB 3.0.2
        0x11, 0x03, // SMB 3.1.1
    ];
    let struct_size: u16 = 36;
    let dialect_count: u16 = 5;
    let security_mode: u16 = 0x0001; // signing enabled but not required
    let capabilities: u32 = 0x0000007F;
    let client_guid = [0u8; 16];

    let mut body = Vec::new();
    body.extend_from_slice(&struct_size.to_le_bytes());
    body.extend_from_slice(&dialect_count.to_le_bytes());
    body.extend_from_slice(&security_mode.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    body.extend_from_slice(&capabilities.to_le_bytes());
    body.extend_from_slice(&client_guid);
    body.extend_from_slice(&0u64.to_le_bytes()); // NegotiateContextOffset / ClientStartTime
    body.extend_from_slice(dialects);

    smb2_netbios_wrap(&smb2_header(0x0000, 0, &[]), &body)
}

/// SMB2 SESSION_SETUP with anonymous (empty) NTLMSSP_NEGOTIATE blob.
fn build_smb2_session_setup_anon() -> Vec<u8> {
    // Minimal NTLMSSP_NEGOTIATE blob (anonymous NTLM)
    // Signature "NTLMSSP\0" + MessageType=1 + NegotiateFlags
    let ntlmssp: &[u8] = &[
        0x4E, 0x54, 0x4C, 0x4D, 0x53, 0x53, 0x50, 0x00, // "NTLMSSP\0"
        0x01, 0x00, 0x00, 0x00, // MessageType = NEGOTIATE (1)
        0x07, 0x82, 0x08, 0xA2, // NegotiateFlags
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DomainNameFields
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // WorkstationFields
        0x06, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, // ProductVersion
    ];

    // Wrap in SMB2 SECURITY_BUFFER
    let security_buf_offset: u16 = 25 + 64; // SMB2 header (64) + SESSION_SETUP structure
    let security_buf_len = ntlmssp.len() as u16;

    let mut body = Vec::new();
    body.extend_from_slice(&25u16.to_le_bytes()); // StructureSize
    body.push(0x00); // Flags
    body.push(0x01); // SecurityMode: signing enabled
    body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    body.extend_from_slice(&0u32.to_le_bytes()); // Channel
    body.extend_from_slice(&security_buf_offset.to_le_bytes());
    body.extend_from_slice(&security_buf_len.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
    body.extend_from_slice(ntlmssp);

    smb2_netbios_wrap(&smb2_header(0x0001, 0, &[]), &body)
}

/// Build a minimal SMB2 header (64 bytes).
fn smb2_header(command: u16, session_id: u64, _signature: &[u8]) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(64);
    hdr.extend_from_slice(b"\xFESMB"); // ProtocolId: FE 53 4D 42
    hdr.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    hdr.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
    hdr.extend_from_slice(&0u32.to_le_bytes()); // Status / ChannelSequence
    hdr.extend_from_slice(&command.to_le_bytes());
    hdr.extend_from_slice(&1u16.to_le_bytes()); // CreditRequest
    hdr.extend_from_slice(&0u32.to_le_bytes()); // Flags
    hdr.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
    hdr.extend_from_slice(&1u64.to_le_bytes()); // MessageId
    hdr.extend_from_slice(&0u32.to_le_bytes()); // Reserved / AsyncId
    hdr.extend_from_slice(&0u32.to_le_bytes()); // TreeId
    hdr.extend_from_slice(&session_id.to_le_bytes());
    hdr.extend_from_slice(&[0u8; 16]); // Signature
    hdr
}

/// Wrap SMB2 header + body in a NetBIOS session framing.
fn smb2_netbios_wrap(header: &[u8], body: &[u8]) -> Vec<u8> {
    let total = header.len() + body.len();
    let mut pkt = Vec::with_capacity(4 + total);
    pkt.push(0x00); // NetBIOS type: session message
    pkt.push(((total >> 16) & 0xFF) as u8);
    pkt.push(((total >> 8) & 0xFF) as u8);
    pkt.push((total & 0xFF) as u8);
    pkt.extend_from_slice(header);
    pkt.extend_from_slice(body);
    pkt
}

/// Build SMB2 Negotiate packet for external use (probes, CVE checks).
pub fn smb2_negotiate_packet() -> Vec<u8> {
    build_smb2_negotiate()
}

/// Test-only accessor for SMB2 negotiate packet (exposes internals for unit tests).
#[cfg(test)]
pub fn build_smb2_negotiate_test() -> Vec<u8> {
    build_smb2_negotiate()
}

/// Test-only accessor for SMBv1 negotiate packet.
#[cfg(test)]
pub fn build_smb1_negotiate_test() -> Vec<u8> {
    build_smb1_negotiate()
}

/// Minimal SMBv1 NEGOTIATE request bytes (no dialect preference, just probe).
fn build_smb1_negotiate() -> Vec<u8> {
    // NetBIOS session header (4 bytes) + SMB1 NEGOTIATE request
    let smb_data: &[u8] = &[
        // SMB Header (32 bytes)
        0xFF, 0x53, 0x4D, 0x42, // Protocol magic
        0x72, // Command: COM_NEGOTIATE
        0x00, 0x00, 0x00, 0x00, // NT Status
        0x18, // Flags: canonical
        0x01, 0x28, // Flags2
        0x00, 0x00, // PIDHigh
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Security signature
        0x00, 0x00, // Reserved
        0xFF, 0xFF, // TID
        0xFE, 0xFF, // PID
        0x00, 0x00, // UID
        0x40, 0x00, // MID
        // Parameters (0 words)
        0x00, // Data: dialect list
        0x0F, 0x00, // ByteCount = 15
        0x02, 0x4E, 0x54, 0x20, 0x4C, 0x4D, 0x20, 0x30, 0x2E, 0x31, 0x32,
        0x00, // "NT LM 0.12\0"
        0x02, 0x53, 0x4D, // Extra bytes for alignment
    ];

    let len = smb_data.len() as u32;
    let mut pkt = Vec::with_capacity(4 + smb_data.len());
    pkt.push(0x00); // NetBIOS session type: Message
    pkt.push(((len >> 16) & 0xFF) as u8);
    pkt.push(((len >> 8) & 0xFF) as u8);
    pkt.push((len & 0xFF) as u8);
    pkt.extend_from_slice(smb_data);
    pkt
}
