#![allow(clippy::empty_line_after_doc_comments)]
/// Minimal Windows binary SECURITY_DESCRIPTOR / DACL parser.
///
/// AD returns nTSecurityDescriptor as a raw binary attribute (bin_attrs).
/// This module parses the Windows SECURITY_DESCRIPTOR structure to extract
/// DACL ACEs and their rights, enabling proper ACL abuse detection.
///
/// References:
/// MS-DTYP sec 2.4.6  SECURITY_DESCRIPTOR
/// MS-DTYP sec 2.4.5  ACL
/// MS-DTYP sec 2.4.4  ACE header + types
/// MS-ADTS sec 5.1.3  nTSecurityDescriptor
///
/// This parser handles the SELF-RELATIVE form (flag bit 0x8000 set), which is
/// what AD always returns.

/// A parsed ACE from a DACL.
#[derive(Debug, Clone)]
pub struct Ace {
    /// ACCESS_MASK: bit field of granted / denied rights
    pub mask: u32,
    /// SID of the trustee as a canonical string "S-1-5-21-..."
    pub trustee_sid: String,
    /// Whether this is an ALLOWED or DENIED ACE
    pub ace_type: AceType,
    /// Object-type GUID (for OA/OD/OAA/OAD ACE types), hex string
    pub object_type_guid: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AceType {
    Allow,
    Deny,
    AllowObject,
    DenyObject,
    Unknown,
}

/// ACCESS_MASK bit flags relevant to AD abuse
pub const RIGHT_WRITE_DACL: u32 = 0x0004_0000;
pub const RIGHT_WRITE_OWNER: u32 = 0x0008_0000;
pub const RIGHT_GENERIC_ALL: u32 = 0x1000_0000;
pub const RIGHT_GENERIC_WRITE: u32 = 0x4000_0000;
pub const RIGHT_ADS_WRITE_PROP: u32 = 0x0000_0020; // ADS_RIGHT_DS_WRITE_PROP
pub const RIGHT_ADS_CREATE_CHILD: u32 = 0x0000_0001;
pub const RIGHT_ADS_DELETE_CHILD: u32 = 0x0000_0002;
pub const RIGHT_DS_CONTROL_ACCESS: u32 = 0x0000_0100; // CR - Control Access (for DCSync GUID)

/// Resolve a well-known or relative SID to a friendly name.
/// Returns None for domain-relative SIDs (the last sub-authority varies per domain).
pub fn resolve_well_known_sid(sid: &str) -> Option<&'static str> {
    // Well-known SIDs (absolute)
    match sid {
        "S-1-1-0" => Some("Everyone"),
        "S-1-2-0" => Some("Local"),
        "S-1-3-0" => Some("Creator Owner"),
        "S-1-3-1" => Some("Creator Group"),
        "S-1-5-1" => Some("Dialup"),
        "S-1-5-2" => Some("Network"),
        "S-1-5-4" => Some("Interactive"),
        "S-1-5-6" => Some("Service"),
        "S-1-5-7" => Some("Anonymous"),
        "S-1-5-9" => Some("Enterprise DCs"),
        "S-1-5-10" => Some("Self"),
        "S-1-5-11" => Some("Authenticated Users"),
        "S-1-5-12" => Some("Restricted"),
        "S-1-5-13" => Some("Terminal Server Users"),
        "S-1-5-14" => Some("Remote Interactive Logon"),
        "S-1-5-15" => Some("This Organization"),
        "S-1-5-18" => Some("SYSTEM"),
        "S-1-5-19" => Some("Local Service"),
        "S-1-5-20" => Some("Network Service"),
        "S-1-5-32-544" => Some("BUILTIN\\Administrators"),
        "S-1-5-32-545" => Some("BUILTIN\\Users"),
        "S-1-5-32-546" => Some("BUILTIN\\Guests"),
        "S-1-5-32-547" => Some("BUILTIN\\Power Users"),
        "S-1-5-32-548" => Some("BUILTIN\\Account Operators"),
        "S-1-5-32-549" => Some("BUILTIN\\Server Operators"),
        "S-1-5-32-550" => Some("BUILTIN\\Print Operators"),
        "S-1-5-32-551" => Some("BUILTIN\\Backup Operators"),
        "S-1-5-32-552" => Some("BUILTIN\\Replicators"),
        "S-1-5-32-554" => Some("BUILTIN\\Pre-Windows 2000 Compat Access"),
        "S-1-5-32-555" => Some("BUILTIN\\Remote Desktop Users"),
        "S-1-5-32-556" => Some("BUILTIN\\Network Configuration Operators"),
        "S-1-5-32-558" => Some("BUILTIN\\Performance Monitor Users"),
        "S-1-5-32-560" => Some("BUILTIN\\Windows Authorization Access Group"),
        "S-1-5-32-561" => Some("BUILTIN\\Terminal Server License Servers"),
        "S-1-5-32-562" => Some("BUILTIN\\Distributed COM Users"),
        "S-1-5-32-568" => Some("BUILTIN\\IIS_IUSRS"),
        "S-1-5-32-569" => Some("BUILTIN\\Cryptographic Operators"),
        "S-1-5-32-573" => Some("BUILTIN\\Event Log Readers"),
        "S-1-5-32-574" => Some("BUILTIN\\Certificate Service DCOM Access"),
        "S-1-5-32-578" => Some("BUILTIN\\Hyper-V Administrators"),
        "S-1-5-32-579" => Some("BUILTIN\\Access Control Assistance Operators"),
        "S-1-5-32-580" => Some("BUILTIN\\Remote Management Users"),
        _ => None,
    }
}

/// Format a SID for display: use friendly name if known, otherwise the raw SID.
pub fn display_sid(sid: &str) -> String {
    if let Some(name) = resolve_well_known_sid(sid) {
        name.to_string()
    } else {
        sid.to_string()
    }
}

/// Well-known SID prefixes to treat as admin trustees (not interesting)
pub const SKIP_SID_PREFIXES: &[&str] = &[
    "S-1-5-32-544", // BUILTIN\Administrators
    "S-1-5-18",     // SYSTEM
    "S-1-5-9",      // Enterprise Domain Controllers
    "S-1-3-",       // Creator Owner / Creator Group
    "S-1-5-32-548", // Account Operators (we include them separately)
    "S-1-5-32-549", // Server Operators
    "S-1-5-32-551", // Backup Operators
];

/// Parse a self-relative SECURITY_DESCRIPTOR binary blob.
/// Returns a list of DACL ACEs, or empty vec on parse failure.
pub fn parse_dacl(data: &[u8]) -> Vec<Ace> {
    if data.len() < 20 {
        return vec![];
    }

    // SD header (SECURITY_DESCRIPTOR_RELATIVE):
    // Revision (1) + Sbz1 (1) + Control (2) + OffsetOwner (4) +
    // OffsetGroup (4) + OffsetSacl (4) + OffsetDacl (4) = 20 bytes
    let control = u16::from_le_bytes([data[2], data[3]]);
    let self_relative = control & 0x8000 != 0;
    let dacl_present = control & 0x0004 != 0;

    if !self_relative || !dacl_present {
        return vec![];
    }

    let dacl_offset = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;
    if dacl_offset == 0 || dacl_offset + 8 > data.len() {
        return vec![];
    }

    // ACL header: AclRevision (1) + Sbz1 (1) + AclSize (2) + AceCount (2) + Sbz2 (2) = 8
    let ace_count = u16::from_le_bytes([data[dacl_offset + 4], data[dacl_offset + 5]]) as usize;
    let mut offset = dacl_offset + 8;
    let mut aces = Vec::with_capacity(ace_count);

    for _ in 0..ace_count {
        if offset + 4 > data.len() {
            break;
        }
        // ACE_HEADER: AceType (1) + AceFlags (1) + AceSize (2)
        let ace_type_byte = data[offset];
        let ace_size = u16::from_le_bytes([data[offset + 2], data[offset + 3]]) as usize;
        if ace_size < 8 || offset + ace_size > data.len() {
            break;
        }

        let ace_data = &data[offset..offset + ace_size];

        let ace_type = match ace_type_byte {
            0x00 => AceType::Allow,
            0x01 => AceType::Deny,
            0x05 => AceType::AllowObject,
            0x06 => AceType::DenyObject,
            _ => AceType::Unknown,
        };

        if matches!(ace_type, AceType::Unknown) {
            offset += ace_size;
            continue;
        }

        // Object ACEs (0x05, 0x06) have an extra ObjectType GUID before the SID:
        // Mask (4) + Flags (4) + [ObjectType GUID (16)] + [InheritedObjectType GUID (16)] + SID
        // Non-object ACEs: Mask (4) + SID
        let (mask, guid_opt, sid_start) =
            if matches!(ace_type, AceType::AllowObject | AceType::DenyObject)
                && ace_data.len() >= 12
            {
                let mask = u32::from_le_bytes([ace_data[4], ace_data[5], ace_data[6], ace_data[7]]);
                let flags = u32::from_le_bytes(ace_data[8..12].try_into().unwrap());
                let has_obj_type = flags & 0x1 != 0;
                let has_inh_type = flags & 0x2 != 0;
                let extra =
                    (if has_obj_type { 16 } else { 0 }) + (if has_inh_type { 16 } else { 0 });
                let guid = if has_obj_type && ace_data.len() >= 28 {
                    Some(format_guid(&ace_data[12..28]))
                } else {
                    None
                };
                (mask, guid, 12 + extra)
            } else if matches!(ace_type, AceType::Allow | AceType::Deny) && ace_data.len() >= 8 {
                let mask = u32::from_le_bytes([ace_data[4], ace_data[5], ace_data[6], ace_data[7]]);
                (mask, None, 8)
            } else {
                offset += ace_size;
                continue;
            };

        // sid_start (12/28/44) is derived from attacker-controlled ACE flags, while
        // ace_data is bounded by the on-the-wire AceSize. A short object-ACE with the
        // object-type flag set makes sid_start exceed the buffer - guard before slicing.
        if sid_start > ace_data.len() {
            offset += ace_size;
            continue;
        }
        let sid_bytes = &ace_data[sid_start..];
        let trustee_sid = parse_sid(sid_bytes);

        aces.push(Ace {
            mask,
            trustee_sid,
            ace_type,
            object_type_guid: guid_opt,
        });
        offset += ace_size;
    }

    aces
}

/// Format a 16-byte GUID as lowercase hex "aabbccdd-eeff-...".
fn format_guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

/// Parse a binary SID into canonical string form "S-1-5-21-...".
fn parse_sid(data: &[u8]) -> String {
    if data.len() < 8 {
        return "S-?".into();
    }
    let revision = data[0];
    let sub_count = data[1] as usize;
    if data.len() < 8 + sub_count * 4 {
        return "S-?".into();
    }

    // Identifier Authority: 6 bytes big-endian
    let auth = {
        let mut a = 0u64;
        for &b in &data[2..8] {
            a = (a << 8) | b as u64;
        }
        a
    };
    let mut s = format!("S-{}-{}", revision, auth);
    for i in 0..sub_count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        s.push('-');
        s.push_str(&sub.to_string());
    }
    s
}

/// Whether a trustee SID is a privileged/admin principal whose write access is
/// expected (not an abuse path). Covers well-known admin SIDs and the usual
/// domain-relative admin RIDs.
pub fn is_privileged_sid(sid: &str) -> bool {
    const WELL_KNOWN: &[&str] = &[
        "S-1-5-18",     // SYSTEM
        "S-1-5-9",      // Enterprise Domain Controllers
        "S-1-3-0",      // Creator Owner
        "S-1-5-32-544", // BUILTIN\Administrators
    ];
    if WELL_KNOWN.contains(&sid) {
        return true;
    }
    const ADMIN_RIDS: &[&str] = &[
        "-500", // Administrator
        "-512", // Domain Admins
        "-516", // Domain Controllers
        "-517", // Cert Publishers
        "-518", // Schema Admins
        "-519", // Enterprise Admins
        "-520", // Group Policy Creator Owners
    ];
    ADMIN_RIDS.iter().any(|rid| sid.ends_with(rid))
}

/// Helper: does this ACE's mask contain dangerous rights?
pub fn has_dangerous_rights(ace: &Ace) -> bool {
    ace.mask
        & (RIGHT_WRITE_DACL
            | RIGHT_WRITE_OWNER
            | RIGHT_GENERIC_ALL
            | RIGHT_GENERIC_WRITE
            | RIGHT_ADS_WRITE_PROP)
        != 0
}

/// Human-readable string for the mask's most dangerous right.
pub fn rights_name(mask: u32) -> &'static str {
    if mask & RIGHT_GENERIC_ALL != 0 {
        return "GenericAll";
    }
    if mask & RIGHT_WRITE_OWNER != 0 {
        return "WriteOwner";
    }
    if mask & RIGHT_WRITE_DACL != 0 {
        return "WriteDacl";
    }
    if mask & RIGHT_GENERIC_WRITE != 0 {
        return "GenericWrite";
    }
    if mask & RIGHT_ADS_WRITE_PROP != 0 {
        return "WriteProperty";
    }
    if mask & RIGHT_DS_CONTROL_ACCESS != 0 {
        return "ControlAccess (CR)";
    }
    "other"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F1 regression: a self-relative SD whose single object-ACE sets the
    /// object-type flag but is too short to hold the GUID+SID must not panic.
    /// Before the bounds guard, `&ace_data[sid_start..]` with sid_start=28 on a
    /// 16-byte ACE aborted the whole scan.
    #[test]
    fn truncated_object_ace_does_not_panic() {
        let sd: Vec<u8> = vec![
            // --- security descriptor header (20 bytes) ---
            0x01, 0x00, // revision, sbz1
            0x04, 0x80, // control = self-relative (0x8000) + DACL-present (0x0004)
            0x00, 0x00, 0x00, 0x00, // owner offset
            0x00, 0x00, 0x00, 0x00, // group offset
            0x00, 0x00, 0x00, 0x00, // sacl offset
            0x14, 0x00, 0x00, 0x00, // dacl offset = 20
            // --- DACL header (8 bytes) at offset 20 ---
            0x02, 0x00, // acl revision, sbz1
            0x10, 0x00, // acl size
            0x01, 0x00, // ace count = 1
            0x00, 0x00, // sbz2
            // --- object ACE (16 bytes) at offset 28, flag set but truncated ---
            0x05, 0x00, // AceType = AllowObject, flags = 0
            0x10, 0x00, // AceSize = 16
            0x20, 0x00, 0x00, 0x00, // mask = WriteProperty
            0x01, 0x00, 0x00, 0x00, // ACE flags = object-type present -> sid_start = 28
            0x00, 0x00, 0x00, 0x00, // padding to AceSize; no GUID, no SID
        ];
        // Must return without panicking; the malformed ACE is skipped.
        let aces = parse_dacl(&sd);
        assert!(aces.is_empty(), "truncated object ACE should be skipped");
    }

    #[test]
    fn object_ace_short_header_and_large_size_do_not_panic() {
        for ace_size in [8usize, 256] {
            let mut sd = vec![0u8; 28 + ace_size];
            sd[0] = 1;
            sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
            sd[16..20].copy_from_slice(&20u32.to_le_bytes());
            sd[20] = 2;
            sd[22..24].copy_from_slice(&((8 + ace_size) as u16).to_le_bytes());
            sd[24..26].copy_from_slice(&1u16.to_le_bytes());
            sd[28] = 0x05;
            sd[30..32].copy_from_slice(&(ace_size as u16).to_le_bytes());
            assert!(std::panic::catch_unwind(|| parse_dacl(&sd)).is_ok());
        }
    }

    /// A well-formed non-object ACE still parses and yields the trustee SID.
    #[test]
    fn valid_non_object_ace_parses() {
        let sd: Vec<u8> = vec![
            0x01, 0x00, 0x04, 0x80, // revision, sbz1, control
            0x00, 0x00, 0x00, 0x00, // owner
            0x00, 0x00, 0x00, 0x00, // group
            0x00, 0x00, 0x00, 0x00, // sacl
            0x14, 0x00, 0x00, 0x00, // dacl offset = 20
            0x02, 0x00, 0x14, 0x00, // acl rev, sbz1, size
            0x01, 0x00, 0x00, 0x00, // ace count = 1, sbz2
            // ACE at offset 28: Allow, size 20, mask=GenericAll, SID S-1-1-0
            0x00, 0x00, 0x14, 0x00, // AceType=Allow, flags, AceSize=20
            0x00, 0x00, 0x00, 0x10, // mask = GenericAll (0x10000000)
            0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // SID: rev 1, 1 subauth, auth 1
            0x00, 0x00, 0x00, 0x00, // subauthority 0
        ];
        let aces = parse_dacl(&sd);
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].trustee_sid, "S-1-1-0");
        assert_eq!(aces[0].mask & RIGHT_GENERIC_ALL, RIGHT_GENERIC_ALL);
    }
}
